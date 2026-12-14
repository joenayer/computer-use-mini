//! HTTP response builders, localhost/CSRF/test-link security guards, and bounded body readers
//! for the local Admin UI control plane.

use crate::policy::PolicyConfig;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::OnceLock;

pub(super) struct UiBundle {
    pub(super) html: String,
    pub(super) gzip: Vec<u8>,
    pub(super) etag_str: String,
    pub(super) etag: HeaderValue,
    pub(super) csp: HeaderValue,
}

impl UiBundle {
    fn build(html: String) -> Self {
        let html_digest = sha256(html.as_bytes());
        let mut hex = String::with_capacity(16);
        for b in &html_digest[..8] {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let etag_str = format!("\"{hex}\"");
        let etag =
            HeaderValue::from_str(&etag_str).unwrap_or_else(|_| HeaderValue::from_static("\"0\""));
        let gzip = gzip_compress(html.as_bytes());
        let csp_str = build_ui_csp(&html);
        let csp = HeaderValue::from_str(&csp_str).unwrap_or_else(|_| {
            HeaderValue::from_static(
                "default-src 'self'; img-src 'self' data:; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            )
        });
        Self {
            html,
            gzip,
            etag_str,
            etag,
            csp,
        }
    }
}

pub(super) fn cached_ui_bundle() -> &'static UiBundle {
    static BUNDLE: OnceLock<UiBundle> = OnceLock::new();
    BUNDLE.get_or_init(|| UiBundle::build(super::render_admin_html()))
}

fn build_ui_csp(html: &str) -> String {
    let mut script_bodies = Vec::new();
    let mut rest = html;
    while let Some(open_idx) = rest.find("<script") {
        let after_tag = &rest[open_idx + 7..];
        let Some(gt_idx) = after_tag.find('>') else {
            return fallback_csp();
        };
        let attrs = after_tag[..gt_idx].trim();
        if !attrs.is_empty() {
            return fallback_csp();
        }
        let body_start = &after_tag[gt_idx + 1..];
        let Some(close_idx) = body_start.find("</script>") else {
            return fallback_csp();
        };
        script_bodies.push(&body_start[..close_idx]);
        rest = &body_start[close_idx + 9..];
    }
    if script_bodies.len() != 1 {
        return fallback_csp();
    }
    // Verify zero inline on*= event handler attributes outside the script tag
    let before_script = html.split("<script").next().unwrap_or("");
    let lower_markup = before_script.to_ascii_lowercase();
    for attr in [
        "onclick=",
        "onchange=",
        "oninput=",
        "onsubmit=",
        "onload=",
        "onerror=",
    ] {
        if lower_markup.contains(attr) {
            return fallback_csp();
        }
    }
    let digest = sha256(script_bodies[0].as_bytes());
    let hash_b64 = base64::engine::general_purpose::STANDARD.encode(digest);
    format!(
        "default-src 'self'; img-src 'self' data:; script-src 'sha256-{hash_b64}'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
    )
}

fn fallback_csp() -> String {
    "default-src 'self'; img-src 'self' data:; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'".to_string()
}

pub(super) fn etag_matches(headers: &HeaderMap, etag: &str) -> bool {
    let target = etag.trim().strip_prefix("W/").unwrap_or(etag.trim());
    for val in headers.get_all("if-none-match") {
        let Ok(s) = val.to_str() else {
            continue;
        };
        for part in s.split(',') {
            let p = part.trim();
            if p == "*" {
                return true;
            }
            let norm = p.strip_prefix("W/").unwrap_or(p);
            if norm == target {
                return true;
            }
        }
    }
    false
}

pub(super) fn accepts_gzip(headers: &HeaderMap) -> bool {
    for val in headers.get_all("accept-encoding") {
        let Ok(s) = val.to_str() else {
            continue;
        };
        for part in s.split(',') {
            let mut segs = part.split(';');
            let enc = segs.next().unwrap_or("").trim();
            if !enc.eq_ignore_ascii_case("gzip") {
                continue;
            }
            let mut q_zero = false;
            for param in segs {
                if let Some((k, v)) = param.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("q") {
                        if let Ok(q) = v.trim().parse::<f32>() {
                            if q <= 0.0 {
                                q_zero = true;
                            }
                        }
                    }
                }
            }
            if !q_zero {
                return true;
            }
        }
    }
    false
}

pub(super) enum AdminResponse {
    Json {
        status: StatusCode,
        body: Value,
    },
    UiHtml {
        bundle: &'static UiBundle,
        gzip: bool,
        head_only: bool,
    },
    UiNotModified {
        bundle: &'static UiBundle,
    },
    Svg {
        body: &'static str,
        cache_control: &'static str,
    },
    Text {
        status: StatusCode,
        body: &'static str,
    },
}

impl AdminResponse {
    pub(super) fn json_ok(body: impl serde::Serialize) -> Self {
        Self::json_status(StatusCode::OK, body)
    }

    pub(super) fn json_status(status: StatusCode, body: impl serde::Serialize) -> Self {
        match serde_json::to_value(body) {
            Ok(val) => Self::Json { status, body: val },
            Err(e) => Self::json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("serialization error: {e}"),
            ),
        }
    }

    pub(super) fn json_err(status: StatusCode, msg: impl Into<String>) -> Self {
        let clean = super::present::humanize_admin_error(&msg.into());
        Self::Json {
            status,
            body: json!({ "ok": false, "error": clean }),
        }
    }

    pub(super) fn ui_bundle(headers: &HeaderMap, head_only: bool) -> Self {
        let bundle = cached_ui_bundle();
        if etag_matches(headers, &bundle.etag_str) {
            return Self::UiNotModified { bundle };
        }
        Self::UiHtml {
            bundle,
            gzip: accepts_gzip(headers),
            head_only,
        }
    }

    pub(super) fn svg_ok(body: &'static str, cache_control: &'static str) -> Self {
        Self::Svg {
            body,
            cache_control,
        }
    }

    pub(super) fn text_err(status: StatusCode, body: &'static str) -> Self {
        Self::Text { status, body }
    }

    #[cfg(test)]
    pub(super) fn status(&self) -> StatusCode {
        match self {
            Self::Json { status, .. } | Self::Text { status, .. } => *status,
            Self::UiHtml { .. } | Self::Svg { .. } => StatusCode::OK,
            Self::UiNotModified { .. } => StatusCode::NOT_MODIFIED,
        }
    }

    pub(super) fn into_http_response(self) -> Response {
        match self {
            Self::Json { status, body } => {
                with_admin_security_headers((status, Json(body)).into_response(), false)
            }
            Self::UiHtml {
                bundle,
                gzip,
                head_only,
            } => {
                let body = if head_only {
                    Body::empty()
                } else if gzip {
                    Body::from(bundle.gzip.as_slice())
                } else {
                    Body::from(bundle.html.as_bytes())
                };
                let mut resp =
                    with_admin_security_headers((StatusCode::OK, body).into_response(), true);
                let h = resp.headers_mut();
                h.insert(
                    "content-type",
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                h.insert(
                    "cache-control",
                    HeaderValue::from_static("private, no-cache"),
                );
                h.insert("etag", bundle.etag.clone());
                h.insert("vary", HeaderValue::from_static("Accept-Encoding"));
                h.insert("content-security-policy", bundle.csp.clone());
                if gzip {
                    h.insert("content-encoding", HeaderValue::from_static("gzip"));
                }
                resp
            }
            Self::UiNotModified { bundle } => {
                let mut resp = with_admin_security_headers(
                    (StatusCode::NOT_MODIFIED, Body::empty()).into_response(),
                    true,
                );
                let h = resp.headers_mut();
                h.insert(
                    "cache-control",
                    HeaderValue::from_static("private, no-cache"),
                );
                h.insert("etag", bundle.etag.clone());
                h.insert("vary", HeaderValue::from_static("Accept-Encoding"));
                h.insert("content-security-policy", bundle.csp.clone());
                resp
            }
            Self::Svg {
                body,
                cache_control,
            } => {
                let mut resp =
                    with_admin_security_headers((StatusCode::OK, body).into_response(), false);
                resp.headers_mut().insert(
                    "content-type",
                    HeaderValue::from_static("image/svg+xml; charset=utf-8"),
                );
                resp.headers_mut()
                    .insert("cache-control", HeaderValue::from_static(cache_control));
                resp
            }
            Self::Text { status, body } => {
                with_admin_security_headers((status, body).into_response(), false)
            }
        }
    }
}

pub(super) fn is_local_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let rest = if let Some(r) = h.strip_prefix("localhost") {
        r
    } else if let Some(r) = h.strip_prefix("127.0.0.1") {
        r
    } else if let Some(r) = h.strip_prefix("[::1]") {
        r
    } else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    if let Some(port) = rest.strip_prefix(':') {
        return port.parse::<u16>().is_ok_and(|p| p > 0);
    }
    false
}

pub(super) fn single_host_header(headers: &HeaderMap) -> Option<&str> {
    let mut iter = headers.get_all("host").iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    first.to_str().ok().map(str::trim).filter(|s| !s.is_empty())
}

pub fn is_local_admin_request(headers: &HeaderMap) -> bool {
    // Never allow access through Cloudflare Tunnel or reverse proxies
    for forbidden in [
        "cf-connecting-ip",
        "cf-ray",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
        "true-client-ip",
        "forwarded",
        "via",
    ] {
        if headers.contains_key(forbidden) {
            return false;
        }
    }
    let Some(host) = single_host_header(headers) else {
        return false;
    };
    is_local_host(host)
}

pub(super) fn is_local_admin_peer_and_headers(peer: SocketAddr, headers: &HeaderMap) -> bool {
    peer.ip().is_loopback() && is_local_admin_request(headers)
}

pub(super) fn is_allowed_csrf(headers: &HeaderMap) -> bool {
    if let Some(sfs) = headers.get("sec-fetch-site") {
        let Ok(sfs_str) = sfs.to_str() else {
            return false;
        };
        let v = sfs_str.trim();
        if !v.eq_ignore_ascii_case("same-origin") && !v.eq_ignore_ascii_case("none") {
            return false;
        }
    }
    let mut origins = headers.get_all("origin").iter();
    if let Some(origin) = origins.next() {
        if origins.next().is_some() {
            return false;
        }
        let Ok(origin_str) = origin.to_str() else {
            return false;
        };
        let Some(rest) = origin_str.trim().strip_prefix("http://") else {
            return false;
        };
        if !is_local_host(rest) {
            return false;
        }
        // Require Origin host:port to match the request Host header (prevents cross-port localhost CSRF)
        let Some(host) = single_host_header(headers) else {
            return false;
        };
        if !rest.eq_ignore_ascii_case(host) {
            return false;
        }
    }
    true
}

pub(super) fn extract_primary_secret_path<'a>(
    primary_url: &'a str,
    base_url: &str,
) -> Option<&'a str> {
    let primary = primary_url.trim().trim_end_matches('/');
    let base = base_url.trim().trim_end_matches('/');
    if !base.is_empty() {
        if let Some(rest) = primary.strip_prefix(base) {
            if rest.starts_with('/') && rest.len() > 1 {
                return Some(rest);
            }
        }
    }
    let scheme_pos = primary.find("://")?;
    let after_scheme = scheme_pos + 3;
    let rel_slash = primary[after_scheme..].rfind('/')?;
    let slash_idx = after_scheme + rel_slash;
    let path = &primary[slash_idx..];
    if path.len() > 1 {
        Some(path)
    } else {
        None
    }
}

pub(super) fn is_allowed_test_link(
    target: &str,
    primary_url: &str,
    base_url: &str,
    local_port: u16,
    cfg: &PolicyConfig,
) -> bool {
    let target = target.trim();
    if target.is_empty() {
        return false;
    }
    let primary = primary_url.trim();
    let base = base_url.trim().trim_end_matches('/');
    if !primary.is_empty() && target == primary {
        return true;
    }
    let exact_loopback_link = |path: &str| {
        ["127.0.0.1", "localhost", "[::1]"]
            .iter()
            .any(|host| target == format!("http://{host}:{local_port}{path}"))
    };
    if let Some(primary_path) = extract_primary_secret_path(primary, base) {
        if exact_loopback_link(primary_path) {
            return true;
        }
    }
    for agent in &cfg.agents {
        if !agent.enabled || agent.secret_path.is_empty() || !agent.secret_path.starts_with('/') {
            continue;
        }
        if !base.is_empty() && target == format!("{base}{}", agent.secret_path) {
            return true;
        }
        if exact_loopback_link(&agent.secret_path) {
            return true;
        }
    }
    false
}

pub(super) fn with_admin_security_headers(mut resp: Response, is_html: bool) -> Response {
    let h = resp.headers_mut();
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    if is_html {
        h.insert(
            "content-security-policy",
            HeaderValue::from_static(
                "default-src 'self'; img-src 'self' data:; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            ),
        );
    }
    resp
}

pub(super) async fn read_body_with_limit(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<axum::body::Bytes, AdminResponse> {
    if let Some(cl) = headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if cl > limit {
            return Err(AdminResponse::json_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Payload Too Large",
            ));
        }
    }
    match axum::body::to_bytes(body, limit).await {
        Ok(bytes) => Ok(bytes),
        Err(e) => {
            let msg = e.to_string().to_ascii_lowercase();
            let status = if msg.contains("length limit") {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            Err(AdminResponse::json_err(status, "Invalid or oversized body"))
        }
    }
}

pub(super) async fn read_json_body<T: DeserializeOwned>(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
    invalid_msg: &'static str,
) -> Result<T, AdminResponse> {
    let bytes = read_body_with_limit(headers, body, limit).await?;
    serde_json::from_slice::<T>(&bytes)
        .map_err(|_| AdminResponse::json_err(StatusCode::BAD_REQUEST, invalid_msg))
}

/// Pure-Rust FIPS 180-4 SHA-256 (zero external crates, zero unsafe).
pub(super) fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

struct BitWriter {
    out: Vec<u8>,
    buf: u32,
    nbits: u8,
}

impl BitWriter {
    fn new(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            buf: 0,
            nbits: 0,
        }
    }

    fn write_bits(&mut self, val: u32, count: u8) {
        self.buf |= val << self.nbits;
        self.nbits += count;
        while self.nbits >= 8 {
            self.out.push((self.buf & 0xff) as u8);
            self.buf >>= 8;
            self.nbits -= 8;
        }
    }

    fn write_huff(&mut self, code: u32, bits: u8) {
        let rev = code.reverse_bits() >> (32 - u32::from(bits));
        self.write_bits(rev, bits);
    }

    fn write_fixed_lit(&mut self, sym: u16) {
        match sym {
            0..=143 => self.write_huff(0x30 + u32::from(sym), 8),
            144..=255 => self.write_huff(0x190 + u32::from(sym - 144), 9),
            256..=279 => self.write_huff(u32::from(sym - 256), 7),
            280..=287 => self.write_huff(0xc0 + u32::from(sym - 280), 8),
            _ => {}
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 {
            self.out.push((self.buf & 0xff) as u8);
        }
        self.out
    }
}

/// Pure-Rust RFC 1952 gzip encoder using RFC 1951 fixed-Huffman + LZ77 deflate (zero unsafe).
pub(super) fn gzip_compress(data: &[u8]) -> Vec<u8> {
    const LEN_BASES: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASES: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    let mut bw = BitWriter::new(data.len() / 2 + 32);
    // RFC 1952 gzip header
    bw.out
        .extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
    // RFC 1951 BFINAL=1, BTYPE=01 (fixed Huffman)
    bw.write_bits(0b011, 3);

    const HASH_SIZE: usize = 1 << 14;
    const MAX_DIST: usize = 32768;
    let mut head = vec![u32::MAX; HASH_SIZE];
    let mut prev = vec![u32::MAX; data.len()];
    let hash3 = |pos: usize| -> usize {
        let v = (usize::from(data[pos]) << 10)
            ^ (usize::from(data[pos + 1]) << 5)
            ^ usize::from(data[pos + 2]);
        v & (HASH_SIZE - 1)
    };

    let mut pos = 0usize;
    while pos < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if pos + 3 <= data.len() {
            let h = hash3(pos);
            let mut cand = head[h];
            prev[pos] = cand;
            head[h] = pos as u32;
            let mut steps = 0usize;
            let max_len = (data.len() - pos).min(258);
            while cand != u32::MAX && steps < 32 {
                let c = cand as usize;
                let dist = pos - c;
                if dist > MAX_DIST {
                    break;
                }
                if data[c + best_len] == data[pos + best_len] {
                    let mut len = 0usize;
                    while len < max_len && data[c + len] == data[pos + len] {
                        len += 1;
                    }
                    if len >= 3 && len > best_len {
                        best_len = len;
                        best_dist = dist;
                        if len == max_len {
                            break;
                        }
                    }
                }
                cand = prev[c];
                steps += 1;
            }
        }
        if best_len >= 3 {
            let len_u16 = best_len as u16;
            let l_idx = LEN_BASES
                .partition_point(|&b| b <= len_u16)
                .saturating_sub(1);
            bw.write_fixed_lit(257 + l_idx as u16);
            if LEN_EXTRA[l_idx] > 0 {
                bw.write_bits(u32::from(len_u16 - LEN_BASES[l_idx]), LEN_EXTRA[l_idx]);
            }
            let dist_u16 = best_dist as u16;
            let d_idx = DIST_BASES
                .partition_point(|&b| b <= dist_u16)
                .saturating_sub(1);
            bw.write_huff(d_idx as u32, 5);
            if DIST_EXTRA[d_idx] > 0 {
                bw.write_bits(u32::from(dist_u16 - DIST_BASES[d_idx]), DIST_EXTRA[d_idx]);
            }
            let end = pos + best_len;
            pos += 1;
            while pos < end {
                if pos + 3 <= data.len() {
                    let h = hash3(pos);
                    prev[pos] = head[h];
                    head[h] = pos as u32;
                }
                pos += 1;
            }
        } else {
            bw.write_fixed_lit(u16::from(data[pos]));
            pos += 1;
        }
    }
    bw.write_fixed_lit(256); // End-of-block
    let mut out = bw.finish();
    out.extend_from_slice(&crc32_ieee(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}
