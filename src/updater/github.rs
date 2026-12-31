use anyhow::{anyhow, Context, Result};
use reqwest::header::{ACCEPT, AUTHORIZATION, ETAG, IF_NONE_MATCH};
use serde::Deserialize;
use std::collections::HashMap;
use std::process::Stdio;
use std::time::Duration;
use subtle::ConstantTimeEq;

pub const DEFAULT_GITHUB_REPO: &str = "joenayer/computer-use-mini";
pub const MAX_ASSET_BYTES: usize = 64 * 1024 * 1024;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone)]
pub struct ReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
    pub api_url: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub html_url: String,
    pub prerelease: bool,
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Clone)]
pub enum ReleaseCheckResult {
    NotModified,
    Release {
        info: ReleaseInfo,
        etag: Option<String>,
        used_token: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
struct GhReleaseRaw {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<GhAssetRaw>,
}

#[derive(Debug, Deserialize)]
struct GhAssetRaw {
    name: String,
    browser_download_url: String,
    url: String,
    #[serde(default)]
    size: u64,
}

impl From<GhReleaseRaw> for ReleaseInfo {
    fn from(raw: GhReleaseRaw) -> Self {
        Self {
            tag_name: raw.tag_name,
            html_url: raw.html_url,
            prerelease: raw.prerelease,
            assets: raw
                .assets
                .into_iter()
                .map(|a| ReleaseAsset {
                    name: a.name,
                    browser_download_url: a.browser_download_url,
                    api_url: a.url,
                    size: a.size,
                })
                .collect(),
        }
    }
}

/// FIPS 180-4 SHA-256 initial hash values (first 32 bits of fractional parts of square roots of first 8 primes).
const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// FIPS 180-4 SHA-256 round constants (first 32 bits of fractional parts of cube roots of first 64 primes).
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Pure-Rust FIPS 180-4 SHA-256 digest (zero `unsafe`).
fn sha256_compress(h: &mut [u32; 8], chunk: &[u8]) {
    let mut w = [0u32; 64];
    for (slot, word_bytes) in w.iter_mut().take(16).zip(chunk.chunks_exact(4)) {
        *slot = u32::from_be_bytes([word_bytes[0], word_bytes[1], word_bytes[2], word_bytes[3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

struct Sha256Hasher {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256Hasher {
    fn new() -> Self {
        Self {
            h: SHA256_H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                sha256_compress(&mut self.h, &block);
                self.buf_len = 0;
            }
        }
        let mut chunks = data.chunks_exact(64);
        for chunk in chunks.by_ref() {
            sha256_compress(&mut self.h, chunk);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            sha256_compress(&mut self.h, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        sha256_compress(&mut self.h, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Stream-hash a regular file in 64 KiB chunks without loading the entire file into memory,
/// opening non-blocking (`O_NONBLOCK`) and rejecting FIFOs, directories, and device nodes.
pub fn sha256_file_hex(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read;
    let (mut file, _meta) = crate::fs_ops::open_regular_file_nonblocking(path).map_err(|e| {
        let msg = e.to_string();
        let kind = if msg.starts_with("file not found:") {
            std::io::ErrorKind::NotFound
        } else {
            std::io::ErrorKind::InvalidInput
        };
        std::io::Error::new(kind, msg)
    })?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    Ok(s)
}

/// Constant-time SHA-256 verification using `subtle::ConstantTimeEq`.
pub fn verify_sha256(bytes: &[u8], expected_hex: &str) -> bool {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let actual = sha256_hex(bytes);
    bool::from(actual.as_bytes().ct_eq(expected.as_bytes()))
}

/// Parse a semver string into `(major, minor, patch, is_stable, prerelease)`.
/// `is_stable == true` when there is no `-prerelease` suffix, so stable naturally
/// sorts greater than prerelease for the same `(major, minor, patch)`.
pub fn parse_semver(s: &str) -> Option<(u64, u64, u64, bool, String)> {
    let trimmed = s.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    // Drop optional +build metadata
    let without_build = stripped.split('+').next()?;
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) => (c, p),
        None => (without_build, ""),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let is_stable = pre.is_empty();
    Some((major, minor, patch, is_stable, pre.to_string()))
}

fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    let a_parts: Vec<&str> = a.split('.').collect();
    let b_parts: Vec<&str> = b.split('.').collect();
    for (ap, bp) in a_parts.iter().zip(b_parts.iter()) {
        let ord = match (ap.parse::<u64>(), bp.parse::<u64>()) {
            (Ok(an), Ok(bn)) => an.cmp(&bn),
            (Ok(_), Err(_)) => std::cmp::Ordering::Less,
            (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
            (Err(_), Err(_)) => ap.cmp(bp),
        };
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    a_parts.len().cmp(&b_parts.len())
}

/// Returns `true` if `candidate` is strictly newer than `current`.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    let (Some(cand), Some(curr)) = (parse_semver(candidate), parse_semver(current)) else {
        return false;
    };
    let core_ord = (cand.0, cand.1, cand.2, cand.3).cmp(&(curr.0, curr.1, curr.2, curr.3));
    if core_ord != std::cmp::Ordering::Equal {
        return core_ord == std::cmp::Ordering::Greater;
    }
    if !cand.3 && !curr.3 {
        compare_prerelease(&cand.4, &curr.4) == std::cmp::Ordering::Greater
    } else {
        false
    }
}

/// Parse `SHA256SUMS.txt` lines (`<hash>  <filename>` or `<hash> *<filename>`, LF or CRLF).
pub fn parse_sha256sums(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((hash, rest)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let raw_name = rest.trim_start();
        let name = raw_name
            .strip_prefix('*')
            .unwrap_or(raw_name)
            .strip_prefix("./")
            .unwrap_or_else(|| raw_name.strip_prefix('*').unwrap_or(raw_name))
            .trim();
        if name.is_empty() {
            continue;
        }
        map.insert(name.to_string(), hash.to_ascii_lowercase());
    }
    map
}

pub fn build_github_client() -> Result<reqwest::Client> {
    let https_only = loopback_update_base_url().is_none();
    reqwest::Client::builder()
        .https_only(https_only)
        .redirect(reqwest::redirect::Policy::limited(10))
        .user_agent(format!("mini-mcpd/{}", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(60))
        .build()
        .context("failed to build GitHub HTTP client")
}

/// Optional loopback-only base URL override (`MINI_MCP_UPDATE_BASE_URL`) for local E2E testing.
/// Fails closed (returns `None`) for any non-loopback host or URL containing credentials.
pub fn loopback_update_base_url() -> Option<String> {
    let raw = std::env::var("MINI_MCP_UPDATE_BASE_URL").ok()?;
    parse_loopback_base_url(&raw)
}

pub(crate) fn parse_loopback_base_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let url = reqwest::Url::parse(trimmed).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    if matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1") {
        Some(trimmed.to_string())
    } else {
        None
    }
}

pub(crate) fn is_allowed_download_url(raw: &str, loopback_base: Option<&str>) -> bool {
    if is_allowed_github_url(raw) {
        return true;
    }
    let Some(base_str) = loopback_base.and_then(parse_loopback_base_url) else {
        return false;
    };
    let (Ok(url), Ok(base)) = (reqwest::Url::parse(raw), reqwest::Url::parse(&base_str)) else {
        return false;
    };
    url.username().is_empty()
        && url.password().is_none()
        && url.scheme() == base.scheme()
        && url.host_str() == base.host_str()
        && url.port_or_known_default() == base.port_or_known_default()
}

/// Resolve an optional GitHub token from env vars or `gh auth token` (3s timeout).
/// Never logs the token value.
pub async fn resolve_github_token() -> Option<String> {
    for var in ["MINI_MCP_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    let mut cmd = tokio::process::Command::new("gh");
    cmd.args(["auth", "token"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = tokio::time::timeout(Duration::from_secs(3), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if tok.is_empty() {
        None
    } else {
        Some(tok)
    }
}

/// Validate a `owner/repo` slug before interpolating into GitHub API URLs.
pub fn is_valid_repo_slug(slug: &str) -> bool {
    let Some((owner, repo)) = slug.split_once('/') else {
        return false;
    };
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return false;
    }
    let valid_part = |p: &str| {
        !p.is_empty()
            && p.len() <= 100
            && !p.starts_with('.')
            && !p.contains("..")
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    valid_part(owner) && valid_part(repo)
}

/// Verify an asset download URL uses HTTPS and points to an allowed GitHub host before
/// sending any request (especially before attaching `Authorization: Bearer`).
pub fn is_allowed_github_url(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let h = host.to_ascii_lowercase();
    h == "api.github.com" || h == "github.com" || h.ends_with(".githubusercontent.com")
}

fn github_repo() -> String {
    std::env::var("MINI_MCP_UPDATE_REPO")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| is_valid_repo_slug(s))
        .unwrap_or_else(|| DEFAULT_GITHUB_REPO.to_string())
}

async fn send_release_request(
    client: &reqwest::Client,
    url: &str,
    etag: Option<&str>,
    token: Option<&str>,
) -> Result<reqwest::Response> {
    let mut req = client
        .get(url)
        .header(ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(tag) = etag.filter(|s| !s.trim().is_empty()) {
        req = req.header(IF_NONE_MATCH, tag);
    }
    if let Some(tok) = token {
        req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    req.send()
        .await
        .with_context(|| format!("GitHub release request failed: {url}"))
}

/// Validate a GitHub release version tag before interpolating it into an API URL.
/// Allows non-empty tags up to 64 chars consisting solely of `[A-Za-z0-9._+-]` without leading `.` or `..`.
pub fn is_valid_release_tag(tag: &str) -> bool {
    let t = tag.trim();
    !t.is_empty()
        && t.len() <= 64
        && !t.starts_with('.')
        && !t.contains("..")
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// Sanitize raw GitHub REST API error responses (404, 403/429 rate limits, or JSON error bodies)
/// into concise, user-facing error messages.
pub fn format_github_api_error(
    status: reqwest::StatusCode,
    body: &str,
    repo: &str,
    target_tag: Option<&str>,
) -> String {
    let json_message = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("message")
                .and_then(|m| m.as_str())
                .map(str::to_string)
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if status == reqwest::StatusCode::NOT_FOUND {
        if let Some(tag) = target_tag {
            return format!("release '{tag}' not found in {repo} (HTTP 404)");
        }
        return format!("no published release found for {repo} (HTTP 404)");
    }

    let is_rate_limited = status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || (status == reqwest::StatusCode::FORBIDDEN
            && json_message
                .as_deref()
                .is_some_and(|m| m.to_ascii_lowercase().contains("rate limit")));
    if is_rate_limited {
        return format!(
            "GitHub API rate limit exceeded (HTTP {}); set GITHUB_TOKEN or run 'gh auth login'",
            status.as_u16()
        );
    }

    if let Some(msg) = json_message {
        return format!("GitHub API error (HTTP {}): {msg}", status.as_u16());
    }

    let single_line: String = body
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(160)
        .collect();
    if single_line.is_empty() {
        format!("GitHub API error (HTTP {})", status.as_u16())
    } else {
        format!("GitHub API error (HTTP {}): {single_line}", status.as_u16())
    }
}

pub async fn fetch_latest_release(
    client: &reqwest::Client,
    channel: &str,
    etag: Option<&str>,
    target_tag: Option<&str>,
) -> Result<ReleaseCheckResult> {
    let repo = github_repo();
    let loopback_base = loopback_update_base_url();
    let api_base = loopback_base.as_deref().unwrap_or("https://api.github.com");
    let is_list_endpoint = target_tag.is_none() && channel.eq_ignore_ascii_case("prerelease");
    let url = if let Some(raw_tag) = target_tag {
        let trimmed = raw_tag.trim();
        if !is_valid_release_tag(trimmed) {
            return Err(anyhow!("invalid release version tag: '{trimmed}'"));
        }
        let norm_tag = format!("v{}", trimmed.strip_prefix(['v', 'V']).unwrap_or(trimmed));
        format!("{api_base}/repos/{repo}/releases/tags/{norm_tag}")
    } else if is_list_endpoint {
        format!("{api_base}/repos/{repo}/releases?per_page=10")
    } else {
        format!("{api_base}/repos/{repo}/releases/latest")
    };

    let mut used_token: Option<String> = None;
    let mut resp = send_release_request(client, &url, etag, None).await?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(ReleaseCheckResult::NotModified);
    }
    if loopback_base.is_none()
        && matches!(
            status,
            reqwest::StatusCode::NOT_FOUND
                | reqwest::StatusCode::FORBIDDEN
                | reqwest::StatusCode::TOO_MANY_REQUESTS
        )
    {
        if let Some(tok) = resolve_github_token().await {
            resp = send_release_request(client, &url, etag, Some(&tok)).await?;
            if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
                return Ok(ReleaseCheckResult::NotModified);
            }
            used_token = Some(tok);
        }
    }

    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(anyhow!(
            "{}",
            format_github_api_error(code, &body, &repo, target_tag)
        ));
    }

    let resp_etag = resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let info = if is_list_endpoint {
        let list: Vec<GhReleaseRaw> = resp
            .json()
            .await
            .context("failed to parse GitHub releases list JSON")?;
        let chosen = list
            .into_iter()
            .find(|r| !r.draft)
            .ok_or_else(|| anyhow!("no non-draft releases found for {repo}"))?;
        ReleaseInfo::from(chosen)
    } else {
        let raw: GhReleaseRaw = resp
            .json()
            .await
            .context("failed to parse GitHub release JSON")?;
        ReleaseInfo::from(raw)
    };

    Ok(ReleaseCheckResult::Release {
        info,
        etag: resp_etag,
        used_token,
    })
}

pub async fn download_asset(
    client: &reqwest::Client,
    asset: &ReleaseAsset,
    token: Option<&str>,
) -> Result<Vec<u8>> {
    if asset.size as usize > MAX_ASSET_BYTES {
        return Err(anyhow!(
            "asset '{}' exceeds maximum allowed size ({} bytes > {} bytes)",
            asset.name,
            asset.size,
            MAX_ASSET_BYTES
        ));
    }

    let loopback_base = loopback_update_base_url();
    let effective_token = if loopback_base.is_some() { None } else { token };
    let download_url = if effective_token.is_some() {
        &asset.api_url
    } else {
        &asset.browser_download_url
    };
    if !is_allowed_download_url(download_url, loopback_base.as_deref()) {
        return Err(anyhow!(
            "refusing to download release asset '{}' from disallowed URL '{}'",
            asset.name,
            download_url
        ));
    }

    let mut req = if let Some(tok) = effective_token {
        client
            .get(&asset.api_url)
            .header(AUTHORIZATION, format!("Bearer {tok}"))
            .header(ACCEPT, "application/octet-stream")
    } else {
        client.get(&asset.browser_download_url)
    };
    req = req.timeout(Duration::from_secs(120));

    let mut resp = req
        .send()
        .await
        .with_context(|| format!("failed to download release asset '{}'", asset.name))?;
    if !resp.status().is_success() {
        return Err(anyhow!(
            "asset download '{}' failed with HTTP {}",
            asset.name,
            resp.status()
        ));
    }
    if let Some(cl) = resp.content_length() {
        if cl as usize > MAX_ASSET_BYTES {
            return Err(anyhow!(
                "asset '{}' content-length {} exceeds {} bytes",
                asset.name,
                cl,
                MAX_ASSET_BYTES
            ));
        }
    }

    let mut buf = Vec::with_capacity((asset.size as usize).min(1024 * 1024));
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("error reading stream for '{}'", asset.name))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_ASSET_BYTES {
            return Err(anyhow!(
                "asset '{}' exceeded maximum download size of {} bytes",
                asset.name,
                MAX_ASSET_BYTES
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}
