use anyhow::{anyhow, Result};
use regex::Regex;
use reqwest::Client;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;
use std::time::Duration;

const MAX_FAST_FETCH_BYTES: usize = 3 * 1024 * 1024;
const MAX_FAST_FETCH_REDIRECTS: usize = 5;
pub(super) const MAX_FAST_FETCH_URLS: usize = 8;

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xC0) == 64;
            let is_this_network = octets[0] == 0;
            let is_benchmark = octets[0] == 198 && (octets[1] & 0xFE) == 18;
            let is_ietf_proto = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
            let is_reserved = octets[0] >= 240;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_cgnat
                || is_this_network
                || is_benchmark
                || is_ietf_proto
                || is_reserved
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                if is_blocked_ip(IpAddr::V4(v4)) {
                    return true;
                }
            }
            // Deprecated IPv4-compatible IPv6 (::a.b.c.d)
            let segs = v6.segments();
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && segs[7] <= 1) {
                let embedded = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
                if is_blocked_ip(IpAddr::V4(embedded)) {
                    return true;
                }
            }
            // NAT64 well-known prefix (64:ff9b::/96)
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
                let embedded = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
                if is_blocked_ip(IpAddr::V4(embedded)) {
                    return true;
                }
            }
            // 6to4 prefix (2002::/16) embedding IPv4 in segs[1..3]
            if segs[0] == 0x2002 {
                let embedded = Ipv4Addr::from(((segs[1] as u32) << 16) | (segs[2] as u32));
                if is_blocked_ip(IpAddr::V4(embedded)) {
                    return true;
                }
            }
            let seg0 = segs[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
        }
    }
}

fn is_redirect_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

pub(super) async fn validate_fetch_url(url_str: &str) -> Result<reqwest::Url> {
    let parsed =
        reqwest::Url::parse(url_str).map_err(|e| anyhow!("invalid URL '{url_str}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(anyhow!(
            "fast_fetch only allows http/https URLs (got scheme '{}')",
            parsed.scheme()
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("URL '{url_str}' is missing a host"))?;
    let host_clean = host.trim_start_matches('[').trim_end_matches(']');
    let host_lc = host_clean.trim_end_matches('.').to_ascii_lowercase();
    if host_lc == "localhost" || host_lc.ends_with(".localhost") {
        return Err(anyhow!(
            "SSRF protection blocked localhost host '{host_clean}' for URL '{url_str}'"
        ));
    }
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(anyhow!(
                "SSRF protection blocked direct IP '{ip}' for URL '{url_str}'"
            ));
        }
        return Ok(parsed);
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    let addrs = tokio::net::lookup_host((host_clean, port))
        .await
        .map_err(|e| anyhow!("DNS resolution failed for '{host_clean}': {e}"))?;
    let mut resolved_any = false;
    for addr in addrs {
        resolved_any = true;
        if is_blocked_ip(addr.ip()) {
            return Err(anyhow!(
                "SSRF protection blocked host '{host_clean}' resolving to restricted IP {}",
                addr.ip()
            ));
        }
    }
    if !resolved_any {
        return Err(anyhow!(
            "DNS resolution returned no addresses for '{host_clean}'"
        ));
    }
    Ok(parsed)
}

fn decode_html_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(rel_semi) = bytes[i + 1..].iter().take(12).position(|&b| b == b';') {
                let entity = &s[i + 1..i + 1 + rel_semi];
                let decoded = match entity {
                    "nbsp" => Some(' '),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "amp" => Some('&'),
                    _ if entity.starts_with('#') => {
                        let num_str = &entity[1..];
                        let code = if let Some(hex) = num_str
                            .strip_prefix('x')
                            .or_else(|| num_str.strip_prefix('X'))
                        {
                            u32::from_str_radix(hex, 16).ok()
                        } else {
                            num_str.parse::<u32>().ok()
                        };
                        match code {
                            Some(0) | None => None,
                            Some(160) => Some(' '),
                            Some(cp) => char::from_u32(cp),
                        }
                    }
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i += rel_semi + 2;
                    continue;
                }
            }
        }
        let Some(ch) = s[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn decode_response_bytes(bytes: &[u8], content_type: Option<&str>) -> String {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_string();
    }
    let ct_lc = content_type.unwrap_or("").to_ascii_lowercase();
    let is_win1252_or_latin1 = ct_lc.contains("iso-8859-1")
        || ct_lc.contains("latin1")
        || ct_lc.contains("latin-1")
        || ct_lc.contains("windows-1252")
        || ct_lc.contains("cp1252");
    if is_win1252_or_latin1 {
        const CP1252_80_9F: [char; 32] = [
            '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
            '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}',
            '\u{017D}', '\u{008F}', '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
            '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
            '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
        ];
        let mut out = String::with_capacity(bytes.len());
        for &b in bytes {
            if (0x80..=0x9F).contains(&b) {
                out.push(CP1252_80_9F[(b - 0x80) as usize]);
            } else {
                out.push(b as char);
            }
        }
        return out;
    }
    String::from_utf8_lossy(bytes).into_owned()
}

pub(super) fn clean_html_for_fast_fetch(html: &str, max_chars: usize) -> (String, String, bool) {
    static TITLE_RE: OnceLock<Regex> = OnceLock::new();
    static SCRIPT_RE: OnceLock<Regex> = OnceLock::new();
    static STYLE_RE: OnceLock<Regex> = OnceLock::new();
    static SVG_RE: OnceLock<Regex> = OnceLock::new();
    static NOSCRIPT_RE: OnceLock<Regex> = OnceLock::new();
    static COMMENT_RE: OnceLock<Regex> = OnceLock::new();
    static TAG_RE: OnceLock<Regex> = OnceLock::new();
    static WS_RE: OnceLock<Regex> = OnceLock::new();
    static NL_RE: OnceLock<Regex> = OnceLock::new();

    let title_re = TITLE_RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
    let script_re =
        SCRIPT_RE.get_or_init(|| Regex::new(r"(?is)<script\b[^>]*>.*?</script>").unwrap());
    let style_re = STYLE_RE.get_or_init(|| Regex::new(r"(?is)<style\b[^>]*>.*?</style>").unwrap());
    let svg_re = SVG_RE.get_or_init(|| Regex::new(r"(?is)<svg\b[^>]*>.*?</svg>").unwrap());
    let noscript_re =
        NOSCRIPT_RE.get_or_init(|| Regex::new(r"(?is)<noscript\b[^>]*>.*?</noscript>").unwrap());
    let comment_re = COMMENT_RE.get_or_init(|| Regex::new(r"(?s)<!--.*?-->").unwrap());
    let tag_re = TAG_RE.get_or_init(|| Regex::new(r"(?s)<[^>]+>").unwrap());
    let ws_re = WS_RE.get_or_init(|| Regex::new(r"[ \t]+").unwrap());
    let nl_re = NL_RE.get_or_init(|| Regex::new(r"\n{3,}").unwrap());

    let raw_title = title_re
        .captures(html)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim())
        .unwrap_or("");
    let title = ws_re
        .replace_all(
            &decode_html_entities(&tag_re.replace_all(raw_title, " ")),
            " ",
        )
        .trim()
        .to_string();

    let s1 = script_re.replace_all(html, " ");
    let s2 = style_re.replace_all(&s1, " ");
    let s3 = svg_re.replace_all(&s2, " ");
    let s4 = noscript_re.replace_all(&s3, " ");
    let s5 = comment_re.replace_all(&s4, " ");
    let plain = tag_re.replace_all(&s5, "\n");
    let decoded = decode_html_entities(&plain);
    let collapsed = nl_re
        .replace_all(&ws_re.replace_all(&decoded, " "), "\n\n")
        .trim()
        .to_string();
    let spa_hint = collapsed.len() < 120
        && (html.contains("__NEXT_DATA__")
            || html.contains("id=\"root\"")
            || html.contains("id=\"app\""));
    let mut end = collapsed.len().min(max_chars);
    while end > 0 && !collapsed.is_char_boundary(end) {
        end -= 1;
    }
    (title, collapsed[..end].to_string(), spa_hint)
}

pub(super) fn filter_cookies_by_domain(cookies: Vec<Value>, domain: Option<&str>) -> Vec<Value> {
    let Some(d) = domain.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return cookies;
    };
    let needle = d.to_ascii_lowercase();
    cookies
        .into_iter()
        .filter(|c| {
            c.get("domain")
                .and_then(|v| v.as_str())
                .map(|cd| cd.to_ascii_lowercase().contains(&needle))
                .unwrap_or(false)
        })
        .collect()
}

pub(super) async fn fast_fetch_one(
    fetch_http: &Client,
    url: &str,
    max_chars: usize,
) -> Result<Value> {
    let mut current_url = url.to_string();
    let mut resp_opt = None;

    for hop in 0..=MAX_FAST_FETCH_REDIRECTS {
        let parsed = validate_fetch_url(&current_url).await?;
        let resp = fetch_http
            .get(parsed.as_str())
            .header(
                "User-Agent",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/156.0.0.0 Safari/537.36",
            )
            .timeout(Duration::from_secs(15))
            .send()
            .await?;

        if is_redirect_status(resp.status()) {
            if hop == MAX_FAST_FETCH_REDIRECTS {
                return Err(anyhow!(
                    "too many redirects (>{MAX_FAST_FETCH_REDIRECTS}) fetching '{url}'"
                ));
            }
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow!(
                        "redirect HTTP {} missing Location header for '{current_url}'",
                        resp.status()
                    )
                })?;
            let next_url = parsed
                .join(loc)
                .map_err(|e| anyhow!("invalid redirect Location '{loc}': {e}"))?;
            current_url = next_url.to_string();
            continue;
        }

        resp_opt = Some(resp);
        break;
    }

    let mut resp = resp_opt.ok_or_else(|| anyhow!("failed to fetch '{url}'"))?;
    let status = resp.status().as_u16();
    let final_url = resp.url().to_string();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let mut buf: Vec<u8> = Vec::new();
    let mut truncated_bytes = false;
    while let Some(chunk) = resp.chunk().await? {
        let remaining = MAX_FAST_FETCH_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            truncated_bytes = true;
            break;
        }
        if chunk.len() > remaining {
            buf.extend_from_slice(&chunk[..remaining]);
            truncated_bytes = true;
            break;
        }
        buf.extend_from_slice(&chunk);
    }

    let html = decode_response_bytes(&buf, content_type.as_deref());
    let (title, clean_text, spa_hint) =
        tokio::task::spawn_blocking(move || clean_html_for_fast_fetch(&html, max_chars)).await?;

    Ok(json!({
        "mode": "fast_fetch",
        "browser_launched": false,
        "status": status,
        "url": final_url,
        "title": title,
        "likely_spa_needs_browser": spa_hint,
        "truncated_bytes": truncated_bytes,
        "text": clean_text
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_fetch_cleans_html_and_decodes_entities() {
        let html = r#"
            <html>
                <head>
                    <title>Hello &amp; Welcome &mdash; Alice&#39;s Page</title>
                    <style>body { color: red; }</style>
                    <script>const x = "<style>fake</style>"; alert(1);</script>
                </head>
                <body>
                    <svg><path d="M0 0"/></svg>
                    <noscript>Enable JS</noscript>
                    <h1>Title &lt;1&gt;</h1>
                    <p>Tom &amp; Jerry say &quot;hi&quot;&nbsp;&nbsp;there&#39;s &amp;lt;no double&amp;gt;!</p>
                </body>
            </html>
        "#;
        let (title, text, spa_hint) = clean_html_for_fast_fetch(html, 500);
        assert_eq!(title, "Hello & Welcome &mdash; Alice's Page");
        assert!(!text.contains("alert(1)"));
        assert!(!text.contains("color: red"));
        assert!(!text.contains("M0 0"));
        assert!(!text.contains("Enable JS"));
        assert!(text.contains("Title <1>"));
        assert!(text.contains("Tom & Jerry say \"hi\" there's &lt;no double&gt;!"));
        assert!(!spa_hint);
    }

    #[test]
    fn fast_fetch_detects_spa_and_truncates_utf8() {
        let html = r#"<html><body><div id="root"></div><script>boot()</script></body></html>"#;
        let (_, text, spa_hint) = clean_html_for_fast_fetch(html, 100);
        assert!(text.is_empty());
        assert!(spa_hint);

        let utf8_html = "<p>hello 🚀 world</p>";
        let (_, truncated, _) = clean_html_for_fast_fetch(utf8_html, 8);
        assert!(truncated.len() <= 8);
        assert_eq!(truncated, "hello ");
    }

    #[test]
    fn ssrf_blocks_private_loopback_link_local_cgnat_multicast_and_v6() {
        let blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
        ];
        for ip_s in blocked {
            let ip: IpAddr = ip_s.parse().unwrap();
            assert!(is_blocked_ip(ip), "expected {ip_s} to be blocked");
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
        ];
        for ip_s in allowed {
            let ip: IpAddr = ip_s.parse().unwrap();
            assert!(!is_blocked_ip(ip), "expected {ip_s} to be allowed");
        }
    }

    #[tokio::test]
    async fn validate_fetch_url_rejects_bad_schemes_and_private_ips() {
        assert!(validate_fetch_url("file:///etc/passwd").await.is_err());
        assert!(validate_fetch_url("ftp://example.com/file").await.is_err());
        assert!(validate_fetch_url("http://127.0.0.1:8080/").await.is_err());
        assert!(
            validate_fetch_url("http://169.254.169.254/latest/meta-data/")
                .await
                .is_err()
        );
        assert!(validate_fetch_url("http://[::1]:9222/json/list")
            .await
            .is_err());
        assert!(validate_fetch_url("https://1.1.1.1/").await.is_ok());
    }

    #[test]
    fn filter_cookies_by_domain_matches_case_insensitively() {
        let cookies = vec![
            json!({"name": "a", "domain": ".Example.COM", "value": "1"}),
            json!({"name": "b", "domain": "api.example.com", "value": "2"}),
            json!({"name": "c", "domain": "other.org", "value": "3"}),
            json!({"name": "d", "value": "4"}),
        ];

        let all = filter_cookies_by_domain(cookies.clone(), None);
        assert_eq!(all.len(), 4);

        let empty = filter_cookies_by_domain(cookies.clone(), Some("   "));
        assert_eq!(empty.len(), 4);

        let matched = filter_cookies_by_domain(cookies.clone(), Some("EXAMPLE.com"));
        assert_eq!(matched.len(), 2);
        assert_eq!(matched[0]["name"], "a");
        assert_eq!(matched[1]["name"], "b");

        let none = filter_cookies_by_domain(cookies, Some("missing.io"));
        assert!(none.is_empty());
    }

    #[test]
    fn ssrf_blocks_ipv6_nat64_6to4_ipv4_compat_and_reserved_v4() {
        let extra_blocked = [
            "198.18.0.1",
            "198.19.255.254",
            "192.0.0.1",
            "240.0.0.1",
            "::127.0.0.1",
            "::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
        ];
        for ip_s in extra_blocked {
            let ip: IpAddr = ip_s.parse().unwrap();
            assert!(is_blocked_ip(ip), "expected {ip_s} to be blocked");
        }
        let extra_allowed = ["64:ff9b::1.1.1.1", "2002:0101:0101::1", "198.20.0.1"];
        for ip_s in extra_allowed {
            let ip: IpAddr = ip_s.parse().unwrap();
            assert!(!is_blocked_ip(ip), "expected {ip_s} to be allowed");
        }
    }

    #[tokio::test]
    async fn validate_fetch_url_blocks_localhost_and_subdomains() {
        assert!(validate_fetch_url("http://localhost/").await.is_err());
        assert!(validate_fetch_url("http://LOCALHOST./admin").await.is_err());
        assert!(validate_fetch_url("http://api.localhost:8080/")
            .await
            .is_err());
    }

    #[test]
    fn decode_entities_handles_numeric_decimal_hex_comments_and_charset() {
        let html =
            "<!-- <div>hidden comment</div> --><p>It&#x27;s &#8217;ok&#160;&amp;#39;&#X21;</p>";
        let (_, text, _) = clean_html_for_fast_fetch(html, 200);
        assert!(!text.contains("hidden comment"));
        assert_eq!(text, "It's \u{2019}ok &#39;!");

        // UTF-8 BOM stripped
        assert_eq!(
            decode_response_bytes(b"\xEF\xBB\xBF<p>hi</p>", Some("text/html; charset=utf-8")),
            "<p>hi</p>"
        );
        // Windows-1252 / Latin-1 fallback
        let win1252 = b"Caf\xE9 \x93hello\x94 \x805";
        assert_eq!(
            decode_response_bytes(win1252, Some("text/html; charset=windows-1252")),
            "Café \u{201C}hello\u{201D} \u{20AC}5"
        );
        // Redirect status excludes 304 Not Modified and 300 Multiple Choices
        assert!(is_redirect_status(reqwest::StatusCode::MOVED_PERMANENTLY));
        assert!(is_redirect_status(reqwest::StatusCode::FOUND));
        assert!(is_redirect_status(reqwest::StatusCode::TEMPORARY_REDIRECT));
        assert!(is_redirect_status(reqwest::StatusCode::PERMANENT_REDIRECT));
        assert!(!is_redirect_status(reqwest::StatusCode::NOT_MODIFIED));
        assert!(!is_redirect_status(reqwest::StatusCode::MULTIPLE_CHOICES));
    }
}
