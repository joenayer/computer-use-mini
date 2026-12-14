#[cfg(test)]
use crate::net_guard::is_blocked_ip;
use crate::net_guard::{is_redirect_status, validate_public_url};
use anyhow::{anyhow, Result};
use regex::Regex;
use reqwest::Client;
use serde_json::{json, Value};
#[cfg(test)]
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

const MAX_FAST_FETCH_BYTES: usize = 3 * 1024 * 1024;
const MAX_FAST_FETCH_REDIRECTS: usize = 5;
pub(super) const MAX_FAST_FETCH_URLS: usize = 8;

pub(super) async fn validate_fetch_url(url_str: &str) -> Result<reqwest::Url> {
    validate_public_url(url_str).await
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

fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    let first = n[0];
    let first_upper = first.to_ascii_uppercase();
    let limit = h.len() - n.len();
    let mut i = 0;
    while i <= limit {
        let b = h[i];
        if (b == first || b == first_upper) && h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return true;
        }
        i += 1;
    }
    false
}

pub(super) fn is_non_html_text_content_type(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };
    let mime = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime == "application/xhtml+xml" {
        return false;
    }
    matches!(
        mime.as_str(),
        "application/json"
            | "text/plain"
            | "text/markdown"
            | "text/csv"
            | "application/xml"
            | "text/xml"
    ) || mime.ends_with("+json")
        || mime.ends_with("+xml")
}

fn truncate_utf8(s: &str, max_chars: usize) -> String {
    let mut end = s.len().min(max_chars);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[cfg(test)]
fn extract_fast_fetch_content(
    body: &str,
    content_type: Option<&str>,
    max_chars: usize,
) -> (String, String, bool) {
    if is_non_html_text_content_type(content_type) {
        return (String::new(), truncate_utf8(body, max_chars), false);
    }
    clean_html_for_fast_fetch(body, max_chars)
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

    let tag_re = TAG_RE.get_or_init(|| Regex::new(r"(?s)<[^>]+>").unwrap());
    let ws_re = WS_RE.get_or_init(|| Regex::new(r"[ \t]+").unwrap());
    let nl_re = NL_RE.get_or_init(|| Regex::new(r"\n{3,}").unwrap());

    let title = if contains_ascii_case_insensitive(html, "<title") {
        let title_re =
            TITLE_RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
        let raw_title = title_re
            .captures(html)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim())
            .unwrap_or("");
        ws_re
            .replace_all(
                &decode_html_entities(&tag_re.replace_all(raw_title, " ")),
                " ",
            )
            .trim()
            .to_string()
    } else {
        String::new()
    };

    let mut cur = std::borrow::Cow::Borrowed(html);
    if contains_ascii_case_insensitive(&cur, "<script") {
        let script_re =
            SCRIPT_RE.get_or_init(|| Regex::new(r"(?is)<script\b[^>]*>.*?</script>").unwrap());
        if let std::borrow::Cow::Owned(next) = script_re.replace_all(&cur, " ") {
            cur = std::borrow::Cow::Owned(next);
        }
    }
    if contains_ascii_case_insensitive(&cur, "<style") {
        let style_re =
            STYLE_RE.get_or_init(|| Regex::new(r"(?is)<style\b[^>]*>.*?</style>").unwrap());
        if let std::borrow::Cow::Owned(next) = style_re.replace_all(&cur, " ") {
            cur = std::borrow::Cow::Owned(next);
        }
    }
    if contains_ascii_case_insensitive(&cur, "<svg") {
        let svg_re = SVG_RE.get_or_init(|| Regex::new(r"(?is)<svg\b[^>]*>.*?</svg>").unwrap());
        if let std::borrow::Cow::Owned(next) = svg_re.replace_all(&cur, " ") {
            cur = std::borrow::Cow::Owned(next);
        }
    }
    if contains_ascii_case_insensitive(&cur, "<noscript") {
        let noscript_re = NOSCRIPT_RE
            .get_or_init(|| Regex::new(r"(?is)<noscript\b[^>]*>.*?</noscript>").unwrap());
        if let std::borrow::Cow::Owned(next) = noscript_re.replace_all(&cur, " ") {
            cur = std::borrow::Cow::Owned(next);
        }
    }
    if cur.contains("<!--") {
        let comment_re = COMMENT_RE.get_or_init(|| Regex::new(r"(?s)<!--.*?-->").unwrap());
        if let std::borrow::Cow::Owned(next) = comment_re.replace_all(&cur, " ") {
            cur = std::borrow::Cow::Owned(next);
        }
    }
    let plain = tag_re.replace_all(&cur, "\n");
    let decoded = decode_html_entities(&plain);
    let collapsed = nl_re
        .replace_all(&ws_re.replace_all(&decoded, " "), "\n\n")
        .trim()
        .to_string();
    let spa_hint = collapsed.len() < 120
        && (html.contains("__NEXT_DATA__")
            || html.contains("id=\"root\"")
            || html.contains("id=\"app\""));
    (title, truncate_utf8(&collapsed, max_chars), spa_hint)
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

    let body = decode_response_bytes(&buf, content_type.as_deref());
    let (title, clean_text, spa_hint) = if is_non_html_text_content_type(content_type.as_deref()) {
        (String::new(), truncate_utf8(&body, max_chars), false)
    } else {
        tokio::task::spawn_blocking(move || clean_html_for_fast_fetch(&body, max_chars)).await?
    };

    Ok(json!({
        "mode": "fast_fetch",
        "browser_launched": false,
        "status": status,
        "url": final_url,
        "content_type": content_type,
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

    #[test]
    fn fast_fetch_non_html_fast_path_preserves_angle_brackets_and_utf8() {
        for ct in [
            "application/json",
            "application/json; charset=utf-8",
            "application/vnd.api+json",
            "text/plain; charset=utf-8",
            "text/markdown",
            "text/csv",
            "application/xml",
            "text/xml",
            "application/atom+xml",
        ] {
            assert!(
                is_non_html_text_content_type(Some(ct)),
                "expected {ct} to use non-HTML fast path"
            );
        }
        for ct in [
            None,
            Some("text/html; charset=utf-8"),
            Some("application/xhtml+xml"),
        ] {
            assert!(
                !is_non_html_text_content_type(ct),
                "expected {ct:?} to use HTML path"
            );
        }

        let json_payload =
            r#"{"expr":"a < b && c > d","tag":"<div>raw</div>","root":"id=\"root\""}"#;
        let (title, text, spa_hint) =
            extract_fast_fetch_content(json_payload, Some("application/json; charset=utf-8"), 500);
        assert!(title.is_empty());
        assert!(!spa_hint);
        assert_eq!(text, json_payload);

        let md_payload = "# Heading\nUse `Vec<T>` -> Option<T> 🚀 end";
        let (title_md, text_md, spa_md) =
            extract_fast_fetch_content(md_payload, Some("text/markdown"), 35);
        assert!(title_md.is_empty());
        assert!(!spa_md);
        assert!(text_md.len() <= 35);
        assert!(text_md.contains("Vec<T>"));
        assert!(text_md.contains("Option<T>"));
        assert!(!text_md.contains('🚀'));
    }

    #[test]
    fn guarded_html_cleaning_handles_clean_and_heavy_html() {
        // Clean HTML with no script/style/svg/noscript/comments/title
        let clean_html = "<main><h1>Clean Page</h1><p>Alpha &amp; Beta &lt;3&gt;</p></main>";
        let (title, text, spa_hint) = clean_html_for_fast_fetch(clean_html, 500);
        assert!(title.is_empty());
        assert!(!spa_hint);
        assert_eq!(text, "Clean Page\n\nAlpha & Beta <3>");

        // Mixed-case heavy HTML exercising all 5 guarded regex passes
        let heavy_html = r#"
            <html>
                <HEAD><TITLE>Heavy &amp; Mixed</TITLE></HEAD>
                <body>
                    <SCRIPT type="module">console.log("drop-script");</SCRIPT>
                    <STYLE>.x { display: none; }</STYLE>
                    <SVG viewBox="0 0 10 10"><rect width="10" height="10"/></SVG>
                    <NOSCRIPT>drop-noscript</NOSCRIPT>
                    <!-- drop-comment <p>nope</p> -->
                    <article><p>Keep visible content</p></article>
                </body>
            </html>
        "#;
        let (title2, text2, spa_hint2) = clean_html_for_fast_fetch(heavy_html, 500);
        assert_eq!(title2, "Heavy & Mixed");
        assert!(!spa_hint2);
        assert!(!text2.contains("drop-script"));
        assert!(!text2.contains("display: none"));
        assert!(!text2.contains("rect"));
        assert!(!text2.contains("drop-noscript"));
        assert!(!text2.contains("drop-comment"));
        assert!(text2.contains("Keep visible content"));
    }
}
