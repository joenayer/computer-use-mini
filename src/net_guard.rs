use anyhow::{anyhow, Result};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Client, StatusCode, Url};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

/// Canonical SSRF IP blocklist shared by `browser_inspect(fast_fetch)` and `fs_read(url=...)`.
/// Blocks loopback, RFC 1918 private, link-local, CGNAT/Tailscale, unspecified, multicast,
/// broadcast, benchmarking, IETF protocol, reserved IPv4, IPv6 ULA, site-local (`fec0::/10`),
/// Teredo (`2001:0000::/32`), and all embedded-IPv4 IPv6 transition prefixes.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xC0) == 64;
            let is_this_network = octets[0] == 0;
            let is_benchmark = octets[0] == 198 && (octets[1] & 0xFE) == 18;
            let is_ietf_proto = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
            let is_6to4_relay = octets[0] == 192 && octets[1] == 88 && octets[2] == 99;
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
                || is_6to4_relay
                || is_reserved
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                if is_blocked_ip(IpAddr::V4(v4)) {
                    return true;
                }
            }
            let segs = v6.segments();
            // Deprecated IPv4-compatible IPv6 (::a.b.c.d)
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && segs[7] <= 1) {
                let embedded = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
                if is_blocked_ip(IpAddr::V4(embedded)) {
                    return true;
                }
            }
            // IPv4-translated IPv6 (::ffff:0:0:0/96, RFC 2765)
            if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
                let embedded = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
                if is_blocked_ip(IpAddr::V4(embedded)) {
                    return true;
                }
            }
            // NAT64 well-known prefix (64:ff9b::/96, RFC 6052)
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
                let embedded = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
                if is_blocked_ip(IpAddr::V4(embedded)) {
                    return true;
                }
            }
            // NAT64 local-use prefix (64:ff9b:1::/48, RFC 8215)
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
                return true;
            }
            // 6to4 prefix (2002::/16) embedding IPv4 in segs[1..3]
            if segs[0] == 0x2002 {
                let embedded = Ipv4Addr::from(((segs[1] as u32) << 16) | (segs[2] as u32));
                if is_blocked_ip(IpAddr::V4(embedded)) {
                    return true;
                }
            }
            // Teredo tunneling (2001:0000::/32, RFC 4380)
            if segs[0] == 0x2001 && segs[1] == 0x0000 {
                return true;
            }
            // IPv6 Discard-Only (0100::/64, RFC 6666) & Benchmarking (2001:2::/48, RFC 5180)
            let is_discard = segs[0] == 0x0100 && segs[1..4] == [0, 0, 0];
            let is_benchmark_v6 = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0;
            let seg0 = segs[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_site_local = (seg0 & 0xffc0) == 0xfec0; // deprecated fec0::/10
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_discard
                || is_benchmark_v6
                || is_ula
                || is_link_local
                || is_site_local
        }
    }
}

/// True only for HTTP redirect codes that carry a `Location` header (excludes `300`/`304`).
pub fn is_redirect_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

/// True for loopback, cloud metadata, or local/internal-only hostnames that must
/// be rejected before any DNS lookup occurs.
pub fn is_blocked_hostname(host_clean: &str) -> bool {
    let host_lc = host_clean.trim_end_matches('.').to_ascii_lowercase();
    host_lc == "localhost"
        || host_lc.ends_with(".localhost")
        || host_lc == "metadata.google.internal"
        || host_lc == "metadata.goog"
        || host_lc.ends_with(".internal")
        || host_lc.ends_with(".local")
        || host_lc.ends_with(".localdomain")
}

/// Validate an untrusted URL for scheme, userinfo, port, blocked hostnames, direct IPs, and DNS resolution.
pub async fn validate_public_url(url_str: &str) -> Result<Url> {
    let parsed = Url::parse(url_str).map_err(|e| anyhow!("invalid URL '{url_str}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(anyhow!(
            "unsupported URL scheme '{}' (only http and https allowed)",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(anyhow!(
            "SSRF protection blocked URL with embedded credentials"
        ));
    }
    if parsed.port() == Some(0) {
        return Err(anyhow!("SSRF protection blocked port 0 in URL '{url_str}'"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("URL '{url_str}' is missing a host"))?;
    let host_clean = host.trim_start_matches('[').trim_end_matches(']');
    if is_blocked_hostname(host_clean) {
        return Err(anyhow!(
            "SSRF protection blocked restricted host '{host_clean}' for URL '{url_str}'"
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

/// Custom `reqwest::dns::Resolve` that validates every resolved IP inside reqwest's connector
/// at dial time, eliminating DNS-rebinding TOCTOU while preserving TLS SNI and pooling.
pub struct SsrfSafeResolver;

impl Resolve for SsrfSafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let host_clean = host.trim_start_matches('[').trim_end_matches(']');
            if is_blocked_hostname(host_clean) {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("SSRF protection blocked restricted host '{host_clean}'"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host_clean, 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if resolved.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution returned no addresses for '{host_clean}'"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &resolved {
                if is_blocked_ip(addr.ip()) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "SSRF protection blocked host '{host_clean}' resolving to restricted IP {}",
                            addr.ip()
                        ),
                    )) as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

/// Build an SSRF-hardened `reqwest::Client` that disables environment proxies,
/// disables automatic redirects (so callers validate every hop), and enforces
/// `SsrfSafeResolver` on every TCP dial.
pub fn build_ssrf_safe_client(timeout: Duration) -> Result<Client> {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(SsrfSafeResolver))
        .tcp_nodelay(true)
        .timeout(timeout)
        .build()
        .map_err(|e| anyhow!("failed to build SSRF-safe HTTP client: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ipv6_transition_and_site_local_ranges() {
        for addr in [
            "fec0::1",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::127.0.0.1",
            "2001:0000::1",
            "2002:7f00:0001::1",
            "::ffff:0:127.0.0.1",
            "::127.0.0.1",
            "198.18.0.1",
            "192.0.0.1",
            "240.0.0.1",
            "100.64.0.1",
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(is_blocked_ip(ip), "expected {addr} to be blocked");
        }
        for public in ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"] {
            let ip: IpAddr = public.parse().unwrap();
            assert!(!is_blocked_ip(ip), "expected {public} to be allowed");
        }
    }

    #[test]
    fn redirect_status_excludes_300_and_304() {
        assert!(is_redirect_status(StatusCode::MOVED_PERMANENTLY));
        assert!(is_redirect_status(StatusCode::FOUND));
        assert!(is_redirect_status(StatusCode::SEE_OTHER));
        assert!(is_redirect_status(StatusCode::TEMPORARY_REDIRECT));
        assert!(is_redirect_status(StatusCode::PERMANENT_REDIRECT));
        assert!(!is_redirect_status(StatusCode::MULTIPLE_CHOICES));
        assert!(!is_redirect_status(StatusCode::NOT_MODIFIED));
    }

    #[tokio::test]
    async fn blocks_userinfo_port_zero_internal_hosts_and_reserved_ranges() {
        // Newly blocked IANA non-routable / reserved IPv4 & IPv6 ranges
        for addr in [
            "192.88.99.1", // 6to4 Relay Anycast (RFC 7526)
            "100::1",      // IPv6 Discard-Only (RFC 6666)
            "2001:2::1",   // IPv6 Benchmarking (RFC 5180)
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(is_blocked_ip(ip), "expected {addr} to be blocked");
        }
        // Adjacent public IPs remain allowed
        for allowed in ["192.88.98.1", "192.88.100.1", "2001:3::1"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(!is_blocked_ip(ip), "expected {allowed} to be allowed");
        }

        // Embedded userinfo credentials (user:pass, user@, :pass@) must be rejected
        for cred_url in [
            "https://user:pass@93.184.216.34/",
            "https://user@93.184.216.34/",
            "https://:pass@93.184.216.34/",
        ] {
            let err = validate_public_url(cred_url).await.unwrap_err().to_string();
            assert!(
                err.contains("embedded credentials"),
                "expected credentials rejection for {cred_url}, got: {err}"
            );
        }
        // Port 0 must be rejected
        let port_err = validate_public_url("https://93.184.216.34:0/")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            port_err.contains("port 0"),
            "expected port 0 rejection, got: {port_err}"
        );
        // Cloud metadata & internal/local hostnames (incl. trailing dot & uppercase) rejected pre-DNS
        for host in [
            "metadata.google.internal",
            "METADATA.GOOGLE.INTERNAL.",
            "metadata.goog",
            "printer.local",
            "printer.local.",
            "service.internal",
            "box.localdomain",
        ] {
            assert!(
                is_blocked_hostname(host),
                "expected is_blocked_hostname({host}) == true"
            );
            let url = format!("http://{host}/");
            let err = validate_public_url(&url).await.unwrap_err().to_string();
            assert!(
                err.contains("restricted host"),
                "expected pre-DNS restricted host rejection for {url}, got: {err}"
            );
        }
        assert!(!is_blocked_hostname("example.com"));
        // Valid direct public IP with explicit port still passes
        assert!(validate_public_url("https://93.184.216.34:443/")
            .await
            .is_ok());
    }
}
