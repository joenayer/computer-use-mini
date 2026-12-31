use crate::guard;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const PROVIDER_CACHE_TTL: Duration = Duration::from_secs(30);

struct ProviderCacheEntry {
    status: TunnelProviderStatus,
    fetched_at: Instant,
}

fn provider_cache() -> &'static Mutex<Option<ProviderCacheEntry>> {
    static CACHE: OnceLock<Mutex<Option<ProviderCacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

pub fn invalidate_tunnel_provider_cache() {
    *provider_cache().lock().unwrap_or_else(|e| e.into_inner()) = None;
}

static STOP_GEN: AtomicU64 = AtomicU64::new(0);

struct ManagedTunnel {
    child: Option<Child>,
    url: Option<String>,
    config_path: Option<PathBuf>,
    last_error: Option<String>,
}

fn tunnel_state() -> &'static Mutex<ManagedTunnel> {
    static STATE: OnceLock<Mutex<ManagedTunnel>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(ManagedTunnel {
            child: None,
            url: None,
            config_path: None,
            last_error: None,
        })
    })
}

fn start_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn quick_tunnel_config_dir() -> PathBuf {
    guard::user_home_dir()
        .join(".config")
        .join("computer-use-mini")
}

fn create_private_tunnel_config(dir: &Path, pid: u32) -> Result<PathBuf, String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create tunnel config dir {}: {e}", dir.display()))?;
    let path = dir.join(format!("quick-tunnel-{pid}.yml"));
    // Remove any stale file or symlink at this path before creating atomically with O_EXCL.
    let _ = fs::remove_file(&path);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(crate::fs_ops::UNIX_NOFOLLOW_FLAGS);
    }
    let file = opts
        .open(&path)
        .map_err(|e| format!("failed to create tunnel config {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = file;
    Ok(path)
}

fn cleanup_tunnel_config(path: Option<PathBuf>) {
    if let Some(p) = path {
        let _ = fs::remove_file(p);
    }
}

pub fn active_tunnel_url() -> Option<String> {
    let mut guard = tunnel_state().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref mut child) = guard.child {
        if let Ok(Some(status)) = child.try_wait() {
            let msg = format!("Quick tunnel exited unexpectedly ({status})");
            tracing::warn!(%status, "Quick tunnel process exited unexpectedly");
            guard.child = None;
            guard.url = None;
            guard.last_error = Some(msg);
            let cfg = guard.config_path.take();
            cleanup_tunnel_config(cfg);
            return None;
        }
    }
    guard.url.clone()
}

pub(super) fn last_tunnel_error() -> Option<String> {
    tunnel_state()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .last_error
        .clone()
}

fn extract_trycloudflare_url(line: &str) -> Option<String> {
    let idx = line.find("https://")?;
    let rest = &line[idx..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c == '|' || c == '"' || c == '\'')
        .unwrap_or(rest.len());
    let cand = &rest[..end];
    if cand.contains(".trycloudflare.com") {
        Some(cand.trim_end_matches('/').to_string())
    } else {
        None
    }
}

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct TunnelProviderStatus {
    pub cloudflared: bool,
    pub tailscale: bool,
    pub ngrok: bool,
    pub cloudflared_install_cmd: &'static str,
}

fn find_on_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if cand.is_file() {
            return Some(cand);
        }
        #[cfg(windows)]
        {
            if !bin.to_ascii_lowercase().ends_with(".exe") {
                let exe = dir.join(format!("{bin}.exe"));
                if exe.is_file() {
                    return Some(exe);
                }
            }
        }
    }
    None
}

#[cfg(any(windows, test))]
pub(super) fn managed_cloudflared_install_dir_with_override(
    install_dir_override: Option<&Path>,
    local_app_data: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(dir) = install_dir_override.filter(|p| p.is_absolute()) {
        return Some(dir.join("cloudflared"));
    }
    local_app_data
        .filter(|p| p.is_absolute())
        .map(|p| p.join("computer-use-mini").join("cloudflared"))
}

#[cfg(windows)]
pub(super) fn managed_cloudflared_install_dir() -> Option<PathBuf> {
    let install_dir = std::env::var_os("MINI_MCP_INSTALL_DIR").map(PathBuf::from);
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    managed_cloudflared_install_dir_with_override(install_dir.as_deref(), local_app_data.as_deref())
}

#[cfg(windows)]
fn find_managed_cloudflared_in(managed_dir: &Path) -> Option<PathBuf> {
    // Portable WinGet installs can omit the Links alias on some Windows setups.
    [
        "cloudflared.exe",
        "cloudflared-windows-amd64.exe",
        "cloudflared-windows-386.exe",
        "cloudflared-windows-arm64.exe",
    ]
    .into_iter()
    .map(|name| managed_dir.join(name))
    .find(|path| path.is_file())
}

pub(super) fn find_cloudflared_path() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let name = if cfg!(windows) {
                "cloudflared.exe"
            } else {
                "cloudflared"
            };
            let sibling = dir.join(name);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    let home = guard::user_home_dir();
    #[cfg(windows)]
    {
        if let Some(managed_dir) = managed_cloudflared_install_dir() {
            if let Some(path) = find_managed_cloudflared_in(&managed_dir) {
                return Some(path);
            }
        }
        if let Some(local_app) = std::env::var_os("LOCALAPPDATA") {
            let local_app = Path::new(&local_app);
            let winget = local_app
                .join("Microsoft")
                .join("WinGet")
                .join("Links")
                .join("cloudflared.exe");
            if winget.is_file() {
                return Some(winget);
            }
            if let Some(fallback_dir) =
                managed_cloudflared_install_dir_with_override(None, Some(local_app))
            {
                if let Some(path) = find_managed_cloudflared_in(&fallback_dir) {
                    return Some(path);
                }
            }
        }
        for p in [
            home.join(".local").join("bin").join("cloudflared.exe"),
            PathBuf::from(r"C:\Program Files (x86)\cloudflared\cloudflared.exe"),
            PathBuf::from(r"C:\Program Files\cloudflared\cloudflared.exe"),
        ] {
            if p.is_file() {
                return Some(p);
            }
        }
    }
    #[cfg(not(windows))]
    {
        for p in [
            home.join(".local").join("bin").join("cloudflared"),
            home.join("bin").join("cloudflared"),
            PathBuf::from("/opt/homebrew/bin/cloudflared"),
            PathBuf::from("/usr/local/bin/cloudflared"),
            PathBuf::from("/usr/bin/cloudflared"),
            #[cfg(target_os = "linux")]
            super::install::linuxbrew_bin().join("cloudflared"),
        ] {
            if p.is_file() {
                return Some(p);
            }
        }
    }
    find_on_path("cloudflared")
}

fn resolve_cloudflared_bin() -> String {
    find_cloudflared_path()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "cloudflared".to_string())
}

fn cloudflared_install_command() -> &'static str {
    if cfg!(windows) {
        "winget install --id Cloudflare.cloudflared -e"
    } else if cfg!(target_os = "macos") {
        "brew install cloudflared"
    } else {
        "curl -fsSL https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64 -o ~/.local/bin/cloudflared && chmod +x ~/.local/bin/cloudflared"
    }
}

pub fn detect_tunnel_providers() -> TunnelProviderStatus {
    {
        let cache = provider_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref entry) = *cache {
            if entry.fetched_at.elapsed() < PROVIDER_CACHE_TTL {
                return entry.status.clone();
            }
        }
    }
    let tailscale_extra = {
        #[cfg(windows)]
        {
            Path::new(r"C:\Program Files\Tailscale\tailscale.exe").is_file()
        }
        #[cfg(target_os = "macos")]
        {
            Path::new("/Applications/Tailscale.app/Contents/MacOS/Tailscale").is_file()
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        {
            false
        }
    };
    let status = TunnelProviderStatus {
        cloudflared: find_cloudflared_path().is_some(),
        tailscale: tailscale_extra || find_on_path("tailscale").is_some(),
        ngrok: find_on_path("ngrok").is_some(),
        cloudflared_install_cmd: cloudflared_install_command(),
    };
    *provider_cache().lock().unwrap_or_else(|e| e.into_inner()) = Some(ProviderCacheEntry {
        status: status.clone(),
        fetched_at: Instant::now(),
    });
    status
}

pub fn normalize_public_base_url(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Public URL must not contain spaces or control characters".to_string());
    }
    let with_scheme = if let Some((scheme, rest)) = trimmed.split_once("://") {
        let scheme_lc = scheme.to_ascii_lowercase();
        if scheme_lc != "https" && scheme_lc != "http" {
            return Err("Public URL must start with https:// or http://".to_string());
        }
        format!("{scheme_lc}://{rest}")
    } else {
        format!("https://{trimmed}")
    };
    let normalized = with_scheme.trim_end_matches('/').to_string();
    if normalized.contains('?') || normalized.contains('#') || normalized.contains('\\') {
        return Err(
            "Public URL must not contain query strings, fragments, or backslashes".to_string(),
        );
    }
    let after_scheme = normalized
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or("");
    if after_scheme.split('/').skip(1).any(|seg| {
        let seg_lc = seg.to_ascii_lowercase();
        matches!(
            seg_lc.as_str(),
            "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e."
        )
    }) {
        return Err("Public URL must not contain dot path segments".to_string());
    }
    let host_part = after_scheme.split('/').next().unwrap_or("");
    let (host_only, port_opt) = match host_part.rsplit_once(':') {
        Some((h, p)) if !host_part.ends_with(']') => (h, Some(p)),
        _ => (host_part, None),
    };
    let port_ok = port_opt
        .map(|p| p.chars().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0))
        .unwrap_or(true);
    let host_ok = !host_only.is_empty()
        && !host_only.starts_with('.')
        && !host_only.ends_with('.')
        && host_only
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']' | ':'));
    if !host_ok || !port_ok {
        return Err(
            "Public URL must include a valid host name (e.g. https://mcp.example.com)".to_string(),
        );
    }
    Ok(Some(normalized))
}

pub(super) fn start_quick_tunnel(port: u16) -> Result<String, String> {
    invalidate_tunnel_provider_cache();
    let _start_guard = start_lock().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = active_tunnel_url() {
        return Ok(existing);
    }
    if super::install::cloudflared_install_status().in_progress {
        return Err("Wait for Cloudflare Tunnel to finish installing.".into());
    }
    let gen = STOP_GEN.load(Ordering::SeqCst);
    // Pass an explicit empty config file inside the user's private config dir so
    // cloudflared does not auto-load ~/.cloudflared/config.yml ingress rules
    // (which cause trycloudflare.com 404s).
    let empty_cfg = create_private_tunnel_config(&quick_tunnel_config_dir(), std::process::id())?;
    let mut cmd = Command::new(resolve_cloudflared_bin());
    cmd.args([
        "tunnel",
        "--config",
        &empty_cfg.to_string_lossy(),
        "--url",
        &format!("http://127.0.0.1:{port}"),
        "--no-autoupdate",
    ])
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            cleanup_tunnel_config(Some(empty_cfg));
            return Err(format!(
                "cloudflared not available ({e}). Install cloudflared or set a Custom Public Base URL in Settings."
            ));
        }
    };
    let Some(stderr) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        cleanup_tunnel_config(Some(empty_cfg));
        return Err("failed to capture cloudflared stderr".to_string());
    };
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines().map_while(Result::ok) {
            if let Some(u) = extract_trycloudflare_url(&line) {
                let _ = tx.send(u);
            }
        }
    });
    match rx.recv_timeout(Duration::from_secs(12)) {
        Ok(url) => {
            let mut guard = tunnel_state().lock().unwrap_or_else(|e| e.into_inner());
            if STOP_GEN.load(Ordering::SeqCst) != gen {
                let _ = child.kill();
                let _ = child.wait();
                cleanup_tunnel_config(Some(empty_cfg));
                return Err("Quick tunnel startup cancelled".to_string());
            }
            if let Some(mut old) = guard.child.take() {
                let _ = old.kill();
                let _ = old.wait();
            }
            if let Some(old_cfg) = guard.config_path.take() {
                if old_cfg != empty_cfg {
                    cleanup_tunnel_config(Some(old_cfg));
                }
            }
            guard.child = Some(child);
            guard.url = Some(url.clone());
            guard.config_path = Some(empty_cfg);
            guard.last_error = None;
            Ok(url)
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            cleanup_tunnel_config(Some(empty_cfg));
            Err("Timed out waiting for cloudflared public HTTPS URL".to_string())
        }
    }
}

pub fn stop_quick_tunnel() {
    invalidate_tunnel_provider_cache();
    let mut guard = tunnel_state().lock().unwrap_or_else(|e| e.into_inner());
    STOP_GEN.fetch_add(1, Ordering::SeqCst);
    if let Some(mut child) = guard.child.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    guard.url = None;
    guard.last_error = None;
    let cfg = guard.config_path.take();
    cleanup_tunnel_config(cfg);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_cloudflared_install_dir_respects_install_dir_override() {
        let base = std::env::temp_dir();
        let override_dir = base.join("mini-mcp-custom-install");
        let local_app = base.join("local-app-data");

        // Absolute MINI_MCP_INSTALL_DIR takes precedence over LOCALAPPDATA.
        assert_eq!(
            managed_cloudflared_install_dir_with_override(Some(&override_dir), Some(&local_app)),
            Some(override_dir.join("cloudflared"))
        );

        // Relative override is ignored and falls back to LOCALAPPDATA.
        assert_eq!(
            managed_cloudflared_install_dir_with_override(
                Some(Path::new("relative/install")),
                Some(&local_app)
            ),
            Some(local_app.join("computer-use-mini").join("cloudflared"))
        );

        // Unset override defaults to LOCALAPPDATA\computer-use-mini\cloudflared.
        assert_eq!(
            managed_cloudflared_install_dir_with_override(None, Some(&local_app)),
            Some(local_app.join("computer-use-mini").join("cloudflared"))
        );

        // Unset override and unset/relative LOCALAPPDATA returns None.
        assert_eq!(
            managed_cloudflared_install_dir_with_override(None, None),
            None
        );
        assert_eq!(
            managed_cloudflared_install_dir_with_override(
                None,
                Some(Path::new("relative/appdata"))
            ),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn detects_portable_winget_install_without_an_alias() {
        let app_data = std::env::temp_dir().join(format!(
            "mini-mcpd-cloudflared-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let install_dir =
            managed_cloudflared_install_dir_with_override(None, Some(&app_data)).unwrap();
        fs::create_dir_all(&install_dir).unwrap();
        assert_eq!(find_managed_cloudflared_in(&install_dir), None);

        let binary = install_dir.join("cloudflared-windows-amd64.exe");
        fs::write(&binary, b"test placeholder").unwrap();
        assert_eq!(
            find_managed_cloudflared_in(&install_dir),
            Some(binary.clone())
        );

        fs::remove_file(binary).unwrap();
        fs::remove_dir(install_dir).unwrap();
        fs::remove_dir(app_data.join("computer-use-mini")).unwrap();
        fs::remove_dir(app_data).unwrap();
    }

    #[test]
    fn quick_tunnel_config_path_permissions_and_cleanup() {
        let dir = std::env::temp_dir().join(format!(
            "mini-mcpd-tunnel-cfg-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let pid = 42424u32;

        let path = create_private_tunnel_config(&dir, pid).expect("config created");
        assert_eq!(path, dir.join("quick-tunnel-42424.yml"));
        assert!(path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "tunnel config must be 0600 on Unix");
        }

        // Re-creating removes any stale file cleanly
        let path2 = create_private_tunnel_config(&dir, pid).expect("recreate succeeds");
        assert_eq!(path2, path);
        assert!(path2.is_file());

        // Cleanup removes the config file
        cleanup_tunnel_config(Some(path2.clone()));
        assert!(!path2.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_trycloudflare_url_parses_banner_lines() {
        assert_eq!(
            extract_trycloudflare_url(
                "2026-01-01 INF |  https://alpha-beta-gamma.trycloudflare.com/  |"
            ),
            Some("https://alpha-beta-gamma.trycloudflare.com".to_string())
        );
        assert_eq!(
            extract_trycloudflare_url("2026-01-01 INF https://example.com/not-cf"),
            None
        );
    }

    #[test]
    fn normalize_public_base_url_handles_schemes_slashes_and_errors() {
        assert_eq!(normalize_public_base_url("   ").unwrap(), None);
        assert_eq!(
            normalize_public_base_url("https://mcp.example.com///").unwrap(),
            Some("https://mcp.example.com".to_string())
        );
        assert_eq!(
            normalize_public_base_url("mcp.example.com/").unwrap(),
            Some("https://mcp.example.com".to_string())
        );
        assert_eq!(
            normalize_public_base_url("http://127.0.0.1:8790/").unwrap(),
            Some("http://127.0.0.1:8790".to_string())
        );
        assert!(normalize_public_base_url("ftp://mcp.example.com").is_err());
        assert!(normalize_public_base_url("javascript:alert(1)").is_err());
        assert!(normalize_public_base_url("https://bad host.com").is_err());
        assert!(normalize_public_base_url("https://user@evil.com").is_err());
    }

    #[test]
    fn normalize_public_base_url_lowercases_scheme_and_rejects_bad_ports_query_fragment() {
        // Uppercase scheme must normalize to lowercase so PolicyConfig::normalize keeps it
        assert_eq!(
            normalize_public_base_url("HTTPS://mcp.example.com/").unwrap(),
            Some("https://mcp.example.com".to_string())
        );
        assert_eq!(
            normalize_public_base_url("HTTP://127.0.0.1:8790/").unwrap(),
            Some("http://127.0.0.1:8790".to_string())
        );
        // Port 0, out-of-range ports (>65535), signed, and non-numeric ports must be rejected
        assert!(normalize_public_base_url("https://mcp.example.com:0").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com:65536").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com:999999").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com:+443").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com:abc").is_err());
        // Valid boundary port 65535 accepted
        assert_eq!(
            normalize_public_base_url("https://mcp.example.com:65535/").unwrap(),
            Some("https://mcp.example.com:65535".to_string())
        );
        // Query strings, fragments, backslashes, and dot segments (literal & %2e) must be rejected
        assert!(normalize_public_base_url("https://mcp.example.com/?foo=bar").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com?a=1").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com/#frag").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com#x").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com/prefix?x=1").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com/a\\b").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com/./x").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com/../x").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com/.").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com/..").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com/%2e%2e/x").is_err());
        assert!(normalize_public_base_url("https://mcp.example.com/%2E/x").is_err());
    }

    #[test]
    fn detect_tunnel_providers_returns_non_empty_install_cmd() {
        let status = detect_tunnel_providers();
        assert!(!status.cloudflared_install_cmd.is_empty());
    }
}
