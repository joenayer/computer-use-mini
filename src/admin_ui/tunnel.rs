use crate::guard;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

static STOP_GEN: AtomicU64 = AtomicU64::new(0);

struct ManagedTunnel {
    child: Option<Child>,
    url: Option<String>,
    config_path: Option<PathBuf>,
}

fn tunnel_state() -> &'static Mutex<ManagedTunnel> {
    static STATE: OnceLock<Mutex<ManagedTunnel>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(ManagedTunnel {
            child: None,
            url: None,
            config_path: None,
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
        opts.mode(0o600);
    }
    opts.open(&path)
        .map_err(|e| format!("failed to create tunnel config {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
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
        if let Ok(Some(_)) = child.try_wait() {
            guard.child = None;
            guard.url = None;
            let cfg = guard.config_path.take();
            cleanup_tunnel_config(cfg);
            return None;
        }
    }
    guard.url.clone()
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

fn resolve_cloudflared_bin() -> String {
    #[cfg(windows)]
    {
        for p in [
            r"C:\Program Files (x86)\cloudflared\cloudflared.exe",
            r"C:\Program Files\cloudflared\cloudflared.exe",
        ] {
            if Path::new(p).exists() {
                return p.to_string();
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        for p in [
            "/opt/homebrew/bin/cloudflared",
            "/usr/local/bin/cloudflared",
        ] {
            if Path::new(p).exists() {
                return p.to_string();
            }
        }
    }
    "cloudflared".to_string()
}

pub(super) fn start_quick_tunnel(port: u16) -> Result<String, String> {
    let _start_guard = start_lock().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = active_tunnel_url() {
        return Ok(existing);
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
    let mut guard = tunnel_state().lock().unwrap_or_else(|e| e.into_inner());
    STOP_GEN.fetch_add(1, Ordering::SeqCst);
    if let Some(mut child) = guard.child.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    guard.url = None;
    let cfg = guard.config_path.take();
    cleanup_tunnel_config(cfg);
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
