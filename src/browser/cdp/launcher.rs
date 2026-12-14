use super::super::BrowserEngine;
use anyhow::{anyhow, Result};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::Command;
use tokio_tungstenite::tungstenite::Message;

const DEFAULT_CDP_PORT: u16 = 9222;
const PROFILE_CACHE_TTL: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
pub(in crate::browser) struct ActiveProfile {
    pub(in crate::browser) kind: &'static str, // "user" | "agent"
    pub(in crate::browser) attach_mode: &'static str, // "devtools_active_port_http" | "devtools_active_port_ws" | "cdp_port"
    pub(in crate::browser) http_base: Option<String>,
    pub(in crate::browser) browser_ws: Option<String>,
    pub(in crate::browser) cdp_port: u16,
}

impl BrowserEngine {
    pub(in crate::browser) async fn invalidate_profile_cache(&self) {
        *self.cached_profile.lock().await = None;
    }

    fn detect_browser_bin() -> String {
        if let Ok(bin) = std::env::var("MINI_MCP_BROWSER_BIN") {
            if !bin.trim().is_empty() {
                return bin;
            }
        }
        #[cfg(target_os = "macos")]
        {
            for path in [
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/Applications/Chromium.app/Contents/MacOS/Chromium",
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            ] {
                if std::path::Path::new(path).exists() {
                    return path.to_string();
                }
            }
        }
        #[cfg(unix)]
        {
            for candidate in [
                "google-chrome",
                "chromium",
                "chromium-browser",
                "brave-browser",
            ] {
                if std::process::Command::new("which")
                    .arg(candidate)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                {
                    return candidate.to_string();
                }
            }
            "google-chrome".to_string()
        }
        #[cfg(windows)]
        {
            let roots = [
                std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()),
                std::env::var("ProgramFiles(x86)")
                    .unwrap_or_else(|_| r"C:\Program Files (x86)".into()),
                std::env::var("LOCALAPPDATA").unwrap_or_else(|_| {
                    crate::guard::user_home_dir()
                        .join("AppData")
                        .join("Local")
                        .to_string_lossy()
                        .to_string()
                }),
            ];
            let rels = [
                r"Google\Chrome\Application\chrome.exe",
                r"Microsoft\Edge\Application\msedge.exe",
                r"BraveSoftware\Brave-Browser\Application\brave.exe",
            ];
            for root in &roots {
                for rel in &rels {
                    let p = PathBuf::from(root).join(rel);
                    if p.exists() {
                        return p.to_string_lossy().to_string();
                    }
                }
            }
            "chrome.exe".to_string()
        }
    }

    async fn probe_http_cdp(&self, base: &str) -> bool {
        match self
            .http
            .get(format!("{base}/json/version"))
            .timeout(Duration::from_secs(2))
            .send()
            .await
        {
            Ok(resp) => resp.status().is_success(),
            Err(_) => false,
        }
    }

    pub(in crate::browser) async fn browser_ws_call(
        &self,
        ws_url: &str,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        let (mut ws, _) = tokio::time::timeout(
            Duration::from_secs(5),
            tokio_tungstenite::connect_async(ws_url),
        )
        .await
        .map_err(|_| anyhow!("browser WS connect timed out"))??;

        let req = json!({"id": 1, "method": method, "params": params});
        ws.send(Message::Text(req.to_string().into())).await?;

        let resp_val = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(msg) = ws.next().await {
                let msg = msg?;
                match msg {
                    Message::Text(txt) => {
                        if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                            if v.get("id").and_then(|i| i.as_u64()) == Some(1) {
                                return Ok::<Value, anyhow::Error>(v);
                            }
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = ws.send(Message::Pong(payload)).await;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            Err(anyhow!("browser WS closed before response to {method}"))
        })
        .await
        .map_err(|_| anyhow!("browser WS {method} timed out after 10s"))??;

        let _ = ws.close(None).await;
        if let Some(err) = resp_val.get("error") {
            return Err(anyhow!("browser WS {method} error: {err}"));
        }
        Ok(resp_val.get("result").cloned().unwrap_or_else(|| json!({})))
    }

    async fn probe_user_chrome(&self) -> Option<ActiveProfile> {
        #[cfg(unix)]
        let active_port_file = crate::guard::user_home_dir()
            .join(".config")
            .join("google-chrome")
            .join("DevToolsActivePort");
        #[cfg(windows)]
        let active_port_file = std::env::var("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| crate::guard::user_home_dir().join("AppData").join("Local"))
            .join("Google")
            .join("Chrome")
            .join("User Data")
            .join("DevToolsActivePort");
        let content = fs::read_to_string(&active_port_file).ok()?;
        let mut lines = content.lines();
        let port: u16 = lines.next()?.trim().parse().ok()?;
        let ws_path = lines
            .next()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        let base = format!("http://127.0.0.1:{port}");
        if self.probe_http_cdp(&base).await {
            let browser_ws = if ws_path.starts_with('/') {
                Some(format!("ws://127.0.0.1:{port}{ws_path}"))
            } else {
                None
            };
            return Some(ActiveProfile {
                kind: "user",
                attach_mode: "devtools_active_port_http",
                http_base: Some(base),
                browser_ws,
                cdp_port: port,
            });
        }

        // Chrome 136+ chrome://inspect/#remote-debugging may expose browser WS without HTTP /json/version
        if ws_path.starts_with('/') {
            let ws_url = format!("ws://127.0.0.1:{port}{ws_path}");
            if self
                .browser_ws_call(&ws_url, "Browser.getVersion", json!({}))
                .await
                .is_ok()
            {
                return Some(ActiveProfile {
                    kind: "user",
                    attach_mode: "devtools_active_port_ws",
                    http_base: None,
                    browser_ws: Some(ws_url),
                    cdp_port: port,
                });
            }
        }
        None
    }

    pub(in crate::browser) async fn ensure_agent_browser(&self) -> Result<ActiveProfile> {
        let port: u16 = std::env::var("MINI_MCP_CDP_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_CDP_PORT);
        let base = format!("http://127.0.0.1:{port}");

        if self.probe_http_cdp(&base).await {
            return Ok(ActiveProfile {
                kind: "agent",
                attach_mode: "cdp_port",
                http_base: Some(base),
                browser_ws: None,
                cdp_port: port,
            });
        }

        // Serialize launch to prevent concurrent races
        let _guard = self.launch_lock.lock().await;
        if self.probe_http_cdp(&base).await {
            return Ok(ActiveProfile {
                kind: "agent",
                attach_mode: "cdp_port",
                http_base: Some(base),
                browser_ws: None,
                cdp_port: port,
            });
        }

        let profile_dir = std::env::var("MINI_MCP_CHROME_PROFILE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                #[cfg(unix)]
                {
                    crate::guard::user_home_dir()
                        .join(".config")
                        .join("google-chrome-mcp")
                }
                #[cfg(windows)]
                {
                    std::env::var("LOCALAPPDATA")
                        .map(PathBuf::from)
                        .unwrap_or_else(|_| {
                            crate::guard::user_home_dir().join("AppData").join("Local")
                        })
                        .join("computer-use-mini")
                        .join("chrome-agent")
                }
            });
        let _ = fs::create_dir_all(&profile_dir);

        // Clear stale SingletonLock only after failed probe
        let lock_file = profile_dir.join("SingletonLock");
        if lock_file.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&lock_file);
        }

        // Clean up any previously tracked exited/stale agent browser child before spawning
        {
            let mut slot = self.agent_child.lock().await;
            if let Some(mut old) = slot.take() {
                let _ = old.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(2), old.wait()).await;
            }
        }

        let bin = Self::detect_browser_bin();
        let mut cmd = Command::new(&bin);
        cmd.args([
            "--headless=new",
            &format!("--remote-debugging-port={port}"),
            "--remote-debugging-address=127.0.0.1",
            &format!("--user-data-dir={}", profile_dir.display()),
            "--no-first-run",
            "--no-default-browser-check",
            "--window-size=1440,900",
            "--disable-background-timer-throttling",
            "--password-store=basic",
            "--use-mock-keychain",
            "about:blank",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);
        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow!("failed to launch agent browser '{bin}': {e}"))?;

        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if let Ok(Some(status)) = child.try_wait() {
                tracing::warn!(
                    bin = %bin,
                    status = %status,
                    cdp_base = %base,
                    "Agent browser exited early before CDP became ready"
                );
                return Err(anyhow!(
                    "Agent browser '{bin}' exited early with status {status} before CDP became ready on {base}"
                ));
            }
            if self.probe_http_cdp(&base).await {
                *self.agent_child.lock().await = Some(child);
                return Ok(ActiveProfile {
                    kind: "agent",
                    attach_mode: "cdp_port",
                    http_base: Some(base),
                    browser_ws: None,
                    cdp_port: port,
                });
            }
        }

        let _ = child.kill().await;
        let _ = child.wait().await;
        Err(anyhow!(
            "Agent browser '{bin}' CDP did not become ready on {base} within 6s"
        ))
    }

    pub(in crate::browser) async fn resolve_profile(&self, args: &Value) -> Result<ActiveProfile> {
        let req = args
            .get("profile")
            .and_then(|v| v.as_str())
            .unwrap_or("auto");
        {
            let cache = self.cached_profile.lock().await;
            if let Some((ref cached_req, ref profile, ts)) = *cache {
                if cached_req == req && ts.elapsed() < PROFILE_CACHE_TTL {
                    return Ok(profile.clone());
                }
            }
        }
        let resolved = match req {
            "user" => self.probe_user_chrome().await.ok_or_else(|| {
                anyhow!(
                    "User Chrome profile is not reachable via ~/.config/google-chrome/DevToolsActivePort. Enable chrome://inspect/#remote-debugging in your Chrome, use desktop_advanced(op='browser_prepare'), or pass profile='agent'."
                )
            })?,
            "agent" => self.ensure_agent_browser().await?,
            "auto" => {
                if let Some(p) = self.probe_user_chrome().await {
                    p
                } else {
                    self.ensure_agent_browser().await?
                }
            }
            other => {
                return Err(anyhow!(
                    "unknown profile '{other}'; use auto, user, or agent"
                ))
            }
        };
        *self.cached_profile.lock().await =
            Some((req.to_string(), resolved.clone(), Instant::now()));
        Ok(resolved)
    }

    pub(in crate::browser) fn profile_meta(profile: &ActiveProfile) -> Value {
        json!({
            "profile": profile.kind,
            "attach_mode": profile.attach_mode,
            "cdp_port": profile.cdp_port
        })
    }
}
