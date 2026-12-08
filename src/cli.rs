use crate::{guard, policy};
use serde_json::{json, Value};
use std::fs;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum McpClient {
    Claude,
    Cursor,
    Vscode,
    Gemini,
}

impl McpClient {
    pub(crate) fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" => Ok(Self::Claude),
            "cursor" => Ok(Self::Cursor),
            "vscode" | "vs-code" => Ok(Self::Vscode),
            "gemini" => Ok(Self::Gemini),
            other => anyhow::bail!(
                "unknown --client '{other}'. Supported clients: claude, cursor, vscode, gemini"
            ),
        }
    }
}

pub(crate) fn parse_mcp_config_client(args: &[String]) -> anyhow::Result<Option<McpClient>> {
    match args {
        [] => Ok(None),
        [flag, val] if flag == "--client" => Ok(Some(McpClient::parse(val)?)),
        [single] if single.starts_with("--client=") => {
            let val = single.trim_start_matches("--client=");
            if val.trim().is_empty() {
                anyhow::bail!("--client requires a value: claude, cursor, vscode, or gemini");
            }
            Ok(Some(McpClient::parse(val)?))
        }
        [flag] if flag == "--client" => {
            anyhow::bail!("--client requires a value: claude, cursor, vscode, or gemini");
        }
        other => anyhow::bail!(
            "unexpected arguments for --mcp-config: {}. Expected optional --client <claude|cursor|vscode|gemini>",
            other.join(" ")
        ),
    }
}

pub(crate) fn build_mcp_config_json(url: &str, client: Option<McpClient>) -> Value {
    match client {
        Some(McpClient::Vscode) => json!({
            "servers": {
                "computer-use-mini": {
                    "type": "http",
                    "url": url
                }
            }
        }),
        Some(McpClient::Cursor) => json!({
            "mcpServers": {
                "computer-use-mini": {
                    "url": url
                }
            }
        }),
        Some(McpClient::Claude) | Some(McpClient::Gemini) | None => json!({
            "mcpServers": {
                "computer-use-mini": {
                    "type": "http",
                    "url": url
                }
            }
        }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DoctorStatus {
    Pass,
    Warn,
    Fail,
}

impl DoctorStatus {
    fn badge(self) -> &'static str {
        match self {
            Self::Pass => "[PASS]",
            Self::Warn => "[WARN]",
            Self::Fail => "[FAIL]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DoctorCheck {
    name: String,
    status: DoctorStatus,
    detail: String,
}

impl DoctorCheck {
    fn new(name: impl Into<String>, status: DoctorStatus, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status,
            detail: detail.into(),
        }
    }
}

fn format_doctor_line(check: &DoctorCheck) -> String {
    format!(
        "{} {:<16} {}",
        check.status.badge(),
        check.name,
        check.detail
    )
}

fn format_doctor_report(checks: &[DoctorCheck]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "mini-mcpd v{} doctor\n",
        env!("CARGO_PKG_VERSION")
    ));
    let mut pass = 0usize;
    let mut warn = 0usize;
    let mut fail = 0usize;
    for check in checks {
        match check.status {
            DoctorStatus::Pass => pass += 1,
            DoctorStatus::Warn => warn += 1,
            DoctorStatus::Fail => fail += 1,
        }
        out.push_str(&format_doctor_line(check));
        out.push('\n');
    }
    out.push_str(&format!(
        "Summary: {pass} passed, {warn} warnings, {fail} failed"
    ));
    out
}

fn doctor_exit_code(checks: &[DoctorCheck]) -> i32 {
    if checks.iter().any(|c| c.status == DoctorStatus::Fail) {
        1
    } else {
        0
    }
}

pub(crate) fn parse_doctor_strict(args: &[String]) -> anyhow::Result<bool> {
    match args {
        [] => Ok(false),
        [flag] if flag == "--strict" => Ok(true),
        other => anyhow::bail!(
            "unexpected arguments for --doctor: {}. Expected optional --strict",
            other.join(" ")
        ),
    }
}

fn format_health_summary(body: &Value) -> String {
    let version = body
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let tools = body.get("tools").and_then(|v| v.as_u64()).unwrap_or(0);
    let ext = body.get("extension");
    let ext_connected = ext
        .and_then(|e| e.get("connected"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let agent_windows = ext
        .and_then(|e| e.get("agent_windows"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let ext_state = if ext_connected {
        format!("connected, {agent_windows} agent windows")
    } else {
        format!("disconnected, {agent_windows} agent windows")
    };
    format!("v{version}, {tools} tools, MV3 extension: {ext_state}")
}

fn check_policy_file(path: &std::path::Path) -> DoctorCheck {
    match fs::metadata(path) {
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode == 0o600 {
                    DoctorCheck::new(
                        "policy",
                        DoctorStatus::Pass,
                        format!("{} (mode 0600)", path.display()),
                    )
                } else {
                    DoctorCheck::new(
                        "policy",
                        DoctorStatus::Warn,
                        format!(
                            "{} (mode {:04o}, expected 0600; fix: chmod 600 '{}')",
                            path.display(),
                            mode,
                            path.display()
                        ),
                    )
                }
            }
            #[cfg(not(unix))]
            {
                let _ = meta;
                DoctorCheck::new(
                    "policy",
                    DoctorStatus::Pass,
                    format!("{} (exists)", path.display()),
                )
            }
        }
        Err(_) => DoctorCheck::new(
            "policy",
            DoctorStatus::Warn,
            format!("{} not found (using built-in defaults)", path.display()),
        ),
    }
}

fn find_in_path(candidates: &[&str]) -> Option<std::path::PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for cand in candidates {
            let full = dir.join(cand);
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

fn find_playwright_chromium(cache_root: &std::path::Path) -> Option<std::path::PathBuf> {
    let entries = fs::read_dir(cache_root).ok()?;
    let mut dirs: Vec<std::path::PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("chromium-"))
                .unwrap_or(false)
        })
        .collect();
    dirs.sort();
    for dir in dirs.into_iter().rev() {
        #[cfg(unix)]
        let rels = ["chrome-linux/chrome", "chrome-linux64/chrome"];
        #[cfg(windows)]
        let rels = [r"chrome-win\chrome.exe", r"chrome-win64\chrome.exe"];
        for rel in rels {
            let bin = dir.join(rel);
            if bin.is_file() {
                return Some(bin);
            }
        }
    }
    None
}

pub(crate) fn detect_browser_binary() -> Option<String> {
    if let Ok(bin) = std::env::var("MINI_MCP_BROWSER_BIN") {
        let trimmed = bin.trim();
        if !trimmed.is_empty() {
            let p = std::path::Path::new(trimmed);
            if p.is_file() {
                return Some(trimmed.to_string());
            }
            if let Some(found) = find_in_path(&[trimmed]) {
                return Some(found.to_string_lossy().to_string());
            }
        }
    }
    #[cfg(unix)]
    {
        if let Some(found) = find_in_path(&[
            "google-chrome",
            "chromium",
            "chromium-browser",
            "brave-browser",
            "msedge",
            "microsoft-edge",
        ]) {
            return Some(found.to_string_lossy().to_string());
        }
        let pw_cache = guard::user_home_dir().join(".cache").join("ms-playwright");
        if let Some(found) = find_playwright_chromium(&pw_cache) {
            return Some(found.to_string_lossy().to_string());
        }
        None
    }
    #[cfg(windows)]
    {
        let roots = [
            std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()),
            std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into()),
            std::env::var("LOCALAPPDATA").unwrap_or_else(|_| {
                guard::user_home_dir()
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
                let p = std::path::PathBuf::from(root).join(rel);
                if p.is_file() {
                    return Some(p.to_string_lossy().to_string());
                }
            }
        }
        let pw_cache = std::path::PathBuf::from(&roots[2]).join("ms-playwright");
        find_playwright_chromium(&pw_cache).map(|p| p.to_string_lossy().to_string())
    }
}

fn resolve_cua_probe_urls() -> Vec<String> {
    if let Ok(u) = std::env::var("CUA_MCP_URL") {
        let trimmed = u.trim();
        if !trimmed.is_empty() {
            return vec![trimmed.to_string()];
        }
    }
    if let Ok(u) = std::env::var("CUA_URL") {
        let trimmed = u.trim();
        if !trimmed.is_empty() {
            return vec![trimmed.to_string()];
        }
    }
    vec![
        "http://127.0.0.1:8791/mcp".to_string(),
        "http://127.0.0.1:8788".to_string(),
    ]
}

#[cfg(target_os = "linux")]
fn parse_linger_output(raw: &str) -> Option<bool> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Linger=") {
            return Some(val.trim().eq_ignore_ascii_case("yes"));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn check_systemd_service() -> DoctorCheck {
    let run_cmd = |bin: &str, args: &[&str]| -> Option<String> {
        std::process::Command::new(bin)
            .args(args)
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let enabled = run_cmd("systemctl", &["--user", "is-enabled", "mini-mcpd.service"])
        .unwrap_or_else(|| "unknown".to_string());
    let active = run_cmd("systemctl", &["--user", "is-active", "mini-mcpd.service"])
        .unwrap_or_else(|| "unknown".to_string());
    let user = std::env::var("USER").unwrap_or_default();
    let linger = if !user.is_empty() {
        run_cmd("loginctl", &["show-user", &user, "-p", "Linger"])
            .and_then(|s| parse_linger_output(&s))
            .unwrap_or_else(|| {
                std::path::Path::new("/var/lib/systemd/linger")
                    .join(&user)
                    .exists()
            })
    } else {
        false
    };
    let linger_str = if linger { "yes" } else { "no" };
    let status = if enabled == "enabled" && active == "active" && linger {
        DoctorStatus::Pass
    } else {
        DoctorStatus::Warn
    };
    DoctorCheck::new(
        "systemd",
        status,
        format!("mini-mcpd.service {enabled}/{active}, Linger={linger_str}"),
    )
}

pub(crate) async fn run_doctor(strict: bool) -> i32 {
    let (bind_url, _port) = crate::resolve_local_bind_url();
    let health_url = format!("{bind_url}/health");
    let cua_urls = resolve_cua_probe_urls();

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(600))
        .build();

    let (health_check, cua_check) = match client {
        Ok(http) => {
            let health_fut = async {
                match http.get(&health_url).send().await {
                    Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                        Ok(body) => DoctorCheck::new(
                            "daemon /health",
                            DoctorStatus::Pass,
                            format!("reachable ({})", format_health_summary(&body)),
                        ),
                        Err(e) => DoctorCheck::new(
                            "daemon /health",
                            if strict {
                                DoctorStatus::Fail
                            } else {
                                DoctorStatus::Warn
                            },
                            format!("invalid JSON from {health_url}: {e}"),
                        ),
                    },
                    Ok(resp) => DoctorCheck::new(
                        "daemon /health",
                        if strict {
                            DoctorStatus::Fail
                        } else {
                            DoctorStatus::Warn
                        },
                        format!(
                            "unexpected HTTP {} from {health_url}",
                            resp.status().as_u16()
                        ),
                    ),
                    Err(_) => DoctorCheck::new(
                        "daemon /health",
                        if strict {
                            DoctorStatus::Fail
                        } else {
                            DoctorStatus::Warn
                        },
                        format!("unreachable at {health_url}"),
                    ),
                }
            };
            let cua_fut = async {
                for url in &cua_urls {
                    if let Ok(resp) = http.get(url).send().await {
                        return DoctorCheck::new(
                            "desktop CUA",
                            DoctorStatus::Pass,
                            format!("reachable at {url} (HTTP {})", resp.status().as_u16()),
                        );
                    }
                }
                DoctorCheck::new(
                    "desktop CUA",
                    DoctorStatus::Warn,
                    format!("unreachable at {}", cua_urls.join(" or ")),
                )
            };
            tokio::join!(health_fut, cua_fut)
        }
        Err(e) => (
            DoctorCheck::new(
                "daemon /health",
                if strict {
                    DoctorStatus::Fail
                } else {
                    DoctorStatus::Warn
                },
                format!("HTTP client init failed: {e}"),
            ),
            DoctorCheck::new(
                "desktop CUA",
                DoctorStatus::Warn,
                format!("HTTP client init failed: {e}"),
            ),
        ),
    };

    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut checks = vec![
        DoctorCheck::new(
            "binary",
            DoctorStatus::Pass,
            format!("v{} (bind {bind_url})", env!("CARGO_PKG_VERSION")),
        ),
        health_check,
        check_policy_file(&policy::policy_file_path()),
        match detect_browser_binary() {
            Some(bin) => DoctorCheck::new("browser", DoctorStatus::Pass, bin),
            None => DoctorCheck::new(
                "browser",
                DoctorStatus::Warn,
                "no Chromium-based browser found in PATH or Playwright cache",
            ),
        },
        cua_check,
    ];

    #[cfg(target_os = "linux")]
    checks.push(check_systemd_service());

    println!("{}", format_doctor_report(&checks));
    doctor_exit_code(&checks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_config_client_parsing_and_formatting() {
        let url = "https://mini.example.com/mcp-secret";

        // Default (omitted) preserves backward-compatible generic mcpServers JSON
        assert_eq!(parse_mcp_config_client(&[]).unwrap(), None);
        let default_cfg = build_mcp_config_json(url, None);
        assert_eq!(
            default_cfg,
            json!({
                "mcpServers": {
                    "computer-use-mini": {
                        "type": "http",
                        "url": url
                    }
                }
            })
        );

        // VS Code uses top-level `servers` + `type: "http"`
        let vscode = parse_mcp_config_client(&["--client".into(), "vscode".into()]).unwrap();
        assert_eq!(vscode, Some(McpClient::Vscode));
        assert_eq!(
            build_mcp_config_json(url, vscode),
            json!({
                "servers": {
                    "computer-use-mini": {
                        "type": "http",
                        "url": url
                    }
                }
            })
        );

        // Cursor uses `mcpServers` + `url`
        let cursor = parse_mcp_config_client(&["--client=Cursor".into()]).unwrap();
        assert_eq!(cursor, Some(McpClient::Cursor));
        assert_eq!(
            build_mcp_config_json(url, cursor),
            json!({
                "mcpServers": {
                    "computer-use-mini": {
                        "url": url
                    }
                }
            })
        );

        // Claude and Gemini use `mcpServers` + `url` (+ `type: "http"`)
        let claude = parse_mcp_config_client(&["--client".into(), "claude".into()]).unwrap();
        let gemini = parse_mcp_config_client(&["--client=gemini".into()]).unwrap();
        assert_eq!(claude, Some(McpClient::Claude));
        assert_eq!(gemini, Some(McpClient::Gemini));
        assert_eq!(
            build_mcp_config_json(url, claude)["mcpServers"]["computer-use-mini"]["url"],
            url
        );
        assert_eq!(
            build_mcp_config_json(url, gemini)["mcpServers"]["computer-use-mini"]["url"],
            url
        );

        // Invalid client or missing value returns error
        assert!(parse_mcp_config_client(&["--client".into()]).is_err());
        assert!(parse_mcp_config_client(&["--client=".into()]).is_err());
        assert!(parse_mcp_config_client(&["--client".into(), "unknown".into()]).is_err());
        assert!(parse_mcp_config_client(&["--bogus".into()]).is_err());
    }

    #[test]
    fn doctor_formatting_strict_parsing_and_exit_codes() {
        assert!(!parse_doctor_strict(&[]).unwrap());
        assert!(parse_doctor_strict(&["--strict".into()]).unwrap());
        assert!(parse_doctor_strict(&["--unknown".into()]).is_err());

        let checks = vec![
            DoctorCheck::new(
                "binary",
                DoctorStatus::Pass,
                "v0.6.0 (bind http://127.0.0.1:8790)",
            ),
            DoctorCheck::new("daemon /health", DoctorStatus::Warn, "unreachable"),
        ];
        assert_eq!(doctor_exit_code(&checks), 0);
        let report = format_doctor_report(&checks);
        assert!(report.contains("[PASS] binary"));
        assert!(report.contains("[WARN] daemon /health"));
        assert!(report.contains("Summary: 1 passed, 1 warnings, 0 failed"));

        let strict_checks = vec![
            DoctorCheck::new("binary", DoctorStatus::Pass, "v0.6.0"),
            DoctorCheck::new("daemon /health", DoctorStatus::Fail, "unreachable"),
        ];
        assert_eq!(doctor_exit_code(&strict_checks), 1);
        let strict_report = format_doctor_report(&strict_checks);
        assert!(strict_report.contains("[FAIL] daemon /health"));
        assert!(strict_report.contains("Summary: 1 passed, 0 warnings, 1 failed"));

        let health_json = json!({
            "version": "0.6.0",
            "tools": 21,
            "extension": {
                "connected": true,
                "agent_windows": 2
            }
        });
        assert_eq!(
            format_health_summary(&health_json),
            "v0.6.0, 21 tools, MV3 extension: connected, 2 agent windows"
        );
    }

    #[cfg(unix)]
    #[test]
    fn doctor_policy_file_permission_check() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "mini-mcpd-doctor-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("policy.json");

        // Missing file -> Warn
        let missing = check_policy_file(&file);
        assert_eq!(missing.status, DoctorStatus::Warn);

        // Mode 0644 -> Warn
        fs::write(&file, "{}").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let loose = check_policy_file(&file);
        assert_eq!(loose.status, DoctorStatus::Warn);
        assert!(loose.detail.contains("0644"));

        // Mode 0600 -> Pass
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let strict = check_policy_file(&file);
        assert_eq!(strict.status, DoctorStatus::Pass);
        assert!(strict.detail.contains("0600"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn doctor_parses_loginctl_linger_output() {
        assert_eq!(parse_linger_output("Linger=yes\n"), Some(true));
        assert_eq!(parse_linger_output("Linger=no\n"), Some(false));
        assert_eq!(parse_linger_output("Other=yes\n"), None);
    }
}
