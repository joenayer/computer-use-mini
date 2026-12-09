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

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct McpConfigArgs {
    pub client: Option<McpClient>,
    pub agent: Option<String>,
}

fn validate_agent_id(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        anyhow::bail!("--agent requires a non-empty agent id without whitespace");
    }
    Ok(trimmed.to_string())
}

fn take_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    hint: &str,
) -> anyhow::Result<Option<&'a str>> {
    let arg = args[*idx].as_str();
    if arg == flag {
        let val = args
            .get(*idx + 1)
            .map(String::as_str)
            .ok_or_else(|| anyhow::anyhow!("{flag} requires a value: {hint}"))?;
        *idx += 2;
        return Ok(Some(val));
    }
    if let Some(rest) = arg.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        if rest.trim().is_empty() {
            anyhow::bail!("{flag} requires a value: {hint}");
        }
        *idx += 1;
        return Ok(Some(rest));
    }
    Ok(None)
}

pub(crate) fn parse_mcp_config_args(args: &[String]) -> anyhow::Result<McpConfigArgs> {
    let mut out = McpConfigArgs::default();
    let mut i = 0;
    while i < args.len() {
        if let Some(v) = take_flag_value(
            args,
            &mut i,
            "--client",
            "claude, cursor, vscode, or gemini",
        )? {
            if out.client.is_some() {
                anyhow::bail!("duplicate --client flag");
            }
            out.client = Some(McpClient::parse(v)?);
        } else if let Some(v) = take_flag_value(args, &mut i, "--agent", "<id>")? {
            if out.agent.is_some() {
                anyhow::bail!("duplicate --agent flag");
            }
            out.agent = Some(validate_agent_id(v)?);
        } else {
            anyhow::bail!(
                "unexpected argument '{}' for --mcp-config. Expected optional --client <claude|cursor|vscode|gemini> and/or --agent <id>",
                args[i]
            );
        }
    }
    Ok(out)
}

pub(crate) fn resolve_mcp_config_url(
    base_url: &str,
    primary_secret_path: &str,
    cfg: &policy::PolicyConfig,
    agent: Option<&str>,
) -> anyhow::Result<String> {
    let effective_base = cfg
        .public_base_url
        .as_deref()
        .unwrap_or(base_url)
        .trim_end_matches('/');
    match agent {
        None | Some("primary") | Some("global") => {
            Ok(format!("{effective_base}{primary_secret_path}"))
        }
        Some(target_id) => match cfg.agents.iter().find(|a| a.id == target_id) {
            Some(a) => Ok(format!("{effective_base}{}", a.secret_path)),
            None => anyhow::bail!("unknown target agent '{target_id}'"),
        },
    }
}

fn parse_port_value(raw: &str) -> anyhow::Result<u16> {
    let port: u16 = raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid --port '{raw}': expected 1..=65535"))?;
    if port == 0 {
        anyhow::bail!("invalid --port '0': expected 1..=65535");
    }
    Ok(port)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct StatusArgs {
    pub json: bool,
    pub port: Option<u16>,
}

pub(crate) fn parse_status_args(args: &[String]) -> anyhow::Result<StatusArgs> {
    let mut out = StatusArgs::default();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--json" {
            out.json = true;
            i += 1;
        } else if let Some(v) = take_flag_value(args, &mut i, "--port", "1..=65535")? {
            out.port = Some(parse_port_value(v)?);
        } else {
            anyhow::bail!(
                "unexpected argument '{}' for --status. Expected optional --json and/or --port <port>",
                args[i]
            );
        }
    }
    Ok(out)
}

pub(crate) fn parse_reload_extension_args(args: &[String]) -> anyhow::Result<Option<u16>> {
    let mut port = None;
    let mut i = 0;
    while i < args.len() {
        if let Some(v) = take_flag_value(args, &mut i, "--port", "1..=65535")? {
            port = Some(parse_port_value(v)?);
        } else {
            anyhow::bail!(
                "unexpected argument '{}' for --reload-extension. Expected optional --port <port>",
                args[i]
            );
        }
    }
    Ok(port)
}

fn local_http_client(timeout: Duration) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .build()
}

fn format_status_line(body: &Value) -> String {
    let version = body["version"].as_str().unwrap_or("unknown");
    let tools = body["tools"].as_u64().unwrap_or(0);
    let ext = &body["extension"];
    let ext_connected = ext["connected"].as_bool().unwrap_or(false);
    let ext_ver = ext["version"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let ext_part = match (ext_connected, ext_ver) {
        (true, Some(v)) => format!("extension v{v} (connected)"),
        (true, None) => "extension (connected)".to_string(),
        (false, _) => "extension (disconnected)".to_string(),
    };
    format!("mini-mcpd v{version} · online · {tools} tools · {ext_part}")
}

fn format_status_offline_line(port: u16) -> String {
    format!("mini-mcpd · offline (127.0.0.1:{port})")
}

fn format_status_offline_json(port: u16, error: &str) -> Value {
    json!({"status": "offline", "port": port, "error": error})
}

pub(crate) async fn run_status(args: StatusArgs) -> i32 {
    let port = args
        .port
        .unwrap_or_else(|| crate::resolve_local_bind_url().1);
    let url = format!("http://127.0.0.1:{port}/health");
    let emit_offline = |err: String| -> i32 {
        if args.json {
            println!("{}", format_status_offline_json(port, &err));
        } else {
            println!("{}", format_status_offline_line(port));
        }
        1
    };
    let http = match local_http_client(Duration::from_secs(2)) {
        Ok(c) => c,
        Err(e) => return emit_offline(format!("HTTP client init failed: {e}")),
    };
    match http.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
            Ok(body) => {
                if args.json {
                    println!("{body}");
                } else {
                    println!("{}", format_status_line(&body));
                }
                0
            }
            Err(e) => emit_offline(format!("invalid JSON from {url}: {e}")),
        },
        Ok(resp) => emit_offline(format!("HTTP {}", resp.status().as_u16())),
        Err(e) => emit_offline(e.to_string()),
    }
}

pub(crate) async fn run_reload_extension(port_override: Option<u16>) -> i32 {
    let port = port_override.unwrap_or_else(|| crate::resolve_local_bind_url().1);
    let origin = format!("http://127.0.0.1:{port}");
    let url = format!("{origin}/api/admin/reload-extension");
    let http = match local_http_client(Duration::from_secs(5)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to reload extension: HTTP client init failed: {e}");
            return 1;
        }
    };
    match http.post(&url).header("Origin", &origin).send().await {
        Ok(resp) if resp.status().is_success() => {
            println!("Extension reload triggered");
            0
        }
        Ok(resp) => {
            let code = resp.status().as_u16();
            let detail = resp
                .json::<Value>()
                .await
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_string))
                .unwrap_or_else(|| format!("HTTP {code}"));
            eprintln!("Failed to reload extension (HTTP {code}): {detail}");
            1
        }
        Err(e) => {
            eprintln!("Failed to reload extension: daemon offline at 127.0.0.1:{port} ({e})");
            1
        }
    }
}

pub(crate) fn build_mcp_config_json(url: &str, client: Option<McpClient>) -> Value {
    match client {
        Some(McpClient::Vscode) => {
            json!({"servers": {"computer-use-mini": {"type": "http", "url": url}}})
        }
        Some(McpClient::Cursor) => json!({"mcpServers": {"computer-use-mini": {"url": url}}}),
        Some(McpClient::Claude) | Some(McpClient::Gemini) | None => {
            json!({"mcpServers": {"computer-use-mini": {"type": "http", "url": url}}})
        }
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

    fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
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

fn format_doctor_report(checks: &[DoctorCheck]) -> String {
    let mut out = format!("mini-mcpd v{} doctor\n", env!("CARGO_PKG_VERSION"));
    let (mut pass, mut warn, mut fail) = (0usize, 0usize, 0usize);
    for c in checks {
        match c.status {
            DoctorStatus::Pass => pass += 1,
            DoctorStatus::Warn => warn += 1,
            DoctorStatus::Fail => fail += 1,
        }
        out.push_str(&format!(
            "{} {:<16} {}\n",
            c.status.badge(),
            c.name,
            c.detail
        ));
    }
    out.push_str(&format!(
        "Summary: {pass} passed, {warn} warnings, {fail} failed"
    ));
    out
}

fn doctor_exit_code(checks: &[DoctorCheck]) -> i32 {
    i32::from(checks.iter().any(|c| c.status == DoctorStatus::Fail))
}

fn format_doctor_json(checks: &[DoctorCheck]) -> Value {
    let items: Vec<Value> = checks
        .iter()
        .map(|c| json!({"name": c.name, "status": c.status.as_str(), "detail": c.detail}))
        .collect();
    json!({"ok": doctor_exit_code(checks) == 0, "version": env!("CARGO_PKG_VERSION"), "checks": items})
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct DoctorArgs {
    pub strict: bool,
    pub json: bool,
}

pub(crate) fn parse_doctor_args(args: &[String]) -> anyhow::Result<DoctorArgs> {
    let mut out = DoctorArgs::default();
    for arg in args {
        match arg.as_str() {
            "--strict" => out.strict = true,
            "--json" => out.json = true,
            other => anyhow::bail!(
                "unexpected argument '{other}' for --doctor. Expected optional --strict and/or --json"
            ),
        }
    }
    Ok(out)
}

fn format_health_summary(body: &Value) -> String {
    let version = body["version"].as_str().unwrap_or("unknown");
    let tools = body["tools"].as_u64().unwrap_or(0);
    let ext = &body["extension"];
    let ext_state = if ext["connected"].as_bool().unwrap_or(false) {
        "connected"
    } else {
        "disconnected"
    };
    let agent_windows = ext["agent_windows"].as_u64().unwrap_or(0);
    format!("v{version}, {tools} tools, MV3 extension: {ext_state}, {agent_windows} agent windows")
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

#[cfg(any(windows, test))]
fn parse_schtasks_status(raw: &str) -> Option<String> {
    raw.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("status")
            .then(|| v.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    })
}

#[cfg(windows)]
fn check_windows_service() -> DoctorCheck {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    match std::process::Command::new("schtasks")
        .args(["/Query", "/TN", "ComputerUseMiniMcp", "/FO", "LIST"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let st_str = parse_schtasks_status(&stdout).unwrap_or_else(|| "unknown".into());
            let st = if st_str.eq_ignore_ascii_case("running") {
                DoctorStatus::Pass
            } else {
                DoctorStatus::Warn
            };
            DoctorCheck::new("windows task", st, format!("ComputerUseMiniMcp ({st_str})"))
        }
        Ok(_) => DoctorCheck::new(
            "windows task",
            DoctorStatus::Warn,
            "ComputerUseMiniMcp scheduled task not found",
        ),
        Err(e) => DoctorCheck::new(
            "windows task",
            DoctorStatus::Warn,
            format!("schtasks query failed: {e}"),
        ),
    }
}

pub(crate) async fn run_doctor(args: DoctorArgs) -> i32 {
    let fail_st = if args.strict {
        DoctorStatus::Fail
    } else {
        DoctorStatus::Warn
    };
    let (bind_url, _port) = crate::resolve_local_bind_url();
    let health_url = format!("{bind_url}/health");
    let cua_urls = resolve_cua_probe_urls();

    let (health_check, cua_check) = match local_http_client(Duration::from_millis(600)) {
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
                            fail_st,
                            format!("invalid JSON from {health_url}: {e}"),
                        ),
                    },
                    Ok(resp) => DoctorCheck::new(
                        "daemon /health",
                        fail_st,
                        format!(
                            "unexpected HTTP {} from {health_url}",
                            resp.status().as_u16()
                        ),
                    ),
                    Err(_) => DoctorCheck::new(
                        "daemon /health",
                        fail_st,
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
                fail_st,
                format!("HTTP client init failed: {e}"),
            ),
            DoctorCheck::new(
                "desktop CUA",
                DoctorStatus::Warn,
                format!("HTTP client init failed: {e}"),
            ),
        ),
    };

    #[cfg_attr(not(any(target_os = "linux", windows)), allow(unused_mut))]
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

    #[cfg(windows)]
    checks.push(check_windows_service());

    if args.json {
        let payload = format_doctor_json(&checks);
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string())
        );
    } else {
        println!("{}", format_doctor_report(&checks));
    }
    doctor_exit_code(&checks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_config_client_agent_parsing_and_formatting() {
        let url = "https://mini.example.com/mcp-secret";

        assert_eq!(
            parse_mcp_config_args(&[]).unwrap(),
            McpConfigArgs::default()
        );
        assert_eq!(
            build_mcp_config_json(url, None),
            json!({"mcpServers": {"computer-use-mini": {"type": "http", "url": url}}})
        );

        let vscode = parse_mcp_config_args(&["--client".into(), "vscode".into()]).unwrap();
        assert_eq!(vscode.client, Some(McpClient::Vscode));
        assert_eq!(
            build_mcp_config_json(url, vscode.client),
            json!({"servers": {"computer-use-mini": {"type": "http", "url": url}}})
        );

        let cursor = parse_mcp_config_args(&["--client=Cursor".into()]).unwrap();
        assert_eq!(
            build_mcp_config_json(url, cursor.client),
            json!({"mcpServers": {"computer-use-mini": {"url": url}}})
        );

        let combo =
            parse_mcp_config_args(&["--agent=agent-1".into(), "--client".into(), "gemini".into()])
                .unwrap();
        assert_eq!(combo.client, Some(McpClient::Gemini));
        assert_eq!(combo.agent.as_deref(), Some("agent-1"));

        let mut pol = policy::PolicyConfig::default();
        pol.agents.push(policy::AgentProfile {
            id: "agent-1".into(),
            name: "Agent 1".into(),
            enabled: true,
            secret_path: "/mcp-agent1".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            preset: "standard".into(),
            color: "#3b82f6".into(),
            permissions: policy::PermissionSet::default(),
            input_seat: Default::default(),
            virtual_monitor: Default::default(),
        });
        assert_eq!(
            resolve_mcp_config_url("https://mini.example.com", "/mcp-main", &pol, None).unwrap(),
            "https://mini.example.com/mcp-main"
        );
        assert_eq!(
            resolve_mcp_config_url(
                "https://mini.example.com",
                "/mcp-main",
                &pol,
                Some("agent-1")
            )
            .unwrap(),
            "https://mini.example.com/mcp-agent1"
        );
        assert!(resolve_mcp_config_url(
            "https://mini.example.com",
            "/mcp-main",
            &pol,
            Some("missing")
        )
        .is_err());

        for bad in [
            vec!["--client".into()],
            vec!["--client=".into()],
            vec!["--client".into(), "unknown".into()],
            vec!["--agent".into()],
            vec!["--agent=".into()],
            vec!["--agent".into(), "has space".into()],
            vec!["--bogus".into()],
        ] {
            assert!(parse_mcp_config_args(&bad).is_err());
        }
    }

    #[test]
    fn status_and_reload_parsing_and_formatting() {
        assert_eq!(parse_status_args(&[]).unwrap(), StatusArgs::default());
        assert_eq!(
            parse_status_args(&["--json".into(), "--port=9001".into()]).unwrap(),
            StatusArgs {
                json: true,
                port: Some(9001)
            }
        );
        assert_eq!(
            parse_reload_extension_args(&["--port".into(), "8795".into()]).unwrap(),
            Some(8795)
        );
        assert!(parse_status_args(&["--port=0".into()]).is_err());
        assert!(parse_status_args(&["--nope".into()]).is_err());
        assert!(parse_reload_extension_args(&["--json".into()]).is_err());

        let online = json!({
            "version": "0.9.5",
            "tools": 21,
            "extension": {"connected": true, "version": "0.9.5"}
        });
        assert_eq!(
            format_status_line(&online),
            "mini-mcpd v0.9.5 · online · 21 tools · extension v0.9.5 (connected)"
        );
        let offline_ext = json!({
            "version": "0.9.5",
            "tools": 21,
            "extension": {"connected": false, "version": null}
        });
        assert_eq!(
            format_status_line(&offline_ext),
            "mini-mcpd v0.9.5 · online · 21 tools · extension (disconnected)"
        );
        assert_eq!(
            format_status_offline_line(8790),
            "mini-mcpd · offline (127.0.0.1:8790)"
        );
        assert_eq!(
            format_status_offline_json(8790, "connection refused"),
            json!({"status": "offline", "port": 8790, "error": "connection refused"})
        );
    }

    #[test]
    fn doctor_formatting_json_strict_and_schtasks() {
        assert_eq!(parse_doctor_args(&[]).unwrap(), DoctorArgs::default());
        assert_eq!(
            parse_doctor_args(&["--strict".into(), "--json".into()]).unwrap(),
            DoctorArgs {
                strict: true,
                json: true
            }
        );
        assert!(parse_doctor_args(&["--unknown".into()]).is_err());

        let checks = vec![
            DoctorCheck::new("binary", DoctorStatus::Pass, "v0.9.5"),
            DoctorCheck::new("daemon /health", DoctorStatus::Warn, "unreachable"),
        ];
        assert_eq!(doctor_exit_code(&checks), 0);
        let report = format_doctor_report(&checks);
        assert!(
            report.contains("[PASS] binary") && report.contains("1 passed, 1 warnings, 0 failed")
        );
        let doc_json = format_doctor_json(&checks);
        assert_eq!(doc_json["ok"], true);
        assert_eq!(doc_json["checks"][1]["status"], "warn");

        let strict_checks = vec![
            DoctorCheck::new("binary", DoctorStatus::Pass, "v0.9.5"),
            DoctorCheck::new("daemon /health", DoctorStatus::Fail, "unreachable"),
        ];
        assert_eq!(doctor_exit_code(&strict_checks), 1);
        assert_eq!(format_doctor_json(&strict_checks)["ok"], false);

        let health_json = json!({
            "version": "0.9.5",
            "tools": 21,
            "extension": {"connected": true, "agent_windows": 2}
        });
        assert_eq!(
            format_health_summary(&health_json),
            "v0.9.5, 21 tools, MV3 extension: connected, 2 agent windows"
        );
        assert_eq!(
            parse_schtasks_status("TaskName: \\ComputerUseMiniMcp\nStatus: Running\n").as_deref(),
            Some("Running")
        );
        assert_eq!(parse_schtasks_status("TaskName: \\Other\n"), None);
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
