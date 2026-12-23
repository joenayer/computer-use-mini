use super::cli_mcp_write::{
    inspect_all_clients, ClientInspection, ClientStatus, DEFAULT_MCP_SERVER_NAME,
};
use super::local_http_client;
use crate::{guard, policy};
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::time::Duration;

const MAX_POLICY_FILE_BYTES: u64 = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DoctorStatus {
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
pub(super) struct DoctorCheck {
    pub(super) name: String,
    pub(super) status: DoctorStatus,
    pub(super) detail: String,
}

impl DoctorCheck {
    pub(super) fn new(
        name: impl Into<String>,
        status: DoctorStatus,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            status,
            detail: detail.into(),
        }
    }
}

pub(super) fn format_doctor_report(checks: &[DoctorCheck]) -> String {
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

pub(super) fn doctor_exit_code(checks: &[DoctorCheck]) -> i32 {
    i32::from(checks.iter().any(|c| c.status == DoctorStatus::Fail))
}

pub(super) fn format_doctor_json(checks: &[DoctorCheck]) -> Value {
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
    pub help: bool,
}

pub(crate) fn parse_doctor_args(args: &[String]) -> anyhow::Result<DoctorArgs> {
    let mut out = DoctorArgs::default();
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                out.help = true;
                return Ok(out);
            }
            "--strict" => out.strict = true,
            "--json" => out.json = true,
            other => anyhow::bail!(
                "unexpected argument '{other}' for --doctor. Expected optional --strict, --json, or --help"
            ),
        }
    }
    Ok(out)
}

pub(super) fn format_health_summary(body: &Value) -> String {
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

pub(super) fn check_policy_file(path: &std::path::Path) -> DoctorCheck {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return DoctorCheck::new(
                "policy",
                DoctorStatus::Warn,
                format!("{} not found (using built-in defaults)", path.display()),
            );
        }
        Err(_) => {
            return DoctorCheck::new(
                "policy",
                DoctorStatus::Fail,
                format!("{} metadata could not be read", path.display()),
            );
        }
    };

    if meta.file_type().is_symlink() {
        return DoctorCheck::new(
            "policy",
            DoctorStatus::Fail,
            format!(
                "{} is a symlink (refusing to load policy through symlink)",
                path.display()
            ),
        );
    }
    if !meta.file_type().is_file() {
        return DoctorCheck::new(
            "policy",
            DoctorStatus::Fail,
            format!("{} is not a regular file", path.display()),
        );
    }
    if meta.len() > MAX_POLICY_FILE_BYTES {
        return DoctorCheck::new(
            "policy",
            DoctorStatus::Fail,
            format!("{} exceeds 512 KiB policy size limit", path.display()),
        );
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0100 | 0x0100_0000); // O_NOFOLLOW | O_CLOEXEC
    }
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o400000 | 0o2000000); // O_NOFOLLOW | O_CLOEXEC
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o100000 | 0o2000000); // O_NOFOLLOW | O_CLOEXEC
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) => {
            #[cfg(unix)]
            if e.raw_os_error() == Some(40) || e.raw_os_error() == Some(62) {
                return DoctorCheck::new(
                    "policy",
                    DoctorStatus::Fail,
                    format!(
                        "{} is a symlink (refusing to load policy through symlink)",
                        path.display()
                    ),
                );
            }
            let _ = e;
            return DoctorCheck::new(
                "policy",
                DoctorStatus::Fail,
                format!("{} could not be opened for reading", path.display()),
            );
        }
    };
    let fd_meta = match file.metadata() {
        Ok(m) if m.file_type().is_file() => m,
        Ok(_) => {
            return DoctorCheck::new(
                "policy",
                DoctorStatus::Fail,
                format!("{} is not a regular file", path.display()),
            );
        }
        Err(_) => {
            return DoctorCheck::new(
                "policy",
                DoctorStatus::Fail,
                format!("{} metadata could not be read", path.display()),
            );
        }
    };
    let mut buf = Vec::new();
    if file
        .by_ref()
        .take(MAX_POLICY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return DoctorCheck::new(
            "policy",
            DoctorStatus::Fail,
            format!("{} could not be read", path.display()),
        );
    }
    if buf.len() as u64 > MAX_POLICY_FILE_BYTES {
        return DoctorCheck::new(
            "policy",
            DoctorStatus::Fail,
            format!("{} exceeds 512 KiB policy size limit", path.display()),
        );
    }

    let cfg: policy::PolicyConfig = match serde_json::from_slice(&buf) {
        Ok(c) => c,
        Err(e) => {
            return DoctorCheck::new(
                "policy",
                DoctorStatus::Fail,
                format!(
                    "{} contains invalid policy JSON (line {}, col {}); fix or restore policy.json",
                    path.display(),
                    e.line(),
                    e.column()
                ),
            );
        }
    };

    let summary = format!(
        "{} agent(s), primary {}",
        cfg.agents.len(),
        if cfg.primary_enabled {
            "enabled"
        } else {
            "disabled"
        }
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fd_meta.permissions().mode() & 0o777;
        if mode == 0o600 {
            DoctorCheck::new(
                "policy",
                DoctorStatus::Pass,
                format!("{} (mode 0600, {summary})", path.display()),
            )
        } else {
            DoctorCheck::new(
                "policy",
                DoctorStatus::Warn,
                format!(
                    "{} (mode {:04o}, expected 0600, {summary}; fix: chmod 600 '{}')",
                    path.display(),
                    mode,
                    path.display()
                ),
            )
        }
    }
    #[cfg(not(unix))]
    {
        let _ = fd_meta;
        DoctorCheck::new(
            "policy",
            DoctorStatus::Pass,
            format!("{} (valid, {summary})", path.display()),
        )
    }
}

pub(super) fn classify_mcp_clients(items: &[ClientInspection]) -> DoctorCheck {
    let total = items.len();
    let mut connected: Vec<&str> = Vec::new();
    let mut errors: Vec<&str> = Vec::new();
    let mut detected_count = 0usize;

    for item in items {
        match item.status {
            ClientStatus::Connected => connected.push(item.client.as_str()),
            ClientStatus::Error => errors.push(item.client.as_str()),
            ClientStatus::Configured | ClientStatus::Detected => detected_count += 1,
            ClientStatus::NotFound => {}
        }
    }

    if !errors.is_empty() {
        let err_list = errors.join(", ");
        let detail = if connected.is_empty() {
            format!(
                "0/{total} connected; {} config error(s) ({err_list}) — run: mini-mcpd connect --list",
                errors.len()
            )
        } else {
            format!(
                "{}/{total} connected ({}); {} config error(s) ({err_list}) — run: mini-mcpd connect --list",
                connected.len(),
                connected.join(", "),
                errors.len()
            )
        };
        return DoctorCheck::new("mcp clients", DoctorStatus::Warn, detail);
    }

    if !connected.is_empty() {
        return DoctorCheck::new(
            "mcp clients",
            DoctorStatus::Pass,
            format!(
                "{}/{total} connected ({})",
                connected.len(),
                connected.join(", ")
            ),
        );
    }

    let detail = if detected_count > 0 {
        format!("0/{total} connected ({detected_count} detected; run: mini-mcpd connect <client>)")
    } else {
        format!("0/{total} connected (run: mini-mcpd connect <client>)")
    };
    DoctorCheck::new("mcp clients", DoctorStatus::Warn, detail)
}

fn check_mcp_clients() -> DoctorCheck {
    let items = inspect_all_clients(DEFAULT_MCP_SERVER_NAME);
    classify_mcp_clients(&items)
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
        #[cfg(target_os = "macos")]
        let rels = [
            "chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            "chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            "chrome-mac/Chromium.app/Contents/MacOS/Chromium",
        ];
        #[cfg(all(unix, not(target_os = "macos")))]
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
    #[cfg(target_os = "macos")]
    {
        for app_bin in [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ] {
            if std::path::Path::new(app_bin).is_file() {
                return Some(app_bin.to_string());
            }
        }
        let pw_cache = guard::user_home_dir()
            .join("Library")
            .join("Caches")
            .join("ms-playwright");
        if let Some(found) = find_playwright_chromium(&pw_cache) {
            return Some(found.to_string_lossy().to_string());
        }
        None
    }
    #[cfg(all(unix, not(target_os = "macos")))]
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

#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_xdotool_window_ids(raw: &str) -> usize {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && line.bytes().all(|b| b.is_ascii_digit()))
        .count()
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn is_interactive_chrome_without_basic_store(cmdline_args: &[&str]) -> bool {
    let Some(first) = cmdline_args.first() else {
        return false;
    };
    let bin = first.rsplit('/').next().unwrap_or(first);
    let is_chromium_bin = matches!(
        bin,
        "chrome"
            | "google-chrome"
            | "google-chrome-stable"
            | "chromium"
            | "chromium-browser"
            | "brave"
            | "brave-browser"
            | "msedge"
            | "microsoft-edge"
    );
    if !is_chromium_bin {
        return false;
    }
    let mut has_basic_store = false;
    for arg in &cmdline_args[1..] {
        if arg.starts_with("--type=")
            || *arg == "--headless"
            || arg.starts_with("--headless=")
            || arg.contains("google-chrome-mcp")
        {
            return false;
        }
        if *arg == "--password-store=basic" {
            has_basic_store = true;
        }
    }
    !has_basic_store
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn classify_linux_keyring_state(
    ext_connected: bool,
    visible_prompt_windows: usize,
    kwallet_running: bool,
    chrome_missing_basic_store: bool,
) -> DoctorCheck {
    if visible_prompt_windows > 0 {
        let detail = if !ext_connected {
            format!(
                "KDE Wallet prompt open ({visible_prompt_windows} visible window(s)) — blocking Chrome NetworkService & MV3 extension WebSocket; unlock or dismiss it, or launch Chrome with --password-store=basic"
            )
        } else {
            format!(
                "KDE Wallet prompt open ({visible_prompt_windows} visible window(s)); unlock or dismiss it so Chrome requests do not stall"
            )
        };
        DoctorCheck::new("keyring", DoctorStatus::Warn, detail)
    } else if !ext_connected && kwallet_running && chrome_missing_basic_store {
        DoctorCheck::new(
            "keyring",
            DoctorStatus::Warn,
            "kwalletd is running while interactive Chrome lacks --password-store=basic and the MV3 extension is disconnected; check for a locked KDE Wallet prompt",
        )
    } else {
        DoctorCheck::new(
            "keyring",
            DoctorStatus::Pass,
            "no blocking KDE Wallet/keyring prompt detected",
        )
    }
}

#[cfg(target_os = "linux")]
fn check_linux_keyring_deadlock(ext_connected: bool) -> DoctorCheck {
    let display = std::env::var("DISPLAY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ":0".to_string());
    let visible_prompt_windows = std::process::Command::new("xdotool")
        .env("DISPLAY", &display)
        .args(["search", "--onlyvisible", "--name", "KDE Wallet"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_xdotool_window_ids(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or(0);

    let mut kwallet_running = false;
    let mut chrome_missing_basic_store = false;
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(name_str) = fname.to_str() else {
                continue;
            };
            if !name_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let proc_path = entry.path();
            if !kwallet_running {
                if let Ok(comm) = fs::read_to_string(proc_path.join("comm")) {
                    let c = comm.trim();
                    if c == "kwalletd5" || c == "kwalletd6" {
                        kwallet_running = true;
                    }
                }
            }
            if !chrome_missing_basic_store {
                if let Ok(raw_cmd) = fs::read(proc_path.join("cmdline")) {
                    if !raw_cmd.is_empty() {
                        let args: Vec<&str> = raw_cmd
                            .split(|&b| b == 0)
                            .filter(|s| !s.is_empty())
                            .filter_map(|s| std::str::from_utf8(s).ok())
                            .collect();
                        if is_interactive_chrome_without_basic_store(&args) {
                            chrome_missing_basic_store = true;
                        }
                    }
                }
            }
            if kwallet_running && chrome_missing_basic_store {
                break;
            }
        }
    }

    classify_linux_keyring_state(
        ext_connected,
        visible_prompt_windows,
        kwallet_running,
        chrome_missing_basic_store,
    )
}

#[cfg(target_os = "linux")]
pub(super) fn parse_linger_output(raw: &str) -> Option<bool> {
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
pub(super) fn parse_schtasks_status(raw: &str) -> Option<String> {
    raw.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("status")
            .then(|| v.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    })
}

#[cfg(any(windows, test))]
pub(super) fn classify_windows_task_status(
    status: &str,
    daemon_healthy: bool,
) -> (DoctorStatus, String) {
    if status.eq_ignore_ascii_case("running") {
        (DoctorStatus::Pass, format!("ComputerUseMiniMcp ({status})"))
    } else if status.eq_ignore_ascii_case("ready") && daemon_healthy {
        (
            DoctorStatus::Pass,
            "ComputerUseMiniMcp (Ready; daemon live)".to_string(),
        )
    } else {
        (DoctorStatus::Warn, format!("ComputerUseMiniMcp ({status})"))
    }
}

#[cfg(windows)]
fn check_windows_service(daemon_healthy: bool) -> DoctorCheck {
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
            let (st, detail) = classify_windows_task_status(&st_str, daemon_healthy);
            DoctorCheck::new("windows task", st, detail)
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

pub(super) fn check_extension_status(health_body: Option<&Value>, port: u16) -> DoctorCheck {
    let custom_port_note = if port != 8790 {
        format!("; custom port {port} — update extension port setting")
    } else {
        String::new()
    };
    let Some(body) = health_body else {
        return DoctorCheck::new(
            "extension",
            DoctorStatus::Warn,
            format!("unknown (daemon /health unreachable{custom_port_note})"),
        );
    };
    let ext = &body["extension"];
    if !ext["connected"].as_bool().unwrap_or(false) {
        return DoctorCheck::new(
            "extension",
            DoctorStatus::Warn,
            format!("disconnected{custom_port_note}"),
        );
    }
    let ext_ver = ext["version"].as_str().unwrap_or("unknown").trim();
    let norm_ext = ext_ver.strip_prefix(['v', 'V']).unwrap_or(ext_ver);
    let expected_ver = env!("CARGO_PKG_VERSION");
    let browser = ext["browser"].as_str().unwrap_or("Chrome");
    let agent_windows = ext["agent_windows"].as_u64().unwrap_or(0);
    if norm_ext != expected_ver {
        DoctorCheck::new(
            "extension",
            DoctorStatus::Warn,
            format!(
                "connected ({browser}, v{norm_ext} != daemon v{expected_ver}, {agent_windows} agent windows{custom_port_note})"
            ),
        )
    } else {
        DoctorCheck::new(
            "extension",
            DoctorStatus::Pass,
            format!("connected ({browser}, v{norm_ext}, {agent_windows} agent windows{custom_port_note})"),
        )
    }
}

pub(crate) async fn run_doctor(args: DoctorArgs) -> i32 {
    let fail_st = if args.strict {
        DoctorStatus::Fail
    } else {
        DoctorStatus::Warn
    };
    let (bind_url, port) = crate::resolve_local_bind_url();
    let health_url = format!("{bind_url}/health");
    let cua_urls = resolve_cua_probe_urls();

    let ((health_check, health_body), cua_check) =
        match local_http_client(Duration::from_millis(600)) {
            Ok(http) => {
                let health_fut = async {
                    match http.get(&health_url).send().await {
                        Ok(resp) if resp.status().is_success() => {
                            match resp.json::<Value>().await {
                                Ok(body) => (
                                    DoctorCheck::new(
                                        "daemon /health",
                                        DoctorStatus::Pass,
                                        format!("reachable ({})", format_health_summary(&body)),
                                    ),
                                    Some(body),
                                ),
                                Err(e) => (
                                    DoctorCheck::new(
                                        "daemon /health",
                                        fail_st,
                                        format!("invalid JSON from {health_url}: {e}"),
                                    ),
                                    None,
                                ),
                            }
                        }
                        Ok(resp) => (
                            DoctorCheck::new(
                                "daemon /health",
                                fail_st,
                                format!(
                                    "unexpected HTTP {} from {health_url}",
                                    resp.status().as_u16()
                                ),
                            ),
                            None,
                        ),
                        Err(_) => (
                            DoctorCheck::new(
                                "daemon /health",
                                fail_st,
                                format!("unreachable at {health_url}"),
                            ),
                            None,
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
                (
                    DoctorCheck::new(
                        "daemon /health",
                        fail_st,
                        format!("HTTP client init failed: {e}"),
                    ),
                    None,
                ),
                DoctorCheck::new(
                    "desktop CUA",
                    DoctorStatus::Warn,
                    format!("HTTP client init failed: {e}"),
                ),
            ),
        };

    #[cfg(windows)]
    let daemon_healthy = health_check.status == DoctorStatus::Pass;

    let ext_check = check_extension_status(health_body.as_ref(), port);
    #[cfg(target_os = "linux")]
    let ext_connected = health_body
        .as_ref()
        .and_then(|b| b.get("extension"))
        .and_then(|e| e.get("connected"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    #[cfg_attr(not(any(target_os = "linux", windows)), allow(unused_mut))]
    let mut checks = vec![
        DoctorCheck::new(
            "binary",
            DoctorStatus::Pass,
            format!("v{} (bind {bind_url})", env!("CARGO_PKG_VERSION")),
        ),
        health_check,
        ext_check,
        check_policy_file(&policy::policy_file_path()),
        check_mcp_clients(),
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
    {
        checks.push(check_systemd_service());
        checks.push(check_linux_keyring_deadlock(ext_connected));
    }

    #[cfg(windows)]
    checks.push(check_windows_service(daemon_healthy));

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
#[path = "cli_doctor_tests.rs"]
mod tests;
