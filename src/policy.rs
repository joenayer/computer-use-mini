use crate::guard;
use anyhow::{anyhow, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
#[cfg(unix)]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use subtle::ConstantTimeEq;

static POLICY_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub const ALL_TOOLS: &[&str] = &[
    "about_this_machine",
    "system_info",
    "shell_exec",
    "pty_start",
    "pty_io",
    "pty_manage",
    "fs_read",
    "fs_write",
    "fs_edit",
    "fs_search",
    "fs_list",
    "browser_tabs",
    "browser_snapshot",
    "browser_act",
    "browser_eval",
    "browser_inspect",
    "desktop_observe",
    "desktop_act",
    "desktop_clipboard",
    "desktop_advanced",
    "batch",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolLevel {
    Off,
    ReadOnly,
    Scoped,
    Full,
}

impl ToolLevel {
    pub fn next(self) -> Self {
        match self {
            Self::Off => Self::ReadOnly,
            Self::ReadOnly => Self::Scoped,
            Self::Scoped => Self::Full,
            Self::Full => Self::Off,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "OFF",
            Self::ReadOnly => "READ_ONLY",
            Self::Scoped => "SCOPED",
            Self::Full => "FULL",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionSet {
    pub tools: BTreeMap<String, ToolLevel>,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    #[serde(default)]
    pub denied_paths: Vec<String>,
    #[serde(default = "default_max_fs_depth")]
    pub max_fs_depth: usize,
    #[serde(default = "default_true")]
    pub allow_sudo: bool,
    #[serde(default = "default_true")]
    pub allow_destructive: bool,
    #[serde(default = "default_true")]
    pub allow_network_fetch: bool,
    #[serde(default = "default_browser_profile")]
    pub default_browser_profile: String,
}

fn default_max_fs_depth() -> usize {
    6
}

fn default_true() -> bool {
    true
}

fn default_browser_profile() -> String {
    "auto".to_string()
}

impl Default for PermissionSet {
    fn default() -> Self {
        Self::from_preset("full")
    }
}

impl PermissionSet {
    pub fn from_preset(preset: &str) -> Self {
        let mut tools = BTreeMap::new();
        for &t in ALL_TOOLS {
            let lvl = match preset {
                "readonly" => match t {
                    "about_this_machine" | "system_info" | "fs_read" | "fs_search" | "fs_list"
                    | "browser_snapshot" | "browser_inspect" | "desktop_observe" => {
                        ToolLevel::ReadOnly
                    }
                    "browser_tabs" | "pty_manage" | "batch" => ToolLevel::ReadOnly,
                    _ => ToolLevel::Off,
                },
                "browser" => match t {
                    "about_this_machine" | "system_info" => ToolLevel::ReadOnly,
                    "browser_tabs" | "browser_snapshot" | "browser_act" | "browser_eval"
                    | "browser_inspect" | "batch" => ToolLevel::Full,
                    _ => ToolLevel::Off,
                },
                "coder" => match t {
                    "desktop_observe" | "desktop_act" | "desktop_clipboard"
                    | "desktop_advanced" => ToolLevel::Off,
                    "browser_act" | "browser_eval" => ToolLevel::Off,
                    "shell_exec" | "pty_start" | "pty_io" | "pty_manage" | "fs_write"
                    | "fs_edit" => ToolLevel::Scoped,
                    _ => ToolLevel::Full,
                },
                _ => ToolLevel::Full,
            };
            tools.insert(t.to_string(), lvl);
        }
        Self {
            tools,
            allowed_paths: Vec::new(),
            denied_paths: Vec::new(),
            max_fs_depth: if preset == "readonly" { 4 } else { 6 },
            allow_sudo: preset == "full",
            allow_destructive: preset == "full",
            allow_network_fetch: true,
            default_browser_profile: if preset == "browser" {
                "agent".to_string()
            } else {
                "auto".to_string()
            },
        }
    }

    pub fn level_for(&self, tool: &str) -> ToolLevel {
        self.tools.get(tool).copied().unwrap_or(ToolLevel::Full)
    }

    pub fn normalize(&mut self) {
        for &t in ALL_TOOLS {
            self.tools.entry(t.to_string()).or_insert(ToolLevel::Full);
        }
        self.max_fs_depth = self.max_fs_depth.clamp(1, 12);
        if !matches!(
            self.default_browser_profile.as_str(),
            "auto" | "agent" | "user"
        ) {
            self.default_browser_profile = "auto".to_string();
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InputSeatConfig {
    pub enabled: bool,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub master_pointer_id: Option<u32>,
    #[serde(default)]
    pub master_keyboard_id: Option<u32>,
    #[serde(default)]
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualMonitorConfig {
    pub enabled: bool,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_mon_width")]
    pub width: u32,
    #[serde(default = "default_mon_height")]
    pub height: u32,
    #[serde(default = "default_mon_offset_x")]
    pub offset_x: i32,
    #[serde(default)]
    pub offset_y: i32,
    #[serde(default)]
    pub status: String,
}

fn default_mon_width() -> u32 {
    1920
}
fn default_mon_height() -> u32 {
    1080
}
fn default_mon_offset_x() -> i32 {
    3440
}

impl Default for VirtualMonitorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            name: String::new(),
            width: default_mon_width(),
            height: default_mon_height(),
            offset_x: default_mon_offset_x(),
            offset_y: 0,
            status: "disabled".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentProfile {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub secret_path: String,
    pub created_at: String,
    pub preset: String,
    pub permissions: PermissionSet,
    #[serde(default)]
    pub input_seat: InputSeatConfig,
    #[serde(default)]
    pub virtual_monitor: VirtualMonitorConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default = "default_schema_version")]
    pub version: u32,
    #[serde(default)]
    pub global: PermissionSet,
    #[serde(default)]
    pub agents: Vec<AgentProfile>,
}

fn default_schema_version() -> u32 {
    1
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            version: 1,
            global: PermissionSet::default(),
            agents: Vec::new(),
        }
    }
}

impl PolicyConfig {
    pub fn normalize(&mut self) {
        self.global.normalize();
        for a in &mut self.agents {
            a.permissions.normalize();
        }
    }
}

pub fn policy_file_path() -> PathBuf {
    if let Ok(p) = std::env::var("MINI_MCP_POLICY_PATH") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    guard::user_home_dir()
        .join(".config")
        .join("computer-use-mini")
        .join("policy.json")
}

pub fn generate_secret_path() -> String {
    let u1 = uuid::Uuid::new_v4().simple().to_string();
    let u2 = uuid::Uuid::new_v4().simple().to_string();
    format!("/mcp-{u1}{}", &u2[..16])
}

#[derive(Clone)]
pub struct PolicyStore {
    path: PathBuf,
    inner: Arc<RwLock<PolicyConfig>>,
    write_lock: Arc<Mutex<()>>,
}

impl PolicyStore {
    pub fn load_default() -> Self {
        Self::load_from(policy_file_path())
    }

    pub fn load_from(path: PathBuf) -> Self {
        let mut cfg = match fs::read_to_string(&path) {
            Ok(s) => match serde_json::from_str::<PolicyConfig>(&s) {
                Ok(parsed) => parsed,
                Err(e) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        "Failed to parse existing policy.json; falling back to default policy"
                    );
                    PolicyConfig::default()
                }
            },
            Err(_) => PolicyConfig::default(),
        };
        cfg.normalize();
        Self {
            path,
            inner: Arc::new(RwLock::new(cfg)),
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn snapshot(&self) -> PolicyConfig {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn reload(&self) -> Result<PolicyConfig> {
        let mut cfg = if self.path.exists() {
            let s = fs::read_to_string(&self.path)?;
            serde_json::from_str::<PolicyConfig>(&s)?
        } else {
            PolicyConfig::default()
        };
        cfg.normalize();
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = cfg.clone();
        Ok(cfg)
    }

    fn save_config_locked(&self, mut cfg: PolicyConfig) -> Result<PolicyConfig> {
        cfg.normalize();
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let body = serde_json::to_string_pretty(&cfg)?;
        let seq = POLICY_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let fname = self
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "policy.json".to_string());
        let tmp = self.path.with_file_name(format!("{fname}.tmp.{pid}-{seq}"));
        fs::write(&tmp, body.as_bytes())?;
        fs::rename(&tmp, &self.path)?;
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = cfg.clone();
        Ok(cfg)
    }

    pub fn save_config(&self, cfg: PolicyConfig) -> Result<PolicyConfig> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.save_config_locked(cfg)
    }

    /// Resolve which agent's PermissionSet applies to `req_path` using constant-time path matching.
    /// Returns `Some((agent_id, permissions))` if `req_path` matches the primary secret path or
    /// any enabled agent's secret path.
    pub fn resolve_for_request(
        &self,
        req_path: &str,
        primary_secret_path: &str,
    ) -> Option<(String, PermissionSet)> {
        let cfg = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if path_matches_ct(req_path, primary_secret_path) {
            return Some(("primary".to_string(), cfg.global.clone()));
        }
        for agent in &cfg.agents {
            if agent.enabled && path_matches_ct(req_path, &agent.secret_path) {
                return Some((agent.id.clone(), agent.permissions.clone()));
            }
        }
        None
    }

    pub fn create_agent(
        &self,
        name: String,
        preset: String,
        enable_seat: bool,
        enable_monitor: bool,
        mon_width: u32,
        mon_height: u32,
    ) -> Result<AgentProfile> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(anyhow!("agent name cannot be empty"));
        }
        let short_id = uuid::Uuid::new_v4().simple().to_string()[..8].to_string();
        let slug: String = clean_name
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_string();
        let id = if slug.is_empty() {
            format!("agent-{short_id}")
        } else {
            format!("{slug}-{}", &short_id[..4])
        };

        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = self.snapshot();
        let seat_name = format!("mcp-{id}");
        let input_seat = if enable_seat {
            provision_input_seat(&seat_name)
        } else {
            InputSeatConfig {
                enabled: false,
                name: seat_name,
                master_pointer_id: None,
                master_keyboard_id: None,
                status: "disabled".to_string(),
            }
        };

        let mon_name = format!("mcp-mon-{}", &short_id[..4]);
        let offset_x = cfg
            .agents
            .iter()
            .map(|a| {
                a.virtual_monitor
                    .offset_x
                    .saturating_add(a.virtual_monitor.width as i32)
            })
            .max()
            .unwrap_or(default_mon_offset_x());
        let virtual_monitor = if enable_monitor {
            provision_virtual_monitor(&mon_name, mon_width, mon_height, offset_x, 0)
        } else {
            VirtualMonitorConfig {
                enabled: false,
                name: mon_name,
                width: mon_width,
                height: mon_height,
                offset_x,
                offset_y: 0,
                status: "disabled".to_string(),
            }
        };

        let agent = AgentProfile {
            id,
            name: clean_name.to_string(),
            enabled: true,
            secret_path: generate_secret_path(),
            created_at: Utc::now().to_rfc3339(),
            preset: preset.clone(),
            permissions: PermissionSet::from_preset(&preset),
            input_seat,
            virtual_monitor,
        };

        cfg.agents.push(agent.clone());
        self.save_config_locked(cfg)?;
        drop(_guard);
        guard::log_audit(
            "agent_created",
            json!({
                "id": agent.id,
                "name": agent.name,
                "preset": agent.preset,
                "input_seat": agent.input_seat.status,
                "virtual_monitor": agent.virtual_monitor.status
            }),
        );
        Ok(agent)
    }

    pub fn delete_agent(&self, agent_id: &str) -> Result<bool> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = self.snapshot();
        let Some(pos) = cfg.agents.iter().position(|a| a.id == agent_id) else {
            return Ok(false);
        };
        let removed = cfg.agents.remove(pos);
        if removed.input_seat.enabled {
            teardown_input_seat(&removed.input_seat);
        }
        if removed.virtual_monitor.enabled {
            teardown_virtual_monitor(&removed.virtual_monitor);
        }
        self.save_config_locked(cfg)?;
        drop(_guard);
        guard::log_audit("agent_deleted", json!({"id": agent_id}));
        Ok(true)
    }
}

pub fn path_matches_ct(req_path: &str, secret_path: &str) -> bool {
    if secret_path.is_empty() {
        return false;
    }
    let trimmed = req_path.trim_end_matches('/');
    let target = secret_path.trim_end_matches('/');
    if target.is_empty() {
        return false;
    }
    if trimmed.len() == target.len() && bool::from(trimmed.as_bytes().ct_eq(target.as_bytes())) {
        return true;
    }
    let t_bytes = target.as_bytes();
    let r_bytes = req_path.as_bytes();
    if r_bytes.len() > t_bytes.len() && r_bytes[t_bytes.len()] == b'/' {
        return bool::from(r_bytes[..t_bytes.len()].ct_eq(t_bytes));
    }
    false
}

/// Provision an isolated X11 MPX virtual master pointer + keyboard pair for an agent.
pub fn provision_input_seat(seat_name: &str) -> InputSeatConfig {
    #[cfg(unix)]
    {
        let display = std::env::var("DISPLAY").unwrap_or_else(|_| ":0".into());
        let create = Command::new("xinput")
            .env("DISPLAY", &display)
            .args(["create-master", seat_name])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();
        match create {
            Ok(out) if out.status.success() => {
                let (ptr_id, kbd_id) = lookup_xinput_master_ids(&display, seat_name);
                InputSeatConfig {
                    enabled: true,
                    name: seat_name.to_string(),
                    master_pointer_id: ptr_id,
                    master_keyboard_id: kbd_id,
                    status: "active".to_string(),
                }
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                InputSeatConfig {
                    enabled: true,
                    name: seat_name.to_string(),
                    master_pointer_id: None,
                    master_keyboard_id: None,
                    status: format!("xinput error: {err}"),
                }
            }
            Err(e) => InputSeatConfig {
                enabled: true,
                name: seat_name.to_string(),
                master_pointer_id: None,
                master_keyboard_id: None,
                status: format!("xinput unavailable: {e}"),
            },
        }
    }
    #[cfg(not(unix))]
    {
        InputSeatConfig {
            enabled: true,
            name: seat_name.to_string(),
            master_pointer_id: None,
            master_keyboard_id: None,
            status: "virtual seat requires Linux X11 MPX".to_string(),
        }
    }
}

#[cfg(unix)]
fn lookup_xinput_master_ids(display: &str, seat_name: &str) -> (Option<u32>, Option<u32>) {
    let Ok(out) = Command::new("xinput")
        .env("DISPLAY", display)
        .args(["list", "--short"])
        .output()
    else {
        return (None, None);
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let ptr_needle = format!("{seat_name} pointer");
    let kbd_needle = format!("{seat_name} keyboard");
    let mut ptr_id = None;
    let mut kbd_id = None;
    for line in text.lines() {
        if let Some(id_pos) = line.find("id=") {
            let num: String = line[id_pos + 3..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(id) = num.parse::<u32>() {
                if line.contains(&ptr_needle) {
                    ptr_id = Some(id);
                } else if line.contains(&kbd_needle) {
                    kbd_id = Some(id);
                }
            }
        }
    }
    (ptr_id, kbd_id)
}

pub fn teardown_input_seat(seat: &InputSeatConfig) {
    #[cfg(unix)]
    {
        let display = std::env::var("DISPLAY").unwrap_or_else(|_| ":0".into());
        let id_opt = seat
            .master_pointer_id
            .or_else(|| lookup_xinput_master_ids(&display, &seat.name).0);
        if let Some(id) = id_opt {
            let _ = Command::new("xinput")
                .env("DISPLAY", &display)
                .args(["remove-master", &id.to_string(), "Return"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = seat;
    }
}

/// Provision an optional isolated virtual monitor via `xrandr --setmonitor`.
pub fn provision_virtual_monitor(
    name: &str,
    width: u32,
    height: u32,
    offset_x: i32,
    offset_y: i32,
) -> VirtualMonitorConfig {
    let w = width.clamp(800, 7680);
    let h = height.clamp(600, 4320);
    #[cfg(unix)]
    {
        let display = std::env::var("DISPLAY").unwrap_or_else(|_| ":0".into());
        // ~96 DPI physical mm approximation
        let w_mm = (w as f64 * 25.4 / 96.0).round() as u32;
        let h_mm = (h as f64 * 25.4 / 96.0).round() as u32;
        let geom = format!("{w}/{w_mm}x{h}/{h_mm}+{offset_x}+{offset_y}");
        let res = Command::new("xrandr")
            .env("DISPLAY", &display)
            .args(["--setmonitor", name, &geom, "none"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();
        let status = match res {
            Ok(out) if out.status.success() => format!("active ({w}x{h}+{offset_x}+{offset_y})"),
            Ok(out) => format!(
                "xrandr error: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
            Err(e) => format!("xrandr unavailable: {e}"),
        };
        VirtualMonitorConfig {
            enabled: true,
            name: name.to_string(),
            width: w,
            height: h,
            offset_x,
            offset_y,
            status,
        }
    }
    #[cfg(not(unix))]
    {
        VirtualMonitorConfig {
            enabled: true,
            name: name.to_string(),
            width: w,
            height: h,
            offset_x,
            offset_y,
            status: "virtual monitor requires Linux X11 xrandr".to_string(),
        }
    }
}

pub fn teardown_virtual_monitor(mon: &VirtualMonitorConfig) {
    #[cfg(unix)]
    {
        if mon.name.is_empty() {
            return;
        }
        let display = std::env::var("DISPLAY").unwrap_or_else(|_| ":0".into());
        let _ = Command::new("xrandr")
            .env("DISPLAY", &display)
            .args(["--delmonitor", &mon.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = mon;
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut norm = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => norm.push(p.as_os_str()),
            Component::RootDir => norm.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                norm.pop();
            }
            Component::Normal(seg) => norm.push(seg),
        }
    }
    if norm.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        norm
    }
}

fn norm_path_str(raw: &str) -> String {
    let p = crate::fs_ops::expand_path(raw);
    let abs = if p.is_absolute() {
        p
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(p)
    };
    let lex = lexical_normalize(&abs);
    let resolved = if let Ok(canon) = fs::canonicalize(&lex) {
        canon
    } else {
        let mut cur = lex.clone();
        let mut tail: Vec<OsString> = Vec::new();
        let mut found = lex;
        while let Some(name) = cur.file_name().map(|n| n.to_os_string()) {
            let Some(parent) = cur.parent() else {
                break;
            };
            tail.push(name);
            cur = parent.to_path_buf();
            if let Ok(canon_parent) = fs::canonicalize(&cur) {
                let mut rebuilt = canon_parent;
                for part in tail.into_iter().rev() {
                    rebuilt.push(part);
                }
                found = lexical_normalize(&rebuilt);
                break;
            }
        }
        found
    };
    let s = resolved.to_string_lossy().replace('\\', "/");
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn check_path_scope(perms: &PermissionSet, raw_path: &str) -> Result<(), String> {
    let target = norm_path_str(raw_path);
    for denied in &perms.denied_paths {
        let d = norm_path_str(denied);
        if target == d || target.starts_with(&format!("{d}/")) {
            return Err(format!(
                "Policy denied path '{raw_path}' (matches denied prefix '{denied}')"
            ));
        }
    }
    if !perms.allowed_paths.is_empty() {
        let ok = perms.allowed_paths.iter().any(|allowed| {
            let a = norm_path_str(allowed);
            target == a || target.starts_with(&format!("{a}/"))
        });
        if !ok {
            return Err(format!(
                "Policy denied path '{raw_path}' (outside allowed_paths)"
            ));
        }
    }
    Ok(())
}

/// Enforce policy permissions on a single tool call, optionally clamping depth or injecting defaults.
pub fn enforce_tool_policy(
    perms: &PermissionSet,
    tool: &str,
    args: &mut Value,
) -> Result<(), String> {
    let level = perms.level_for(tool);
    if level == ToolLevel::Off {
        return Err(format!("Policy blocked: tool '{tool}' is disabled (OFF)"));
    }

    // Read-only enforcement
    if level == ToolLevel::ReadOnly {
        let allowed_ro = match tool {
            "about_this_machine" | "system_info" | "fs_read" | "fs_search" | "fs_list"
            | "browser_snapshot" | "desktop_observe" | "batch" => true,
            "browser_tabs" => {
                args.get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("list")
                    == "list"
            }
            "browser_inspect" => {
                let m = args.get("mode").and_then(|v| v.as_str()).unwrap_or("text");
                !matches!(m, "set_cookies" | "sync_cookies" | "pdf")
            }
            "pty_manage" => {
                let a = args
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("list");
                matches!(a, "list" | "processes")
            }
            "fs_edit" => args
                .get("dry_run")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            _ => false,
        };
        if !allowed_ro {
            return Err(format!(
                "Policy blocked: tool '{tool}' is restricted to READ_ONLY"
            ));
        }
    }

    // Sudo & destructive gates
    if matches!(tool, "shell_exec") {
        let want_sudo = args.get("sudo").and_then(|v| v.as_bool()).unwrap_or(false);
        if want_sudo && (!perms.allow_sudo || level == ToolLevel::Scoped) {
            return Err("Policy blocked: sudo execution is disabled for this agent".to_string());
        }
    }
    let want_destructive = args
        .get("confirm_destructive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || args
            .get("params")
            .and_then(|p| p.get("confirm_destructive"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        || args
            .get("steps")
            .and_then(|s| s.as_array())
            .map(|steps| {
                steps.iter().any(|step| {
                    step.get("confirm_destructive")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);
    if want_destructive && (!perms.allow_destructive || level == ToolLevel::Scoped) {
        return Err(
            "Policy blocked: confirm_destructive override is disabled for this agent".to_string(),
        );
    }

    // Network fetch gate
    if !perms.allow_network_fetch {
        if tool == "fs_read" && args.get("url").and_then(|v| v.as_str()).is_some() {
            return Err("Policy blocked: network fetch is disabled for this agent".to_string());
        }
        if tool == "browser_inspect"
            && args.get("mode").and_then(|v| v.as_str()) == Some("fast_fetch")
        {
            return Err("Policy blocked: fast_fetch is disabled for this agent".to_string());
        }
    }

    // Path scope checks
    if matches!(
        tool,
        "fs_read" | "fs_write" | "fs_edit" | "fs_search" | "fs_list"
    ) {
        if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
            check_path_scope(perms, p)?;
        }
        if let Some(dest) = args.get("destination").and_then(|v| v.as_str()) {
            check_path_scope(perms, dest)?;
        }
        if let Some(paths) = args.get("paths").and_then(|v| v.as_array()) {
            for item in paths {
                if let Some(p) = item.as_str() {
                    check_path_scope(perms, p)?;
                }
            }
        }
        if let Some(edits) = args.get("edits").and_then(|v| v.as_array()) {
            for item in edits {
                if let Some(p) = item.get("path").and_then(|v| v.as_str()) {
                    check_path_scope(perms, p)?;
                }
            }
        }
    }
    if matches!(tool, "shell_exec" | "pty_start") {
        if let Some(cwd) = args.get("cwd").and_then(|v| v.as_str()) {
            check_path_scope(perms, cwd)?;
        }
    }
    for key in [
        "output_path",
        "image_path",
        "file_path",
        "screenshot_out_file",
    ] {
        if let Some(p) = args.get(key).and_then(|v| v.as_str()) {
            check_path_scope(perms, p)?;
        }
    }
    if let Some(files) = args.get("files").and_then(|v| v.as_array()) {
        for item in files {
            if let Some(p) = item.as_str() {
                check_path_scope(perms, p)?;
            }
        }
    }
    if let Some(steps) = args.get("steps").and_then(|v| v.as_array()) {
        for step in steps {
            if let Some(files) = step.get("files").and_then(|v| v.as_array()) {
                for item in files {
                    if let Some(p) = item.as_str() {
                        check_path_scope(perms, p)?;
                    }
                }
            }
        }
    }

    // Depth cap on fs_list
    if tool == "fs_list" {
        if let Some(obj) = args.as_object_mut() {
            let cur = obj.get("depth").and_then(|v| v.as_u64()).unwrap_or(2) as usize;
            let capped = cur.min(perms.max_fs_depth);
            obj.insert("depth".into(), json!(capped));
        }
    }

    // Default browser profile injection
    if matches!(
        tool,
        "browser_tabs" | "browser_snapshot" | "browser_act" | "browser_eval" | "browser_inspect"
    ) {
        if let Some(obj) = args.as_object_mut() {
            if !obj.contains_key("profile") {
                obj.insert("profile".into(), json!(perms.default_browser_profile));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_presets_and_enforcement() {
        let ro = PermissionSet::from_preset("readonly");
        let mut a = json!({"path": "/tmp/a.txt", "content": "hi"});
        assert!(enforce_tool_policy(&ro, "fs_write", &mut a).is_err());

        let mut b = json!({"path": "/tmp/a.txt"});
        assert!(enforce_tool_policy(&ro, "fs_read", &mut b).is_ok());

        let mut c = json!({"action": "open", "url": "https://example.com"});
        assert!(enforce_tool_policy(&ro, "browser_tabs", &mut c).is_err());

        let mut d = json!({"action": "list"});
        assert!(enforce_tool_policy(&ro, "browser_tabs", &mut d).is_ok());
    }

    #[test]
    fn policy_path_allowlist_and_denylist_and_depth_cap() {
        let mut perms = PermissionSet::from_preset("full");
        perms.allowed_paths = vec!["/tmp/workspace".to_string()];
        perms.denied_paths = vec!["/tmp/workspace/secrets".to_string()];
        perms.max_fs_depth = 2;

        let mut ok_args = json!({"path": "/tmp/workspace/app", "depth": 6});
        assert!(enforce_tool_policy(&perms, "fs_list", &mut ok_args).is_ok());
        assert_eq!(ok_args["depth"], json!(2));

        let mut denied_args = json!({"path": "/tmp/workspace/secrets/key.pem"});
        assert!(enforce_tool_policy(&perms, "fs_read", &mut denied_args).is_err());

        let mut outside_args = json!({"path": "/tmp/other/.bashrc"});
        assert!(enforce_tool_policy(&perms, "fs_read", &mut outside_args).is_err());
    }

    #[test]
    fn policy_rejects_dotdot_traversal() {
        let mut perms = PermissionSet::from_preset("full");
        perms.allowed_paths = vec!["/tmp/workspace".to_string()];
        perms.denied_paths = vec!["/tmp/workspace/secrets".to_string()];

        let mut escape_allowed = json!({"path": "/tmp/workspace/../etc/passwd"});
        assert!(enforce_tool_policy(&perms, "fs_read", &mut escape_allowed).is_err());

        let mut enter_denied = json!({"path": "/tmp/workspace/app/../secrets/key.pem"});
        assert!(enforce_tool_policy(&perms, "fs_read", &mut enter_denied).is_err());
    }

    #[test]
    fn path_matches_ct_rejects_empty_target() {
        assert!(!path_matches_ct("/anything", ""));
        assert!(!path_matches_ct("/anything", "/"));
        assert!(!path_matches_ct("/anything", "///"));
        assert!(!path_matches_ct("/", "/"));
    }

    #[test]
    fn secret_path_generation_has_high_entropy() {
        let p1 = generate_secret_path();
        let p2 = generate_secret_path();
        assert!(p1.starts_with("/mcp-"));
        assert!(p1.len() >= 53);
        assert_ne!(p1, p2);
    }
}
