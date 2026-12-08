use crate::guard;
use anyhow::{anyhow, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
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

pub const AGENT_COLOR_PALETTE: &[&str] = &[
    "#38bdf8", // Sky
    "#10b981", // Emerald
    "#a78bfa", // Violet
    "#f59e0b", // Amber
    "#f43f5e", // Rose
    "#06b6d4", // Cyan
    "#fb923c", // Orange
    "#ec4899", // Pink
];

fn default_primary_color() -> String {
    AGENT_COLOR_PALETTE[0].to_string()
}

fn default_primary_name() -> String {
    "Primary".to_string()
}

fn default_agent_color() -> String {
    AGENT_COLOR_PALETTE[1].to_string()
}

pub fn sanitize_hex_color(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() == 7
        && trimmed.starts_with('#')
        && trimmed[1..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        trimmed.to_ascii_lowercase()
    } else {
        fallback.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisualIndicatorConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_primary_color")]
    pub primary_color: String,
    #[serde(default = "default_primary_name")]
    pub primary_name: String,
    #[serde(default = "default_true")]
    pub show_tab_groups: bool,
    #[serde(default = "default_true")]
    pub show_cursor: bool,
    #[serde(default = "default_true")]
    pub show_border: bool,
}

impl Default for VisualIndicatorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            primary_color: default_primary_color(),
            primary_name: default_primary_name(),
            show_tab_groups: true,
            show_cursor: true,
            show_border: true,
        }
    }
}

impl VisualIndicatorConfig {
    pub fn normalize(&mut self) {
        self.primary_color = sanitize_hex_color(&self.primary_color, AGENT_COLOR_PALETTE[0]);
        if self.primary_name.trim().is_empty() {
            self.primary_name = default_primary_name();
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
    #[serde(default = "default_agent_color")]
    pub color: String,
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
    pub public_base_url: Option<String>,
    #[serde(default)]
    pub visual_indicators: VisualIndicatorConfig,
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
            public_base_url: None,
            visual_indicators: VisualIndicatorConfig::default(),
            global: PermissionSet::default(),
            agents: Vec::new(),
        }
    }
}

impl PolicyConfig {
    pub fn normalize(&mut self) {
        if let Some(ref mut u) = self.public_base_url {
            let trimmed = u.trim().trim_end_matches('/').to_string();
            if trimmed.is_empty()
                || (!trimmed.starts_with("http://") && !trimmed.starts_with("https://"))
            {
                self.public_base_url = None;
            } else {
                *u = trimmed;
            }
        }
        self.visual_indicators.normalize();
        self.global.normalize();
        for (idx, a) in self.agents.iter_mut().enumerate() {
            let fallback = AGENT_COLOR_PALETTE[(idx + 1) % AGENT_COLOR_PALETTE.len()];
            a.color = sanitize_hex_color(&a.color, fallback);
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
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        if let Err(e) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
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

    pub fn effective_base_url(&self, fallback: &str) -> String {
        let cfg = self.snapshot();
        if let Some(u) = cfg.public_base_url {
            let trimmed = u.trim().trim_end_matches('/');
            if !trimmed.is_empty()
                && (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
            {
                return trimmed.to_string();
            }
        }
        fallback.trim_end_matches('/').to_string()
    }

    pub fn visual_identity(&self, agent_id: Option<&str>) -> Value {
        let cfg = self.snapshot();
        let vi = &cfg.visual_indicators;
        let (id, name, color) = match agent_id {
            Some(aid) => {
                if let Some(a) = cfg.agents.iter().find(|x| x.id == aid) {
                    (a.id.clone(), a.name.clone(), a.color.clone())
                } else {
                    (aid.to_string(), aid.to_string(), vi.primary_color.clone())
                }
            }
            None => (
                "primary".to_string(),
                vi.primary_name.clone(),
                vi.primary_color.clone(),
            ),
        };
        json!({
            "id": id,
            "name": name,
            "color": color,
            "enabled": vi.enabled,
            "show_tab_groups": vi.show_tab_groups,
            "show_cursor": vi.show_cursor,
            "show_border": vi.show_border,
        })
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
        self.create_agent_with_color(
            name,
            preset,
            enable_seat,
            enable_monitor,
            mon_width,
            mon_height,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_agent_with_color(
        &self,
        name: String,
        preset: String,
        enable_seat: bool,
        enable_monitor: bool,
        mon_width: u32,
        mon_height: u32,
        color: Option<String>,
    ) -> Result<AgentProfile> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(anyhow!("agent name cannot be empty"));
        }
        if clean_name.len() > 128 {
            return Err(anyhow!("agent name cannot exceed 128 characters"));
        }
        if !matches!(preset.as_str(), "full" | "coder" | "browser" | "readonly") {
            return Err(anyhow!(
                "unknown preset '{preset}'; expected one of: full, coder, browser, readonly"
            ));
        }
        let short_id = uuid::Uuid::new_v4().simple().to_string()[..8].to_string();
        let slug: String = clean_name
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .take(32)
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

        let default_color = AGENT_COLOR_PALETTE[(cfg.agents.len() + 1) % AGENT_COLOR_PALETTE.len()];
        let chosen_color = color
            .as_deref()
            .map(|c| sanitize_hex_color(c, default_color))
            .unwrap_or_else(|| default_color.to_string());

        let agent = AgentProfile {
            id,
            name: clean_name.to_string(),
            enabled: true,
            secret_path: generate_secret_path(),
            created_at: Utc::now().to_rfc3339(),
            preset: preset.clone(),
            color: chosen_color,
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

    pub fn update_agent(
        &self,
        agent_id: &str,
        name: Option<String>,
        color: Option<String>,
        enabled: Option<bool>,
    ) -> Result<Option<AgentProfile>> {
        if let Some(ref raw_name) = name {
            let trimmed = raw_name.trim();
            if trimmed.is_empty() {
                return Err(anyhow!("agent name cannot be empty"));
            }
            if trimmed.len() > 128 {
                return Err(anyhow!("agent name cannot exceed 128 characters"));
            }
        }
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = self.snapshot();
        let Some(agent) = cfg.agents.iter_mut().find(|a| a.id == agent_id) else {
            return Ok(None);
        };
        if let Some(raw_name) = name {
            agent.name = raw_name.trim().to_string();
        }
        if let Some(raw_color) = color {
            let fallback = agent.color.clone();
            agent.color = sanitize_hex_color(&raw_color, &fallback);
        }
        if let Some(en) = enabled {
            agent.enabled = en;
        }
        let updated = agent.clone();
        self.save_config_locked(cfg)?;
        drop(_guard);
        guard::log_audit(
            "agent_updated",
            json!({
                "id": updated.id,
                "name": updated.name,
                "color": updated.color,
                "enabled": updated.enabled
            }),
        );
        Ok(Some(updated))
    }

    pub fn rotate_agent_secret(&self, agent_id: &str) -> Result<Option<AgentProfile>> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = self.snapshot();
        let Some(agent) = cfg.agents.iter_mut().find(|a| a.id == agent_id) else {
            return Ok(None);
        };
        agent.secret_path = generate_secret_path();
        let updated = agent.clone();
        self.save_config_locked(cfg)?;
        drop(_guard);
        guard::log_audit(
            "agent_secret_rotated",
            json!({
                "id": updated.id,
                "name": updated.name
            }),
        );
        Ok(Some(updated))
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

fn normalize_path_slashes_and_case(raw_str: &str, case_insensitive: bool) -> String {
    let s = raw_str.replace('\\', "/");
    let stripped = s
        .strip_prefix("//?/")
        .or_else(|| s.strip_prefix("//./"))
        .unwrap_or(&s);
    let trimmed = stripped.trim_end_matches('/');
    let out = if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    };
    if case_insensitive {
        out.to_ascii_lowercase()
    } else {
        out
    }
}

fn norm_path_str(raw: &str) -> Result<String, &'static str> {
    let expanded = crate::fs_ops::expand_path(raw);
    let expanded_str = expanded.to_string_lossy();
    let resolved = crate::guard::resolve_canonical_path(&expanded_str)?;
    let resolved_str = resolved.to_string_lossy();
    Ok(normalize_path_slashes_and_case(
        &resolved_str,
        cfg!(windows),
    ))
}

fn path_within(target: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return target.starts_with('/');
    }
    target == prefix || target.starts_with(&format!("{prefix}/"))
}

pub(crate) fn check_path_scope(perms: &PermissionSet, raw_path: &str) -> Result<(), String> {
    if raw_path.contains('\0') {
        return Err("Policy denied path containing NUL byte".to_string());
    }
    let target = norm_path_str(raw_path)
        .map_err(|reason| format!("Policy denied path '{raw_path}' ({reason})"))?;
    for denied in &perms.denied_paths {
        let d = norm_path_str(denied).map_err(|reason| {
            format!(
                "Policy denied path '{raw_path}' (invalid denied_paths entry '{denied}': {reason})"
            )
        })?;
        if path_within(&target, &d) {
            return Err(format!(
                "Policy denied path '{raw_path}' (matches denied prefix '{denied}')"
            ));
        }
    }
    if !perms.allowed_paths.is_empty() {
        let mut ok = false;
        for allowed in &perms.allowed_paths {
            if let Ok(a) = norm_path_str(allowed) {
                if path_within(&target, &a) {
                    ok = true;
                    break;
                }
            }
        }
        if !ok {
            return Err(format!(
                "Policy denied path '{raw_path}' (outside allowed_paths)"
            ));
        }
    }
    Ok(())
}

fn check_path_scope_ctx(
    perms: &PermissionSet,
    raw_path: &str,
    allow_batch_template: bool,
) -> Result<(), String> {
    if allow_batch_template && raw_path.contains("${{") {
        return Ok(());
    }
    check_path_scope(perms, raw_path)
}

/// Enforce policy permissions on a single tool call, optionally clamping depth or injecting defaults.
pub fn enforce_tool_policy(
    perms: &PermissionSet,
    tool: &str,
    args: &mut Value,
) -> Result<(), String> {
    enforce_tool_policy_inner(perms, tool, args, false)
}

fn enforce_tool_policy_inner(
    perms: &PermissionSet,
    tool: &str,
    args: &mut Value,
    in_batch: bool,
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
            "fs_edit" => {
                args.get("rollback_id").is_none()
                    && args
                        .get("dry_run")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
            }
            _ => false,
        };
        if !allowed_ro {
            return Err(format!(
                "Policy blocked: tool '{tool}' is restricted to READ_ONLY"
            ));
        }
    }

    // Enforce nested calls inside `batch` up front (fail-closed)
    if tool == "batch" {
        if let Some(calls) = args.get_mut("calls").and_then(|v| v.as_array_mut()) {
            for (idx, call) in calls.iter_mut().enumerate() {
                let sub_tool = call
                    .get("tool")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if sub_tool == "batch" {
                    return Err(format!(
                        "Policy blocked: nested 'batch' call at calls[{idx}] is not allowed"
                    ));
                }
                if !sub_tool.is_empty() {
                    let capped_perms;
                    let sub_perms = if level == ToolLevel::ReadOnly
                        && perms.level_for(&sub_tool) != ToolLevel::Off
                    {
                        let mut p = perms.clone();
                        p.tools.insert(sub_tool.clone(), ToolLevel::ReadOnly);
                        capped_perms = p;
                        &capped_perms
                    } else {
                        perms
                    };
                    if let Some(sub_args) = call.get_mut("args") {
                        enforce_tool_policy_inner(sub_perms, &sub_tool, sub_args, true)
                            .map_err(|e| format!("batch calls[{idx}] ({sub_tool}): {e}"))?;
                    } else {
                        let mut empty = json!({});
                        enforce_tool_policy_inner(sub_perms, &sub_tool, &mut empty, true)
                            .map_err(|e| format!("batch calls[{idx}] ({sub_tool}): {e}"))?;
                    }
                }
            }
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
            check_path_scope_ctx(perms, p, in_batch)?;
        } else if matches!(tool, "fs_search" | "fs_list") {
            check_path_scope_ctx(perms, ".", in_batch)?;
        }
        if let Some(dest) = args.get("destination").and_then(|v| v.as_str()) {
            check_path_scope_ctx(perms, dest, in_batch)?;
        }
        if let Some(paths) = args.get("paths").and_then(|v| v.as_array()) {
            for item in paths {
                if let Some(p) = item.as_str() {
                    check_path_scope_ctx(perms, p, in_batch)?;
                }
            }
        }
        if let Some(edits) = args.get("edits").and_then(|v| v.as_array()) {
            for item in edits {
                if let Some(p) = item.get("path").and_then(|v| v.as_str()) {
                    check_path_scope_ctx(perms, p, in_batch)?;
                }
            }
        }
    }
    if tool == "browser_inspect" {
        if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
            check_path_scope_ctx(perms, p, in_batch)?;
        }
    }
    if matches!(tool, "shell_exec" | "pty_start") {
        if let Some(cwd) = args.get("cwd").and_then(|v| v.as_str()) {
            check_path_scope_ctx(perms, cwd, in_batch)?;
        }
    }
    for key in [
        "output_path",
        "image_path",
        "file_path",
        "screenshot_out_file",
    ] {
        if let Some(p) = args.get(key).and_then(|v| v.as_str()) {
            check_path_scope_ctx(perms, p, in_batch)?;
        }
    }
    if let Some(params) = args.get("params").and_then(|v| v.as_object()) {
        for key in [
            "path",
            "destination",
            "output_path",
            "image_path",
            "file_path",
            "screenshot_out_file",
        ] {
            if let Some(p) = params.get(key).and_then(|v| v.as_str()) {
                check_path_scope_ctx(perms, p, in_batch)?;
            }
        }
    }
    if let Some(files) = args.get("files").and_then(|v| v.as_array()) {
        for item in files {
            if let Some(p) = item.as_str() {
                check_path_scope_ctx(perms, p, in_batch)?;
            }
        }
    }
    if let Some(steps) = args.get("steps").and_then(|v| v.as_array()) {
        for step in steps {
            if let Some(files) = step.get("files").and_then(|v| v.as_array()) {
                for item in files {
                    if let Some(p) = item.as_str() {
                        check_path_scope_ctx(perms, p, in_batch)?;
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

    #[test]
    fn policy_enforces_nested_batch_calls() {
        let mut ro = PermissionSet::from_preset("readonly");
        ro.allowed_paths = vec!["/tmp/workspace".to_string()];

        // Nested batch is blocked
        let mut nested_batch = json!({
            "calls": [{"tool": "batch", "args": {"calls": []}}]
        });
        assert!(enforce_tool_policy(&ro, "batch", &mut nested_batch).is_err());

        // Disabled sub-tool inside batch is blocked upfront
        let mut write_in_batch = json!({
            "calls": [{"tool": "fs_write", "args": {"path": "/tmp/workspace/a.txt", "content": "x"}}]
        });
        assert!(enforce_tool_policy(&ro, "batch", &mut write_in_batch).is_err());

        // Path scope inside batch is enforced upfront
        let mut outside_in_batch = json!({
            "calls": [{"tool": "fs_read", "args": {"path": "/etc/passwd"}}]
        });
        assert!(enforce_tool_policy(&ro, "batch", &mut outside_in_batch).is_err());

        // Read-only batch caps even Full sub-tools to ReadOnly
        let mut custom = PermissionSet::from_preset("full");
        custom.tools.insert("batch".into(), ToolLevel::ReadOnly);
        let mut mutating_in_ro_batch = json!({
            "calls": [{"tool": "fs_write", "args": {"path": "/tmp/a.txt", "content": "x"}}]
        });
        assert!(enforce_tool_policy(&custom, "batch", &mut mutating_in_ro_batch).is_err());

        // Valid read + template interpolation passes batch pre-flight
        let mut ok_batch = json!({
            "calls": [
                {"id": "s1", "tool": "fs_list", "args": {"path": "/tmp/workspace", "depth": 9}},
                {"id": "s2", "tool": "fs_read", "args": {"path": "${{steps.s1.first_file}}"}}
            ]
        });
        assert!(enforce_tool_policy(&ro, "batch", &mut ok_batch).is_ok());
        assert_eq!(ok_batch["calls"][0]["args"]["depth"], json!(4));
    }

    #[test]
    fn policy_enforces_fs_edit_multifile_and_readonly_rollback_guard() {
        let mut perms = PermissionSet::from_preset("full");
        perms.allowed_paths = vec!["/tmp/workspace".to_string()];
        perms.denied_paths = vec!["/tmp/workspace/secrets".to_string()];

        let mut bad_multi = json!({
            "edits": [
                {"path": "/tmp/workspace/ok.txt", "old_string": "a", "new_string": "b"},
                {"path": "/tmp/workspace/secrets/env", "old_string": "a", "new_string": "b"}
            ]
        });
        assert!(enforce_tool_policy(&perms, "fs_edit", &mut bad_multi).is_err());

        let mut escape_multi = json!({
            "edits": [
                {"path": "/tmp/workspace/ok.txt", "old_string": "a", "new_string": "b"},
                {"path": "/etc/hosts", "old_string": "a", "new_string": "b"}
            ]
        });
        assert!(enforce_tool_policy(&perms, "fs_edit", &mut escape_multi).is_err());

        // ReadOnly fs_edit allows dry_run without rollback_id, blocks dry_run + rollback_id
        let mut ro_edit = PermissionSet::from_preset("readonly");
        ro_edit.tools.insert("fs_edit".into(), ToolLevel::ReadOnly);
        let mut dry = json!({"path": "/tmp/a.txt", "dry_run": true});
        assert!(enforce_tool_policy(&ro_edit, "fs_edit", &mut dry).is_ok());
        let mut rollback_bypass = json!({"dry_run": true, "rollback_id": "rb-deadbeef"});
        assert!(enforce_tool_policy(&ro_edit, "fs_edit", &mut rollback_bypass).is_err());
    }

    #[test]
    fn policy_enforces_fs_write_move_destination_and_browser_inspect_pdf_and_root_scope() {
        let mut perms = PermissionSet::from_preset("full");
        perms.allowed_paths = vec!["/tmp/workspace".to_string()];
        perms.denied_paths = vec!["/tmp/workspace/secrets".to_string()];

        // fs_write move/rename destination outside allowed_paths or inside denied_paths
        let mut move_out = json!({
            "action": "move",
            "path": "/tmp/workspace/a.txt",
            "destination": "/tmp/outside.txt"
        });
        assert!(enforce_tool_policy(&perms, "fs_write", &mut move_out).is_err());

        let mut rename_denied = json!({
            "action": "rename",
            "path": "/tmp/workspace/a.txt",
            "destination": "/tmp/workspace/secrets/a.txt"
        });
        assert!(enforce_tool_policy(&perms, "fs_write", &mut rename_denied).is_err());

        let mut move_ok = json!({
            "action": "move",
            "path": "/tmp/workspace/a.txt",
            "destination": "/tmp/workspace/b.txt"
        });
        assert!(enforce_tool_policy(&perms, "fs_write", &mut move_ok).is_ok());

        // browser_inspect mode=pdf checks output_path and path
        let mut pdf_out = json!({"mode": "pdf", "output_path": "/tmp/outside.pdf"});
        assert!(enforce_tool_policy(&perms, "browser_inspect", &mut pdf_out).is_err());
        let mut pdf_path = json!({"mode": "pdf", "path": "/tmp/outside.pdf"});
        assert!(enforce_tool_policy(&perms, "browser_inspect", &mut pdf_path).is_err());
        let mut pdf_ok = json!({"mode": "pdf", "output_path": "/tmp/workspace/out.pdf"});
        assert!(enforce_tool_policy(&perms, "browser_inspect", &mut pdf_ok).is_ok());

        // ReadOnly blocks browser_inspect mode=pdf
        let ro = PermissionSet::from_preset("readonly");
        let mut pdf_ro = json!({"mode": "pdf", "output_path": "/tmp/workspace/out.pdf"});
        assert!(enforce_tool_policy(&ro, "browser_inspect", &mut pdf_ro).is_err());

        // Omitted path on fs_list/fs_search checks CWD against allowed_paths
        let mut no_path_list = json!({});
        assert!(enforce_tool_policy(&perms, "fs_list", &mut no_path_list).is_err());

        // Root "/" in denied_paths blocks all paths, and NUL byte is rejected
        let mut deny_all = PermissionSet::from_preset("full");
        deny_all.denied_paths = vec!["/".to_string()];
        let mut any_file = json!({"path": "/tmp/anything"});
        assert!(enforce_tool_policy(&deny_all, "fs_read", &mut any_file).is_err());

        let mut nul_path = json!({"path": "/tmp/workspace/a\0b"});
        assert!(enforce_tool_policy(&perms, "fs_read", &mut nul_path).is_err());
    }

    #[test]
    fn policy_agent_capability_revocation_and_concurrent_hot_reload() {
        let tmp_path = std::env::temp_dir().join(format!(
            "mini_mcp_policy_test_{}.json",
            uuid::Uuid::new_v4().simple()
        ));
        let store = PolicyStore::load_from(tmp_path.clone());
        let primary = "/mcp-primary-secret-0000000000000000000000000000000000";

        // Unknown preset must be rejected rather than silently escalating to Full
        assert!(store
            .create_agent(
                "Bad Preset".into(),
                "read_only".into(),
                false,
                false,
                1920,
                1080
            )
            .is_err());

        let agent = store
            .create_agent(
                "Audit Agent".into(),
                "readonly".into(),
                false,
                false,
                1920,
                1080,
            )
            .expect("create agent");
        assert!(store
            .resolve_for_request(&agent.secret_path, primary)
            .is_some());

        // Disabling agent revokes its capability URL immediately
        let mut cfg = store.snapshot();
        cfg.agents[0].enabled = false;
        store.save_config(cfg).expect("save disabled");
        assert!(store
            .resolve_for_request(&agent.secret_path, primary)
            .is_none());

        // Deleting agent removes and revokes it permanently
        assert!(store.delete_agent(&agent.id).expect("delete agent"));
        assert!(!store.delete_agent(&agent.id).expect("delete missing"));
        assert!(store
            .resolve_for_request(&agent.secret_path, primary)
            .is_none());

        // Concurrent save + reload stress test: must never panic or corrupt policy.json
        let s1 = store.clone();
        let s2 = store.clone();
        let h1 = std::thread::spawn(move || {
            for i in 0..15 {
                let mut c = s1.snapshot();
                c.global.max_fs_depth = (i % 10) + 1;
                s1.save_config(c).expect("concurrent save");
            }
        });
        let h2 = std::thread::spawn(move || {
            for _ in 0..15 {
                s2.reload().expect("concurrent reload");
            }
        });
        h1.join().unwrap();
        h2.join().unwrap();
        assert!(store.reload().is_ok());

        let _ = fs::remove_file(&tmp_path);
    }

    #[test]
    fn policy_windows_verbatim_prefix_and_case_folding() {
        assert_eq!(
            normalize_path_slashes_and_case(r"\\?\C:\Users\Joel\Work\", true),
            "c:/users/joel/work"
        );
        assert_eq!(
            normalize_path_slashes_and_case(r"\\.\C:\Program Files\App", true),
            "c:/program files/app"
        );
        assert_eq!(
            normalize_path_slashes_and_case(r"\\?\C:\Users\Joel\Work\", false),
            "C:/Users/Joel/Work"
        );
        let denied = normalize_path_slashes_and_case(r"C:\Workspace\Secrets", true);
        let target = normalize_path_slashes_and_case(r"\\?\c:\workspace\SECRETS\key.pem", true);
        assert!(path_within(&target, &denied));
    }
}
