mod eval;
mod isolation;

use crate::guard;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub(crate) use eval::check_path_scope;
pub use eval::enforce_tool_policy;
use eval::path_matches_ct;
#[cfg(test)]
use eval::{normalize_path_slashes_and_case, path_within};

pub use isolation::AGENT_COLOR_PALETTE;
use isolation::{
    default_agent_color, default_mon_offset_x, provision_input_seat, provision_virtual_monitor,
    sanitize_hex_color, teardown_input_seat, teardown_virtual_monitor, InputSeatConfig,
    VirtualMonitorConfig, VisualIndicatorConfig,
};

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
                "screen" => match t {
                    "desktop_observe" => ToolLevel::ReadOnly,
                    _ => ToolLevel::Off,
                },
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
            allow_network_fetch: preset != "screen",
            default_browser_profile: if preset == "browser" {
                "agent".to_string()
            } else {
                "auto".to_string()
            },
        }
    }

    pub fn level_for(&self, tool: &str) -> ToolLevel {
        self.tools.get(tool).copied().unwrap_or(ToolLevel::Off)
    }

    pub fn capped_to_read_only(&self) -> Self {
        let mut capped = self.clone();
        for level in capped.tools.values_mut() {
            if *level != ToolLevel::Off {
                *level = ToolLevel::ReadOnly;
            }
        }
        capped
    }

    fn normalize(&mut self) {
        self.normalize_for_preset("full");
    }

    fn normalize_for_preset(&mut self, preset: &str) {
        let preset_defaults = Self::from_preset(preset);
        for &t in ALL_TOOLS {
            let default_level = preset_defaults
                .tools
                .get(t)
                .copied()
                .unwrap_or(ToolLevel::Off);
            self.tools.entry(t.to_string()).or_insert(default_level);
        }
        self.max_fs_depth = self.max_fs_depth.clamp(1, 6);
        if !matches!(
            self.default_browser_profile.as_str(),
            "auto" | "agent" | "user"
        ) {
            self.default_browser_profile = "auto".to_string();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentProfile {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub secret_path: String,
    #[allow(dead_code)]
    created_at: String,
    pub preset: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_remote: Option<bool>,
    #[serde(default = "default_agent_color")]
    color: String,
    pub permissions: PermissionSet,
    #[serde(default)]
    input_seat: InputSeatConfig,
    #[serde(default)]
    virtual_monitor: VirtualMonitorConfig,
}

/// Optional setup choices supplied together, before an agent becomes reachable.
#[derive(Default, Deserialize)]
pub struct AgentSetup {
    pub app_id: Option<String>,
    pub use_remote: Option<bool>,
    pub permissions: Option<PermissionSet>,
}

impl AgentProfile {
    /// Returns `(input_seat_status, virtual_monitor_status)` for display without
    /// exposing internal X11 isolation configuration structs.
    pub fn isolation_summary(&self) -> (&str, &str) {
        (&self.input_seat.status, &self.virtual_monitor.status)
    }

    #[cfg(test)]
    pub fn test_fixture(id: &str, name: &str, secret_path: &str, enabled: bool) -> Self {
        Self {
            id: id.to_string(),
            name: name.to_string(),
            enabled,
            secret_path: secret_path.to_string(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            preset: "full".to_string(),
            app_id: None,
            use_remote: None,
            color: default_agent_color(),
            permissions: PermissionSet::default(),
            input_seat: InputSeatConfig::default(),
            virtual_monitor: VirtualMonitorConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutoUpdateConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_update_channel")]
    pub channel: String,
    #[serde(default = "default_check_interval_hours")]
    pub check_interval_hours: u32,
    #[serde(default = "default_true")]
    pub auto_reload_extension: bool,
    #[serde(default)]
    pub extension_dir: Option<String>,
}

fn default_update_channel() -> String {
    "stable".to_string()
}

fn default_check_interval_hours() -> u32 {
    24
}

impl Default for AutoUpdateConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            channel: default_update_channel(),
            check_interval_hours: default_check_interval_hours(),
            auto_reload_extension: true,
            extension_dir: None,
        }
    }
}

impl AutoUpdateConfig {
    pub(crate) fn normalize(&mut self) {
        self.check_interval_hours = self.check_interval_hours.clamp(1, 168);
        let ch = self.channel.trim().to_ascii_lowercase();
        self.channel = if ch == "prerelease" {
            "prerelease".to_string()
        } else {
            "stable".to_string()
        };
        if let Some(ref mut dir) = self.extension_dir {
            let trimmed = dir.trim().to_string();
            if trimmed.is_empty() {
                self.extension_dir = None;
            } else {
                *dir = trimmed;
            }
        }
    }
}

/// Parameters for creating a new agent profile.
pub struct CreateAgentParams {
    pub name: String,
    pub preset: String,
    pub enable_seat: bool,
    pub enable_monitor: bool,
    pub mon_width: u32,
    pub mon_height: u32,
    pub color: Option<String>,
    pub setup: AgentSetup,
}

impl CreateAgentParams {
    pub fn new(name: impl Into<String>, preset: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            preset: preset.into(),
            enable_seat: false,
            enable_monitor: false,
            mon_width: 1920,
            mon_height: 1080,
            color: None,
            setup: AgentSetup::default(),
        }
    }
}

/// Summary of the primary link metadata returned by primary lifecycle updates.
#[derive(Debug, Clone, Serialize)]
pub struct PrimaryAgentSummary {
    pub id: String,
    pub name: String,
    pub color: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default = "default_schema_version")]
    #[allow(dead_code)]
    version: u32,
    #[serde(default = "default_true")]
    pub primary_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_secret_path: Option<String>,
    #[serde(default)]
    pub public_base_url: Option<String>,
    #[serde(default)]
    visual_indicators: VisualIndicatorConfig,
    #[serde(default)]
    pub auto_update: AutoUpdateConfig,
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
            primary_enabled: true,
            primary_secret_path: None,
            public_base_url: None,
            visual_indicators: VisualIndicatorConfig::default(),
            auto_update: AutoUpdateConfig::default(),
            global: PermissionSet::default(),
            agents: Vec::new(),
        }
    }
}

impl PolicyConfig {
    /// An opaque comparison tag, not a credential. Older clients can still omit If-Match.
    pub fn revision(&self) -> String {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut hash = DefaultHasher::new();
        serde_json::to_vec(self).unwrap_or_default().hash(&mut hash);
        format!("{:016x}", hash.finish())
    }

    fn normalize(&mut self) {
        if let Some(ref mut sp) = self.primary_secret_path {
            let trimmed = sp.trim().trim_end_matches('/');
            if trimmed.len() <= 1 || !trimmed.starts_with('/') {
                self.primary_secret_path = None;
            } else {
                *sp = trimmed.to_string();
            }
        }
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
        self.auto_update.normalize();
        self.global.normalize();
        for (idx, a) in self.agents.iter_mut().enumerate() {
            let fallback = AGENT_COLOR_PALETTE[(idx + 1) % AGENT_COLOR_PALETTE.len()];
            a.color = sanitize_hex_color(&a.color, fallback);
            a.permissions.normalize_for_preset(&a.preset);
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
        {
            use std::io::Write;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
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

    pub fn save_if_current(
        &self,
        mut cfg: PolicyConfig,
        revision: Option<&str>,
    ) -> Result<Option<PolicyConfig>> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.snapshot();
        if revision.is_some_and(|tag| tag != current.revision()) {
            return Ok(None);
        }
        if cfg.primary_secret_path.is_none() {
            cfg.primary_secret_path = current.primary_secret_path;
        }
        self.save_config_locked(cfg).map(Some)
    }

    pub fn effective_primary_secret_path(&self, fallback: &str) -> String {
        let cfg = self.inner.read().unwrap_or_else(|e| e.into_inner());
        cfg.primary_secret_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(fallback)
            .to_string()
    }

    /// Resolve which agent's PermissionSet applies to `req_path` using constant-time path matching.
    /// Returns `Some((agent_id, permissions))` if `req_path` matches the primary secret path (when
    /// enabled) or any enabled agent's secret path.
    pub fn resolve_for_request(
        &self,
        req_path: &str,
        primary_secret_path: &str,
    ) -> Option<(String, PermissionSet)> {
        let cfg = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let effective_primary = cfg
            .primary_secret_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(primary_secret_path);
        if cfg.primary_enabled && path_matches_ct(req_path, effective_primary) {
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
            "on_finish": vi.on_finish,
        })
    }

    pub fn create_agent(&self, params: CreateAgentParams) -> Result<AgentProfile> {
        let CreateAgentParams {
            name,
            preset,
            enable_seat,
            enable_monitor,
            mon_width,
            mon_height,
            color,
            setup,
        } = params;
        if setup.app_id.as_ref().is_some_and(|s| {
            s.is_empty()
                || s.len() > 64
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }) {
            return Err(anyhow!("invalid app identifier"));
        }
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(anyhow!("agent name cannot be empty"));
        }
        if clean_name.chars().count() > 128 {
            return Err(anyhow!("agent name cannot exceed 128 characters"));
        }
        if !matches!(
            preset.as_str(),
            "full" | "coder" | "browser" | "readonly" | "screen"
        ) {
            return Err(anyhow!(
                "unknown preset '{preset}'; expected one of: full, coder, browser, readonly, screen"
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
            created_at: crate::time_util::now_rfc3339(),
            preset: preset.clone(),
            color: chosen_color,
            app_id: setup.app_id,
            use_remote: setup.use_remote,
            permissions: setup
                .permissions
                .unwrap_or_else(|| PermissionSet::from_preset(&preset)),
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
        use_remote: Option<bool>,
    ) -> Result<Option<AgentProfile>> {
        if let Some(ref raw_name) = name {
            let trimmed = raw_name.trim();
            if trimmed.is_empty() {
                return Err(anyhow!("agent name cannot be empty"));
            }
            if trimmed.chars().count() > 128 {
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
        if let Some(remote) = use_remote {
            agent.use_remote = Some(remote);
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
                "enabled": updated.enabled,
                "use_remote": updated.use_remote
            }),
        );
        Ok(Some(updated))
    }

    pub fn update_primary_agent(
        &self,
        name: Option<String>,
        color: Option<String>,
        enabled: Option<bool>,
    ) -> Result<PrimaryAgentSummary> {
        if let Some(ref raw_name) = name {
            let trimmed = raw_name.trim();
            if trimmed.is_empty() {
                return Err(anyhow!("agent name cannot be empty"));
            }
            if trimmed.chars().count() > 128 {
                return Err(anyhow!("agent name cannot exceed 128 characters"));
            }
        }
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = self.snapshot();
        if let Some(raw_name) = name {
            cfg.visual_indicators.primary_name = raw_name.trim().to_string();
        }
        if let Some(raw_color) = color {
            let fallback = cfg.visual_indicators.primary_color.clone();
            cfg.visual_indicators.primary_color = sanitize_hex_color(&raw_color, &fallback);
        }
        if let Some(en) = enabled {
            cfg.primary_enabled = en;
        }
        let saved = self.save_config_locked(cfg)?;
        drop(_guard);
        let summary = PrimaryAgentSummary {
            id: "primary".to_string(),
            name: saved.visual_indicators.primary_name.clone(),
            color: saved.visual_indicators.primary_color.clone(),
            enabled: saved.primary_enabled,
        };
        guard::log_audit(
            "agent_updated",
            json!({
                "id": "primary",
                "name": summary.name,
                "color": summary.color,
                "enabled": summary.enabled
            }),
        );
        Ok(summary)
    }

    pub fn rotate_primary_secret(&self) -> Result<String> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = self.snapshot();
        let new_secret = generate_secret_path();
        cfg.primary_secret_path = Some(new_secret.clone());
        let name = cfg.visual_indicators.primary_name.clone();
        self.save_config_locked(cfg)?;
        drop(_guard);
        guard::log_audit(
            "agent_secret_rotated",
            json!({
                "id": "primary",
                "name": name
            }),
        );
        Ok(new_secret)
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

#[cfg(test)]
#[path = "../policy_tests.rs"]
mod tests;
