mod eval;
mod io;
mod isolation;
mod persist;

use crate::guard;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub(crate) use eval::check_path_scope;
pub use eval::enforce_tool_policy;
#[cfg(test)]
use eval::{normalize_path_slashes_and_case, path_matches_ct, path_within};
#[cfg(test)]
use serde_json::json;
#[cfg(test)]
use std::fs;

pub use isolation::AGENT_COLOR_PALETTE;
use isolation::{
    default_agent_color, sanitize_hex_color, InputSeatConfig, VirtualMonitorConfig,
    VisualIndicatorConfig,
};

pub use persist::PolicyStore;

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

pub const KNOWN_PRESETS: &[&str] = &[
    "full",
    "coder",
    "browser",
    "browser-desktop",
    "readonly",
    "screen",
];

pub fn is_known_preset(preset: &str) -> bool {
    KNOWN_PRESETS.contains(&preset)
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
            let lvl =
                match preset {
                    "screen" => match t {
                        "desktop_observe" => ToolLevel::ReadOnly,
                        _ => ToolLevel::Off,
                    },
                    "readonly" => match t {
                        "about_this_machine" | "system_info" | "fs_read" | "fs_search"
                        | "fs_list" | "browser_snapshot" | "browser_inspect"
                        | "desktop_observe" => ToolLevel::ReadOnly,
                        "browser_tabs" | "pty_manage" | "batch" => ToolLevel::ReadOnly,
                        _ => ToolLevel::Off,
                    },
                    "browser" => match t {
                        "about_this_machine" | "system_info" => ToolLevel::ReadOnly,
                        "browser_tabs" | "browser_snapshot" | "browser_act" | "browser_eval"
                        | "browser_inspect" | "batch" => ToolLevel::Full,
                        _ => ToolLevel::Off,
                    },
                    "browser-desktop" => match t {
                        "about_this_machine" | "system_info" | "fs_read" | "fs_search"
                        | "fs_list" => ToolLevel::ReadOnly,
                        "browser_tabs" | "browser_snapshot" | "browser_act" | "browser_eval"
                        | "browser_inspect" | "desktop_observe" | "desktop_act"
                        | "desktop_clipboard" | "desktop_advanced" | "batch" => ToolLevel::Full,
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
    version: u32,
    #[serde(default = "default_true")]
    pub primary_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_secret_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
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
            listen_port: None,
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

    /// Validate untrusted policy updates before persisting (e.g. `PUT /api/admin/policy`),
    /// checking agent `secret_path` collisions against `fallback_primary_path` when
    /// `self.primary_secret_path` is unset or blank.
    pub fn validate_for_save(&self, fallback_primary_path: Option<&str>) -> Result<(), String> {
        if self.listen_port == Some(0) {
            return Err("invalid listen_port '0': expected 1..=65535".to_string());
        }
        if let Some(raw_url) = self.public_base_url.as_deref() {
            crate::admin_ui::normalize_public_base_url(raw_url)
                .map_err(|e| format!("invalid public_base_url: {e}"))?;
        }
        let mut seen_paths = std::collections::HashSet::new();
        let mut primary_registered = false;
        if let Some(raw_primary) = self.primary_secret_path.as_deref() {
            let trimmed = raw_primary.trim();
            if !trimmed.is_empty() {
                let norm = trimmed.trim_end_matches('/');
                if !is_valid_secret_path(norm) {
                    return Err(format!(
                        "invalid primary_secret_path '{trimmed}': must start with '/', have no whitespace/query/control chars, and not target reserved admin routes"
                    ));
                }
                seen_paths.insert(norm.to_string());
                primary_registered = true;
            }
        }
        if !primary_registered {
            if let Some(fallback) = fallback_primary_path {
                let norm = fallback.trim().trim_end_matches('/');
                if !norm.is_empty() {
                    seen_paths.insert(norm.to_string());
                }
            }
        }
        let mut seen_ids = std::collections::HashSet::new();
        for agent in &self.agents {
            let id = agent.id.trim();
            if id.is_empty()
                || id == "."
                || id == ".."
                || id.contains('/')
                || id.contains('\\')
                || id.contains('?')
                || id.contains('#')
                || id.contains('%')
                || id.chars().any(|c| c.is_whitespace() || c.is_control())
                || id.eq_ignore_ascii_case("primary")
                || id.eq_ignore_ascii_case("global")
            {
                return Err(format!(
                    "invalid agent id '{}': must be non-empty, contain no path/query/control chars or whitespace, and not be 'primary' or 'global'",
                    agent.id
                ));
            }
            if !seen_ids.insert(id.to_ascii_lowercase()) {
                return Err(format!("duplicate agent id '{id}'"));
            }
            let name = agent.name.trim();
            if name.is_empty() {
                return Err(format!("agent '{id}' name cannot be empty"));
            }
            if name.chars().count() > 128 {
                return Err(format!("agent '{id}' name cannot exceed 128 characters"));
            }
            let preset = agent.preset.trim().to_ascii_lowercase();
            if !is_known_preset(&preset) {
                return Err(format!(
                    "agent '{id}' has unknown preset '{preset}'; expected one of: full, coder, browser, browser-desktop, readonly, screen"
                ));
            }
            let sp = agent.secret_path.trim().trim_end_matches('/');
            if !is_valid_secret_path(sp) {
                return Err(format!(
                    "agent '{id}' has invalid secret_path '{}'",
                    agent.secret_path
                ));
            }
            if !seen_paths.insert(sp.to_string()) {
                return Err(format!("duplicate secret_path '{sp}' across policy links"));
            }
            let mon_w = agent.virtual_monitor.width;
            let mon_h = agent.virtual_monitor.height;
            if !(320..=7680).contains(&mon_w) || !(240..=4320).contains(&mon_h) {
                return Err(format!(
                    "agent '{id}' has invalid monitor dimensions {mon_w}x{mon_h}; width must be 320..=7680 and height 240..=4320"
                ));
            }
        }
        Ok(())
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
        if self.listen_port == Some(0) {
            self.listen_port = None;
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
            a.id = a.id.trim().to_string();
            a.name = a.name.trim().to_string();
            a.preset = a.preset.trim().to_ascii_lowercase();
            let sp = a.secret_path.trim().trim_end_matches('/');
            if sp.len() > 1 && sp.starts_with('/') {
                a.secret_path = sp.to_string();
            }
            let fallback = AGENT_COLOR_PALETTE[(idx + 1) % AGENT_COLOR_PALETTE.len()];
            a.color = sanitize_hex_color(&a.color, fallback);
            a.permissions.normalize_for_preset(&a.preset);
        }
    }
}

pub(crate) fn is_valid_secret_path(path: &str) -> bool {
    if path.len() <= 1
        || !path.starts_with('/')
        || path.contains("//")
        || path.chars().any(|c| c.is_whitespace() || c.is_control())
        || path.contains('?')
        || path.contains('#')
        || path.contains('\\')
        || path.contains('%')
        || path.split('/').any(|seg| seg == "." || seg == "..")
    {
        return false;
    }
    let lc = path.to_ascii_lowercase();
    !(lc == "/ui"
        || lc.starts_with("/ui/")
        || lc == "/api/admin"
        || lc.starts_with("/api/admin/")
        || lc == "/favicon.ico"
        || lc == "/health")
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

pub fn read_persisted_listen_port() -> Option<u16> {
    let path = policy_file_path();
    match io::read_policy_file_strict(&path) {
        Ok(io::PolicyFileState::Loaded(mut cfg)) => {
            cfg.normalize();
            cfg.listen_port.filter(|&p| p > 0)
        }
        _ => None,
    }
}

pub fn generate_secret_path() -> String {
    let u1 = uuid::Uuid::new_v4().simple().to_string();
    let u2 = uuid::Uuid::new_v4().simple().to_string();
    format!("/mcp-{u1}{}", &u2[..16])
}

#[cfg(test)]
#[path = "../policy_tests.rs"]
mod tests;

#[cfg(test)]
mod validate_tests {
    use super::*;

    #[test]
    fn validate_for_save_rejects_zero_port_bad_public_url_and_bad_monitor_bounds() {
        // Default config passes
        let base = PolicyConfig::default();
        assert!(base.validate_for_save(None).is_ok());

        // listen_port = Some(0) must be rejected
        let zero_port = PolicyConfig {
            listen_port: Some(0),
            ..Default::default()
        };
        assert!(zero_port.validate_for_save(None).is_err());

        // Valid listen_port passes
        let ok_port = PolicyConfig {
            listen_port: Some(8790),
            ..Default::default()
        };
        assert!(ok_port.validate_for_save(None).is_ok());

        // Invalid public_base_url (non-HTTP(S), port 0, query string) must fail fast
        for bad_url in [
            "ftp://evil.example.com",
            "https://mcp.example.com:0",
            "https://mcp.example.com/?x=1",
            "https://mcp.example.com/../x",
        ] {
            let bad_cfg = PolicyConfig {
                public_base_url: Some(bad_url.to_string()),
                ..Default::default()
            };
            assert!(
                bad_cfg.validate_for_save(None).is_err(),
                "expected validate_for_save to reject public_base_url '{bad_url}'"
            );
        }

        // Valid uppercase public_base_url passes
        let ok_url = PolicyConfig {
            public_base_url: Some("HTTPS://mcp.example.com/".to_string()),
            ..Default::default()
        };
        assert!(ok_url.validate_for_save(None).is_ok());

        // Out-of-range agent virtual_monitor dimensions must be rejected
        for (w, h) in [
            (0, 1080),
            (319, 1080),
            (7681, 1080),
            (1920, 239),
            (1920, 4321),
        ] {
            let mut bad_mon = PolicyConfig::default();
            let mut agent = AgentProfile::test_fixture("bot-1", "Bot 1", "/mcp-bot-1", true);
            agent.virtual_monitor.width = w;
            agent.virtual_monitor.height = h;
            bad_mon.agents.push(agent);
            assert!(
                bad_mon.validate_for_save(None).is_err(),
                "expected validate_for_save to reject monitor {w}x{h}"
            );
        }

        // Valid lower & upper boundary monitor dimensions pass
        for (w, h) in [(320, 240), (7680, 4320)] {
            let mut ok_mon = PolicyConfig::default();
            let mut agent = AgentProfile::test_fixture("bot-1", "Bot 1", "/mcp-bot-1", true);
            agent.virtual_monitor.width = w;
            agent.virtual_monitor.height = h;
            ok_mon.agents.push(agent);
            assert!(
                ok_mon.validate_for_save(None).is_ok(),
                "expected validate_for_save to allow boundary monitor {w}x{h}"
            );
        }
    }
}
