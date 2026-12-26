use super::eval::path_matches_ct;
use super::io::{read_policy_file_strict, PolicyFileState};
use super::isolation::{
    default_mon_offset_x, provision_input_seat, provision_virtual_monitor, sanitize_hex_color,
    teardown_input_seat, teardown_virtual_monitor, InputSeatConfig, VirtualMonitorConfig,
};
use super::{
    generate_secret_path, policy_file_path, AgentProfile, CreateAgentParams, PermissionSet,
    PolicyConfig, PrimaryAgentSummary, AGENT_COLOR_PALETTE,
};
use crate::guard;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

static POLICY_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

    /// Loads `policy.json` using strict bounded/symlink-safe I/O.
    /// Intentionally falls back to `PolicyConfig::default()` on missing or
    /// unreadable/corrupt disk files so initial daemon boot never crash-loops
    /// (verified by `policy_store_persists_and_normalizes_config`).
    pub fn load_from(path: PathBuf) -> Self {
        let mut cfg = match read_policy_file_strict(&path) {
            Ok(PolicyFileState::Loaded(parsed)) => *parsed,
            Ok(PolicyFileState::Missing) => PolicyConfig::default(),
            Err(e) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "Failed to load existing policy.json; falling back to default policy"
                );
                PolicyConfig::default()
            }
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

    /// Reloads `policy.json` from disk under `write_lock`. Fails closed on any
    /// I/O, symlink, FIFO, size, non-object, duplicate-key, or schema error,
    /// preserving the active in-memory `PolicyConfig` untouched. When the file
    /// is explicitly absent (`NotFound`), resets to `PolicyConfig::default()`.
    pub fn reload(&self) -> Result<PolicyConfig> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = match read_policy_file_strict(&self.path)? {
            PolicyFileState::Loaded(parsed) => *parsed,
            PolicyFileState::Missing => PolicyConfig::default(),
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
        let preset = preset.trim().to_ascii_lowercase();
        if !super::is_known_preset(&preset) {
            return Err(anyhow!(
                "unknown preset '{preset}'; expected one of: full, coder, browser, browser-desktop, readonly, screen"
            ));
        }
        if !(320..=7680).contains(&mon_width) || !(240..=4320).contains(&mon_height) {
            return Err(anyhow!(
                "invalid monitor dimensions {mon_width}x{mon_height}; width must be 320..=7680 and height 240..=4320"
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
            permissions: match setup.permissions {
                Some(mut perms) => {
                    perms.normalize_for_preset(&preset);
                    perms
                }
                None => PermissionSet::from_preset(&preset),
            },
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
