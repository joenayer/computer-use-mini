pub mod apply;
mod extract;
pub mod github;

#[cfg(test)]
mod io_tests;
#[cfg(test)]
mod tests;

use crate::ext_bridge::ExtensionBridge;
use crate::policy::{AutoUpdateConfig, PolicyStore};
use crate::shell::PtyManager;
use anyhow::{anyhow, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct UpdateStatus {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub release_url: Option<String>,
    pub state: String,
    pub update_available: bool,
    pub last_checked_at: Option<String>,
    pub last_error: Option<String>,
    pub etag: Option<String>,
    #[serde(skip_serializing)]
    pub etag_channel: Option<String>,
    pub auto_update_enabled: bool,
    pub extension_updated: bool,
}

impl UpdateStatus {
    fn initial(auto_update_enabled: bool) -> Self {
        Self {
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            latest_version: None,
            release_url: None,
            state: "idle".to_string(),
            update_available: false,
            last_checked_at: None,
            last_error: None,
            etag: None,
            etag_channel: None,
            auto_update_enabled,
            extension_updated: false,
        }
    }
}

struct ApplyOutcome {
    tag_name: String,
    release_url: String,
    ext_updated: bool,
    ext_warning: Option<String>,
    restarting: bool,
}

struct UpdatePipelineParams<'a> {
    client: &'a reqwest::Client,
    info: &'a github::ReleaseInfo,
    used_token: Option<&'a str>,
    auto_cfg: &'a AutoUpdateConfig,
    policy_path: &'a Path,
    port: u16,
    no_restart: bool,
    from_cli: bool,
    shutdown_notify: Option<&'a Arc<tokio::sync::Notify>>,
    ext_bridge: Option<&'a ExtensionBridge>,
}

async fn execute_update_pipeline(
    params: UpdatePipelineParams<'_>,
    on_applying: impl FnOnce(),
) -> Result<ApplyOutcome> {
    let UpdatePipelineParams {
        client,
        info,
        used_token,
        auto_cfg,
        policy_path,
        port,
        no_restart,
        from_cli,
        shutdown_notify,
        ext_bridge,
    } = params;
    let asset_name = apply::platform_binary_asset_name()?;
    let sums_asset = apply::find_asset(info, apply::CHECKSUMS_ASSET_NAME)?;
    let bin_asset = apply::find_asset(info, asset_name)?;

    let sums_bytes = github::download_asset(client, sums_asset, used_token).await?;
    let sums_text =
        String::from_utf8(sums_bytes).map_err(|_| anyhow!("SHA256SUMS.txt is not valid UTF-8"))?;
    let checksums = github::parse_sha256sums(&sums_text);
    let expected_bin_hash = checksums
        .get(asset_name)
        .ok_or_else(|| anyhow!("SHA256SUMS.txt missing entry for '{asset_name}'"))?;

    let bin_archive_bytes = github::download_asset(client, bin_asset, used_token).await?;
    if !github::verify_sha256(&bin_archive_bytes, expected_bin_hash) {
        return Err(anyhow!("SHA-256 verification failed for '{asset_name}'"));
    }

    on_applying();

    let current_exe = std::env::current_exe()?;
    let staging_dir = apply::create_staging_dir(&current_exe)?;
    let res = async {
        let archive_path = staging_dir.join(asset_name);
        fs::write(&archive_path, &bin_archive_bytes)?;
        let bin_extract_dir = staging_dir.join("bin_extract");
        apply::extract_archive(&archive_path, &bin_extract_dir).await?;
        let staged_bin = apply::find_extracted_binary(&bin_extract_dir)
            .ok_or_else(|| anyhow!("extracted archive missing mini-mcpd binary"))?;

        apply::verify_staged_binary(&staged_bin, &info.tag_name).await?;
        crate::secret_io::check_secret_files_preflight(
            &crate::url_file_path(),
            &crate::config_dir().join("secret-path"),
        )
        .map_err(|msg| anyhow!("{msg}"))?;

        let (ext_updated, ext_warning) = if auto_cfg.auto_reload_extension {
            match apply::update_extension_if_enabled(
                client,
                info,
                &checksums,
                used_token,
                &staging_dir,
                auto_cfg.extension_dir.as_deref(),
                Some(policy_path),
            )
            .await
            {
                Ok(updated) => (updated, None),
                Err(e) => (false, Some(e.to_string())),
            }
        } else {
            (false, None)
        };

        if no_restart && ext_updated {
            if let Some(bridge) = ext_bridge {
                if bridge.is_connected() {
                    match bridge.call("reload_extension", json!({}), 3000).await {
                        Ok(_) => {
                            let marker = apply::pending_ext_reload_marker_path(Some(policy_path));
                            let _ = fs::remove_file(&marker);
                            tracing::info!(
                                "Triggered immediate Chrome extension reload after --no-restart update"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                "Immediate extension reload after --no-restart update failed; keeping pending marker"
                            );
                        }
                    }
                }
            }
        } else if !no_restart {
            if let Some(bridge) = ext_bridge {
                if bridge.is_connected()
                    && bridge
                        .notify("daemon_restarting", json!({ "delay_ms": 4000 }))
                        .await
                {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }

        let restarting = apply::apply_staged_binary_and_restart(
            &staged_bin,
            &staging_dir,
            port,
            no_restart,
            from_cli,
            shutdown_notify,
        )
        .await?;

        Ok(ApplyOutcome {
            tag_name: info.tag_name.clone(),
            release_url: info.html_url.clone(),
            ext_updated,
            ext_warning,
            restarting,
        })
    }
    .await;

    if res.is_err() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    res
}

pub struct UpdateManager {
    policy: PolicyStore,
    ext_bridge: ExtensionBridge,
    pty: PtyManager,
    port: u16,
    shutdown_notify: Arc<tokio::sync::Notify>,
    state: RwLock<UpdateStatus>,
    op_lock: Arc<tokio::sync::Mutex<()>>,
    client: reqwest::Client,
}

impl UpdateManager {
    pub fn new(
        policy: PolicyStore,
        ext_bridge: ExtensionBridge,
        pty: PtyManager,
        port: u16,
        shutdown_notify: Arc<tokio::sync::Notify>,
    ) -> Self {
        let enabled = policy.snapshot().auto_update.enabled;
        let client = github::build_github_client().unwrap_or_else(|_| reqwest::Client::new());
        Self {
            policy,
            ext_bridge,
            pty,
            port,
            shutdown_notify,
            state: RwLock::new(UpdateStatus::initial(enabled)),
            op_lock: Arc::new(tokio::sync::Mutex::new(())),
            client,
        }
    }

    pub fn try_acquire_op_lock(&self) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        self.op_lock.clone().try_lock_owned().ok()
    }

    pub fn request_shutdown(&self) {
        self.shutdown_notify.notify_waiters();
    }

    pub fn status_json(&self) -> Value {
        let auto_enabled = self.policy.snapshot().auto_update.enabled;
        let mut st = self.state.read().unwrap_or_else(|e| e.into_inner()).clone();
        st.auto_update_enabled = auto_enabled;
        st.update_available = st.state == "available"
            || st
                .latest_version
                .as_deref()
                .is_some_and(|v| github::is_newer(v, &st.current_version));
        serde_json::to_value(st).unwrap_or_else(|_| json!({ "state": "error" }))
    }

    fn update_state(&self, f: impl FnOnce(&mut UpdateStatus)) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        f(&mut guard);
    }

    pub async fn check_now(&self) -> Result<Value> {
        let _op = self.op_lock.lock().await;
        let auto_cfg = self.policy.snapshot().auto_update;
        let prev_etag = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            if st
                .etag_channel
                .as_deref()
                .is_some_and(|ch| ch.eq_ignore_ascii_case(&auto_cfg.channel))
            {
                st.etag.clone()
            } else {
                None
            }
        };

        self.update_state(|st| {
            st.state = "checking".to_string();
            st.auto_update_enabled = auto_cfg.enabled;
            st.last_error = None;
        });

        match github::fetch_latest_release(
            &self.client,
            &auto_cfg.channel,
            prev_etag.as_deref(),
            None,
        )
        .await
        {
            Ok(github::ReleaseCheckResult::NotModified) => {
                let now = crate::time_util::now_rfc3339();
                self.update_state(|st| {
                    st.last_checked_at = Some(now);
                    st.last_error = None;
                    let has_newer = st
                        .latest_version
                        .as_deref()
                        .is_some_and(|v| github::is_newer(v, &st.current_version));
                    st.state = if has_newer {
                        "available".to_string()
                    } else {
                        "up_to_date".to_string()
                    };
                });
                Ok(self.status_json())
            }
            Ok(github::ReleaseCheckResult::Release { info, etag, .. }) => {
                let now = crate::time_util::now_rfc3339();
                let current = env!("CARGO_PKG_VERSION");
                let newer = github::is_newer(&info.tag_name, current);
                self.update_state(|st| {
                    st.latest_version = Some(info.tag_name.clone());
                    st.release_url = Some(info.html_url.clone());
                    st.etag = etag;
                    st.etag_channel = Some(auto_cfg.channel.clone());
                    st.last_checked_at = Some(now);
                    st.last_error = None;
                    st.state = if newer {
                        "available".to_string()
                    } else {
                        "up_to_date".to_string()
                    };
                });
                Ok(self.status_json())
            }
            Err(e) => {
                let msg = e.to_string();
                let now = crate::time_util::now_rfc3339();
                self.update_state(|st| {
                    st.state = "error".to_string();
                    st.last_checked_at = Some(now);
                    st.last_error = Some(msg);
                });
                Err(e)
            }
        }
    }

    pub async fn apply_now(
        &self,
        target_version: Option<String>,
        no_restart: bool,
    ) -> Result<Value> {
        let op = self.op_lock.clone().lock_owned().await;
        self.apply_now_with_guard(op, target_version, no_restart)
            .await
    }

    pub async fn apply_now_with_guard(
        &self,
        _op: tokio::sync::OwnedMutexGuard<()>,
        target_version: Option<String>,
        no_restart: bool,
    ) -> Result<Value> {
        let auto_cfg = self.policy.snapshot().auto_update;
        let policy_path = self.policy.path().to_path_buf();

        self.update_state(|st| {
            st.state = "downloading".to_string();
            st.auto_update_enabled = auto_cfg.enabled;
            st.last_error = None;
            st.extension_updated = false;
        });

        let result = self
            .apply_inner(
                &auto_cfg,
                &policy_path,
                target_version.as_deref(),
                no_restart,
            )
            .await;

        match result {
            Ok(outcome) => {
                if let Some(w) = outcome.ext_warning {
                    tracing::warn!(error = %w, "Extension update skipped due to error");
                }
                let now = crate::time_util::now_rfc3339();
                self.update_state(|st| {
                    st.latest_version = Some(outcome.tag_name);
                    st.release_url = Some(outcome.release_url);
                    st.etag = None;
                    st.etag_channel = None;
                    st.last_checked_at = Some(now);
                    st.last_error = None;
                    st.extension_updated = outcome.ext_updated;
                    st.state = if outcome.restarting {
                        "restarting".to_string()
                    } else {
                        "up_to_date".to_string()
                    };
                });
                Ok(self.status_json())
            }
            Err(e) => {
                let msg = e.to_string();
                let now = crate::time_util::now_rfc3339();
                self.update_state(|st| {
                    st.state = "error".to_string();
                    st.last_checked_at = Some(now);
                    st.last_error = Some(msg);
                });
                Err(e)
            }
        }
    }

    async fn apply_inner(
        &self,
        auto_cfg: &AutoUpdateConfig,
        policy_path: &Path,
        target_version: Option<&str>,
        no_restart: bool,
    ) -> Result<ApplyOutcome> {
        let (info, used_token) = match github::fetch_latest_release(
            &self.client,
            &auto_cfg.channel,
            None,
            target_version,
        )
        .await?
        {
            github::ReleaseCheckResult::Release {
                info, used_token, ..
            } => (info, used_token),
            github::ReleaseCheckResult::NotModified => {
                return Err(anyhow!("unexpected 304 Not Modified without ETag"));
            }
        };

        let current = env!("CARGO_PKG_VERSION");
        if target_version.is_none() && !github::is_newer(&info.tag_name, current) {
            return Ok(ApplyOutcome {
                tag_name: info.tag_name,
                release_url: info.html_url,
                ext_updated: false,
                ext_warning: None,
                restarting: false,
            });
        }

        execute_update_pipeline(
            UpdatePipelineParams {
                client: &self.client,
                info: &info,
                used_token: used_token.as_deref(),
                auto_cfg,
                policy_path,
                port: self.port,
                no_restart,
                from_cli: false,
                shutdown_notify: Some(&self.shutdown_notify),
                ext_bridge: Some(&self.ext_bridge),
            },
            || {
                self.update_state(|st| {
                    st.state = "applying".to_string();
                });
            },
        )
        .await
    }

    pub fn spawn_background_loop(self: Arc<Self>) {
        tokio::spawn(async move {
            // Jittered initial delay in 90..=180s
            let jitter_secs = 90 + (u64::from(std::process::id()) % 91);
            tokio::time::sleep(Duration::from_secs(jitter_secs)).await;

            let mut consecutive_errors: u32 = 0;
            loop {
                let auto_cfg = self.policy.snapshot().auto_update;
                let base_interval = Duration::from_secs(
                    u64::from(auto_cfg.check_interval_hours.clamp(1, 168)) * 3600,
                );

                match self.check_now().await {
                    Ok(status) => {
                        consecutive_errors = 0;
                        let is_available =
                            status.get("state").and_then(|v| v.as_str()) == Some("available");
                        let live_cfg = self.policy.snapshot().auto_update;
                        if is_available && live_cfg.enabled {
                            if self.pty.active_count() == 0 {
                                tracing::info!(
                                    latest = ?status.get("latest_version"),
                                    "Auto-update applying new release while daemon is idle"
                                );
                                if let Err(e) = self.apply_now(None, false).await {
                                    tracing::warn!(error = %e, "Auto-update apply failed");
                                }
                            } else {
                                tracing::info!(
                                    active_ptys = self.pty.active_count(),
                                    "Deferring auto-update apply until active PTY sessions finish"
                                );
                            }
                        }
                        tokio::time::sleep(base_interval).await;
                    }
                    Err(e) => {
                        consecutive_errors = consecutive_errors.saturating_add(1);
                        let backoff_mins = (15u64 << consecutive_errors.min(4)).min(360);
                        tracing::warn!(
                            error = %e,
                            retry_in_mins = backoff_mins,
                            "Background update check failed"
                        );
                        tokio::time::sleep(Duration::from_secs(backoff_mins * 60)).await;
                    }
                }
            }
        });
    }

    pub fn spawn_pending_extension_reload_watcher(self: Arc<Self>) {
        let marker = apply::pending_ext_reload_marker_path(Some(self.policy.path()));
        if !marker.exists() {
            return;
        }
        tokio::spawn(async move {
            for _ in 0..60 {
                if self.ext_bridge.is_connected() {
                    match self
                        .ext_bridge
                        .call("reload_extension", json!({}), 3000)
                        .await
                    {
                        Ok(_) => {
                            tracing::info!("Triggered Chrome extension reload after update");
                            let _ = fs::remove_file(&marker);
                            return;
                        }
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                "Pending extension reload RPC failed; will retry"
                            );
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            tracing::warn!(
                "Extension did not complete reload within 30s; clearing pending reload marker"
            );
            let _ = fs::remove_file(&marker);
        });
    }
}

/// Standalone CLI helper for `mini-mcpd --update` / `mini-mcpd update`.
pub async fn run_cli_update(
    check_only: bool,
    version: Option<String>,
    no_restart: bool,
    json_output: bool,
) -> Result<i32> {
    let policy_store = PolicyStore::load_default();
    let auto_cfg = policy_store.snapshot().auto_update;
    let client = github::build_github_client()?;
    let current = env!("CARGO_PKG_VERSION");

    let (info, used_token) =
        match github::fetch_latest_release(&client, &auto_cfg.channel, None, version.as_deref())
            .await?
        {
            github::ReleaseCheckResult::Release {
                info, used_token, ..
            } => (info, used_token),
            github::ReleaseCheckResult::NotModified => {
                return Err(anyhow!("unexpected 304 Not Modified without ETag"));
            }
        };

    let newer = github::is_newer(&info.tag_name, current);
    if check_only {
        println!(
            "{}",
            json!({
                "current_version": current,
                "latest_version": info.tag_name,
                "update_available": newer,
                "release_url": info.html_url,
                "prerelease": info.prerelease,
            })
        );
        return Ok(0);
    }

    if version.is_none() && !newer {
        if json_output {
            println!(
                "{}",
                json!({
                    "updated": false,
                    "current_version": current,
                    "latest_version": info.tag_name,
                    "message": "already up to date",
                })
            );
        } else {
            println!(
                "mini-mcpd v{current} is already up to date (latest: {}).",
                info.tag_name
            );
        }
        return Ok(0);
    }

    let (_, port) = crate::resolve_local_bind_url();
    let outcome = execute_update_pipeline(
        UpdatePipelineParams {
            client: &client,
            info: &info,
            used_token: used_token.as_deref(),
            auto_cfg: &auto_cfg,
            policy_path: policy_store.path(),
            port,
            no_restart,
            from_cli: true,
            shutdown_notify: None,
            ext_bridge: None,
        },
        || {},
    )
    .await?;

    if let Some(ref w) = outcome.ext_warning {
        eprintln!("Warning: extension update skipped: {w}");
    }

    if json_output {
        println!(
            "{}",
            json!({
                "updated": true,
                "from_version": current,
                "to_version": outcome.tag_name,
                "extension_updated": outcome.ext_updated,
                "extension_warning": outcome.ext_warning,
                "restarting": outcome.restarting,
            })
        );
    } else {
        println!("Updated mini-mcpd from v{current} to {}.", outcome.tag_name);
        if outcome.ext_updated {
            println!("Chrome extension files updated.");
        }
    }
    Ok(0)
}
