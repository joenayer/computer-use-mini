use super::snapshot::{attach_snapshot_error, merge_act_snapshot};
use super::transport::build_observe_snapshot_args;
use super::{parse_observe_mode, BrowserEngine};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::time::Duration;

impl BrowserEngine {
    /// Tool: browser_act
    pub async fn act(&self, args: &Value) -> Result<Value> {
        let observe_mode = parse_observe_mode(args.get("observe"));
        if self.transport.select(args).is_extension() {
            return self.act_extension(args, observe_mode).await;
        }
        let profile = self.resolve_profile(args).await?;
        let (tab_id, mut sess) = self
            .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
            .await?;

        let steps: Vec<Value> = if let Some(arr) = args.get("steps").and_then(|v| v.as_array()) {
            arr.clone()
        } else {
            vec![args.clone()]
        };

        let mut step_results = Vec::new();
        let mut dialog_blocked = false;
        let mut last_action: Option<&str> = None;

        for (idx, step) in steps.iter().enumerate() {
            let action = step
                .get("action")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("step missing 'action'"))?;

            if dialog_blocked && action != "dialog" {
                break;
            }
            last_action = Some(action);

            let mut step_res = self
                .execute_cdp_step(&profile, &tab_id, &mut sess, step, args, (idx, steps.len()))
                .await?;

            if action != "dialog" {
                if let Some(dlg) = sess
                    .pending_dialog
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
                {
                    step_res["pending_dialog"] = dlg;
                    dialog_blocked = true;
                }
            } else {
                dialog_blocked = false;
            }
            step_results.push(step_res);
        }

        let out = json!({
            "profile": profile.kind,
            "attach_mode": profile.attach_mode,
            "cdp_port": profile.cdp_port,
            "tab_id": tab_id,
            "steps": step_results
        });
        if let Some(obs_mode) = observe_mode {
            if !dialog_blocked && !matches!(last_action, Some("wait_ms") | Some("wait_for")) {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let snap_args = build_observe_snapshot_args(args, obs_mode, None, false);
            return match self
                .snapshot_on_session(&profile, &tab_id, &mut sess, &snap_args)
                .await
            {
                Ok(snap) => Ok(merge_act_snapshot(out, snap)),
                Err(e) => Ok(attach_snapshot_error(out, &e)),
            };
        }
        Ok(out)
    }
}
