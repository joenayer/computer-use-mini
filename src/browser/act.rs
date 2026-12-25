use super::act_steps::{compute_micro_delta, steps_are_mutating};
use super::autowait::SettleConfig;
use super::snapshot::{attach_snapshot_error, merge_act_snapshot};
use super::transport::build_observe_snapshot_args;
use super::{parse_observe_mode, BrowserEngine};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

fn step_should_halt_batch(step: &Value, args: &Value, step_res: &Value) -> bool {
    let failed = step_res.get("ok").and_then(|v| v.as_bool()) == Some(false);
    let stop_on_error = step
        .get("stop_on_error")
        .and_then(|v| v.as_bool())
        .or_else(|| args.get("stop_on_error").and_then(|v| v.as_bool()))
        .unwrap_or(true);
    failed && stop_on_error
}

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

        let pre_state = if steps_are_mutating(&steps) {
            self.capture_micro_state(&profile, &tab_id, &mut sess).await
        } else {
            None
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
            let halt_on_fail = step_should_halt_batch(step, args, &step_res);
            step_results.push(step_res);
            if halt_on_fail {
                break;
            }
        }

        if observe_mode.is_some()
            && !dialog_blocked
            && !matches!(last_action, Some("wait_ms") | Some("wait_for"))
        {
            let _ = self
                .settle_cdp_session(&profile, &tab_id, &mut sess, SettleConfig::default())
                .await;
        }

        let all_ok = step_results
            .iter()
            .all(|r| r.get("ok").and_then(|v| v.as_bool()) != Some(false));
        let mut out = json!({
            "ok": all_ok,
            "profile": profile.kind,
            "attach_mode": profile.attach_mode,
            "cdp_port": profile.cdp_port,
            "tab_id": tab_id,
            "steps": step_results
        });

        if let Some(before) = pre_state {
            let pending_dialog = sess
                .pending_dialog
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let after = if dialog_blocked || pending_dialog.is_some() {
                before.clone()
            } else {
                self.capture_micro_state(&profile, &tab_id, &mut sess)
                    .await
                    .unwrap_or_else(|| before.clone())
            };
            out["delta"] = compute_micro_delta(&before, &after, pending_dialog.as_ref());
        }

        if let Some(obs_mode) = observe_mode {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_should_halt_batch_stops_on_disabled_and_occluded_unless_opted_out() {
        let top_default = json!({});
        let top_continue = json!({"stop_on_error": false});
        let step_default = json!({"action": "click", "ref": 1});
        let step_continue = json!({"action": "click", "ref": 1, "stop_on_error": false});
        let step_null_stop = json!({"action": "click", "ref": 1, "stop_on_error": null});
        let step_force_stop = json!({"action": "click", "ref": 1, "stop_on_error": true});
        let disabled = json!({"action": "click", "ok": false, "disabled": true});
        let occluded = json!({"action": "click", "ok": false, "occluded": true});
        let ok = json!({"action": "click", "ok": true});

        assert!(step_should_halt_batch(
            &step_default,
            &top_default,
            &disabled
        ));
        assert!(step_should_halt_batch(
            &step_default,
            &top_default,
            &occluded
        ));
        assert!(!step_should_halt_batch(
            &step_continue,
            &top_default,
            &disabled
        ));
        assert!(!step_should_halt_batch(
            &step_default,
            &top_continue,
            &disabled
        ));
        assert!(!step_should_halt_batch(
            &step_null_stop,
            &top_continue,
            &disabled
        ));
        assert!(step_should_halt_batch(
            &step_force_stop,
            &top_continue,
            &disabled
        ));
        assert!(!step_should_halt_batch(&step_default, &top_default, &ok));
    }
}
