use super::act_steps::{compute_micro_delta, steps_are_mutating};
use super::autowait::SettleConfig;
use super::snapshot::{attach_snapshot_error, merge_act_snapshot};
use super::transport::build_observe_snapshot_args;
use super::{parse_observe_mode, BrowserEngine};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

fn validate_optional_bool_field(obj: &Value, key: &str, label: &str) -> Result<()> {
    if let Some(v) = obj.get(key).filter(|v| !v.is_null()) {
        if !v.is_boolean() {
            return Err(anyhow!("act '{label}' must be a boolean"));
        }
    }
    Ok(())
}

pub(super) fn validate_act_request(args: &Value) -> Result<Vec<Value>> {
    if !args.is_object() {
        return Err(anyhow!("act params must be an object"));
    }
    validate_optional_bool_field(args, "stop_on_error", "stop_on_error")?;

    if let Some(raw_steps) = args.get("steps").filter(|v| !v.is_null()) {
        let arr = raw_steps
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| anyhow!("act 'steps' must be a non-empty array"))?;
        for (idx, step) in arr.iter().enumerate() {
            if !step.is_object() {
                return Err(anyhow!("act 'steps[{idx}]' must be an object"));
            }
            let has_action = step
                .get("action")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            if !has_action {
                return Err(anyhow!(
                    "act 'steps[{idx}].action' must be a non-empty string"
                ));
            }
            validate_optional_bool_field(
                step,
                "stop_on_error",
                &format!("steps[{idx}].stop_on_error"),
            )?;
        }
        return Ok(arr.clone());
    }

    let has_action = args
        .get("action")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    if !has_action {
        return Err(anyhow!("act 'action' must be a non-empty string"));
    }
    Ok(vec![args.clone()])
}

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
        let steps = validate_act_request(args)?;
        let observe_mode = parse_observe_mode(args.get("observe"));
        if self.transport.select(args).is_extension() {
            return self.act_extension(args, observe_mode).await;
        }
        let profile = self.resolve_profile(args).await?;
        let (tab_id, mut sess) = self
            .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
            .await?;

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

    #[test]
    fn validate_act_request_rejects_malformed_steps_actions_and_stop_on_error() {
        for bad_root in [json!(null), json!([]), json!("click"), json!(42)] {
            let err = validate_act_request(&bad_root).unwrap_err().to_string();
            assert!(
                err.contains("act params must be an object"),
                "unexpected err for {bad_root}: {err}"
            );
        }

        for bad_stop in [json!("false"), json!("true"), json!(0), json!(1), json!([])] {
            let err = validate_act_request(&json!({
                "action": "click",
                "stop_on_error": bad_stop
            }))
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("act 'stop_on_error' must be a boolean"),
                "unexpected err for top-level stop_on_error={bad_stop}: {err}"
            );
        }

        for bad_steps in [
            json!([]),
            json!("click"),
            json!(123),
            json!({"action": "click"}),
        ] {
            let err = validate_act_request(&json!({ "steps": bad_steps }))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("act 'steps' must be a non-empty array"),
                "unexpected err for steps={bad_steps}: {err}"
            );
        }

        for bad_item in [json!(null), json!("click"), json!(123), json!([])] {
            let err = validate_act_request(&json!({
                "steps": [{ "action": "click", "ref": 1 }, bad_item]
            }))
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("act 'steps[1]' must be an object"),
                "unexpected err for steps[1]={bad_item}: {err}"
            );
        }

        for bad_step in [
            json!({}),
            json!({ "action": null }),
            json!({ "action": "" }),
            json!({ "action": "   " }),
            json!({ "action": 123 }),
        ] {
            let err = validate_act_request(&json!({
                "steps": [{ "action": "click", "ref": 1 }, bad_step]
            }))
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("act 'steps[1].action' must be a non-empty string"),
                "unexpected err for steps[1]={bad_step}: {err}"
            );
        }

        for bad_step_stop in [json!("false"), json!(0), json!({})] {
            let err = validate_act_request(&json!({
                "steps": [
                    { "action": "click", "ref": 1 },
                    { "action": "fill", "ref": 2, "stop_on_error": bad_step_stop }
                ]
            }))
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("act 'steps[1].stop_on_error' must be a boolean"),
                "unexpected err for steps[1].stop_on_error={bad_step_stop}: {err}"
            );
        }

        for bad_single in [
            json!({}),
            json!({ "steps": null }),
            json!({ "action": "" }),
            json!({ "action": "   " }),
            json!({ "action": 42 }),
        ] {
            let err = validate_act_request(&bad_single).unwrap_err().to_string();
            assert!(
                err.contains("act 'action' must be a non-empty string"),
                "unexpected err for single={bad_single}: {err}"
            );
        }

        let single = validate_act_request(&json!({
            "action": "click",
            "ref": 1,
            "steps": null,
            "stop_on_error": null
        }))
        .expect("null steps and null stop_on_error should use single-step defaults");
        assert_eq!(single.len(), 1);
        assert_eq!(single[0]["action"], "click");

        let batch = validate_act_request(&json!({
            "stop_on_error": false,
            "steps": [
                { "action": "fill", "ref": 1, "value": "hi" },
                { "action": "click", "ref": 2, "stop_on_error": true }
            ]
        }))
        .expect("valid batch should pass");
        assert_eq!(batch.len(), 2);
    }
}
