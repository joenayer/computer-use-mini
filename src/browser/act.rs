use super::act_steps::{compute_micro_delta, steps_are_mutating};
use super::autowait::SettleConfig;
use super::snapshot::{attach_snapshot_error, merge_act_snapshot};
use super::transport::build_observe_snapshot_args;
use super::{parse_observe_mode, BrowserEngine};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

const SUPPORTED_ACT_ACTIONS: &[&str] = &[
    "click",
    "double_click",
    "right_click",
    "hover",
    "drag",
    "fill",
    "type",
    "press_key",
    "select",
    "upload",
    "dialog",
    "scroll",
    "wait_ms",
    "navigate",
    "wait_for",
    "emulate",
    "block_urls",
];

const SUPPORTED_ACT_ACTIONS_LIST: &str = "click, double_click, right_click, hover, drag, fill, type, press_key, select, upload, dialog, scroll, wait_ms, navigate, wait_for, emulate, block_urls";

fn validate_optional_bool_field(obj: &Value, key: &str, label: &str) -> Result<()> {
    if let Some(v) = obj.get(key).filter(|v| !v.is_null()) {
        if !v.is_boolean() {
            return Err(anyhow!("act '{label}' must be a boolean"));
        }
    }
    Ok(())
}

fn validate_act_observe(args: &Value) -> Result<()> {
    let Some(v) = args.get("observe").filter(|v| !v.is_null()) else {
        return Ok(());
    };
    if v.is_boolean() {
        return Ok(());
    }
    if let Some(s) = v.as_str() {
        let mode = s.trim().to_ascii_lowercase();
        if matches!(mode.as_str(), "diff" | "semantic" | "hybrid") {
            return Ok(());
        }
    }
    Err(anyhow!(
        "act 'observe' must be a boolean or one of: diff, semantic, hybrid"
    ))
}

fn validate_act_tab_id(args: &Value) -> Result<Option<String>> {
    let Some(v) = args.get("tab_id").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed.to_string()));
        }
    } else if let Some(n) = v.as_u64() {
        return Ok(Some(n.to_string()));
    }
    Err(anyhow!(
        "act 'tab_id' must be a non-empty string or non-negative integer"
    ))
}

fn validate_act_agent_id(args: &Value) -> Result<()> {
    if let Some(v) = args.get("agent_id").filter(|v| !v.is_null()) {
        if !v.is_string() {
            return Err(anyhow!("act 'agent_id' must be a string"));
        }
    }
    Ok(())
}

fn normalize_act_step(step: &Value, action_label: &str, empty_err: String) -> Result<Value> {
    let raw = step
        .get("action")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("{empty_err}"))?;
    let normalized = raw.to_ascii_lowercase();
    if !SUPPORTED_ACT_ACTIONS.contains(&normalized.as_str()) {
        return Err(anyhow!(
            "act '{action_label}' is unsupported: '{normalized}'; supported: {SUPPORTED_ACT_ACTIONS_LIST}"
        ));
    }
    let mut cloned = step.clone();
    if let Some(obj) = cloned.as_object_mut() {
        obj.insert("action".to_string(), Value::String(normalized));
    }
    Ok(cloned)
}

pub(super) fn validate_act_request(args: &Value) -> Result<Vec<Value>> {
    if !args.is_object() {
        return Err(anyhow!("act params must be an object"));
    }
    let _ = super::validate_optional_transport(args, "act")?;
    let _ = super::validate_optional_profile(args, "act")?;
    validate_optional_bool_field(args, "stop_on_error", "stop_on_error")?;
    validate_optional_bool_field(args, "force", "force")?;
    validate_act_observe(args)?;
    let _ = validate_act_tab_id(args)?;
    validate_act_agent_id(args)?;

    if let Some(raw_steps) = args.get("steps").filter(|v| !v.is_null()) {
        let arr = raw_steps
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| anyhow!("act 'steps' must be a non-empty array"))?;
        let mut normalized_steps = Vec::with_capacity(arr.len());
        for (idx, step) in arr.iter().enumerate() {
            if !step.is_object() {
                return Err(anyhow!("act 'steps[{idx}]' must be an object"));
            }
            validate_optional_bool_field(
                step,
                "stop_on_error",
                &format!("steps[{idx}].stop_on_error"),
            )?;
            validate_optional_bool_field(step, "force", &format!("steps[{idx}].force"))?;
            normalized_steps.push(normalize_act_step(
                step,
                &format!("steps[{idx}].action"),
                format!("act 'steps[{idx}].action' must be a non-empty string"),
            )?);
        }
        return Ok(normalized_steps);
    }

    Ok(vec![normalize_act_step(
        args,
        "action",
        "act 'action' must be a non-empty string".to_string(),
    )?])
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
        let tab_id_arg = validate_act_tab_id(args)?;
        let (tab_id, mut sess) = self
            .get_tab_session(&profile, tab_id_arg.as_deref())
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
                let dlg = sess.pending_dialog_snapshot();
                let is_blocked =
                    step_res.get("blocked_by_dialog").and_then(|v| v.as_bool()) == Some(true);
                if dlg.is_some() || is_blocked {
                    step_res = enrich_act_step_dialog_metadata(step_res, dlg.as_ref());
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

fn enrich_act_step_dialog_metadata(mut step_res: Value, dlg: Option<&Value>) -> Value {
    if step_res.get("blocked_by_dialog").and_then(|v| v.as_bool()) == Some(true) {
        return super::build_dialog_blocked_payload(step_res, dlg, false);
    }
    if let Some(d) = dlg {
        step_res["pending_dialog"] = d.clone();
    }
    step_res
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

    #[tokio::test]
    async fn validate_act_request_rejects_unsupported_actions_observe_tab_agent_force_and_normalizes(
    ) {
        for bad_action in ["bogus", "submit", "ask_user", "click_now"] {
            let err = validate_act_request(&json!({ "action": bad_action }))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("act 'action' is unsupported:"),
                "unexpected err for top action={bad_action}: {err}"
            );

            let batch_err = validate_act_request(&json!({
                "steps": [
                    { "action": "click", "ref": 1 },
                    { "action": bad_action }
                ]
            }))
            .unwrap_err()
            .to_string();
            assert!(
                batch_err.contains("act 'steps[1].action' is unsupported:"),
                "unexpected err for steps[1].action={bad_action}: {batch_err}"
            );
        }

        for bad_observe in [
            json!(""),
            json!("   "),
            json!("visual"),
            json!("full"),
            json!(123),
            json!([]),
            json!({}),
        ] {
            let err = validate_act_request(&json!({
                "action": "click",
                "observe": bad_observe
            }))
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("act 'observe' must be a boolean or one of: diff, semantic, hybrid"),
                "unexpected err for observe={bad_observe}: {err}"
            );
        }

        for bad_tab in [
            json!(""),
            json!("   "),
            json!(-1),
            json!(1.5),
            json!(true),
            json!([]),
            json!({}),
        ] {
            let err = validate_act_request(&json!({
                "action": "click",
                "tab_id": bad_tab
            }))
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("act 'tab_id' must be a non-empty string or non-negative integer"),
                "unexpected err for tab_id={bad_tab}: {err}"
            );
        }

        for bad_agent in [json!(42), json!(true), json!([]), json!({})] {
            let err = validate_act_request(&json!({
                "action": "click",
                "agent_id": bad_agent
            }))
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("act 'agent_id' must be a string"),
                "unexpected err for agent_id={bad_agent}: {err}"
            );
        }

        for bad_force in [json!("true"), json!(1), json!([]), json!({})] {
            let err = validate_act_request(&json!({
                "action": "click",
                "force": bad_force
            }))
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("act 'force' must be a boolean"),
                "unexpected err for force={bad_force}: {err}"
            );

            let step_err = validate_act_request(&json!({
                "steps": [
                    { "action": "click", "ref": 1 },
                    { "action": "hover", "ref": 2, "force": bad_force }
                ]
            }))
            .unwrap_err()
            .to_string();
            assert!(
                step_err.contains("act 'steps[1].force' must be a boolean"),
                "unexpected err for steps[1].force={bad_force}: {step_err}"
            );
        }

        // Valid normalization: trimmed/lowercased actions, valid observe/tab_id/agent_id/force
        let single = validate_act_request(&json!({
            "action": "  CLICK ",
            "observe": " HYBRID ",
            "tab_id": 42,
            "agent_id": "agent-1",
            "force": true
        }))
        .expect("normalized single-step act request should pass");
        assert_eq!(single.len(), 1);
        assert_eq!(single[0]["action"], "click");

        let batch = validate_act_request(&json!({
            "observe": true,
            "tab_id": " tab-7 ",
            "steps": [
                { "action": " Navigate ", "url": "https://example.com" },
                { "action": "WAIT_FOR", "selector": "#ok", "force": false }
            ]
        }))
        .expect("normalized batch act request should pass");
        assert_eq!(batch[0]["action"], "navigate");
        assert_eq!(batch[1]["action"], "wait_for");

        // Fail-fast via BrowserEngine::act even when transport="extension"
        let engine = BrowserEngine::with_extension(crate::ext_bridge::ExtensionBridge::new());
        let err = engine
            .act(&json!({
                "transport": "extension",
                "steps": [
                    { "action": "click", "ref": 1 },
                    { "action": "not_a_real_action" }
                ]
            }))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("act 'steps[1].action' is unsupported:"),
            "BrowserEngine::act must fail fast before transport dispatch, got: {err}"
        );
    }

    #[test]
    fn enrich_act_step_dialog_metadata_populates_blocked_and_preserves_succeeded_steps() {
        let dlg = json!({"type": "confirm", "message": "Delete item?"});

        let blocked = enrich_act_step_dialog_metadata(
            json!({"action": "click", "ok": false, "blocked_by_dialog": true}),
            Some(&dlg),
        );
        assert_eq!(blocked["action"], "click");
        assert_eq!(blocked["ok"], false);
        assert_eq!(blocked["blocked_by_dialog"], true);
        assert_eq!(blocked["dialog_type"], "confirm");
        assert_eq!(blocked["dialog_message"], "Delete item?");
        assert_eq!(blocked["pending_dialog"]["type"], "confirm");
        assert!(blocked["hint"].as_str().is_some_and(|s| !s.is_empty()));

        // Idempotent when called on an already-enriched step payload
        let idem = enrich_act_step_dialog_metadata(blocked.clone(), Some(&dlg));
        assert_eq!(idem, blocked);

        // None-fallback still enriches bare blocked step with structured metadata
        let fallback = enrich_act_step_dialog_metadata(
            json!({"action": "drag", "ok": false, "blocked_by_dialog": true}),
            None,
        );
        assert_eq!(fallback["action"], "drag");
        assert_eq!(fallback["blocked_by_dialog"], true);
        assert_eq!(fallback["dialog_type"], "unknown");
        assert!(fallback["hint"].as_str().is_some_and(|s| !s.is_empty()));

        let triggered =
            enrich_act_step_dialog_metadata(json!({"action": "click", "ok": true}), Some(&dlg));
        assert_eq!(triggered["action"], "click");
        assert_eq!(triggered["ok"], true);
        assert!(triggered.get("blocked_by_dialog").is_none());
        assert_eq!(triggered["pending_dialog"]["type"], "confirm");
    }

    #[test]
    fn step_dialog_blocked_with_res_preserves_cdp_metadata_and_live_fallback() {
        use super::super::act_cdp_classify::step_dialog_blocked_with_res;
        let live = json!({"type": "confirm", "message": "Leave page?"});
        let cdp_obj = json!({"dialog_opened": {"type": "alert", "message": "Validation failed"}});

        // Non-empty CDP dialog_opened object wins over live fallback.
        let from_cdp = step_dialog_blocked_with_res("drag", Some(&cdp_obj), Some(&live));
        assert_eq!(from_cdp["action"], "drag");
        assert_eq!(from_cdp["ok"], false);
        assert_eq!(from_cdp["blocked_by_dialog"], true);
        assert_eq!(from_cdp["dialog_type"], "alert");
        assert_eq!(from_cdp["pending_dialog"]["message"], "Validation failed");
        assert!(from_cdp["hint"].as_str().is_some_and(|s| !s.is_empty()));

        // Boolean true, empty object {}, and res=None all fall back to non-empty live metadata.
        for res in [
            Some(json!({"dialog_opened": true})),
            Some(json!({"dialog_opened": {}})),
            None,
        ] {
            let out = step_dialog_blocked_with_res("press_key", res.as_ref(), Some(&live));
            assert_eq!(out["action"], "press_key");
            assert_eq!(out["ok"], false);
            assert_eq!(out["blocked_by_dialog"], true);
            assert_eq!(out["dialog_type"], "confirm");
            assert_eq!(out["pending_dialog"]["message"], "Leave page?");
        }

        // Empty fallback {} or None still produces structured unknown metadata + hint.
        let empty_fb = json!({});
        for fb in [Some(&empty_fb), None] {
            let out = step_dialog_blocked_with_res("select", None, fb);
            assert_eq!(out["action"], "select");
            assert_eq!(out["ok"], false);
            assert_eq!(out["blocked_by_dialog"], true);
            assert_eq!(out["dialog_type"], "unknown");
            assert!(out["pending_dialog"].is_object());
            assert!(out["hint"].as_str().is_some_and(|s| !s.is_empty()));
        }
    }

    #[test]
    fn live_dialog_fallback_preserves_metadata_for_upload_and_navigate() {
        let live = json!({"type": "confirm", "message": "Live modal"});
        for payload in [json!({"dialog_opened": true}), json!({"dialog_opened": {}})] {
            let up =
                super::super::act_cdp_ops::classify_upload_cdp_result(2, &payload, Some(&live));
            assert_eq!(up["blocked_by_dialog"], true);
            assert_eq!(up["dialog_type"], "confirm");
            assert_eq!(up["dialog_message"], "Live modal");
            assert_eq!(up["pending_dialog"]["type"], "confirm");

            let nav = super::super::act_cdp_ops::classify_navigate_cdp_result(
                "https://example.com",
                &payload,
                Some(&live),
            )
            .unwrap()
            .expect("expected blocked navigate payload");
            assert_eq!(nav["blocked_by_dialog"], true);
            assert_eq!(nav["dialog_type"], "confirm");
            assert_eq!(nav["dialog_message"], "Live modal");
            assert_eq!(nav["pending_dialog"]["type"], "confirm");
        }
    }
}
