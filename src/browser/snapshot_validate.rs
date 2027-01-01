use super::super::act_cdp_classify::is_dialog_opened;
use super::super::build_dialog_blocked_payload;
use super::super::cdp::{is_cdp_timeout_error, ActiveProfile, TabSession};
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SnapshotRequest {
    pub(super) mode: &'static str,
    pub(super) screenshot_format: &'static str,
    pub(super) diff_mode: bool,
    pub(super) max_elements: u64,
    pub(super) query: String,
    pub(super) root_ref: Option<String>,
    pub(super) viewport_only: bool,
    pub(super) interactive_only: bool,
    pub(super) include_screenshot: bool,
    pub(super) annotate: bool,
    pub(super) quality: u64,
}

fn validate_optional_bool(obj: &serde_json::Map<String, Value>, key: &str) -> Result<Option<bool>> {
    match obj.get(key).filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| anyhow!("snapshot '{key}' must be a boolean")),
    }
}

pub(super) fn validate_snapshot_request(args: &Value) -> Result<SnapshotRequest> {
    let Some(obj) = args.as_object() else {
        return Err(anyhow!("snapshot params must be an object"));
    };
    let _ = super::super::validate_optional_transport(args, "snapshot")?;
    let _ = super::super::validate_optional_profile(args, "snapshot")?;
    let _ = super::super::validate_optional_tab_id(args, "snapshot")?;
    super::super::validate_optional_agent_id(args, "snapshot")?;

    let mode = match obj.get("mode").filter(|v| !v.is_null()) {
        None => "semantic",
        Some(v) => match v.as_str().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("semantic") => "semantic",
            Some("hybrid") => "hybrid",
            Some("visual") => "visual",
            _ => {
                return Err(anyhow!(
                    "snapshot 'mode' must be 'semantic', 'hybrid', or 'visual'"
                ));
            }
        },
    };

    let screenshot_format = match obj.get("screenshot_format").filter(|v| !v.is_null()) {
        None => "jpeg",
        Some(v) => match v.as_str().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("jpeg") => "jpeg",
            Some("webp") => "webp",
            _ => {
                return Err(anyhow!(
                    "snapshot 'screenshot_format' must be 'jpeg' or 'webp'"
                ));
            }
        },
    };

    let diff_mode = match obj.get("since").filter(|v| !v.is_null()) {
        None => false,
        Some(v) => match v.as_str().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("latest") => true,
            _ => return Err(anyhow!("snapshot 'since' must be 'latest'")),
        },
    };

    let max_elements = match obj.get("max_elements").filter(|v| !v.is_null()) {
        None => 150,
        Some(v) => match v.as_u64() {
            Some(n) if (1..=5000).contains(&n) => n,
            _ => {
                return Err(anyhow!(
                    "snapshot 'max_elements' must be an integer between 1 and 5000"
                ));
            }
        },
    };

    let query = match obj.get("query").filter(|v| !v.is_null()) {
        None => String::new(),
        Some(v) => v
            .as_str()
            .map(str::to_lowercase)
            .ok_or_else(|| anyhow!("snapshot 'query' must be a string"))?,
    };

    let root_ref = match obj.get("root_ref").filter(|v| !v.is_null()) {
        None => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(Value::Number(n)) if n.as_u64().is_some_and(|v| v > 0) => Some(n.to_string()),
        _ => {
            return Err(anyhow!(
                "snapshot 'root_ref' must be a positive integer or non-empty string"
            ));
        }
    };

    let viewport_only = validate_optional_bool(obj, "viewport_only")?.unwrap_or(false);
    let interactive_only = validate_optional_bool(obj, "interactive_only")?.unwrap_or(false);
    let include_screenshot = validate_optional_bool(obj, "include_screenshot")?.unwrap_or(false);
    let _ = validate_optional_bool(obj, "include_frames")?;
    let _ = validate_optional_bool(obj, "allow_activate")?;
    let annotate = validate_optional_bool(obj, "annotate")?.unwrap_or(false);

    let raw_quality = if let Some(v) = obj.get("quality").filter(|v| !v.is_null()) {
        match v.as_u64() {
            Some(n) if (1..=100).contains(&n) => Some(n),
            _ => {
                return Err(anyhow!(
                    "snapshot 'quality' must be an integer between 1 and 100"
                ));
            }
        }
    } else if let Some(v) = obj.get("screenshot_quality").filter(|v| !v.is_null()) {
        match v.as_u64() {
            Some(n) if (1..=100).contains(&n) => Some(n),
            _ => {
                return Err(anyhow!(
                    "snapshot 'screenshot_quality' must be an integer between 1 and 100"
                ));
            }
        }
    } else {
        None
    };
    let quality = raw_quality.map(|q| q.clamp(20, 95)).unwrap_or(55);

    Ok(SnapshotRequest {
        mode,
        screenshot_format,
        diff_mode,
        max_elements,
        query,
        root_ref,
        viewport_only,
        interactive_only,
        include_screenshot,
        annotate,
        quality,
    })
}

pub(super) enum SnapshotFrameCdp {
    Value(Value),
    DialogBlocked(Value),
}

pub(super) fn snapshot_frame_cdp_dialog_blocked_payload(
    meta: Value,
    res: &Value,
    fallback_dlg: Option<&Value>,
) -> Option<Value> {
    if !is_dialog_opened(res) {
        return None;
    }
    let dlg = res
        .get("dialog_opened")
        .filter(|v| v.is_object())
        .or(fallback_dlg);
    Some(build_dialog_blocked_payload(meta, dlg, true))
}

impl super::super::BrowserEngine {
    pub(super) async fn call_snapshot_frame_cdp_dialog_aware(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        method: &str,
        params: Value,
        meta: Value,
    ) -> Result<SnapshotFrameCdp> {
        if let Some(dlg) = sess.pending_dialog_snapshot() {
            return Ok(SnapshotFrameCdp::DialogBlocked(
                build_dialog_blocked_payload(meta, Some(&dlg), true),
            ));
        }
        let res = match self
            .call_tab_cdp_dialog_aware(profile, tab_id, sess, method, params)
            .await
        {
            Ok(v) => v,
            Err(e) if is_cdp_timeout_error(&e) => {
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(SnapshotFrameCdp::DialogBlocked(
                        build_dialog_blocked_payload(meta, Some(&dlg), true),
                    ));
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        if is_dialog_opened(&res) {
            let live = sess.pending_dialog_snapshot();
            if let Some(blocked) =
                snapshot_frame_cdp_dialog_blocked_payload(meta, &res, live.as_ref())
            {
                return Ok(SnapshotFrameCdp::DialogBlocked(blocked));
            }
        }
        Ok(SnapshotFrameCdp::Value(res))
    }
}
