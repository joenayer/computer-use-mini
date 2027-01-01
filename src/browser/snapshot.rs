use super::act_cdp_classify::{dialog_opened_metadata, is_dialog_opened};
use super::cdp::{is_cdp_timeout_error, ActiveProfile, TabSession};
use super::transport::ExtensionCommand;
use super::{build_dialog_blocked_payload, dom_js, BrowserEngine, DIALOG_PROBE_TIMEOUT};
use anyhow::Result;
use serde_json::{json, Value};
use std::sync::Arc;

const MAX_CDP_CROSS_ORIGIN_FRAMES: usize = 8;

fn url_origin(raw: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(raw).ok()?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return None;
    }
    let origin = parsed.origin().ascii_serialization();
    if origin.is_empty() || origin == "null" {
        return None;
    }
    Some(origin)
}

fn format_frame_header_url(raw: &str) -> String {
    match reqwest::Url::parse(raw) {
        Ok(u) => {
            let origin = u.origin().ascii_serialization();
            if !origin.is_empty() && origin != "null" {
                format!("{origin}{}", u.path())
            } else {
                raw.to_string()
            }
        }
        Err(_) => raw.to_string(),
    }
}

fn collect_cross_origin_frames(node: &Value, main_origin: &str, out: &mut Vec<(String, String)>) {
    let Some(children) = node.get("childFrames").and_then(|v| v.as_array()) else {
        return;
    };
    for child in children {
        if out.len() >= MAX_CDP_CROSS_ORIGIN_FRAMES {
            return;
        }
        if let Some(frame) = child.get("frame") {
            let id = frame.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let url = frame.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let unreachable = frame
                .get("unreachableUrl")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !id.is_empty() && unreachable.is_empty() {
                if let Some(origin) = url_origin(url) {
                    if origin != main_origin && !out.iter().any(|(eid, _)| eid == id) {
                        out.push((id.to_string(), url.to_string()));
                    }
                }
            }
        }
        if out.len() < MAX_CDP_CROSS_ORIGIN_FRAMES {
            collect_cross_origin_frames(child, main_origin, out);
        }
    }
}

pub(super) fn extract_cross_origin_cdp_frames(
    frame_tree: &Value,
    main_url: &str,
) -> Vec<(String, String)> {
    let root = frame_tree.get("frameTree").unwrap_or(frame_tree);
    let resolved_main = if main_url.is_empty() {
        root.pointer("/frame/url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
    } else {
        main_url
    };
    let Some(main_origin) = url_origin(resolved_main) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_cross_origin_frames(root, &main_origin, &mut out);
    out
}

fn parse_root_frame_ref(raw: &str) -> (Option<usize>, String) {
    let trimmed = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    if let Some(rest) = trimmed
        .strip_prefix('f')
        .or_else(|| trimmed.strip_prefix('F'))
    {
        if let Some((num_part, local_part)) = rest.split_once(':') {
            if let Ok(idx) = num_part.parse::<usize>() {
                if idx > 0 {
                    return (Some(idx), local_part.trim().to_string());
                }
            }
        }
    }
    (None, trimmed.to_string())
}

fn is_missing_frame_cdp_error(err: &anyhow::Error) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    [
        "no frame",
        "frame not found",
        "frame was detached",
        "invalid frame",
        "cannot find context",
    ]
    .iter()
    .any(|pat| msg.contains(pat))
}

fn build_root_ref_not_found_payload(mut meta: Value, root_ref: &str) -> Value {
    if let Some(obj) = meta.as_object_mut() {
        obj.insert("ok".to_string(), Value::Bool(false));
        obj.insert(
            "error".to_string(),
            Value::String("root_ref_not_found".to_string()),
        );
        obj.insert("tree".to_string(), Value::String(String::new()));
        obj.insert("total_interactive".to_string(), json!(0));
        obj.insert(
            "hint".to_string(),
            Value::String(format!(
                "root_ref '{root_ref}' was not found or is detached; take a fresh snapshot without root_ref."
            )),
        );
    }
    meta
}

pub(super) fn rewrite_frame_snapshot_rows(frame_idx: usize, rows: &[String]) -> Vec<String> {
    rows.iter()
        .map(|row| {
            if let Some(rest) = row.strip_prefix('[') {
                if let Some(close) = rest.find(']') {
                    let num = &rest[..close];
                    if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
                        return format!("[f{frame_idx}:{num}]{}", &rest[close + 1..]);
                    }
                }
            }
            row.clone()
        })
        .collect()
}

fn extract_non_empty_strings(val: &Value, key: &str) -> Vec<String> {
    val.get(key)
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().filter(|s| !s.is_empty()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn forward_optional_snapshot_meta(meta: &mut Value, val: &Value) {
    if let Some(blockers) = val
        .get("blockers")
        .filter(|b| b.as_array().is_some_and(|a| !a.is_empty()))
    {
        meta["blockers"] = blockers.clone();
    }
    if let Some(cross_origin_frames) = val
        .get("cross_origin_frames")
        .filter(|f| f.as_array().is_some_and(|a| !a.is_empty()))
    {
        meta["cross_origin_frames"] = cross_origin_frames.clone();
    }
    if let Some(truncated) = val.get("truncated").filter(|t| !t.is_null()) {
        meta["truncated"] = truncated.clone();
    }
}

fn strip_redundant_snap_meta(val: &mut Value, has_transport: bool) {
    if let Some(obj) = val.as_object_mut() {
        obj.remove("profile");
        obj.remove("attach_mode");
        obj.remove("cdp_port");
        obj.remove("tab_id");
        if has_transport {
            obj.remove("transport");
        }
    }
}

fn unwrap_mcp_content(val: Value) -> (Value, Vec<Value>, bool) {
    if let Some(blocks) = val.get("content").and_then(|v| v.as_array()).cloned() {
        let is_err = val
            .get("isError")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let mut images = Vec::new();
        let mut texts: Vec<String> = Vec::new();
        for b in blocks {
            match b.get("type").and_then(|v| v.as_str()) {
                Some("image") => images.push(b),
                Some("text") => {
                    if let Some(txt) = b.get("text").and_then(|v| v.as_str()) {
                        if !txt.trim().is_empty() {
                            texts.push(txt.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        let text_meta = match texts.len() {
            0 => json!({}),
            1 => serde_json::from_str::<Value>(&texts[0]).unwrap_or_else(|_| json!(texts[0])),
            _ => {
                // Preserve primary JSON payload when present, attaching extra text blocks as notes
                let mut primary: Option<Value> = None;
                let mut notes: Vec<String> = Vec::new();
                for t in texts {
                    if primary.is_none() {
                        if let Ok(parsed) = serde_json::from_str::<Value>(&t) {
                            if parsed.is_object() {
                                primary = Some(parsed);
                                continue;
                            }
                        }
                    }
                    notes.push(t);
                }
                match primary {
                    Some(mut obj) => {
                        if !notes.is_empty() {
                            obj["notes"] = json!(notes);
                        }
                        obj
                    }
                    None => json!(notes.join("\n")),
                }
            }
        };
        return (text_meta, images, is_err);
    }
    (val, Vec::new(), false)
}

pub(super) fn merge_act_snapshot(out: Value, snap: Value) -> Value {
    let (mut out_meta, mut images, out_is_error) = unwrap_mcp_content(out);
    let (mut snap_meta, snap_images, snap_is_error) = unwrap_mcp_content(snap);
    let has_transport = out_meta.get("transport").is_some();
    strip_redundant_snap_meta(&mut snap_meta, has_transport);
    out_meta["snapshot"] = snap_meta;
    images.extend(snap_images);
    let is_error = out_is_error || snap_is_error;
    if !images.is_empty() || is_error {
        let mut content = vec![json!({
            "type": "text",
            "text": out_meta.to_string()
        })];
        content.extend(images);
        return json!({
            "content": content,
            "isError": is_error
        });
    }
    out_meta
}

pub(super) fn attach_snapshot_error(out: Value, err: &anyhow::Error) -> Value {
    let (mut out_meta, images, out_is_error) = unwrap_mcp_content(out);
    out_meta["snapshot_error"] = json!(err.to_string());
    if !images.is_empty() || out_is_error {
        let mut content = vec![json!({
            "type": "text",
            "text": out_meta.to_string()
        })];
        content.extend(images);
        return json!({
            "content": content,
            "isError": out_is_error
        });
    }
    out_meta
}

#[path = "snapshot_validate.rs"]
mod validate;

#[cfg(test)]
use validate::{snapshot_frame_cdp_dialog_blocked_payload, SnapshotRequest};
use validate::{validate_snapshot_request, SnapshotFrameCdp};

impl BrowserEngine {
    /// Tool: browser_snapshot (Shadow DOM + same-origin iframe walker + diff + Set-of-Mark hybrid + native MCP image)
    pub async fn snapshot(&self, args: &Value) -> Result<Value> {
        let _ = validate_snapshot_request(args)?;
        if self.transport.select(args).is_extension() {
            return self
                .transport
                .execute_extension(ExtensionCommand::snapshot(args))
                .await;
        }
        let profile = self.resolve_profile(args).await?;
        let tab_id_arg = super::validate_optional_tab_id(args, "snapshot")?;
        let (tab_id, mut sess) = self
            .get_tab_session(&profile, tab_id_arg.as_deref())
            .await?;
        self.snapshot_on_session(&profile, &tab_id, &mut sess, args)
            .await
    }

    pub(super) async fn snapshot_on_session(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        args: &Value,
    ) -> Result<Value> {
        let req = validate_snapshot_request(args)?;
        let base_meta = || {
            json!({
                "profile": profile.kind,
                "attach_mode": profile.attach_mode,
                "cdp_port": profile.cdp_port,
                "tab_id": tab_id,
            })
        };

        // Short-circuit immediately when a JS dialog is blocking page execution
        if let Some(dlg) = sess.pending_dialog_snapshot() {
            return Ok(build_dialog_blocked_payload(base_meta(), Some(&dlg), true));
        }

        let mode = req.mode;
        let quality = req.quality;
        let screenshot_format = req.screenshot_format;
        let screenshot_mime = if screenshot_format == "webp" {
            "image/webp"
        } else {
            "image/jpeg"
        };

        if mode == "visual" {
            let meta = json!({
                "profile": profile.kind,
                "attach_mode": profile.attach_mode,
                "cdp_port": profile.cdp_port,
                "tab_id": tab_id,
                "mode": "visual",
                "quality": quality
            });
            if let Some(dlg) = sess.pending_dialog_snapshot() {
                return Ok(build_dialog_blocked_payload(meta, Some(&dlg), true));
            }
            let shot = match self
                .call_tab_cdp_dialog_aware(
                    profile,
                    tab_id,
                    sess,
                    "Page.captureScreenshot",
                    json!({"format": screenshot_format, "quality": quality}),
                )
                .await
            {
                Ok(v) => v,
                Err(e) if is_cdp_timeout_error(&e) => {
                    if let Some(dlg) = sess.pending_dialog_snapshot() {
                        return Ok(build_dialog_blocked_payload(meta, Some(&dlg), true));
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            let fb = sess.pending_dialog_snapshot();
            return Ok(format_snapshot_screenshot_response(
                meta,
                &shot,
                screenshot_mime,
                true,
                fb.as_ref(),
            ));
        }

        let max_elements = req.max_elements;
        let query = req.query;
        let diff_mode = req.diff_mode;
        let viewport_only = req.viewport_only;
        let root_ref = req.root_ref;
        let interactive_only = req.interactive_only;
        let include_screenshot = req.include_screenshot;
        let annotate = req.annotate;
        let use_som_hybrid = mode == "hybrid" || (annotate && include_screenshot);

        let (target_frame_idx, effective_root_ref) = match root_ref.as_deref() {
            Some(raw) => {
                let (fidx, local) = parse_root_frame_ref(raw);
                (fidx, Some(local))
            }
            None => (None, None),
        };

        let js = dom_js::snapshot_walk_js_scoped(
            &query,
            max_elements,
            viewport_only,
            effective_root_ref.as_deref(),
            interactive_only,
        )?;

        let eval_res = if let Some(frame_idx) = target_frame_idx {
            let frame_tree = match self
                .call_snapshot_frame_cdp_dialog_aware(
                    profile,
                    tab_id,
                    sess,
                    "Page.getFrameTree",
                    json!({}),
                    base_meta(),
                )
                .await
            {
                Ok(SnapshotFrameCdp::Value(v)) => v,
                Ok(SnapshotFrameCdp::DialogBlocked(payload)) => return Ok(payload),
                Err(_) => json!({}),
            };
            let frames = extract_cross_origin_cdp_frames(&frame_tree, "");
            let Some((cdp_frame_id, _frame_url)) = frames.get(frame_idx.saturating_sub(1)) else {
                return Ok(build_root_ref_not_found_payload(
                    base_meta(),
                    root_ref.as_deref().unwrap_or(""),
                ));
            };
            let world = match self
                .call_snapshot_frame_cdp_dialog_aware(
                    profile,
                    tab_id,
                    sess,
                    "Page.createIsolatedWorld",
                    json!({"frameId": cdp_frame_id, "worldName": "mini_mcp_snap"}),
                    base_meta(),
                )
                .await
            {
                Ok(SnapshotFrameCdp::Value(w)) => w,
                Ok(SnapshotFrameCdp::DialogBlocked(payload)) => return Ok(payload),
                Err(e) if is_missing_frame_cdp_error(&e) => {
                    return Ok(build_root_ref_not_found_payload(
                        base_meta(),
                        root_ref.as_deref().unwrap_or(""),
                    ));
                }
                Err(e) => return Err(e),
            };
            let Some(context_id) = world.get("executionContextId").and_then(|v| v.as_i64()) else {
                return Ok(build_root_ref_not_found_payload(
                    base_meta(),
                    root_ref.as_deref().unwrap_or(""),
                ));
            };
            match self
                .call_tab_cdp_dialog_aware_timeout(
                    profile,
                    tab_id,
                    sess,
                    "Runtime.evaluate",
                    json!({"expression": js, "contextId": context_id, "returnByValue": true}),
                    DIALOG_PROBE_TIMEOUT,
                )
                .await
            {
                Ok(v) => v,
                Err(e) if is_cdp_timeout_error(&e) => {
                    let dlg = sess.pending_dialog_snapshot();
                    return Ok(build_dialog_blocked_payload(
                        base_meta(),
                        dlg.as_ref(),
                        true,
                    ));
                }
                Err(e) => return Err(e),
            }
        } else {
            match self
                .call_tab_cdp_dialog_aware_timeout(
                    profile,
                    tab_id,
                    sess,
                    "Runtime.evaluate",
                    json!({"expression": js, "returnByValue": true}),
                    DIALOG_PROBE_TIMEOUT,
                )
                .await
            {
                Ok(v) => v,
                Err(e) if is_cdp_timeout_error(&e) => {
                    let dlg = sess.pending_dialog_snapshot();
                    return Ok(build_dialog_blocked_payload(
                        base_meta(),
                        dlg.as_ref(),
                        true,
                    ));
                }
                Err(e) => return Err(e),
            }
        };
        if is_dialog_opened(&eval_res) {
            let live = sess.pending_dialog_snapshot();
            let dlg = dialog_opened_metadata(&eval_res, live.as_ref());
            return Ok(build_dialog_blocked_payload(base_meta(), dlg, true));
        }
        let val = eval_res
            .pointer("/result/value")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if val.get("error").and_then(|v| v.as_str()) == Some("root_ref_not_found") {
            return Ok(build_root_ref_not_found_payload(
                base_meta(),
                root_ref.as_deref().unwrap_or(""),
            ));
        }

        let raw_rows = extract_non_empty_strings(&val, "rows");
        let mut rows = if let Some(frame_idx) = target_frame_idx {
            rewrite_frame_snapshot_rows(frame_idx, &raw_rows)
        } else {
            raw_rows
        };
        let include_frames = args
            .get("include_frames")
            .and_then(|v| v.as_bool())
            .unwrap_or(true)
            && root_ref.is_none();
        let main_url = val.get("url").and_then(|v| v.as_str()).unwrap_or("");
        let mut blockers = extract_non_empty_strings(&val, "blockers");
        let mut cross_origin_frames: Vec<Value> = Vec::new();
        let mut child_interactive: u64 = 0;

        let skip_frame_tree = val.get("has_iframes").and_then(|v| v.as_bool()) == Some(false);
        if include_frames && !skip_frame_tree && sess.pending_dialog_snapshot().is_none() {
            if let Some(frame_tree) = self
                .call_tab_cdp_dialog_aware(profile, tab_id, sess, "Page.getFrameTree", json!({}))
                .await
                .ok()
                .filter(|v| !is_dialog_opened(v))
            {
                let frames = extract_cross_origin_cdp_frames(&frame_tree, main_url);
                if !frames.is_empty() {
                    let frame_futs = frames.into_iter().enumerate().map(
                        |(pos, (cdp_frame_id, frame_url))| {
                            let mut child_sess = Arc::clone(sess);
                            let js_ref = &js;
                            async move {
                                let frame_idx = pos + 1;
                                if child_sess.pending_dialog_snapshot().is_some() {
                                    return None;
                                }
                                let Ok(world) = self
                                    .call_tab_cdp_dialog_aware(
                                        profile,
                                        tab_id,
                                        &mut child_sess,
                                        "Page.createIsolatedWorld",
                                        json!({"frameId": &cdp_frame_id, "worldName": "mini_mcp_snap"}),
                                    )
                                    .await
                                else {
                                    return None;
                                };
                                if is_dialog_opened(&world) {
                                    return None;
                                }
                                let context_id =
                                    world.get("executionContextId").and_then(|v| v.as_i64())?;
                                let Ok(child_eval) = self
                                    .call_tab_cdp_dialog_aware_timeout(
                                        profile,
                                        tab_id,
                                        &mut child_sess,
                                        "Runtime.evaluate",
                                        json!({"expression": js_ref, "contextId": context_id, "returnByValue": true}),
                                        DIALOG_PROBE_TIMEOUT,
                                    )
                                    .await
                                else {
                                    return None;
                                };
                                if is_dialog_opened(&child_eval) {
                                    return None;
                                }
                                let child_val = child_eval.pointer("/result/value")?.clone();
                                Some((frame_idx, cdp_frame_id, frame_url, child_val))
                            }
                        },
                    );
                    let results = futures_util::future::join_all(frame_futs).await;
                    for (frame_idx, cdp_frame_id, frame_url, child_val) in
                        results.into_iter().flatten()
                    {
                        for b in extract_non_empty_strings(&child_val, "blockers") {
                            if !blockers.iter().any(|existing| existing == &b) {
                                blockers.push(b);
                            }
                        }
                        let child_rows = extract_non_empty_strings(&child_val, "rows");
                        if !child_rows.is_empty() {
                            let rewritten = rewrite_frame_snapshot_rows(frame_idx, &child_rows);
                            let count = rewritten.len();
                            rows.push(format!(
                                "# frame f{frame_idx} ({})",
                                format_frame_header_url(&frame_url)
                            ));
                            rows.extend(rewritten);
                            child_interactive = child_interactive.saturating_add(count as u64);
                            cross_origin_frames.push(json!({
                                "frame_id": frame_idx,
                                "cdp_frame_id": cdp_frame_id,
                                "url": frame_url,
                                "count": count
                            }));
                        }
                    }
                }
            }
        }

        let should_cache =
            query.is_empty() && !viewport_only && root_ref.is_none() && !interactive_only;
        let cache_key = format!("{}:{tab_id}", profile.kind);
        let rendered_tree = if diff_mode {
            let mut map = self
                .last_snapshots
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prev = map.get(&cache_key).cloned().unwrap_or_default();
            let diff_str = dom_js::diff_snapshot_rows(&prev, &rows);
            if should_cache {
                map.insert(cache_key, rows);
            }
            diff_str
        } else {
            if should_cache {
                self.last_snapshots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(cache_key, rows.clone());
            }
            rows.join("\n")
        };

        let pending_dialog = sess
            .pending_dialog
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        let mut meta = json!({
            "profile": profile.kind,
            "attach_mode": profile.attach_mode,
            "cdp_port": profile.cdp_port,
            "tab_id": tab_id,
            "mode": mode,
            "url": val["url"],
            "title": val["title"],
            "viewport": val["viewport"],
            "total_interactive": val["total_interactive"],
            "diff": diff_mode,
            "tree": rendered_tree
        });
        if let Some(dlg) = pending_dialog {
            meta["pending_dialog"] = dlg;
        }
        forward_optional_snapshot_meta(&mut meta, &val);
        if child_interactive > 0 {
            let main_total = val
                .get("total_interactive")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            meta["total_interactive"] = json!(main_total.saturating_add(child_interactive));
        }
        if !blockers.is_empty() {
            meta["blockers"] = json!(blockers);
        }
        if !cross_origin_frames.is_empty() {
            meta["cross_origin_frames"] = json!(cross_origin_frames);
        }

        if use_som_hybrid || include_screenshot {
            if let Some(dlg) = sess.pending_dialog_snapshot() {
                return Ok(build_dialog_blocked_payload(meta, Some(&dlg), false));
            }
            if use_som_hybrid {
                match self
                    .call_tab_cdp_dialog_aware(
                        profile,
                        tab_id,
                        sess,
                        "Runtime.evaluate",
                        json!({"expression": dom_js::SOM_OVERLAY_INJECT_JS, "returnByValue": true}),
                    )
                    .await
                {
                    Ok(r) if is_dialog_opened(&r) => {
                        let live = sess.pending_dialog_snapshot();
                        let dlg = dialog_opened_metadata(&r, live.as_ref());
                        return Ok(build_dialog_blocked_payload(meta, dlg, false));
                    }
                    Ok(_) => {}
                    Err(e) if is_cdp_timeout_error(&e) => {
                        if let Some(dlg) = sess.pending_dialog_snapshot() {
                            return Ok(build_dialog_blocked_payload(meta, Some(&dlg), false));
                        }
                    }
                    Err(_) => {}
                }
            }
            let shot_res = self
                .call_tab_cdp_dialog_aware(
                    profile,
                    tab_id,
                    sess,
                    "Page.captureScreenshot",
                    json!({"format": screenshot_format, "quality": quality}),
                )
                .await;
            let shot_blocked = shot_res.as_ref().ok().is_some_and(is_dialog_opened);
            let post_shot_dlg = sess.pending_dialog_snapshot();
            if use_som_hybrid && !shot_blocked && post_shot_dlg.is_none() {
                let _ = self
                    .call_tab_cdp_dialog_aware(
                        profile,
                        tab_id,
                        sess,
                        "Runtime.evaluate",
                        json!({"expression": dom_js::SOM_OVERLAY_CLEANUP_JS, "returnByValue": true}),
                    )
                    .await;
                meta["annotated"] = json!(true);
                meta["quality"] = json!(quality);
            }
            let shot = match shot_res {
                Ok(v) => v,
                Err(e) if is_cdp_timeout_error(&e) => {
                    if let Some(dlg) = post_shot_dlg.or_else(|| sess.pending_dialog_snapshot()) {
                        return Ok(build_dialog_blocked_payload(meta, Some(&dlg), false));
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            if let Some(dlg) = post_shot_dlg.filter(|_| !is_dialog_opened(&shot)) {
                return Ok(build_dialog_blocked_payload(meta, Some(&dlg), false));
            }
            let fb = sess.pending_dialog_snapshot();
            return Ok(format_snapshot_screenshot_response(
                meta,
                &shot,
                screenshot_mime,
                false,
                fb.as_ref(),
            ));
        }

        Ok(meta)
    }
}

fn format_snapshot_screenshot_response(
    meta: Value,
    shot: &Value,
    mime: &str,
    empty_tree: bool,
    fb: Option<&Value>,
) -> Value {
    if is_dialog_opened(shot) {
        let dlg = dialog_opened_metadata(shot, fb);
        return build_dialog_blocked_payload(meta, dlg, empty_tree);
    }
    if let Some(b64) = shot
        .get("data")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return json!({
            "content": [{"type": "text", "text": meta.to_string()}, {"type": "image", "data": b64, "mimeType": mime}],
            "isError": false
        });
    }
    meta
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;
