use super::cdp::{is_cdp_timeout_error, ActiveProfile, TabSession};
use super::transport::{normalize_screenshot_quality, ExtensionCommand};
use super::{build_dialog_blocked_payload, dom_js, BrowserEngine, DIALOG_PROBE_TIMEOUT};
use anyhow::Result;
use serde_json::{json, Value};
use std::sync::Arc;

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
        let mut text_meta: Option<Value> = None;
        for b in blocks {
            match b.get("type").and_then(|v| v.as_str()) {
                Some("image") => images.push(b),
                Some("text") if text_meta.is_none() => {
                    if let Some(txt) = b.get("text").and_then(|v| v.as_str()) {
                        text_meta =
                            Some(serde_json::from_str::<Value>(txt).unwrap_or_else(|_| json!(txt)));
                    }
                }
                _ => {}
            }
        }
        return (text_meta.unwrap_or_else(|| json!({})), images, is_err);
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
    if !images.is_empty() {
        let mut content = vec![json!({
            "type": "text",
            "text": out_meta.to_string()
        })];
        content.extend(images);
        return json!({
            "content": content,
            "isError": out_is_error || snap_is_error
        });
    }
    out_meta
}

pub(super) fn attach_snapshot_error(out: Value, err: &anyhow::Error) -> Value {
    let (mut out_meta, images, out_is_error) = unwrap_mcp_content(out);
    out_meta["snapshot_error"] = json!(err.to_string());
    if !images.is_empty() {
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

impl BrowserEngine {
    /// Tool: browser_snapshot (Shadow DOM + same-origin iframe walker + diff + Set-of-Mark hybrid + native MCP image)
    pub async fn snapshot(&self, args: &Value) -> Result<Value> {
        if self.transport.select(args).is_extension() {
            return self
                .transport
                .execute_extension(ExtensionCommand::snapshot(args))
                .await;
        }
        let profile = self.resolve_profile(args).await?;
        let (tab_id, mut sess) = self
            .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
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

        let mode = match args
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("semantic")
            .to_ascii_lowercase()
            .as_str()
        {
            "hybrid" => "hybrid",
            "visual" => "visual",
            _ => "semantic",
        };
        let quality = normalize_screenshot_quality(args);
        let screenshot_format = match args
            .get("screenshot_format")
            .and_then(|v| v.as_str())
            .unwrap_or("jpeg")
            .to_ascii_lowercase()
            .as_str()
        {
            "webp" => "webp",
            _ => "jpeg",
        };
        let screenshot_mime = if screenshot_format == "webp" {
            "image/webp"
        } else {
            "image/jpeg"
        };

        if mode == "visual" {
            let shot = self
                .call_tab_cdp(
                    profile,
                    tab_id,
                    sess,
                    "Page.captureScreenshot",
                    json!({"format": screenshot_format, "quality": quality}),
                )
                .await?;
            let meta = json!({
                "profile": profile.kind,
                "attach_mode": profile.attach_mode,
                "cdp_port": profile.cdp_port,
                "tab_id": tab_id,
                "mode": "visual",
                "quality": quality
            });
            if let Some(b64) = shot.get("data").and_then(|v| v.as_str()) {
                return Ok(json!({
                    "content": [
                        {"type": "text", "text": meta.to_string()},
                        {"type": "image", "data": b64, "mimeType": screenshot_mime}
                    ],
                    "isError": false
                }));
            }
            return Ok(meta);
        }

        let max_elements = args
            .get("max_elements")
            .and_then(|v| v.as_u64())
            .unwrap_or(150);
        let query = args
            .get("query")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_lowercase();
        let diff_mode = args.get("since").and_then(|v| v.as_str()) == Some("latest");
        let viewport_only = args
            .get("viewport_only")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let include_screenshot = args
            .get("include_screenshot")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let annotate = args
            .get("annotate")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let use_som_hybrid = mode == "hybrid" || (annotate && include_screenshot);

        let js = dom_js::snapshot_walk_js(&query, max_elements, viewport_only)?;

        let eval_res = match self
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
        };
        if let Some(dlg) = eval_res.get("dialog_opened") {
            return Ok(build_dialog_blocked_payload(base_meta(), Some(dlg), true));
        }
        let val = eval_res
            .pointer("/result/value")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let rows: Vec<String> = val
            .get("rows")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let should_cache = query.is_empty() && !viewport_only;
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

        if use_som_hybrid {
            let _ = self
                .call_tab_cdp(
                    profile,
                    tab_id,
                    sess,
                    "Runtime.evaluate",
                    json!({"expression": dom_js::SOM_OVERLAY_INJECT_JS, "returnByValue": true}),
                )
                .await;
            let shot_res = self
                .call_tab_cdp(
                    profile,
                    tab_id,
                    sess,
                    "Page.captureScreenshot",
                    json!({"format": screenshot_format, "quality": quality}),
                )
                .await;
            let _ = self
                .call_tab_cdp(
                    profile,
                    tab_id,
                    sess,
                    "Runtime.evaluate",
                    json!({"expression": dom_js::SOM_OVERLAY_CLEANUP_JS, "returnByValue": true}),
                )
                .await;
            let shot = shot_res?;
            meta["annotated"] = json!(true);
            meta["quality"] = json!(quality);
            if let Some(b64) = shot.get("data").and_then(|v| v.as_str()) {
                return Ok(json!({
                    "content": [
                        {"type": "text", "text": meta.to_string()},
                        {"type": "image", "data": b64, "mimeType": screenshot_mime}
                    ],
                    "isError": false
                }));
            }
        } else if include_screenshot {
            let shot = self
                .call_tab_cdp(
                    profile,
                    tab_id,
                    sess,
                    "Page.captureScreenshot",
                    json!({"format": screenshot_format, "quality": quality}),
                )
                .await?;
            if let Some(b64) = shot.get("data").and_then(|v| v.as_str()) {
                return Ok(json!({
                    "content": [
                        {"type": "text", "text": meta.to_string()},
                        {"type": "image", "data": b64, "mimeType": screenshot_mime}
                    ],
                    "isError": false
                }));
            }
        }

        Ok(meta)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;

    #[test]
    fn merge_act_snapshot_hoists_hybrid_image_and_strips_redundant_meta() {
        let out = json!({
            "profile": "user",
            "attach_mode": "cdp",
            "cdp_port": 9222,
            "tab_id": "t1",
            "steps": [{"action": "click", "ok": true}]
        });

        // Diff / semantic plain JSON object
        let diff_snap = json!({
            "profile": "user",
            "attach_mode": "cdp",
            "cdp_port": 9222,
            "tab_id": "t1",
            "mode": "semantic",
            "diff": true,
            "tree": "+ [1] button \"Done\""
        });
        let merged_diff = merge_act_snapshot(out.clone(), diff_snap);
        assert!(merged_diff.get("content").is_none());
        assert_eq!(merged_diff["snapshot"]["tree"], "+ [1] button \"Done\"");
        assert!(merged_diff["snapshot"].get("profile").is_none());
        assert!(merged_diff["snapshot"].get("tab_id").is_none());

        // Hybrid MCP content block with image/jpeg
        let hybrid_meta = json!({
            "profile": "user",
            "attach_mode": "cdp",
            "cdp_port": 9222,
            "tab_id": "t1",
            "mode": "hybrid",
            "annotated": true,
            "tree": "[1] button \"Submit\""
        });
        let hybrid_snap = json!({
            "content": [
                {"type": "text", "text": hybrid_meta.to_string()},
                {"type": "image", "data": "QUJDRA==", "mimeType": "image/jpeg"}
            ],
            "isError": false
        });
        let merged_hybrid = merge_act_snapshot(out, hybrid_snap);
        assert_eq!(merged_hybrid["isError"], false);
        let content = merged_hybrid["content"].as_array().unwrap();
        assert_eq!(content.len(), 2);
        assert_eq!(content[0]["type"], "text");
        let parsed_text: Value =
            serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(parsed_text["tab_id"], "t1");
        assert_eq!(parsed_text["steps"][0]["ok"], true);
        assert_eq!(parsed_text["snapshot"]["mode"], "hybrid");
        assert_eq!(parsed_text["snapshot"]["tree"], "[1] button \"Submit\"");
        assert!(parsed_text["snapshot"].get("profile").is_none());
        assert_eq!(content[1]["type"], "image");
        assert_eq!(content[1]["mimeType"], "image/jpeg");
        assert_eq!(content[1]["data"], "QUJDRA==");
    }

    #[test]
    fn merge_act_snapshot_preserves_wrapped_out_images_and_error_flags() {
        // Out is already wrapped in MCP content (e.g. extension returned an image)
        let wrapped_out = json!({
            "content": [
                {"type": "text", "text": json!({"transport": "extension", "tab_id": 7, "steps": [{"action": "click", "ok": true}]}).to_string()},
                {"type": "image", "data": "T1VUSU1H", "mimeType": "image/jpeg"}
            ],
            "isError": false
        });
        let hybrid_snap = json!({
            "content": [
                {"type": "text", "text": json!({"transport": "extension", "tab_id": 7, "mode": "hybrid", "tree": "[1] button \"OK\""}).to_string()},
                {"type": "image", "data": "U05BUElNRw==", "mimeType": "image/jpeg"}
            ],
            "isError": true
        });
        let merged = merge_act_snapshot(wrapped_out.clone(), hybrid_snap);
        assert_eq!(merged["isError"], true);
        let blocks = merged["content"].as_array().unwrap();
        assert_eq!(blocks.len(), 3);
        let text_json: Value = serde_json::from_str(blocks[0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(text_json["transport"], "extension");
        assert!(text_json["snapshot"].get("transport").is_none());
        assert_eq!(text_json["snapshot"]["mode"], "hybrid");
        assert_eq!(blocks[1]["data"], "T1VUSU1H");
        assert_eq!(blocks[2]["data"], "U05BUElNRw==");

        // attach_snapshot_error preserves wrapped image blocks and records actionable error
        let with_err = attach_snapshot_error(wrapped_out, &anyhow!("tab closed mid-snapshot"));
        let err_blocks = with_err["content"].as_array().unwrap();
        assert_eq!(err_blocks.len(), 2);
        let err_meta: Value =
            serde_json::from_str(err_blocks[0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(err_meta["snapshot_error"], "tab closed mid-snapshot");
        assert_eq!(err_blocks[1]["data"], "T1VUSU1H");
    }

    fn parse_frame_ref_contract(raw: &str) -> (Option<u64>, String) {
        let trimmed = raw.trim();
        let inner = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed)
            .trim();
        if let Some(rest) = inner.strip_prefix('f').or_else(|| inner.strip_prefix('F')) {
            if let Some((fid_str, local)) = rest.split_once(':') {
                if !fid_str.is_empty() && fid_str.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(fid) = fid_str.parse::<u64>() {
                        let frame_id = if fid > 0 { Some(fid) } else { None };
                        return (frame_id, local.trim().to_string());
                    }
                }
            }
        }
        (None, inner.to_string())
    }

    #[test]
    fn frame_ref_parsing_handles_standard_and_frame_scoped_refs() {
        assert_eq!(parse_frame_ref_contract("12"), (None, "12".to_string()));
        assert_eq!(parse_frame_ref_contract("[12]"), (None, "12".to_string()));
        assert_eq!(
            parse_frame_ref_contract("f7:12"),
            (Some(7), "12".to_string())
        );
        assert_eq!(
            parse_frame_ref_contract("[f7:12]"),
            (Some(7), "12".to_string())
        );
        assert_eq!(
            parse_frame_ref_contract(" [F42:9] "),
            (Some(42), "9".to_string())
        );
        assert_eq!(parse_frame_ref_contract("f0:12"), (None, "12".to_string()));
    }

    #[test]
    fn forward_optional_snapshot_meta_handles_cross_origin_frames() {
        let mut meta = json!({"mode": "semantic"});
        let empty_val = json!({
            "blockers": [],
            "cross_origin_frames": [],
            "truncated": null
        });
        forward_optional_snapshot_meta(&mut meta, &empty_val);
        assert!(meta.get("blockers").is_none());
        assert!(meta.get("cross_origin_frames").is_none());
        assert!(meta.get("truncated").is_none());

        let populated_val = json!({
            "blockers": ["captcha"],
            "cross_origin_frames": [
                {"frame_id": 7, "url": "https://checkout.stripe.com/pay", "count": 3}
            ],
            "truncated": "node_cap"
        });
        forward_optional_snapshot_meta(&mut meta, &populated_val);
        assert_eq!(meta["blockers"], json!(["captcha"]));
        assert_eq!(meta["cross_origin_frames"][0]["frame_id"], 7);
        assert_eq!(
            meta["cross_origin_frames"][0]["url"],
            "https://checkout.stripe.com/pay"
        );
        assert_eq!(meta["cross_origin_frames"][0]["count"], 3);
        assert_eq!(meta["truncated"], "node_cap");
    }

    #[test]
    fn merge_act_snapshot_preserves_cross_origin_frames_and_scoped_refs() {
        let out = json!({
            "transport": "extension",
            "tab_id": "10",
            "steps": [{"action": "click", "ref": "f7:2", "ok": true}]
        });
        let snap = json!({
            "transport": "extension",
            "tab_id": "10",
            "mode": "semantic",
            "diff": false,
            "tree": "[1] button \"Checkout\"\n# frame f7 (https://pay.example.com/form)\n[f7:1] textbox \"Card\"\n[f7:2] button \"Pay\"",
            "cross_origin_frames": [
                {"frame_id": 7, "url": "https://pay.example.com/form?k=1", "count": 2}
            ]
        });
        let merged = merge_act_snapshot(out, snap);
        assert_eq!(
            merged["snapshot"]["cross_origin_frames"][0]["frame_id"],
            json!(7)
        );
        assert!(merged["snapshot"]["tree"]
            .as_str()
            .unwrap()
            .contains("[f7:2] button \"Pay\""));
    }
}
