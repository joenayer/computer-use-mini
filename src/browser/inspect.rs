use super::cdp::is_cdp_timeout_error;
use super::transport::ExtensionCommand;
use super::{
    atomic_write_bytes, build_dialog_blocked_payload, dom_js, drain_ring_events, fetch,
    BrowserEngine, DIALOG_PROBE_TIMEOUT,
};
use crate::guard;
use crate::updater::github::sha256_file_hex;
use anyhow::{anyhow, Result};
use futures_util::future::join_all;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

const MAX_DOWNLOAD_WAIT_MS: u64 = 30_000;
const DOWNLOAD_POLL_MS: u64 = 250;
const MAX_SHA256_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug)]
struct DownloadEntry {
    name: String,
    path: PathBuf,
    size_bytes: u64,
    modified_ms: u64,
    in_progress: bool,
}

impl DownloadEntry {
    fn to_json(&self) -> Value {
        json!({ "name": self.name, "path": self.path.to_string_lossy(), "size_bytes": self.size_bytes, "modified_ms": self.modified_ms, "in_progress": self.in_progress })
    }
}

fn is_in_progress_download(name: &str) -> bool {
    let lc = name.to_ascii_lowercase();
    lc.ends_with(".crdownload") || lc.ends_with(".part") || lc.ends_with(".tmp")
}

fn resolve_downloads_dir(dir_override: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = dir_override.map(str::trim).filter(|s| !s.is_empty()) {
        let expanded = crate::fs_ops::expand_path(raw);
        let expanded_str = expanded.to_string_lossy();
        if let Some(reason) = crate::guard::check_path_guard(&expanded_str, false) {
            return Err(anyhow!("downloads dir blocked: {reason}"));
        }
        return Ok(expanded);
    }
    for var in ["HOME", "USERPROFILE"] {
        if let Some(base) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(base).join("Downloads"));
        }
    }
    Err(anyhow!("cannot determine Downloads directory; pass 'dir'"))
}

fn scan_downloads_sync(
    dir: &Path,
    filename_contains: Option<&str>,
    since_ms: Option<u64>,
) -> Result<(Vec<DownloadEntry>, Vec<DownloadEntry>)> {
    if !dir.exists() {
        return Ok((Vec::new(), Vec::new()));
    }
    let needle = filename_contains
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let (mut completed, mut in_progress) = (Vec::new(), Vec::new());
    for entry in std::fs::read_dir(dir)? {
        let Ok(entry) = entry else { continue };
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let modified_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let item = DownloadEntry {
            in_progress: is_in_progress_download(&name),
            name,
            path: entry.path(),
            size_bytes: meta.len(),
            modified_ms,
        };
        if item.in_progress {
            in_progress.push(item);
        } else if needle
            .as_ref()
            .is_none_or(|n| item.name.to_ascii_lowercase().contains(n))
            && since_ms.is_none_or(|s| item.modified_ms >= s)
        {
            completed.push(item);
        }
    }
    let cmp = |a: &DownloadEntry, b: &DownloadEntry| {
        b.modified_ms
            .cmp(&a.modified_ms)
            .then_with(|| a.name.cmp(&b.name))
    };
    completed.sort_by(cmp);
    in_progress.sort_by(cmp);
    Ok((completed, in_progress))
}

async fn inspect_downloads(mode: &str, args: &Value) -> Result<Value> {
    let dir = resolve_downloads_dir(args.get("dir").and_then(|v| v.as_str()))?;
    let default_timeout = if mode == "wait_download" { 10_000 } else { 0 };
    let timeout_ms = args
        .get("timeout_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(default_timeout)
        .min(MAX_DOWNLOAD_WAIT_MS);
    let filename_contains = args
        .get("filename_contains")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let since_ms = args.get("since_ms").and_then(|v| v.as_u64());
    let limit = args
        .get("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(10)
        .clamp(1, 50) as usize;
    let has_filter = filename_contains
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
        || since_ms.is_some();

    let (start, deadline) = (Instant::now(), Duration::from_millis(timeout_ms));
    let mut prev_top: Option<(PathBuf, u64)> = None;
    let mut settled = false;
    let (mut completed, mut in_progress);
    loop {
        let (d, fc) = (dir.clone(), filename_contains.clone());
        let (c, ip) =
            tokio::task::spawn_blocking(move || scan_downloads_sync(&d, fc.as_deref(), since_ms))
                .await??;
        (completed, in_progress) = (c, ip);
        if timeout_ms == 0 {
            settled = in_progress.is_empty();
            break;
        }
        let cur_top = completed.first().map(|e| (e.path.clone(), e.size_bytes));
        let empty_ok = cur_top.is_none() && !has_filter && mode != "wait_download";
        if in_progress.is_empty() && ((cur_top.is_some() && prev_top == cur_top) || empty_ok) {
            settled = true;
            break;
        }
        prev_top = cur_top;
        let elapsed = start.elapsed();
        if elapsed >= deadline {
            break;
        }
        tokio::time::sleep(
            deadline
                .saturating_sub(elapsed)
                .min(Duration::from_millis(DOWNLOAD_POLL_MS)),
        )
        .await;
    }

    let mut sha256: Option<String> = None;
    if settled && (mode == "wait_download" || timeout_ms > 0) {
        if let Some(top) = completed
            .first()
            .filter(|e| e.size_bytes <= MAX_SHA256_BYTES)
        {
            let p = top.path.clone();
            if let Ok(Ok(digest)) = tokio::task::spawn_blocking(move || sha256_file_hex(&p)).await {
                sha256 = Some(digest);
            }
        }
    }
    let files_json: Vec<Value> = completed
        .iter()
        .take(limit)
        .map(DownloadEntry::to_json)
        .collect();
    let in_progress_json: Vec<Value> = in_progress.iter().map(DownloadEntry::to_json).collect();
    let mut out = json!({
        "mode": mode, "dir": dir.to_string_lossy(), "settled": settled,
        "timed_out": timeout_ms > 0 && !settled,
        "in_progress_count": in_progress_json.len(), "in_progress": in_progress_json,
        "count": files_json.len(), "files": files_json,
    });
    if let Some(digest) = sha256 {
        out["sha256"] = json!(digest);
    }
    Ok(out)
}

fn youtube_transcript_js(max_chars: u64, preferred_lang: &str) -> Result<String> {
    let lang_json = serde_json::to_string(preferred_lang)?;
    Ok(format!(
        r#"(async () => {{
  const limit = {max_chars};
  const langPref = {lang_json}.trim().toLowerCase() || "en";
  const url = location.href;
  const title = document.title;
  let videoId = "";
  try {{
    const u = new URL(url);
    if (!/(^|\.)youtube\.com$/i.test(u.hostname) && !/(^|\.)youtu\.be$/i.test(u.hostname)) {{
      return {{ ok: false, url, title, error: "Not a YouTube watch page (expected youtube.com/watch)" }};
    }}
    videoId = u.searchParams.get("v") || "";
  }} catch (err) {{
    return {{ ok: false, url, title, error: "Invalid URL: " + (err && err.message ? err.message : String(err)) }};
  }}
  let playerResp = null;
  try {{
    const mp = document.getElementById("movie_player");
    if (mp && typeof mp.getPlayerResponse === "function") {{
      const live = mp.getPlayerResponse();
      if (live && (!videoId || (live.videoDetails && live.videoDetails.videoId === videoId))) playerResp = live;
    }}
  }} catch (err) {{ void err; }}
  if (!playerResp && window.ytInitialPlayerResponse) playerResp = window.ytInitialPlayerResponse;
  if (!videoId && playerResp && playerResp.videoDetails && playerResp.videoDetails.videoId) {{
    videoId = String(playerResp.videoDetails.videoId);
  }}
  const tracks = playerResp && playerResp.captions && playerResp.captions.playerCaptionsTracklistRenderer
    ? playerResp.captions.playerCaptionsTracklistRenderer.captionTracks
    : null;
  if (!Array.isArray(tracks) || tracks.length === 0) {{
    return {{ ok: false, url, title, video_id: videoId || null, error: "No caption tracks found in ytInitialPlayerResponse" }};
  }}
  const norm = (t) => String((t && t.languageCode) || "").toLowerCase();
  const manual = tracks.filter((t) => !t || t.kind !== "asr");
  const track =
    manual.find((t) => norm(t) === langPref || norm(t).startsWith(langPref + "-")) ||
    tracks.find((t) => norm(t) === langPref || norm(t).startsWith(langPref + "-")) ||
    manual[0] || tracks[0];
  const baseUrl = track && track.baseUrl;
  if (!baseUrl) {{
    return {{ ok: false, url, title, video_id: videoId || null, error: "Selected caption track has no baseUrl" }};
  }}
  const fmtTime = (ms) => {{
    const totalSec = Math.max(0, Math.floor((Number(ms) || 0) / 1000));
    const hrs = Math.floor(totalSec / 3600);
    const mins = Math.floor((totalSec % 3600) / 60);
    const secs = totalSec % 60;
    const pad = (n) => String(n).padStart(2, "0");
    return hrs > 0 ? `${{pad(hrs)}}:${{pad(mins)}}:${{pad(secs)}}` : `${{pad(mins)}}:${{pad(secs)}}`;
  }};
  const lines = [];
  try {{
    const jsonUrl = baseUrl.includes("fmt=") ? baseUrl : baseUrl + "&fmt=json3";
    const resp = await fetch(jsonUrl, {{ credentials: "include" }});
    if (!resp.ok) {{
      return {{ ok: false, url, title, video_id: videoId || null, error: "Timedtext fetch failed with HTTP " + resp.status }};
    }}
    const raw = await resp.text();
    let parsedJson = null;
    try {{ parsedJson = JSON.parse(raw); }} catch (err) {{ void err; }}
    if (parsedJson && Array.isArray(parsedJson.events)) {{
      for (const ev of parsedJson.events) {{
        if (!ev || !Array.isArray(ev.segs)) continue;
        const txt = ev.segs.map((s) => (s && typeof s.utf8 === "string" ? s.utf8 : "")).join("").replace(/\s+/g, " ").trim();
        if (txt) lines.push(`[${{fmtTime(ev.tStartMs)}}] ${{txt}}`);
      }}
    }} else {{
      const doc = new DOMParser().parseFromString(raw, "text/xml");
      for (const n of doc.querySelectorAll("text, p")) {{
        const txt = (n.textContent || "").replace(/\s+/g, " ").trim();
        if (!txt) continue;
        const startSec = Number(n.getAttribute("start"));
        const tMs = Number.isFinite(startSec) ? startSec * 1000 : Number(n.getAttribute("t")) || 0;
        lines.push(`[${{fmtTime(tMs)}}] ${{txt}}`);
      }}
    }}
  }} catch (err) {{
    return {{ ok: false, url, title, video_id: videoId || null, error: "Failed to fetch/parse timedtext: " + (err && err.message ? err.message : String(err)) }};
  }}
  if (lines.length === 0) {{
    return {{ ok: false, url, title, video_id: videoId || null, error: "Caption track returned zero transcript lines" }};
  }}
  const full = lines.join("\n");
  const truncated = full.length > limit;
  return {{
    ok: true, url, title, video_id: videoId || null,
    language: track.languageCode || null,
    track_name: (track.name && track.name.simpleText) || (track.name && Array.isArray(track.name.runs) ? track.name.runs.map((r) => r.text).join("") : null),
    is_auto_generated: track.kind === "asr",
    available_languages: tracks.map((t) => t.languageCode).filter(Boolean),
    line_count: lines.length, char_count: full.length, truncated,
    transcript: truncated ? full.slice(0, limit) : full
  }};
}})()"#
    ))
}

fn workspace_export_js(max_chars: u64) -> String {
    format!(
        r#"(async () => {{
  const limit = {max_chars};
  const url = location.href;
  const title = document.title;
  const m = url.match(/^https:\/\/docs\.google\.com\/(document|spreadsheets|presentation)(\/u\/\d+)?\/d\/([a-zA-Z0-9_-]+)/);
  if (!m) {{
    return {{ ok: false, url, title, error: "Not a Google Docs/Sheets/Slides URL (expected docs.google.com/{{document,spreadsheets,presentation}}/d/{{id}})" }};
  }}
  const docType = m[1], userPrefix = m[2] || "", docId = m[3];
  const format = docType === "spreadsheets" ? "csv" : "txt";
  let exportUrl = `https://docs.google.com/${{docType}}${{userPrefix}}/d/${{docId}}/export?format=${{format}}`;
  if (docType === "spreadsheets") {{
    const gidMatch = url.match(/[?#&]gid=(\d+)/);
    if (gidMatch) exportUrl += `&gid=${{gidMatch[1]}}`;
  }}
  try {{
    const resp = await fetch(exportUrl, {{ credentials: "include" }});
    const contentType = resp.headers.get("content-type") || "";
    const raw = await resp.text();
    if (!resp.ok) {{
      return {{ ok: false, url, title, doc_type: docType, doc_id: docId, format, export_url: exportUrl, status: resp.status, error: "Workspace export failed with HTTP " + resp.status }};
    }}
    if (/text\/html/i.test(contentType)) {{
      return {{ ok: false, url, title, doc_type: docType, doc_id: docId, format, export_url: exportUrl, status: resp.status, error: "Workspace export returned HTML instead of text/CSV (session may be signed out or lacking export permission)" }};
    }}
    const cleaned = raw.replace(/^\uFEFF/, "");
    const truncated = cleaned.length > limit;
    return {{ ok: true, url, title, doc_type: docType, doc_id: docId, format, export_url: exportUrl, status: resp.status, char_count: cleaned.length, truncated, content: truncated ? cleaned.slice(0, limit) : cleaned }};
  }} catch (err) {{
    return {{ ok: false, url, title, doc_type: docType, doc_id: docId, format, export_url: exportUrl, error: "Workspace export fetch failed: " + (err && err.message ? err.message : String(err)) }};
  }}
}})()"#
    )
}

const WEBMCP_INSPECT_JS: &str = r#"(async () => {
  const url = location.href;
  const title = document.title;
  const mc = typeof navigator !== "undefined" ? navigator.modelContext : undefined;
  if (!mc) return { ok: true, supported: false, url, title, count: 0, tools: [] };
  let rawTools = [];
  let source = "none";
  try {
    if (typeof mc.listTools === "function") {
      const res = await mc.listTools();
      rawTools = Array.isArray(res) ? res : (res && Array.isArray(res.tools) ? res.tools : []);
      source = "listTools";
    } else if (typeof mc.getTools === "function") {
      const res = await mc.getTools();
      rawTools = Array.isArray(res) ? res : (res && Array.isArray(res.tools) ? res.tools : []);
      source = "getTools";
    } else if (Array.isArray(mc.tools)) {
      rawTools = mc.tools;
      source = "tools";
    }
  } catch (err) {
    return { ok: false, supported: true, url, title, error: "navigator.modelContext inspection failed: " + (err && err.message ? err.message : String(err)), count: 0, tools: [] };
  }
  const safeClone = (val) => {
    if (val === undefined) return null;
    try { return JSON.parse(JSON.stringify(val)); } catch (err) { void err; return String(val); }
  };
  const tools = rawTools.map((t) => ({
    name: t && typeof t.name === "string" ? t.name : "",
    description: t && typeof t.description === "string" ? t.description : "",
    inputSchema: safeClone(t ? (t.inputSchema ?? t.input_schema ?? t.parameters ?? null) : null),
    ...(t && t.annotations ? { annotations: safeClone(t.annotations) } : {})
  }));
  return { ok: true, supported: true, source, url, title, count: tools.length, tools };
})()"#;

impl BrowserEngine {
    /// Tool: browser_eval
    pub async fn eval(&self, args: &Value) -> Result<Value> {
        if self.transport.select(args).is_extension() {
            return self
                .transport
                .execute_extension(ExtensionCommand::eval(args))
                .await;
        }
        let profile = self.resolve_profile(args).await?;
        let (tab_id, mut sess) = self
            .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
            .await?;

        if let Some(fetch_url) = args.get("fetch_url").and_then(|v| v.as_str()) {
            let method = args.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
            let body = args.get("body").and_then(|v| v.as_str());
            let expr = dom_js::eval_fetch_js(fetch_url, method, body)?;
            let res = self
                .call_tab_cdp(
                    &profile,
                    &tab_id,
                    &mut sess,
                    "Runtime.evaluate",
                    json!({"expression": expr, "awaitPromise": true, "returnByValue": true}),
                )
                .await?;
            return Ok(json!({
                "profile": profile.kind,
                "attach_mode": profile.attach_mode,
                "cdp_port": profile.cdp_port,
                "tab_id": tab_id,
                "fetch": res.pointer("/result/value")
            }));
        }

        let expression = args
            .get("expression")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("provide 'expression' or 'fetch_url'"))?;

        let res = self
            .call_tab_cdp(
                &profile,
                &tab_id,
                &mut sess,
                "Runtime.evaluate",
                json!({"expression": expression, "awaitPromise": true, "returnByValue": true}),
            )
            .await?;

        if let Some(exc) = res.get("exceptionDetails") {
            return Ok(json!({
                "profile": profile.kind,
                "attach_mode": profile.attach_mode,
                "cdp_port": profile.cdp_port,
                "tab_id": tab_id,
                "exception": exc
            }));
        }
        Ok(json!({
            "profile": profile.kind,
            "attach_mode": profile.attach_mode,
            "cdp_port": profile.cdp_port,
            "tab_id": tab_id,
            "result": res.pointer("/result/value")
        }))
    }

    /// Tool: browser_inspect
    pub async fn inspect(&self, args: &Value) -> Result<Value> {
        let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("text");
        if matches!(mode, "downloads" | "wait_download") {
            return inspect_downloads(mode, args).await;
        }
        if mode == "fast_fetch" {
            let max_chars = args
                .get("max_chars")
                .and_then(|v| v.as_u64())
                .unwrap_or(24_000) as usize;
            if let Some(urls_arr) = args.get("urls").and_then(|v| v.as_array()) {
                let url_list: Vec<String> = urls_arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .take(fetch::MAX_FAST_FETCH_URLS)
                    .collect();
                if url_list.is_empty() {
                    return Err(anyhow!("'urls' array is empty for mode='fast_fetch'"));
                }
                let batch_start = Instant::now();
                let futs = url_list.into_iter().map(|u| async move {
                    let started = Instant::now();
                    match fetch::fast_fetch_one(&self.fetch_http, &u, max_chars).await {
                        Ok(mut v) => {
                            if let Some(obj) = v.as_object_mut() {
                                obj.insert(
                                    "elapsed_ms".to_string(),
                                    json!(started.elapsed().as_millis() as u64),
                                );
                            }
                            v
                        }
                        Err(e) => json!({
                            "url": u,
                            "error": e.to_string(),
                            "elapsed_ms": started.elapsed().as_millis() as u64
                        }),
                    }
                });
                let results = join_all(futs).await;
                return Ok(json!({
                    "mode": "fast_fetch",
                    "browser_launched": false,
                    "count": results.len(),
                    "elapsed_ms": batch_start.elapsed().as_millis() as u64,
                    "results": results
                }));
            }
            let url = args
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing 'url' or 'urls' for mode='fast_fetch'"))?;
            let started = Instant::now();
            let mut res = fetch::fast_fetch_one(&self.fetch_http, url, max_chars).await?;
            if let Some(obj) = res.as_object_mut() {
                obj.insert(
                    "elapsed_ms".to_string(),
                    json!(started.elapsed().as_millis() as u64),
                );
            }
            return Ok(res);
        }

        let is_ext_fast_path = matches!(mode, "youtube_transcript" | "workspace_export" | "webmcp");
        let use_extension = if is_ext_fast_path {
            self.transport.select(args).is_extension()
        } else {
            self.transport.select_for_inspect(args, mode).is_extension()
        };
        if use_extension {
            return self
                .transport
                .execute_extension(ExtensionCommand::inspect(args))
                .await;
        }

        let profile = self.resolve_profile(args).await?;
        let (tab_id, mut sess) = self
            .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
            .await?;
        let clear = args.get("clear").and_then(|v| v.as_bool()).unwrap_or(false);
        let filter_lc = args
            .get("filter")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
        let mut base = Self::profile_meta(&profile);
        base["tab_id"] = json!(tab_id);

        if args
            .get("bypass_sw")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            let _ = self
                .call_tab_cdp(&profile, &tab_id, &mut sess, "Network.enable", json!({}))
                .await;
            self.call_tab_cdp(
                &profile,
                &tab_id,
                &mut sess,
                "Network.setBypassServiceWorker",
                json!({"bypass": true}),
            )
            .await?;
            base["bypass_sw"] = json!(true);
        }

        match mode {
            "text" => {
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(build_dialog_blocked_payload(base, Some(&dlg), false));
                }
                let max_chars = args
                    .get("max_chars")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(24_000);
                let expr = dom_js::extract_text_js(max_chars);
                let res = match self
                    .call_tab_cdp_dialog_aware_timeout(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Runtime.evaluate",
                        json!({"expression": expr, "returnByValue": true}),
                        DIALOG_PROBE_TIMEOUT,
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(e) if is_cdp_timeout_error(&e) => {
                        let dlg = sess.pending_dialog_snapshot();
                        return Ok(build_dialog_blocked_payload(base, dlg.as_ref(), false));
                    }
                    Err(e) => return Err(e),
                };
                if let Some(dlg) = res.get("dialog_opened") {
                    return Ok(build_dialog_blocked_payload(base, Some(dlg), false));
                }
                base["page"] = res.pointer("/result/value").cloned().unwrap_or(Value::Null);
                Ok(base)
            }
            "console" => {
                let (items, total_matched) =
                    drain_ring_events(&sess.console_logs, &filter_lc, limit, clear);
                base["count"] = json!(items.len());
                base["total_matched"] = json!(total_matched);
                base["console"] = Value::Array(items);
                Ok(base)
            }
            "network" => {
                let (items, total_matched) =
                    drain_ring_events(&sess.network_events, &filter_lc, limit, clear);
                base["count"] = json!(items.len());
                base["total_matched"] = json!(total_matched);
                base["network"] = Value::Array(items);
                Ok(base)
            }
            "cookies" => {
                let res = self
                    .call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Network.getCookies",
                        json!({}),
                    )
                    .await?;
                let domain = args.get("domain").and_then(|v| v.as_str());
                let cookies = res
                    .get("cookies")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let filtered = fetch::filter_cookies_by_domain(cookies, domain);
                base["count"] = json!(filtered.len());
                base["cookies"] = Value::Array(filtered);
                Ok(base)
            }
            "set_cookies" => {
                let cookies = args
                    .get("cookies")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| anyhow!("missing 'cookies' array for mode='set_cookies'"))?;
                let count = cookies.len();
                self.call_tab_cdp(
                    &profile,
                    &tab_id,
                    &mut sess,
                    "Network.setCookies",
                    json!({"cookies": cookies}),
                )
                .await?;
                base["set"] = json!(count);
                Ok(base)
            }
            "sync_cookies" => {
                let source_req = args
                    .get("source_profile")
                    .and_then(|v| v.as_str())
                    .unwrap_or("user");
                if !matches!(source_req, "user" | "agent") {
                    return Err(anyhow!(
                        "unknown source_profile '{source_req}'; use user or agent"
                    ));
                }
                let src_profile = self
                    .resolve_profile(&json!({"profile": source_req}))
                    .await?;
                let (src_tab_id, mut src_sess) = self.get_tab_session(&src_profile, None).await?;
                let res = self
                    .call_tab_cdp(
                        &src_profile,
                        &src_tab_id,
                        &mut src_sess,
                        "Network.getCookies",
                        json!({}),
                    )
                    .await?;
                let domain = args.get("domain").and_then(|v| v.as_str());
                let cookies = res
                    .get("cookies")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let filtered = fetch::filter_cookies_by_domain(cookies, domain);
                let count = filtered.len();
                if !filtered.is_empty() {
                    self.call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Network.setCookies",
                        json!({"cookies": filtered}),
                    )
                    .await?;
                }
                base["synced"] = json!(count);
                base["source_profile"] = json!(src_profile.kind);
                base["target_profile"] = json!(profile.kind);
                Ok(base)
            }
            "perf" => {
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(build_dialog_blocked_payload(base, Some(&dlg), false));
                }
                let res = match self
                    .call_tab_cdp_dialog_aware_timeout(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Runtime.evaluate",
                        json!({"expression": dom_js::PERF_METRICS_JS, "returnByValue": true}),
                        DIALOG_PROBE_TIMEOUT,
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(e) if is_cdp_timeout_error(&e) => {
                        let dlg = sess.pending_dialog_snapshot();
                        return Ok(build_dialog_blocked_payload(base, dlg.as_ref(), false));
                    }
                    Err(e) => return Err(e),
                };
                if let Some(dlg) = res.get("dialog_opened") {
                    return Ok(build_dialog_blocked_payload(base, Some(dlg), false));
                }
                base["perf"] = res.pointer("/result/value").cloned().unwrap_or(Value::Null);
                Ok(base)
            }
            "pdf" => {
                let output_path = args
                    .get("output_path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("missing 'output_path' for mode='pdf'"))?;
                let confirm = args
                    .get("confirm_destructive")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let expanded = crate::fs_ops::expand_path(output_path);
                let expanded_str = expanded.to_string_lossy().to_string();
                if let Some(reason) = guard::check_path_guard(&expanded_str, confirm) {
                    return Ok(json!({"blocked": true, "reason": reason}));
                }
                let res = self
                    .call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Page.printToPDF",
                        json!({"printBackground": true}),
                    )
                    .await?;
                let b64 = res
                    .get("data")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("no PDF data returned"))?;
                let bytes =
                    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)?;
                let out_p = expanded.clone();
                let len = bytes.len();
                tokio::task::spawn_blocking(move || atomic_write_bytes(&out_p, &bytes)).await??;
                base["saved_pdf"] = json!(expanded_str);
                base["bytes"] = json!(len);
                Ok(base)
            }
            "youtube_transcript" | "workspace_export" | "webmcp" => {
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(build_dialog_blocked_payload(base, Some(&dlg), false));
                }
                let max_chars = args
                    .get("max_chars")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(24_000);
                let expr = match mode {
                    "youtube_transcript" => youtube_transcript_js(
                        max_chars,
                        if filter_lc.is_empty() {
                            "en"
                        } else {
                            &filter_lc
                        },
                    )?,
                    "workspace_export" => workspace_export_js(max_chars),
                    _ => WEBMCP_INSPECT_JS.to_string(),
                };
                let res = match self
                    .call_tab_cdp_dialog_aware_timeout(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Runtime.evaluate",
                        json!({"expression": expr, "awaitPromise": true, "returnByValue": true}),
                        DIALOG_PROBE_TIMEOUT,
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(e) if is_cdp_timeout_error(&e) => {
                        let dlg = sess.pending_dialog_snapshot();
                        return Ok(build_dialog_blocked_payload(base, dlg.as_ref(), false));
                    }
                    Err(e) => return Err(e),
                };
                if let Some(dlg) = res.get("dialog_opened") {
                    return Ok(build_dialog_blocked_payload(base, Some(dlg), false));
                }
                base["mode"] = json!(mode);
                if let Some(val) = res.pointer("/result/value").and_then(|v| v.as_object()) {
                    if let Some(obj) = base.as_object_mut() {
                        for (k, v) in val {
                            obj.insert(k.clone(), v.clone());
                        }
                    }
                } else {
                    base["result"] = res.pointer("/result/value").cloned().unwrap_or(Value::Null);
                }
                Ok(base)
            }
            other => Err(anyhow!(
                "unknown mode '{other}'; use text, fast_fetch, downloads, wait_download, console, network, cookies, set_cookies, sync_cookies, perf, pdf, youtube_transcript, workspace_export, or webmcp"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_path_extractors_generate_valid_js_expressions() {
        let yt = youtube_transcript_js(12_000, "en").expect("yt js");
        assert!(yt.contains("ytInitialPlayerResponse"));
        assert!(yt.contains("playerCaptionsTracklistRenderer"));
        assert!(yt.contains("const limit = 12000;"));

        let ws = workspace_export_js(8_000);
        assert!(ws.contains("docs.google.com"));
        assert!(ws.contains("const limit = 8000;"));

        assert!(WEBMCP_INSPECT_JS.contains("navigator.modelContext"));
    }

    fn make_temp_dl_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("cum_dl_test_{}_{}", label, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn resolve_downloads_dir_blocks_protected_and_traversal_paths() {
        assert!(resolve_downloads_dir(Some("/etc")).is_err());
        assert!(resolve_downloads_dir(Some("/tmp/../etc")).is_err());
        assert!(resolve_downloads_dir(Some("~/../../etc")).is_err());
    }

    #[tokio::test]
    async fn wait_download_does_not_settle_immediately_on_empty_dir() {
        let dir = make_temp_dl_dir("empty_wait");
        let res = inspect_downloads(
            "wait_download",
            &json!({ "dir": dir.to_string_lossy(), "timeout_ms": 150 }),
        )
        .await
        .expect("wait_download empty dir");
        assert_eq!(res["settled"], false);
        assert_eq!(res["timed_out"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn downloads_detects_crdownload_and_filters_filename_contains() {
        let dir = make_temp_dl_dir("filter");
        std::fs::write(dir.join("invoice_2026.pdf"), b"pdf-bytes").unwrap();
        std::fs::write(dir.join("notes.txt"), b"notes").unwrap();
        std::fs::write(dir.join("big.zip.crdownload"), b"partial").unwrap();

        let res = inspect_downloads(
            "downloads",
            &json!({ "dir": dir.to_string_lossy(), "filename_contains": "INVOICE" }),
        )
        .await
        .expect("inspect downloads");
        assert_eq!(res["settled"], false);
        assert_eq!(res["in_progress_count"], 1);
        assert_eq!(res["in_progress"][0]["name"], "big.zip.crdownload");
        assert_eq!(res["in_progress"][0]["in_progress"], true);
        assert_eq!(res["count"], 1);
        assert_eq!(res["files"][0]["name"], "invoice_2026.pdf");
        assert_eq!(res["files"][0]["in_progress"], false);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wait_download_settles_after_crdownload_rename_and_returns_sha256() {
        let dir = make_temp_dl_dir("settle");
        let partial = dir.join("export.csv.crdownload");
        let final_path = dir.join("export.csv");
        let payload = b"id,name\n1,alpha\n";
        std::fs::write(&partial, payload).unwrap();

        let p_clone = partial.clone();
        let f_clone = final_path.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let _ = std::fs::rename(&p_clone, &f_clone);
        });

        let res = inspect_downloads(
            "wait_download",
            &json!({
                "dir": dir.to_string_lossy(),
                "timeout_ms": 5000,
                "filename_contains": "export.csv"
            }),
        )
        .await
        .expect("wait_download");
        let _ = handle.await;

        assert_eq!(res["settled"], true);
        assert_eq!(res["timed_out"], false);
        assert_eq!(res["in_progress_count"], 0);
        assert_eq!(res["count"], 1);
        assert_eq!(res["files"][0]["name"], "export.csv");
        assert_eq!(res["sha256"], crate::updater::github::sha256_hex(payload));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
