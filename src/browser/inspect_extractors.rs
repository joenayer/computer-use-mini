use anyhow::Result;

pub(super) fn youtube_transcript_js(max_chars: u64, preferred_lang: &str) -> Result<String> {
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

pub(super) fn workspace_export_js(max_chars: u64) -> String {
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

pub(super) const WEBMCP_INSPECT_JS: &str = r#"(async () => {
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

#[derive(Debug)]
pub(super) enum InspectPdfOutcome {
    BlockedByDialog(serde_json::Value),
    PdfBase64(String),
}

pub(super) fn classify_inspect_pdf_cdp_result(
    base: serde_json::Value,
    res: &serde_json::Value,
    fallback_dlg: Option<&serde_json::Value>,
) -> anyhow::Result<InspectPdfOutcome> {
    if super::super::act_cdp_classify::is_dialog_opened(res) {
        let dlg = super::super::act_cdp_classify::dialog_opened_metadata(res, fallback_dlg);
        return Ok(InspectPdfOutcome::BlockedByDialog(
            super::super::build_dialog_blocked_payload(base, dlg, false),
        ));
    }
    let b64 = res
        .get("data")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("no PDF data returned"))?;
    Ok(InspectPdfOutcome::PdfBase64(b64.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn inspect_pdf_cdp_result_blocks_on_dialog_and_extracts_b64() {
        let base = json!({"profile": "user", "tab_id": "t7"});
        let dlg_res = json!({"dialog_opened": {"type": "prompt", "message": "Enter code"}, "data": "JVBERi0="});
        let InspectPdfOutcome::BlockedByDialog(p) =
            classify_inspect_pdf_cdp_result(base.clone(), &dlg_res, None).unwrap()
        else {
            panic!("expected BlockedByDialog");
        };
        assert_eq!(p["tab_id"], "t7");
        assert_eq!(p["blocked_by_dialog"], true);
        assert_eq!(p["dialog_type"], "prompt");
        assert_eq!(p["dialog_message"], "Enter code");
        assert_eq!(p["pending_dialog"]["type"], "prompt");
        assert!(p["hint"].as_str().is_some_and(|s| !s.is_empty()));

        let ok_res = json!({"dialog_opened": null, "data": "  JVBERi0=  "});
        let InspectPdfOutcome::PdfBase64(b64) =
            classify_inspect_pdf_cdp_result(base.clone(), &ok_res, None).unwrap()
        else {
            panic!("expected PdfBase64");
        };
        assert_eq!(b64, "JVBERi0=");

        for bad in [json!({}), json!({"data": ""}), json!({"data": "   "})] {
            let e = classify_inspect_pdf_cdp_result(base.clone(), &bad, None).unwrap_err();
            assert!(e.to_string().contains("no PDF data returned"), "got: {e}");
        }
    }
}
