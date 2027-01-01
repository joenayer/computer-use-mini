// RPC 'inspect' (text, cookies, perf, youtube_transcript, workspace_export, webmcp) and 'eval' (MAIN world + CSP debugger fallback).
//
// Parity Note: perf metrics fields align with `PERF_METRICS_JS` in `src/browser/dom_js.rs`.

import {
  activeDialogs,
  validateOptionalTabId,
  validateOptionalAgentId,
  validateOptionalTransport,
  validateOptionalProfile,
} from "./state.js";
import {
  applyBypassServiceWorker,
  buildDialogBlockedResponse,
  evalViaDebugger,
  executeScriptWithDialogGuard,
} from "./debugger.js";
import { waitIfTabPaused } from "./visuals.js";
import { resolveTab } from "./tabs.js";
import { injectedExtractText } from "./extract_text.js";

function buildScriptTimeoutResponse(tab, mode) {
  return {
    ok: false,
    error: "script_timeout",
    tab_id: String(tab.id),
    window_id: tab.windowId,
    mode,
    url: tab.url || "",
    title: tab.title || "",
    hint: "Page script timed out with no JS dialog open; the tab may be busy or unresponsive.",
  };
}

const SUPPORTED_INSPECT_MODES = new Set([
  "text",
  "cookies",
  "perf",
  "youtube_transcript",
  "workspace_export",
  "webmcp",
]);

function validateInspectParams(params = {}) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("inspect params must be an object");
  }
  validateOptionalTransport(params, "inspect");
  validateOptionalProfile(params, "inspect");
  validateOptionalTabId(params, "inspect");
  validateOptionalAgentId(params, "inspect");
  let mode = "text";
  if (params.mode !== undefined && params.mode !== null) {
    if (typeof params.mode !== "string" || params.mode.trim() === "") {
      throw new Error("inspect 'mode' must be a non-empty string");
    }
    mode = params.mode.trim().toLowerCase();
  }
  if (!SUPPORTED_INSPECT_MODES.has(mode)) {
    throw new Error(`Unsupported inspect mode: ${mode}`);
  }

  for (const field of ["bypass_sw", "all"]) {
    const val = params[field];
    if (val !== undefined && val !== null && typeof val !== "boolean") {
      throw new Error(`inspect '${field}' must be a boolean`);
    }
  }

  let maxChars = 24_000;
  if (params.max_chars !== undefined && params.max_chars !== null) {
    if (
      typeof params.max_chars !== "number" ||
      !Number.isInteger(params.max_chars) ||
      params.max_chars < 1 ||
      params.max_chars > 1_000_000
    ) {
      throw new Error("inspect 'max_chars' must be an integer between 1 and 1000000");
    }
    maxChars = params.max_chars;
  }

  for (const field of ["filter", "domain", "url"]) {
    const val = params[field];
    if (val !== undefined && val !== null && typeof val !== "string") {
      throw new Error(`inspect '${field}' must be a string`);
    }
  }

  return {
    mode,
    bypassSw: params.bypass_sw === true,
    all: params.all === true,
    maxChars,
    filter: typeof params.filter === "string" ? params.filter.trim().toLowerCase() : "",
    domain: typeof params.domain === "string" ? params.domain.trim() : "",
    url: typeof params.url === "string" ? params.url.trim() : "",
  };
}

async function rpcInspect(params = {}) {
  const req = validateInspectParams(params);
  const { mode } = req;
  const tab = await resolveTab(params);
  const swBypassed = req.bypassSw;
  if (swBypassed) {
    await applyBypassServiceWorker(tab.id, true);
  }
  const withSw = (payload) => (swBypassed ? { ...payload, bypass_sw: true } : payload);

  if (mode === "text") {
    const existingDialog = activeDialogs.get(tab.id);
    if (existingDialog) {
      return buildDialogBlockedResponse(tab, existingDialog, { mode: "text" });
    }
    const maxChars = req.maxChars;
    const guardRes = await executeScriptWithDialogGuard(tab.id, {
      func: injectedExtractText,
      args: [{ maxChars }],
    });
    if (guardRes.blocked) {
      return buildDialogBlockedResponse(tab, guardRes.dialog, { mode: "text" });
    }
    if (guardRes.timedOut) {
      return buildScriptTimeoutResponse(tab, "text");
    }
    const result = guardRes.results?.[0]?.result;
    return withSw({
      tab_id: String(tab.id),
      window_id: tab.windowId,
      mode: "text",
      ...result,
    });
  }

  if (mode === "cookies") {
    const filter = {};
    if (req.domain) {
      filter.domain = req.domain;
    } else if (req.url) {
      filter.url = req.url;
    } else if (!req.all && tab.url && /^https?:\/\//i.test(tab.url)) {
      filter.url = tab.url;
    }
    const cookies = await chrome.cookies.getAll(filter);
    return withSw({
      tab_id: String(tab.id),
      window_id: tab.windowId,
      mode: "cookies",
      count: cookies.length,
      cookies: cookies.map((c) => ({
        name: c.name,
        value: c.value,
        domain: c.domain,
        path: c.path,
        secure: c.secure,
        httpOnly: c.httpOnly,
        sameSite: c.sameSite,
        expirationDate: c.expirationDate ?? null,
      })),
    });
  }

  if (mode === "perf") {
    const existingDialog = activeDialogs.get(tab.id);
    if (existingDialog) {
      return buildDialogBlockedResponse(tab, existingDialog, { mode: "perf" });
    }
    const guardRes = await executeScriptWithDialogGuard(tab.id, {
      func: () => {
        const nav = performance.getEntriesByType("navigation")[0];
        const paints = performance.getEntriesByType("paint") || [];
        const fcp = paints.find((p) => p.name === "first-contentful-paint");
        const lcpEntries = performance.getEntriesByType
          ? performance.getEntriesByType("largest-contentful-paint")
          : [];
        const lcp = lcpEntries.length ? lcpEntries[lcpEntries.length - 1] : null;
        const clsEntries = performance.getEntriesByType
          ? performance.getEntriesByType("layout-shift")
          : [];
        const cls = clsEntries.reduce(
          (sum, e) => sum + (e.hadRecentInput ? 0 : e.value || 0),
          0
        );
        const mem = performance.memory
          ? {
              used_js_heap_mb: +(performance.memory.usedJSHeapSize / 1048576).toFixed(2),
              total_js_heap_mb: +(performance.memory.totalJSHeapSize / 1048576).toFixed(2),
            }
          : null;
        return {
          url: location.href,
          title: document.title,
          navigation: nav
            ? {
                type: nav.type,
                dns_ms: Math.round(nav.domainLookupEnd - nav.domainLookupStart),
                tcp_ms: Math.round(nav.connectEnd - nav.connectStart),
                ttfb_ms: Math.round(nav.responseStart - nav.requestStart),
                dom_interactive_ms: Math.round(nav.domInteractive),
                dom_content_loaded_ms: Math.round(nav.domContentLoadedEventEnd),
                load_event_ms: Math.round(nav.loadEventEnd),
                transfer_size: nav.transferSize,
              }
            : null,
          fcp_ms: fcp ? Math.round(fcp.startTime) : null,
          lcp_ms: lcp ? Math.round(lcp.startTime) : null,
          cls: +cls.toFixed(4),
          resources: performance.getEntriesByType("resource").length,
          memory: mem,
        };
      },
    });
    if (guardRes.blocked) {
      return buildDialogBlockedResponse(tab, guardRes.dialog, { mode: "perf" });
    }
    if (guardRes.timedOut) {
      return buildScriptTimeoutResponse(tab, "perf");
    }
    const result = guardRes.results?.[0]?.result;
    return withSw({
      tab_id: String(tab.id),
      window_id: tab.windowId,
      mode: "perf",
      ...result,
    });
  }

  if (mode === "youtube_transcript") {
    const existingDialog = activeDialogs.get(tab.id);
    if (existingDialog) {
      return buildDialogBlockedResponse(tab, existingDialog, { mode: "youtube_transcript" });
    }
    const maxChars = req.maxChars;
    const preferredLang = req.filter || "en";
    const guardRes = await executeScriptWithDialogGuard(tab.id, {
      world: "MAIN",
      func: async (limit, langPref) => {
        const url = location.href;
        const title = document.title;
        let videoId = "";
        try {
          const u = new URL(url);
          if (!/(^|\.)youtube\.com$/i.test(u.hostname) && !/(^|\.)youtu\.be$/i.test(u.hostname)) {
            return {
              ok: false,
              url,
              title,
              error: "Not a YouTube watch page (expected youtube.com/watch)",
            };
          }
          videoId = u.searchParams.get("v") || "";
        } catch (err) {
          return { ok: false, url, title, error: `Invalid URL: ${err?.message || err}` };
        }

        let playerResp = null;
        try {
          const mp = document.getElementById("movie_player");
          if (mp && typeof mp.getPlayerResponse === "function") {
            const live = mp.getPlayerResponse();
            if (live && (!videoId || live?.videoDetails?.videoId === videoId)) {
              playerResp = live;
            }
          }
        } catch (err) {
          void err;
        }
        if (!playerResp && window.ytInitialPlayerResponse) {
          playerResp = window.ytInitialPlayerResponse;
        }
        if (!videoId && playerResp?.videoDetails?.videoId) {
          videoId = String(playerResp.videoDetails.videoId);
        }

        const tracks =
          playerResp?.captions?.playerCaptionsTracklistRenderer?.captionTracks;
        if (!Array.isArray(tracks) || tracks.length === 0) {
          return {
            ok: false,
            url,
            title,
            video_id: videoId || null,
            error: "No caption tracks found in ytInitialPlayerResponse",
          };
        }

        const pickTrack = () => {
          const norm = (t) => String(t?.languageCode || "").toLowerCase();
          const manual = tracks.filter((t) => t?.kind !== "asr");
          const exactManual = manual.find(
            (t) => norm(t) === langPref || norm(t).startsWith(`${langPref}-`)
          );
          if (exactManual) return exactManual;
          const exactAny = tracks.find(
            (t) => norm(t) === langPref || norm(t).startsWith(`${langPref}-`)
          );
          if (exactAny) return exactAny;
          return manual[0] || tracks[0];
        };

        const track = pickTrack();
        const baseUrl = track?.baseUrl;
        if (!baseUrl) {
          return {
            ok: false,
            url,
            title,
            video_id: videoId || null,
            error: "Selected caption track has no baseUrl",
          };
        }

        const fmtTime = (ms) => {
          const totalSec = Math.max(0, Math.floor((Number(ms) || 0) / 1000));
          const hrs = Math.floor(totalSec / 3600);
          const mins = Math.floor((totalSec % 3600) / 60);
          const secs = totalSec % 60;
          const pad = (n) => String(n).padStart(2, "0");
          return hrs > 0 ? `${pad(hrs)}:${pad(mins)}:${pad(secs)}` : `${pad(mins)}:${pad(secs)}`;
        };

        const lines = [];
        try {
          const jsonUrl = baseUrl.includes("fmt=") ? baseUrl : `${baseUrl}&fmt=json3`;
          const resp = await fetch(jsonUrl, { credentials: "include" });
          if (!resp.ok) {
            return {
              ok: false,
              url,
              title,
              video_id: videoId || null,
              error: `Timedtext fetch failed with HTTP ${resp.status}`,
            };
          }
          const raw = await resp.text();
          let parsedJson = null;
          try {
            parsedJson = JSON.parse(raw);
          } catch (err) {
            void err;
          }
          if (parsedJson && Array.isArray(parsedJson.events)) {
            for (const ev of parsedJson.events) {
              if (!Array.isArray(ev?.segs)) continue;
              const txt = ev.segs
                .map((s) => (typeof s?.utf8 === "string" ? s.utf8 : ""))
                .join("")
                .replace(/\s+/g, " ")
                .trim();
              if (txt) lines.push(`[${fmtTime(ev.tStartMs)}] ${txt}`);
            }
          } else {
            const doc = new DOMParser().parseFromString(raw, "text/xml");
            const nodes = doc.querySelectorAll("text, p");
            for (const n of nodes) {
              const txt = (n.textContent || "").replace(/\s+/g, " ").trim();
              if (!txt) continue;
              const startSec = Number(n.getAttribute("start"));
              const tMs = Number.isFinite(startSec)
                ? startSec * 1000
                : Number(n.getAttribute("t")) || 0;
              lines.push(`[${fmtTime(tMs)}] ${txt}`);
            }
          }
        } catch (err) {
          return {
            ok: false,
            url,
            title,
            video_id: videoId || null,
            error: `Failed to fetch/parse timedtext: ${err?.message || err}`,
          };
        }

        if (lines.length === 0) {
          return {
            ok: false,
            url,
            title,
            video_id: videoId || null,
            error: "Caption track returned zero transcript lines",
          };
        }

        const full = lines.join("\n");
        const truncated = full.length > limit;
        return {
          ok: true,
          url,
          title,
          video_id: videoId || null,
          language: track.languageCode || null,
          track_name:
            track.name?.simpleText ||
            track.name?.runs?.map((r) => r.text).join("") ||
            null,
          is_auto_generated: track.kind === "asr",
          available_languages: tracks.map((t) => t.languageCode).filter(Boolean),
          line_count: lines.length,
          char_count: full.length,
          truncated,
          transcript: truncated ? full.slice(0, limit) : full,
        };
      },
      args: [maxChars, preferredLang],
    });
    if (guardRes.blocked) {
      return buildDialogBlockedResponse(tab, guardRes.dialog, { mode: "youtube_transcript" });
    }
    if (guardRes.timedOut) {
      return buildScriptTimeoutResponse(tab, "youtube_transcript");
    }
    const result = guardRes.results?.[0]?.result;
    return withSw({
      tab_id: String(tab.id),
      window_id: tab.windowId,
      mode: "youtube_transcript",
      ...result,
    });
  }

  if (mode === "workspace_export") {
    const existingDialog = activeDialogs.get(tab.id);
    if (existingDialog) {
      return buildDialogBlockedResponse(tab, existingDialog, { mode: "workspace_export" });
    }
    const maxChars = req.maxChars;
    const guardRes = await executeScriptWithDialogGuard(tab.id, {
      world: "MAIN",
      func: async (limit) => {
        const url = location.href;
        const title = document.title;
        const m = url.match(
          /^https:\/\/docs\.google\.com\/(document|spreadsheets|presentation)(\/u\/\d+)?\/d\/([a-zA-Z0-9_-]+)/
        );
        if (!m) {
          return {
            ok: false,
            url,
            title,
            error:
              "Not a Google Docs/Sheets/Slides URL (expected docs.google.com/{document,spreadsheets,presentation}/d/{id})",
          };
        }
        const docType = m[1];
        const userPrefix = m[2] || "";
        const docId = m[3];
        const format = docType === "spreadsheets" ? "csv" : "txt";
        let exportUrl = `https://docs.google.com/${docType}${userPrefix}/d/${docId}/export?format=${format}`;
        if (docType === "spreadsheets") {
          const gidMatch = url.match(/[?#&]gid=(\d+)/);
          if (gidMatch) exportUrl += `&gid=${gidMatch[1]}`;
        }
        try {
          const resp = await fetch(exportUrl, { credentials: "include" });
          const contentType = resp.headers.get("content-type") || "";
          const raw = await resp.text();
          if (!resp.ok) {
            return {
              ok: false,
              url,
              title,
              doc_type: docType,
              doc_id: docId,
              format,
              export_url: exportUrl,
              status: resp.status,
              error: `Workspace export failed with HTTP ${resp.status}`,
            };
          }
          if (/text\/html/i.test(contentType)) {
            return {
              ok: false,
              url,
              title,
              doc_type: docType,
              doc_id: docId,
              format,
              export_url: exportUrl,
              status: resp.status,
              error:
                "Workspace export returned HTML instead of text/CSV (session may be signed out or lacking export permission)",
            };
          }
          const cleaned = raw.replace(/^\uFEFF/, "");
          const truncated = cleaned.length > limit;
          return {
            ok: true,
            url,
            title,
            doc_type: docType,
            doc_id: docId,
            format,
            export_url: exportUrl,
            status: resp.status,
            char_count: cleaned.length,
            truncated,
            content: truncated ? cleaned.slice(0, limit) : cleaned,
          };
        } catch (err) {
          return {
            ok: false,
            url,
            title,
            doc_type: docType,
            doc_id: docId,
            format,
            export_url: exportUrl,
            error: `Workspace export fetch failed: ${err?.message || err}`,
          };
        }
      },
      args: [maxChars],
    });
    if (guardRes.blocked) {
      return buildDialogBlockedResponse(tab, guardRes.dialog, { mode: "workspace_export" });
    }
    if (guardRes.timedOut) {
      return buildScriptTimeoutResponse(tab, "workspace_export");
    }
    const result = guardRes.results?.[0]?.result;
    return withSw({
      tab_id: String(tab.id),
      window_id: tab.windowId,
      mode: "workspace_export",
      ...result,
    });
  }

  if (mode === "webmcp") {
    const existingDialog = activeDialogs.get(tab.id);
    if (existingDialog) {
      return buildDialogBlockedResponse(tab, existingDialog, { mode: "webmcp" });
    }
    const guardRes = await executeScriptWithDialogGuard(tab.id, {
      world: "MAIN",
      func: async () => {
        const url = location.href;
        const title = document.title;
        const mc = typeof navigator !== "undefined" ? navigator.modelContext : undefined;
        if (!mc) {
          return {
            ok: true,
            supported: false,
            url,
            title,
            count: 0,
            tools: [],
          };
        }
        let rawTools = [];
        let source = "none";
        try {
          if (typeof mc.listTools === "function") {
            const res = await mc.listTools();
            rawTools = Array.isArray(res) ? res : Array.isArray(res?.tools) ? res.tools : [];
            source = "listTools";
          } else if (typeof mc.getTools === "function") {
            const res = await mc.getTools();
            rawTools = Array.isArray(res) ? res : Array.isArray(res?.tools) ? res.tools : [];
            source = "getTools";
          } else if (Array.isArray(mc.tools)) {
            rawTools = mc.tools;
            source = "tools";
          }
        } catch (err) {
          return {
            ok: false,
            supported: true,
            url,
            title,
            error: `navigator.modelContext inspection failed: ${err?.message || err}`,
            count: 0,
            tools: [],
          };
        }

        const safeClone = (val) => {
          if (val === undefined) return null;
          try {
            return JSON.parse(JSON.stringify(val));
          } catch (err) {
            void err;
            return String(val);
          }
        };

        const tools = rawTools.map((t) => ({
          name: typeof t?.name === "string" ? t.name : "",
          description: typeof t?.description === "string" ? t.description : "",
          inputSchema: safeClone(t?.inputSchema ?? t?.input_schema ?? t?.parameters ?? null),
          ...(t?.annotations ? { annotations: safeClone(t.annotations) } : {}),
        }));

        return {
          ok: true,
          supported: true,
          source,
          url,
          title,
          count: tools.length,
          tools,
        };
      },
    });
    if (guardRes.blocked) {
      return buildDialogBlockedResponse(tab, guardRes.dialog, { mode: "webmcp" });
    }
    if (guardRes.timedOut) {
      return buildScriptTimeoutResponse(tab, "webmcp");
    }
    const result = guardRes.results?.[0]?.result;
    return withSw({
      tab_id: String(tab.id),
      window_id: tab.windowId,
      mode: "webmcp",
      ...result,
    });
  }

  throw new Error(`Unsupported inspect mode: ${mode}`);
}

function validateEvalParams(params) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("eval params must be an object");
  }
  validateOptionalTransport(params, "eval");
  validateOptionalProfile(params, "eval");
  validateOptionalTabId(params, "eval");
  validateOptionalAgentId(params, "eval");
  if (params.fetch_url !== undefined && params.fetch_url !== null) {
    if (typeof params.fetch_url !== "string" || params.fetch_url.trim() === "") {
      throw new Error("eval 'fetch_url' must be a non-empty string");
    }
    let method = "GET";
    if (params.method !== undefined && params.method !== null) {
      if (typeof params.method !== "string" || params.method.trim() === "") {
        throw new Error("eval 'method' must be a non-empty string");
      }
      method = params.method.trim();
    }
    let body = null;
    if (params.body !== undefined && params.body !== null) {
      if (typeof params.body !== "string") {
        throw new Error("eval 'body' must be a string");
      }
      body = params.body;
    }
    return {
      kind: "fetch",
      url: params.fetch_url.trim(),
      method,
      body,
    };
  }
  if (params.expression === undefined || params.expression === null) {
    throw new Error("eval requires a non-empty 'expression' or 'fetch_url'");
  }
  if (typeof params.expression !== "string" || params.expression.trim() === "") {
    throw new Error("eval 'expression' must be a non-empty string");
  }
  return {
    kind: "expression",
    expression: params.expression,
  };
}

async function rpcEval(params = {}) {
  const req = validateEvalParams(params);
  const evalMode = req.kind === "fetch" ? "fetch" : "eval";
  const rawTimeout = Number(params?.timeout_ms);
  const evalTimeoutMs =
    Number.isFinite(rawTimeout) && rawTimeout >= 200
      ? Math.min(30_000, Math.round(rawTimeout))
      : 8_000;

  const tab = await resolveTab(params);
  await waitIfTabPaused(tab.id);
  const existingDialog = activeDialogs.get(tab.id);
  if (existingDialog) {
    return buildDialogBlockedResponse(tab, existingDialog, { mode: evalMode });
  }

  if (req.kind === "fetch") {
    const guardRes = await executeScriptWithDialogGuard(
      tab.id,
      {
        world: "MAIN",
        func: async (url, mth, reqBody) => {
          const init = { method: mth, credentials: "include" };
          if (reqBody !== null) init.body = reqBody;
          const r = await fetch(url, init);
          const txt = await r.text();
          return { status: r.status, ok: r.ok, body: txt.slice(0, 24000) };
        },
        args: [req.url, req.method, req.body],
      },
      evalTimeoutMs
    );
    if (guardRes.blocked) {
      return buildDialogBlockedResponse(tab, guardRes.dialog, { mode: "fetch" });
    }
    if (guardRes.timedOut) {
      return buildScriptTimeoutResponse(tab, "fetch");
    }
    const result = guardRes.results?.[0]?.result;
    return {
      tab_id: String(tab.id),
      window_id: tab.windowId,
      fetch: result,
    };
  }

  const expression = req.expression;
  const guardRes = await executeScriptWithDialogGuard(
    tab.id,
    {
      world: "MAIN",
      func: async (expr) => {
        try {
          // Support both single expressions and multi-statement bodies
          let fn;
          try {
            fn = new Function(`return (async () => { return (${expr}); })();`);
          } catch (_) {
            fn = new Function(`return (async () => { ${expr} })();`);
          }
          const val = await fn();
          if (val === undefined) return { ok: true, value: null };
          return { ok: true, value: JSON.parse(JSON.stringify(val)) };
        } catch (err) {
          const msg = err?.message || String(err);
          const cspBlocked =
            err?.name === "EvalError" || /unsafe-eval|Content Security Policy/i.test(msg);
          return { ok: false, cspBlocked, error: msg };
        }
      },
      args: [expression],
    },
    evalTimeoutMs
  );
  if (guardRes.blocked) {
    return buildDialogBlockedResponse(tab, guardRes.dialog, { mode: "eval" });
  }
  if (guardRes.timedOut) {
    return buildScriptTimeoutResponse(tab, "eval");
  }
  const result = guardRes.results?.[0]?.result;

  if (result && result.ok) {
    return {
      tab_id: String(tab.id),
      window_id: tab.windowId,
      value: result.value,
    };
  }

  if (result && result.cspBlocked) {
    const dlgBeforeCsp = activeDialogs.get(tab.id);
    if (dlgBeforeCsp) {
      return buildDialogBlockedResponse(tab, dlgBeforeCsp, { mode: "eval" });
    }
    try {
      const dbgRes = await evalViaDebugger(tab.id, expression, evalTimeoutMs);
      if (dbgRes?.blocked) {
        return buildDialogBlockedResponse(tab, dbgRes.dialog, { mode: "eval" });
      }
      if (dbgRes?.timedOut) {
        return buildScriptTimeoutResponse(tab, "eval");
      }
      const dlgAfterCsp = activeDialogs.get(tab.id);
      if (dlgAfterCsp) {
        return buildDialogBlockedResponse(tab, dlgAfterCsp, { mode: "eval" });
      }
      return {
        tab_id: String(tab.id),
        window_id: tab.windowId,
        value: dbgRes?.value === undefined ? null : dbgRes.value,
        via: "debugger",
      };
    } catch (err) {
      const dlgOnErr = activeDialogs.get(tab.id);
      if (dlgOnErr) {
        return buildDialogBlockedResponse(tab, dlgOnErr, { mode: "eval" });
      }
      throw err;
    }
  }

  throw new Error(result?.error || "eval failed");
}

export { rpcInspect, rpcEval, validateEvalParams, validateInspectParams };
