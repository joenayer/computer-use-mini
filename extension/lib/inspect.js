// RPC 'inspect' (text, cookies, perf, youtube_transcript, workspace_export, webmcp) and 'eval' (MAIN world + CSP debugger fallback).
//
// Parity Note: perf metrics fields align with `PERF_METRICS_JS` in `src/browser/dom_js.rs`.

import { activeDialogs } from "./state.js";
import {
  applyBypassServiceWorker,
  buildDialogBlockedResponse,
  evalViaDebugger,
  executeScriptWithDialogGuard,
} from "./debugger.js";
import { waitIfTabPaused } from "./visuals.js";
import { resolveTab } from "./tabs.js";

async function rpcInspect(params = {}) {
  const mode = String(params.mode || "text").toLowerCase();
  const tab = await resolveTab(params);
  const swBypassed = params.bypass_sw === true;
  if (swBypassed) {
    await applyBypassServiceWorker(tab.id, true);
  }
  const withSw = (payload) => (swBypassed ? { ...payload, bypass_sw: true } : payload);

  if (mode === "text") {
    const existingDialog = activeDialogs.get(tab.id);
    if (existingDialog) {
      return buildDialogBlockedResponse(tab, existingDialog, { mode: "text" });
    }
    const maxChars = Number(params.max_chars) || 24_000;
    const guardRes = await executeScriptWithDialogGuard(tab.id, {
      func: (limit) => {
        const hardLimit = limit + 512;
        const SKIP = new Set([
          "SCRIPT",
          "STYLE",
          "NOSCRIPT",
          "TEMPLATE",
          "HEAD",
          "META",
          "LINK",
          "TITLE",
        ]);
        const BLOCK = new Set([
          "ADDRESS",
          "ARTICLE",
          "ASIDE",
          "BLOCKQUOTE",
          "DD",
          "DETAILS",
          "DIALOG",
          "DIV",
          "DL",
          "DT",
          "FIELDSET",
          "FIGCAPTION",
          "FIGURE",
          "FOOTER",
          "FORM",
          "H1",
          "H2",
          "H3",
          "H4",
          "H5",
          "H6",
          "HEADER",
          "LI",
          "MAIN",
          "NAV",
          "OL",
          "P",
          "PRE",
          "SECTION",
          "SUMMARY",
          "TABLE",
          "TBODY",
          "TFOOT",
          "THEAD",
          "TR",
          "UL",
        ]);
        const INLINE = new Set([
          "SPAN",
          "A",
          "B",
          "I",
          "EM",
          "STRONG",
          "SMALL",
          "CODE",
          "LABEL",
          "TIME",
          "ABBR",
          "SUP",
          "SUB",
          "MARK",
        ]);
        const hasCheckVis =
          typeof Element !== "undefined" &&
          typeof Element.prototype.checkVisibility === "function";
        const VIS_OPTS = { checkOpacity: false, checkVisibilityCSS: true };
        const visited = new Set();
        const chunks = [];
        let approxLen = 0;

        function pushSep(sep) {
          if (chunks.length === 0) return;
          const last = chunks[chunks.length - 1];
          if (sep === "\n") {
            if (last !== "\n") {
              chunks.push("\n");
              approxLen += 1;
            }
          } else if (last !== "\n" && last !== " ") {
            chunks.push(" ");
            approxLen += 1;
          }
        }

        function walkText(node, hidden) {
          if (!node || approxLen >= hardLimit) return;
          if (node.nodeType === 3) {
            if (hidden) return;
            const s = (node.nodeValue || "").replace(/\s+/g, " ").trim();
            if (s) {
              if (
                chunks.length > 0 &&
                chunks[chunks.length - 1] !== "\n" &&
                chunks[chunks.length - 1] !== " "
              ) {
                chunks.push(" ");
                approxLen += 1;
              }
              chunks.push(s);
              approxLen += s.length;
            }
            return;
          }
          if (node.nodeType === 9 || node.nodeType === 11) {
            for (const c of node.childNodes) {
              if (approxLen >= hardLimit) break;
              walkText(c, hidden);
            }
            return;
          }
          if (node.nodeType !== 1) return;
          if (visited.has(node)) return;
          visited.add(node);

          const tag = (node.tagName || "").toUpperCase();
          if (SKIP.has(tag)) return;
          if (
            node.hidden === true ||
            (node.getAttribute && node.getAttribute("aria-hidden") === "true")
          ) {
            return;
          }
          if (
            node.id === "__mcp_som_overlay__" ||
            node.id === "__mini_mcp_ind__" ||
            (node.hasAttribute && node.hasAttribute("data-mcp-som"))
          ) {
            return;
          }

          let style = null;
          let isHidden = hidden;
          const canCheckVis =
            hasCheckVis && tag !== "SLOT" && typeof node.checkVisibility === "function";
          if (canCheckVis) {
            let visible = true;
            try {
              visible = node.checkVisibility(VIS_OPTS);
            } catch (err) {
              if (typeof logIgnored === "function") logIgnored("injected.walkText.checkVisibility", err);
            }
            if (!visible) return;
            isHidden = false;
          } else {
            const view = (node.ownerDocument && node.ownerDocument.defaultView) || window;
            try {
              style = view.getComputedStyle(node);
            } catch (err) {
              if (typeof logIgnored === "function") logIgnored("injected.walkText.getComputedStyle", err);
            }
            if (style && style.display === "none") return;
            isHidden = style
              ? style.visibility === "hidden" || style.visibility === "collapse"
              : hidden;
          }

          if (tag === "BR" || tag === "HR") {
            pushSep("\n");
            return;
          }

          let isBlock = BLOCK.has(tag) || tag.includes("-");
          if (!isBlock && !INLINE.has(tag) && tag !== "TD" && tag !== "TH" && tag !== "SLOT") {
            if (!style) {
              const view = (node.ownerDocument && node.ownerDocument.defaultView) || window;
              try {
                style = view.getComputedStyle(node);
              } catch (err) {
                if (typeof logIgnored === "function") logIgnored("injected.walkText.getComputedStyle", err);
              }
            }
            const disp = style ? style.display : "";
            isBlock =
              disp === "block" ||
              disp === "flex" ||
              disp === "grid" ||
              disp === "list-item" ||
              disp === "table" ||
              disp === "table-row";
          }
          if (isBlock) pushSep("\n");

          if (node.shadowRoot) {
            walkText(node.shadowRoot, isHidden);
          } else if (tag === "SLOT" && typeof node.assignedNodes === "function") {
            const assigned = node.assignedNodes({ flatten: true });
            const list = assigned.length > 0 ? assigned : node.childNodes;
            for (const c of list) {
              if (approxLen >= hardLimit) break;
              walkText(c, isHidden);
            }
          } else {
            for (const c of node.childNodes) {
              if (approxLen >= hardLimit) break;
              walkText(c, isHidden);
            }
          }

          if (isBlock) pushSep("\n");
          else if (tag === "TD" || tag === "TH") pushSep(" ");
        }

        const root = document.body || document.documentElement;
        if (root) walkText(root, false);
        const cleaned = chunks
          .join("")
          .replace(/[ \t]+\n/g, "\n")
          .replace(/\n[ \t]+/g, "\n")
          .replace(/\n{3,}/g, "\n\n")
          .trim();
        const truncated = cleaned.length > limit;
        return {
          url: location.href,
          title: document.title,
          char_count: cleaned.length,
          truncated,
          text: truncated ? cleaned.slice(0, limit) : cleaned,
        };
      },
      args: [maxChars],
    });
    if (guardRes.blocked) {
      return buildDialogBlockedResponse(tab, guardRes.dialog, { mode: "text" });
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
    if (typeof params.domain === "string" && params.domain.trim()) {
      filter.domain = params.domain.trim();
    } else if (typeof params.url === "string" && params.url.trim()) {
      filter.url = params.url.trim();
    } else if (!params.all && tab.url && /^https?:\/\//i.test(tab.url)) {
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
    const maxChars = Number(params.max_chars) || 24_000;
    const preferredLang =
      typeof params.filter === "string" && params.filter.trim()
        ? params.filter.trim().toLowerCase()
        : "en";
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
    const maxChars = Number(params.max_chars) || 24_000;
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

async function rpcEval(params = {}) {
  const fetchUrl = typeof params.fetch_url === "string" ? params.fetch_url.trim() : "";
  if (fetchUrl) {
    const method = typeof params.method === "string" && params.method.trim() ? params.method.trim() : "GET";
    const body = typeof params.body === "string" ? params.body : null;
    const tab = await resolveTab(params);
    await waitIfTabPaused(tab.id);
    const [{ result }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      world: "MAIN",
      func: async (url, mth, reqBody) => {
        const init = { method: mth, credentials: "include" };
        if (reqBody !== null) init.body = reqBody;
        const r = await fetch(url, init);
        const txt = await r.text();
        return { status: r.status, ok: r.ok, body: txt.slice(0, 24000) };
      },
      args: [fetchUrl, method, body],
    });
    return {
      tab_id: String(tab.id),
      window_id: tab.windowId,
      fetch: result,
    };
  }

  const expression = typeof params.expression === "string" ? params.expression : "";
  if (!expression.trim()) {
    throw new Error("eval requires a non-empty 'expression' or 'fetch_url'");
  }
  const tab = await resolveTab(params);
  await waitIfTabPaused(tab.id);

  const [{ result }] = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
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
  });

  if (result && result.ok) {
    return {
      tab_id: String(tab.id),
      window_id: tab.windowId,
      value: result.value,
    };
  }

  if (result && result.cspBlocked) {
    const value = await evalViaDebugger(tab.id, expression);
    return {
      tab_id: String(tab.id),
      window_id: tab.windowId,
      value: value === undefined ? null : value,
      via: "debugger",
    };
  }

  throw new Error(result?.error || "eval failed");
}

export { rpcInspect, rpcEval };
