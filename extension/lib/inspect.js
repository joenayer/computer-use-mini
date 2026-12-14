// RPC 'inspect' (text, cookies, perf) and 'eval' (MAIN world + CSP debugger fallback).
//
// Parity Note: perf metrics fields align with `PERF_METRICS_JS` in `src/browser/dom_js.rs`.

import { activeDialogs } from "./state.js";
import {
  buildDialogBlockedResponse,
  evalViaDebugger,
  executeScriptWithDialogGuard,
} from "./debugger.js";
import { waitIfTabPaused } from "./visuals.js";
import { resolveTab } from "./tabs.js";

async function rpcInspect(params = {}) {
  const mode = String(params.mode || "text").toLowerCase();
  const tab = await resolveTab(params);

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
            node.id === "__mcp_som_overlay__" ||
            node.id === "__mini_mcp_ind__" ||
            (node.hasAttribute && node.hasAttribute("data-mcp-som"))
          ) {
            return;
          }

          const view = (node.ownerDocument && node.ownerDocument.defaultView) || window;
          let style = null;
          try {
            style = view.getComputedStyle(node);
          } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.walkText.getComputedStyle", err); }
          if (style && style.display === "none") return;
          const isHidden = style
            ? style.visibility === "hidden" || style.visibility === "collapse"
            : hidden;

          if (tag === "BR" || tag === "HR") {
            pushSep("\n");
            return;
          }

          const disp = style ? style.display : "";
          const isBlock =
            BLOCK.has(tag) ||
            tag.includes("-") ||
            disp === "block" ||
            disp === "flex" ||
            disp === "grid" ||
            disp === "list-item" ||
            disp === "table" ||
            disp === "table-row";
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
    return {
      tab_id: String(tab.id),
      window_id: tab.windowId,
      mode: "text",
      ...result,
    };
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
    return {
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
    };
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
    return {
      tab_id: String(tab.id),
      window_id: tab.windowId,
      mode: "perf",
      ...result,
    };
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
