// RPC 'snapshot' (semantic | hybrid | visual + Set-of-Mark overlay + captureVisibleTab pacing).
//
// DOM Walker Parity Note: `injectedSnapshotPass` below MUST stay aligned with
// `snapshot_walk_js` in `src/browser/dom_js.rs` (same interactive CSS selector,
// Shadow DOM + <slot> + same-origin <iframe> traversal, `window.__mcpRefMap`,
// `data-mcp-ref` attribute tagging, and overlay skip IDs). Verified by Rust unit
// test `dom_walker_parity_between_cdp_and_mv3` in `src/mcp_tests.rs`.

import {
  activeDialogs,
  lastSnapshots,
  logIgnored,
  pendingSomCleanup,
  sleepMs,
} from "./state.js";
import {
  buildDialogBlockedResponse,
  executeScriptWithDialogGuard,
} from "./debugger.js";
import { applyVisualIndicator, waitIfTabPaused } from "./visuals.js";
import { resolveTab } from "./tabs.js";

// Chrome MV3 enforces MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND (2/sec per extension).
// Serialize and pace captureVisibleTab calls across concurrent agents to avoid quota errors.
const CAPTURE_QUOTA_MAX = 2;
const CAPTURE_QUOTA_WINDOW_MS = 1010;
const captureTimestamps = [];
let captureChain = Promise.resolve();
let captureQueuedCount = 0;

function injectedSnapshotPass(queryStr, maxElements, viewportOnly, renderSom) {
  const existingOverlay = document.getElementById("__mcp_som_overlay__");
  if (existingOverlay) existingOverlay.remove();

  const q = (queryStr || "").toLowerCase();
  const maxEl = Number(maxElements) || 120;
  const vpOnly = Boolean(viewportOnly);
  const wantSom = Boolean(renderSom);
  const sel =
    'a,button,input,textarea,select,[role="button"],[role="link"],[role="textbox"],' +
    '[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],' +
    '[contenteditable="true"],[onclick]';

  const refMap = {};
  window.__mcpRefMap = refMap;
  const rows = [];
  const boxes = [];
  const staleRefs = [];
  const toTag = [];
  const visited = new Set();
  let refIdx = 0;

  function composedText(node, seen) {
    if (!node) return "";
    if (node.nodeType === 3) return node.nodeValue || "";
    if (node.nodeType !== 1 && node.nodeType !== 11) return "";
    if (node.nodeType === 1) {
      if (seen.has(node)) return "";
      seen.add(node);
      const tag = node.tagName;
      if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" || tag === "TEMPLATE") {
        return "";
      }
    }
    const parts = [];
    if (node.shadowRoot) {
      for (const c of node.shadowRoot.childNodes) {
        const t = composedText(c, seen);
        if (t) parts.push(t);
      }
    } else if (node.tagName === "SLOT" && typeof node.assignedNodes === "function") {
      const assigned = node.assignedNodes({ flatten: true });
      const list = assigned.length > 0 ? assigned : node.childNodes;
      for (const c of list) {
        const t = composedText(c, seen);
        if (t) parts.push(t);
      }
    } else {
      for (const c of node.childNodes) {
        const t = composedText(c, seen);
        if (t) parts.push(t);
      }
    }
    return parts.join(" ");
  }

  // Pure read-only composed-tree pass (open Shadow DOM + <slot> in document order, zero duplication)
  function walkNode(node, ox, oy, prefix) {
    if (!node || (!q && rows.length >= maxEl)) return;
    if (node.nodeType === 9 || node.nodeType === 11) {
      if (node.querySelectorAll) {
        for (const p of node.querySelectorAll("[data-mcp-ref]")) staleRefs.push(p);
      }
      const kids = node.children || [];
      for (const child of kids) {
        if (!q && rows.length >= maxEl) break;
        walkNode(child, ox, oy, prefix);
      }
      return;
    }
    if (node.nodeType !== 1) return;
    if (visited.has(node)) return;
    visited.add(node);
    const upperTag = node.tagName ? node.tagName.toUpperCase() : "";
    if (
      upperTag === "HEAD" ||
      upperTag === "SCRIPT" ||
      upperTag === "STYLE" ||
      upperTag === "NOSCRIPT" ||
      upperTag === "TEMPLATE"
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

    if (node.matches && node.matches(sel)) {
      const rect = node.getBoundingClientRect();
      const view = (node.ownerDocument && node.ownerDocument.defaultView) || window;
      const style = view.getComputedStyle(node);
      if (
        style.display !== "none" &&
        style.visibility !== "hidden" &&
        style.opacity !== "0" &&
        rect.width > 0 &&
        rect.height > 0
      ) {
        const r = {
          left: ox + rect.left,
          right: ox + rect.right,
          top: oy + rect.top,
          bottom: oy + rect.bottom,
          width: rect.width,
          height: rect.height,
        };
        const inViewport =
          r.bottom >= 0 &&
          r.top <= window.innerHeight &&
          r.right >= 0 &&
          r.left <= window.innerWidth;
        if (!vpOnly || inViewport) {
          refIdx++;
          refMap[refIdx] = { el: node, ox, oy };
          toTag.push([node, String(refIdx)]);
          const tag = node.tagName.toLowerCase();
          const role =
            node.getAttribute("role") ||
            (tag === "a"
              ? "link"
              : tag === "button"
              ? "button"
              : tag === "input"
              ? node.type || "input"
              : tag);
          const ariaLabel = node.getAttribute("aria-label");
          const rawText = ariaLabel
            ? ""
            : node.shadowRoot
              ? composedText(node, new Set())
              : node.innerText || composedText(node, new Set());
          const label = (
            ariaLabel ||
            rawText ||
            node.placeholder ||
            node.title ||
            node.name ||
            node.value ||
            ""
          )
            .replace(/\s+/g, " ")
            .trim()
            .slice(0, 80);
          const val =
            tag === "input" || tag === "textarea" || tag === "select"
              ? String(node.value || "").slice(0, 60)
              : "";
          const href = tag === "a" ? (node.getAttribute("href") || "").slice(0, 80) : "";
          const line = `[${refIdx}]${prefix} ${role} "${label}"${
            val ? ` val="${val}"` : ""
          }${href ? ` href="${href}"` : ""}`;

          if (!q || line.toLowerCase().includes(q)) {
            if (rows.length < maxEl) {
              rows.push(line);
              if (wantSom && inViewport) {
                boxes.push({
                  ref: refIdx,
                  left: Math.round(r.left),
                  top: Math.round(r.top),
                  width: Math.round(r.width),
                  height: Math.round(r.height),
                });
              }
            }
          }
        }
      }
    }

    if (!q && rows.length >= maxEl) return;
    if (upperTag === "SVG") return;

    if (node.shadowRoot) {
      walkNode(node.shadowRoot, ox, oy, prefix + "(shadow)");
      return;
    }
    if (node.tagName === "SLOT" && typeof node.assignedNodes === "function") {
      const assigned = node.assignedNodes({ flatten: true });
      const list = assigned.length > 0 ? assigned : node.childNodes;
      for (const child of list) {
        if (!q && rows.length >= maxEl) break;
        if (child && child.nodeType === 1) {
          walkNode(child, ox, oy, prefix);
        }
      }
      return;
    }
    if (node.tagName && node.tagName.toUpperCase() === "IFRAME") {
      try {
        const fdoc = node.contentDocument;
        if (fdoc) {
          const fr = node.getBoundingClientRect();
          walkNode(fdoc, ox + fr.left, oy + fr.top, prefix + "(iframe)");
        }
      } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.walkNode.iframe", err); }
      return;
    }
    const kids = node.children || [];
    for (const child of kids) {
      if (!q && rows.length >= maxEl) break;
      walkNode(child, ox, oy, prefix);
    }
  }

  walkNode(document, 0, 0, "");

  // Batched DOM write pass after all layout reads complete
  for (const p of staleRefs) p.removeAttribute("data-mcp-ref");
  for (const [el, id] of toTag) el.setAttribute("data-mcp-ref", id);

  // Render Set-of-Mark overlay in the same script execution (saves a full executeScript IPC round-trip)
  let somRendered = false;
  if (wantSom && boxes.length > 0) {
    const host = document.createElement("div");
    host.id = "__mcp_som_overlay__";
    host.style.cssText =
      "position:fixed;inset:0;width:100vw;height:100vh;pointer-events:none;" +
      "z-index:2147483647;overflow:hidden;contain:layout style size;";

    const frag = document.createDocumentFragment();
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    for (const b of boxes) {
      const left = Math.max(0, Math.min(vw - 24, b.left));
      const top = Math.max(0, Math.min(vh - 14, b.top));

      const box = document.createElement("div");
      box.style.cssText =
        `position:fixed;left:${Math.max(0, b.left)}px;top:${Math.max(0, b.top)}px;` +
        `width:${Math.max(2, b.width)}px;height:${Math.max(2, b.height)}px;` +
        "border:1px solid #ff3b30;box-sizing:border-box;pointer-events:none;";
      frag.appendChild(box);

      const badge = document.createElement("div");
      badge.textContent = `[${b.ref}]`;
      badge.style.cssText =
        `position:fixed;left:${left}px;top:${top}px;` +
        "background:#111;color:#fff;border:1px solid #ff3b30;border-radius:2px;" +
        "font:700 10px/11px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;" +
        "padding:1px 3px;white-space:nowrap;pointer-events:none;";
      frag.appendChild(badge);
    }

    host.appendChild(frag);
    (document.documentElement || document.body).appendChild(host);
    somRendered = true;
  }

  return {
    url: location.href,
    title: document.title,
    viewport: {
      w: window.innerWidth,
      h: window.innerHeight,
      scrollY: Math.round(window.scrollY),
    },
    total_interactive: refIdx,
    rows,
    som_rendered: somRendered,
  };
}

function injectedRemoveSomOverlay() {
  const el = document.getElementById("__mcp_som_overlay__");
  if (el) el.remove();
}

function enqueueCapture(fn) {
  const run = captureChain.then(fn, fn);
  captureChain = run.catch(() => {});
  return run;
}

async function waitForCaptureQuotaSlot() {
  while (true) {
    const now = Date.now();
    while (captureTimestamps.length > 0 && now - captureTimestamps[0] >= CAPTURE_QUOTA_WINDOW_MS) {
      captureTimestamps.shift();
    }
    if (captureTimestamps.length < CAPTURE_QUOTA_MAX) {
      captureTimestamps.push(now);
      return;
    }
    const waitMs = Math.max(10, CAPTURE_QUOTA_WINDOW_MS - (now - captureTimestamps[0]) + 5);
    await sleepMs(waitMs);
  }
}

async function captureTabJpegBase64(tab, quality, knownActive = false) {
  const contended = captureQueuedCount > 0;
  captureQueuedCount += 1;
  try {
    return await enqueueCapture(async () => {
      let windowId = tab.windowId;
      // Re-read tab state inside the serialized slot if another capture was queued ahead or tab wasn't known active
      if (contended || !knownActive) {
        const currentTab = await chrome.tabs.get(tab.id);
        windowId = currentTab.windowId;
        if (!currentTab.active) {
          await chrome.tabs.update(currentTab.id, { active: true });
        }
      }
      const q = Math.max(10, Math.min(100, Number(quality) || 55));
      let lastErr = null;
      for (let attempt = 0; attempt < 4; attempt++) {
        await waitForCaptureQuotaSlot();
        try {
          const dataUrl = await chrome.tabs.captureVisibleTab(windowId, {
            format: "jpeg",
            quality: q,
          });
          const commaIdx = dataUrl.indexOf(",");
          return commaIdx >= 0 ? dataUrl.slice(commaIdx + 1) : dataUrl;
        } catch (err) {
          lastErr = err;
          const msg = err?.message || String(err);
          if (/MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND/i.test(msg) && attempt < 3) {
            await sleepMs(520);
            continue;
          }
          throw err;
        }
      }
      throw lastErr || new Error("captureVisibleTab failed");
    });
  } finally {
    captureQueuedCount -= 1;
  }
}

function stripRefPrefix(row) {
  if (typeof row !== "string" || !row.startsWith("[")) return String(row || "");
  const close = row.indexOf("]");
  if (close > 1) {
    const inner = row.slice(1, close);
    if (/^\d+$/.test(inner)) {
      const after = row.slice(close + 1);
      return after.startsWith(" ") ? after.slice(1) : after;
    }
  }
  return row;
}

function diffSnapshotRows(prev, curr) {
  const remainingPrev = new Map();
  for (const p of prev) {
    const key = stripRefPrefix(p);
    remainingPrev.set(key, (remainingPrev.get(key) || 0) + 1);
  }
  const remainingCurr = new Map();
  for (const c of curr) {
    const key = stripRefPrefix(c);
    remainingCurr.set(key, (remainingCurr.get(key) || 0) + 1);
  }

  const diffLines = [];
  for (const r of curr) {
    const key = stripRefPrefix(r);
    const cnt = remainingPrev.get(key) || 0;
    if (cnt > 0) {
      remainingPrev.set(key, cnt - 1);
      continue;
    }
    diffLines.push(`+ ${r}`);
  }
  for (const p of prev) {
    const key = stripRefPrefix(p);
    const cnt = remainingCurr.get(key) || 0;
    if (cnt > 0) {
      remainingCurr.set(key, cnt - 1);
      continue;
    }
    diffLines.push(`- ${p}`);
  }
  return diffLines.length === 0 ? "no change" : diffLines.join("\n");
}

async function rpcSnapshot(params = {}, resolvedTab = null) {
  const tab = resolvedTab || (await resolveTab(params));
  await waitIfTabPaused(tab.id);
  const mode = String(params.mode || "semantic").toLowerCase();
  const query = typeof params.query === "string" ? params.query : "";
  const maxElements = Number(params.max_elements) || 120;
  const viewportOnly = Boolean(params.viewport_only);
  const diffMode = params.since === "latest";
  const rawQuality = Number(params.quality ?? params.screenshot_quality);
  const quality = Number.isFinite(rawQuality) && rawQuality > 0 ? Math.max(20, Math.min(95, Math.round(rawQuality))) : 55;
  const wantScreenshot =
    mode === "hybrid" || mode === "visual" || params.include_screenshot === true;
  const wantSom = mode === "hybrid" || (params.include_screenshot === true && mode !== "visual");

  const existingDialog = activeDialogs.get(tab.id);
  if (existingDialog) {
    return buildDialogBlockedResponse(tab, existingDialog, {
      mode,
      url: tab.url || "",
      title: tab.title || "",
      diff: diffMode,
      tree: "",
      rows: [],
    });
  }

  if (mode === "visual") {
    const pendingCleanup = pendingSomCleanup.get(tab.id);
    if (pendingCleanup) await pendingCleanup;
    const screenshot_jpeg_b64 = await captureTabJpegBase64(tab, quality, Boolean(tab.active));
    return {
      tab_id: String(tab.id),
      window_id: tab.windowId,
      url: tab.url || "",
      title: tab.title || "",
      mode: "visual",
      diff: false,
      tree: "",
      rows: [],
      screenshot_jpeg_b64,
    };
  }

  // Overlap tab activation with DOM walk + fused SoM overlay render when capturing a background tab
  const scriptGuardPromise = executeScriptWithDialogGuard(tab.id, {
    func: injectedSnapshotPass,
    args: [query, maxElements, viewportOnly, wantSom],
  });

  let guardRes;
  let tabIsActive = Boolean(tab.active);
  if (wantScreenshot && !tabIsActive) {
    [guardRes] = await Promise.all([
      scriptGuardPromise,
      chrome.tabs.update(tab.id, { active: true }),
    ]);
    tabIsActive = true;
  } else {
    guardRes = await scriptGuardPromise;
  }
  if (guardRes.blocked) {
    return buildDialogBlockedResponse(tab, guardRes.dialog, {
      mode,
      url: tab.url || "",
      title: tab.title || "",
      diff: diffMode,
      tree: "",
      rows: [],
    });
  }
  const snap = guardRes.results?.[0]?.result;

  const rows = Array.isArray(snap?.rows) ? snap.rows : [];
  const shouldCache = !query && !viewportOnly;
  const cacheKey = String(tab.id);
  let renderedTree;
  let outRows;

  if (diffMode) {
    const prev = lastSnapshots.get(cacheKey) || [];
    renderedTree = diffSnapshotRows(prev, rows);
    if (shouldCache) {
      lastSnapshots.set(cacheKey, rows);
    }
    outRows = renderedTree === "no change" ? [] : renderedTree.split("\n");
  } else {
    if (shouldCache) {
      lastSnapshots.set(cacheKey, rows);
    }
    renderedTree = rows.join("\n");
    outRows = rows;
  }

  const out = {
    tab_id: String(tab.id),
    window_id: tab.windowId,
    mode,
    url: snap?.url || tab.url || "",
    title: snap?.title || tab.title || "",
    viewport: snap?.viewport || null,
    total_interactive: snap?.total_interactive || 0,
    diff: diffMode,
    tree: renderedTree,
    rows: outRows,
  };

  if (wantScreenshot) {
    const somRendered = Boolean(snap?.som_rendered);
    try {
      out.screenshot_jpeg_b64 = await captureTabJpegBase64(tab, quality, tabIsActive);
    } finally {
      if (somRendered) {
        // Non-blocking cleanup: screenshot is already captured; pendingSomCleanup ensures
        // an immediate visual snapshot waits if needed, and injectedSnapshotPass strips any leftover.
        const cleanupP = chrome.scripting
          .executeScript({
            target: { tabId: tab.id },
            func: injectedRemoveSomOverlay,
          })
          .catch(() => {})
          .finally(() => {
            if (pendingSomCleanup.get(tab.id) === cleanupP) {
              pendingSomCleanup.delete(tab.id);
            }
          });
        pendingSomCleanup.set(tab.id, cleanupP);
      }
    }
  }

  return out;
}

export { rpcSnapshot };
