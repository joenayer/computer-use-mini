// RPC 'snapshot' (semantic | hybrid | visual + Set-of-Mark overlay + captureVisibleTab pacing).
//
// DOM Walker Single-Source Contract: delegates to `injectedSnapshotPass` in `./dom_walker.js`
// (also embedded by `src/browser/dom_js.rs` via `include_str!`). Shared contract tokens:
//   selector: a,button,input,textarea,select,[role="button"],[role="link"],[role="textbox"],
//             [role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],
//             [contenteditable="true"],[onclick]
//   refs/overlays: window.__mcpRefMap, data-mcp-ref, __mcp_som_overlay__, __mini_mcp_ind__, data-mcp-som

import {
  activeDialogs,
  lastSnapshots,
  pendingSomCleanup,
  sleepMs,
} from "./state.js";
import {
  buildDialogBlockedResponse,
  executeScriptWithDialogGuard,
} from "./debugger.js";
import { waitIfTabPaused } from "./visuals.js";
import { resolveTab } from "./tabs.js";
import { injectedSnapshotPass } from "./dom_walker.js";

// Chrome MV3 enforces MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND (2/sec per extension).
// Serialize and pace captureVisibleTab calls across concurrent agents to avoid quota errors.
const CAPTURE_QUOTA_MAX = 2;
const CAPTURE_QUOTA_WINDOW_MS = 1010;
const captureTimestamps = [];
let captureChain = Promise.resolve();
let captureQueuedCount = 0;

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
  if (Array.isArray(snap?.blockers) && snap.blockers.length > 0) {
    out.blockers = snap.blockers;
  }
  if (snap?.truncated) {
    out.truncated = snap.truncated;
  }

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
