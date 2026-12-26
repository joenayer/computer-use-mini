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
  logIgnored,
  pendingSomCleanup,
  sleepMs,
  validateOptionalTabId,
  validateOptionalAgentId,
  validateOptionalTransport,
  validateOptionalProfile,
} from "./state.js";
import {
  buildDialogBlockedResponse,
  executeScriptWithDialogGuard,
} from "./debugger.js";
import { waitIfTabPaused } from "./visuals.js";
import { isAgentWindow, resolveTab } from "./tabs.js";
import { injectedSnapshotPass } from "./dom_walker.js";
import {
  formatFrameRef,
  mergeChildFrameSnapshots,
  parseFrameRef,
} from "./frame_routing.js";

// Chrome MV3 enforces MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND (2/sec per extension).
// Serialize and pace captureVisibleTab calls across concurrent agents to avoid quota errors.
const CAPTURE_QUOTA_MAX = 2;
const CAPTURE_QUOTA_WINDOW_MS = 1010;
const BG_TAB_NO_FOCUS_STEAL_HINT =
  "Tab is in the background of your active Chrome window. Use mode='semantic' for silent background reading, or open tabs via browser_tabs(action='open') to use an isolated background window for visual screenshots without stealing focus.";
const captureTimestamps = [];
let captureChain = Promise.resolve();
let captureQueuedCount = 0;

function injectedRemoveSomOverlay() {
  const el = document.getElementById("__mcp_som_overlay__");
  if (el) el.remove();
}

function enqueueCapture(fn) {
  const run = captureChain.then(fn, fn);
  captureChain = run.catch((err) => {
    logIgnored("snapshot.captureChain", err);
  });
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

async function captureTabJpegBase64(tab, quality, knownActive = false, allowActivate = false) {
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
          if (isAgentWindow(windowId) || allowActivate === true) {
            await chrome.tabs.update(currentTab.id, { active: true });
          } else {
            return null;
          }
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
    const frameMatch = /^(f\d+):\d+$/i.exec(inner);
    if (frameMatch) {
      const after = row.slice(close + 1);
      const trimmed = after.startsWith(" ") ? after.slice(1) : after;
      return `${frameMatch[1].toLowerCase()}: ${trimmed}`;
    }
  }
  return row;
}

const MISSING_FRAME_ERR_RE = /no frame|frame .* (removed|not found|detached)/i;

async function runSnapshotPassWithFallback(tabId, args, includeFrames, targetFrameId = null) {
  if (Number.isInteger(targetFrameId) && targetFrameId > 0) {
    try {
      return await executeScriptWithDialogGuard(tabId, {
        target: { tabId, frameIds: [targetFrameId] },
        func: injectedSnapshotPass,
        args,
      });
    } catch (err) {
      if (!MISSING_FRAME_ERR_RE.test(String(err?.message || err))) {
        throw err;
      }
      logIgnored("rpcSnapshot.targetFrame", err);
      return {
        blocked: false,
        timedOut: false,
        results: [{ frameId: targetFrameId, result: { error: "root_ref_not_found" } }],
      };
    }
  }
  if (!includeFrames) {
    return executeScriptWithDialogGuard(tabId, {
      func: injectedSnapshotPass,
      args,
    });
  }
  try {
    return await executeScriptWithDialogGuard(tabId, {
      target: { tabId, allFrames: true },
      func: injectedSnapshotPass,
      args,
    });
  } catch (err) {
    logIgnored("rpcSnapshot.allFrames", err);
    return executeScriptWithDialogGuard(tabId, {
      func: injectedSnapshotPass,
      args,
    });
  }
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

function validateOptionalSnapshotBool(params, key) {
  const val = params[key];
  if (val === undefined || val === null) return undefined;
  if (typeof val !== "boolean") {
    throw new Error(`snapshot '${key}' must be a boolean`);
  }
  return val;
}

function validateSnapshotParams(params) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("snapshot params must be an object");
  }
  validateOptionalTransport(params, "snapshot");
  validateOptionalProfile(params, "snapshot");
  validateOptionalTabId(params, "snapshot");
  validateOptionalAgentId(params, "snapshot");

  let mode = "semantic";
  if (params.mode !== undefined && params.mode !== null) {
    if (typeof params.mode !== "string") {
      throw new Error("snapshot 'mode' must be 'semantic', 'hybrid', or 'visual'");
    }
    const norm = params.mode.trim().toLowerCase();
    if (norm !== "semantic" && norm !== "hybrid" && norm !== "visual") {
      throw new Error("snapshot 'mode' must be 'semantic', 'hybrid', or 'visual'");
    }
    mode = norm;
  }

  let screenshotFormat = "jpeg";
  if (params.screenshot_format !== undefined && params.screenshot_format !== null) {
    if (typeof params.screenshot_format !== "string") {
      throw new Error("snapshot 'screenshot_format' must be 'jpeg' or 'webp'");
    }
    const norm = params.screenshot_format.trim().toLowerCase();
    if (norm !== "jpeg" && norm !== "webp") {
      throw new Error("snapshot 'screenshot_format' must be 'jpeg' or 'webp'");
    }
    screenshotFormat = norm;
  }

  let diffMode = false;
  if (params.since !== undefined && params.since !== null) {
    if (typeof params.since !== "string" || params.since.trim().toLowerCase() !== "latest") {
      throw new Error("snapshot 'since' must be 'latest'");
    }
    diffMode = true;
  }

  let maxElements = 120;
  if (params.max_elements !== undefined && params.max_elements !== null) {
    if (
      typeof params.max_elements !== "number" ||
      !Number.isInteger(params.max_elements) ||
      params.max_elements < 1 ||
      params.max_elements > 5000
    ) {
      throw new Error("snapshot 'max_elements' must be an integer between 1 and 5000");
    }
    maxElements = params.max_elements;
  }

  let query = "";
  if (params.query !== undefined && params.query !== null) {
    if (typeof params.query !== "string") {
      throw new Error("snapshot 'query' must be a string");
    }
    query = params.query;
  }

  let rootRef = null;
  if (params.root_ref !== undefined && params.root_ref !== null) {
    if (typeof params.root_ref === "string") {
      const trimmed = params.root_ref.trim();
      if (!trimmed) {
        throw new Error("snapshot 'root_ref' must be a positive integer or non-empty string");
      }
      rootRef = trimmed;
    } else if (typeof params.root_ref === "number" && Number.isInteger(params.root_ref) && params.root_ref > 0) {
      rootRef = String(params.root_ref);
    } else {
      throw new Error("snapshot 'root_ref' must be a positive integer or non-empty string");
    }
  }

  const viewportOnly = validateOptionalSnapshotBool(params, "viewport_only") ?? false;
  const interactiveOnly = validateOptionalSnapshotBool(params, "interactive_only") ?? false;
  const includeScreenshot = validateOptionalSnapshotBool(params, "include_screenshot") ?? false;
  const rawIncludeFrames = validateOptionalSnapshotBool(params, "include_frames");
  const includeFrames = rawIncludeFrames !== false && !rootRef;
  const allowActivate = validateOptionalSnapshotBool(params, "allow_activate") ?? false;
  const annotate = validateOptionalSnapshotBool(params, "annotate") ?? false;

  let quality = 55;
  if (params.quality !== undefined && params.quality !== null) {
    if (typeof params.quality !== "number" || !Number.isInteger(params.quality) || params.quality < 1 || params.quality > 100) {
      throw new Error("snapshot 'quality' must be an integer between 1 and 100");
    }
    quality = Math.max(20, Math.min(95, params.quality));
  } else if (params.screenshot_quality !== undefined && params.screenshot_quality !== null) {
    if (
      typeof params.screenshot_quality !== "number" ||
      !Number.isInteger(params.screenshot_quality) ||
      params.screenshot_quality < 1 ||
      params.screenshot_quality > 100
    ) {
      throw new Error("snapshot 'screenshot_quality' must be an integer between 1 and 100");
    }
    quality = Math.max(20, Math.min(95, params.screenshot_quality));
  }

  return {
    mode,
    screenshotFormat,
    diffMode,
    maxElements,
    query,
    rootRef,
    viewportOnly,
    interactiveOnly,
    includeScreenshot,
    includeFrames,
    allowActivate,
    annotate,
    quality,
  };
}

async function rpcSnapshot(params = {}, resolvedTab = null) {
  const req = validateSnapshotParams(params);
  const tab = resolvedTab || (await resolveTab(params));
  await waitIfTabPaused(tab.id);
  const mode = req.mode;
  const query = req.query;
  const maxElements = req.maxElements;
  const viewportOnly = req.viewportOnly;
  const rootRef = req.rootRef;
  const parsedRootRef = rootRef ? parseFrameRef(rootRef) : { frameId: null, localRef: "" };
  const targetFrameId = parsedRootRef.frameId;
  const effectiveRootRef = rootRef ? parsedRootRef.localRef : null;
  const interactiveOnly = req.interactiveOnly;
  const includeFrames = req.includeFrames;
  const diffMode = req.diffMode;
  const quality = req.quality;
  const allowActivate = req.allowActivate;
  const canCaptureWithoutStealingFocus =
    Boolean(tab.active) || isAgentWindow(tab.windowId) || allowActivate;
  const requestedScreenshot =
    mode === "hybrid" || mode === "visual" || req.includeScreenshot;
  const skippedScreenshot = requestedScreenshot && !canCaptureWithoutStealingFocus;
  const wantScreenshot = requestedScreenshot && canCaptureWithoutStealingFocus;
  const wantSom =
    wantScreenshot && (mode === "hybrid" || (req.includeScreenshot && mode !== "visual"));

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
    if (!canCaptureWithoutStealingFocus) {
      return {
        mode: "visual",
        tab_id: String(tab.id),
        window_id: tab.windowId,
        url: tab.url || "",
        title: tab.title || "",
        diff: false,
        tree: "",
        rows: [],
        screenshot_skipped: "background_tab_no_focus_steal",
        hint: BG_TAB_NO_FOCUS_STEAL_HINT,
      };
    }
    const pendingCleanup = pendingSomCleanup.get(tab.id);
    if (pendingCleanup) await pendingCleanup;
    const screenshot_jpeg_b64 = await captureTabJpegBase64(
      tab,
      quality,
      Boolean(tab.active),
      allowActivate
    );
    if (screenshot_jpeg_b64 === null) {
      return {
        mode: "visual",
        tab_id: String(tab.id),
        window_id: tab.windowId,
        url: tab.url || "",
        title: tab.title || "",
        diff: false,
        tree: "",
        rows: [],
        screenshot_skipped: "background_tab_no_focus_steal",
        hint: BG_TAB_NO_FOCUS_STEAL_HINT,
      };
    }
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
  const scriptArgs = [query, maxElements, viewportOnly, wantSom, effectiveRootRef, interactiveOnly];
  const scriptGuardPromise = runSnapshotPassWithFallback(
    tab.id,
    scriptArgs,
    includeFrames,
    targetFrameId
  );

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
  if (guardRes.timedOut) {
    return {
      ok: false,
      error: "script_timeout",
      tab_id: String(tab.id),
      window_id: tab.windowId,
      mode,
      url: tab.url || "",
      title: tab.title || "",
      diff: diffMode,
      tree: "",
      rows: [],
      hint: "Page script timed out with no JS dialog open; retry with viewport_only=true, root_ref, or smaller max_elements.",
    };
  }
  const results = Array.isArray(guardRes.results) ? guardRes.results : [];
  const mainEntry = targetFrameId
    ? results.find((r) => r && r.frameId === targetFrameId) || results[0]
    : results.find((r) => r && r.frameId === 0) || results[0];
  const snap = mainEntry?.result;
  const mainUrl = snap?.url || tab.url || "";
  if (snap?.error === "root_ref_not_found" || (targetFrameId && !snap)) {
    return {
      ok: false,
      error: "root_ref_not_found",
      tab_id: String(tab.id),
      window_id: tab.windowId,
      mode,
      url: mainUrl,
      title: snap?.title || tab.title || "",
      diff: diffMode,
      tree: "",
      rows: [],
      hint: `root_ref '${rootRef}' was not found or is detached; take a fresh snapshot without root_ref.`,
    };
  }

  let rows;
  let crossOriginFrames = [];
  let blockers;
  if (includeFrames && results.length > 1) {
    const childRowBudget = Math.max(40, Math.min(maxElements, 160));
    const merged = mergeChildFrameSnapshots(snap, results, mainUrl, {
      maxFrames: 8,
      maxRowsPerFrame: 40,
      maxTotalChildRows: childRowBudget,
    });
    rows = merged.rows;
    crossOriginFrames = merged.frames;
    blockers = merged.blockers;
  } else {
    const rawRows = Array.isArray(snap?.rows) ? snap.rows : [];
    rows = targetFrameId
      ? rawRows.map((line) =>
          typeof line === "string"
            ? line.replace(/^\[(\d+)\]/, (_, localNum) => `[${formatFrameRef(targetFrameId, localNum)}]`)
            : line
        )
      : rawRows;
    blockers = Array.isArray(snap?.blockers) ? snap.blockers : [];
  }

  const shouldCache = !query && !viewportOnly && rootRef == null && !interactiveOnly;
  const cacheKey = String(tab.id);
  const rememberSnapshot = (key, value) => {
    lastSnapshots.delete(key);
    lastSnapshots.set(key, value);
    while (lastSnapshots.size > 64) {
      const oldest = lastSnapshots.keys().next().value;
      if (oldest === undefined) break;
      lastSnapshots.delete(oldest);
    }
  };
  let renderedTree;
  let outRows;

  if (diffMode) {
    const prev = lastSnapshots.get(cacheKey) || [];
    renderedTree = diffSnapshotRows(prev, rows);
    if (shouldCache) {
      rememberSnapshot(cacheKey, rows);
    }
    outRows = renderedTree === "no change" ? [] : renderedTree.split("\n");
  } else {
    if (shouldCache) {
      rememberSnapshot(cacheKey, rows);
    }
    renderedTree = rows.join("\n");
    outRows = rows;
  }

  const childInteractive = crossOriginFrames.reduce((sum, f) => sum + (f.count || 0), 0);
  const out = {
    tab_id: String(tab.id),
    window_id: tab.windowId,
    mode,
    url: mainUrl,
    title: snap?.title || tab.title || "",
    viewport: snap?.viewport || null,
    total_interactive: (snap?.total_interactive || 0) + childInteractive,
    diff: diffMode,
    tree: renderedTree,
    rows: outRows,
  };
  if (blockers.length > 0) {
    out.blockers = blockers;
  }
  if (crossOriginFrames.length > 0) {
    out.cross_origin_frames = crossOriginFrames;
  }
  if (snap?.truncated) {
    out.truncated = snap.truncated;
  }

  if (skippedScreenshot) {
    out.screenshot_skipped = "background_tab_no_focus_steal";
    out.hint = BG_TAB_NO_FOCUS_STEAL_HINT;
  }

  if (wantScreenshot) {
    const somRendered = Boolean(
      snap?.som_rendered || results.some((r) => r && r.result && r.result.som_rendered)
    );
    try {
      const b64 = await captureTabJpegBase64(tab, quality, tabIsActive, allowActivate);
      if (b64 === null) {
        out.screenshot_skipped = "background_tab_no_focus_steal";
        out.hint = BG_TAB_NO_FOCUS_STEAL_HINT;
      } else {
        out.screenshot_jpeg_b64 = b64;
      }
    } finally {
      if (somRendered) {
        // Non-blocking cleanup: screenshot is already captured; pendingSomCleanup ensures
        // an immediate visual snapshot waits if needed, and injectedSnapshotPass strips any leftover.
        const somTarget =
          Number.isInteger(targetFrameId) && targetFrameId > 0
            ? { tabId: tab.id, frameIds: [targetFrameId] }
            : { tabId: tab.id, allFrames: includeFrames };
        const cleanupP = chrome.scripting
          .executeScript({
            target: somTarget,
            func: injectedRemoveSomOverlay,
          })
          .catch((err) => {
            logIgnored("rpcSnapshot.somCleanup", err);
          })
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

export { rpcSnapshot, validateSnapshotParams };
