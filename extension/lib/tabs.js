// Per-agent window isolation, tab resolution/completion helpers, and RPC 'tabs' handler.

import {
  agentWindows,
  closingTabIds,
  lastSnapshots,
  logIgnored,
  pendingAgentWindows,
  persistSessionControlState,
  tabVisualMeta,
} from "./state.js";
import { persistAgentWindows } from "./transport.js";
import {
  applyVisualIndicator,
  cleanupTabVisualsAndDebugger,
  pruneEmptyTabGroup,
} from "./visuals.js";

function isAgentWindow(windowId) {
  if (windowId === undefined || windowId === null) return false;
  for (const id of agentWindows.values()) {
    if (id === windowId) return true;
  }
  return false;
}

async function getValidAgentWindowId(agentId) {
  if (!agentId) return null;
  const winId = agentWindows.get(agentId);
  if (winId === undefined) return null;
  try {
    await chrome.windows.get(winId);
    return winId;
  } catch (_) {
    agentWindows.delete(agentId);
    await persistAgentWindows();
    return null;
  }
}

async function ensureAgentWindow(agentId, initialUrl) {
  const existingId = await getValidAgentWindowId(agentId);
  if (existingId !== null) {
    return { windowId: existingId, created: false, initialTab: null };
  }

  // Deduplicate concurrent window creation for the same agentId
  const inflight = pendingAgentWindows.get(agentId);
  if (inflight) {
    const windowId = await inflight;
    return { windowId, created: false, initialTab: null };
  }

  let initialTab = null;
  const createPromise = (async () => {
    let win;
    try {
      // Dedicated background agent window starts minimized so it never flashes over the user's screen
      win = await chrome.windows.create({
        url: initialUrl || "about:blank",
        focused: false,
        state: "minimized",
      });
    } catch (_) {
      win = await chrome.windows.create({
        url: initialUrl || "about:blank",
        focused: false,
        width: 1280,
        height: 840,
      });
    }
    initialTab = Array.isArray(win.tabs) && win.tabs.length > 0 ? win.tabs[0] : null;
    agentWindows.set(agentId, win.id);
    await persistAgentWindows();
    return win.id;
  })();

  pendingAgentWindows.set(agentId, createPromise);
  try {
    const windowId = await createPromise;
    return {
      windowId,
      created: true,
      initialTab,
    };
  } finally {
    if (pendingAgentWindows.get(agentId) === createPromise) {
      pendingAgentWindows.delete(agentId);
    }
  }
}

const DEFAULT_TAB_LIST_LIMIT = 50;
const TAB_CLAIM_MISMATCH_HINT =
  'Hint: Call browser_tabs(action="list", filter="...") to locate the right tab, pass force=true to reclaim anyway, or use browser_tabs(action="open") to open an isolated tab.';

function verifyTabClaim(tab, params = {}) {
  if (params.force === true) {
    return false;
  }
  const expectedUrl =
    typeof params.expected_url === "string" ? params.expected_url.trim() : "";
  const expectedTitle =
    typeof params.expected_title === "string" ? params.expected_title.trim() : "";
  const actualUrl = tab.url || tab.pendingUrl || "";
  const actualTitle = tab.title || "";
  if (expectedUrl && !actualUrl.toLowerCase().includes(expectedUrl.toLowerCase())) {
    throw new Error(
      `Tab claim mismatch (tab_id=${tab.id}): expected_url "${expectedUrl}" did not match actual url "${actualUrl}". ${TAB_CLAIM_MISMATCH_HINT}`
    );
  }
  if (expectedTitle && !actualTitle.toLowerCase().includes(expectedTitle.toLowerCase())) {
    throw new Error(
      `Tab claim mismatch (tab_id=${tab.id}): expected_title "${expectedTitle}" did not match actual title "${actualTitle}". ${TAB_CLAIM_MISMATCH_HINT}`
    );
  }
  return Boolean(expectedUrl || expectedTitle);
}

function resolveTabListFilter(params = {}) {
  const rawFilter = typeof params.filter === "string" ? params.filter.trim() : "";
  if (rawFilter) return rawFilter;
  const rawQuery = typeof params.query === "string" ? params.query.trim() : "";
  return rawQuery;
}

function resolveTabListLimit(params = {}) {
  if (params.limit === undefined || params.limit === null || params.limit === "") {
    return DEFAULT_TAB_LIST_LIMIT;
  }
  const n = Number(params.limit);
  if (!Number.isFinite(n) || n < 0) return DEFAULT_TAB_LIST_LIMIT;
  return Math.floor(n);
}

function applyTabListFilterAndLimit(serializedTabs, params = {}) {
  const totalTabs = serializedTabs.length;
  const needle = resolveTabListFilter(params);
  const filtered = needle.length > 0;
  const limit = resolveTabListLimit(params);

  let matched = serializedTabs;
  if (filtered) {
    const lower = needle.toLowerCase();
    matched = serializedTabs.filter(
      (t) =>
        (t.title || "").toLowerCase().includes(lower) ||
        (t.url || "").toLowerCase().includes(lower)
    );
  }

  const matchingCount = matched.length;
  const truncated = limit > 0 && matchingCount > limit;
  const returned = truncated ? matched.slice(0, limit) : matched;

  const result = {
    count: returned.length,
    tabs: returned,
  };
  if (filtered || truncated) {
    result.total_tabs = totalTabs;
    result.returned_tabs = returned.length;
    result.filtered = filtered;
    result.truncated = truncated;
    if (truncated) {
      const noun = filtered ? "matching tabs" : "tabs";
      result.hint = `Showing ${returned.length} of ${matchingCount} ${noun}. Pass filter/query to narrow or limit=0 for all.`;
    }
  }
  return result;
}

async function resolveTab(params = {}) {
  let resolved = null;
  if (params.tab_id !== undefined && params.tab_id !== null && String(params.tab_id).trim() !== "") {
    const numId = Number(params.tab_id);
    if (!Number.isFinite(numId)) {
      throw new Error(`Invalid tab_id: ${params.tab_id}`);
    }
    if (closingTabIds.has(numId)) {
      throw new Error(`Tab ${numId} is already closing`);
    }
    resolved = await chrome.tabs.get(numId);
  } else {
    const agentId = params.agent_id ? String(params.agent_id) : null;
    if (agentId) {
      const winId = await getValidAgentWindowId(agentId);
      if (winId !== null) {
        const activeInAgent = (await chrome.tabs.query({ windowId: winId, active: true })).filter(
          (t) => !closingTabIds.has(t.id)
        );
        if (activeInAgent.length > 0) {
          resolved = activeInAgent[0];
        } else {
          const allInAgent = (await chrome.tabs.query({ windowId: winId })).filter(
            (t) => !closingTabIds.has(t.id)
          );
          if (allInAgent.length > 0) resolved = allInAgent[0];
        }
      }
    }

    if (!resolved) {
      const active = (await chrome.tabs.query({ active: true, lastFocusedWindow: true })).filter(
        (t) => !closingTabIds.has(t.id)
      );
      if (active.length > 0) {
        resolved = active[0];
      } else {
        const anyTabs = (await chrome.tabs.query({})).filter((t) => !closingTabIds.has(t.id));
        if (anyTabs.length > 0) resolved = anyTabs[0];
      }
    }
  }

  if (!resolved) {
    throw new Error("No open browser tabs found");
  }
  verifyTabClaim(resolved, params);
  return resolved;
}

async function waitForTabComplete(tabId, timeoutMs = 10_000) {
  const rawNum =
    typeof timeoutMs === "number"
      ? timeoutMs
      : typeof timeoutMs === "string" && timeoutMs.trim() !== ""
        ? Number(timeoutMs)
        : Number.NaN;
  const clamped = Number.isFinite(rawNum)
    ? Math.max(250, Math.min(Math.trunc(rawNum), 30_000))
    : 10_000;

  return await new Promise((resolve, reject) => {
    let settled = false;
    const cleanup = () => {
      chrome.tabs.onUpdated.removeListener(onUpdated);
      chrome.tabs.onRemoved.removeListener(onRemoved);
      clearTimeout(timer);
    };

    const finish = async () => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        resolve(await chrome.tabs.get(tabId));
      } catch (_) {
        resolve(null);
      }
    };

    const onUpdated = (updatedTabId, changeInfo) => {
      if (updatedTabId === tabId && changeInfo.status === "complete") {
        finish();
      }
    };

    const onRemoved = (removedTabId) => {
      if (removedTabId === tabId) {
        finish();
      }
    };

    const timer = setTimeout(finish, clamped);
    chrome.tabs.onUpdated.addListener(onUpdated);
    chrome.tabs.onRemoved.addListener(onRemoved);

    // Check current state *after* listeners are attached so a fast load
    // completing during the async tabs.get() IPC cannot miss onUpdated.
    chrome.tabs.get(tabId).then((current) => {
      if (!settled && current && current.status === "complete") {
        settled = true;
        cleanup();
        resolve(current);
      }
    }).catch((err) => {
      if (!settled) {
        settled = true;
        cleanup();
        reject(err);
      }
    });
  });
}

function serializeTab(tab) {
  return {
    tab_id: String(tab.id),
    window_id: tab.windowId,
    title: tab.title || "",
    url: tab.url || tab.pendingUrl || "",
    active: Boolean(tab.active),
    status: tab.status || "",
  };
}

// ---------------------------------------------------------------------------
// 1. RPC: "tabs" (list, open, navigate, focus, close)
// ---------------------------------------------------------------------------

async function rpcTabs(params = {}) {
  const action = String(params.action || "list").toLowerCase();
  const agentId = params.agent_id ? String(params.agent_id) : null;

  switch (action) {
    case "list": {
      const query = {};
      let scopedWindowId = null;
      if (agentId) {
        scopedWindowId = await getValidAgentWindowId(agentId);
        if (scopedWindowId === null) {
          return {
            action: "list",
            agent_id: agentId,
            window_id: null,
            ...applyTabListFilterAndLimit([], params),
          };
        }
        query.windowId = scopedWindowId;
      } else if (params.window_id !== undefined && params.window_id !== null) {
        scopedWindowId = Number(params.window_id);
        query.windowId = scopedWindowId;
      }
      const tabs = (await chrome.tabs.query(query)).filter((t) => !closingTabIds.has(t.id));
      return {
        action: "list",
        agent_id: agentId,
        window_id: scopedWindowId,
        ...applyTabListFilterAndLimit(tabs.map(serializeTab), params),
      };
    }

    case "open": {
      const url = typeof params.url === "string" && params.url.trim()
        ? params.url.trim()
        : "about:blank";
      const waitForLoad = params.wait_for_load !== false;
      const waitMs = params.wait_ms || 10_000;
      const visibility =
        typeof params.visibility === "string" ? params.visibility.trim().toLowerCase() : "";
      // Default to opening an inactive background tab in the existing Chrome window
      // so Windows/Linux/macOS never flash a brand-new OS window frame.
      // Only spawn a dedicated minimized agent window when isolated_window: true is explicitly requested.
      const useIsolated =
        visibility === "visible"
          ? false
          : params.isolated_window === true && params.current_window !== true;
      const isolatedKey = useIsolated ? (agentId || "__isolated__") : null;
      const openActive =
        visibility === "visible" ? params.active !== false : params.active === true;

      let tab;
      if (isolatedKey) {
        const { windowId, created, initialTab } = await ensureAgentWindow(isolatedKey, url);
        if (created && initialTab) {
          tab = initialTab;
        } else {
          // Open inside the dedicated minimized agent window without activating/flashing taskbar
          tab = await chrome.tabs.create({ windowId, url, active: openActive });
        }
      } else {
        try {
          tab = await chrome.tabs.create({ url, active: openActive });
        } catch (_) {
          const { initialTab } = await ensureAgentWindow(agentId || "__isolated__", url);
          tab = initialTab;
          if (!tab) {
            const win = await chrome.windows.create({ url, focused: openActive, width: 1280, height: 840 });
            tab = win.tabs[0];
          }
        }
      }

      if (waitForLoad && tab && url !== "about:blank") {
        const loaded = await waitForTabComplete(tab.id, waitMs);
        if (loaded) tab = loaded;
      }

      if (params._visual) {
        applyVisualIndicator(tab, params._visual, null).catch(() => {});
      }

      return {
        action: "open",
        agent_id: isolatedKey,
        visibility: visibility === "visible" ? "visible" : "background",
        ...serializeTab(tab),
      };
    }

    case "navigate": {
      const url = typeof params.url === "string" ? params.url.trim() : "";
      if (!url) throw new Error("tabs navigate requires 'url'");
      const waitForLoad = params.wait_for_load !== false;
      const waitMs = params.wait_ms || 10_000;
      const target = await resolveTab(params);

      let updated = await chrome.tabs.update(target.id, { url });
      if (waitForLoad && url !== "about:blank") {
        const loaded = await waitForTabComplete(target.id, waitMs);
        if (loaded) updated = loaded;
      }
      if (params._visual) {
        applyVisualIndicator(updated, params._visual, null).catch(() => {});
      }
      return {
        action: "navigate",
        ...serializeTab(updated),
      };
    }

    case "focus":
    case "select":
    case "claim": {
      const target = await resolveTab(params);
      const verified = verifyTabClaim(target, params);
      const activate = action === "claim" ? params.active === true : true;
      const updated = activate
        ? await chrome.tabs.update(target.id, { active: true })
        : target;
      const shouldFocus =
        action === "focus" ? params.focused !== false : params.focused === true;
      if (shouldFocus) {
        await chrome.windows.update(target.windowId, { focused: true });
      }
      if (action === "claim" && params._visual) {
        applyVisualIndicator(updated, params._visual, null).catch((err) =>
          logIgnored("tabsClaim.applyVisualIndicator", err)
        );
      }
      return {
        action,
        verified,
        focused: shouldFocus,
        ...serializeTab(updated),
      };
    }

    case "release": {
      if (params.all === true) {
        const visualId = params._visual?.id ? String(params._visual.id) : null;
        const tabIds = new Set();
        for (const [tid, meta] of tabVisualMeta.entries()) {
          if (closingTabIds.has(tid)) continue;
          const metaId = meta?.visual?.id ? String(meta.visual.id) : "primary";
          if (!visualId || metaId === visualId) tabIds.add(tid);
        }
        if (agentId) {
          const scopedWinId = await getValidAgentWindowId(agentId);
          if (scopedWinId !== null) {
            const winTabs = await chrome.tabs.query({ windowId: scopedWinId });
            for (const t of winTabs) {
              if (!closingTabIds.has(t.id)) tabIds.add(t.id);
            }
          }
        }
        const releasedIds = [];
        for (const tid of tabIds) {
          await cleanupTabVisualsAndDebugger(tid, { ungroup: true, markDisconnected: false });
          releasedIds.push(String(tid));
        }
        return {
          action: "release",
          released: true,
          left_open: true,
          count: releasedIds.length,
          tab_ids: releasedIds,
        };
      }
      const target = await resolveTab(params);
      await cleanupTabVisualsAndDebugger(target.id, { ungroup: true, markDisconnected: false });
      return {
        action: "release",
        tab_id: String(target.id),
        window_id: target.windowId,
        released: true,
        left_open: true,
      };
    }

    case "close": {
      const closeOne = async (tabId, winId) => {
        closingTabIds.add(tabId);
        try {
          const prevGroupId = await cleanupTabVisualsAndDebugger(tabId, {
            ungroup: false,
            markDisconnected: false,
          });

          // Check if this tab belongs to a tracked agent window (O(1) in-memory scan)
          let trackedAgentIds = null;
          for (const [aid, trackedWinId] of agentWindows.entries()) {
            if (trackedWinId === winId) {
              if (!trackedAgentIds) trackedAgentIds = [];
              trackedAgentIds.push(aid);
            }
          }

          try {
            await chrome.tabs.remove(tabId);
          } catch (err) { logIgnored("tabsClose.removeTab", err); }

          if (trackedAgentIds) {
            // Preserve multi-agent concurrency safety: eagerly prune agentWindows
            // if removing the last tab closed the window.
            let pruned = false;
            try {
              await chrome.windows.get(winId);
            } catch (_) {
              for (const aid of trackedAgentIds) {
                if (agentWindows.get(aid) === winId) {
                  agentWindows.delete(aid);
                  pruned = true;
                }
              }
            }
            if (pruned) {
              await persistAgentWindows();
            }
          }
          await pruneEmptyTabGroup(prevGroupId);
        } finally {
          closingTabIds.delete(tabId);
        }
      };

      if (params.all === true) {
        const visualId = params._visual?.id ? String(params._visual.id) : null;
        const targets = new Map();
        let prunedStale = false;
        for (const [tid, meta] of tabVisualMeta.entries()) {
          if (closingTabIds.has(tid)) continue;
          const metaId = meta?.visual?.id ? String(meta.visual.id) : "primary";
          if (!visualId || metaId === visualId) {
            try {
              const t = await chrome.tabs.get(tid);
              targets.set(tid, t.windowId);
            } catch (_) {
              tabVisualMeta.delete(tid);
              prunedStale = true;
            }
          }
        }
        if (prunedStale) persistSessionControlState();
        if (agentId) {
          const scopedWinId = await getValidAgentWindowId(agentId);
          if (scopedWinId !== null) {
            const winTabs = await chrome.tabs.query({ windowId: scopedWinId });
            for (const t of winTabs) {
              if (!closingTabIds.has(t.id)) targets.set(t.id, t.windowId);
            }
          }
        }
        const closedIds = [];
        for (const [tid, wid] of targets.entries()) {
          await closeOne(tid, wid);
          closedIds.push(String(tid));
        }
        return {
          action: "close",
          closed: true,
          no_trace: true,
          count: closedIds.length,
          tab_ids: closedIds,
        };
      }

      const target = await resolveTab(params);
      await closeOne(target.id, target.windowId);
      return {
        action: "close",
        tab_id: String(target.id),
        window_id: target.windowId,
        closed: true,
        no_trace: true,
      };
    }

    case "finish": {
      const mode = params._visual?.on_finish === "close" ? "close" : "release";
      const res = await rpcTabs({ ...params, action: mode });
      return {
        ...res,
        requested_action: "finish",
        resolved_action: mode,
      };
    }

    default:
      throw new Error(`Unsupported tabs action: ${action}`);
  }
}

export {
  applyTabListFilterAndLimit,
  isAgentWindow,
  verifyTabClaim,
  resolveTab,
  waitForTabComplete,
  rpcTabs,
};
