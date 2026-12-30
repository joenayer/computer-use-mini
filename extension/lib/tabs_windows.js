import { agentWindows, logIgnored, pendingAgentWindows } from "./state.js";
import { persistAgentWindows } from "./transport.js";

function isAgentWindow(windowId) {
  if (windowId === undefined || windowId === null) return false;
  for (const id of agentWindows.values()) {
    if (id === windowId) return true;
  }
  return false;
}

async function findBestNormalWindowId() {
  if (!chrome.windows || typeof chrome.windows.getAll !== "function") {
    return undefined;
  }
  try {
    const wins = await chrome.windows.getAll({ windowTypes: ["normal"] });
    if (!Array.isArray(wins) || wins.length === 0) return null;
    const normalWins = wins.filter(
      (w) => w && typeof w.id === "number" && (!w.type || w.type === "normal")
    );
    if (normalWins.length === 0) return null;
    const nonIncognito = normalWins.filter((w) => !w.incognito);
    // Never fall back to an incognito window when opening a normal background tab.
    if (nonIncognito.length === 0) return null;
    const pool = nonIncognito;
    const nonAgent = pool.filter((w) => !isAgentWindow(w.id));
    const nonAgentVisible = nonAgent.filter((w) => w.state !== "minimized");
    const best =
      nonAgentVisible.find((w) => w.focused) ||
      nonAgentVisible[0] ||
      nonAgent[0] ||
      pool.find((w) => w.state !== "minimized") ||
      pool[0];
    return best ? best.id : null;
  } catch (err) {
    // Fail closed to null so openTabInNormalOrNewWindow creates an explicit
    // incognito: false window rather than falling through to unscoped tabs.create.
    logIgnored("tabs.findBestNormalWindow", err);
    return null;
  }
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
        incognito: false,
        focused: false,
        state: "minimized",
      });
    } catch (err) {
      logIgnored("tabs.ensureAgentWindowMinimized", err);
      win = await chrome.windows.create({
        url: initialUrl || "about:blank",
        incognito: false,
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

async function openTabInNormalOrNewWindow(url, openActive) {
  const targetWindowId = await findBestNormalWindowId();
  if (typeof targetWindowId === "number") {
    return chrome.tabs.create({ windowId: targetWindowId, url, active: openActive });
  }
  if (targetWindowId === null && chrome.windows && typeof chrome.windows.create === "function") {
    // Only incognito windows (or no normal windows) exist: open a non-incognito minimized
    // window so chrome.tabs.create never silently lands inside an incognito window.
    let win;
    try {
      win = await chrome.windows.create(
        openActive
          ? { url, incognito: false, focused: true, width: 1280, height: 840 }
          : { url, incognito: false, focused: false, state: "minimized" }
      );
    } catch (_) {
      win = await chrome.windows.create({
        url,
        incognito: false,
        focused: openActive,
        width: 1280,
        height: 840,
      });
    }
    const tab = win && Array.isArray(win.tabs) ? win.tabs[0] : null;
    if (tab) return tab;
    if (win && typeof win.id === "number") {
      if (chrome.tabs && typeof chrome.tabs.query === "function") {
        try {
          const existing = await chrome.tabs.query({ windowId: win.id });
          if (Array.isArray(existing) && existing.length > 0) {
            return existing[0];
          }
        } catch (err) {
          logIgnored("tabs.queryNewWindow", err);
        }
      }
      return chrome.tabs.create({ windowId: win.id, url, active: openActive });
    }
    return chrome.tabs.create({ url, active: openActive });
  }
  return chrome.tabs.create({ url, active: openActive });
}

export {
  ensureAgentWindow,
  findBestNormalWindowId,
  getValidAgentWindowId,
  isAgentWindow,
  openTabInNormalOrNewWindow,
};
