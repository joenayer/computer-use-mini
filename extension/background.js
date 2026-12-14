// computer-use-mini Bridge (MV3 Service Worker)
// Zero-dependency loopback WebSocket bridge for mini-mcpd (ws://127.0.0.1:8790/ws/ext)

const DEFAULT_WS_URL = "ws://127.0.0.1:8790/ws/ext";
const EXTENSION_VERSION =
  (typeof chrome !== "undefined" &&
    chrome.runtime &&
    typeof chrome.runtime.getManifest === "function" &&
    chrome.runtime.getManifest().version) ||
  "unknown";
const KEEPALIVE_ALARM = "mcp-bridge-keepalive";
const KEEPALIVE_INTERVAL_MS = 25_000;
const RECONNECT_BASE_MS = 1_000;
const RECONNECT_MAX_MS = 15_000;

/** @type {Map<string, number>} agentId -> windowId */
const agentWindows = new Map();
/** @type {Map<string, Promise<number>>} agentId -> in-flight window creation promise */
const pendingAgentWindows = new Map();
/** @type {Map<string, string[]>} tabId -> previous snapshot rows for since="latest" diff */
const lastSnapshots = new Map();
/** @type {Set<number>} tabIds with an async close in flight */
const closingTabIds = new Set();
/** @type {Set<number>} tabIds currently being released by the agent (suppresses onUpdated user-disconnect false positive) */
const releasingTabs = new Set();
/** @type {Map<number, number>} tabId -> monotonic visual epoch; invalidates in-flight applyVisualIndicator calls on release/close */
const tabVisualEpoch = new Map();
/** @type {Map<number, Promise<void>>} tabId -> in-flight SoM overlay cleanup promise */
const pendingSomCleanup = new Map();
/** @type {Set<number>} tabIds with persistent chrome.debugger attached (emulate/block_urls) */
const debuggerAttachedTabs = new Set();
/** @type {Map<number, number>} tabId -> active withDebugger lease refcount */
const debuggerLeases = new Map();
/** @type {Map<number, Promise<void>>} tabId -> in-flight chrome.debugger.attach promise */
const pendingDebuggerAttaches = new Map();
/** @type {Map<number, { type: string, message: string, default_prompt: string, url: string }>} tabId -> active native JS dialog */
const activeDialogs = new Map();

const BENIGN_CHROME_ERRORS = [
  "No tab with id",
  "Cannot access contents of url",
  "Receiving end does not exist",
  "The tab was closed",
];

function logIgnored(scope, err) {
  const msg = String(err?.message || err || "");
  if (BENIGN_CHROME_ERRORS.some((needle) => msg.includes(needle))) {
    return;
  }
  console.debug(`[mini-mcp] ignored (${scope}):`, msg || err);
}

const DIALOG_BLOCKED_HINT =
  "A native browser dialog is open and blocking page inspection. Dismiss it with browser_act(action='dialog', accept=true|false) and retry.";
const DIALOG_PROBE_TIMEOUT_MS = 3_500;
const SCRIPT_TIMEOUT_SENTINEL = Symbol("script_timeout");

if (typeof chrome !== "undefined" && chrome.debugger && chrome.debugger.onDetach) {
  chrome.debugger.onDetach.addListener((source) => {
    if (source && typeof source.tabId === "number") {
      debuggerAttachedTabs.delete(source.tabId);
      debuggerLeases.delete(source.tabId);
      pendingDebuggerAttaches.delete(source.tabId);
    }
  });
}

if (typeof chrome !== "undefined" && chrome.debugger && chrome.debugger.onEvent) {
  chrome.debugger.onEvent.addListener((source, method, params) => {
    if (!source || typeof source.tabId !== "number") return;
    if (method === "Page.javascriptDialogOpening") {
      activeDialogs.set(source.tabId, {
        type: String(params?.type || "unknown"),
        message: String(params?.message || ""),
        default_prompt: typeof params?.defaultPrompt === "string" ? params.defaultPrompt : "",
        url: typeof params?.url === "string" ? params.url : "",
      });
    } else if (method === "Page.javascriptDialogClosed") {
      activeDialogs.delete(source.tabId);
    }
  });
}

function buildDialogBlockedResponse(tab, dlg, extra = {}) {
  const dialogType = String(dlg?.type || "unknown");
  const dialogMessage = String(dlg?.message || "");
  return {
    tab_id: String(tab.id),
    window_id: tab.windowId,
    blocked_by_dialog: true,
    dialog_type: dialogType,
    dialog_message: dialogMessage,
    hint: DIALOG_BLOCKED_HINT,
    pending_dialog: {
      type: dialogType,
      message: dialogMessage,
      default_prompt: typeof dlg?.default_prompt === "string" ? dlg.default_prompt : "",
      url: typeof dlg?.url === "string" ? dlg.url : tab.url || "",
    },
    ...extra,
  };
}

async function probeDialogViaDebugger(tabId, probeMs = 600) {
  const known = activeDialogs.get(tabId);
  if (known) return known;
  if (typeof chrome === "undefined" || !chrome.debugger) return null;
  const target = { tabId };
  const keepAttached = debuggerAttachedTabs.has(tabId);
  let attachedNow = false;
  try {
    if (!keepAttached) {
      try {
        await chrome.debugger.attach(target, "1.3");
        attachedNow = true;
      } catch (err) {
        if (!String(err?.message || err).includes("Already attached")) {
          return activeDialogs.get(tabId) || null;
        }
      }
    }
    await Promise.race([
      chrome.debugger.sendCommand(target, "Page.enable", {}),
      new Promise((resolve) => setTimeout(resolve, probeMs)),
    ]);
    // Give Chrome a brief tick to deliver Page.javascriptDialogOpening if queued
    if (!activeDialogs.has(tabId)) {
      await new Promise((resolve) => setTimeout(resolve, 60));
    }
  } catch (_) {
    // Ignore probe errors (e.g. restricted chrome:// tab or detached target)
  } finally {
    if (attachedNow && !debuggerAttachedTabs.has(tabId)) {
      try {
        await chrome.debugger.detach(target);
      } catch (err) { logIgnored("probeDialogViaDebugger.detach", err); }
    }
  }
  return activeDialogs.get(tabId) || null;
}

async function executeScriptWithDialogGuard(
  tabId,
  injection,
  timeoutMs = DIALOG_PROBE_TIMEOUT_MS
) {
  let timerId = null;
  try {
    const raceResult = await Promise.race([
      chrome.scripting.executeScript({ target: { tabId }, ...injection }),
      new Promise((resolve) => {
        timerId = setTimeout(() => resolve(SCRIPT_TIMEOUT_SENTINEL), timeoutMs);
      }),
    ]);
    if (raceResult === SCRIPT_TIMEOUT_SENTINEL) {
      const dlg = activeDialogs.get(tabId) || (await probeDialogViaDebugger(tabId, 600));
      return { blocked: true, dialog: dlg };
    }
    return { blocked: false, results: raceResult };
  } finally {
    if (timerId !== null) clearTimeout(timerId);
  }
}

async function ensureDebuggerAttached(tabId) {
  if (debuggerAttachedTabs.has(tabId)) return;
  try {
    await chrome.debugger.attach({ tabId }, "1.3");
  } catch (err) {
    if (!String(err?.message || err).includes("Already attached")) {
      throw err;
    }
  }
  debuggerAttachedTabs.add(tabId);
}

async function withDebugger(tabId, fn) {
  const target = { tabId };
  const prev = debuggerLeases.get(tabId) || 0;
  debuggerLeases.set(tabId, prev + 1);
  let attachedOrPinned = debuggerAttachedTabs.has(tabId) || prev > 0;
  try {
    if (prev === 0 && !debuggerAttachedTabs.has(tabId)) {
      const attachPromise = (async () => {
        try {
          await chrome.debugger.attach(target, "1.3");
        } catch (err) {
          if (!String(err?.message || err).includes("Already attached")) {
            throw err;
          }
        }
      })();
      pendingDebuggerAttaches.set(tabId, attachPromise);
      try {
        await attachPromise;
        attachedOrPinned = true;
      } finally {
        if (pendingDebuggerAttaches.get(tabId) === attachPromise) {
          pendingDebuggerAttaches.delete(tabId);
        }
      }
    } else if (pendingDebuggerAttaches.has(tabId)) {
      await pendingDebuggerAttaches.get(tabId);
    }
    return await fn(target);
  } finally {
    const current = debuggerLeases.get(tabId) || 0;
    const next = Math.max(0, current - 1);
    if (next === 0) {
      debuggerLeases.delete(tabId);
      if (attachedOrPinned && !debuggerAttachedTabs.has(tabId)) {
        try {
          await chrome.debugger.detach(target);
        } catch (err) {
          logIgnored("withDebugger.detach", err);
        }
      }
    } else {
      debuggerLeases.set(tabId, next);
    }
  }
}

/** @type {Map<string, number>} agentId -> Chrome tabGroupId */
const agentTabGroups = new Map();

if (typeof chrome !== "undefined" && chrome.tabGroups && chrome.tabGroups.onRemoved) {
  chrome.tabGroups.onRemoved.addListener((group) => {
    let changed = false;
    for (const [k, gid] of agentTabGroups.entries()) {
      if (gid === group.id) {
        agentTabGroups.delete(k);
        changed = true;
      }
    }
    if (changed) persistSessionControlState();
  });
}

function hexToChromeGroupColor(hex) {
  const h = String(hex || "#e84a27").trim().toLowerCase();
  const exact = {
    "#e84a27": "orange",
    "#15803d": "green",
    "#38bdf8": "blue",
    "#10b981": "green",
    "#a78bfa": "purple",
    "#f59e0b": "yellow",
    "#f43f5e": "red",
    "#06b6d4": "cyan",
    "#fb923c": "orange",
    "#ec4899": "pink",
  };
  if (exact[h]) return exact[h];
  const m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/.exec(h);
  if (!m) return "blue";
  const r = parseInt(m[1], 16), g = parseInt(m[2], 16), b = parseInt(m[3], 16);
  const refs = [
    ["blue", 56, 189, 248], ["cyan", 6, 182, 212], ["green", 16, 185, 129],
    ["purple", 167, 139, 250], ["yellow", 245, 158, 11], ["orange", 251, 146, 60],
    ["pink", 236, 72, 153], ["red", 244, 63, 94], ["grey", 148, 163, 184],
  ];
  let best = "blue", bestDist = Infinity;
  for (const [name, rr, gg, bb] of refs) {
    const d = (r - rr) ** 2 + (g - gg) ** 2 + (b - bb) ** 2;
    if (d < bestDist) { bestDist = d; best = name; }
  }
  return best;
}

/** @type {Map<number, { visual: any, groupId: number | null }>} */
const tabVisualMeta = new Map();
/** @type {Map<number, { promise: Promise<void>, resolve: () => void, reject: (err: Error) => void }>} */
const pausedTabs = new Map();
/** @type {Set<number>} */
const disconnectedTabs = new Set();
/** @type {Map<number, { id: string, agent_id: string, message: string }>} */
const activeHandoffs = new Map();

function buildControlState(tabId) {
  const handoff = activeHandoffs.get(tabId);
  if (handoff) {
    return {
      mode: "needs_help",
      handoffId: handoff.id,
      agentName: handoff.agent_id || "Agent",
      message: handoff.message || "Agent needs your help on this tab.",
    };
  }
  if (pausedTabs.has(tabId)) {
    return { mode: "user_control" };
  }
  return { mode: "working" };
}

function pauseTabForHuman(tabId) {
  if (pausedTabs.has(tabId)) return;
  let resolveFn;
  let rejectFn;
  const promise = new Promise((res, rej) => {
    resolveFn = res;
    rejectFn = rej;
  });
  promise.catch(() => {});
  pausedTabs.set(tabId, { promise, resolve: resolveFn, reject: rejectFn });
}

function resumeTabForAgent(tabId) {
  const entry = pausedTabs.get(tabId);
  if (entry) {
    pausedTabs.delete(tabId);
    entry.resolve();
  }
}

function releaseAllOverlaysOnDisconnect() {
  const tabIds = new Set([
    ...tabVisualMeta.keys(),
    ...pausedTabs.keys(),
    ...activeHandoffs.keys(),
  ]);
  for (const tabId of tabIds) {
    tabVisualEpoch.set(tabId, (tabVisualEpoch.get(tabId) || 0) + 1);
  }
  for (const [tabId, paused] of pausedTabs.entries()) {
    pausedTabs.delete(tabId);
    try {
      paused.reject(new Error("Daemon disconnected"));
    } catch (err) { logIgnored("disconnect.rejectPaused", err); }
  }
  activeHandoffs.clear();
  tabVisualMeta.clear();
  persistSessionControlState();
  for (const dTabId of Array.from(debuggerAttachedTabs)) {
    debuggerAttachedTabs.delete(dTabId);
    try {
      chrome.debugger.detach({ tabId: dTabId }).catch(() => {});
    } catch (err) { logIgnored("disconnect.debuggerDetach", err); }
  }
  for (const tabId of tabIds) {
    try {
      chrome.scripting
        .executeScript({
          target: { tabId },
          func: () => {
            const el = document.getElementById("__mini_mcp_ind__");
            if (el) el.remove();
          },
        })
        .catch(() => {});
    } catch (err) { logIgnored("disconnect.removeOverlay", err); }
  }
}

async function pruneEmptyTabGroup(groupId) {
  if (typeof groupId !== "number" || !chrome.tabs) return;
  let remaining = [];
  try {
    remaining = await chrome.tabs.query({ groupId });
  } catch (_) {
    remaining = [];
  }
  if (!remaining || remaining.length === 0) {
    let changed = false;
    for (const [k, gid] of agentTabGroups.entries()) {
      if (gid === groupId) {
        agentTabGroups.delete(k);
        changed = true;
      }
    }
    if (changed) persistSessionControlState();
  }
}

async function cleanupTabVisualsAndDebugger(tabId, { ungroup = true, markDisconnected = false } = {}) {
  tabVisualEpoch.set(tabId, (tabVisualEpoch.get(tabId) || 0) + 1);
  const prevGroupId = tabVisualMeta.get(tabId)?.groupId ?? null;
  // Delete tabVisualMeta BEFORE ungrouping so chrome.tabs.onUpdated (groupId === -1)
  // does not misclassify an agent release as a user-initiated disconnect.
  const hadVisualMeta = tabVisualMeta.delete(tabId);
  lastSnapshots.delete(String(tabId));
  pendingSomCleanup.delete(tabId);
  if (markDisconnected) {
    disconnectedTabs.add(tabId);
  } else {
    disconnectedTabs.delete(tabId);
    if (ungroup) {
      releasingTabs.add(tabId);
      setTimeout(() => releasingTabs.delete(tabId), 500);
    }
  }
  const paused = pausedTabs.get(tabId);
  if (paused) {
    pausedTabs.delete(tabId);
    paused.reject(new Error(markDisconnected ? "User disconnected agent from this tab" : "Agent released this tab"));
  }
  const handoff = activeHandoffs.get(tabId);
  if (handoff) {
    activeHandoffs.delete(tabId);
    sendJson({
      type: "handoff_resolve",
      id: handoff.id,
      approved: false,
      reply: markDisconnected ? "User disconnected tab" : "Agent released tab",
    });
  }
  if (hadVisualMeta || handoff) {
    persistSessionControlState();
  }
  if (debuggerAttachedTabs.has(tabId)) {
    debuggerAttachedTabs.delete(tabId);
    try {
      await chrome.debugger.detach({ tabId });
    } catch (err) { logIgnored("releaseTab.debuggerDetach", err); }
  }
  if (ungroup && chrome.tabs && chrome.tabs.ungroup) {
    try {
      await chrome.tabs.ungroup(tabId);
    } catch (err) { logIgnored("releaseTab.ungroup", err); }
    await pruneEmptyTabGroup(prevGroupId);
  }
  try {
    await chrome.scripting.executeScript({
      target: { tabId },
      func: () => {
        const el = document.getElementById("__mini_mcp_ind__");
        if (el) el.remove();
        const som = document.getElementById("__mcp_som_overlay__");
        if (som) som.remove();
      },
    });
  } catch (err) { logIgnored("releaseTab.removeOverlay", err); }
  return prevGroupId;
}

async function disconnectAgentFromTab(tabId, ungroup = true) {
  await cleanupTabVisualsAndDebugger(tabId, { ungroup, markDisconnected: true });
}

async function waitIfTabPaused(tabId) {
  if (disconnectedTabs.has(tabId)) {
    throw new Error(`User disconnected agent from tab ${tabId}. Open a new tab or ask the user before resuming.`);
  }
  const paused = pausedTabs.get(tabId);
  if (paused) {
    await paused.promise;
    if (disconnectedTabs.has(tabId)) {
      throw new Error(`User disconnected agent from tab ${tabId}.`);
    }
  }
}

async function refreshTabOverlay(tabId) {
  let tab;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch (_) {
    return;
  }
  const u = String(tab.url || "");
  if (!u.startsWith("http://") && !u.startsWith("https://")) return;
  const meta = tabVisualMeta.get(tabId);
  const handoff = activeHandoffs.get(tabId);
  const visual = (meta && meta.visual) || (handoff ? { enabled: true, show_border: true, show_cursor: false, name: handoff.agent_id || "Agent", color: "#E84A27" } : null);
  const control = visual ? buildControlState(tabId) : { mode: "remove" };
  try {
    await chrome.scripting.executeScript({
      target: { tabId },
      func: injectedUpdateVisualIndicator,
      args: [visual, null, control],
    });
  } catch (err) { logIgnored("refreshTabOverlay", err); }
}

function injectedUpdateVisualIndicator(visual, point, control) {
  const ID = "__mini_mcp_ind__";
  let host = document.getElementById(ID);
  if (host && host.getAttribute("data-mini-v") !== "5") {
    host.remove();
    host = null;
  }
  const mode = (control && control.mode) || "working";
  if (mode === "remove" || (!visual && mode === "working") || (visual && !visual.enabled && mode === "working")) {
    if (host) host.remove();
    return;
  }
  const accentColor =
    mode === "user_control"
      ? "#15803D"
      : mode === "needs_help"
        ? "#E84A27"
        : (visual && typeof visual.color === "string" && /^#[0-9a-f]{6}$/i.test(visual.color) ? visual.color : "#E84A27");
  const name = String((control && control.agentName) || (visual && visual.name) || "Agent").slice(0, 28);
  const showBorder = mode !== "working" || (visual && visual.show_border !== false);

  if (!host) {
    host = document.createElement("div");
    host.id = ID;
    host.setAttribute("data-mini-v", "5");
    host.style.cssText = "position:fixed;inset:0;pointer-events:none;z-index:2147483646;overflow:hidden;";
    const shadow = host.attachShadow({ mode: "open" });
    const style = document.createElement("style");
    style.textContent = `
      :host { all: initial; }
      .shield { position:fixed; inset:0; pointer-events:none; background:transparent; transition:background 160ms ease; }
      .shield.active { pointer-events:auto; cursor:pointer; background:rgba(20,20,19,.035); }
      .frame { position:fixed; inset:0; pointer-events:none; transition:box-shadow 180ms ease; }
      .dock {
        position:fixed; bottom:18px; left:50%; transform:translateX(-50%);
        pointer-events:auto; font-family:-apple-system,BlinkMacSystemFont,'DM Sans','Segoe UI',system-ui,sans-serif;
        background:#141413; color:#F5F3EE; border:1px solid #2C2C2A; border-radius:999px;
        box-shadow:0 10px 30px rgba(20,20,19,.32), 0 1px 0 rgba(245,243,238,.06) inset;
        display:flex; align-items:center; gap:10px; padding:7px 10px 7px 14px;
        max-width:min(560px, calc(100vw - 32px)); box-sizing:border-box;
        transition:border-color 180ms ease, border-radius 180ms ease;
      }
      .dock.card { border-radius:14px; flex-direction:column; align-items:stretch; padding:12px 14px; gap:8px; min-width:340px; }
      .row { display:flex; align-items:center; justify-content:space-between; gap:10px; }
      .left { display:flex; align-items:center; gap:8px; min-width:0; }
      .dot { width:8px; height:8px; border-radius:50%; flex:none; }
      .dot.pulse { animation:miniPulse 1.6s ease-in-out infinite; }
      @keyframes miniPulse { 0%,100% { opacity:1; transform:scale(1); } 50% { opacity:.45; transform:scale(.82); } }
      .title { font-size:12.5px; font-weight:600; letter-spacing:-.01em; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; color:#F5F3EE; }
      .sub { font-size:11.5px; color:#A8A49C; white-space:nowrap; }
      .msg { font-size:12.5px; line-height:1.4; color:#EDEAE2; word-break:break-word; }
      .actions { display:flex; align-items:center; gap:6px; flex:none; }
      button {
        appearance:none; border:1px solid transparent; border-radius:999px; cursor:pointer;
        font:600 11.5px/1 -apple-system,BlinkMacSystemFont,'DM Sans','Segoe UI',system-ui,sans-serif;
        padding:6px 12px; transition:background 120ms ease, border-color 120ms ease, transform 80ms ease;
      }
      button:active { transform:scale(.97); }
      .btn-ghost { background:#232321; color:#F5F3EE; border-color:#383835; }
      .btn-ghost:hover { background:#2E2E2B; }
      .btn-done { background:#E84A27; color:#F5F3EE; }
      .btn-done:hover { background:#D13E1D; }
      .btn-done.green { background:#15803D; color:#F5F3EE; }
      .btn-done.green:hover { background:#166534; }
      .btn-x { background:transparent; color:#A8A49C; padding:5px 7px; font-size:14px; line-height:1; }
      .btn-x:hover { color:#F5F3EE; background:#232321; }
      .inp {
        flex:1; min-width:0; background:#1D1D1B; color:#F5F3EE; border:1px solid #383835;
        border-radius:8px; padding:6px 10px; font:400 12px/1.3 -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
        outline:none;
      }
      .inp:focus { border-color:#E84A27; }
      .cursor-layer { position:fixed; inset:0; pointer-events:none; }
    `;
    const shield = document.createElement("div");
    shield.className = "shield";
    shield.title = "Click anywhere to take control from the agent";
    for (const ev of ["pointerdown", "mousedown", "mouseup", "auxclick", "dblclick"]) {
      shield.addEventListener(ev, (e) => {
        if (!e.isTrusted) return;
        e.preventDefault();
        e.stopPropagation();
      });
    }
    shield.addEventListener("click", (e) => {
      if (!e.isTrusted) return;
      e.preventDefault();
      e.stopPropagation();
      try {
        chrome.runtime.sendMessage({ type: "mini_control", action: "take_control" });
      } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.sendControl", err); }
    });
    const frame = document.createElement("div");
    frame.className = "frame";
    const cursorLayer = document.createElement("div");
    cursorLayer.className = "cursor-layer";
    const dock = document.createElement("div");
    dock.className = "dock";
    dock.setAttribute("role", "status");
    dock.setAttribute("aria-live", "polite");
    shadow.appendChild(style);
    shadow.appendChild(shield);
    shadow.appendChild(frame);
    shadow.appendChild(cursorLayer);
    shadow.appendChild(dock);
    document.documentElement.appendChild(host);

    if (window.__miniMcpShieldBound !== 4) {
      if (typeof window.__miniMcpShieldFn === "function") {
        for (const ev of ["keydown", "keyup", "keypress", "wheel", "contextmenu"]) {
          window.removeEventListener(ev, window.__miniMcpShieldFn, { capture: true });
        }
      }
      window.__miniMcpShieldBound = 4;
      const guardHumanInput = (e) => {
        if (!e.isTrusted) return;
        const h = document.getElementById("__mini_mcp_ind__");
        if (!h || h.getAttribute("data-shield-active") !== "1") return;
        const path = typeof e.composedPath === "function" ? e.composedPath() : [];
        if (path.some((n) => n && n.classList && n.classList.contains("dock"))) return;
        e.preventDefault();
        e.stopImmediatePropagation();
        if (e.type === "keydown" && e.key === "Escape") {
          try {
            chrome.runtime.sendMessage({ type: "mini_control", action: "take_control" });
          } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.sendControl", err); }
        }
      };
      window.__miniMcpShieldFn = guardHumanInput;
      for (const ev of ["keydown", "keyup", "keypress", "wheel", "contextmenu"]) {
        window.addEventListener(ev, guardHumanInput, { capture: true, passive: false });
      }
    }
  }

  const shadow = host.shadowRoot;
  const shield = shadow.querySelector(".shield");
  const frame = shadow.querySelector(".frame");
  const cursorLayer = shadow.querySelector(".cursor-layer");
  const dock = shadow.querySelector(".dock");

  const shieldActive = mode === "working";
  host.setAttribute("data-shield-active", shieldActive ? "1" : "0");
  if (shield) {
    shield.className = shieldActive ? "shield active" : "shield";
  }
  if (frame) {
    frame.style.boxShadow = showBorder ? `inset 0 0 0 2.5px ${accentColor}` : "none";
  }

  const prevMode = dock.getAttribute("data-mode");
  const prevHandoff = dock.getAttribute("data-handoff-id") || "";
  const nextHandoff = (control && control.handoffId) || "";
  const prevName = dock.getAttribute("data-name") || "";

  if (prevMode !== mode || prevHandoff !== nextHandoff || prevName !== name) {
    dock.setAttribute("data-mode", mode);
    dock.setAttribute("data-handoff-id", nextHandoff);
    dock.setAttribute("data-name", name);
    dock.textContent = "";
    dock.className = mode === "needs_help" ? "dock card" : "dock";
    dock.style.borderColor = mode === "needs_help" ? "#E84A27" : mode === "user_control" ? "#15803D" : "#2C2C2A";

    const sendControl = (payload) => {
      try {
        chrome.runtime.sendMessage({ type: "mini_control", ...payload });
      } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.sendControl", err); }
    };

    if (mode === "working") {
      const left = document.createElement("div");
      left.className = "left";
      const dot = document.createElement("span");
      dot.className = "dot pulse";
      dot.style.background = accentColor;
      const title = document.createElement("span");
      title.className = "title";
      title.textContent = name;
      const sub = document.createElement("span");
      sub.className = "sub";
      sub.textContent = "Working · click or Esc to take control";
      left.append(dot, title, sub);

      const actions = document.createElement("div");
      actions.className = "actions";
      const takeBtn = document.createElement("button");
      takeBtn.className = "btn-ghost";
      takeBtn.textContent = "Take control";
      takeBtn.title = "Pause agent so you can sign in or interact with this tab";
      takeBtn.onclick = (e) => { e.stopPropagation(); sendControl({ action: "take_control" }); };
      const closeBtn = document.createElement("button");
      closeBtn.className = "btn-x";
      closeBtn.textContent = "×";
      closeBtn.title = "Disconnect agent from this tab";
      closeBtn.setAttribute("aria-label", "Disconnect agent from this tab");
      closeBtn.onclick = (e) => { e.stopPropagation(); sendControl({ action: "disconnect" }); };
      actions.append(takeBtn, closeBtn);
      dock.append(left, actions);
    } else if (mode === "user_control") {
      const left = document.createElement("div");
      left.className = "left";
      const dot = document.createElement("span");
      dot.className = "dot";
      dot.style.background = "#15803D";
      const title = document.createElement("span");
      title.className = "title";
      title.textContent = "You're in control";
      const sub = document.createElement("span");
      sub.className = "sub";
      sub.textContent = `${name} paused`;
      left.append(dot, title, sub);

      const actions = document.createElement("div");
      actions.className = "actions";
      const doneBtn = document.createElement("button");
      doneBtn.className = "btn-done green";
      doneBtn.textContent = "Done";
      doneBtn.title = `Hand control back to ${name}`;
      doneBtn.onclick = (e) => { e.stopPropagation(); sendControl({ action: "done" }); };
      const discBtn = document.createElement("button");
      discBtn.className = "btn-ghost";
      discBtn.textContent = "Disconnect";
      discBtn.onclick = (e) => { e.stopPropagation(); sendControl({ action: "disconnect" }); };
      actions.append(doneBtn, discBtn);
      dock.append(left, actions);
    } else if (mode === "needs_help") {
      const top = document.createElement("div");
      top.className = "row";
      const left = document.createElement("div");
      left.className = "left";
      const dot = document.createElement("span");
      dot.className = "dot pulse";
      dot.style.background = "#E84A27";
      const title = document.createElement("span");
      title.className = "title";
      title.textContent = `${name} needs your help`;
      left.append(dot, title);
      top.appendChild(left);

      const msgEl = document.createElement("div");
      msgEl.className = "msg";
      msgEl.textContent = (control && control.message) || "Complete this step, then click Done.";

      const bottom = document.createElement("div");
      bottom.className = "row";
      const inp = document.createElement("input");
      inp.className = "inp";
      inp.type = "text";
      inp.placeholder = "Optional note or 2FA reply…";
      const actions = document.createElement("div");
      actions.className = "actions";
      const doneBtn = document.createElement("button");
      doneBtn.className = "btn-done";
      doneBtn.textContent = "Done";
      doneBtn.title = `Hand control back to ${name}`;
      doneBtn.onclick = (e) => {
        e.stopPropagation();
        sendControl({ action: "handoff_resolve", id: nextHandoff, approved: true, reply: inp.value || null });
      };
      const cancelBtn = document.createElement("button");
      cancelBtn.className = "btn-ghost";
      cancelBtn.textContent = "Cancel";
      cancelBtn.onclick = (e) => {
        e.stopPropagation();
        sendControl({ action: "handoff_resolve", id: nextHandoff, approved: false, reply: null });
      };
      inp.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          doneBtn.click();
        }
      });
      actions.append(doneBtn, cancelBtn);
      bottom.append(inp, actions);
      dock.append(top, msgEl, bottom);
    }
  }

  if (visual && visual.show_cursor && point && Number.isFinite(point.x) && Number.isFinite(point.y) && cursorLayer) {
    let cur = cursorLayer.querySelector("[data-mini-cursor]");
    if (!cur) {
      cur = document.createElement("div");
      cur.setAttribute("data-mini-cursor", "1");
      cur.style.cssText = "position:fixed;top:0;left:0;will-change:transform;transition:transform 140ms cubic-bezier(.22,1,.36,1);pointer-events:none;";
      const svgNs = "http://www.w3.org/2000/svg";
      const svg = document.createElementNS(svgNs, "svg");
      svg.setAttribute("width", "24");
      svg.setAttribute("height", "24");
      svg.setAttribute("viewBox", "0 0 24 24");
      svg.setAttribute("fill", "none");
      svg.style.filter = "drop-shadow(0 2px 6px rgba(0,0,0,.45))";
      const path = document.createElementNS(svgNs, "path");
      path.setAttribute("d", "M4 3L19 11.2L12.2 13.1L9.6 19.8L4 3Z");
      path.setAttribute("fill", accentColor);
      path.setAttribute("stroke", "#141413");
      path.setAttribute("stroke-width", "1.6");
      path.setAttribute("stroke-linejoin", "round");
      svg.appendChild(path);
      const tag = document.createElement("span");
      tag.setAttribute("data-mini-tag", "");
      tag.style.cssText = "position:absolute;left:16px;top:16px;background:#141413;color:#F5F3EE;padding:2px 6px;border-radius:6px;font:600 10px/1.1 system-ui,sans-serif;white-space:nowrap;box-shadow:0 2px 8px rgba(0,0,0,.35);";
      tag.style.border = `1px solid ${accentColor}`;
      cur.append(svg, tag);
      cursorLayer.appendChild(cur);
    }
    const pathEl = cur.querySelector("path");
    if (pathEl) pathEl.setAttribute("fill", accentColor);
    const tagEl = cur.querySelector("[data-mini-tag]");
    if (tagEl) { tagEl.style.borderColor = accentColor; tagEl.textContent = name; }
    cur.style.transform = `translate3d(${Math.round(point.x)}px,${Math.round(point.y)}px,0)`;
    const ring = document.createElement("div");
    ring.style.cssText = `position:fixed;left:${Math.round(point.x) - 10}px;top:${Math.round(point.y) - 10}px;width:20px;height:20px;border-radius:50%;border:2px solid ${accentColor};opacity:.9;transform:scale(.4);transition:transform 320ms ease-out,opacity 320ms ease-out;pointer-events:none;`;
    cursorLayer.appendChild(ring);
    requestAnimationFrame(() => { ring.style.transform = "scale(2.1)"; ring.style.opacity = "0"; });
    setTimeout(() => ring.remove(), 350);
  }
}

async function applyVisualIndicator(tab, visual, point = null) {
  if (!tab || !tab.id || !visual) return;
  if (disconnectedTabs.has(tab.id) || closingTabIds.has(tab.id)) return;
  const epoch = tabVisualEpoch.get(tab.id) || 0;
  let assignedGroupId = tabVisualMeta.get(tab.id)?.groupId ?? null;
  try {
    if (visual.enabled && visual.show_tab_groups && chrome.tabs && chrome.tabs.group && chrome.tabGroups) {
      const key = `${visual.id || "primary"}:${tab.windowId}`;
      const existingGroupId = agentTabGroups.get(key);
      let groupId = null;
      if (typeof existingGroupId === "number") {
        try {
          groupId = await chrome.tabs.group({ groupId: existingGroupId, tabIds: [tab.id] });
        } catch (_) {
          agentTabGroups.delete(key);
        }
      }
      if ((tabVisualEpoch.get(tab.id) || 0) !== epoch || closingTabIds.has(tab.id)) {
        if (typeof groupId === "number") {
          try { await chrome.tabs.ungroup(tab.id); } catch (err) { logIgnored("applyVisualIndicator.ungroup", err); }
          await pruneEmptyTabGroup(groupId);
        }
        return;
      }
      if (groupId === null) {
        groupId = await chrome.tabs.group({ tabIds: [tab.id] });
        agentTabGroups.set(key, groupId);
      }
      if ((tabVisualEpoch.get(tab.id) || 0) !== epoch || closingTabIds.has(tab.id)) {
        try { await chrome.tabs.ungroup(tab.id); } catch (err) { logIgnored("applyVisualIndicator.ungroup", err); }
        await pruneEmptyTabGroup(groupId);
        return;
      }
      assignedGroupId = groupId;
      await chrome.tabGroups.update(groupId, {
        title: String(visual.name || "Agent").slice(0, 22),
        color: hexToChromeGroupColor(visual.color),
      });
    }
  } catch (err) { logIgnored("applyVisualIndicator.tabGroup", err); }
  if ((tabVisualEpoch.get(tab.id) || 0) !== epoch || disconnectedTabs.has(tab.id) || closingTabIds.has(tab.id)) {
    if (typeof assignedGroupId === "number") {
      try { await chrome.tabs.ungroup(tab.id); } catch (err) { logIgnored("applyVisualIndicator.ungroup", err); }
      await pruneEmptyTabGroup(assignedGroupId);
    }
    return;
  }
  tabVisualMeta.set(tab.id, { visual, groupId: assignedGroupId });
  persistSessionControlState();
  try {
    const u = String(tab.url || "");
    if (u.startsWith("http://") || u.startsWith("https://")) {
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: injectedUpdateVisualIndicator,
        args: [visual, point, buildControlState(tab.id)],
      });
      if ((tabVisualEpoch.get(tab.id) || 0) !== epoch || disconnectedTabs.has(tab.id) || closingTabIds.has(tab.id)) {
        try {
          await chrome.scripting.executeScript({
            target: { tabId: tab.id },
            func: () => {
              const el = document.getElementById("__mini_mcp_ind__");
              if (el) el.remove();
            },
          });
        } catch (err) { logIgnored("applyVisualIndicator.removeStaleOverlay", err); }
        return;
      }
    }
  } catch (err) { logIgnored("applyVisualIndicator.inject", err); }
}

chrome.tabs.onRemoved.addListener((tabId) => {
  lastSnapshots.delete(String(tabId));
  closingTabIds.delete(tabId);
  releasingTabs.delete(tabId);
  tabVisualEpoch.delete(tabId);
  pendingSomCleanup.delete(tabId);
  const hadVisualMeta = tabVisualMeta.delete(tabId);
  disconnectedTabs.delete(tabId);
  debuggerAttachedTabs.delete(tabId);
  activeDialogs.delete(tabId);
  const paused = pausedTabs.get(tabId);
  if (paused) {
    pausedTabs.delete(tabId);
    paused.reject(new Error("Tab closed while paused"));
  }
  const handoff = activeHandoffs.get(tabId);
  if (handoff) {
    activeHandoffs.delete(tabId);
    sendJson({ type: "handoff_resolve", id: handoff.id, approved: false, reply: "Tab closed" });
  }
  if (hadVisualMeta || handoff) {
    persistSessionControlState();
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  const meta = tabVisualMeta.get(tabId);
  if (!releasingTabs.has(tabId) && changeInfo.groupId === -1 && meta && meta.groupId !== null) {
    disconnectAgentFromTab(tabId, false);
    return;
  }
  if (changeInfo.status === "complete" && (pausedTabs.has(tabId) || activeHandoffs.has(tabId) || meta)) {
    refreshTabOverlay(tabId);
  }
});

// Chrome MV3 enforces MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND (2/sec per extension).
// Serialize and pace captureVisibleTab calls across concurrent agents to avoid quota errors.
const CAPTURE_QUOTA_MAX = 2;
const CAPTURE_QUOTA_WINDOW_MS = 1010;
const captureTimestamps = [];
let captureChain = Promise.resolve();
let captureQueuedCount = 0;

let ws = null;
let wsUrl = DEFAULT_WS_URL;
let connecting = false;
let reconnectTimer = null;
let keepaliveTimer = null;
let reconnectAttempts = 0;
let nextRetryAt = null;
let lastError = null;
let lastConnectedAt = null;
let lastPongAt = null;

// ---------------------------------------------------------------------------
// State Persistence (survives MV3 service worker restarts within a session)
// ---------------------------------------------------------------------------

function isLoopbackWsUrl(raw) {
  try {
    const u = new URL(raw);
    if (u.protocol !== "ws:" && u.protocol !== "wss:") return false;
    const host = (u.hostname || "").toLowerCase();
    return host === "127.0.0.1" || host === "localhost" || host === "[::1]" || host === "::1";
  } catch (_) {
    return false;
  }
}

async function loadConfig() {
  try {
    const stored = await chrome.storage.local.get(["wsUrl"]);
    if (typeof stored.wsUrl === "string" && stored.wsUrl.trim()) {
      const candidate = stored.wsUrl.trim();
      if (isLoopbackWsUrl(candidate)) {
        wsUrl = candidate;
      }
    }
  } catch (err) { logIgnored("loadConfig.storage", err); }
}

function persistSessionControlState() {
  try {
    if (!chrome.storage || !chrome.storage.session) return;
    chrome.storage.session
      .set({
        agentTabGroups: Array.from(agentTabGroups.entries()),
        tabVisualMeta: Array.from(tabVisualMeta.entries()),
        activeHandoffs: Array.from(activeHandoffs.entries()),
      })
      .catch(() => {});
  } catch (err) { logIgnored("persistSessionControlState", err); }
}

async function restoreAgentWindows() {
  try {
    if (!chrome.storage.session) return;
    const data = await chrome.storage.session.get([
      "agentWindows",
      "agentTabGroups",
      "tabVisualMeta",
      "activeHandoffs",
    ]);
    const entries = data.agentWindows;
    if (Array.isArray(entries)) {
      agentWindows.clear();
      for (const [agentId, winId] of entries) {
        if (typeof agentId === "string" && typeof winId === "number") {
          try {
            await chrome.windows.get(winId);
            agentWindows.set(agentId, winId);
          } catch (_) {
            // Window no longer exists
          }
        }
      }
    }
    let sessionPruned = false;
    if (Array.isArray(data.agentTabGroups)) {
      agentTabGroups.clear();
      for (const [key, groupId] of data.agentTabGroups) {
        if (typeof key === "string" && typeof groupId === "number") {
          try {
            if (chrome.tabGroups && chrome.tabGroups.get) {
              await chrome.tabGroups.get(groupId);
            }
            agentTabGroups.set(key, groupId);
          } catch (_) {
            sessionPruned = true;
          }
        }
      }
    }
    if (Array.isArray(data.tabVisualMeta)) {
      tabVisualMeta.clear();
      for (const [tabId, meta] of data.tabVisualMeta) {
        if (typeof tabId === "number" && meta && typeof meta === "object") {
          try {
            await chrome.tabs.get(tabId);
            tabVisualMeta.set(tabId, meta);
          } catch (_) {
            sessionPruned = true;
          }
        }
      }
    }
    if (Array.isArray(data.activeHandoffs)) {
      activeHandoffs.clear();
      for (const [tabId, handoff] of data.activeHandoffs) {
        if (typeof tabId === "number" && handoff && typeof handoff === "object") {
          try {
            await chrome.tabs.get(tabId);
            activeHandoffs.set(tabId, handoff);
          } catch (_) {
            sessionPruned = true;
          }
        }
      }
    }
    if (sessionPruned) {
      persistSessionControlState();
    }
  } catch (err) { logIgnored("restoreSessionControlState", err); }
}

async function persistAgentWindows() {
  sendJson({ type: "status", agent_windows: agentWindows.size });
  try {
    if (!chrome.storage.session) return;
    await chrome.storage.session.set({
      agentWindows: Array.from(agentWindows.entries()),
    });
  } catch (err) { logIgnored("persistAgentWindows", err); }
}

chrome.windows.onRemoved.addListener((winId) => {
  let changed = false;
  for (const [agentId, trackedId] of agentWindows.entries()) {
    if (trackedId === winId) {
      agentWindows.delete(agentId);
      changed = true;
    }
  }
  if (changed) {
    persistAgentWindows();
  }
});

// ---------------------------------------------------------------------------
// WebSocket Lifecycle + 25s Keepalive
// ---------------------------------------------------------------------------

function sendJson(payload) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    try {
      ws.send(JSON.stringify(payload));
      return true;
    } catch (_) {
      return false;
    }
  }
  return false;
}

function stopKeepaliveTimer() {
  if (keepaliveTimer !== null) {
    clearInterval(keepaliveTimer);
    keepaliveTimer = null;
  }
}

function startKeepaliveTimer() {
  stopKeepaliveTimer();
  keepaliveTimer = setInterval(() => {
    if (ws && ws.readyState === WebSocket.OPEN) {
      sendJson({ type: "ping" });
    } else if (!connecting) {
      connect();
    }
  }, KEEPALIVE_INTERVAL_MS);
}

function ensureKeepaliveAlarm() {
  chrome.alarms.create(KEEPALIVE_ALARM, {
    periodInMinutes: 0.5,
  });
}

function updateBadge(isConnected) {
  try {
    if (typeof chrome === "undefined" || !chrome.action) return;
    if (isConnected) {
      chrome.action.setBadgeText({ text: "" }).catch(() => {});
    } else {
      chrome.action.setBadgeBackgroundColor({ color: "#dc2626" }).catch(() => {});
      chrome.action.setBadgeText({ text: "!" }).catch(() => {});
    }
  } catch (err) { logIgnored("updateBadge", err); }
}

function scheduleReconnect() {
  if (reconnectTimer !== null) return;
  const delay = Math.min(
    RECONNECT_MAX_MS,
    RECONNECT_BASE_MS * Math.pow(2, Math.min(reconnectAttempts, 4))
  );
  reconnectAttempts += 1;
  nextRetryAt = Date.now() + delay;
  updateBadge(false);
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    nextRetryAt = null;
    connect();
  }, delay);
}

async function connect(force = false) {
  if (force && ws) {
    try {
      ws.onclose = null;
      ws.onerror = null;
      ws.close();
    } catch (err) { logIgnored("disconnect.wsClose", err); }
    ws = null;
    connecting = false;
    releaseAllOverlaysOnDisconnect();
  }
  if (connecting) return;
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
    return;
  }
  if (reconnectTimer !== null) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
    nextRetryAt = null;
  }

  connecting = true;
  lastError = null;
  await loadConfig();

  try {
    const socket = new WebSocket(wsUrl);
    ws = socket;

    socket.onopen = () => {
      if (ws !== socket) return;
      connecting = false;
      reconnectAttempts = 0;
      nextRetryAt = null;
      lastError = null;
      lastConnectedAt = Date.now();
      updateBadge(true);
      ensureKeepaliveAlarm();
      startKeepaliveTimer();
      sendJson({
        type: "hello",
        browser: navigator.userAgent,
        version: EXTENSION_VERSION,
        agent_windows: agentWindows.size,
      });
    };

    socket.onmessage = (event) => {
      if (ws !== socket) return;
      handleSocketMessage(event.data).catch((err) => {
        console.warn("[mini-mcp] handleSocketMessage error:", err);
      });
    };

    socket.onerror = () => {
      if (ws !== socket) return;
      lastError = `WebSocket error connecting to ${wsUrl}`;
      updateBadge(false);
    };

    socket.onclose = (ev) => {
      if (ws !== socket) return;
      connecting = false;
      stopKeepaliveTimer();
      ws = null;
      if (!lastError && ev && ev.reason) {
        lastError = ev.reason;
      }
      releaseAllOverlaysOnDisconnect();
      updateBadge(false);
      scheduleReconnect();
    };
  } catch (err) {
    connecting = false;
    ws = null;
    lastError = err?.message || String(err);
    updateBadge(false);
    scheduleReconnect();
  }
}

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name !== KEEPALIVE_ALARM) return;
  if (ws && ws.readyState === WebSocket.OPEN) {
    sendJson({ type: "ping" });
  } else if (!connecting) {
    connect();
  }
});

// ---------------------------------------------------------------------------
// RPC Dispatcher
// ---------------------------------------------------------------------------

async function handleSocketMessage(raw) {
  let msg;
  try {
    msg = JSON.parse(typeof raw === "string" ? raw : String(raw));
  } catch (_) {
    return;
  }
  if (!msg || typeof msg !== "object") return;

  if (msg.type === "pong") {
    lastPongAt = Date.now();
    return;
  }
  if (msg.type === "ping") {
    sendJson({ type: "pong" });
    return;
  }
  if (msg.type === "notify") {
    try {
      const nMethod = msg.method;
      const nParams = msg.params || {};
      if (nMethod === "handoff_show") {
        let targetTabId = nParams.tab_id ? Number(nParams.tab_id) : NaN;
        if (!Number.isFinite(targetTabId)) {
          try {
            const active = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
            if (active && active[0]) targetTabId = active[0].id;
          } catch (err) { logIgnored("notify.activeTabQuery", err); }
        }
        if (Number.isFinite(targetTabId)) {
          disconnectedTabs.delete(targetTabId);
          activeHandoffs.set(targetTabId, {
            id: String(nParams.id || ""),
            agent_id: String(nParams.agent_id || "Agent"),
            message: String(nParams.message || "Agent needs your help"),
          });
          persistSessionControlState();
          await refreshTabOverlay(targetTabId);
        }
      } else if (nMethod === "handoff_clear") {
        const hid = String(nParams.id || "");
        let cleared = false;
        for (const [tid, entry] of Array.from(activeHandoffs.entries())) {
          if (!hid || entry.id === hid) {
            activeHandoffs.delete(tid);
            cleared = true;
            await refreshTabOverlay(tid);
          }
        }
        if (cleared) persistSessionControlState();
      }
    } catch (err) {
      console.warn("[mini-mcp] notify error:", err);
    }
    return;
  }

  const id = msg.id;
  const method = msg.method || msg.tool;
  const params = msg.params || msg.args || {};

  if (id === undefined && !method) return;

  try {
    let result;
    switch (method) {
      case "tabs":
        result = await rpcTabs(params);
        break;
      case "snapshot":
        result = await rpcSnapshot(params);
        break;
      case "act":
        result = await rpcAct(params);
        break;
      case "inspect":
        result = await rpcInspect(params);
        break;
      case "eval":
        result = await rpcEval(params);
        break;
      case "reload_extension":
        result = { ok: true, reloading: true };
        setTimeout(() => {
          try {
            chrome.runtime.reload();
          } catch (_) {
            // ignore reload errors
          }
        }, 150);
        break;
      default:
        throw new Error(`Unknown RPC method: ${String(method)}`);
    }
    if (id !== undefined) {
      sendJson({ id, result });
    }
  } catch (err) {
    if (id !== undefined) {
      sendJson({ id, error: err?.message ? err.message : String(err) });
    }
  }
}

// ---------------------------------------------------------------------------
// Per-Agent Window & Tab Helpers
// ---------------------------------------------------------------------------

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
    const win = await chrome.windows.create({
      url: initialUrl || "about:blank",
      focused: false,
      width: 1280,
      height: 840,
    });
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

async function resolveTab(params = {}) {
  if (params.tab_id !== undefined && params.tab_id !== null && String(params.tab_id).trim() !== "") {
    const numId = Number(params.tab_id);
    if (!Number.isFinite(numId)) {
      throw new Error(`Invalid tab_id: ${params.tab_id}`);
    }
    if (closingTabIds.has(numId)) {
      throw new Error(`Tab ${numId} is already closing`);
    }
    return await chrome.tabs.get(numId);
  }

  const agentId = params.agent_id ? String(params.agent_id) : null;
  if (agentId) {
    const winId = await getValidAgentWindowId(agentId);
    if (winId !== null) {
      const activeInAgent = (await chrome.tabs.query({ windowId: winId, active: true })).filter(
        (t) => !closingTabIds.has(t.id)
      );
      if (activeInAgent.length > 0) return activeInAgent[0];
      const allInAgent = (await chrome.tabs.query({ windowId: winId })).filter(
        (t) => !closingTabIds.has(t.id)
      );
      if (allInAgent.length > 0) return allInAgent[0];
    }
  }

  const active = (await chrome.tabs.query({ active: true, lastFocusedWindow: true })).filter(
    (t) => !closingTabIds.has(t.id)
  );
  if (active.length > 0) return active[0];
  const anyTabs = (await chrome.tabs.query({})).filter((t) => !closingTabIds.has(t.id));
  if (anyTabs.length > 0) return anyTabs[0];
  throw new Error("No open browser tabs found");
}

async function waitForTabComplete(tabId, timeoutMs = 10_000) {
  const clamped = Math.max(250, Math.min(Number(timeoutMs) || 10_000, 30_000));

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
            count: 0,
            tabs: [],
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
        count: tabs.length,
        tabs: tabs.map(serializeTab),
      };
    }

    case "open": {
      const url = typeof params.url === "string" && params.url.trim()
        ? params.url.trim()
        : "about:blank";
      const waitForLoad = params.wait_for_load !== false;
      const waitMs = params.wait_ms || 10_000;
      const isolatedKey = agentId || (params.isolated_window ? "__isolated__" : null);

      let tab;
      if (isolatedKey) {
        const { windowId, created, initialTab } = await ensureAgentWindow(isolatedKey, url);
        if (created && initialTab) {
          tab = initialTab;
        } else {
          // Open inside the dedicated unfocused agent window without stealing user focus
          tab = await chrome.tabs.create({ windowId, url, active: true });
        }
      } else {
        try {
          tab = await chrome.tabs.create({ url, active: params.active === true });
        } catch (_) {
          const win = await chrome.windows.create({ url, focused: false, width: 1280, height: 840 });
          tab = win.tabs[0];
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

    case "focus": {
      const target = await resolveTab(params);
      const updated = await chrome.tabs.update(target.id, { active: true });
      if (params.focused !== false) {
        await chrome.windows.update(target.windowId, { focused: true });
      }
      return {
        action: "focus",
        focused: params.focused !== false,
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

          if (trackedAgentIds) {
            // Preserve multi-agent concurrency safety: wait for tab removal and
            // eagerly prune agentWindows if removing the last tab closed the window.
            try {
              await chrome.tabs.remove(tabId);
            } catch (err) { logIgnored("tabsClose.removeTab", err); }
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
          } else {
            try {
              await chrome.tabs.remove(tabId);
            } catch (err) { logIgnored("tabsClose.removeTab", err); }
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

// ---------------------------------------------------------------------------
// 2. RPC: "snapshot" (semantic | hybrid | visual + Set-of-Mark overlay)
// ---------------------------------------------------------------------------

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
          const rawText = node.shadowRoot
            ? composedText(node, new Set())
            : node.innerText || composedText(node, new Set());
          const label = (
            node.getAttribute("aria-label") ||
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

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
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

// ---------------------------------------------------------------------------
// 3. RPC: "act" (batched steps[] + Shadow DOM / iframe + observe)
// ---------------------------------------------------------------------------

function injectedExecuteSteps(steps) {
  function deepQuerySelector(root, selector) {
    if (!root) return null;
    try {
      const direct = root.querySelector && root.querySelector(selector);
      if (direct) return direct;
    } catch (_) {
      return null;
    }
    const all = root.querySelectorAll ? root.querySelectorAll("*") : [];
    for (const el of all) {
      if (el.shadowRoot) {
        const found = deepQuerySelector(el.shadowRoot, selector);
        if (found) return found;
      }
      if (el.tagName === "IFRAME") {
        try {
          if (el.contentDocument) {
            const found = deepQuerySelector(el.contentDocument, selector);
            if (found) return found;
          }
        } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.deepQuerySelector.iframe", err); }
      }
    }
    return null;
  }

  function deepElementFromPoint(x, y) {
    let doc = document;
    let cx = x;
    let cy = y;
    let el = null;
    for (let depth = 0; depth < 12; depth++) {
      const miniInd = doc && doc.getElementById ? doc.getElementById("__mini_mcp_ind__") : null;
      const prevIndDisp = miniInd ? miniInd.style.display : null;
      if (miniInd) miniInd.style.display = "none";
      let hit = null;
      try {
        hit = doc && typeof doc.elementFromPoint === "function" ? doc.elementFromPoint(cx, cy) : null;
      } finally {
        if (miniInd) miniInd.style.display = prevIndDisp || "";
      }
      if (!hit || hit === el) break;
      el = hit;
      if (el.shadowRoot && typeof el.shadowRoot.elementFromPoint === "function") {
        doc = el.shadowRoot;
        continue;
      }
      if (el.tagName && el.tagName.toUpperCase() === "IFRAME") {
        try {
          if (el.contentDocument) {
            const fr = el.getBoundingClientRect();
            cx -= fr.left;
            cy -= fr.top;
            doc = el.contentDocument;
            continue;
          }
        } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.deepElementFromPoint.iframe", err); }
      }
      break;
    }
    return el;
  }

  function deepContainsText(root, needleLower) {
    if (!root) return false;
    if (root === document && document.body && (document.body.innerText || "").toLowerCase().includes(needleLower)) {
      return true;
    }
    if (root !== document && (root.textContent || "").toLowerCase().includes(needleLower)) {
      return true;
    }
    const all = root.querySelectorAll ? root.querySelectorAll("*") : [];
    for (const el of all) {
      if (el.shadowRoot && deepContainsText(el.shadowRoot, needleLower)) return true;
      if (el.tagName && el.tagName.toUpperCase() === "IFRAME") {
        try {
          if (el.contentDocument && deepContainsText(el.contentDocument, needleLower)) return true;
        } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.deepContainsText.iframe", err); }
      }
    }
    return false;
  }

  function resolveTarget(step) {
    if (step.ref !== undefined && step.ref !== null) {
      const cleanedRef = typeof step.ref === "string" ? step.ref.trim().replace(/^\[|\]$/g, "") : step.ref;
      const refKey = Number(cleanedRef);
      if (!Number.isFinite(refKey)) {
        return { el: null, reason: `Invalid ref "${step.ref}". Pass a numeric [ref] from browser_snapshot.` };
      }
      const refMap = window.__mcpRefMap;
      const cached = refMap && refMap[refKey];
      if (cached && cached.el) {
        if (cached.el.isConnected) {
          return { el: cached.el, reason: null };
        }
        const byAttr = deepQuerySelector(document, `[data-mcp-ref="${refKey}"]`);
        if (byAttr && byAttr.isConnected) return { el: byAttr, reason: null };
        return {
          el: null,
          reason: `Stale ref [${refKey}]: element is detached from the DOM. Call browser_snapshot to refresh refs.`,
        };
      }
      const byAttr = deepQuerySelector(document, `[data-mcp-ref="${refKey}"]`);
      if (byAttr && byAttr.isConnected) return { el: byAttr, reason: null };
      if (!refMap) {
        return {
          el: null,
          reason: `Ref [${refKey}] unavailable: no snapshot has been captured on this page yet. Call browser_snapshot first.`,
        };
      }
      return {
        el: null,
        reason: `Stale or unknown ref [${refKey}]: not found in current DOM. Call browser_snapshot to refresh refs.`,
      };
    }
    if (typeof step.selector === "string" && step.selector) {
      const found = deepQuerySelector(document, step.selector);
      if (found && found.isConnected) return { el: found, reason: null };
      return {
        el: null,
        reason: `Selector "${step.selector}" matched no connected element. Call browser_snapshot to inspect current DOM.`,
      };
    }
    if (typeof step.x === "number" && typeof step.y === "number") {
      const found = deepElementFromPoint(step.x, step.y);
      if (found && found.isConnected) return { el: found, reason: null };
      return {
        el: null,
        reason: `No element found at coordinates (${step.x}, ${step.y}).`,
      };
    }
    return {
      el: null,
      reason: "No target specified (provide ref, selector, or x/y coordinates).",
    };
  }

  function setNativeValue(el, value, fireChange = true) {
    const strVal = String(value ?? "");
    const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    if (el.isContentEditable) {
      el.focus();
      el.textContent = strVal;
      const inputEv = typeof win.InputEvent === "function"
        ? new win.InputEvent("input", { bubbles: true, cancelable: true, composed: true, data: strVal, inputType: "insertText" })
        : new win.Event("input", { bubbles: true, cancelable: true, composed: true });
      el.dispatchEvent(inputEv);
      if (fireChange) {
        el.dispatchEvent(new win.Event("change", { bubbles: true, composed: true }));
      }
      return;
    }
    const tag = el.tagName;
    const proto =
      tag === "TEXTAREA"
        ? win.HTMLTextAreaElement.prototype
        : tag === "SELECT"
        ? win.HTMLSelectElement.prototype
        : tag === "INPUT"
        ? win.HTMLInputElement.prototype
        : null;
    const descriptor = proto ? Object.getOwnPropertyDescriptor(proto, "value") : null;
    if (descriptor && typeof descriptor.set === "function") {
      descriptor.set.call(el, strVal);
    } else if ("value" in el) {
      el.value = strVal;
    } else {
      el.textContent = strVal;
    }
    const inputEv = typeof win.InputEvent === "function"
      ? new win.InputEvent("input", { bubbles: true, cancelable: true, composed: true, data: strVal, inputType: "insertText" })
      : new win.Event("input", { bubbles: true, cancelable: true, composed: true });
    el.dispatchEvent(inputEv);
    if (fireChange) {
      el.dispatchEvent(
        new win.Event("change", { bubbles: true, cancelable: true, composed: true })
      );
    }
  }

  function dispatchPointerClick(el, step, mode = "click") {
    const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
    const rect = el.getBoundingClientRect();
    let frameOx = 0;
    let frameOy = 0;
    if (typeof step.x === "number" || typeof step.y === "number") {
      let w = win;
      while (w && w !== window.top && w.frameElement) {
        try {
          const fr = w.frameElement.getBoundingClientRect();
          frameOx += fr.left;
          frameOy += fr.top;
          w = w.parent;
        } catch (_) {
          break;
        }
      }
    }
    const clientX = typeof step.x === "number" ? step.x - frameOx : rect.left + rect.width / 2;
    const clientY = typeof step.y === "number" ? step.y - frameOy : rect.top + rect.height / 2;
    const isRight = mode === "right";
    const opts = {
      bubbles: true,
      cancelable: true,
      composed: true,
      view: win,
      clientX,
      clientY,
      button: isRight ? 2 : 0,
      buttons: isRight ? 2 : 1,
    };
    el.dispatchEvent(new win.PointerEvent("pointerover", opts));
    el.dispatchEvent(new win.MouseEvent("mouseover", opts));
    el.dispatchEvent(new win.PointerEvent("pointerdown", opts));
    el.dispatchEvent(new win.MouseEvent("mousedown", opts));
    if (typeof el.focus === "function") el.focus({ preventScroll: true });
    el.dispatchEvent(new win.PointerEvent("pointerup", { ...opts, buttons: 0 }));
    el.dispatchEvent(new win.MouseEvent("mouseup", { ...opts, buttons: 0 }));
    if (isRight) {
      el.dispatchEvent(new win.MouseEvent("contextmenu", { ...opts, buttons: 0 }));
      return { x: Math.round(clientX), y: Math.round(clientY) };
    }
    if (typeof el.click === "function") {
      el.click();
    } else {
      el.dispatchEvent(new win.MouseEvent("click", { ...opts, buttons: 0 }));
    }
    if (mode === "double") {
      el.dispatchEvent(new win.MouseEvent("dblclick", { ...opts, detail: 2, buttons: 0 }));
    }
    return { x: Math.round(clientX), y: Math.round(clientY) };
  }

  function dispatchKey(el, key, step) {
    const target = el || document.activeElement || document.body;
    const win = (target.ownerDocument && target.ownerDocument.defaultView) || window;
    const modSet = new Set(
      Array.isArray(step.modifiers)
        ? step.modifiers.map((m) => String(m || "").toLowerCase())
        : []
    );
    const ctrlKey = Boolean(step.ctrl || step.ctrlKey || modSet.has("ctrl") || modSet.has("control"));
    const altKey = Boolean(step.alt || step.altKey || modSet.has("alt"));
    const shiftKey = Boolean(step.shift || step.shiftKey || modSet.has("shift"));
    const metaKey = Boolean(
      step.meta || step.metaKey || modSet.has("meta") || modSet.has("cmd") || modSet.has("command")
    );
    const opts = {
      key: String(key || "Enter"),
      code: step.code || String(key || "Enter"),
      bubbles: true,
      cancelable: true,
      composed: true,
      ctrlKey,
      altKey,
      shiftKey,
      metaKey,
    };
    target.dispatchEvent(new win.KeyboardEvent("keydown", opts));
    target.dispatchEvent(new win.KeyboardEvent("keypress", opts));
    target.dispatchEvent(new win.KeyboardEvent("keyup", opts));
    if (
      opts.key === "Enter" &&
      !ctrlKey &&
      !altKey &&
      !shiftKey &&
      !metaKey &&
      target.form &&
      typeof target.form.requestSubmit === "function"
    ) {
      target.form.requestSubmit();
    }
  }

  const results = [];

  for (let i = 0; i < steps.length; i++) {
    const step = steps[i] || {};
    const action = String(step.action || "").toLowerCase();

    try {
      if (action === "__wait_for_probe") {
        const wantSel = step.selector || null;
        const wantText = step.text ? String(step.text).toLowerCase() : null;
        const wantUrl = step.url_contains ? String(step.url_contains) : null;
        let ok = true;
        if (wantSel) {
          const matchedEl = deepQuerySelector(document, wantSel);
          if (!matchedEl || !matchedEl.isConnected) {
            ok = false;
          } else {
            const r = matchedEl.getBoundingClientRect();
            if (!(r.width > 0 && r.height > 0)) ok = false;
          }
        }
        if (ok && wantText && !deepContainsText(document, wantText)) {
          ok = false;
        }
        if (ok && wantUrl && !String(location.href || "").includes(wantUrl)) {
          ok = false;
        }
        results.push({ index: i, action, ok: true, matched: ok });
        continue;
      }

      if (action === "scroll") {
        const hasExplicitTarget =
          (step.ref !== undefined && step.ref !== null) ||
          (typeof step.selector === "string" && step.selector.length > 0) ||
          (typeof step.x === "number" && typeof step.y === "number");
        const { el, reason } = hasExplicitTarget ? resolveTarget(step) : { el: null, reason: null };
        if (hasExplicitTarget && !el) {
          throw new Error(`scroll failed: ${reason}`);
        }
        const rawAmount = Number(step.amount ?? 500);
        const amount = Number.isFinite(rawAmount) ? rawAmount : 500;
        const dir = String(step.direction || "").toLowerCase();
        const rawDx = Number(step.delta_x ?? step.dx ?? 0);
        const rawDy = Number(step.delta_y ?? step.dy ?? 0);
        let dx = Number.isFinite(rawDx) ? rawDx : 0;
        let dy = Number.isFinite(rawDy) ? rawDy : 0;
        if (dx === 0 && dy === 0) {
          if (dir === "up") dy = -amount;
          else if (dir === "left") dx = -amount;
          else if (dir === "right") dx = amount;
          else if (dir === "down" || !step.to) dy = amount;
        }
        if (step.to === "top") {
          (el || window).scrollTo({ top: 0, behavior: "instant" });
        } else if (step.to === "bottom") {
          const maxH = el ? el.scrollHeight : document.documentElement.scrollHeight;
          (el || window).scrollTo({ top: maxH, behavior: "instant" });
        } else if (el) {
          el.scrollBy({ left: dx, top: dy, behavior: "instant" });
        } else {
          window.scrollBy({ left: dx, top: dy, behavior: "instant" });
        }
        results.push({
          index: i,
          action,
          ok: true,
          scrollX: Math.round(el ? el.scrollLeft : window.scrollX),
          scrollY: Math.round(el ? el.scrollTop : window.scrollY),
        });
        continue;
      }

      if (action === "press_key") {
        const { el } = resolveTarget(step);
        if (el && typeof el.focus === "function") el.focus();
        dispatchKey(el, step.key || "Enter", step);
        results.push({ index: i, action, ok: true, key: step.key || "Enter" });
        continue;
      }

      const { el, reason } = resolveTarget(step);
      if (!el) {
        throw new Error(`${action} failed: ${reason}`);
      }

      if (action === "click") {
        const pt = dispatchPointerClick(el, step, "click");
        results.push({ index: i, action, ok: true, x: pt.x, y: pt.y });
      } else if (action === "double_click") {
        const pt = dispatchPointerClick(el, step, "double");
        results.push({ index: i, action, ok: true, x: pt.x, y: pt.y });
      } else if (action === "right_click") {
        const pt = dispatchPointerClick(el, step, "right");
        results.push({ index: i, action, ok: true, x: pt.x, y: pt.y });
      } else if (action === "hover") {
        const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        const rect = el.getBoundingClientRect();
        const clientX = rect.left + rect.width / 2;
        const clientY = rect.top + rect.height / 2;
        const opts = {
          bubbles: true,
          cancelable: true,
          composed: true,
          view: win,
          clientX,
          clientY,
        };
        el.dispatchEvent(new win.PointerEvent("pointerover", opts));
        el.dispatchEvent(new win.PointerEvent("pointerenter", { ...opts, bubbles: false }));
        el.dispatchEvent(new win.MouseEvent("mouseover", opts));
        el.dispatchEvent(new win.MouseEvent("mouseenter", { ...opts, bubbles: false }));
        el.dispatchEvent(new win.MouseEvent("mousemove", opts));
        results.push({ index: i, action, ok: true, x: Math.round(clientX), y: Math.round(clientY) });
      } else if (action === "fill") {
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        if (typeof el.focus === "function") el.focus();
        const val = step.value ?? step.text ?? "";
        setNativeValue(el, val, true);
        if (step.submit) {
          dispatchKey(el, "Enter", step);
        }
        results.push({ index: i, action, ok: true });
      } else if (action === "type") {
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        if (typeof el.focus === "function") el.focus();
        const text = String(step.text ?? step.value ?? "");
        const base = step.clear ? "" : String(el.isContentEditable ? el.textContent || "" : el.value || "");
        let acc = base;
        for (const ch of text) {
          acc += ch;
          dispatchKey(el, ch, step);
          setNativeValue(el, acc, false);
        }
        const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
        el.dispatchEvent(new win.Event("change", { bubbles: true, cancelable: true, composed: true }));
        if (step.submit) {
          dispatchKey(el, "Enter", step);
        }
        results.push({ index: i, action, ok: true });
      } else if (action === "select") {
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        const want = String(step.value ?? step.text ?? step.label ?? "");
        if (el.tagName !== "SELECT") {
          throw new Error(`select target is <${el.tagName.toLowerCase()}>, expected <select>`);
        }
        let matchedIdx = -1;
        for (let o = 0; o < el.options.length; o++) {
          const opt = el.options[o];
          if (opt.value === want || opt.text.trim() === want || opt.label === want) {
            matchedIdx = o;
            break;
          }
        }
        if (matchedIdx < 0) {
          throw new Error(`Option "${want}" not found in <select>`);
        }
        el.selectedIndex = matchedIdx;
        setNativeValue(el, el.options[matchedIdx].value, true);
        results.push({
          index: i,
          action,
          ok: true,
          selected: el.options[matchedIdx].value,
        });
      } else {
        throw new Error(`Unsupported act action: ${action}`);
      }
    } catch (err) {
      results.push({
        index: i,
        action,
        ok: false,
        error: err?.message || String(err),
      });
      if (step.stop_on_error !== false) {
        break;
      }
    }
  }

  return {
    url: location.href,
    title: document.title,
    steps: results,
    ok: results.every((r) => r.ok),
  };
}

const ACT_NAV_WAIT_TIMEOUT_MS = 8_000;

function isNavigationContextError(err) {
  const msg = String(err?.message || err || "").toLowerCase();
  return (
    msg.includes("frame was removed") ||
    msg.includes("frame with id") ||
    msg.includes("no frame with id") ||
    msg.includes("context was destroyed") ||
    msg.includes("execution context") ||
    msg.includes("message port closed") ||
    msg.includes("message channel closed") ||
    msg.includes("receiving end does not exist") ||
    msg.includes("back/forward cache") ||
    msg.includes("bfcache") ||
    msg.includes("navigat") ||
    msg.includes("target closed")
  );
}

const SPA_AUTO_WAIT_MAX_MS = 5_000;
const SPA_AUTO_WAIT_POLL_MS = 150;

function isTargetNotFoundError(errMsg) {
  const msg = String(errMsg || "").toLowerCase();
  if (msg.includes("stale or unknown ref")) return false;
  return (
    msg.includes("not found") ||
    msg.includes("matched no connected element") ||
    msg.includes("no element found")
  );
}

function resolveAutoWaitMs(step, params) {
  if (step?.ref != null && !step?.selector) return 0;
  const raw = Number(step?.timeout_ms || params?.timeout_ms || 0);
  if (!Number.isFinite(raw) || raw <= 0) return 0;
  return Math.min(SPA_AUTO_WAIT_MAX_MS, Math.round(raw));
}

function stepMayNavigate(step) {
  const action = String(step?.action || "").toLowerCase();
  if (action === "click" || action === "double_click" || action === "press_key" || action === "select") {
    return true;
  }
  if ((action === "fill" || action === "type") && Boolean(step?.submit)) {
    return true;
  }
  return false;
}

async function executeScriptNavSafe(tabId, func, args, opts = {}) {
  const prevUrl = typeof opts.prevUrl === "string" ? opts.prevUrl : "";
  const timeoutMs = Math.max(500, Math.min(Number(opts.timeoutMs) || ACT_NAV_WAIT_TIMEOUT_MS, 20_000));
  const navGraceMs = 400;

  return await new Promise((resolve, reject) => {
    let settled = false;
    let navStarted = false;
    let navCompleted = false;
    let navGraceTimer = null;

    const cleanup = () => {
      chrome.tabs.onUpdated.removeListener(onUpdated);
      clearTimeout(hardTimer);
      if (navGraceTimer !== null) {
        clearTimeout(navGraceTimer);
        navGraceTimer = null;
      }
    };

    const done = (val) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(val);
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const onUpdated = (updatedTabId, changeInfo) => {
      if (updatedTabId !== tabId || settled) return;
      if (changeInfo.status === "loading" || (changeInfo.url && changeInfo.url !== prevUrl)) {
        navStarted = true;
        if (navGraceTimer === null) {
          navGraceTimer = setTimeout(() => {
            done({
              result: null,
              navigated: true,
              navCompleted,
              contextDestroyed: true,
            });
          }, navGraceMs);
        }
      }
      if (navStarted && changeInfo.status === "complete") {
        navCompleted = true;
      }
    };

    const hardTimer = setTimeout(() => {
      if (navStarted) {
        done({
          result: null,
          navigated: true,
          navCompleted,
          contextDestroyed: true,
        });
      } else {
        fail(new Error(`Step execution timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);

    chrome.tabs.onUpdated.addListener(onUpdated);

    try {
      chrome.scripting
        .executeScript({
          target: { tabId },
          func,
          args,
        })
        .then((res) => {
          done({
            result: res?.[0]?.result ?? null,
            navigated: navStarted,
            navCompleted,
            contextDestroyed: false,
          });
        })
        .catch(async (err) => {
          if (settled) return;
          if (navStarted || isNavigationContextError(err)) {
            try {
              await chrome.tabs.get(tabId);
              done({
                result: null,
                navigated: true,
                navCompleted,
                contextDestroyed: true,
              });
              return;
            } catch (_) {
              // Tab was closed; fall through and surface the original error
            }
          }
          fail(err);
        });
    } catch (err) {
      fail(err);
    }
  });
}

async function rpcAct(params = {}) {
  let tab = await resolveTab(params);
  await waitIfTabPaused(tab.id);
  const steps = Array.isArray(params.steps) && params.steps.length > 0
    ? params.steps
    : [params];

  const obs = params.observe;
  const wantObserve =
    obs === true ||
    (typeof obs === "string" && ["diff", "semantic", "hybrid"].includes(obs.trim().toLowerCase()));

  const allStepResults = [];
  let failed = false;
  let lastUrl = tab.url || "";
  let lastTitle = tab.title || "";

  const refreshTabState = async () => {
    try {
      const latest = await chrome.tabs.get(tab.id);
      if (latest) {
        const prev = lastUrl;
        tab = latest;
        if (tab.url) lastUrl = tab.url;
        if (tab.title !== undefined) lastTitle = tab.title;
        if (prev && tab.url && tab.url !== prev) {
          lastSnapshots.delete(String(tab.id));
        }
      }
    } catch (_) {
      // ignore if tab was closed
    }
    return tab;
  };

  const settleNavigation = async (timeoutMs = ACT_NAV_WAIT_TIMEOUT_MS) => {
    const loaded = await waitForTabComplete(tab.id, timeoutMs);
    if (loaded) {
      tab = loaded;
    } else {
      await refreshTabState();
    }
    lastSnapshots.delete(String(tab.id));
    if (tab?.url) lastUrl = tab.url;
    if (tab?.title !== undefined) lastTitle = tab.title;
  };

  for (let i = 0; i < steps.length; i++) {
    const s = steps[i] || {};
    const action = String(s.action || "").toLowerCase();
    const hasMoreSteps = i + 1 < steps.length;
    const nextAction = hasMoreSteps ? String(steps[i + 1]?.action || "").toLowerCase() : "";

    if (action === "navigate") {
      const url = typeof s.url === "string" ? s.url.trim() : "";
      if (!url) {
        allStepResults.push({ index: i, action: "navigate", ok: false, error: "navigate step requires 'url'" });
        failed = true;
        if (s.stop_on_error !== false) break;
        continue;
      }
      const waitForLoad = s.wait_for_load !== false;
      const waitMs = Math.max(500, Math.min(Number(s.timeout_ms ?? s.wait_ms ?? 10_000), 20_000));
      let updated = await chrome.tabs.update(tab.id, { url });
      if (waitForLoad && url !== "about:blank") {
        const loaded = await waitForTabComplete(tab.id, waitMs);
        if (loaded) updated = loaded;
      }
      tab = updated || (await chrome.tabs.get(tab.id));
      lastSnapshots.delete(String(tab.id));
      lastUrl = tab.url || url;
      lastTitle = tab.title || "";
      allStepResults.push({ index: i, action: "navigate", ok: true, url: lastUrl });
      continue;
    }

    if (action === "emulate") {
      await ensureDebuggerAttached(tab.id);
      const target = { tabId: tab.id };
      if (typeof s.width === "number" && typeof s.height === "number") {
        await chrome.debugger.sendCommand(target, "Emulation.setDeviceMetricsOverride", {
          width: Math.round(s.width),
          height: Math.round(s.height),
          deviceScaleFactor: typeof s.device_scale_factor === "number" ? s.device_scale_factor : 1,
          mobile: Boolean(s.mobile),
        });
      }
      const features = [];
      if (typeof s.dark_mode === "boolean") {
        features.push({ name: "prefers-color-scheme", value: s.dark_mode ? "dark" : "light" });
      }
      if (typeof s.reduced_motion === "boolean") {
        features.push({ name: "prefers-reduced-motion", value: s.reduced_motion ? "reduce" : "no-preference" });
      }
      if (features.length > 0) {
        await chrome.debugger.sendCommand(target, "Emulation.setEmulatedMedia", { features });
      }
      allStepResults.push({ index: i, action: "emulate", ok: true });
      continue;
    }

    if (action === "block_urls") {
      const patterns = Array.isArray(s.patterns) ? s.patterns.map(String) : [];
      await ensureDebuggerAttached(tab.id);
      const target = { tabId: tab.id };
      await chrome.debugger.sendCommand(target, "Network.enable", {});
      await chrome.debugger.sendCommand(target, "Network.setBlockedURLs", { urls: patterns });
      allStepResults.push({ index: i, action: "block_urls", count: patterns.length, ok: true });
      continue;
    }

    if (action === "drag") {
      const fromX = Number(s.from_x);
      const fromY = Number(s.from_y);
      const toX = Number(s.to_x);
      const toY = Number(s.to_y);
      if (![fromX, fromY, toX, toY].every(Number.isFinite)) {
        allStepResults.push({
          index: i,
          action: "drag",
          ok: false,
          error: "drag requires finite numeric from_x, from_y, to_x, to_y",
        });
        failed = true;
        if (s.stop_on_error !== false) break;
        continue;
      }
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: (fx, fy, tx, ty) => {
          const startEl = document.elementFromPoint(fx, fy) || document.body || document.documentElement;
          const endEl = document.elementFromPoint(tx, ty) || document.body || document.documentElement;
          const mk = (x, y, buttons) => ({
            bubbles: true,
            cancelable: true,
            composed: true,
            view: window,
            clientX: x,
            clientY: y,
            button: 0,
            buttons,
          });
          startEl.dispatchEvent(new PointerEvent("pointerover", mk(fx, fy, 0)));
          startEl.dispatchEvent(new MouseEvent("mouseover", mk(fx, fy, 0)));
          startEl.dispatchEvent(new PointerEvent("pointerdown", mk(fx, fy, 1)));
          startEl.dispatchEvent(new MouseEvent("mousedown", mk(fx, fy, 1)));
          const steps = 5;
          for (let k = 1; k <= steps; k++) {
            const cx = fx + ((tx - fx) * k) / steps;
            const cy = fy + ((ty - fy) * k) / steps;
            const curEl = document.elementFromPoint(cx, cy) || startEl;
            curEl.dispatchEvent(new PointerEvent("pointermove", mk(cx, cy, 1)));
            curEl.dispatchEvent(new MouseEvent("mousemove", mk(cx, cy, 1)));
          }
          if (startEl.draggable && typeof DataTransfer === "function" && typeof DragEvent === "function") {
            const dt = new DataTransfer();
            startEl.dispatchEvent(new DragEvent("dragstart", { ...mk(fx, fy, 1), dataTransfer: dt }));
            endEl.dispatchEvent(new DragEvent("dragenter", { ...mk(tx, ty, 1), dataTransfer: dt }));
            endEl.dispatchEvent(new DragEvent("dragover", { ...mk(tx, ty, 1), dataTransfer: dt }));
            endEl.dispatchEvent(new DragEvent("drop", { ...mk(tx, ty, 0), dataTransfer: dt }));
            startEl.dispatchEvent(new DragEvent("dragend", { ...mk(tx, ty, 0), dataTransfer: dt }));
          }
          endEl.dispatchEvent(new PointerEvent("pointerup", mk(tx, ty, 0)));
          endEl.dispatchEvent(new MouseEvent("mouseup", mk(tx, ty, 0)));
        },
        args: [fromX, fromY, toX, toY],
      });
      allStepResults.push({ index: i, action: "drag", ok: true });
      continue;
    }

    if (action === "dialog") {
      const accept = typeof s.accept === "boolean" ? s.accept : true;
      const dlgParams = { accept };
      if (typeof s.prompt_text === "string") {
        dlgParams.promptText = s.prompt_text;
      }
      try {
        await withDebugger(tab.id, async (target) => {
          await chrome.debugger.sendCommand(target, "Page.enable", {});
          await chrome.debugger.sendCommand(target, "Page.handleJavaScriptDialog", dlgParams);
        });
        activeDialogs.delete(tab.id);
      } catch (err) {
        if (String(err?.message || err).includes("No dialog is showing")) {
          activeDialogs.delete(tab.id);
        }
        throw err;
      }
      allStepResults.push({ index: i, action: "dialog", accept, ok: true });
      continue;
    }

    if (action === "upload") {
      const files = Array.isArray(s.files) ? s.files.map(String).filter(Boolean) : [];
      if (files.length === 0) {
        allStepResults.push({
          index: i,
          action: "upload",
          ok: false,
          error: "upload requires a non-empty 'files' array",
        });
        failed = true;
        if (s.stop_on_error !== false) break;
        continue;
      }
      const sel =
        s.ref !== undefined && s.ref !== null
          ? `[data-mcp-ref="${String(s.ref).replace(/"/g, '\\"')}"]`
          : typeof s.selector === "string" && s.selector
            ? s.selector
            : "";
      if (!sel) {
        allStepResults.push({
          index: i,
          action: "upload",
          ok: false,
          error: "upload requires 'ref' or 'selector' targeting an <input type=\"file\">",
        });
        failed = true;
        if (s.stop_on_error !== false) break;
        continue;
      }
      const uploadRes = await withDebugger(tab.id, async (target) => {
        const evalExpr = `(() => {
          const sel = ${JSON.stringify(sel)};
          function findDeep(root) {
            try { const m = root.querySelector(sel); if (m) return m; } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.findDeep.querySelector", err); }
            const all = root.querySelectorAll("*");
            for (const n of all) {
              if (n.shadowRoot) { const hit = findDeep(n.shadowRoot); if (hit) return hit; }
            }
            return null;
          }
          return findDeep(document);
        })()`;
        const resp = await chrome.debugger.sendCommand(target, "Runtime.evaluate", {
          expression: evalExpr,
          returnByValue: false,
        });
        const objectId = resp?.result?.objectId;
        if (!objectId) {
          return { ok: false, error: `file input element not found for upload (${sel})` };
        }
        await chrome.debugger.sendCommand(target, "DOM.enable", {});
        await chrome.debugger.sendCommand(target, "DOM.setFileInputFiles", {
          objectId,
          files,
        });
        return { ok: true };
      });
      if (!uploadRes.ok) {
        allStepResults.push({ index: i, action: "upload", ok: false, error: uploadRes.error });
        failed = true;
        if (s.stop_on_error !== false) break;
        continue;
      }
      allStepResults.push({ index: i, action: "upload", files: files.length, ok: true });
      continue;
    }

    if (action === "wait_ms") {
      const ms = Math.max(0, Math.min(Number(s.ms ?? s.wait_ms ?? 250), 15_000));
      await sleepMs(ms);
      await refreshTabState();
      if (tab?.status === "loading" && (hasMoreSteps || wantObserve)) {
        await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
      }
      allStepResults.push({ index: i, action: "wait_ms", ok: true, waited_ms: ms });
      continue;
    }

    if (action === "wait_for") {
      const timeoutMs = Math.max(100, Math.min(Number(s.timeout_ms ?? s.ms ?? 5_000), 20_000));
      const wantSel = s.selector || null;
      const wantText = s.text ? String(s.text).toLowerCase() : null;
      const wantUrl = s.url_contains ? String(s.url_contains) : null;
      if (!wantSel && !wantText && !wantUrl) {
        allStepResults.push({
          index: i,
          action: "wait_for",
          ok: false,
          error: "wait_for requires 'selector', 'text', or 'url_contains'",
        });
        failed = true;
        if (s.stop_on_error !== false) break;
        continue;
      }

      const deadline = Date.now() + timeoutMs;
      let matched = false;
      while (Date.now() <= deadline) {
        await refreshTabState();
        const remaining = Math.max(50, deadline - Date.now());
        if (!wantSel && !wantText && wantUrl) {
          if (String(tab?.url || "").includes(wantUrl)) {
            matched = true;
            break;
          }
          await sleepMs(Math.min(80, remaining));
          continue;
        }

        if (tab?.status === "loading") {
          await sleepMs(Math.min(100, remaining));
          continue;
        }

        try {
          const probe = await executeScriptNavSafe(
            tab.id,
            injectedExecuteSteps,
            [[{ action: "__wait_for_probe", selector: wantSel, text: wantText, url_contains: wantUrl }]],
            { prevUrl: lastUrl, timeoutMs: Math.min(3_000, Math.max(500, remaining)) }
          );
          if (probe.contextDestroyed || probe.navigated) {
            await settleNavigation(Math.min(ACT_NAV_WAIT_TIMEOUT_MS, Math.max(500, deadline - Date.now())));
            continue;
          }
          if (probe.result?.url) lastUrl = probe.result.url;
          if (probe.result?.title !== undefined) lastTitle = probe.result.title;
          if (probe.result?.steps?.[0]?.matched) {
            matched = true;
            break;
          }
        } catch (err) {
          if (isNavigationContextError(err)) {
            await settleNavigation(Math.min(ACT_NAV_WAIT_TIMEOUT_MS, Math.max(500, deadline - Date.now())));
            continue;
          }
          // Ignore transient probe error while page transitions unless deadline expires
        }
        await sleepMs(Math.min(80, Math.max(10, deadline - Date.now())));
      }

      if (!matched) {
        allStepResults.push({
          index: i,
          action: "wait_for",
          ok: false,
          error: `wait_for timed out after ${timeoutMs}ms`,
        });
        failed = true;
        if (s.stop_on_error !== false) break;
      } else {
        allStepResults.push({ index: i, action: "wait_for", ok: true });
      }
      continue;
    }

    // Ensure any in-flight navigation from a prior step has settled before executing DOM step(s).
    if (tab?.status === "loading") {
      await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
    }

    const pollSingleStepAutoWait = async (stepObj, stepAction, mayNavStep, initialStepRes, autoWaitMs) => {
      let currentExecRes = null;
      let currentStepRes = initialStepRes;
      const deadline = Date.now() + autoWaitMs;
      while (
        currentStepRes &&
        currentStepRes.ok === false &&
        isTargetNotFoundError(currentStepRes.error) &&
        Date.now() < deadline
      ) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) break;
        await sleepMs(Math.min(SPA_AUTO_WAIT_POLL_MS, remaining));
        await refreshTabState();
        if (tab?.status === "loading") {
          await settleNavigation(Math.min(ACT_NAV_WAIT_TIMEOUT_MS, Math.max(500, deadline - Date.now())));
        }
        const retryExec = await executeScriptNavSafe(
          tab.id,
          injectedExecuteSteps,
          [[stepObj]],
          { prevUrl: lastUrl, timeoutMs: ACT_NAV_WAIT_TIMEOUT_MS }
        );
        currentExecRes = retryExec;
        if (retryExec.contextDestroyed) {
          if (mayNavStep) {
            if (!retryExec.navCompleted) {
              await sleepMs(50);
            }
            await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
            return {
              execRes: retryExec,
              stepRes: { action: stepAction, ok: true, navigated: true, url: lastUrl },
              contextNavHandled: true,
            };
          }
          if (!retryExec.navCompleted) {
            await sleepMs(50);
          }
          await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
          continue;
        }
        if (retryExec.result?.url) lastUrl = retryExec.result.url;
        if (retryExec.result?.title !== undefined) lastTitle = retryExec.result.title;
        currentStepRes = retryExec.result?.steps?.[0] || {
          action: stepAction,
          ok: false,
          error: `${stepAction} returned no result`,
        };
      }
      return { execRes: currentExecRes, stepRes: currentStepRes, contextNavHandled: false };
    };

    const prevStepUrl = lastUrl;
    const mayNav = stepMayNavigate(s);

    if (!mayNav) {
      // Coalesce consecutive non-navigating DOM steps into one executeScriptNavSafe call.
      const batch = [];
      let j = i;
      while (j < steps.length) {
        const candidate = steps[j] || {};
        const cAction = String(candidate.action || "").toLowerCase();
        if (
          cAction === "navigate" ||
          cAction === "emulate" ||
          cAction === "block_urls" ||
          cAction === "drag" ||
          cAction === "dialog" ||
          cAction === "upload" ||
          cAction === "wait_ms" ||
          cAction === "wait_for" ||
          stepMayNavigate(candidate)
        ) {
          break;
        }
        batch.push({ step: candidate, index: j, action: cAction });
        j++;
      }

      const batchSteps = batch.map((b) => b.step);
      let execRes = await executeScriptNavSafe(
        tab.id,
        injectedExecuteSteps,
        [batchSteps],
        { prevUrl: prevStepUrl, timeoutMs: ACT_NAV_WAIT_TIMEOUT_MS }
      );

      if (execRes.contextDestroyed) {
        // A delayed navigation tore down the page right as a non-navigating batch ran; wait & retry once.
        if (!execRes.navCompleted) {
          await sleepMs(50);
        }
        await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
        execRes = await executeScriptNavSafe(
          tab.id,
          injectedExecuteSteps,
          [batchSteps],
          { prevUrl: lastUrl, timeoutMs: ACT_NAV_WAIT_TIMEOUT_MS }
        );
        if (execRes.contextDestroyed) {
          allStepResults.push({
            index: batch[0].index,
            action: batch[0].action,
            ok: false,
            error: `${batch[0].action} interrupted by page navigation`,
          });
          failed = true;
          if (batch[0].step.stop_on_error !== false) break;
          i = batch[0].index;
          continue;
        }
      }

      if (execRes.result?.url) lastUrl = execRes.result.url;
      if (execRes.result?.title !== undefined) lastTitle = execRes.result.title;
      const batchResults = Array.isArray(execRes.result?.steps) ? execRes.result.steps : [];

      let stopOuter = false;
      let lastProcessedIndex = batch[batch.length - 1].index;

      for (let k = 0; k < batch.length; k++) {
        const item = batch[k];
        let stepRes = batchResults[k];

        if (!stepRes) {
          allStepResults.push({
            index: item.index,
            action: item.action,
            ok: false,
            error: `${item.action} returned no result`,
          });
          failed = true;
          lastProcessedIndex = item.index;
          if (item.step.stop_on_error !== false) {
            stopOuter = true;
            break;
          }
          continue;
        }

        if (stepRes.ok === false && isTargetNotFoundError(stepRes.error)) {
          const autoWaitMs = resolveAutoWaitMs(item.step, params);
          if (autoWaitMs > 0) {
            const polled = await pollSingleStepAutoWait(
              item.step,
              item.action,
              false,
              stepRes,
              autoWaitMs
            );
            stepRes = polled.stepRes;
            if (stepRes.ok !== false && k + 1 < batch.length && batchResults.length <= k + 1) {
              allStepResults.push({ ...stepRes, index: item.index });
              lastProcessedIndex = item.index;
              break;
            }
          }
        }

        const recorded = { ...stepRes, index: item.index };
        allStepResults.push(recorded);
        lastProcessedIndex = item.index;

        if (recorded.ok === false) {
          failed = true;
          if (item.step.stop_on_error !== false) {
            stopOuter = true;
            break;
          }
        }
      }

      i = lastProcessedIndex;
      if (stopOuter) break;
      continue;
    }

    let execRes = await executeScriptNavSafe(
      tab.id,
      injectedExecuteSteps,
      [[s]],
      { prevUrl: prevStepUrl, timeoutMs: ACT_NAV_WAIT_TIMEOUT_MS }
    );

    if (execRes.contextDestroyed) {
      if (!execRes.navCompleted) {
        await sleepMs(50);
      }
      await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
      allStepResults.push({ index: i, action, ok: true, navigated: true, url: lastUrl });
      continue;
    }

    let stepRes = execRes.result?.steps?.[0];
    if (execRes.result?.url) lastUrl = execRes.result.url;
    if (execRes.result?.title !== undefined) lastTitle = execRes.result.title;

    if (!stepRes) {
      allStepResults.push({ index: i, action, ok: false, error: `${action} returned no result` });
      failed = true;
      if (s.stop_on_error !== false) break;
      continue;
    }

    if (stepRes.ok === false && isTargetNotFoundError(stepRes.error)) {
      const autoWaitMs = resolveAutoWaitMs(s, params);
      if (autoWaitMs > 0) {
        const polled = await pollSingleStepAutoWait(s, action, true, stepRes, autoWaitMs);
        if (polled.execRes) execRes = polled.execRes;
        stepRes = polled.stepRes;
        if (polled.contextNavHandled) {
          allStepResults.push({ ...stepRes, index: i });
          continue;
        }
      }
    }

    const recorded = { ...stepRes, index: i };
    allStepResults.push(recorded);

    if (recorded.ok === false) {
      failed = true;
      if (s.stop_on_error !== false) break;
      continue;
    }

    if (mayNav) {
      let triggeredNav = execRes.navigated;
      if (!triggeredNav && ((hasMoreSteps && nextAction !== "wait_ms") || wantObserve)) {
        await sleepMs(60);
        const current = await refreshTabState();
        if (current && (current.status === "loading" || (prevStepUrl && current.url && current.url !== prevStepUrl))) {
          triggeredNav = true;
        }
      }
      if (triggeredNav) {
        if (!execRes.navCompleted || tab?.status === "loading") {
          await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
        } else {
          await refreshTabState();
          lastSnapshots.delete(String(tab.id));
        }
        recorded.navigated = true;
        recorded.url = lastUrl;
      }
    }
  }

  await refreshTabState();

  const mergedResult = {
    ok: !failed && allStepResults.every((r) => r.ok),
    url: lastUrl,
    title: lastTitle,
    steps: allStepResults,
  };

  const out = {
    tab_id: String(tab.id),
    window_id: tab.windowId,
    ...mergedResult,
  };

  if (params._visual) {
    let pt = null;
    if (params.x != null && params.y != null && Number.isFinite(Number(params.x)) && Number.isFinite(Number(params.y))) {
      pt = { x: Number(params.x), y: Number(params.y) };
    } else if (Array.isArray(mergedResult?.steps)) {
      for (let i = mergedResult.steps.length - 1; i >= 0; i--) {
        const r = mergedResult.steps[i];
        if (r && r.x != null && r.y != null && Number.isFinite(Number(r.x)) && Number.isFinite(Number(r.y))) {
          pt = { x: Number(r.x), y: Number(r.y) };
          break;
        }
      }
    }
    applyVisualIndicator(tab, params._visual, pt).catch(() => {});
  }

  if (wantObserve) {
    if (tab?.status === "loading") {
      await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
      out.url = lastUrl;
      out.title = lastTitle;
    }
    const obsNorm = typeof obs === "string" ? obs.trim().toLowerCase() : "diff";
    const snapParams = {
      tab_id: String(tab.id),
      mode: obsNorm === "diff" ? params.observe_mode || "semantic" : obsNorm,
      since: obsNorm === "diff" ? "latest" : undefined,
      quality: params.quality,
      max_elements: params.max_elements || 80,
      viewport_only: params.viewport_only === true,
    };
    try {
      out.snapshot = await rpcSnapshot(snapParams, tab);
    } catch (err) {
      if (isNavigationContextError(err)) {
        await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
        out.url = lastUrl;
        out.title = lastTitle;
        out.snapshot = await rpcSnapshot(snapParams, tab);
      } else {
        throw err;
      }
    }
  }

  return out;
}

// ---------------------------------------------------------------------------
// 4. RPC: "inspect" (text, cookies, perf)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// 5. RPC: "eval" (MAIN world execution with CSP debugger fallback)
// ---------------------------------------------------------------------------

async function evalViaDebugger(tabId, expression) {
  return withDebugger(tabId, async (target) => {
    const resp = await chrome.debugger.sendCommand(target, "Runtime.evaluate", {
      expression: `(async () => { return (${expression}); })()`,
      awaitPromise: true,
      returnByValue: true,
    });
    if (resp.exceptionDetails) {
      throw new Error(
        resp.exceptionDetails.exception?.description ||
          resp.exceptionDetails.text ||
          "Exception during eval"
      );
    }
    return resp.result ? resp.result.value : undefined;
  });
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

// ---------------------------------------------------------------------------
// Popup UI Message Handlers
// ---------------------------------------------------------------------------

function getStatusSnapshot() {
  return {
    connected: Boolean(ws && ws.readyState === WebSocket.OPEN),
    connecting,
    wsUrl,
    version: EXTENSION_VERSION,
    lastError,
    lastConnectedAt,
    lastPongAt,
    reconnectAttempts,
    nextRetryAt,
    agentWindowsCount: agentWindows.size,
    agentWindows: Array.from(agentWindows.entries()).map(([agent_id, window_id]) => ({
      agent_id,
      window_id,
    })),
  };
}

async function getControlledTabsSnapshot() {
  const out = [];
  let pruned = false;
  for (const [tabId, meta] of Array.from(tabVisualMeta.entries())) {
    try {
      const tab = await chrome.tabs.get(tabId);
      if (!tab) {
        tabVisualMeta.delete(tabId);
        pruned = true;
        continue;
      }
      const ctrl = buildControlState(tabId);
      out.push({
        tabId,
        title: tab.title || tab.url || `Tab ${tabId}`,
        url: tab.url || "",
        agentName: ctrl.agentName || (meta.visual && (meta.visual.name || meta.visual.agent_name)) || "Agent",
        mode: ctrl.mode,
        message: ctrl.message || "",
        handoffId: ctrl.handoffId || null,
      });
    } catch (_) {
      tabVisualMeta.delete(tabId);
      pruned = true;
    }
  }
  if (pruned) persistSessionControlState();
  return out;
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (!msg || typeof msg !== "object") {
        sendResponse({ ok: false, error: "Invalid message" });
        return;
      }

      switch (msg.type) {
      case "mini_control": {
        const tabId =
          typeof msg.tabId === "number"
            ? msg.tabId
            : sender && sender.tab && typeof sender.tab.id === "number"
              ? sender.tab.id
              : null;
        if (tabId === null) {
          sendResponse({ ok: false, error: "Missing sender tab" });
          break;
        }
        if (msg.action === "take_control") {
          pauseTabForHuman(tabId);
          await refreshTabOverlay(tabId);
          sendResponse({ ok: true, mode: "user_control" });
        } else if (msg.action === "done") {
          resumeTabForAgent(tabId);
          await refreshTabOverlay(tabId);
          sendResponse({ ok: true, mode: "working" });
        } else if (msg.action === "disconnect") {
          await disconnectAgentFromTab(tabId, true);
          sendResponse({ ok: true, disconnected: true });
        } else if (msg.action === "handoff_resolve") {
          const hid = String(msg.id || "");
          activeHandoffs.delete(tabId);
          persistSessionControlState();
          resumeTabForAgent(tabId);
          sendJson({
            type: "handoff_resolve",
            id: hid,
            approved: msg.approved !== false,
            reply: typeof msg.reply === "string" && msg.reply.trim() ? msg.reply.trim() : null,
          });
          await refreshTabOverlay(tabId);
          sendResponse({ ok: true, resolved: true });
        } else {
          sendResponse({ ok: false, error: "Unknown mini_control action" });
        }
        break;
      }

      case "get_status":
        sendResponse({
          ok: true,
          status: {
            ...getStatusSnapshot(),
            controlledTabs: await getControlledTabsSnapshot(),
          },
        });
        break;

      case "set_ws_url": {
        const next = typeof msg.wsUrl === "string" ? msg.wsUrl.trim() : "";
        if (!isLoopbackWsUrl(next)) {
          sendResponse({
            ok: false,
            error: "URL must be a local loopback ws:// or wss:// address (127.0.0.1, localhost, or [::1])",
          });
          return;
        }
        wsUrl = next;
        await chrome.storage.local.set({ wsUrl });
        await connect(true);
        sendResponse({ ok: true, status: getStatusSnapshot() });
        break;
      }

      case "reconnect":
        await connect(true);
        sendResponse({ ok: true, status: getStatusSnapshot() });
        break;

      case "reload_extension":
        sendResponse({ ok: true, reloading: true });
        setTimeout(() => {
          try {
            chrome.runtime.reload();
          } catch (err) { logIgnored("adminReload.runtimeReload", err); }
        }, 100);
        break;

      case "close_agent_windows": {
        const ids = Array.from(agentWindows.values());
        let closed = 0;
        for (const winId of ids) {
          try {
            await chrome.windows.remove(winId);
            closed += 1;
          } catch (err) { logIgnored("closeAgentWindows.removeWindow", err); }
        }
        agentWindows.clear();
        await persistAgentWindows();
        sendResponse({ ok: true, closed, status: getStatusSnapshot() });
        break;
      }

      default:
        sendResponse({ ok: false, error: `Unknown message type: ${msg.type}` });
      }
    } catch (err) {
      sendResponse({ ok: false, error: String(err?.message || err) });
    }
  })();
  return true;
});

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------

let bootPromise = null;
function ensureBooted() {
  if (!bootPromise) {
    bootPromise = (async () => {
      updateBadge(false);
      await restoreAgentWindows();
      ensureKeepaliveAlarm();
      await connect();
    })();
  }
  return bootPromise;
}

chrome.runtime.onInstalled.addListener(() => {
  ensureBooted().catch((err) => console.warn("[mini-mcp] onInstalled boot error:", err));
});

chrome.runtime.onStartup.addListener(() => {
  ensureBooted().catch((err) => console.warn("[mini-mcp] onStartup boot error:", err));
});

ensureBooted().catch((err) => console.warn("[mini-mcp] boot error:", err));
