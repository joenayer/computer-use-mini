// Shared constants, in-memory MV3 service-worker state, pure utilities, and session persistence.

const DEFAULT_WS_URL = "ws://127.0.0.1:8790/ws/ext";
const EXTENSION_VERSION =
  (typeof chrome !== "undefined" &&
    chrome.runtime &&
    typeof chrome.runtime.getManifest === "function" &&
    chrome.runtime.getManifest().version) ||
  "unknown";
const KEEPALIVE_ALARM = "mcp-bridge-keepalive";
const KEEPALIVE_INTERVAL_MS = 25_000;
const HANDSHAKE_TIMEOUT_MS = 10_000;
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
/** @type {Map<number, { agentId: string | null, visualId: string | null }>} tabIds opened by an agent via browser_tabs(action="open") (cleared on release/close/onRemoved; no timer auto-close) */
const agentOpenedTabs = new Map();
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

/** @type {Map<string, number>} agentId -> Chrome tabGroupId */
const agentTabGroups = new Map();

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

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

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

function normalizeLoopbackWsUrl(raw) {
  const trimmed = typeof raw === "string" ? raw.trim() : "";
  if (!trimmed) return null;
  const barePort = trimmed.replace(/^:/, "");
  if (/^\d{1,5}$/.test(barePort)) {
    const port = Number(barePort);
    if (port >= 1 && port <= 65535) {
      return `ws://127.0.0.1:${port}/ws/ext`;
    }
    return null;
  }
  let candidate = trimmed;
  if (/^(127\.0\.0\.1|localhost|\[::1\]):\d{1,5}(\/.*)?$/i.test(candidate)) {
    candidate = `ws://${candidate}`;
  }
  try {
    const u = new URL(candidate);
    if (u.protocol === "http:" || u.protocol === "https:") {
      u.protocol = u.protocol === "https:" ? "wss:" : "ws:";
    }
    if (u.protocol !== "ws:" && u.protocol !== "wss:") return null;
    if (!u.pathname || u.pathname === "/" || u.pathname === "/ui") {
      u.pathname = "/ws/ext";
      u.search = "";
      u.hash = "";
    }
    const normalized = u.toString();
    return isLoopbackWsUrl(normalized) ? normalized : null;
  } catch (_) {
    return null;
  }
}

function persistSessionControlState() {
  try {
    if (!chrome.storage || !chrome.storage.session) return;
    chrome.storage.session
      .set({
        agentTabGroups: Array.from(agentTabGroups.entries()),
        tabVisualMeta: Array.from(tabVisualMeta.entries()),
        activeHandoffs: Array.from(activeHandoffs.entries()),
        agentOpenedTabs: Array.from(agentOpenedTabs.entries()),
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
      "agentOpenedTabs",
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
    if (Array.isArray(data.agentOpenedTabs)) {
      const restoredOpened = new Map();
      for (const entry of data.agentOpenedTabs) {
        const isTuple = Array.isArray(entry) && typeof entry[0] === "number";
        const tabId = isTuple ? entry[0] : typeof entry === "number" ? entry : null;
        if (tabId === null) continue;
        const meta =
          isTuple && entry[1] && typeof entry[1] === "object"
            ? {
                agentId: typeof entry[1].agentId === "string" ? entry[1].agentId : null,
                visualId: typeof entry[1].visualId === "string" ? entry[1].visualId : null,
              }
            : { agentId: null, visualId: null };
        try {
          await chrome.tabs.get(tabId);
          restoredOpened.set(tabId, meta);
        } catch (_) {
          sessionPruned = true;
        }
      }
      // Merge restored entries without wiping tabs opened concurrently during await
      for (const [tabId, meta] of restoredOpened.entries()) {
        if (!agentOpenedTabs.has(tabId)) {
          agentOpenedTabs.set(tabId, meta);
        }
      }
    }
    if (sessionPruned) {
      persistSessionControlState();
    }
  } catch (err) { logIgnored("restoreSessionControlState", err); }
}

function validateOptionalTabId(params, tool) {
  const value = params.tab_id;
  if (value === undefined || value === null) return;
  if (typeof value === "string" && value.trim() !== "") return;
  if (typeof value === "number" && Number.isInteger(value) && value >= 0) return;
  throw new Error(`${tool} 'tab_id' must be a non-empty string or non-negative integer`);
}

function validateOptionalAgentId(params, tool) {
  const value = params.agent_id;
  if (value !== undefined && value !== null && typeof value !== "string") {
    throw new Error(`${tool} 'agent_id' must be a string`);
  }
}

const VALID_TRANSPORTS = new Set(["auto", "extension", "cdp"]);
const VALID_PROFILES = new Set(["auto", "user", "agent"]);

function validateOptionalTransport(params, tool) {
  const value = params.transport;
  if (value === undefined || value === null) return;
  if (typeof value === "string" && VALID_TRANSPORTS.has(value.trim().toLowerCase())) return;
  throw new Error(`${tool} 'transport' must be one of: auto, extension, cdp`);
}

function validateOptionalProfile(params, tool) {
  const value = params.profile;
  if (value === undefined || value === null) return;
  if (typeof value === "string" && VALID_PROFILES.has(value.trim().toLowerCase())) return;
  throw new Error(`${tool} 'profile' must be one of: auto, user, agent`);
}

export {
  DEFAULT_WS_URL,
  EXTENSION_VERSION,
  KEEPALIVE_ALARM,
  KEEPALIVE_INTERVAL_MS,
  HANDSHAKE_TIMEOUT_MS,
  RECONNECT_BASE_MS,
  RECONNECT_MAX_MS,
  DIALOG_BLOCKED_HINT,
  DIALOG_PROBE_TIMEOUT_MS,
  SCRIPT_TIMEOUT_SENTINEL,
  agentWindows,
  pendingAgentWindows,
  lastSnapshots,
  closingTabIds,
  agentOpenedTabs,
  releasingTabs,
  tabVisualEpoch,
  pendingSomCleanup,
  debuggerAttachedTabs,
  debuggerLeases,
  pendingDebuggerAttaches,
  activeDialogs,
  agentTabGroups,
  tabVisualMeta,
  pausedTabs,
  disconnectedTabs,
  activeHandoffs,
  logIgnored,
  sleepMs,
  isLoopbackWsUrl,
  normalizeLoopbackWsUrl,
  hexToChromeGroupColor,
  persistSessionControlState,
  restoreAgentWindows,
  validateOptionalTabId,
  validateOptionalAgentId,
  validateOptionalTransport,
  validateOptionalProfile,
};
