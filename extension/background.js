// computer-use-mini Bridge (MV3 ES Module Service Worker Entrypoint)
// Zero-dependency loopback WebSocket bridge for mini-mcpd (ws://127.0.0.1:8790/ws/ext)

import {
  activeHandoffs,
  agentWindows,
  disconnectedTabs,
  isLoopbackWsUrl,
  logIgnored,
  normalizeLoopbackWsUrl,
  persistSessionControlState,
  restoreAgentWindows,
  tabVisualMeta,
} from "./lib/state.js";
import { registerDebuggerListeners } from "./lib/debugger.js";
import {
  connect,
  deferReconnectForRestart,
  ensureKeepaliveAlarm,
  getStatusSnapshot,
  markPong,
  persistAgentWindows,
  registerTransportListeners,
  sendJson,
  setTransportHandlers,
  setWsUrl,
  updateBadge,
} from "./lib/transport.js";
import {
  disconnectAgentFromTab,
  getControlledTabsSnapshot,
  pauseTabForHuman,
  refreshTabOverlay,
  registerVisualListeners,
  releaseAllOverlaysOnDisconnect,
  resumeTabForAgent,
} from "./lib/visuals.js";
import { rpcTabs } from "./lib/tabs.js";
import { rpcSnapshot } from "./lib/snapshot.js";
import { rpcAct } from "./lib/actions.js";
import { rpcInspect, rpcEval } from "./lib/inspect.js";

// ---------------------------------------------------------------------------
// RPC Dispatcher
// ---------------------------------------------------------------------------

function normalizeRpcError(err) {
  const msg = err?.message ? String(err.message) : String(err);
  if (/user (?:disconnected|paused|interrupted|stopped)|tab closed while paused|paused by the user|detached by the user/i.test(msg)) {
    return "Browser control was paused by the user.";
  }
  return msg;
}

async function handleSocketMessage(raw) {
  await ensureBooted();
  let msg;
  try {
    msg = JSON.parse(typeof raw === "string" ? raw : String(raw));
  } catch (_) {
    return;
  }
  if (!msg || typeof msg !== "object") return;

  if (msg.type === "pong") {
    markPong();
    return;
  }
  if (msg.type === "ping") {
    sendJson({ type: "pong" });
    return;
  }
  if (msg.type === "daemon_restarting") {
    deferReconnectForRestart(msg.delay_ms ?? msg.params?.delay_ms ?? 4000);
    return;
  }
  if (msg.type === "notify") {
    try {
      const nMethod = msg.method;
      const nParams = msg.params || {};
      if (nMethod === "daemon_restarting") {
        deferReconnectForRestart(msg.delay_ms ?? nParams.delay_ms ?? 4000);
        return;
      }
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
      sendJson({ id, error: normalizeRpcError(err) });
    }
  }
}

// ---------------------------------------------------------------------------
// Wire transport callbacks & register MV3 event listeners synchronously
// ---------------------------------------------------------------------------

setTransportHandlers({
  onMessage: handleSocketMessage,
  onDisconnect: releaseAllOverlaysOnDisconnect,
});
registerDebuggerListeners();
registerTransportListeners();
registerVisualListeners();

chrome.commands?.onCommand?.addListener((command) => {
  if (command !== "stop-agent") return;
  (async () => {
    try {
      await ensureBooted();
      const [activeTab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      const tabId = activeTab?.id;
      if (typeof tabId !== "number") return;
      if (!tabVisualMeta.has(tabId) && !activeHandoffs.has(tabId)) return;
      pauseTabForHuman(tabId);
      await refreshTabOverlay(tabId);
    } catch (err) {
      logIgnored("commands.stopAgent", err);
    }
  })();
});

// ---------------------------------------------------------------------------
// Popup & Content-Script Message Handlers
// ---------------------------------------------------------------------------

const POPUP_ONLY_MESSAGES = new Set([
  "get_status",
  "set_ws_url",
  "reconnect",
  "reload_extension",
  "close_agent_windows",
]);

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      await ensureBooted();
      if (!sender || sender.id !== chrome.runtime.id) {
        sendResponse({ ok: false, error: "Unauthorized sender" });
        return;
      }
      if (!msg || typeof msg !== "object") {
        sendResponse({ ok: false, error: "Invalid message" });
        return;
      }
      if (POPUP_ONLY_MESSAGES.has(msg.type) && sender.tab) {
        sendResponse({ ok: false, error: "Action restricted to extension popup" });
        return;
      }

      switch (msg.type) {
      case "mini_control": {
        const tabId = sender.tab
          ? typeof sender.tab.id === "number"
            ? sender.tab.id
            : null
          : typeof msg.tabId === "number"
            ? msg.tabId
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
        const next = normalizeLoopbackWsUrl(msg.wsUrl);
        if (!next || !isLoopbackWsUrl(next)) {
          sendResponse({
            ok: false,
            error: "Enter a loopback port (e.g. 8791) or ws://127.0.0.1:<port>/ws/ext address",
          });
          return;
        }
        setWsUrl(next);
        await chrome.storage.local.set({ wsUrl: next });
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
      try {
        updateBadge(false);
        await restoreAgentWindows();
        ensureKeepaliveAlarm();
        await connect();
      } catch (err) {
        bootPromise = null;
        throw err;
      }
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
