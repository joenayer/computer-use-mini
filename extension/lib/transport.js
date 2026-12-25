// Loopback WebSocket transport lifecycle, 25s keepalive, handshake watchdog, reconnect backoff, and status snapshot.

import {
  DEFAULT_WS_URL,
  EXTENSION_VERSION,
  HANDSHAKE_TIMEOUT_MS,
  KEEPALIVE_ALARM,
  KEEPALIVE_INTERVAL_MS,
  RECONNECT_BASE_MS,
  RECONNECT_MAX_MS,
  agentWindows,
  isLoopbackWsUrl,
  logIgnored,
} from "./state.js";

let ws = null;
let wsUrl = DEFAULT_WS_URL;
let connecting = false;
let connectingSince = null;
let handshakeTimer = null;
let handshakeTimeoutMs = HANDSHAKE_TIMEOUT_MS;
let handshakeTimeouts = 0;
let reconnectTimer = null;
let keepaliveTimer = null;
let reconnectAttempts = 0;
let nextRetryAt = null;
let lastError = null;
let lastConnectedAt = null;
let lastPongAt = null;
let missedPongs = 0;
const MAX_MISSED_PONGS = 2;

let onMessageHandler = async () => {};
let onDisconnectHandler = () => {};

export function setTransportHandlers({ onMessage, onDisconnect } = {}) {
  if (typeof onMessage === "function") onMessageHandler = onMessage;
  if (typeof onDisconnect === "function") onDisconnectHandler = onDisconnect;
}

export function setWsUrl(next) {
  wsUrl = next;
}

export function setHandshakeTimeoutMs(ms) {
  if (Number.isFinite(ms) && ms > 0) {
    handshakeTimeoutMs = Math.floor(ms);
  }
}

export function markPong() {
  lastPongAt = Date.now();
  missedPongs = 0;
}

function clearHandshakeTimer() {
  if (handshakeTimer !== null) {
    clearTimeout(handshakeTimer);
    handshakeTimer = null;
  }
}

function detachSocket(socket, scope) {
  if (!socket) return;
  try {
    socket.onopen = null;
    socket.onmessage = null;
    socket.onerror = null;
    socket.onclose = null;
    socket.close();
  } catch (err) {
    logIgnored(scope, err);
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

async function persistAgentWindows() {
  sendJson({ type: "status", agent_windows: agentWindows.size });
  try {
    if (!chrome.storage.session) return;
    await chrome.storage.session.set({
      agentWindows: Array.from(agentWindows.entries()),
    });
  } catch (err) { logIgnored("persistAgentWindows", err); }
}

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

function ensureConnectionAlive() {
  if (ws && ws.readyState === WebSocket.OPEN) {
    if (missedPongs >= MAX_MISSED_PONGS) {
      missedPongs = 0;
      lastError = `WebSocket heartbeat timed out (${MAX_MISSED_PONGS} missed pongs); reconnecting`;
      connect(true);
      return;
    }
    missedPongs += 1;
    sendJson({ type: "ping" });
    return;
  }
  if (connecting && connectingSince !== null) {
    const elapsedMs = Date.now() - connectingSince;
    if (elapsedMs >= handshakeTimeoutMs) {
      handshakeTimeouts += 1;
      const secs = Math.max(1, Math.round(elapsedMs / 1000));
      lastError = `WebSocket handshake stalled for ${secs}s (${wsUrl})`;
      connect(true);
    }
    return;
  }
  if (!connecting) {
    connect();
  }
}

function startKeepaliveTimer() {
  stopKeepaliveTimer();
  keepaliveTimer = setInterval(ensureConnectionAlive, KEEPALIVE_INTERVAL_MS);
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

let connectEpoch = 0;

function deferReconnectForRestart(delayMs = 4000) {
  connectEpoch += 1;
  if (reconnectTimer !== null) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  clearHandshakeTimer();
  stopKeepaliveTimer();
  if (ws) {
    detachSocket(ws, "daemonRestart.wsClose");
    ws = null;
  }
  connecting = false;
  connectingSince = null;
  lastError = null;
  reconnectAttempts = 0;
  onDisconnectHandler();
  updateBadge(false);
  const raw = Number(delayMs);
  const delay = Math.min(15000, Math.max(1500, Number.isFinite(raw) ? Math.floor(raw) : 4000));
  nextRetryAt = Date.now() + delay;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    nextRetryAt = null;
    connect();
  }, delay);
  return delay;
}

function abortStalledHandshake(socket) {
  if (ws !== socket || socket.readyState === WebSocket.OPEN) return;
  clearHandshakeTimer();
  detachSocket(socket, "handshakeTimeout.wsClose");
  ws = null;
  connecting = false;
  connectingSince = null;
  handshakeTimeouts += 1;
  const secs = Math.max(1, Math.round(handshakeTimeoutMs / 1000));
  lastError = `WebSocket handshake timed out after ${secs}s (${wsUrl})`;
  onDisconnectHandler();
  updateBadge(false);
  scheduleReconnect();
}

async function connect(force = false) {
  if (force) {
    connectEpoch += 1;
    clearHandshakeTimer();
    if (ws) {
      detachSocket(ws, "disconnect.wsClose");
      ws = null;
      onDisconnectHandler();
    }
    connecting = false;
    connectingSince = null;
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

  const epoch = ++connectEpoch;
  connecting = true;
  connectingSince = Date.now();
  await loadConfig();
  if (epoch !== connectEpoch) return;

  try {
    const socket = new WebSocket(wsUrl);
    ws = socket;
    clearHandshakeTimer();
    handshakeTimer = setTimeout(() => {
      abortStalledHandshake(socket);
    }, handshakeTimeoutMs);

    socket.onopen = () => {
      if (ws !== socket) return;
      clearHandshakeTimer();
      connecting = false;
      connectingSince = null;
      reconnectAttempts = 0;
      handshakeTimeouts = 0;
      missedPongs = 0;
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
      missedPongs = 0;
      onMessageHandler(event.data).catch((err) => {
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
      clearHandshakeTimer();
      connecting = false;
      connectingSince = null;
      stopKeepaliveTimer();
      ws = null;
      if (ev) {
        const detail = [
          typeof ev.code === "number" ? `code ${ev.code}` : "",
          ev.reason ? String(ev.reason) : "",
        ]
          .filter(Boolean)
          .join(": ");
        if (detail) {
          lastError = lastError ? `${lastError} (${detail})` : detail;
        }
      }
      onDisconnectHandler();
      updateBadge(false);
      scheduleReconnect();
    };
  } catch (err) {
    clearHandshakeTimer();
    connecting = false;
    connectingSince = null;
    ws = null;
    lastError = err?.message || String(err);
    updateBadge(false);
    scheduleReconnect();
  }
}

function getStatusSnapshot() {
  return {
    connected: Boolean(ws && ws.readyState === WebSocket.OPEN),
    connecting,
    connectingSince,
    handshakeTimeouts,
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

export function registerTransportListeners() {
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

  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name !== KEEPALIVE_ALARM) return;
    ensureConnectionAlive();
  });
}

export {
  persistAgentWindows,
  sendJson,
  ensureKeepaliveAlarm,
  updateBadge,
  connect,
  deferReconnectForRestart,
  getStatusSnapshot,
};
