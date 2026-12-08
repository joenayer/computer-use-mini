// computer-use-mini Bridge (MV3 Service Worker)
// Zero-dependency loopback WebSocket bridge for mini-mcpd (ws://127.0.0.1:8790/ws/ext)

const DEFAULT_WS_URL = "ws://127.0.0.1:8790/ws/ext";
const EXTENSION_VERSION = "0.5.0";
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

chrome.tabs.onRemoved.addListener((tabId) => {
  lastSnapshots.delete(String(tabId));
});

// Chrome MV3 enforces MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND (2/sec per extension).
// Serialize and pace captureVisibleTab calls across concurrent agents to avoid quota errors.
const CAPTURE_QUOTA_MAX = 2;
const CAPTURE_QUOTA_WINDOW_MS = 1050;
const captureTimestamps = [];
let captureChain = Promise.resolve();

let ws = null;
let wsUrl = DEFAULT_WS_URL;
let connecting = false;
let reconnectTimer = null;
let keepaliveTimer = null;
let reconnectAttempts = 0;
let lastError = null;
let lastConnectedAt = null;
let lastPongAt = null;

// ---------------------------------------------------------------------------
// State Persistence (survives MV3 service worker restarts within a session)
// ---------------------------------------------------------------------------

async function loadConfig() {
  try {
    const stored = await chrome.storage.local.get(["wsUrl"]);
    if (typeof stored.wsUrl === "string" && stored.wsUrl.trim()) {
      wsUrl = stored.wsUrl.trim();
    }
  } catch (_) {}
}

async function restoreAgentWindows() {
  try {
    if (!chrome.storage.session) return;
    const data = await chrome.storage.session.get(["agentWindows"]);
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
  } catch (_) {}
}

async function persistAgentWindows() {
  sendJson({ type: "status", agent_windows: agentWindows.size });
  try {
    if (!chrome.storage.session) return;
    await chrome.storage.session.set({
      agentWindows: Array.from(agentWindows.entries()),
    });
  } catch (_) {}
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
    ws.send(JSON.stringify(payload));
    return true;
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
    periodInMinutes: KEEPALIVE_INTERVAL_MS / 60_000,
  });
}

function scheduleReconnect() {
  if (reconnectTimer !== null) return;
  const delay = Math.min(
    RECONNECT_MAX_MS,
    RECONNECT_BASE_MS * Math.pow(2, Math.min(reconnectAttempts, 4))
  );
  reconnectAttempts += 1;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connect();
  }, delay);
}

async function connect(force = false) {
  if (force && ws) {
    try {
      ws.onclose = null;
      ws.onerror = null;
      ws.close();
    } catch (_) {}
    ws = null;
    connecting = false;
  }
  if (connecting) return;
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
    return;
  }
  if (reconnectTimer !== null) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }

  connecting = true;
  lastError = null;
  await loadConfig();

  try {
    const socket = new WebSocket(wsUrl);
    ws = socket;

    socket.onopen = () => {
      connecting = false;
      reconnectAttempts = 0;
      lastError = null;
      lastConnectedAt = Date.now();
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
      handleSocketMessage(event.data);
    };

    socket.onerror = () => {
      lastError = `WebSocket error connecting to ${wsUrl}`;
    };

    socket.onclose = (ev) => {
      connecting = false;
      stopKeepaliveTimer();
      if (ws === socket) {
        ws = null;
      }
      if (!lastError && ev && ev.reason) {
        lastError = ev.reason;
      }
      scheduleReconnect();
    };
  } catch (err) {
    connecting = false;
    ws = null;
    lastError = err?.message || String(err);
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
    return await chrome.tabs.get(numId);
  }

  const agentId = params.agent_id ? String(params.agent_id) : null;
  if (agentId) {
    const winId = await getValidAgentWindowId(agentId);
    if (winId !== null) {
      const activeInAgent = await chrome.tabs.query({ windowId: winId, active: true });
      if (activeInAgent.length > 0) return activeInAgent[0];
      const allInAgent = await chrome.tabs.query({ windowId: winId });
      if (allInAgent.length > 0) return allInAgent[0];
    }
  }

  const active = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (active.length > 0) return active[0];
  const anyTabs = await chrome.tabs.query({});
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
      const tabs = await chrome.tabs.query(query);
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

    case "close": {
      const target = await resolveTab(params);
      await chrome.tabs.remove(target.id);
      // Eagerly prune agentWindows if removing the last tab closed the agent window
      let pruned = false;
      for (const [aid, trackedWinId] of agentWindows.entries()) {
        if (trackedWinId === target.windowId) {
          try {
            await chrome.windows.get(trackedWinId);
          } catch (_) {
            agentWindows.delete(aid);
            pruned = true;
          }
        }
      }
      if (pruned) {
        await persistAgentWindows();
      }
      return {
        action: "close",
        tab_id: String(target.id),
        window_id: target.windowId,
        closed: true,
      };
    }

    default:
      throw new Error(`Unsupported tabs action: ${action}`);
  }
}

// ---------------------------------------------------------------------------
// 2. RPC: "snapshot" (semantic | hybrid | visual + Set-of-Mark overlay)
// ---------------------------------------------------------------------------

function injectedSnapshotPass(queryStr, maxElements, viewportOnly, collectBoxes) {
  const q = (queryStr || "").toLowerCase();
  const maxEl = Number(maxElements) || 120;
  const vpOnly = Boolean(viewportOnly);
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
  let refIdx = 0;

  // Pure read-only pass (zero DOM mutations while reading layout/style)
  function walkRoot(root, ox, oy, prefix) {
    if (!root || (!q && rows.length >= maxEl)) return;
    const prevTagged = root.querySelectorAll ? root.querySelectorAll("[data-mcp-ref]") : [];
    for (const p of prevTagged) staleRefs.push(p);

    const all = root.querySelectorAll ? root.querySelectorAll("*") : [];
    for (const el of all) {
      if (!q && rows.length >= maxEl) break;
      if (el.id === "__mcp_som_overlay__") continue;

      if (el.matches && el.matches(sel)) {
        const rect = el.getBoundingClientRect();
        const view = el.ownerDocument.defaultView || window;
        const style = view.getComputedStyle(el);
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
            refMap[refIdx] = { el, ox, oy };
            toTag.push([el, String(refIdx)]);
            const tag = el.tagName.toLowerCase();
            const role =
              el.getAttribute("role") ||
              (tag === "a"
                ? "link"
                : tag === "button"
                ? "button"
                : tag === "input"
                ? el.type || "input"
                : tag);
            const label = (
              el.getAttribute("aria-label") ||
              el.innerText ||
              el.placeholder ||
              el.title ||
              el.name ||
              el.value ||
              ""
            )
              .replace(/\s+/g, " ")
              .trim()
              .slice(0, 80);
            const val =
              tag === "input" || tag === "textarea" || tag === "select"
                ? String(el.value || "").slice(0, 60)
                : "";
            const href = tag === "a" ? (el.getAttribute("href") || "").slice(0, 80) : "";
            const line = `[${refIdx}]${prefix} ${role} "${label}"${
              val ? ` val="${val}"` : ""
            }${href ? ` href="${href}"` : ""}`;

            if (!q || line.toLowerCase().includes(q)) {
              if (rows.length < maxEl) {
                rows.push(line);
                if (collectBoxes && inViewport) {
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

      if (!q && rows.length >= maxEl) break;
      if (el.shadowRoot) {
        walkRoot(el.shadowRoot, ox, oy, prefix + "(shadow)");
      }
      if (el.tagName === "IFRAME") {
        try {
          const fdoc = el.contentDocument;
          if (fdoc) {
            const fr = el.getBoundingClientRect();
            walkRoot(fdoc, ox + fr.left, oy + fr.top, prefix + "(iframe)");
          }
        } catch (_) {}
      }
    }
  }

  walkRoot(document, 0, 0, "");

  // Batched DOM write pass after all layout reads complete
  for (const p of staleRefs) p.removeAttribute("data-mcp-ref");
  for (const [el, id] of toTag) el.setAttribute("data-mcp-ref", id);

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
    boxes,
  };
}

function injectedRenderSomOverlay(boxes) {
  const existing = document.getElementById("__mcp_som_overlay__");
  if (existing) existing.remove();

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
  return boxes.length;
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
    const waitMs = Math.max(50, CAPTURE_QUOTA_WINDOW_MS - (now - captureTimestamps[0]) + 25);
    await sleepMs(waitMs);
  }
}

async function captureTabJpegBase64(tab, quality) {
  return await enqueueCapture(async () => {
    // Re-read tab state inside the serialized slot in case active status changed
    const currentTab = await chrome.tabs.get(tab.id);
    if (!currentTab.active) {
      await chrome.tabs.update(currentTab.id, { active: true });
    }
    const q = Math.max(10, Math.min(100, Number(quality) || 55));
    let lastErr = null;
    for (let attempt = 0; attempt < 4; attempt++) {
      await waitForCaptureQuotaSlot();
      try {
        const dataUrl = await chrome.tabs.captureVisibleTab(currentTab.windowId, {
          format: "jpeg",
          quality: q,
        });
        const commaIdx = dataUrl.indexOf(",");
        return commaIdx >= 0 ? dataUrl.slice(commaIdx + 1) : dataUrl;
      } catch (err) {
        lastErr = err;
        const msg = err?.message || String(err);
        if (/MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND/i.test(msg) && attempt < 3) {
          await sleepMs(550);
          continue;
        }
        throw err;
      }
    }
    throw lastErr || new Error("captureVisibleTab failed");
  });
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

async function rpcSnapshot(params = {}) {
  const tab = await resolveTab(params);
  const mode = String(params.mode || "semantic").toLowerCase();
  const query = typeof params.query === "string" ? params.query : "";
  const maxElements = Number(params.max_elements) || 120;
  const viewportOnly = Boolean(params.viewport_only);
  const diffMode = params.since === "latest";
  const quality = Number(params.quality) || 55;
  const wantScreenshot =
    mode === "hybrid" || mode === "visual" || params.include_screenshot === true;
  const wantSom = mode === "hybrid" || (params.include_screenshot === true && mode !== "visual");

  if (mode === "visual") {
    const screenshot_jpeg_b64 = await captureTabJpegBase64(tab, quality);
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

  const [{ result: snap }] = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: injectedSnapshotPass,
    args: [query, maxElements, viewportOnly, wantSom],
  });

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
    const boxes = snap?.boxes || [];
    try {
      if (wantSom && boxes.length > 0) {
        await chrome.scripting.executeScript({
          target: { tabId: tab.id },
          func: injectedRenderSomOverlay,
          args: [boxes],
        });
      }
      out.screenshot_jpeg_b64 = await captureTabJpegBase64(tab, quality);
    } finally {
      if (wantSom) {
        try {
          await chrome.scripting.executeScript({
            target: { tabId: tab.id },
            func: injectedRemoveSomOverlay,
          });
        } catch (_) {}
      }
    }
  }

  return out;
}

// ---------------------------------------------------------------------------
// 3. RPC: "act" (batched steps[] + Shadow DOM / iframe + observe)
// ---------------------------------------------------------------------------

async function injectedExecuteSteps(steps) {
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
        } catch (_) {}
      }
    }
    return null;
  }

  function resolveTarget(step) {
    if (step.ref !== undefined && step.ref !== null) {
      const refKey = Number(step.ref);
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
      const found = document.elementFromPoint(step.x, step.y);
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

  function setNativeValue(el, value) {
    const strVal = String(value ?? "");
    const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    if (el.isContentEditable) {
      el.focus();
      el.textContent = strVal;
      el.dispatchEvent(new win.Event("input", { bubbles: true, composed: true }));
      el.dispatchEvent(new win.Event("change", { bubbles: true, composed: true }));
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
    el.dispatchEvent(
      new win.Event("input", { bubbles: true, cancelable: true, composed: true })
    );
    el.dispatchEvent(
      new win.Event("change", { bubbles: true, cancelable: true, composed: true })
    );
  }

  function dispatchPointerClick(el, step, dbl = false) {
    const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
    const rect = el.getBoundingClientRect();
    const clientX = typeof step.x === "number" ? step.x : rect.left + rect.width / 2;
    const clientY = typeof step.y === "number" ? step.y : rect.top + rect.height / 2;
    const opts = {
      bubbles: true,
      cancelable: true,
      composed: true,
      view: win,
      clientX,
      clientY,
      button: 0,
      buttons: 1,
    };
    el.dispatchEvent(new win.PointerEvent("pointerover", opts));
    el.dispatchEvent(new win.MouseEvent("mouseover", opts));
    el.dispatchEvent(new win.PointerEvent("pointerdown", opts));
    el.dispatchEvent(new win.MouseEvent("mousedown", opts));
    if (typeof el.focus === "function") el.focus({ preventScroll: true });
    el.dispatchEvent(new win.PointerEvent("pointerup", { ...opts, buttons: 0 }));
    el.dispatchEvent(new win.MouseEvent("mouseup", { ...opts, buttons: 0 }));
    if (typeof el.click === "function") {
      el.click();
    } else {
      el.dispatchEvent(new win.MouseEvent("click", { ...opts, buttons: 0 }));
    }
    if (dbl) {
      el.dispatchEvent(new win.MouseEvent("dblclick", { ...opts, detail: 2, buttons: 0 }));
    }
  }

  function dispatchKey(el, key, step) {
    const target = el || document.activeElement || document.body;
    const win = (target.ownerDocument && target.ownerDocument.defaultView) || window;
    const opts = {
      key: String(key || "Enter"),
      code: step.code || String(key || "Enter"),
      bubbles: true,
      cancelable: true,
      composed: true,
      ctrlKey: Boolean(step.ctrl || step.ctrlKey),
      altKey: Boolean(step.alt || step.altKey),
      shiftKey: Boolean(step.shift || step.shiftKey),
      metaKey: Boolean(step.meta || step.metaKey),
    };
    target.dispatchEvent(new win.KeyboardEvent("keydown", opts));
    target.dispatchEvent(new win.KeyboardEvent("keypress", opts));
    target.dispatchEvent(new win.KeyboardEvent("keyup", opts));
    if (opts.key === "Enter" && target.form && typeof target.form.requestSubmit === "function") {
      target.form.requestSubmit();
    }
  }

  const results = [];

  for (let i = 0; i < steps.length; i++) {
    const step = steps[i] || {};
    const action = String(step.action || "").toLowerCase();

    try {
      if (action === "wait_ms") {
        const ms = Math.max(0, Math.min(Number(step.ms ?? step.wait_ms ?? 250), 15_000));
        await new Promise((r) => setTimeout(r, ms));
        results.push({ index: i, action, ok: true, waited_ms: ms });
        continue;
      }

      if (action === "wait_for") {
        const timeoutMs = Math.max(100, Math.min(Number(step.timeout_ms || 5_000), 20_000));
        const deadline = Date.now() + timeoutMs;
        const wantSel = step.selector || null;
        const wantText = step.text ? String(step.text).toLowerCase() : null;
        let matched = false;
        while (Date.now() <= deadline) {
          if (wantSel && deepQuerySelector(document, wantSel)) {
            matched = true;
            break;
          }
          if (wantText && (document.body?.innerText || "").toLowerCase().includes(wantText)) {
            matched = true;
            break;
          }
          await new Promise((r) => setTimeout(r, 100));
        }
        if (!matched) {
          throw new Error(`wait_for timed out after ${timeoutMs}ms`);
        }
        results.push({ index: i, action, ok: true });
        continue;
      }

      if (action === "scroll") {
        const { el } = resolveTarget(step);
        const amount = Number(step.amount ?? 500);
        const dir = String(step.direction || "").toLowerCase();
        let dx = Number(step.delta_x ?? step.dx ?? 0);
        let dy = Number(step.delta_y ?? step.dy ?? 0);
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
          scrollY: Math.round(window.scrollY),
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
        dispatchPointerClick(el, step, false);
        results.push({ index: i, action, ok: true });
      } else if (action === "double_click") {
        dispatchPointerClick(el, step, true);
        results.push({ index: i, action, ok: true });
      } else if (action === "hover") {
        const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        const rect = el.getBoundingClientRect();
        const opts = {
          bubbles: true,
          cancelable: true,
          composed: true,
          view: win,
          clientX: rect.left + rect.width / 2,
          clientY: rect.top + rect.height / 2,
        };
        el.dispatchEvent(new win.PointerEvent("pointerover", opts));
        el.dispatchEvent(new win.PointerEvent("pointerenter", { ...opts, bubbles: false }));
        el.dispatchEvent(new win.MouseEvent("mouseover", opts));
        el.dispatchEvent(new win.MouseEvent("mouseenter", { ...opts, bubbles: false }));
        el.dispatchEvent(new win.MouseEvent("mousemove", opts));
        results.push({ index: i, action, ok: true });
      } else if (action === "fill") {
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        if (typeof el.focus === "function") el.focus();
        const val = step.value ?? step.text ?? "";
        setNativeValue(el, val);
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
          setNativeValue(el, acc);
        }
        if (step.submit) {
          dispatchKey(el, "Enter", step);
        }
        results.push({ index: i, action, ok: true });
      } else if (action === "select") {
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
        setNativeValue(el, el.options[matchedIdx].value);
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

async function rpcAct(params = {}) {
  const tab = await resolveTab(params);
  const steps = Array.isArray(params.steps) && params.steps.length > 0
    ? params.steps
    : [params];

  const [{ result }] = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: injectedExecuteSteps,
    args: [steps],
  });

  const out = {
    tab_id: String(tab.id),
    window_id: tab.windowId,
    ...result,
  };

  if (params.observe === true) {
    out.snapshot = await rpcSnapshot({
      tab_id: String(tab.id),
      mode: params.observe_mode || "semantic",
      since: "latest",
      max_elements: params.max_elements || 80,
      viewport_only: params.viewport_only === true,
    });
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
    const maxChars = Number(params.max_chars) || 24_000;
    const [{ result }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: (limit) => {
        const raw = (document.body ? document.body.innerText : document.documentElement?.innerText) || "";
        const cleaned = raw.replace(/\n{3,}/g, "\n\n").trim();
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
    const [{ result }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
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
  const target = { tabId };
  await chrome.debugger.attach(target, "1.3");
  try {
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
  } finally {
    try {
      await chrome.debugger.detach(target);
    } catch (_) {}
  }
}

async function rpcEval(params = {}) {
  const expression = typeof params.expression === "string" ? params.expression : "";
  if (!expression.trim()) {
    throw new Error("eval requires a non-empty 'expression'");
  }
  const tab = await resolveTab(params);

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
    agentWindowsCount: agentWindows.size,
    agentWindows: Array.from(agentWindows.entries()).map(([agent_id, window_id]) => ({
      agent_id,
      window_id,
    })),
  };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    if (!msg || typeof msg !== "object") {
      sendResponse({ ok: false, error: "Invalid message" });
      return;
    }

    switch (msg.type) {
      case "get_status":
        sendResponse({ ok: true, status: getStatusSnapshot() });
        break;

      case "set_ws_url": {
        const next = typeof msg.wsUrl === "string" ? msg.wsUrl.trim() : "";
        if (!/^wss?:\/\/.+/i.test(next)) {
          sendResponse({ ok: false, error: "URL must start with ws:// or wss://" });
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

      case "close_agent_windows": {
        const ids = Array.from(agentWindows.values());
        let closed = 0;
        for (const winId of ids) {
          try {
            await chrome.windows.remove(winId);
            closed += 1;
          } catch (_) {}
        }
        agentWindows.clear();
        await persistAgentWindows();
        sendResponse({ ok: true, closed, status: getStatusSnapshot() });
        break;
      }

      default:
        sendResponse({ ok: false, error: `Unknown message type: ${msg.type}` });
    }
  })();
  return true;
});

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------

chrome.runtime.onInstalled.addListener(() => {
  ensureKeepaliveAlarm();
  connect();
});

chrome.runtime.onStartup.addListener(() => {
  ensureKeepaliveAlarm();
  connect();
});

(async () => {
  await restoreAgentWindows();
  ensureKeepaliveAlarm();
  await connect();
})();
