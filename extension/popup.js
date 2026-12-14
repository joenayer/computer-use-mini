const statusDot = document.getElementById("status-dot");
const statusText = document.getElementById("status-text");
const statusDetail = document.getElementById("status-detail");
const statusHint = document.getElementById("status-hint");
const pingMeta = document.getElementById("ping-meta");
const versionEl = document.getElementById("version");
const wsUrlInput = document.getElementById("ws-url");
const copyUrlBtn = document.getElementById("copy-url");
const saveUrlBtn = document.getElementById("save-url");
const agentCountEl = document.getElementById("agent-count");
const controlledCountEl = document.getElementById("controlled-count");
const controlledListEl = document.getElementById("controlled-list");
const reconnectBtn = document.getElementById("reconnect-btn");
const closeWindowsBtn = document.getElementById("close-windows-btn");
const openUiBtn = document.getElementById("open-ui-btn");
const reloadBridgeBtn = document.getElementById("reload-bridge-btn");
const currentTabIdEl = document.getElementById("current-tab-id");
const currentTabTitleEl = document.getElementById("current-tab-title");
const currentTabUrlEl = document.getElementById("current-tab-url");
const copyTabIdBtn = document.getElementById("copy-tab-id-btn");
const copyAgentPromptBtn = document.getElementById("copy-agent-prompt-btn");

let inputDirty = false;
let lastStatus = null;
let lastControlledSig = null;
let activeTabInfo = null;
let refreshInFlight = false;
let pollTimer = null;
let saveFeedbackTimer = null;
let copyFeedbackTimer = null;
let armedTakeover = null;

function clearArmedTakeover() {
  if (!armedTakeover) return;
  clearTimeout(armedTakeover.timer);
  const { btn } = armedTakeover;
  armedTakeover = null;
  if (btn && btn.isConnected) {
    btn.textContent = "Take control";
    btn.className = "primary";
    btn.removeAttribute("data-armed");
    btn.setAttribute("aria-label", "Take control");
  }
}

function armTakeoverButton(tabId, btn, durationMs = 3500) {
  clearArmedTakeover();
  const ms = Math.max(50, durationMs);
  btn.setAttribute("data-armed", "1");
  btn.className = "confirm-armed";
  btn.textContent = "Confirm takeover?";
  btn.setAttribute("aria-label", "Confirm taking control of this tab");
  const timer = setTimeout(() => {
    if (armedTakeover?.btn === btn) clearArmedTakeover();
  }, ms);
  armedTakeover = { tabId, btn, timer, until: Date.now() + ms };
}

async function copyButtonText(btn, text, origLabel, restoreClass = "") {
  try {
    await navigator.clipboard.writeText(text);
    clearTimeout(btn._copyTimer);
    btn.textContent = "Copied!";
    btn.classList.add("ok");
    if (restoreClass) btn.classList.remove(restoreClass);
    btn._copyTimer = setTimeout(() => {
      btn.textContent = origLabel;
      btn.classList.remove("ok");
      if (restoreClass) btn.classList.add(restoreClass);
    }, 1500);
  } catch (err) {
    statusDetail.className = "meta error";
    statusDetail.textContent = err?.message || "Failed to copy to clipboard";
  }
}

function formatCleanUrl(rawUrl) {
  if (!rawUrl) return "";
  try {
    const u = new URL(rawUrl);
    if (!u.origin || u.origin === "null") {
      const trimmed = String(rawUrl).trim();
      return trimmed.length > 96 ? `${trimmed.slice(0, 93)}...` : trimmed;
    }
    return `${u.origin}${u.pathname}`.replace(/\/$/, "") || rawUrl;
  } catch (_) {
    return rawUrl;
  }
}

async function refreshCurrentTab() {
  if (!currentTabIdEl || !chrome.tabs?.query) return;
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const tab = Array.isArray(tabs) && tabs.length ? tabs[0] : null;
    if (!tab || tab.id === undefined) {
      activeTabInfo = null;
      currentTabIdEl.textContent = "ID —";
      currentTabTitleEl.textContent = "No active tab";
      currentTabUrlEl.textContent = "";
      copyTabIdBtn.disabled = true;
      copyAgentPromptBtn.disabled = true;
      return;
    }
    activeTabInfo = {
      id: tab.id,
      title: (tab.title || `Tab ${tab.id}`).trim(),
      url: tab.url || "",
    };
    currentTabIdEl.textContent = `ID #${activeTabInfo.id}`;
    currentTabTitleEl.textContent = activeTabInfo.title;
    currentTabTitleEl.title = activeTabInfo.title;
    currentTabUrlEl.textContent = formatCleanUrl(activeTabInfo.url);
    currentTabUrlEl.title = activeTabInfo.url;
    copyTabIdBtn.disabled = false;
    copyAgentPromptBtn.disabled = false;
  } catch (err) {
    console.debug("[mini-mcp] popup active tab query ignored:", err?.message || err);
  }
}

async function sendControlMessage(payload) {
  try {
    const res = await chrome.runtime.sendMessage(payload);
    if (res && res.ok === false && res.error) {
      statusDetail.className = "meta error";
      statusDetail.textContent = res.error;
    }
  } catch (err) {
    statusDetail.className = "meta error";
    statusDetail.textContent = err?.message || String(err);
  }
  refresh();
}

function deriveControlCenterUrl(wsUrl) {
  try {
    const u = new URL(wsUrl || wsUrlInput.value.trim() || "ws://127.0.0.1:8790/ws/ext");
    if (!u.host || !["ws:", "wss:", "http:", "https:"].includes(u.protocol)) {
      return "http://127.0.0.1:8790/ui";
    }
    const proto = u.protocol === "wss:" || u.protocol === "https:" ? "https:" : "http:";
    return `${proto}//${u.host}/ui`;
  } catch (_) {
    return "http://127.0.0.1:8790/ui";
  }
}

function extractBridgeHost(wsUrl) {
  try {
    const u = new URL(wsUrl || wsUrlInput.value.trim() || "ws://127.0.0.1:8790/ws/ext");
    return u.host || "127.0.0.1:8790";
  } catch (_) {
    return "127.0.0.1:8790";
  }
}

function setStatusHint(message) {
  if (!statusHint) return;
  if (message) {
    statusHint.textContent = message;
    statusHint.hidden = false;
  } else {
    statusHint.textContent = "";
    statusHint.hidden = true;
  }
}

wsUrlInput.addEventListener("input", () => {
  inputDirty = true;
});
wsUrlInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    saveUrlBtn.click();
  }
});

function renderControlledTabs(tabs) {
  const list = Array.isArray(tabs) ? tabs : [];
  const sig = JSON.stringify(list.map((t) => [t.tabId, t.title, t.mode, t.handoffId || ""]));
  if (sig === lastControlledSig) return;
  lastControlledSig = sig;
  const prevArmedTabId = armedTakeover ? armedTakeover.tabId : null;
  const prevArmedUntil = armedTakeover ? armedTakeover.until : 0;
  clearArmedTakeover();
  controlledCountEl.textContent = String(list.length);
  controlledListEl.textContent = "";

  if (!list.length) {
    const empty = document.createElement("div");
    empty.className = "empty-note";
    empty.textContent = "No tabs currently controlled by an agent.";
    controlledListEl.appendChild(empty);
    return;
  }

  for (const t of list) {
    const item = document.createElement("div");
    item.className = "tab-item";

    const head = document.createElement("div");
    head.className = "tab-head";

    const title = document.createElement("span");
    title.className = "tab-title";
    title.title = t.url || t.title;
    title.textContent = t.title || `Tab ${t.tabId}`;

    const badge = document.createElement("span");
    badge.className = t.mode === "user_control" ? "tab-badge user" : "tab-badge";
    badge.textContent =
      t.mode === "user_control"
        ? "In control"
        : t.mode === "needs_help"
          ? "Needs help"
          : "Working";

    head.appendChild(title);
    head.appendChild(badge);
    item.appendChild(head);

    const actions = document.createElement("div");
    actions.className = "tab-actions";

    const toggleBtn = document.createElement("button");
    if (t.mode === "user_control") {
      toggleBtn.className = "ok";
      toggleBtn.textContent = "Done";
      toggleBtn.addEventListener("click", () => {
        sendControlMessage({ type: "mini_control", tabId: t.tabId, action: "done" });
      });
    } else if (t.mode === "needs_help" && t.handoffId) {
      toggleBtn.className = "ok";
      toggleBtn.textContent = "Approve & Resume";
      toggleBtn.addEventListener("click", () => {
        sendControlMessage({
          type: "mini_control",
          tabId: t.tabId,
          action: "handoff_resolve",
          id: t.handoffId,
          approved: true,
        });
      });
    } else {
      toggleBtn.className = "primary";
      toggleBtn.textContent = "Take control";
      toggleBtn.setAttribute("aria-label", "Take control");
      toggleBtn.addEventListener("click", () => {
        if (toggleBtn.getAttribute("data-armed") === "1") {
          clearArmedTakeover();
          sendControlMessage({ type: "mini_control", tabId: t.tabId, action: "take_control" });
          return;
        }
        armTakeoverButton(t.tabId, toggleBtn, 3500);
      });
      toggleBtn.addEventListener("blur", () => {
        if (armedTakeover?.btn === toggleBtn) clearArmedTakeover();
      });
      if (prevArmedTabId !== null && t.tabId === prevArmedTabId && prevArmedUntil > Date.now()) {
        armTakeoverButton(t.tabId, toggleBtn, prevArmedUntil - Date.now());
      }
    }

    const copyIdBtn = document.createElement("button");
    copyIdBtn.type = "button";
    copyIdBtn.textContent = "Copy ID";
    copyIdBtn.setAttribute("aria-label", `Copy tab ID ${t.tabId}`);
    copyIdBtn.addEventListener("click", () => {
      copyButtonText(copyIdBtn, String(t.tabId), "Copy ID");
    });

    const focusBtn = document.createElement("button");
    focusBtn.type = "button";
    focusBtn.textContent = "Focus";
    focusBtn.addEventListener("click", async () => {
      try {
        const tab = await chrome.tabs.update(t.tabId, { active: true });
        if (tab && tab.windowId !== undefined) {
          await chrome.windows.update(tab.windowId, { focused: true });
        }
      } catch (err) {
        console.debug("[mini-mcp] popup focus tab ignored:", err?.message || err);
      }
    });

    const detachBtn = document.createElement("button");
    detachBtn.type = "button";
    detachBtn.className = "danger";
    detachBtn.textContent = "Detach";
    detachBtn.addEventListener("click", () => {
      sendControlMessage({ type: "mini_control", tabId: t.tabId, action: "disconnect" });
    });

    actions.appendChild(toggleBtn);
    actions.appendChild(copyIdBtn);
    actions.appendChild(focusBtn);
    actions.appendChild(detachBtn);
    item.appendChild(actions);
    controlledListEl.appendChild(item);
  }
}

function renderStatus(s) {
  if (!s) return;
  lastStatus = s;
  if (s.version) versionEl.textContent = `v${s.version}`;

  statusDot.className = "dot";
  if (s.connected) {
    statusDot.classList.add("connected");
    statusText.textContent = "Connected";
    statusDetail.className = "meta";
    statusDetail.textContent = s.wsUrl;
    setStatusHint("");
  } else if (s.connecting) {
    statusDot.classList.add("connecting");
    const elapsedSecs = s.connectingSince
      ? Math.max(0, Math.floor((Date.now() - s.connectingSince) / 1000))
      : 0;
    statusText.textContent =
      elapsedSecs >= 3 ? `Connecting (${elapsedSecs}s)...` : "Connecting...";
    if (s.handshakeTimeouts > 0 && s.lastError) {
      statusDetail.className = "meta error";
      statusDetail.textContent = s.lastError;
      setStatusHint(`Check that computer-use-mini is running on ${extractBridgeHost(s.wsUrl)}.`);
    } else {
      statusDetail.className = "meta";
      statusDetail.textContent = s.wsUrl;
      setStatusHint("");
    }
  } else {
    statusText.textContent = "Disconnected";
    statusDetail.className = s.lastError ? "meta error" : "meta";
    const retrySecs = s.nextRetryAt
      ? Math.max(0, Math.ceil((s.nextRetryAt - Date.now()) / 1000))
      : null;
    const retryLine =
      retrySecs !== null
        ? `Retrying in ${retrySecs}s · attempt ${s.reconnectAttempts || 0}`
        : `Retrying ${s.wsUrl} · attempt ${s.reconnectAttempts || 0}`;
    statusDetail.textContent = s.lastError
      ? `${s.lastError} (${retryLine})`
      : retryLine;
    setStatusHint(`Check that computer-use-mini is running on ${extractBridgeHost(s.wsUrl)}.`);
  }

  pingMeta.textContent = s.lastPongAt
    ? `pong ${Math.max(0, Math.round((Date.now() - s.lastPongAt) / 1000))}s ago`
    : "";

  if (!inputDirty && s.wsUrl) {
    wsUrlInput.value = s.wsUrl;
  }

  const count = Number(s.agentWindowsCount || 0);
  agentCountEl.textContent = String(count);
  closeWindowsBtn.disabled = count === 0;

  renderControlledTabs(s.controlledTabs);
}

async function refresh() {
  if (refreshInFlight) return;
  refreshInFlight = true;
  try {
    const [res] = await Promise.all([
      chrome.runtime.sendMessage({ type: "get_status" }),
      refreshCurrentTab(),
    ]);
    if (res && res.ok) renderStatus(res.status);
  } catch (err) {
    statusText.textContent = "Worker asleep";
    statusDetail.className = "meta error";
    statusDetail.textContent = err?.message || String(err);
  } finally {
    refreshInFlight = false;
  }
}

copyTabIdBtn?.addEventListener("click", () => {
  if (!activeTabInfo) return;
  copyButtonText(copyTabIdBtn, String(activeTabInfo.id), "Copy Tab ID");
});

copyAgentPromptBtn?.addEventListener("click", () => {
  if (!activeTabInfo) return;
  const prompt = `Work on Chrome tab_id ${activeTabInfo.id} ("${activeTabInfo.title}" — ${activeTabInfo.url}): `;
  copyButtonText(copyAgentPromptBtn, prompt, "Copy for Agent", "primary");
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && armedTakeover) {
    e.preventDefault();
    e.stopPropagation();
    clearArmedTakeover();
  }
});

copyUrlBtn.addEventListener("click", async () => {
  const url = wsUrlInput.value.trim() || lastStatus?.wsUrl || "ws://127.0.0.1:8790/ws/ext";
  clearTimeout(copyFeedbackTimer);
  try {
    await navigator.clipboard.writeText(url);
    copyUrlBtn.textContent = "Copied";
    copyUrlBtn.classList.add("ok");
    copyFeedbackTimer = setTimeout(() => {
      copyUrlBtn.textContent = "Copy";
      copyUrlBtn.classList.remove("ok");
    }, 1500);
  } catch (err) {
    statusDetail.className = "meta error";
    statusDetail.textContent = err?.message || "Failed to copy URL";
  }
});

saveUrlBtn.addEventListener("click", async () => {
  const url = wsUrlInput.value.trim();
  clearTimeout(saveFeedbackTimer);
  saveUrlBtn.disabled = true;
  saveUrlBtn.classList.remove("ok");
  saveUrlBtn.classList.add("primary");
  saveUrlBtn.textContent = "Saving...";
  try {
    const res = await chrome.runtime.sendMessage({ type: "set_ws_url", wsUrl: url });
    if (res && res.ok) {
      inputDirty = false;
      renderStatus(res.status);
      saveUrlBtn.textContent = "Saved";
      saveUrlBtn.classList.remove("primary");
      saveUrlBtn.classList.add("ok");
      saveFeedbackTimer = setTimeout(() => {
        saveUrlBtn.textContent = "Save";
        saveUrlBtn.classList.remove("ok");
        saveUrlBtn.classList.add("primary");
      }, 1500);
    } else {
      statusDetail.className = "meta error";
      statusDetail.textContent = res?.error || "Failed to save URL";
      saveUrlBtn.textContent = "Save";
    }
  } catch (err) {
    statusDetail.className = "meta error";
    statusDetail.textContent = err?.message || "Failed to save URL";
    saveUrlBtn.textContent = "Save";
  } finally {
    saveUrlBtn.disabled = false;
  }
});

reconnectBtn.addEventListener("click", async () => {
  reconnectBtn.disabled = true;
  reconnectBtn.textContent = "Reconnecting...";
  try {
    const res = await chrome.runtime.sendMessage({ type: "reconnect" });
    if (res && res.ok) renderStatus(res.status);
  } finally {
    reconnectBtn.textContent = "Reconnect";
    reconnectBtn.disabled = false;
  }
});

closeWindowsBtn.addEventListener("click", async () => {
  closeWindowsBtn.disabled = true;
  closeWindowsBtn.textContent = "Closing...";
  try {
    const res = await chrome.runtime.sendMessage({ type: "close_agent_windows" });
    if (res && res.ok) renderStatus(res.status);
  } catch (err) {
    statusDetail.className = "meta error";
    statusDetail.textContent = err?.message || String(err);
  } finally {
    closeWindowsBtn.textContent = "Close Agent Windows";
    closeWindowsBtn.disabled = Number(agentCountEl.textContent || 0) === 0;
  }
});

openUiBtn.addEventListener("click", async () => {
  const uiUrl = deriveControlCenterUrl(lastStatus?.wsUrl || wsUrlInput.value.trim());
  try {
    const tabs = await chrome.tabs.query({});
    const existing = tabs.find(
      (t) =>
        typeof t.url === "string" &&
        (t.url === uiUrl || t.url.startsWith(`${uiUrl}?`) || t.url.startsWith(`${uiUrl}#`))
    );
    if (existing && existing.id !== undefined) {
      await chrome.tabs.update(existing.id, { active: true });
      if (existing.windowId !== undefined) {
        await chrome.windows.update(existing.windowId, { focused: true });
      }
    } else {
      await chrome.tabs.create({ url: uiUrl });
    }
  } catch (err) {
    statusDetail.className = "meta error";
    statusDetail.textContent = err?.message || "Failed to open Control Center";
  }
});

reloadBridgeBtn.addEventListener("click", async () => {
  reloadBridgeBtn.disabled = true;
  reloadBridgeBtn.textContent = "Reloading...";
  try {
    await chrome.runtime.sendMessage({ type: "reload_extension" });
    statusText.textContent = "Reloading...";
    statusDetail.className = "meta";
    statusDetail.textContent = "Restarting bridge service worker...";
    setStatusHint("");
  } catch (err) {
    statusDetail.className = "meta error";
    statusDetail.textContent = err?.message || "Reload failed";
    reloadBridgeBtn.textContent = "Reload Bridge";
    reloadBridgeBtn.disabled = false;
  }
});

function startPolling() {
  if (pollTimer !== null || document.hidden) return;
  pollTimer = setInterval(() => {
    if (!document.hidden) refresh();
  }, 1000);
}

function stopPolling() {
  if (pollTimer !== null) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    stopPolling();
  } else {
    refresh();
    startPolling();
  }
});

refresh();
startPolling();
