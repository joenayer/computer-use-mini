const statusDot = document.getElementById("status-dot");
const statusText = document.getElementById("status-text");
const statusDetail = document.getElementById("status-detail");
const pingMeta = document.getElementById("ping-meta");
const versionEl = document.getElementById("version");
const wsUrlInput = document.getElementById("ws-url");
const saveUrlBtn = document.getElementById("save-url");
const agentCountEl = document.getElementById("agent-count");
const reconnectBtn = document.getElementById("reconnect-btn");
const closeWindowsBtn = document.getElementById("close-windows-btn");
const openUiBtn = document.getElementById("open-ui-btn");
const reloadBridgeBtn = document.getElementById("reload-bridge-btn");

let inputDirty = false;
let lastStatus = null;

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

wsUrlInput.addEventListener("input", () => {
  inputDirty = true;
});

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
  } else if (s.connecting) {
    statusDot.classList.add("connecting");
    statusText.textContent = "Connecting...";
    statusDetail.className = "meta";
    statusDetail.textContent = s.wsUrl;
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
      ? `${s.lastError} — ${retryLine}`
      : retryLine;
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
}

async function refresh() {
  try {
    const res = await chrome.runtime.sendMessage({ type: "get_status" });
    if (res && res.ok) renderStatus(res.status);
  } catch (err) {
    statusText.textContent = "Worker asleep";
    statusDetail.className = "meta error";
    statusDetail.textContent = err?.message || String(err);
  }
}

saveUrlBtn.addEventListener("click", async () => {
  const url = wsUrlInput.value.trim();
  const res = await chrome.runtime.sendMessage({ type: "set_ws_url", wsUrl: url });
  if (res && res.ok) {
    inputDirty = false;
    renderStatus(res.status);
  } else {
    statusDetail.className = "meta error";
    statusDetail.textContent = res?.error || "Failed to save URL";
  }
});

reconnectBtn.addEventListener("click", async () => {
  reconnectBtn.disabled = true;
  try {
    const res = await chrome.runtime.sendMessage({ type: "reconnect" });
    if (res && res.ok) renderStatus(res.status);
  } finally {
    reconnectBtn.disabled = false;
  }
});

closeWindowsBtn.addEventListener("click", async () => {
  closeWindowsBtn.disabled = true;
  try {
    const res = await chrome.runtime.sendMessage({ type: "close_agent_windows" });
    if (res && res.ok) renderStatus(res.status);
  } catch (err) {
    statusDetail.className = "meta error";
    statusDetail.textContent = err?.message || String(err);
  } finally {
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
  try {
    await chrome.runtime.sendMessage({ type: "reload_extension" });
    statusText.textContent = "Reloading...";
    statusDetail.className = "meta";
    statusDetail.textContent = "Restarting bridge service worker…";
  } catch (err) {
    statusDetail.className = "meta error";
    statusDetail.textContent = err?.message || "Reload failed";
    reloadBridgeBtn.disabled = false;
  }
});

refresh();
setInterval(refresh, 1000);
