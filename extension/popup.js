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

let inputDirty = false;

wsUrlInput.addEventListener("input", () => {
  inputDirty = true;
});

function renderStatus(s) {
  if (!s) return;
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
    statusDetail.textContent =
      s.lastError || `Retrying ${s.wsUrl} (attempt ${s.reconnectAttempts || 0})`;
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
  const res = await chrome.runtime.sendMessage({ type: "close_agent_windows" });
  if (res && res.ok) renderStatus(res.status);
});

refresh();
setInterval(refresh, 2000);
