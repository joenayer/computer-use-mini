// Agent tab groups, visual cursor/border overlay, pause/take-control lifecycle, and tab cleanup.

import {
  activeDialogs,
  activeHandoffs,
  agentTabGroups,
  closingTabIds,
  debuggerAttachedTabs,
  debuggerLeases,
  disconnectedTabs,
  hexToChromeGroupColor,
  lastSnapshots,
  logIgnored,
  pausedTabs,
  pendingDebuggerAttaches,
  pendingSomCleanup,
  persistSessionControlState,
  releasingTabs,
  tabVisualEpoch,
  tabVisualMeta,
} from "./state.js";
import { sendJson } from "./transport.js";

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
      .frame { position:fixed; inset:0; pointer-events:none; }
      .dock {
        position:fixed; bottom:18px; left:50%; transform:translateX(-50%);
        pointer-events:auto; font-family:-apple-system,BlinkMacSystemFont,'DM Sans','Segoe UI',system-ui,sans-serif;
        background:#141413; color:#F5F3EE; border:1px solid #2C2C2A; border-radius:999px;
        box-shadow:0 10px 30px rgba(20,20,19,.32), 0 1px 0 rgba(245,243,238,.06) inset;
        display:flex; align-items:center; gap:10px; padding:7px 10px 7px 14px;
        max-width:min(560px, calc(100vw - 32px)); box-sizing:border-box;
        transition:border-color 180ms ease;
      }
      .dock.card { border-radius:14px; flex-direction:column; align-items:stretch; padding:12px 14px; gap:8px; min-width:340px; }
      .row { display:flex; align-items:center; justify-content:space-between; gap:10px; }
      .left { display:flex; align-items:center; gap:8px; min-width:0; }
      .dot { width:8px; height:8px; border-radius:50%; flex:none; }
      .dot.pulse { animation:miniPulse 1.6s ease-in-out infinite; }
      @keyframes miniPulse { 0%,100% { opacity:1; transform:scale(1); } 50% { opacity:.45; transform:scale(.82); } }
      @media (prefers-reduced-motion: reduce) { .dot.pulse { animation:none; } button:active { transform:none; } }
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
  const prevMeta = tabVisualMeta.get(tab.id);
  let assignedGroupId = prevMeta?.groupId ?? null;
  try {
    if (visual.enabled && visual.show_tab_groups && chrome.tabs && chrome.tabs.group && chrome.tabGroups) {
      const key = `${visual.id || "primary"}:${tab.windowId}`;
      const existingGroupId = agentTabGroups.get(key);
      const alreadyInGroup =
        typeof existingGroupId === "number" &&
        (tab.groupId === existingGroupId || (tab.groupId === undefined && prevMeta?.groupId === existingGroupId));
      const sameGroupMeta =
        alreadyInGroup &&
        prevMeta?.groupId === existingGroupId &&
        prevMeta?.visual?.name === visual.name &&
        prevMeta?.visual?.color === visual.color;

      if (sameGroupMeta) {
        assignedGroupId = existingGroupId;
      } else {
        let groupId = alreadyInGroup ? existingGroupId : null;
        if (groupId === null && typeof existingGroupId === "number") {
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
    }
  } catch (err) { logIgnored("applyVisualIndicator.tabGroup", err); }
  if ((tabVisualEpoch.get(tab.id) || 0) !== epoch || disconnectedTabs.has(tab.id) || closingTabIds.has(tab.id)) {
    if (typeof assignedGroupId === "number") {
      try { await chrome.tabs.ungroup(tab.id); } catch (err) { logIgnored("applyVisualIndicator.ungroup", err); }
      await pruneEmptyTabGroup(assignedGroupId);
    }
    return;
  }
  const u = String(tab.url || "");
  const control = buildControlState(tab.id);
  const controlKey = `${control.mode}:${control.handoffId || ""}:${control.agentName || ""}`;
  const visualKey = `${Boolean(visual.enabled)}:${visual.show_border !== false}:${visual.name || ""}:${visual.color || ""}`;
  const stateChanged =
    !prevMeta ||
    prevMeta.groupId !== assignedGroupId ||
    prevMeta.visual?.id !== visual.id ||
    prevMeta.visual?.name !== visual.name ||
    prevMeta.visual?.color !== visual.color ||
    prevMeta.visual?.enabled !== visual.enabled;
  const overlayUnchanged =
    point === null &&
    prevMeta &&
    prevMeta.lastUrl === u &&
    prevMeta.lastControlKey === controlKey &&
    prevMeta.lastVisualKey === visualKey;

  tabVisualMeta.set(tab.id, {
    visual,
    groupId: assignedGroupId,
    lastUrl: u,
    lastControlKey: controlKey,
    lastVisualKey: visualKey,
  });
  if (stateChanged) {
    persistSessionControlState();
  }
  if (overlayUnchanged) return;
  try {
    if (u.startsWith("http://") || u.startsWith("https://")) {
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: injectedUpdateVisualIndicator,
        args: [visual, point, control],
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

export function registerVisualListeners() {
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
}

export {
  pauseTabForHuman,
  resumeTabForAgent,
  releaseAllOverlaysOnDisconnect,
  pruneEmptyTabGroup,
  cleanupTabVisualsAndDebugger,
  disconnectAgentFromTab,
  waitIfTabPaused,
  refreshTabOverlay,
  applyVisualIndicator,
  getControlledTabsSnapshot,
};
