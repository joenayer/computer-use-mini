// Agent tab groups, visual cursor/border overlay, 3-state favicon badge, pause/take-control lifecycle, and tab cleanup.

import {
  activeDialogs, activeHandoffs, agentOpenedTabs, agentTabGroups, closingTabIds, debuggerAttachedTabs,
  disconnectedTabs, hexToChromeGroupColor, lastSnapshots, logIgnored, pausedTabs,
  pendingSomCleanup, persistSessionControlState, releasingTabs, tabVisualEpoch, tabVisualMeta,
} from "./state.js";
import { sendJson } from "./transport.js";

function buildControlState(tabId) {
  const handoff = activeHandoffs.get(tabId);
  if (handoff) return { mode: "needs_help", handoffId: handoff.id, agentName: handoff.agent_id || "Agent", message: handoff.message || "Agent needs your help on this tab." };
  return pausedTabs.has(tabId) ? { mode: "user_control" } : { mode: "working" };
}

function pauseTabForHuman(tabId) {
  if (pausedTabs.has(tabId)) return;
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  promise.catch(() => {});
  pausedTabs.set(tabId, { promise, resolve, reject });
}

function resumeTabForAgent(tabId) {
  const entry = pausedTabs.get(tabId);
  if (entry) { pausedTabs.delete(tabId); entry.resolve(); }
}

function injectedCleanupVisuals(removeSom = false) {
  try { window.__mcpVisualAbort?.abort(); } catch (_err) { /* abort controller already closed */ }
  delete window.__mcpVisualAbort;
  document.getElementById("__mini_mcp_ind__")?.remove();
  if (removeSom) document.getElementById("__mcp_som_overlay__")?.remove();
}

function runCleanupScript(tabId, removeSom, scope) {
  try {
    return chrome.scripting.executeScript({ target: { tabId }, func: injectedCleanupVisuals, args: [removeSom] }).catch((err) => logIgnored(scope, err));
  } catch (err) { logIgnored(scope, err); return Promise.resolve(); }
}

function removeGroupFromMap(groupId) {
  let changed = false;
  for (const [k, gid] of agentTabGroups.entries()) {
    if (gid === groupId) { agentTabGroups.delete(k); changed = true; }
  }
  if (changed) persistSessionControlState();
}

async function pruneEmptyTabGroup(groupId) {
  if (typeof groupId !== "number" || !chrome.tabs) return;
  let remaining = [];
  try { remaining = await chrome.tabs.query({ groupId }); } catch (_) { remaining = []; }
  if (!remaining?.length) removeGroupFromMap(groupId);
}

async function ungroupAndPrune(tabId, groupId, scope) {
  if (typeof groupId !== "number" || !chrome.tabs?.ungroup) return;
  try { await chrome.tabs.ungroup(tabId); } catch (err) { logIgnored(scope, err); }
  await pruneEmptyTabGroup(groupId);
}

function releaseAllOverlaysOnDisconnect() {
  const tabIds = new Set([...tabVisualMeta.keys(), ...pausedTabs.keys(), ...activeHandoffs.keys()]);
  for (const tabId of tabIds) tabVisualEpoch.set(tabId, (tabVisualEpoch.get(tabId) || 0) + 1);
  for (const [tabId, paused] of pausedTabs.entries()) {
    pausedTabs.delete(tabId);
    try { paused.reject(new Error("Daemon disconnected")); } catch (err) { logIgnored("disconnect.rejectPaused", err); }
  }
  activeHandoffs.clear();
  tabVisualMeta.clear();
  persistSessionControlState();
  for (const dTabId of Array.from(debuggerAttachedTabs)) {
    debuggerAttachedTabs.delete(dTabId);
    try { chrome.debugger.detach({ tabId: dTabId }).catch(() => {}); } catch (err) { logIgnored("disconnect.debuggerDetach", err); }
  }
  for (const tabId of tabIds) runCleanupScript(tabId, false, "disconnect.removeOverlay");
}

async function cleanupTabVisualsAndDebugger(tabId, { ungroup = true, markDisconnected = false } = {}) {
  tabVisualEpoch.set(tabId, (tabVisualEpoch.get(tabId) || 0) + 1);
  const prevGroupId = tabVisualMeta.get(tabId)?.groupId ?? null;
  // Delete tabVisualMeta BEFORE ungrouping so onUpdated (groupId === -1) won't misclassify agent release.
  const hadVisualMeta = tabVisualMeta.delete(tabId);
  lastSnapshots.delete(String(tabId));
  pendingSomCleanup.delete(tabId);
  if (markDisconnected) disconnectedTabs.add(tabId);
  else {
    disconnectedTabs.delete(tabId);
    if (ungroup) { releasingTabs.add(tabId); setTimeout(() => releasingTabs.delete(tabId), 500); }
  }
  const paused = pausedTabs.get(tabId);
  if (paused) { pausedTabs.delete(tabId); paused.reject(new Error(markDisconnected ? "Browser control was paused by the user." : "Agent released this tab")); }
  const handoff = activeHandoffs.get(tabId);
  if (handoff) {
    activeHandoffs.delete(tabId);
    sendJson({ type: "handoff_resolve", id: handoff.id, approved: false, reply: markDisconnected ? "User disconnected tab" : "Agent released tab" });
  }
  if (hadVisualMeta || handoff) persistSessionControlState();
  if (debuggerAttachedTabs.has(tabId)) {
    debuggerAttachedTabs.delete(tabId);
    try { await chrome.debugger.detach({ tabId }); } catch (err) { logIgnored("releaseTab.debuggerDetach", err); }
  }
  if (ungroup) await ungroupAndPrune(tabId, prevGroupId, "releaseTab.ungroup");
  await runCleanupScript(tabId, true, "releaseTab.removeOverlay");
  return prevGroupId;
}

const disconnectAgentFromTab = (tabId, ungroup = true) => cleanupTabVisualsAndDebugger(tabId, { ungroup, markDisconnected: true });

async function waitIfTabPaused(tabId) {
  if (disconnectedTabs.has(tabId)) throw new Error("Browser control was paused by the user.");
  const paused = pausedTabs.get(tabId);
  if (paused) {
    await paused.promise;
    if (disconnectedTabs.has(tabId)) throw new Error("Browser control was paused by the user.");
  }
}

async function refreshTabOverlay(tabId) {
  let tab;
  try { tab = await chrome.tabs.get(tabId); } catch (_) { return; }
  const u = String(tab.url || "");
  if (!u.startsWith("http://") && !u.startsWith("https://")) return;
  const meta = tabVisualMeta.get(tabId);
  const handoff = activeHandoffs.get(tabId);
  const visual = meta?.visual || (handoff ? { enabled: true, show_border: true, show_cursor: false, name: handoff.agent_id || "Agent", color: "#E84A27" } : null);
  if (!visual) { await runCleanupScript(tabId, false, "refreshTabOverlay"); return; }
  try {
    await chrome.scripting.executeScript({ target: { tabId }, func: injectedUpdateVisualIndicator, args: [visual, null, buildControlState(tabId)] });
  } catch (err) { logIgnored("refreshTabOverlay", err); }
}

function injectedUpdateVisualIndicator(visual, point, control) {
  const ID = "__mini_mcp_ind__", VER = "7";
  const mode = control?.mode || "working";
  if (mode === "remove" || (!visual && mode === "working") || (visual && !visual.enabled && mode === "working")) {
    try { window.__mcpVisualAbort?.abort(); } catch (_err) { /* abort controller already closed */ }
    delete window.__mcpVisualAbort;
    document.getElementById(ID)?.remove();
    return;
  }

  const accent = mode === "user_control" ? "#15803D" : mode === "needs_help" ? "#E84A27"
    : (typeof visual?.color === "string" && /^#[0-9a-f]{6}$/i.test(visual.color) ? visual.color : "#E84A27");
  const name = String(control?.agentName || visual?.name || "Agent").slice(0, 28);
  const showBorder = mode !== "working" || visual?.show_border !== false;
  const sendControl = (payload) => { try { chrome.runtime.sendMessage({ type: "mini_control", ...payload }); } catch (_err) { /* extension context invalidated */ } };
  const mk = (tag, cls, text, opts) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    if (opts?.bg) n.style.background = opts.bg;
    if (opts?.title) n.title = opts.title;
    if (opts?.aria) n.setAttribute("aria-label", opts.aria);
    if (opts?.onClick) n.addEventListener("click", (e) => { e.stopPropagation(); opts.onClick(e); }, { signal: window.__mcpVisualAbort?.signal });
    return n;
  };

  let host = document.getElementById(ID);
  if (host && (host.getAttribute("data-mini-v") !== VER || !window.__mcpVisualAbort || window.__mcpVisualAbort.signal.aborted)) {
    try { window.__mcpVisualAbort?.abort(); } catch (_err) { /* abort controller already closed */ }
    host.remove();
    host = null;
  }

  if (!host) {
    try { window.__mcpVisualAbort?.abort(); } catch (_err) { /* abort controller already closed */ }
    const ac = new AbortController();
    window.__mcpVisualAbort = ac;
    const { signal } = ac;
    const CONFIRM_MS = 3500;
    let confirmTimer = null;
    signal.addEventListener("abort", () => {
      if (confirmTimer !== null) { clearTimeout(confirmTimer); confirmTimer = null; }
      if (window.__mcpCursorRaf) { cancelAnimationFrame(window.__mcpCursorRaf); delete window.__mcpCursorRaf; }
      delete window.__mcpCursorPos;
      document.getElementById(ID)?.remove();
      document.querySelectorAll('link[data-mcp-favicon="1"]').forEach((n) => n.remove());
      if (Array.isArray(window.__mcpOrigFavicon)) {
        for (const { el, href, type } of window.__mcpOrigFavicon) {
          if (!el?.isConnected) continue;
          if (href === null) el.removeAttribute("href"); else el.setAttribute("href", href);
          if (type === null) el.removeAttribute("type"); else el.setAttribute("type", type);
        }
        delete window.__mcpOrigFavicon;
      }
    }, { once: true });

    host = document.createElement("div");
    host.id = ID;
    host.setAttribute("data-mini-v", VER);
    host.style.cssText = "position:fixed;inset:0;pointer-events:none;z-index:2147483646;overflow:hidden;";
    const shadow = host.attachShadow({ mode: "open" });
    const style = document.createElement("style");
    style.textContent = [
      ":host{all:initial}.shield,.frame,.cursor-layer{position:fixed;inset:0;pointer-events:none}",
      ".shield{background:transparent;transition:background 160ms ease}.shield.active{pointer-events:auto;cursor:pointer;background:rgba(20,20,19,.035)}.shield.active.armed{background:rgba(245,158,11,.06)}",
      ".dock{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);pointer-events:auto;font-family:-apple-system,BlinkMacSystemFont,'DM Sans','Segoe UI',system-ui,sans-serif;background:#141413;color:#F5F3EE;border:1px solid #2C2C2A;border-radius:999px;box-shadow:0 10px 30px rgba(20,20,19,.32),0 1px 0 rgba(245,243,238,.06) inset;display:flex;align-items:center;gap:10px;padding:7px 10px 7px 14px;max-width:min(560px,calc(100vw - 32px));box-sizing:border-box;transition:border-color 180ms ease,box-shadow 180ms ease}",
      ".dock.armed{border-color:#F59E0B;box-shadow:0 10px 30px rgba(245,158,11,.25),0 0 0 1px rgba(245,158,11,.45)}",
      ".dock.card{border-radius:14px;flex-direction:column;align-items:stretch;padding:12px 14px;gap:8px;min-width:340px}",
      ".row,.left,.actions{display:flex;align-items:center;gap:8px}.row{justify-content:space-between;gap:10px}.left{min-width:0}.actions{gap:6px;flex:none}",
      ".dot{width:8px;height:8px;border-radius:50%;flex:none}.dot.pulse{animation:miniPulse 1.6s ease-in-out infinite}",
      "@keyframes miniPulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.45;transform:scale(.82)}}@media(prefers-reduced-motion:reduce){.dot.pulse{animation:none}button:active{transform:none}}",
      ".title{font-size:12.5px;font-weight:600;letter-spacing:-.01em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:#F5F3EE}.sub{font-size:11.5px;color:#A8A49C;white-space:nowrap}.msg{font-size:12.5px;line-height:1.4;color:#EDEAE2;word-break:break-word}",
      "button{appearance:none;border:1px solid transparent;border-radius:999px;cursor:pointer;padding:6px 12px;font:600 11.5px/1 -apple-system,BlinkMacSystemFont,'DM Sans','Segoe UI',system-ui,sans-serif;transition:background 120ms ease,border-color 120ms ease,transform 80ms ease}button:active{transform:scale(.97)}",
      ".btn-ghost{background:#232321;color:#F5F3EE;border-color:#383835}.btn-ghost:hover{background:#2E2E2B}.btn-done{background:#E84A27;color:#F5F3EE}.btn-done:hover{background:#D13E1D}.btn-done.green{background:#15803D}.btn-done.green:hover{background:#166534}.btn-x{background:transparent;color:#A8A49C;padding:5px 7px;font-size:14px;line-height:1}.btn-x:hover{color:#F5F3EE;background:#232321}",
      ".inp{flex:1;min-width:0;background:#1D1D1B;color:#F5F3EE;border:1px solid #383835;border-radius:8px;padding:6px 10px;font:400 12px/1.3 -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;outline:none}.inp:focus{border-color:#E84A27}",
      ".cur{position:fixed;top:0;left:0;will-change:transform;pointer-events:none}.cur svg{filter:drop-shadow(0 2px 6px rgba(0,0,0,.45))}.cur-tag{position:absolute;left:16px;top:16px;background:#141413;color:#F5F3EE;padding:2px 6px;border-radius:6px;font:600 10px/1.1 system-ui,sans-serif;white-space:nowrap;box-shadow:0 2px 8px rgba(0,0,0,.35);border:1px solid transparent}",
      ".ring{position:fixed;width:20px;height:20px;border-radius:50%;border:2px solid transparent;opacity:.9;transform:scale(.4);transition:transform 320ms ease-out,opacity 320ms ease-out;pointer-events:none}",
    ].join("");

    const setArmedUi = (armed) => {
      host.setAttribute("data-takeover-armed", armed ? "1" : "0");
      const sh = shadow.querySelector(".shield"), dk = shadow.querySelector(".dock");
      if (sh && host.getAttribute("data-shield-active") === "1") {
        sh.className = armed ? "shield active armed" : "shield active";
        sh.title = armed ? "Click again now to confirm takeover" : "Agent is active — click twice to take over";
      }
      if (!dk || dk.getAttribute("data-mode") !== "working") return;
      dk.className = armed ? "dock armed" : "dock";
      dk.style.borderColor = armed ? "#F59E0B" : "#2C2C2A";
      const sub = dk.querySelector(".sub"), takeBtn = dk.querySelector("[data-mini-takeover]");
      if (sub) sub.textContent = armed ? "Agent is active — click again within 3.5s to take over" : "Working · click twice or Esc ×2 to take over";
      if (takeBtn) { takeBtn.textContent = armed ? "Take Over" : "Take control"; takeBtn.className = armed ? "btn-done" : "btn-ghost"; }
    };
    const disarmTakeover = () => {
      if (confirmTimer !== null) { clearTimeout(confirmTimer); confirmTimer = null; }
      if (host.getAttribute("data-takeover-armed") === "1") setArmedUi(false);
    };
    const armTakeover = () => {
      if (host.getAttribute("data-shield-active") !== "1") return;
      if (confirmTimer !== null) clearTimeout(confirmTimer);
      setArmedUi(true);
      confirmTimer = setTimeout(() => { confirmTimer = null; setArmedUi(false); }, CONFIRM_MS);
    };
    host.__mcpDisarmTakeover = disarmTakeover;

    const shield = mk("div", "shield", undefined, { title: "Agent is active — click twice to take over" });
    for (const ev of ["pointerdown", "mousedown", "mouseup", "auxclick", "dblclick"]) {
      shield.addEventListener(ev, (e) => { if (e.isTrusted) { e.preventDefault(); e.stopPropagation(); } }, { signal });
    }
    shield.addEventListener("click", (e) => {
      if (!e.isTrusted) return;
      e.preventDefault();
      e.stopPropagation();
      if (host.getAttribute("data-takeover-armed") === "1") {
        disarmTakeover();
        sendControl({ action: "take_control" });
      } else {
        armTakeover();
      }
    }, { signal });

    const dock = mk("div", "dock");
    dock.setAttribute("role", "status");
    dock.setAttribute("aria-live", "polite");
    shadow.append(style, shield, mk("div", "frame"), mk("div", "cursor-layer"), dock);
    document.documentElement.appendChild(host);

    let lastEscAt = 0;
    const onDoubleEscape = (e) => {
      if (!e.isTrusted || e.repeat || e.key !== "Escape") return;
      const h = document.getElementById(ID);
      if (!h || h.getAttribute("data-shield-active") !== "1") return;
      const now = Date.now();
      if (now - lastEscAt <= 450) {
        lastEscAt = 0;
        e.preventDefault();
        e.stopImmediatePropagation();
        disarmTakeover();
        sendControl({ action: "take_control" });
      } else {
        lastEscAt = now;
      }
    };
    window.addEventListener("keydown", onDoubleEscape, { capture: true, passive: false, signal });

    const guardHumanInput = (e) => {
      if (!e.isTrusted) return;
      const h = document.getElementById(ID);
      if (!h || h.getAttribute("data-shield-active") !== "1") return;
      if (typeof e.composedPath === "function" && e.composedPath().some((n) => n?.classList?.contains("dock"))) return;
      e.preventDefault();
      e.stopImmediatePropagation();
    };
    for (const ev of ["keydown", "keyup", "keypress", "wheel", "contextmenu"]) {
      window.addEventListener(ev, guardHumanInput, { capture: true, passive: false, signal });
    }
  }

  const { signal } = window.__mcpVisualAbort;
  const shadow = host.shadowRoot;
  const shield = shadow.querySelector(".shield"), frame = shadow.querySelector(".frame");
  const cursorLayer = shadow.querySelector(".cursor-layer"), dock = shadow.querySelector(".dock");

  const shieldActive = mode === "working";
  host.setAttribute("data-shield-active", shieldActive ? "1" : "0");
  if (!shieldActive) host.__mcpDisarmTakeover?.();
  if (shield) shield.className = shieldActive ? (host.getAttribute("data-takeover-armed") === "1" ? "shield active armed" : "shield active") : "shield";
  if (frame) frame.style.boxShadow = showBorder ? `inset 0 0 0 2.5px ${accent}` : "none";

  // 3-state inline SVG favicon badge (active: #06b6d4, handoff/paused: #facc15, done: #22c55e)
  const favState = control?.faviconState || (mode === "working" ? "active" : mode === "done" ? "done" : "handoff");
  if (host.getAttribute("data-fav-state") !== favState) {
    host.setAttribute("data-fav-state", favState);
    if (window.__mcpOrigFavicon === undefined) {
      window.__mcpOrigFavicon = Array.from(document.querySelectorAll('link[rel~="icon"]'))
        .map((el) => ({ el, href: el.getAttribute("href"), type: el.getAttribute("type") }));
    }
    const shapes = {
      active: '<path d="M9 6L24 15.2L16.2 17.4L13.4 25L9 6Z" fill="#06b6d4"/>',
      handoff: '<circle cx="16" cy="16" r="8" fill="#facc15"/>',
      done: '<circle cx="16" cy="16" r="8" fill="#22c55e"/>',
    };
    const uri = `data:image/svg+xml,${encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#141413"/>${shapes[favState] || shapes.active}</svg>`)}`;
    if (window.__mcpOrigFavicon.length > 0) {
      for (const { el } of window.__mcpOrigFavicon) {
        if (el?.isConnected) { el.setAttribute("type", "image/svg+xml"); el.setAttribute("href", uri); }
      }
    } else if (document.head) {
      let link = document.querySelector('link[data-mcp-favicon="1"]');
      if (!link) { link = document.createElement("link"); link.rel = "icon"; link.type = "image/svg+xml"; link.setAttribute("data-mcp-favicon", "1"); document.head.appendChild(link); }
      link.href = uri;
    }
  }

  const nextHandoff = control?.handoffId || "";
  if (dock.getAttribute("data-mode") !== mode || (dock.getAttribute("data-handoff-id") || "") !== nextHandoff || (dock.getAttribute("data-name") || "") !== name) {
    dock.setAttribute("data-mode", mode);
    dock.setAttribute("data-handoff-id", nextHandoff);
    dock.setAttribute("data-name", name);
    dock.textContent = "";
    dock.className = mode === "needs_help" ? "dock card" : "dock";
    dock.style.borderColor = mode === "needs_help" ? "#E84A27" : mode === "user_control" ? "#15803D" : "#2C2C2A";

    const addBar = (dotCls, bg, title, sub, btns) => {
      const left = mk("div", "left"), actions = mk("div", "actions");
      left.append(mk("span", dotCls, undefined, { bg }), mk("span", "title", title), ...(sub ? [mk("span", "sub", sub)] : []));
      actions.append(...btns);
      dock.append(left, actions);
    };

    if (mode === "working") {
      const takeBtn = mk("button", "btn-ghost", "Take control", {
        title: "Pause agent so you can sign in or interact with this tab (Esc ×2)",
        onClick: () => { host.__mcpDisarmTakeover?.(); sendControl({ action: "take_control" }); },
      });
      takeBtn.setAttribute("data-mini-takeover", "1");
      addBar("dot pulse", accent, name, "Working · click twice or Esc ×2 to take over", [
        takeBtn,
        mk("button", "btn-x", "×", { title: "Disconnect agent from this tab (Esc ×2 to pause)", aria: "Disconnect agent from this tab", onClick: () => { host.__mcpDisarmTakeover?.(); sendControl({ action: "disconnect" }); } }),
      ]);
    } else if (mode === "user_control") {
      addBar("dot", "#15803D", "You're in control", `${name} paused`, [
        mk("button", "btn-done green", "Done", { title: `Hand control back to ${name}`, onClick: () => sendControl({ action: "done" }) }),
        mk("button", "btn-ghost", "Disconnect", { onClick: () => sendControl({ action: "disconnect" }) }),
      ]);
    } else if (mode === "needs_help") {
      const top = mk("div", "row"), left = mk("div", "left"), bottom = mk("div", "row"), actions = mk("div", "actions");
      left.append(mk("span", "dot pulse", undefined, { bg: "#E84A27" }), mk("span", "title", `${name} needs your help`));
      top.append(left);
      const inp = mk("input", "inp"); inp.type = "text"; inp.placeholder = "Optional note or 2FA reply…";
      const doneBtn = mk("button", "btn-done", "Done", { title: `Hand control back to ${name}`, onClick: () => sendControl({ action: "handoff_resolve", id: nextHandoff, approved: true, reply: inp.value || null }) });
      const cancelBtn = mk("button", "btn-ghost", "Cancel", { onClick: () => sendControl({ action: "handoff_resolve", id: nextHandoff, approved: false, reply: null }) });
      inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); doneBtn.click(); } }, { signal });
      actions.append(doneBtn, cancelBtn);
      bottom.append(inp, actions);
      dock.append(top, mk("div", "msg", control?.message || "Complete this step, then click Done."), bottom);
    }
  }

  // Fitts's-Law minimum-jerk quintic cursor motion with subtle elbow arc + 3% overshoot
  if (visual?.show_cursor && point && Number.isFinite(point.x) && Number.isFinite(point.y) && cursorLayer) {
    let cur = cursorLayer.querySelector("[data-mini-cursor]");
    if (!cur) {
      cur = mk("div", "cur"); cur.setAttribute("data-mini-cursor", "1");
      const ns = "http://www.w3.org/2000/svg";
      const svg = document.createElementNS(ns, "svg");
      svg.setAttribute("width", "24"); svg.setAttribute("height", "24"); svg.setAttribute("viewBox", "0 0 24 24"); svg.setAttribute("fill", "none");
      const p = document.createElementNS(ns, "path");
      p.setAttribute("d", "M4 3L19 11.2L12.2 13.1L9.6 19.8L4 3Z");
      p.setAttribute("stroke", "#141413"); p.setAttribute("stroke-width", "1.6"); p.setAttribute("stroke-linejoin", "round");
      svg.appendChild(p);
      const tag = mk("span", "cur-tag"); tag.setAttribute("data-mini-tag", "");
      cur.append(svg, tag);
      cursorLayer.appendChild(cur);
    }
    cur.querySelector("path")?.setAttribute("fill", accent);
    const tagEl = cur.querySelector("[data-mini-tag]");
    if (tagEl) { tagEl.style.borderColor = accent; tagEl.textContent = name; }

    const tx = Math.round(point.x), ty = Math.round(point.y);
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
    if (window.__mcpCursorRaf) { cancelAnimationFrame(window.__mcpCursorRaf); delete window.__mcpCursorRaf; }
    const from = window.__mcpCursorPos;
    const dx = from ? tx - from.x : 0, dy = from ? ty - from.y : 0, dist = Math.hypot(dx, dy);
    if (reduced || !from || dist < 2) {
      cur.style.transform = `translate3d(${tx}px,${ty}px,0)`;
      window.__mcpCursorPos = { x: tx, y: ty };
    } else {
      const dur = Math.max(140, Math.min(380, 80 + 70 * Math.log2(dist / 24 + 1)));
      const arc = Math.min(36, dist * 0.12) * (dx >= 0 ? 1 : -1), nx = -dy / dist, ny = dx / dist;
      const mj = (u) => u * u * u * (10 - 15 * u + 6 * u * u);
      const t0 = performance.now();
      const step = (now) => {
        if (signal.aborted) return;
        const t = Math.min(1, (now - t0) / dur);
        const prog = t <= 0.85 ? mj(t / 0.85) * 1.03 : 1.03 - 0.03 * mj((t - 0.85) / 0.15);
        const bend = Math.sin(Math.PI * t) * arc;
        const x = from.x + dx * prog + nx * bend, y = from.y + dy * prog + ny * bend;
        cur.style.transform = `translate3d(${x.toFixed(1)}px,${y.toFixed(1)}px,0)`;
        window.__mcpCursorPos = { x, y };
        if (t < 1) window.__mcpCursorRaf = requestAnimationFrame(step);
        else { window.__mcpCursorPos = { x: tx, y: ty }; delete window.__mcpCursorRaf; }
      };
      window.__mcpCursorRaf = requestAnimationFrame(step);
    }

    if (!reduced) {
      const ring = mk("div", "ring");
      ring.style.cssText = `left:${tx - 10}px;top:${ty - 10}px;border-color:${accent}`;
      cursorLayer.appendChild(ring);
      requestAnimationFrame(() => { ring.style.transform = "scale(2.1)"; ring.style.opacity = "0"; });
      setTimeout(() => ring.remove(), 350);
    }
  }
}

async function applyVisualIndicator(tab, visual, point = null) {
  if (!tab?.id || !visual || disconnectedTabs.has(tab.id) || closingTabIds.has(tab.id)) return;
  const epoch = tabVisualEpoch.get(tab.id) || 0;
  const prevMeta = tabVisualMeta.get(tab.id);
  let assignedGroupId = prevMeta?.groupId ?? null;
  const stale = () => (tabVisualEpoch.get(tab.id) || 0) !== epoch || closingTabIds.has(tab.id);

  try {
    if (visual.enabled && visual.show_tab_groups && chrome.tabs?.group && chrome.tabGroups) {
      const key = `${visual.id || "primary"}:${tab.windowId}`;
      const existingGroupId = agentTabGroups.get(key);
      const alreadyInGroup = typeof existingGroupId === "number" &&
        (tab.groupId === existingGroupId || (tab.groupId === undefined && prevMeta?.groupId === existingGroupId));
      const sameGroupMeta = alreadyInGroup && prevMeta?.groupId === existingGroupId &&
        prevMeta?.visual?.name === visual.name && prevMeta?.visual?.color === visual.color;

      if (sameGroupMeta) {
        assignedGroupId = existingGroupId;
      } else {
        let groupId = alreadyInGroup ? existingGroupId : null;
        if (groupId === null && typeof existingGroupId === "number") {
          try { groupId = await chrome.tabs.group({ groupId: existingGroupId, tabIds: [tab.id] }); }
          catch (_) { agentTabGroups.delete(key); }
        }
        if (stale()) { await ungroupAndPrune(tab.id, groupId, "applyVisualIndicator.ungroup"); return; }
        if (groupId === null) { groupId = await chrome.tabs.group({ tabIds: [tab.id] }); agentTabGroups.set(key, groupId); }
        if (stale()) { await ungroupAndPrune(tab.id, groupId, "applyVisualIndicator.ungroup"); return; }
        assignedGroupId = groupId;
        await chrome.tabGroups.update(groupId, { title: String(visual.name || "Agent").slice(0, 22), color: hexToChromeGroupColor(visual.color) });
      }
    }
  } catch (err) { logIgnored("applyVisualIndicator.tabGroup", err); }

  if (stale() || disconnectedTabs.has(tab.id)) { await ungroupAndPrune(tab.id, assignedGroupId, "applyVisualIndicator.ungroup"); return; }

  const u = String(tab.url || "");
  const control = buildControlState(tab.id);
  const controlKey = `${control.mode}:${control.handoffId || ""}:${control.agentName || ""}`;
  const visualKey = `${Boolean(visual.enabled)}:${visual.show_border !== false}:${visual.name || ""}:${visual.color || ""}`;
  const stateChanged = !prevMeta || prevMeta.groupId !== assignedGroupId || prevMeta.visual?.id !== visual.id ||
    prevMeta.visual?.name !== visual.name || prevMeta.visual?.color !== visual.color || prevMeta.visual?.enabled !== visual.enabled;
  const overlayUnchanged = point === null && prevMeta?.lastUrl === u && prevMeta?.lastControlKey === controlKey && prevMeta?.lastVisualKey === visualKey;

  tabVisualMeta.set(tab.id, { visual, groupId: assignedGroupId, lastUrl: u, lastControlKey: controlKey, lastVisualKey: visualKey });
  if (stateChanged) persistSessionControlState();
  if (overlayUnchanged) return;

  try {
    if (u.startsWith("http://") || u.startsWith("https://")) {
      await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: injectedUpdateVisualIndicator, args: [visual, point, control] });
      if (stale() || disconnectedTabs.has(tab.id)) await runCleanupScript(tab.id, false, "applyVisualIndicator.removeStaleOverlay");
    }
  } catch (err) { logIgnored("applyVisualIndicator.inject", err); }
}

async function getControlledTabsSnapshot() {
  const out = [];
  let pruned = false;
  for (const [tabId, meta] of Array.from(tabVisualMeta.entries())) {
    try {
      const tab = await chrome.tabs.get(tabId);
      if (!tab) { tabVisualMeta.delete(tabId); pruned = true; continue; }
      const ctrl = buildControlState(tabId);
      out.push({
        tabId, title: tab.title || tab.url || `Tab ${tabId}`, url: tab.url || "",
        agentName: ctrl.agentName || meta.visual?.name || meta.visual?.agent_name || "Agent",
        mode: ctrl.mode, message: ctrl.message || "", handoffId: ctrl.handoffId || null,
      });
    } catch (_) { tabVisualMeta.delete(tabId); pruned = true; }
  }
  if (pruned) persistSessionControlState();
  return out;
}

export function registerVisualListeners() {
  chrome.tabGroups?.onRemoved?.addListener((group) => removeGroupFromMap(group.id));

  chrome.tabs.onRemoved.addListener((tabId) => {
    lastSnapshots.delete(String(tabId));
    closingTabIds.delete(tabId); releasingTabs.delete(tabId);
    const hadAgentOpened = agentOpenedTabs.delete(tabId);
    tabVisualEpoch.delete(tabId); pendingSomCleanup.delete(tabId);
    const hadVisualMeta = tabVisualMeta.delete(tabId);
    disconnectedTabs.delete(tabId); debuggerAttachedTabs.delete(tabId); activeDialogs.delete(tabId);
    const paused = pausedTabs.get(tabId);
    if (paused) { pausedTabs.delete(tabId); paused.reject(new Error("Tab closed while paused")); }
    const handoff = activeHandoffs.get(tabId);
    if (handoff) { activeHandoffs.delete(tabId); sendJson({ type: "handoff_resolve", id: handoff.id, approved: false, reply: "Tab closed" }); }
    if (hadVisualMeta || handoff || hadAgentOpened) persistSessionControlState();
  });

  chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
    const meta = tabVisualMeta.get(tabId);
    if (!releasingTabs.has(tabId) && changeInfo.groupId === -1 && meta && meta.groupId !== null) { disconnectAgentFromTab(tabId, false); return; }
    if (changeInfo.status === "complete" && (pausedTabs.has(tabId) || activeHandoffs.has(tabId) || meta)) refreshTabOverlay(tabId);
  });
}

export {
  pauseTabForHuman, resumeTabForAgent, releaseAllOverlaysOnDisconnect, pruneEmptyTabGroup,
  cleanupTabVisualsAndDebugger, disconnectAgentFromTab, waitIfTabPaused,
  refreshTabOverlay, applyVisualIndicator, getControlledTabsSnapshot,
  injectedUpdateVisualIndicator,
};
