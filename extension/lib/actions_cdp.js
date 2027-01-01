// CDP-backed special step handlers (emulate, block_urls, drag, dialog, upload),
// fill CDP Input.insertText fallback, and DOM micro-delta / blocker-clear probes for rpcAct.

import { activeDialogs, logIgnored, sleepMs } from "./state.js";
import { ensureDebuggerAttached, executeScriptWithDialogGuard, withDebugger } from "./debugger.js";
import { buildDialogBlockedStep } from "./actions_nav.js";
import { parseFrameRef } from "./frame_routing.js";

const CDP_SPECIAL_ACTIONS = new Set(["emulate", "block_urls", "drag", "dialog", "upload"]);

function isCdpSpecialAction(action) {
  return CDP_SPECIAL_ACTIONS.has(String(action || "").toLowerCase());
}

function injectedCaptureMicroState() {
  return {
    url: location.href,
    title: document.title,
    dom_len:
      (document.body ? (document.body.textContent || "").length : 0) +
      document.getElementsByTagName("*").length,
  };
}

// Self-contained injected probe (zero outer-scope closure captures) for wait_for(blocker_cleared=true).
function injectedProbeBlockersCleared() {
  const CAPTCHA_RE = /recaptcha|hcaptcha|turnstile|arkose|challenges\.cloudflare\.com/i;
  const MODAL_SEL =
    '[id*="modal" i],[class*="modal" i],[id*="backdrop" i],[class*="backdrop" i],' +
    '[id*="overlay" i],[class*="overlay" i],[class*="dialog" i],[class*="paywall" i],' +
    '[class*="interstitial" i],[class*="blocker" i],[role="dialog"],[role="alertdialog"]';
  const SKIP_WALK = new Set([
    "SVG", "PATH", "SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "HEAD", "META", "LINK",
    "IMG", "BR", "HR", "SPAN", "P", "A", "B", "I", "EM", "STRONG", "CODE", "PRE", "OPTION",
  ]);
  const vw = window.innerWidth || 0;
  const vh = window.innerHeight || 0;

  function isVisible(el) {
    if (!el || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    if (!(r.width > 0 && r.height > 0)) return false;
    const view = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    const st = view.getComputedStyle(el);
    if (!st || st.display === "none" || st.visibility === "hidden" || Number(st.opacity) === 0) {
      return false;
    }
    return { rect: r, style: st };
  }

  function collectShadowRoots(node, out, depth) {
    if (!node || depth > 8) return;
    const kids = node.children || node.childNodes;
    if (!kids) return;
    for (let i = 0; i < kids.length; i++) {
      const el = kids[i];
      if (!el || (el.nodeType !== undefined && el.nodeType !== 1)) continue;
      if (el.shadowRoot) out.push(el.shadowRoot);
      const tag = (el.tagName || "").toUpperCase();
      if (SKIP_WALK.has(tag)) continue;
      const sub = el.children || el.childNodes;
      if (sub && sub.length > 0) collectShadowRoots(el, out, depth + 1);
    }
  }

  function hasBlockerInRoot(root, depth) {
    if (!root || depth > 8) return false;
    for (const f of root.querySelectorAll("iframe")) {
      const src = (f.getAttribute("src") || f.src || "") + " " + (f.getAttribute("title") || "");
      if (!src.includes("chrome-extension://") && CAPTCHA_RE.test(src) && isVisible(f)) return true;
    }
    for (const inp of root.querySelectorAll('input[type="password"]')) {
      if (isVisible(inp)) return true;
    }
    for (const m of root.querySelectorAll('[aria-modal="true"], dialog[open]')) {
      if (isVisible(m)) return true;
    }
    for (const el of root.querySelectorAll(MODAL_SEL)) {
      const tag = (el.tagName || "").toUpperCase();
      if (tag === "HTML" || tag === "BODY" || el.id === "__mcp_som_overlay__" || el.id === "__mini_mcp_ind__") {
        continue;
      }
      const vis = isVisible(el);
      if (
        vis &&
        vis.style.position === "fixed" &&
        vis.style.pointerEvents !== "none" &&
        vw > 0 &&
        vh > 0 &&
        vis.rect.width >= vw * 0.8 &&
        vis.rect.height >= vh * 0.8
      ) {
        return true;
      }
    }
    const shadows = [];
    collectShadowRoots(root === document ? (document.body || document.documentElement || document) : root, shadows, 0);
    for (const sr of shadows) {
      if (hasBlockerInRoot(sr, depth + 1)) return true;
    }
    return false;
  }

  return { cleared: !hasBlockerInRoot(document, 0), url: location.href, title: document.title };
}

async function captureMicroState(tabId, fallbackUrl = "", fallbackTitle = "") {
  const fallback = { url: fallbackUrl || "", title: fallbackTitle || "", dom_len: null };
  if (activeDialogs.has(tabId)) return fallback;
  try {
    const guardRes = await executeScriptWithDialogGuard(
      tabId,
      { func: injectedCaptureMicroState },
      1_500
    );
    if (guardRes.blocked || guardRes.timedOut) return fallback;
    const val = guardRes.results?.[0]?.result;
    if (val && typeof val === "object") {
      return {
        url: typeof val.url === "string" ? val.url : fallback.url,
        title: typeof val.title === "string" ? val.title : fallback.title,
        dom_len: typeof val.dom_len === "number" ? val.dom_len : null,
      };
    }
  } catch (err) {
    logIgnored("act.captureMicroState", err);
  }
  return fallback;
}

function computeMicroDelta(before, after, dialog = null) {
  const urlChanged = Boolean(before.url && after.url && before.url !== after.url);
  const titleChanged = (before.title || "") !== (after.title || "");
  const domChanged =
    typeof before.dom_len === "number" &&
    typeof after.dom_len === "number" &&
    before.dom_len !== after.dom_len;

  const delta = { changed: false };
  const parts = [];
  if (urlChanged) {
    delta.changed = true;
    delta.url_changed = true;
    delta.new_url = after.url;
    parts.push(`url->${after.url}`);
  }
  if (titleChanged) {
    delta.changed = true;
    delta.title_changed = true;
    delta.new_title = after.title || "";
    parts.push("title changed");
  }
  if (domChanged) {
    const diff = after.dom_len - before.dom_len;
    delta.changed = true;
    delta.dom_changed = true;
    delta.dom_delta = diff;
    parts.push(`dom ${diff >= 0 ? `+${diff}` : diff}`);
  }
  if (dialog) {
    delta.changed = true;
    const dlgType = String(dialog.type || "unknown");
    const dlgMsg = String(dialog.message || "").slice(0, 120);
    delta.dialog = { type: dlgType, message: dlgMsg };
    parts.push(`dialog(${dlgType}): ${dlgMsg}`);
  }
  delta.summary = parts.length > 0 ? parts.join("; ") : "no_change";
  return delta;
}

async function tryCdpFillFallback(tabId, step, stepRes) {
  if (!stepRes || stepRes.action !== "fill" || stepRes.ok === false || !stepRes.fallback_needed) {
    return stepRes;
  }
  if (typeof chrome === "undefined" || !chrome.debugger) {
    return { ...stepRes, verified: false };
  }
  const strVal = String(step?.value ?? step?.text ?? "");
  try {
    const outcome = await withDebugger(tabId, async (target) => {
      await chrome.debugger.sendCommand(target, "Runtime.evaluate", {
        expression: `(() => {
          const el = document.activeElement;
          if (!el) return false;
          if (typeof el.select === "function") {
            try { el.select(); } catch (_err) { /* selection unsupported on non-text input */ }
          }
          try { document.execCommand("selectAll", false, null); } catch (_err) { /* execCommand selectAll best-effort */ }
          try { document.execCommand("delete", false, null); } catch (_err) { /* execCommand delete best-effort */ }
          return true;
        })()`,
        returnByValue: true,
      });
      await chrome.debugger.sendCommand(target, "Input.insertText", { text: strVal });
      const readback = await chrome.debugger.sendCommand(target, "Runtime.evaluate", {
        expression: `(() => {
          const el = document.activeElement;
          if (!el) return { actual: "", inner: "" };
          if (el.isContentEditable) {
            return { actual: String(el.textContent ?? ""), inner: String(el.innerText ?? "") };
          }
          if ("value" in el) {
            return { actual: String(el.value ?? ""), inner: "" };
          }
          return { actual: String(el.textContent ?? ""), inner: "" };
        })()`,
        returnByValue: true,
      });
      if (step?.submit) {
        for (const type of ["keyDown", "keyUp"]) {
          await chrome.debugger.sendCommand(target, "Input.dispatchKeyEvent", {
            type,
            key: "Enter",
            code: "Enter",
            windowsVirtualKeyCode: 13,
          });
        }
      }
      const val = readback?.result?.value || { actual: "", inner: "" };
      const actual = String(val.actual ?? "");
      const inner = String(val.inner ?? "");
      const verified = actual === strVal || (inner.length > 0 && inner.trim() === strVal.trim());
      return { verified, actualLen: actual.length };
    });
    const updated = { ...stepRes, verified: Boolean(outcome?.verified), fallback: "cdp_insertText" };
    delete updated.fallback_needed;
    if (updated.verified) {
      delete updated.actual_len;
    } else if (typeof outcome?.actualLen === "number") {
      updated.actual_len = outcome.actualLen;
    }
    return updated;
  } catch (err) {
    logIgnored("act.cdpFillFallback", err);
    return { ...stepRes, verified: false };
  }
}

function parseEmulateSpec(step) {
  const s = step || {};
  const hasW = s.width !== undefined && s.width !== null;
  const hasH = s.height !== undefined && s.height !== null;
  let metrics = null;
  if (hasW !== hasH) {
    return { ok: false, error: "emulate requires both 'width' and 'height' when setting viewport metrics" };
  }
  if (hasW && hasH) {
    if (typeof s.width !== "number" || !Number.isFinite(s.width) || s.width < 1 || s.width > 16_384) {
      return { ok: false, error: "emulate 'width' must be a finite number in 1..=16384" };
    }
    if (typeof s.height !== "number" || !Number.isFinite(s.height) || s.height < 1 || s.height > 16_384) {
      return { ok: false, error: "emulate 'height' must be a finite number in 1..=16384" };
    }
    let dsf = 1;
    if (s.device_scale_factor !== undefined && s.device_scale_factor !== null) {
      if (
        typeof s.device_scale_factor !== "number" ||
        !Number.isFinite(s.device_scale_factor) ||
        s.device_scale_factor <= 0 ||
        s.device_scale_factor > 10
      ) {
        return { ok: false, error: "emulate 'device_scale_factor' must be a finite number in (0, 10]" };
      }
      dsf = s.device_scale_factor;
    }
    if (s.mobile !== undefined && s.mobile !== null && typeof s.mobile !== "boolean") {
      return { ok: false, error: "emulate 'mobile' must be a boolean" };
    }
    metrics = {
      width: Math.round(s.width),
      height: Math.round(s.height),
      deviceScaleFactor: dsf,
      mobile: Boolean(s.mobile),
    };
  } else if (
    (s.device_scale_factor !== undefined && s.device_scale_factor !== null) ||
    (s.mobile !== undefined && s.mobile !== null)
  ) {
    return {
      ok: false,
      error: "emulate 'device_scale_factor' and 'mobile' require both 'width' and 'height'",
    };
  }
  if (s.dark_mode !== undefined && s.dark_mode !== null && typeof s.dark_mode !== "boolean") {
    return { ok: false, error: "emulate 'dark_mode' must be a boolean" };
  }
  if (s.reduced_motion !== undefined && s.reduced_motion !== null && typeof s.reduced_motion !== "boolean") {
    return { ok: false, error: "emulate 'reduced_motion' must be a boolean" };
  }
  const features = [];
  if (typeof s.dark_mode === "boolean") {
    features.push({ name: "prefers-color-scheme", value: s.dark_mode ? "dark" : "light" });
  }
  if (typeof s.reduced_motion === "boolean") {
    features.push({
      name: "prefers-reduced-motion",
      value: s.reduced_motion ? "reduce" : "no-preference",
    });
  }
  if (!metrics && features.length === 0) {
    return { ok: false, error: "emulate requires viewport ('width' and 'height'), 'dark_mode', or 'reduced_motion'" };
  }
  return { ok: true, metrics, features };
}

async function handleEmulateStep(tabId, step, index) {
  const spec = parseEmulateSpec(step);
  if (!spec.ok) {
    return { result: { index, action: "emulate", ok: false, error: spec.error }, resetsPostState: false };
  }
  await ensureDebuggerAttached(tabId);
  const target = { tabId };
  if (spec.metrics) {
    await chrome.debugger.sendCommand(target, "Emulation.setDeviceMetricsOverride", spec.metrics);
  }
  if (spec.features.length > 0) {
    await chrome.debugger.sendCommand(target, "Emulation.setEmulatedMedia", { features: spec.features });
  }
  return { result: { index, action: "emulate", ok: true }, resetsPostState: false };
}

function parseBlockUrlsSpec(step) {
  const s = step || {};
  if (!Array.isArray(s.patterns)) {
    return { ok: false, error: "block_urls step requires 'patterns' array" };
  }
  const patterns = [];
  for (let i = 0; i < s.patterns.length; i += 1) {
    const raw = s.patterns[i];
    if (typeof raw !== "string" || raw.trim() === "") {
      return { ok: false, error: `block_urls 'patterns[${i}]' must be a non-empty string` };
    }
    patterns.push(raw.trim());
  }
  return { ok: true, patterns };
}

async function handleBlockUrlsStep(tabId, step, index) {
  const spec = parseBlockUrlsSpec(step);
  if (!spec.ok) {
    return { result: { index, action: "block_urls", ok: false, error: spec.error }, resetsPostState: false };
  }
  await ensureDebuggerAttached(tabId);
  const target = { tabId };
  await chrome.debugger.sendCommand(target, "Network.enable", {});
  await chrome.debugger.sendCommand(target, "Network.setBlockedURLs", { urls: spec.patterns });
  return {
    result: { index, action: "block_urls", count: spec.patterns.length, ok: true },
    resetsPostState: false,
  };
}

function injectedResolveDragTarget(opts = {}) {
  const sel = opts.selector || "";
  if (!sel) return { ok: false, not_found: true, error: "drag target selector missing" };
  function findDeep(root) {
    try { const m = root.querySelector(sel); if (m) return m; } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.findDeep.querySelector", err); }
    for (const n of (root.querySelectorAll ? root.querySelectorAll("*") : [])) {
      if (n.shadowRoot) { const hit = findDeep(n.shadowRoot); if (hit) return hit; }
    }
    return null;
  }
  const el = findDeep(document);
  if (!el) return { ok: false, not_found: true, error: `drag target not found (${sel})` };
  const isDisabled = el.disabled === true || (el.matches && el.matches(":disabled")) || (function isAncDisabled(n) { const seen = new Set(); let c = n; while (c && !seen.has(c)) { seen.add(c); if (c.nodeType === 1 && (c.inert === true || (c.hasAttribute && c.hasAttribute("inert")) || (c.getAttribute && c.getAttribute("aria-disabled") === "true"))) return true; let next = c.assignedSlot || c.parentElement; if (!next && c.getRootNode) { const r = c.getRootNode(); if (r && r !== c && r.nodeType === 11 && r.host) next = r.host; } c = next || null; } return false; })(el);
  if (!opts.force && isDisabled) {
    return { ok: false, disabled: true, error: "Drag target element is disabled" };
  }
  if (typeof el.scrollIntoView === "function") {
    try { el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" }); } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.dragTarget.scrollIntoView", err); }
  }
  const rect = typeof el.getBoundingClientRect === "function" ? el.getBoundingClientRect() : null;
  if (!rect || rect.width <= 0 || rect.height <= 0) {
    return { ok: false, not_found: true, error: `drag target has zero size (${sel})` };
  }
  return { ok: true, x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
}

function injectedDispatchDrag(fx, fy, tx, ty, force = false) {
  function deepElementFromPoint(x, y) {
    let hit = document.elementFromPoint ? document.elementFromPoint(x, y) : null;
    const seen = new Set();
    while (hit && !seen.has(hit) && hit.shadowRoot && typeof hit.shadowRoot.elementFromPoint === "function") {
      seen.add(hit);
      const inner = hit.shadowRoot.elementFromPoint(x, y);
      if (!inner || inner === hit) break;
      hit = inner;
    }
    return hit || document.body || document.documentElement;
  }
  const startEl = deepElementFromPoint(fx, fy);
  const endEl = deepElementFromPoint(tx, ty);
  const isDisabled = startEl && (startEl.disabled === true || (startEl.matches && startEl.matches(":disabled")) || (function isAncDisabled(n) { const seen = new Set(); let c = n; while (c && !seen.has(c)) { seen.add(c); if (c.nodeType === 1 && (c.inert === true || (c.hasAttribute && c.hasAttribute("inert")) || (c.getAttribute && c.getAttribute("aria-disabled") === "true"))) return true; let next = c.assignedSlot || c.parentElement; if (!next && c.getRootNode) { const r = c.getRootNode(); if (r && r !== c && r.nodeType === 11 && r.host) next = r.host; } c = next || null; } return false; })(startEl));
  if (!force && isDisabled) {
    return { ok: false, disabled: true, error: "Drag source element is disabled" };
  }
  const mk = (x, y, buttons) => ({
    bubbles: true, cancelable: true, composed: true, view: window,
    clientX: x, clientY: y, button: 0, buttons,
  });
  startEl.dispatchEvent(new PointerEvent("pointerover", mk(fx, fy, 0)));
  startEl.dispatchEvent(new MouseEvent("mouseover", mk(fx, fy, 0)));
  startEl.dispatchEvent(new PointerEvent("pointerdown", mk(fx, fy, 1)));
  startEl.dispatchEvent(new MouseEvent("mousedown", mk(fx, fy, 1)));
  const steps = 5;
  for (let k = 1; k <= steps; k++) {
    const cx = fx + ((tx - fx) * k) / steps;
    const cy = fy + ((ty - fy) * k) / steps;
    const curEl = deepElementFromPoint(cx, cy) || startEl;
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
  return { ok: true };
}

function parseFiniteNumberStrict(val) {
  if (typeof val === "number") return Number.isFinite(val) ? val : NaN;
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (!trimmed) return NaN;
    const n = Number(trimmed);
    return Number.isFinite(n) ? n : NaN;
  }
  return NaN;
}

function parseWaitMsStrict(opts = {}, step = {}) {
  const raw = opts.waitForSelectorMs !== undefined && opts.waitForSelectorMs !== null
    ? opts.waitForSelectorMs
    : step.wait_for_selector_ms;
  if (raw === undefined || raw === null) return 1500;
  const n = parseFiniteNumberStrict(raw);
  if (!Number.isFinite(n)) return 1500;
  return Math.max(0, Math.min(n, 15_000));
}

function dragEndpointSelector(step, refKey, selKey) {
  if (step[refKey] !== undefined && step[refKey] !== null) {
    if (
      (typeof step[refKey] !== "number" && typeof step[refKey] !== "string") ||
      (typeof step[refKey] === "number" && (!Number.isInteger(step[refKey]) || step[refKey] < 0))
    ) {
      return { selector: "", error: `drag ${refKey} must be a non-negative integer or non-empty ref string` };
    }
    const parsed = parseFrameRef(step[refKey]);
    if (parsed.frameId !== null) {
      return { selector: "", error: `drag ${refKey} subframe ref (f${parsed.frameId}:${parsed.localRef}) is not supported in extension drag; pass coordinates or use CDP` };
    }
    if (!parsed.localRef) {
      return { selector: "", error: `drag ${refKey} must be non-empty` };
    }
    return { selector: `[data-mcp-ref="${parsed.localRef.replace(/"/g, '\\"')}"]`, error: null };
  }
  if (step[selKey] !== undefined && step[selKey] !== null) {
    if (typeof step[selKey] !== "string" || !step[selKey].trim()) {
      return { selector: "", error: `drag ${selKey} must be a non-empty string` };
    }
    return { selector: step[selKey].trim(), error: null };
  }
  return { selector: "", error: null };
}

async function resolveDragEndpointExt(tabId, step, refKey, selKey, xKey, yKey, deadline, force) {
  const resolvedSel = dragEndpointSelector(step, refKey, selKey);
  if (resolvedSel.error) {
    return { ok: false, error: resolvedSel.error };
  }
  const sel = resolvedSel.selector;
  if (sel) {
    while (true) {
      const openDlg = activeDialogs.get(tabId);
      if (openDlg) {
        return { ok: false, blockedByDialog: true, dialog: openDlg };
      }
      const guardRes = await executeScriptWithDialogGuard(
        tabId,
        {
          func: injectedResolveDragTarget,
          args: [{ selector: sel, force }],
        },
        3_000
      );
      if (guardRes.blocked) {
        return { ok: false, blockedByDialog: true, dialog: guardRes.dialog };
      }
      if (guardRes.timedOut) {
        return { ok: false, error: `drag target resolution timed out (${sel})` };
      }
      const r = guardRes.results?.[0]?.result;
      if (r?.ok && Number.isFinite(r.x) && Number.isFinite(r.y)) {
        return { ok: true, x: r.x, y: r.y };
      }
      if ((r?.not_found || r?.disabled) && Date.now() < deadline) {
        await sleepMs(100);
        continue;
      }
      return { ok: false, disabled: Boolean(r?.disabled), error: r?.error || `drag target not found (${sel})` };
    }
  }
  const rawX = step[xKey];
  const rawY = step[yKey];
  if (
    typeof rawX !== "number" ||
    !Number.isFinite(rawX) ||
    rawX < 0 ||
    typeof rawY !== "number" ||
    !Number.isFinite(rawY) ||
    rawY < 0
  ) {
    return { ok: false, error: `drag requires non-negative finite numeric ${xKey}, ${yKey} (or ${refKey}/${selKey})` };
  }
  return { ok: true, x: rawX, y: rawY };
}

async function handleDragStep(tabId, step, index, opts = {}) {
  const preDlg = activeDialogs.get(tabId);
  if (preDlg) {
    return { result: buildDialogBlockedStep("drag", preDlg, index), resetsPostState: false };
  }
  const force = step.force === true;
  const waitMs = parseWaitMsStrict(opts, step);
  const deadline = Date.now() + waitMs;
  const from = await resolveDragEndpointExt(tabId, step, "from_ref", "from_selector", "from_x", "from_y", deadline, force);
  if (from.blockedByDialog) {
    return { result: buildDialogBlockedStep("drag", from.dialog, index), resetsPostState: false };
  }
  if (!from.ok) {
    return { result: { index, action: "drag", ok: false, ...(from.disabled ? { disabled: true } : {}), error: from.error }, resetsPostState: false };
  }
  const to = await resolveDragEndpointExt(tabId, step, "to_ref", "to_selector", "to_x", "to_y", deadline, force);
  if (to.blockedByDialog) {
    return { result: buildDialogBlockedStep("drag", to.dialog, index), resetsPostState: false };
  }
  if (!to.ok) {
    return { result: { index, action: "drag", ok: false, ...(to.disabled ? { disabled: true } : {}), error: to.error }, resetsPostState: false };
  }
  while (true) {
    const loopDlg = activeDialogs.get(tabId);
    if (loopDlg) {
      return { result: buildDialogBlockedStep("drag", loopDlg, index), resetsPostState: false };
    }
    const guardRes = await executeScriptWithDialogGuard(
      tabId,
      {
        func: injectedDispatchDrag,
        args: [from.x, from.y, to.x, to.y, force],
      },
      3_000
    );
    if (guardRes.blocked) {
      return { result: buildDialogBlockedStep("drag", guardRes.dialog, index), resetsPostState: false };
    }
    if (guardRes.timedOut) {
      return { result: { index, action: "drag", ok: false, error: "drag dispatch timed out" }, resetsPostState: false };
    }
    const r = guardRes.results?.[0]?.result;
    if (r?.ok === false) {
      if (r.disabled && Date.now() < deadline) {
        await sleepMs(100);
        continue;
      }
      return { result: { index, action: "drag", ok: false, ...(r.disabled ? { disabled: true } : {}), error: r.error || "drag failed" }, resetsPostState: false };
    }
    return { result: { index, action: "drag", ok: true }, resetsPostState: true };
  }
}

function parseDialogSpec(step) {
  const s = step || {};
  if (s.accept !== undefined && s.accept !== null && typeof s.accept !== "boolean") {
    return { ok: false, error: "dialog 'accept' must be a boolean" };
  }
  if (s.prompt_text !== undefined && s.prompt_text !== null && typeof s.prompt_text !== "string") {
    return { ok: false, error: "dialog 'prompt_text' must be a string" };
  }
  return {
    ok: true,
    accept: typeof s.accept === "boolean" ? s.accept : true,
    promptText: typeof s.prompt_text === "string" ? s.prompt_text : undefined,
  };
}

async function handleDialogStep(tabId, step, index) {
  const spec = parseDialogSpec(step);
  if (!spec.ok) {
    return { result: { index, action: "dialog", ok: false, error: spec.error }, resetsPostState: false };
  }
  const dlgParams = { accept: spec.accept };
  if (spec.promptText !== undefined) dlgParams.promptText = spec.promptText;
  try {
    await withDebugger(tabId, async (target) => {
      await chrome.debugger.sendCommand(target, "Page.enable", {});
      await chrome.debugger.sendCommand(target, "Page.handleJavaScriptDialog", dlgParams);
    });
    activeDialogs.delete(tabId);
  } catch (err) {
    if (String(err?.message || err).includes("No dialog is showing")) {
      activeDialogs.delete(tabId);
    }
    throw err;
  }
  return { result: { index, action: "dialog", accept: spec.accept, ok: true }, resetsPostState: true };
}

function buildUploadCheckExpr(sel, force = false) {
  return `(() => {
    const sel = ${JSON.stringify(sel)};
    function findDeep(root) {
      try { const m = root.querySelector(sel); if (m) return m; } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.findDeep.querySelector", err); }
      for (const n of (root.querySelectorAll ? root.querySelectorAll("*") : [])) {
        if (n.shadowRoot) { const hit = findDeep(n.shadowRoot); if (hit) return hit; }
      }
      return null;
    }
    const el = findDeep(document);
    if (!el) return { ok: false, not_found: true, error: "file input element not found for upload (" + sel + ")" };
    const tag = (el.tagName || "").toUpperCase();
    const type = String(el.type || "").toLowerCase();
    if (tag !== "INPUT" || type !== "file") {
      return { ok: false, wrong_type: true, error: 'Target element is <' + tag.toLowerCase() + '>, expected <input type="file">' };
    }
    const isDisabled = el.disabled === true || (el.matches && el.matches(":disabled")) || (function isAncDisabled(n) { const seen = new Set(); let c = n; while (c && !seen.has(c)) { seen.add(c); if (c.nodeType === 1 && (c.inert === true || (c.hasAttribute && c.hasAttribute("inert")) || (c.getAttribute && c.getAttribute("aria-disabled") === "true"))) return true; let next = c.assignedSlot || c.parentElement; if (!next && c.getRootNode) { const r = c.getRootNode(); if (r && r !== c && r.nodeType === 11 && r.host) next = r.host; } c = next || null; } return false; })(el);
    if (!${force ? "true" : "false"} && isDisabled) {
      return { ok: false, disabled: true, error: "Target file input is disabled" };
    }
    return { ok: true };
  })()`;
}

async function handleUploadStep(tabId, step, index, opts = {}) {
  if (!Array.isArray(step.files) || step.files.length === 0) {
    return {
      result: { index, action: "upload", ok: false, error: "upload requires a non-empty 'files' array" },
      resetsPostState: false,
    };
  }
  const files = [];
  for (let i = 0; i < step.files.length; i++) {
    const raw = step.files[i];
    if (typeof raw !== "string" || !raw.trim()) {
      return {
        result: { index, action: "upload", ok: false, error: `upload 'files[${i}]' must be a non-empty string` },
        resetsPostState: false,
      };
    }
    files.push(raw.trim());
  }
  let sel = "";
  if (step.ref !== undefined && step.ref !== null) {
    if (
      (typeof step.ref !== "number" && typeof step.ref !== "string") ||
      (typeof step.ref === "number" && (!Number.isInteger(step.ref) || step.ref < 0))
    ) {
      return {
        result: { index, action: "upload", ok: false, error: "upload 'ref' must be a non-negative integer or non-empty ref string" },
        resetsPostState: false,
      };
    }
    const parsed = parseFrameRef(step.ref);
    if (parsed.frameId !== null) {
      return {
        result: { index, action: "upload", ok: false, error: `upload subframe ref (f${parsed.frameId}:${parsed.localRef}) is not supported in extension upload; use CDP fallback` },
        resetsPostState: false,
      };
    }
    if (!parsed.localRef) {
      return {
        result: { index, action: "upload", ok: false, error: "upload 'ref' must be non-empty" },
        resetsPostState: false,
      };
    }
    sel = `[data-mcp-ref="${parsed.localRef.replace(/"/g, '\\"')}"]`;
  } else if (step.selector !== undefined && step.selector !== null) {
    if (typeof step.selector !== "string" || !step.selector.trim()) {
      return {
        result: { index, action: "upload", ok: false, error: "upload 'selector' must be a non-empty string" },
        resetsPostState: false,
      };
    }
    sel = step.selector.trim();
  }
  if (!sel) {
    return {
      result: { index, action: "upload", ok: false, error: 'upload requires \'ref\' or \'selector\' targeting an <input type="file">' },
      resetsPostState: false,
    };
  }
  const force = step.force === true;
  const waitMs = parseWaitMsStrict(opts, step);
  const deadline = Date.now() + waitMs;
  const uploadRes = await withDebugger(tabId, async (target) => {
    const checkExpr = buildUploadCheckExpr(sel, force);
    while (true) {
      const chkResp = await chrome.debugger.sendCommand(target, "Runtime.evaluate", {
        expression: checkExpr,
        returnByValue: true,
      });
      const chk = chkResp?.result?.value;
      if (chk?.ok === true) break;
      if ((chk?.not_found || chk?.disabled) && Date.now() < deadline) {
        await sleepMs(100);
        continue;
      }
      return {
        ok: false,
        disabled: Boolean(chk?.disabled),
        error: chk?.error || `file input element not found for upload (${sel})`,
      };
    }
    const evalExpr = `(() => {
      const sel = ${JSON.stringify(sel)};
      function findDeep(root) {
        try { const m = root.querySelector(sel); if (m) return m; } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.findDeep.querySelector", err); }
        for (const n of root.querySelectorAll("*")) {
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
    if (!objectId) return { ok: false, error: `file input element not found for upload (${sel})` };
    await chrome.debugger.sendCommand(target, "DOM.enable", {});
    await chrome.debugger.sendCommand(target, "DOM.setFileInputFiles", { objectId, files });
    return { ok: true };
  });
  if (!uploadRes.ok) {
    return {
      result: { index, action: "upload", ok: false, ...(uploadRes.disabled ? { disabled: true } : {}), error: uploadRes.error },
      resetsPostState: false,
    };
  }
  return { result: { index, action: "upload", files: files.length, ok: true }, resetsPostState: true };
}

async function executeCdpSpecialStep(tabId, action, step, index, opts = {}) {
  switch (action) {
    case "emulate": return handleEmulateStep(tabId, step, index);
    case "block_urls": return handleBlockUrlsStep(tabId, step, index);
    case "drag": return handleDragStep(tabId, step, index, opts);
    case "dialog": return handleDialogStep(tabId, step, index);
    case "upload": return handleUploadStep(tabId, step, index, opts);
    default: return null;
  }
}

export {
  captureMicroState,
  computeMicroDelta,
  executeCdpSpecialStep,
  handleBlockUrlsStep,
  handleDialogStep,
  handleDragStep,
  handleEmulateStep,
  buildUploadCheckExpr,
  dragEndpointSelector,
  handleUploadStep,
  parseFiniteNumberStrict,
  parseWaitMsStrict,
  injectedDispatchDrag,
  injectedResolveDragTarget,
  injectedProbeBlockersCleared,
  isCdpSpecialAction,
  tryCdpFillFallback,
};
