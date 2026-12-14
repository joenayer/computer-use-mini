// CDP-backed special step handlers (emulate, block_urls, drag, dialog, upload),
// fill CDP Input.insertText fallback, and DOM micro-delta / blocker-clear probes for rpcAct.

import { activeDialogs, logIgnored } from "./state.js";
import { ensureDebuggerAttached, withDebugger } from "./debugger.js";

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
    const res = await chrome.scripting.executeScript({
      target: { tabId },
      func: injectedCaptureMicroState,
    });
    const val = res?.[0]?.result;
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

async function handleEmulateStep(tabId, step, index) {
  await ensureDebuggerAttached(tabId);
  const target = { tabId };
  if (typeof step.width === "number" && typeof step.height === "number") {
    await chrome.debugger.sendCommand(target, "Emulation.setDeviceMetricsOverride", {
      width: Math.round(step.width),
      height: Math.round(step.height),
      deviceScaleFactor: typeof step.device_scale_factor === "number" ? step.device_scale_factor : 1,
      mobile: Boolean(step.mobile),
    });
  }
  const features = [];
  if (typeof step.dark_mode === "boolean") {
    features.push({ name: "prefers-color-scheme", value: step.dark_mode ? "dark" : "light" });
  }
  if (typeof step.reduced_motion === "boolean") {
    features.push({
      name: "prefers-reduced-motion",
      value: step.reduced_motion ? "reduce" : "no-preference",
    });
  }
  if (features.length > 0) {
    await chrome.debugger.sendCommand(target, "Emulation.setEmulatedMedia", { features });
  }
  return { result: { index, action: "emulate", ok: true }, resetsPostState: false };
}

async function handleBlockUrlsStep(tabId, step, index) {
  const patterns = Array.isArray(step.patterns) ? step.patterns.map(String) : [];
  await ensureDebuggerAttached(tabId);
  const target = { tabId };
  await chrome.debugger.sendCommand(target, "Network.enable", {});
  await chrome.debugger.sendCommand(target, "Network.setBlockedURLs", { urls: patterns });
  return {
    result: { index, action: "block_urls", count: patterns.length, ok: true },
    resetsPostState: false,
  };
}

function injectedDispatchDrag(fx, fy, tx, ty) {
  const startEl = document.elementFromPoint(fx, fy) || document.body || document.documentElement;
  const endEl = document.elementFromPoint(tx, ty) || document.body || document.documentElement;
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
    const curEl = document.elementFromPoint(cx, cy) || startEl;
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
}

async function handleDragStep(tabId, step, index) {
  const fromX = Number(step.from_x);
  const fromY = Number(step.from_y);
  const toX = Number(step.to_x);
  const toY = Number(step.to_y);
  if (![fromX, fromY, toX, toY].every(Number.isFinite)) {
    return {
      result: { index, action: "drag", ok: false, error: "drag requires finite numeric from_x, from_y, to_x, to_y" },
      resetsPostState: false,
    };
  }
  await chrome.scripting.executeScript({
    target: { tabId },
    func: injectedDispatchDrag,
    args: [fromX, fromY, toX, toY],
  });
  return { result: { index, action: "drag", ok: true }, resetsPostState: true };
}

async function handleDialogStep(tabId, step, index) {
  const accept = typeof step.accept === "boolean" ? step.accept : true;
  const dlgParams = { accept };
  if (typeof step.prompt_text === "string") dlgParams.promptText = step.prompt_text;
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
  return { result: { index, action: "dialog", accept, ok: true }, resetsPostState: true };
}

async function handleUploadStep(tabId, step, index) {
  const files = Array.isArray(step.files) ? step.files.map(String).filter(Boolean) : [];
  if (files.length === 0) {
    return {
      result: { index, action: "upload", ok: false, error: "upload requires a non-empty 'files' array" },
      resetsPostState: false,
    };
  }
  const sel =
    step.ref !== undefined && step.ref !== null
      ? `[data-mcp-ref="${String(step.ref).replace(/"/g, '\\"')}"]`
      : typeof step.selector === "string" && step.selector
        ? step.selector
        : "";
  if (!sel) {
    return {
      result: { index, action: "upload", ok: false, error: 'upload requires \'ref\' or \'selector\' targeting an <input type="file">' },
      resetsPostState: false,
    };
  }
  const uploadRes = await withDebugger(tabId, async (target) => {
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
    return { result: { index, action: "upload", ok: false, error: uploadRes.error }, resetsPostState: false };
  }
  return { result: { index, action: "upload", files: files.length, ok: true }, resetsPostState: true };
}

async function executeCdpSpecialStep(tabId, action, step, index) {
  switch (action) {
    case "emulate": return handleEmulateStep(tabId, step, index);
    case "block_urls": return handleBlockUrlsStep(tabId, step, index);
    case "drag": return handleDragStep(tabId, step, index);
    case "dialog": return handleDialogStep(tabId, step, index);
    case "upload": return handleUploadStep(tabId, step, index);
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
  handleUploadStep,
  injectedProbeBlockersCleared,
  isCdpSpecialAction,
  tryCdpFillFallback,
};
