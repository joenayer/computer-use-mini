// Chrome DevTools Protocol (chrome.debugger) lease management, dialog guard, and CSP eval fallback.

import {
  DIALOG_BLOCKED_HINT,
  DIALOG_PROBE_TIMEOUT_MS,
  SCRIPT_TIMEOUT_SENTINEL,
  activeDialogs,
  debuggerAttachedTabs,
  debuggerLeases,
  logIgnored,
  pendingDebuggerAttaches,
} from "./state.js";

export function registerDebuggerListeners() {
  if (typeof chrome !== "undefined" && chrome.debugger && chrome.debugger.onDetach) {
    chrome.debugger.onDetach.addListener((source) => {
      if (source && typeof source.tabId === "number") {
        debuggerAttachedTabs.delete(source.tabId);
        debuggerLeases.delete(source.tabId);
        pendingDebuggerAttaches.delete(source.tabId);
      }
    });
  }

  if (typeof chrome !== "undefined" && chrome.debugger && chrome.debugger.onEvent) {
    chrome.debugger.onEvent.addListener((source, method, params) => {
      if (!source || typeof source.tabId !== "number") return;
      if (method === "Page.javascriptDialogOpening") {
        activeDialogs.set(source.tabId, {
          type: String(params?.type || "unknown"),
          message: String(params?.message || ""),
          default_prompt: typeof params?.defaultPrompt === "string" ? params.defaultPrompt : "",
          url: typeof params?.url === "string" ? params.url : "",
        });
      } else if (method === "Page.javascriptDialogClosed") {
        activeDialogs.delete(source.tabId);
      }
    });
  }
}

function buildDialogBlockedResponse(tab, dlg, extra = {}) {
  const dialogType = String(dlg?.type || "unknown");
  const dialogMessage = String(dlg?.message || "");
  return {
    tab_id: String(tab.id),
    window_id: tab.windowId,
    blocked_by_dialog: true,
    dialog_type: dialogType,
    dialog_message: dialogMessage,
    hint: DIALOG_BLOCKED_HINT,
    pending_dialog: {
      type: dialogType,
      message: dialogMessage,
      default_prompt: typeof dlg?.default_prompt === "string" ? dlg.default_prompt : "",
      url: typeof dlg?.url === "string" ? dlg.url : tab.url || "",
    },
    ...extra,
  };
}

async function probeDialogViaDebugger(tabId, probeMs = 600) {
  const known = activeDialogs.get(tabId);
  if (known) return known;
  if (typeof chrome === "undefined" || !chrome.debugger) return null;
  const target = { tabId };
  const keepAttached = debuggerAttachedTabs.has(tabId);
  let attachedNow = false;
  try {
    if (!keepAttached) {
      try {
        await chrome.debugger.attach(target, "1.3");
        attachedNow = true;
      } catch (err) {
        if (!String(err?.message || err).includes("Already attached")) {
          return activeDialogs.get(tabId) || null;
        }
      }
    }
    await Promise.race([
      chrome.debugger.sendCommand(target, "Page.enable", {}),
      new Promise((resolve) => setTimeout(resolve, probeMs)),
    ]);
    // Give Chrome a brief tick to deliver Page.javascriptDialogOpening if queued
    if (!activeDialogs.has(tabId)) {
      await new Promise((resolve) => setTimeout(resolve, 60));
    }
  } catch (err) {
    logIgnored("probeDialogViaDebugger", err);
  } finally {
    if (attachedNow && !debuggerAttachedTabs.has(tabId)) {
      try {
        await chrome.debugger.detach(target);
      } catch (err) { logIgnored("probeDialogViaDebugger.detach", err); }
    }
  }
  return activeDialogs.get(tabId) || null;
}

async function executeScriptWithDialogGuard(
  tabId,
  injection,
  timeoutMs = DIALOG_PROBE_TIMEOUT_MS
) {
  let timerId = null;
  try {
    const scriptPromise = chrome.scripting.executeScript({ target: { tabId }, ...injection });
    const raceResult = await Promise.race([
      scriptPromise,
      new Promise((resolve) => {
        timerId = setTimeout(() => resolve(SCRIPT_TIMEOUT_SENTINEL), timeoutMs);
      }),
    ]);
    if (raceResult === SCRIPT_TIMEOUT_SENTINEL) {
      scriptPromise.catch((err) => logIgnored("debugger.executeScript.lateReject", err));
      const dlg = activeDialogs.get(tabId) || (await probeDialogViaDebugger(tabId, 600));
      return { blocked: Boolean(dlg), dialog: dlg, timedOut: !dlg };
    }
    return { blocked: false, timedOut: false, results: raceResult };
  } finally {
    if (timerId !== null) clearTimeout(timerId);
  }
}

async function ensureDebuggerAttached(tabId, options = {}) {
  if (!debuggerAttachedTabs.has(tabId)) {
    try {
      await chrome.debugger.attach({ tabId }, "1.3");
    } catch (err) {
      if (!String(err?.message || err).includes("Already attached")) {
        throw err;
      }
    }
    debuggerAttachedTabs.add(tabId);
  }
  if (options && typeof options.bypass_sw === "boolean") {
    await chrome.debugger.sendCommand({ tabId }, "Network.enable", {});
    await chrome.debugger.sendCommand({ tabId }, "Network.setBypassServiceWorker", {
      bypass: options.bypass_sw,
    });
  }
}

async function applyBypassServiceWorker(tabId, bypass = true) {
  await ensureDebuggerAttached(tabId, { bypass_sw: Boolean(bypass) });
  return { bypass_sw: Boolean(bypass) };
}

async function withDebugger(tabId, fn, options = {}) {
  const target = { tabId };
  const prev = debuggerLeases.get(tabId) || 0;
  debuggerLeases.set(tabId, prev + 1);
  let attachedOrPinned = debuggerAttachedTabs.has(tabId) || prev > 0;
  try {
    if (prev === 0 && !debuggerAttachedTabs.has(tabId)) {
      const attachPromise = (async () => {
        try {
          await chrome.debugger.attach(target, "1.3");
        } catch (err) {
          if (!String(err?.message || err).includes("Already attached")) {
            throw err;
          }
        }
      })();
      pendingDebuggerAttaches.set(tabId, attachPromise);
      try {
        await attachPromise;
        attachedOrPinned = true;
      } finally {
        if (pendingDebuggerAttaches.get(tabId) === attachPromise) {
          pendingDebuggerAttaches.delete(tabId);
        }
      }
    } else if (pendingDebuggerAttaches.has(tabId)) {
      await pendingDebuggerAttaches.get(tabId);
    }
    if (options && typeof options.bypass_sw === "boolean") {
      await chrome.debugger.sendCommand(target, "Network.enable", {});
      await chrome.debugger.sendCommand(target, "Network.setBypassServiceWorker", {
        bypass: options.bypass_sw,
      });
    }
    return await fn(target);
  } finally {
    const current = debuggerLeases.get(tabId) || 0;
    const next = Math.max(0, current - 1);
    if (next === 0) {
      debuggerLeases.delete(tabId);
      if (attachedOrPinned && !debuggerAttachedTabs.has(tabId)) {
        try {
          await chrome.debugger.detach(target);
        } catch (err) {
          logIgnored("withDebugger.detach", err);
        }
      }
    } else {
      debuggerLeases.set(tabId, next);
    }
  }
}

async function evalViaDebugger(tabId, expression, timeoutMs = 8_000) {
  return withDebugger(tabId, async (target) => {
    try {
      await chrome.debugger.sendCommand(target, "Page.enable", {});
    } catch (err) {
      logIgnored("evalViaDebugger.pageEnable", err);
    }
    const preDlg = activeDialogs.get(tabId);
    if (preDlg) {
      return { blocked: true, dialog: preDlg, timedOut: false };
    }
    let timerId = null;
    try {
      const evalPromise = chrome.debugger.sendCommand(target, "Runtime.evaluate", {
        expression: `(async () => { return (${expression}); })()`,
        awaitPromise: true,
        returnByValue: true,
      });
      const raceResult = await Promise.race([
        evalPromise,
        new Promise((resolve) => {
          timerId = setTimeout(() => resolve(SCRIPT_TIMEOUT_SENTINEL), timeoutMs);
        }),
      ]);
      if (raceResult === SCRIPT_TIMEOUT_SENTINEL) {
        evalPromise.catch((err) => logIgnored("evalViaDebugger.lateReject", err));
        const dlg = activeDialogs.get(tabId) || null;
        return { blocked: Boolean(dlg), dialog: dlg, timedOut: !dlg };
      }
      if (raceResult?.exceptionDetails) {
        throw new Error(
          raceResult.exceptionDetails.exception?.description ||
            raceResult.exceptionDetails.text ||
            "Exception during eval"
        );
      }
      return {
        blocked: false,
        timedOut: false,
        value: raceResult?.result ? raceResult.result.value : undefined,
      };
    } finally {
      if (timerId !== null) clearTimeout(timerId);
    }
  });
}

export {
  buildDialogBlockedResponse,
  probeDialogViaDebugger,
  executeScriptWithDialogGuard,
  ensureDebuggerAttached,
  applyBypassServiceWorker,
  withDebugger,
  evalViaDebugger,
};
