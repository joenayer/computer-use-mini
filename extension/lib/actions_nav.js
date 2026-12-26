// Navigation-safe script execution and SPA auto-wait classification helpers for rpcAct.

import { activeDialogs, logIgnored } from "./state.js";
import { probeDialogViaDebugger } from "./debugger.js";
import { waitForTabComplete } from "./tabs.js";

const ACT_NAV_WAIT_TIMEOUT_MS = 8_000;

function isNavigationContextError(err) {
  const msg = String(err?.message || err || "").toLowerCase();
  return (
    msg.includes("frame was removed") ||
    msg.includes("frame with id") ||
    msg.includes("no frame with id") ||
    msg.includes("context was destroyed") ||
    msg.includes("execution context") ||
    msg.includes("message port closed") ||
    msg.includes("message channel closed") ||
    msg.includes("receiving end does not exist") ||
    msg.includes("back/forward cache") ||
    msg.includes("bfcache") ||
    msg.includes("navigat") ||
    msg.includes("target closed")
  );
}

const SPA_AUTO_WAIT_MAX_MS = 5_000;
const SPA_AUTO_WAIT_POLL_MS = 150;

function isTargetNotFoundError(errMsg) {
  const msg = String(errMsg || "").toLowerCase();
  if (msg.includes("stale or unknown ref")) return false;
  return (
    msg.includes("not found") ||
    msg.includes("matched no connected element") ||
    msg.includes("no element found")
  );
}

function resolveAutoWaitMs(step, params) {
  if (step?.ref != null && !step?.selector) return 0;
  const raw = Number(step?.timeout_ms || params?.timeout_ms || 0);
  if (!Number.isFinite(raw) || raw <= 0) return 0;
  return Math.min(SPA_AUTO_WAIT_MAX_MS, Math.round(raw));
}

const tabUpdateSubscribers = new Map();
let sharedOnUpdatedInstalled = false;

function dispatchSharedTabUpdate(updatedTabId, changeInfo, tab) {
  const subs = tabUpdateSubscribers.get(updatedTabId);
  if (!subs || subs.size === 0) return;
  for (const cb of Array.from(subs)) {
    try {
      cb(updatedTabId, changeInfo, tab);
    } catch (err) {
      logIgnored("actions_nav.sharedOnUpdated", err);
    }
  }
}

function subscribeTabUpdated(tabId, cb) {
  let subs = tabUpdateSubscribers.get(tabId);
  if (!subs) {
    subs = new Set();
    tabUpdateSubscribers.set(tabId, subs);
  }
  subs.add(cb);
  if (!sharedOnUpdatedInstalled && chrome?.tabs?.onUpdated?.addListener) {
    chrome.tabs.onUpdated.addListener(dispatchSharedTabUpdate);
    sharedOnUpdatedInstalled = true;
  }
  return () => {
    const cur = tabUpdateSubscribers.get(tabId);
    if (cur) {
      cur.delete(cb);
      if (cur.size === 0) tabUpdateSubscribers.delete(tabId);
    }
    if (tabUpdateSubscribers.size === 0 && sharedOnUpdatedInstalled && chrome?.tabs?.onUpdated?.removeListener) {
      chrome.tabs.onUpdated.removeListener(dispatchSharedTabUpdate);
      sharedOnUpdatedInstalled = false;
    }
  };
}

function stepMayNavigate(step) {
  const action = String(step?.action || "").toLowerCase();
  if (action === "click" || action === "double_click" || action === "press_key") {
    return true;
  }
  if ((action === "fill" || action === "type") && Boolean(step?.submit)) {
    return true;
  }
  return false;
}

async function executeScriptNavSafe(tabId, func, args, opts = {}) {
  const prevUrl = typeof opts.prevUrl === "string" ? opts.prevUrl : "";
  const timeoutMs = Math.max(500, Math.min(Number(opts.timeoutMs) || ACT_NAV_WAIT_TIMEOUT_MS, 20_000));
  const navGraceMs = 400;

  return await new Promise((resolve, reject) => {
    let settled = false;
    let navStarted = false;
    let navCompleted = false;
    let navGraceTimer = null;

    let unsubscribeTabUpdated = () => {};

    const cleanup = () => {
      unsubscribeTabUpdated();
      clearTimeout(hardTimer);
      if (navGraceTimer !== null) {
        clearTimeout(navGraceTimer);
        navGraceTimer = null;
      }
    };

    const done = (val) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(val);
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const onUpdated = (updatedTabId, changeInfo) => {
      if (updatedTabId !== tabId || settled) return;
      if (changeInfo.status === "loading" || (changeInfo.url && changeInfo.url !== prevUrl)) {
        navStarted = true;
        if (navGraceTimer === null) {
          navGraceTimer = setTimeout(() => {
            done({
              result: null,
              navigated: true,
              navCompleted,
              contextDestroyed: true,
            });
          }, navGraceMs);
        }
      }
      if (navStarted && changeInfo.status === "complete") {
        navCompleted = true;
      }
    };

    const hardTimer = setTimeout(() => {
      if (navStarted) {
        done({
          result: null,
          navigated: true,
          navCompleted,
          contextDestroyed: true,
        });
      } else {
        fail(new Error(`Step execution timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);

    unsubscribeTabUpdated = subscribeTabUpdated(tabId, onUpdated);

    try {
      chrome.scripting
        .executeScript({
          target: Number.isInteger(opts.frameId) ? { tabId, frameIds: [opts.frameId] } : { tabId },
          func,
          args,
        })
        .then((res) => {
          done({
            result: res?.[0]?.result ?? null,
            navigated: navStarted,
            navCompleted,
            contextDestroyed: false,
          });
        })
        .catch(async (err) => {
          if (settled) return;
          if (navStarted || isNavigationContextError(err)) {
            try {
              await chrome.tabs.get(tabId);
              done({
                result: null,
                navigated: true,
                navCompleted,
                contextDestroyed: true,
              });
              return;
            } catch (_) {
              // Tab was closed; fall through and surface the original error
            }
          }
          fail(err);
        });
    } catch (err) {
      fail(err);
    }
  });
}

function isRetryableActionabilityFailure(stepRes) {
  return Boolean(
    stepRes &&
      stepRes.ok === false &&
      (isTargetNotFoundError(stepRes.error) ||
        stepRes.disabled === true ||
        stepRes.occluded === true)
  );
}

function validateActParams(params) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("act params must be an object");
  }
  if (
    params.stop_on_error !== undefined &&
    params.stop_on_error !== null &&
    typeof params.stop_on_error !== "boolean"
  ) {
    throw new Error("act 'stop_on_error' must be a boolean");
  }
  if (params.steps !== undefined && params.steps !== null) {
    if (!Array.isArray(params.steps) || params.steps.length === 0) {
      throw new Error("act 'steps' must be a non-empty array");
    }
    for (let i = 0; i < params.steps.length; i += 1) {
      const step = params.steps[i];
      if (!step || typeof step !== "object" || Array.isArray(step)) {
        throw new Error(`act 'steps[${i}]' must be an object`);
      }
      if (typeof step.action !== "string" || step.action.trim() === "") {
        throw new Error(`act 'steps[${i}].action' must be a non-empty string`);
      }
      if (
        step.stop_on_error !== undefined &&
        step.stop_on_error !== null &&
        typeof step.stop_on_error !== "boolean"
      ) {
        throw new Error(`act 'steps[${i}].stop_on_error' must be a boolean`);
      }
    }
    return params.steps;
  }
  if (typeof params.action !== "string" || params.action.trim() === "") {
    throw new Error("act 'action' must be a non-empty string");
  }
  return [params];
}

function shouldStopOnError(step, params) {
  if (typeof step?.stop_on_error === "boolean") return step.stop_on_error;
  if (typeof params?.stop_on_error === "boolean") return params.stop_on_error;
  return true;
}

export {
  ACT_NAV_WAIT_TIMEOUT_MS,
  SPA_AUTO_WAIT_POLL_MS,
  isNavigationContextError,
  isTargetNotFoundError,
  isRetryableActionabilityFailure,
  shouldStopOnError,
  validateActParams,
  resolveAutoWaitMs,
  stepMayNavigate,
  executeScriptNavSafe,
};
