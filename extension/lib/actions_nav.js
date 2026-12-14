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

function stepMayNavigate(step) {
  const action = String(step?.action || "").toLowerCase();
  if (action === "click" || action === "double_click" || action === "press_key" || action === "select") {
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

    const cleanup = () => {
      chrome.tabs.onUpdated.removeListener(onUpdated);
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

    chrome.tabs.onUpdated.addListener(onUpdated);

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

export {
  ACT_NAV_WAIT_TIMEOUT_MS,
  SPA_AUTO_WAIT_POLL_MS,
  isNavigationContextError,
  isTargetNotFoundError,
  resolveAutoWaitMs,
  stepMayNavigate,
  executeScriptNavSafe,
};
