// RPC 'act' handler: batched steps[], wait_for (with handoff auto-resume), micro-delta, observe.

import { activeDialogs, lastSnapshots, logIgnored, sleepMs } from "./state.js";
import { applyVisualIndicator, waitIfTabPaused } from "./visuals.js";
import { resolveTab, waitForTabComplete } from "./tabs.js";
import { rpcSnapshot } from "./snapshot.js";
import { injectedExecuteSteps } from "./actions_injected.js";
import { injectedWaitForProbe } from "./actions_probe.js";
import { injectedExecuteScroll } from "./actions_scroll.js";
import { parseFrameRef } from "./frame_routing.js";
import {
  ACT_NAV_WAIT_TIMEOUT_MS,
  SPA_AUTO_WAIT_POLL_MS,
  applyTopLevelDialogBlocked,
  buildDialogBlockedStep,
  executeScriptNavSafe,
  isNavigationContextError,
  isRetryableActionabilityFailure,
  shouldStopOnError,
  validateActParams,
  resolveAutoWaitMs,
  stepMayNavigate,
} from "./actions_nav.js";
import {
  captureMicroState,
  computeMicroDelta,
  executeCdpSpecialStep,
  injectedProbeBlockersCleared,
  tryCdpFillFallback,
} from "./actions_cdp.js";

const MUTATING_ACTIONS = new Set([
  "click", "double_click", "right_click", "fill", "type", "press_key",
  "select", "submit", "drag", "upload", "navigate", "dialog",
]);

const NON_INJECTED_ACTIONS = new Set([
  "navigate", "emulate", "block_urls", "drag", "dialog", "upload", "wait_ms", "wait_for", "scroll",
]);

const BLOCKER_CLEAR_POLL_MS = 400;

function resolveStepFrame(step) {
  if (!step || step.ref === undefined || step.ref === null) {
    return { frameId: null, step };
  }
  const parsed = parseFrameRef(step.ref);
  if (parsed.frameId === null) {
    return { frameId: null, step };
  }
  return { frameId: parsed.frameId, step: { ...step, ref: parsed.localRef } };
}

function isMutatingAction(action) {
  return MUTATING_ACTIONS.has(String(action || "").toLowerCase());
}

function stepsAreMutating(steps) {
  return Array.isArray(steps) && steps.some((s) => isMutatingAction(s?.action));
}

function extractVisualPoint(params, mergedResult) {
  if (
    params.x != null &&
    params.y != null &&
    Number.isFinite(Number(params.x)) &&
    Number.isFinite(Number(params.y))
  ) {
    return { x: Number(params.x), y: Number(params.y) };
  }
  if (Array.isArray(mergedResult?.steps)) {
    for (let i = mergedResult.steps.length - 1; i >= 0; i--) {
      const r = mergedResult.steps[i];
      if (r && r.x != null && r.y != null && Number.isFinite(Number(r.x)) && Number.isFinite(Number(r.y))) {
        return { x: Number(r.x), y: Number(r.y) };
      }
    }
  }
  return null;
}

async function rpcAct(params = {}) {
  const steps = validateActParams(params);
  let tab = await resolveTab(params);
  await waitIfTabPaused(tab.id);

  const obs = params.observe;
  const wantObserve =
    obs === true ||
    (typeof obs === "string" && ["diff", "semantic", "hybrid"].includes(obs.trim().toLowerCase()));

  const allStepResults = [];
  let failed = false;
  let lastUrl = tab.url || "";
  let lastTitle = tab.title || "";
  let coalescedDomSteps = 0;

  const hasMutating = stepsAreMutating(steps);
  const firstAction = String(steps[0]?.action || "").toLowerCase();
  let preState =
    hasMutating && NON_INJECTED_ACTIONS.has(firstAction)
      ? await captureMicroState(tab.id, lastUrl, lastTitle)
      : null;
  let postState = null;

  const refreshTabState = async () => {
    try {
      const latest = await chrome.tabs.get(tab.id);
      if (latest) {
        const prev = lastUrl;
        tab = latest;
        if (tab.url) lastUrl = tab.url;
        if (tab.title !== undefined) lastTitle = tab.title;
        if (prev && tab.url && tab.url !== prev) {
          lastSnapshots.delete(String(tab.id));
        }
      }
    } catch (err) {
      logIgnored("act.refreshTabState", err);
    }
    return tab;
  };

  const settleNavigation = async (timeoutMs = ACT_NAV_WAIT_TIMEOUT_MS) => {
    const loaded = await waitForTabComplete(tab.id, timeoutMs);
    if (loaded) {
      tab = loaded;
    } else {
      await refreshTabState();
    }
    lastSnapshots.delete(String(tab.id));
    if (tab?.url) lastUrl = tab.url;
    if (tab?.title !== undefined) lastTitle = tab.title;
  };

  const settleDestroyed = async (execRes) => {
    if (!execRes.navCompleted) await sleepMs(50);
    await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
  };

  const applyExecMeta = (execRes) => {
    if (execRes.result?.url) lastUrl = execRes.result.url;
    if (execRes.result?.title !== undefined) lastTitle = execRes.result.title;
    if (hasMutating) {
      if (!preState && execRes.result?.pre_state) {
        preState = execRes.result.pre_state;
      }
      if (typeof execRes.result?.dom_len === "number") {
        postState = {
          url: execRes.result.url || lastUrl,
          title: execRes.result.title ?? lastTitle,
          dom_len: execRes.result.dom_len,
        };
      }
    }
  };

  const pollSingleStepAutoWait = async (stepObj, stepAction, mayNavStep, initialStepRes, autoWaitMs, injectedFn = injectedExecuteSteps, wrapArgs = (st) => [[st]]) => {
    let currentExecRes = null;
    let currentStepRes = initialStepRes;
    const deadline = Date.now() + autoWaitMs;
    while (
      isRetryableActionabilityFailure(currentStepRes) &&
      Date.now() < deadline
    ) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      await sleepMs(Math.min(SPA_AUTO_WAIT_POLL_MS, remaining));
      await refreshTabState();
      if (tab?.status === "loading") {
        await settleNavigation(Math.min(ACT_NAV_WAIT_TIMEOUT_MS, Math.max(500, deadline - Date.now())));
      }
      const { frameId: retryFrameId, step: retryStep } = resolveStepFrame(stepObj);
      const retryExec = await executeScriptNavSafe(tab.id, injectedFn, wrapArgs(retryStep), {
        prevUrl: lastUrl,
        timeoutMs: ACT_NAV_WAIT_TIMEOUT_MS,
        frameId: retryFrameId,
      });
      currentExecRes = retryExec;
      if (retryExec.blockedByDialog) {
        return {
          execRes: retryExec,
          stepRes: buildDialogBlockedStep(stepAction, retryExec.dialog),
          contextNavHandled: false,
        };
      }
      if (retryExec.contextDestroyed) {
        await settleDestroyed(retryExec);
        if (mayNavStep) {
          return {
            execRes: retryExec,
            stepRes: { action: stepAction, ok: true, navigated: true, url: lastUrl },
            contextNavHandled: true,
          };
        }
        continue;
      }
      if (retryExec.result?.url) lastUrl = retryExec.result.url;
      if (retryExec.result?.title !== undefined) lastTitle = retryExec.result.title;
      currentStepRes = retryExec.result?.steps?.[0] || {
        action: stepAction,
        ok: false,
        error: `${stepAction} returned no result`,
      };
    }
    return { execRes: currentExecRes, stepRes: currentStepRes, contextNavHandled: false };
  };

  const parseClampedMs = (rawVal, fallback, min, max) => {
    const rawNum =
      typeof rawVal === "number"
        ? rawVal
        : typeof rawVal === "string" && rawVal.trim() !== ""
          ? Number(rawVal)
          : Number.NaN;
    return Number.isFinite(rawNum) ? Math.max(min, Math.min(Math.trunc(rawNum), max)) : fallback;
  };

  const parseOptionalNonEmptyStr = (step, action, key) => {
    const raw = step?.[key];
    if (raw === undefined || raw === null) return { ok: true, value: null };
    if (typeof raw !== "string" || raw.trim() === "") {
      return { ok: false, error: `${action} '${key}' must be a non-empty string` };
    }
    return { ok: true, value: raw };
  };

  const parseOptionalBool = (step, action, key, defaultVal) => {
    const raw = step?.[key];
    if (raw === undefined || raw === null) return { ok: true, value: defaultVal };
    if (typeof raw !== "boolean") {
      return { ok: false, error: `${action} '${key}' must be a boolean` };
    }
    return { ok: true, value: raw };
  };

  const handleWaitFor = async (s, index) => {
    const selRes = parseOptionalNonEmptyStr(s, "wait_for", "selector");
    if (!selRes.ok) return { index, action: "wait_for", ok: false, error: selRes.error };
    const textRes = parseOptionalNonEmptyStr(s, "wait_for", "text");
    if (!textRes.ok) return { index, action: "wait_for", ok: false, error: textRes.error };
    const urlRes = parseOptionalNonEmptyStr(s, "wait_for", "url_contains");
    if (!urlRes.ok) return { index, action: "wait_for", ok: false, error: urlRes.error };
    const urlNotRes = parseOptionalNonEmptyStr(s, "wait_for", "url_not_contains");
    if (!urlNotRes.ok) return { index, action: "wait_for", ok: false, error: urlNotRes.error };
    const blkRes = parseOptionalBool(s, "wait_for", "blocker_cleared", false);
    if (!blkRes.ok) return { index, action: "wait_for", ok: false, error: blkRes.error };

    const wantSel = selRes.value;
    const wantTextRaw = textRes.value;
    const wantText = wantTextRaw ? wantTextRaw.toLowerCase() : null;
    const wantUrl = urlRes.value;
    const wantUrlNot = urlNotRes.value;
    const wantBlockerCleared = blkRes.value;
    const maxTimeout = wantBlockerCleared || wantUrlNot ? 120_000 : 20_000;
    const timeoutMs = parseClampedMs(s.timeout_ms ?? s.ms, 5_000, 100, maxTimeout);

    if (!wantSel && !wantText && !wantUrl && !wantUrlNot && !wantBlockerCleared) {
      return {
        index,
        action: "wait_for",
        ok: false,
        error: "wait_for requires 'selector', 'text', 'url_contains', 'url_not_contains', or 'blocker_cleared'",
      };
    }

    const awaitedParts = [];
    if (wantSel) awaitedParts.push(`selector="${wantSel}"`);
    if (wantTextRaw) awaitedParts.push(`text="${wantTextRaw}"`);
    if (wantUrl) awaitedParts.push(`url_contains="${wantUrl}"`);
    if (wantUrlNot) awaitedParts.push(`url_not_contains="${wantUrlNot}"`);
    if (wantBlockerCleared) awaitedParts.push("blocker_cleared=true");
    const conditionDesc = awaitedParts.join(" && ");

    const pollInterval = wantBlockerCleared ? BLOCKER_CLEAR_POLL_MS : 80;
    const deadline = Date.now() + timeoutMs;
    let matched = false;
    let lastReadyState = null;

    while (Date.now() <= deadline) {
      const openDlg = activeDialogs.get(tab.id);
      if (openDlg) {
        return { ...buildDialogBlockedStep("wait_for", openDlg, index), blocked_by_dialog: true };
      }
      await refreshTabState();
      const remaining = Math.max(50, deadline - Date.now());
      const curUrl = String(tab?.url || lastUrl || "");
      const urlOk =
        (!wantUrl || curUrl.includes(wantUrl)) &&
        (!wantUrlNot || !curUrl.includes(wantUrlNot));

      if (!urlOk) {
        await sleepMs(Math.min(pollInterval, remaining));
        continue;
      }
      if (!wantSel && !wantText && !wantBlockerCleared) {
        matched = true;
        break;
      }
      if (tab?.status === "loading") {
        await sleepMs(Math.min(Math.max(100, pollInterval), remaining));
        continue;
      }

      try {
        let domOk = true;
        if (wantSel || wantText) {
          const probe = await executeScriptNavSafe(
            tab.id,
            injectedWaitForProbe,
            [{ selector: wantSel, text: wantText, url_contains: wantUrl }],
            { prevUrl: lastUrl, timeoutMs: Math.min(3_000, Math.max(500, remaining)) }
          );
          if (probe.blockedByDialog) return buildDialogBlockedStep("wait_for", probe.dialog, index);
          if (probe.contextDestroyed || probe.navigated) {
            await settleNavigation(Math.min(ACT_NAV_WAIT_TIMEOUT_MS, Math.max(500, deadline - Date.now())));
            continue;
          }
          if (probe.result?.url) lastUrl = probe.result.url;
          if (probe.result?.title !== undefined) lastTitle = probe.result.title;
          if (probe.result?.ready_state) lastReadyState = probe.result.ready_state;
          domOk = Boolean(probe.result?.matched);
        }

        if (domOk && wantBlockerCleared) {
          const blk = await executeScriptNavSafe(
            tab.id,
            injectedProbeBlockersCleared,
            [],
            { prevUrl: lastUrl, timeoutMs: Math.min(3_000, Math.max(500, remaining)) }
          );
          if (blk.blockedByDialog) return buildDialogBlockedStep("wait_for", blk.dialog, index);
          if (blk.contextDestroyed || blk.navigated) {
            await settleNavigation(Math.min(ACT_NAV_WAIT_TIMEOUT_MS, Math.max(500, deadline - Date.now())));
            continue;
          }
          if (blk.result?.url) lastUrl = blk.result.url;
          if (blk.result?.title !== undefined) lastTitle = blk.result.title;
          domOk = Boolean(blk.result?.cleared);
        }

        if (domOk) {
          matched = true;
          break;
        }
      } catch (err) {
        const openDlg = activeDialogs.get(tab.id);
        if (openDlg) {
          return { ...buildDialogBlockedStep("wait_for", openDlg, index), blocked_by_dialog: true };
        }
        if (isNavigationContextError(err)) {
          await settleNavigation(Math.min(ACT_NAV_WAIT_TIMEOUT_MS, Math.max(500, deadline - Date.now())));
          continue;
        }
        logIgnored("act.wait_for.probe", err);
      }
      await sleepMs(Math.min(pollInterval, Math.max(10, deadline - Date.now())));
    }

    if (!matched) {
      await refreshTabState();
      const curStatus = tab?.status || "unknown";
      const readyState = lastReadyState || (curStatus === "complete" ? "complete" : curStatus);
      return {
        index,
        action: "wait_for",
        ok: false,
        url: lastUrl,
        title: lastTitle,
        status: curStatus,
        ready_state: readyState,
        awaited: conditionDesc,
        error: `wait_for timed out after ${timeoutMs}ms waiting for ${conditionDesc} (url=${lastUrl || "unknown"}, title=${JSON.stringify(lastTitle || "")}, status=${curStatus}, ready_state=${readyState})`,
      };
    }
    const res = { index, action: "wait_for", ok: true };
    if (wantBlockerCleared) {
      res.blocker_cleared = true;
      res.url = lastUrl;
    } else if (wantUrlNot) {
      res.url = lastUrl;
    }
    return res;
  };

  for (let i = 0; i < steps.length; i++) {
    const s = steps[i] || {};
    const action = String(s.action || "").toLowerCase();
    const hasMoreSteps = i + 1 < steps.length;
    const nextAction = hasMoreSteps ? String(steps[i + 1]?.action || "").toLowerCase() : "";

    if (action === "navigate") {
      const url = typeof s.url === "string" ? s.url.trim() : "";
      if (!url) {
        allStepResults.push({ index: i, action: "navigate", ok: false, error: "navigate step requires 'url'" });
        failed = true;
        if (shouldStopOnError(s, params)) break;
        continue;
      }
      const wflRes = parseOptionalBool(s, "navigate", "wait_for_load", true);
      if (!wflRes.ok) {
        allStepResults.push({ index: i, action: "navigate", ok: false, error: wflRes.error });
        failed = true;
        if (shouldStopOnError(s, params)) break;
        continue;
      }
      const waitForLoad = wflRes.value;
      const waitMs = parseClampedMs(s.timeout_ms ?? s.wait_ms, 10_000, 500, 20_000);
      let updated = await chrome.tabs.update(tab.id, { url });
      if (waitForLoad && url !== "about:blank") {
        const loaded = await waitForTabComplete(tab.id, waitMs);
        if (loaded) updated = loaded;
      }
      tab = updated || (await chrome.tabs.get(tab.id));
      lastSnapshots.delete(String(tab.id));
      lastUrl = tab.url || url;
      lastTitle = tab.title || "";
      allStepResults.push({ index: i, action: "navigate", ok: true, url: lastUrl });
      postState = null;
      continue;
    }

    if (
      action === "emulate" ||
      action === "block_urls" ||
      action === "drag" ||
      action === "dialog" ||
      action === "upload"
    ) {
      const special = await executeCdpSpecialStep(tab.id, action, s, i, { waitForSelectorMs: s.wait_for_selector_ms ?? s.timeout_ms ?? params.wait_for_selector_ms ?? params.timeout_ms });
      allStepResults.push(special.result);
      if (special.resetsPostState) postState = null;
      if (special.result.ok === false) {
        failed = true;
        if (special.result.blocked_by_dialog || shouldStopOnError(s, params)) break;
      }
      continue;
    }

    if (action === "wait_ms") {
      const ms = parseClampedMs(s.ms ?? s.wait_ms, 250, 0, 15_000);
      await sleepMs(ms);
      await refreshTabState();
      if (tab?.status === "loading" && (hasMoreSteps || wantObserve)) {
        await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
      }
      allStepResults.push({ index: i, action: "wait_ms", ok: true, waited_ms: ms });
      continue;
    }

    if (action === "wait_for") {
      const waitRes = await handleWaitFor(s, i);
      allStepResults.push(waitRes);
      if (waitRes.ok === false) {
        failed = true;
        if (waitRes.blocked_by_dialog || shouldStopOnError(s, params)) break;
      }
      continue;
    }

    if (action === "scroll") {
      if (tab?.status === "loading") await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
      const { frameId: scrollFrameId, step: scrollStep } = resolveStepFrame(s);
      let scrollExec = await executeScriptNavSafe(tab.id, injectedExecuteScroll, [scrollStep], {
        prevUrl: lastUrl,
        timeoutMs: ACT_NAV_WAIT_TIMEOUT_MS,
        frameId: scrollFrameId,
      });
      if (scrollExec.contextDestroyed) {
        await settleDestroyed(scrollExec);
        scrollExec = await executeScriptNavSafe(tab.id, injectedExecuteScroll, [scrollStep], {
          prevUrl: lastUrl,
          timeoutMs: ACT_NAV_WAIT_TIMEOUT_MS,
          frameId: scrollFrameId,
        });
      }
      if (scrollExec.blockedByDialog) {
        allStepResults.push(buildDialogBlockedStep("scroll", scrollExec.dialog, i));
        failed = true;
        break;
      }
      applyExecMeta(scrollExec);
      let scrollRes = scrollExec.result?.steps?.[0] || {
        index: i,
        action: "scroll",
        ok: false,
        error: "scroll returned no result",
      };
      const autoWaitMs = resolveAutoWaitMs(s, params);
      if (autoWaitMs > 0 && isRetryableActionabilityFailure(scrollRes)) {
        const waited = await pollSingleStepAutoWait(
          s,
          "scroll",
          false,
          scrollRes,
          autoWaitMs,
          injectedExecuteScroll,
          (st) => [st]
        );
        if (waited.execRes) applyExecMeta(waited.execRes);
        scrollRes = waited.stepRes;
      }
      allStepResults.push({ ...scrollRes, index: i });
      if (scrollRes.ok === false) {
        failed = true;
        if (scrollRes.blocked_by_dialog || shouldStopOnError(s, params)) break;
      }
      continue;
    }

    if (tab?.status === "loading") {
      await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
    }

    const prevStepUrl = lastUrl;
    const mayNav = stepMayNavigate(s);

    if (!mayNav) {
      const batch = [];
      let batchFrameId = undefined;
      let j = i;
      while (j < steps.length) {
        const candidate = steps[j] || {};
        const cAction = String(candidate.action || "").toLowerCase();
        if (NON_INJECTED_ACTIONS.has(cAction) || stepMayNavigate(candidate)) break;
        const resolved = resolveStepFrame(candidate);
        if (batchFrameId === undefined) {
          batchFrameId = resolved.frameId;
        } else if (resolved.frameId !== batchFrameId) {
          break;
        }
        batch.push({ step: resolved.step, index: j, action: cAction });
        j++;
      }

      const batchSteps = batch.map((b) =>
        typeof b.step.stop_on_error !== "boolean" && typeof params.stop_on_error === "boolean"
          ? { ...b.step, stop_on_error: params.stop_on_error }
          : b.step
      );
      let execRes = await executeScriptNavSafe(tab.id, injectedExecuteSteps, [batchSteps], {
        prevUrl: prevStepUrl,
        timeoutMs: ACT_NAV_WAIT_TIMEOUT_MS,
        frameId: batchFrameId ?? null,
      });

      if (execRes.contextDestroyed) {
        await settleDestroyed(execRes);
        execRes = await executeScriptNavSafe(tab.id, injectedExecuteSteps, [batchSteps], {
          prevUrl: lastUrl,
          timeoutMs: ACT_NAV_WAIT_TIMEOUT_MS,
          frameId: batchFrameId ?? null,
        });
        if (execRes.contextDestroyed) {
          allStepResults.push({
            index: batch[0].index,
            action: batch[0].action,
            ok: false,
            error: `${batch[0].action} interrupted by page navigation`,
          });
          failed = true;
          if (shouldStopOnError(batch[0].step, params)) break;
          i = batch[0].index;
          continue;
        }
      }

      if (execRes.blockedByDialog) {
        allStepResults.push(buildDialogBlockedStep(batch[0].action, execRes.dialog, batch[0].index));
        failed = true;
        break;
      }

      const batchPopulatedMeta =
        Boolean(execRes.result?.url) && execRes.result?.title !== undefined;
      let batchUsedAutoWait = false;
      let batchRecordedCount = 0;

      applyExecMeta(execRes);
      const batchResults = Array.isArray(execRes.result?.steps) ? execRes.result.steps : [];

      let stopOuter = false;
      let lastProcessedIndex = batch[batch.length - 1].index;

      for (let k = 0; k < batch.length; k++) {
        const item = batch[k];
        let stepRes = batchResults[k];

        if (!stepRes) {
          allStepResults.push({
            index: item.index,
            action: item.action,
            ok: false,
            error: `${item.action} returned no result`,
          });
          batchRecordedCount += 1;
          failed = true;
          lastProcessedIndex = item.index;
          if (shouldStopOnError(item.step, params)) {
            stopOuter = true;
            break;
          }
          continue;
        }

        if (isRetryableActionabilityFailure(stepRes) && batchResults.length <= k + 1) {
          const autoWaitMs = resolveAutoWaitMs(item.step, params);
          if (autoWaitMs > 0) {
            batchUsedAutoWait = true;
            const polled = await pollSingleStepAutoWait(item.step, item.action, false, stepRes, autoWaitMs);
            stepRes = polled.stepRes;
            if (stepRes.ok !== false && k + 1 < batch.length && batchResults.length <= k + 1) {
              allStepResults.push({ ...stepRes, index: item.index });
              batchRecordedCount += 1;
              lastProcessedIndex = item.index;
              break;
            }
          }
        }

        if (stepRes.action === "fill" && stepRes.ok !== false && stepRes.fallback_needed) {
          stepRes = await tryCdpFillFallback(tab.id, item.step, stepRes);
          postState = null;
        }

        const recorded = { ...stepRes, index: item.index };
        allStepResults.push(recorded);
        batchRecordedCount += 1;
        lastProcessedIndex = item.index;

        if (recorded.ok === false) {
          failed = true;
          if (recorded.blocked_by_dialog || shouldStopOnError(item.step, params)) {
            stopOuter = true;
            break;
          }
        }
      }

      if (batchPopulatedMeta && !batchUsedAutoWait) {
        coalescedDomSteps += batchRecordedCount;
      }

      i = lastProcessedIndex;
      if (stopOuter) break;
      continue;
    }

    const { frameId: singleFrameId, step: rawSingleStep } = resolveStepFrame(s);
    const singleStep =
      typeof rawSingleStep.stop_on_error !== "boolean" && typeof params.stop_on_error === "boolean"
        ? { ...rawSingleStep, stop_on_error: params.stop_on_error }
        : rawSingleStep;
    let execRes = await executeScriptNavSafe(tab.id, injectedExecuteSteps, [[singleStep]], {
      prevUrl: prevStepUrl,
      timeoutMs: ACT_NAV_WAIT_TIMEOUT_MS,
      frameId: singleFrameId,
    });

    if (execRes.blockedByDialog) {
      allStepResults.push(buildDialogBlockedStep(action, execRes.dialog, i));
      failed = true;
      break;
    }

    if (execRes.contextDestroyed) {
      await settleDestroyed(execRes);
      allStepResults.push({ index: i, action, ok: true, navigated: true, url: lastUrl });
      postState = null;
      continue;
    }

    let stepRes = execRes.result?.steps?.[0];
    applyExecMeta(execRes);

    if (!stepRes) {
      allStepResults.push({ index: i, action, ok: false, error: `${action} returned no result` });
      failed = true;
      if (shouldStopOnError(s, params)) break;
      continue;
    }

    if (isRetryableActionabilityFailure(stepRes)) {
      const autoWaitMs = resolveAutoWaitMs(s, params);
      if (autoWaitMs > 0) {
        const polled = await pollSingleStepAutoWait(s, action, true, stepRes, autoWaitMs);
        if (polled.execRes) execRes = polled.execRes;
        stepRes = polled.stepRes;
        if (polled.contextNavHandled) {
          allStepResults.push({ ...stepRes, index: i });
          continue;
        }
      }
    }

    if (stepRes.action === "fill" && stepRes.ok !== false && stepRes.fallback_needed) {
      stepRes = await tryCdpFillFallback(tab.id, s, stepRes);
      postState = null;
    }

    const recorded = { ...stepRes, index: i };
    allStepResults.push(recorded);

    if (recorded.ok === false) {
      failed = true;
      if (recorded.blocked_by_dialog || shouldStopOnError(s, params)) break;
      continue;
    }

    if (mayNav) {
      let triggeredNav = execRes.navigated;
      if (!triggeredNav && ((hasMoreSteps && nextAction !== "wait_ms") || wantObserve)) {
        await sleepMs(60);
        const current = await refreshTabState();
        if (
          current &&
          (current.status === "loading" || (prevStepUrl && current.url && current.url !== prevStepUrl))
        ) {
          triggeredNav = true;
        }
      }
      if (triggeredNav) {
        if (!execRes.navCompleted || tab?.status === "loading") {
          await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
        } else {
          await refreshTabState();
          lastSnapshots.delete(String(tab.id));
        }
        recorded.navigated = true;
        recorded.url = lastUrl;
        postState = null;
      }
    }
  }

  if (coalescedDomSteps === 0 || coalescedDomSteps !== allStepResults.length) {
    await refreshTabState();
  }

  const mergedResult = {
    ok: !failed && allStepResults.every((r) => r.ok),
    url: lastUrl,
    title: lastTitle,
    steps: allStepResults,
  };
  const out = applyTopLevelDialogBlocked(
    { tab_id: String(tab.id), window_id: tab.windowId, ...mergedResult },
    tab,
    allStepResults,
    activeDialogs.get(tab.id) || null
  );

  if (hasMutating) {
    const before = preState || { url: lastUrl, title: lastTitle, dom_len: null };
    const openDialog = out.pending_dialog || activeDialogs.get(tab.id) || null;
    let after = postState;
    if (!after || (after.url !== lastUrl && lastUrl)) {
      after = openDialog
        ? { url: lastUrl, title: lastTitle, dom_len: before.dom_len }
        : await captureMicroState(tab.id, lastUrl, lastTitle);
    }
    out.delta = computeMicroDelta(before, after, openDialog);
  }

  if (params._visual) {
    const pt = extractVisualPoint(params, mergedResult);
    applyVisualIndicator(tab, params._visual, pt).catch((err) =>
      logIgnored("act.applyVisualIndicator", err)
    );
  }

  if (wantObserve) {
    if (tab?.status === "loading") {
      await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
      out.url = lastUrl;
      out.title = lastTitle;
    }
    const obsNorm = typeof obs === "string" ? obs.trim().toLowerCase() : "diff";
    const snapParams = {
      tab_id: String(tab.id),
      mode: obsNorm === "diff" ? params.observe_mode || "semantic" : obsNorm,
      since: obsNorm === "diff" ? "latest" : undefined,
      quality: params.quality,
      max_elements: params.max_elements || 80,
      viewport_only: params.viewport_only === true,
    };
    try {
      out.snapshot = await rpcSnapshot(snapParams, tab);
    } catch (err) {
      if (isNavigationContextError(err)) {
        await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
        out.url = lastUrl;
        out.title = lastTitle;
        out.snapshot = await rpcSnapshot(snapParams, tab);
      } else {
        throw err;
      }
    }
  }

  return out;
}

export { rpcAct };
