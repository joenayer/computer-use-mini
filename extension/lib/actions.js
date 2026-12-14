// RPC 'act' handler: batched steps[], CDP emulate/block_urls/upload/dialog, drag, wait_for, observe.

import {
  activeDialogs,
  debuggerAttachedTabs,
  lastSnapshots,
  logIgnored,
  sleepMs,
} from "./state.js";
import {
  buildDialogBlockedResponse,
  ensureDebuggerAttached,
  withDebugger,
} from "./debugger.js";
import { applyVisualIndicator, waitIfTabPaused } from "./visuals.js";
import { resolveTab, waitForTabComplete } from "./tabs.js";
import { rpcSnapshot } from "./snapshot.js";
import { injectedExecuteSteps } from "./actions_injected.js";
import {
  ACT_NAV_WAIT_TIMEOUT_MS,
  SPA_AUTO_WAIT_POLL_MS,
  executeScriptNavSafe,
  isNavigationContextError,
  isTargetNotFoundError,
  resolveAutoWaitMs,
  stepMayNavigate,
} from "./actions_nav.js";

async function rpcAct(params = {}) {
  let tab = await resolveTab(params);
  await waitIfTabPaused(tab.id);
  const steps = Array.isArray(params.steps) && params.steps.length > 0
    ? params.steps
    : [params];

  const obs = params.observe;
  const wantObserve =
    obs === true ||
    (typeof obs === "string" && ["diff", "semantic", "hybrid"].includes(obs.trim().toLowerCase()));

  const allStepResults = [];
  let failed = false;
  let lastUrl = tab.url || "";
  let lastTitle = tab.title || "";
  let coalescedDomSteps = 0;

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
    } catch (_) {
      // ignore if tab was closed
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
        if (s.stop_on_error !== false) break;
        continue;
      }
      const waitForLoad = s.wait_for_load !== false;
      const waitMs = Math.max(500, Math.min(Number(s.timeout_ms ?? s.wait_ms ?? 10_000), 20_000));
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
      continue;
    }

    if (action === "emulate") {
      await ensureDebuggerAttached(tab.id);
      const target = { tabId: tab.id };
      if (typeof s.width === "number" && typeof s.height === "number") {
        await chrome.debugger.sendCommand(target, "Emulation.setDeviceMetricsOverride", {
          width: Math.round(s.width),
          height: Math.round(s.height),
          deviceScaleFactor: typeof s.device_scale_factor === "number" ? s.device_scale_factor : 1,
          mobile: Boolean(s.mobile),
        });
      }
      const features = [];
      if (typeof s.dark_mode === "boolean") {
        features.push({ name: "prefers-color-scheme", value: s.dark_mode ? "dark" : "light" });
      }
      if (typeof s.reduced_motion === "boolean") {
        features.push({ name: "prefers-reduced-motion", value: s.reduced_motion ? "reduce" : "no-preference" });
      }
      if (features.length > 0) {
        await chrome.debugger.sendCommand(target, "Emulation.setEmulatedMedia", { features });
      }
      allStepResults.push({ index: i, action: "emulate", ok: true });
      continue;
    }

    if (action === "block_urls") {
      const patterns = Array.isArray(s.patterns) ? s.patterns.map(String) : [];
      await ensureDebuggerAttached(tab.id);
      const target = { tabId: tab.id };
      await chrome.debugger.sendCommand(target, "Network.enable", {});
      await chrome.debugger.sendCommand(target, "Network.setBlockedURLs", { urls: patterns });
      allStepResults.push({ index: i, action: "block_urls", count: patterns.length, ok: true });
      continue;
    }

    if (action === "drag") {
      const fromX = Number(s.from_x);
      const fromY = Number(s.from_y);
      const toX = Number(s.to_x);
      const toY = Number(s.to_y);
      if (![fromX, fromY, toX, toY].every(Number.isFinite)) {
        allStepResults.push({
          index: i,
          action: "drag",
          ok: false,
          error: "drag requires finite numeric from_x, from_y, to_x, to_y",
        });
        failed = true;
        if (s.stop_on_error !== false) break;
        continue;
      }
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: (fx, fy, tx, ty) => {
          const startEl = document.elementFromPoint(fx, fy) || document.body || document.documentElement;
          const endEl = document.elementFromPoint(tx, ty) || document.body || document.documentElement;
          const mk = (x, y, buttons) => ({
            bubbles: true,
            cancelable: true,
            composed: true,
            view: window,
            clientX: x,
            clientY: y,
            button: 0,
            buttons,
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
        },
        args: [fromX, fromY, toX, toY],
      });
      allStepResults.push({ index: i, action: "drag", ok: true });
      continue;
    }

    if (action === "dialog") {
      const accept = typeof s.accept === "boolean" ? s.accept : true;
      const dlgParams = { accept };
      if (typeof s.prompt_text === "string") {
        dlgParams.promptText = s.prompt_text;
      }
      try {
        await withDebugger(tab.id, async (target) => {
          await chrome.debugger.sendCommand(target, "Page.enable", {});
          await chrome.debugger.sendCommand(target, "Page.handleJavaScriptDialog", dlgParams);
        });
        activeDialogs.delete(tab.id);
      } catch (err) {
        if (String(err?.message || err).includes("No dialog is showing")) {
          activeDialogs.delete(tab.id);
        }
        throw err;
      }
      allStepResults.push({ index: i, action: "dialog", accept, ok: true });
      continue;
    }

    if (action === "upload") {
      const files = Array.isArray(s.files) ? s.files.map(String).filter(Boolean) : [];
      if (files.length === 0) {
        allStepResults.push({
          index: i,
          action: "upload",
          ok: false,
          error: "upload requires a non-empty 'files' array",
        });
        failed = true;
        if (s.stop_on_error !== false) break;
        continue;
      }
      const sel =
        s.ref !== undefined && s.ref !== null
          ? `[data-mcp-ref="${String(s.ref).replace(/"/g, '\\"')}"]`
          : typeof s.selector === "string" && s.selector
            ? s.selector
            : "";
      if (!sel) {
        allStepResults.push({
          index: i,
          action: "upload",
          ok: false,
          error: "upload requires 'ref' or 'selector' targeting an <input type=\"file\">",
        });
        failed = true;
        if (s.stop_on_error !== false) break;
        continue;
      }
      const uploadRes = await withDebugger(tab.id, async (target) => {
        const evalExpr = `(() => {
          const sel = ${JSON.stringify(sel)};
          function findDeep(root) {
            try { const m = root.querySelector(sel); if (m) return m; } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.findDeep.querySelector", err); }
            const all = root.querySelectorAll("*");
            for (const n of all) {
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
        if (!objectId) {
          return { ok: false, error: `file input element not found for upload (${sel})` };
        }
        await chrome.debugger.sendCommand(target, "DOM.enable", {});
        await chrome.debugger.sendCommand(target, "DOM.setFileInputFiles", {
          objectId,
          files,
        });
        return { ok: true };
      });
      if (!uploadRes.ok) {
        allStepResults.push({ index: i, action: "upload", ok: false, error: uploadRes.error });
        failed = true;
        if (s.stop_on_error !== false) break;
        continue;
      }
      allStepResults.push({ index: i, action: "upload", files: files.length, ok: true });
      continue;
    }

    if (action === "wait_ms") {
      const ms = Math.max(0, Math.min(Number(s.ms ?? s.wait_ms ?? 250), 15_000));
      await sleepMs(ms);
      await refreshTabState();
      if (tab?.status === "loading" && (hasMoreSteps || wantObserve)) {
        await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
      }
      allStepResults.push({ index: i, action: "wait_ms", ok: true, waited_ms: ms });
      continue;
    }

    if (action === "wait_for") {
      const timeoutMs = Math.max(100, Math.min(Number(s.timeout_ms ?? s.ms ?? 5_000), 20_000));
      const wantSel = s.selector || null;
      const wantText = s.text ? String(s.text).toLowerCase() : null;
      const wantUrl = s.url_contains ? String(s.url_contains) : null;
      if (!wantSel && !wantText && !wantUrl) {
        allStepResults.push({
          index: i,
          action: "wait_for",
          ok: false,
          error: "wait_for requires 'selector', 'text', or 'url_contains'",
        });
        failed = true;
        if (s.stop_on_error !== false) break;
        continue;
      }

      const deadline = Date.now() + timeoutMs;
      let matched = false;
      while (Date.now() <= deadline) {
        await refreshTabState();
        const remaining = Math.max(50, deadline - Date.now());
        if (!wantSel && !wantText && wantUrl) {
          if (String(tab?.url || "").includes(wantUrl)) {
            matched = true;
            break;
          }
          await sleepMs(Math.min(80, remaining));
          continue;
        }

        if (tab?.status === "loading") {
          await sleepMs(Math.min(100, remaining));
          continue;
        }

        try {
          const probe = await executeScriptNavSafe(
            tab.id,
            injectedExecuteSteps,
            [[{ action: "__wait_for_probe", selector: wantSel, text: wantText, url_contains: wantUrl }]],
            { prevUrl: lastUrl, timeoutMs: Math.min(3_000, Math.max(500, remaining)) }
          );
          if (probe.contextDestroyed || probe.navigated) {
            await settleNavigation(Math.min(ACT_NAV_WAIT_TIMEOUT_MS, Math.max(500, deadline - Date.now())));
            continue;
          }
          if (probe.result?.url) lastUrl = probe.result.url;
          if (probe.result?.title !== undefined) lastTitle = probe.result.title;
          if (probe.result?.steps?.[0]?.matched) {
            matched = true;
            break;
          }
        } catch (err) {
          if (isNavigationContextError(err)) {
            await settleNavigation(Math.min(ACT_NAV_WAIT_TIMEOUT_MS, Math.max(500, deadline - Date.now())));
            continue;
          }
          // Ignore transient probe error while page transitions unless deadline expires
        }
        await sleepMs(Math.min(80, Math.max(10, deadline - Date.now())));
      }

      if (!matched) {
        allStepResults.push({
          index: i,
          action: "wait_for",
          ok: false,
          error: `wait_for timed out after ${timeoutMs}ms`,
        });
        failed = true;
        if (s.stop_on_error !== false) break;
      } else {
        allStepResults.push({ index: i, action: "wait_for", ok: true });
      }
      continue;
    }

    // Ensure any in-flight navigation from a prior step has settled before executing DOM step(s).
    if (tab?.status === "loading") {
      await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
    }

    const pollSingleStepAutoWait = async (stepObj, stepAction, mayNavStep, initialStepRes, autoWaitMs) => {
      let currentExecRes = null;
      let currentStepRes = initialStepRes;
      const deadline = Date.now() + autoWaitMs;
      while (
        currentStepRes &&
        currentStepRes.ok === false &&
        isTargetNotFoundError(currentStepRes.error) &&
        Date.now() < deadline
      ) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) break;
        await sleepMs(Math.min(SPA_AUTO_WAIT_POLL_MS, remaining));
        await refreshTabState();
        if (tab?.status === "loading") {
          await settleNavigation(Math.min(ACT_NAV_WAIT_TIMEOUT_MS, Math.max(500, deadline - Date.now())));
        }
        const retryExec = await executeScriptNavSafe(
          tab.id,
          injectedExecuteSteps,
          [[stepObj]],
          { prevUrl: lastUrl, timeoutMs: ACT_NAV_WAIT_TIMEOUT_MS }
        );
        currentExecRes = retryExec;
        if (retryExec.contextDestroyed) {
          if (mayNavStep) {
            if (!retryExec.navCompleted) {
              await sleepMs(50);
            }
            await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
            return {
              execRes: retryExec,
              stepRes: { action: stepAction, ok: true, navigated: true, url: lastUrl },
              contextNavHandled: true,
            };
          }
          if (!retryExec.navCompleted) {
            await sleepMs(50);
          }
          await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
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

    const prevStepUrl = lastUrl;
    const mayNav = stepMayNavigate(s);

    if (!mayNav) {
      // Coalesce consecutive non-navigating DOM steps into one executeScriptNavSafe call.
      const batch = [];
      let j = i;
      while (j < steps.length) {
        const candidate = steps[j] || {};
        const cAction = String(candidate.action || "").toLowerCase();
        if (
          cAction === "navigate" ||
          cAction === "emulate" ||
          cAction === "block_urls" ||
          cAction === "drag" ||
          cAction === "dialog" ||
          cAction === "upload" ||
          cAction === "wait_ms" ||
          cAction === "wait_for" ||
          stepMayNavigate(candidate)
        ) {
          break;
        }
        batch.push({ step: candidate, index: j, action: cAction });
        j++;
      }

      const batchSteps = batch.map((b) => b.step);
      let execRes = await executeScriptNavSafe(
        tab.id,
        injectedExecuteSteps,
        [batchSteps],
        { prevUrl: prevStepUrl, timeoutMs: ACT_NAV_WAIT_TIMEOUT_MS }
      );

      if (execRes.contextDestroyed) {
        // A delayed navigation tore down the page right as a non-navigating batch ran; wait & retry once.
        if (!execRes.navCompleted) {
          await sleepMs(50);
        }
        await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
        execRes = await executeScriptNavSafe(
          tab.id,
          injectedExecuteSteps,
          [batchSteps],
          { prevUrl: lastUrl, timeoutMs: ACT_NAV_WAIT_TIMEOUT_MS }
        );
        if (execRes.contextDestroyed) {
          allStepResults.push({
            index: batch[0].index,
            action: batch[0].action,
            ok: false,
            error: `${batch[0].action} interrupted by page navigation`,
          });
          failed = true;
          if (batch[0].step.stop_on_error !== false) break;
          i = batch[0].index;
          continue;
        }
      }

      const batchPopulatedMeta =
        Boolean(execRes.result?.url) && execRes.result?.title !== undefined;
      let batchUsedAutoWait = false;
      let batchRecordedCount = 0;

      if (execRes.result?.url) lastUrl = execRes.result.url;
      if (execRes.result?.title !== undefined) lastTitle = execRes.result.title;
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
          if (item.step.stop_on_error !== false) {
            stopOuter = true;
            break;
          }
          continue;
        }

        if (stepRes.ok === false && isTargetNotFoundError(stepRes.error)) {
          const autoWaitMs = resolveAutoWaitMs(item.step, params);
          if (autoWaitMs > 0) {
            batchUsedAutoWait = true;
            const polled = await pollSingleStepAutoWait(
              item.step,
              item.action,
              false,
              stepRes,
              autoWaitMs
            );
            stepRes = polled.stepRes;
            if (stepRes.ok !== false && k + 1 < batch.length && batchResults.length <= k + 1) {
              allStepResults.push({ ...stepRes, index: item.index });
              batchRecordedCount += 1;
              lastProcessedIndex = item.index;
              break;
            }
          }
        }

        const recorded = { ...stepRes, index: item.index };
        allStepResults.push(recorded);
        batchRecordedCount += 1;
        lastProcessedIndex = item.index;

        if (recorded.ok === false) {
          failed = true;
          if (item.step.stop_on_error !== false) {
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

    let execRes = await executeScriptNavSafe(
      tab.id,
      injectedExecuteSteps,
      [[s]],
      { prevUrl: prevStepUrl, timeoutMs: ACT_NAV_WAIT_TIMEOUT_MS }
    );

    if (execRes.contextDestroyed) {
      if (!execRes.navCompleted) {
        await sleepMs(50);
      }
      await settleNavigation(ACT_NAV_WAIT_TIMEOUT_MS);
      allStepResults.push({ index: i, action, ok: true, navigated: true, url: lastUrl });
      continue;
    }

    let stepRes = execRes.result?.steps?.[0];
    if (execRes.result?.url) lastUrl = execRes.result.url;
    if (execRes.result?.title !== undefined) lastTitle = execRes.result.title;

    if (!stepRes) {
      allStepResults.push({ index: i, action, ok: false, error: `${action} returned no result` });
      failed = true;
      if (s.stop_on_error !== false) break;
      continue;
    }

    if (stepRes.ok === false && isTargetNotFoundError(stepRes.error)) {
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

    const recorded = { ...stepRes, index: i };
    allStepResults.push(recorded);

    if (recorded.ok === false) {
      failed = true;
      if (s.stop_on_error !== false) break;
      continue;
    }

    if (mayNav) {
      let triggeredNav = execRes.navigated;
      if (!triggeredNav && ((hasMoreSteps && nextAction !== "wait_ms") || wantObserve)) {
        await sleepMs(60);
        const current = await refreshTabState();
        if (current && (current.status === "loading" || (prevStepUrl && current.url && current.url !== prevStepUrl))) {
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

  const out = {
    tab_id: String(tab.id),
    window_id: tab.windowId,
    ...mergedResult,
  };

  if (params._visual) {
    let pt = null;
    if (params.x != null && params.y != null && Number.isFinite(Number(params.x)) && Number.isFinite(Number(params.y))) {
      pt = { x: Number(params.x), y: Number(params.y) };
    } else if (Array.isArray(mergedResult?.steps)) {
      for (let i = mergedResult.steps.length - 1; i >= 0; i--) {
        const r = mergedResult.steps[i];
        if (r && r.x != null && r.y != null && Number.isFinite(Number(r.x)) && Number.isFinite(Number(r.y))) {
          pt = { x: Number(r.x), y: Number(r.y) };
          break;
        }
      }
    }
    applyVisualIndicator(tab, params._visual, pt).catch(() => {});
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
