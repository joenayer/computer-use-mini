// Page-injected batched DOM action runner for chrome.scripting.executeScript.
// Must remain 100% self-contained (zero module-scope references) because MV3 serializes
// `injectedExecuteSteps.toString()` directly into the target tab's execution context.

function injectedExecuteSteps(steps) {
  function deepQuerySelector(root, selector) {
    if (!root) return null;
    try {
      const direct = root.querySelector && root.querySelector(selector);
      if (direct) return direct;
    } catch (_) {
      return null;
    }
    const all = root.querySelectorAll ? root.querySelectorAll("*") : [];
    for (const el of all) {
      if (el.shadowRoot) {
        const found = deepQuerySelector(el.shadowRoot, selector);
        if (found) return found;
      }
      if (el.tagName === "IFRAME") {
        try {
          if (el.contentDocument) {
            const found = deepQuerySelector(el.contentDocument, selector);
            if (found) return found;
          }
        } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.deepQuerySelector.iframe", err); }
      }
    }
    return null;
  }

  function deepElementFromPoint(x, y) {
    let doc = document;
    let cx = x;
    let cy = y;
    let el = null;
    for (let depth = 0; depth < 12; depth++) {
      const miniInd = doc && doc.getElementById ? doc.getElementById("__mini_mcp_ind__") : null;
      const prevIndDisp = miniInd ? miniInd.style.display : null;
      if (miniInd) miniInd.style.display = "none";
      let hit = null;
      try {
        hit = doc && typeof doc.elementFromPoint === "function" ? doc.elementFromPoint(cx, cy) : null;
      } finally {
        if (miniInd) miniInd.style.display = prevIndDisp || "";
      }
      if (!hit || hit === el) break;
      el = hit;
      if (el.shadowRoot && typeof el.shadowRoot.elementFromPoint === "function") {
        doc = el.shadowRoot;
        continue;
      }
      if (el.tagName && el.tagName.toUpperCase() === "IFRAME") {
        try {
          if (el.contentDocument) {
            const fr = el.getBoundingClientRect();
            cx -= fr.left;
            cy -= fr.top;
            doc = el.contentDocument;
            continue;
          }
        } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.deepElementFromPoint.iframe", err); }
      }
      break;
    }
    return el;
  }

  function deepContainsText(root, needleLower) {
    if (!root) return false;
    if (root === document && document.body && (document.body.innerText || "").toLowerCase().includes(needleLower)) {
      return true;
    }
    if (root !== document && (root.textContent || "").toLowerCase().includes(needleLower)) {
      return true;
    }
    const all = root.querySelectorAll ? root.querySelectorAll("*") : [];
    for (const el of all) {
      if (el.shadowRoot && deepContainsText(el.shadowRoot, needleLower)) return true;
      if (el.tagName && el.tagName.toUpperCase() === "IFRAME") {
        try {
          if (el.contentDocument && deepContainsText(el.contentDocument, needleLower)) return true;
        } catch (err) { if (typeof logIgnored === "function") logIgnored("injected.deepContainsText.iframe", err); }
      }
    }
    return false;
  }

  function resolveTarget(step) {
    if (step.ref !== undefined && step.ref !== null) {
      const cleanedRef = typeof step.ref === "string" ? step.ref.trim().replace(/^\[|\]$/g, "") : step.ref;
      const refKey = Number(cleanedRef);
      if (!Number.isFinite(refKey)) {
        return { el: null, reason: `Invalid ref "${step.ref}". Pass a numeric [ref] from browser_snapshot.` };
      }
      const refMap = window.__mcpRefMap;
      const cached = refMap && refMap[refKey];
      if (cached && cached.el) {
        if (cached.el.isConnected) {
          return { el: cached.el, reason: null };
        }
        const byAttr = deepQuerySelector(document, `[data-mcp-ref="${refKey}"]`);
        if (byAttr && byAttr.isConnected) return { el: byAttr, reason: null };
        return {
          el: null,
          reason: `Stale ref [${refKey}]: element is detached from the DOM. Call browser_snapshot to refresh refs.`,
        };
      }
      const byAttr = deepQuerySelector(document, `[data-mcp-ref="${refKey}"]`);
      if (byAttr && byAttr.isConnected) return { el: byAttr, reason: null };
      if (!refMap) {
        return {
          el: null,
          reason: `Ref [${refKey}] unavailable: no snapshot has been captured on this page yet. Call browser_snapshot first.`,
        };
      }
      return {
        el: null,
        reason: `Stale or unknown ref [${refKey}]: not found in current DOM. Call browser_snapshot to refresh refs.`,
      };
    }
    if (typeof step.selector === "string" && step.selector) {
      const found = deepQuerySelector(document, step.selector);
      if (found && found.isConnected) return { el: found, reason: null };
      return {
        el: null,
        reason: `Selector "${step.selector}" matched no connected element. Call browser_snapshot to inspect current DOM.`,
      };
    }
    if (typeof step.x === "number" && typeof step.y === "number") {
      const found = deepElementFromPoint(step.x, step.y);
      if (found && found.isConnected) return { el: found, reason: null };
      return {
        el: null,
        reason: `No element found at coordinates (${step.x}, ${step.y}).`,
      };
    }
    return {
      el: null,
      reason: "No target specified (provide ref, selector, or x/y coordinates).",
    };
  }

  function setNativeValue(el, value, fireChange = true) {
    const strVal = String(value ?? "");
    const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    if (el.isContentEditable) {
      el.focus();
      el.textContent = strVal;
      const inputEv = typeof win.InputEvent === "function"
        ? new win.InputEvent("input", { bubbles: true, cancelable: true, composed: true, data: strVal, inputType: "insertText" })
        : new win.Event("input", { bubbles: true, cancelable: true, composed: true });
      el.dispatchEvent(inputEv);
      if (fireChange) {
        el.dispatchEvent(new win.Event("change", { bubbles: true, composed: true }));
      }
      return;
    }
    const tag = el.tagName;
    const proto =
      tag === "TEXTAREA"
        ? win.HTMLTextAreaElement.prototype
        : tag === "SELECT"
        ? win.HTMLSelectElement.prototype
        : tag === "INPUT"
        ? win.HTMLInputElement.prototype
        : null;
    const descriptor = proto ? Object.getOwnPropertyDescriptor(proto, "value") : null;
    if (descriptor && typeof descriptor.set === "function") {
      descriptor.set.call(el, strVal);
    } else if ("value" in el) {
      el.value = strVal;
    } else {
      el.textContent = strVal;
    }
    const inputEv = typeof win.InputEvent === "function"
      ? new win.InputEvent("input", { bubbles: true, cancelable: true, composed: true, data: strVal, inputType: "insertText" })
      : new win.Event("input", { bubbles: true, cancelable: true, composed: true });
    el.dispatchEvent(inputEv);
    if (fireChange) {
      el.dispatchEvent(
        new win.Event("change", { bubbles: true, cancelable: true, composed: true })
      );
    }
  }

  function dispatchPointerClick(el, step, mode = "click") {
    const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
    const rect = el.getBoundingClientRect();
    let frameOx = 0;
    let frameOy = 0;
    if (typeof step.x === "number" || typeof step.y === "number") {
      let w = win;
      while (w && w !== window.top && w.frameElement) {
        try {
          const fr = w.frameElement.getBoundingClientRect();
          frameOx += fr.left;
          frameOy += fr.top;
          w = w.parent;
        } catch (_) {
          break;
        }
      }
    }
    const clientX = typeof step.x === "number" ? step.x - frameOx : rect.left + rect.width / 2;
    const clientY = typeof step.y === "number" ? step.y - frameOy : rect.top + rect.height / 2;
    const isRight = mode === "right";
    const opts = {
      bubbles: true,
      cancelable: true,
      composed: true,
      view: win,
      clientX,
      clientY,
      button: isRight ? 2 : 0,
      buttons: isRight ? 2 : 1,
    };
    el.dispatchEvent(new win.PointerEvent("pointerover", opts));
    el.dispatchEvent(new win.MouseEvent("mouseover", opts));
    el.dispatchEvent(new win.PointerEvent("pointerdown", opts));
    el.dispatchEvent(new win.MouseEvent("mousedown", opts));
    if (typeof el.focus === "function") el.focus({ preventScroll: true });
    el.dispatchEvent(new win.PointerEvent("pointerup", { ...opts, buttons: 0 }));
    el.dispatchEvent(new win.MouseEvent("mouseup", { ...opts, buttons: 0 }));
    if (isRight) {
      el.dispatchEvent(new win.MouseEvent("contextmenu", { ...opts, buttons: 0 }));
      return { x: Math.round(clientX), y: Math.round(clientY) };
    }
    if (typeof el.click === "function") {
      el.click();
    } else {
      el.dispatchEvent(new win.MouseEvent("click", { ...opts, buttons: 0 }));
    }
    if (mode === "double") {
      el.dispatchEvent(new win.MouseEvent("dblclick", { ...opts, detail: 2, buttons: 0 }));
    }
    return { x: Math.round(clientX), y: Math.round(clientY) };
  }

  function dispatchKey(el, key, step) {
    const target = el || document.activeElement || document.body;
    const win = (target.ownerDocument && target.ownerDocument.defaultView) || window;
    const modSet = new Set(
      Array.isArray(step.modifiers)
        ? step.modifiers.map((m) => String(m || "").toLowerCase())
        : []
    );
    const ctrlKey = Boolean(step.ctrl || step.ctrlKey || modSet.has("ctrl") || modSet.has("control"));
    const altKey = Boolean(step.alt || step.altKey || modSet.has("alt"));
    const shiftKey = Boolean(step.shift || step.shiftKey || modSet.has("shift"));
    const metaKey = Boolean(
      step.meta || step.metaKey || modSet.has("meta") || modSet.has("cmd") || modSet.has("command")
    );
    const opts = {
      key: String(key || "Enter"),
      code: step.code || String(key || "Enter"),
      bubbles: true,
      cancelable: true,
      composed: true,
      ctrlKey,
      altKey,
      shiftKey,
      metaKey,
    };
    target.dispatchEvent(new win.KeyboardEvent("keydown", opts));
    target.dispatchEvent(new win.KeyboardEvent("keypress", opts));
    target.dispatchEvent(new win.KeyboardEvent("keyup", opts));
    if (
      opts.key === "Enter" &&
      !ctrlKey &&
      !altKey &&
      !shiftKey &&
      !metaKey &&
      target.form &&
      typeof target.form.requestSubmit === "function"
    ) {
      target.form.requestSubmit();
    }
  }

  function captureDomState() {
    return {
      url: location.href,
      title: document.title,
      dom_len:
        (document.body ? (document.body.textContent || "").length : 0) +
        document.getElementsByTagName("*").length,
    };
  }

  const preState = captureDomState();
  const results = [];

  for (let i = 0; i < steps.length; i++) {
    const step = steps[i] || {};
    const action = String(step.action || "").toLowerCase();

    try {
      if (action === "__wait_for_probe") {
        const wantSel = step.selector || null;
        const wantText = step.text ? String(step.text).toLowerCase() : null;
        const wantUrl = step.url_contains ? String(step.url_contains) : null;
        let ok = true;
        if (wantSel) {
          const matchedEl = deepQuerySelector(document, wantSel);
          if (!matchedEl || !matchedEl.isConnected) {
            ok = false;
          } else {
            const r = matchedEl.getBoundingClientRect();
            if (!(r.width > 0 && r.height > 0)) ok = false;
          }
        }
        if (ok && wantText && !deepContainsText(document, wantText)) {
          ok = false;
        }
        if (ok && wantUrl && !String(location.href || "").includes(wantUrl)) {
          ok = false;
        }
        results.push({ index: i, action, ok: true, matched: ok });
        continue;
      }

      if (action === "scroll") {
        const hasExplicitTarget =
          (step.ref !== undefined && step.ref !== null) ||
          (typeof step.selector === "string" && step.selector.length > 0) ||
          (typeof step.x === "number" && typeof step.y === "number");
        const { el, reason } = hasExplicitTarget ? resolveTarget(step) : { el: null, reason: null };
        if (hasExplicitTarget && !el) {
          throw new Error(`scroll failed: ${reason}`);
        }
        const rawAmount = Number(step.amount ?? 500);
        const amount = Number.isFinite(rawAmount) ? rawAmount : 500;
        const dir = String(step.direction || "").toLowerCase();
        const rawDx = Number(step.delta_x ?? step.dx ?? 0);
        const rawDy = Number(step.delta_y ?? step.dy ?? 0);
        let dx = Number.isFinite(rawDx) ? rawDx : 0;
        let dy = Number.isFinite(rawDy) ? rawDy : 0;
        if (dx === 0 && dy === 0) {
          if (dir === "up") dy = -amount;
          else if (dir === "left") dx = -amount;
          else if (dir === "right") dx = amount;
          else if (dir === "down" || !step.to) dy = amount;
        }
        if (step.to === "top") {
          (el || window).scrollTo({ top: 0, behavior: "instant" });
        } else if (step.to === "bottom") {
          const maxH = el ? el.scrollHeight : document.documentElement.scrollHeight;
          (el || window).scrollTo({ top: maxH, behavior: "instant" });
        } else if (el) {
          el.scrollBy({ left: dx, top: dy, behavior: "instant" });
        } else {
          window.scrollBy({ left: dx, top: dy, behavior: "instant" });
        }
        results.push({
          index: i,
          action,
          ok: true,
          scrollX: Math.round(el ? el.scrollLeft : window.scrollX),
          scrollY: Math.round(el ? el.scrollTop : window.scrollY),
        });
        continue;
      }

      if (action === "press_key") {
        const { el } = resolveTarget(step);
        if (el && typeof el.focus === "function") el.focus();
        dispatchKey(el, step.key || "Enter", step);
        results.push({ index: i, action, ok: true, key: step.key || "Enter" });
        continue;
      }

      const { el, reason } = resolveTarget(step);
      if (!el) {
        throw new Error(`${action} failed: ${reason}`);
      }

      if (action === "click") {
        const pt = dispatchPointerClick(el, step, "click");
        results.push({ index: i, action, ok: true, x: pt.x, y: pt.y });
      } else if (action === "double_click") {
        const pt = dispatchPointerClick(el, step, "double");
        results.push({ index: i, action, ok: true, x: pt.x, y: pt.y });
      } else if (action === "right_click") {
        const pt = dispatchPointerClick(el, step, "right");
        results.push({ index: i, action, ok: true, x: pt.x, y: pt.y });
      } else if (action === "hover") {
        const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        const rect = el.getBoundingClientRect();
        const clientX = rect.left + rect.width / 2;
        const clientY = rect.top + rect.height / 2;
        const opts = {
          bubbles: true,
          cancelable: true,
          composed: true,
          view: win,
          clientX,
          clientY,
        };
        el.dispatchEvent(new win.PointerEvent("pointerover", opts));
        el.dispatchEvent(new win.PointerEvent("pointerenter", { ...opts, bubbles: false }));
        el.dispatchEvent(new win.MouseEvent("mouseover", opts));
        el.dispatchEvent(new win.MouseEvent("mouseenter", { ...opts, bubbles: false }));
        el.dispatchEvent(new win.MouseEvent("mousemove", opts));
        results.push({ index: i, action, ok: true, x: Math.round(clientX), y: Math.round(clientY) });
      } else if (action === "fill") {
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        if (typeof el.focus === "function") el.focus();
        const strVal = String(step.value ?? step.text ?? "");
        setNativeValue(el, strVal, true);
        let actual = "";
        let verified = false;
        if (el.isContentEditable) {
          const tc = String(el.textContent ?? "");
          const it = String(el.innerText ?? "");
          actual = tc;
          verified = tc === strVal || it.trim() === strVal.trim();
        } else if ("value" in el) {
          actual = String(el.value ?? "");
          verified = actual === strVal;
        } else {
          actual = String(el.textContent ?? "");
          verified = actual === strVal;
        }
        if (verified) {
          if (step.submit) {
            dispatchKey(el, "Enter", step);
          }
          results.push({ index: i, action, ok: true, verified: true });
        } else {
          results.push({
            index: i,
            action,
            ok: true,
            verified: false,
            fallback_needed: true,
            actual_len: actual.length,
          });
        }
      } else if (action === "type") {
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        if (typeof el.focus === "function") el.focus();
        const text = String(step.text ?? step.value ?? "");
        const base = step.clear ? "" : String(el.isContentEditable ? el.textContent || "" : el.value || "");
        let acc = base;
        for (const ch of text) {
          acc += ch;
          dispatchKey(el, ch, step);
          setNativeValue(el, acc, false);
        }
        const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
        el.dispatchEvent(new win.Event("change", { bubbles: true, cancelable: true, composed: true }));
        if (step.submit) {
          dispatchKey(el, "Enter", step);
        }
        results.push({ index: i, action, ok: true });
      } else if (action === "select") {
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        const want = String(step.value ?? step.text ?? step.label ?? "");
        if (el.tagName !== "SELECT") {
          throw new Error(`select target is <${el.tagName.toLowerCase()}>, expected <select>`);
        }
        let matchedIdx = -1;
        for (let o = 0; o < el.options.length; o++) {
          const opt = el.options[o];
          if (opt.value === want || opt.text.trim() === want || opt.label === want) {
            matchedIdx = o;
            break;
          }
        }
        if (matchedIdx < 0) {
          throw new Error(`Option "${want}" not found in <select>`);
        }
        el.selectedIndex = matchedIdx;
        setNativeValue(el, el.options[matchedIdx].value, true);
        results.push({
          index: i,
          action,
          ok: true,
          selected: el.options[matchedIdx].value,
        });
      } else {
        throw new Error(`Unsupported act action: ${action}`);
      }
    } catch (err) {
      results.push({
        index: i,
        action,
        ok: false,
        error: err?.message || String(err),
      });
      if (step.stop_on_error !== false) {
        break;
      }
    }
  }

  const postState = captureDomState();
  return {
    url: postState.url,
    title: postState.title,
    dom_len: postState.dom_len,
    pre_state: preState,
    steps: results,
    ok: results.every((r) => r.ok),
  };
}

export { injectedExecuteSteps };
