// Page-injected batched DOM action runner for chrome.scripting.executeScript.
// Must remain 100% self-contained (zero module-scope references) because MV3 serializes
// `injectedExecuteSteps.toString()` directly into the target tab's execution context.

function injectedExecuteSteps(steps) {
  const INTERACTIVE_SEL =
    'a,button,input,textarea,select,[role="button"],[role="link"],[role="textbox"],' +
    '[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],' +
    '[role="combobox"],[role="listbox"],[role="option"],[role="switch"],[role="slider"],[role="spinbutton"],' +
    '[contenteditable="true"],[onclick]';
  const SKIP_TAGS = new Set(["HEAD", "SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE"]);

  function deepQuerySelector(root, selector) {
    if (!root) return null;
    try {
      const direct = root.querySelector && root.querySelector(selector);
      if (direct) return direct;
    } catch (err) {
      if (typeof logIgnored === "function") logIgnored("injected.deepQuerySelector.query", err);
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

  function isVisibleForRef(el) {
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return false;
    const view = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    const style = view.getComputedStyle(el);
    return style.display !== "none" && style.visibility !== "hidden" && style.opacity !== "0";
  }

  function composedTextForRef(node, seen) {
    if (!node) return "";
    if (node.nodeType === 3) return node.nodeValue || "";
    if (node.nodeType !== 1 && node.nodeType !== 11) return "";
    if (node.nodeType === 1) {
      if (seen.has(node) || SKIP_TAGS.has(node.tagName)) return "";
      seen.add(node);
    }
    let list = node.shadowRoot ? node.shadowRoot.childNodes : node.childNodes;
    if (!node.shadowRoot && node.tagName === "SLOT" && typeof node.assignedNodes === "function") {
      const assigned = node.assignedNodes({ flatten: true });
      if (assigned.length > 0) list = assigned;
    }
    const parts = [];
    for (const c of list) {
      const t = composedTextForRef(c, seen);
      if (t) parts.push(t);
    }
    return parts.join(" ");
  }

  function matchesFingerprint(el, meta) {
    const tag = (el.tagName || "").toLowerCase();
    if (meta.tag && tag !== meta.tag) return false;
    const rawRole = (el.getAttribute && el.getAttribute("role")) || (tag === "a" ? "link" : tag === "button" ? "button" : tag === "input" ? el.type || "input" : tag);
    if (meta.role && String(rawRole || "").trim().toLowerCase().slice(0, 40) !== meta.role) return false;
    if (meta.id && (el.id || "").trim().toLowerCase().slice(0, 80) !== meta.id) return false;
    if (meta.testId) {
      const tid = ((el.getAttribute && (el.getAttribute("data-testid") || el.getAttribute("data-test-id") || el.getAttribute("data-cy"))) || "").trim().toLowerCase().slice(0, 80);
      if (tid !== meta.testId) return false;
    }
    if (meta.attrName && ((el.getAttribute && el.getAttribute("name")) || "").trim().toLowerCase().slice(0, 80) !== meta.attrName) return false;
    if (meta.type) {
      const tp = (tag === "input" || tag === "button" ? ((el.getAttribute && el.getAttribute("type")) || el.type || "") : "").trim().toLowerCase().slice(0, 40);
      if (tp !== meta.type) return false;
    }
    if (meta.name) {
      const ariaLabel = el.getAttribute && el.getAttribute("aria-label");
      const rawText = ariaLabel ? "" : el.shadowRoot ? composedTextForRef(el, new Set()) : el.innerText || composedTextForRef(el, new Set());
      const fpName = (
        ariaLabel ||
        (!el.isContentEditable && tag !== "input" && tag !== "textarea" && tag !== "select" ? rawText : "") ||
        el.placeholder ||
        el.title ||
        (tag === "input" && /^(button|submit|reset)$/i.test(el.type || "") ? ((el.getAttribute && el.getAttribute("value")) || "") : "") ||
        ""
      ).replace(/\s+/g, " ").trim().toLowerCase().slice(0, 80);
      if (fpName !== meta.name) return false;
    }
    return true;
  }

  function findFingerprintMatches(meta) {
    const hasField = (v) => typeof v === "string" && v.trim().length > 0;
    if (!(meta && (hasField(meta.tag) || hasField(meta.role) || hasField(meta.id) || hasField(meta.testId) || hasField(meta.attrName) || hasField(meta.type) || hasField(meta.name)))) {
      return [];
    }
    const matches = [];
    const visited = new Set();
    function walk(root, depth) {
      if (!root || depth > 15 || matches.length >= 2) return;
      for (const el of (root.querySelectorAll ? root.querySelectorAll("*") : [])) {
        if (matches.length >= 2) return;
        if (visited.has(el)) continue;
        visited.add(el);
        const upper = (el.tagName || "").toUpperCase();
        if (SKIP_TAGS.has(upper) || el.id === "__mcp_som_overlay__" || el.id === "__mini_mcp_ind__" || (el.hasAttribute && el.hasAttribute("data-mcp-som"))) continue;
        if (el.matches && el.matches(INTERACTIVE_SEL) && isVisibleForRef(el) && matchesFingerprint(el, meta)) matches.push(el);
        if (el.shadowRoot) walk(el.shadowRoot, depth + 1);
        if (upper === "IFRAME") {
          try { if (el.contentDocument) walk(el.contentDocument, depth + 1); }
          catch (err) { if (typeof logIgnored === "function") logIgnored("injected.findFingerprintMatches.iframe", err); }
        }
      }
    }
    walk(document, 0);
    return matches;
  }

  function resolveTarget(step) {
    if (step.ref !== undefined && step.ref !== null) {
      let refKey = NaN;
      if (typeof step.ref === "number") {
        if (Number.isSafeInteger(step.ref) && step.ref >= 0) refKey = step.ref;
      } else if (typeof step.ref === "string") {
        const trimmedRef = step.ref.trim();
        const bracketMatch = /^\[(.*)\]$/.exec(trimmedRef);
        const cleanedRef = (bracketMatch ? bracketMatch[1] : trimmedRef).trim();
        if (/^\d+$/.test(cleanedRef)) refKey = Number(cleanedRef);
      }
      if (!Number.isSafeInteger(refKey)) {
        return { el: null, reason: `Invalid ref "${step.ref}". Pass a numeric [ref] from browser_snapshot.`, re_resolved: false };
      }
      const refStr = String(refKey);
      const refMap = window.__mcpRefMap;
      const cached = refMap instanceof Map ? refMap.get(refStr) : (refMap && refMap[refKey]);
      const cachedEl = cached && cached.el ? cached.el : (cached && cached.nodeType === 1 ? cached : null);
      if (cachedEl && cachedEl.isConnected) {
        return { el: cachedEl, reason: null, re_resolved: false };
      }
      const byAttr = deepQuerySelector(document, `[data-mcp-ref="${refStr}"]`);
      if (byAttr && byAttr.isConnected) return { el: byAttr, reason: null, re_resolved: false };

      const refMeta = window.__mcpRefMeta;
      const meta = refMeta && typeof refMeta.get === "function" ? (refMeta.get(refStr) || refMeta.get(refKey)) : null;
      if (meta) {
        const matches = findFingerprintMatches(meta);
        if (matches.length === 1) {
          const recovered = matches[0];
          if (window.__mcpRefMap instanceof Map) {
            window.__mcpRefMap.set(refStr, recovered);
          } else {
            if (!window.__mcpRefMap) window.__mcpRefMap = {};
            window.__mcpRefMap[refKey] = { el: recovered, ox: 0, oy: 0 };
          }
          if (typeof recovered.setAttribute === "function") recovered.setAttribute("data-mcp-ref", refStr);
          return { el: recovered, reason: null, re_resolved: true };
        }
        return {
          el: null,
          stale_ref: true,
          candidate_count: matches.length,
          reason: `Ref [${refStr}] is stale (re-snapshot required)`,
          re_resolved: false,
        };
      }
      if (!refMap) {
        return {
          el: null,
          stale_ref: true,
          candidate_count: 0,
          reason: `Ref [${refStr}] unavailable: no snapshot has been captured on this page yet. Call browser_snapshot first.`,
          re_resolved: false,
        };
      }
      return {
        el: null,
        stale_ref: true,
        candidate_count: 0,
        reason: `Ref [${refStr}] is stale (re-snapshot required)`,
        re_resolved: false,
      };
    }
    if (typeof step.selector === "string" && step.selector) {
      const found = deepQuerySelector(document, step.selector);
      if (found && found.isConnected) return { el: found, reason: null, re_resolved: false };
      return {
        el: null,
        reason: `Selector "${step.selector}" matched no connected element. Call browser_snapshot to inspect current DOM.`,
        re_resolved: false,
      };
    }
    if (typeof step.x === "number" && typeof step.y === "number") {
      const found = deepElementFromPoint(step.x, step.y);
      if (found && found.isConnected) return { el: found, reason: null, re_resolved: false };
      return {
        el: null,
        reason: `No element found at coordinates (${step.x}, ${step.y}).`,
        re_resolved: false,
      };
    }
    return {
      el: null,
      reason: "No target specified (provide ref, selector, or x/y coordinates).",
      re_resolved: false,
    };
  }

  function setNativeValue(el, value, fireChange = true) {
    const strVal = String(value ?? "");
    const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    if (el.isContentEditable) {
      el.focus();
      const doc = el.ownerDocument || document;
      let inserted = false;
      try {
        const sel = win.getSelection && win.getSelection();
        if (sel && typeof doc.createRange === "function") {
          const range = doc.createRange();
          range.selectNodeContents(el);
          sel.removeAllRanges();
          sel.addRange(range);
        }
        if (typeof win.InputEvent === "function") {
          el.dispatchEvent(new win.InputEvent("beforeinput", { bubbles: true, cancelable: true, composed: true, data: strVal, inputType: "insertText" }));
        }
        const matchNow = () => String(el.textContent ?? "") === strVal || String(el.innerText ?? "").trim() === strVal.trim();
        if (matchNow()) {
          inserted = true;
        } else if (typeof doc.execCommand === "function") {
          doc.execCommand("insertText", false, strVal);
          if (matchNow()) inserted = true;
        }
      } catch (err) {
        if (typeof logIgnored === "function") logIgnored("injected.setNativeValue.execCommand", err);
      }
      if (!inserted) {
        el.textContent = strVal;
        const inputEv = typeof win.InputEvent === "function"
          ? new win.InputEvent("input", { bubbles: true, cancelable: true, composed: true, data: strVal, inputType: "insertText" })
          : new win.Event("input", { bubbles: true, cancelable: true, composed: true });
        el.dispatchEvent(inputEv);
      }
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

  function isOccludedBy(el, hit) {
    if (!hit || hit === el) return false;
    if (el.contains(hit) || hit.contains(el)) return false;
    if (el.shadowRoot && el.shadowRoot.contains(hit)) return false;
    if (hit.shadowRoot && hit.shadowRoot.contains(el)) return false;
    return true;
  }

  function dispatchPointerClick(el, step, mode = "click") {
    const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    const isRawCoord = (step.ref === undefined || step.ref === null) && !(typeof step.selector === "string" && step.selector) && typeof step.x === "number" && typeof step.y === "number";

    function computeCoords() {
      const rect = el.getBoundingClientRect();
      let frameOx = 0, frameOy = 0, w = win;
      while (w && w !== window.top && w.frameElement) {
        try {
          const fr = w.frameElement.getBoundingClientRect();
          frameOx += fr.left; frameOy += fr.top; w = w.parent;
        } catch (err) {
          if (typeof logIgnored === "function") logIgnored("injected.dispatchPointerClick.frame", err);
          break;
        }
      }
      const cx = typeof step.x === "number" ? step.x - frameOx : rect.left + rect.width / 2;
      const cy = typeof step.y === "number" ? step.y - frameOy : rect.top + rect.height / 2;
      const inView = rect.width > 0 && rect.height > 0 && rect.bottom >= 0 && rect.top <= win.innerHeight && rect.right >= 0 && rect.left <= win.innerWidth;
      return { cx, cy, frameOx, frameOy, topX: frameOx + cx, topY: frameOy + cy, inView };
    }

    function probeUnobstructedPoint(c) {
      const r = el.getBoundingClientRect();
      const vL = Math.max(0, r.left), vR = Math.min(win.innerWidth, r.right);
      const vT = Math.max(0, r.top), vB = Math.min(win.innerHeight, r.bottom);
      const vw = vR - vL, vh = vB - vT;
      if (vw <= 1 || vh <= 1) return null;
      for (const [fx, fy] of [[0.25, 0.5], [0.75, 0.5], [0.5, 0.25], [0.5, 0.75]]) {
        const px = vL + vw * fx, py = vT + vh * fy;
        const h = deepElementFromPoint(c.frameOx + px, c.frameOy + py);
        if (!isOccludedBy(el, h)) {
          return { ...c, cx: px, cy: py, topX: c.frameOx + px, topY: c.frameOy + py };
        }
      }
      return null;
    }

    function findStickyBar(node) {
      let cur = node;
      while (cur && cur.nodeType === 1 && cur !== document.body && cur !== document.documentElement) {
        const st = win.getComputedStyle(cur);
        if (st && (st.position === "fixed" || st.position === "sticky")) {
          const hr = cur.getBoundingClientRect();
          return hr.height > 0 && hr.height < win.innerHeight * 0.4 ? { el: cur, rect: hr } : null;
        }
        cur = cur.parentElement;
      }
      return null;
    }

    let coords = computeCoords();
    if (!isRawCoord) {
      let hit = coords.inView ? deepElementFromPoint(coords.topX, coords.topY) : null;
      if (!coords.inView || isOccludedBy(el, hit)) {
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        coords = computeCoords();
        hit = deepElementFromPoint(coords.topX, coords.topY);
      }
      if (isOccludedBy(el, hit) && step.force !== true) {
        const alt = probeUnobstructedPoint(coords);
        if (alt) {
          coords = alt;
          hit = el;
        } else {
          const bar = findStickyBar(hit);
          if (bar) {
            const delta = bar.rect.top < win.innerHeight / 2 ? -(bar.rect.height + 24) : bar.rect.height + 24;
            win.scrollBy({ top: delta, behavior: "instant" });
            coords = computeCoords();
            hit = deepElementFromPoint(coords.topX, coords.topY);
            if (isOccludedBy(el, hit)) {
              const alt2 = probeUnobstructedPoint(coords);
              if (alt2) {
                coords = alt2;
                hit = el;
              }
            }
          }
        }
      }
      if (isOccludedBy(el, hit) && step.force !== true) {
        const closestRefEl = hit.closest ? hit.closest("[data-mcp-ref]") : null;
        const rawHitRef = (hit.getAttribute && hit.getAttribute("data-mcp-ref")) || (window.__mcpRefWeakMap && window.__mcpRefWeakMap.get(hit)) || (closestRefEl && closestRefEl.getAttribute("data-mcp-ref")) || null;
        const hitRef = rawHitRef !== null && rawHitRef !== undefined && String(rawHitRef) !== "" ? rawHitRef : null;
        const hitTag = (hit.tagName || "").toLowerCase();
        const refPart = hitRef ? ` [${hitRef}]` : "";
        return {
          ok: false,
          occluded: true,
          occluded_by: {
            ref: hitRef || null,
            tag: hitTag,
            text: (hit.innerText || (hit.getAttribute && hit.getAttribute("aria-label")) || "").trim().slice(0, 80),
          },
          hint: `Dismiss overlapping <${hitTag}>${refPart} or pass force:true`,
          error: "Target is occluded by an overlapping element; dismiss or scroll past it first",
        };
      }
    }

    const clientX = coords.cx;
    const clientY = coords.cy;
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
      return { ok: true, x: Math.round(clientX), y: Math.round(clientY) };
    }
    if (typeof el.click === "function") {
      el.click();
    } else {
      el.dispatchEvent(new win.MouseEvent("click", { ...opts, buttons: 0 }));
    }
    if (mode === "double") {
      el.dispatchEvent(new win.MouseEvent("dblclick", { ...opts, detail: 2, buttons: 0 }));
    }
    return { ok: true, x: Math.round(clientX), y: Math.round(clientY) };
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
    const kdNotCancelled = target.dispatchEvent(new win.KeyboardEvent("keydown", opts));
    const kpNotCancelled = target.dispatchEvent(new win.KeyboardEvent("keypress", opts));
    target.dispatchEvent(new win.KeyboardEvent("keyup", opts));
    if (
      opts.key === "Enter" &&
      kdNotCancelled &&
      kpNotCancelled &&
      target.tagName !== "TEXTAREA" &&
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
  const pushStaleRef = (idx, act, target) => results.push({ index: idx, action: act, ok: false, stale_ref: true, candidate_count: target.candidate_count, error: target.reason });

  for (let i = 0; i < steps.length; i++) {
    const step = steps[i] || {};
    const action = String(step.action || "").toLowerCase();

    try {
      if (action === "scroll") {
        if (step.selector !== undefined && step.selector !== null && typeof step.selector !== "string") {
          throw new Error("scroll 'selector' must be a string");
        }
        const hasExplicitTarget =
          (step.ref !== undefined && step.ref !== null) ||
          (typeof step.selector === "string" && step.selector.trim().length > 0) ||
          (typeof step.x === "number" && typeof step.y === "number");
        const target = hasExplicitTarget ? resolveTarget(step) : { el: null, reason: null, re_resolved: false };
        if (hasExplicitTarget && !target.el) {
          if (target.stale_ref) {
            pushStaleRef(i, action, target);
            if (step.stop_on_error !== false) break;
            continue;
          }
          throw new Error(`scroll failed: ${target.reason}`);
        }
        const el = target.el;
        const parseScrollNum = (val, fallback, name) => {
          if (val === undefined || val === null) return fallback;
          if (typeof val === "number") {
            if (Number.isFinite(val)) return val;
            throw new Error(`scroll '${name}' must be a finite number`);
          }
          if (typeof val === "string") {
            const t = val.trim();
            if (!t) return fallback;
            const n = Number(t);
            if (Number.isFinite(n)) return n;
          }
          throw new Error(`scroll '${name}' must be a finite number`);
        };
        const findScrollableAncestor = (start) => {
          const seen = new Set();
          let cur = start;
          while (cur && !seen.has(cur)) {
            seen.add(cur);
            if (cur.nodeType === 1 && cur !== document.documentElement && cur !== document.body) {
              const win = (cur.ownerDocument && cur.ownerDocument.defaultView) || window;
              const cs = typeof win.getComputedStyle === "function" ? win.getComputedStyle(cur) : null;
              const oy = cs ? (cs.overflowY || cs.overflow || "") : "";
              const ox = cs ? (cs.overflowX || cs.overflow || "") : "";
              const canY = cur.scrollHeight > cur.clientHeight + 1 && /^(auto|scroll|overlay)$/i.test(oy);
              const canX = cur.scrollWidth > cur.clientWidth + 1 && /^(auto|scroll|overlay)$/i.test(ox);
              if (canY || canX) return cur;
            }
            let next = cur.assignedSlot || cur.parentElement;
            if (!next && typeof cur.getRootNode === "function") {
              const r = cur.getRootNode();
              if (r && r !== cur && r.nodeType === 11 && r.host) next = r.host;
            }
            cur = next || null;
          }
          return null;
        };
        let to = "";
        if (step.to !== undefined && step.to !== null) {
          if (typeof step.to !== "string") throw new Error("scroll 'to' must be a string");
          to = step.to.trim().toLowerCase();
          if (to && to !== "top" && to !== "bottom" && to !== "into_view") {
            throw new Error(`invalid scroll 'to' value '${step.to}'`);
          }
        }
        let dir = "";
        if (step.direction !== undefined && step.direction !== null) {
          if (typeof step.direction !== "string") throw new Error("scroll 'direction' must be a string");
          dir = step.direction.trim().toLowerCase();
          if (dir && dir !== "up" && dir !== "down" && dir !== "left" && dir !== "right") {
            throw new Error(`invalid scroll 'direction' value '${step.direction}'`);
          }
        }
        const amount = parseScrollNum(step.amount, 500, "amount");
        const dxPrimary = parseScrollNum(step.delta_x, null, "delta_x");
        const dxAlias = parseScrollNum(step.dx, null, "dx");
        const dyPrimary = parseScrollNum(step.delta_y, null, "delta_y");
        const dyAlias = parseScrollNum(step.dy, null, "dy");
        let dx = dxPrimary !== null ? dxPrimary : (dxAlias !== null ? dxAlias : 0);
        let dy = dyPrimary !== null ? dyPrimary : (dyAlias !== null ? dyAlias : 0);
        if (dx === 0 && dy === 0) {
          if (dir === "up") dy = -amount;
          else if (dir === "left") dx = -amount;
          else if (dir === "right") dx = amount;
          else if (dir === "down" || !to) dy = amount;
        }
        let scroller = null;
        let intoView = false;
        if (to === "into_view") {
          if (!el) throw new Error('scroll to="into_view" requires a target element');
          if (typeof el.scrollIntoView === "function") {
            el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
          }
          intoView = true;
        } else {
          scroller = el ? findScrollableAncestor(el) : null;
          if (to === "top") {
            (scroller || window).scrollTo({ top: 0, behavior: "instant" });
          } else if (to === "bottom") {
            const maxH = scroller ? scroller.scrollHeight : (document.scrollingElement || document.documentElement).scrollHeight;
            (scroller || window).scrollTo({ top: maxH, behavior: "instant" });
          } else if (scroller) {
            scroller.scrollBy({ left: dx, top: dy, behavior: "instant" });
          } else {
            window.scrollBy({ left: dx, top: dy, behavior: "instant" });
          }
        }
        const scrollRes = {
          index: i,
          action,
          ok: true,
          ...(scroller ? { scrolled_container: true } : {}),
          ...(intoView ? { into_view: true } : {}),
          scrollX: Math.round(scroller ? (scroller.scrollLeft || 0) : (window.scrollX || 0)),
          scrollY: Math.round(scroller ? (scroller.scrollTop || 0) : (window.scrollY || 0)),
        };
        if (target.re_resolved) scrollRes.re_resolved = true;
        results.push(scrollRes);
        continue;
      }

      if (action === "press_key") {
        const hasTarget = step.ref !== undefined && step.ref !== null;
        const target = resolveTarget(step);
        if (hasTarget && !target.el && target.stale_ref) {
          pushStaleRef(i, action, target);
          if (step.stop_on_error !== false) break;
          continue;
        }
        const el = target.el;
        if (el && typeof el.focus === "function") el.focus();
        dispatchKey(el, step.key || "Enter", step);
        const keyRes = { index: i, action, ok: true, key: step.key || "Enter" };
        if (target.re_resolved) keyRes.re_resolved = true;
        results.push(keyRes);
        continue;
      }

      const target = resolveTarget(step);
      if (!target.el) {
        if (target.stale_ref) {
          pushStaleRef(i, action, target);
          if (step.stop_on_error !== false) break;
          continue;
        }
        throw new Error(`${action} failed: ${target.reason}`);
      }
      const el = target.el;
      const withMeta = (res) => (target.re_resolved ? { ...res, re_resolved: true } : res);
      const isDisabled = el.disabled === true || (el.matches && el.matches(":disabled")) || (function isAncDisabled(n) { const seen = new Set(); let c = n; while (c && !seen.has(c)) { seen.add(c); if (c.nodeType === 1 && (c.inert === true || (c.hasAttribute && c.hasAttribute("inert")) || (c.getAttribute && c.getAttribute("aria-disabled") === "true"))) return true; let next = c.assignedSlot || c.parentElement; if (!next && c.getRootNode) { const r = c.getRootNode(); if (r && r !== c && r.nodeType === 11 && r.host) next = r.host; } c = next || null; } return false; })(el);
      if (isDisabled && step.force !== true && (action === "click" || action === "double_click" || action === "right_click" || action === "fill" || action === "type" || action === "select")) {
        results.push(withMeta({
          index: i, action, ok: false, disabled: true,
          error: "Target element is disabled",
          hint: "Wait for it to become enabled, fill required fields first, or pass force:true",
        }));
        if (step.stop_on_error !== false) break;
        continue;
      }

      if (action === "click" || action === "double_click" || action === "right_click") {
        const mode = action === "double_click" ? "double" : action === "right_click" ? "right" : "click";
        const pt = dispatchPointerClick(el, step, mode);
        if (!pt.ok) {
          results.push(withMeta({ index: i, action, ...pt }));
          if (step.stop_on_error !== false) break;
          continue;
        }
        results.push(withMeta({ index: i, action, ok: true, x: pt.x, y: pt.y }));
      } else if (action === "hover") {
        const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        const rect = el.getBoundingClientRect();
        const clientX = rect.left + rect.width / 2;
        const clientY = rect.top + rect.height / 2;
        const opts = { bubbles: true, cancelable: true, composed: true, view: win, clientX, clientY };
        el.dispatchEvent(new win.PointerEvent("pointerover", opts));
        el.dispatchEvent(new win.PointerEvent("pointerenter", { ...opts, bubbles: false }));
        el.dispatchEvent(new win.MouseEvent("mouseover", opts));
        el.dispatchEvent(new win.MouseEvent("mouseenter", { ...opts, bubbles: false }));
        el.dispatchEvent(new win.MouseEvent("mousemove", opts));
        results.push(withMeta({ index: i, action, ok: true, x: Math.round(clientX), y: Math.round(clientY) }));
      } else if (action === "fill") {
        const tagU = (el.tagName || "").toUpperCase();
        const inpType = (el.type || "").toLowerCase();
        const elRole = ((el.getAttribute && el.getAttribute("role")) || "").toLowerCase();
        if ((tagU === "INPUT" && (inpType === "checkbox" || inpType === "radio")) || elRole === "checkbox" || elRole === "switch") {
          const norm = String(step.value ?? step.text ?? "").trim().toLowerCase();
          const desired = /^(true|1|yes|on|checked)$/.test(norm) ? true : /^(false|0|no|off|unchecked)$/.test(norm) ? false : null;
          if (desired !== null) {
            const curr = el.checked === true || (el.getAttribute && el.getAttribute("aria-checked") === "true");
            const toggled = curr !== desired;
            if (toggled) dispatchPointerClick(el, { force: true }, "click");
            results.push(withMeta({ index: i, action, ok: true, verified: true, checked: desired, toggled }));
            continue;
          }
        }
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        if (typeof el.focus === "function") el.focus();
        const strVal = String(step.value ?? step.text ?? "");
        setNativeValue(el, strVal, true);
        let actual = "", verified = false;
        if (el.isContentEditable) {
          const tc = String(el.textContent ?? ""), it = String(el.innerText ?? "");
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
          if (step.submit) dispatchKey(el, "Enter", step);
          results.push(withMeta({ index: i, action, ok: true, verified: true }));
        } else {
          results.push(withMeta({ index: i, action, ok: true, verified: false, fallback_needed: true, actual_len: actual.length }));
        }
      } else if (action === "type") {
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        if (typeof el.focus === "function") el.focus();
        const text = String(step.text ?? step.value ?? "");
        let acc = step.clear ? "" : String(el.isContentEditable ? el.textContent || "" : el.value || "");
        for (const ch of text) {
          acc += ch;
          dispatchKey(el, ch, step);
          setNativeValue(el, acc, false);
        }
        const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
        el.dispatchEvent(new win.Event("change", { bubbles: true, cancelable: true, composed: true }));
        if (step.submit) dispatchKey(el, "Enter", step);
        results.push(withMeta({ index: i, action, ok: true }));
      } else if (action === "select") {
        el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
        const want = String(step.value ?? step.text ?? step.label ?? "");
        const wantLower = want.trim().toLowerCase();
        const matchTier = (items, getFields) => {
          for (let tier = 0; tier < 3; tier++) {
            for (let idx = 0; idx < items.length; idx++) {
              for (const f of getFields(items[idx])) {
                if (!f) continue;
                const ft = String(f).trim();
                if (tier === 0 && (f === want || ft === want)) return idx;
                if (tier === 1 && ft.toLowerCase() === wantLower) return idx;
                if (tier === 2 && wantLower && ft.toLowerCase().includes(wantLower)) return idx;
              }
            }
          }
          return -1;
        };
        const fmtAvail = (labels) => {
          const shown = labels.slice(0, 12).join(", ");
          return labels.length > 12 ? `[${shown}, ... (+${labels.length - 12} more)]` : `[${shown}]`;
        };
        const role = (el.getAttribute && el.getAttribute("role") || "").toLowerCase();
        const hasPopup = (el.getAttribute && el.getAttribute("aria-haspopup") || "").toLowerCase();
        const isAriaSelect = role === "combobox" || role === "listbox" || hasPopup === "listbox" || (el.hasAttribute && el.hasAttribute("aria-expanded"));
        if (el.tagName === "SELECT") {
          const opts = Array.from(el.options);
          const matchedIdx = matchTier(opts, (o) => [o.value, o.text, o.label]);
          if (matchedIdx < 0) {
            const avail = opts.map((o) => { const t = (o.text || "").trim(); return t && o.value && t !== o.value ? `${t} (${o.value})` : (t || o.value); });
            throw new Error(`Option "${want}" not found in <select>. Available options: ${fmtAvail(avail)}`);
          }
          el.selectedIndex = matchedIdx;
          setNativeValue(el, el.options[matchedIdx].value, true);
          results.push(withMeta({ index: i, action, ok: true, selected: el.options[matchedIdx].value }));
        } else if (isAriaSelect) {
          if (role !== "listbox" && el.getAttribute("aria-expanded") !== "true") {
            dispatchPointerClick(el, { force: true }, "click");
          }
          const seenOpts = new Set(), candidates = [];
          const pushOpts = (root, requireVis) => {
            if (!root || !root.querySelectorAll) return;
            for (const o of root.querySelectorAll('[role="option"]')) {
              if (!seenOpts.has(o) && (!requireVis || isVisibleForRef(o))) { seenOpts.add(o); candidates.push(o); }
            }
          };
          const linkedIds = `${el.getAttribute("aria-controls") || ""} ${el.getAttribute("aria-owns") || ""}`.trim().split(/\s+/).filter(Boolean);
          const rootNode = typeof el.getRootNode === "function" ? el.getRootNode() : document;
          for (const lid of linkedIds) {
            const box = (rootNode && rootNode.getElementById && rootNode.getElementById(lid)) || document.getElementById(lid);
            if (box) pushOpts(box, false);
          }
          if (candidates.length === 0 && role === "listbox") pushOpts(el, false);
          if (candidates.length === 0) {
            const walkOpts = (root, depth) => {
              if (!root || depth > 12) return;
              pushOpts(root, true);
              for (const n of (root.querySelectorAll ? root.querySelectorAll("*") : [])) {
                if (n.shadowRoot) walkOpts(n.shadowRoot, depth + 1);
              }
            };
            walkOpts(document, 0);
          }
          const optText = (o) => (o.innerText || o.textContent || (o.getAttribute && o.getAttribute("aria-label")) || "").replace(/\s+/g, " ").trim();
          const optVal = (o) => ((o.getAttribute && (o.getAttribute("data-value") || o.getAttribute("value"))) || "").trim();
          const matchedIdx = matchTier(candidates, (o) => [optVal(o), optText(o)]);
          if (matchedIdx < 0) {
            const avail = candidates.map((o) => optText(o) || optVal(o)).filter(Boolean);
            throw new Error(`Option "${want}" not found in ARIA ${role || "dropdown"}. Available options: ${fmtAvail(avail)}`);
          }
          const matchedOpt = candidates[matchedIdx];
          const matchedText = optText(matchedOpt) || optVal(matchedOpt);
          dispatchPointerClick(matchedOpt, { force: true }, "click");
          results.push(withMeta({ index: i, action, ok: true, selected: matchedText, custom_select: true }));
        } else {
          throw new Error(`select target is <${el.tagName.toLowerCase()}>, expected <select> or ARIA combobox/listbox`);
        }
      } else {
        throw new Error(`Unsupported act action: ${action}`);
      }
    } catch (err) {
      results.push({ index: i, action, ok: false, error: err?.message || String(err) });
      if (step.stop_on_error !== false) break;
    }
  }

  const postState = captureDomState();
  return { url: postState.url, title: postState.title, dom_len: postState.dom_len, pre_state: preState, steps: results, ok: results.every((r) => r.ok) };
}

export { injectedExecuteSteps };
