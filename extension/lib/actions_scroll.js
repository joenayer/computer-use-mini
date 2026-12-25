// Standalone injected scroll handler split out of actions_injected.js to keep
// injectedExecuteSteps well under the 850-line file ceiling.
// Must remain self-contained because chrome.scripting.executeScript serializes
// `injectedExecuteScroll.toString()` directly into the target tab context.

function injectedExecuteScroll(step = {}) {
  function deepQuerySelector(root, selector) {
    if (!root || !selector) return null;
    try {
      const direct = root.querySelector ? root.querySelector(selector) : null;
      if (direct) return direct;
    } catch (err) {
      if (typeof logIgnored === "function") logIgnored("actionsScroll.querySelector", err);
      return null;
    }
    const all = root.querySelectorAll ? root.querySelectorAll("*") : [];
    for (const el of all) {
      if (el.shadowRoot) {
        const hit = deepQuerySelector(el.shadowRoot, selector);
        if (hit) return hit;
      }
      if (el.tagName && el.tagName.toUpperCase() === "IFRAME") {
        try {
          if (el.contentDocument) {
            const hit = deepQuerySelector(el.contentDocument, selector);
            if (hit) return hit;
          }
        } catch (err) {
          if (typeof logIgnored === "function") logIgnored("actionsScroll.iframeQuery", err);
        }
      }
    }
    return null;
  }

  function deepElementFromPoint(x, y) {
    let el = document.elementFromPoint ? document.elementFromPoint(x, y) : null;
    let guard = 0;
    while (el && guard++ < 8) {
      if (el.shadowRoot && typeof el.shadowRoot.elementFromPoint === "function") {
        const inner = el.shadowRoot.elementFromPoint(x, y);
        if (inner && inner !== el) { el = inner; continue; }
      }
      break;
    }
    return el;
  }

  function resolveScrollTarget(s) {
    if (s.ref !== undefined && s.ref !== null) {
      const rawRef = String(s.ref);
      const trimmedRef = rawRef.trim();
      const bracketMatch = /^\[([^\]]+)\]$/.exec(trimmedRef);
      const cleanedRef = (bracketMatch ? bracketMatch[1] : trimmedRef).trim();
      if (!/^\d+$/.test(cleanedRef)) {
        return { el: null, stale_ref: false, reason: `invalid ref "${rawRef}"` };
      }
      const refMap = window.__mcpRefMap;
      const entry = refMap ? (typeof refMap.get === "function" ? refMap.get(cleanedRef) : refMap[cleanedRef]) : null;
      const node = entry && entry.el ? entry.el : entry;
      if (node && node.nodeType === 1 && node.isConnected !== false) {
        return { el: node, stale_ref: false, reason: null };
      }
      return { el: null, stale_ref: true, reason: `stale or missing ref [${cleanedRef}]` };
    }
    if (typeof s.selector === "string" && s.selector.trim().length > 0) {
      const el = deepQuerySelector(document, s.selector.trim());
      if (el) return { el, stale_ref: false, reason: null };
      return { el: null, stale_ref: false, reason: `selector not found: ${s.selector}` };
    }
    if (typeof s.x === "number" && typeof s.y === "number") {
      const el = deepElementFromPoint(s.x, s.y);
      if (el) return { el, stale_ref: false, reason: null };
      return { el: null, stale_ref: false, reason: `no element at (${s.x}, ${s.y})` };
    }
    return { el: null, stale_ref: false, reason: null };
  }

  function parseScrollNum(val, fallback, name) {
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
  }

  function findScrollableAncestor(start) {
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
  }

  function captureDomState() {
    const len = (document.body ? (document.body.textContent || "").length : 0) +
      document.getElementsByTagName("*").length;
    return { url: location.href, title: document.title || "", dom_len: len };
  }

  const preState = captureDomState();
  let stepRes;
  try {
    if (step.selector !== undefined && step.selector !== null && typeof step.selector !== "string") {
      throw new Error("scroll 'selector' must be a string");
    }
    const hasX = step.x !== undefined && step.x !== null;
    const hasY = step.y !== undefined && step.y !== null;
    if (hasX || hasY) {
      if (!hasX || !hasY) throw new Error("scroll requires both 'x' and 'y' coordinates");
      if (typeof step.x !== "number" || !Number.isFinite(step.x) || step.x < 0) {
        throw new Error("scroll 'x' must be a non-negative finite number");
      }
      if (typeof step.y !== "number" || !Number.isFinite(step.y) || step.y < 0) {
        throw new Error("scroll 'y' must be a non-negative finite number");
      }
    }
    const hasExplicitTarget =
      (step.ref !== undefined && step.ref !== null) ||
      (typeof step.selector === "string" && step.selector.trim().length > 0) ||
      (hasX && hasY);
    const target = hasExplicitTarget ? resolveScrollTarget(step) : { el: null, stale_ref: false, reason: null };
    if (hasExplicitTarget && !target.el) {
      if (target.stale_ref) {
        stepRes = { index: 0, action: "scroll", ok: false, stale_ref: true, error: target.reason };
      } else {
        throw new Error(`scroll failed: ${target.reason}`);
      }
    } else {
      const el = target.el;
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
      stepRes = {
        index: 0,
        action: "scroll",
        ok: true,
        ...(scroller ? { scrolled_container: true } : {}),
        ...(intoView ? { into_view: true } : {}),
        scrollX: Math.round(scroller ? (scroller.scrollLeft || 0) : (window.scrollX || 0)),
        scrollY: Math.round(scroller ? (scroller.scrollTop || 0) : (window.scrollY || 0)),
      };
    }
  } catch (err) {
    stepRes = { index: 0, action: "scroll", ok: false, error: err?.message || String(err) };
  }

  const postState = captureDomState();
  return { url: postState.url, title: postState.title, dom_len: postState.dom_len, pre_state: preState, steps: [stepRes], ok: stepRes.ok };
}

export { injectedExecuteScroll };
