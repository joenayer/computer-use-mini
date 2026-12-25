// Standalone injected wait_for probe split out of actions_injected.js to keep
// injectedExecuteSteps well under the 850-line file ceiling.

function injectedWaitForProbe(step = {}) {
  function deepQuerySelector(root, selector) {
    if (!root || !selector) return null;
    try {
      const direct = root.querySelector ? root.querySelector(selector) : null;
      if (direct) return direct;
    } catch (err) {
      if (typeof logIgnored === "function") logIgnored("waitForProbe.querySelector", err);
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
          if (typeof logIgnored === "function") logIgnored("waitForProbe.iframeQuery", err);
        }
      }
    }
    return null;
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
        } catch (err) {
          if (typeof logIgnored === "function") logIgnored("waitForProbe.iframeText", err);
        }
      }
    }
    return false;
  }

  const wantSel = step.selector || null;
  const wantText = step.text ? String(step.text).toLowerCase() : null;
  const wantUrl = step.url_contains ? String(step.url_contains) : null;
  let ok = true;
  if (wantUrl && !(location.href || "").includes(wantUrl)) {
    ok = false;
  }
  if (ok && wantSel) {
    const found = deepQuerySelector(document, wantSel);
    if (!found || found.isConnected === false) {
      ok = false;
    } else if (typeof found.getBoundingClientRect === "function") {
      const r = found.getBoundingClientRect();
      if (!(r.width > 0 && r.height > 0)) ok = false;
    }
  }
  if (ok && wantText && !deepContainsText(document, wantText)) {
    ok = false;
  }
  return {
    matched: ok,
    ready_state: document.readyState || "complete",
    url: location.href,
    title: document.title || "",
  };
}

export { injectedWaitForProbe };
