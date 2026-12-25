// Single-source canonical composed-tree DOM snapshot walker.
// Imported as an ES module by `extension/lib/snapshot.js` (MV3) and embedded via
// `include_str!("../../extension/lib/dom_walker.js")` in `src/browser/dom_js.rs` (CDP).
// Must remain completely self-contained inside `injectedSnapshotPass` so MV3
// `chrome.scripting.executeScript({ func: injectedSnapshotPass })` serializes cleanly.

function injectedSnapshotPass(queryStr, maxElements, viewportOnly, renderSom, rootRef, interactiveOnly) {
  if (window !== window.top) {
    try {
      if (window.top && window.top.document) {
        return { skipped: 'same_origin_frame', url: location.href, title: document.title, rows: [], total_interactive: 0 };
      }
    } catch (_) {
      // Cross-origin ancestor frame — top frame could not traverse into this frame.
    }
  }
  const existingOverlay = document.getElementById('__mcp_som_overlay__');
  if (existingOverlay) existingOverlay.remove();

  const q = (queryStr || '').toLowerCase();
  const maxEl = Number(maxElements) || 120;
  const vpOnly = Boolean(viewportOnly);
  const wantSom = Boolean(renderSom);
  const compactInteractive = Boolean(interactiveOnly);
  const rawRootStr = rootRef != null ? String(rootRef).trim() : '';
  const rawRootId = rawRootStr.replace(/^f\d+:/i, '');
  let walkRoot = document;
  let startOx = 0;
  let startOy = 0;
  if (rawRootId) {
    const prevMap = window.__mcpRefMap || {};
    const prevHitObj = prevMap[rawRootId];
    const prevHit = prevHitObj && prevHitObj.el;
    const digits = rawRootId.replace(/[^0-9]/g, '');
    const candidate = (prevHit && prevHit.isConnected)
      ? prevHit
      : (digits ? document.querySelector(`[data-mcp-ref="${digits}"]`) : null);
    if (!candidate || !candidate.isConnected) {
      return {
        url: location.href,
        title: document.title,
        viewport: { w: window.innerWidth, h: window.innerHeight, scrollY: Math.round(window.scrollY) },
        total_interactive: 0,
        rows: [],
        error: 'root_ref_not_found',
      };
    }
    walkRoot = candidate;
    if (prevHitObj && prevHit === candidate) {
      startOx = prevHitObj.ox || 0;
      startOy = prevHitObj.oy || 0;
    }
  }
  const MAX_MS = 1500;
  const MAX_NODES = 15000;
  const MAX_DEPTH = 15;
  const startMs = performance.now();
  const sel =
    'a,button,input,textarea,select,[role="button"],[role="link"],[role="textbox"],' +
    '[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],' +
    '[contenteditable="true"],[onclick],' +
    '[role="combobox"],[role="listbox"],[role="option"],[role="switch"],[role="slider"],[role="spinbutton"]';
  const INTERACTIVE_TAGS = new Set(['A', 'BUTTON', 'INPUT', 'TEXTAREA', 'SELECT']);
  const SENSITIVE_AC = new Set([
    'current-password', 'new-password', 'one-time-code',
    'cc-number', 'cc-csc', 'cc-exp', 'cc-exp-month', 'cc-exp-year',
  ]);
  const SKIP_TAGS = new Set(['HEAD', 'SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE']);
  const NON_TEXT_INPUT = /^(checkbox|radio|button|submit|reset|image|file|hidden|range|color)$/i;
  const CAPTCHA_RE = /recaptcha|hcaptcha|turnstile|challenges\.cloudflare\.com/i;
  const LOGIN_HEADING_RE = /\b(log\s*in|sign\s*in|authenticate|welcome back)\b/i;

  const refMap = walkRoot === document ? {} : { ...(window.__mcpRefMap || {}) };
  window.__mcpRefMap = refMap;
  const refMeta = walkRoot === document ? new Map() : new Map(window.__mcpRefMeta || []);
  window.__mcpRefMeta = refMeta;
  const refWeakMap = window.__mcpRefWeakMap || (window.__mcpRefWeakMap = new WeakMap());
  let nextId = Number.isInteger(window.__mcpRefNextId) && window.__mcpRefNextId > 0 ? window.__mcpRefNextId : 1;

  const rows = [];
  const boxes = [];
  const staleRefs = [];
  const toTag = [];
  const taggedSet = new Set();
  const visited = new Set();
  const blockerSet = new Set();
  const valueSetterCache = new WeakMap();
  function hasValueSetter(view, tag) {
    if (!view || (tag !== 'input' && tag !== 'textarea')) return false;
    let entry = valueSetterCache.get(view);
    if (!entry) {
      entry = {
        input: Boolean(view.HTMLInputElement && Object.getOwnPropertyDescriptor(view.HTMLInputElement.prototype, 'value')?.set),
        textarea: Boolean(view.HTMLTextAreaElement && Object.getOwnPropertyDescriptor(view.HTMLTextAreaElement.prototype, 'value')?.set),
      };
      valueSetterCache.set(view, entry);
    }
    return entry[tag];
  }
  let totalInteractive = 0;
  let visitedNodes = 0;
  let truncatedReason = '';
  let hasVisiblePassword = false;
  let hasLoginHeading = false;
  let hasIframes = false;

  function isVisible(el) {
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    const view = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    const style = view.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') return null;
    return { rect, view, style };
  }

  function hasSensitiveAc(el) {
    const check = (node) => {
      const ac = node && node.getAttribute ? node.getAttribute('autocomplete') || '' : '';
      return ac ? ac.toLowerCase().split(/\s+/).some((t) => SENSITIVE_AC.has(t)) : false;
    };
    if (check(el)) return true;
    const root = el && el.getRootNode ? el.getRootNode() : null;
    return Boolean(root && root.host && check(root.host));
  }

  function isSensitiveField(el, style) {
    const t = (el.type || '').toLowerCase();
    if (t === 'password' || t === 'hidden' || hasSensitiveAc(el)) return true;
    const wts =
      (style && (style.webkitTextSecurity || (style.getPropertyValue && style.getPropertyValue('-webkit-text-security')))) || '';
    return Boolean(wts && wts !== 'none');
  }

  function composedText(node, seen) {
    if (!node) return '';
    if (node.nodeType === 3) return node.nodeValue || '';
    if (node.nodeType !== 1 && node.nodeType !== 11) return '';
    if (node.nodeType === 1) {
      if (seen.has(node)) return '';
      seen.add(node);
      if (SKIP_TAGS.has(node.tagName)) return '';
    }
    let list = node.childNodes;
    if (node.shadowRoot) {
      list = node.shadowRoot.childNodes;
    } else if (node.tagName === 'SLOT' && typeof node.assignedNodes === 'function') {
      const assigned = node.assignedNodes({flatten: true});
      if (assigned.length > 0) list = assigned;
    }
    const parts = [];
    for (const c of list) {
      const t = composedText(c, seen);
      if (t) parts.push(t);
    }
    return parts.join(' ');
  }

  function walkNode(node, ox, oy, prefix, depth) {
    if (!node || (!q && rows.length >= maxEl)) return;
    if (truncatedReason === 'time_budget' || truncatedReason === 'node_cap') return;
    if (depth > MAX_DEPTH) {
      if (!truncatedReason) truncatedReason = 'depth_cap';
      return;
    }
    if (++visitedNodes > MAX_NODES) {
      truncatedReason = 'node_cap';
      return;
    }
    if ((visitedNodes & 63) === 0 && performance.now() - startMs > MAX_MS) {
      truncatedReason = 'time_budget';
      return;
    }

    if (node.nodeType === 9 || node.nodeType === 11) {
      if (node.querySelectorAll) {
        for (const p of node.querySelectorAll('[data-mcp-ref]')) staleRefs.push(p);
      }
      for (const child of node.children || []) {
        if ((!q && rows.length >= maxEl) || truncatedReason === 'time_budget' || truncatedReason === 'node_cap') break;
        walkNode(child, ox, oy, prefix, depth + 1);
      }
      return;
    }
    if (node.nodeType !== 1 || visited.has(node)) return;
    visited.add(node);

    const upperTag = (node.tagName || '').toUpperCase();
    if (SKIP_TAGS.has(upperTag)) return;
    if (
      node.id === '__mcp_som_overlay__' ||
      node.id === '__mini_mcp_ind__' ||
      (node.hasAttribute && node.hasAttribute('data-mcp-som'))
    ) {
      return;
    }

    if (upperTag === 'IFRAME') {
      const src = (node.getAttribute && node.getAttribute('src')) || node.src || '';
      if (src.startsWith('chrome-extension://')) return;
      hasIframes = true;
      if (CAPTCHA_RE.test(src) && isVisible(node)) blockerSet.add('captcha');
      try {
        const fdoc = node.contentDocument;
        if (fdoc) {
          const fr = node.getBoundingClientRect();
          walkNode(fdoc, ox + fr.left, oy + fr.top, prefix + '(iframe)', depth + 1);
        }
      } catch (err) {
        if (typeof logIgnored === 'function') logIgnored('injected.walkNode.iframe', err);
      }
      return;
    }

    let vis = null;
    if (!blockerSet.has('modal_backdrop') && (node.getAttribute('aria-modal') === 'true' || (upperTag === 'DIALOG' && node.open))) {
      vis = isVisible(node);
      if (vis) blockerSet.add('modal_backdrop');
    }
    if (!blockerSet.has('captcha') && typeof node.className === 'string' && node.className.length >= 7 && node.className.toLowerCase().includes('captcha')) {
      vis = vis || isVisible(node);
      if (vis) blockerSet.add('captcha');
    }
    if (!hasLoginHeading && (upperTag === 'H1' || upperTag === 'H2' || upperTag === 'H3' || node.getAttribute('role') === 'heading')) {
      const ht = (node.textContent || '').trim();
      if (LOGIN_HEADING_RE.test(ht)) {
        vis = vis || isVisible(node);
        if (vis) hasLoginHeading = true;
      }
    }

    const maybeInteractive =
      INTERACTIVE_TAGS.has(upperTag) ||
      node.hasAttribute('role') ||
      node.hasAttribute('onclick') ||
      node.getAttribute('contenteditable') === 'true';
    if (maybeInteractive && node.matches && node.matches(sel)) {
      vis = vis || isVisible(node);
      if (vis) {
        const { rect, view, style } = vis;
        const r = { left: ox + rect.left, right: ox + rect.right, top: oy + rect.top, bottom: oy + rect.bottom, width: rect.width, height: rect.height };
        const inViewport = r.bottom >= 0 && r.top <= window.innerHeight && r.right >= 0 && r.left <= window.innerWidth;
        if (upperTag === 'INPUT' && (node.type || '').toLowerCase() === 'password') hasVisiblePassword = true;
        if (!vpOnly || inViewport) {
          const tag = node.tagName.toLowerCase();
          const sensitive = isSensitiveField(node, style);
          const role =
            node.getAttribute('role') ||
            (tag === 'a' ? 'link' : tag === 'button' ? 'button' : tag === 'input' ? node.type || 'input' : tag);
          const ariaLabel = node.getAttribute('aria-label');
          const rawText = ariaLabel
            ? ''
            : !node.shadowRoot && node.childElementCount === 0 && upperTag !== 'SLOT'
              ? (node.textContent || '')
              : composedText(node, new Set());
          const label = (
            ariaLabel ||
            (sensitive && node.isContentEditable ? '' : rawText) ||
            node.placeholder ||
            node.title ||
            node.name ||
            (sensitive ? '' : node.value) ||
            ''
          ).replace(/\s+/g, ' ').trim().slice(0, 80);

          const displayLabel = compactInteractive ? label.slice(0, 50) : label;
          if (compactInteractive && !displayLabel && !INTERACTIVE_TAGS.has(upperTag) && !node.getAttribute('role')) {
            // Skip unlabeled generic onclick wrappers in interactive_only mode before allocating refs
          } else {
            let id = refWeakMap.get(node);
            if (!id) {
              id = nextId++;
              refWeakMap.set(node, id);
            }
            totalInteractive++;
            refMap[id] = { el: node, ox, oy };
            taggedSet.add(node);
            toTag.push([node, String(id)]);

            const fpName = (
              ariaLabel ||
              (!sensitive && !node.isContentEditable && tag !== 'input' && tag !== 'textarea' && tag !== 'select' ? rawText : '') ||
              node.placeholder ||
              node.title ||
              (tag === 'input' && /^(button|submit|reset)$/i.test(node.type || '') ? (node.getAttribute('value') || '') : '') ||
              ''
            ).replace(/\s+/g, ' ').trim().toLowerCase().slice(0, 80);
            refMeta.set(String(id), {
              tag,
              role: String(role || '').trim().toLowerCase().slice(0, 40),
              name: fpName,
              id: (node.id || '').trim().toLowerCase().slice(0, 80),
              testId: (
                node.getAttribute('data-testid') ||
                node.getAttribute('data-test-id') ||
                node.getAttribute('data-cy') ||
                ''
              ).trim().toLowerCase().slice(0, 80),
              attrName: (node.getAttribute('name') || '').trim().toLowerCase().slice(0, 80),
              type: (tag === 'input' || tag === 'button' ? (node.getAttribute('type') || node.type || '') : '')
                .trim().toLowerCase().slice(0, 40),
            });

            const isFormVal = tag === 'input' || tag === 'textarea' || tag === 'select';
            const rawVal = isFormVal ? String(node.value || '') : node.isContentEditable ? String(node.textContent || '') : '';
            const valLimit = compactInteractive ? 32 : 60;
            const val = sensitive ? (rawVal ? '[value redacted]' : '') : isFormVal ? rawVal.slice(0, valLimit) : '';
            const href = !compactInteractive && tag === 'a' ? (node.getAttribute('href') || '').slice(0, 80) : '';

            const hints = [];
            const isDisabled = node.disabled === true || node.getAttribute('aria-disabled') === 'true';
            const hasSetter = hasValueSetter(view, tag);
            const isEditable = !isDisabled && !node.readOnly && Boolean(node.isContentEditable || (hasSetter && !NON_TEXT_INPUT.test(node.type || '')));
            if (isEditable) hints.push('[editable]');
            if (isDisabled) hints.push('[disabled]');
            if (node.checked === true || node.getAttribute('aria-checked') === 'true') hints.push('[checked]');
            const ariaExp = node.getAttribute('aria-expanded');
            if (ariaExp === 'true') hints.push('[expanded]');
            else if (ariaExp === 'false') hints.push('[collapsed]');
            if (node.selected === true || node.getAttribute('aria-selected') === 'true') hints.push('[selected]');
            const hintStr = hints.length ? ' ' + hints.join(' ') : '';

            const line = `[${id}]${prefix} ${role} "${displayLabel}"${hintStr}${val ? ' val="' + val + '"' : ''}${href ? ' href="' + href + '"' : ''}`;
            if (!q || line.toLowerCase().includes(q)) {
              if (rows.length < maxEl) {
                rows.push(line);
                if (wantSom && inViewport) {
                  boxes.push({ ref: id, left: Math.round(r.left), top: Math.round(r.top), width: Math.round(r.width), height: Math.round(r.height) });
                }
              }
            }
          }
        }
      }
    }

    if ((!q && rows.length >= maxEl) || upperTag === 'SVG') return;
    if (node.shadowRoot) {
      walkNode(node.shadowRoot, ox, oy, prefix + '(shadow)', depth + 1);
      return;
    }
    if (node.tagName === 'SLOT' && typeof node.assignedNodes === 'function') {
      const assigned = node.assignedNodes({flatten: true});
      const list = assigned.length > 0 ? assigned : node.childNodes;
      for (const child of list) {
        if ((!q && rows.length >= maxEl) || truncatedReason === 'time_budget' || truncatedReason === 'node_cap') break;
        if (child && child.nodeType === 1) walkNode(child, ox, oy, prefix, depth + 1);
      }
      return;
    }
    for (const child of node.children || []) {
      if ((!q && rows.length >= maxEl) || truncatedReason === 'time_budget' || truncatedReason === 'node_cap') break;
      walkNode(child, ox, oy, prefix, depth + 1);
    }
  }

  walkNode(walkRoot, startOx, startOy, '', 0);
  window.__mcpRefNextId = nextId;
  if (hasVisiblePassword && hasLoginHeading) blockerSet.add('login_wall');
  if (truncatedReason) rows.push(`[truncated: ${truncatedReason}]`);

  // Batched DOM write pass after all layout reads complete
  for (const p of staleRefs) {
    if (!taggedSet.has(p)) p.removeAttribute('data-mcp-ref');
  }
  for (const [el, idStr] of toTag) {
    if (el.getAttribute('data-mcp-ref') !== idStr) el.setAttribute('data-mcp-ref', idStr);
  }

  let somRendered = false;
  if (wantSom && boxes.length > 0) {
    const host = document.createElement('div');
    host.id = '__mcp_som_overlay__';
    host.style.cssText = 'position:fixed;inset:0;width:100vw;height:100vh;pointer-events:none;z-index:2147483647;overflow:hidden;contain:layout style size;';
    const frag = document.createDocumentFragment();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    for (const b of boxes) {
      const box = document.createElement('div');
      box.style.cssText = `position:fixed;left:${Math.max(0, b.left)}px;top:${Math.max(0, b.top)}px;width:${Math.max(2, b.width)}px;height:${Math.max(2, b.height)}px;border:1px solid #ff3b30;box-sizing:border-box;pointer-events:none;`;
      frag.appendChild(box);
      const badge = document.createElement('div');
      badge.textContent = `[${b.ref}]`;
      badge.style.cssText = `position:fixed;left:${Math.max(0, Math.min(vw - 24, b.left))}px;top:${Math.max(0, Math.min(vh - 14, b.top))}px;background:#111;color:#fff;border:1px solid #ff3b30;border-radius:2px;font:700 10px/11px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;padding:1px 3px;white-space:nowrap;pointer-events:none;`;
      frag.appendChild(badge);
    }
    host.appendChild(frag);
    (document.documentElement || document.body).appendChild(host);
    somRendered = true;
  }

  const result = {
    url: location.href,
    title: document.title,
    viewport: { w: window.innerWidth, h: window.innerHeight, scrollY: Math.round(window.scrollY) },
    total_interactive: totalInteractive,
    rows,
    som_rendered: somRendered,
    has_iframes: hasIframes,
  };
  const blockers = Array.from(blockerSet);
  if (blockers.length > 0) result.blockers = blockers;
  if (truncatedReason) result.truncated = truncatedReason;
  return result;
}

export { injectedSnapshotPass };
