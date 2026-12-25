use anyhow::Result;
use serde_json::Value;
use std::collections::HashMap;

pub(super) const READY_STATE_JS: &str =
    "({readyState: document.readyState, title: document.title, url: location.href})";

pub(super) const SOM_OVERLAY_INJECT_JS: &str = r#"(() => {
    document.querySelectorAll('[data-mcp-som]').forEach(n => n.remove());
    const refMap = window.__mcpRefMap || {};
    const overlay = document.createElement('div');
    overlay.id = '__mcp_som_overlay__';
    overlay.setAttribute('data-mcp-som', '1');
    overlay.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647;overflow:hidden;';
    const frag = document.createDocumentFragment();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    for (const [id, entry] of Object.entries(refMap)) {
        if (!entry || !entry.el || !entry.el.isConnected) continue;
        const r = entry.el.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) continue;
        const left = (entry.ox || 0) + r.left;
        const top = (entry.oy || 0) + r.top;
        const right = (entry.ox || 0) + r.right;
        const bottom = (entry.oy || 0) + r.bottom;
        if (bottom < 0 || top > vh || right < 0 || left > vw) continue;
        const badge = document.createElement('span');
        badge.textContent = '[' + id + ']';
        const bx = Math.max(0, Math.min(left, vw - 28));
        const by = Math.max(0, Math.min(top, vh - 16));
        badge.style.cssText = 'position:fixed;left:' + bx + 'px;top:' + by + 'px;background:#e11d48;color:#fff;font:700 10px/12px ui-monospace,monospace;padding:1px 3px;border-radius:2px;box-shadow:0 1px 2px rgba(0,0,0,.6);white-space:nowrap;';
        frag.appendChild(badge);
    }
    overlay.appendChild(frag);
    (document.documentElement || document.body).appendChild(overlay);
    return true;
})()"#;

pub(super) const SOM_OVERLAY_CLEANUP_JS: &str =
    "(() => { document.querySelectorAll('[data-mcp-som]').forEach(n => n.remove()); return true; })()";

pub(super) const PERF_METRICS_JS: &str = r#"(() => {
    const nav = performance.getEntriesByType('navigation')[0];
    const paints = performance.getEntriesByType('paint');
    const fcp = paints.find(p => p.name === 'first-contentful-paint');
    const lcpEntries = performance.getEntriesByType ? performance.getEntriesByType('largest-contentful-paint') : [];
    const lcp = lcpEntries.length ? lcpEntries[lcpEntries.length - 1] : null;
    const clsEntries = performance.getEntriesByType ? performance.getEntriesByType('layout-shift') : [];
    const cls = clsEntries.reduce((s, e) => s + (e.hadRecentInput ? 0 : (e.value || 0)), 0);
    const mem = performance.memory ? +(performance.memory.usedJSHeapSize / 1048576).toFixed(2) : null;
    return {
        url: location.href,
        title: document.title,
        ready_state: document.readyState,
        ttfb_ms: nav ? Math.round(nav.responseStart - nav.requestStart) : null,
        dom_interactive_ms: nav ? Math.round(nav.domInteractive) : null,
        dom_content_loaded_ms: nav ? Math.round(nav.domContentLoadedEventEnd) : null,
        load_ms: nav ? Math.round(nav.loadEventEnd) : null,
        fcp_ms: fcp ? Math.round(fcp.startTime) : null,
        lcp_ms: lcp ? Math.round(lcp.startTime) : null,
        cls: +cls.toFixed(4),
        dom_nodes: document.getElementsByTagName('*').length,
        resource_count: performance.getEntriesByType('resource').length,
        js_heap_used_mb: mem
    };
})()"#;

/// Single-source canonical composed-tree DOM walker shared with MV3 `extension/lib/snapshot.js`.
/// Verified by `dom_walker_parity_between_cdp_and_mv3` in `src/mcp_tests.rs`.
const DOM_WALKER_JS: &str = include_str!("../../extension/lib/dom_walker.js");

#[cfg(test)]
pub(super) fn snapshot_walk_js(
    query: &str,
    max_elements: u64,
    viewport_only: bool,
) -> Result<String> {
    snapshot_walk_js_scoped(query, max_elements, viewport_only, None, false)
}

pub(super) fn snapshot_walk_js_scoped(
    query: &str,
    max_elements: u64,
    viewport_only: bool,
    root_ref: Option<&str>,
    interactive_only: bool,
) -> Result<String> {
    let walker_body = DOM_WALKER_JS
        .trim_end()
        .strip_suffix("export { injectedSnapshotPass };")
        .unwrap_or(DOM_WALKER_JS)
        .trim_end();
    let root_json = match root_ref {
        Some(r) if !r.trim().is_empty() => serde_json::to_string(r)?,
        _ => "null".to_string(),
    };
    Ok(format!(
        "(() => {{\n{walker_body}\nreturn injectedSnapshotPass({q_json}, {max_elements}, {viewport_only}, false, {root_json}, {interactive_only});\n}})()",
        q_json = serde_json::to_string(query)?,
    ))
}

fn parse_step_ref(step: &Value) -> Option<u64> {
    let v = step.get("ref")?;
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    v.as_str().and_then(|s| {
        let trimmed = s.trim();
        let inner = trimmed
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(trimmed)
            .trim();
        if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        inner.parse::<u64>().ok()
    })
}

const CDP_REF_HEAL_JS: &str = r#"if(!(meta.tag||meta.role||meta.id||meta.testId||meta.attrName||meta.type||meta.name))return null;const ISEL='a,button,input,textarea,select,[role="button"],[role="link"],[role="textbox"],[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],[role="combobox"],[role="listbox"],[role="option"],[role="switch"],[role="slider"],[role="spinbutton"],[contenteditable="true"],[onclick]';const SKIP=new Set(['HEAD','SCRIPT','STYLE','NOSCRIPT','TEMPLATE']);function cText(n,seen){if(!n)return '';if(n.nodeType===3)return n.nodeValue||'';if(n.nodeType!==1&&n.nodeType!==11)return '';if(n.nodeType===1){if(seen.has(n)||SKIP.has(n.tagName))return '';seen.add(n);}let l=n.shadowRoot?n.shadowRoot.childNodes:n.childNodes;if(!n.shadowRoot&&n.tagName==='SLOT'&&typeof n.assignedNodes==='function'){const a=n.assignedNodes({flatten:true});if(a.length>0)l=a;}const p=[];for(const c of l){const t=cText(c,seen);if(t)p.push(t);}return p.join(' ');}function isVis(n){const rect=n.getBoundingClientRect();if(rect.width<=0||rect.height<=0)return false;const v=(n.ownerDocument&&n.ownerDocument.defaultView)||window;const st=v.getComputedStyle(n);return st.display!=='none'&&st.visibility!=='hidden'&&st.opacity!=='0';}function matchFp(n,meta){const tag=(n.tagName||'').toLowerCase();if(meta.tag&&tag!==meta.tag)return false;const rr=(n.getAttribute&&n.getAttribute('role'))||(tag==='a'?'link':tag==='button'?'button':tag==='input'?n.type||'input':tag);if(meta.role&&String(rr||'').trim().toLowerCase().slice(0,40)!==meta.role)return false;if(meta.id&&(n.id||'').trim().toLowerCase().slice(0,80)!==meta.id)return false;if(meta.testId){const tid=((n.getAttribute&&(n.getAttribute('data-testid')||n.getAttribute('data-test-id')||n.getAttribute('data-cy')))||'').trim().toLowerCase().slice(0,80);if(tid!==meta.testId)return false;}if(meta.attrName&&((n.getAttribute&&n.getAttribute('name'))||'').trim().toLowerCase().slice(0,80)!==meta.attrName)return false;if(meta.type){const tp=(tag==='input'||tag==='button'?((n.getAttribute&&n.getAttribute('type'))||n.type||''):'').trim().toLowerCase().slice(0,40);if(tp!==meta.type)return false;}if(meta.name){const al=n.getAttribute&&n.getAttribute('aria-label');const rt=al?'':n.shadowRoot?cText(n,new Set()):n.innerText||cText(n,new Set());const fn=(al||(!n.isContentEditable&&tag!=='input'&&tag!=='textarea'&&tag!=='select'?rt:'')||n.placeholder||n.title||(tag==='input'&&/^(button|submit|reset)$/i.test(n.type||'')?((n.getAttribute&&n.getAttribute('value'))||''):'')||'').replace(/\s+/g,' ').trim().toLowerCase().slice(0,80);if(fn!==meta.name)return false;}return true;}const matches=[];const vis=new Set();function walk(root,d,ox,oy){if(!root||d>15||matches.length>=2)return;for(const n of(root.querySelectorAll?root.querySelectorAll('*'):[])){if(matches.length>=2)return;if(vis.has(n))continue;vis.add(n);const up=(n.tagName||'').toUpperCase();if(SKIP.has(up)||n.id==='__mcp_som_overlay__'||n.id==='__mini_mcp_ind__'||(n.hasAttribute&&n.hasAttribute('data-mcp-som')))continue;if(n.matches&&n.matches(ISEL)&&isVis(n)&&matchFp(n,meta))matches.push({el:n,ox,oy});if(n.shadowRoot)walk(n.shadowRoot,d+1,ox,oy);if(up==='IFRAME'){try{if(n.contentDocument){const fr=n.getBoundingClientRect();walk(n.contentDocument,d+1,ox+fr.left,oy+fr.top);}}catch(_){}}}}walk(document,0,0,0);"#;

pub(super) fn target_entry_js(step: &Value) -> Result<String> {
    if let Some(r) = parse_step_ref(step) {
        Ok(format!(
            "(() => {{ const cached = window.__mcpRefMap && window.__mcpRefMap[{r}]; if (cached && cached.el && cached.el.isConnected) return cached; const s = '[data-mcp-ref=\"{r}\"]'; const direct = document.querySelector(s); if (direct && direct.isConnected) return {{el: direct, ox:0, oy:0}}; function findShadow(root) {{ for (const n of (root.querySelectorAll ? root.querySelectorAll('*') : [])) {{ if (n.shadowRoot) {{ const hit = n.shadowRoot.querySelector(s); if (hit && hit.isConnected) return hit; const deep = findShadow(n.shadowRoot); if (deep) return deep; }} }} return null; }} const el = findShadow(document); if (el) return {{el, ox:0, oy:0}}; const refMeta = window.__mcpRefMeta; const meta = refMeta ? (typeof refMeta.get === 'function' ? (refMeta.get('{r}') || refMeta.get({r})) : (refMeta['{r}'] || refMeta[{r}])) : null; if (!meta) return null; {CDP_REF_HEAL_JS} if (matches.length === 1) {{ const hit = matches[0]; if (!window.__mcpRefMap) window.__mcpRefMap = {{}}; window.__mcpRefMap[{r}] = hit; if (typeof hit.el.setAttribute === 'function') hit.el.setAttribute('data-mcp-ref', '{r}'); return hit; }} return null; }})()"
        ))
    } else if let Some(sel) = step.get("selector").and_then(|v| v.as_str()) {
        Ok(format!(
            "(() => {{ const s = {sel_json}; const direct = document.querySelector(s); if (direct) return {{el: direct, ox:0, oy:0}}; function findShadow(root) {{ for (const n of (root.querySelectorAll ? root.querySelectorAll('*') : [])) {{ if (n.shadowRoot) {{ const hit = n.shadowRoot.querySelector(s); if (hit) return hit; const deep = findShadow(n.shadowRoot); if (deep) return deep; }} }} return null; }} const el = findShadow(document); return el ? {{el, ox:0, oy:0}} : null; }})()",
            sel_json = serde_json::to_string(sel)?
        ))
    } else {
        Ok("null".to_string())
    }
}

const CDP_IS_DISABLED_JS: &str = r#"(el.disabled === true || (el.matches && el.matches(':disabled')) || (function(n){const seen=new Set();let c=n;while(c&&!seen.has(c)){seen.add(c);if(c.nodeType===1&&(c.inert===true||(c.hasAttribute&&c.hasAttribute('inert'))||(c.getAttribute&&c.getAttribute('aria-disabled')==='true')))return true;let next=c.assignedSlot||c.parentElement;if(!next&&c.getRootNode){const r=c.getRootNode();if(r&&r!==c&&r.nodeType===11&&r.host)next=r.host;}c=next||null;}return false;})(el))"#;

pub(super) fn locate_element_center_js(target_entry: &str, force: bool) -> String {
    let force_js = if force { "true" } else { "false" };
    format!(
        r#"(() => {{
            const entry = {target_entry};
            if (!entry || !entry.el) return null;
            const el = entry.el;
            if (!{force_js} && {CDP_IS_DISABLED_JS}) {{
                return {{
                    ok: false,
                    disabled: true,
                    error: 'Target element is disabled',
                    hint: 'Wait for it to become enabled, fill required fields first, or pass force:true'
                }};
            }}
            const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
            function deepHit(x, y) {{
                let doc = document, cx = x, cy = y, hit = null;
                for (let d = 0; d < 12; d++) {{
                    const ind = doc && doc.getElementById ? doc.getElementById('__mini_mcp_ind__') : null;
                    const prev = ind ? ind.style.display : null;
                    if (ind) ind.style.display = 'none';
                    let cur = null;
                    try {{ cur = doc && typeof doc.elementFromPoint === 'function' ? doc.elementFromPoint(cx, cy) : null; }}
                    finally {{ if (ind) ind.style.display = prev || ''; }}
                    if (!cur || cur === hit) break;
                    hit = cur;
                    if (hit.shadowRoot && typeof hit.shadowRoot.elementFromPoint === 'function') {{ doc = hit.shadowRoot; continue; }}
                    if ((hit.tagName || '').toUpperCase() === 'IFRAME') {{
                        try {{
                            if (hit.contentDocument) {{
                                const fr = hit.getBoundingClientRect();
                                cx -= fr.left; cy -= fr.top; doc = hit.contentDocument; continue;
                            }}
                        }} catch (_) {{}}
                    }}
                    break;
                }}
                return hit;
            }}
            function isOcc(target, hit) {{
                if (!hit || hit === target) return false;
                if (target.contains(hit) || hit.contains(target)) return false;
                if (target.shadowRoot && target.shadowRoot.contains(hit)) return false;
                if (hit.shadowRoot && hit.shadowRoot.contains(target)) return false;
                return true;
            }}
            function compute() {{
                const r = el.getBoundingClientRect();
                let ox = 0, oy = 0, w = win;
                while (w && w !== window.top && w.frameElement) {{
                    try {{
                        const fr = w.frameElement.getBoundingClientRect();
                        ox += fr.left; oy += fr.top; w = w.parent;
                    }} catch (_) {{ break; }}
                }}
                const cx = r.left + r.width / 2, cy = r.top + r.height / 2;
                const inView = r.width > 0 && r.height > 0 && r.bottom >= 0 && r.top <= win.innerHeight && r.right >= 0 && r.left <= win.innerWidth;
                return {{ cx, cy, ox, oy, x: ox + cx, y: oy + cy, inView }};
            }}
            function probeQuad(c) {{
                const r = el.getBoundingClientRect();
                const vL = Math.max(0, r.left), vR = Math.min(win.innerWidth, r.right);
                const vT = Math.max(0, r.top), vB = Math.min(win.innerHeight, r.bottom);
                const vw = vR - vL, vh = vB - vT;
                if (vw <= 1 || vh <= 1) return null;
                for (const [fx, fy] of [[0.25, 0.5], [0.75, 0.5], [0.5, 0.25], [0.5, 0.75]]) {{
                    const px = vL + vw * fx, py = vT + vh * fy;
                    const h = deepHit(c.ox + px, c.oy + py);
                    if (!isOcc(el, h)) return {{ ...c, cx: px, cy: py, x: c.ox + px, y: c.oy + py }};
                }}
                return null;
            }}
            function findStickyBar(node) {{
                let cur = node;
                while (cur && cur.nodeType === 1 && cur !== document.body && cur !== document.documentElement) {{
                    const st = win.getComputedStyle(cur);
                    if (st && (st.position === 'fixed' || st.position === 'sticky')) {{
                        const hr = cur.getBoundingClientRect();
                        return hr.height > 0 && hr.height < win.innerHeight * 0.4 ? {{ el: cur, rect: hr }} : null;
                    }}
                    cur = cur.parentElement;
                }}
                return null;
            }}
            let c = compute();
            let hit = c.inView ? deepHit(c.x, c.y) : null;
            if (!c.inView || isOcc(el, hit)) {{
                el.scrollIntoView({{block:'center', inline:'center', behavior:'instant'}});
                c = compute();
                hit = deepHit(c.x, c.y);
            }}
            if (!{force_js} && isOcc(el, hit)) {{
                const alt = probeQuad(c);
                if (alt) {{ c = alt; hit = el; }}
                else {{
                    const bar = findStickyBar(hit);
                    if (bar) {{
                        const delta = bar.rect.top < win.innerHeight / 2 ? -(bar.rect.height + 24) : bar.rect.height + 24;
                        win.scrollBy({{ top: delta, behavior: 'instant' }});
                        c = compute();
                        hit = deepHit(c.x, c.y);
                        if (isOcc(el, hit)) {{
                            const alt2 = probeQuad(c);
                            if (alt2) {{ c = alt2; hit = el; }}
                        }}
                    }}
                }}
            }}
            if (!{force_js} && isOcc(el, hit)) {{
                const closestRef = hit.closest ? hit.closest('[data-mcp-ref]') : null;
                const rawRef = (hit.getAttribute && hit.getAttribute('data-mcp-ref')) || (window.__mcpRefWeakMap && window.__mcpRefWeakMap.get(hit)) || (closestRef && closestRef.getAttribute('data-mcp-ref')) || null;
                const hitRef = rawRef !== null && rawRef !== undefined && String(rawRef) !== '' ? rawRef : null;
                const hitTag = (hit.tagName || '').toLowerCase();
                const refPart = hitRef ? ' [' + hitRef + ']' : '';
                return {{
                    occluded: true,
                    occluded_by: {{
                        ref: hitRef,
                        tag: hitTag,
                        text: (hit.innerText || (hit.getAttribute && hit.getAttribute('aria-label')) || '').trim().slice(0, 80)
                    }},
                    hint: 'Dismiss overlapping <' + hitTag + '>' + refPart + ' or pass force:true',
                    error: 'Target is occluded by an overlapping element; dismiss or scroll past it first'
                }};
            }}
            return {{x: c.x, y: c.y}};
        }})()"#
    )
}

pub(super) fn focus_and_clear_js(
    target_entry: &str,
    clear: bool,
    fill_value: Option<&str>,
    force: bool,
) -> Result<String> {
    let fill_json = match fill_value {
        Some(v) => serde_json::to_string(v)?,
        None => "null".to_string(),
    };
    let force_js = if force { "true" } else { "false" };
    Ok(format!(
        r#"(() => {{
            const entry = {target_entry};
            if (!entry || !entry.el) return {{ok: false, handled: false}};
            const el = entry.el;
            if (!{force_js} && {CDP_IS_DISABLED_JS}) {{
                return {{
                    ok: false,
                    disabled: true,
                    error: 'Target element is disabled',
                    hint: 'Wait for it to become enabled, fill required fields first, or pass force:true'
                }};
            }}
            const doc = el.ownerDocument || document;
            const win = doc.defaultView || window;
            el.scrollIntoView({{block:'center', inline:'center', behavior:'instant'}});
            el.focus();
            const fillVal = {fill_json};
            const tagU = (el.tagName || '').toUpperCase();
            const inpType = (el.type || '').toLowerCase();
            const elRole = ((el.getAttribute && el.getAttribute('role')) || '').toLowerCase();
            if ({clear} && fillVal !== null && ((tagU === 'INPUT' && (inpType === 'checkbox' || inpType === 'radio')) || elRole === 'checkbox' || elRole === 'switch')) {{
                const norm = String(fillVal).trim().toLowerCase();
                const desired = /^(true|1|yes|on|checked)$/.test(norm) ? true : /^(false|0|no|off|unchecked)$/.test(norm) ? false : null;
                if (desired !== null) {{
                    const curr = el.checked === true || (el.getAttribute && el.getAttribute('aria-checked') === 'true');
                    const toggled = curr !== desired;
                    if (toggled) {{
                        const r = el.getBoundingClientRect();
                        const opts = {{bubbles:true, cancelable:true, composed:true, view:win, clientX:r.left+r.width/2, clientY:r.top+r.height/2, button:0, buttons:1}};
                        el.dispatchEvent(new win.PointerEvent('pointerdown', opts));
                        el.dispatchEvent(new win.MouseEvent('mousedown', opts));
                        el.dispatchEvent(new win.PointerEvent('pointerup', {{...opts, buttons:0}}));
                        el.dispatchEvent(new win.MouseEvent('mouseup', {{...opts, buttons:0}}));
                        if (typeof el.click === 'function') el.click();
                        else el.dispatchEvent(new win.MouseEvent('click', {{...opts, buttons:0}}));
                    }}
                    return {{ok: true, handled: true, verified: true, checked: desired, toggled}};
                }}
            }}
            if ({clear} && el.isContentEditable && fillVal !== null) {{
                const strVal = String(fillVal);
                let inserted = false;
                try {{
                    const sel = win.getSelection && win.getSelection();
                    if (sel && typeof doc.createRange === 'function') {{
                        const range = doc.createRange();
                        range.selectNodeContents(el);
                        sel.removeAllRanges();
                        sel.addRange(range);
                    }}
                    if (typeof win.InputEvent === 'function') {{
                        el.dispatchEvent(new win.InputEvent('beforeinput', {{bubbles:true, cancelable:true, composed:true, data:strVal, inputType:'insertText'}}));
                    }}
                    const matchNow = () => String(el.textContent ?? '') === strVal || String(el.innerText ?? '').trim() === strVal.trim();
                    if (matchNow()) inserted = true;
                    else if (typeof doc.execCommand === 'function') {{
                        doc.execCommand('insertText', false, strVal);
                        if (matchNow()) inserted = true;
                    }}
                }} catch (_) {{}}
                if (!inserted) {{
                    el.textContent = strVal;
                    const ev = typeof win.InputEvent === 'function'
                        ? new win.InputEvent('input', {{bubbles:true, cancelable:true, composed:true, data:strVal, inputType:'insertText'}})
                        : new win.Event('input', {{bubbles:true, cancelable:true, composed:true}});
                    el.dispatchEvent(ev);
                }}
                el.dispatchEvent(new win.Event('change', {{bubbles:true, composed:true}}));
                return {{ok: true, handled: true}};
            }}
            if ({clear}) {{
                if (el.isContentEditable) {{
                    try {{
                        const sel = win.getSelection && win.getSelection();
                        if (sel && typeof doc.createRange === 'function') {{
                            const range = doc.createRange();
                            range.selectNodeContents(el);
                            sel.removeAllRanges();
                            sel.addRange(range);
                        }}
                        if (typeof doc.execCommand === 'function') doc.execCommand('delete', false);
                    }} catch (_) {{}}
                    if (el.textContent) {{
                        el.textContent = '';
                        const ev = typeof win.InputEvent === 'function'
                            ? new win.InputEvent('input', {{bubbles:true, cancelable:true, composed:true, data:'', inputType:'deleteContentBackward'}})
                            : new win.Event('input', {{bubbles:true, cancelable:true, composed:true}});
                        el.dispatchEvent(ev);
                    }}
                }} else if ('value' in el) {{
                    const proto = el.tagName === 'TEXTAREA'
                        ? win.HTMLTextAreaElement.prototype
                        : win.HTMLInputElement.prototype;
                    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
                    if (setter) setter.call(el, '');
                    else el.value = '';
                    el.dispatchEvent(new win.Event('input', {{bubbles:true}}));
                }}
            }}
            return {{ok: true, handled: false}};
        }})()"#,
        clear = if clear { "true" } else { "false" }
    ))
}

pub(super) fn select_option_js(target_entry: &str, value: &str, force: bool) -> Result<String> {
    let force_js = if force { "true" } else { "false" };
    Ok(format!(
        r#"(() => {{
            const entry = {target_entry};
            if (!entry || !entry.el) return {{ok: false, reason: 'element not found'}};
            const el = entry.el;
            if (!{force_js} && {CDP_IS_DISABLED_JS}) {{
                return {{
                    ok: false,
                    disabled: true,
                    reason: 'Target element is disabled',
                    error: 'Target element is disabled',
                    hint: 'Wait for it to become enabled, fill required fields first, or pass force:true'
                }};
            }}
            const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
            el.scrollIntoView({{block:'center', inline:'center', behavior:'instant'}});
            const want = {val};
            const wantLower = String(want).trim().toLowerCase();
            function matchTier(items, getFields) {{
                for (let tier = 0; tier < 3; tier++) {{
                    for (let idx = 0; idx < items.length; idx++) {{
                        for (const f of getFields(items[idx])) {{
                            if (!f) continue;
                            const ft = String(f).trim();
                            if (tier === 0 && (f === want || ft === want)) return idx;
                            if (tier === 1 && ft.toLowerCase() === wantLower) return idx;
                            if (tier === 2 && wantLower && ft.toLowerCase().includes(wantLower)) return idx;
                        }}
                    }}
                }}
                return -1;
            }}
            function fmtAvail(labels) {{
                const shown = labels.slice(0, 12).join(', ');
                return labels.length > 12 ? '[' + shown + ', ... (+' + (labels.length - 12) + ' more)]' : '[' + shown + ']';
            }}
            function clickEl(target) {{
                const r = target.getBoundingClientRect();
                const opts = {{bubbles:true, cancelable:true, composed:true, view:win, clientX:r.left+r.width/2, clientY:r.top+r.height/2, button:0, buttons:1}};
                target.dispatchEvent(new win.PointerEvent('pointerdown', opts));
                target.dispatchEvent(new win.MouseEvent('mousedown', opts));
                if (typeof target.focus === 'function') target.focus({{preventScroll:true}});
                target.dispatchEvent(new win.PointerEvent('pointerup', {{...opts, buttons:0}}));
                target.dispatchEvent(new win.MouseEvent('mouseup', {{...opts, buttons:0}}));
                if (typeof target.click === 'function') target.click();
                else target.dispatchEvent(new win.MouseEvent('click', {{...opts, buttons:0}}));
            }}
            const role = ((el.getAttribute && el.getAttribute('role')) || '').toLowerCase();
            const hasPopup = ((el.getAttribute && el.getAttribute('aria-haspopup')) || '').toLowerCase();
            const isAria = role === 'combobox' || role === 'listbox' || hasPopup === 'listbox' || (el.hasAttribute && el.hasAttribute('aria-expanded'));
            if (el.tagName === 'SELECT') {{
                const opts = Array.from(el.options);
                const idx = matchTier(opts, o => [o.value, o.text, o.label]);
                if (idx < 0) {{
                    const avail = opts.map(o => {{ const t = (o.text || '').trim(); return t && o.value && t !== o.value ? t + ' (' + o.value + ')' : (t || o.value); }});
                    return {{ok: false, reason: 'Option "' + want + '" not found in <select>. Available options: ' + fmtAvail(avail)}};
                }}
                el.selectedIndex = idx;
                const setter = Object.getOwnPropertyDescriptor(win.HTMLSelectElement.prototype, 'value')?.set;
                if (setter) setter.call(el, el.options[idx].value);
                else el.value = el.options[idx].value;
                el.dispatchEvent(new win.Event('input', {{bubbles:true, composed:true}}));
                el.dispatchEvent(new win.Event('change', {{bubbles:true, composed:true}}));
                return {{ok: true, value: el.value, selected: el.value}};
            }}
            if (isAria) {{
                if (role !== 'listbox' && el.getAttribute('aria-expanded') !== 'true') clickEl(el);
                const seen = new Set(), cands = [];
                function isVis(n) {{
                    const r = n.getBoundingClientRect();
                    if (r.width <= 0 || r.height <= 0) return false;
                    const st = win.getComputedStyle(n);
                    return st.display !== 'none' && st.visibility !== 'hidden' && st.opacity !== '0';
                }}
                function pushOpts(root, reqVis) {{
                    if (!root || !root.querySelectorAll) return;
                    for (const o of root.querySelectorAll('[role="option"]')) {{
                        if (!seen.has(o) && (!reqVis || isVis(o))) {{ seen.add(o); cands.push(o); }}
                    }}
                }}
                const linked = ((el.getAttribute('aria-controls') || '') + ' ' + (el.getAttribute('aria-owns') || '')).trim().split(/\s+/).filter(Boolean);
                const rn = typeof el.getRootNode === 'function' ? el.getRootNode() : document;
                for (const id of linked) {{
                    const box = (rn && rn.getElementById && rn.getElementById(id)) || document.getElementById(id);
                    if (box) pushOpts(box, false);
                }}
                if (cands.length === 0 && role === 'listbox') pushOpts(el, false);
                if (cands.length === 0) {{
                    (function walk(root, depth) {{
                        if (!root || depth > 12) return;
                        pushOpts(root, true);
                        for (const n of (root.querySelectorAll ? root.querySelectorAll('*') : [])) {{
                            if (n.shadowRoot) walk(n.shadowRoot, depth + 1);
                        }}
                    }})(document, 0);
                }}
                const optText = o => (o.innerText || o.textContent || (o.getAttribute && o.getAttribute('aria-label')) || '').replace(/\s+/g, ' ').trim();
                const optVal = o => ((o.getAttribute && (o.getAttribute('data-value') || o.getAttribute('value'))) || '').trim();
                const idx = matchTier(cands, o => [optVal(o), optText(o)]);
                if (idx < 0) {{
                    const avail = cands.map(o => optText(o) || optVal(o)).filter(Boolean);
                    return {{ok: false, reason: 'Option "' + want + '" not found in ARIA ' + (role || 'dropdown') + '. Available options: ' + fmtAvail(avail)}};
                }}
                const picked = cands[idx];
                const label = optText(picked) || optVal(picked);
                clickEl(picked);
                return {{ok: true, value: label, selected: label, custom_select: true}};
            }}
            return {{ok: false, reason: 'select target is <' + (el.tagName || '').toLowerCase() + '>, expected <select> or ARIA combobox/listbox'}};
        }})()"#,
        val = serde_json::to_string(value)?
    ))
}

pub(super) fn resolve_element_js(target_entry: &str) -> String {
    format!("(() => {{ const e = {target_entry}; return e ? e.el : null; }})()")
}

pub(super) fn scroll_by_js(dx: i64, dy: i64) -> String {
    format!("window.scrollBy({dx}, {dy}); Math.round(window.scrollY)")
}

pub(super) fn wait_for_selector_js(selector: &str) -> Result<String> {
    Ok(format!(
        r#"(() => {{
            function find(root) {{
                if (!root) return false;
                const el = root.querySelector && root.querySelector({s_json});
                if (el) {{
                    const r = el.getBoundingClientRect();
                    if (r.width > 0 && r.height > 0) return true;
                }}
                for (const node of (root.querySelectorAll ? root.querySelectorAll('*') : [])) {{
                    if (node.shadowRoot && find(node.shadowRoot)) return true;
                }}
                return false;
            }}
            return find(document);
        }})()"#,
        s_json = serde_json::to_string(selector)?
    ))
}

pub(super) fn wait_for_text_js(text: &str) -> Result<String> {
    Ok(format!(
        "(document.body && document.body.innerText.includes({t_json})) || false",
        t_json = serde_json::to_string(text)?
    ))
}

pub(super) fn wait_for_url_contains_js(substr: &str) -> Result<String> {
    Ok(format!(
        "((typeof location !== 'undefined' && location.href) || '').includes({u_json})",
        u_json = serde_json::to_string(substr)?
    ))
}

pub(super) fn eval_fetch_js(fetch_url: &str, method: &str, body: Option<&str>) -> Result<String> {
    let body_js = match body {
        Some(b) => format!(", body: {}", serde_json::to_string(b)?),
        None => String::new(),
    };
    Ok(format!(
        r#"(async () => {{
            const r = await fetch({url}, {{ method: {method}, credentials: 'include'{body_js} }});
            const txt = await r.text();
            return {{ status: r.status, ok: r.ok, body: txt.slice(0, 24000) }};
        }})()"#,
        url = serde_json::to_string(fetch_url)?,
        method = serde_json::to_string(method)?,
        body_js = body_js
    ))
}

/// Single-source page text extraction walker shared with the MV3 Extension Adapter.
const EXTRACT_TEXT_JS: &str = include_str!("../../extension/lib/extract_text.js");

pub(super) fn extract_text_js(max_chars: u64) -> String {
    let body = EXTRACT_TEXT_JS.replacen("export function ", "function ", 1);
    format!("(() => {{\n{body}\nreturn injectedExtractText({{ maxChars: {max_chars} }});\n}})()")
}

fn strip_ref_prefix(row: &str) -> &str {
    if let Some(rest) = row.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            if close > 0 && rest[..close].bytes().all(|b| b.is_ascii_digit()) {
                let after = &rest[close + 1..];
                return after.strip_prefix(' ').unwrap_or(after);
            }
        }
    }
    row
}

pub(super) fn diff_snapshot_rows(prev: &[String], curr: &[String]) -> String {
    let mut remaining_prev: HashMap<&str, usize> = HashMap::new();
    for p in prev {
        *remaining_prev.entry(strip_ref_prefix(p)).or_insert(0) += 1;
    }
    let mut remaining_curr: HashMap<&str, usize> = HashMap::new();
    for c in curr {
        *remaining_curr.entry(strip_ref_prefix(c)).or_insert(0) += 1;
    }

    let mut diff_lines = Vec::new();
    for r in curr {
        let key = strip_ref_prefix(r);
        if let Some(cnt) = remaining_prev.get_mut(key) {
            if *cnt > 0 {
                *cnt -= 1;
                continue;
            }
        }
        diff_lines.push(format!("+ {r}"));
    }
    for p in prev {
        let key = strip_ref_prefix(p);
        if let Some(cnt) = remaining_curr.get_mut(key) {
            if *cnt > 0 {
                *cnt -= 1;
                continue;
            }
        }
        diff_lines.push(format!("- {p}"));
    }
    if diff_lines.is_empty() {
        "no change".to_string()
    } else {
        diff_lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_snapshot_rows_reports_added_removed_and_no_change() {
        let prev = vec![
            "[1] button \"Save\"".to_string(),
            "[2] link \"Home\"".to_string(),
        ];
        let curr = vec![
            "[2] link \"Home\"".to_string(),
            "[3] input \"Email\"".to_string(),
        ];
        assert_eq!(
            diff_snapshot_rows(&prev, &curr),
            "+ [3] input \"Email\"\n- [1] button \"Save\""
        );
        assert_eq!(diff_snapshot_rows(&prev, &prev), "no change");
        assert_eq!(
            diff_snapshot_rows(&[], &prev),
            "+ [1] button \"Save\"\n+ [2] link \"Home\""
        );
        assert_eq!(
            diff_snapshot_rows(&prev, &[]),
            "- [1] button \"Save\"\n- [2] link \"Home\""
        );
    }

    #[test]
    fn diff_snapshot_rows_is_resistant_to_ref_shifts_and_duplicates() {
        let prev = vec![
            "[1] button \"Save\"".to_string(),
            "[2](shadow) link \"Home\"".to_string(),
            "[3] button \"Delete\"".to_string(),
        ];
        // Inserting a banner at the top shifts every subsequent [N] ref by +1,
        // and adds a second identical "Delete" button.
        let curr = vec![
            "[1] link \"Banner\"".to_string(),
            "[2] button \"Save\"".to_string(),
            "[3](shadow) link \"Home\"".to_string(),
            "[4] button \"Delete\"".to_string(),
            "[5] button \"Delete\"".to_string(),
        ];
        assert_eq!(
            diff_snapshot_rows(&prev, &curr),
            "+ [1] link \"Banner\"\n+ [5] button \"Delete\""
        );
        // Pure ref renumbering with identical rows reports no change.
        let renumbered = vec![
            "[10] button \"Save\"".to_string(),
            "[11](shadow) link \"Home\"".to_string(),
            "[12] button \"Delete\"".to_string(),
        ];
        assert_eq!(diff_snapshot_rows(&prev, &renumbered), "no change");
    }

    #[test]
    fn extract_text_js_traverses_shadow_dom_and_slots_without_duplication() {
        let js = extract_text_js(12_345);
        assert!(!js.contains("export function "));
        for tok in [
            "injectedExtractText({ maxChars: 12345 })",
            "node.shadowRoot",
            "assignedNodes({ flatten: true })",
            "visited.has(node)",
            "SKIP.has(tag)",
            "\"SVG\"",
            "tag.includes(\"-\")",
            "node.hidden === true",
            "aria-hidden",
            "__mcp_som_overlay__",
            "checkVisibility(VIS_OPTS)",
            "checkOpacity: false, checkVisibilityCSS: true",
            "INLINE.has(tag)",
        ] {
            assert!(js.contains(tok), "extract_text_js missing: {tok}");
        }
    }

    #[test]
    fn snapshot_walk_js_traverses_shadow_dom_and_slots_with_composed_labels() {
        let js = snapshot_walk_js("sku", 90, false).unwrap();
        assert!(js.contains("node.shadowRoot"));
        assert!(js.contains("node.tagName === 'SLOT'"));
        assert!(js.contains("assignedNodes({flatten: true})"));
        assert!(js.contains("composedText("));
        assert!(js.contains("visited.has(node)"));
        assert!(js.contains("prefix + '(shadow)'"));
    }

    #[test]
    fn target_entry_js_searches_shadow_dom_for_ref_fallback() {
        let js = target_entry_js(&serde_json::json!({"ref": 7})).unwrap();
        assert!(js.contains("__mcpRefMap[7]"));
        assert!(js.contains("findShadow(document)"));
        assert!(js.contains("[data-mcp-ref=\"7\"]"));
    }

    #[test]
    fn snapshot_walk_js_embeds_canonical_dom_walker_without_export() {
        let js = snapshot_walk_js("checkout", 80, true).unwrap();
        assert!(!js.contains("export { injectedSnapshotPass }"));
        assert!(js.contains("injectedSnapshotPass(\"checkout\", 80, true, false, null, false)"));
        for sel_part in [
            r#"a,button,input,textarea,select,[role="button"],[role="link"],[role="textbox"],"#,
            r#"[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],"#,
            r#"[contenteditable="true"],[onclick]"#,
        ] {
            assert!(js.contains(sel_part), "missing selector part: {sel_part}");
        }
    }

    #[test]
    fn snapshot_walk_js_enforces_sensitive_field_redaction() {
        let js = snapshot_walk_js("", 120, false).unwrap();
        for tok in [
            "[value redacted]",
            "current-password",
            "new-password",
            "one-time-code",
            "cc-number",
            "cc-csc",
            "cc-exp",
            "cc-exp-month",
            "cc-exp-year",
            "webkitTextSecurity",
            "-webkit-text-security",
        ] {
            assert!(js.contains(tok), "missing redaction token: {tok}");
        }
    }

    #[test]
    fn snapshot_walk_js_enforces_time_node_depth_budgets_and_weakmap_refs() {
        let js = snapshot_walk_js("", 120, false).unwrap();
        for tok in [
            "MAX_MS = 1500",
            "MAX_NODES = 15000",
            "MAX_DEPTH = 15",
            "performance.now",
            "visitedNodes > MAX_NODES",
            "depth > MAX_DEPTH",
            "window.__mcpRefWeakMap",
            "new WeakMap()",
            "window.__mcpRefNextId",
            "window.__mcpRefMap",
            "[editable]",
            "[disabled]",
            "[checked]",
            "[expanded]",
            "[collapsed]",
            "[selected]",
        ] {
            assert!(js.contains(tok), "missing budget/ref/hint token: {tok}");
        }
    }

    #[test]
    fn snapshot_walk_js_skips_extension_iframes_and_detects_blockers() {
        let js = snapshot_walk_js("", 120, false).unwrap();
        for tok in [
            "chrome-extension://",
            "captcha",
            "login_wall",
            "modal_backdrop",
            "aria-modal",
            "blockers",
        ] {
            assert!(js.contains(tok), "missing iframe/blocker token: {tok}");
        }
    }

    #[test]
    fn snapshot_walk_js_records_ref_meta_fingerprint_without_sensitive_values() {
        let js = snapshot_walk_js("", 120, false).unwrap();
        assert!(
            js.contains("window.__mcpRefMeta = refMeta"),
            "missing window.__mcpRefMeta initialization"
        );
        assert!(
            js.contains("new Map()"),
            "missing Map initialization for __mcpRefMeta"
        );
        let start = js
            .find("refMeta.set(String(id), {")
            .expect("refMeta.set(String(id), ...) block must exist");
        let end = js[start..]
            .find("});")
            .expect("refMeta.set block must close");
        let fp_block = &js[start..start + end];
        for field in [
            "tag",
            "role:",
            "name:",
            "id:",
            "testId:",
            "attrName:",
            "type:",
        ] {
            assert!(
                fp_block.contains(field),
                "missing fingerprint field `{field}` in refMeta block: {fp_block}"
            );
        }
        assert!(
            !fp_block.contains("val:") && !fp_block.contains("value:"),
            "fingerprint must never store a value field: {fp_block}"
        );
        assert!(
            !fp_block.contains("node.value"),
            "fingerprint must never read sensitive node.value: {fp_block}"
        );
    }

    #[test]
    fn locate_element_center_js_includes_quadrant_probe_sticky_nudge_and_hint() {
        let js = locate_element_center_js("window.__mcpRefMap[1]", false);
        for tok in [
            "probeQuad",
            "[0.25, 0.5]",
            "[0.75, 0.5]",
            "[0.5, 0.25]",
            "[0.5, 0.75]",
            "findStickyBar",
            "win.innerHeight * 0.4",
            "win.scrollBy",
            "occluded: true",
            "Dismiss overlapping <",
            "or pass force:true",
        ] {
            assert!(js.contains(tok), "missing occlusion recovery token: {tok}");
        }
    }

    #[test]
    fn focus_and_clear_js_handles_contenteditable_exec_command_and_fallback() {
        let js = focus_and_clear_js("window.__mcpRefMap[2]", true, Some("Hello"), false).unwrap();
        for tok in [
            "el.isContentEditable",
            "createRange",
            "selectNodeContents",
            "execCommand('insertText', false, strVal)",
            "new win.InputEvent('input'",
            "handled: true",
        ] {
            assert!(js.contains(tok), "missing contenteditable token: {tok}");
        }
    }

    #[test]
    fn select_option_js_supports_three_tier_matching_and_aria_dropdowns() {
        let js = select_option_js("window.__mcpRefMap[3]", "Priority", false).unwrap();
        for tok in [
            "matchTier",
            "Available options:",
            "role === 'combobox'",
            "role === 'listbox'",
            "aria-haspopup",
            "aria-expanded",
            "aria-controls",
            "aria-owns",
            "[role=\"option\"]",
            "custom_select: true",
            "disabled: true",
            "Target element is disabled",
        ] {
            assert!(js.contains(tok), "missing select resilience token: {tok}");
        }
    }

    #[test]
    fn checkbox_switch_fill_and_disabled_fail_fast_parity_in_dom_js() {
        let locate_js = locate_element_center_js("window.__mcpRefMap[4]", false);
        for tok in [
            "disabled: true",
            "aria-disabled",
            "Target element is disabled",
            "Wait for it to become enabled, fill required fields first, or pass force:true",
        ] {
            assert!(
                locate_js.contains(tok),
                "locate_element_center_js missing: {tok}"
            );
        }

        let fill_js =
            focus_and_clear_js("window.__mcpRefMap[5]", true, Some("true"), false).unwrap();
        for tok in [
            "!false && (el.disabled === true",
            "disabled: true",
            "aria-disabled",
            "inpType === 'checkbox'",
            "inpType === 'radio'",
            "elRole === 'checkbox'",
            "elRole === 'switch'",
            "aria-checked",
            "checked: desired, toggled",
        ] {
            assert!(fill_js.contains(tok), "focus_and_clear_js missing: {tok}");
        }
        let forced_fill =
            focus_and_clear_js("window.__mcpRefMap[5]", true, Some("hi"), true).unwrap();
        assert!(
            forced_fill.contains("!true && (el.disabled === true"),
            "focus_and_clear_js must respect force:true"
        );
        let forced_select = select_option_js("window.__mcpRefMap[5]", "Opt", true).unwrap();
        assert!(
            forced_select.contains("!true && (el.disabled === true"),
            "select_option_js must respect force:true"
        );
    }

    #[test]
    fn target_entry_js_accepts_string_refs_checks_connected_and_heals_via_ref_meta() {
        for step in [
            serde_json::json!({"ref": 12}),
            serde_json::json!({"ref": "12"}),
            serde_json::json!({"ref": "[12]"}),
        ] {
            let js = target_entry_js(&step).unwrap();
            assert_ne!(js, "null", "string/numeric ref must not resolve to null");
            assert!(
                js.contains(".isConnected"),
                "target_entry_js must verify isConnected before returning cached ref"
            );
            assert!(
                js.contains("window.__mcpRefMeta"),
                "target_entry_js must auto-heal stale refs via window.__mcpRefMeta"
            );
            assert!(
                js.contains("matches.length === 1"),
                "target_entry_js must require unique fingerprint match before healing"
            );
            assert!(
                js.contains("ox+fr.left") && js.contains("matches.length>=2"),
                "target_entry_js must accumulate iframe offsets and short-circuit on ambiguous match"
            );
        }
        assert_eq!(
            target_entry_js(&serde_json::json!({"ref": "+12"})).unwrap(),
            "null",
            "parse_step_ref must reject signed numeric strings"
        );
    }

    #[test]
    fn disabled_checks_traverse_shadow_hosts_and_inert_ancestors() {
        let locate = locate_element_center_js("window.__mcpRefMap[1]", false);
        let fill = focus_and_clear_js("window.__mcpRefMap[1]", true, Some("hi"), false).unwrap();
        let select = select_option_js("window.__mcpRefMap[1]", "Opt", false).unwrap();
        for (name, js) in [("locate", locate), ("fill", fill), ("select", select)] {
            for tok in [
                "getRootNode",
                "r.nodeType===11&&r.host",
                "assignedSlot",
                "new Set()",
                "hasAttribute('inert')",
                "c.inert===true",
            ] {
                assert!(
                    js.contains(tok),
                    "{name} JS must include shadow/inert check {tok}"
                );
            }
        }
    }
}
