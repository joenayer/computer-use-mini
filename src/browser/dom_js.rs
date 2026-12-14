use anyhow::Result;
use serde_json::Value;
use std::collections::HashMap;

pub(super) const READY_STATE_JS: &str =
    "({readyState: document.readyState, title: document.title, url: location.href})";

pub(super) const SOM_OVERLAY_INJECT_JS: &str = r#"(() => {
    document.querySelectorAll('[data-mcp-som]').forEach(n => n.remove());
    const refMap = window.__mcpRefMap || {};
    const overlay = document.createElement('div');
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

/// DOM Walker Parity Note: Keep interactive selector, composed Shadow DOM + `<slot>` +
/// same-origin `<iframe>` traversal, `window.__mcpRefMap`, `data-mcp-ref` tagging, and
/// overlay skip IDs aligned with `injectedSnapshotPass` in `extension/lib/snapshot.js`.
/// Verified by `dom_walker_parity_between_cdp_and_mv3` in `src/mcp_tests.rs`.
pub(super) fn snapshot_walk_js(
    query: &str,
    max_elements: u64,
    viewport_only: bool,
) -> Result<String> {
    Ok(format!(
        r#"(() => {{
            const q = {q_json};
            const maxEl = {max_elements};
            const viewportOnly = {viewport_only};
            const sel = 'a,button,input,textarea,select,[role="button"],[role="link"],[role="textbox"],[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],[contenteditable="true"],[onclick]';
            const refMap = {{}};
            window.__mcpRefMap = refMap;
            const rows = [];
            const staleRefs = [];
            const toTag = [];
            const visited = new Set();
            let refIdx = 0;

            function composedText(node, seen) {{
                if (!node) return '';
                if (node.nodeType === 3) return node.nodeValue || '';
                if (node.nodeType !== 1 && node.nodeType !== 11) return '';
                if (node.nodeType === 1) {{
                    if (seen.has(node)) return '';
                    seen.add(node);
                    const tag = node.tagName;
                    if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') return '';
                }}
                const parts = [];
                if (node.shadowRoot) {{
                    for (const c of node.shadowRoot.childNodes) {{
                        const t = composedText(c, seen);
                        if (t) parts.push(t);
                    }}
                }} else if (node.tagName === 'SLOT' && typeof node.assignedNodes === 'function') {{
                    const assigned = node.assignedNodes({{flatten: true}});
                    const list = assigned.length > 0 ? assigned : node.childNodes;
                    for (const c of list) {{
                        const t = composedText(c, seen);
                        if (t) parts.push(t);
                    }}
                }} else {{
                    for (const c of node.childNodes) {{
                        const t = composedText(c, seen);
                        if (t) parts.push(t);
                    }}
                }}
                return parts.join(' ');
            }}

            // Pure read-only composed-tree pass (open Shadow DOM + <slot> in document order, zero duplication)
            function walkNode(node, ox, oy, prefix) {{
                if (!node || (!q && rows.length >= maxEl)) return;
                if (node.nodeType === 9 || node.nodeType === 11) {{
                    if (node.querySelectorAll) {{
                        for (const p of node.querySelectorAll('[data-mcp-ref]')) staleRefs.push(p);
                    }}
                    const kids = node.children || [];
                    for (const child of kids) {{
                        if (!q && rows.length >= maxEl) break;
                        walkNode(child, ox, oy, prefix);
                    }}
                    return;
                }}
                if (node.nodeType !== 1) return;
                if (visited.has(node)) return;
                visited.add(node);
                const nodeTag = (node.tagName || '').toUpperCase();
                if (nodeTag === 'HEAD' || nodeTag === 'SCRIPT' || nodeTag === 'STYLE' || nodeTag === 'NOSCRIPT' || nodeTag === 'TEMPLATE') return;
                if (node.id === '__mcp_som_overlay__' || node.id === '__mini_mcp_ind__' || (node.hasAttribute && node.hasAttribute('data-mcp-som'))) return;

                if (node.matches && node.matches(sel)) {{
                    const rect = node.getBoundingClientRect();
                    const style = ((node.ownerDocument && node.ownerDocument.defaultView) || window).getComputedStyle(node);
                    if (style.display !== 'none' && style.visibility !== 'hidden' && style.opacity !== '0' && rect.width > 0 && rect.height > 0) {{
                        const r = {{ left: ox + rect.left, right: ox + rect.right, top: oy + rect.top, bottom: oy + rect.bottom }};
                        const outOfViewport = viewportOnly && (r.bottom < 0 || r.top > window.innerHeight || r.right < 0 || r.left > window.innerWidth);
                        if (!outOfViewport) {{
                            refIdx++;
                            refMap[refIdx] = {{ el: node, ox, oy }};
                            toTag.push([node, String(refIdx)]);
                            const tag = node.tagName.toLowerCase();
                            const role = node.getAttribute('role') || (tag === 'a' ? 'link' : tag === 'button' ? 'button' : tag === 'input' ? (node.type || 'input') : tag);
                            const ariaLabel = node.getAttribute('aria-label');
                            const rawText = ariaLabel ? '' : (node.shadowRoot ? composedText(node, new Set()) : (node.innerText || composedText(node, new Set())));
                            const label = (ariaLabel || rawText || node.placeholder || node.title || node.name || node.value || '').replace(/\s+/g, ' ').trim().slice(0, 80);
                            const val = (tag === 'input' || tag === 'textarea' || tag === 'select') ? String(node.value || '').slice(0, 60) : '';
                            const href = tag === 'a' ? (node.getAttribute('href') || '').slice(0, 80) : '';
                            const line = `[${{refIdx}}]${{prefix}} ${{role}} "${{label}}"${{val ? ' val="' + val + '"' : ''}}${{href ? ' href="' + href + '"' : ''}}`;
                            if (!q || line.toLowerCase().includes(q)) {{
                                if (rows.length < maxEl) rows.push(line);
                            }}
                        }}
                    }}
                }}
                if (!q && rows.length >= maxEl) return;
                if (nodeTag === 'SVG') return;

                if (node.shadowRoot) {{
                    walkNode(node.shadowRoot, ox, oy, prefix + '(shadow)');
                    return;
                }}
                if (node.tagName === 'SLOT' && typeof node.assignedNodes === 'function') {{
                    const assigned = node.assignedNodes({{flatten: true}});
                    const list = assigned.length > 0 ? assigned : node.childNodes;
                    for (const child of list) {{
                        if (!q && rows.length >= maxEl) break;
                        if (child && child.nodeType === 1) {{
                            walkNode(child, ox, oy, prefix);
                        }}
                    }}
                    return;
                }}
                if (node.tagName === 'IFRAME') {{
                    try {{
                        const fdoc = node.contentDocument;
                        if (fdoc) {{
                            const fr = node.getBoundingClientRect();
                            walkNode(fdoc, ox + fr.left, oy + fr.top, prefix + '(iframe)');
                        }}
                    }} catch (_) {{}}
                    return;
                }}
                const kids = node.children || [];
                for (const child of kids) {{
                    if (!q && rows.length >= maxEl) break;
                    walkNode(child, ox, oy, prefix);
                }}
            }}

            walkNode(document, 0, 0, '');
            // Batched DOM write pass after all layout reads complete
            for (const p of staleRefs) p.removeAttribute('data-mcp-ref');
            for (const [el, id] of toTag) el.setAttribute('data-mcp-ref', id);

            return {{
                url: location.href,
                title: document.title,
                viewport: {{w: window.innerWidth, h: window.innerHeight, scrollY: Math.round(window.scrollY)}},
                total_interactive: refIdx,
                rows
            }};
        }})()"#,
        q_json = serde_json::to_string(query)?,
        max_elements = max_elements,
        viewport_only = viewport_only
    ))
}

pub(super) fn target_entry_js(step: &Value) -> Result<String> {
    if let Some(r) = step.get("ref").and_then(|v| v.as_u64()) {
        Ok(format!(
            "(window.__mcpRefMap && window.__mcpRefMap[{r}]) || (() => {{ const s = '[data-mcp-ref=\"{r}\"]'; const direct = document.querySelector(s); if (direct) return {{el: direct, ox:0, oy:0}}; function findShadow(root) {{ for (const n of (root.querySelectorAll ? root.querySelectorAll('*') : [])) {{ if (n.shadowRoot) {{ const hit = n.shadowRoot.querySelector(s); if (hit) return hit; const deep = findShadow(n.shadowRoot); if (deep) return deep; }} }} return null; }} const el = findShadow(document); return el ? {{el, ox:0, oy:0}} : null; }})()"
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

pub(super) fn locate_element_center_js(target_entry: &str) -> String {
    format!(
        r#"(() => {{
            const entry = {target_entry};
            if (!entry || !entry.el) return null;
            const el = entry.el;
            el.scrollIntoView({{block:'center', inline:'center'}});
            const r = el.getBoundingClientRect();
            let ox = 0, oy = 0;
            let w = el.ownerDocument.defaultView;
            while (w && w !== window.top && w.frameElement) {{
                try {{
                    const fr = w.frameElement.getBoundingClientRect();
                    ox += fr.left;
                    oy += fr.top;
                    w = w.parent;
                }} catch (_) {{
                    break;
                }}
            }}
            return {{x: ox + r.left + r.width/2, y: oy + r.top + r.height/2}};
        }})()"#
    )
}

pub(super) fn focus_and_clear_js(target_entry: &str, clear: bool) -> String {
    format!(
        r#"(() => {{
            const entry = {target_entry};
            if (!entry || !entry.el) return false;
            const el = entry.el;
            el.scrollIntoView({{block:'center'}});
            el.focus();
            if ({clear}) {{
                if (el.isContentEditable) {{
                    el.textContent = '';
                }} else if ('value' in el) {{
                    const win = el.ownerDocument.defaultView || window;
                    const proto = el.tagName === 'TEXTAREA'
                        ? win.HTMLTextAreaElement.prototype
                        : win.HTMLInputElement.prototype;
                    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
                    if (setter) setter.call(el, '');
                    else el.value = '';
                    el.dispatchEvent(new win.Event('input', {{bubbles:true}}));
                }}
            }}
            return true;
        }})()"#,
        clear = if clear { "true" } else { "false" }
    )
}

pub(super) fn select_option_js(target_entry: &str, value: &str) -> Result<String> {
    Ok(format!(
        r#"(() => {{
            const entry = {target_entry};
            if (!entry || !entry.el) return {{ok: false, reason: 'element not found'}};
            const el = entry.el;
            const want = {val};
            let matched = false;
            if (el.options) {{
                for (const opt of Array.from(el.options)) {{
                    if (opt.value === want || opt.text.trim() === want) {{
                        el.value = opt.value;
                        matched = true;
                        break;
                    }}
                }}
            }} else {{
                el.value = want;
                matched = true;
            }}
            if (!matched) return {{ok: false, reason: 'option not found: ' + want}};
            const win = el.ownerDocument.defaultView || window;
            el.dispatchEvent(new win.Event('input', {{bubbles:true}}));
            el.dispatchEvent(new win.Event('change', {{bubbles:true}}));
            return {{ok: true, value: el.value}};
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

pub(super) fn extract_text_js(max_chars: u64) -> String {
    format!(
        r#"(() => {{
            const limit = {max_chars};
            const hardLimit = limit + 512;
            const SKIP = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'HEAD', 'META', 'LINK', 'TITLE']);
            const BLOCK = new Set([
                'ADDRESS', 'ARTICLE', 'ASIDE', 'BLOCKQUOTE', 'DD', 'DETAILS', 'DIALOG', 'DIV', 'DL', 'DT',
                'FIELDSET', 'FIGCAPTION', 'FIGURE', 'FOOTER', 'FORM', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6',
                'HEADER', 'LI', 'MAIN', 'NAV', 'OL', 'P', 'PRE', 'SECTION', 'SUMMARY', 'TABLE', 'TBODY',
                'TFOOT', 'THEAD', 'TR', 'UL'
            ]);
            const visited = new Set();
            const chunks = [];
            let approxLen = 0;

            function pushSep(sep) {{
                if (chunks.length === 0) return;
                const last = chunks[chunks.length - 1];
                if (sep === '\n') {{
                    if (last !== '\n') {{
                        chunks.push('\n');
                        approxLen += 1;
                    }}
                }} else if (last !== '\n' && last !== ' ') {{
                    chunks.push(' ');
                    approxLen += 1;
                }}
            }}

            function walkText(node, hidden) {{
                if (!node || approxLen >= hardLimit) return;
                if (node.nodeType === 3) {{
                    if (hidden) return;
                    const s = (node.nodeValue || '').replace(/\s+/g, ' ').trim();
                    if (s) {{
                        if (chunks.length > 0 && chunks[chunks.length - 1] !== '\n' && chunks[chunks.length - 1] !== ' ') {{
                            chunks.push(' ');
                            approxLen += 1;
                        }}
                        chunks.push(s);
                        approxLen += s.length;
                    }}
                    return;
                }}
                if (node.nodeType === 9 || node.nodeType === 11) {{
                    for (const c of node.childNodes) {{
                        if (approxLen >= hardLimit) break;
                        walkText(c, hidden);
                    }}
                    return;
                }}
                if (node.nodeType !== 1) return;
                if (visited.has(node)) return;
                visited.add(node);

                const tag = (node.tagName || '').toUpperCase();
                if (SKIP.has(tag)) return;
                if (node.id === '__mcp_som_overlay__' || node.id === '__mini_mcp_ind__' || (node.hasAttribute && node.hasAttribute('data-mcp-som'))) return;

                const view = (node.ownerDocument && node.ownerDocument.defaultView) || window;
                let style = null;
                try {{ style = view.getComputedStyle(node); }} catch (_) {{}}
                if (style && style.display === 'none') return;
                const isHidden = style ? (style.visibility === 'hidden' || style.visibility === 'collapse') : hidden;

                if (tag === 'BR' || tag === 'HR') {{
                    pushSep('\n');
                    return;
                }}

                const disp = style ? style.display : '';
                const isBlock = BLOCK.has(tag) || tag.includes('-') || disp === 'block' || disp === 'flex' || disp === 'grid' || disp === 'list-item' || disp === 'table' || disp === 'table-row';
                if (isBlock) pushSep('\n');

                if (node.shadowRoot) {{
                    walkText(node.shadowRoot, isHidden);
                }} else if (tag === 'SLOT' && typeof node.assignedNodes === 'function') {{
                    const assigned = node.assignedNodes({{flatten: true}});
                    const list = assigned.length > 0 ? assigned : node.childNodes;
                    for (const c of list) {{
                        if (approxLen >= hardLimit) break;
                        walkText(c, isHidden);
                    }}
                }} else {{
                    for (const c of node.childNodes) {{
                        if (approxLen >= hardLimit) break;
                        walkText(c, isHidden);
                    }}
                }}

                if (isBlock) pushSep('\n');
                else if (tag === 'TD' || tag === 'TH') pushSep(' ');
            }}

            const root = document.body || document.documentElement;
            if (root) walkText(root, false);
            const cleaned = chunks.join('').replace(/[ \t]+\n/g, '\n').replace(/\n[ \t]+/g, '\n').replace(/\n{{3,}}/g, '\n\n').trim();
            return {{
                url: location.href,
                title: document.title,
                text: cleaned.slice(0, limit)
            }};
        }})()"#
    )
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
        assert!(js.contains("const limit = 12345;"));
        assert!(js.contains("node.shadowRoot"));
        assert!(js.contains("assignedNodes({flatten: true})"));
        assert!(js.contains("visited.has(node)"));
        assert!(js.contains("SKIP.has(tag)"));
        assert!(js.contains("tag.includes('-')"));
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
}
