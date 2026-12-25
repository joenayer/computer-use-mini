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

    let fill_js = focus_and_clear_js("window.__mcpRefMap[5]", true, Some("true"), false).unwrap();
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
    let forced_fill = focus_and_clear_js("window.__mcpRefMap[5]", true, Some("hi"), true).unwrap();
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

#[test]
fn upload_check_js_enforces_file_input_and_shadow_disabled_checks() {
    let target = target_entry_js(&serde_json::json!({"selector": "input[type=file]"})).unwrap();
    let js_normal = upload_check_js(&target, false);
    assert!(js_normal.contains("wrong_type: true"));
    assert!(js_normal.contains("INPUT") && js_normal.contains("'file'"));
    assert!(js_normal.contains("disabled: true"));
    assert!(js_normal.contains("assignedSlot"));
    assert!(js_normal.contains("r.nodeType===11&&r.host"));
    assert!(js_normal.contains("hasAttribute('inert')"));
    assert!(js_normal.contains("if (!false &&"));
    let js_forced = upload_check_js(&target, true);
    assert!(js_forced.contains("if (!true &&"));
}

#[test]
fn scroll_js_supports_viewport_target_ancestor_walk_and_into_view() {
    let vp = scroll_js(None, 0.0, 400.0, None).unwrap();
    assert!(vp.contains("window.scrollBy"));
    assert!(vp.contains("scrollX"));
    assert!(vp.contains("scrollY"));

    let targeted = scroll_js(
        Some("({el: document.querySelector('#list')})"),
        0.0,
        250.0,
        None,
    )
    .unwrap();
    assert!(targeted.contains("findScrollableAncestor"));
    assert!(targeted.contains("auto|scroll|overlay"));
    assert!(targeted.contains("assignedSlot"));
    assert!(targeted.contains("getRootNode"));
    assert!(targeted.contains("not_found: true"));

    let into_view = scroll_js(
        Some("({el: document.querySelector('#footer')})"),
        0.0,
        0.0,
        Some("into_view"),
    )
    .unwrap();
    assert!(into_view.contains("scrollIntoView"));

    assert!(scroll_js(None, f64::NAN, 0.0, None).is_err());
    assert!(scroll_js(None, 0.0, f64::INFINITY, None).is_err());
}

#[test]
fn locate_element_center_js_with_options_allows_disabled_for_hover_while_checking_occlusion() {
    let js = locate_element_center_js_with_options("window.__mcpRefMap[9]", false, true);
    assert!(
        js.contains("!true && (el.disabled === true"),
        "allow_disabled=true must bypass disabled check for hover"
    );
    assert!(
        js.contains("!false && isOcc("),
        "allow_disabled=true with force=false must keep occlusion checks active"
    );
}

#[test]
fn target_entry_js_rejects_non_string_selector() {
    for bad in [
        serde_json::json!({"selector": 123}),
        serde_json::json!({"selector": true}),
        serde_json::json!({"selector": ["a"]}),
        serde_json::json!({"selector": {}}),
    ] {
        let err = target_entry_js(&bad).unwrap_err().to_string();
        assert!(
            err.contains("'selector' must be a string"),
            "expected selector type error for {bad}, got: {err}"
        );
    }
    assert_eq!(
        target_entry_js(&serde_json::json!({"selector": null})).unwrap(),
        "null"
    );
    assert_eq!(
        target_entry_js(&serde_json::json!({"selector": "   "})).unwrap(),
        "null"
    );
}
