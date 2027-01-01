use super::closest_line_hint;

#[test]
fn closest_line_hint_disambiguates_generic_first_line_in_multiline_needle() {
    let mut lines = vec![
        "fn first() {".to_string(),
        "    return;".to_string(),
        "}".to_string(), // line 3: generic `}` that previously fooled closest_line_hint
    ];
    for i in 4..=40 {
        lines.push(format!("// filler line {i}"));
    }
    lines.push("}".to_string()); // line 41: real target block start
    lines.push("fn compute_invoice_total(order_id: u64) -> u64 {".to_string()); // line 42
    lines.push("    order_id * 2".to_string()); // line 43
    lines.push("}".to_string()); // line 44
    let src = lines.join("\n");

    let needle = "}\nfn compute_invoice_total(order_id: u64) -> u64 {\n    order_id * 3\n}";
    let hint = closest_line_hint(&src, needle);
    assert!(
        hint.contains("line 41"),
        "expected multiline anchor hint to pinpoint line 41 instead of line 3, got: {hint}"
    );
    assert!(
        !hint.contains("line 3"),
        "hint must not point to unrelated generic `}}` at line 3, got: {hint}"
    );
}

#[test]
fn closest_line_hint_anchors_on_subsequent_line_when_first_line_drifted() {
    let src = [
        "fn header() {}",
        "fn alpha() {}",
        "fn beta() {}",
        "fn process_payment_intent(id: &str) -> Result<()> {",
        "    let unique_guard = validate_payment_signature(id)?;",
        "    commit_ledger_entry(unique_guard)",
        "}",
    ]
    .join("\n");

    let needle = "fn process_paymnt_intent(id: &str) -> Result<()> {\n    let unique_guard = validate_payment_signature(id)?;\n    commit_ledger_entry(unique_guard)\n}";
    let hint = closest_line_hint(&src, needle);
    assert!(
        hint.contains("line 4"),
        "expected drifted first-line multiline needle to pinpoint line 4 via distinctive anchor, got: {hint}"
    );
    assert!(
        hint.contains("3/4"),
        "expected matched line fraction 3/4 in hint, got: {hint}"
    );
}

#[test]
fn closest_line_hint_reports_all_trimmed_lines_match_for_indentation_only_multiline_diff() {
    let src = ["fn alpha() {", "    let a = 1;", "    let b = 2;", "}"].join("\n");
    let needle = "  let a = 1;\n  let b = 2;";
    let hint = closest_line_hint(&src, needle);
    assert!(
        hint.contains("line 2") && hint.contains("indentation/whitespace"),
        "expected indentation/whitespace multiline hint at line 2, got: {hint}"
    );
}

#[test]
fn closest_line_hint_skips_saturated_boilerplate_anchor_for_distinctive_line() {
    let boilerplate = "// ============================================================";
    let mut lines: Vec<String> = (0..70).map(|_| boilerplate.to_string()).collect();
    lines.push("fn unique_target_handler() {".to_string()); // line 71
    lines.push(boilerplate.to_string()); // line 72
    lines.push("    return 42;".to_string()); // line 73
    let src = lines.join("\n");

    let needle = format!("fn unique_target_handler() {{\n{boilerplate}\n    return 99;");
    let hint = closest_line_hint(&src, &needle);
    assert!(
        hint.contains("line 71"),
        "expected saturated boilerplate probe to be skipped in favor of unique line at 71, got: {hint}"
    );
}

#[test]
fn closest_line_hint_rejects_weak_generic_single_line_anchor_in_multiline_needle() {
    let src = [
        "fn first() {",
        "    return;",
        "}",
        "fn compute_actual_widget() {",
        "    println!(\"hello world\");",
        "}",
    ]
    .join("\n");

    // Only `}` matches verbatim (1/2, <4 chars); second line does not exist verbatim.
    // Must not falsely claim multiline anchor at line 3; falls back to single-line scan.
    let needle = "}\nfn completely_absent_symbol_xyz() {";
    let hint = closest_line_hint(&src, needle);
    assert!(
        !hint.contains("matched 1/2 trimmed lines"),
        "must not emit misleading 1/2 multiline hint for generic `}}` anchor, got: {hint}"
    );
}
