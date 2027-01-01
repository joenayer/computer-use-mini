use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[test]
fn retry_backoff_scales_exponentially_and_caps() {
    assert_eq!(retry_backoff_ms(50, 1), 50);
    assert_eq!(retry_backoff_ms(50, 2), 100);
    assert_eq!(retry_backoff_ms(50, 3), 200);
    assert_eq!(retry_backoff_ms(1_000, 1), 1_000);
    assert_eq!(retry_backoff_ms(1_000, 2), 2_000);
    assert_eq!(retry_backoff_ms(1_000, 3), 3_000);
    assert_eq!(retry_backoff_ms(10, 1), 50);
}

#[tokio::test]
async fn deterministic_error_skips_retry_immediately() {
    let calls = Arc::new(AtomicUsize::new(0));
    let t0 = std::time::Instant::now();
    let c = calls.clone();
    let (res, attempts) = run_with_retries(3, 500, || {
        let c = c.clone();
        async move {
            c.fetch_add(1, Ordering::SeqCst);
            Err(anyhow::anyhow!("unknown tool 'bogus_tool'"))
        }
    })
    .await;
    assert!(res.is_err());
    assert_eq!(attempts, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(t0.elapsed().as_millis() < 200);

    // Also skip retry on Ok(isError: true) deterministic payload
    let c2 = calls.clone();
    let (res2, attempts2) = run_with_retries(3, 500, || {
        let c2 = c2.clone();
        async move {
            c2.fetch_add(1, Ordering::SeqCst);
            Ok(json!({
                "isError": true,
                "content": [{"type": "text", "text": "permission denied for path"}]
            }))
        }
    })
    .await;
    assert!(res2.is_ok());
    assert_eq!(attempts2, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn transient_error_retries_with_backoff() {
    let calls = Arc::new(AtomicUsize::new(0));
    let t0 = std::time::Instant::now();
    let c = calls.clone();
    let (res, attempts) = run_with_retries(3, 50, || {
        let c = c.clone();
        async move {
            let n = c.fetch_add(1, Ordering::SeqCst) + 1;
            if n < 3 {
                Err(anyhow::anyhow!("temporary connection reset"))
            } else {
                Ok(json!({"ok": true, "attempt": n}))
            }
        }
    })
    .await;
    assert_eq!(attempts, 3);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(res.unwrap()["attempt"], json!(3));
    // Backoff: 50ms + 100ms = 150ms (allow slight timer jitter)
    assert!(t0.elapsed().as_millis() >= 120);
}

#[tokio::test]
async fn batch_output_includes_duration_ms_elapsed_ms_and_completed() {
    let args = json!({
        "calls": [
            {"id": "s1", "tool": "ok_tool", "args": {"v": 1}},
            {"id": "s2", "tool": "ok_tool", "args": {"v": 2}}
        ],
        "return_mode": "last"
    });
    let (body, _, is_err, had_blocked) = handle_batch_with(&args, |_t, a| {
        let a = a.clone();
        async move { Ok(json!({"echo": a["v"]})) }
    })
    .await;
    assert!(!is_err);
    assert!(!had_blocked);
    assert_eq!(body["completed"], json!(2));
    assert!(body["elapsed_ms"].is_u64());
    let rows = body["batch_results"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], json!("s2"));
    assert!(rows[0]["duration_ms"].is_u64());

    // Parallel mode also populates duration_ms, elapsed_ms, and completed
    let par_args = json!({
        "parallel": true,
        "calls": [
            {"id": "p1", "tool": "ok_tool", "args": {}},
            {"id": "p2", "tool": "ok_tool", "args": {}}
        ]
    });
    let (par_body, _, _, _) =
        handle_batch_with(&par_args, |_t, _a| async { Ok(json!({"ok": true})) }).await;
    assert_eq!(par_body["completed"], json!(2));
    assert!(par_body["elapsed_ms"].is_u64());
    for row in par_body["batch_results"].as_array().unwrap() {
        assert!(row["duration_ms"].is_u64());
    }
}

#[tokio::test]
async fn parallel_batch_rejects_step_templates_upfront() {
    let args = json!({
        "parallel": true,
        "calls": [
            {"id": "s1", "tool": "fs_list", "args": {"path": "."}},
            {"id": "s2", "tool": "fs_read", "args": {"path": "${{steps.s1.first}}"}}
        ]
    });
    let (body, _, is_err, had_blocked) =
        handle_batch_with(&args, |_t, _a| async { Ok(json!({"ok": true})) }).await;
    assert!(is_err);
    assert!(!had_blocked);
    let msg = summarize_first_batch_error(&body).expect("error summary");
    assert!(msg.contains("parallel=true"));
}

#[test]
fn summarize_first_batch_error_extracts_step_context() {
    let payload = json!({
        "batch_results": [
            {"index": 0, "id": "ok_step", "tool": "fs_list", "ok": true},
            {"index": 1, "id": "read_cfg", "tool": "fs_read", "ok": false, "error": "file not found"}
        ]
    });
    assert_eq!(
        summarize_first_batch_error(&payload).as_deref(),
        Some("read_cfg (fs_read): file not found")
    );
}

#[tokio::test]
async fn batch_validates_top_level_and_per_call_fields_fail_fast() {
    let dispatched = Arc::new(AtomicUsize::new(0));
    let dispatch_fn = {
        let dispatched = dispatched.clone();
        move |tool: &str, args: &Value| {
            let dispatched = dispatched.clone();
            let tool = tool.to_string();
            let args = args.clone();
            async move {
                dispatched.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"tool": tool, "args": args}))
            }
        }
    };

    // Non-boolean parallel / continue_on_error must fail fast
    for (field, bad_val) in [
        ("parallel", json!("true")),
        ("parallel", json!(1)),
        ("continue_on_error", json!("true")),
        ("continue_on_error", json!(0)),
    ] {
        let args = json!({
            field: bad_val,
            "calls": [{"tool": "ok_tool"}]
        });
        let (body, _, is_err, _) = handle_batch_with(&args, &dispatch_fn).await;
        assert!(is_err, "{field}={bad_val} must fail fast");
        assert!(
            body["error"].as_str().unwrap_or("").contains(field),
            "error should mention {field}: {body}"
        );
    }

    // Non-string return_mode must fail fast
    let (body, _, is_err, _) = handle_batch_with(
        &json!({"return_mode": 123, "calls": [{"tool": "ok_tool"}]}),
        &dispatch_fn,
    )
    .await;
    assert!(is_err, "numeric return_mode must fail fast");
    assert!(body["error"].as_str().unwrap_or("").contains("return_mode"));

    // Invalid / non-string / duplicate step id must fail fast
    for bad_calls in [
        json!([{"id": 123, "tool": "ok_tool"}]),
        json!([{"id": "   ", "tool": "ok_tool"}]),
        json!([{"id": "step.1", "tool": "ok_tool"}]),
        json!([{"id": "dup", "tool": "ok_tool"}, {"id": "dup", "tool": "ok_tool"}]),
    ] {
        let (body, _, is_err, _) =
            handle_batch_with(&json!({"calls": bad_calls}), &dispatch_fn).await;
        assert!(is_err, "bad id calls must fail fast: {bad_calls}");
        assert!(body["error"].as_str().unwrap_or("").contains(".id"));
    }

    // Out-of-range or non-integer retries / retry_delay_ms must fail fast
    for bad_calls in [
        json!([{"tool": "ok_tool", "retries": -1}]),
        json!([{"tool": "ok_tool", "retries": 4}]),
        json!([{"tool": "ok_tool", "retries": "2"}]),
        json!([{"tool": "ok_tool", "retries": 1.5}]),
        json!([{"tool": "ok_tool", "retry_delay_ms": 49}]),
        json!([{"tool": "ok_tool", "retry_delay_ms": 3001}]),
        json!([{"tool": "ok_tool", "retry_delay_ms": "250"}]),
    ] {
        let (body, _, is_err, _) =
            handle_batch_with(&json!({"calls": bad_calls}), &dispatch_fn).await;
        assert!(is_err, "bad retry config must fail fast: {bad_calls}");
        let err = body["error"].as_str().unwrap_or("");
        assert!(
            err.contains("retries") || err.contains("retry_delay_ms"),
            "unexpected error: {err}"
        );
    }

    // Nothing should have been dispatched for any invalid batch
    assert_eq!(dispatched.load(Ordering::SeqCst), 0);

    // Whitespace-padded nested " batch " must be blocked in both sequential and parallel modes
    for parallel in [false, true] {
        let (body, _, is_err, _) = handle_batch_with(
            &json!({"parallel": parallel, "calls": [{"tool": " batch "}]}),
            &dispatch_fn,
        )
        .await;
        assert!(
            is_err,
            "whitespace-padded nested batch must fail (parallel={parallel})"
        );
        let err = summarize_first_batch_error(&body).unwrap_or_default();
        assert!(
            err.contains("nested batch not allowed"),
            "expected nested batch block (parallel={parallel}), got: {err}"
        );
    }
    assert_eq!(dispatched.load(Ordering::SeqCst), 0);

    // args: null must normalize to {} (not Value::Null), and trimmed tool + case-insensitive return_mode work
    for parallel in [false, true] {
        let (body, _, is_err, _) = handle_batch_with(
            &json!({
                "parallel": parallel,
                "return_mode": " LAST ",
                "calls": [{"id": " s1 ", "tool": " ok_tool ", "args": null}]
            }),
            &dispatch_fn,
        )
        .await;
        assert!(
            !is_err,
            "valid normalized batch failed (parallel={parallel}): {body}"
        );
        let row = &body["batch_results"][0];
        assert_eq!(row["id"], json!("s1"));
        assert_eq!(row["tool"], json!("ok_tool"));
        assert_eq!(row["result"]["tool"], json!("ok_tool"));
        assert_eq!(row["result"]["args"], json!({}));
    }
    assert_eq!(dispatched.load(Ordering::SeqCst), 2);
}

#[test]
fn value_contains_step_template_respects_max_interpolate_depth() {
    fn nest_array(mut inner: Value, levels: usize) -> Value {
        for _ in 0..levels {
            inner = json!([inner]);
        }
        inner
    }

    let mut ctx = HashMap::new();
    ctx.insert("s0".to_string(), json!({"val": "resolved"}));

    // Depth MAX_INTERPOLATE_DEPTH - 1: string sits at depth 31 (< 32), so both detect and interpolate it.
    let at_limit = nest_array(json!("${{steps.s0.val}}"), MAX_INTERPOLATE_DEPTH - 1);
    assert!(value_contains_step_template(&at_limit));
    assert_eq!(
        interpolate_value(&at_limit, &ctx),
        nest_array(json!("resolved"), MAX_INTERPOLATE_DEPTH - 1)
    );

    // Depth MAX_INTERPOLATE_DEPTH: string sits at depth 32 (>= 32), where interpolate_value stops.
    let beyond_limit = nest_array(json!("${{steps.s0.val}}"), MAX_INTERPOLATE_DEPTH);
    assert!(!value_contains_step_template(&beyond_limit));
    assert_eq!(interpolate_value(&beyond_limit, &ctx), beyond_limit);

    // Also verify object nesting parity at MAX_INTERPOLATE_DEPTH - 1 and MAX_INTERPOLATE_DEPTH.
    fn nest_object(mut inner: Value, levels: usize) -> Value {
        for _ in 0..levels {
            inner = json!({"k": inner});
        }
        inner
    }

    let obj_at_limit = nest_object(json!("${{steps.s0.val}}"), MAX_INTERPOLATE_DEPTH - 1);
    assert!(value_contains_step_template(&obj_at_limit));
    assert_eq!(
        interpolate_value(&obj_at_limit, &ctx),
        nest_object(json!("resolved"), MAX_INTERPOLATE_DEPTH - 1)
    );

    let deep_obj = nest_object(json!("${{steps.s0.val}}"), MAX_INTERPOLATE_DEPTH);
    assert!(!value_contains_step_template(&deep_obj));
    assert_eq!(interpolate_value(&deep_obj, &ctx), deep_obj);
}

#[tokio::test]
async fn batch_subcall_errors_attach_recovery_and_unknown_param_hints_seq_and_par() {
    let perms = PermissionSet::from_preset("full");
    for parallel in [false, true] {
        let args = json!({"parallel": parallel, "continue_on_error": true,
            "calls": [{"id": "e1", "tool": "shell_exec", "args": {"comand": "echo hi"}}]});
        let (body, _, is_err, had_blocked) =
            handle_batch_with_perms(&args, Some(&perms), |_, _| async {
                Err(anyhow::anyhow!("missing required parameter 'command'"))
            })
            .await;
        assert!(!is_err && !had_blocked);
        let err_txt = body["batch_results"][0]["error"].as_str().unwrap_or("");
        assert!(err_txt
            .contains("Unknown parameter for shell_exec: 'comand' (did you mean 'command'?)"));
        assert!(err_txt.contains("Hint:"));
    }
    let ok_args = json!({"continue_on_error": true, "calls": [
        {"id": "c1", "tool": "shell_exec", "args": {"comand": "echo hi"}},
        {"id": "p1", "tool": "shell_exec", "args": {"comand": "echo hi"}}
    ]});
    let idx = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (body, _, _, _) = handle_batch_with_perms(&ok_args, Some(&perms), |_, _| {
        let n = idx.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async move {
            Ok(if n == 0 {
                json!({"isError": true, "content": [{"type": "text", "text": "missing required parameter 'command'"}]})
            } else {
                json!({"isError": true, "error": "missing required parameter 'command'"})
            })
        }
    })
    .await;
    let rows = body["batch_results"].as_array().expect("rows");
    let c_blocks = rows[0]["result"]["content"].as_array().expect("content");
    assert_eq!(c_blocks.len(), 2, "must merge into single Hint block");
    let h0 = c_blocks[1]["text"].as_str().unwrap_or("");
    assert!(h0.starts_with("Hint: Unknown parameter for shell_exec: 'comand'"));
    let h1 = rows[1]["result"]["hint"].as_str().unwrap_or("");
    assert!(h1.contains("Unknown parameter for shell_exec: 'comand'"));
}

#[tokio::test]
async fn batch_subcall_hints_skip_blocked_and_respect_disabled_tools() {
    let mut restricted = PermissionSet::from_preset("coder");
    restricted
        .tools
        .insert("shell_exec".into(), crate::policy::ToolLevel::Off);
    let blocked = json!({"blocked": true, "policy_denied": true, "isError": true,
        "reason": "missing approval", "content": [{"type": "text", "text": "{\"blocked\":true}"}]});
    let bp = blocked.clone();
    let args = json!({"continue_on_error": true, "calls": [
        {"id": "b1", "tool": "shell_exec", "args": {"comand": "rm -rf /"}},
        {"id": "d1", "tool": "shell_exec", "args": {"comand": "echo hi"}}
    ]});
    let idx = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (body, _, is_err, had_blocked) =
        handle_batch_with_perms(&args, Some(&restricted), |_, _| {
            let (n, bp) = (
                idx.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
                bp.clone(),
            );
            async move {
                if n == 0 {
                    Ok(bp)
                } else {
                    Err(anyhow::anyhow!("tool disabled"))
                }
            }
        })
        .await;
    assert!(is_err && had_blocked);
    assert_eq!(body["batch_results"][0]["result"], blocked);
    let d1 = body["batch_results"][1]["error"].as_str().unwrap_or("");
    assert!(!d1.contains("did you mean"));
}
