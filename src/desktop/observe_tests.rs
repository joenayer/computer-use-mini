use super::*;

fn wrap_windows_json(payload: Value) -> Value {
    json!({
        "content": [{"type": "text", "text": payload.to_string()}],
        "isError": false
    })
}

fn parse_text_json(res: &Value) -> Value {
    serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[test]
fn windows_filter_matches_title_app_and_process_case_insensitive() {
    let raw = wrap_windows_json(json!({
        "windows": [
            {"pid": 10, "window_id": 1, "app": "Firefox", "title": "Docs — Mozilla", "active": true},
            {"pid": 20, "window_id": 2, "app": "Code", "process_name": "code-insiders", "title": "observe.rs"},
            {"pid": 30, "window_id": 3, "app": "Konsole", "title": "bash — ~/work"}
        ]
    }));
    let by_title = parse_text_json(&filter_and_annotate_windows_result(
        raw.clone(),
        Some("OBSERVE.RS"),
        None,
    ));
    assert_eq!(by_title["total_windows"], json!(3));
    assert_eq!(by_title["returned_windows"], json!(1));
    assert_eq!(by_title["filtered"], json!(true));
    assert!(by_title.get("truncated").is_none());
    assert_eq!(by_title["windows"][0]["pid"], json!(20));

    let by_app = parse_text_json(&filter_and_annotate_windows_result(
        raw.clone(),
        Some("firefox"),
        None,
    ));
    assert_eq!(by_app["total_windows"], json!(3));
    assert_eq!(by_app["returned_windows"], json!(1));
    assert_eq!(by_app["filtered"], json!(true));
    assert_eq!(by_app["windows"][0]["app"], json!("Firefox"));

    let by_proc = parse_text_json(&filter_and_annotate_windows_result(
        raw,
        Some("INSIDERS"),
        None,
    ));
    assert_eq!(by_proc["returned_windows"], json!(1));
    assert_eq!(by_proc["windows"][0]["pid"], json!(20));
}

#[test]
fn windows_limit_truncation_default_explicit_and_unlimited() {
    let wins: Vec<Value> = (1..=62)
        .map(|i| json!({"pid": i, "window_id": i * 10, "app": "App", "title": format!("Win {i}")}))
        .collect();
    let raw = wrap_windows_json(json!(wins));

    let default_capped =
        parse_text_json(&filter_and_annotate_windows_result(raw.clone(), None, None));
    assert_eq!(default_capped["total_windows"], json!(62));
    assert_eq!(default_capped["returned_windows"], json!(50));
    assert_eq!(default_capped["truncated"], json!(true));
    assert!(default_capped.get("filtered").is_none());
    assert_eq!(default_capped["windows"].as_array().unwrap().len(), 50);

    let custom_capped = parse_text_json(&filter_and_annotate_windows_result(
        raw.clone(),
        Some("win 1"),
        Some(3),
    ));
    assert_eq!(custom_capped["total_windows"], json!(62));
    assert_eq!(custom_capped["returned_windows"], json!(3));
    assert_eq!(custom_capped["filtered"], json!(true));
    assert_eq!(custom_capped["truncated"], json!(true));

    let unlimited = parse_text_json(&filter_and_annotate_windows_result(raw, None, Some(0)));
    assert_eq!(unlimited["windows"].as_array().unwrap().len(), 62);
    assert!(unlimited.get("total_windows").is_none());
    assert!(unlimited.get("truncated").is_none());
}

#[test]
fn windows_unfiltered_under_limit_passthrough_preserves_exact_output() {
    let raw = wrap_windows_json(json!({
        "windows": [
            {"pid": 100, "window_id": 1, "app": "Code", "title": "main.rs", "active": true},
            {"pid": 200, "window_id": 2, "app": "Firefox", "title": "Home"}
        ]
    }));
    let out = parse_text_json(&filter_and_annotate_windows_result(raw, None, None));
    assert_eq!(out["windows"].as_array().unwrap().len(), 2);
    assert!(out.get("total_windows").is_none());
    assert!(out.get("returned_windows").is_none());
    assert!(out.get("filtered").is_none());
    assert!(out.get("truncated").is_none());

    let plain = json!({
        "content": [{"type": "text", "text": "pid=100 app=code title=\"main.rs\"\npid=200 app=firefox title=\"Home\""}]
    });
    let plain_out = filter_and_annotate_windows_result(plain.clone(), None, None);
    assert_eq!(plain_out["content"][0]["text"], plain["content"][0]["text"]);
}

#[tokio::test]
async fn observe_error_hints_list_valid_modes() {
    let client = CuaClient::with_url("http://127.0.0.1:9/mcp".to_string());
    for bad_args in [
        json!({"mode": "bogus"}),
        json!({"mode": 42}),
        json!({"mode": "window"}),
    ] {
        let err = client.observe(&bad_args).await.unwrap_err().to_string();
        assert!(
            err.contains(VALID_OBSERVE_MODES),
            "missing valid modes list for {bad_args}: {err}"
        );
    }
}

#[test]
fn find_pid_for_window_id_resolves_json_and_plain_text_formats() {
    let json_payload = wrap_windows_json(json!({
        "windows": [
            {"pid": 100, "window_id": 12, "app": "Code", "title": "A"},
            {"pid": 200, "window_id": 123, "app": "Firefox", "title": "B"},
            {"pid": 300, "hwnd": "0x2a", "app": "Notepad", "title": "C"}
        ]
    }));
    assert_eq!(find_pid_for_window_id(&json_payload, &json!(12)), Some(100));
    assert_eq!(
        find_pid_for_window_id(&json_payload, &json!("123")),
        Some(200)
    );
    assert_eq!(
        find_pid_for_window_id(&json_payload, &json!("0x2a")),
        Some(300)
    );
    assert_eq!(find_pid_for_window_id(&json_payload, &json!(999)), None);

    let linux_plain = json!({
        "content": [{
            "type": "text",
            "text": "Found 2 windows:\n  window_id=1234 pid=5678 \"Docs\" 800x600+0+0 app=firefox\n  window_id=123 pid=9999 \"Term\" 800x600+0+0 app=konsole"
        }]
    });
    assert_eq!(
        find_pid_for_window_id(&linux_plain, &json!(123)),
        Some(9999)
    );
    assert_eq!(
        find_pid_for_window_id(&linux_plain, &json!(1234)),
        Some(5678)
    );
    assert_eq!(find_pid_for_window_id(&linux_plain, &json!(12)), None);

    let win_plain = json!({
        "content": [{
            "type": "text",
            "text": "Found 2 window(s):\n- Gemini.exe (pid 39608) \"Gemini\" [window_id: 40764794]\n- chrome.exe (pid 97108) \"Docs\" [window_id: 2097822]"
        }]
    });
    assert_eq!(
        find_pid_for_window_id(&win_plain, &json!(40764794)),
        Some(39608)
    );
    assert_eq!(
        find_pid_for_window_id(&win_plain, &json!("2097822")),
        Some(97108)
    );
    assert_eq!(find_pid_for_window_id(&win_plain, &json!(209782)), None);

    // Ensure `appid=999` is not misparsed as `pid=999`
    let word_boundary_plain = json!({
        "content": [{
            "type": "text",
            "text": "window_id=777 appid=999 pid=4321 \"App\""
        }]
    });
    assert_eq!(
        find_pid_for_window_id(&word_boundary_plain, &json!(777)),
        Some(4321)
    );
}

#[test]
fn observe_null_max_image_dimension_and_float_timeout_handled() {
    assert_eq!(
        effective_max_image_dimension(&json!({"max_image_dimension": null})),
        Some(1440)
    );
    assert_eq!(
        effective_max_image_dimension(&json!({"max_image_dimension": 0})),
        None
    );
    assert_eq!(clamp_timeout_ms(&json!(1500.4)), Some(1500));
    assert_eq!(clamp_timeout_ms(&json!(50.0)), Some(MIN_OBSERVE_TIMEOUT_MS));
}

#[test]
fn find_pid_for_window_id_ignores_prefixed_window_id_keys() {
    let plain = json!({
        "content": [{
            "type": "text",
            "text": "  parent_window_id=123 pid=9999 \"Dialog\"\n  owner_window_id: 123 pid=8888 \"Popup\"\n  window_id=123 pid=4321 \"Target\""
        }]
    });
    assert_eq!(find_pid_for_window_id(&plain, &json!(123)), Some(4321));

    let only_prefixed = json!({
        "content": [{
            "type": "text",
            "text": "  parent_window_id=123 pid=9999 \"Dialog\""
        }]
    });
    assert_eq!(find_pid_for_window_id(&only_prefixed, &json!(123)), None);
}

#[test]
fn filter_apps_result_preserves_mcp_tool_error_payload_untouched() {
    let err_res = json!({
        "isError": true,
        "content": [{"type": "text", "text": "driver connection refused"}]
    });
    let out = filter_apps_result(err_res.clone(), Some("chrome"), 10);
    assert_eq!(out, err_res);

    let json_err_res = json!({
        "isError": true,
        "structuredContent": {"error": "stale"},
        "content": [{"type": "text", "text": "{\"apps\":[\"Chrome\"]}"}]
    });
    let json_out = filter_apps_result(json_err_res.clone(), Some("firefox"), 1);
    assert_eq!(json_out, json_err_res);
}
