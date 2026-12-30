use super::*;

#[test]
fn plain_text_windows_filter_and_truncate_metadata() {
    let text = "pid=1 app=Firefox title=\"Docs\"\npid=2 app=Code title=\"observe.rs\"\npid=3 app=Code title=\"tests.rs\"";
    assert!(filter_and_truncate_plain_text_windows(text, None, 50).is_none());

    let filtered = filter_and_truncate_plain_text_windows(text, Some("code"), 1).unwrap();
    assert!(filtered.contains("observe.rs"));
    assert!(!filtered.contains("Docs"));
    assert!(!filtered.contains("tests.rs"));
    assert!(filtered.contains("total_windows=3"));
    assert!(filtered.contains("returned_windows=1"));
    assert!(filtered.contains("filtered=true"));
    assert!(filtered.contains("truncated=true"));
}

#[test]
fn plain_text_windows_excludes_linux_and_windows_summary_headers_from_count_and_limit() {
    let linux_out = concat!(
        "Found 8 windows:\n",
        "  window_id=39845917 pid=6498 \"Desktop — Plasma\" 3440x1440+0+0 app=plasmashell\n",
        "  window_id=73400332 pid=7193 \"LINUX — Dolphin\" 1140x960+1340+437 app=dolphin\n",
        "  window_id=14680076 pid=8436 \"Quick Settings\" 1530x1050+955+238 app=systemsettings\n",
        "multi_instance_hint: multiple windows share app 'plasmashell' (pids: 6498)"
    );
    let lim1 = filter_and_truncate_plain_text_windows(linux_out, None, 1).unwrap();
    assert!(lim1.contains("Found 8 windows:"));
    assert!(lim1.contains("window_id=39845917"));
    assert!(!lim1.contains("window_id=73400332"));
    assert!(lim1.contains("total_windows=3"));
    assert!(lim1.contains("returned_windows=1"));
    assert!(lim1.contains("truncated=true"));

    let win_out = concat!(
        "✅ Found 34 window(s) across 23 app(s); 27 on-screen. (SkyLight Space SPIs unavailable — on_current_space / space_ids omitted.)\n",
        "- Gemini.exe (pid 39608) \"Gemini\" [window_id: 40764794]\n",
        "- chrome.exe (pid 97108) \"Docs - Google Chrome\" [window_id: 2097822]\n",
        "- chrome.exe (pid 97108) \"Ads - Google Chrome\" [window_id: 77479676]\n",
        "multi_instance_hint: multiple windows share app 'chrome.exe' (pids: 97108)"
    );
    let win_lim1 = filter_and_truncate_plain_text_windows(win_out, None, 1).unwrap();
    assert!(win_lim1.contains("Gemini.exe"));
    assert!(!win_lim1.contains("chrome.exe (pid 97108)"));
    assert!(win_lim1.contains("total_windows=3"));
    assert!(win_lim1.contains("returned_windows=1"));
    assert!(win_lim1.contains("truncated=true"));

    let win_flt = filter_and_truncate_plain_text_windows(win_out, Some("chrome"), 5).unwrap();
    assert!(!win_flt.contains("Found 34 window(s)"));
    assert!(win_flt.contains("total_windows=3"));
    assert!(win_flt.contains("returned_windows=2"));
    assert!(win_flt.contains("filtered=true"));
}

#[test]
fn find_window_id_for_pid_handles_json_and_text_formats() {
    let json_payload = json!({
        "windows": [
            {"pid": 1234, "window_id": 99001},
            {"process_id": 5678, "hwnd": 44556}
        ]
    });
    assert_eq!(
        find_window_id_for_pid(&json_payload, 1234),
        Some(json!(99001))
    );
    assert_eq!(
        find_window_id_for_pid(&json_payload, 5678),
        Some(json!(44556))
    );
    assert_eq!(find_window_id_for_pid(&json_payload, 9999), None);
    let text_payload = json!({
        "content": [{"type": "text", "text": "- chrome.exe (pid 28872) \"Docs\" [window_id: 330550]\n  window_id=73400332 pid=7193 \"Dolphin\""}]
    });
    assert_eq!(
        find_window_id_for_pid(&text_payload, 28872),
        Some(json!(330550))
    );
    assert_eq!(
        find_window_id_for_pid(&text_payload, 7193),
        Some(json!(73400332))
    );
    assert_eq!(find_window_id_for_pid(&text_payload, 0), None);
}

#[test]
fn frontmost_summary_falls_back_to_window_app_name_aliases() {
    let payload = json!({
        "content": [{
            "type": "text",
            "text": json!({
                "windows": [
                    {
                        "pid": 4242,
                        "window_id": 777,
                        "appName": "Code",
                        "title": "window_select.rs",
                        "active": true
                    },
                    {
                        "pid": 5151,
                        "window_id": 888,
                        "process_name": "Firefox",
                        "title": "Docs",
                        "active": false
                    }
                ]
            }).to_string()
        }]
    });
    let annotated = annotate_windows_result(payload);
    let text = annotated["content"][0]["text"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed["frontmost_window"]["app"], json!("Code"));
    assert_eq!(parsed["frontmost_window"]["pid"], json!(4242));
    assert_eq!(parsed["frontmost_window"]["window_id"], json!(777));
}

#[test]
fn filter_and_annotate_windows_json_filters_and_truncates_with_metadata() {
    let payload = json!({
        "content": [{
            "type": "text",
            "text": json!([
                {"pid": 1, "window_id": 10, "appName": "Code", "title": "a.rs", "active": true},
                {"pid": 2, "window_id": 20, "appName": "Code", "title": "b.rs", "active": false},
                {"pid": 3, "window_id": 30, "appName": "Firefox", "title": "Docs", "active": false}
            ]).to_string()
        }]
    });
    let out = filter_and_annotate_windows_result(payload, Some("code"), Some(1));
    let parsed: Value = serde_json::from_str(out["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(parsed["windows"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["total_windows"], json!(3));
    assert_eq!(parsed["returned_windows"], json!(1));
    assert_eq!(parsed["filtered"], json!(true));
    assert_eq!(parsed["truncated"], json!(true));
    assert_eq!(parsed["frontmost_window"]["app"], json!("Code"));
    assert!(parsed["multi_instance_apps"]["code"].is_array());
}

#[test]
fn frontmost_summary_skips_empty_whitespace_and_null_app_for_aliases() {
    for (win, expected) in [
        (
            json!({"pid": 10, "window_id": 100, "app": "   ", "appName": "Code", "title": "t", "active": true}),
            "Code",
        ),
        (
            json!({"pid": 11, "window_id": 101, "app": null, "process_name": "Firefox", "title": "t", "active": true}),
            "Firefox",
        ),
        (
            json!({"pid": 12, "window_id": 102, "app": "", "application": "Safari", "title": "t", "active": true}),
            "Safari",
        ),
    ] {
        let payload = json!({
            "content": [{"type": "text", "text": json!({"windows": [win]}).to_string()}]
        });
        let annotated = annotate_windows_result(payload);
        let parsed: Value =
            serde_json::from_str(annotated["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(parsed["frontmost_window"]["app"], json!(expected));
    }
}

#[test]
fn select_auto_hybrid_window_uses_unified_window_app_name_aliases_and_wm_class_fallback() {
    let base = |extra: Value| {
        let mut obj = json!({
            "pid": 1001,
            "window_id": 2002,
            "title": "Workspace",
            "active": true,
            "width": 1280,
            "height": 800
        });
        if let (Some(dst), Some(src)) = (obj.as_object_mut(), extra.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        json!({ "windows": [obj] })
    };

    // processName must resolve (previously omitted from select_auto_hybrid_window)
    let by_camel = select_auto_hybrid_window(&base(json!({ "processName": "Code.exe" }))).unwrap();
    assert_eq!(by_camel.app.as_deref(), Some("Code.exe"));

    // process_name must take precedence over process (matching window_app_name)
    let by_prec = select_auto_hybrid_window(&base(json!({
        "process": "generic",
        "process_name": "Firefox"
    })))
    .unwrap();
    assert_eq!(by_prec.app.as_deref(), Some("Firefox"));

    // wm_class and camelCase wmClass remain fallbacks when none of window_app_name's aliases are set
    let by_wm_class =
        select_auto_hybrid_window(&base(json!({ "wm_class": "org.kde.dolphin" }))).unwrap();
    assert_eq!(by_wm_class.app.as_deref(), Some("org.kde.dolphin"));

    let by_wm_class_camel = select_auto_hybrid_window(&base(json!({ "wmClass": "Code" }))).unwrap();
    assert_eq!(by_wm_class_camel.app.as_deref(), Some("Code"));

    // whitespace-only primary alias falls through cleanly to wm_class / wmClass
    let by_ws_fallback = select_auto_hybrid_window(&base(json!({
        "process_name": "   ",
        "wmClass": "Navigator"
    })))
    .unwrap();
    assert_eq!(by_ws_fallback.app.as_deref(), Some("Navigator"));
}
