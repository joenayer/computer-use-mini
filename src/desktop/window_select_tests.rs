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
