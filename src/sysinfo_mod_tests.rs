use super::*;

#[tokio::test]
async fn run_quick_async_returns_err_on_nonzero_exit_and_timeout() {
    #[cfg(unix)]
    {
        // Non-zero exit with stdout must NOT leak error text as valid data
        let err_out = run_quick_async_with_timeout(
            "sh",
            &["-c", "echo error-text; exit 1"],
            Duration::from_secs(2),
        )
        .await;
        assert!(err_out.is_err());

        // Timeout must bound execution and return Err
        let timed_out =
            run_quick_async_with_timeout("sleep", &["5"], Duration::from_millis(100)).await;
        assert_eq!(timed_out, Err("command timed out"));

        // Success returns trimmed stdout
        let ok_out =
            run_quick_async_with_timeout("sh", &["-c", "echo '  hello  '"], Duration::from_secs(2))
                .await;
        assert_eq!(ok_out.as_deref(), Ok("hello"));
    }
}

#[tokio::test]
async fn get_system_info_returns_hint_for_unknown_sections_and_hardware_for_known() {
    let mon = SysMonitor::new();
    let unknown = get_system_info(&mon, Some(vec!["nonexistent".into()])).await;
    assert!(unknown.get("hint").and_then(|v| v.as_str()).is_some());

    let hw = get_system_info(&mon, Some(vec!["hardware".into()])).await;
    assert!(hw.get("hardware").is_some());
    assert!(hw.get("hint").is_none());
}

#[tokio::test]
async fn warm_system_info_returns_valid_fields_and_completes_quickly() {
    let mon = SysMonitor::new();
    // Prime the probe cache with an initial full snapshot.
    let cold_start = Instant::now();
    let cold = get_system_info(&mon, None).await;
    let cold_elapsed = cold_start.elapsed();
    assert!(cold.get("hardware").is_some());
    assert!(cold.get("disks").is_some());

    // Optional tools may be absent or stopped. Unsuccessful probes are retried,
    // so only include them in the warm timing if the cold snapshot cached data.
    let mut warm_sections = ["hardware", "disks", "ports", "services"]
        .map(str::to_string)
        .to_vec();
    for (section, field, valid) in [
        (
            "docker",
            "docker_containers",
            Value::is_array as fn(&Value) -> bool,
        ),
        ("tailscale", "tailscale_ipv4", Value::is_string),
    ] {
        let warning = format!("{field}_warning");
        if let Some(value) = cold.get(field) {
            assert!(valid(value), "invalid {field}: {value}");
            assert!(cold.get(&warning).is_none());
            warm_sections.push(section.to_string());
        } else {
            assert!(cold[&warning].as_str().is_some_and(|msg| !msg.is_empty()));
        }
    }

    // Repeat warm calls must return valid host/CPU/RAM/disk fields well under 25 ms.
    let mut warm_timings = Vec::with_capacity(5);
    for _ in 0..5 {
        let start = Instant::now();
        let snap = get_system_info(&mon, Some(warm_sections.clone())).await;
        let elapsed = start.elapsed();
        warm_timings.push(elapsed);

        let hw = snap.get("hardware").expect("hardware section present");
        assert!(hw
            .get("hostname")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty()));
        assert!(hw
            .get("os")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty()));
        assert!(hw
            .get("cpus")
            .and_then(|v| v.as_u64())
            .is_some_and(|n| n >= 1));
        assert!(hw
            .get("cpu_usage_pct")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<f64>().ok())
            .is_some_and(|v| v >= 0.0));
        assert!(hw
            .get("mem_total_gb")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<f64>().ok())
            .is_some_and(|v| v > 0.0));
        assert!(hw
            .get("mem_used_gb")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<f64>().ok())
            .is_some_and(|v| v >= 0.0));
        assert!(hw
            .get("mem_avail_gb")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<f64>().ok())
            .is_some_and(|v| v >= 0.0));
        assert!(hw.get("uptime_secs").and_then(|v| v.as_u64()).is_some());
        assert!(snap.get("disks").and_then(|v| v.as_array()).is_some());
        assert!(
            snap.get("listening_ports")
                .and_then(|v| v.as_array())
                .is_some()
                || snap
                    .get("listening_ports_warning")
                    .and_then(|v| v.as_str())
                    .is_some(),
            "expected listening_ports array or listening_ports_warning string in {snap}"
        );
        assert!(
            snap.get("running_user_services")
                .and_then(|v| v.as_array())
                .is_some()
                || snap
                    .get("running_user_services_warning")
                    .and_then(|v| v.as_str())
                    .is_some(),
            "expected running_user_services array or running_user_services_warning string in {snap}"
        );
        assert_eq!(snap.get("listening_ports"), cold.get("listening_ports"));
        assert_eq!(
            snap.get("running_user_services"),
            cold.get("running_user_services")
        );
        assert_eq!(snap.get("docker_containers"), cold.get("docker_containers"));
        assert_eq!(snap.get("tailscale_ipv4"), cold.get("tailscale_ipv4"));

        assert!(
            elapsed < Duration::from_millis(100),
            "warm system_info took {elapsed:?} (cold took {cold_elapsed:?}), expected < 100ms in debug test build"
        );
    }
    println!("system_info cold={cold_elapsed:?} warm={warm_timings:?}");
}

#[tokio::test]
async fn expired_probe_cache_refreshes_cleanly() {
    let mon = SysMonitor::with_cache_ttl(Duration::from_millis(1));
    let first = get_system_info(&mon, Some(vec!["disks".into()])).await;
    assert!(first.get("disks").and_then(|v| v.as_array()).is_some());
    tokio::time::sleep(Duration::from_millis(5)).await;
    let second = get_system_info(&mon, Some(vec!["disks".into()])).await;
    assert!(second.get("disks").and_then(|v| v.as_array()).is_some());
}

#[test]
fn self_process_stats_returns_valid_non_negative_values() {
    let mon = SysMonitor::new();
    let (rss_mb, cpu_pct) = mon.self_process_stats();
    assert!(
        rss_mb.is_finite() && rss_mb >= 0.0,
        "invalid rss_mb: {rss_mb}"
    );
    assert!(
        cpu_pct.is_finite() && cpu_pct >= 0.0,
        "invalid cpu_pct: {cpu_pct}"
    );
}

#[test]
fn parse_windows_sc_services_extracts_names_and_caps_at_40() {
    let mut sample = String::new();
    for i in 0..50 {
        sample.push_str(&format!(
            "SERVICE_NAME: Svc{i}\nDISPLAY_NAME: Service {i}\n        STATE              : 4  RUNNING\n\n"
        ));
    }
    let parsed = parse_windows_sc_services(&sample);
    assert_eq!(parsed.len(), 40);
    assert_eq!(parsed[0], "Svc0");
    assert_eq!(parsed[39], "Svc39");
    assert!(parse_windows_sc_services("no matching lines").is_empty());
}

#[tokio::test]
async fn cached_probe_does_not_cache_errors_and_caches_success_within_ttl() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mon = SysMonitor::with_cache_ttl(Duration::from_secs(30));
    let calls = Arc::new(AtomicUsize::new(0));

    // 1) Failed probe must NOT poison the cache; next call must retry.
    let c1 = calls.clone();
    let first = cached_probe(
        &mon,
        true,
        |c| &mut c.docker,
        move || async move {
            c1.fetch_add(1, Ordering::SeqCst);
            Err("command timed out")
        },
    )
    .await;
    assert_eq!(first, Some(Err("command timed out")));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 2) Subsequent call retries and succeeds, populating the cache.
    let c2 = calls.clone();
    let second = cached_probe(
        &mon,
        true,
        |c| &mut c.docker,
        move || async move {
            c2.fetch_add(1, Ordering::SeqCst);
            Ok(json!(["web (Up)"]))
        },
    )
    .await;
    assert_eq!(second, Some(Ok(json!(["web (Up)"]))));
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // 3) Third call within TTL hits cache without invoking the probe closure.
    let c3 = calls.clone();
    let third = cached_probe(
        &mon,
        true,
        |c| &mut c.docker,
        move || async move {
            c3.fetch_add(1, Ordering::SeqCst);
            Ok(json!(["should-not-run"]))
        },
    )
    .await;
    assert_eq!(third, Some(Ok(json!(["web (Up)"]))));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn linux_macos_and_docker_parsers_cap_at_40_entries() {
    let linux_svcs: String = (0..55)
        .map(|i| format!("svc-{i}.service loaded active running Service {i}\n"))
        .collect();
    let parsed_linux = parse_linux_services(&linux_svcs);
    assert_eq!(parsed_linux.len(), MAX_PROBE_ENTRIES);
    assert_eq!(parsed_linux[0], "svc-0.service");
    assert_eq!(parsed_linux[39], "svc-39.service");

    let docker_out: String = (0..55)
        .map(|i| format!("container-{i} (Up 2 hours)\n"))
        .collect();
    let parsed_docker = parse_docker_containers(&docker_out);
    assert_eq!(parsed_docker.len(), MAX_PROBE_ENTRIES);
    assert_eq!(parsed_docker[0], "container-0 (Up 2 hours)");
    assert_eq!(parsed_docker[39], "container-39 (Up 2 hours)");

    let mut lsof_out = String::from("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n");
    for i in 0..50 {
        lsof_out.push_str(&format!(
            "node {i} user 21u IPv4 0x1 0t0 TCP 127.0.0.1:{} (LISTEN)\n",
            8000 + i
        ));
    }
    let parsed_lsof = parse_macos_lsof_ports(&lsof_out);
    assert_eq!(parsed_lsof.len(), MAX_PROBE_ENTRIES);
    assert_eq!(parsed_lsof[0], "127.0.0.1:8000");

    let mut launchctl_out = String::from("PID\tStatus\tLabel\n-\t0\tcom.idle.agent\n");
    for i in 0..50 {
        launchctl_out.push_str(&format!("{}\t0\tcom.example.svc{i}\n", 100 + i));
    }
    let parsed_launchctl = parse_macos_launchctl_services(&launchctl_out);
    assert_eq!(parsed_launchctl.len(), MAX_PROBE_ENTRIES);
    assert_eq!(parsed_launchctl[0], "com.example.svc0");
}

#[tokio::test]
async fn mcp_section_is_recognized_without_false_unrecognized_hint() {
    let monitor = SysMonitor::new();
    let mcp_only = get_system_info(&monitor, Some(vec!["mcp".to_string()])).await;
    assert!(
        mcp_only.get("hint").is_none(),
        "sections=[mcp] must not emit an unrecognized-section hint: {mcp_only}"
    );

    let bogus = get_system_info(&monitor, Some(vec!["bogus".to_string()])).await;
    let hint = bogus
        .get("hint")
        .and_then(|v| v.as_str())
        .expect("bogus section should emit a hint");
    assert!(
        hint.contains("mcp"),
        "valid sections hint should include mcp: {hint}"
    );
}
