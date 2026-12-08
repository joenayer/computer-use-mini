use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sysinfo::{CpuRefreshKind, Disks, MemoryRefreshKind, RefreshKind, System};
use tokio::process::Command;

pub fn server_instructions() -> String {
    let host = System::host_name().unwrap_or_else(|| "localhost".into());
    let os = System::long_os_version().unwrap_or_else(|| std::env::consts::OS.into());
    let note = std::env::var("MINI_MCP_HOST_NOTE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    match note {
        Some(n) => format!(
            "Connected to {host} ({os}). {n} Call about_this_machine first for orientation."
        ),
        None => format!(
            "Connected to {host} ({os}) via computer-use-mini. Call about_this_machine first for orientation."
        ),
    }
}

pub fn about_text() -> String {
    let host = System::host_name().unwrap_or_else(|| "localhost".into());
    let os = System::long_os_version().unwrap_or_else(|| std::env::consts::OS.into());
    let note = std::env::var("MINI_MCP_HOST_NOTE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let note_section = match note {
        Some(n) => format!("Host note:\n- {n}\n\n"),
        None => String::new(),
    };
    format!(
        "You are connected to {host} ({os}), powered by computer-use-mini (mini-mcpd v{}, native Rust).\n\n\
{note_section}\
Tool groups (21 tools total):\n\
- System (2): about_this_machine, system_info\n\
- Shell & sudo (4): shell_exec (full shell + audited sudo), pty_start, pty_io, pty_manage\n\
- Files & Code (5): fs_read (text/PDF/DOCX/XLSX/native image blocks/URL), fs_write (write/append/mkdir/move/delete/write_pdf), fs_edit (atomic single or multi-file edits + rollback), fs_search (ripgrep-speed), fs_list\n\
- Browser — dual-profile native CDP (5): browser_tabs, browser_snapshot (Shadow DOM + iframe + native image + diff), browser_act (click/double_click/right_click/drag/fill/upload/dialog/press_key/select/scroll/wait_for/emulate/block_urls + multi-step batching), browser_eval, browser_inspect (text/fast_fetch/console/network/cookies/perf/pdf). Pass profile='auto' (default), 'user' (logged-in Chrome via DevToolsActivePort), or 'agent' (always-on persistent background browser).\n\
- Desktop GUI — dedicated background keyboard & mouse (4): desktop_observe, desktop_act, desktop_clipboard, desktop_advanced (full passthrough for run_script, recording, visual regions, sessions, cursor config, and cua browser attach)\n\
- Compound (1): batch (chain or parallelize up to 32 mixed shell/file/browser/desktop steps in one round-trip with ${{{{steps.<id>.<field>}}}} variable interpolation)\n\n\
Working rules:\n\
- Shared infrastructure: never stop or remove containers, services, or processes you do not recognize. A Protected Infrastructure & Path Guard blocks accidental stops/wipes/system-file edits unless confirm_destructive=true is passed.\n\
- Put user-facing files in clear locations and report accurately what you did.",
        env!("CARGO_PKG_VERSION")
    )
}

#[derive(Clone)]
pub struct SysMonitor {
    sys: Arc<Mutex<System>>,
}

impl SysMonitor {
    pub fn new() -> Self {
        let mut sys = System::new_with_specifics(
            RefreshKind::nothing()
                .with_memory(MemoryRefreshKind::everything())
                .with_cpu(CpuRefreshKind::everything()),
        );
        sys.refresh_cpu_usage();
        Self {
            sys: Arc::new(Mutex::new(sys)),
        }
    }

    pub fn self_process_stats(&self) -> (f64, f32) {
        let pid = sysinfo::Pid::from_u32(std::process::id());
        let mut sys = self.sys.lock().unwrap_or_else(|e| e.into_inner());
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[pid]),
            true,
            sysinfo::ProcessRefreshKind::nothing()
                .with_memory()
                .with_cpu(),
        );
        if let Some(proc) = sys.process(pid) {
            let rss_mb = (proc.memory() as f64 / 1_048_576.0 * 100.0).round() / 100.0;
            let cpu_pct = (proc.cpu_usage() * 10.0).round() / 10.0;
            (rss_mb, cpu_pct)
        } else {
            (0.0, 0.0)
        }
    }
}

const QUICK_CMD_TIMEOUT: Duration = Duration::from_secs(3);
const HW_DISK_TIMEOUT: Duration = Duration::from_secs(5);

async fn run_quick_async_with_timeout(cmd: &str, args: &[&str], timeout: Duration) -> String {
    let mut c = Command::new(cmd);
    c.args(args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    c.creation_flags(0x0800_0000);
    match tokio::time::timeout(timeout, c.output()).await {
        Ok(Ok(out)) if out.status.success() => {
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        }
        _ => String::new(),
    }
}

async fn run_quick_async(cmd: &str, args: &[&str]) -> String {
    run_quick_async_with_timeout(cmd, args, QUICK_CMD_TIMEOUT).await
}

pub async fn get_system_info(monitor: &SysMonitor, sections: Option<Vec<String>>) -> Value {
    let want = |name: &str| -> bool {
        match &sections {
            None => true,
            Some(list) if list.is_empty() => true,
            Some(list) => list.iter().any(|s| s.eq_ignore_ascii_case(name)),
        }
    };

    let want_hw = want("hardware") || want("os") || want("cpu") || want("memory") || want("ram");
    let want_disks = want("disks") || want("disk");
    let want_ports = want("ports") || want("port");
    let want_services = want("services") || want("service");
    let want_docker = want("docker");
    let want_tailscale = want("tailscale");
    let any_valid_section =
        want_hw || want_disks || want_ports || want_services || want_docker || want_tailscale;

    let sys_arc = monitor.sys.clone();
    let hw_disk_fut = async move {
        if !want_hw && !want_disks {
            return Ok(Ok((None, None)));
        }
        tokio::time::timeout(
            HW_DISK_TIMEOUT,
            tokio::task::spawn_blocking(move || {
        let hw = if want_hw {
            let mut sys = sys_arc.lock().unwrap_or_else(|e| e.into_inner());
            sys.refresh_memory();
            sys.refresh_cpu_usage();
            let total_gb = sys.total_memory() as f64 / 1_073_741_824.0;
            let used_gb = sys.used_memory() as f64 / 1_073_741_824.0;
            let avail_gb = sys.available_memory() as f64 / 1_073_741_824.0;
            Some(json!({
                "hostname": System::host_name().unwrap_or_else(|| "localhost".into()),
                "os": System::long_os_version().unwrap_or_else(|| std::env::consts::OS.into()),
                "kernel": System::kernel_version().unwrap_or_default(),
                "cpus": sys.cpus().len(),
                "cpu_usage_pct": format!("{:.1}", sys.global_cpu_usage()),
                "mem_total_gb": format!("{:.1}", total_gb),
                "mem_used_gb": format!("{:.1}", used_gb),
                "mem_avail_gb": format!("{:.1}", avail_gb),
                "uptime_secs": System::uptime(),
            }))
        } else {
            None
        };

        let disks = if want_disks {
            let d = Disks::new_with_refreshed_list();
            let list: Vec<Value> = d
                .iter()
                .filter(|d| {
                    #[cfg(windows)]
                    {
                        d.total_space() > 0
                    }
                    #[cfg(not(windows))]
                    {
                        let mp = d.mount_point().to_string_lossy();
                        mp == "/"
                            || mp.starts_with("/home")
                            || mp.starts_with("/mnt")
                            || mp.starts_with("/data")
                    }
                })
                .map(|d| {
                    let total = d.total_space() as f64 / 1_073_741_824.0;
                    let avail = d.available_space() as f64 / 1_073_741_824.0;
                    json!({
                        "mount": d.mount_point().to_string_lossy(),
                        "fs": d.file_system().to_string_lossy(),
                        "total_gb": format!("{:.1}", total),
                        "avail_gb": format!("{:.1}", avail),
                    })
                })
                .collect();
            Some(Value::Array(list))
        } else {
            None
        };
        (hw, disks)
            }),
        )
        .await
    };

    let ports_fut = async {
        if !want_ports {
            return None;
        }
        #[cfg(unix)]
        let ports: Vec<String> = {
            let ss = run_quick_async("ss", &["-tlnH"]).await;
            ss.lines()
                .filter_map(|l| l.split_whitespace().nth(3).map(|s| s.to_string()))
                .take(40)
                .collect()
        };
        #[cfg(windows)]
        let ports: Vec<String> = {
            let ns = run_quick_async("netstat", &["-ano", "-p", "TCP"]).await;
            ns.lines()
                .filter(|l| l.contains("LISTENING"))
                .filter_map(|l| l.split_whitespace().nth(1).map(|s| s.to_string()))
                .take(40)
                .collect()
        };
        Some(json!(ports))
    };

    let svcs_fut = async {
        if !want_services {
            return None;
        }
        #[cfg(unix)]
        let svcs: Vec<String> = {
            let user_svcs = run_quick_async(
                "systemctl",
                &[
                    "--user",
                    "list-units",
                    "--type=service",
                    "--state=running",
                    "--no-legend",
                    "--plain",
                ],
            )
            .await;
            user_svcs
                .lines()
                .filter_map(|l| l.split_whitespace().next().map(|s| s.to_string()))
                .collect()
        };
        #[cfg(windows)]
        let svcs: Vec<String> = {
            let out = run_quick_async(
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(Get-Service | Where-Object Status -eq Running | Select-Object -First 40 -ExpandProperty Name)",
                ],
            )
            .await;
            out.lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        };
        Some(json!(svcs))
    };

    let docker_fut = async {
        if !want_docker {
            return None;
        }
        let dk = run_quick_async("docker", &["ps", "--format", "{{.Names}} ({{.Status}})"]).await;
        let containers: Vec<String> = dk
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|s| s.to_string())
            .collect();
        Some(json!(containers))
    };

    let ts_fut = async {
        if !want_tailscale {
            return None;
        }
        let ts = run_quick_async("tailscale", &["ip", "-4"]).await;
        let first_line = ts
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("");
        Some(json!(first_line))
    };

    let (hw_disk_res, ports, svcs, docker, ts) =
        tokio::join!(hw_disk_fut, ports_fut, svcs_fut, docker_fut, ts_fut);

    let mut out = serde_json::Map::new();
    match hw_disk_res {
        Ok(Ok((hw, disks))) => {
            if let Some(v) = hw {
                out.insert("hardware".into(), v);
            }
            if let Some(v) = disks {
                out.insert("disks".into(), v);
            }
        }
        Ok(Err(_)) => {
            out.insert(
                "hardware_disks_warning".into(),
                json!("Failed to collect hardware/disk metrics"),
            );
        }
        Err(_) => {
            out.insert(
                "hardware_disks_warning".into(),
                json!("Timed out collecting hardware/disk metrics"),
            );
        }
    }
    if let Some(v) = ports {
        out.insert("listening_ports".into(), v);
    }
    if let Some(v) = svcs {
        out.insert("running_user_services".into(), v);
    }
    if let Some(v) = docker {
        out.insert("docker_containers".into(), v);
    }
    if let Some(v) = ts {
        out.insert("tailscale_ipv4".into(), v);
    }
    if !any_valid_section {
        out.insert(
            "hint".into(),
            json!("Unrecognized section(s). Valid sections: hardware, os, cpu, memory, disks, ports, services, docker, tailscale"),
        );
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn run_quick_async_returns_empty_on_nonzero_exit_and_timeout() {
        #[cfg(unix)]
        {
            // Non-zero exit with stdout must NOT leak error text as valid data
            let err_out = run_quick_async_with_timeout(
                "sh",
                &["-c", "echo error-text; exit 1"],
                Duration::from_secs(2),
            )
            .await;
            assert!(err_out.is_empty());

            // Timeout must bound execution and return empty string
            let timed_out =
                run_quick_async_with_timeout("sleep", &["5"], Duration::from_millis(100)).await;
            assert!(timed_out.is_empty());

            // Success returns trimmed stdout
            let ok_out = run_quick_async_with_timeout(
                "sh",
                &["-c", "echo '  hello  '"],
                Duration::from_secs(2),
            )
            .await;
            assert_eq!(ok_out, "hello");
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
}
