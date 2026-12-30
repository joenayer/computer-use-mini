use serde_json::{json, Value};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use sysinfo::{CpuRefreshKind, Disks, MemoryRefreshKind, RefreshKind, System};
use tokio::process::Command;

#[derive(Clone)]
struct StaticHostInfo {
    hostname: String,
    os: String,
    kernel: String,
}

fn static_host_info() -> &'static StaticHostInfo {
    static INFO: OnceLock<StaticHostInfo> = OnceLock::new();
    INFO.get_or_init(|| StaticHostInfo {
        hostname: System::host_name().unwrap_or_else(|| "localhost".into()),
        os: System::long_os_version().unwrap_or_else(|| std::env::consts::OS.into()),
        kernel: System::kernel_version().unwrap_or_default(),
    })
}

pub fn server_instructions() -> String {
    let info = static_host_info();
    let host = &info.hostname;
    let os = &info.os;
    let note = std::env::var("MINI_MCP_HOST_NOTE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let header = match note {
        Some(n) => format!("Connected to {host} ({os}). {n}"),
        None => format!("Connected to {host} ({os}) via computer-use-mini."),
    };
    format!(
        "{header} Full local access: shell/sudo, PTY, files, headless & logged-in Chrome, desktop GUI, batch.\n\
- Public web: try browser_inspect(fast_fetch) first; if JS needed, browser_tabs(action=\"open\", visibility=\"headless\").\n\
- Logged-in web (default): visibility=\"background\" (silent background tab in existing window; zero flash).\n\
- Page user must see/sign in: visibility=\"visible\" (active tab in user's current window).\n\
- Files/code/system: use fs_* or shell_exec directly, never GUI.\n\
- Native apps ONLY (NEVER Chrome/browsers—use browser_*): desktop_observe -> desktop_act.\n\
- Cleanup: close tabs you opened when done with browser_tabs(action=\"close\", tab_id=...) or all=true (or browser_tabs(action=\"finish\"))."
    )
}

pub fn about_text() -> String {
    let info = static_host_info();
    let host = &info.hostname;
    let os = &info.os;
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
- Browser tab cleanup: ALWAYS close tabs you opened once you no longer need them using browser_tabs(action='close', tab_id=...) or browser_tabs(action='close', all=true). Use browser_tabs(action='release') only when intentionally leaving a tab open for the user, or browser_tabs(action='finish') to follow the user's configured default.\n\
- Never use desktop_act/desktop_observe to click or type inside Chrome/browsers—always use browser_tabs, browser_snapshot, browser_act, browser_eval, and browser_inspect so you never steal the user's screen.\n\
- Put user-facing files in clear locations and report accurately what you did.",
        env!("CARGO_PKG_VERSION")
    )
}

const QUICK_CMD_TIMEOUT: Duration = Duration::from_secs(3);
const HW_DISK_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_CACHE_TTL: Duration = Duration::from_secs(5);
const MIN_PROC_CPU_INTERVAL: Duration = Duration::from_millis(4_000);
const MAX_PROBE_ENTRIES: usize = 40;

#[cfg(target_os = "linux")]
fn read_linux_self_proc() -> (Option<f64>, Option<u64>) {
    // Parse VmRSS (kB) from /proc/self/status so RSS is accurate across 4K, 16K, and 64K kernels.
    let rss_mb = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|line| {
                let rest = line.strip_prefix("VmRSS:")?.trim();
                let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
                Some((kb as f64 / 1024.0 * 100.0).round() / 100.0)
            })
        })
        .or_else(|| {
            std::fs::read_to_string("/proc/self/statm")
                .ok()
                .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
                .map(|pages| (pages as f64 * 4096.0 / 1_048_576.0 * 100.0).round() / 100.0)
        });
    let cpu_ticks = std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|s| {
            let after_comm = s.rsplit_once(')')?.1;
            let mut fields = after_comm.split_whitespace();
            let utime = fields.nth(11)?.parse::<u64>().ok()?;
            let stime = fields.next()?.parse::<u64>().ok()?;
            Some(utime.saturating_add(stime))
        });
    (rss_mb, cpu_ticks)
}

struct ProcStatsState {
    #[cfg(not(target_os = "linux"))]
    sys: System,
    #[cfg(target_os = "linux")]
    last_cpu_ticks: Option<u64>,
    cpus: usize,
    last_refresh: Instant,
    cached_rss_mb: f64,
    cached_cpu_pct: f32,
}

struct HardwareState {
    sys: System,
    cpus: usize,
    last_cpu_refresh: Instant,
    cached_cpu_usage_pct: f32,
}

#[derive(Clone)]
struct CachedValue {
    value: Value,
    fetched_at: Instant,
}

#[derive(Default)]
struct ProbeCache {
    disks: Option<CachedValue>,
    ports: Option<CachedValue>,
    services: Option<CachedValue>,
    docker: Option<CachedValue>,
    tailscale: Option<CachedValue>,
}

impl ProbeCache {
    fn get_fresh(entry: &Option<CachedValue>, ttl: Duration) -> Option<Value> {
        entry
            .as_ref()
            .filter(|c| c.fetched_at.elapsed() < ttl)
            .map(|c| c.value.clone())
    }
}

#[derive(Clone)]
pub struct SysMonitor {
    hw: Arc<Mutex<HardwareState>>,
    proc_stats: Arc<Mutex<ProcStatsState>>,
    cache: Arc<Mutex<ProbeCache>>,
    cache_ttl: Duration,
}

impl SysMonitor {
    pub fn new() -> Self {
        Self::with_cache_ttl(PROBE_CACHE_TTL)
    }

    fn with_cache_ttl(cache_ttl: Duration) -> Self {
        // Seed the baseline CPU and memory sample once at startup so subsequent
        // snapshots compute real CPU% without ever blocking on a sleep().
        let sys = System::new_with_specifics(
            RefreshKind::nothing()
                .with_memory(MemoryRefreshKind::everything())
                .with_cpu(CpuRefreshKind::everything()),
        );
        let cpus = sys.cpus().len().max(1);
        let initial_cpu = sys.global_cpu_usage();
        let _ = static_host_info();
        #[cfg(target_os = "linux")]
        let proc_stats = {
            let (initial_rss, initial_ticks) = read_linux_self_proc();
            ProcStatsState {
                last_cpu_ticks: initial_ticks,
                cpus,
                last_refresh: Instant::now(),
                cached_rss_mb: initial_rss.unwrap_or(0.0),
                cached_cpu_pct: 0.0,
            }
        };
        #[cfg(not(target_os = "linux"))]
        let proc_stats = {
            let pid = sysinfo::Pid::from_u32(std::process::id());
            let mut psys = System::new_with_specifics(RefreshKind::nothing());
            psys.refresh_processes_specifics(
                sysinfo::ProcessesToUpdate::Some(&[pid]),
                false,
                sysinfo::ProcessRefreshKind::nothing()
                    .with_memory()
                    .with_cpu(),
            );
            let initial_rss = psys
                .process(pid)
                .map(|p| (p.memory() as f64 / 1_048_576.0 * 100.0).round() / 100.0)
                .unwrap_or(0.0);
            ProcStatsState {
                sys: psys,
                cpus,
                last_refresh: Instant::now(),
                cached_rss_mb: initial_rss,
                cached_cpu_pct: 0.0,
            }
        };
        Self {
            hw: Arc::new(Mutex::new(HardwareState {
                sys,
                cpus,
                last_cpu_refresh: Instant::now(),
                cached_cpu_usage_pct: initial_cpu,
            })),
            proc_stats: Arc::new(Mutex::new(proc_stats)),
            cache: Arc::new(Mutex::new(ProbeCache::default())),
            cache_ttl,
        }
    }

    pub fn self_process_stats(&self) -> (f64, f32) {
        let mut st = self.proc_stats.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if now.duration_since(st.last_refresh) >= MIN_PROC_CPU_INTERVAL || st.cached_rss_mb <= 0.0 {
            #[cfg(target_os = "linux")]
            {
                let elapsed_secs = now.duration_since(st.last_refresh).as_secs_f64();
                let (rss_mb, ticks) = read_linux_self_proc();
                if let Some(rss) = rss_mb {
                    st.cached_rss_mb = rss;
                }
                if let Some(cur_ticks) = ticks {
                    if let Some(prev_ticks) = st.last_cpu_ticks {
                        if elapsed_secs > 0.0 {
                            let delta_cpu_secs =
                                cur_ticks.saturating_sub(prev_ticks) as f64 / 100.0;
                            let cpus = st.cpus.max(1) as f64;
                            let normalized =
                                ((delta_cpu_secs / elapsed_secs) / cpus * 100.0).clamp(0.0, 100.0);
                            st.cached_cpu_pct = ((normalized as f32) * 10.0).round() / 10.0;
                        }
                    }
                    st.last_cpu_ticks = Some(cur_ticks);
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let pid = sysinfo::Pid::from_u32(std::process::id());
                st.sys.refresh_processes_specifics(
                    sysinfo::ProcessesToUpdate::Some(&[pid]),
                    false,
                    sysinfo::ProcessRefreshKind::nothing()
                        .with_memory()
                        .with_cpu(),
                );
                let cpus = st.cpus.max(1) as f32;
                if let Some((rss_mb, cpu_pct)) = st.sys.process(pid).map(|proc| {
                    let rss = (proc.memory() as f64 / 1_048_576.0 * 100.0).round() / 100.0;
                    // Normalize per-core Linux/macOS CPU% into 0..=100% total-machine CPU%.
                    let normalized = (proc.cpu_usage() / cpus).clamp(0.0, 100.0);
                    (rss, (normalized * 10.0).round() / 10.0)
                }) {
                    st.cached_rss_mb = rss_mb;
                    st.cached_cpu_pct = cpu_pct;
                }
            }
            st.last_refresh = now;
        }
        (st.cached_rss_mb, st.cached_cpu_pct)
    }

    fn hardware_snapshot(&self) -> Value {
        let mut state = self.hw.lock().unwrap_or_else(|e| e.into_inner());
        state.sys.refresh_memory();
        let now = Instant::now();
        if now.duration_since(state.last_cpu_refresh) >= sysinfo::MINIMUM_CPU_UPDATE_INTERVAL {
            state.sys.refresh_cpu_usage();
            state.last_cpu_refresh = now;
            state.cached_cpu_usage_pct = state.sys.global_cpu_usage();
        }
        let total_gb = state.sys.total_memory() as f64 / 1_073_741_824.0;
        let used_gb = state.sys.used_memory() as f64 / 1_073_741_824.0;
        let avail_gb = state.sys.available_memory() as f64 / 1_073_741_824.0;
        let cpu_pct = state.cached_cpu_usage_pct;
        let cpus = state.cpus;
        drop(state);

        let host = static_host_info();
        json!({
            "hostname": host.hostname,
            "os": host.os,
            "kernel": host.kernel,
            "cpus": cpus,
            "cpu_usage_pct": format!("{:.1}", cpu_pct),
            "mem_total_gb": format!("{:.1}", total_gb),
            "mem_used_gb": format!("{:.1}", used_gb),
            "mem_avail_gb": format!("{:.1}", avail_gb),
            "uptime_secs": System::uptime(),
        })
    }
}

async fn run_quick_async_with_timeout(
    cmd: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<String, &'static str> {
    let mut c = Command::new(cmd);
    c.args(args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    c.creation_flags(0x0800_0000);
    match tokio::time::timeout(timeout, c.output()).await {
        Ok(Ok(out)) if out.status.success() => {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        }
        Ok(Ok(_)) => Err("command exited with non-zero status"),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => Err("command not found"),
        Ok(Err(_)) => Err("failed to spawn command"),
        Err(_) => Err("command timed out"),
    }
}

async fn run_quick_async(cmd: &str, args: &[&str]) -> Result<String, &'static str> {
    run_quick_async_with_timeout(cmd, args, QUICK_CMD_TIMEOUT).await
}

fn collect_disks() -> Value {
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
    Value::Array(list)
}

#[cfg(any(windows, test))]
fn parse_windows_sc_services(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            line.trim_start()
                .strip_prefix("SERVICE_NAME:")
                .map(|name| name.trim().to_string())
        })
        .filter(|name| !name.is_empty())
        .take(MAX_PROBE_ENTRIES)
        .collect()
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_services(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(|s| s.to_string()))
        .take(MAX_PROBE_ENTRIES)
        .collect()
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_lsof_ports(output: &str) -> Vec<String> {
    output
        .lines()
        .skip(1)
        .filter(|l| l.contains("(LISTEN)"))
        .filter_map(|l| {
            let before = l.strip_suffix("(LISTEN)").unwrap_or(l).trim_end();
            before.split_whitespace().last().map(|s| s.to_string())
        })
        .take(MAX_PROBE_ENTRIES)
        .collect()
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_launchctl_services(output: &str) -> Vec<String> {
    output
        .lines()
        .skip(1)
        .filter_map(|l| {
            let mut cols = l.split_whitespace();
            let pid = cols.next()?;
            let _status = cols.next()?;
            let label = cols.next()?;
            if pid == "-" {
                return None;
            }
            Some(label.to_string())
        })
        .take(MAX_PROBE_ENTRIES)
        .collect()
}

fn parse_docker_containers(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|s| s.to_string())
        .take(MAX_PROBE_ENTRIES)
        .collect()
}

async fn probe_ports() -> Result<Value, &'static str> {
    #[cfg(target_os = "linux")]
    let ports: Vec<String> = {
        let ss = run_quick_async("ss", &["-tlnH"]).await?;
        ss.lines()
            .filter_map(|l| l.split_whitespace().nth(3).map(|s| s.to_string()))
            .take(MAX_PROBE_ENTRIES)
            .collect()
    };
    #[cfg(target_os = "macos")]
    let ports: Vec<String> = {
        let lsof = run_quick_async("lsof", &["-iTCP", "-sTCP:LISTEN", "-nP"]).await?;
        parse_macos_lsof_ports(&lsof)
    };
    #[cfg(windows)]
    let ports: Vec<String> = {
        let ns = run_quick_async("netstat", &["-ano", "-p", "TCP"]).await?;
        ns.lines()
            .filter(|l| l.contains("LISTENING"))
            .filter_map(|l| l.split_whitespace().nth(1).map(|s| s.to_string()))
            .take(MAX_PROBE_ENTRIES)
            .collect()
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let ports: Vec<String> = Vec::new();
    Ok(json!(ports))
}

async fn probe_services() -> Result<Value, &'static str> {
    #[cfg(target_os = "linux")]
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
        .await?;
        parse_linux_services(&user_svcs)
    };
    #[cfg(target_os = "macos")]
    let svcs: Vec<String> = {
        let out = run_quick_async("launchctl", &["list"]).await?;
        parse_macos_launchctl_services(&out)
    };
    #[cfg(windows)]
    let svcs: Vec<String> = {
        // sc.exe is a native Win32 binary (~15-30ms) vs powershell.exe (~200-230ms CLR startup).
        // Fall back to PowerShell only if sc.exe yields no SERVICE_NAME lines (e.g. localized OS).
        let sc_res =
            run_quick_async("sc.exe", &["query", "type=", "service", "state=", "active"]).await;
        let parsed = sc_res
            .as_deref()
            .map(parse_windows_sc_services)
            .unwrap_or_default();
        if !parsed.is_empty() {
            parsed
        } else {
            let out = run_quick_async(
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(Get-Service | Where-Object Status -eq Running | Select-Object -First 40 -ExpandProperty Name)",
                ],
            )
            .await?;
            out.lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .take(MAX_PROBE_ENTRIES)
                .collect()
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let svcs: Vec<String> = Vec::new();
    Ok(json!(svcs))
}

async fn probe_docker() -> Result<Value, &'static str> {
    let dk = run_quick_async("docker", &["ps", "--format", "{{.Names}} ({{.Status}})"]).await?;
    Ok(json!(parse_docker_containers(&dk)))
}

fn tailscale_fallback_candidates() -> &'static [&'static str] {
    #[cfg(windows)]
    {
        &[
            r"C:\Program Files\Tailscale\tailscale.exe",
            r"C:\Program Files (x86)\Tailscale\tailscale.exe",
        ]
    }
    #[cfg(target_os = "macos")]
    {
        &["/Applications/Tailscale.app/Contents/MacOS/Tailscale"]
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        &[]
    }
}

async fn probe_tailscale() -> Result<Value, &'static str> {
    let ts = match run_quick_async("tailscale", &["ip", "-4"]).await {
        Ok(out) => out,
        Err("command not found") => {
            let mut found = None;
            for cand in tailscale_fallback_candidates() {
                if std::path::Path::new(cand).is_file() {
                    found = Some(*cand);
                    break;
                }
            }
            match found {
                Some(bin) => run_quick_async(bin, &["ip", "-4"]).await?,
                None => return Err("command not found"),
            }
        }
        Err(e) => return Err(e),
    };
    let first_line = ts
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    Ok(json!(first_line))
}

async fn cached_probe<F, Fut>(
    monitor: &SysMonitor,
    want: bool,
    slot: fn(&mut ProbeCache) -> &mut Option<CachedValue>,
    probe: F,
) -> Option<Result<Value, &'static str>>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Value, &'static str>>,
{
    if !want {
        return None;
    }
    let ttl = monitor.cache_ttl;
    {
        let mut cache = monitor.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(v) = ProbeCache::get_fresh(slot(&mut cache), ttl) {
            return Some(Ok(v));
        }
    }
    match probe().await {
        Ok(v) => {
            let mut cache = monitor.cache.lock().unwrap_or_else(|e| e.into_inner());
            *slot(&mut cache) = Some(CachedValue {
                value: v.clone(),
                fetched_at: Instant::now(),
            });
            Some(Ok(v))
        }
        Err(reason) => Some(Err(reason)),
    }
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
    let want_mcp = want("mcp");
    let any_valid_section = want_hw
        || want_disks
        || want_ports
        || want_services
        || want_docker
        || want_tailscale
        || want_mcp;

    let hw = if want_hw {
        Some(monitor.hardware_snapshot())
    } else {
        None
    };

    let disks_fut = cached_probe(
        monitor,
        want_disks,
        |c| &mut c.disks,
        || async {
            match tokio::time::timeout(HW_DISK_TIMEOUT, tokio::task::spawn_blocking(collect_disks))
                .await
            {
                Ok(Ok(v)) => Ok(v),
                Ok(Err(_)) => Err("Failed to collect hardware/disk metrics"),
                Err(_) => Err("Timed out collecting hardware/disk metrics"),
            }
        },
    );
    let ports_fut = cached_probe(monitor, want_ports, |c| &mut c.ports, probe_ports);
    let svcs_fut = cached_probe(monitor, want_services, |c| &mut c.services, probe_services);
    let docker_fut = cached_probe(monitor, want_docker, |c| &mut c.docker, probe_docker);
    let ts_fut = cached_probe(
        monitor,
        want_tailscale,
        |c| &mut c.tailscale,
        probe_tailscale,
    );

    let (disks_res, ports, svcs, docker, ts) =
        tokio::join!(disks_fut, ports_fut, svcs_fut, docker_fut, ts_fut);

    let mut out = serde_json::Map::new();
    if let Some(v) = hw {
        out.insert("hardware".into(), v);
    }
    let mut insert_probe =
        |key: &str, warn_key: &str, res: Option<Result<Value, &'static str>>| match res {
            Some(Ok(v)) => {
                out.insert(key.into(), v);
            }
            Some(Err(reason)) => {
                out.insert(warn_key.into(), json!(reason));
            }
            None => {}
        };
    insert_probe("disks", "hardware_disks_warning", disks_res);
    insert_probe("listening_ports", "listening_ports_warning", ports);
    insert_probe(
        "running_user_services",
        "running_user_services_warning",
        svcs,
    );
    insert_probe("docker_containers", "docker_containers_warning", docker);
    insert_probe("tailscale_ipv4", "tailscale_ipv4_warning", ts);
    if !any_valid_section {
        out.insert(
            "hint".into(),
            json!("Unrecognized section(s). Valid sections: hardware, os, cpu, memory, disks, ports, services, docker, tailscale, mcp"),
        );
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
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
            let ok_out = run_quick_async_with_timeout(
                "sh",
                &["-c", "echo '  hello  '"],
                Duration::from_secs(2),
            )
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
}
