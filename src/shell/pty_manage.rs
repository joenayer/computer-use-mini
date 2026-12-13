use super::pty::{terminate_and_reap_session, unknown_pty_session_err, PtyManager};
use crate::guard;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

impl PtyManager {
    pub async fn manage(&self, args: &Value) -> Result<Value> {
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("list");
        let confirm = args
            .get("confirm_destructive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        match action {
            "list" => Ok(json!({"sessions": self.list_sessions()})),
            "kill" | "close" => {
                if let Some(sid) = args.get("session_id").and_then(|v| v.as_str()) {
                    let removed = {
                        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                        match map.remove(sid) {
                            Some(sess) => Ok(sess),
                            None => Err(unknown_pty_session_err(sid, &map)),
                        }
                    }?;
                    let pid = removed.pid;
                    let reap_sess = removed.clone();
                    let _ = tokio::time::timeout(
                        Duration::from_secs(3),
                        tokio::task::spawn_blocking(move || terminate_and_reap_session(reap_sess)),
                    )
                    .await;
                    guard::log_audit("pty_kill", json!({"session_id": sid, "pid": pid}));
                    return Ok(json!({"killed": true, "session_id": sid, "pid": pid}));
                }
                if let Some(pid_raw) = args.get("pid").and_then(|v| v.as_u64()) {
                    let pid_u32 = u32::try_from(pid_raw)
                        .map_err(|_| anyhow!("invalid pid {pid_raw}: exceeds u32::MAX"))?;
                    if pid_u32 <= 1 {
                        guard::log_audit(
                            "pid_kill_blocked",
                            json!({"pid": pid_u32, "reason": "refusing to kill PID <= 1"}),
                        );
                        return Ok(json!({
                            "blocked": true,
                            "reason": format!("Refusing to kill system PID {pid_u32}.")
                        }));
                    }
                    if !confirm && pid_u32 == std::process::id() {
                        guard::log_audit(
                            "pid_kill_blocked",
                            json!({"pid": pid_u32, "reason": "self-protection"}),
                        );
                        return Ok(json!({
                            "blocked": true,
                            "reason": format!("Process {pid_u32} is the active MCP daemon. Pass confirm_destructive=true to kill.")
                        }));
                    }
                    return tokio::task::spawn_blocking(move || -> Result<Value> {
                        let mut sys = System::new();
                        let pid = Pid::from_u32(pid_u32);
                        sys.refresh_processes_specifics(
                            ProcessesToUpdate::Some(&[pid]),
                            true,
                            ProcessRefreshKind::nothing(),
                        );
                        if let Some(proc) = sys.process(pid) {
                            let name = proc.name().to_string_lossy().to_lowercase();
                            let exe_base = proc
                                .exe()
                                .and_then(|p| p.file_name())
                                .map(|n| n.to_string_lossy().to_lowercase())
                                .unwrap_or_default();
                            let is_protected = guard::PROTECTED_SERVICES.iter().any(|s| {
                                name.contains(s)
                                    || exe_base.contains(s)
                                    || (s.len() > 15 && name.contains(&s[..15]))
                            });
                            if !confirm && is_protected {
                                let reason = format!("Process {pid_u32} ('{name}') matches protected infrastructure. Pass confirm_destructive=true to kill.");
                                guard::log_audit(
                                    "pid_kill_blocked",
                                    json!({"pid": pid_u32, "name": name, "reason": reason}),
                                );
                                return Ok(json!({
                                    "blocked": true,
                                    "reason": reason
                                }));
                            }
                            let ok = proc.kill();
                            guard::log_audit("pid_kill", json!({"pid": pid_u32, "name": name}));
                            return Ok(json!({"killed": ok, "pid": pid_u32, "name": name}));
                        }
                        Err(anyhow!("process {pid_u32} not found"))
                    })
                    .await?;
                }
                Err(anyhow!("provide 'session_id' or 'pid' for action='kill'"))
            }
            "processes" => {
                let filter = args
                    .get("filter")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_lowercase());
                let limit =
                    (args.get("limit").and_then(|v| v.as_u64()).unwrap_or(30) as usize).min(500);
                tokio::task::spawn_blocking(move || -> Result<Value> {
                    let mut sys = System::new();
                    sys.refresh_processes_specifics(
                        ProcessesToUpdate::All,
                        true,
                        ProcessRefreshKind::nothing().with_memory().with_cpu(),
                    );
                    let mut procs: Vec<(f32, u64, u32, String)> = sys
                        .processes()
                        .values()
                        .filter(|p| {
                            if let Some(f) = &filter {
                                p.name().to_string_lossy().to_lowercase().contains(f)
                            } else {
                                true
                            }
                        })
                        .map(|p| {
                            (
                                p.cpu_usage(),
                                p.memory(),
                                p.pid().as_u32(),
                                p.name().to_string_lossy().to_string(),
                            )
                        })
                        .collect();
                    procs.sort_by_key(|a| std::cmp::Reverse(a.1));
                    let out: Vec<Value> = procs
                        .into_iter()
                        .take(limit)
                        .map(|(cpu, mem, pid, name)| {
                            json!({
                                "pid": pid,
                                "name": name,
                                "cpu_pct": format!("{:.1}", cpu),
                                "mem_mb": format!("{:.1}", mem as f64 / 1_048_576.0)
                            })
                        })
                        .collect();
                    Ok(json!({"processes": out}))
                })
                .await?
            }
            other => Err(anyhow!(
                "unknown action '{other}'; use list, kill, or processes"
            )),
        }
    }
}
