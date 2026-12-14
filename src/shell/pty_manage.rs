use super::pty::PtyManager;
use crate::guard;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

impl PtyManager {
    fn list_sessions_detailed(&self) -> Vec<Value> {
        super::pty::prune_exited_sessions(&self.sessions);
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut entries: Vec<(&String, &std::sync::Arc<super::pty::PtySession>)> =
            sessions.iter().collect();
        entries.sort_by_key(|(a, _)| *a);
        entries
            .into_iter()
            .map(|(_, s)| {
                let alive = matches!(
                    s.child.lock().unwrap_or_else(|e| e.into_inner()).try_wait(),
                    Ok(None)
                );
                let uptime_secs = s.started_at.elapsed().as_secs();
                let (buffer_bytes, idle_secs) = {
                    let ring = s.ring.lock().unwrap_or_else(|e| e.into_inner());
                    let idle = ring
                        .last_output_at()
                        .map(|t| t.elapsed().as_secs())
                        .unwrap_or(uptime_secs);
                    (ring.len(), idle)
                };
                json!({
                    "session_id": s.id,
                    "pid": s.pid,
                    "command": s.command,
                    "alive": alive,
                    "uptime_secs": uptime_secs,
                    "idle_secs": idle_secs,
                    "buffer_bytes": buffer_bytes
                })
            })
            .collect()
    }

    fn unknown_session_manage_err(&self, session_id: &str) -> anyhow::Error {
        let mut active_ids: Vec<String> = {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.keys().cloned().collect()
        };
        active_ids.sort();
        if active_ids.is_empty() {
            anyhow!(
                "unknown PTY session '{session_id}': 0 PTY sessions are active. Call pty_manage(action=\"list\") or pty_start(...) to start a session."
            )
        } else {
            anyhow!(
                "unknown PTY session '{session_id}': active sessions: [{}]. Call pty_manage(action=\"list\") to inspect active sessions or pty_start(...) to start a new one.",
                active_ids.join(", ")
            )
        }
    }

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
            "list" => Ok(json!({"sessions": self.list_sessions_detailed()})),
            "kill" | "close" => {
                if let Some(sid) = args.get("session_id").and_then(|v| v.as_str()) {
                    return match self.kill_session_detailed(sid).await {
                        Ok(pid) => Ok(json!({"killed": true, "session_id": sid, "pid": pid})),
                        Err(_) => Err(self.unknown_session_manage_err(sid)),
                    };
                }
                if let Some(pid_raw) = args.get("pid").and_then(|v| v.as_u64()) {
                    let pid_u32 = u32::try_from(pid_raw)
                        .map_err(|_| anyhow!("invalid pid {pid_raw}: exceeds u32::MAX"))?;
                    return tokio::task::spawn_blocking(move || -> Result<Value> {
                        if let Some(reason) = guard::check_pid_guard(pid_u32, confirm) {
                            guard::log_audit(
                                "pid_kill_blocked",
                                json!({"pid": pid_u32, "reason": reason}),
                            );
                            return Ok(json!({
                                "blocked": true,
                                "reason": reason
                            }));
                        }
                        let mut sys = System::new();
                        let pid = Pid::from_u32(pid_u32);
                        sys.refresh_processes_specifics(
                            ProcessesToUpdate::Some(&[pid]),
                            true,
                            ProcessRefreshKind::nothing(),
                        );
                        if let Some(proc) = sys.process(pid) {
                            let name = proc.name().to_string_lossy().to_lowercase();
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
                "unknown action '{other}'; use list, kill, close, or processes"
            )),
        }
    }
}
