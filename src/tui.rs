use crate::policy::{PermissionSet, PolicyConfig, PolicyStore, ALL_TOOLS};
use anyhow::{anyhow, Result};
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    style::{Color, ResetColor, SetForegroundColor},
    terminal::{self, ClearType},
};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

fn is_reload_http_ok(resp: &str) -> bool {
    let status_line = resp.lines().next().unwrap_or("").trim();
    let Some(proto) = status_line.split_whitespace().next() else {
        return false;
    };
    if !proto.starts_with("HTTP/") {
        return false;
    }
    matches!(status_line.split_whitespace().nth(1), Some("200" | "204"))
}

struct TerminalGuard {
    entered_alt_screen: bool,
}

impl TerminalGuard {
    fn enter(out: &mut io::Stdout) -> Result<Self> {
        terminal::enable_raw_mode()?;
        let mut guard = Self {
            entered_alt_screen: false,
        };
        execute!(out, terminal::EnterAlternateScreen, cursor::Hide)?;
        guard.entered_alt_screen = true;
        Ok(guard)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let mut out = io::stdout();
        let _ = execute!(out, ResetColor, cursor::Show);
        if self.entered_alt_screen {
            let _ = execute!(out, terminal::LeaveAlternateScreen);
        }
        let _ = out.flush();
        let _ = terminal::disable_raw_mode();
    }
}

fn notify_daemon_reload(port: u16) -> Result<()> {
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let req = format!(
        "POST /api/admin/reload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf)?;
    let resp = String::from_utf8_lossy(&buf[..n]);
    let status_line = resp.lines().next().unwrap_or("").trim();
    if is_reload_http_ok(&resp) {
        Ok(())
    } else {
        Err(anyhow!(
            "unexpected response: {}",
            if status_line.is_empty() {
                "empty reply"
            } else {
                status_line
            }
        ))
    }
}

pub fn run_tui(base_url: &str, port: u16) -> Result<()> {
    let store = PolicyStore::load_default();
    let mut cfg: PolicyConfig = store.snapshot();
    let mut tab: usize = 0; // 0=Tools, 1=Scope, 2=Agents
    let mut cursor_idx: usize = 0;
    let mut status = format!(
        "Loaded {}  |  Tab: switch  Space: toggle  n: new agent  s: save+reload  q: quit",
        store.path().display()
    );

    let mut out = io::stdout();
    let _term_guard = TerminalGuard::enter(&mut out)?;

    loop {
        draw(&mut out, &cfg, tab, cursor_idx, base_url, &status)?;
        if let Event::Key(k) = event::read()? {
            if k.kind != KeyEventKind::Press {
                continue;
            }
            if k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
                break;
            }
            match k.code {
                KeyCode::Char('q') | KeyCode::Esc => break,
                KeyCode::Tab => {
                    tab = (tab + 1) % 3;
                    cursor_idx = 0;
                }
                KeyCode::BackTab => {
                    tab = (tab + 2) % 3;
                    cursor_idx = 0;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    cursor_idx = cursor_idx.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    let max_len = match tab {
                        0 => ALL_TOOLS.len().saturating_sub(1),
                        1 => 4,
                        _ => cfg.agents.len().saturating_sub(1),
                    };
                    if cursor_idx < max_len {
                        cursor_idx += 1;
                    }
                }
                KeyCode::Char(' ') | KeyCode::Enter => match tab {
                    0 => {
                        if let Some(&tool) = ALL_TOOLS.get(cursor_idx) {
                            let next = cfg.global.level_for(tool).next();
                            cfg.global.tools.insert(tool.to_string(), next);
                            status = format!("{tool} -> {}", next.label());
                        }
                    }
                    1 => match cursor_idx {
                        0 => {
                            cfg.global.max_fs_depth = (cfg.global.max_fs_depth % 12) + 1;
                            status = format!("max_fs_depth = {}", cfg.global.max_fs_depth);
                        }
                        1 => {
                            cfg.global.allow_sudo = !cfg.global.allow_sudo;
                            status = format!("allow_sudo = {}", cfg.global.allow_sudo);
                        }
                        2 => {
                            cfg.global.allow_destructive = !cfg.global.allow_destructive;
                            status =
                                format!("allow_destructive = {}", cfg.global.allow_destructive);
                        }
                        3 => {
                            cfg.global.allow_network_fetch = !cfg.global.allow_network_fetch;
                            status =
                                format!("allow_network_fetch = {}", cfg.global.allow_network_fetch);
                        }
                        4 => {
                            cfg.global.default_browser_profile =
                                match cfg.global.default_browser_profile.as_str() {
                                    "auto" => "agent".into(),
                                    "agent" => "user".into(),
                                    _ => "auto".into(),
                                };
                            status = format!(
                                "default_browser_profile = {}",
                                cfg.global.default_browser_profile
                            );
                        }
                        _ => {}
                    },
                    2 => {
                        if let Some(a) = cfg.agents.get_mut(cursor_idx) {
                            a.enabled = !a.enabled;
                            status = format!(
                                "Agent '{}' -> {}",
                                a.name,
                                if a.enabled { "ENABLED" } else { "DISABLED" }
                            );
                        }
                    }
                    _ => {}
                },
                KeyCode::Char('a') if tab == 0 => {
                    cfg.global = PermissionSet::from_preset("full");
                    status = "Applied FULL preset to all 21 tools".into();
                }
                KeyCode::Char('r') if tab == 0 => {
                    cfg.global = PermissionSet::from_preset("readonly");
                    status = "Applied READ_ONLY preset".into();
                }
                KeyCode::Char('n') => {
                    let idx = cfg.agents.len() + 1;
                    let name = format!("Agent-{idx}");
                    match store.create_agent(name, "coder".into(), true, false, 1920, 1080) {
                        Ok(agent) => {
                            cfg.agents.push(agent.clone());
                            tab = 2;
                            cursor_idx = cfg.agents.len().saturating_sub(1);
                            status = match notify_daemon_reload(port) {
                                Ok(()) => format!(
                                    "Created {} | URL: {base_url}{}",
                                    agent.name, agent.secret_path
                                ),
                                Err(e) => format!(
                                    "Created {} | URL: {base_url}{} (daemon reload failed: {e})",
                                    agent.name, agent.secret_path
                                ),
                            };
                        }
                        Err(e) => status = format!("Create failed: {e}"),
                    }
                }
                KeyCode::Char('d') if tab == 2 => {
                    if let Some(a) = cfg.agents.get(cursor_idx) {
                        let id = a.id.clone();
                        match store.delete_agent(&id) {
                            Ok(true) => {
                                cfg.agents.retain(|x| x.id != id);
                                cursor_idx = cursor_idx.min(cfg.agents.len().saturating_sub(1));
                                status = match notify_daemon_reload(port) {
                                    Ok(()) => {
                                        format!("Deleted agent '{id}' & tore down seat/monitor")
                                    }
                                    Err(e) => {
                                        format!("Deleted agent '{id}' (daemon reload failed: {e})")
                                    }
                                };
                            }
                            Ok(false) => {
                                cfg.agents.retain(|x| x.id != id);
                                cursor_idx = cursor_idx.min(cfg.agents.len().saturating_sub(1));
                                status = format!(
                                    "Agent '{id}' was not found on disk; removed from view"
                                );
                            }
                            Err(e) => {
                                status = format!("Delete failed for '{id}': {e}");
                            }
                        }
                    }
                }
                KeyCode::Char('s') => match store.save_config(cfg.clone()) {
                    Ok(saved) => {
                        cfg = saved;
                        status = match notify_daemon_reload(port) {
                            Ok(()) => "Saved policy.json & hot-reloaded live daemon!".into(),
                            Err(e) => {
                                format!("Saved policy.json, but daemon reload failed: {e}")
                            }
                        };
                    }
                    Err(e) => status = format!("Save error: {e}"),
                },
                _ => {}
            }
        }
    }
    Ok(())
}

fn draw(
    out: &mut io::Stdout,
    cfg: &PolicyConfig,
    tab: usize,
    cursor_idx: usize,
    base_url: &str,
    status: &str,
) -> Result<()> {
    execute!(
        out,
        terminal::Clear(ClearType::All),
        cursor::MoveTo(0, 0),
        SetForegroundColor(Color::Cyan)
    )?;
    write!(
        out,
        "⚡ computer-use-mini v{} — TUI Control Center\r\n",
        env!("CARGO_PKG_VERSION")
    )?;
    execute!(out, ResetColor)?;

    let tabs = ["[1] Tools (21)", "[2] Scope & Depth", "[3] Agents & Seats"];
    for (i, label) in tabs.iter().enumerate() {
        if i == tab {
            execute!(out, SetForegroundColor(Color::Green))?;
            write!(out, " > {label} <  ")?;
            execute!(out, ResetColor)?;
        } else {
            write!(out, "   {label}    ")?;
        }
    }
    write!(
        out,
        "\r\n────────────────────────────────────────────────────────────────────────\r\n"
    )?;

    match tab {
        0 => {
            for (i, &tool) in ALL_TOOLS.iter().enumerate() {
                let lvl = cfg.global.level_for(tool);
                let marker = if i == cursor_idx { "▶" } else { " " };
                let color = match lvl.label() {
                    "FULL" => Color::Green,
                    "SCOPED" => Color::Cyan,
                    "READ_ONLY" => Color::Yellow,
                    _ => Color::Red,
                };
                write!(out, " {marker} {tool:<22} ")?;
                execute!(out, SetForegroundColor(color))?;
                write!(out, "[{:^9}]\r\n", lvl.label())?;
                execute!(out, ResetColor)?;
            }
        }
        1 => {
            let rows = [
                format!("max_fs_depth            : {}", cfg.global.max_fs_depth),
                format!("allow_sudo              : {}", cfg.global.allow_sudo),
                format!("allow_destructive       : {}", cfg.global.allow_destructive),
                format!(
                    "allow_network_fetch     : {}",
                    cfg.global.allow_network_fetch
                ),
                format!(
                    "default_browser_profile : {}",
                    cfg.global.default_browser_profile
                ),
            ];
            for (i, r) in rows.iter().enumerate() {
                let marker = if i == cursor_idx { "▶" } else { " " };
                write!(out, " {marker} {r}\r\n")?;
            }
            write!(
                out,
                "\r\n allowed_paths: {:?}\r\n denied_paths : {:?}\r\n",
                cfg.global.allowed_paths, cfg.global.denied_paths
            )?;
        }
        _ => {
            if cfg.agents.is_empty() {
                write!(
                    out,
                    " No extra agents yet. Press 'n' to provision a new agent + URL + MPX seat.\r\n"
                )?;
            } else {
                for (i, a) in cfg.agents.iter().enumerate() {
                    let marker = if i == cursor_idx { "▶" } else { " " };
                    let st = if a.enabled { "ON " } else { "OFF" };
                    write!(
                        out,
                        " {marker} [{st}] {} ({}) | seat: {} | mon: {}\r\n",
                        a.name, a.preset, a.input_seat.status, a.virtual_monitor.status
                    )?;
                    write!(out, "     URL: {base_url}{}\r\n", a.secret_path)?;
                }
            }
        }
    }

    write!(
        out,
        "────────────────────────────────────────────────────────────────────────\r\n"
    )?;
    execute!(out, SetForegroundColor(Color::Yellow))?;
    write!(out, " {status}\r\n")?;
    execute!(out, ResetColor)?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reload_http_status_parser_handles_standard_and_minimal_responses() {
        assert!(is_reload_http_ok(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
        ));
        assert!(is_reload_http_ok("HTTP/1.1 200\r\n\r\n"));
        assert!(is_reload_http_ok("HTTP/1.1 204 No Content\r\n\r\n"));
        assert!(is_reload_http_ok("HTTP/1.1 204\r\n\r\n"));
        assert!(!is_reload_http_ok("HTTP/1.1 403 Forbidden\r\n\r\n"));
        assert!(!is_reload_http_ok(
            "HTTP/1.1 500 Internal Server Error\r\n\r\n"
        ));
        assert!(!is_reload_http_ok(""));
        assert!(!is_reload_http_ok("garbage 200 OK"));
    }
}
