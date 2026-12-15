use crate::admin_ui::{detect_tunnel_providers, normalize_public_base_url, TunnelProviderStatus};
use crate::policy::{PermissionSet, PolicyConfig, PolicyStore, ALL_TOOLS};
use anyhow::{anyhow, Result};
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    style::{Color, ResetColor, SetForegroundColor},
    terminal::{self, ClearType},
};
use std::io::{self, IsTerminal, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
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

fn admin_http_request(
    method: &str,
    path: &str,
    port: u16,
    timeout_secs: u64,
) -> Result<(bool, String)> {
    let (origin, host_port, _) = crate::cli::local_bind_url_for_port(Some(port));
    let addr = host_port
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| anyhow!("failed to resolve local bind address {host_port}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(timeout_secs)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nOrigin: {origin}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let resp = String::from_utf8_lossy(&raw).into_owned();
    let ok = is_reload_http_ok(&resp);
    let body = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((ok, body))
}

pub(crate) fn notify_daemon_reload(port: u16) -> Result<()> {
    let (ok, body) = admin_http_request("POST", "/api/admin/reload", port, 2)?;
    if ok {
        Ok(())
    } else {
        Err(anyhow!(
            "reload failed: {}",
            if body.trim().is_empty() {
                "unexpected HTTP status"
            } else {
                body.trim()
            }
        ))
    }
}

fn query_live_tunnel_url(port: u16) -> Option<String> {
    let (ok, body) = admin_http_request("GET", "/api/admin/state", port, 2).ok()?;
    if !ok {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(&body).ok()?;
    v.get("tunnel_url")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
}

fn scope_row_count() -> usize {
    if cfg!(unix) {
        5
    } else {
        4
    }
}

/// Reload the persisted policy snapshot, update only `public_base_url`, persist it, and sync
/// `cfg.public_base_url` without silently saving unrelated unsaved tool/scope/agent edits.
fn save_public_base_url_only(
    store: &PolicyStore,
    cfg: &mut PolicyConfig,
    norm: Option<String>,
) -> Result<Option<String>> {
    let mut persisted = store.snapshot();
    persisted.public_base_url = norm;
    let saved = store.save_config(persisted)?;
    cfg.public_base_url = saved.public_base_url.clone();
    Ok(saved.public_base_url)
}

pub fn run_tui(base_url: &str, port: u16) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(anyhow!(
            "mini-mcpd --tui requires an interactive terminal (TTY). Use --gui, --status, or --init --non-interactive instead."
        ));
    }

    let (_, host_port, _) = crate::cli::local_bind_url_for_port(Some(port));
    let store = PolicyStore::load_default();
    let mut cfg: PolicyConfig = store.snapshot();
    let mut tab: usize = 0; // 0=Tools, 1=Scope, 2=Agents, 3=URL & Tunnel
    let mut cursor_idx: usize = 0;
    let mut live_tunnel = query_live_tunnel_url(port);
    let mut editing_url: Option<String> = None;
    let mut dirty: bool = false;
    let providers = detect_tunnel_providers();
    let mut status = format!(
        "Loaded {}  |  Tab: switch  Space: toggle  u: set URL  t: tunnel  s: save  q: quit",
        store.path().display()
    );

    let mut out = io::stdout();
    let _term_guard = TerminalGuard::enter(&mut out)?;

    loop {
        let eff_base = live_tunnel
            .as_deref()
            .or(cfg.public_base_url.as_deref())
            .unwrap_or(base_url);
        draw(
            &mut out,
            &DrawState {
                cfg: &cfg,
                tab,
                cursor_idx,
                base_url: eff_base,
                port,
                live_tunnel: live_tunnel.as_deref(),
                editing_url: editing_url.as_deref(),
                providers: &providers,
                dirty,
                status: &status,
            },
        )?;
        if let Event::Key(k) = event::read()? {
            if k.kind != KeyEventKind::Press {
                continue;
            }
            if k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
                break;
            }
            if let Some(ref mut buf) = editing_url {
                match k.code {
                    KeyCode::Esc => {
                        editing_url = None;
                        status = "URL edit cancelled".into();
                    }
                    KeyCode::Backspace => {
                        buf.pop();
                    }
                    KeyCode::Enter => {
                        let raw = buf.clone();
                        match normalize_public_base_url(&raw) {
                            Ok(norm) => {
                                editing_url = None;
                                match save_public_base_url_only(&store, &mut cfg, norm.clone()) {
                                    Ok(_) => {
                                        let label = norm.as_deref().unwrap_or("localhost-only");
                                        status = match notify_daemon_reload(port) {
                                            Ok(()) => format!(
                                                "Saved public URL ({label}) & hot-reloaded daemon"
                                            ),
                                            Err(e) => format!(
                                                "Saved public URL ({label}), reload failed: {e}"
                                            ),
                                        };
                                    }
                                    Err(e) => status = format!("Save error: {e}"),
                                }
                            }
                            Err(msg) => {
                                status = format!("Invalid URL: {msg}");
                            }
                        }
                    }
                    KeyCode::Char(c) => {
                        buf.push(c);
                    }
                    _ => {}
                }
                continue;
            }

            match k.code {
                KeyCode::Char('q') | KeyCode::Esc => break,
                KeyCode::Tab => {
                    tab = (tab + 1) % 4;
                    cursor_idx = 0;
                }
                KeyCode::BackTab => {
                    tab = (tab + 3) % 4;
                    cursor_idx = 0;
                }
                KeyCode::Char('1') => {
                    tab = 0;
                    cursor_idx = 0;
                }
                KeyCode::Char('2') => {
                    tab = 1;
                    cursor_idx = 0;
                }
                KeyCode::Char('3') => {
                    tab = 2;
                    cursor_idx = 0;
                }
                KeyCode::Char('4') => {
                    tab = 3;
                    cursor_idx = 0;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    cursor_idx = cursor_idx.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    let max_len = match tab {
                        0 => ALL_TOOLS.len().saturating_sub(1),
                        1 => scope_row_count().saturating_sub(1),
                        2 => cfg.agents.len().saturating_sub(1),
                        _ => 0,
                    };
                    if cursor_idx < max_len {
                        cursor_idx += 1;
                    }
                }
                KeyCode::Char('u') => {
                    tab = 3;
                    editing_url = Some(cfg.public_base_url.clone().unwrap_or_default());
                    status = "Type public HTTPS URL (empty clears to localhost) · Enter save · Esc cancel".into();
                }
                KeyCode::Char('t') => {
                    tab = 3;
                    if live_tunnel.is_some() {
                        match admin_http_request("POST", "/api/admin/tunnel/stop", port, 5) {
                            Ok((true, _)) => {
                                live_tunnel = None;
                                status = "Quick Tunnel stopped".into();
                            }
                            Ok((false, body)) => {
                                status = format!("Stop tunnel failed: {}", body.trim())
                            }
                            Err(e) => status = format!("Daemon unreachable at {host_port}: {e}"),
                        }
                    } else if !providers.cloudflared {
                        status = format!(
                            "cloudflared not found — install: {}",
                            providers.cloudflared_install_cmd
                        );
                    } else {
                        status = "Starting Quick Tunnel (up to 12s)...".into();
                        let _ = draw(
                            &mut out,
                            &DrawState {
                                cfg: &cfg,
                                tab,
                                cursor_idx,
                                base_url: eff_base,
                                port,
                                live_tunnel: live_tunnel.as_deref(),
                                editing_url: None,
                                providers: &providers,
                                dirty,
                                status: &status,
                            },
                        );
                        match admin_http_request("POST", "/api/admin/tunnel/start", port, 15) {
                            Ok((true, body)) => {
                                let url = serde_json::from_str::<serde_json::Value>(&body)
                                    .ok()
                                    .and_then(|v| {
                                        v.get("url").and_then(|u| u.as_str()).map(|s| s.to_string())
                                    });
                                live_tunnel = url.clone().or_else(|| query_live_tunnel_url(port));
                                status = match live_tunnel.as_deref() {
                                    Some(u) => format!("Quick Tunnel active: {u}"),
                                    None => "Quick Tunnel started".into(),
                                };
                            }
                            Ok((false, body)) => {
                                let err = serde_json::from_str::<serde_json::Value>(&body)
                                    .ok()
                                    .and_then(|v| {
                                        v.get("error")
                                            .and_then(|u| u.as_str())
                                            .map(|s| s.to_string())
                                    })
                                    .unwrap_or_else(|| body.trim().to_string());
                                status = format!("Tunnel failed: {err}");
                            }
                            Err(e) => {
                                status = format!("Start mini-mcpd daemon first ({host_port}): {e}")
                            }
                        }
                    }
                }
                KeyCode::Char(' ') | KeyCode::Enter => match tab {
                    0 => {
                        if let Some(&tool) = ALL_TOOLS.get(cursor_idx) {
                            let next = cfg.global.level_for(tool).next();
                            cfg.global.tools.insert(tool.to_string(), next);
                            dirty = true;
                            status = format!("{tool} -> {}", next.label());
                        }
                    }
                    1 => {
                        let mapped = if cfg!(unix) {
                            cursor_idx
                        } else if cursor_idx == 0 {
                            0
                        } else {
                            cursor_idx + 1
                        };
                        match mapped {
                            0 => {
                                cfg.global.max_fs_depth = (cfg.global.max_fs_depth % 12) + 1;
                                dirty = true;
                                status = format!("max_fs_depth = {}", cfg.global.max_fs_depth);
                            }
                            1 => {
                                cfg.global.allow_sudo = !cfg.global.allow_sudo;
                                dirty = true;
                                status = format!("allow_sudo = {}", cfg.global.allow_sudo);
                            }
                            2 => {
                                cfg.global.allow_destructive = !cfg.global.allow_destructive;
                                dirty = true;
                                status =
                                    format!("allow_destructive = {}", cfg.global.allow_destructive);
                            }
                            3 => {
                                cfg.global.allow_network_fetch = !cfg.global.allow_network_fetch;
                                dirty = true;
                                status = format!(
                                    "allow_network_fetch = {}",
                                    cfg.global.allow_network_fetch
                                );
                            }
                            4 => {
                                cfg.global.default_browser_profile =
                                    match cfg.global.default_browser_profile.as_str() {
                                        "auto" => "agent".into(),
                                        "agent" => "user".into(),
                                        _ => "auto".into(),
                                    };
                                dirty = true;
                                status = format!(
                                    "default_browser_profile = {}",
                                    cfg.global.default_browser_profile
                                );
                            }
                            _ => {}
                        }
                    }
                    2 => {
                        if let Some(a) = cfg.agents.get_mut(cursor_idx) {
                            a.enabled = !a.enabled;
                            dirty = true;
                            status = format!(
                                "Agent '{}' -> {}",
                                a.name,
                                if a.enabled { "ENABLED" } else { "DISABLED" }
                            );
                        }
                    }
                    3 => {
                        editing_url = Some(cfg.public_base_url.clone().unwrap_or_default());
                        status = "Type public HTTPS URL (empty clears to localhost) · Enter save · Esc cancel".into();
                    }
                    _ => {}
                },
                KeyCode::Char('a') if tab == 0 => {
                    cfg.global = PermissionSet::from_preset("full");
                    dirty = true;
                    status = "Applied FULL preset to all 21 tools".into();
                }
                KeyCode::Char('r') if tab == 0 => {
                    cfg.global = PermissionSet::from_preset("readonly");
                    dirty = true;
                    status = "Applied READ_ONLY preset".into();
                }
                KeyCode::Char('n') => {
                    let idx = cfg.agents.len() + 2;
                    let name = format!("Agent {idx}");
                    let mut params = crate::policy::CreateAgentParams::new(name, "coder");
                    params.enable_seat = cfg!(target_os = "linux");
                    match store.create_agent(params) {
                        Ok(agent) => {
                            cfg.agents.push(agent.clone());
                            tab = 2;
                            cursor_idx = cfg.agents.len().saturating_sub(1);
                            status = match notify_daemon_reload(port) {
                                Ok(()) => format!(
                                    "Created {} | URL: {eff_base}{}",
                                    agent.name, agent.secret_path
                                ),
                                Err(e) => format!(
                                    "Created {} | URL: {eff_base}{} (daemon reload failed: {e})",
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
                                    Ok(()) => format!("Deleted agent '{id}'"),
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
                        dirty = false;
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

struct DrawState<'a> {
    cfg: &'a PolicyConfig,
    tab: usize,
    cursor_idx: usize,
    base_url: &'a str,
    port: u16,
    live_tunnel: Option<&'a str>,
    editing_url: Option<&'a str>,
    providers: &'a TunnelProviderStatus,
    dirty: bool,
    status: &'a str,
}

fn draw(out: &mut io::Stdout, state: &DrawState<'_>) -> Result<()> {
    let DrawState {
        cfg,
        tab,
        cursor_idx,
        base_url,
        port,
        live_tunnel,
        editing_url,
        providers,
        dirty,
        status,
    } = *state;
    execute!(
        out,
        terminal::Clear(ClearType::All),
        cursor::MoveTo(0, 0),
        SetForegroundColor(Color::Cyan)
    )?;
    write!(
        out,
        ">_ computer-use-mini v{} — TUI Control Center\r\n",
        env!("CARGO_PKG_VERSION")
    )?;
    execute!(out, ResetColor)?;

    let tabs = [
        "[1] Tools (21)",
        "[2] Scope",
        if cfg!(target_os = "linux") {
            "[3] Agents & Seats"
        } else {
            "[3] Agents"
        },
        "[4] URL & Tunnel",
    ];
    for (i, label) in tabs.iter().enumerate() {
        if i == tab {
            execute!(out, SetForegroundColor(Color::Green))?;
            write!(out, " > {label} < ")?;
            execute!(out, ResetColor)?;
        } else {
            write!(out, "   {label}   ")?;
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
            let mut rows = vec![format!(
                "max_fs_depth            : {}",
                cfg.global.max_fs_depth
            )];
            if cfg!(unix) {
                rows.push(format!(
                    "allow_sudo              : {}",
                    cfg.global.allow_sudo
                ));
            }
            rows.push(format!(
                "allow_destructive       : {}",
                cfg.global.allow_destructive
            ));
            rows.push(format!(
                "allow_network_fetch     : {}",
                cfg.global.allow_network_fetch
            ));
            rows.push(format!(
                "default_browser_profile : {}",
                cfg.global.default_browser_profile
            ));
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
        2 => {
            if cfg.agents.is_empty() {
                let hint = if cfg!(target_os = "linux") {
                    " No extra agents yet. Press 'n' to provision a new agent + URL + MPX seat."
                } else {
                    " No extra agents yet. Press 'n' to provision a new agent + capability URL."
                };
                write!(out, "{hint}\r\n")?;
            } else {
                for (i, a) in cfg.agents.iter().enumerate() {
                    let marker = if i == cursor_idx { "▶" } else { " " };
                    let st = if a.enabled { "ON " } else { "OFF" };
                    if cfg!(target_os = "linux") {
                        let (seat_status, mon_status) = a.isolation_summary();
                        write!(
                            out,
                            " {marker} [{st}] {} ({}) | seat: {} | mon: {}\r\n",
                            a.name, a.preset, seat_status, mon_status
                        )?;
                    } else {
                        write!(out, " {marker} [{st}] {} ({})\r\n", a.name, a.preset)?;
                    }
                    write!(out, "     URL: {base_url}{}\r\n", a.secret_path)?;
                }
            }
        }
        _ => {
            let mode = if live_tunnel.is_some() {
                "Quick Tunnel (ephemeral HTTPS — changes on restart)"
            } else if base_url.starts_with("https://") {
                "Permanent Public HTTPS"
            } else {
                "Localhost-only (works for Claude Desktop, Cursor, VS Code)"
            };
            write!(out, " Mode               : {mode}\r\n")?;
            write!(out, " Effective Base URL : {base_url}\r\n")?;
            write!(
                out,
                " Permanent URL      : {}\r\n",
                cfg.public_base_url.as_deref().unwrap_or("(not set)")
            )?;
            write!(
                out,
                " Quick Tunnel       : {}\r\n\r\n",
                live_tunnel.unwrap_or("Inactive")
            )?;
            write!(
                out,
                " Detected Providers : cloudflared={}  tailscale={}  ngrok={}\r\n",
                if providers.cloudflared { "yes" } else { "no" },
                if providers.tailscale { "yes" } else { "no" },
                if providers.ngrok { "yes" } else { "no" }
            )?;
            if !providers.cloudflared {
                write!(
                    out,
                    " Install cloudflared: {}\r\n",
                    providers.cloudflared_install_cmd
                )?;
            }
            if providers.tailscale {
                write!(out, " Tailscale tip      : tailscale funnel {port}\r\n")?;
            }
            write!(out, "\r\n")?;
            if let Some(buf) = editing_url {
                execute!(out, SetForegroundColor(Color::Green))?;
                write!(out, " ▶ Set Public Base URL: {buf}_\r\n")?;
                execute!(out, ResetColor)?;
            } else {
                write!(
                    out,
                    " Press 'u' (or Enter) to set/clear Permanent Public Base URL\r\n"
                )?;
                write!(
                    out,
                    " Press 't' to {} Quick Tunnel\r\n",
                    if live_tunnel.is_some() {
                        "stop"
                    } else {
                        "start"
                    }
                )?;
            }
        }
    }

    write!(
        out,
        "────────────────────────────────────────────────────────────────────────\r\n"
    )?;
    execute!(out, SetForegroundColor(Color::Yellow))?;
    if dirty {
        write!(out, " {status}  [unsaved — press 's' to save]\r\n")?;
    } else {
        write!(out, " {status}\r\n")?;
    }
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

    #[test]
    fn save_public_base_url_only_preserves_unsaved_scope_edits() {
        let dir = std::env::temp_dir().join(format!(
            "mini-mcpd-tui-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = PolicyStore::load_from(dir.join("policy.json"));
        let orig_depth = store.snapshot().global.max_fs_depth;

        let mut in_memory = store.snapshot();
        // Simulate an unsaved in-memory scope edit that has NOT been saved with 's'.
        in_memory.global.max_fs_depth = orig_depth + 3;
        in_memory.global.allow_destructive = !in_memory.global.allow_destructive;
        let unsaved_destructive = in_memory.global.allow_destructive;

        let saved_url = save_public_base_url_only(
            &store,
            &mut in_memory,
            Some("https://mcp.example.com".to_string()),
        )
        .unwrap();

        assert_eq!(saved_url.as_deref(), Some("https://mcp.example.com"));
        assert_eq!(
            in_memory.public_base_url.as_deref(),
            Some("https://mcp.example.com")
        );
        // Unsaved in-memory edits remain intact in the TUI view...
        assert_eq!(in_memory.global.max_fs_depth, orig_depth + 3);
        assert_eq!(in_memory.global.allow_destructive, unsaved_destructive);

        // ...but were NOT silently flushed to disk!
        let persisted = store.snapshot();
        assert_eq!(
            persisted.public_base_url.as_deref(),
            Some("https://mcp.example.com")
        );
        assert_eq!(persisted.global.max_fs_depth, orig_depth);
        assert_ne!(persisted.global.allow_destructive, unsaved_destructive);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
