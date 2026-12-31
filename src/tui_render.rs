//! Terminal frame renderer for the interactive `mini-mcpd --tui` control center.

use crate::admin_ui::TunnelProviderStatus;
use crate::policy::{PolicyConfig, ALL_TOOLS};
use anyhow::Result;
use crossterm::{
    cursor, execute,
    style::{Color, ResetColor, SetForegroundColor},
    terminal::{self, ClearType},
};
use std::io::Write;

pub(super) struct DrawState<'a> {
    pub(super) cfg: &'a PolicyConfig,
    pub(super) tab: usize,
    pub(super) cursor_idx: usize,
    pub(super) base_url: &'a str,
    pub(super) port: u16,
    pub(super) live_tunnel: Option<&'a str>,
    pub(super) editing_url: Option<&'a str>,
    pub(super) providers: &'a TunnelProviderStatus,
    pub(super) dirty: bool,
    pub(super) status: &'a str,
}

/// Sanitize untrusted/dynamic text before writing it to an interactive TTY so
/// embedded ANSI/OSC escape sequences (`\x1b`, `\x07`) or line-break control
/// characters cannot corrupt the TUI layout or inject terminal commands.
pub(super) fn sanitize_terminal_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\r' | '\n' | '\t' | '\u{2028}' | '\u{2029}' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

pub(super) fn draw<W: Write>(out: &mut W, state: &DrawState<'_>) -> Result<()> {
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
    let safe_base_url = sanitize_terminal_text(base_url);
    let safe_status = sanitize_terminal_text(status);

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
                sanitize_terminal_text(&cfg.global.default_browser_profile)
            ));
            for (i, r) in rows.iter().enumerate() {
                let marker = if i == cursor_idx { "▶" } else { " " };
                write!(out, " {marker} {r}\r\n")?;
            }
            let safe_allowed: Vec<String> = cfg
                .global
                .allowed_paths
                .iter()
                .map(|p| sanitize_terminal_text(p))
                .collect();
            let safe_denied: Vec<String> = cfg
                .global
                .denied_paths
                .iter()
                .map(|p| sanitize_terminal_text(p))
                .collect();
            write!(
                out,
                "\r\n allowed_paths: {:?}\r\n denied_paths : {:?}\r\n",
                safe_allowed, safe_denied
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
                    let safe_name = sanitize_terminal_text(&a.name);
                    let safe_preset = sanitize_terminal_text(&a.preset);
                    let safe_secret_path = sanitize_terminal_text(&a.secret_path);
                    if cfg!(target_os = "linux") {
                        let (seat_status, mon_status) = a.isolation_summary();
                        write!(
                            out,
                            " {marker} [{st}] {safe_name} ({safe_preset}) | seat: {} | mon: {}\r\n",
                            sanitize_terminal_text(seat_status),
                            sanitize_terminal_text(mon_status)
                        )?;
                    } else {
                        write!(out, " {marker} [{st}] {safe_name} ({safe_preset})\r\n")?;
                    }
                    write!(out, "     URL: {safe_base_url}{safe_secret_path}\r\n")?;
                }
            }
        }
        _ => {
            let mode = if live_tunnel.is_some() {
                "Quick Tunnel (ephemeral HTTPS — changes on restart)"
            } else if safe_base_url.starts_with("https://") {
                "Permanent Public HTTPS"
            } else {
                "Localhost-only (works for Claude Desktop, Cursor, VS Code)"
            };
            let safe_perm_url = cfg
                .public_base_url
                .as_deref()
                .map(sanitize_terminal_text)
                .unwrap_or_else(|| "(not set)".to_string());
            let safe_live_tunnel = live_tunnel
                .map(sanitize_terminal_text)
                .unwrap_or_else(|| "Inactive".to_string());
            write!(out, " Mode               : {mode}\r\n")?;
            write!(out, " Effective Base URL : {safe_base_url}\r\n")?;
            write!(out, " Permanent URL      : {safe_perm_url}\r\n")?;
            write!(out, " Quick Tunnel       : {safe_live_tunnel}\r\n\r\n")?;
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
                    sanitize_terminal_text(providers.cloudflared_install_cmd)
                )?;
            }
            if providers.tailscale {
                write!(out, " Tailscale tip      : tailscale funnel {port}\r\n")?;
            }
            write!(out, "\r\n")?;
            if let Some(buf) = editing_url {
                let safe_buf = sanitize_terminal_text(buf);
                execute!(out, SetForegroundColor(Color::Green))?;
                write!(out, " ▶ Set Public Base URL: {safe_buf}_\r\n")?;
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
        write!(out, " {safe_status}  [unsaved — press 's' to save]\r\n")?;
    } else {
        write!(out, " {safe_status}\r\n")?;
    }
    execute!(out, ResetColor)?;
    out.flush()?;
    Ok(())
}
