use crate::mcp::AppState;
use crate::policy::{PolicyConfig, AGENT_COLOR_PALETTE, ALL_TOOLS};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

struct ManagedTunnel {
    child: Option<Child>,
    url: Option<String>,
}

fn tunnel_state() -> &'static Mutex<ManagedTunnel> {
    static STATE: OnceLock<Mutex<ManagedTunnel>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(ManagedTunnel {
            child: None,
            url: None,
        })
    })
}

pub fn active_tunnel_url() -> Option<String> {
    let mut guard = tunnel_state().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref mut child) = guard.child {
        if let Ok(Some(_)) = child.try_wait() {
            guard.child = None;
            guard.url = None;
            return None;
        }
    }
    guard.url.clone()
}

fn extract_trycloudflare_url(line: &str) -> Option<String> {
    let idx = line.find("https://")?;
    let rest = &line[idx..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c == '|' || c == '"' || c == '\'')
        .unwrap_or(rest.len());
    let cand = &rest[..end];
    if cand.contains(".trycloudflare.com") {
        Some(cand.trim_end_matches('/').to_string())
    } else {
        None
    }
}

fn resolve_cloudflared_bin() -> String {
    #[cfg(windows)]
    {
        for p in [
            r"C:\Program Files (x86)\cloudflared\cloudflared.exe",
            r"C:\Program Files\cloudflared\cloudflared.exe",
        ] {
            if std::path::Path::new(p).exists() {
                return p.to_string();
            }
        }
    }
    "cloudflared".to_string()
}

fn start_quick_tunnel(port: u16) -> Result<String, String> {
    if let Some(existing) = active_tunnel_url() {
        return Ok(existing);
    }
    // Pass an explicit empty config file so cloudflared does not auto-load
    // ~/.cloudflared/config.yml ingress rules (which cause trycloudflare.com 404s).
    let empty_cfg = std::env::temp_dir().join("mini-mcpd-quick-tunnel.yml");
    let _ = std::fs::write(&empty_cfg, "");
    let mut cmd = Command::new(resolve_cloudflared_bin());
    cmd.args([
        "tunnel",
        "--config",
        &empty_cfg.to_string_lossy(),
        "--url",
        &format!("http://127.0.0.1:{port}"),
        "--no-autoupdate",
    ])
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn().map_err(|e| {
        format!(
            "cloudflared not available ({e}). Install cloudflared or set a Custom Public Base URL in Settings."
        )
    })?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "failed to capture cloudflared stderr".to_string())?;
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines().map_while(Result::ok) {
            if let Some(u) = extract_trycloudflare_url(&line) {
                let _ = tx.send(u);
            }
        }
    });
    match rx.recv_timeout(Duration::from_secs(12)) {
        Ok(url) => {
            let mut guard = tunnel_state().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mut old) = guard.child.take() {
                let _ = old.kill();
            }
            guard.child = Some(child);
            guard.url = Some(url.clone());
            Ok(url)
        }
        Err(_) => {
            let _ = child.kill();
            Err("Timed out waiting for cloudflared public HTTPS URL".to_string())
        }
    }
}

fn stop_quick_tunnel() {
    let mut guard = tunnel_state().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(mut child) = guard.child.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    guard.url = None;
}

const ADMIN_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>computer-use-mini · Control Center</title>
<style>
  :root{
    --bg:#0c0f14; --rail:#11151d; --surface:#161b25; --surface2:#1c2330;
    --border:rgba(255,255,255,.08); --border-strong:rgba(255,255,255,.15);
    --text:#edf2f7; --muted:#8d99ae; --subtle:#64748b;
    --accent:#38bdf8; --ok:#10b981; --warn:#f59e0b; --err:#f43f5e;
    --radius:12px; --radius-sm:8px;
  }
  *{box-sizing:border-box}
  html,body{height:100%}
  body{
    margin:0; background:var(--bg); color:var(--text);
    font:14px/1.5 -apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",system-ui,sans-serif;
    -webkit-font-smoothing:antialiased; display:flex; overflow:hidden;
  }
  /* Sidebar */
  aside{
    width:256px; flex:0 0 256px; background:var(--rail);
    border-right:1px solid var(--border); display:flex; flex-direction:column;
    padding:18px 14px 16px; gap:16px; user-select:none;
  }
  .brand{display:flex;align-items:center;justify-content:space-between;padding:2px 6px}
  .brand-left{display:flex;align-items:center;gap:10px;font-weight:700;font-size:15px;letter-spacing:-.02em}
  .brand-mark{
    width:28px;height:28px;border-radius:8px;display:grid;place-items:center;
    background:linear-gradient(135deg,#38bdf8,#0284c7);color:#06121f;font-weight:800;font-size:14px;
    box-shadow:0 4px 14px rgba(56,189,248,.28);
  }
  .ver-pill{
    font-size:11px;font-weight:600;padding:2px 8px;border-radius:999px;
    background:rgba(56,189,248,.12);color:#7dd3fc;border:1px solid rgba(56,189,248,.24);
    font-variant-numeric:tabular-nums;
  }
  .status-box{
    background:rgba(255,255,255,.025);border:1px solid var(--border);border-radius:10px;
    padding:10px 12px;display:flex;flex-direction:column;gap:7px;font-size:12px;
  }
  .st-row{display:flex;align-items:center;justify-content:space-between;gap:8px;color:var(--muted)}
  .st-left{display:flex;align-items:center;gap:7px;min-width:0}
  .dot{width:8px;height:8px;border-radius:50%;flex:0 0 8px;background:var(--subtle)}
  .dot.ok{background:var(--ok);box-shadow:0 0 0 3px rgba(16,185,129,.16)}
  .dot.warn{background:var(--warn);box-shadow:0 0 0 3px rgba(245,158,11,.16)}
  .st-val{color:var(--text);font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:128px}

  nav{display:flex;flex-direction:column;gap:4px;flex:1}
  .nav-btn{
    display:flex;align-items:center;justify-content:space-between;gap:10px;
    width:100%;padding:9px 11px;border-radius:9px;border:1px solid transparent;
    background:transparent;color:var(--muted);font:600 13.5px/1.2 inherit;
    cursor:pointer;text-align:left;transition:background .12s,color .12s,transform .08s;
  }
  .nav-btn:hover{background:rgba(255,255,255,.04);color:var(--text)}
  .nav-btn:active{transform:scale(.98)}
  .nav-btn.active{background:var(--surface2);color:var(--text);border-color:var(--border)}
  .nav-left{display:flex;align-items:center;gap:10px}
  .nav-count{
    font-size:11px;padding:1px 7px;border-radius:999px;background:rgba(255,255,255,.07);
    color:var(--muted);font-variant-numeric:tabular-nums;
  }
  .nav-btn.active .nav-count{background:rgba(56,189,248,.16);color:#7dd3fc}

  .rail-footer{display:flex;flex-direction:column;gap:8px;padding-top:8px;border-top:1px solid var(--border)}

  /* Main workspace */
  .workspace{flex:1;display:flex;flex-direction:column;min-width:0;overflow:hidden}
  .topbar{
    display:flex;align-items:center;justify-content:space-between;gap:12px;
    padding:14px 28px;border-bottom:1px solid var(--border);
    background:rgba(17,21,29,.78);backdrop-filter:blur(18px) saturate(160%);
    position:sticky;top:0;z-index:10;
  }
  .topbar-title{font-size:16px;font-weight:700;letter-spacing:-.02em;margin:0}
  .topbar-sub{font-size:12.5px;color:var(--muted);margin-top:1px}
  .topbar-actions{display:flex;align-items:center;gap:10px}
  .save-pill{font-size:12px;color:var(--ok);font-weight:600;opacity:0;transition:opacity .2s}
  .save-pill.show{opacity:1}

  main{flex:1;overflow-y:auto;padding:24px 28px 64px;max-width:1120px;width:100%}
  .hidden{display:none!important}

  /* Controls & Buttons */
  button{
    font:600 13px/1.2 inherit;padding:8px 13px;border-radius:var(--radius-sm);
    border:1px solid var(--border-strong);background:var(--surface2);color:var(--text);
    cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:7px;
    transition:background .12s,border-color .12s,transform .08s;
  }
  button:hover{border-color:rgba(255,255,255,.26);background:#232c3c}
  button:active{transform:scale(.97)}
  button:disabled{opacity:.5;cursor:not-allowed;transform:none}
  button.primary{background:var(--accent);color:#06121f;border-color:transparent;font-weight:700}
  button.primary:hover{background:#5ccbfa}
  button.ghost{background:transparent;border-color:var(--border);color:var(--muted)}
  button.ghost:hover{color:var(--text);background:rgba(255,255,255,.04)}
  button.danger{background:rgba(244,63,94,.12);color:#fda4af;border-color:rgba(244,63,94,.28)}
  button.danger:hover{background:rgba(244,63,94,.22)}
  button.sm{padding:6px 10px;font-size:12px;border-radius:7px}

  input[type=text],input[type=number],input[type=search],select,textarea{
    background:#0d1118;color:var(--text);border:1px solid var(--border-strong);
    border-radius:var(--radius-sm);padding:8px 11px;font:inherit;outline:none;
    transition:border-color .12s;
  }
  input:focus,select:focus,textarea:focus{border-color:var(--accent)}
  textarea{width:100%;min-height:76px;font-family:"SF Mono","Cascadia Code",ui-monospace,monospace;font-size:12px;resize:vertical}

  /* Tactile iOS/macOS Switch */
  .switch{position:relative;display:inline-block;width:38px;height:22px;flex:0 0 38px;cursor:pointer}
  .switch input{opacity:0;width:0;height:0;position:absolute}
  .slider{
    position:absolute;inset:0;border-radius:999px;background:#2a3446;
    transition:background .18s cubic-bezier(.22,1,.36,1);
  }
  .slider:before{
    content:"";position:absolute;height:16px;width:16px;left:3px;top:3px;border-radius:50%;
    background:#f8fafc;box-shadow:0 1px 4px rgba(0,0,0,.4);
    transition:transform .18s cubic-bezier(.22,1,.36,1);
  }
  .switch input:checked + .slider{background:var(--sw-color,var(--accent))}
  .switch input:checked + .slider:before{transform:translateX(16px)}

  /* Cards & Layout */
  .card{
    background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);
    padding:18px 20px;margin-bottom:14px;
  }
  .card-accent{border-left:3px solid var(--agent-color,var(--accent))}
  .row{display:flex;align-items:center;justify-content:space-between;gap:12px}
  .row-wrap{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
  .stack{display:flex;flex-direction:column;gap:12px}
  .two-col{display:grid;grid-template-columns:1.15fr .85fr;gap:18px;align-items:start}
  @media(max-width:960px){.two-col{grid-template-columns:1fr}}
  .muted{color:var(--muted);font-size:12.5px}
  h2{margin:0 0 4px;font-size:15px;font-weight:700;letter-spacing:-.01em}
  h3{margin:0;font-size:13px;font-weight:700;color:var(--text)}
  .field{margin-bottom:13px}
  .field label{display:block;font-size:12px;font-weight:600;color:var(--muted);margin-bottom:5px}

  /* Banner */
  .banner{
    display:flex;align-items:center;justify-content:space-between;gap:14px;
    padding:14px 18px;border-radius:var(--radius);margin-bottom:16px;
    background:rgba(245,158,11,.09);border:1px solid rgba(245,158,11,.28);
  }
  .banner.ok{background:rgba(16,185,129,.08);border-color:rgba(16,185,129,.25)}

  /* URL Bar */
  .url-bar{
    display:flex;align-items:center;gap:8px;margin:10px 0;
    background:#0a0d13;border:1px solid var(--border);border-radius:9px;padding:7px 10px;
  }
  .url-text{
    flex:1;font-family:"SF Mono","Cascadia Code",ui-monospace,monospace;font-size:12px;
    color:#cbd5e1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;user-select:all;
  }
  .test-res{font-size:11.5px;font-weight:600;font-variant-numeric:tabular-nums}
  .test-res.ok{color:var(--ok)}
  .test-res.err{color:var(--err)}

  /* Color Swatches */
  .swatches{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
  .swatch{
    width:22px;height:22px;border-radius:50%;border:2px solid transparent;padding:0;
    cursor:pointer;transition:transform .1s,border-color .1s;background:var(--c);
  }
  .swatch:hover{transform:scale(1.12)}
  .swatch.selected{border-color:#fff;box-shadow:0 0 0 2px rgba(255,255,255,.22)}
  .color-dot{width:10px;height:10px;border-radius:50%;display:inline-block;flex:0 0 10px}
  .custom-color{width:26px;height:26px;padding:0;border:none;background:none;cursor:pointer;border-radius:50%}

  /* Badges */
  .badge{
    display:inline-flex;align-items:center;gap:5px;font-size:11.5px;font-weight:600;
    padding:2px 8px;border-radius:999px;background:rgba(255,255,255,.06);color:var(--muted);
  }
  .badge.ok{background:rgba(16,185,129,.14);color:#34d399}
  .badge.off{background:rgba(244,63,94,.12);color:#fda4af}

  /* Agent Pill Selector (Tools Tab) */
  .agent-pills{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}
  .agent-pill{
    display:inline-flex;align-items:center;gap:8px;padding:7px 13px;border-radius:999px;
    border:1px solid var(--border);background:var(--surface);color:var(--muted);
    font:600 13px/1 inherit;cursor:pointer;
  }
  .agent-pill.active{background:var(--surface2);color:var(--text);border-color:var(--pill-color,var(--accent));box-shadow:0 0 0 1px var(--pill-color,var(--accent))}

  /* Tool Groups & Rows */
  .tool-group{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);margin-bottom:14px;overflow:hidden}
  .tool-group-hdr{
    display:flex;align-items:center;justify-content:space-between;padding:12px 16px;
    background:rgba(255,255,255,.02);border-bottom:1px solid var(--border);
  }
  .tool-row{
    display:flex;align-items:center;justify-content:space-between;gap:14px;
    padding:11px 16px;border-bottom:1px solid var(--border);
  }
  .tool-row:last-child{border-bottom:none}
  .tool-info{min-width:0}
  .tool-name{font-family:"SF Mono","Cascadia Code",ui-monospace,monospace;font-size:12.5px;font-weight:600;color:var(--text)}
  .tool-desc{font-size:12px;color:var(--muted);margin-top:2px}
  .tool-row.is-off .tool-name{color:var(--subtle)}
  .seg{display:inline-flex;background:#0c1017;border:1px solid var(--border);border-radius:7px;padding:2px;gap:2px}
  .seg button{
    border:none;background:transparent;color:var(--muted);padding:4px 8px;font-size:11px;
    border-radius:5px;font-weight:600;
  }
  .seg button:hover{color:var(--text);background:rgba(255,255,255,.05)}
  .seg button.active{background:var(--surface2);color:var(--text)}
  .seg button.active.lv-read_only{color:#fbbf24}
  .seg button.active.lv-scoped{color:#60a5fa}
  .seg button.active.lv-full{color:#34d399}

  /* Visual Indicators Preview Stage */
  .preview-chrome{
    background:#090c11;border:1px solid var(--border-strong);border-radius:12px;overflow:hidden;
  }
  .preview-tabbar{
    display:flex;align-items:center;gap:8px;padding:9px 12px 0;background:#121722;
    border-bottom:1px solid var(--border);
  }
  .preview-group{
    display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:7px 7px 0 0;
    font-size:11.5px;font-weight:700;color:#081018;background:var(--preview-c,#38bdf8);
    margin-bottom:5px;
  }
  .preview-tab{
    padding:6px 14px;border-radius:8px 8px 0 0;background:#0d121c;font-size:12px;color:var(--text);
    border:1px solid var(--border);border-bottom:none;border-top:2px solid var(--preview-c,#38bdf8);
  }
  .preview-viewport{
    position:relative;height:210px;background:radial-gradient(circle at 20% 20%,#141d2e,#0b0f17);
    cursor:crosshair;overflow:hidden;
    box-shadow:inset 0 0 0 2px var(--preview-c,#38bdf8);
  }
  .preview-badge{
    position:absolute;top:10px;right:12px;padding:4px 10px;border-radius:999px;
    background:var(--preview-c,#38bdf8);color:#081018;font-size:11px;font-weight:700;
  }
  .preview-cursor{
    position:absolute;top:0;left:0;pointer-events:none;
    transition:transform 150ms cubic-bezier(.22,1,.36,1);
  }
  .preview-hint{position:absolute;bottom:10px;left:12px;font-size:11.5px;color:var(--muted)}

  .toast{
    position:fixed;bottom:20px;right:24px;background:#132620;color:#6ee7b7;
    border:1px solid rgba(16,185,129,.38);padding:10px 15px;border-radius:10px;
    font-size:13px;font-weight:600;box-shadow:0 10px 30px rgba(0,0,0,.45);
    display:none;z-index:100;
  }
  .toast.err{background:#2d141b;color:#fda4af;border-color:rgba(244,63,94,.4)}
  details summary{cursor:pointer;color:var(--muted);font-size:12.5px;font-weight:600;user-select:none}
  @media(prefers-reduced-motion:reduce){*{transition:none!important}}
</style>
</head>
<body>
<aside>
  <div class="brand">
    <div class="brand-left">
      <div class="brand-mark">⚡</div>
      <span>computer-use-mini</span>
    </div>
    <span class="ver-pill" id="verPill">v__MINI_MCP_VERSION__</span>
  </div>

  <div class="status-box">
    <div class="st-row">
      <span class="st-left"><span class="dot ok"></span>Daemon</span>
      <span class="st-val" id="stDaemon">Online</span>
    </div>
    <div class="st-row">
      <span class="st-left"><span class="dot warn" id="stExtDot"></span>Chrome Bridge</span>
      <span class="st-val" id="stExt">Disconnected</span>
    </div>
    <div class="st-row">
      <span class="st-left"><span class="dot warn" id="stNetDot"></span>Link Access</span>
      <span class="st-val" id="stNet">Localhost</span>
    </div>
  </div>

  <nav>
    <button class="nav-btn active" data-action="show-tab" data-tab="agents">
      <span class="nav-left">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>
        Agents &amp; Links
      </span>
      <span class="nav-count" id="navAgentCount">1</span>
    </button>
    <button class="nav-btn" data-action="show-tab" data-tab="tools">
      <span class="nav-left">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></svg>
        Tool Permissions
      </span>
      <span class="nav-count">21</span>
    </button>
    <button class="nav-btn" data-action="show-tab" data-tab="indicators">
      <span class="nav-left">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 3l15 8.2-6.8 1.9L9.6 19.8 4 3z"/></svg>
        Visual Indicators
      </span>
    </button>
    <button class="nav-btn" data-action="show-tab" data-tab="scope">
      <span class="nav-left">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
        Scope &amp; Settings
      </span>
    </button>
  </nav>

  <div class="rail-footer">
    <button class="primary" data-action="copy-primary" style="width:100%">Copy Primary Link</button>
  </div>
</aside>

<div class="workspace">
  <div class="topbar">
    <div>
      <h1 class="topbar-title" id="pageTitle">Agents &amp; Working Links</h1>
      <div class="topbar-sub" id="pageSub">Provision per-agent links, pick cursor &amp; tab colors, and verify connectivity live.</div>
    </div>
    <div class="topbar-actions">
      <span class="save-pill" id="savePill">Saved</span>
      <button class="ghost sm" data-action="refresh-all">Refresh</button>
      <button class="primary sm" data-action="save-policy">Save Changes</button>
    </div>
  </div>

  <main>
    <!-- TAB 1: AGENTS & LINKS -->
    <section id="tab-agents">
      <div id="publicBanner"></div>

      <div class="two-col">
        <div>
          <div class="card card-accent" id="primaryCard">
            <div class="row">
              <div class="row-wrap">
                <span class="color-dot" id="primaryDot"></span>
                <h2 style="margin:0" id="primaryTitle">Primary</h2>
                <span class="badge ok">Primary</span>
                <span class="badge" id="primaryToolCount">21/21 tools</span>
              </div>
              <div class="row-wrap">
                <button class="sm" data-action="edit-agent-tools" data-id="global">Tools</button>
                <button class="sm" data-action="test-link" data-target="primary">Test Link</button>
              </div>
            </div>
            <div class="url-bar">
              <span class="url-text" id="primaryUrlBox">Loading...</span>
              <button class="sm primary" data-action="copy-primary">Copy URL</button>
            </div>
            <div class="row" style="margin-top:8px">
              <div class="swatches" id="primarySwatches"></div>
              <span class="test-res" id="testRes-primary"></span>
            </div>
          </div>

          <div id="agentList"></div>
        </div>

        <div class="card">
          <h2>New Agent &amp; Link</h2>
          <div class="muted" style="margin-bottom:14px">Creates a dedicated MCP URL with its own tool toggles, Chrome tab group, and cursor color.</div>
          <div class="field">
            <label>Agent Name</label>
            <input type="text" id="newAgentName" placeholder="e.g. Research, Inbox, Ops" style="width:100%" />
          </div>
          <div class="field">
            <label>Cursor &amp; Tab Color</label>
            <div class="swatches" id="newAgentSwatches"></div>
          </div>
          <div class="field">
            <label>Starting Tool Preset</label>
            <select id="newAgentPreset" style="width:100%">
              <option value="full">Full Access (all 21 tools enabled)</option>
              <option value="browser">Browser Only (tabs, snapshot, act, eval, inspect)</option>
              <option value="coder">Coder (filesystem, shell, PTY, no desktop)</option>
              <option value="readonly">Read-Only (safe inspection only)</option>
            </select>
          </div>
          <details style="margin-bottom:14px">
            <summary>Advanced Linux virtual seat &amp; monitor options</summary>
            <div style="padding-top:10px" class="stack">
              <label class="row-wrap" style="cursor:pointer"><input type="checkbox" id="newAgentSeat" /> Dedicated X11 MPX virtual keyboard &amp; mouse</label>
              <label class="row-wrap" style="cursor:pointer"><input type="checkbox" id="newAgentMon" /> Dedicated virtual monitor (xrandr)</label>
              <div class="row-wrap">
                <input type="number" id="newMonW" value="1920" style="width:92px" /> ×
                <input type="number" id="newMonH" value="1080" style="width:92px" />
                <span class="muted">px</span>
              </div>
            </div>
          </details>
          <button class="primary" style="width:100%" data-action="create-agent">Create Agent &amp; Generate Link</button>
        </div>
      </div>
    </section>

    <!-- TAB 2: TOOL PERMISSIONS -->
    <section id="tab-tools" class="hidden">
      <div class="agent-pills" id="toolAgentPills"></div>
      <div class="row" style="margin-bottom:14px;flex-wrap:wrap">
        <input type="search" id="toolSearch" placeholder="Filter tools..." style="width:240px" />
        <div class="row-wrap">
          <span class="muted">Presets:</span>
          <button class="sm" data-action="apply-preset" data-preset="full">All Full</button>
          <button class="sm" data-action="apply-preset" data-preset="browser">Browser</button>
          <button class="sm" data-action="apply-preset" data-preset="coder">Coder</button>
          <button class="sm" data-action="apply-preset" data-preset="readonly">Read-Only</button>
        </div>
      </div>
      <div id="toolGroups"></div>
    </section>

    <!-- TAB 3: VISUAL INDICATORS -->
    <section id="tab-indicators" class="hidden">
      <div class="two-col">
        <div class="stack">
          <div class="card">
            <div class="row">
              <div>
                <h2>Visual Agent Indicators</h2>
                <div class="muted">Lightweight zero-bloat Chrome tab groups, subtle border, and animated cursor per agent.</div>
              </div>
              <label class="switch"><input type="checkbox" id="viEnabled" /><span class="slider"></span></label>
            </div>
            <div style="margin-top:16px;padding-top:14px;border-top:1px solid var(--border)" class="stack">
              <div class="row">
                <div>
                  <h3>Colored Chrome Tab Groups</h3>
                  <div class="muted">Groups agent-controlled tabs in Chrome under the agent's name and color.</div>
                </div>
                <label class="switch"><input type="checkbox" id="viTabGroups" /><span class="slider"></span></label>
              </div>
              <div class="row">
                <div>
                  <h3>Animated Agent Cursor</h3>
                  <div class="muted">Glides a colored cursor arrow + click ripple to each click, fill, or hover target.</div>
                </div>
                <label class="switch"><input type="checkbox" id="viCursor" /><span class="slider"></span></label>
              </div>
              <div class="row">
                <div>
                  <h3>Active Viewport Border &amp; Badge</h3>
                  <div class="muted">Shows a 2 px colored frame and corner pill on tabs controlled by an agent.</div>
                </div>
                <label class="switch"><input type="checkbox" id="viBorder" /><span class="slider"></span></label>
              </div>
            </div>
          </div>

          <div class="card">
            <h2>Agent Colors</h2>
            <div class="muted" style="margin-bottom:12px">Click any swatch to update that agent's cursor and Chrome tab group color live.</div>
            <div id="indicatorAgentColors" class="stack"></div>
          </div>
        </div>

        <div class="card">
          <div class="row" style="margin-bottom:12px">
            <h2>Live Preview</h2>
            <span class="badge" id="previewLabel">Primary</span>
          </div>
          <div class="preview-chrome" id="previewChrome">
            <div class="preview-tabbar">
              <span class="preview-group" id="previewGroup">⚡ Primary</span>
              <span class="preview-tab">Controlled Tab</span>
            </div>
            <div class="preview-viewport" id="previewViewport">
              <span class="preview-badge" id="previewBadge">⚡ Primary</span>
              <div class="preview-cursor" id="previewCursor" style="transform:translate3d(120px,82px,0)">
                <svg width="24" height="24" viewBox="0 0 24 24" fill="none" style="filter:drop-shadow(0 2px 6px rgba(0,0,0,.45))">
                  <path id="previewCursorPath" d="M4 3L19 11.2L12.2 13.1L9.6 19.8L4 3Z" fill="#38bdf8" stroke="#081018" stroke-width="1.6" stroke-linejoin="round"/>
                </svg>
                <span id="previewCursorTag" style="position:absolute;left:16px;top:16px;background:#38bdf8;color:#081018;padding:2px 6px;border-radius:6px;font:600 10px/1.1 system-ui,sans-serif;white-space:nowrap">Primary</span>
              </div>
              <div class="preview-hint">Click anywhere inside to preview the cursor glide &amp; ripple</div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- TAB 4: SCOPE & SETTINGS -->
    <section id="tab-scope" class="hidden">
      <div class="two-col">
        <div class="stack">
          <div class="card">
            <h2>Public HTTPS Access</h2>
            <div class="muted" style="margin-bottom:12px">Remote MCP clients like Gemini require a public HTTPS URL. Start a zero-config Cloudflare Quick Tunnel or enter your own HTTPS domain.</div>
            <div class="row" style="margin-bottom:12px">
              <span class="muted" id="tunnelStatusText">Checking tunnel status...</span>
              <div class="row-wrap">
                <button class="primary sm" id="btnStartTunnel" data-action="start-tunnel">Start Public HTTPS Tunnel</button>
                <button class="danger sm hidden" id="btnStopTunnel" data-action="stop-tunnel">Stop Tunnel</button>
              </div>
            </div>
            <div class="field">
              <label>Custom Public Base URL (optional, overrides localhost)</label>
              <div class="row">
                <input type="text" id="publicBaseUrl" placeholder="https://mcp.yourdomain.com" style="flex:1" />
                <button class="sm" data-action="save-policy">Apply</button>
              </div>
            </div>
          </div>

          <div class="card">
            <div class="row" style="margin-bottom:10px">
              <h2>Scope &amp; Safety</h2>
              <span class="badge" id="scopeTargetName">Primary</span>
            </div>
            <div class="row" style="gap:14px;margin-bottom:12px">
              <div class="field" style="flex:1;margin:0">
                <label>Max Filesystem Depth (1–12)</label>
                <input type="number" id="maxDepth" min="1" max="12" style="width:100%" />
              </div>
              <div class="field" style="flex:1.4;margin:0">
                <label>Default Browser Profile</label>
                <select id="browserProfile" style="width:100%">
                  <option value="auto">Auto (user Chrome if open, else agent)</option>
                  <option value="user">User Chrome (MV3 Extension)</option>
                  <option value="agent">Isolated Agent Chromium (CDP)</option>
                </select>
              </div>
            </div>
            <div class="stack" style="margin:12px 0">
              <div class="row"><span>Allow audited <code>sudo</code> in shell</span><label class="switch"><input type="checkbox" id="allowSudo" /><span class="slider"></span></label></div>
              <div class="row"><span>Allow explicit destructive overrides</span><label class="switch"><input type="checkbox" id="allowDestructive" /><span class="slider"></span></label></div>
              <div class="row"><span>Allow outbound URL fetch</span><label class="switch"><input type="checkbox" id="allowNet" /><span class="slider"></span></label></div>
            </div>
            <div class="field"><label>Allowed Paths (one prefix per line; empty = unrestricted outside OS dirs)</label><textarea id="allowedPaths" placeholder="/path/to/workspace"></textarea></div>
            <div class="field" style="margin:0"><label>Denied Paths (additional blocked prefixes)</label><textarea id="deniedPaths" placeholder="/path/to/secrets"></textarea></div>
          </div>
        </div>

        <div class="card">
          <h2>About &amp; Diagnostics</h2>
          <div class="stack" style="margin-top:12px;font-size:13px">
            <div class="row"><span class="muted">Application</span><b>computer-use-mini (mini-mcpd)</b></div>
            <div class="row"><span class="muted">Version</span><b id="aboutVersion">v__MINI_MCP_VERSION__</b></div>
            <div class="row"><span class="muted">Effective Base URL</span><code id="aboutBaseUrl" style="font-size:12px">-</code></div>
            <div class="row"><span class="muted">Policy File</span><code id="aboutPolicyPath" style="font-size:11.5px;max-width:220px;overflow:hidden;text-overflow:ellipsis">-</code></div>
            <div class="row"><span class="muted">Chrome Extension</span><b id="aboutExt">-</b></div>
          </div>
        </div>
      </div>
    </section>
  </main>
</div>

<div class="toast" id="toast"></div>

<script>
const TOOL_GROUPS = [
  { id:'browser', title:'Browser Automation', tools:[
    ['browser_tabs','Open, list, focus, navigate, and close Chrome tabs'],
    ['browser_snapshot','Capture semantic ARIA/DOM map or Set-of-Mark hybrid view'],
    ['browser_act','Click, fill, type, scroll, navigate, and wait inside pages'],
    ['browser_eval','Run JavaScript or authenticated fetch inside a tab'],
    ['browser_inspect','Read page text, cookies, console, network, or print PDF'],
  ]},
  { id:'desktop', title:'Desktop Control', tools:[
    ['desktop_observe','Inspect windows, apps, accessibility tree, and screenshots'],
    ['desktop_act','Click, type, hotkey, drag, and manage desktop windows'],
    ['desktop_clipboard','Read or write the system clipboard'],
    ['desktop_advanced','Scripts, recordings, and virtual seat configuration'],
  ]},
  { id:'fs', title:'Filesystem', tools:[
    ['fs_read','Read files, PDFs, Office docs, images, or URLs'],
    ['fs_write','Create, overwrite, append, move, or delete files'],
    ['fs_edit','Atomic search/replace edits with instant rollback'],
    ['fs_search','Ripgrep-speed content and filename search'],
    ['fs_list','Fast directory tree listings and file metadata'],
  ]},
  { id:'shell', title:'Shell & Terminal', tools:[
    ['shell_exec','Run shell commands with timeout and safety guards'],
    ['pty_start','Launch persistent interactive terminal sessions'],
    ['pty_io','Send input and read output from PTY sessions'],
    ['pty_manage','List or terminate active PTY sessions and processes'],
  ]},
  { id:'system', title:'System & Orchestration', tools:[
    ['about_this_machine','Host environment briefing and guardrails'],
    ['system_info','Live CPU, RAM, disk, ports, and service metrics'],
    ['batch','Chain or parallelize multiple tool calls in one round-trip'],
  ]},
];
const TAB_META = {
  agents:['Agents & Working Links','Provision per-agent links, pick cursor & tab colors, and verify connectivity live.'],
  tools:['Tool Permissions','Toggle any of the 21 tools on or off individually for Primary or any provisioned agent.'],
  indicators:['Visual Indicators','Customize colored Chrome tab groups, viewport borders, and animated agent cursors.'],
  scope:['Scope & Settings','Configure public HTTPS tunneling, filesystem boundaries, safety gates, and version info.'],
};

let state = { policy:null, base_url:'', primary_url:'', tools:[], palette:[], extension:null, is_public_https:false, tunnel_active:false, tunnel_url:null };
let selectedTarget = 'global';
let newAgentColor = '#10b981';
let previewAgentId = 'global';

function esc(s){
  return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function toast(msg, isErr=false){
  const t=document.getElementById('toast');
  t.textContent=msg; t.className='toast'+(isErr?' err':''); t.style.display='block';
  clearTimeout(t._tid); t._tid=setTimeout(()=>t.style.display='none',2800);
}
function flashSaved(){
  const el=document.getElementById('savePill');
  el.classList.add('show'); clearTimeout(el._tid); el._tid=setTimeout(()=>el.classList.remove('show'),1800);
}
function copyText(txt){
  navigator.clipboard.writeText(txt).then(()=>toast('Copied link to clipboard')).catch(()=>toast('Copy failed',true));
}
function showTab(name){
  ['agents','tools','indicators','scope'].forEach(t=>document.getElementById('tab-'+t).classList.toggle('hidden',t!==name));
  document.querySelectorAll('.nav-btn').forEach(b=>b.classList.toggle('active',b.dataset.tab===name));
  const [title,sub]=TAB_META[name]||['Control Center',''];
  document.getElementById('pageTitle').textContent=title;
  document.getElementById('pageSub').textContent=sub;
}
function currentPerms(){
  if(!selectedTarget || selectedTarget==='global') return state.policy.global;
  const a=state.policy.agents.find(x=>x.id===selectedTarget);
  return a ? a.permissions : state.policy.global;
}
function currentColor(){
  if(!selectedTarget || selectedTarget==='global') return state.policy.visual_indicators?.primary_color||'#38bdf8';
  const a=state.policy.agents.find(x=>x.id===selectedTarget);
  return a ? (a.color||'#10b981') : '#38bdf8';
}
function countEnabled(perms){
  return state.tools.filter(t=>(perms.tools[t]||'full')!=='off').length;
}
function renderSwatches(selected, action, id){
  const pal = state.palette.length ? state.palette : ['#38bdf8','#10b981','#a78bfa','#f59e0b','#f43f5e','#06b6d4','#fb923c','#ec4899'];
  return pal.map(c=>`<button type="button" class="swatch ${c.toLowerCase()===(selected||'').toLowerCase()?'selected':''}" style="--c:${esc(c)}" title="${esc(c)}" data-action="${esc(action)}" data-id="${esc(id)}" data-color="${esc(c)}"></button>`).join('')
    + `<input type="color" class="custom-color" value="${esc(selected||'#38bdf8')}" data-color-action="${esc(action)}" data-id="${esc(id)}" title="Custom color" />`;
}

function renderStatus(){
  document.getElementById('verPill').textContent='v'+state.version;
  document.getElementById('aboutVersion').textContent='v'+state.version;
  document.getElementById('aboutBaseUrl').textContent=state.base_url;
  document.getElementById('aboutPolicyPath').textContent=state.policy_path||'-';
  document.getElementById('navAgentCount').textContent=String(1 + (state.policy?.agents?.length||0));

  const ext=state.extension||{};
  const extDot=document.getElementById('stExtDot');
  const extTxt=document.getElementById('stExt');
  if(ext.connected){
    extDot.className='dot ok';
    extTxt.textContent=`Connected v${ext.version||state.version}`;
    document.getElementById('aboutExt').textContent=`Connected (v${ext.version||state.version})`;
  } else {
    extDot.className='dot warn';
    extTxt.textContent='Disconnected';
    document.getElementById('aboutExt').textContent='Disconnected (load extension/ unpacked)';
  }

  const netDot=document.getElementById('stNetDot');
  const netTxt=document.getElementById('stNet');
  if(state.is_public_https){
    netDot.className='dot ok';
    netTxt.textContent=state.tunnel_active?'HTTPS Tunnel':'HTTPS Ready';
  } else {
    netDot.className='dot warn';
    netTxt.textContent='Localhost Only';
  }

  const banner=document.getElementById('publicBanner');
  if(!state.is_public_https){
    banner.innerHTML=`<div class="banner"><div><b>Localhost-only links right now</b><div class="muted">Gemini and remote clients need a public HTTPS URL. Start a background Cloudflare Quick Tunnel in one click.</div></div><button class="primary sm" data-action="start-tunnel">Enable Public HTTPS Link</button></div>`;
  } else {
    banner.innerHTML=`<div class="banner ok"><div><b>Public HTTPS active</b> <span class="muted">(${esc(state.base_url)}) — Every link below works directly in Gemini, Claude, Cursor, and VS Code.</span></div>${state.tunnel_active?'<button class="ghost sm" data-action="stop-tunnel">Stop Tunnel</button>':''}</div>`;
  }

  document.getElementById('tunnelStatusText').textContent=state.tunnel_active
    ? `Active Quick Tunnel: ${state.tunnel_url}`
    : (state.is_public_https ? `Using configured HTTPS base: ${state.base_url}` : 'No active tunnel (localhost-only)');
  document.getElementById('btnStartTunnel').classList.toggle('hidden', state.tunnel_active);
  document.getElementById('btnStopTunnel').classList.toggle('hidden', !state.tunnel_active);
}

function renderAgents(){
  const vi=state.policy.visual_indicators||{};
  const pColor=vi.primary_color||'#38bdf8';
  const pName=vi.primary_name||'Primary';
  const pCard=document.getElementById('primaryCard');
  pCard.style.setProperty('--agent-color', pColor);
  document.getElementById('primaryDot').style.background=pColor;
  document.getElementById('primaryTitle').textContent=pName;
  document.getElementById('primaryToolCount').textContent=`${countEnabled(state.policy.global)}/${state.tools.length} tools`;
  document.getElementById('primaryUrlBox').textContent=state.primary_url;
  document.getElementById('primarySwatches').innerHTML=renderSwatches(pColor,'set-color','global');
  document.getElementById('newAgentSwatches').innerHTML=renderSwatches(newAgentColor,'pick-new-color','new');

  const list=document.getElementById('agentList');
  if(!state.policy.agents.length){
    list.innerHTML='<div class="card muted">No extra agents yet. Create one on the right to get a separate working link, cursor color, Chrome tab group, and independent tool toggles.</div>';
    return;
  }
  list.innerHTML=state.policy.agents.map(a=>{
    const url=state.base_url+a.secret_path;
    const c=a.color||'#10b981';
    const enabledTools=countEnabled(a.permissions);
    return `<div class="card card-accent" style="--agent-color:${esc(c)}">
      <div class="row">
        <div class="row-wrap">
          <span class="color-dot" style="background:${esc(c)}"></span>
          <b>${esc(a.name)}</b>
          <span class="badge">${esc(a.preset)}</span>
          <span class="badge ${a.enabled?'ok':'off'}">${a.enabled?'Active':'Paused'}</span>
          <span class="badge">${enabledTools}/${state.tools.length} tools</span>
        </div>
        <div class="row-wrap">
          <button class="sm" data-action="edit-agent-tools" data-id="${esc(a.id)}">Tools</button>
          <button class="sm" data-action="test-link" data-target="${esc(a.id)}" data-url="${esc(url)}">Test Link</button>
          <label class="switch" style="--sw-color:${esc(c)}" title="Enable or pause agent"><input type="checkbox" ${a.enabled?'checked':''} data-toggle-agent="${esc(a.id)}" /><span class="slider"></span></label>
          <button class="sm danger" data-action="delete-agent" data-id="${esc(a.id)}">Delete</button>
        </div>
      </div>
      <div class="url-bar">
        <span class="url-text">${esc(url)}</span>
        <button class="sm primary" data-action="copy-url" data-url="${esc(url)}">Copy URL</button>
      </div>
      <div class="row" style="margin-top:8px">
        <div class="swatches">${renderSwatches(c,'set-color',a.id)}</div>
        <span class="test-res" id="testRes-${esc(a.id)}"></span>
      </div>
    </div>`;
  }).join('');
}

function renderTools(){
  const vi=state.policy.visual_indicators||{};
  const pills=[{id:'global',name:vi.primary_name||'Primary',color:vi.primary_color||'#38bdf8',count:countEnabled(state.policy.global)}]
    .concat(state.policy.agents.map(a=>({id:a.id,name:a.name,color:a.color||'#10b981',count:countEnabled(a.permissions)})));
  if(!pills.some(x=>x.id===selectedTarget)) selectedTarget='global';

  document.getElementById('toolAgentPills').innerHTML=pills.map(x=>
    `<button type="button" class="agent-pill ${x.id===selectedTarget?'active':''}" style="--pill-color:${esc(x.color)}" data-action="select-target" data-id="${esc(x.id)}">
      <span class="color-dot" style="background:${esc(x.color)}"></span>
      <span>${esc(x.name)}</span>
      <span class="muted" style="font-size:11px">${x.count}/${state.tools.length}</span>
    </button>`
  ).join('');

  const p=currentPerms();
  const c=currentColor();
  const q=(document.getElementById('toolSearch').value||'').trim().toLowerCase();
  document.getElementById('toolGroups').innerHTML=TOOL_GROUPS.map(g=>{
    const rows=g.tools.filter(([t,desc])=>!q || t.includes(q) || desc.toLowerCase().includes(q));
    if(!rows.length) return '';
    const allOn=rows.every(([t])=>(p.tools[t]||'full')!=='off');
    return `<div class="tool-group">
      <div class="tool-group-hdr">
        <h3>${esc(g.title)}</h3>
        <button class="ghost sm" data-action="toggle-group" data-group="${esc(g.id)}" data-enable="${allOn?'0':'1'}">${allOn?'Disable group':'Enable group'}</button>
      </div>
      ${rows.map(([t,desc])=>{
        const lvl=p.tools[t]||'full';
        const isOn=lvl!=='off';
        return `<div class="tool-row ${isOn?'':'is-off'}">
          <div class="tool-info">
            <div class="tool-name">${esc(t)}</div>
            <div class="tool-desc">${esc(desc)}</div>
          </div>
          <div class="row-wrap">
            ${isOn?`<div class="seg">
              <button type="button" class="${lvl==='read_only'?'active lv-read_only':''}" data-action="set-tool-level" data-id="${esc(t)}" data-lvl="read_only">RO</button>
              <button type="button" class="${lvl==='scoped'?'active lv-scoped':''}" data-action="set-tool-level" data-id="${esc(t)}" data-lvl="scoped">Scoped</button>
              <button type="button" class="${lvl==='full'?'active lv-full':''}" data-action="set-tool-level" data-id="${esc(t)}" data-lvl="full">Full</button>
            </div>`:'<span class="badge off">OFF</span>'}
            <label class="switch" style="--sw-color:${esc(c)}">
              <input type="checkbox" ${isOn?'checked':''} data-toggle-tool="${esc(t)}" />
              <span class="slider"></span>
            </label>
          </div>
        </div>`;
      }).join('')}
    </div>`;
  }).join('');
}

function renderIndicators(){
  const vi=state.policy.visual_indicators||{enabled:true,primary_color:'#38bdf8',primary_name:'Primary',show_tab_groups:true,show_cursor:true,show_border:true};
  document.getElementById('viEnabled').checked=vi.enabled!==false;
  document.getElementById('viTabGroups').checked=vi.show_tab_groups!==false;
  document.getElementById('viCursor').checked=vi.show_cursor!==false;
  document.getElementById('viBorder').checked=vi.show_border!==false;

  const entries=[{id:'global',name:vi.primary_name||'Primary',color:vi.primary_color||'#38bdf8'}]
    .concat(state.policy.agents.map(a=>({id:a.id,name:a.name,color:a.color||'#10b981'})));
  document.getElementById('indicatorAgentColors').innerHTML=entries.map(e=>`
    <div class="row" style="padding:8px 0;border-bottom:1px solid var(--border)">
      <div class="row-wrap" style="cursor:pointer" data-action="preview-agent" data-id="${esc(e.id)}">
        <span class="color-dot" style="background:${esc(e.color)}"></span>
        <b>${esc(e.name)}</b>
      </div>
      <div class="swatches">${renderSwatches(e.color,'set-color',e.id)}</div>
    </div>
  `).join('');

  const cur=entries.find(x=>x.id===previewAgentId)||entries[0];
  const chrome=document.getElementById('previewChrome');
  chrome.style.setProperty('--preview-c', cur.color);
  document.getElementById('previewLabel').textContent=cur.name;
  document.getElementById('previewGroup').textContent='⚡ '+cur.name;
  document.getElementById('previewGroup').style.display=(vi.enabled && vi.show_tab_groups)?'inline-flex':'none';
  document.getElementById('previewBadge').textContent='⚡ '+cur.name;
  document.getElementById('previewBadge').style.display=(vi.enabled && vi.show_border)?'inline-block':'none';
  document.getElementById('previewViewport').style.boxShadow=(vi.enabled && vi.show_border)?`inset 0 0 0 2px ${cur.color}`:'none';
  document.getElementById('previewCursor').style.display=(vi.enabled && vi.show_cursor)?'block':'none';
  document.getElementById('previewCursorPath').setAttribute('fill', cur.color);
  const tag=document.getElementById('previewCursorTag');
  tag.style.background=cur.color; tag.textContent=cur.name;
}

function renderScope(){
  const p=currentPerms();
  const vi=state.policy.visual_indicators||{};
  const targetName=selectedTarget==='global'?(vi.primary_name||'Primary'):(state.policy.agents.find(x=>x.id===selectedTarget)?.name||selectedTarget);
  document.getElementById('scopeTargetName').textContent=targetName;
  document.getElementById('publicBaseUrl').value=state.policy.public_base_url||'';
  document.getElementById('maxDepth').value=p.max_fs_depth;
  document.getElementById('browserProfile').value=p.default_browser_profile;
  document.getElementById('allowSudo').checked=p.allow_sudo;
  document.getElementById('allowDestructive').checked=p.allow_destructive;
  document.getElementById('allowNet').checked=p.allow_network_fetch;
  document.getElementById('allowedPaths').value=(p.allowed_paths||[]).join('\n');
  document.getElementById('deniedPaths').value=(p.denied_paths||[]).join('\n');
}

function renderAll(){
  renderStatus();
  renderAgents();
  renderTools();
  renderIndicators();
  renderScope();
}

async function loadState(){
  const r=await fetch('/api/admin/state');
  state=await r.json();
  if(state.palette?.length){
    newAgentColor=state.palette[(state.policy.agents.length+1)%state.palette.length];
  }
  renderAll();
}

async function savePolicy(silent=false){
  syncScopeFromUI();
  const r=await fetch('/api/admin/policy',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(state.policy)});
  if(r.ok){
    state.policy=await r.json();
    const st=await (await fetch('/api/admin/state')).json();
    state=st;
    renderAll();
    flashSaved();
    if(!silent) toast('Changes saved & hot-reloaded');
  } else {
    toast('Failed to save changes',true);
  }
}

function syncScopeFromUI(){
  if(!state.policy) return;
  const p=currentPerms();
  const pub=document.getElementById('publicBaseUrl').value.trim();
  state.policy.public_base_url=pub||null;
  p.max_fs_depth=Math.max(1,Math.min(12,parseInt(document.getElementById('maxDepth').value||'6',10)));
  p.default_browser_profile=document.getElementById('browserProfile').value;
  p.allow_sudo=document.getElementById('allowSudo').checked;
  p.allow_destructive=document.getElementById('allowDestructive').checked;
  p.allow_network_fetch=document.getElementById('allowNet').checked;
  p.allowed_paths=document.getElementById('allowedPaths').value.split('\n').map(s=>s.trim()).filter(Boolean);
  p.denied_paths=document.getElementById('deniedPaths').value.split('\n').map(s=>s.trim()).filter(Boolean);
}

async function setColor(id, color){
  if(id==='global'){
    state.policy.visual_indicators.primary_color=color;
  } else {
    const a=state.policy.agents.find(x=>x.id===id);
    if(a) a.color=color;
  }
  previewAgentId=id;
  renderAll();
  await savePolicy(true);
}

async function createAgent(){
  const name=document.getElementById('newAgentName').value.trim();
  if(!name){ toast('Enter an agent name first',true); return; }
  const payload={
    name,
    preset:document.getElementById('newAgentPreset').value,
    color:newAgentColor,
    enable_seat:document.getElementById('newAgentSeat').checked,
    enable_monitor:document.getElementById('newAgentMon').checked,
    mon_width:parseInt(document.getElementById('newMonW').value||'1920',10),
    mon_height:parseInt(document.getElementById('newMonH').value||'1080',10)
  };
  const r=await fetch('/api/admin/agents',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  if(r.ok){
    const d=await r.json();
    document.getElementById('newAgentName').value='';
    await loadState();
    toast(`Created "${name}" — link ready!`);
    if(d.agent?.id) testLink(d.agent.id, d.url);
  } else {
    toast('Failed to create agent',true);
  }
}

async function deleteAgent(id){
  if(!confirm('Delete agent "'+id+'" and revoke its link?')) return;
  const r=await fetch('/api/admin/agents/'+encodeURIComponent(id),{method:'DELETE'});
  if(r.ok){
    if(selectedTarget===id) selectedTarget='global';
    await loadState();
    toast('Agent removed');
  } else toast('Failed to delete agent',true);
}

async function testLink(target, url){
  const el=document.getElementById('testRes-'+target);
  if(el){ el.className='test-res'; el.textContent='Testing...'; }
  try{
    const r=await fetch('/api/admin/test-link',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:url||state.primary_url})});
    const d=await r.json();
    if(el){
      if(d.ok){ el.className='test-res ok'; el.textContent=`✓ Working (${d.latency_ms} ms)`; }
      else { el.className='test-res err'; el.textContent=`✗ ${d.error||('HTTP '+d.status)}`; }
    }
  }catch(_){
    if(el){ el.className='test-res err'; el.textContent='✗ Request failed'; }
  }
}

async function startTunnel(){
  toast('Starting headless Cloudflare Quick Tunnel...');
  const r=await fetch('/api/admin/tunnel/start',{method:'POST'});
  const d=await r.json();
  if(r.ok && d.active){
    await loadState();
    toast('Public HTTPS link ready!');
  } else {
    toast(d.error||'Failed to start tunnel',true);
  }
}

async function stopTunnel(){
  const r=await fetch('/api/admin/tunnel/stop',{method:'POST'});
  if(r.ok){ await loadState(); toast('Tunnel stopped'); }
}

document.addEventListener('click',e=>{
  const el=e.target.closest('[data-action]');
  if(!el) return;
  const act=el.dataset.action;
  if(act==='show-tab') showTab(el.dataset.tab);
  else if(act==='refresh-all') loadState().then(()=>toast('Refreshed'));
  else if(act==='save-policy') savePolicy(false);
  else if(act==='copy-primary') copyText(state.primary_url);
  else if(act==='copy-url') copyText(el.dataset.url);
  else if(act==='create-agent') createAgent();
  else if(act==='delete-agent') deleteAgent(el.dataset.id);
  else if(act==='test-link') testLink(el.dataset.target, el.dataset.url);
  else if(act==='start-tunnel') startTunnel();
  else if(act==='stop-tunnel') stopTunnel();
  else if(act==='select-target'){ selectedTarget=el.dataset.id; renderTools(); renderScope(); }
  else if(act==='edit-agent-tools'){ selectedTarget=el.dataset.id; renderTools(); renderScope(); showTab('tools'); }
  else if(act==='set-color') setColor(el.dataset.id, el.dataset.color);
  else if(act==='pick-new-color'){ newAgentColor=el.dataset.color; renderAgents(); }
  else if(act==='preview-agent'){ previewAgentId=el.dataset.id; renderIndicators(); }
  else if(act==='set-tool-level'){ currentPerms().tools[el.dataset.id]=el.dataset.lvl; renderTools(); renderAgents(); savePolicy(true); }
  else if(act==='toggle-group'){
    const g=TOOL_GROUPS.find(x=>x.id===el.dataset.group);
    if(g){ const en=el.dataset.enable==='1'; g.tools.forEach(([t])=>{ currentPerms().tools[t]=en?'full':'off'; }); renderTools(); renderAgents(); savePolicy(true); }
  }
  else if(act==='apply-preset'){
    fetch('/api/admin/preset',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({preset:el.dataset.preset})})
      .then(r=>r.json()).then(perms=>{
        if(selectedTarget==='global') state.policy.global=perms;
        else { const a=state.policy.agents.find(x=>x.id===selectedTarget); if(a) a.permissions=perms; }
        renderAll(); savePolicy(true);
      });
  }
});

document.addEventListener('change',e=>{
  if(e.target.dataset.toggleTool){
    const t=e.target.dataset.toggleTool;
    currentPerms().tools[t]=e.target.checked?'full':'off';
    renderTools(); renderAgents(); savePolicy(true);
  } else if(e.target.dataset.toggleAgent){
    const a=state.policy.agents.find(x=>x.id===e.target.dataset.toggleAgent);
    if(a){ a.enabled=e.target.checked; renderAgents(); savePolicy(true); }
  } else if(e.target.dataset.colorAction==='set-color'){
    setColor(e.target.dataset.id, e.target.value);
  } else if(e.target.dataset.colorAction==='pick-new-color'){
    newAgentColor=e.target.value; renderAgents();
  } else if(['viEnabled','viTabGroups','viCursor','viBorder'].includes(e.target.id)){
    const vi=state.policy.visual_indicators;
    vi.enabled=document.getElementById('viEnabled').checked;
    vi.show_tab_groups=document.getElementById('viTabGroups').checked;
    vi.show_cursor=document.getElementById('viCursor').checked;
    vi.show_border=document.getElementById('viBorder').checked;
    renderIndicators(); savePolicy(true);
  } else if(['allowSudo','allowDestructive','allowNet','browserProfile','maxDepth'].includes(e.target.id)){
    savePolicy(true);
  }
});
document.getElementById('toolSearch').addEventListener('input',renderTools);
document.getElementById('previewViewport').addEventListener('click',e=>{
  const rect=e.currentTarget.getBoundingClientRect();
  const x=Math.round(e.clientX-rect.left), y=Math.round(e.clientY-rect.top);
  document.getElementById('previewCursor').style.transform=`translate3d(${x}px,${y}px,0)`;
});

loadState();
setInterval(async()=>{
  try{
    const r=await fetch('/api/admin/state'); if(!r.ok) return;
    const d=await r.json(); state.extension=d.extension; state.tunnel_active=d.tunnel_active; state.tunnel_url=d.tunnel_url;
    renderStatus();
  }catch(_){}
}, 5000);
</script>
</body>
</html>"##;

fn is_local_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let rest = if let Some(r) = h.strip_prefix("localhost") {
        r
    } else if let Some(r) = h.strip_prefix("127.0.0.1") {
        r
    } else if let Some(r) = h.strip_prefix("[::1]") {
        r
    } else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    if let Some(port) = rest.strip_prefix(':') {
        return port.parse::<u16>().is_ok_and(|p| p > 0);
    }
    false
}

fn single_host_header(headers: &HeaderMap) -> Option<&str> {
    let mut iter = headers.get_all("host").iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    first.to_str().ok().map(str::trim).filter(|s| !s.is_empty())
}

pub fn is_local_admin_request(headers: &HeaderMap) -> bool {
    // Never allow access through Cloudflare Tunnel or reverse proxies
    for forbidden in [
        "cf-connecting-ip",
        "cf-ray",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
        "true-client-ip",
        "forwarded",
    ] {
        if headers.contains_key(forbidden) {
            return false;
        }
    }
    let Some(host) = single_host_header(headers) else {
        return false;
    };
    is_local_host(host)
}

fn is_allowed_csrf(headers: &HeaderMap) -> bool {
    if let Some(sfs) = headers.get("sec-fetch-site") {
        let Ok(sfs_str) = sfs.to_str() else {
            return false;
        };
        let v = sfs_str.trim();
        if !v.eq_ignore_ascii_case("same-origin") && !v.eq_ignore_ascii_case("none") {
            return false;
        }
    }
    let mut origins = headers.get_all("origin").iter();
    if let Some(origin) = origins.next() {
        if origins.next().is_some() {
            return false;
        }
        let Ok(origin_str) = origin.to_str() else {
            return false;
        };
        let Some(rest) = origin_str.trim().strip_prefix("http://") else {
            return false;
        };
        if !is_local_host(rest) {
            return false;
        }
        // Require Origin host:port to match the request Host header (prevents cross-port localhost CSRF)
        let Some(host) = single_host_header(headers) else {
            return false;
        };
        if !rest.eq_ignore_ascii_case(host) {
            return false;
        }
    }
    true
}

fn with_admin_security_headers(mut resp: Response, is_html: bool) -> Response {
    let h = resp.headers_mut();
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    if is_html {
        h.insert(
            "content-security-policy",
            HeaderValue::from_static(
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            ),
        );
    }
    resp
}

async fn read_body_with_limit(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<axum::body::Bytes, Response> {
    if let Some(cl) = headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if cl > limit {
            return Err(with_admin_security_headers(
                (StatusCode::PAYLOAD_TOO_LARGE, "Payload Too Large").into_response(),
                false,
            ));
        }
    }
    match axum::body::to_bytes(body, limit).await {
        Ok(bytes) => Ok(bytes),
        Err(e) => {
            let msg = e.to_string().to_ascii_lowercase();
            let status = if msg.contains("length limit") {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            Err(with_admin_security_headers(
                (status, "Invalid or oversized body").into_response(),
                false,
            ))
        }
    }
}

#[derive(Deserialize)]
struct CreateAgentReq {
    name: String,
    #[serde(default = "default_full")]
    preset: String,
    #[serde(default)]
    color: Option<String>,
    #[serde(default)]
    enable_seat: bool,
    #[serde(default)]
    enable_monitor: bool,
    #[serde(default = "default_w")]
    mon_width: u32,
    #[serde(default = "default_h")]
    mon_height: u32,
}

fn default_full() -> String {
    "full".to_string()
}
fn default_w() -> u32 {
    1920
}
fn default_h() -> u32 {
    1080
}

#[derive(Deserialize)]
struct PresetReq {
    preset: String,
}

#[derive(Deserialize)]
struct TestLinkReq {
    url: String,
}

fn render_admin_html() -> String {
    ADMIN_HTML.replace("__MINI_MCP_VERSION__", env!("CARGO_PKG_VERSION"))
}

pub async fn handle_admin_request(
    state: Arc<AppState>,
    req: Request<Body>,
    base_url: String,
    primary_url: String,
) -> Response {
    if !is_local_admin_request(req.headers()) {
        return with_admin_security_headers(
            (
                StatusCode::FORBIDDEN,
                "Admin UI/API is strictly localhost-only",
            )
                .into_response(),
            false,
        );
    }

    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let headers = req.headers().clone();

    if path.starts_with("/api/admin/") && method != Method::GET && !is_allowed_csrf(&headers) {
        return with_admin_security_headers(
            (
                StatusCode::FORBIDDEN,
                "CSRF protection: cross-site request rejected",
            )
                .into_response(),
            false,
        );
    }

    if path == "/ui" || path == "/ui/" {
        let mut resp = (StatusCode::OK, render_admin_html()).into_response();
        resp.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        return with_admin_security_headers(resp, true);
    }

    if path == "/api/admin/state" && method == Method::GET {
        let tunnel_url = active_tunnel_url();
        return with_admin_security_headers(
            (
                StatusCode::OK,
                Json(json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "base_url": base_url,
                    "primary_url": primary_url,
                    "is_public_https": base_url.starts_with("https://"),
                    "tunnel_active": tunnel_url.is_some(),
                    "tunnel_url": tunnel_url,
                    "policy_path": state.policy.path().to_string_lossy(),
                    "tools": ALL_TOOLS,
                    "palette": AGENT_COLOR_PALETTE,
                    "policy": state.policy.snapshot(),
                    "extension": state.ext_bridge.status()
                })),
            )
                .into_response(),
            false,
        );
    }

    if path == "/api/admin/tunnel/start" && method == Method::POST {
        let port: u16 = std::env::var("MINI_MCP_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(8790);
        let res = tokio::task::spawn_blocking(move || start_quick_tunnel(port)).await;
        return with_admin_security_headers(
            match res {
                Ok(Ok(url)) => {
                    (StatusCode::OK, Json(json!({"active": true, "url": url}))).into_response()
                }
                Ok(Err(err)) => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"active": false, "error": err})),
                )
                    .into_response(),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"active": false, "error": e.to_string()})),
                )
                    .into_response(),
            },
            false,
        );
    }

    if path == "/api/admin/tunnel/stop" && method == Method::POST {
        let _ = tokio::task::spawn_blocking(stop_quick_tunnel).await;
        return with_admin_security_headers(
            (StatusCode::OK, Json(json!({"active": false}))).into_response(),
            false,
        );
    }

    if path == "/api/admin/test-link" && method == Method::POST {
        let bytes = match read_body_with_limit(&headers, req.into_body(), 16 * 1024).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let Ok(body) = serde_json::from_slice::<TestLinkReq>(&bytes) else {
            return with_admin_security_headers(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"ok": false, "error": "Invalid JSON"})),
                )
                    .into_response(),
                false,
            );
        };
        let target = body.url.trim().to_string();
        let allowed = target.starts_with(&base_url)
            || target.starts_with("http://127.0.0.1:")
            || target.starts_with("http://localhost:");
        if !allowed {
            return with_admin_security_headers(
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({"ok": false, "error": "Link target does not match this server"})),
                )
                    .into_response(),
                false,
            );
        }
        let t0 = Instant::now();
        let rpc = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "control-center", "version": env!("CARGO_PKG_VERSION")}}
        });
        return with_admin_security_headers(
            match state
                .http_client
                .post(&target)
                .timeout(Duration::from_secs(6))
                .json(&rpc)
                .send()
                .await
            {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let latency_ms = t0.elapsed().as_millis() as u64;
                    let ok = status == 200
                        && resp
                            .json::<serde_json::Value>()
                            .await
                            .ok()
                            .and_then(|j| j.get("result").cloned())
                            .is_some();
                    (
                        StatusCode::OK,
                        Json(json!({"ok": ok, "status": status, "latency_ms": latency_ms})),
                    )
                        .into_response()
                }
                Err(e) => (
                    StatusCode::OK,
                    Json(json!({"ok": false, "error": e.to_string()})),
                )
                    .into_response(),
            },
            false,
        );
    }

    if path == "/api/admin/policy" && method == Method::GET {
        return with_admin_security_headers(
            (StatusCode::OK, Json(state.policy.snapshot())).into_response(),
            false,
        );
    }

    if path == "/api/admin/reload" && method == Method::POST {
        return with_admin_security_headers(
            match state.policy.reload() {
                Ok(cfg) => (StatusCode::OK, Json(cfg)).into_response(),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response(),
            },
            false,
        );
    }

    if path == "/api/admin/preset" && method == Method::POST {
        let bytes = match read_body_with_limit(&headers, req.into_body(), 64 * 1024).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let Ok(body) = serde_json::from_slice::<PresetReq>(&bytes) else {
            return with_admin_security_headers(
                (StatusCode::BAD_REQUEST, "Invalid JSON").into_response(),
                false,
            );
        };
        if !matches!(
            body.preset.as_str(),
            "full" | "coder" | "browser" | "readonly"
        ) {
            return with_admin_security_headers(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "unknown preset"})),
                )
                    .into_response(),
                false,
            );
        }
        return with_admin_security_headers(
            (
                StatusCode::OK,
                Json(crate::policy::PermissionSet::from_preset(&body.preset)),
            )
                .into_response(),
            false,
        );
    }

    if path == "/api/admin/policy" && method == Method::PUT {
        let bytes = match read_body_with_limit(&headers, req.into_body(), 1024 * 1024).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let Ok(cfg) = serde_json::from_slice::<PolicyConfig>(&bytes) else {
            return with_admin_security_headers(
                (StatusCode::BAD_REQUEST, "Invalid policy JSON").into_response(),
                false,
            );
        };
        return with_admin_security_headers(
            match state.policy.save_config(cfg) {
                Ok(saved) => (StatusCode::OK, Json(saved)).into_response(),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response(),
            },
            false,
        );
    }

    if path == "/api/admin/agents" && method == Method::POST {
        let bytes = match read_body_with_limit(&headers, req.into_body(), 64 * 1024).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let Ok(body) = serde_json::from_slice::<CreateAgentReq>(&bytes) else {
            return with_admin_security_headers(
                (StatusCode::BAD_REQUEST, "Invalid JSON").into_response(),
                false,
            );
        };
        return with_admin_security_headers(
            match state.policy.create_agent_with_color(
                body.name,
                body.preset,
                body.enable_seat,
                body.enable_monitor,
                body.mon_width,
                body.mon_height,
                body.color,
            ) {
                Ok(agent) => {
                    let url = format!("{base_url}{}", agent.secret_path);
                    (
                        StatusCode::CREATED,
                        Json(json!({"agent": agent, "url": url})),
                    )
                        .into_response()
                }
                Err(e) => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response(),
            },
            false,
        );
    }

    if let Some(raw_agent_id) = path.strip_prefix("/api/admin/agents/") {
        if method == Method::DELETE && !raw_agent_id.is_empty() {
            let agent_id = percent_encoding::percent_decode_str(raw_agent_id)
                .decode_utf8_lossy()
                .into_owned();
            if agent_id.trim().is_empty() {
                return with_admin_security_headers(
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": "empty agent id"})),
                    )
                        .into_response(),
                    false,
                );
            }
            return with_admin_security_headers(
                match state.policy.delete_agent(&agent_id) {
                    Ok(true) => (StatusCode::OK, Json(json!({"deleted": true}))).into_response(),
                    Ok(false) => {
                        (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response()
                    }
                    Err(e) => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": e.to_string()})),
                    )
                        .into_response(),
                },
                false,
            );
        }
    }

    with_admin_security_headers((StatusCode::NOT_FOUND, "Not Found").into_response(), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::{HeaderName, HOST, ORIGIN};

    fn hdrs(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        m
    }

    #[test]
    fn localhost_enforcement_blocks_remote_hosts_proxies_and_duplicate_host() {
        assert!(is_local_admin_request(&hdrs(&[(
            "host",
            "127.0.0.1:18960"
        )])));
        assert!(is_local_admin_request(&hdrs(&[("host", "localhost:8790")])));
        assert!(is_local_admin_request(&hdrs(&[("host", "[::1]:8790")])));
        assert!(is_local_admin_request(&hdrs(&[("host", "localhost")])));

        // Non-local hosts & invalid ports rejected
        assert!(!is_local_admin_request(&hdrs(&[("host", "evil.com")])));
        assert!(!is_local_admin_request(&hdrs(&[(
            "host",
            "localhost.evil.com"
        )])));
        assert!(!is_local_admin_request(&hdrs(&[("host", "127.0.0.1:0")])));
        assert!(!is_local_admin_request(&hdrs(&[(
            "host",
            "127.0.0.1:99999"
        )])));
        assert!(!is_local_admin_request(&hdrs(&[])));

        // Duplicate Host headers rejected
        let mut dup = HeaderMap::new();
        dup.append(HOST, HeaderValue::from_static("127.0.0.1:18960"));
        dup.append(HOST, HeaderValue::from_static("evil.com"));
        assert!(!is_local_admin_request(&dup));

        // Reverse-proxy & tunnel headers rejected
        for proxy_hdr in [
            "x-forwarded-for",
            "forwarded",
            "cf-connecting-ip",
            "cf-ray",
            "x-real-ip",
            "x-forwarded-host",
            "x-forwarded-proto",
            "true-client-ip",
        ] {
            assert!(
                !is_local_admin_request(&hdrs(&[
                    ("host", "127.0.0.1:18960"),
                    (proxy_hdr, "1.2.3.4"),
                ])),
                "proxy header {proxy_hdr} must be rejected"
            );
        }
    }

    #[test]
    fn csrf_blocks_cross_origin_cross_port_and_bad_sec_fetch_site() {
        // Same-origin valid
        assert!(is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("origin", "http://127.0.0.1:18960"),
            ("sec-fetch-site", "same-origin"),
        ])));
        // CLI curl without Origin or Sec-Fetch-Site is allowed
        assert!(is_allowed_csrf(&hdrs(&[("host", "127.0.0.1:18960")])));
        assert!(is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("sec-fetch-site", "none"),
        ])));

        // Cross-site Origin & https Origin & null Origin rejected
        assert!(!is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("origin", "https://evil.com"),
        ])));
        assert!(!is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("origin", "https://127.0.0.1:18960"),
        ])));
        assert!(!is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("origin", "null"),
        ])));

        // Cross-port localhost CSRF rejected
        assert!(!is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("origin", "http://127.0.0.1:3000"),
        ])));
        assert!(!is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("origin", "http://localhost:18960"),
        ])));

        // Duplicate Origin headers rejected
        let mut dup = hdrs(&[("host", "127.0.0.1:18960")]);
        dup.append(ORIGIN, HeaderValue::from_static("http://127.0.0.1:18960"));
        dup.append(ORIGIN, HeaderValue::from_static("https://evil.com"));
        assert!(!is_allowed_csrf(&dup));

        // Sec-Fetch-Site cross-site and same-site rejected
        assert!(!is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("sec-fetch-site", "cross-site"),
        ])));
        assert!(!is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("sec-fetch-site", "same-site"),
        ])));
    }

    #[tokio::test]
    async fn body_size_limit_returns_413_payload_too_large() {
        let oversized = vec![b'a'; 128];
        let res = read_body_with_limit(&HeaderMap::new(), Body::from(oversized), 64).await;
        let resp = res.expect_err("oversized body must be rejected");
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let cl_hdrs = hdrs(&[("content-length", "9999999")]);
        let res2 = read_body_with_limit(&cl_hdrs, Body::empty(), 64).await;
        let resp2 = res2.expect_err("oversized content-length must be rejected");
        assert_eq!(resp2.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn admin_ui_sets_security_headers_and_escapes_html() {
        let resp = with_admin_security_headers((StatusCode::OK, ADMIN_HTML).into_response(), true);
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
        assert!(resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));

        // Verify XSS helper is present and dynamic agent fields use esc()
        let rendered = render_admin_html();
        assert!(rendered.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))));
        assert!(!rendered.contains("__MINI_MCP_VERSION__"));
        assert!(ADMIN_HTML.contains("function esc(s)"));
        assert!(ADMIN_HTML.contains("${esc(a.name)}"));
        assert!(ADMIN_HTML.contains("${esc(a.id)}"));
        assert!(ADMIN_HTML.contains("${esc(url)}"));
    }
}
