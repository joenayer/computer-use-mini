use crate::mcp::AppState;
use crate::policy::{PolicyConfig, ALL_TOOLS};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

const ADMIN_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>computer-use-mini · Control Center</title>
<style>
  :root{--bg:#0b0f17;--card:#131a26;--card2:#192233;--border:#253147;--text:#e6edf7;--muted:#8a9bb5;--accent:#38bdf8;--ok:#10b981;--warn:#f59e0b;--err:#ef4444;--purple:#a78bfa}
  *{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
  header{display:flex;align-items:center;justify-content:space-between;padding:14px 24px;border-bottom:1px solid var(--border);background:#0e1420;position:sticky;top:0;z-index:10}
  .brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:16px}
  .pill{font-size:11px;padding:2px 8px;border-radius:999px;background:#162436;color:var(--accent);border:1px solid #26405e}
  .tabs{display:flex;gap:8px}
  .tab{background:transparent;color:var(--muted);border:1px solid transparent;padding:7px 14px;border-radius:8px;cursor:pointer;font-weight:600}
  .tab.active{background:var(--card2);color:var(--text);border-color:var(--border)}
  main{max-width:1180px;margin:22px auto;padding:0 20px 60px}
  .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:12px}
  .card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px}
  .row{display:flex;align-items:center;justify-content:space-between;gap:10px}
  h2{margin:0 0 12px;font-size:16px} h3{margin:0 0 8px;font-size:14px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
  button{background:var(--card2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:7px 12px;cursor:pointer;font-weight:600}
  button:hover{border-color:var(--accent)}
  button.primary{background:var(--accent);color:#06121f;border-color:var(--accent)}
  button.danger{background:#2d1419;color:#fca5a5;border-color:#5c222a}
  select,input,textarea{background:#0d1320;color:var(--text);border:1px solid var(--border);border-radius:8px;padding:7px 10px;font:inherit}
  textarea{width:100%;min-height:78px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
  .lvl{font-size:11px;font-weight:700;padding:4px 9px;border-radius:6px;cursor:pointer;min-width:86px;text-align:center}
  .lvl-full{background:#0b352a;color:#34d399;border:1px solid #16654e}
  .lvl-scoped{background:#192b4a;color:#60a5fa;border:1px solid #2b4c80}
  .lvl-read_only{background:#382a10;color:#fbbf24;border:1px solid #6b4e18}
  .lvl-off{background:#2d1519;color:#f87171;border:1px solid #5e242c}
  .urlbox{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;background:#0a0f19;border:1px solid var(--border);padding:8px 10px;border-radius:8px;word-break:break-all;margin:8px 0}
  .muted{color:var(--muted);font-size:12px}
  .toast{position:fixed;bottom:20px;right:20px;background:#102a22;color:#6ee7b7;border:1px solid #16654e;padding:10px 14px;border-radius:10px;display:none;z-index:50}
  .hidden{display:none}
  .badge{display:inline-block;font-size:11px;padding:2px 7px;border-radius:6px;background:#1b2638;color:var(--muted);margin-right:6px}
  .badge.ok{background:#0c3127;color:#34d399}
  .field{margin-bottom:12px} label{display:block;font-size:12px;color:var(--muted);margin-bottom:4px}
  .inline-check{display:flex;align-items:center;gap:8px;margin:8px 0;cursor:pointer}
  .inline-check input{width:auto}
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>⚡ computer-use-mini</span>
    <span class="pill" id="verPill">v0.4.0</span>
    <span class="pill">Localhost Control Center</span>
  </div>
  <div class="tabs">
    <button class="tab active" onclick="showTab('tools',this)">Tools &amp; Permissions</button>
    <button class="tab" onclick="showTab('scope',this)">Scope &amp; Depth</button>
    <button class="tab" onclick="showTab('agents',this)">Agents &amp; Virtual Seats</button>
  </div>
  <div class="row">
    <button class="primary" onclick="savePolicy()">Save &amp; Hot-Reload</button>
  </div>
</header>

<main>
  <section id="tab-tools">
    <div class="row" style="margin-bottom:14px">
      <div>
        <h2>Per-Tool Permissions (21 Tools)</h2>
        <div class="muted">Click any badge to cycle: <b>OFF</b> → <b>READ_ONLY</b> → <b>SCOPED</b> → <b>FULL</b></div>
      </div>
      <div class="row">
        <label style="margin:0">Target:</label>
        <select id="permTarget" onchange="renderAll()"></select>
        <button onclick="applyPreset('full')">All Full</button>
        <button onclick="applyPreset('coder')">Coder</button>
        <button onclick="applyPreset('browser')">Browser</button>
        <button onclick="applyPreset('readonly')">Read-Only</button>
      </div>
    </div>
    <div class="grid" id="toolGrid"></div>
  </section>

  <section id="tab-scope" class="hidden">
    <div class="card" style="max-width:760px">
      <h2>Depth, Directory Scope &amp; Safety Gates</h2>
      <div class="muted" style="margin-bottom:14px">Editing scope for: <b id="scopeTargetName">Global (Primary)</b></div>
      <div class="field">
        <label>Max Filesystem Traversal Depth (1–12)</label>
        <input type="number" id="maxDepth" min="1" max="12" style="width:110px" onchange="syncScopeFromUI()" />
      </div>
      <div class="field">
        <label>Default Browser Profile</label>
        <select id="browserProfile" onchange="syncScopeFromUI()">
          <option value="auto">auto (user Chrome if open, else agent)</option>
          <option value="agent">agent (isolated persistent Chromium)</option>
          <option value="user">user (logged-in Chrome via DevToolsActivePort)</option>
        </select>
      </div>
      <label class="inline-check"><input type="checkbox" id="allowSudo" onchange="syncScopeFromUI()" /> Allow audited <code>sudo</code> in <code>shell_exec</code></label>
      <label class="inline-check"><input type="checkbox" id="allowDestructive" onchange="syncScopeFromUI()" /> Allow explicit <code>confirm_destructive=true</code> overrides</label>
      <label class="inline-check"><input type="checkbox" id="allowNet" onchange="syncScopeFromUI()" /> Allow outbound URL fetch (<code>fs_read(url)</code> &amp; <code>fast_fetch</code>)</label>
      <div class="field" style="margin-top:14px">
        <label>Allowed Paths (one prefix per line; empty = unrestricted outside protected OS dirs)</label>
        <textarea id="allowedPaths" placeholder="/home/user/projects&#10;/tmp" onchange="syncScopeFromUI()"></textarea>
      </div>
      <div class="field">
        <label>Denied Paths (additional blocked prefixes, one per line)</label>
        <textarea id="deniedPaths" placeholder="/home/user/.ssh&#10;/path/to/computer-use-mini/secrets" onchange="syncScopeFromUI()"></textarea>
      </div>
    </div>
  </section>

  <section id="tab-agents" class="hidden">
    <div class="grid" style="grid-template-columns:1fr 1.6fr;align-items:start">
      <div class="card">
        <h2>+ Provision New Agent</h2>
        <div class="muted" style="margin-bottom:12px">Generates a unique zero-step capability URL, optional isolated X11 MPX keyboard &amp; mouse, and optional virtual monitor.</div>
        <div class="field"><label>Agent Name</label><input id="newAgentName" placeholder="e.g. Research Agent" style="width:100%" /></div>
        <div class="field">
          <label>Permission Preset</label>
          <select id="newAgentPreset" style="width:100%">
            <option value="full">Full (all 21 tools)</option>
            <option value="coder">Coder (scoped shell/fs, no desktop)</option>
            <option value="browser">Browser Only (CDP + fast_fetch)</option>
            <option value="readonly">Read-Only (safe inspection only)</option>
          </select>
        </div>
        <label class="inline-check"><input type="checkbox" id="newAgentSeat" checked /> Provision dedicated Virtual Keyboard &amp; Mouse (X11 MPX)</label>
        <label class="inline-check"><input type="checkbox" id="newAgentMon" /> Provision optional Virtual Monitor (xrandr)</label>
        <div class="row" style="margin:8px 0 14px">
          <input type="number" id="newMonW" value="1920" style="width:100px" /> ×
          <input type="number" id="newMonH" value="1080" style="width:100px" />
          <span class="muted">px</span>
        </div>
        <button class="primary" style="width:100%" onclick="createAgent()">Create Agent &amp; Generate Link</button>
      </div>

      <div>
        <div class="card" style="margin-bottom:12px">
          <div class="row"><h3>Primary Capability URL</h3><button onclick="copyText(state.primary_url)">Copy Link</button></div>
          <div class="urlbox" id="primaryUrlBox">Loading...</div>
        </div>
        <div id="agentList"></div>
      </div>
    </div>
  </section>
</main>
<div class="toast" id="toast"></div>

<script>
const LEVELS = ['off','read_only','scoped','full'];
const LABELS = {off:'OFF',read_only:'READ_ONLY',scoped:'SCOPED',full:'FULL'};
let state = { policy: null, base_url: '', primary_url: '', tools: [] };

function toast(msg){ const t=document.getElementById('toast'); t.textContent=msg; t.style.display='block'; setTimeout(()=>t.style.display='none',2600); }
function copyText(txt){ navigator.clipboard.writeText(txt).then(()=>toast('Copied to clipboard')); }
function showTab(name,btn){
  ['tools','scope','agents'].forEach(t=>document.getElementById('tab-'+t).classList.toggle('hidden',t!==name));
  document.querySelectorAll('.tab').forEach(b=>b.classList.remove('active'));
  btn.classList.add('active');
}
function currentPerms(){
  const sel=document.getElementById('permTarget').value;
  if(!sel || sel==='global') return state.policy.global;
  const a=state.policy.agents.find(x=>x.id===sel);
  return a ? a.permissions : state.policy.global;
}
async function loadState(){
  const r=await fetch('/api/admin/state');
  state=await r.json();
  document.getElementById('verPill').textContent='v'+state.version;
  document.getElementById('primaryUrlBox').textContent=state.primary_url;
  renderTargetSelect();
  renderAll();
}
function renderTargetSelect(){
  const sel=document.getElementById('permTarget');
  const prev=sel.value||'global';
  sel.innerHTML='<option value="global">Global (Primary)</option>' + state.policy.agents.map(a=>`<option value="${a.id}">${a.name} (${a.id})</option>`).join('');
  sel.value=[...sel.options].some(o=>o.value===prev)?prev:'global';
}
function renderAll(){
  const p=currentPerms();
  const sel=document.getElementById('permTarget');
  document.getElementById('scopeTargetName').textContent=sel.options[sel.selectedIndex]?.text||'Global (Primary)';
  document.getElementById('toolGrid').innerHTML=state.tools.map(t=>{
    const lvl=p.tools[t]||'full';
    return `<div class="card row"><div><b>${t}</b></div><div class="lvl lvl-${lvl}" onclick="cycleTool('${t}')">${LABELS[lvl]}</div></div>`;
  }).join('');
  document.getElementById('maxDepth').value=p.max_fs_depth;
  document.getElementById('browserProfile').value=p.default_browser_profile;
  document.getElementById('allowSudo').checked=p.allow_sudo;
  document.getElementById('allowDestructive').checked=p.allow_destructive;
  document.getElementById('allowNet').checked=p.allow_network_fetch;
  document.getElementById('allowedPaths').value=(p.allowed_paths||[]).join('\n');
  document.getElementById('deniedPaths').value=(p.denied_paths||[]).join('\n');

  const list=document.getElementById('agentList');
  if(!state.policy.agents.length){
    list.innerHTML='<div class="card muted">No extra agents provisioned yet. Create one on the left to generate a dedicated link, keyboard/mouse seat, and optional virtual monitor.</div>';
  } else {
    list.innerHTML=state.policy.agents.map(a=>{
      const url=state.base_url+a.secret_path;
      const seatBadge=a.input_seat?.enabled?`<span class="badge ok">Seat: ${a.input_seat.status} (ptr=${a.input_seat.master_pointer_id??'-'} kbd=${a.input_seat.master_keyboard_id??'-'})</span>`:`<span class="badge">Seat: off</span>`;
      const monBadge=a.virtual_monitor?.enabled?`<span class="badge ok">Monitor: ${a.virtual_monitor.status}</span>`:`<span class="badge">Monitor: off</span>`;
      return `<div class="card" style="margin-bottom:12px">
        <div class="row">
          <div><b>${a.name}</b> <span class="badge">${a.preset}</span> <span class="badge ${a.enabled?'ok':''}">${a.enabled?'ENABLED':'DISABLED'}</span></div>
          <div class="row">
            <button onclick="copyText('${url}')">Copy URL</button>
            <button onclick="toggleAgent('${a.id}')">${a.enabled?'Disable':'Enable'}</button>
            <button class="danger" onclick="deleteAgent('${a.id}')">Delete</button>
          </div>
        </div>
        <div class="urlbox">${url}</div>
        <div>${seatBadge}${monBadge}</div>
      </div>`;
    }).join('');
  }
}
function cycleTool(t){
  const p=currentPerms();
  const idx=LEVELS.indexOf(p.tools[t]||'full');
  p.tools[t]=LEVELS[(idx+1)%LEVELS.length];
  renderAll();
}
function syncScopeFromUI(){
  const p=currentPerms();
  p.max_fs_depth=Math.max(1,Math.min(12,parseInt(document.getElementById('maxDepth').value||'6',10)));
  p.default_browser_profile=document.getElementById('browserProfile').value;
  p.allow_sudo=document.getElementById('allowSudo').checked;
  p.allow_destructive=document.getElementById('allowDestructive').checked;
  p.allow_network_fetch=document.getElementById('allowNet').checked;
  p.allowed_paths=document.getElementById('allowedPaths').value.split('\n').map(s=>s.trim()).filter(Boolean);
  p.denied_paths=document.getElementById('deniedPaths').value.split('\n').map(s=>s.trim()).filter(Boolean);
}
async function applyPreset(preset){
  const r=await fetch('/api/admin/preset',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({preset})});
  const perms=await r.json();
  const sel=document.getElementById('permTarget').value;
  if(!sel || sel==='global') state.policy.global=perms;
  else { const a=state.policy.agents.find(x=>x.id===sel); if(a) a.permissions=perms; }
  renderAll();
}
async function savePolicy(){
  syncScopeFromUI();
  const r=await fetch('/api/admin/policy',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(state.policy)});
  if(r.ok){ state.policy=await r.json(); toast('Policy saved & hot-reloaded live!'); renderAll(); }
  else toast('Save failed');
}
async function createAgent(){
  const name=document.getElementById('newAgentName').value.trim();
  if(!name){ toast('Enter an agent name'); return; }
  const payload={
    name,
    preset:document.getElementById('newAgentPreset').value,
    enable_seat:document.getElementById('newAgentSeat').checked,
    enable_monitor:document.getElementById('newAgentMon').checked,
    mon_width:parseInt(document.getElementById('newMonW').value||'1920',10),
    mon_height:parseInt(document.getElementById('newMonH').value||'1080',10)
  };
  const r=await fetch('/api/admin/agents',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  if(r.ok){
    document.getElementById('newAgentName').value='';
    await loadState();
    toast('Agent provisioned & link generated!');
  } else toast('Failed to create agent');
}
async function toggleAgent(id){
  const a=state.policy.agents.find(x=>x.id===id);
  if(!a) return;
  a.enabled=!a.enabled;
  await savePolicy();
}
async function deleteAgent(id){
  if(!confirm('Delete agent '+id+' and tear down its virtual seat/monitor?')) return;
  const r=await fetch('/api/admin/agents/'+encodeURIComponent(id),{method:'DELETE'});
  if(r.ok){ await loadState(); toast('Agent deleted & resources cleaned up'); }
}
loadState();
</script>
</body>
</html>
"##;

fn is_local_admin_request(headers: &HeaderMap) -> bool {
    // Never allow access through Cloudflare Tunnel or reverse proxies
    for forbidden in [
        "cf-connecting-ip",
        "cf-ray",
        "x-forwarded-for",
        "x-real-ip",
        "forwarded",
    ] {
        if headers.contains_key(forbidden) {
            return false;
        }
    }
    if let Some(host) = headers.get("host").and_then(|v| v.to_str().ok()) {
        let h = host.to_lowercase();
        if !(h.starts_with("127.0.0.1") || h.starts_with("localhost") || h.starts_with("[::1]")) {
            return false;
        }
    }
    true
}

#[derive(Deserialize)]
struct CreateAgentReq {
    name: String,
    #[serde(default = "default_full")]
    preset: String,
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

pub async fn handle_admin_request(
    state: Arc<AppState>,
    req: Request<Body>,
    base_url: String,
    primary_url: String,
) -> Response {
    if !is_local_admin_request(req.headers()) {
        return (
            StatusCode::FORBIDDEN,
            "Admin UI/API is strictly localhost-only",
        )
            .into_response();
    }

    let path = req.uri().path().to_string();
    let method = req.method().clone();

    if path == "/ui" || path == "/ui/" {
        let mut resp = (StatusCode::OK, ADMIN_HTML).into_response();
        resp.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        return resp;
    }

    if path == "/api/admin/state" && method == Method::GET {
        return (
            StatusCode::OK,
            Json(json!({
                "version": env!("CARGO_PKG_VERSION"),
                "base_url": base_url,
                "primary_url": primary_url,
                "policy_path": state.policy.path().to_string_lossy(),
                "tools": ALL_TOOLS,
                "policy": state.policy.snapshot()
            })),
        )
            .into_response();
    }

    if path == "/api/admin/reload" && method == Method::POST {
        return match state.policy.reload() {
            Ok(cfg) => (StatusCode::OK, Json(cfg)).into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
                .into_response(),
        };
    }

    if path == "/api/admin/preset" && method == Method::POST {
        let Ok(bytes) = axum::body::to_bytes(req.into_body(), 64 * 1024).await else {
            return (StatusCode::BAD_REQUEST, "Invalid body").into_response();
        };
        let Ok(body) = serde_json::from_slice::<PresetReq>(&bytes) else {
            return (StatusCode::BAD_REQUEST, "Invalid JSON").into_response();
        };
        return (
            StatusCode::OK,
            Json(crate::policy::PermissionSet::from_preset(&body.preset)),
        )
            .into_response();
    }

    if path == "/api/admin/policy" && method == Method::PUT {
        let Ok(bytes) = axum::body::to_bytes(req.into_body(), 1024 * 1024).await else {
            return (StatusCode::BAD_REQUEST, "Invalid body").into_response();
        };
        let Ok(cfg) = serde_json::from_slice::<PolicyConfig>(&bytes) else {
            return (StatusCode::BAD_REQUEST, "Invalid policy JSON").into_response();
        };
        return match state.policy.save_config(cfg) {
            Ok(saved) => (StatusCode::OK, Json(saved)).into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
                .into_response(),
        };
    }

    if path == "/api/admin/agents" && method == Method::POST {
        let Ok(bytes) = axum::body::to_bytes(req.into_body(), 64 * 1024).await else {
            return (StatusCode::BAD_REQUEST, "Invalid body").into_response();
        };
        let Ok(body) = serde_json::from_slice::<CreateAgentReq>(&bytes) else {
            return (StatusCode::BAD_REQUEST, "Invalid JSON").into_response();
        };
        return match state.policy.create_agent(
            body.name,
            body.preset,
            body.enable_seat,
            body.enable_monitor,
            body.mon_width,
            body.mon_height,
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
        };
    }

    if let Some(agent_id) = path.strip_prefix("/api/admin/agents/") {
        if method == Method::DELETE && !agent_id.is_empty() {
            return match state.policy.delete_agent(agent_id) {
                Ok(true) => (StatusCode::OK, Json(json!({"deleted": true}))).into_response(),
                Ok(false) => {
                    (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response()
                }
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response(),
            };
        }
    }

    (StatusCode::NOT_FOUND, "Not Found").into_response()
}
