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
  .pill.ok{background:#0b352a;color:#34d399;border-color:#16654e}
  .pill.warn{background:#382a10;color:#fbbf24;border-color:#6b4e18}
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
    <span class="pill" id="verPill">v__MINI_MCP_VERSION__</span>
    <span class="pill">Localhost Control Center</span>
    <span class="pill warn" id="extPill">Extension: Disconnected (load extension/ unpacked)</span>
  </div>
  <div class="tabs">
    <button class="tab active" data-action="show-tab" data-tab="tools">Tools &amp; Permissions</button>
    <button class="tab" data-action="show-tab" data-tab="scope">Scope &amp; Depth</button>
    <button class="tab" data-action="show-tab" data-tab="agents">Agents &amp; Virtual Seats</button>
  </div>
  <div class="row">
    <button class="primary" data-action="save-policy">Save &amp; Hot-Reload</button>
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
        <select id="permTarget"></select>
        <button data-action="apply-preset" data-preset="full">All Full</button>
        <button data-action="apply-preset" data-preset="coder">Coder</button>
        <button data-action="apply-preset" data-preset="browser">Browser</button>
        <button data-action="apply-preset" data-preset="readonly">Read-Only</button>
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
        <input type="number" id="maxDepth" min="1" max="12" style="width:110px" />
      </div>
      <div class="field">
        <label>Default Browser Profile</label>
        <select id="browserProfile">
          <option value="auto">auto (user Chrome if open, else agent)</option>
          <option value="agent">agent (isolated persistent Chromium)</option>
          <option value="user">user (logged-in Chrome via DevToolsActivePort)</option>
        </select>
      </div>
      <label class="inline-check"><input type="checkbox" id="allowSudo" /> Allow audited <code>sudo</code> in <code>shell_exec</code></label>
      <label class="inline-check"><input type="checkbox" id="allowDestructive" /> Allow explicit <code>confirm_destructive=true</code> overrides</label>
      <label class="inline-check"><input type="checkbox" id="allowNet" /> Allow outbound URL fetch (<code>fs_read(url)</code> &amp; <code>fast_fetch</code>)</label>
      <div class="field" style="margin-top:14px">
        <label>Allowed Paths (one prefix per line; empty = unrestricted outside protected OS dirs)</label>
        <textarea id="allowedPaths" placeholder="/path/to/workspace&#10;/tmp"></textarea>
      </div>
      <div class="field">
        <label>Denied Paths (additional blocked prefixes, one per line)</label>
        <textarea id="deniedPaths" placeholder="/path/to/workspace/.ssh&#10;/path/to/workspace/secrets"></textarea>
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
        <button class="primary" style="width:100%" data-action="create-agent">Create Agent &amp; Generate Link</button>
      </div>

      <div>
        <div class="card" style="margin-bottom:12px">
          <div class="row"><h3>Primary Capability URL</h3><button data-action="copy-primary">Copy Link</button></div>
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
let state = { policy: null, base_url: '', primary_url: '', tools: [], extension: null };

function esc(s){
  return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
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
function renderExtPill(){
  const el=document.getElementById('extPill');
  if(!el) return;
  const ext=state.extension||{};
  if(ext.connected){
    const browser=ext.browser||'Chrome';
    const wins=Number(ext.agent_windows||0);
    const label=wins===1?'1 window':`${wins} windows`;
    el.className='pill ok';
    el.innerHTML=`Extension: Connected (${esc(browser)} · ${esc(label)})`;
  } else {
    el.className='pill warn';
    el.innerHTML=esc('Extension: Disconnected (load extension/ unpacked)');
  }
}
async function refreshExtStatus(){
  try{
    const r=await fetch('/api/admin/state');
    if(!r.ok) return;
    const d=await r.json();
    state.extension=d.extension||null;
    renderExtPill();
  }catch(_){}
}
async function loadState(){
  const r=await fetch('/api/admin/state');
  state=await r.json();
  document.getElementById('verPill').textContent='v'+state.version;
  document.getElementById('primaryUrlBox').textContent=state.primary_url;
  renderExtPill();
  renderTargetSelect();
  renderAll();
}
function renderTargetSelect(){
  const sel=document.getElementById('permTarget');
  const prev=sel.value||'global';
  sel.innerHTML='<option value="global">Global (Primary)</option>' + state.policy.agents.map(a=>`<option value="${esc(a.id)}">${esc(a.name)} (${esc(a.id)})</option>`).join('');
  sel.value=[...sel.options].some(o=>o.value===prev)?prev:'global';
}
function renderAll(){
  const p=currentPerms();
  const sel=document.getElementById('permTarget');
  document.getElementById('scopeTargetName').textContent=sel.options[sel.selectedIndex]?.text||'Global (Primary)';
  document.getElementById('toolGrid').innerHTML=state.tools.map(t=>{
    const rawLvl=p.tools[t]||'full';
    const lvl=LEVELS.includes(rawLvl)?rawLvl:'full';
    return `<div class="card row"><div><b>${esc(t)}</b></div><div class="lvl lvl-${esc(lvl)}" data-action="cycle-tool" data-id="${esc(t)}">${esc(LABELS[lvl]||lvl)}</div></div>`;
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
      const seatBadge=a.input_seat?.enabled?`<span class="badge ok">Seat: ${esc(a.input_seat.status)} (ptr=${esc(a.input_seat.master_pointer_id??'-')} kbd=${esc(a.input_seat.master_keyboard_id??'-')})</span>`:`<span class="badge">Seat: off</span>`;
      const monBadge=a.virtual_monitor?.enabled?`<span class="badge ok">Monitor: ${esc(a.virtual_monitor.status)}</span>`:`<span class="badge">Monitor: off</span>`;
      return `<div class="card" style="margin-bottom:12px">
        <div class="row">
          <div><b>${esc(a.name)}</b> <span class="badge">${esc(a.preset)}</span> <span class="badge ${a.enabled?'ok':''}">${a.enabled?'ENABLED':'DISABLED'}</span></div>
          <div class="row">
            <button data-action="copy-url" data-url="${esc(url)}">Copy URL</button>
            <button data-action="toggle-agent" data-id="${esc(a.id)}">${a.enabled?'Disable':'Enable'}</button>
            <button class="danger" data-action="delete-agent" data-id="${esc(a.id)}">Delete</button>
          </div>
        </div>
        <div class="urlbox">${esc(url)}</div>
        <div>${seatBadge}${monBadge}</div>
      </div>`;
    }).join('');
  }
}
document.addEventListener('click',e=>{
  const el=e.target.closest('[data-action]');
  if(!el) return;
  const act=el.dataset.action;
  if(act==='show-tab') showTab(el.dataset.tab,el);
  else if(act==='save-policy') savePolicy();
  else if(act==='apply-preset') applyPreset(el.dataset.preset);
  else if(act==='create-agent') createAgent();
  else if(act==='copy-primary') copyText(state.primary_url);
  else if(act==='cycle-tool') cycleTool(el.dataset.id);
  else if(act==='copy-url') copyText(el.dataset.url);
  else if(act==='toggle-agent') toggleAgent(el.dataset.id);
  else if(act==='delete-agent') deleteAgent(el.dataset.id);
});
document.getElementById('permTarget').addEventListener('change',renderAll);
['maxDepth','browserProfile','allowSudo','allowDestructive','allowNet','allowedPaths','deniedPaths'].forEach(id=>{
  document.getElementById(id).addEventListener('change',syncScopeFromUI);
});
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
  else toast('Failed to delete agent');
}
loadState();
setInterval(refreshExtStatus,5000);
</script>
</body>
</html>
"##;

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
        return with_admin_security_headers(
            (
                StatusCode::OK,
                Json(json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "base_url": base_url,
                    "primary_url": primary_url,
                    "policy_path": state.policy.path().to_string_lossy(),
                    "tools": ALL_TOOLS,
                    "policy": state.policy.snapshot(),
                    "extension": state.ext_bridge.status()
                })),
            )
                .into_response(),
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
            match state.policy.create_agent(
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
