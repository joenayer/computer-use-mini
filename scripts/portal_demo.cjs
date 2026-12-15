// Build an offline walkthrough from the same files embedded in the desktop app.
// Only the generated page uses these examples. No mock routes ship in the binary.
const fs = require('node:fs');
const path = require('node:path');
const read = file => fs.readFileSync(path.join(__dirname,'..',file),'utf8').replaceAll('\r\n','\n');
const readUI = file => read('src/admin_ui/'+file);
const version = read('Cargo.toml').match(/^version = "([^"]+)"/m)[1];

function demoService(version, tools, apps) {
  const ago = minutes => new Date(Date.now() - minutes*60000).toISOString();
  const presets = {};
  for (const key of ['screen','readonly','browser','coder','full']) {
    const levels = Object.fromEntries(tools.map(name=>[name,['full','coder'].includes(key)?'full':'off']));
    const set = (level, names) => names.split(' ').forEach(name=>levels[name]=level);
    if (key === 'screen') set('read_only','desktop_observe');
    if (key === 'readonly') set('read_only','about_this_machine system_info fs_read fs_search fs_list browser_snapshot browser_inspect desktop_observe browser_tabs pty_manage batch');
    if (key === 'browser') {
      set('read_only','about_this_machine system_info');
      set('full','browser_tabs browser_snapshot browser_act browser_eval browser_inspect batch');
    }
    if (key === 'coder') {
      set('off','desktop_observe desktop_act desktop_clipboard desktop_advanced browser_act browser_eval');
      set('scoped','shell_exec pty_start pty_io pty_manage fs_write fs_edit');
    }
    presets[key] = {tools:levels, max_fs_depth:key==='readonly'?4:6, allowed_paths:[], denied_paths:[],
      allow_sudo:key==='full', allow_destructive:key==='full', allow_network_fetch:key!=='screen',
      default_browser_profile:key==='browser'?'agent':'auto'};
  }
  const local = 'http://127.0.0.1:8790';
  const state = {
    version,revision:'1',host:{os:'windows',arch:'x86_64',port:8790,pid:4210},tools,tool_defs:[],
    policy:{agents:[],global:structuredClone(presets.full),visual_indicators:{primary_name:'Agent 1',
      primary_color:'#e84a27',enabled:true,show_cursor:true,show_border:true,show_tab_groups:true,on_finish:'release'},
      auto_update:{enabled:false,check_interval_hours:24,channel:'stable'}},
    base_url:local,local_url:local,primary_url:local+'/example',is_public_https:false,tunnel_active:false,
    tunnel_providers:{cloudflared:false},cloudflared_install:{available:true,manual_url:'https://developers.cloudflare.com/tunnel/downloads/'},
    pending_handoffs:[],recent_activity:[],update:{},extension:{connected:false},protected:{paths:[],services:[]},metrics:{}
  };
  const audit = [], sessions = [], rollbacks = [], tabs = [];
  let serial = 0, starts = 0;
  const record = (action,details,minutes=0) => audit.unshift({ts:ago(minutes),action,details});
  function request(agent,tool,summary,minutes=0,latency=40) {
    const blocked = !agent.permissions.tools[tool] || agent.permissions.tools[tool] === 'off';
    state.recent_activity.unshift({agent_id:agent.id,ts:ago(minutes),tool,ok:!blocked && !summary.startsWith('error:'),
      latency_ms:blocked?0:latency,summary:blocked?`blocked: Policy blocked: tool '${tool}' is disabled (OFF)`:summary});
    state.recent_activity.length = Math.min(50,state.recent_activity.length);
  }
  function add(body,minutes=0) {
    const agent = {...body,enabled:true,id:'app-'+(++serial),secret_path:'/example-'+serial};
    state.policy.agents.push(agent);
    record('agent_created',{id:agent.id,name:agent.name,preset:agent.preset},minutes);
    return agent;
  }
  function address() {
    state.base_url = state.tunnel_active ? `https://cloud-${starts}.example.com` : state.policy.public_base_url || local;
    state.primary_url = state.base_url+'/example';
    state.is_public_https = state.base_url.startsWith('https://');
  }
  function seed() {
    state.tunnel_providers.cloudflared = state.tunnel_active = true;
    starts++;
    address();
    const [gemini,grok,muse,instinct,claude] = ['gemini','grok-bot','muse','instinct','claude-code'].map((id,i)=>{
      const app = apps.find(a=>a.id===id);
      const preset = ['browser','screen','readonly','screen','coder'][i];
      return add({app_id:id,name:app.name,color:app.color,use_remote:app.remote,preset,permissions:structuredClone(presets[preset])},100-i*5);
    });
    state.extension = {connected:true,version,connected_since:ago(110),agent_windows:1};
    state.metrics.active_ptys = 1;
    state.extension_dir = 'C:\\Demo\\extension';
    state.policy_path = 'C:\\Demo\\policy.json';
    sessions.push({session_id:'terminal-1',command:'npm run dev',pid:5420,uptime_secs:1500,buffer_bytes:860,alive:true});
    tabs.push({title:'Release notes',url:'https://docs.example.com/releases',window_id:1,active:true},
      {title:'Project plan',url:'https://example.com/plan',window_id:1,active:false,status:'Open'});
    rollbacks.push({id:'copy-1',paths:['C:\\Demo\\notes.txt'],created_at:ago(18),bytes:2800});
    request(claude,'pty_start','start npm',25,38);
    request(gemini,'browser_tabs','list',21,53);
    request(claude,'fs_edit','C:\\Demo\\notes.txt',18,26);
    request(muse,'fs_read','error: File not found',14,18);
    request(instinct,'desktop_observe','windows',10,89);
    request(claude,'fs_search','content in C:\\Demo',7,113);
    request(grok,'desktop_act','click',4);
    request(gemini,'browser_snapshot','semantic',1,72);
    record('agent_secret_rotated',{id:gemini.id,name:gemini.name},60);
    record('shell_exec_blocked',{reason:'A protected action needs confirmation.'},37);
    muse.enabled = false;
    record('agent_updated',{id:muse.id,name:muse.name,enabled:false},11);
  }
  async function api(input,method='GET',body) {
    const [route,query] = input.split('?');
    const s=state, p=s.policy;
    if (route==='/state') return structuredClone(s);
    if (route==='/preset') return structuredClone(presets[body.preset]);
    if (route==='/agents') return {agent:structuredClone(add(body))};
    if (route==='/handoff/resolve') {
      const item=s.pending_handoffs.find(h=>h.id===body.id);
      if (!item) throw Object.assign(Error('This request is no longer waiting.'),{status:404});
      s.pending_handoffs=s.pending_handoffs.filter(h=>h!==item);
      const agent=p.agents.find(a=>a.id===item.agent_id);
      if (agent) request(agent,'browser_act',body.approved?'ask_user resolved':'ask_user cancelled',0,Date.now()-Date.parse(item.created_at));
      return {ok:true,resolved:true,id:body.id,approved:body.approved};
    }
    if (route.startsWith('/agents/')) {
      const agent=p.agents.find(a=>a.id===route.split('/')[2]);
      if (method==='DELETE') {
        s.pending_handoffs=s.pending_handoffs.filter(h=>h.agent_id!==agent.id);
        p.agents=p.agents.filter(a=>a!==agent);
        record('agent_deleted',{id:agent.id});
      } else {
        if (method==='PATCH') Object.assign(agent,body);
        if (method==='POST') agent.secret_path='/replaced-'+(++serial);
        const {id,name,enabled} = agent;
        record(method==='PATCH'?'agent_updated':'agent_secret_rotated',{id,name,enabled});
      }
      return {agent:structuredClone(agent)};
    }
    if (route==='/tunnel/install') s.tunnel_providers.cloudflared=true;
    else if (route==='/tunnel/start') { s.tunnel_active=true; starts++; }
    else if (route==='/tunnel/stop') s.tunnel_active=false;
    else if (route==='/policy') s.policy=structuredClone(body);
    else if (route==='/test-link') return {ok:true,latency_ms:38};
    else if (route==='/mcp-config') return {url:fullUrl(),config_json:{example:true}};
    else if (route==='/audit') {
      const q=(new URLSearchParams(query).get('q')||'').trim().toLowerCase();
      return {entries:structuredClone(audit.filter(e=>JSON.stringify(e).toLowerCase().includes(q)).slice(0,100)),path:'C:\\Demo\\audit.jsonl'};
    } else if (route==='/ptys') return {sessions:structuredClone(sessions)};
    else if (route==='/browser-tabs') return {transport:s.extension.connected?'extension':'none',tabs:structuredClone(tabs)};
    else if (route==='/rollbacks') return {rollbacks:structuredClone(rollbacks)};
    else if (route==='/doctor') return {checks:[
      {name:'port',ok:true,detail:'The app is running on this computer.'},
      {name:'extension',ok:s.extension.connected,detail:s.extension.connected?'Chrome is connected.':'Open Settings → Connections to check the extension.'},
      {name:'tunnel',ok:s.is_public_https,detail:s.is_public_https?'A cloud address is set.':'Only apps on this computer can connect.'},
      {name:'policy',ok:true,detail:'The saved access rules are available.'}
    ]};
    else if (route.startsWith('/ptys/') && method==='DELETE') {
      sessions.splice(0,1);
      s.metrics.active_ptys = sessions.length;
      record('pty_kill',{session_id:'terminal-1'});
    } else if (route.startsWith('/rollbacks/') && method==='POST') {
      const copy=rollbacks.shift();
      if (copy) record('fs_rollback',{rollback_id:copy.id,restored:copy.paths});
    } else if (route==='/update/check') return s.update={state:'up_to_date',last_checked_at:ago(0)};
    else if (!['/reload','/reload-extension'].includes(route)) throw Error('This action is available in the installed app.');
    address();
    return structuredClone(s.policy);
  }
  function sampleQuestion() {
    state.pending_handoffs.push({agent_id:state.policy.agents[0].id,id:'question-1',created_at:ago(0),
      tab_id:'project-tab',url:'https://example.com/plan',age_ms:0,timeout_ms:120000,
      message:'May I open the project plan in a new tab?'});
  }
  return {api,seed,request,sampleQuestion};
}

function installDemo(start) {
  if (start !== 'setup') demo.seed();
  if (start === 'desk' || start === 'console') demo.sampleQuestion();
  document.addEventListener('click',async event=>{
    const button = event.target.closest('button[data-demo]');
    if (!button || busy) return;
    if (button.dataset.demo==='samples') {
      const candidates=P.agents.filter(a=>a.enabled && (!a.use_remote || S.is_public_https));
      if (!candidates.length) {
        toast('Connect or resume an agent to try a request.');
        return;
      }
      showDialog('Try a sample request',`<div class="stack">
        <p>See how the agent’s permissions affect the result. This example runs entirely in the demo.</p>
        <label>Agent<select id="demo-agent">${utilityOptions(candidates.map(a=>[a.id,a.name]),utilityFilters.agent)}</select></label>
        <label>Request<select id="demo-tool"><option value="desktop_observe">List open windows</option><option value="browser_snapshot">Read a web page</option><option value="fs_read">Read a missing file</option></select></label>
        <div class="row end">${btn('close','Cancel')}<button class="btn primary" data-demo="run">Show result</button></div>
      </div>`);
      return;
    }
    const agent = agentById(byId('demo-agent').value);
    const tool = byId('demo-tool').value;
    demo.request(agent,tool,{desktop_observe:'windows',browser_snapshot:'semantic',fs_read:'error: File not found'}[tool]);
    utilitiesOpenActivity();
    go('activity');
    await refresh();
    openActivityEvent(0);
  });
  return refresh().then(()=>{
    if (start==='activity' || start==='settings') go(start);
    if (start==='console') { compact=true; go('desk'); }
  });
}

function buildDemo(start='activity') {
  if (!['setup','desk','activity','console','settings'].includes(start)) throw Error('Unknown demo screen');
  const tools = read('src/policy/mod.rs').split('pub const ALL_TOOLS')[1].split('];')[0].match(/"[a-z_]+"/g).map(s=>JSON.parse(s));
  const code = `const demo = (${demoService})(${JSON.stringify(version)},${JSON.stringify(tools)},APPS);\nconst api = demo.api;`;
  const html = readUI('ui.html').replace('__MINI_MCP_VERSION__',version)
    .replace(/\/\* (\w+\.(?:js|css)) \*\//g,(_,file)=>readUI(file))
    .replace('<link rel="icon" href="/favicon.ico">',`<meta http-equiv="Content-Security-Policy" content="connect-src 'none'; form-action 'none'; object-src 'none'">`)
    .replace(/async function api\([\s\S]+?\n\}/,()=>code)
    .replace(/async function writeClipboardText\([\s\S]+?\n\}/, "async function writeClipboardText(){ toast('Demo only. Nothing was copied.'); return false; }")
    .replace(/async function copyText\([\s\S]+?\n\}/, "async function copyText(){ toast('Demo only. Nothing was copied.'); }")
    .replaceAll('localStorage.', 'demoStorage.')
    .replace("'use strict';","'use strict';\nconst demoStorage = {getItem:()=>null,setItem:()=>{}};")
    .replace('This computer responded (','Demo response (')
    .replace('Running on this computer','Demo · No live connection')
    .replace('</style>',`main.wrap{min-height:0}.demo-note{display:flex;justify-content:center;gap:8px;align-items:center;flex-wrap:wrap;background:var(--soft);color:var(--muted);font-size:12px;padding:6px 10px}.demo-note button{color:var(--accent);text-decoration:underline;text-underline-offset:3px;font-weight:600;padding:3px 0}</style>`)
    .replace('<body>','<body><div class="demo-note">Demo only · Sample data <button data-demo="samples">Try a request</button></div>')
    .replace(/\nrefresh\(\);\n(?:startPolling|setInterval)\(/,m=>`\nconst demoReady = (${installDemo})('${start}');\n${m.includes('startPolling')?'startPolling(':'setInterval('}`);
  if (!html.includes('const demoReady') || html.includes('/api/admin') || html.includes('navigator.clipboard')) throw Error('Demo no longer matches the portal');
  return html;
}

module.exports = {buildDemo,demoService};
if (require.main===module) {
  const out = path.join(__dirname,'../dist/portal');
  fs.mkdirSync(out,{recursive:true});
  for (const view of ['activity','desk','setup','console','settings']) fs.writeFileSync(path.join(out,view+'.html'),buildDemo(view));
  console.log('Open dist/portal/activity.html to try the offline demo.');
}
