let guide, link;
const customApp = {id:'custom', name:'Custom app', color:'#e84a27', remote:true, setup_mode:'url',
  instructions:'Open your app’s settings and add a new connection or tool link. Paste the full link into the server URL field and save.'};
function startGuide() {
  guide = {step:0,group:0,query:'',app:null};
}
function guideView() {
  const {step,app} = guide;
  const appName = app===customApp ? 'your app' : app?.name;
  const titles = ['Choose an app','Connect this computer','Set access', 'Add the link to '+(appName || 'your app')];
  const content = [directoryView,routeView,accessView,linkView][step]();
  return `<section class="guide">
    <div class="guide-nav split"><ol class="steps" aria-label="Setup progress">
      ${['App','Connection','Access','Link'].map((name,i)=>`<li ${step===i?'aria-current="step"':''} class="${i<step?'done':''}"><span>${i<step?icon('check'):i+1}</span>${name}</li>`).join('')}
    </ol>${step===3?'':btn('desk','Go to Desk','plain small')}</div>
    <div class="guide-body ${step===0?'directory':''}">
      <div class="guide-heading">
        <div>
          ${step===1 || step===2 ? btn('guide-back',icon('back')+'Back','plain small'):''}
          <h1>${esc(titles[step])}</h1>
          ${step===0?'<p>Pick the app you want to connect. You’ll choose what it can do before you give it a private link.</p>':''}
          ${step===1?routeDiagram():''}
        </div>
        ${step<2?guideCable:''}
      </div>
      ${content}
    </div></section>`;
}
function directoryView() {
  return `<div class="finder split">
    <div class="tabs">${['Cloud apps','Workspaces','Coding tools'].map((name,i)=>btn('group',name,'plain',`data-index="${i}" aria-pressed="${!guide.query && guide.group===i}"`)).join('')}</div>
    <label class="search">${icon('search')}<input type="search" id="app-filter" placeholder="Find an app…" aria-label="Find an app" value="${esc(guide.query)}" autocomplete="off"></label>
  </div>
  <div id="results">${directoryResults()}</div>
  <div class="other split"><span class="muted">Using a different app that supports MCP?</span>${btn('choose','Add a custom app '+icon('arrow'),'plain','data-id="custom"')}</div>`;
}
function directoryResults() {
  const term = guide.query.trim().toLowerCase();
  const apps = APPS.filter(a=>term ? (a.name+' '+a.aliases).toLowerCase().includes(term) : a.group===guide.group);
  return apps.length ? `<div class="app-grid">${apps.map(app =>
    btn('choose',logo(app)+`<span>${esc(app.name)}</span>`+icon('next'),'app-item',`data-id="${app.id}" style="--agent:${app.color}"`)).join('')}</div>` :
    '<p class="empty" role="status">No matching apps. Try another name or add a custom app.</p>';
}
document.addEventListener('input',e=>{
  if (e.target.id !== 'app-filter') return;
  guide.query = e.target.value;
  setHtml(byId('results'), directoryResults());
  document.querySelectorAll('[data-action="group"]').forEach(b=>b.setAttribute('aria-pressed',!guide.query && +b.dataset.index===guide.group));
});
function routeDiagram() {
  const cloud = S.tunnel_active ? 'Cloudflare Quick Tunnel' : S.is_public_https ? 'Custom URL' : 'Cloud connection';
  const appName = esc(guide.app.name);
  const description = guide.remote ? `${appName} reaches this computer via ${cloud}` : `${appName} runs on this computer`;
  return `<div class="route-diagram" role="img" aria-label="${description}" style="--agent:${safeColor(guide.app.color)}">
    ${logo(guide.app)}<strong>${appName}</strong>
    ${guide.remote?`${icon('arrow')}<span>${cloud}</span>`:''}
    ${icon('arrow')}<span>This computer</span>
  </div>`;
}
function routeView() {
  const {app,remote} = guide;
  return `<div class="stack">
    ${app.note ? `<p class="muted">${esc(app.note)}</p>`:''}
    ${!app.remote || app===customApp ? `<p>Choose where your agent runs.</p>
    <div class="segment">${['On this computer','Through the cloud'].map((name,i)=>
      btn('route',name,'plain small',`data-remote="${i}" aria-pressed="${remote===Boolean(i)}"`)).join('')}</div>` : ''}
    ${remote ? '<p>Your agent needs an internet address to reach this computer.</p>'+connections(true) :
      `<p>Use a local link when your agent runs on this computer.</p>${btn('to-access','Choose access '+icon('arrow'),'primary')}`}
  </div>`;
}
function external(href,label) {
  return `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(label)} ↗</a>`;
}
function connections(inGuide, inSettings=false) {
  const cf = S.cloudflared_install;
  const found = S.tunnel_providers.cloudflared;
  const ready = S.is_public_https;
  const group = inGuide ? 'guide-method' : inSettings ? 'settings-method' : 'desk-method';
  const setup = cf.in_progress ? `<p>Installing Cloudflare Tunnel…</p>${btn('detect','Check again')}` :
    found ? btn('start-tunnel','Start Quick Tunnel',ready?'':'primary') :
    `<div class="stack"><div><strong>Install Cloudflare Tunnel first</strong>
      <p>${cf.available ? 'Select Install Cloudflare Tunnel. When it finishes, select Start Quick Tunnel.' : 'Open Download options and follow Cloudflare’s steps for this computer. Then select Check again and Start Quick Tunnel.'}</p></div>
      <div class="row">${cf.available ? btn('install','Install Cloudflare Tunnel','primary'):''}
        ${btn('detect','Check again','small')}${external(cf.manual_url,'Download options')}</div></div>`;
  return `<div class="stack connection-panel">
    ${ready ? `<div><h2>${S.tunnel_active?'Quick Tunnel is running':'Your cloud address'}</h2>
      <p class="address">${esc(S.base_url)}</p>
      <small>${S.tunnel_active?'Keep the tunnel running while your app uses it. Stop the tunnel to use a custom URL. Starting a new tunnel changes the address, so update your app with a fresh link.':'Use this address if it already points to computer-use-mini on this computer.'}</small></div>
      <div class="row">${inGuide?btn('to-access','Choose access '+icon('arrow'),'primary'):''}
      ${S.tunnel_active?btn('stop-tunnel','Stop tunnel','danger'):''}</div>`:
      `<details name="${group}" class="method" open><summary>Cloudflare Quick Tunnel</summary>
        <div class="stack"><div><p>Get a temporary internet address without a Cloudflare account. The address changes each time you start a tunnel.</p>
        <small>Anyone with a full agent link can use the tools you allow on that link.</small></div>${setup}</div></details>`}
    ${S.tunnel_active?'':`<details name="${group}" class="method custom-url"><summary>${ready?'Change cloud address':'Custom URL'}</summary>
      <div class="stack"><label>Public address<input type="url" data-address autocomplete="off" spellcheck="false" value="${esc(P.public_base_url||'')}" placeholder="https://mini.example.com"></label>
        <small>Enter the HTTPS address you already set up to forward to ${esc(S.local_url)}. ${inGuide?'Save it, then choose access to create this app’s private link. ':''}All cloud apps share the address, and each app gets its own private link.</small>
        <p role="alert" class="address-error bad" hidden></p>
        <div class="row">${btn('save-address','Save address','primary')}${P.public_base_url?btn('clear-address','Clear address','plain'):''}</div>
      </div></details>`}
    ${ready && !S.tunnel_active ? `<details name="${group}"><summary>Try a temporary Cloudflare tunnel</summary><p>While it runs, new cloud links will use the temporary address.</p>${setup}</details>`:''}
    ${!S.tunnel_active ? `<details><summary>Connection details</summary>
      <p>Local server · ${esc(S.local_url)}</p><p>Cloudflare Tunnel · ${found?'Installed':'Not detected'}</p>
      <p>Tailscale · ${S.tunnel_providers.tailscale?'Installed':'Not detected'}<br>ngrok · ${S.tunnel_providers.ngrok?'Installed':'Not detected'}</p>
      ${external('https://developers.cloudflare.com/tunnel/get-started/','Set up a permanent Cloudflare Tunnel')}</details>`:''}
    <p role="status" class="connection-state" hidden></p>
  </div>`;
}
function accessView() {
  return `<div class="stack"><p>Name this connection and choose an access preset. Open <strong>Choose individual tools</strong> to review or change what’s allowed.</p>
    ${identityFields(guide,guide.app)}
    <div id="permission-fields">${permissionFields(edit.permissions,edit.custom?'custom':edit.preset)}</div>
    ${linuxFields()}${btn('create','Create private link '+icon('arrow'),'primary')}</div>`;
}
function linkActivity(snapshot) {
  const item = snapshot.recent_activity.find(entry=>entry.agent_id===link.agent.id);
  return item ? 'Last request from this agent · '+utilityLogStatus(item)[1]+' · '+activityTitle(item)+' · '+utilityTime(item.ts)
              : 'No recent requests from this agent.';
}
function inferSetupMode(app) {
  if (!app || app === customApp) return 'url';
  if (app.setup_mode) return app.setup_mode;
  const inst = (app.instructions || '').toLowerCase();
  if (/\bmcp add\b/.test(inst)) return 'cli';
  if (/\bconfig file\b|\bsettings file\b|\braw config\b|\bconfiguration\b/.test(inst)) return 'json';
  return 'url';
}
function plainInstructions(app) {
  const raw = app?.instructions || customApp.instructions;
  return raw
    .replace(/\ba custom MCP server or connector\b/gi, 'a new connection or connector')
    .replace(/\bcustom MCP server\b/gi, 'connection')
    .replace(/\bStreamable HTTP\b/gi, 'HTTP');
}
function linkFormExample(route,open) {
  return `<details class="link-example" ${open?'open':''}>
    <summary>See an example setup form</summary>
    <figure>
      <figcaption>Use Copy URL above to paste the complete link. Your app may use different field names.</figcaption>
      <dl>
        <dt>Name</dt><dd>My computer</dd>
        <dt>Connection type</dt><dd>HTTP</dd>
        <dt>Server URL</dt><dd class="link-example-url"><code>${esc(route?S.base_url:S.local_url)}/••••••••</code></dd>
      </dl>
    </figure>
  </details>`;
}
function linkView(inDialog = false) {
  const a = link.agent;
  const route = link.remote;
  const app = appFor(a);
  const mode = inferSetupMode(app);
  const defaultClient = app?.config_client || (app?.id === 'vs-code' ? 'vscode' : app?.id === 'grok-build' ? 'cursor' : app?.id === 'antigravity-cli' ? 'gemini' : 'claude');
  const tag = route ? 'Cloud link' : 'Local link';
  const canUse = a.enabled && (!route || S.is_public_https);
  const hasBrowserAccess = ['browser_tabs','browser_snapshot','browser_act','browser_eval','browser_inspect']
    .some(name => effectiveLevel(name, a.permissions?.tools?.[name]) !== 'off');
  return `<div class="stack" id="link-view">
    <div class="row">${logo(app)}<div><strong dir="auto" title="${esc(a.name)}">${esc(a.name)}</strong><small>${formatCount(accessCount(a))} ${accessCount(a)===1?"tool":"tools"} on · ${tag}</small></div></div>
    ${!canUse ? (!a.enabled ? '<p>Resume this agent before using its link.</p>' :
    `<p>Set up a cloud address to use this link.</p>${btn('connection','Set up connection','primary')}`) :
    `<div class="stack">
      <div class="masked"><span id="url-value">${esc(route?S.base_url:S.local_url)}/••••••••</span>${btn('reveal','Show','plain small')}</div>
      <small>Keep the full link private. It grants access to the tools you selected.</small>
      <div class="row">${btn('copy-link',icon('copy')+'Copy URL','primary')}${btn('test','Test link')}</div>
      <div role="status" id="link-result"></div>
      <div class="instructions"><h2>Connect and check your app</h2>
        <ol class="link-steps">
          <li>Select <strong>Copy URL</strong> to copy the full private link.</li>
          <li>${esc(plainInstructions(app))}</li>
          <li>Try asking your app: <strong>“What’s running on my computer?”</strong> — you’ll see the request appear below.</li>
        </ol>
        ${app?.help?external(app.help,'App help'):''}
      </div>
      ${mode === 'url' ? linkFormExample(route,!app) : ''}
      <div class="split"><small id="link-activity" role="status">${esc(linkActivity(S))}</small>
        ${btn('history','View activity','plain small',`data-id="${esc(a.id)}"`)}</div>
      ${mode === 'json' ? `<details><summary>Configuration files</summary>
        <div class="row"><label>Format<select id="client">${utilityOptions([['claude','Claude'],['vscode','VS Code'],['cursor','Grok Build / Cursor'],['gemini','Gemini CLI']], defaultClient)}</select></label>
        ${btn('copy-config','Copy configuration')}</div><small>The configuration contains your private link.</small></details>` : ''}
    </div>`}
    ${inDialog && (!route || !app?.remote) ? btn('swap-link',route?'Use local link':'Use cloud link','plain small') : ''}
    ${!inDialog && !S.extension?.connected && hasBrowserAccess ? `<div class="split"><small class="muted">Want this app to use your signed-in Chrome tabs?</small>${btn('desk-settings','Set up Chrome','small','data-section="connections"')}</div>` : ''}
    ${inDialog ? '' : btn('desk','Finish setup','primary')}
    </div>`;
}
function openLink(a) {
  link = {agent:a,remote:a.use_remote ?? appFor(a)?.remote ?? S.is_public_https};
  showDialog('Agent link',linkView(true));
}
function fullUrl() {
  const a = link.agent;
  const path = a.id === 'primary' ? S.primary_url.slice(S.base_url.length) : a.secret_path;
  return (link.remote ? S.base_url : S.local_url)+path;
}
async function currentLink() {
  const snapshot = await api('/state');
  const a = link.agent;
  if ((link.remote && (snapshot.base_url!==S.base_url || !snapshot.is_public_https)) ||
      (a.id==='primary' ? snapshot.primary_url!==S.primary_url :
       !snapshot.policy.agents.some(item=>item.id===a.id && item.enabled && item.secret_path===a.secret_path))) {
    throw Error('The link changed. Reopen it from Desk.');
  }
  return fullUrl();
}
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('Copied to clipboard.');
  } catch {
    showDialog('Copy manually',`<label>Select and copy this private value<textarea readonly rows="5" id="manual-copy">${esc(text)}</textarea></label>`);
    byId('manual-copy').select();
  }
}
async function testLink() {
  const out = byId('link-result');
  out.textContent = 'Checking the link…';
  try {
    const result = await api('/test-link','POST',{url:await currentLink()});
    out.textContent = result.ok ? `This computer responded (${formatDuration(result.latency_ms)}). Follow the steps below to check that your app can connect.` :
      'The link did not respond. Check the address and try again in a few seconds.';
    out.className = result.ok?'good':'bad';
  } catch (err) { out.textContent = err.message; out.className='bad'; }
}
async function createAgent() {
  const data = {...readIdentity(),permissions:readPermissions(),app_id:guide.app.id,
    use_remote:guide.remote,preset:edit.preset};
  if (byId('seat')) {
    for (const field of ['width','height']) {
      if (!byId(field).checkValidity()) throw Error('Check the virtual screen dimensions.');
    }
    Object.assign(data,{enable_seat:byId('seat').checked,enable_monitor:byId('monitor').checked,
      mon_width:byId('width').valueAsNumber,mon_height:byId('height').valueAsNumber});
  }
  if (data.use_remote) {
    const snapshot = await api('/state');
    if (!snapshot.is_public_https || snapshot.base_url !== S.base_url) {
      Object.assign(guide,{name:data.name,color:data.color});
      Object.assign(edit,{permissions:data.permissions,custom:byId('preset').value==='custom'});
      guide.step=1;
      await refresh();
      throw Error('The cloud address changed. Check the connection first.');
    }
  }
  const created = await api('/agents','POST',data);
  link = {agent:created.agent,remote:guide.remote};
  guide.step = 3;
  go('guide');
  await refresh();
}
function customOrigin(value) {
  const raw = value.trim();
  let url;
  let path;
  try {
    url = new URL(raw.includes('://') ? raw : 'https://'+raw);
    path = decodeURIComponent(url.pathname);
  } catch {}
  const privatePaths = [S.primary_url?.slice(S.base_url.length), ...P.agents.map(a=>a.secret_path)];
  const includesPrivatePath = path && (
    /\/mcp-[\da-f]{48,}(?:\/|$)/i.test(path) ||
    privatePaths.some(secret=>secret && (path.endsWith(secret) || path.includes(secret+'/')))
  );
  if (!url || !path || /[\s\\?#]/.test(raw) || url.protocol!=='https:' || !url.hostname ||
      url.username || url.password || includesPrivatePath) {
    throw Error('Enter the HTTPS address of your forwarding service, such as https://mini.example.com. Leave out the private part of the link.');
  }
  return url.origin+url.pathname.replace(/\/+$/,'');
}
async function updateConnection(action,b) {
  const panel = b.closest('.connection-panel');
  const savingAddress = action==='save-address' || action==='clear-address';
  const output = panel.querySelector(savingAddress ? '.address-error' : '.connection-state');
  const inModal = modal.open;
  output.hidden = false;
  output.textContent = '';
  output.classList.remove('bad');
  try {
    if (action==='install') {
      const terms = S.host.os==='windows'?' Installing accepts the WinGet source and package terms.':' Homebrew will install cloudflared.';
      if (!await confirmAction('Install Cloudflare Tunnel?', 'This adds Cloudflare’s connection app to this computer.'+terms,'Install')) return;
      output.textContent = 'Installing Cloudflare Tunnel…';
      await api('/tunnel/install','POST',undefined,{'X-Mini-Install':'cloudflared'});
    } else if (action==='start-tunnel') {
      if (!await confirmAction('Start a temporary tunnel?','Cloudflare will make this service reachable online. Existing agent links, including the primary link, can work through the new address. Keep full links private.','Start tunnel')) return;
      output.textContent = 'Waiting for Cloudflare to give this computer an address…';
      await api('/tunnel/start','POST');
    } else if (action==='stop-tunnel') {
      if (!await confirmAction('Stop the tunnel?', 'Apps using this address will lose access. Starting again creates a different address.', 'Stop tunnel')) return;
      await api('/tunnel/stop','POST');
    } else if (savingAddress) {
      const address = panel.querySelector('[data-address]');
      const origin = action==='save-address' ? customOrigin(address.value) : null;
      await savePolicy({...P,public_base_url:origin});
      if (inModal && modal.open) showDialog('Connection',connections(false));
      return;
    }
    await refresh();
    if (inModal && modal.open) showDialog('Connection',connections(false));
  } catch (err) {
    if (err.status===412) handleError(err);
    if (savingAddress) panel.querySelector('[data-address]').focus();
    output.classList.add('bad');
    output.textContent = action==='start-tunnel'?'Cloudflare could not start. Check your internet connection and try again.':err.message;
  }
}
async function guideAction(action,b) {
  switch (action) {
    case 'connection':
      if (page==='guide' && guide.step===2 && !modal.open) {
        Object.assign(guide,{name:byId('agent-name').value,color:byId('agent-color').value});
        Object.assign(edit,{permissions:readPermissions(),custom:byId('preset').value==='custom'});
      }
      showDialog('Connection',connections(false)); break;
    case 'group': guide.group=+b.dataset.index; guide.query=''; render(); main.querySelector(`[data-action="group"][data-index="${guide.group}"]`)?.focus(); break;
    case 'choose': {
      const app = APPS.find(a=>a.id===b.dataset.id) || customApp;
      let name = app.name, i = 2;
      while (P.agents.some(a=>a.name.toLowerCase()===name.toLowerCase())) name = app.name+' '+i++;
      Object.assign(guide,{app,name,color:app.color,remote:app.remote,step:1});
      edit = null;
      go('guide'); break;
    }
    case 'route':
      if (guide.remote !== (b.dataset.remote==='1')) edit=null;
      guide.remote=b.dataset.remote==='1'; render();
      main.querySelector(`[data-action="route"][data-remote="${guide.remote ? '1' : '0'}"]`)?.focus(); break;
    case 'guide-back':
      if (guide.step===2) {
        Object.assign(guide,{name:byId('agent-name').value,color:byId('agent-color').value});
        Object.assign(edit,{permissions:readPermissions(),custom:byId('preset').value==='custom'});
      }
      guide.step--; go('guide'); break;
    case 'start-tunnel': case 'stop-tunnel': case 'detect': case 'install': case 'save-address': case 'clear-address':
      await updateConnection(action,b); break;
    case 'to-access': {
      if (!edit) {
        const preset=guide.remote?'screen':'readonly';
        edit={preset,permissions:await api('/preset','POST',{preset})};
      }
      guide.step=2; go('guide'); break;
    }
    case 'brand-reset': byId('agent-color').value=safeColor(b.dataset.color); break;
    case 'save-access': await saveAccess(); break;
    case 'create': await createAgent(); break;
    case 'agent-link': openLink(agentById(b.dataset.id)); break;
    case 'swap-link': link.remote=!link.remote; showDialog('Agent link',linkView(true)); break;
    case 'reveal': {
      const hidden = b.textContent==='Show';
      byId('url-value').textContent = hidden ? await currentLink() : (link.remote?S.base_url:S.local_url)+'/••••••••';
      b.textContent = hidden?'Hide':'Show'; break;
    }
    case 'copy-link': await copyText(await currentLink()); break;
    case 'test': await testLink(); break;
    case 'copy-config': {
      const url = await currentLink();
      const query = new URLSearchParams({target:link.agent.id,local:String(!link.remote),client:byId('client').value});
      const data = await api('/mcp-config?'+query);
      if (data.url!==url) throw Error('The link changed. Reopen it from Desk.');
      await copyText(JSON.stringify(data.config_json,null,2)); break;
    }
  }
}
