const byId = id => document.getElementById(id);
const main = byId('main');
const modal = byId('modal');
const review = byId('review');
const promptBox = byId('confirm');
let S, P, page = 'desk', offline = false, busy = false, reading = 0, toastTimer;
let compact = false, initial = true, renderedKey;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({
    '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'
  })[c]);
}

const paths = {
  desk:'M3 4h18v16H3zM3 10h18M11 10v10', activity:'M3 12a9 9 0 1 0 2-6L3 8m0-5v5h5m4-1v6l4 2',
  screen:'M3 4h18v13H3zM12 17v3M7 21h10', files:'M3 5h7l2 3h9v12H3z',
  mouse:'m4 3 6 18 3-8 8-3z', ask:'M3 4h18v13H9l-6 4zM8 9h8m-8 4h4',
  shield:'M12 2 3 6v6q1 7 9 10 8-3 9-10V6zM8 12l3 3 5-6',
  pause:'M8 5v14m8-14v14', play:'m7 4 12 8-12 8z',
  terminal:'M3 4h18v16H3zM7 9l3 3-3 3m6 0h4', browser:'M3 4h18v16H3zM3 9h18M7 6.5h.1m3 0h.1',
  refresh:'M20 5v6h-6m6 0a8 8 0 1 0-2 7', alert:'M12 7v6m0 3v.1M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0',
  settings:'M4 7h3m4 0h9M4 17h9m4 0h3M7 5h4v4H7zM13 15h4v4h-4z',
  search:'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0Zm-2 5 6 6',
  plus:'M12 5v14M5 12h14', close:'M6 6l12 12M6 18 18 6', next:'M9 5l7 7-7 7',
  back:'M15 5l-7 7 7 7', arrow:'M4 12h16m-6-6 6 6-6 6', check:'M4 12l5 5L20 6',
  cloud:'M7 18h11a4 4 0 0 0 0-8A6 6 0 0 0 6 9a4.5 4.5 0 0 0 1 9Z',
  copy:'M9 9h11v12H9zM5 15H4V3h11v2', console:'M3 4h18v16H3zM3 9h18M3 14h18M9 4v16',
  link:'M9 15l6-6m-4-1 3-3a4 4 0 1 1 6 6l-3 3m-4 2-3 3a4 4 0 0 1-6-6l3-3',
  moon:'M20 14A9 9 0 0 1 10 3a9 9 0 1 0 10 11Z',
  sun:'M17 12a5 5 0 1 1-10 0 5 5 0 0 1 10 0ZM12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1'
};

function icon(name) {
  return `<svg width="17" height="17" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[name]}"/></svg>`;
}
function btn(action, html, cls = '', attrs = '') {
  return `<button type="button" class="btn ${cls}" data-action="${action}" ${attrs}>${html}</button>`;
}
function safeColor(value) {
  return /^#[0-9a-f]{6}$/i.test(value) ? value : '#e84a27';
}
function appFor(a) {
  return APPS.find(app => a.app_id ? app.id === a.app_id : app.name.toLowerCase() === a.name.toLowerCase());
}
function logo(app) {
  return `<span class="logo">${app?.logo ? `<img alt="" width="26" height="26" src="${app.logo}">` : icon('link')}</span>`;
}
function toast(message, isError = false) {
  const note = byId('toast');
  note.textContent = message;
  note.className = isError ? 'bad' : '';
  if (note.showPopover) note.showPopover();
  else note.classList.add('shown');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { note.hidePopover?.(); note.classList.remove('shown'); }, isError ? 7500 : 3200);
}
function showDialog(title, bodyHtml) {
  modal.innerHTML = `<div class="dialog-head"><h2 id="modal-title">${esc(title)}</h2>
    ${btn('close',icon('close'),'plain','aria-label="Close"')}
    <div class="requests" role="status" id="modal-requests">${requestNotice()}</div></div><div class="dialog-content">${bodyHtml}</div>`;
  if (!modal.open) modal.showModal();
}
function requestNotice() {
  const pending = S.pending_handoffs;
  if (!pending.length) return '';
  const first = pending[0];
  const label = pending.length > 1 ? `${pending.length} requests need your input` :
    `${agentById(first.agent_id)?.name || 'An agent'} needs your input`;
  return `<div class="split"><strong>${esc(label)}</strong>${btn('request','Review request','small primary',`data-id="${esc(first.id)}"`)}</div>`;
}
function renderRequests() {
  const notice = requestNotice();
  byId('requests').innerHTML = page==='desk' ? '' : notice;
  if (modal.open) byId('modal-requests').innerHTML = notice;
}
function closeDialog() {
  modal.close();
}
for (const dialog of [modal,review]) {
  dialog.addEventListener('close', () => {
    if (!dialog.open) dialog.replaceChildren();
  });
}
function confirmAction(title, message, label) {
  promptBox.innerHTML = `<form method="dialog" class="stack"><h2 id="confirm-title">${esc(title)}</h2>
    <p>${esc(message)}</p><div class="row end"><button value="cancel" autofocus class="btn">Cancel</button>
    <button value="yes" class="btn primary">${esc(label)}</button></div></form>`;
  promptBox.returnValue = '';
  promptBox.showModal();
  return new Promise(resolve => promptBox.addEventListener('close', () => resolve(promptBox.returnValue === 'yes'), { once:true }));
}
async function api(path, method = 'GET', body, extra = {}) {
  if (offline && method !== 'GET') throw Error('Reconnect to this computer first.');
  const response = await fetch('/api/admin' + path, {
    method, cache:'no-store', redirect:'error',
    headers:{ 'Content-Type':'application/json', ...extra },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal:AbortSignal.timeout(path === '/tunnel/install' ? 315000 : 30000)
  });
  const result = await response.json();
  if (!response.ok) {
    const err = Error(result.error || 'Could not complete this request.');
    err.status = response.status;
    throw err;
  }
  return result;
}
function handleError(err) {
  if (err.status === 412) {
    byId('notice').innerHTML = 'Settings changed in another window. Reload before saving. ' + btn('reload','Reload','small');
  }
  toast(err instanceof TypeError ? 'Could not reach this computer. Try again.' : err.message, true);
}
async function savePolicy(next, revision = S.revision) {
  const saved = await api('/policy','PUT',next,{'If-Match':`"${revision}"`});
  await refresh();
  return saved;
}
function connectionLabel() {
  if (offline) return 'Reconnecting…';
  if (S.tunnel_active) return 'Quick Tunnel';
  return S.is_public_https ? 'Cloud address' : 'This computer';
}
function renderBar() {
  const dark = document.documentElement.classList.contains('dark');
  byId('navigation').innerHTML = ['desk','activity','settings'].map((name,i) =>
    btn(name,icon(name)+['Desk','Activity','Settings'][i],'plain',page === name ? 'aria-current="page"' : '')).join('');
  byId('system').innerHTML = btn('connection',icon(S.is_public_https ? 'cloud' : 'desk') + `<span>${connectionLabel()}</span>`,'plain small','aria-label="Connection settings"')
    + btn('theme',icon(dark?'sun':'moon'),'plain small',`aria-label="Use ${dark ? 'light' : 'dark'} appearance"`);
  byId('footer-status').textContent = offline ? 'Offline' : 'Running on this computer';
}
function render() {
  if (!S) return;
  renderedKey = deskKey(S);
  renderRequests();
  renderBar();
  if (page === 'guide') main.innerHTML = guideView();
  else if (page === 'desk') main.innerHTML = deskView();
  else main.innerHTML = `<h1>${page === 'activity' ? 'Activity' : 'Settings'}</h1>${renderUtilities(page)}`;
}
function go(next) {
  closeDialog();
  page = next;
  if (next === 'desk') {
    try { localStorage.setItem('mini.desk','yes'); } catch {}
  }
  render();
  main.focus({preventScroll:true});
  window.scrollTo(0,0);
}
function deskKey(snapshot) {
  return JSON.stringify([snapshot.revision, snapshot.base_url, snapshot.extension?.connected,
    snapshot.metrics?.active_ptys, snapshot.tunnel_active, snapshot.pending_handoffs.map(h=>h.id),
    snapshot.recent_activity.map(entry=>entry.ts)]);
}
// Keep status changes independent of open forms and their saved policy revision.
function syncStatus(next) {
  if (S.pending_handoffs.length !== next.pending_handoffs.length ||
      S.pending_handoffs.some((item,i)=>item.id!==next.pending_handoffs[i].id)) {
    S.pending_handoffs = next.pending_handoffs;
    renderRequests();
    if (review.open && !S.pending_handoffs.some(h=>h.id===review.dataset.id)) {
      review.close();
      toast('This request expired or was answered elsewhere.');
    }
  }
  if (JSON.stringify(S.update) !== JSON.stringify(next.update)) {
    S.update = next.update;
    const status = byId('update-status');
    if (status) status.innerHTML = utilityUpdateStatus();
  }
  if (JSON.stringify(S.extension) !== JSON.stringify(next.extension)) {
    S.extension = next.extension;
    const panel = byId('chrome-status');
    if (panel) {
      const setup = panel.querySelector('.setup-chrome')?.open;
      const details = panel.querySelector('details:not(.setup-chrome)')?.open;
      panel.innerHTML = utilityChromePanel();
      if (setup) panel.querySelector('.setup-chrome').open = true;
      const info = panel.querySelector('details:not(.setup-chrome)');
      if (info && details) info.open = true;
    }
  }
}
async function refresh(poll = false, afterReply = false) {
  const seq = ++reading;
  try {
    const next = await api('/state');
    if (seq !== reading || (poll && busy && !afterReply)) return;
    const changed = deskKey(next) !== renderedKey;
    const wasOffline = offline;
    offline = false;
    if (wasOffline) byId('notice').replaceChildren();
    if (initial) {
      let seen = false;
      try { seen = localStorage.getItem('mini.desk') === 'yes'; } catch {}
      if (!seen && !next.policy.agents.length && !next.is_public_https && !next.recent_activity.length && !next.pending_handoffs.length) {
        page = 'guide';
        startGuide();
      }
      initial = false;
    }
    if (poll && S) {
      syncStatus(next);
      const activity = byId('link-activity');
      if (activity && link) {
        const message = linkActivity(next);
        if (message !== activity.textContent) activity.textContent = message;
      }
      if (wasOffline) renderBar();
      if (modal.open || promptBox.open || review.open || page === 'guide' || page === 'settings') return;
      if (!changed) return;
      if (main.contains(document.activeElement) && document.activeElement !== main) {
        if (page === 'activity' && utilityActivitySection === 'recent' && !document.activeElement.closest('#utility-activity-results')) {
          if (JSON.stringify(S.recent_activity) !== JSON.stringify(next.recent_activity)) {
            S.recent_activity = next.recent_activity;
            utilityPaintActivity();
          }
        } else if (page === 'desk' && document.activeElement.tagName === 'BUTTON') {
          const prev = document.activeElement;
          S = next;
          P = next.policy;
          render();
          const match = [...main.querySelectorAll('button')].find(btn=>btn.dataset.action===prev.dataset.action
            && btn.dataset.id===prev.dataset.id && btn.dataset.value===prev.dataset.value
            && btn.dataset.group===prev.dataset.group && btn.dataset.section===prev.dataset.section
            && btn.dataset.time===prev.dataset.time);
          match?.focus({preventScroll:true});
        }
        return;
      }
    }
    S = next;
    P = S.policy;
    render();
  } catch (err) {
    if (seq !== reading) return;
    offline = true;
    if (S) renderBar();
    else main.innerHTML = '<p>Waiting for computer-use-mini…</p>';
    byId('notice').innerHTML = 'Lost contact with this computer. ' + btn('retry','Try again','small');
    if (!poll && S) throw err;
  }
}

function agentById(id) {
  if (id === 'primary') return {id, enabled:true, name:P.visual_indicators.primary_name, color:P.visual_indicators.primary_color, permissions:P.global};
  return P.agents.find(a => a.id === id);
}
function accessCount(a) {
  return enabledTools(a.permissions);
}
function agentRow(a) {
  const attrs = `data-id="${esc(a.id)}"`;
  const app = appFor(a);
  const route = a.use_remote ?? app?.remote ?? S.is_public_https;
  const result = S.recent_activity.find(item => item.agent_id === a.id);
  const waiting = S.pending_handoffs.some(h=>h.agent_id===a.id);
  const status = !a.enabled ? 'Paused' : waiting ? 'Waiting' : route && !S.is_public_https ? 'Needs address' : 'Enabled';
  return `<li class="agent-row" style="--agent:${safeColor(a.color)}">
    ${btn('agent',logo(app)+`<span class="agent-name">${esc(a.name)}<small>${route?'Cloud':'This computer'}</small></span>`,'plain identity',attrs)}
    <span class="agent-status ${!a.enabled||waiting?'paused':route && !S.is_public_https?'needs-address':'enabled'}">${status}</span>
    ${btn('access',`${accessCount(a)} of ${S.tools.length} tools`,'plain small count',attrs)}
    <span class="muted recent">${lastActivityButton(result,a)}</span>
    <div class="row commands">${btn('toggle',icon(a.enabled?'pause':'play')+(a.enabled?'Pause':'Resume'),'small',attrs)}
    ${btn('agent-link',icon('link')+'Link','small',attrs)}
    ${btn('agent',icon('next'),'small plain',attrs+` aria-label="Manage ${esc(a.name)}"`)}</div>
  </li>`;
}
function deskView() {
  const agents = P.agents;
  const active = agents.some(a=>a.enabled);
  const requests = S.pending_handoffs.map((h,i) => `<section class="connection-summary waiting ${compact||i?'condensed':''}">
    <div class="connection-info">
      <div><h2>${icon('ask')}${esc(agentById(h.agent_id)?.name || 'An agent')} needs your input</h2>
      <p>${activityText(h.message)}</p></div>
      ${btn('request','Review request '+icon('arrow'),'primary',`data-id="${esc(h.id)}"`)}
    </div>${compact||i?'':deskComputer}</section>`).join('');
  return `<div class="split desk-toolbar"><h1>Desk</h1><div class="row">
    ${agents.length ? btn('bulk',icon(active?'pause':'play')+(active?'Pause all':'Resume all'),'plain small') : ''}
    ${btn('add',icon('plus')+'Add agent','primary')}</div></div>
    ${requests || `<section class="connection-summary ${compact?'condensed':''}">
      <div class="connection-info">
        <div><h2>${icon(S.is_public_https?'cloud':'screen')}${S.tunnel_active?'Cloudflare Quick Tunnel is running':S.is_public_https?'Cloud address configured':'Local connection'}</h2>
        <p>${S.tunnel_active?'Stopping the tunnel will disconnect apps using this address.': S.is_public_https?esc(S.base_url):'Cloud apps need an HTTPS address.'}</p></div>
        ${btn('connection','Manage connection','small')}
      </div>
      ${compact?'':deskComputer}
    </section>`}
    <div class="split list-heading"><h2>Agents <span class="muted">${agents.length}</span></h2>
    <div class="segment">${['Desk','Console'].map((v,i)=>btn('density',icon(i?'console':'desk')+v,'plain small',`data-value="${i}" aria-pressed="${Boolean(i)===compact}"`)).join('')}</div></div>
    ${agents.length ? compact ? consoleView(agents) : `<div class="desk-sheet"><div class="agent-row head"><span>Agent</span><span>Status</span><span>Access</span><span class="recent">Last activity</span><span></span></div>
    <ul class="agents">${agents.map(agentRow).join('')}</ul></div>` :
    `<div class="empty"><h2>Connect your first app</h2><p>Choose what it can see and do on this computer.</p>${btn('add','Choose an app '+icon('arrow'))}</div>`}
    ${deskOverview()}
    <div class="split primary-link"><div><strong>${esc(P.visual_indicators.primary_name)}</strong> · Primary link
      <small>Separate from the agents above. Pausing agents leaves this link active.</small></div>
      <div class="row">${btn('primary-access','Access','small')}${btn('agent-link','Link','small','data-id="primary"')}</div></div>`;
}
function manageAgent(a) {
  const app = appFor(a);
  const attr = `data-id="${esc(a.id)}"`;
  showDialog('Manage agent', `<div class="stack">
    ${identityFields(a,app)}
    <div class="row">${btn('rename','Save details','primary',attr)}${btn('access','Edit access','',attr)}${btn('history','Activity','',attr)}</div>
    <div class="split ruled"><div><strong>Connection</strong><small>Anyone with this link can use the tools you allow.</small></div>
    ${btn('agent-link','View link','',attr)}</div>
    ${S.host.os==='linux'?`<p>Input seat · ${esc(a.input_seat.status)}<br>Virtual screen · ${esc(a.virtual_monitor.status)}</p>`:''}
    <div class="split ruled">${btn('rotate','Replace link','',attr)}${btn('remove','Remove agent','danger',attr)}</div></div>`);
}
async function deskAction(action,b) {
  const id = b.dataset.id;
  const a = agentById(id);
  const path = '/agents/' + encodeURIComponent(id);
  switch (action) {
    case 'density': compact = b.dataset.value === '1'; render(); break;
    case 'add': startGuide(); go('guide'); break;
    case 'agent': manageAgent(a); break;
    case 'show-tools': {
      const input=byId('tool-filter');
      input.value='';
      input.dispatchEvent(new Event('input',{bubbles:true}));
      input.focus();
      break;
    }
    case 'primary-access': case 'access': openPermissions(a || agentById('primary'),b.dataset.group); break;
    case 'desk-event': openActivityEvent(Number(b.dataset.index),S.recent_activity); break;
    case 'desk-activity': utilitiesOpenActivity(b.dataset.section); go('activity'); break;
    case 'desk-settings': utilitySettingsSection=b.dataset.section; go('settings'); break;
    case 'history': utilitiesOpenActivity('recent',id); go('activity'); break;
    case 'rename':
      await api(path,'PATCH',readIdentity(id)); closeDialog(); await refresh(); toast('Agent details saved.'); break;
    case 'toggle':
      await api(path,'PATCH',{enabled:!a.enabled}); await refresh(); break;
    case 'bulk': {
      const resume = !P.agents.some(a=>a.enabled);
      if (!await confirmAction(resume?'Resume every agent?':'Pause every agent?', 'The primary link stays active. '+(resume?'This includes agents paused individually.':'Work already in progress may finish.'),resume?'Resume all':'Pause all')) return;
      await savePolicy({...P,agents:P.agents.map(item=>({...item,enabled:resume}))}); break;
    }
    case 'rotate':
      if (await confirmAction('Replace this link?', 'The old link will stop working. Paste the new link into '+a.name+' to reconnect.', 'Replace link')) {
        await api(path+'/rotate','POST'); closeDialog(); await refresh(); openLink(agentById(id));
      }
      break;
    case 'remove':
      if (await confirmAction('Remove '+a.name+'?', 'Its link will stop working and its access rules will be deleted.', 'Remove agent')) {
        await api(path,'DELETE'); closeDialog(); await refresh(); toast('Agent removed.');
      }
      break;
    case 'request': {
      const item = S.pending_handoffs.find(h=>h.id === id);
      if (!item) { toast('This request expired or was answered elsewhere.'); break; }
      review.dataset.id = id;
      review.innerHTML = `<div class="dialog-head"><h2 id="review-title">Review request</h2>
        ${btn('dismiss-request',icon('close'),'plain','aria-label="Close"')}</div>
        <div class="dialog-content stack"><strong>${esc(agentById(item.agent_id)?.name || 'An agent')}</strong>
        <p>${esc(item.message)}</p><label>Reply (optional)<textarea id="reply" maxlength="1024" rows="3"></textarea></label>
        <small>Keep passwords and sign-in codes out of your reply.</small>
        <div class="row end">${btn('decline','Decline','',`data-id="${esc(id)}"`)}${btn('approve','Approve','primary',`data-id="${esc(id)}"`)}</div></div>`;
      review.showModal();
      break;
    }
    case 'dismiss-request': review.close(); break;
    case 'decline': case 'approve':
      try {
        await api('/handoff/resolve','POST',{id,approved:action==='approve',reply:byId('reply').value});
      } catch (err) {
        if (err.status !== 404) throw err;
        toast('This request expired or was answered elsewhere.');
      }
      review.close();
      await refresh(true,true);
      break;
    default: await guideAction(action,b);
  }
}
async function dispatch(action,b) {
  if (action.startsWith('util-')) return utilitiesAction(action,b);
  if (action === 'close') return closeDialog();
  if (action === 'reload') return location.reload();
  if (action === 'retry') return refresh(Boolean(S));
  if (action === 'theme') {
    const dark = document.documentElement.classList.toggle('dark');
    try { localStorage.setItem('mini.dark',String(dark)); } catch {}
    return renderBar();
  }
  if (['desk','activity','settings'].includes(action)) {
    if (action === 'activity') utilitiesOpenActivity();
    go(action);
    if (!offline) await refresh();
    return;
  }
  return deskAction(action,b);
}
document.addEventListener('click',async event=>{
  const b = event.target.closest('button[data-action]');
  if (!b || b.disabled || busy) return;
  busy = true;
  b.setAttribute('aria-busy','true');
  try { await dispatch(b.dataset.action,b); }
  catch (err) { handleError(err); }
  finally { busy = false; b.removeAttribute('aria-busy'); }
});
try { document.documentElement.classList.toggle('dark',localStorage.getItem('mini.dark')==='true'); } catch {}
refresh();
setInterval(()=>{ if (!document.hidden && !busy) refresh(true); },5000);
