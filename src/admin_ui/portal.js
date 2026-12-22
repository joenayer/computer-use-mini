const byId = id => document.getElementById(id);
const main = byId('main');
const modal = byId('modal');
const review = byId('review');
const promptBox = byId('confirm');
let S, P, page = 'desk', offline = false, shuttingDown = false, busy = false, reading = 0, toastTimer;
let compact = false, initial = true, renderedKey;
let navKey = '', sysKey = '';
let agentQuery = '', agentPage = 0;
const AGENT_PAGE_SIZE = 50;
let toastRemaining = 0, toastStarted = 0, toastHovering = false;
let suppressNextExpiryToast = false;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({
    '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'
  })[c]);
}

// Single audited HTML rendering sink — all dynamic values must be escaped via esc().
function setHtml(el, markup) {
  if (!el) return;
  el.innerHTML = markup;
}
function insertHtmlBefore(target, markup) {
  if (!target) return;
  const tpl = document.createElement('template');
  setHtml(tpl, markup);
  target.before(tpl.content);
}
function formatCount(n) {
  const num = Number(n);
  if (!Number.isFinite(num)) return String(n ?? '—');
  if (!formatCount._fmt) formatCount._fmt = new Intl.NumberFormat();
  return formatCount._fmt.format(num);
}
function formatDuration(ms) {
  if (ms == null || !Number.isFinite(Number(ms))) return '—';
  const n = Number(ms);
  if (n <= 0) return 'Under 1 ms';
  if (n >= 1000) return `${(n / 1000).toFixed(n >= 10000 ? 1 : 2)} s`;
  return `${formatCount(Math.round(n))} ms`;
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
  if (!a) return undefined;
  if (a.app_id) {
    const byId = APPS.find(app => app.id === a.app_id);
    if (byId) return byId;
  }
  const raw = String(a.name || '').trim().toLowerCase();
  if (!raw) return undefined;
  const norm = raw.replace(/[^a-z0-9]+/g, ' ').trim();
  if (!norm) return undefined;
  const exact = APPS.find(app =>
    app.name.toLowerCase() === raw ||
    app.id === raw ||
    app.name.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim() === norm
  );
  if (exact) return exact;
  const padded = ` ${norm} `;
  let best = null;
  let bestLen = 0;
  for (const app of APPS) {
    const phrase = app.name.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
    if (phrase.length > bestLen && padded.includes(` ${phrase} `)) {
      best = app;
      bestLen = phrase.length;
    }
  }
  if (best) return best;
  const tokens = new Set(norm.split(' '));
  return APPS.find(app => {
    const first = app.name.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim().split(' ')[0];
    if (!first || first.length < 2) return false;
    return norm === first || (first === 't3' && (tokens.has('t3') || tokens.has('t3code')));
  });
}
function logo(app) {
  return `<span class="logo">${app?.logo ? `<img alt="" width="26" height="26" src="${app.logo}">` : icon('link')}</span>`;
}
function hideToast() {
  const note = byId('toast');
  note.hidePopover?.();
  note.classList.remove('shown');
  toastRemaining = 0;
}
function pauseToast() {
  if (!toastTimer) return;
  clearTimeout(toastTimer);
  toastTimer = null;
  toastRemaining = Math.max(0, toastRemaining - (Date.now() - toastStarted));
}
function resumeToast() {
  if (toastTimer || toastRemaining <= 0 || document.hidden || toastHovering) return;
  toastStarted = Date.now();
  toastTimer = setTimeout(() => { toastTimer = null; hideToast(); }, toastRemaining);
}
function toast(message, isError = false) {
  const note = byId('toast');
  note.textContent = message;
  note.className = isError ? 'bad' : '';
  if (note.showPopover) note.showPopover();
  else note.classList.add('shown');
  clearTimeout(toastTimer);
  toastTimer = null;
  toastRemaining = isError ? 7500 : 3200;
  resumeToast();
}
function showDialog(title, bodyHtml) {
  const wasOpen = modal.open;
  setHtml(modal, `<div class="dialog-head"><h2 id="modal-title" tabindex="-1">${esc(title)}</h2>
    ${btn('close',icon('close'),'plain','aria-label="Close"')}
    <div class="requests" role="status" id="modal-requests">${requestNotice()}</div></div><div class="dialog-content">${bodyHtml}</div>`);
  if (!wasOpen) modal.showModal();
  else (modal.querySelector('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])') || byId('modal-title'))?.focus();
}
function requestNotice() {
  const pending = S.pending_handoffs;
  if (!pending.length) return '';
  const first = pending[0];
  const label = pending.length > 1 ? `${formatCount(pending.length)} requests need your input` :
    `${agentById(first.agent_id)?.name || 'An agent'} needs your input`;
  return `<div class="split"><strong>${esc(label)}</strong>${btn('request','Review request','small primary',`data-id="${esc(first.id)}"`)}</div>`;
}
function renderRequests() {
  const notice = requestNotice();
  setHtml(byId('requests'), page==='desk' ? '' : notice);
  if (modal.open) setHtml(byId('modal-requests'), notice);
}
function closeDialog() {
  if (modal.open) modal.close();
  if (review.open) review.close();
  if (promptBox.open) promptBox.close();
}
for (const dialog of [modal,review]) {
  dialog.addEventListener('close', () => {
    if (!dialog.open) {
      delete dialog.dataset.id;
      dialog.replaceChildren();
    }
  });
}
function confirmAction(title, message, label, extraHtml = '', onClose = null) {
  setHtml(promptBox, `<form method="dialog" class="stack"><h2 id="confirm-title">${esc(title)}</h2>
    <p>${esc(message)}</p>${extraHtml}<div class="row end"><button value="cancel" autofocus class="btn">Cancel</button>
    <button value="yes" class="btn primary">${esc(label)}</button></div></form>`);
  promptBox.returnValue = '';
  promptBox.showModal();
  return new Promise(resolve => promptBox.addEventListener('close', () => {
    const ok = promptBox.returnValue === 'yes';
    if (onClose) onClose(ok);
    resolve(ok);
  }, { once:true }));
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
    setHtml(byId('notice'), 'Settings changed in another window. Reload before saving. ' + btn('reload','Reload','small'));
  }
  toast(err instanceof TypeError ? 'Could not reach this computer. Try again.' : err.message, true);
}
async function savePolicy(next, revision = S.revision) {
  const saved = await api('/policy','PUT',next,{'If-Match':`"${revision}"`});
  await refresh();
  return saved;
}
function connectionLabel() {
  if (shuttingDown) return 'Shut down';
  if (offline) return 'Reconnecting…';
  if (S.tunnel_active) return 'Quick Tunnel';
  return S.is_public_https ? 'Cloud address' : 'This computer';
}
function renderBar() {
  const dark = document.documentElement.classList.contains('dark');
  const navHtml = ['desk','activity','settings'].map((name,i) => {
    const dot = name === 'settings' && utilityDrafts.size > 0
      ? '<span class="dirty-dot" role="img" aria-label="Unsaved edits"></span>' : '';
    return btn(name, icon(name) + ['Desk','Activity','Settings'][i] + dot, 'plain', page === name ? 'aria-current="page"' : '');
  }).join('');
  if (navHtml !== navKey) {
    navKey = navHtml;
    setHtml(byId('navigation'), navHtml);
  }
  const connLabel = connectionLabel();
  const sysHtml = btn('connection',icon(S.is_public_https ? 'cloud' : 'desk') + `<span>${connLabel}</span>`,'plain small',`aria-label="${esc(connLabel)}, Connection settings"`)
    + btn('theme',icon(dark?'sun':'moon'),'plain small',`aria-label="Use ${dark ? 'light' : 'dark'} appearance"`);
  if (sysHtml !== sysKey) {
    sysKey = sysHtml;
    setHtml(byId('system'), sysHtml);
  }
  byId('footer-status').textContent = shuttingDown ? 'Shut down' : (offline ? 'Offline' : 'Running on this computer');
}
function routeHash() {
  if (page === 'activity') return `#activity/${utilityActivitySection}`;
  if (page === 'settings') return `#settings/${utilitySettingsSection}`;
  if (page === 'guide') return '#guide';
  return '#desk';
}
function parseHash(raw = location.hash) {
  const clean = String(raw || '').replace(/^#\/?/, '').trim();
  if (!clean) return null;
  const [head, sub] = clean.split('/');
  if (head === 'desk') return { page: 'desk' };
  if (head === 'guide') return { page: 'guide' };
  if (head === 'activity') {
    const section = utilityActivitySections.some(([id]) => id === sub) ? sub : 'recent';
    return { page: 'activity', section };
  }
  if (head === 'settings') {
    const section = utilitySettingsSections.some(([id]) => id === sub) ? sub : 'connections';
    return { page: 'settings', section };
  }
  return null;
}
function syncHash(replace = false) {
  const next = routeHash();
  if (location.hash === next) return;
  try {
    if (replace) history.replaceState(null, '', next);
    else location.hash = next;
  } catch {}
}
function applyHash() {
  const parsed = parseHash();
  if (!parsed) return false;
  const same = parsed.page === page
    && (parsed.page !== 'activity' || parsed.section === utilityActivitySection)
    && (parsed.page !== 'settings' || parsed.section === utilitySettingsSection);
  if (same) return false;
  closeDialog();
  if (parsed.page === 'activity') utilitiesOpenActivity(parsed.section);
  else if (parsed.page === 'settings') utilitySettingsSection = parsed.section;
  else if (parsed.page === 'guide' && !guide) startGuide();
  page = parsed.page;
  if (S) {
    render();
    main.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }
  return true;
}
function render() {
  if (!S) return;
  renderedKey = deskKey(S);
  renderRequests();
  renderBar();
  if (page === 'guide') setHtml(main, guideView());
  else if (page === 'desk') setHtml(main, deskView());
  else setHtml(main, `<h1>${page === 'activity' ? 'Activity' : 'Settings'}</h1>${renderUtilities(page)}`);
}
function go(next) {
  closeDialog();
  page = next;
  if (next === 'desk') {
    try { localStorage.setItem('mini.desk','yes'); } catch {}
  }
  syncHash();
  render();
  main.focus({preventScroll:true});
  window.scrollTo(0,0);
}
function deskKey(snapshot) {
  return JSON.stringify([snapshot.revision, snapshot.base_url, snapshot.primary_enabled, snapshot.primary_url,
    snapshot.extension?.connected, snapshot.metrics?.active_ptys, snapshot.tunnel_active,
    snapshot.pending_handoffs.map(h=>h.id), snapshot.recent_activity.map(entry=>entry.ts)]);
}
// Keep status changes independent of open forms and their saved policy revision.
function syncStatus(next) {
  if (S.pending_handoffs.length !== next.pending_handoffs.length ||
      S.pending_handoffs.some((item,i)=>item.id!==next.pending_handoffs[i].id)) {
    S.pending_handoffs = next.pending_handoffs;
    renderRequests();
    if (review.open && !S.pending_handoffs.some(h=>h.id===review.dataset.id)) {
      review.close();
      if (suppressNextExpiryToast) suppressNextExpiryToast = false;
      else toast('This request expired or was answered elsewhere.');
    }
  }
  if (S.auto_restart_enabled !== next.auto_restart_enabled) {
    S.auto_restart_enabled = next.auto_restart_enabled;
    if (page === 'settings' && utilitySettingsSection === 'computer') {
      const focusedAction = document.activeElement?.dataset?.action;
      render();
      if (focusedAction) {
        document.querySelector(`[data-action="${focusedAction}"]`)?.focus({ preventScroll: true });
      }
    }
  }
  if (JSON.stringify(S.update) !== JSON.stringify(next.update)) {
    S.update = next.update;
    const status = byId('update-status');
    if (status) setHtml(status, utilityUpdateStatus());
  }
  if (JSON.stringify(S.extension) !== JSON.stringify(next.extension)) {
    S.extension = next.extension;
    const panel = byId('chrome-status');
    if (panel) {
      const setup = panel.querySelector('.setup-chrome')?.open;
      const details = panel.querySelector('details:not(.setup-chrome)')?.open;
      setHtml(panel, utilityChromePanel());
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
      const hashed = parseHash();
      if (hashed) {
        if (hashed.page === 'activity') utilitiesOpenActivity(hashed.section);
        else if (hashed.page === 'settings') utilitySettingsSection = hashed.section;
        else if (hashed.page === 'guide') startGuide();
        page = hashed.page;
      } else {
        let seen = false;
        try { seen = localStorage.getItem('mini.desk') === 'yes'; } catch {}
        if (!seen && !next.policy.agents.length && !next.is_public_https && !next.recent_activity.length && !next.pending_handoffs.length) {
          page = 'guide';
          startGuide();
        }
        syncHash(true);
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
    else setHtml(main, '<p>Waiting for computer-use-mini…</p>');
    setHtml(byId('notice'), 'Lost contact with this computer. ' + btn('retry','Try again','small'));
    if (!poll && S) throw err;
  }
}

function agentById(id) {
  if (id === 'primary') return {id, enabled:S.primary_enabled !== false, name:P.visual_indicators.primary_name, color:P.visual_indicators.primary_color, permissions:P.global};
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
    ${btn('agent',logo(app)+`<span class="agent-name" dir="auto" title="${esc(a.name)}">${esc(a.name)}<small>${route?'Cloud':'This computer'}</small></span>`,'plain identity',attrs)}
    <span class="agent-status ${!a.enabled||waiting?'paused':route && !S.is_public_https?'needs-address':'enabled'}">${status}</span>
    ${btn('access',`${formatCount(accessCount(a))} of ${formatCount(S.tools.length)} tools`,'plain small count',attrs)}
    <span class="muted recent">${lastActivityButton(result,a)}</span>
    <div class="row commands">${btn('toggle',icon(a.enabled?'pause':'play')+(a.enabled?'Pause':'Resume'),'small',attrs)}
    ${btn('agent-link',icon('link')+'Link','small',attrs)}
    ${btn('agent',icon('next'),'small plain',attrs+` aria-label="Manage ${esc(a.name)}"`)}</div>
  </li>`;
}
function filterAgents(agents) {
  const q = agentQuery.trim().toLowerCase();
  if (!q) return agents;
  return agents.filter(a => {
    const app = appFor(a);
    return [a.name, app?.name, a.id].filter(Boolean).join(' ').toLowerCase().includes(q);
  });
}
function deskAgentList(agents) {
  if (!agents.length) {
    return `<div class="empty"><h2>Connect your first app</h2><p>Choose what it can see and do on this computer.</p>${btn('add','Choose an app '+icon('arrow'))}</div>`;
  }
  const filtered = filterAgents(agents);
  if (!filtered.length) {
    return `<p class="empty" role="status">No agents match “${esc(agentQuery.trim())}”.</p>`;
  }
  const totalPages = Math.max(1, Math.ceil(filtered.length / AGENT_PAGE_SIZE));
  if (agentPage >= totalPages) agentPage = totalPages - 1;
  if (agentPage < 0) agentPage = 0;
  const start = agentPage * AGENT_PAGE_SIZE;
  const pageAgents = filtered.slice(start, start + AGENT_PAGE_SIZE);
  const body = compact ? consoleView(pageAgents) :
    `<div class="desk-sheet"><div class="agent-row head"><span>Agent</span><span>Status</span><span>Access</span><span class="recent">Last activity</span><span></span></div>
    <ul class="agents">${pageAgents.map(agentRow).join('')}</ul></div>`;
  const pager = filtered.length > AGENT_PAGE_SIZE ? `<div class="list-pager" role="navigation" aria-label="Agent list pages">
    <span class="muted">Showing ${formatCount(start + 1)}–${formatCount(Math.min(start + AGENT_PAGE_SIZE, filtered.length))} of ${formatCount(filtered.length)}</span>
    <div class="row">
      ${btn('agent-page', icon('back') + 'Previous', 'small plain', `data-page="${agentPage - 1}"${agentPage === 0 ? ' disabled' : ''}`)}
      <span class="muted">Page ${formatCount(agentPage + 1)} of ${formatCount(totalPages)}</span>
      ${btn('agent-page', 'Next' + icon('next'), 'small plain', `data-page="${agentPage + 1}"${agentPage >= totalPages - 1 ? ' disabled' : ''}`)}
    </div>
  </div>` : '';
  return body + pager;
}
function deskView() {
  const agents = P.agents;
  const active = agents.some(a=>a.enabled);
  const primaryEnabled = S.primary_enabled !== false;
  const primaryName = P.visual_indicators.primary_name;
  const filtered = filterAgents(agents);
  const showSearch = agents.length >= 6 || Boolean(agentQuery.trim());
  const requests = S.pending_handoffs.map((h,i) => `<section class="connection-summary waiting ${compact||i?'condensed':''}">
    <div class="connection-info">
      <div><h2>${icon('ask')}${h.confirm_gate ? 'Confirm destructive action' : `${esc(agentById(h.agent_id)?.name || 'An agent')} needs your input`}</h2>
      <p>${activityText(h.message)}</p></div>
      ${btn('request',(h.confirm_gate ? 'Review & confirm ' : 'Review request ')+icon('arrow'),'primary',`data-id="${esc(h.id)}"`)}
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
    <div class="split list-heading"><h2>Agents <span class="muted">${formatCount(agents.length)}</span></h2>
    ${agents.length ? `<div class="segment">${['Desk','Console'].map((v,i)=>btn('density',icon(i?'console':'desk')+v,'plain small',`data-value="${i}" aria-pressed="${Boolean(i)===compact}"`)).join('')}</div>` : ''}</div>
    ${showSearch ? `<div class="list-controls">
      <label class="search list-search">${icon('search')}<input type="search" id="agent-search" placeholder="Find an agent… (/)" aria-label="Find an agent" value="${esc(agentQuery)}" autocomplete="off"></label>
      <span class="muted" id="agent-search-count" role="status">${agentQuery.trim() ? `${formatCount(filtered.length)} of ${formatCount(agents.length)}` : ''}</span>
    </div>` : ''}
    <div id="desk-agent-list">${deskAgentList(agents)}</div>
    ${deskOverview()}
    <div class="split primary-link"><div><strong dir="auto" title="${esc(primaryName)}">${esc(primaryName)}</strong> · Primary link
      <span class="agent-status ${primaryEnabled?'enabled':'paused'}">${primaryEnabled?'Enabled':'Paused'}</span>
      <small>${primaryEnabled?'Separate from the agents above.':'Paused. Resume to allow requests through this link.'}</small></div>
      <div class="row">${btn('toggle',icon(primaryEnabled?'pause':'play')+(primaryEnabled?'Pause':'Resume'),'small','data-id="primary"')}
      ${btn('primary-access','Access','small')}
      ${btn('agent-link','Link','small','data-id="primary"')}
      ${btn('rotate','Replace link','small plain','data-id="primary"')}</div></div>`;
}
function manageAgent(a) {
  const app = appFor(a);
  const attr = `data-id="${esc(a.id)}"`;
  const supportsBoth = !app || !app.remote;
  const currentRoute = Boolean(a.use_remote ?? app?.remote ?? S.is_public_https);
  const linuxLines = S.host.os === 'linux' ? [
    a.input_seat?.status && a.input_seat.status !== 'disabled' ? `Input seat · ${esc(a.input_seat.status)}` : '',
    a.virtual_monitor?.status && a.virtual_monitor.status !== 'disabled' ? `Virtual screen · ${esc(a.virtual_monitor.status)}` : ''
  ].filter(Boolean) : [];
  showDialog('Manage agent', `<div class="stack">
    ${identityFields(a,app)}
    ${supportsBoth ? `<label>Connection type<select id="agent-route">${utilityOptions([['false','On this computer (local)'],['true','Through the cloud (HTTPS)']],String(currentRoute))}</select></label>` : ''}
    <div class="row">${btn('rename','Save details','primary',attr)}${btn('access','Edit access','',attr)}${btn('history','Activity','',attr)}</div>
    <div class="split ruled"><div><strong>Connection</strong><small>Anyone with this link can use the tools you allow.</small></div>
    ${btn('agent-link','View link','',attr)}</div>
    ${linuxLines.length ? `<p>${linuxLines.join('<br>')}</p>` : ''}
    <div class="split ruled">${btn('rotate','Replace link','',attr)}${btn('remove','Remove agent','danger',attr)}</div></div>`);
}
async function deskAction(action,b,ev) {
  const id = b.dataset.id;
  const a = agentById(id);
  const path = '/agents/' + encodeURIComponent(id);
  switch (action) {
    case 'density':
      compact = b.dataset.value === '1';
      try { localStorage.setItem('mini.compact', String(compact)); } catch {}
      render();
      main.querySelector(`[data-action="density"][data-value="${compact ? '1' : '0'}"]`)?.focus();
      break;
    case 'agent-page':
      agentPage = Math.max(0, Number(b.dataset.page) || 0);
      render();
      (main.querySelector('.list-pager .btn:not(:disabled)') || main)?.focus();
      break;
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
    case 'rename': {
      const payload = readIdentity(id);
      const routeEl = byId('agent-route');
      if (routeEl) payload.use_remote = routeEl.value === 'true';
      await api(path,'PATCH',payload); closeDialog(); await refresh(); toast('Agent details saved.'); break;
    }
    case 'toggle':
      await api(path,'PATCH',{enabled:!a.enabled}); await refresh(); break;
    case 'bulk': {
      const primaryEnabled = S.primary_enabled !== false;
      const resume = !P.agents.some(item => item.enabled);
      const showPrimaryOpt = resume ? !primaryEnabled : primaryEnabled;
      const extra = showPrimaryOpt
        ? `<label class="check"><input type="checkbox" id="bulk-include-primary"${resume ? ' checked' : ''}>${resume ? 'Also resume the primary link' : 'Also pause the primary link'}</label>`
        : '';
      let includePrimary = false;
      const confirmed = await confirmAction(
        resume ? 'Resume every agent?' : 'Pause every agent?',
        (showPrimaryOpt ? 'By default, the primary link stays as it is. ' : '') + (resume ? 'This includes agents paused individually.' : 'Work already in progress may finish.'),
        resume ? 'Resume all' : 'Pause all',
        extra,
        () => { includePrimary = Boolean(byId('bulk-include-primary')?.checked); }
      );
      if (!confirmed) return;
      await savePolicy({...P,agents:P.agents.map(item=>({...item,enabled:resume}))});
      if (includePrimary) {
        await api('/agents/primary','PATCH',{enabled:resume});
        await refresh();
      }
      break;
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
      const isGate = Boolean(item.confirm_gate);
      const heading = isGate ? 'Confirm destructive action' : 'Review request';
      const approveLabel = isGate ? 'Approve destructive action' : 'Approve';
      const helperNote = isGate
        ? 'Physical mouse, touch, or keyboard confirmation is required. Synthetic clicks and MCP clients cannot approve this prompt.'
        : 'Keep passwords and sign-in codes out of your reply.';
      setHtml(review, `<div class="dialog-head"><h2 id="review-title">${heading}</h2>
        ${btn('dismiss-request',icon('close'),'plain','aria-label="Close"')}</div>
        <div class="dialog-content stack"><strong>${esc(agentById(item.agent_id)?.name || 'An agent')}</strong>
        <p>${activityText(item.message)}</p><label>Reply (optional)<textarea id="reply" maxlength="1024" rows="3"></textarea></label>
        <small id="review-note">${helperNote}</small>
        <div class="row end">${btn('decline','Decline','',`data-id="${esc(id)}"`)}${btn('approve',approveLabel,isGate ? 'danger' : 'primary',`data-id="${esc(id)}"${isGate ? ' aria-describedby="review-note"' : ''}`)}</div></div>`);
      review.showModal();
      break;
    }
    case 'dismiss-request': review.close(); break;
    case 'decline': case 'approve': {
      const item = S.pending_handoffs.find(h=>h.id === id);
      const payload = {id, approved: action==='approve', reply: byId('reply')?.value || ''};
      if (action === 'approve' && item?.confirm_gate) {
        if (!ev?.isTrusted) {
          toast('Synthetic click rejected — click physically with mouse, touch, or keyboard.', true);
          break;
        }
        payload.confirm_nonce = item.confirm_nonce || '';
        payload.trusted_event = true;
        payload.input_origin = ev.detail === 0 ? 'keyboard'
          : (ev.pointerType === 'touch' || ev.pointerType === 'pen' ? ev.pointerType : 'mouse');
      }
      try {
        await api('/handoff/resolve','POST',payload);
      } catch (err) {
        if (err.status === 404) {
          toast('This request expired or was answered elsewhere.');
        } else if (err.status === 403) {
          toast(err.message || 'Physical confirmation could not be verified.', true);
          suppressNextExpiryToast = true;
          try { await refresh(true,true); } finally { suppressNextExpiryToast = false; }
          break;
        } else {
          throw err;
        }
      }
      review.close();
      await refresh(true,true);
      break;
    }
    default: await guideAction(action,b);
  }
}
async function writeClipboardText(text) {
  const value = String(text ?? '');
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(value);
      return true;
    } catch {}
  }
  if (!document.body) return false;
  const active = document.activeElement;
  const sel = window.getSelection?.();
  const savedRanges = sel ? Array.from({ length: sel.rangeCount }, (_, i) => sel.getRangeAt(i).cloneRange()) : [];
  const area = document.createElement('textarea');
  area.value = value;
  area.setAttribute('readonly', '');
  area.style.position = 'fixed';
  area.style.top = '0';
  area.style.left = '0';
  area.style.opacity = '0';
  area.style.pointerEvents = 'none';
  let copied = false;
  try {
    document.body.append(area);
    area.focus({ preventScroll: true });
    area.select();
    copied = Boolean(document.execCommand?.('copy'));
  } catch {} finally {
    area.remove();
    try {
      if (sel) {
        sel.removeAllRanges();
        for (const r of savedRanges) sel.addRange(r);
      }
      if (active && active !== document.body && active.isConnected && typeof active.focus === 'function') {
        active.focus({ preventScroll: true });
      }
    } catch {}
  }
  return copied;
}
async function copyWithInlineFeedback(text, button, toastMessage) {
  const copied = await writeClipboardText(text);
  const labelEl = button?.querySelector?.('[data-copy-label]') || button;
  if (labelEl) {
    const restore = button.dataset.copyOrig || labelEl.textContent;
    button.dataset.copyOrig = restore;
    labelEl.textContent = copied ? 'Copied' : 'Select & copy';
    clearTimeout(button._copyTimer);
    button._copyTimer = setTimeout(() => { labelEl.textContent = restore; }, copied ? 1500 : 2000);
  }
  if (copied) {
    if (toastMessage) toast(toastMessage);
  } else {
    toast('Clipboard unavailable — select and copy manually.', true);
  }
  return copied;
}
async function dispatch(action,b,ev) {
  if (action.startsWith('util-')) return utilitiesAction(action,b);
  if (action === 'close') return closeDialog();
  if (action === 'reload') return location.reload();
  if (action === 'retry') return refresh(Boolean(S));
  if (action === 'theme') {
    const root = document.documentElement;
    root.classList.add('theme-switching');
    const dark = root.classList.toggle('dark');
    void root.offsetWidth;
    try { localStorage.setItem('mini.dark',String(dark)); } catch {}
    renderBar();
    requestAnimationFrame(() => requestAnimationFrame(() => root.classList.remove('theme-switching')));
    return;
  }
  if (['desk','activity','settings'].includes(action)) {
    if (action === 'activity') utilitiesOpenActivity();
    go(action);
    if (!offline) await refresh();
    return;
  }
  return deskAction(action,b,ev);
}
document.addEventListener('input', event => {
  if (event.target.id !== 'agent-search') return;
  agentQuery = event.target.value;
  agentPage = 0;
  const list = byId('desk-agent-list');
  if (list && P) setHtml(list, deskAgentList(P.agents));
  const count = byId('agent-search-count');
  if (count && P) {
    const q = agentQuery.trim();
    count.textContent = q ? `${formatCount(filterAgents(P.agents).length)} of ${formatCount(P.agents.length)}` : '';
  }
});
document.addEventListener('click',async event=>{
  const b = event.target.closest('button[data-action]');
  if (!b || b.disabled || busy) return;
  busy = true;
  b.setAttribute('aria-busy','true');
  try { await dispatch(b.dataset.action,b,event); }
  catch (err) { handleError(err); }
  finally { busy = false; b.removeAttribute('aria-busy'); }
});
const toastEl = byId('toast');
if (toastEl) {
  toastEl.addEventListener('pointerenter', () => { toastHovering = true; pauseToast(); });
  toastEl.addEventListener('pointerleave', () => { toastHovering = false; resumeToast(); });
}
function isEditableElement(el) {
  if (!el || el === document.body || el === document.documentElement) return false;
  const tag = el.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
  return Boolean(el.isContentEditable || el.closest?.('[contenteditable]'));
}
document.addEventListener('keydown', event => {
  const target = event.target;
  if (event.key === 'Escape' && target?.matches?.('input[type="search"]')) {
    if (target.value) {
      event.preventDefault();
      target.value = '';
      target.dispatchEvent(new Event('input', { bubbles: true }));
    }
    return;
  }
  if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) return;
  if (modal.open || review.open || promptBox.open || document.querySelector('dialog[open]')) return;
  if (isEditableElement(target) || isEditableElement(document.activeElement)) return;
  const searchInput = main.querySelector('input[type="search"]:not(:disabled):not([hidden])');
  if (!searchInput) return;
  event.preventDefault();
  searchInput.focus();
  searchInput.select?.();
});
let pollTimer = null;
function startPolling() {
  if (shuttingDown || pollTimer !== null || document.hidden) return;
  pollTimer = setInterval(() => {
    if (!shuttingDown && !document.hidden && !busy) refresh(true);
  }, 5000);
}
function stopPolling() {
  if (pollTimer !== null) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}
document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    pauseToast();
    stopPolling();
  } else {
    resumeToast();
    if (!shuttingDown && S && !busy) refresh(true);
    startPolling();
  }
});
window.addEventListener('hashchange', () => { applyHash(); });
window.addEventListener('beforeunload', event => {
  if (utilityDrafts.size > 0) {
    event.preventDefault();
    event.returnValue = '';
  }
});
try {
  document.documentElement.classList.toggle('dark',localStorage.getItem('mini.dark')==='true');
  compact = localStorage.getItem('mini.compact')==='true';
} catch {}
refresh();
startPolling();
