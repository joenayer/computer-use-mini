// Recent requests and saved audit events have different data and different guarantees.
const activityNames = new Map(Object.entries({
  about_this_machine:'Computer overview', system_info:'System information', shell_exec:'Run a command',
  pty_start:'Start a terminal', pty_io:'Terminal input or output', pty_manage:'Manage terminals',
  fs_list:'List folder contents', fs_read:'Read a file', fs_edit:'Edit a file', fs_write:'Change a file',
  fs_search:'Search files', browser_tabs:'Manage browser tabs', browser_snapshot:'Read a web page',
  browser_inspect:'Inspect a web page', browser_act:'Interact with a web page', browser_eval:'Run a browser script',
  desktop_observe:'View the screen', desktop_act:'Click or type', desktop_clipboard:'Use the clipboard',
  desktop_advanced:'Desktop controls', batch:'Group of requests',
  agent_created:'Agent added', agent_updated:'Agent settings saved', agent_deleted:'Agent removed',
  agent_secret_rotated:'Private link replaced', fs_rollback:'File restore', fs_delete:'File deletion',
  pty_kill:'Stop a terminal', pty_signal:'Send a terminal signal', pid_kill:'Stop a process',
  desktop_kill_app:'Close an app', desktop_run_script:'Run a desktop script'
}));
const activityHandoffResults = new Map([
  ['ask_user resolved', ['ok', 'Approved', 'good']],
  ['ask_user cancelled', ['declined', 'Declined', '']],
  ['ask_user timeout', ['timeout', 'Timed out', 'warn']],
]);

function isHandoffActivity(entry) {
  return entry.tool === 'browser_act' && (entry.summary === 'ask_user' || activityHandoffResults.has(entry.summary));
}

function utilityAgentId(entry) {
  return entry.agent_id ?? entry.agent ?? entry.details?.agent_id
    ?? (entry.action?.startsWith('agent_') ? entry.details?.id : null) ?? '';
}

function utilityLogStatus(entry) {
  const status = String(entry.status ?? entry.details?.status ?? '').toLowerCase();
  if (status === 'blocked' || entry.action?.endsWith('_blocked') || /^blocked\b/i.test(entry.summary ?? '')) {
    return ['blocked', 'Blocked', 'warn'];
  }
  if (entry.ok === false || entry.error || entry.details?.error || status === 'error') {
    return ['error', 'Failed', 'bad'];
  }
  if (isHandoffActivity(entry)) {
    const outcome = activityHandoffResults.get(entry.summary);
    if (outcome) return outcome;
  }
  // Some audit entries describe a request before the outcome is known.
  return entry.ok === true ? ['ok', 'Done', 'good'] : ['recorded', 'Recorded', ''];
}

function redactActivityText(value) {
  return String(value).replace(/\/mcp-[a-f0-9]{8,48}\b/gi,'/••••••••')
    .replace(/(https?:\/\/)(?:[^/\s]*@)?([^/?#\s]+(?:\/[^?#\s]*)?)[?#][^\s]*/gi,'$1$2')
    .replace(/(https?:\/\/)[^/\s]*@/gi,'$1');
}

function activityText(value) {
  return esc(redactActivityText(value));
}

function activityTitle(entry) {
  const key = String(entry.tool || entry.action || entry.method || '').replace(/_blocked$/, '');
  const summary = typeof entry.summary === 'string' ? entry.summary : '';
  if (key === 'desktop_observe' && summary === 'windows') return 'List open windows';
  if (key === 'desktop_observe' && summary === 'apps') return 'List apps';
  if (key === 'fs_edit' && summary?.startsWith('rollback ')) return 'Restore a file';
  if (key === 'fs_read' && summary?.startsWith('url ')) return 'Read a web address';
  if (key === 'browser_tabs' && summary === 'list') return 'List browser tabs';
  if (isHandoffActivity(entry)) return 'Asked for your input';
  if (key === 'browser_tabs' && summary?.startsWith('open ')) return 'Open a browser tab';
  if (key === 'desktop_clipboard' && summary === 'read') return 'Read the clipboard';
  if (key === 'desktop_clipboard' && summary === 'write') return 'Write to the clipboard';
  return activityNames.get(key) || key.replaceAll('_',' ') || 'Other activity';
}

function activityPerson(entry) {
  const id = utilityAgentId(entry);
  const agent = id && agentById(id);
  const name = agent?.name || (id ? entry.details?.name || 'Former agent' : 'No agent listed');
  const app = agent && id !== 'primary' ? appFor(agent) : null;
  const badge = app ? logo(app) : `<span class="logo">${icon(id ? 'link' : 'desk')}</span>`;
  return { id, agent, name, badge:`<span class="activity-person" style="--agent:${safeColor(agent?.color)}">${badge}<strong dir="auto" title="${esc(name)}">${esc(name)}</strong></span>` };
}

const ACTIVITY_DATE_FMT = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });
const ACTIVITY_TIME_FMT = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });

function activityDayBounds() {
  const today = new Date();
  const todayStr = today.toDateString();
  today.setDate(today.getDate() - 1);
  return [todayStr, today.toDateString()];
}

function activityDate(raw) {
  if (raw == null || raw === '' || raw === 0 || raw === '0') return new Date(NaN);
  const date = new Date(raw);
  return date.valueOf() <= 0 ? new Date(NaN) : date;
}

function activityDay(date, todayStr, yesterdayStr) {
  const ms = date?.valueOf?.();
  if (ms == null || Number.isNaN(ms) || ms <= 0) return 'Date unavailable';
  const [tStr, yStr] = todayStr !== undefined ? [todayStr, yesterdayStr] : activityDayBounds();
  const ds = date.toDateString();
  if (ds === tStr) return 'Today';
  return ds === yStr ? 'Yesterday' : ACTIVITY_DATE_FMT.format(date);
}

function lastActivityButton(entry, agent) {
  if (!entry) return 'No activity yet';
  const [,label,tone] = utilityLogStatus(entry);
  const date = activityDate(entry.ts);
  const day = activityDay(date);
  const when = day === 'Today' ? ACTIVITY_TIME_FMT.format(date) : day;
  const text = `${activityText(activityTitle(entry))}<small><span class="${tone}">${label}</span> · ${esc(when)}</small>`;
  return btn('history',text,'plain recent-action',`data-id="${esc(agent.id)}" aria-label="View activity for ${esc(agent.name)}. ${label}, ${esc(when)}"`);
}

function activityEntries() {
  if (utilityActivitySection === 'recent') return S.recent_activity;
  return utilityActivityData.get(utilityActivityKey('audit'))?.data?.entries || [];
}

function activityStamp(entry, result) {
  const key = String(entry.tool || entry.action || '');
  let mark = 'activity';
  if (result === 'blocked') mark = 'shield';
  else if (result === 'error') mark = 'alert';
  else if (isHandoffActivity(entry)) mark = 'ask';
  else if (key.startsWith('browser_')) mark = 'browser';
  else if (key.startsWith('fs_')) mark = 'files';
  else if (/^(pty_|pid_|shell_)/.test(key)) mark = 'terminal';
  else if (key === 'desktop_act') mark = 'mouse';
  else if (key.startsWith('desktop_') || key === 'system_info' || key === 'about_this_machine') mark = 'screen';
  else if (key === 'agent_updated' && entry.details?.enabled === false) mark = 'pause';
  else if (key.startsWith('agent_')) mark = 'link';
  return `<span class="event-stamp stamp-${mark}" aria-hidden="true">${icon(mark)}</span>`;
}

function deskRecentItem(entry,index) {
  const [result,label,tone] = utilityLogStatus(entry);
  const name = activityPerson(entry).name;
  const time = activityDate(entry.ts);
  const day = activityDay(time);
  const when = day === 'Today' ? ACTIVITY_TIME_FMT.format(time) : day;
  return `<button class="desk-event" data-action="desk-event" data-time="${esc(entry.ts)}" data-index="${index}" aria-haspopup="dialog">
    ${activityStamp(entry,result)}
    <span><strong>${activityText(activityTitle(entry))}</strong><small>${esc(name)} · <span class="${tone}">${label}</span></small></span>
    <span class="event-time">${esc(when)}</span></button>`;
}

function deskOverview() {
  const heading = (name,action,link,section) => `<div class="split"><h2>${name}</h2>
    ${btn(action,link+icon('arrow'),'small plain',`data-section="${section}"`)}</div>`;
  const count = S.metrics?.active_ptys;
  const terminals = count==null ? 'Check sessions' : count===0 ? 'No active sessions' : count===1 ? '1 active session' : `${formatCount(count)} active sessions`;
  const chrome = S.extension?.connected;
  const remote = S.tunnel_active ? 'Quick Tunnel running' : S.is_public_https ? 'Custom URL saved' : 'Local connections only';
  const entries = S.recent_activity.slice(0,compact ? 5 : 3);
  return `<div class="desk-overview">
    <section>${heading('Recent activity','desk-activity','See all','recent')}
      <div class="desk-sheet">${entries.length ? entries.map(deskRecentItem).join('') :
        '<p class="desk-empty muted">Your agents’ latest requests will appear here.</p>'}</div>
    </section>
    <section>${heading('This computer','desk-settings','Details','computer')}
      <div class="desk-sheet">
        ${utilityInfo('Chrome',chrome?'Extension connected':'Extension disconnected',
          chrome ? btn('desk-activity','View tabs','small','data-section="tabs"') : btn('desk-settings','Set up','small','data-section="connections"'))}
        ${utilityInfo('Remote access',remote,btn('desk-settings','Settings','small','data-section="connections"'))}
        ${utilityInfo('Terminal',terminals,btn('desk-activity','Sessions','small','data-section="ptys"'))}
      </div>
    </section>
  </div>`;
}

function activityFilterSummary() {
  const parts = [];
  const q = utilityFilters.query.trim();
  if (q) parts.push(`search “${q}”`);
  if (utilityFilters.agent) {
    const agent = agentById(utilityFilters.agent);
    parts.push(`agent ${agent?.name || 'Former agent'}`);
  }
  if (utilityFilters.category) parts.push(`action ${utilityFilters.category}`);
  if (utilityFilters.status) {
    const labels = {
      ok: 'Done', recorded: 'Recorded', declined: 'Declined', timeout: 'Timed out',
      issues: 'Failed or blocked', blocked: 'Blocked', error: 'Failed',
    };
    parts.push(`status ${labels[utilityFilters.status] || utilityFilters.status}`);
  }
  return parts.join(', ');
}

function utilityLogRows(entries, isAudit) {
  const query = utilityFilters.query.trim().toLowerCase();
  const status = utilityFilters.status;
  const filtered = query || utilityFilters.agent || status || utilityFilters.category;
  const [todayStr, yesterdayStr] = activityDayBounds();
  const rows = [];
  let previousDay;
  entries.forEach((entry,index) => {
    const id = utilityAgentId(entry);
    const [result, label, tone] = utilityLogStatus(entry);
    if (utilityFilters.agent && utilityFilters.agent !== id) return;
    const category = entry.action?.startsWith('agent_') ? 'Access' : toolCategory(entry.tool || entry.action);
    if (utilityFilters.category && utilityFilters.category !== category) return;
    if (status === 'issues' ? !['error','blocked'].includes(result) : status && status !== result) return;
    const { name, badge } = activityPerson(entry);
    const title = activityTitle(entry);
    if (!isAudit && query && ![name,title,label,category,entry.tool,entry.summary].join(' ').toLowerCase().includes(query)) return;
    const date = activityDate(entry.ts ?? entry.timestamp);
    const day = activityDay(date, todayStr, yesterdayStr);
    const time = Number.isNaN(date.valueOf()) ? '—' : ACTIVITY_TIME_FMT.format(date);
    const heading = previousDay === day ? '' : `<h2 class="activity-day">${esc(day)}</h2>`;
    previousDay = day;
    rows.push(`${heading}<button type="button" class="activity-row" data-action="util-event" data-index="${index}" aria-haspopup="dialog">
      ${badge}<span class="event-title">${activityStamp(entry,result)}${activityText(title)}</span>${utilityStatus(label,tone)}
      <span class="event-time">${esc(time)}</span>${icon('next')}</button>`);
  });
  if (!rows.length && !filtered) return utilityEmpty(isAudit
    ? 'No saved events yet. Adding an agent or replacing a link creates a record here.'
    : 'No requests yet. Ask a connected app to use a tool you allowed, then check back here.');
  const count = rows.length === 1 ? '1 result' : `${formatCount(rows.length)} results`;
  const summary = filtered ? activityFilterSummary() : '';
  const reset = filtered ? `<div class="split activity-match"><span role="status">${rows.length ? count : 'No matching activity.'}</span>${utilityButton('util-clear-filters','Clear filters',{variant:'plain'})}</div>` : '';
  if (!rows.length) {
    const noun = isAudit ? 'saved events' : 'recent requests';
    return reset + utilityEmpty(`No ${noun} match ${summary || 'your active filters'}. Clear filters or press Escape to view all ${noun}.`);
  }
  return reset + rows.join('');
}

function activityExplanation(entry, result) {
  if (result === 'blocked') {
    if (/restricted to READ_ONLY/i.test(entry.summary ?? '')) return 'This agent has read-only access to the tool. It cannot make the requested change.';
    if (/disabled \(OFF\)/i.test(entry.summary ?? '')) return 'This tool is turned off for this agent. Leave it off unless you want to allow this action.';
    return 'An access rule stopped this request. Review the details before changing any permissions.';
  }
  if (result === 'error') {
    if (/no such file|not found|cannot find the file/i.test(entry.summary ?? '') && entry.tool?.startsWith('fs_'))
      return 'The file or folder could not be found. Check its name and location, then ask the agent to try again.';
    return 'The request failed. Check the details and confirm what changed before trying again.';
  }
  if (result === 'recorded') return 'This event was saved in the audit log. The record does not include a separate success or failure result.';
  if (result === 'declined') return 'You declined the request. The agent received your decision.';
  if (result === 'timeout') return 'The request expired before the agent received a reply.';
  if (entry.summary === 'ask_user resolved' && isHandoffActivity(entry)) return 'You approved the request. The agent can continue.';
  if (entry.tool==='browser_snapshot') return 'The browser returned a view of the page to the agent.';
  if (entry.tool==='desktop_observe' && entry.summary==='windows') return 'The agent received a list of open windows on this computer.';
  if (entry.tool==='fs_search') return 'The search finished. The technical details show which folder the agent searched.';
  if (entry.tool==='pty_start') return 'The agent started a terminal. Open Activity → Terminals to see whether it is still running.';
  return 'The tool reported success. This is one step in the agent’s work.';
}

function serializeDetailValue(value) {
  if (value == null) return '—';
  if (Array.isArray(value)) {
    return value.map(item => (item && typeof item === 'object') ? JSON.stringify(item) : String(item)).join(', ');
  }
  if (typeof value === 'object') {
    try { return JSON.stringify(value, null, 2); }
    catch { return String(value); }
  }
  return value;
}

let lastActivityDetailsCopyText = '';

function openActivityEvent(index, entries = activityEntries()) {
  const entry = entries[index];
  if (!entry) return;
  const {agent, id, name, badge} = activityPerson(entry);
  const [result,label,tone] = utilityLogStatus(entry);
  const duration = entry.latency_ms ?? entry.duration_ms;
  const time = utilityTime(entry.ts ?? entry.timestamp);
  const fields = [['When',time]];
  if (duration != null) fields.push(['Duration', formatDuration(duration)]);
  const technical = [[entry.tool ? 'Tool' : 'Event',entry.tool || entry.action || entry.method]];
  if (id) technical.push(['Agent ID',id]);
  const detail = entry.summary || entry.error || entry.detail;
  if (detail) technical.push(['Report', detail]);
  for (const [key,value] of Object.entries(entry.details || {})) {
    if (/secret|token|password|cookie|authorization/i.test(key)) continue;
    technical.push([key.replaceAll('_',' '), serializeDetailValue(value)]);
  }
  const copyPayload = {
    title: redactActivityText(activityTitle(entry)),
    status: label,
    agent: name,
    when: time,
    ...(duration != null ? { duration: formatDuration(duration) } : {}),
    details: Object.fromEntries(technical.map(([k, v]) => [k, redactActivityText(v ?? '—')])),
  };
  lastActivityDetailsCopyText = JSON.stringify(copyPayload, null, 2);
  showDialog('Activity details',`<div class="stack">
    <div class="split">${badge}${utilityStatus(label,tone)}</div>
    <div class="event-explanation"><h2>${activityText(activityTitle(entry))}</h2><p>${esc(activityExplanation(entry,result))}</p></div>
    ${utilityPairs(fields)}
    <details class="event-detail" ${result==='error'?'open':''}><summary>Technical details</summary>
    <dl class="utility-pairs">${technical.map(([key,value])=>`<div><dt>${esc(key)}</dt><dd>${activityText(value ?? '—')}</dd></div>`).join('')}</dl></details>
    <div class="row end"><button type="button" class="btn" data-activity-copy aria-label="Copy activity details">${icon('copy')}<span data-copy-label>Copy details</span></button>${agent ? btn('access','Review access','',`data-id="${esc(id)}"`) : ''}${btn('close','Done','primary')}</div>
  </div>`);
}

document.addEventListener('click', event => {
  const copyBtn = event.target.closest('button[data-activity-copy]');
  if (!copyBtn || copyBtn.disabled || !lastActivityDetailsCopyText) return;
  copyTextWithFeedback(lastActivityDetailsCopyText, copyBtn, 'Copy details', 'Activity details copied.');
});

document.addEventListener('keydown', event => {
  if (event.key !== 'Escape' || page !== 'activity') return;
  if (modal.open || review.open || promptBox.open || document.querySelector('dialog[open]')) return;
  const hasActiveFilter = Boolean(
    utilityFilters.query.trim() || utilityFilters.agent || utilityFilters.status || utilityFilters.category
  );
  if (!hasActiveFilter) return;
  const target = event.target;
  if (target?.matches?.('input[type="search"]') && target.value) return;
  if (target && !target.closest?.('.utility-activity') && target !== document.body && target !== main) return;
  event.preventDefault();
  clearTimeout(utilitySearchTimer);
  utilityFilters = { query: '', agent: '', status: '', category: '' };
  render();
  document.querySelector('[data-util-filter="query"]')?.focus();
});
