// Activity tab views, filters, server-side audit/diagnostics loading, and row actions.
function utilityActivityControls() {
  const section = utilityActivitySection;
  const help = {
    recent:'Open a request to see what happened. The latest 50 requests appear here until the app restarts.',
    failures:'Review failed and blocked tool calls saved to tool-failures.jsonl to spot patterns and fix rough edges.',
    audit:'Search the saved log for agent changes and selected actions. Some events have no agent listed.',
    ptys:'These commands run in the background. Stopping a terminal ends the work in it.',
    tabs:'These tabs are visible through the connected browser. Refresh after opening or closing a tab.',
    rollbacks:'Check the file name and time before restoring. The saved copy will replace the current file.',
    doctor:'Check how this computer connects to your apps. Run the checks again after making a change.'
  };
  const hasFilters = ['recent', 'audit'].includes(section);
  const isFailures = section === 'failures';
  const agents = utilityAgents();
  if (utilityFilters.agent && !agents.some(([id]) => id === utilityFilters.agent)) {
    agents.push([utilityFilters.agent, 'Former agent']);
  }
  const results = section==='audit' ? [['recorded','Recorded']] : [['ok','Done'],['declined','Declined'],['timeout','Timed out']];
  const categories = section==='audit' ? ['Access','Files','Desktop','Terminal','System'] : consoleGroups.map(([name])=>name);
  return `<p class="activity-help muted">${help[section]}</p>
  <div class="utility-toolbar">
    ${hasFilters ? `<div class="utility-controls">
      <label class="search">${icon('search')}<input type="search" aria-label="Search history" placeholder="${section==='audit'?'Search saved log':'Search activity'}" data-util-filter="query" value="${esc(utilityFilters.query)}"></label>
      <select class="utility-input" aria-label="Filter by agent" data-util-filter="agent">${utilityOptions([['', 'All agents'], ...agents], utilityFilters.agent)}</select>
      <select class="utility-input" aria-label="Filter by action type" data-util-filter="category">${utilityOptions([
        ['', 'All actions'], ...categories.map(name=>[name,name]),
      ], utilityFilters.category)}</select>
      <select class="utility-input" aria-label="Filter by status" data-util-filter="status">${utilityOptions([
        ['', 'All results'], ...results, ['issues', 'Failed or blocked'], ['blocked', 'Blocked'], ['error', 'Failed'],
      ], utilityFilters.status)}</select>
    </div>` : isFailures ? `<div class="utility-controls">
      <select class="utility-input" aria-label="Filter failure window" data-util-filter="window">${utilityOptions([
        ['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['all', 'All recorded'],
      ], utilityFilters.window || '24h')}</select>
    </div>` : ''}
    ${utilityButton('util-activity-refresh', section === 'doctor' ? 'Run checks' : 'Refresh')}
  </div>`;
}

function utilityBrowserTabs(data) {
  if (data.transport === 'none') return utilityEmpty('No browser is connected. Open Settings → Connections to check the Chrome extension, then refresh this list.');
  const source = data.transport === 'extension' ? 'Chrome extension' :
    data.profile === 'agent' ? 'Separate browser' : data.profile === 'user' ? 'My browser' : 'Browser debugging connection';
  const tabs = data.tabs ?? [];
  return `<p class="utility-source muted">${source}</p>${tabs.length ? utilityTable(
    ['Tab', 'Address', 'Window', 'Status'],
    tabs.map(tab => [`<span dir="auto">${esc(tab.title || 'Untitled tab')}</span>`, activityText(tab.url || '—'),
      esc(tab.window_id ?? '—'), tab.active ? utilityStatus('Active', 'good') : esc(tab.status || '—')])
  ) : utilityEmpty('No tabs returned.')}`;
}

function utilityTerminals(sessions) {
  if (!sessions.length) return utilityEmpty('No open terminals. When an agent starts an interactive command, it appears here.');
  return utilityTable(['Command', 'Time open', 'Status', 'Actions'],
    sessions.map(session => [`${activityText(session.command || 'Terminal')}
      <details class="terminal-details"><summary>Technical details</summary>
        ${utilityPairs([['Session',session.session_id],['Process ID',session.pid],['Buffered output',utilityBytes(session.buffer_bytes)]])}
      </details>`, esc(utilityElapsed(session.uptime_secs)),
      session.alive === false ? utilityStatus('Exited') : utilityStatus('Running', 'good'),
      utilityButton('util-terminal-stop', 'Stop', { extra: `data-id="${esc(session.session_id)}"`, variant: 'danger',disabled:session.alive===false })]));
}

function utilityRollbackPaths(entry) {
  return entry.paths?.length ? entry.paths : [entry.path || entry.id];
}

function utilityRollbacks(rollbacks) {
  if (!rollbacks.length) return utilityEmpty('No saved copies yet. This list only includes edits that created a backup.');
  return utilityTable(['Files', 'Saved', 'Size', 'Actions'], rollbacks.map(entry => [
    utilityRollbackPaths(entry).map(esc).join('<br>'),
    esc(utilityTime(entry.created_at)), esc(utilityBytes(entry.bytes)),
    utilityButton('util-restore', 'Restore', { extra: `data-id="${esc(entry.id)}"` }),
  ]));
}

function utilityDiagnostics(data) {
  const names = {
    policy: 'Access policy file', extension: 'Chrome extension', browser: 'Browser installation',
    oauth: 'App sign-in', ext_token: 'Extension authentication', tunnel: 'Remote access', port: 'Local service',
  };
  const checks = data?.checks ?? [];
  const advice = {
    policy:'Review the saved rules in Settings → Access rules.',
    extension:'Open Chrome and check the extension in Settings → Connections.',
    browser:'Check that Chrome or another supported browser is installed.',
    tunnel:'If you use a cloud app, open Desk → Manage connection. Local apps can still connect.',
    ext_token:'The extension is limited to local connections.'
  };
  return `<div class="utility-diagnostics">
    <section aria-label="System checks">
      ${checks.length ? checks.map(check => `<div class="diagnostic-item">
        ${utilityInfo(names[check.name] ?? check.name, check.ok ? '' : advice[check.name] ?? check.detail,
          utilityStatus(check.ok ? 'Pass' : 'Check needed', check.ok ? 'good' : 'warn'))}
        <details><summary>Technical details</summary><small>${activityText(check.detail)}</small></details>
      </div>`).join('') : utilityEmpty('No checks returned.')}
    </section>
    <section aria-label="Computer details">
      <h3>Computer details</h3>
      ${utilityComputerDetails()}
    </section>
  </div>`;
}

function utilityFailures(data) {
  const total = data?.total_failures ?? 0;
  const win = data?.window || '24h';
  const tools = data?.by_tool ?? [];
  const patterns = data?.top_patterns ?? [];
  const recent = data?.recent ?? [];
  const footer = data?.path
    ? `<details class="utility-details"><summary>Where is the failure log saved?</summary><code>${esc(data.path)}</code></details>`
    : '';
  if (!total) {
    return utilityEmpty(`No failed tool calls recorded in the ${win} window.`) + footer;
  }
  return `${utilityPairs([['Window', win], ['Total failures', String(total)], ['Distinct tools', String(tools.length)]])}
    ${tools.length ? `<h3>Top failing tools</h3>${utilityTable(['Tool', 'Failures', 'Top category', 'Avg time'],
      tools.map(row => [`<code>${esc(row.tool)}</code>`, esc(String(row.count)), esc(row.top_category || '—'), `${esc(String(row.avg_duration_ms ?? 0))} ms`]))}` : ''}
    ${patterns.length ? `<h3>Top failure patterns</h3>${utilityTable(['Count', 'Tool', 'Category', 'Pattern'],
      patterns.map(row => [esc(String(row.count)), `<code>${esc(row.tool)}</code>`, esc(row.category || '—'), activityText(row.pattern || '')]))}` : ''}
    ${recent.length ? `<h3>Recent failures</h3>${utilityTable(['Time', 'Agent', 'Tool', 'Category', 'Error'],
      recent.slice(0, 25).map(row => [esc(utilityTime(row.ts)), esc(row.agent_id || 'primary'), `<code>${esc(row.tool)}</code>`, esc(row.category || '—'), activityText(row.error || '')]))}` : ''}
    ${footer}`;
}

function utilityActivityKey(section) {
  if (section === 'failures') return `failures:${utilityFilters.window || '24h'}`;
  if (section !== 'audit') return section;
  return `audit:${utilityFilters.query.trim()}|${utilityFilters.agent}|${utilityFilters.category}|${utilityFilters.status}`;
}

let lastAuditData = null;

function utilityActivityResults() {
  const section = utilityActivitySection;
  if (section === 'recent') return utilityLogRows(S?.recent_activity ?? [], false);
  const item = utilityActivityData.get(utilityActivityKey(section));
  if (!item || item.pending) {
    const stale = item?.data || (section === 'audit' ? lastAuditData : null);
    if (!stale) return utilityEmpty('Loading…');
    if (section === 'audit') return utilityLogRows(stale.entries ?? [], true)
      + (stale.path ? `<details class="utility-details"><summary>Where is the log saved?</summary><code>${esc(stale.path)}</code></details>` : '');
    if (section === 'failures') return utilityFailures(stale);
  }
  if (item?.error) return utilityEmpty(item.error);
  const data = item.data;
  if (section === 'failures') return utilityFailures(data);
  if (section === 'audit') {
    lastAuditData = data;
    return utilityLogRows(data.entries ?? [], true)
      + (data.path ? `<details class="utility-details"><summary>Where is the log saved?</summary><code>${esc(data.path)}</code></details>` : '');
  }
  if (section === 'ptys') return utilityTerminals(data.sessions ?? []);
  if (section === 'tabs') return utilityBrowserTabs(data);
  if (section === 'rollbacks') return utilityRollbacks(data.rollbacks ?? []);
  return utilityDiagnostics(data);
}

function utilityPaintActivity() {
  const element = document.getElementById('utility-activity-results');
  if (!element) return;
  const item = utilityActivitySection === 'recent' ? null : utilityActivityData.get(utilityActivityKey(utilityActivitySection));
  element.setAttribute?.('aria-busy', item?.pending ? 'true' : 'false');
  setHtml(element, utilityActivityResults());
}

async function utilityLoadActivity(section, force = false) {
  const path = utilityActivityPaths[section];
  if (!path) return;
  const key = utilityActivityKey(section);
  const previous = utilityActivityData.get(key);
  if (previous?.pending || (previous && !previous.error && !force)) return;
  const item = { pending: true, data: previous?.data };
  if (section === 'audit') {
    for (const cachedKey of utilityActivityData.keys()) {
      if (cachedKey.startsWith('audit:')) utilityActivityData.delete(cachedKey);
    }
  }
  utilityActivityData.set(key, item);
  if (section === utilityActivitySection) utilityPaintActivity();
  try {
    let query = '';
    if (section === 'failures') {
      const params = new URLSearchParams({ window: utilityFilters.window || '24h', limit: '25' });
      query = '?' + params.toString();
    } else if (section === 'audit') {
      const params = new URLSearchParams({ limit: '100' });
      if (utilityFilters.query.trim()) params.set('q', utilityFilters.query.trim());
      if (utilityFilters.agent) params.set('agent', utilityFilters.agent);
      if (utilityFilters.category) params.set('category', utilityFilters.category);
      if (utilityFilters.status) params.set('status', utilityFilters.status);
      query = '?' + params.toString();
    }
    item.data = await api(path + query);
    if (!item.data) throw new Error('Empty response');
  } catch {
    item.error = 'Could not load these results. Try refreshing.';
  } finally {
    item.pending = false;
    if (key === utilityActivityKey(utilityActivitySection)) utilityPaintActivity();
  }
}

function utilitiesOpenActivity(section = 'recent', agent = '') {
  if (!utilityActivitySections.some(([id]) => id === section)) return;
  utilityActivitySection = section;
  utilityFilters = { query: '', agent, status: '', category: '', window: '24h' };
  utilityActivityData.delete(utilityActivityKey(section));
}

async function utilitiesRefreshActivity() {
  if (utilityActivitySection === 'recent') {
    utilityPaintActivity();
  } else {
    await utilityLoadActivity(utilityActivitySection, true);
  }
}

function utilityRenderActivity() {
  const section = utilityActivitySection;
  queueMicrotask(() => {
    if (utilityCurrentPage === 'activity' && section === utilityActivitySection &&
        document.getElementById('utility-activity-results')) utilityLoadActivity(section);
  });
  return `<section class="utility-view utility-activity" aria-label="Activity">
    ${utilitySections(utilityActivitySections, section, 'util-activity-section', 'Activity sections')}
    ${utilityActivityControls()}
    <div id="utility-activity-results">${utilityActivityResults()}</div>
  </section>`;
}

async function utilitiesActivityAction(action, button) {
  const { section, id } = button.dataset;
  switch (action) {
    case 'util-event':
      openActivityEvent(Number(button.dataset.index));
      return true;
    case 'util-clear-filters':
      clearTimeout(utilitySearchTimer);
      utilityFilters = {query:'',agent:'',status:'',category:'',window:utilityFilters.window || '24h'};
      render();
      document.querySelector('[data-util-filter="query"]')?.focus();
      return true;
    case 'util-activity-section':
      if (utilityActivitySection === section) return true;
      clearTimeout(utilitySearchTimer);
      utilityFilters.query = '';
      utilityFilters.status = '';
      utilityFilters.category = '';
      utilityActivitySection = section;
      utilityActivityData.delete(utilityActivityKey(section));
      syncHash();
      render();
      document.querySelector('.utility-activity [aria-current="true"]')?.focus();
      return true;
    case 'util-activity-refresh':
      button.disabled = true;
      try {
        if (utilityActivitySection === 'recent') await refresh();
        await utilitiesRefreshActivity();
      } finally {
        button.disabled = false;
      }
      return true;
    case 'util-terminal-stop': {
      const session = utilityActivityData.get('ptys')?.data?.sessions?.find(item => item.session_id === id);
      const cmd = session?.command ? ` (${session.command})` : '';
      if (!await confirmAction('Stop terminal?', `This stops the running terminal command${cmd} and closes its session.`, 'Stop terminal')) return true;
      await api(`/ptys/${encodeURIComponent(id)}`, 'DELETE');
      toast('Terminal stopped.');
      await utilityLoadActivity('ptys', true);
      return true;
    }
    case 'util-restore': {
      const entry = utilityActivityData.get('rollbacks')?.data?.rollbacks?.find(item => item.id === id);
      if (!entry) return true;
      const paths = utilityRollbackPaths(entry);
      if (!await confirmAction('Restore file snapshot?', `This replaces the current contents of ${paths.join(', ')} with the saved snapshot.`, 'Restore files')) return true;
      await api(`/rollbacks/${encodeURIComponent(id)}/restore`, 'POST');
      toast('File snapshot restored.');
      await utilityLoadActivity('rollbacks', true);
      return true;
    }
    default:
      return false;
  }
}
