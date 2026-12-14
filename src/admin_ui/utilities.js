// Activity and Settings share the portal's current state, requests, and dialogs.
const utilityActivitySections = [
  ['recent', 'Recent'], ['audit', 'Audit log'], ['ptys', 'Terminals'],
  ['tabs', 'Browser tabs'], ['rollbacks', 'File restores'], ['doctor', 'Diagnostics'],
];
const utilitySettingsSections = [
  ['connections', 'Connections', 'link'], ['indicators', 'Browser indicators', 'mouse'],
  ['access', 'Access rules', 'shield'], ['updates', 'Updates', 'refresh'], ['computer', 'This computer', 'screen'],
];
const utilityActivityPaths = {
  audit: '/audit', ptys: '/ptys', tabs: '/browser-tabs', rollbacks: '/rollbacks', doctor: '/doctor',
};
const utilityActivityData = new Map();
const utilityDrafts = new Map();
const utilitySaving = new Set();
let utilityActivitySection = 'recent';
let utilitySettingsSection = 'connections';
let previewAgentId = 'primary';
let utilityFilters = { query: '', agent: '', status: '', category: '' };
let utilitySearchTimer;
let utilityCurrentPage;
let utilityUpdateBusy = '';
let updating = false;
let utilityUpdateNote = '';
let utilityGuard = { mode: 'command', target: 'primary', value: '', result: '', pending: false };

function utilityButton(action, label, { extra = '', variant = '', disabled = false } = {}) {
  return `<button type="button" class="btn small ${variant}" data-action="${action}" ${extra}${disabled ? ' disabled' : ''}>${esc(label)}</button>`;
}

function utilityEmpty(message) {
  return `<p class="utility-empty muted">${esc(message)}</p>`;
}

function utilityTable(headers, rows) {
  return `<div class="utility-table-wrap" role="region" aria-label="Results" tabindex="0">
    <table class="utility-table"><thead><tr>${headers.map(label => `<th scope="col">${esc(label)}</th>`).join('')}</tr></thead>
    <tbody>${rows.map(cells => `<tr>${cells.map((cell,i) => `<td data-label="${esc(headers[i])}">${cell}</td>`).join('')}</tr>`).join('')}</tbody></table>
  </div>`;
}

function utilityInfo(label, detail, control = '') {
  return `<div class="utility-info"><div><strong>${esc(label)}</strong>${detail ? `<div class="muted">${esc(detail)}</div>` : ''}</div>${control}</div>`;
}

function utilityPairs(pairs) {
  return `<dl class="utility-pairs">${pairs.map(([label, value]) =>
    `<div><dt>${esc(label)}</dt><dd>${esc(value ?? '—')}</dd></div>`).join('')}</dl>`;
}

function utilityStatus(label, tone = '') {
  return `<span class="utility-status ${tone}">${esc(label)}</span>`;
}

function utilityTime(value) {
  if (value == null || value === '' || value === 0 || value === '0') return '—';
  const date = new Date(value);
  const ms = date.valueOf();
  if (Number.isNaN(ms) || ms <= 0) return '—';
  return date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
}

function utilityBytes(value) {
  if (value == null || !Number.isFinite(Number(value)) || Number(value) < 0) return '—';
  const n = Number(value);
  if (n < 1024) return `${formatCount(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function utilityPolicy() {
  return P ?? S?.policy;
}

function utilityAgents() {
  const policy = utilityPolicy();
  return [['primary', policy?.visual_indicators?.primary_name || 'Primary agent'],
    ...(policy?.agents ?? []).map(agent => [agent.id, agent.name])];
}

function utilityOptions(options, value) {
  return options.map(([id, label]) =>
    `<option value="${esc(id)}"${String(value) === String(id) ? ' selected' : ''}>${esc(label)}</option>`
  ).join('');
}

function utilitySections(sections, current, action, label) {
  return `<nav class="utility-nav" aria-label="${label}">${sections.map(([id, name, mark]) => {
    const dirty = action === 'util-settings-section' && utilityDrafts.has(id)
      ? '<span class="dirty-dot" aria-label="Unsaved edits"></span>' : '';
    return btn(action,(mark?icon(mark):'')+esc(name)+dirty,'small',`data-section="${id}"${id === current ? ' aria-current="true"' : ''}`);
  }).join('')}</nav>`;
}

function utilitySyncDirty() {
  if (S) renderBar();
  document.querySelectorAll('.utility-settings [data-action="util-settings-section"]').forEach(button => {
    const isDirty = utilityDrafts.has(button.dataset.section);
    const existing = button.querySelector('.dirty-dot');
    if (isDirty && !existing) {
      const dot = document.createElement('span');
      dot.className = 'dirty-dot';
      dot.setAttribute('aria-label', 'Unsaved edits');
      button.append(dot);
    } else if (!isDirty && existing) {
      existing.remove();
    }
  });
}

function utilityActivityControls() {
  const section = utilityActivitySection;
  const help = {
    recent:'Open a request to see what happened. The latest 50 requests appear here until the app restarts.',
    audit:'Search the saved log for agent changes and selected actions. Some events have no agent listed.',
    ptys:'These commands run in the background. Stopping a terminal ends the work in it.',
    tabs:'These tabs are visible through the connected browser. Refresh after opening or closing a tab.',
    rollbacks:'Check the file name and time before restoring. The saved copy will replace the current file.',
    doctor:'Check how this computer connects to your apps. Run the checks again after making a change.'
  };
  const hasFilters = ['recent', 'audit'].includes(section);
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

function utilityElapsed(seconds) {
  if (seconds == null || !Number.isFinite(Number(seconds)) || Number(seconds) < 0) return '—';
  const s = Math.floor(Number(seconds));
  if (s < 60) return `${formatCount(s)} sec`;
  if (s < 3600) return `${formatCount(Math.floor(s / 60))} min`;
  if (s < 86400) {
    const hrs = Math.floor(s / 3600);
    const mins = Math.floor((s % 3600) / 60);
    return mins ? `${formatCount(hrs)} hr ${mins} min` : `${formatCount(hrs)} hr`;
  }
  const days = Math.floor(s / 86400);
  const hrs = Math.floor((s % 86400) / 3600);
  return hrs ? `${formatCount(days)} ${days === 1 ? 'day' : 'days'} ${hrs} hr` : `${formatCount(days)} ${days === 1 ? 'day' : 'days'}`;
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

function utilityComputerDetails() {
  const host = S?.host ?? {};
  const extension = S?.extension ?? {};
  return utilityPairs([
        ['App version', S?.version], ['Operating system', [host.os, host.arch].filter(Boolean).join(' ') || null],
        ['Process ID', host.pid], ['Service port', host.port], ['Service address', S?.local_url],
        ['Extension version', extension.connected ? extension.version : 'Disconnected'],
        ['Extension connected since', utilityTime(extension.connected_since)],
        ['Agent windows', extension.agent_windows], ['Access policy file', S?.policy_path],
  ]);
}

function utilityComputer() {
  return `<h2>This computer</h2><div class="setting-sheet">
    ${utilityInfo('Connection checks','Check this computer, Chrome and remote access.',
        btn('desk-activity','Run checks','small','data-section="doctor"'))}
    ${utilityComputerDetails()}</div>`;
}

function utilityActivityKey(section) {
  if (section !== 'audit') return section;
  return `audit:${utilityFilters.query.trim()}|${utilityFilters.agent}|${utilityFilters.category}|${utilityFilters.status}`;
}

function utilityActivityResults() {
  const section = utilityActivitySection;
  if (section === 'recent') return utilityLogRows(S?.recent_activity ?? [], false);
  const item = utilityActivityData.get(utilityActivityKey(section));
  if (!item || item.pending) return utilityEmpty('Loading…');
  if (item.error) return utilityEmpty(item.error);
  const data = item.data;
  if (section === 'audit') return utilityLogRows(data.entries ?? [], true)
    + (data.path ? `<details class="utility-details"><summary>Where is the log saved?</summary><code>${esc(data.path)}</code></details>` : '');
  if (section === 'ptys') return utilityTerminals(data.sessions ?? []);
  if (section === 'tabs') return utilityBrowserTabs(data);
  if (section === 'rollbacks') return utilityRollbacks(data.rollbacks ?? []);
  return utilityDiagnostics(data);
}

function utilityPaintActivity() {
  const element = document.getElementById('utility-activity-results');
  if (element) setHtml(element, utilityActivityResults());
}

async function utilityLoadActivity(section, force = false) {
  const path = utilityActivityPaths[section];
  if (!path) return;
  const key = utilityActivityKey(section);
  const previous = utilityActivityData.get(key);
  if (previous?.pending || previous && !force) return;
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
    if (section === 'audit') {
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
  utilityFilters = { query: '', agent, status: '', category: '' };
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

function utilityConnections() {
  return `${utilityChrome()}
    <h2>Remote access</h2><div class="setting-sheet remote-settings">${connections(false,true)}</div>
    <h2>Primary link</h2><div class="setting-sheet">
    ${utilityInfo(utilityPolicy().visual_indicators.primary_name, 'Pausing the agents on Desk leaves this separate link active.',
      utilityButton('agent-link', 'Manage link', {extra:'data-id="primary"'}))}</div>`;
}

function utilitySafeLink(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' ? esc(url.href) : '';
  } catch {
    return '';
  }
}

function utilityChrome() {
  return `<h2>Chrome extension</h2><div class="setting-sheet" id="chrome-status">${utilityChromePanel()}</div>`;
}
function utilityChromePanel() {
  const extension = S?.extension ?? {};
  const store = utilitySafeLink(S?.cws_url);
  return `${utilityInfo(extension.connected?'Connected':'Disconnected',
      extension.connected?'Agents with browser access can work in your signed-in tabs.':'Set up the extension to let agents use your signed-in Chrome tabs.',
      utilityStatus(extension.connected?'Online':'Offline',extension.connected?'good':'warn'))}
    <div class="utility-controls">
      ${utilityButton('util-state-refresh','Check connection')}
      ${utilityButton('util-extension-reload','Reload extension',{disabled:!extension.connected})}
      ${btn('desk-activity','View tabs','small','data-section="tabs"')}
    </div>
    <div data-util-extension-status role="status" class="utility-inline-status muted"></div>
    <details class="setup-chrome" ${extension.connected?'':'open'}><summary>Set up Chrome</summary>
      <div class="utility-controls">
        ${store ? `<a class="btn small" href="${store}" target="_blank" rel="noopener noreferrer">Open Chrome Web Store</a>` : ''}
        ${utilityButton('util-open-chrome-extensions','Open extensions')}
      </div>
      ${S?.extension_dir ? `<ol><li>In Chrome, open Extensions and turn on Developer mode.</li>
        <li>Choose <strong>Load unpacked</strong> and select this folder.</li>
        <li>Return here and select <strong>Check connection</strong>.</li></ol>
        <small><code>${esc(S.extension_dir)}</code></small>
        <div class="utility-controls">${utilityButton('util-copy-extension','Copy folder path')}${utilityButton('util-open-extension-dir','Open folder')}</div>`
        : '<p>Enable the computer-use-mini extension in Chrome, then check the connection here.</p>'}
    </details>
    ${extension.connected ? `<details><summary>Connection details</summary>${utilityPairs([
      ['Extension version', extension.version], ['Connected since', utilityTime(extension.connected_since)],
      ['Agent windows', extension.agent_windows],
    ])}</details>` : ''}`;
}

function utilityField(label, control) {
  return `<label class="utility-field"><span>${esc(label)}</span>${control}</label>`;
}

function utilityCheck(name, label, checked, detail = '') {
  return `<label class="utility-check"><span><strong>${esc(label)}</strong>
    ${detail ? `<small class="muted">${esc(detail)}</small>` : ''}</span>
    <input type="checkbox" role="switch" name="${name}"${checked ? ' checked' : ''}></label>`;
}

function utilitySelect(name, options, value) {
  return `<select class="utility-input" name="${name}">${utilityOptions(options, value)}</select>`;
}

function utilitySettingsForm(section, fields) {
  if (!utilityPolicy()) return utilityEmpty('Settings are unavailable until the computer responds.');
  const saving = utilitySaving.has(section);
  const edited = utilityDrafts.has(section);
  return `<form class="utility-settings-form" data-util-settings-form="${section}">
    <fieldset${saving ? ' disabled' : ''}><div class="setting-sheet">${fields}</div><div class="utility-save">
      <button class="btn small primary" type="submit"${edited ? '' : ' disabled'}>Save</button>
      ${utilityButton('util-discard', 'Discard edits', { extra: `data-section="${section}"`, disabled: !edited })}
      ${utilityButton('util-state-refresh', 'Reload saved settings', { extra: 'data-util-rebase hidden' })}
      <span class="muted" data-util-save-status role="status">${saving ? 'Saving…' : edited ? 'Unsaved edits' : ''}</span>
    </div></fieldset>
  </form>`;
}

function utilityIndicatorValues() {
  const values = { ...utilityPolicy()?.visual_indicators, ...utilityDrafts.get('indicators') };
  const color = /^#[0-9a-f]{6}$/i.test(values.primary_color ?? '') ? values.primary_color : '#e84a27';
  return { ...values, primary_color: color };
}

function utilityIndicatorPreview(values) {
  const app = previewAgentId !== 'primary' && agentById(previewAgentId);
  const color = app ? safeColor(app.color) : values.primary_color;
  const name = app?.name || values.primary_name?.trim() || 'Primary agent';
  const enabled = values.enabled !== false;
  const group = enabled && values.show_tab_groups !== false;
  const border = enabled && values.show_border !== false;
  const cursor = enabled && values.show_cursor !== false;
  const [red, green, blue] = color.slice(1).match(/../g).map(channel => {
    const value = parseInt(channel, 16) / 255;
    return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
  });
  const ink = .2126 * red + .7152 * green + .0722 * blue > .179 ? '#151515' : '#fff';
  return `<figure class="utility-preview" style="--preview-color:${color};--preview-ink:${ink}">
    <figcaption>Preview</figcaption>
    <div class="utility-preview-tabs" aria-label="Browser tab">
      ${group ? `<span class="utility-preview-chip" dir="auto" title="${esc(name)}">${esc(name)}</span>` : ''}
      <span class="utility-preview-tab">Agent tab</span><span class="preview-personal-tab">Your tab</span>
    </div>
    <div class="preview-url">example.com/workspace</div>
    <button type="button" class="utility-preview-page${border ? ' framed' : ''}" data-action="util-preview-cursor"
      aria-label="Move the preview cursor"${cursor ? '' : ' disabled'}>
      ${border ? `<span class="utility-preview-chip" dir="auto" title="${esc(name)}">${esc(name)}</span>` : ''}
      <span class="preview-lines" aria-hidden="true"><i></i><i></i><i></i><i></i></span>
      ${cursor ? `<span class="utility-preview-pointer" aria-hidden="true">${icon('mouse')}</span>` : ''}
    </button>
    <small>${cursor?'Select the page to move the sample cursor.':enabled?'Cursor hidden.':'Browser indicators are off.'}</small>
    ${app?btn('agent','Edit name and color','small plain',`data-id="${esc(app.id)}"`):''}
  </figure>`;
}

function utilityIndicators() {
  const values = utilityIndicatorValues();
  if (!agentById(previewAgentId)) previewAgentId='primary';
  return `<h2>Browser indicators</h2><div class="utility-indicator-layout">${utilitySettingsForm('indicators', `
    ${utilityCheck('enabled', 'Show agent indicators', values.enabled ?? true, 'Mark tabs while an agent works in Chrome.')}
    <fieldset class="indicator-options" ${values.enabled===false?'disabled':''}>
      ${utilityCheck('show_tab_groups', 'Group tabs by agent', values.show_tab_groups ?? true)}
      ${utilityCheck('show_cursor', 'Show the agent’s cursor', values.show_cursor ?? true)}
      ${utilityCheck('show_border', 'Frame the active page', values.show_border ?? true)}
    </fieldset>
    ${utilityField('When an agent finishes with a tab', utilitySelect('on_finish', [['release', 'Leave the tab open'], ['close', 'Close the tab']], values.on_finish ?? 'release'))}
    <div class="utility-fields primary-color">
      ${utilityField('Primary agent name', `<input class="utility-input" name="primary_name" maxlength="128" value="${esc(values.primary_name ?? '')}">`)}
      ${utilityField('Color', `<input class="utility-input utility-color" type="color" name="primary_color" value="${values.primary_color}">`)}
    </div>`) }
    <div class="setting-sheet indicator-sample">
      ${utilityField('Preview as',`<select class="utility-input" id="preview-agent">${utilityOptions(utilityAgents(),previewAgentId)}</select>`)}
      <div class="utility-preview-target">${utilityIndicatorPreview(values)}</div>
    </div></div>`;
}

function utilityVersion(version) {
  return String(version ?? '').replace(/^v/i, '');
}

function utilityUpdateLabel(update) {
  const current = utilityVersion(update.current_version || S?.version);
  const latest = utilityVersion(update.latest_version);
  if (update.last_error || update.state === 'error') return update.last_error || 'An update error occurred.';
  if (utilityUpdateBusy === 'check' || update.state === 'checking') return 'Checking for updates…';
  if (utilityUpdateBusy === 'apply' || ['downloading', 'applying', 'restarting'].includes(update.state)) return 'Installing update…';
  if (update.update_available) return latest ? `Version ${latest} is available.` : 'An update is available.';
  if (update.state === 'up_to_date') return current ? `Version ${current} is up to date.` : 'Up to date.';
  return current ? `Installed version ${current}` : 'Version unavailable.';
}

function utilityUpdateStatus() {
  const update = S?.update ?? {};
  const isUpdating = updating || Boolean(utilityUpdateBusy) || ['checking', 'downloading', 'applying', 'restarting'].includes(update.state);
  return `<div>
      <strong>${esc(utilityUpdateLabel(update))}</strong>
      ${update.last_checked_at ? `<div class="muted">Last checked ${esc(utilityTime(update.last_checked_at))}</div>` : ''}
    </div><div class="utility-controls">
      ${utilityButton('util-update-check', 'Check for updates', { disabled: isUpdating })}
      ${update.update_available ? utilityButton('util-update-apply', 'Install update', { disabled: isUpdating, variant: 'primary' }) : ''}
    </div>`;
}
function utilityUpdates() {
  const values = { ...utilityPolicy()?.auto_update, ...utilityDrafts.get('updates') };
  return `<h2>Updates</h2>
    <div class="utility-info" id="update-status" aria-live="polite">${utilityUpdateStatus()}</div>
    <div role="status" class="utility-inline-status muted">${esc(utilityUpdateNote)}</div>
    ${utilitySettingsForm('updates', `
      ${utilityCheck('enabled', 'Install updates automatically', values.enabled, 'An update can restart the app and interrupt active work.')}
      ${utilityCheck('auto_reload_extension', 'Reload the Chrome extension after updates', values.auto_reload_extension ?? true)}
      ${utilityField('Extension folder (optional)', `<input class="utility-input" name="extension_dir" autocomplete="off" placeholder="Detect automatically…" value="${esc(values.extension_dir??'')}">`)}
      <small>Choose Stable for regular updates. Prerelease includes early versions for testing.</small>
      <div class="utility-fields">
        ${utilityField('Check every (hours)', `<input class="utility-input" name="check_interval_hours" type="number" min="1" max="168" required value="${esc(values.check_interval_hours ?? 24)}">`)}
        ${utilityField('Release channel', utilitySelect('channel', [['stable', 'Stable'], ['prerelease', 'Prerelease']], values.channel ?? 'stable'))}
      </div>`)}`;
}

function utilityProtected() {
  const lists = S?.protected;
  if (!lists) return utilityEmpty('Protected paths and services are unavailable.');
  return `<details class="utility-details"><summary>Protected paths and services</summary>
    ${[['Paths', lists.paths], ['Services', lists.services]].map(([label, values]) =>
      `<h3>${label}</h3><ul>${(values ?? []).map(value => `<li><code>${esc(value)}</code></li>`).join('') || '<li>None listed.</li>'}</ul>`
    ).join('')}</details>`;
}

function utilityGuardTest() {
  const available = utilityAgents();
  const target = available.some(([id]) => id === utilityGuard.target) ? utilityGuard.target : 'primary';
  return `<div class="utility-rule"><h3>Check access</h3>
    <p class="muted">Test the saved rules for a command or file path without running the command or editing a file.</p>
    <form class="utility-settings-form" data-util-guard-form>
      <div class="utility-fields">
        ${utilityField('What to check', utilitySelect('mode', [['command', 'Command'], ['path', 'File or folder path']], utilityGuard.mode))}
        ${utilityField('Agent', utilitySelect('target', available, target))}
      </div>
      ${utilityField('Command or path', `<input class="utility-input" name="value" value="${esc(utilityGuard.value)}" required>`)}
      <button type="submit" class="btn small"${utilityGuard.pending ? ' disabled' : ''}>Check rules</button>
      <div data-util-guard-result role="status" class="utility-inline-status">${utilityGuard.pending ? 'Checking…' : utilityGuard.result}</div>
    </form>
  </div>`;
}

function utilityAccess() {
  return `<h2>Access rules</h2>
    ${utilityInfo('Primary link access', 'Tools, folder limits, browser profile, and safeguards for the primary link are managed in one place. To change another agent’s access, select its tool count on Desk.',
      utilityButton('primary-access', 'Edit access', { variant: 'primary', disabled: !utilityPolicy() }))}
    ${utilityGuardTest()}${utilityProtected()}
    ${utilityInfo('Reload saved rules', 'Use this after editing the settings file outside the app.',
      utilityButton('util-policy-reload', 'Reload from disk', { disabled: !utilityPolicy() }))}`;
}

function utilitySettingsContent() {
  return ({
    connections: utilityConnections, computer: utilityComputer, indicators: utilityIndicators,
    updates: utilityUpdates, access: utilityAccess,
  })[utilitySettingsSection]();
}

function utilityRenderSettings() {
  return `<section class="utility-view utility-settings" aria-label="Settings">
    ${utilitySections(utilitySettingsSections, utilitySettingsSection, 'util-settings-section', 'Settings sections')}
    <div class="utility-settings-content">${utilitySettingsContent()}</div>
  </section>`;
}

function renderUtilities(page) {
  utilityCurrentPage = page;
  return page === 'activity' ? utilityRenderActivity() : utilityRenderSettings();
}

function utilityPatchValue(name, value) {
  if (['check_interval_hours', 'max_fs_depth'].includes(name)) return Number(value);
  if (['allowed_paths', 'denied_paths'].includes(name)) return String(value).split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  return value;
}

async function utilitySaveSettings(form) {
  const section = form.dataset.utilSettingsForm;
  const draft = utilityDrafts.get(section);
  if (!draft || utilitySaving.has(section)) return;
  const policy = utilityPolicy();
  if (!policy) return;
  const key = { indicators: 'visual_indicators', updates: 'auto_update', access: 'global' }[section];
  const changedFields = Object.fromEntries(Object.entries(draft).map(([name, value]) => [name, utilityPatchValue(name, value)]));
  const next = structuredClone(policy);
  next[key] = { ...next[key], ...changedFields };
  form.querySelector('fieldset').disabled = true;
  form.querySelector('[data-util-save-status]').textContent = 'Saving…';
  utilitySaving.add(section);
  let message;
  let conflict = false;
  try {
    const saved = await savePolicy(next);
    if (saved === false) throw new Error('Save failed');
    utilityDrafts.delete(section);
    utilitySyncDirty();
    message = 'Saved';
  } catch (error) {
    message = 'Could not save. Your edits are still here.';
    conflict = error.status === 412;
    if (conflict) message = 'The saved settings changed. Reload them, then review and save your edits.';
    else if (error.message && error.message !== 'Save failed') message = `${error.message} Your edits are still here.`;
  } finally {
    utilitySaving.delete(section);
    const currentForm = document.querySelector(`[data-util-settings-form="${section}"]`);
    if (currentForm) {
      currentForm.querySelector('fieldset').disabled = false;
      currentForm.querySelector('[data-util-save-status]').textContent = message;
      currentForm.querySelector('[data-util-rebase]').hidden = !conflict;
      currentForm.querySelector('[type="submit"]').disabled = !utilityDrafts.has(section);
      currentForm.querySelector('[data-action="util-discard"]').disabled = !utilityDrafts.has(section);
    }
  }
}

function utilityRuleResultParts(values, data) {
  const path = values.mode === 'path';
  const paused = agentById(values.target)?.enabled === false;
  const label = !data.allowed ? 'Blocked' : path ? 'Path rules allow this location' : 'Command passes these checks';
  const tone = data.allowed && !paused ? 'good' : 'warn';
  const reason = data.allowed && path ? 'The agent also needs access to the file tool it wants to use.' : (data.reason ?? '');
  return { label, tone, paused, reason, resolvedPath: data.resolved_path || '' };
}

function utilityRuleResult(values,data) {
  const { label, tone, paused, reason, resolvedPath } = utilityRuleResultParts(values, data);
  return `${utilityStatus(label, tone)}
    <span>${paused?'This agent is paused. ':''}${esc(reason)}${resolvedPath ? ` <code>${esc(resolvedPath)}</code>` : ''}</span>`;
}

function utilityRenderGuardResult(container, parts, errorMessage) {
  container.replaceChildren();
  if (errorMessage) {
    const span = document.createElement('span');
    span.textContent = errorMessage;
    container.append(span);
    return;
  }
  const badge = document.createElement('span');
  badge.className = `utility-status ${parts.tone}`;
  badge.textContent = parts.label;
  const detail = document.createElement('span');
  detail.append(document.createTextNode(`${parts.paused ? 'This agent is paused. ' : ''}${parts.reason}`));
  if (parts.resolvedPath) {
    detail.append(document.createTextNode(' '));
    const code = document.createElement('code');
    code.textContent = parts.resolvedPath;
    detail.append(code);
  }
  container.append(badge, document.createTextNode(' '), detail);
}

async function utilityRunGuard(form) {
  const values = Object.fromEntries(new FormData(form));
  if (utilityGuard.pending || !values.value.trim()) return;
  const check = { ...values, result: '', pending: true };
  let parts = null;
  let errorMessage = '';
  utilityGuard = check;
  form.querySelector('button').disabled = true;
  form.querySelector('[data-util-guard-result]').textContent = 'Checking…';
  try {
    const data = await api('/guard-test', 'POST', { ...values, value: values.value.trim() });
    parts = utilityRuleResultParts(values, data);
    check.result = utilityRuleResult(values, data);
  } catch (error) {
    errorMessage = error.message || 'Could not check these rules.';
    check.result = `<span>${esc(errorMessage)}</span>`;
  } finally {
    check.pending = false;
    const currentForm = document.querySelector('[data-util-guard-form]');
    if (utilityGuard === check && currentForm) {
      utilityRenderGuardResult(currentForm.querySelector('[data-util-guard-result]'), parts, errorMessage);
      currentForm.querySelector('button').disabled = false;
    }
  }
}

function utilityUpdatePanel() {
  const section = document.querySelector('.utility-settings-content');
  if (section && utilitySettingsSection === 'updates') setHtml(section, utilityUpdates());
}

async function utilityRunUpdatePoll(current, latest) {
  try {
    await api('/update/apply', 'POST');
    for (let attempt = 0; attempt < 45; attempt++) {
      await new Promise(resolve => setTimeout(resolve, 2000));
      let health;
      let state;
      try {
        const response = await fetch('/health', { cache: 'no-store', signal: AbortSignal.timeout(2000) });
        if (!response.ok) continue;
        health = await response.json();
        if (health?.status !== 'ok') continue;
        const version = utilityVersion(health.version);
        if (version && (current ? version !== current : latest && version === latest)) {
          utilityUpdateNote = `Updated to version ${version}.`;
          toast(utilityUpdateNote);
          location.reload();
          return;
        }
        state = await api('/state');
      } catch {
        continue;
      }
      const update = state?.update;
      if (update) S.update = update;
      if (update?.last_error || update?.state === 'error') throw new Error(update.last_error || 'The update failed.');
      if (update?.state === 'up_to_date') {
        if (update.update_available) throw new Error('The previous version is still running after the update.');
        utilityUpdateNote = 'The app is up to date.';
        await refresh();
        return;
      }
    }
    throw new Error('Could not verify a restart with the new version.');
  } catch (error) {
    utilityUpdateNote = error.message;
    toast(utilityUpdateNote, true);
  } finally {
    updating = false;
    utilityUpdateBusy = '';
    utilityUpdatePanel();
  }
}

async function utilityApplyUpdate() {
  const current = utilityVersion(S?.update?.current_version || S?.version);
  const latest = utilityVersion(S?.update?.latest_version);
  if (!await confirmAction('Install update?', 'The app will restart. Active terminal sessions and agent requests may be interrupted.', 'Install and restart')) return;
  updating = true;
  utilityUpdateBusy = 'apply';
  utilityUpdateNote = 'Waiting for the app to restart.';
  utilityUpdatePanel();
  // Run the restart poll in the background so global click lock (busy) is released immediately.
  void utilityRunUpdatePoll(current, latest);
}

async function utilitiesAction(action, button) {
  const { section, id } = button.dataset;
  switch (action) {
    case 'util-event':
      openActivityEvent(Number(button.dataset.index));
      return;
    case 'util-clear-filters':
      clearTimeout(utilitySearchTimer);
      utilityFilters = {query:'',agent:'',status:'',category:''};
      render();
      document.querySelector('[data-util-filter="query"]')?.focus();
      return;
    case 'util-activity-section':
      if (utilityActivitySection === section) return;
      clearTimeout(utilitySearchTimer);
      utilityFilters.query = '';
      utilityFilters.status = '';
      utilityFilters.category = '';
      utilityActivitySection = section;
      utilityActivityData.delete(utilityActivityKey(section));
      syncHash();
      render();
      document.querySelector('.utility-activity [aria-current="true"]')?.focus();
      return;
    case 'util-activity-refresh':
      button.disabled = true;
      try {
        if (utilityActivitySection === 'recent') await refresh();
        await utilitiesRefreshActivity();
      } finally {
        button.disabled = false;
      }
      return;
    case 'util-settings-section':
      if (utilitySettingsSection === section) return;
      utilitySettingsSection = section;
      syncHash();
      render();
      document.querySelector('.utility-settings [aria-current="true"]')?.focus();
      return;
    case 'util-state-refresh':
      await refresh();
      return;
    case 'util-discard':
      utilityDrafts.delete(section);
      utilitySyncDirty();
      render();
      return;
    case 'util-preview-cursor':
      button.classList.toggle('cursor-moved');
      return;
    case 'util-terminal-stop': {
      const session = utilityActivityData.get('ptys')?.data?.sessions?.find(item => item.session_id === id);
      const cmd = session?.command ? ` (${session.command})` : '';
      if (!await confirmAction('Stop terminal?', `This stops the running terminal command${cmd} and closes its session.`, 'Stop terminal')) return;
      await api(`/ptys/${encodeURIComponent(id)}`, 'DELETE');
      toast('Terminal stopped.');
      await utilityLoadActivity('ptys', true);
      return;
    }
    case 'util-restore': {
      const entry = utilityActivityData.get('rollbacks')?.data?.rollbacks?.find(item => item.id === id);
      if (!entry) return;
      const paths = utilityRollbackPaths(entry);
      if (!await confirmAction('Restore file snapshot?', `This replaces the current contents of ${paths.join(', ')} with the saved snapshot.`, 'Restore files')) return;
      await api(`/rollbacks/${encodeURIComponent(id)}/restore`, 'POST');
      toast('File snapshot restored.');
      await utilityLoadActivity('rollbacks', true);
      return;
    }
    case 'util-policy-reload':
      if (!await confirmAction('Reload access policy?', 'The app will read the settings saved in its access policy file.', 'Reload settings')) return;
      await api('/reload', 'POST');
      await refresh();
      toast('Access policy reloaded.');
      return;
    case 'util-copy-extension':
      await navigator.clipboard.writeText(S.extension_dir);
      toast('Extension folder path copied.');
      return;
    case 'util-open-chrome-extensions':
      await api('/open-chrome-extensions', 'POST');
      return;
    case 'util-open-extension-dir':
      await api('/open-extension-dir', 'POST');
      return;
    case 'util-extension-reload': {
      button.disabled = true;
      const status = document.querySelector('[data-util-extension-status]');
      try {
        await api('/reload-extension', 'POST');
        if (status) status.textContent = 'Chrome extension is reloading.';
        toast('Chrome extension is reloading.');
        await new Promise(resolve => setTimeout(resolve, 1500));
        await refresh();
      } finally {
        button.disabled = false;
      }
      return;
    }
    case 'util-update-check':
      if (updating || utilityUpdateBusy) return;
      utilityUpdateBusy = 'check';
      utilityUpdateNote = '';
      utilityUpdatePanel();
      try {
        const update = await api('/update/check', 'POST');
        if (update) S.update = update;
      } catch (error) {
        utilityUpdateNote = error.message;
        toast(utilityUpdateNote, true);
      } finally {
        utilityUpdateBusy = '';
        utilityUpdatePanel();
      }
      return;
    case 'util-update-apply':
      if (!updating && !utilityUpdateBusy) await utilityApplyUpdate();
      return;
  }
}

function utilityHandleInput(event) {
  const input = event.target;
  if (input.id === 'preview-agent') {
    previewAgentId = input.value;
    setHtml(document.querySelector('.utility-preview-target'), utilityIndicatorPreview(utilityIndicatorValues()));
    return;
  }
  if (input.dataset?.utilFilter) {
    const filterKey = input.dataset.utilFilter;
    utilityFilters[filterKey] = input.value;
    utilityPaintActivity();
    if (utilityActivitySection === 'audit') {
      clearTimeout(utilitySearchTimer);
      if (filterKey === 'query') {
        utilitySearchTimer = setTimeout(() => utilityLoadActivity('audit'), 220);
      } else {
        utilityLoadActivity('audit');
      }
    }
  }
  const section = input.form?.dataset.utilSettingsForm;
  if (input.form?.hasAttribute('data-util-guard-form')) {
    utilityGuard = { ...utilityGuard, [input.name]: input.value, result: '', pending: false };
    input.form.querySelector('[data-util-guard-result]').textContent = '';
    input.form.querySelector('button').disabled = false;
  }
  if (!section) return;
  utilityDrafts.set(section, { ...utilityDrafts.get(section), [input.name]: input.type === 'checkbox' ? input.checked : input.value });
  utilitySyncDirty();
  const status = input.form.querySelector('[data-util-save-status]');
  status.textContent = 'Unsaved edits';
  input.form.querySelector('[type="submit"]').disabled = false;
  input.form.querySelector('[data-action="util-discard"]').disabled = false;
  if (section === 'indicators') {
    if (input.name === 'enabled') input.form.querySelector('.indicator-options').disabled = !input.checked;
    if (input.name === 'primary_color' || input.name === 'primary_name') {
      previewAgentId = 'primary';
      byId('preview-agent').value = previewAgentId;
    }
    const preview = document.querySelector('.utility-preview-target');
    if (preview) setHtml(preview, utilityIndicatorPreview(utilityIndicatorValues()));
  }
}

document.addEventListener('input', utilityHandleInput);
document.addEventListener('submit', event => {
  const form = event.target;
  if (form.matches('[data-util-settings-form]')) {
    event.preventDefault();
    utilitySaveSettings(form);
  } else if (form.matches('[data-util-guard-form]')) {
    event.preventDefault();
    utilityRunGuard(form);
  }
});
