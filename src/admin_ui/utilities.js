// Shared state, formatting/DOM primitives, and top-level event wiring for Activity & Settings.
const utilityActivitySections = [
  ['recent', 'Recent'], ['failures', 'Failures'], ['audit', 'Audit log'], ['ptys', 'Terminals'],
  ['tabs', 'Browser tabs'], ['rollbacks', 'File restores'], ['doctor', 'Diagnostics'],
];
const utilitySettingsSections = [
  ['connections', 'Connections', 'link'], ['indicators', 'Browser indicators', 'mouse'],
  ['access', 'Access rules', 'shield'], ['updates', 'Updates', 'refresh'], ['computer', 'This computer', 'screen'],
];
const utilityActivityPaths = {
  failures: '/failures', audit: '/audit', ptys: '/ptys', tabs: '/browser-tabs', rollbacks: '/rollbacks', doctor: '/doctor',
};
const utilityActivityData = new Map();
const utilityDrafts = new Map();
const utilitySaving = new Set();
let utilityActivitySection = 'recent';
let utilitySettingsSection = 'connections';
let previewAgentId = 'primary';
let utilityFilters = { query: '', agent: '', status: '', category: '', window: '24h' };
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

const UTILITY_DATETIME_FMT = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });

function utilityTime(value) {
  if (value == null || value === '' || value === 0 || value === '0') return '—';
  const date = new Date(value);
  const ms = date.valueOf();
  if (Number.isNaN(ms) || ms <= 0) return '—';
  return UTILITY_DATETIME_FMT.format(date);
}

function utilityBytes(value) {
  if (value == null || !Number.isFinite(Number(value)) || Number(value) < 0) return '—';
  const n = Number(value);
  if (n < 1024) return `${formatCount(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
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

function utilityVersion(version) {
  return String(version ?? '').replace(/^v/i, '');
}

function utilitySafeLink(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' ? esc(url.href) : '';
  } catch {
    return '';
  }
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

function utilitySections(sections, current, action, label) {
  return `<nav class="utility-nav" aria-label="${label}">${sections.map(([id, name, mark]) => {
    const dirty = action === 'util-settings-section' && utilityDrafts.has(id)
      ? '<span class="dirty-dot" role="img" aria-label="Unsaved edits"></span>' : '';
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
      dot.setAttribute('role', 'img');
      dot.setAttribute('aria-label', 'Unsaved edits');
      button.append(dot);
    } else if (!isDirty && existing) {
      existing.remove();
    }
  });
}

function renderUtilities(page) {
  utilityCurrentPage = page;
  return page === 'activity' ? utilityRenderActivity() : utilityRenderSettings();
}

async function utilitiesAction(action, button) {
  if (await utilitiesActivityAction(action, button)) return;
  await utilitiesSettingsAction(action, button);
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
    } else if (utilityActivitySection === 'failures') {
      utilityLoadActivity('failures', true);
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
