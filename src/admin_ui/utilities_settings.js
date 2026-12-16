// Settings tab views, Chrome extension setup, indicator preview, update polling, and rule checks.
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
  const autoRestart = S?.auto_restart_enabled !== false;
  return `<h2>This computer</h2><div class="setting-sheet">
    ${utilityInfo('Connection checks','Check this computer, Chrome and remote access.',
        btn('desk-activity','Run checks','small','data-section="doctor"'))}
    ${utilityInfo('Auto-restart',
        autoRestart ? 'On — restarts automatically within a minute if stopped.' : 'Paused — stays off when you stop it.',
        utilityButton('util-auto-restart-toggle', autoRestart ? 'Turn off' : 'Turn on'))}
    ${utilityInfo('Shut down app','Stop the background app and pause auto-restart until you open it again.',
        utilityButton('util-service-shutdown', 'Shut down', { variant: 'danger' }))}
    ${utilityComputerDetails()}</div>`;
}

function utilityConnections() {
  return `${utilityChrome()}
    <h2>Remote access</h2><div class="setting-sheet remote-settings">${connections(false,true)}</div>
    <h2>Primary link</h2><div class="setting-sheet">
    ${utilityInfo(utilityPolicy().visual_indicators.primary_name, 'Pausing the agents on Desk leaves this separate link active.',
      utilityButton('agent-link', 'Manage link', {extra:'data-id="primary"'}))}</div>`;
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
      ${S?.extension_dir ? `<ol><li>Select <strong>Open extensions</strong> (or go to <code>chrome://extensions</code>) and turn on <strong>Developer mode</strong> (top right).</li>
        <li>Click <strong>Load unpacked</strong> and select the folder below.</li>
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
    <div class="utility-preview-tabs" aria-hidden="true">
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

async function utilitiesSettingsAction(action, button) {
  const { section } = button.dataset;
  switch (action) {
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
      main.querySelector('.utility-settings [aria-current="true"]')?.focus();
      return;
    case 'util-preview-cursor':
      button.classList.toggle('cursor-moved');
      return;
    case 'util-policy-reload':
      if (!await confirmAction('Reload access policy?', 'The app will read the settings saved in its access policy file.', 'Reload settings')) return;
      await api('/reload', 'POST');
      utilityDrafts.clear();
      await refresh();
      toast('Access policy reloaded.');
      return;
    case 'util-copy-extension':
      await copyWithInlineFeedback(S.extension_dir, button, 'Extension folder path copied.');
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
    case 'util-auto-restart-toggle': {
      const next = S?.auto_restart_enabled === false;
      const res = await api('/service/auto-restart', 'POST', { enabled: next });
      if (res) S.auto_restart_enabled = Boolean(res.auto_restart_enabled);
      render();
      document.querySelector('[data-action="util-auto-restart-toggle"]')?.focus({ preventScroll: true });
      toast(S.auto_restart_enabled ? 'Auto-restart turned on.' : 'Auto-restart paused.');
      return;
    }
    case 'util-service-shutdown':
      if (!await confirmAction('Shut down Computer Use Mini?', 'Agents and the Chrome extension will disconnect until you start the app again. Auto-restart will stay paused until you reopen it.', 'Shut down')) return;
      await api('/service/shutdown', 'POST');
      shuttingDown = true;
      offline = true;
      if (S) S.auto_restart_enabled = false;
      stopPolling();
      render();
      toast('Shutting down. Reopen Computer Use Mini anytime to start it again.');
      return;
  }
}
