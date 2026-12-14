const consoleGroups = [
  ['Browser', /^browser_/, 'browser'],
  ['Desktop', /^desktop_/, 'screen'],
  ['Files', /^fs_/, 'files'],
  ['Terminal', /^(shell|pty)_/, 'terminal'],
  ['System', null, 'settings']
];

function toolCategory(name) {
  return consoleGroups.find(([,prefix]) => !prefix || prefix.test(name))[0];
}

function consoleTools(group) {
  return S.tools.filter(name => toolCategory(name) === group);
}

function consoleToolCell(agent, group, names, attrs) {
  const levels = names.map(name => toolLevels.find(([id]) => id === effectiveLevel(name,agent.permissions.tools[name])) || toolLevels[0]);
  const enabled = levels.filter(([id]) => id !== 'off').length;
  const count = `${enabled} of ${names.length} enabled`;
  const summary = `${group} access for ${agent.name}. ${count}.`;
  const ticks = levels.map(([id, label], i) =>
    `<i data-console-level="${id}" title="${esc(toolNames[names[i]] || names[i])} · ${label}"></i>`).join('');
  return `<div role="cell" class="console-tool">${btn('access',`<span class="console-mobile-label" aria-hidden="true">${group}</span>
    <span class="console-count" aria-hidden="true">${enabled}/${names.length}</span><span class="console-ticks" aria-hidden="true">${ticks}</span>`,
    'plain small console-cell',`${attrs} data-group="${group}" aria-label="${esc(summary)}" title="${esc(summary)}"`)}</div>`;
}

function consoleAgentRow(agent, groups) {
  const attrs = `data-id="${esc(agent.id)}"`;
  const app = appFor(agent);
  const route = agent.use_remote ?? app?.remote ?? S.is_public_https;
  const waiting = S.pending_handoffs.some(item => item.agent_id === agent.id);
  const status = !agent.enabled ? ['paused','Paused'] : waiting ? ['waiting','Waiting'] :
    route && !S.is_public_https ? ['needs-address','Needs address'] : ['enabled','Enabled'];
  const activity = S.recent_activity.some(item => item.agent_id === agent.id);
  const toggle = agent.enabled ? 'Pause' : 'Resume';
  const controls = [
    ['access','shield','Access',`Edit access for ${agent.name}`],
    ['history','activity','Activity',`View activity for ${agent.name}${activity ? '' : '. No activity yet'}`],
    ['agent-link','link','Link',`View link for ${agent.name}`],
    ['toggle',agent.enabled ? 'pause' : 'play',toggle,`${toggle} ${agent.name}`]
  ];
  return `<div class="console-row" role="row" style="--agent:${safeColor(agent.color)}">
    <div class="console-agent" role="rowheader">${btn('agent',`${logo(app)}<span class="console-agent-info"><strong dir="auto" title="${esc(agent.name)}">${esc(agent.name)}</strong>
      <span class="agent-status ${status[0]}">${status[1]}</span><small>${route ? 'Cloud' : 'This computer'}</small></span>`,
    'plain console-identity',`${attrs} aria-label="Manage ${esc(agent.name)}. ${status[1]}. ${route ? 'Cloud' : 'This computer'}"`)}</div>
    ${groups.map(([group,names]) => consoleToolCell(agent,group,names,attrs)).join('')}
    <div class="console-controls" role="cell">${controls.map(([action,symbol,label,hint]) =>
      btn(action,`${icon(symbol)}<span>${label}</span>`,'plain small',`${attrs} aria-label="${esc(hint)}" title="${esc(hint)}"`)).join('')}</div>
  </div>`;
}

function consoleBuildSummary() {
  const agents = filterAgents(P?.agents ?? []);
  return JSON.stringify({
    view: 'console',
    agent_count: agents.length,
    agents: agents.map(agent => {
      const groups = {};
      for (const [label] of consoleGroups) {
        const names = consoleTools(label);
        const enabled = names.filter(name => effectiveLevel(name, agent.permissions.tools[name]) !== 'off').length;
        groups[label] = `${enabled}/${names.length}`;
      }
      return {
        id: agent.id,
        name: agent.name,
        enabled: Boolean(agent.enabled),
        groups,
      };
    }),
  }, null, 2);
}

async function copyTextWithFeedback(text, button, fallbackLabel, toastMessage) {
  let copied = false;
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch {}
  }
  if (!copied) {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.append(area);
    area.select();
    try { copied = document.execCommand('copy'); } catch {}
    area.remove();
  }
  if (!copied) {
    toast('Could not copy to clipboard.', true);
    return false;
  }
  const labelEl = button?.querySelector('[data-copy-label]') || button;
  if (labelEl) {
    const restore = fallbackLabel || labelEl.textContent;
    labelEl.textContent = 'Copied';
    clearTimeout(button._copyTimer);
    button._copyTimer = setTimeout(() => { labelEl.textContent = restore; }, 1800);
  }
  if (toastMessage) toast(toastMessage);
  return true;
}

function consoleView(agents) {
  const groups = consoleGroups.map(([label,,symbol]) => [label,consoleTools(label),symbol]);
  return `<div class="compact console-matrix">
    <div role="table" aria-label="Agent tool access">
      <div class="console-row console-head" role="row">
        <div role="columnheader">Agent</div>
        ${groups.map(([label,,symbol]) => `<div role="columnheader">${icon(symbol)}${label}</div>`).join('')}
        <div role="columnheader">Actions</div>
      </div>
      ${agents.map(agent => consoleAgentRow(agent,groups)).join('')}
    </div>
    <div class="console-legend" role="note" aria-label="Tool access levels"><span>Select a count to review those tools.</span>${toolLevels.map(([id,label]) =>
      `<span class="console-key"><i data-console-level="${id}" aria-hidden="true"></i>${label}</span>`).join('')}<button type="button" class="btn small plain" data-console-copy aria-label="Copy access matrix summary">${icon('copy')}<span data-copy-label>Copy Result</span></button></div>
  </div>`;
}

document.addEventListener('click', event => {
  const copyBtn = event.target.closest('button[data-console-copy]');
  if (!copyBtn || copyBtn.disabled) return;
  copyTextWithFeedback(consoleBuildSummary(), copyBtn, 'Copy Result', 'Console matrix copied.');
});

document.addEventListener('keydown', event => {
  if (!(event.ctrlKey || event.metaKey) || event.key !== 'Enter') return;
  const target = event.target;
  if (target?.tagName === 'TEXTAREA') {
    const dialog = target.closest('dialog[open]');
    const primary = dialog?.querySelector('.btn.primary:not(:disabled), button[type="submit"]:not(:disabled)');
    if (primary) {
      event.preventDefault();
      primary.click();
    }
    return;
  }
  const row = target?.closest?.('.console-row:not(.console-head)');
  const accessBtn = row?.querySelector('button[data-action="access"]');
  if (accessBtn && !accessBtn.disabled) {
    event.preventDefault();
    accessBtn.click();
  }
});
