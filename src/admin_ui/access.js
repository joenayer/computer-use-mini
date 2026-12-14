const presets = [
  ['screen','View screen only','See open apps and take screenshots, including anything private on screen. Clicks and typing are off.'],
  ['readonly','Read only','Read files, pages, browser cookies and computer details, and view the screen. Use this to look up information without editing files or typing.'],
  ['browser','Browser control','Open tabs, fill forms and run browser scripts. For example, test a website. Starts in a separate browser profile.'],
  ['coder','Coding','Edit files and run commands. This also allows managing browser tabs and reading, changing or syncing cookies. Desktop tools are off.'],
  ['full','Full access','Use all tools, including desktop controls, the clipboard and terminal. Also allows administrator commands (sudo) and overrides for protected actions.']
];
const toolNames = {
  about_this_machine:'Computer overview',system_info:'System details',shell_exec:'Run commands',
  pty_start:'Start interactive terminals',pty_io:'Send terminal input',pty_manage:'Manage terminals and processes',
  fs_read:'Read files or URLs',fs_write:'Create, move or delete files',fs_edit:'Edit and undo file changes',fs_search:'Search file names and contents',
  fs_list:'List files and folders',browser_tabs:'Manage browser tabs',browser_snapshot:'Read or capture web pages',
  browser_act:'Interact with web pages',browser_eval:'Run browser scripts',browser_inspect:'Inspect browser data',
  desktop_observe:'View the desktop',desktop_act:'Control desktop apps',desktop_clipboard:'Read or change the clipboard',
  desktop_advanced:'Use advanced desktop controls',batch:'Run several tools together'
};
const toolHelp = {
  about_this_machine:['See what this computer runs and which services are protected.'],
  system_info:['Check memory, disk space, running services or open network ports.'],
  shell_exec:['Run one command and return its output. For example, run a project’s tests.',false],
  pty_start:['Start a terminal that stays open between requests. For example, keep a development server running.',false],
  pty_io:['Send input to an open terminal or read its output.',false],
  pty_manage:['List terminals, inspect running processes or stop them.','Read only can list terminals and processes.'],
  fs_read:['Open documents, images and text files. Can also fetch a URL when direct downloads are allowed.'],
  fs_write:['Create folders, save or rename files, delete files or export PDFs.',false],
  fs_edit:['Make targeted changes across files or undo a saved edit.','For a read-only preview, set dry_run to true.'],
  fs_search:['Find a file by name or look for a word or pattern inside files.'],
  fs_list:['See what’s in a folder and check file details such as size.'],
  browser_tabs:['List, open, switch or close tabs. Can also hand a tab back to you.','Read only can list tabs or release control while leaving the tab open.'],
  browser_snapshot:['Read what’s on a page or take a screenshot of it.'],
  browser_act:['Click links, fill forms, upload files or ask for your help on a page.',false],
  browser_eval:['Run JavaScript in a tab or make requests using its signed-in session.',false],
  browser_inspect:['Read page text, browser logs, network activity or cookies. Can also fetch URLs, print a page to PDF, and change or sync cookies.','Read only allows inspection and permitted downloads. Printing and changing or syncing cookies require Limited or Full.'],
  desktop_observe:['See open apps, inspect windows or capture the screen.'],
  desktop_act:['Click, type, drag, open or close desktop apps, or move windows.',false],
  desktop_clipboard:['Read or replace the clipboard contents, such as copied text.',false],
  desktop_advanced:['Use desktop scripts, screen recording, input settings or browser setup where supported.',false],
  batch:['Run several allowed tools in sequence or at the same time.','Read only applies Read only rules to each tool in the group.']
};
const toolLevels = [['off','Off'],['read_only','Read only'],['scoped','Limited'],['full','Full']];
function effectiveLevel(name,level) {
  return level === 'read_only' && toolHelp[name]?.[1] === false ? 'off' : level || 'off';
}
function enabledTools(permissions) {
  return S.tools.filter(name=>effectiveLevel(name,permissions.tools[name]) !== 'off').length;
}
function folderDepth(value) {
  // Older policies accept up to 12. The folder listing tool stops at 6.
  return Math.min(value ?? 6,6);
}
const customPresetNote = 'Choose individual tools and limits below. Choosing a preset will replace these settings.';
let edit;
function identityFields(a,app) {
  return `<div class="identity-fields" style="--agent:${safeColor(a.color)}">${logo(app)}
    <label>Agent name<input id="agent-name" autocomplete="off" required maxlength="128" value="${esc(a.name)}"></label>
    <label>Color<input id="agent-color" type="color" value="${safeColor(a.color)}"></label>
    ${app?.color ? btn('brand-reset','Reset color','small plain',`data-color="${app.color}"`):''}</div>`;
}
function readIdentity(id) {
  const name = byId('agent-name').value.trim();
  if (!name || new TextEncoder().encode(name).length > 128) {
    byId('agent-name').focus();
    throw Error(name ? 'This agent name is too long. Enter a shorter name.' : 'Enter a name for this agent.');
  }
  if (P.agents.some(a=>a.id!==id && a.name.toLowerCase()===name.toLowerCase())) {
    byId('agent-name').focus();
    throw Error('That name is already in use. Choose a different one.');
  }
  return {name, color:byId('agent-color').value};
}
function toolRow(name,p,defs) {
  const label = toolNames[name] || name;
  const [description,readOnly] = toolHelp[name] || [defs.get(name)?.description || ''];
  const level = p.tools[name] || 'off';
  const levels = readOnly === false ? toolLevels.filter(([id])=>id!=='read_only') : toolLevels;
  // Retain a blocked legacy value when an unrelated setting is saved.
  const blocked = level==='read_only' && readOnly===false;
  const readOnlyNote = blocked ? 'This tool cannot run with read-only access.' : readOnly || '';
  const infoId = `tool-info-${name}`;
  return `<div class="tool" data-tool-row="${esc(name)}">
    <div><strong>${esc(label)}</strong><small id="${esc(infoId)}">${esc(description)}</small>
      <details><summary>Tool ID${readOnlyNote ? ' and limits' : ''}</summary>
        <p class="muted"><code>${esc(name)}</code></p>
        ${readOnlyNote ? `<p class="muted">${esc(readOnlyNote)}</p>` : ''}
      </details></div>
    <select data-level="${esc(name)}" aria-label="${esc(label)} access" aria-describedby="${esc(infoId)}">
      ${blocked?'<option selected disabled value="read_only">Blocked</option>':''}${utilityOptions(levels,level)}</select></div>`;
}
function permissionFields(p,preset) {
  const defs = new Map(S.tool_defs.map(t=>[t.name,t]));
  const total = enabledTools(p);
  const pathExample = S.host.os === 'windows' ? 'C:\\Projects\\Website' : '/projects/website';
  return `<label class="preset-label">Access preset
    <select id="preset" aria-describedby="preset-note">${utilityOptions([...presets,['custom','Custom']].map(([id,name])=>[id,name]),preset)}</select></label>
    <p class="muted" id="preset-note" aria-live="polite">${esc(presets.find(([id])=>id===preset)?.[2] || customPresetNote)}</p>
    <details id="tool-details" ${preset==='custom'?'open':''}><summary>Choose individual tools <span id="tool-count">${total} of ${S.tools.length} on</span></summary>
      <details><summary>What each level allows</summary>
        <p><strong>Off</strong> blocks the tool. <strong>Read only</strong> allows supported viewing or preview actions. Tools without supported read-only actions are blocked.</p>
        <p><strong>Limited</strong> allows the tool to act while keeping administrator commands (sudo) and protected-action overrides off. <strong>Full</strong> allows all of the tool’s actions within the folder rules and safeguards below.</p>
      </details>
      <input type="search" id="tool-filter" aria-label="Find a tool" placeholder="Find a tool…" autocomplete="off">
      <div class="tool-list">${S.tools.map(name=>toolRow(name,p,defs)).join('')}</div>
      <p hidden id="empty-tools" role="status">No matching tools. Try a word such as file, browser or screen.</p>
    </details>
    <details><summary>Folder limits, browser and safeguards</summary><div class="stack">
      <div class="stack">
        <small id="folder-help">Enter one full folder path per line. The rules include subfolders, and a blocked path takes priority. Leave Allowed folders empty to allow paths unless another rule blocks them.</small>
        ${['allowed_paths','denied_paths'].map((key,i)=>`<label>${i?'Blocked':'Allowed'} folders
          <textarea rows="2" data-paths="${key}" aria-describedby="folder-help" placeholder="${i?'One folder path per line':esc(pathExample)}">${esc(p[key].join('\n'))}</textarea></label>`).join('')}
        <small>Folder rules check paths passed to tools, including a terminal’s starting folder. Commands can still reach other folders.</small>
      </div>
      <div><label>Folder listing depth<input type="number" id="depth" min="1" max="6" required value="${folderDepth(p.max_fs_depth)}" aria-describedby="depth-help"></label>
        <small id="depth-help">Choose 1 to 6 levels. With 1, the listing shows only what’s directly in the folder.</small></div>
      <div><label>Default browser profile<select id="browser-profile" aria-describedby="profile-help">${utilityOptions([['auto','Automatic'],['user','My browser'],['agent','Separate browser']],p.default_browser_profile)}</select></label>
        <small id="profile-help">Automatic tries your existing profile first, then uses a separate profile if needed. Separate browser has its own sign-ins. A tool request can choose a different profile.</small></div>
      ${[
        ['allow_sudo','Allow administrator commands (sudo)','Lets tools set to Full run commands with elevated privileges where sudo is supported.'],
        ['allow_destructive','Allow protected-action overrides','Lets tools that support overrides bypass certain protections, such as the check before stopping a protected service.'],
        ['allow_network_fetch','Allow direct URL downloads','Lets file reading and browser inspection tools fetch URLs directly. Browser navigation and requests made by scripts follow their own tool settings.']
      ].map(([key,label,help])=>`<div><label class="check"><input type="checkbox" data-flag="${key}" aria-describedby="${key}-help" ${p[key]?'checked':''}>${label}</label>
        <small id="${key}-help">${help}</small></div>`).join('')}
    </div></details>`;
}
function linuxFields() {
  if (S.host.os !== 'linux') return '';
  return `<details><summary>Optional Linux input and display</summary><div class="stack">
    <small id="linux-input-help">On supported Linux desktops (X11), you can give the app a separate keyboard and pointer or add a virtual display.</small>
    <label class="check"><input type="checkbox" id="seat" aria-describedby="linux-input-help">Create a separate keyboard and pointer</label>
    <label class="check"><input type="checkbox" id="monitor" aria-describedby="linux-input-help">Create a virtual display</label>
    <div class="row"><label>Width in pixels<input id="width" type="number" value="1920" min="800" max="7680" required></label>
    <label>Height in pixels<input id="height" type="number" value="1080" min="600" max="4320" required></label></div></div></details>`;
}
function readPermissions() {
  const p = structuredClone(edit.permissions);
  const root = byId('permission-fields');
  if (!byId('depth').checkValidity()) {
    byId('depth').closest('details').open=true;
    byId('depth').reportValidity();
    throw Error('Enter a whole number from 1 to 6 for folder listing depth.');
  }
  const depth = byId('depth').valueAsNumber;
  if (depth !== folderDepth(p.max_fs_depth)) p.max_fs_depth = depth;
  p.default_browser_profile = byId('browser-profile').value;
  root.querySelectorAll('[data-level]').forEach(el=>p.tools[el.dataset.level]=el.value);
  root.querySelectorAll('[data-flag]').forEach(el=>p[el.dataset.flag]=el.checked);
  root.querySelectorAll('[data-paths]').forEach(el=>p[el.dataset.paths]=el.value.split(/\r?\n/).map(v=>v.trim()).filter(Boolean));
  return p;
}
function openPermissions(a,group) {
  const savedPreset = a.preset && presets.some(([id]) => id === a.preset) ? a.preset : 'custom';
  edit = {id:a.id, permissions:a.permissions, preset:savedPreset, revision:S.revision};
  showDialog(a.name + ' · Edit access', `<div class="stack"><div id="permission-fields">${permissionFields(edit.permissions,savedPreset)}</div>
      <div class="row end">${btn('close','Cancel')}${btn('save-access','Save access','primary')}</div></div>`);
  if (group) {
    const details = byId('tool-details');
    if (details) details.open = true;
    const input=byId('tool-filter');
    const names=consoleTools(group);
    insertHtmlBefore(input,`<div class="split tool-group"><strong>${esc(group)} tools</strong>
      ${btn('show-tools','Show all tools','plain small')}</div>`);
    for (const row of modal.querySelectorAll('[data-tool-row]')) row.hidden = !names.includes(row.dataset.toolRow);
    input.placeholder='Search all tools…';
  }
}
async function saveAccess() {
  const permissions = readPermissions();
  const next = structuredClone(P);
  if (edit.id === 'primary') {
    next.global = permissions;
  } else {
    const target = next.agents.find(a=>a.id===edit.id);
    if (!target) {
      closeDialog();
      toast('This agent was removed.', true);
      return;
    }
    Object.assign(target, {permissions,preset:edit.preset});
  }
  await savePolicy(next,edit.revision);
  closeDialog();
  toast('Access saved.');
}
document.addEventListener('input',e=>{
  const el = e.target;
  if (el.id === 'tool-filter') {
    el.parentElement.querySelector('.tool-group')?.remove();
    const term = el.value.trim().toLowerCase();
    const rows = [...document.querySelectorAll('[data-tool-row]')];
    for (const row of rows) {
      const name = row.dataset.toolRow;
      const searchable = [name,toolNames[name],byId(`tool-info-${name}`).textContent].join(' ');
      row.hidden = !searchable.toLowerCase().includes(term);
    }
    byId('empty-tools').hidden = rows.some(row=>!row.hidden);
  }
  if (el.closest('#permission-fields') && !['preset','tool-filter'].includes(el.id)) {
    if (edit) edit.preset = 'custom';
    if (byId('preset').value !== 'custom') {
      byId('preset').value = 'custom';
      byId('preset-note').textContent = customPresetNote;
    }
    const levels = [...el.closest('#permission-fields').querySelectorAll('[data-level]')];
    byId('tool-count').textContent = `${levels.filter(v=>effectiveLevel(v.dataset.level,v.value)!=='off').length} of ${levels.length} on`;
  }
});
document.addEventListener('change',async e=>{
  if (e.target.id !== 'preset') return;
  const preset = e.target.value;
  const root = byId('permission-fields');
  if (preset === 'custom') {
    if (edit) edit.preset = 'custom';
    byId('preset-note').textContent = customPresetNote;
    byId('tool-details').open = true;
    return;
  }
  if (busy) { e.target.value = edit.preset; return; }
  busy = true;
  root.inert = true;
  try {
    const permissions = await api('/preset','POST',{preset});
    if (!root.isConnected) return;
    Object.assign(edit,{permissions,preset});
    setHtml(root, permissionFields(permissions,preset));
    byId('preset').focus();
  } catch (err) {
    if (edit) edit.preset = 'custom';
    e.target.value = 'custom';
    if (root.isConnected) byId('preset-note').textContent = customPresetNote;
    handleError(err);
  }
  finally { root.inert = false; busy = false; }
});
