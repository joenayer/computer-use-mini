// Built-in Node modules only. Exercise the same scripts embedded in the binary.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {buildDemo} = require('../scripts/portal_demo.cjs');

const read = name => fs.readFileSync(path.join(__dirname, '../src/admin_ui', name), 'utf8');
const source = read('ui.html').split('<script>')[1].split('</script>')[0]
  .replace(/\/\* (\w+\.js) \*\//g, (_, file) => read(file));

const screen = {tools: {desktop_observe:'read_only', desktop_act:'off'}, allowed_paths:[], denied_paths:[]};
const state = {
  host:{os:'windows'}, local_url:'http://127.0.0.1:8790', base_url:'https://mini.example.com',
  policy:{agents:[], visual_indicators:{primary_name:'Primary'}}, tools:Object.keys(screen.tools),
  is_public_https:true, tunnel_providers:{cloudflared:false}, tool_defs:[],
  cloudflared_install:{available:true, manual_url:'https://developers.cloudflare.com/'},
  pending_handoffs:[], recent_activity:[],
};
function stub() {}
const elements = new Map();
const getElementById = id => {
  if (!elements.has(id)) elements.set(id,{addEventListener:stub, close(){this.open=false;}, showModal(){this.open=true;},
    dataset:{}, focus:stub, replaceChildren:stub, contains:()=>false});
  return elements.get(id);
};
const context = vm.createContext({
  document:{getElementById, addEventListener:stub, documentElement:{classList:{contains:()=>false}}},
  window:{scrollTo:stub}, setInterval:stub, AbortSignal, structuredClone, URL,
  async fetch(url) {
    assert.ok(['/api/admin/state','/api/admin/preset'].includes(url));
    return {ok:true,json:async()=>structuredClone(url.endsWith('/state')?state:screen)};
  }
});
const run = expr => vm.runInContext(expr,context);
async function checkDemo() {
  const html = buildDemo();
  assert.ok(!source.includes('data-demo=') && html.includes('data-demo='));
  assert.doesNotMatch(html,/\/api\/admin|navigator\.clipboard/);
  const sandbox = vm.createContext({
    document:context.document,window:context.window,setInterval:stub,queueMicrotask,setTimeout:stub,clearTimeout:stub,
    URL,URLSearchParams,structuredClone,
  });
  const demo = expr=>vm.runInContext(expr,sandbox);
  demo(html.split('<script>')[1].split('</script>')[0]);
  await demo('demoReady');
  assert.equal(demo('page'),'activity');
  assert.equal(demo('activityEntries().length'),8);
  assert.equal(demo('S.tools.length'),21);
  assert.equal(demo('S.tools.every(key=>toolHelp[key] && activityNames.has(key))'),true);
  demo(`const legacy = {name:'Older agent',permissions:{...P.agents[1].permissions,max_fs_depth:12,
    tools:{...P.agents[1].permissions.tools,shell_exec:'read_only'}}}`);
  assert.equal(demo('accessCount(legacy)'),1);
  assert.match(demo("consoleToolCell(legacy,'Terminal',consoleTools('Terminal'),'')"),/0 of 4 enabled/);
  assert.match(demo("permissionFields(legacy.permissions,'custom')"),/1 of 21 on.*disabled value="read_only">Blocked.*max="6" required value="6"/s);
  assert.doesNotMatch(demo("toolRow('desktop_act',legacy.permissions,new Map())"),/value="read_only"/);
  assert.match(demo("toolRow('pty_manage',legacy.permissions,new Map())"),/value="read_only"/);
  assert.match(demo("utilityRuleResult({mode:'path',target:'app-2'},{allowed:true})"),/Path rules allow this location.*also needs access/s);
  assert.match(demo("utilityBrowserTabs({transport:'cdp',profile:'agent',tabs:[]})"),/Separate browser/);
  const rows = () => demo("utilityActivityResults().match(/class=\"activity-row\"/g)?.length || 0");
  assert.equal(rows(),8);
  assert.match(demo('deskView()'),/Recent activity.*stamp-browser.*stamp-shield.*stamp-files.*This computer.*1 active session/s);
  assert.equal(demo('deskView().match(/class="desk-event"/g).length'),3);
  assert.equal(demo('compact=true;deskView().match(/class="desk-event"/g).length'),5);
  assert.equal(demo('consoleView(P.agents).match(/data-group=/g).length'),25);
  assert.deepEqual(Array.from(demo('consoleGroups.map(([name])=>consoleTools(name).length)')),[5,4,5,4,3]);
  assert.equal(demo('new Set(consoleGroups.flatMap(([name])=>consoleTools(name))).size'),21);
  demo("compact=false;utilityFilters.category='Files'");
  assert.equal(rows(),3);
  demo('utilitiesOpenActivity()');
  assert.deepEqual(Array.from(demo('utilitySettingsSections.map(([id])=>id)')),
    ['connections','indicators','access','updates','computer']);
  assert.match(demo('utilityConnections()'),/Chrome extension.*Set up Chrome.*Remote access.*Primary link/s);
  assert.match(demo('utilityComputer()'),/Run checks.*Operating system/s);
  assert.match(demo("previewAgentId='app-3';utilityIndicators()"),/Agent tab.*Muse.*Edit name and color/s);
  assert.doesNotMatch(demo("utilityIndicatorPreview({enabled:false})"),/utility-preview-pointer/);
  demo("utilityFilters.status='issues'");
  assert.equal(rows(),2);
  demo("utilityFilters.agent='app-3'");
  assert.equal(rows(),1);
  demo("utilityFilters.query='no matches'");
  assert.match(demo('utilityActivityResults()'),/Clear filters/);
  demo('utilitiesOpenActivity();openActivityEvent(1)');
  assert.match(demo('modal.innerHTML'),/Grok Bot.*Blocked.*turned off.*Review access/s);
  demo('openActivityEvent(4)');
  assert.match(demo('modal.innerHTML'),/Muse.*Failed.*could not be found/s);
  demo("demo.request(agentById('app-2'),'desktop_observe','windows')");
  await demo('refresh()');
  assert.equal(rows(),9);
  assert.match(demo('utilityActivityResults()'),/Grok Bot.*List open windows.*Done/s);
  for (const [section,expected] of Object.entries({
    ptys:'npm run dev',tabs:'Release notes',rollbacks:'notes.txt',doctor:'Chrome extension',audit:'No agent listed'
  })) {
    await demo(`utilitiesOpenActivity('${section}');utilityLoadActivity('${section}')`);
    assert.ok(demo('utilityActivityResults()').includes(expected),section);
  }
  demo("utilityFilters.query='gemini'");
  await demo("utilityLoadActivity('audit')");
  assert.equal(rows(),2);
  await demo("deskAction('desk-event',{dataset:{index:'0'}})");
  assert.match(demo('modal.innerHTML'),/Grok Bot.*List open windows/s);
  assert.doesNotMatch(demo('modal.innerHTML'),/Private link replaced/);
  assert.equal(demo("utilityAgentId({action:'fs_rollback',details:{}})"),'');
  assert.equal(demo("utilityLogStatus({action:'agent_updated'})[0]"),'recorded');
  assert.equal(demo("utilityLogStatus({action:'shell_exec_blocked'})[0]"),'blocked');
  assert.equal(demo("utilityLogStatus({ok:false,summary:'blocked: unavailable'})[0]"),'blocked');
  assert.equal(demo("activityText('https://guest@example.com/page?private=1#anchor')"),'https://example.com/page');
  demo("utilitiesOpenActivity(); S.recent_activity[0].summary='<img src=x>'; openActivityEvent(0)");
  assert.doesNotMatch(demo('modal.innerHTML'),/<img src=x>/);
  assert.match(demo('modal.innerHTML'),/&lt;img src=x&gt;/);
  demo("closeDialog();page='settings';utilitySettingsSection='updates';S.update={state:'checking'};render()");
  const settings = demo('main.innerHTML');
  assert.match(settings,/Checking for updates/);
  demo("demo.sampleQuestion()");
  await demo('refresh(true)');
  assert.match(demo("byId('requests').innerHTML"),/Gemini needs your input.*Review request/s);
  assert.doesNotMatch(demo("byId('update-status').innerHTML"),/Checking for updates|disabled/);
  assert.equal(demo('main.innerHTML'),settings);
  await demo("deskAction('request',{dataset:{id:'question-1'}})");
  assert.match(demo('review.innerHTML'),/project plan/);
  await demo("deskAction('decline',{dataset:{id:'question-1'}})");
  assert.equal(demo('review.open'),false);
  assert.equal(demo("byId('requests').innerHTML"),'');
  assert.equal(demo('main.innerHTML'),settings);
  await demo('refresh()');
  assert.equal(demo('utilityLogStatus(S.recent_activity[0])[1]'),'Declined');
  assert.equal(demo("utilityLogStatus({tool:'browser_act',summary:'ask_user timeout',ok:true})[1]"),'Timed out');
  assert.equal(demo("utilityLogStatus({tool:'browser_act',summary:'ask_user resolved',ok:true})[1]"),'Approved');
  // Another window answered the request before the user finished typing.
  demo("byId('toast').showPopover=()=>{}; demo.sampleQuestion()");
  await demo('refresh(true)');
  await demo("deskAction('request',{dataset:{id:'question-1'}})");
  await demo("api('/handoff/resolve','POST',{id:'question-1',approved:true})");
  await demo("deskAction('approve',{dataset:{id:'question-1'}})");
  assert.equal(demo('review.open'),false);
  assert.match(demo("byId('toast').textContent"),/expired or was answered elsewhere/);
  assert.equal(demo("byId('requests').innerHTML"),'');
}
async function verify() {
  run(source);
  await new Promise(resolve=>setImmediate(resolve));
  assert.match(run('deskView()'),/class="desk-computer"/);
  assert.doesNotMatch(run('compact=true;deskView()'),/class="desk-computer"/);
  assert.match(run('compact=false;startGuide();guideView()'),/class="guide-cable"/);
  assert.equal(run("customOrigin('mini.example.com')"), 'https://mini.example.com');
  assert.equal(run("customOrigin('https://mini.example.com:8443/')"), 'https://mini.example.com:8443');
  assert.equal(run("customOrigin('mini.example.com/proxy/desktop/')"),'https://mini.example.com/proxy/desktop');
  for (const address of ['http://mini.example.com','https://mini.example.com/proxy/mcp-'+'a'.repeat(48),'https://mini.example.com/?x=1']) {
    context.address = address;
    assert.throws(()=>run('customOrigin(address)'), /HTTPS address/);
  }
  const apps = run('APPS');
  assert.equal(apps.length,36);
  assert.equal(new Set(apps.map(a=>a.id)).size,apps.length);
  assert.deepEqual(Array.from(apps.slice(0,4),a=>a.name),['Gemini','Grok Bot','Muse','Instinct']);
  assert.ok(apps.slice(0,16).every(a=>a.group===0 && a.remote));
  for (const app of apps) {
    assert.match(app.color,/^#[a-f\d]{6}$/i);
    assert.match(app.logo,/^data:image\/(png|svg\+xml);base64,/);
    assert.match(app.help,/^https:\/\//);
    context.selected = app;
    await run("startGuide();guideAction('choose',{dataset:{id:selected.id}})");
    assert.equal(run('guide.color'),app.color);
    assert.equal(run('guide.remote'),app.remote);
    await run("guideAction('to-access',{})");
    assert.equal(run('edit.preset'),app.remote?'screen':'readonly');
    const agent = {
      app_id:app.id, id:'one', name:'<renamed>', permissions:screen, enabled:true,
      secret_path:'/private-example', color:'#929292', use_remote:app.remote,
    };
    context.item = agent;
    assert.equal(run('appFor(item).name'),app.name);
    const row = run('agentRow(item)');
    assert.ok(row.includes('&lt;renamed&gt;'));
    assert.ok(row.includes('#929292'));
    const link = run('link={agent:item,remote:selected.remote};linkView()');
    assert.ok(!link.includes(agent.secret_path) && !link.includes('<renamed>'));
    assert.ok(link.includes('data-action="test"'));
    assert.equal(run("linkView(true).includes('data-action=\"swap-link\"')"),!app.remote);
    assert.ok(link.includes('See an example setup form') && link.includes('View activity'));
  }
  run('S.is_public_https=false');
  assert.match(run('connections(true)'),/data-action="install"/);
  assert.match(run('connections(true)'),/data-address/);
  assert.doesNotMatch(run('S.tunnel_active=true;connections(true)'),/data-address/);
  run('S.tunnel_active=false');
  run('S.tunnel_providers.cloudflared=true');
  assert.match(run('connections(true)'),/data-action="start-tunnel"/);
  run('S.cloudflared_install.in_progress=true');
  assert.doesNotMatch(run('connections(true)'),/data-action="start-tunnel"/);
  assert.equal(run("utilityUpdateBusy='apply';utilityUpdateLabel({last_error:'Failed'})"),'Failed');
  assert.equal(run("activityText('/mcp-'+'a'.repeat(48))"),'/••••••••');
  await checkDemo();
  console.log('Portal checks passed for 36 apps, setup, private links, 21 tool descriptions and all six Activity views.');
}
verify().catch(err=>{console.error(err);process.exitCode=1;});
