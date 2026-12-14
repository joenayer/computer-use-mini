#!/usr/bin/env node
// Hostile-DOM Headless Chrome E2E Suite for computer-use-mini.
// Zero external npm dependencies: uses Node 24 built-ins + raw CDP WebSocket
// against `/usr/bin/google-chrome --headless=new` to exercise the REAL
// `extension/lib/dom_walker.js` (`injectedSnapshotPass`) and
// `extension/lib/actions_injected.js` (`injectedExecuteSteps`) in Blink/V8.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isCrossOriginFrameUrl,
  mergeChildFrameSnapshots,
  parseFrameRef,
} from '../extension/lib/frame_routing.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const CHROME_BIN = process.env.CHROME_BIN || '/usr/bin/google-chrome';

function loadInjectedSource(relPath) {
  const full = path.join(REPO_ROOT, relPath);
  const raw = fs.readFileSync(full, 'utf8');
  // Strip ES module export footer so the function evaluates cleanly in Blink V8.
  return raw.replace(/\nexport\s*\{[^}]*\}\s*;?\s*$/, '\n');
}

const DOM_WALKER_SRC = loadInjectedSource('extension/lib/dom_walker.js');
const ACTIONS_INJECTED_SRC = loadInjectedSource('extension/lib/actions_injected.js');

function loadExtractTextJs(maxChars = 24000) {
  const src = fs.readFileSync(path.join(REPO_ROOT, 'src/browser/dom_js.rs'), 'utf8');
  const m = src.match(
    /pub\(super\)\s+fn\s+extract_text_js\([^)]*\)\s*->\s*String\s*\{\s*format!\(\s*r#"([\s\S]*?)"#\s*\)\s*\}/,
  );
  assert.ok(m, 'Could not extract extract_text_js template from src/browser/dom_js.rs');
  return m[1]
    .replace(/\{max_chars\}/g, String(maxChars))
    .replace(/\{\{/g, '{')
    .replace(/\}\}/g, '}');
}

const FIXTURES = {
  '/sensitive': `<!doctype html><html><head><title>Sensitive Fields</title></head><body>
    <form>
      <input id="pw" type="password" aria-label="Password" value="SuperSecret123" />
      <input id="cc" type="text" autocomplete="cc-number" aria-label="Card Number" value="4111-2222-3333-4444" />
      <input id="ssn" type="text" name="ssn" aria-label="SSN" style="-webkit-text-security: disc" value="123-45-6789" />
      <input id="pub" type="text" aria-label="Display Name" value="public-visible-ok" />
    </form>
  </body></html>`,

  '/shadow': `<!doctype html><html><head><title>Nested Shadow DOM</title></head><body>
    <div id="outer"></div>
    <script>
      window.__shadowClicked = false;
      const outer = document.getElementById('outer');
      const s1 = outer.attachShadow({ mode: 'open' });
      const inner = document.createElement('div');
      inner.id = 'inner';
      s1.appendChild(inner);
      const s2 = inner.attachShadow({ mode: 'open' });
      const btn = document.createElement('button');
      btn.id = 'shadow-btn';
      btn.textContent = 'Shadow Action';
      btn.addEventListener('click', () => { window.__shadowClicked = true; });
      s2.appendChild(btn);
    </script>
  </body></html>`,

  '/recaptcha/api2/anchor': `<!doctype html><html><body><div>reCAPTCHA stub</div></body></html>`,

  '/blockers-captcha': `<!doctype html><html><head><title>Captcha Blocker</title></head><body>
    <iframe src="/recaptcha/api2/anchor" style="width:300px;height:80px;border:0"></iframe>
    <button>Continue</button>
  </body></html>`,

  '/blockers-login': `<!doctype html><html><head><title>Login Wall</title></head><body>
    <h1>Sign In</h1>
    <form>
      <input type="email" placeholder="Email" />
      <input type="password" placeholder="Password" />
      <button type="submit">Log in</button>
    </form>
  </body></html>`,

  '/blockers-modal': `<!doctype html><html><head><title>Modal Backdrop</title></head><body>
    <main><button>Underlying Button</button></main>
    <div role="dialog" aria-modal="true" style="position:fixed;inset:0;width:100vw;height:100vh;background:rgba(0,0,0,0.7);display:flex;align-items:center;justify-content:center;">
      <button>Accept Cookies</button>
    </div>
  </body></html>`,

  '/iframe-child': `<!doctype html><html><head><title>Iframe Child</title></head><body>
    <button id="frame-btn" onclick="window.top.__iframeClicked = true;">Frame Submit</button>
  </body></html>`,

  '/iframe-parent': `<!doctype html><html><head><title>Iframe Parent</title></head><body>
    <script>window.__iframeClicked = false;</script>
    <iframe src="/iframe-child" style="width:400px;height:160px;border:1px solid #ccc"></iframe>
  </body></html>`,

  '/budget': `<!doctype html><html><head><title>20k DOM Budget</title></head><body>
    <div id="mount"></div>
    <script>
      const frag = document.createDocumentFragment();
      for (let i = 0; i < 20500; i++) {
        const d = document.createElement('div');
        d.textContent = 'n' + i;
        frag.appendChild(d);
      }
      const tail = document.createElement('button');
      tail.textContent = 'Tail Button';
      frag.appendChild(tail);
      document.getElementById('mount').appendChild(frag);
    </script>
  </body></html>`,

  '/react-controlled': `<!doctype html><html><head><title>React Controlled Input</title></head><body>
    <input id="controlled" type="text" aria-label="Controlled Field" value="" />
    <script>
      window.__reactState = '';
      window.__reactEvents = [];
      const input = document.getElementById('controlled');
      const nativeDesc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
      // Mimic React's valueTracker instance override on the input element.
      let tracked = '';
      Object.defineProperty(input, 'value', {
        configurable: true,
        enumerable: true,
        get() { return nativeDesc.get.call(this); },
        set(v) {
          tracked = String(v);
          nativeDesc.set.call(this, tracked);
        },
      });
      input.addEventListener('input', (e) => {
        window.__reactEvents.push('input');
        window.__reactState = nativeDesc.get.call(e.target);
        nativeDesc.set.call(e.target, window.__reactState);
      });
      input.addEventListener('change', () => {
        window.__reactEvents.push('change');
      });
    </script>
  </body></html>`,
  '/stale-ref': `<!doctype html><html><body>
    <div id="mount"><button id="save-btn" data-testid="save-order">Save Order</button></div>
    <div id="dups"><button class="dup">Delete</button><button class="dup">Delete</button></div>
    <div id="log"></div>
    <script>
      window.__remountUnique = () => {
        const m = document.getElementById('mount');
        m.innerHTML = '<button id="save-btn" data-testid="save-order">Save Order</button>';
        m.querySelector('button').addEventListener('click', () => {
          document.getElementById('log').textContent = 'REMOUNTED_CLICKED';
        });
      };
      window.__remountAmbiguous = () => {
        const d = document.getElementById('dups');
        d.innerHTML = '<button class="dup">Delete</button><button class="dup">Delete</button>';
      };
    </script>
  </body></html>`,
  '/occluded': `<!doctype html><html><body style="margin:0;height:2000px;">
    <button id="covered-btn" style="position:fixed;top:20px;left:20px;width:160px;height:40px;z-index:1;">Covered Action</button>
    <div id="sticky-cover" style="position:fixed;top:0;left:0;width:300px;height:100px;z-index:9999;background:rgba(0,0,0,0.8);color:#fff;">Cookie Banner Overlay</div>
    <div id="occ-log"></div>
    <script>
      document.getElementById('covered-btn').addEventListener('click', () => {
        document.getElementById('occ-log').textContent = 'COVERED_CLICKED';
      });
    </script>
  </body></html>`,

  '/resilient-select': `<!doctype html><html><head><title>Resilient Select</title></head><body>
    <label for="country-sel">Country</label>
    <select id="country-sel" aria-label="Country">
      <option value="us">United States</option>
      <option value="uk">United Kingdom</option>
      <option value="de">Germany</option>
    </select>
    <div style="margin-top:24px;">
      <button id="plan-combo" role="combobox" aria-haspopup="listbox" aria-expanded="false" aria-controls="plan-listbox">Select Plan</button>
      <ul id="plan-listbox" role="listbox" style="display:none;list-style:none;padding:0;margin:4px 0;">
        <li role="option" data-value="starter" style="padding:6px;">Starter Tier</li>
        <li role="option" data-value="pro" style="padding:6px;">Pro Business</li>
        <li role="option" data-value="enterprise" style="padding:6px;">Enterprise Scale</li>
      </ul>
    </div>
    <script>
      window.__ariaSelected = '';
      const combo = document.getElementById('plan-combo');
      const list = document.getElementById('plan-listbox');
      combo.addEventListener('click', () => {
        const open = combo.getAttribute('aria-expanded') === 'true';
        combo.setAttribute('aria-expanded', open ? 'false' : 'true');
        list.style.display = open ? 'none' : 'block';
      });
      list.querySelectorAll('[role="option"]').forEach((opt) => {
        opt.addEventListener('click', () => {
          window.__ariaSelected = opt.getAttribute('data-value') || opt.textContent.trim();
          combo.textContent = opt.textContent.trim();
          combo.setAttribute('aria-expanded', 'false');
          list.style.display = 'none';
        });
      });
    </script>
  </body></html>`,

  '/sticky-header-recovery': `<!doctype html><html><head><title>Sticky Header Recovery</title></head><body style="margin:0;height:2600px;">
    <header id="sticky-nav" style="position:fixed;top:0;left:0;width:100%;height:60px;z-index:999;background:#111;color:#fff;">Top Sticky Header</header>
    <button id="under-header-btn" style="position:absolute;top:500px;left:40px;width:180px;height:40px;">Sticky Target</button>
    <button id="modal-target-btn" style="position:absolute;top:900px;left:40px;width:180px;height:40px;">Behind Modal</button>
    <div id="full-modal" role="dialog" aria-modal="true" style="display:none;position:fixed;inset:0;width:100vw;height:100vh;z-index:10000;background:rgba(0,0,0,0.75);color:#fff;">Full Screen Modal</div>
    <script>
      window.__stickyClicked = false;
      window.__modalTargetClicked = false;
      const underBtn = document.getElementById('under-header-btn');
      // Simulate scroll-snap / anchor alignment landing directly under the 60px fixed header.
      underBtn.scrollIntoView = () => { window.scrollTo(0, 490); };
      underBtn.addEventListener('click', () => { window.__stickyClicked = true; });
      document.getElementById('modal-target-btn').addEventListener('click', () => { window.__modalTargetClicked = true; });
      window.__showModal = () => { document.getElementById('full-modal').style.display = 'block'; };
    </script>
  </body></html>`,

  '/rich-text': `<!doctype html><html><head><title>Rich Text Editor</title></head><body>
    <div id="editor" contenteditable="true" role="textbox" aria-label="Message Body" style="min-height:80px;border:1px solid #999;padding:8px;">Initial draft text</div>
    <script>
      window.__editorEvents = [];
      const ed = document.getElementById('editor');
      ed.addEventListener('beforeinput', (e) => { window.__editorEvents.push('beforeinput:' + (e.inputType || '')); });
      ed.addEventListener('input', (e) => { window.__editorEvents.push('input:' + (e.inputType || '')); });
      ed.addEventListener('change', () => { window.__editorEvents.push('change'); });
    </script>
  </body></html>`,

  '/forms-and-disabled': `<!doctype html><html><head><title>Forms and Disabled Controls</title></head><body>
    <label><input id="agree-cb" type="checkbox" aria-label="Agree Terms" /> Agree Terms</label>
    <button id="dark-switch" type="button" role="switch" aria-checked="false" aria-label="Dark Mode">Dark Mode</button>
    <button id="submit-disabled" type="button" disabled>Submit Order</button>
    <button id="aria-disabled-btn" type="button" aria-disabled="true">Aria Disabled</button>
    <script>
      window.__cbClicks = 0;
      window.__swClicks = 0;
      window.__disabledClicked = false;
      document.getElementById('agree-cb').addEventListener('click', () => { window.__cbClicks++; });
      const sw = document.getElementById('dark-switch');
      sw.addEventListener('click', () => {
        window.__swClicks++;
        sw.setAttribute('aria-checked', sw.getAttribute('aria-checked') === 'true' ? 'false' : 'true');
      });
      document.getElementById('submit-disabled').addEventListener('click', () => { window.__disabledClicked = true; });
      document.getElementById('aria-disabled-btn').addEventListener('click', () => { window.__disabledClicked = true; });
    </script>
  </body></html>`,

  '/text-walk-visibility': `<!doctype html><html><head><title>Text Walk Visibility</title></head><body>
    <main>
      <h1>Visible Heading</h1>
      <p>Visible body copy <span>with inline span</span>.</p>
      <div id="shadow-host"></div>
      <div aria-hidden="true">DECOY_ARIA_HIDDEN</div>
      <div hidden>DECOY_ATTR_HIDDEN</div>
      <div style="display:none">DECOY_DISPLAY_NONE</div>
      <div style="visibility:hidden">DECOY_VISIBILITY_HIDDEN</div>
      <svg><text>DECOY_SVG_TEXT</text></svg>
    </main>
    <script>
      const host = document.getElementById('shadow-host');
      const sr = host.attachShadow({ mode: 'open' });
      sr.innerHTML = '<p>Shadow Visible Text</p><span hidden>DECOY_SHADOW_HIDDEN</span>';
    </script>
  </body></html>`,
};

function startCrossOriginServer() {
  return new Promise((resolve, reject) => {
    const childHtml = `<!doctype html><html><head><title>Cross-Origin Payment Frame</title></head><body>
      <label for="iframe-email">Billing Email</label>
      <input id="iframe-email" type="email" aria-label="Billing Email" placeholder="you@example.com" />
      <button id="iframe-pay" type="button">Pay Now</button>
      <div id="iframe-status">READY</div>
      <script>
        document.getElementById('iframe-pay').addEventListener('click', () => {
          const val = document.getElementById('iframe-email').value;
          document.getElementById('iframe-status').textContent = 'PAID:' + val;
        });
      </script>
    </body></html>`;
    const server = http.createServer((req, res) => {
      const urlPath = (req.url || '/').split('?')[0];
      if (urlPath !== '/frame') {
        res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('Not found');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(childHtml);
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function startFixtureServer(crossOriginBaseUrl = '') {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const urlPath = (req.url || '/').split('?')[0];
      let html = FIXTURES[urlPath];
      if (!html && urlPath === '/xorigin-parent') {
        html = `<!doctype html><html><head><title>Cross-Origin Parent</title></head><body>
          <h1>Checkout Host</h1>
          <button id="host-cancel" type="button">Cancel Order</button>
          <iframe id="pay-frame" src="${crossOriginBaseUrl}/frame" style="width:480px;height:220px;border:1px solid #ccc"></iframe>
        </body></html>`;
      }
      if (!html) {
        res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('Not found');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(html);
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function launchChrome(userDataDir) {
  return new Promise((resolve, reject) => {
    const proc = spawn(
      CHROME_BIN,
      [
        '--headless=new',
        '--remote-debugging-port=0',
        '--no-sandbox',
        '--disable-gpu',
        '--disable-dev-shm-usage',
        '--no-first-run',
        '--no-default-browser-check',
        '--disable-extensions',
        '--no-proxy-server',
        '--password-store=basic',
        '--window-size=1280,800',
        `--user-data-dir=${userDataDir}`,
        'about:blank',
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );

    let stderrBuf = '';
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error(`Timed out waiting for Chrome DevTools port. stderr:\n${stderrBuf}`));
      }
    }, 15000);

    proc.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });

    proc.on('exit', (code, signal) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`Chrome exited early (code=${code}, signal=${signal}). stderr:\n${stderrBuf}`));
      }
    });

    proc.stderr.on('data', (chunk) => {
      stderrBuf += chunk.toString('utf8');
      const m = stderrBuf.match(/DevTools listening on (ws:\/\/127\.0\.0\.1:(\d+)\/[^\s]+)/);
      if (m && !settled) {
        settled = true;
        clearTimeout(timer);
        resolve({ proc, port: Number(m[2]), browserWsUrl: m[1] });
      }
    });
  });
}

async function openPageWsUrl(port) {
  const listRes = await fetch(`http://127.0.0.1:${port}/json/list`);
  if (listRes.ok) {
    const targets = await listRes.json();
    const page = targets.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
    if (page) return page.webSocketDebuggerUrl;
  }
  const newRes = await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' });
  if (!newRes.ok) throw new Error(`Failed to open CDP page target: HTTP ${newRes.status}`);
  const created = await newRes.json();
  return created.webSocketDebuggerUrl;
}

class CdpClient {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    this.eventWaiters = new Map();

    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
        else resolve(msg.result || {});
      } else if (msg.method && this.eventWaiters.has(msg.method)) {
        const waiters = this.eventWaiters.get(msg.method);
        this.eventWaiters.delete(msg.method);
        for (const w of waiters) w(msg.params || {});
      }
    });

    ws.addEventListener('close', () => {
      for (const { reject } of this.pending.values()) {
        reject(new Error('CDP WebSocket closed'));
      }
      this.pending.clear();
    });
  }

  static connect(wsUrl) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      const timer = setTimeout(() => reject(new Error('CDP WebSocket connect timeout')), 10000);
      ws.addEventListener('open', () => {
        clearTimeout(timer);
        resolve(new CdpClient(ws));
      });
      ws.addEventListener('error', (err) => {
        clearTimeout(timer);
        reject(new Error(`CDP WebSocket error: ${err?.message || String(err)}`));
      });
    });
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP command timed out: ${method}`));
      }, 15000);
      this.pending.set(id, {
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  waitForEvent(method, timeoutMs = 10000) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const list = this.eventWaiters.get(method) || [];
        this.eventWaiters.set(method, list.filter((fn) => fn !== onEvent));
        reject(new Error(`Timed out waiting for CDP event: ${method}`));
      }, timeoutMs);
      const onEvent = (params) => {
        clearTimeout(timer);
        resolve(params);
      };
      const list = this.eventWaiters.get(method) || [];
      list.push(onEvent);
      this.eventWaiters.set(method, list);
    });
  }

  async navigate(url) {
    const loaded = this.waitForEvent('Page.loadEventFired', 10000);
    await this.send('Page.navigate', { url });
    await loaded;
  }

  async evalValue(expression, contextId = undefined) {
    const params = {
      expression,
      returnByValue: true,
      awaitPromise: true,
    };
    if (contextId !== undefined) params.contextId = contextId;
    const res = await this.send('Runtime.evaluate', params);
    if (res.exceptionDetails) {
      const msg = res.exceptionDetails.exception?.description || res.exceptionDetails.text || 'JS exception';
      throw new Error(`Runtime.evaluate exception: ${msg}`);
    }
    return res.result ? res.result.value : undefined;
  }

  async runSnapshot(queryStr = '', maxElements = 120, viewportOnly = false, renderSom = false, contextId = undefined) {
    const argsJson = JSON.stringify([queryStr, maxElements, viewportOnly, renderSom]);
    return this.evalValue(`(() => { ${DOM_WALKER_SRC}\n return injectedSnapshotPass(...${argsJson}); })()`, contextId);
  }

  async runSteps(steps, contextId = undefined) {
    const stepsJson = JSON.stringify(steps);
    return this.evalValue(`(() => { ${ACTIONS_INJECTED_SRC}\n return injectedExecuteSteps(${stepsJson}); })()`, contextId);
  }

  async runExtractText(maxChars = 24000, contextId = undefined) {
    return this.evalValue(loadExtractTextJs(maxChars), contextId);
  }

  close() {
    try { this.ws.close(); } catch (err) { void err; }
  }
}

function extractRef(rows, predicate) {
  const row = rows.find(predicate);
  assert.ok(row, `Expected matching snapshot row, got:\n${rows.join('\n')}`);
  const m = row.match(/^\[(\d+)\]/);
  assert.ok(m, `Could not parse [ref] from row: ${row}`);
  return Number(m[1]);
}

function collectCrossOriginChildFrames(frameTree, mainUrl) {
  const out = [];
  function walk(node) {
    for (const child of node?.childFrames || []) {
      const f = child?.frame;
      if (f?.id && isCrossOriginFrameUrl(mainUrl, f.url)) {
        out.push({ cdpFrameId: f.id, url: f.url });
      }
      walk(child);
    }
  }
  walk(frameTree);
  return out;
}

async function runSuite() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cum-hostile-dom-'));
  let server = null;
  let crossOriginServer = null;
  let chromeProc = null;
  let cdp = null;

  const scenarios = [
    {
      name: '1. Sensitive-field redaction (password, cc-number, ssn)',
      fn: async (client, baseUrl) => {
        await client.navigate(`${baseUrl}/sensitive`);
        const snap = await client.runSnapshot();
        const joined = snap.rows.join('\n');
        assert.ok(!joined.includes('SuperSecret123'), 'password value leaked in snapshot');
        assert.ok(!joined.includes('4111-2222-3333-4444'), 'cc-number value leaked in snapshot');
        assert.ok(!joined.includes('123-45-6789'), 'ssn value leaked in snapshot');
        const redactedCount = snap.rows.filter((r) => r.includes('val="[value redacted]"')).length;
        assert.equal(redactedCount, 3, `expected 3 redacted fields, got ${redactedCount}:\n${joined}`);
        assert.ok(joined.includes('val="public-visible-ok"'), 'non-sensitive value should remain visible');
      },
    },
    {
      name: '2. Nested Shadow DOM discovery & click',
      fn: async (client, baseUrl) => {
        await client.navigate(`${baseUrl}/shadow`);
        const snap = await client.runSnapshot();
        const ref = extractRef(snap.rows, (r) => r.includes('(shadow)') && r.includes('Shadow Action'));
        const act = await client.runSteps([{ action: 'click', ref }]);
        assert.equal(act.ok, true, `click inside shadow DOM failed: ${JSON.stringify(act)}`);
        const clicked = await client.evalValue('window.__shadowClicked');
        assert.equal(clicked, true, 'shadow DOM button click handler did not fire');
      },
    },
    {
      name: '3. Turn-1 Blocker detection (captcha, login_wall, modal_backdrop)',
      fn: async (client, baseUrl) => {
        await client.navigate(`${baseUrl}/blockers-captcha`);
        const sCaptcha = await client.runSnapshot();
        assert.ok(
          Array.isArray(sCaptcha.blockers) && sCaptcha.blockers.includes('captcha'),
          `expected captcha blocker, got ${JSON.stringify(sCaptcha.blockers)}`,
        );

        await client.navigate(`${baseUrl}/blockers-login`);
        const sLogin = await client.runSnapshot();
        assert.ok(
          Array.isArray(sLogin.blockers) && sLogin.blockers.includes('login_wall'),
          `expected login_wall blocker, got ${JSON.stringify(sLogin.blockers)}`,
        );

        await client.navigate(`${baseUrl}/blockers-modal`);
        const sModal = await client.runSnapshot();
        assert.ok(
          Array.isArray(sModal.blockers) && sModal.blockers.includes('modal_backdrop'),
          `expected modal_backdrop blocker, got ${JSON.stringify(sModal.blockers)}`,
        );
      },
    },
    {
      name: '4. Same-origin <iframe> traversal & click',
      fn: async (client, baseUrl) => {
        await client.navigate(`${baseUrl}/iframe-parent`);
        const snap = await client.runSnapshot();
        const ref = extractRef(snap.rows, (r) => r.includes('(iframe)') && r.includes('Frame Submit'));
        const act = await client.runSteps([{ action: 'click', ref }]);
        assert.equal(act.ok, true, `click inside iframe failed: ${JSON.stringify(act)}`);
        const clicked = await client.evalValue('window.__iframeClicked');
        assert.equal(clicked, true, 'iframe button click handler did not fire');
      },
    },
    {
      name: '5. Budget safety (20,000+ DOM nodes under 1500ms, truncated)',
      fn: async (client, baseUrl) => {
        await client.navigate(`${baseUrl}/budget`);
        const t0 = performance.now();
        const snap = await client.runSnapshot('', 200, false, false);
        const elapsedMs = performance.now() - t0;
        assert.ok(elapsedMs < 1500, `snapshot exceeded 1500ms budget: ${elapsedMs.toFixed(1)}ms`);
        assert.ok(Boolean(snap.truncated), `expected truncated flag to be truthy, got ${JSON.stringify(snap.truncated)}`);
        assert.ok(
          snap.rows.some((r) => r.startsWith('[truncated:')),
          'expected [truncated: ...] marker row in snapshot',
        );
      },
    },
    {
      name: '6. React-style controlled input fill verification',
      fn: async (client, baseUrl) => {
        await client.navigate(`${baseUrl}/react-controlled`);
        const snap = await client.runSnapshot();
        const ref = extractRef(snap.rows, (r) => r.includes('Controlled Field'));
        const act = await client.runSteps([{ action: 'fill', ref, value: 'hello-react-42' }]);
        assert.equal(act.ok, true, `controlled input fill failed: ${JSON.stringify(act)}`);
        assert.equal(act.steps[0]?.verified, true, `expected verified=true, got ${JSON.stringify(act.steps[0])}`);
        const state = await client.evalValue('({ state: window.__reactState, events: window.__reactEvents, val: document.getElementById("controlled").value })');
        assert.equal(state.state, 'hello-react-42', 'React-style input state did not update');
        assert.equal(state.val, 'hello-react-42', 'DOM input value did not persist');
        assert.ok(state.events.includes('input'), 'input event did not fire');
        assert.ok(state.events.includes('change'), 'change event did not fire');
      },
    },
    {
      name: '7. Stale-ref fingerprint recovery (unique recovers, ambiguous fails closed)',
      async fn(client, baseUrl) {
        await client.navigate(`${baseUrl}/stale-ref`);
        const snap = await client.runSnapshot();
        const saveRef = extractRef(snap.rows, (r) => r.includes('Save Order'));
        const delRef = extractRef(snap.rows, (r) => r.includes('Delete'));

        await client.evalValue('(() => { window.__remountUnique(); window.__remountAmbiguous(); return true; })()');

        const rec = await client.runSteps([{ action: 'click', ref: saveRef }]);
        const step0 = rec.steps?.[0];
        assert.ok(step0 && step0.ok === true, `expected stale-ref recovery ok=true, got ${JSON.stringify(step0)}`);
        assert.equal(step0.re_resolved, true, `expected re_resolved=true, got ${JSON.stringify(step0)}`);
        const logText = await client.evalValue("document.getElementById('log').textContent");
        assert.equal(logText, 'REMOUNTED_CLICKED');

        const amb = await client.runSteps([{ action: 'click', ref: delRef }]);
        const step1 = amb.steps?.[0];
        assert.ok(step1 && step1.ok === false && step1.stale_ref === true, `expected fail-closed stale_ref, got ${JSON.stringify(step1)}`);
        assert.equal(step1.candidate_count, 2, `expected candidate_count=2, got ${JSON.stringify(step1)}`);
      },
    },
    {
      name: '8. Click occlusion guard fails closed on overlay and honors force:true',
      async fn(client, baseUrl) {
        await client.navigate(`${baseUrl}/occluded`);
        const snap = await client.runSnapshot();
        const btnRef = extractRef(snap.rows, (r) => r.includes('Covered Action'));

        const blocked = await client.runSteps([{ action: 'click', ref: btnRef }]);
        const step0 = blocked.steps?.[0];
        assert.ok(step0 && step0.ok === false && step0.occluded === true, `expected occluded fail-closed, got ${JSON.stringify(step0)}`);
        assert.ok(step0.occluded_by && step0.occluded_by.text.includes('Cookie Banner'), `expected occluded_by Cookie Banner, got ${JSON.stringify(step0)}`);

        const forced = await client.runSteps([{ action: 'click', ref: btnRef, force: true }]);
        const step1 = forced.steps?.[0];
        assert.ok(step1 && step1.ok === true, `expected force:true click to succeed, got ${JSON.stringify(step1)}`);
        const occLog = await client.evalValue("document.getElementById('occ-log').textContent");
        assert.equal(occLog, 'COVERED_CLICKED');
      },
    },
    {
      name: '9. Cross-origin <iframe> CDP piercing (isolated world + merged [f<id>:<N>] refs)',
      async fn(client, baseUrl, crossOriginBaseUrl) {
        await client.navigate(`${baseUrl}/xorigin-parent`);
        const mainSnap = await client.runSnapshot();
        const { frameTree } = await client.send('Page.getFrameTree');
        const childFrames = collectCrossOriginChildFrames(frameTree, mainSnap.url);
        assert.equal(
          childFrames.length,
          1,
          `expected 1 cross-origin child frame, got ${JSON.stringify(childFrames)}`,
        );
        assert.equal(childFrames[0].url, `${crossOriginBaseUrl}/frame`);

        const frameEntries = [];
        for (let i = 0; i < childFrames.length; i += 1) {
          const { executionContextId } = await client.send('Page.createIsolatedWorld', {
            frameId: childFrames[i].cdpFrameId,
            worldName: 'mini_mcp_snap',
          });
          assert.ok(
            Number.isInteger(executionContextId) && executionContextId > 0,
            `expected positive executionContextId, got ${executionContextId}`,
          );
          const childSnap = await client.runSnapshot('', 120, false, false, executionContextId);
          frameEntries.push({ frameId: i + 1, result: childSnap });
        }

        const merged = mergeChildFrameSnapshots(mainSnap, frameEntries, mainSnap.url);
        const joined = merged.rows.join('\n');
        assert.ok(
          merged.rows.some((r) => r === `# frame f1 (${crossOriginBaseUrl}/frame)`),
          `expected # frame f1 header, got:\n${joined}`,
        );
        const emailRow = merged.rows.find((r) => /^\[f1:\d+\]/.test(r) && r.includes('Billing Email'));
        const payRow = merged.rows.find((r) => /^\[f1:\d+\]/.test(r) && r.includes('Pay Now'));
        assert.ok(emailRow, `expected rewritten [f1:<N>] Billing Email row, got:\n${joined}`);
        assert.ok(payRow, `expected rewritten [f1:<N>] Pay Now row, got:\n${joined}`);
        assert.equal(merged.frames.length, 1);
        assert.equal(merged.frames[0].frame_id, 1);
        assert.ok(merged.frames[0].count >= 2, `expected at least 2 child refs, got ${merged.frames[0].count}`);
      },
    },
    {
      name: '10. Cross-origin <iframe> targeted action (fill + click via isolated world contextId)',
      async fn(client, baseUrl) {
        await client.navigate(`${baseUrl}/xorigin-parent`);
        const mainSnap = await client.runSnapshot();
        const { frameTree } = await client.send('Page.getFrameTree');
        const childFrames = collectCrossOriginChildFrames(frameTree, mainSnap.url);
        assert.equal(childFrames.length, 1, 'expected 1 cross-origin child frame');

        const { executionContextId: contextId } = await client.send('Page.createIsolatedWorld', {
          frameId: childFrames[0].cdpFrameId,
          worldName: 'mini_mcp_snap',
        });
        const childSnap = await client.runSnapshot('', 120, false, false, contextId);
        const merged = mergeChildFrameSnapshots(
          mainSnap,
          [{ frameId: 1, result: childSnap }],
          mainSnap.url,
        );

        const emailRow = merged.rows.find((r) => /^\[f1:\d+\]/.test(r) && r.includes('Billing Email'));
        const payRow = merged.rows.find((r) => /^\[f1:\d+\]/.test(r) && r.includes('Pay Now'));
        assert.ok(emailRow && payRow, `expected both cross-origin rows in:\n${merged.rows.join('\n')}`);

        const emailParsed = parseFrameRef(emailRow.match(/^(\[f\d+:\d+\])/)[1]);
        const payParsed = parseFrameRef(payRow.match(/^(\[f\d+:\d+\])/)[1]);
        assert.equal(emailParsed.frameId, 1);
        assert.equal(payParsed.frameId, 1);

        const act = await client.runSteps(
          [
            { action: 'fill', ref: Number(emailParsed.localRef), value: 'alice@example.com' },
            { action: 'click', ref: Number(payParsed.localRef) },
          ],
          contextId,
        );
        assert.equal(act.ok, true, `cross-origin iframe steps failed: ${JSON.stringify(act)}`);
        assert.equal(act.steps?.[0]?.ok, true, `cross-origin fill failed: ${JSON.stringify(act.steps?.[0])}`);
        assert.equal(act.steps?.[1]?.ok, true, `cross-origin click failed: ${JSON.stringify(act.steps?.[1])}`);

        const status = await client.evalValue(
          "document.getElementById('iframe-status').textContent",
          contextId,
        );
        assert.equal(status, 'PAID:alice@example.com');
      },
    },
    {
      name: '11. Resilient select (ARIA combobox/listbox + case-insensitive <select> + available-options hint)',
      async fn(client, baseUrl) {
        await client.navigate(`${baseUrl}/resilient-select`);
        const snap = await client.runSnapshot();
        const selectRef = extractRef(snap.rows, (r) => r.includes('Country'));
        const comboRef = extractRef(snap.rows, (r) => r.includes('Select Plan'));

        // Case-insensitive exact match on native <select>
        const ci = await client.runSteps([{ action: 'select', ref: selectRef, value: 'united kingdom' }]);
        assert.equal(ci.ok, true, `case-insensitive select failed: ${JSON.stringify(ci)}`);
        assert.equal(ci.steps[0]?.selected, 'uk');

        // Substring match on native <select>
        const sub = await client.runSteps([{ action: 'select', ref: selectRef, value: 'germ' }]);
        assert.equal(sub.ok, true, `substring select failed: ${JSON.stringify(sub)}`);
        assert.equal(sub.steps[0]?.selected, 'de');

        // Miss on native <select> lists available options
        const missNative = await client.runSteps([{ action: 'select', ref: selectRef, value: 'Atlantis' }]);
        assert.equal(missNative.ok, false);
        assert.ok(
          String(missNative.steps[0]?.error || '').includes('Available options:') &&
            String(missNative.steps[0]?.error || '').includes('United States'),
          `expected available options hint, got: ${JSON.stringify(missNative.steps[0])}`,
        );

        // Custom ARIA combobox auto-expands and selects matching [role="option"]
        const ariaOk = await client.runSteps([{ action: 'select', ref: comboRef, value: 'pro business' }]);
        assert.equal(ariaOk.ok, true, `ARIA combobox select failed: ${JSON.stringify(ariaOk)}`);
        assert.equal(ariaOk.steps[0]?.custom_select, true);
        assert.equal(ariaOk.steps[0]?.selected, 'Pro Business');
        const ariaVal = await client.evalValue('window.__ariaSelected');
        assert.equal(ariaVal, 'pro');

        // Miss on ARIA combobox lists available option texts
        const missAria = await client.runSteps([{ action: 'select', ref: comboRef, value: 'Nonexistent' }]);
        assert.equal(missAria.ok, false);
        assert.ok(
          String(missAria.steps[0]?.error || '').includes('Available options:') &&
            String(missAria.steps[0]?.error || '').includes('Starter Tier'),
          `expected ARIA available options hint, got: ${JSON.stringify(missAria.steps[0])}`,
        );
      },
    },
    {
      name: '12. Sticky fixed header auto-recovery on click while full-screen modal still fails closed',
      async fn(client, baseUrl) {
        await client.navigate(`${baseUrl}/sticky-header-recovery`);
        await client.evalValue('window.scrollTo(0, 490); true');
        const snap = await client.runSnapshot();
        const stickyRef = extractRef(snap.rows, (r) => r.includes('Sticky Target'));
        const modalRef = extractRef(snap.rows, (r) => r.includes('Behind Modal'));

        // Nudge scroll past 60px fixed header succeeds
        const rec = await client.runSteps([{ action: 'click', ref: stickyRef }]);
        assert.equal(rec.ok, true, `sticky header recovery click failed: ${JSON.stringify(rec)}`);
        const stickyClicked = await client.evalValue('window.__stickyClicked');
        assert.equal(stickyClicked, true, 'expected sticky target click handler to fire');

        // Full-screen modal backdrop STILL fails closed with occluded:true and hint
        await client.evalValue('window.__showModal(); true');
        const blocked = await client.runSteps([{ action: 'click', ref: modalRef }]);
        const step0 = blocked.steps?.[0];
        assert.equal(step0?.ok, false, `expected modal backdrop to fail closed: ${JSON.stringify(step0)}`);
        assert.equal(step0?.occluded, true, `expected occluded:true: ${JSON.stringify(step0)}`);
        assert.ok(
          typeof step0?.hint === 'string' && step0.hint.includes('force:true'),
          `expected crisp hint on occlusion, got: ${JSON.stringify(step0)}`,
        );
        const modalClicked = await client.evalValue('window.__modalTargetClicked');
        assert.equal(modalClicked, false, 'modal-covered button must not be clicked');
      },
    },
    {
      name: '13. Rich-text contenteditable fill fires beforeinput/input and verifies text',
      async fn(client, baseUrl) {
        await client.navigate(`${baseUrl}/rich-text`);
        const snap = await client.runSnapshot();
        const edRef = extractRef(snap.rows, (r) => r.includes('Message Body'));

        const act = await client.runSteps([
          { action: 'fill', ref: edRef, value: 'Updated rich text payload!' },
        ]);
        assert.equal(act.ok, true, `contenteditable fill failed: ${JSON.stringify(act)}`);
        assert.equal(act.steps[0]?.verified, true, `expected verified=true: ${JSON.stringify(act.steps[0])}`);

        const res = await client.evalValue(
          '({ text: document.getElementById("editor").textContent, events: window.__editorEvents })',
        );
        assert.equal(res.text, 'Updated rich text payload!');
        assert.ok(
          res.events.some((e) => e.startsWith('beforeinput:')),
          `expected beforeinput event, got: ${JSON.stringify(res.events)}`,
        );
        assert.ok(
          res.events.some((e) => e.startsWith('input:')),
          `expected input event, got: ${JSON.stringify(res.events)}`,
        );
      },
    },
    {
      name: '14. Idempotent checkbox/ARIA switch fill and disabled-element fail-fast',
      async fn(client, baseUrl) {
        await client.navigate(`${baseUrl}/forms-and-disabled`);
        const snap = await client.runSnapshot();
        const cbRef = extractRef(snap.rows, (r) => r.includes('Agree Terms'));
        const swRef = extractRef(snap.rows, (r) => r.includes('Dark Mode'));
        const disRef = extractRef(snap.rows, (r) => r.includes('Submit Order'));
        const ariaDisRef = extractRef(snap.rows, (r) => r.includes('Aria Disabled'));

        // Native checkbox: "true" toggles on, second "true" is a no-op, "false" toggles off
        const cbOn = await client.runSteps([{ action: 'fill', ref: cbRef, value: 'true' }]);
        assert.equal(cbOn.ok, true);
        assert.equal(cbOn.steps[0]?.verified, true);
        assert.equal(cbOn.steps[0]?.checked, true);
        assert.equal(cbOn.steps[0]?.toggled, true);
        assert.equal(await client.evalValue('document.getElementById("agree-cb").checked'), true);

        const cbNoop = await client.runSteps([{ action: 'fill', ref: cbRef, value: 'true' }]);
        assert.equal(cbNoop.ok, true);
        assert.equal(cbNoop.steps[0]?.checked, true);
        assert.equal(cbNoop.steps[0]?.toggled, false);
        assert.equal(await client.evalValue('window.__cbClicks'), 1);

        const cbOff = await client.runSteps([{ action: 'fill', ref: cbRef, value: 'false' }]);
        assert.equal(cbOff.ok, true);
        assert.equal(cbOff.steps[0]?.checked, false);
        assert.equal(cbOff.steps[0]?.toggled, true);
        assert.equal(await client.evalValue('document.getElementById("agree-cb").checked'), false);

        // ARIA [role="switch"]: "true" toggles on, second "true" is a no-op, "false" toggles off
        const swOn = await client.runSteps([{ action: 'fill', ref: swRef, value: 'true' }]);
        assert.equal(swOn.ok, true);
        assert.equal(swOn.steps[0]?.verified, true);
        assert.equal(swOn.steps[0]?.checked, true);
        assert.equal(swOn.steps[0]?.toggled, true);
        assert.equal(await client.evalValue('document.getElementById("dark-switch").getAttribute("aria-checked")'), 'true');

        const swNoop = await client.runSteps([{ action: 'fill', ref: swRef, value: 'true' }]);
        assert.equal(swNoop.ok, true);
        assert.equal(swNoop.steps[0]?.checked, true);
        assert.equal(swNoop.steps[0]?.toggled, false);
        assert.equal(await client.evalValue('window.__swClicks'), 1);

        const swOff = await client.runSteps([{ action: 'fill', ref: swRef, value: 'false' }]);
        assert.equal(swOff.ok, true);
        assert.equal(swOff.steps[0]?.checked, false);
        assert.equal(swOff.steps[0]?.toggled, true);
        assert.equal(await client.evalValue('document.getElementById("dark-switch").getAttribute("aria-checked")'), 'false');

        // Disabled button fail-fast (native disabled and aria-disabled="true")
        const disClick = await client.runSteps([{ action: 'click', ref: disRef }]);
        assert.equal(disClick.ok, false);
        assert.equal(disClick.steps[0]?.disabled, true);
        assert.equal(disClick.steps[0]?.error, 'Target element is disabled');
        assert.ok(
          typeof disClick.steps[0]?.hint === 'string' && disClick.steps[0].hint.includes('force:true'),
          `expected helpful disabled hint, got: ${JSON.stringify(disClick.steps[0])}`,
        );

        const ariaDisClick = await client.runSteps([{ action: 'click', ref: ariaDisRef }]);
        assert.equal(ariaDisClick.ok, false);
        assert.equal(ariaDisClick.steps[0]?.disabled, true);
        assert.ok(String(ariaDisClick.steps[0]?.hint || '').includes('force:true'));
        assert.equal(await client.evalValue('window.__disabledClicked'), false);
      },
    },
    {
      name: '15. CDP extract_text_js fast-path visibility excludes hidden decoys while preserving Shadow DOM text',
      async fn(client, baseUrl) {
        await client.navigate(`${baseUrl}/text-walk-visibility`);
        const res = await client.runExtractText(24000);
        assert.equal(res.title, 'Text Walk Visibility');
        const text = String(res.text || '');
        assert.ok(text.includes('Visible Heading'), `missing visible heading in: ${text}`);
        assert.ok(text.includes('Visible body copy with inline span'), `missing visible body copy in: ${text}`);
        assert.ok(text.includes('Shadow Visible Text'), `missing Shadow DOM visible text in: ${text}`);
        for (const decoy of [
          'DECOY_ARIA_HIDDEN',
          'DECOY_ATTR_HIDDEN',
          'DECOY_DISPLAY_NONE',
          'DECOY_VISIBILITY_HIDDEN',
          'DECOY_SVG_TEXT',
          'DECOY_SHADOW_HIDDEN',
        ]) {
          assert.ok(!text.includes(decoy), `hidden decoy "${decoy}" leaked into extracted text: ${text}`);
        }
      },
    },
  ];

  let passed = 0;
  let failed = 0;

  try {
    const crossOriginSrv = await startCrossOriginServer();
    crossOriginServer = crossOriginSrv.server;
    const srv = await startFixtureServer(crossOriginSrv.baseUrl);
    server = srv.server;
    const { proc, port } = await launchChrome(tmpDir);
    chromeProc = proc;
    const pageWsUrl = await openPageWsUrl(port);
    cdp = await CdpClient.connect(pageWsUrl);
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');

    for (const sc of scenarios) {
      const t0 = performance.now();
      try {
        await sc.fn(cdp, srv.baseUrl, crossOriginSrv.baseUrl);
        const ms = (performance.now() - t0).toFixed(1);
        console.log(`[PASS] ${sc.name} (${ms}ms)`);
        passed++;
      } catch (err) {
        const ms = (performance.now() - t0).toFixed(1);
        console.error(`[FAIL] ${sc.name} (${ms}ms): ${err?.message || err}`);
        failed++;
      }
    }
  } finally {
    if (cdp) cdp.close();
    if (chromeProc && chromeProc.exitCode === null && !chromeProc.killed) {
      try { chromeProc.kill('SIGTERM'); } catch (err) { void err; }
      await new Promise((r) => setTimeout(r, 250));
      if (chromeProc.exitCode === null) {
        try { chromeProc.kill('SIGKILL'); } catch (err) { void err; }
      }
    }
    if (server) {
      await new Promise((r) => server.close(() => r()));
    }
    if (crossOriginServer) {
      await new Promise((r) => crossOriginServer.close(() => r()));
    }
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (err) { void err; }
  }

  console.log(`\nHostile-DOM E2E summary: ${passed}/${scenarios.length} passed, ${failed} failed.`);
  if (failed > 0 || passed !== scenarios.length) {
    process.exit(1);
  }
}

runSuite().catch((err) => {
  console.error(`Hostile-DOM E2E fatal error: ${err?.stack || err}`);
  process.exit(1);
});
