import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  parseFrameRef,
  formatFrameRef,
  isCrossOriginFrameUrl,
  mergeChildFrameSnapshots,
} from "../extension/lib/frame_routing.js";
import { injectedExecuteSteps } from "../extension/lib/actions_injected.js";
import { injectedExecuteScroll } from "../extension/lib/actions_scroll.js";
import { rpcAct } from "../extension/lib/actions.js";
import * as actionsNav from "../extension/lib/actions_nav.js";
import { injectedProbeBlockersCleared } from "../extension/lib/actions_cdp.js";
import {
  applyTabListFilterAndLimit,
  isAgentWindow,
  rpcTabs,
  verifyTabClaim,
} from "../extension/lib/tabs.js";
import {
  ensureAgentWindow,
  findBestNormalWindowId,
  openTabInNormalOrNewWindow,
} from "../extension/lib/tabs_windows.js";
import { rpcSnapshot } from "../extension/lib/snapshot.js";
import { activeDialogs, agentOpenedTabs, agentWindows, restoreAgentWindows } from "../extension/lib/state.js";
import { registerVisualListeners } from "../extension/lib/visuals.js";

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed += 1;
  } catch (err) {
    failed += 1;
    console.error(`[FAIL] ${name}: ${err && err.stack ? err.stack : err}`);
  }
}

// ---------------------------------------------------------------------------
// parseFrameRef
// ---------------------------------------------------------------------------
test("parseFrameRef: standard numeric and bracketed refs", () => {
  assert.deepEqual(parseFrameRef("12"), { frameId: null, localRef: "12" });
  assert.deepEqual(parseFrameRef("[12]"), { frameId: null, localRef: "12" });
  assert.deepEqual(parseFrameRef(12), { frameId: null, localRef: "12" });
  assert.deepEqual(parseFrameRef("  [ 42 ]  "), { frameId: null, localRef: "42" });
});

test("parseFrameRef: frame-scoped refs (bare, bracketed, case-insensitive)", () => {
  assert.deepEqual(parseFrameRef("f7:12"), { frameId: 7, localRef: "12" });
  assert.deepEqual(parseFrameRef("[f7:12]"), { frameId: 7, localRef: "12" });
  assert.deepEqual(parseFrameRef("F19:88"), { frameId: 19, localRef: "88" });
  assert.deepEqual(parseFrameRef(" [ f7: 12 ] "), { frameId: 7, localRef: "12" });
});

test("parseFrameRef: frame 0 maps to null frameId", () => {
  assert.deepEqual(parseFrameRef("f0:12"), { frameId: null, localRef: "12" });
  assert.deepEqual(parseFrameRef("[f0:3]"), { frameId: null, localRef: "3" });
});

test("parseFrameRef: invalid and empty refs", () => {
  assert.deepEqual(parseFrameRef(null), { frameId: null, localRef: "" });
  assert.deepEqual(parseFrameRef(undefined), { frameId: null, localRef: "" });
  assert.deepEqual(parseFrameRef(""), { frameId: null, localRef: "" });
  assert.deepEqual(parseFrameRef("   "), { frameId: null, localRef: "" });
  assert.deepEqual(parseFrameRef("[]"), { frameId: null, localRef: "" });
  assert.deepEqual(parseFrameRef("f:12"), { frameId: null, localRef: "f:12" });
  assert.deepEqual(parseFrameRef("f-7:12"), { frameId: null, localRef: "f-7:12" });
  assert.deepEqual(parseFrameRef("f7:"), { frameId: null, localRef: "f7:" });
});

// ---------------------------------------------------------------------------
// formatFrameRef
// ---------------------------------------------------------------------------
test("formatFrameRef: main frame (0, null, undefined) returns plain localRef", () => {
  assert.equal(formatFrameRef(0, 12), "12");
  assert.equal(formatFrameRef(0, "12"), "12");
  assert.equal(formatFrameRef(null, 5), "5");
  assert.equal(formatFrameRef(undefined, "9"), "9");
});

test("formatFrameRef: child frame returns f<id>:<localRef>", () => {
  assert.equal(formatFrameRef(7, 12), "f7:12");
  assert.equal(formatFrameRef(7, "3"), "f7:3");
  assert.equal(formatFrameRef(102, 1), "f102:1");
});

// ---------------------------------------------------------------------------
// isCrossOriginFrameUrl
// ---------------------------------------------------------------------------
test("isCrossOriginFrameUrl: cross-origin http/https returns true", () => {
  assert.equal(
    isCrossOriginFrameUrl("https://shop.example.com/cart", "https://pay.stripe.com/embed"),
    true
  );
  assert.equal(
    isCrossOriginFrameUrl("https://example.com/a", "https://example.com:8443/b"),
    true
  );
  assert.equal(
    isCrossOriginFrameUrl("https://example.com/a", "http://example.com/a"),
    true
  );
});

test("isCrossOriginFrameUrl: same-origin https returns false", () => {
  assert.equal(
    isCrossOriginFrameUrl("https://example.com/page", "https://example.com/embed?id=1#top"),
    false
  );
  assert.equal(
    isCrossOriginFrameUrl("http://localhost:3000/app", "http://localhost:3000/frame"),
    false
  );
});

test("isCrossOriginFrameUrl: rejects non-http schemes and invalid URLs", () => {
  const main = "https://example.com/page";
  assert.equal(isCrossOriginFrameUrl(main, "chrome-extension://abcdefghijklmnop/popup.html"), false);
  assert.equal(isCrossOriginFrameUrl(main, "about:blank"), false);
  assert.equal(isCrossOriginFrameUrl(main, "javascript:void(0)"), false);
  assert.equal(isCrossOriginFrameUrl(main, "data:text/html,<h1>hi</h1>"), false);
  assert.equal(isCrossOriginFrameUrl(main, "blob:https://other.example.com/1234"), false);
  assert.equal(isCrossOriginFrameUrl(main, "not-a-valid-url"), false);
  assert.equal(isCrossOriginFrameUrl(main, ""), false);
  assert.equal(isCrossOriginFrameUrl(main, null), false);
  assert.equal(isCrossOriginFrameUrl(main, undefined), false);
  assert.equal(isCrossOriginFrameUrl("not-a-url", "https://other.example.com/frame"), false);
  assert.equal(isCrossOriginFrameUrl("", "https://other.example.com/frame"), false);
});

// ---------------------------------------------------------------------------
// mergeChildFrameSnapshots
// ---------------------------------------------------------------------------
test("mergeChildFrameSnapshots: skips frame 0, same-origin, chrome-extension, and empty frames", () => {
  const mainResult = {
    url: "https://app.example.com/checkout",
    rows: ["[1] button \"Continue\""],
    blockers: ["cookie_banner"],
  };
  const frameEntries = [
    {
      frameId: 0,
      result: {
        url: "https://other.example.org/should-skip-main",
        rows: ["[1] button \"Main Duplicate\""],
      },
    },
    {
      frameId: 2,
      result: {
        url: "https://app.example.com/same-origin-frame",
        rows: ["[1] input \"Same Origin\""],
      },
    },
    {
      frameId: 3,
      result: {
        url: "chrome-extension://abcdef/injected.html",
        rows: ["[1] button \"Extension\""],
      },
    },
    {
      frameId: 4,
      result: {
        url: "about:blank",
        rows: ["[1] button \"Blank\""],
      },
    },
    {
      frameId: 5,
      result: {
        url: "https://empty.example.org/frame",
        rows: [],
      },
    },
    {
      frameId: 7,
      result: {
        url: "https://pay.example.org/card?token=secret#hash",
        rows: ["[1] textbox \"Card number\"", "[2] button \"Pay now\""],
        blockers: ["cookie_banner", "captcha_iframe"],
      },
    },
  ];

  const merged = mergeChildFrameSnapshots(mainResult, frameEntries, mainResult.url);

  assert.deepEqual(merged.rows, [
    "[1] button \"Continue\"",
    "# frame f7 (https://pay.example.org/card)",
    "[f7:1] textbox \"Card number\"",
    "[f7:2] button \"Pay now\"",
  ]);
  assert.deepEqual(merged.frames, [
    {
      frame_id: 7,
      url: "https://pay.example.org/card?token=secret#hash",
      count: 2,
    },
  ]);
  assert.deepEqual(merged.blockers, ["cookie_banner", "captcha_iframe"]);
});

test("mergeChildFrameSnapshots: deduplicates blockers across multiple child frames", () => {
  const mainResult = {
    url: "https://site.example.com/",
    rows: ["[1] link \"Home\""],
    blockers: ["modal", "paywall"],
  };
  const frameEntries = [
    {
      frameId: 10,
      result: {
        url: "https://a.example.org/embed",
        rows: ["[1] button \"A\""],
        blockers: ["paywall", "captcha", ""],
      },
    },
    {
      frameId: 11,
      result: {
        url: "https://b.example.org/embed",
        rows: ["[1] button \"B\""],
        blockers: ["captcha", "login_wall", null],
      },
    },
  ];

  const merged = mergeChildFrameSnapshots(mainResult, frameEntries, mainResult.url);
  assert.deepEqual(merged.blockers, ["modal", "paywall", "captcha", "login_wall"]);
  assert.equal(merged.frames.length, 2);
});

test("mergeChildFrameSnapshots: enforces default 8-frame cap", () => {
  const mainResult = {
    url: "https://host.example.com/dashboard",
    rows: ["[1] heading \"Dashboard\""],
    blockers: [],
  };
  const frameEntries = [];
  for (let i = 1; i <= 12; i += 1) {
    frameEntries.push({
      frameId: i,
      result: {
        url: `https://widget-${i}.example.org/panel`,
        rows: [`[1] button "Widget ${i}"`],
      },
    });
  }

  const merged = mergeChildFrameSnapshots(mainResult, frameEntries, mainResult.url);
  assert.equal(merged.frames.length, 8);
  assert.deepEqual(
    merged.frames.map((f) => f.frame_id),
    [1, 2, 3, 4, 5, 6, 7, 8]
  );
  assert.ok(merged.rows.includes("# frame f8 (https://widget-8.example.org/panel)"));
  assert.ok(merged.rows.includes('[f8:1] button "Widget 8"'));
  assert.ok(!merged.rows.some((r) => r.includes("f9:")));
});

test("mergeChildFrameSnapshots: enforces per-frame row cap and truncation marker", () => {
  const mainResult = { url: "https://host.example.com/", rows: [], blockers: [] };
  const frameEntries = [
    {
      frameId: 7,
      result: {
        url: "https://child.example.org/list",
        rows: ['[1] button "One"', '[2] button "Two"', '[3] button "Three"'],
      },
    },
  ];

  const merged = mergeChildFrameSnapshots(mainResult, frameEntries, mainResult.url, {
    maxRowsPerFrame: 2,
  });
  assert.deepEqual(merged.rows, [
    "# frame f7 (https://child.example.org/list)",
    '[f7:1] button "One"',
    '[f7:2] button "Two"',
    "[truncated: frame_cap]",
  ]);
  assert.equal(merged.frames[0].count, 2);
});

test("mergeChildFrameSnapshots: handles missing/empty frameEntries gracefully", () => {
  const mainResult = { rows: ['[1] link "Top"'], blockers: ["b1"] };
  assert.deepEqual(mergeChildFrameSnapshots(mainResult, [], "https://example.com"), {
    rows: ['[1] link "Top"'],
    frames: [],
    blockers: ["b1"],
  });
  assert.deepEqual(mergeChildFrameSnapshots(mainResult, null, "https://example.com"), {
    rows: ['[1] link "Top"'],
    frames: [],
    blockers: ["b1"],
  });
});

// ---------------------------------------------------------------------------
// Extended edge-case coverage
// ---------------------------------------------------------------------------
test("parseFrameRef: whitespace, bracketed, zero, negative, and alphanumeric refs", () => {
  assert.deepEqual(parseFrameRef("[ f3:9 ]"), { frameId: 3, localRef: "9" });
  assert.deepEqual(parseFrameRef("  [  F3 : 9  ]  "), { frameId: null, localRef: "F3 : 9" });
  assert.deepEqual(parseFrameRef("\t[ f3:9 ]\n"), { frameId: 3, localRef: "9" });
  assert.deepEqual(parseFrameRef("f0:5"), { frameId: null, localRef: "5" });
  assert.deepEqual(parseFrameRef("[f00:5]"), { frameId: null, localRef: "5" });
  assert.deepEqual(parseFrameRef("f-1:2"), { frameId: null, localRef: "f-1:2" });
  assert.deepEqual(parseFrameRef("[f-1:2]"), { frameId: null, localRef: "f-1:2" });
  assert.deepEqual(parseFrameRef("f7:abc"), { frameId: 7, localRef: "abc" });
  assert.deepEqual(parseFrameRef("[f7:abc]"), { frameId: 7, localRef: "abc" });
  assert.deepEqual(parseFrameRef("f7:   "), { frameId: null, localRef: "f7:" });
  assert.deepEqual(parseFrameRef("f7:12:34"), { frameId: 7, localRef: "12:34" });
  assert.deepEqual(parseFrameRef("[unclosed"), { frameId: null, localRef: "[unclosed" });
});

test("parseFrameRef: non-string inputs (numbers, booleans, arrays, objects)", () => {
  assert.deepEqual(parseFrameRef(0), { frameId: null, localRef: "0" });
  assert.deepEqual(parseFrameRef(false), { frameId: null, localRef: "false" });
  assert.deepEqual(parseFrameRef(true), { frameId: null, localRef: "true" });
  assert.deepEqual(parseFrameRef(["f3:9"]), { frameId: 3, localRef: "9" });
  assert.deepEqual(parseFrameRef({}), { frameId: null, localRef: "object Object" });
});

test("isCrossOriginFrameUrl: loopback ports, default ports, non-string, and non-http schemes", () => {
  assert.equal(
    isCrossOriginFrameUrl("http://127.0.0.1:4100/parent", "http://127.0.0.1:4101/frame"),
    true
  );
  assert.equal(
    isCrossOriginFrameUrl("http://127.0.0.1:4100/parent", "http://127.0.0.1:4100/frame"),
    false
  );
  assert.equal(
    isCrossOriginFrameUrl("https://example.com/a", "https://example.com:443/b"),
    false
  );
  assert.equal(
    isCrossOriginFrameUrl("http://example.com/a", "http://example.com:80/b"),
    false
  );
  assert.equal(isCrossOriginFrameUrl("https://example.com", "file:///etc/hosts"), false);
  assert.equal(isCrossOriginFrameUrl("https://example.com", "ftp://files.example.org/a"), false);
  assert.equal(isCrossOriginFrameUrl("https://example.com", 12345), false);
  assert.equal(isCrossOriginFrameUrl(12345, "https://other.example.org/"), false);
  assert.equal(isCrossOriginFrameUrl("https://example.com", {}), false);
});

test("mergeChildFrameSnapshots: strips query and hash from # frame header while keeping raw url metadata", () => {
  const mainResult = { url: "https://shop.example.com/cart", rows: [], blockers: [] };
  const frameEntries = [
    {
      frameId: 2,
      result: {
        url: "https://checkout.stripe.com/v3/elements?pk=pk_live_123&mode=card#section-2",
        rows: ['[1] textbox "Card"', '[2] button "Submit"'],
      },
    },
    {
      frameId: 4,
      result: {
        url: "http://127.0.0.1:54321/frame?session=abc#top",
        rows: ['[1] input "Email"'],
      },
    },
  ];

  const merged = mergeChildFrameSnapshots(mainResult, frameEntries, mainResult.url);
  assert.deepEqual(merged.rows, [
    "# frame f2 (https://checkout.stripe.com/v3/elements)",
    '[f2:1] textbox "Card"',
    '[f2:2] button "Submit"',
    "# frame f4 (http://127.0.0.1:54321/frame)",
    '[f4:1] input "Email"',
  ]);
  assert.equal(
    merged.frames[0].url,
    "https://checkout.stripe.com/v3/elements?pk=pk_live_123&mode=card#section-2"
  );
  assert.equal(merged.frames[1].url, "http://127.0.0.1:54321/frame?session=abc#top");
});

test("mergeChildFrameSnapshots: deduplicates blockers across frames and ignores skipped-frame blockers", () => {
  const mainResult = {
    url: "https://host.example.com/page",
    rows: ['[1] button "Main"'],
    blockers: ["modal_backdrop", "captcha"],
  };
  const frameEntries = [
    {
      frameId: 1,
      result: {
        url: "https://host.example.com/same-origin",
        rows: ['[1] button "Same"'],
        blockers: ["same_origin_should_ignore"],
      },
    },
    {
      frameId: -2,
      result: {
        url: "https://neg.example.org/frame",
        rows: ['[1] button "Neg"'],
        blockers: ["negative_frame_should_ignore"],
      },
    },
    {
      frameId: 3,
      result: {
        url: "https://a.example.org/frame",
        rows: ['[1] button "A"'],
        blockers: ["captcha", "login_wall", "", 42],
      },
    },
    {
      frameId: 4,
      result: {
        url: "https://b.example.org/frame",
        rows: [],
        blockers: ["paywall", "login_wall"],
      },
    },
    {
      frameId: 5,
      result: {
        url: "https://c.example.org/frame",
        rows: ['[1] button "C"'],
        blockers: ["paywall", "modal_backdrop", "age_gate"],
      },
    },
  ];

  const merged = mergeChildFrameSnapshots(mainResult, frameEntries, mainResult.url);
  assert.deepEqual(merged.blockers, [
    "modal_backdrop",
    "captcha",
    "login_wall",
    "paywall",
    "age_gate",
  ]);
  assert.deepEqual(
    merged.frames.map((f) => f.frame_id),
    [3, 5]
  );
});

test("mergeChildFrameSnapshots: enforces maxTotalChildRows across frames and skips malformed entries", () => {
  const mainResult = { url: "https://host.example.com/", rows: [], blockers: [] };
  const frameEntries = [
    null,
    { frameId: "2", result: { url: "https://bad.example.org/", rows: ['[1] button "Bad"'] } },
    { frameId: 2, result: null },
    {
      frameId: 3,
      result: {
        url: "https://one.example.org/a",
        rows: ['[1] button "A1"', null, "", '[2] button "A2"'],
      },
    },
    {
      frameId: 4,
      result: {
        url: "https://two.example.org/b",
        rows: ['[1] button "B1"', '[2] button "B2"'],
      },
    },
    {
      frameId: 5,
      result: {
        url: "https://three.example.org/c",
        rows: ['[1] button "C1"'],
      },
    },
  ];

  const merged = mergeChildFrameSnapshots(mainResult, frameEntries, mainResult.url, {
    maxTotalChildRows: 3,
  });
  assert.deepEqual(merged.rows, [
    "# frame f3 (https://one.example.org/a)",
    '[f3:1] button "A1"',
    '[f3:2] button "A2"',
    "# frame f4 (https://two.example.org/b)",
    '[f4:1] button "B1"',
    "[truncated: frame_cap]",
  ]);
  assert.deepEqual(
    merged.frames.map((f) => ({ id: f.frame_id, count: f.count })),
    [
      { id: 3, count: 2 },
      { id: 4, count: 1 },
    ]
  );
});

// ---------------------------------------------------------------------------
// injectedExecuteSteps: resilient select, sticky occlusion, contenteditable
// ---------------------------------------------------------------------------
function withMockDom(fn) {
  const saved = {
    window: globalThis.window,
    document: globalThis.document,
    location: globalThis.location,
  };
  class FakeEvent {
    constructor(type, opts = {}) {
      this.type = type;
      Object.assign(this, opts);
    }
  }
  const win = {
    innerWidth: 1280,
    innerHeight: 800,
    scrollX: 0,
    scrollY: 0,
    Event: FakeEvent,
    InputEvent: FakeEvent,
    MouseEvent: FakeEvent,
    PointerEvent: FakeEvent,
    KeyboardEvent: FakeEvent,
    HTMLInputElement: { prototype: {} },
    HTMLTextAreaElement: { prototype: {} },
    HTMLSelectElement: { prototype: {} },
    getComputedStyle: (el) => el._style || { display: "block", visibility: "visible", opacity: "1", position: "static" },
    scrollBy: ({ top = 0, left = 0 } = {}) => {
      win.scrollY += top;
      win.scrollX += left;
    },
    getSelection: () => win._selection || null,
    __mcpRefMap: new Map(),
  };
  win.top = win;
  const doc = {
    title: "Mock Page",
    readyState: "complete",
    body: { textContent: "", innerText: "" },
    documentElement: { scrollHeight: 2000 },
    defaultView: win,
    getElementById: (id) => (doc._byId && doc._byId.get(id)) || null,
    getElementsByTagName: () => [],
    querySelector: () => null,
    querySelectorAll: () => [],
    elementFromPoint: (x, y) => (doc._hitAt ? doc._hitAt(x, y) : null),
  };
  const env = { win, doc, FakeEvent };
  globalThis.window = win;
  globalThis.document = doc;
  globalThis.location = { href: "https://mock.test/page" };
  try {
    return fn(env);
  } finally {
    if (saved.window === undefined) delete globalThis.window;
    else globalThis.window = saved.window;
    if (saved.document === undefined) delete globalThis.document;
    else globalThis.document = saved.document;
    if (saved.location === undefined) delete globalThis.location;
    else globalThis.location = saved.location;
  }
}

function makeMockEl(doc, overrides = {}) {
  const attrs = new Map(Object.entries(overrides.attrs || {}));
  const events = [];
  const el = {
    nodeType: 1,
    isConnected: true,
    tagName: overrides.tagName || "DIV",
    ownerDocument: doc,
    parentElement: overrides.parentElement || null,
    textContent: overrides.textContent ?? "",
    innerText: overrides.innerText ?? overrides.textContent ?? "",
    isContentEditable: Boolean(overrides.isContentEditable),
    _events: events,
    _style: overrides.style || { display: "block", visibility: "visible", opacity: "1", position: "static" },
    getBoundingClientRect: overrides.getBoundingClientRect || (() => ({ left: 40, top: 100, right: 200, bottom: 140, width: 160, height: 40 })),
    scrollIntoView: overrides.scrollIntoView || (() => {}),
    focus: overrides.focus || (() => { el._focused = true; }),
    click: overrides.click || (() => { el._clicked = true; }),
    dispatchEvent: (ev) => { events.push(ev); return true; },
    getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
    setAttribute: (k, v) => attrs.set(k, String(v)),
    hasAttribute: (k) => attrs.has(k),
    contains: (other) => other === el,
    closest: () => null,
    getRootNode: () => doc,
    querySelectorAll: overrides.querySelectorAll || (() => []),
    ...overrides,
  };
  return el;
}

test("injectedExecuteSteps: native <select> 3-tier matching and available-options error", () => {
  withMockDom(({ win, doc }) => {
    const selEl = makeMockEl(doc, {
      tagName: "SELECT",
      options: [
        { value: "us", text: "United States", label: "United States" },
        { value: "uk", text: "United Kingdom", label: "United Kingdom" },
        { value: "de", text: "Germany", label: "Germany" },
      ],
      selectedIndex: 0,
      value: "us",
    });
    win.__mcpRefMap.set("1", selEl);

    const exact = injectedExecuteSteps([{ action: "select", ref: 1, value: "uk" }]);
    assert.equal(exact.ok, true);
    assert.equal(exact.steps[0].selected, "uk");

    const ci = injectedExecuteSteps([{ action: "select", ref: 1, value: "UNITED STATES" }]);
    assert.equal(ci.ok, true);
    assert.equal(ci.steps[0].selected, "us");

    const sub = injectedExecuteSteps([{ action: "select", ref: 1, value: "germ" }]);
    assert.equal(sub.ok, true);
    assert.equal(sub.steps[0].selected, "de");

    const miss = injectedExecuteSteps([{ action: "select", ref: 1, value: "Mars" }]);
    assert.equal(miss.ok, false);
    assert.ok(miss.steps[0].error.includes("Available options:"));
    assert.ok(miss.steps[0].error.includes("United States (us)"));
  });
});

test("injectedExecuteSteps: ARIA combobox auto-expands, selects option, and lists options on miss", () => {
  withMockDom(({ win, doc }) => {
    let picked = null;
    const opt1 = makeMockEl(doc, {
      tagName: "LI",
      textContent: "Starter Plan",
      attrs: { role: "option", "data-value": "starter" },
      click: () => { picked = "starter"; },
    });
    const opt2 = makeMockEl(doc, {
      tagName: "LI",
      textContent: "Pro Business",
      attrs: { role: "option", "data-value": "pro" },
      click: () => { picked = "pro"; },
    });
    const listbox = makeMockEl(doc, {
      tagName: "UL",
      attrs: { role: "listbox" },
      querySelectorAll: (s) => (s === '[role="option"]' ? [opt1, opt2] : []),
    });
    doc._byId = new Map([["plan-list", listbox]]);
    let expanded = false;
    const combo = makeMockEl(doc, {
      tagName: "BUTTON",
      attrs: { role: "combobox", "aria-haspopup": "listbox", "aria-expanded": "false", "aria-controls": "plan-list" },
      click: () => {
        expanded = true;
        combo.setAttribute("aria-expanded", "true");
      },
    });
    win.__mcpRefMap.set("2", combo);

    const okRes = injectedExecuteSteps([{ action: "select", ref: 2, value: "pro business" }]);
    assert.equal(expanded, true);
    assert.equal(okRes.ok, true);
    assert.equal(okRes.steps[0].custom_select, true);
    assert.equal(okRes.steps[0].selected, "Pro Business");
    assert.equal(picked, "pro");

    const missRes = injectedExecuteSteps([{ action: "select", ref: 2, value: "Unknown" }]);
    assert.equal(missRes.ok, false);
    assert.ok(missRes.steps[0].error.includes("Available options: [Starter Plan, Pro Business]"));
  });
});

test("injectedExecuteSteps: sticky-header occlusion recovers via scroll nudge while full-screen modal fails closed", () => {
  withMockDom(({ win, doc }) => {
    win.scrollY = 490;
    const header = makeMockEl(doc, {
      tagName: "HEADER",
      textContent: "Sticky Nav",
      style: { display: "block", visibility: "visible", opacity: "1", position: "fixed" },
      getBoundingClientRect: () => ({ left: 0, top: 0, right: 1280, bottom: 60, width: 1280, height: 60 }),
    });
    const btn = makeMockEl(doc, {
      tagName: "BUTTON",
      textContent: "Save",
      getBoundingClientRect: () => {
        const top = 500 - win.scrollY;
        return { left: 40, top, right: 200, bottom: top + 40, width: 160, height: 40 };
      },
      scrollIntoView: () => { win.scrollY = 490; },
    });
    doc._hitAt = (_x, y) => (y < 60 ? header : btn);
    win.__mcpRefMap.set("3", btn);

    const recovered = injectedExecuteSteps([{ action: "click", ref: 3 }]);
    assert.equal(recovered.ok, true);
    assert.equal(btn._clicked, true);
    assert.ok(win.scrollY < 490, `expected upward scroll nudge, got scrollY=${win.scrollY}`);

    // Now test full-screen modal (>= 40% height) fails closed with hint
    const modal = makeMockEl(doc, {
      tagName: "DIV",
      textContent: "Full Modal",
      attrs: { "data-mcp-ref": "99" },
      style: { display: "block", visibility: "visible", opacity: "1", position: "fixed" },
      getBoundingClientRect: () => ({ left: 0, top: 0, right: 1280, bottom: 800, width: 1280, height: 800 }),
    });
    const blockedBtn = makeMockEl(doc, { tagName: "BUTTON", textContent: "Blocked" });
    doc._hitAt = () => modal;
    win.__mcpRefMap.set("4", blockedBtn);

    const blocked = injectedExecuteSteps([{ action: "click", ref: 4 }]);
    assert.equal(blocked.ok, false);
    assert.equal(blocked.steps[0].occluded, true);
    assert.equal(blocked.steps[0].occluded_by.ref, "99");
    assert.ok(blocked.steps[0].hint.includes("Dismiss overlapping <div> [99] or pass force:true"));
    assert.equal(Boolean(blockedBtn._clicked), false);
  });
});

test("injectedExecuteSteps: contenteditable fill uses execCommand and falls back cleanly", () => {
  // Path A: execCommand('insertText') succeeds
  withMockDom(({ win, doc }) => {
    let execCalled = false;
    let selectedNode = null;
    doc.createRange = () => ({ selectNodeContents: (n) => { selectedNode = n; } });
    win._selection = { removeAllRanges: () => {}, addRange: () => {} };
    const ed = makeMockEl(doc, { tagName: "DIV", isContentEditable: true, textContent: "Old" });
    doc.execCommand = (cmd, _ui, val) => {
      if (cmd === "insertText") {
        execCalled = true;
        ed.textContent = val;
        ed.innerText = val;
        return true;
      }
      return false;
    };
    win.__mcpRefMap.set("5", ed);

    const res = injectedExecuteSteps([{ action: "fill", ref: 5, value: "Rich Text!" }]);
    assert.equal(res.ok, true);
    assert.equal(res.steps[0].verified, true);
    assert.equal(execCalled, true);
    assert.equal(selectedNode, ed);
    assert.equal(ed.textContent, "Rich Text!");
  });

  // Path B: execCommand unavailable -> falls back to textContent + InputEvent('input')
  withMockDom(({ win, doc }) => {
    const ed = makeMockEl(doc, { tagName: "DIV", isContentEditable: true, textContent: "Old" });
    win.__mcpRefMap.set("6", ed);

    const res = injectedExecuteSteps([{ action: "fill", ref: 6, value: "Fallback Text" }]);
    assert.equal(res.ok, true);
    assert.equal(res.steps[0].verified, true);
    assert.equal(ed.textContent, "Fallback Text");
    assert.ok(ed._events.some((e) => e.type === "input" && e.data === "Fallback Text"));
    assert.ok(ed._events.some((e) => e.type === "change"));
  });
});

test("injectedExecuteSteps: idempotent checkbox and ARIA switch fill", () => {
  withMockDom(({ win, doc }) => {
    let cbClicks = 0;
    const cb = makeMockEl(doc, {
      tagName: "INPUT",
      type: "checkbox",
      checked: false,
      click: () => {
        cbClicks += 1;
        cb.checked = !cb.checked;
      },
    });
    let swClicks = 0;
    const sw = makeMockEl(doc, {
      tagName: "BUTTON",
      attrs: { role: "switch", "aria-checked": "false" },
      click: () => {
        swClicks += 1;
        sw.setAttribute("aria-checked", sw.getAttribute("aria-checked") === "true" ? "false" : "true");
      },
    });
    win.__mcpRefMap.set("10", cb);
    win.__mcpRefMap.set("11", sw);

    const r1 = injectedExecuteSteps([{ action: "fill", ref: 10, value: "yes" }]);
    assert.equal(r1.ok, true);
    assert.equal(r1.steps[0].verified, true);
    assert.equal(r1.steps[0].checked, true);
    assert.equal(r1.steps[0].toggled, true);
    assert.equal(cb.checked, true);

    const r2 = injectedExecuteSteps([{ action: "fill", ref: 10, value: "checked" }]);
    assert.equal(r2.ok, true);
    assert.equal(r2.steps[0].checked, true);
    assert.equal(r2.steps[0].toggled, false);
    assert.equal(cbClicks, 1);

    const r3 = injectedExecuteSteps([{ action: "fill", ref: 10, value: "0" }]);
    assert.equal(r3.ok, true);
    assert.equal(r3.steps[0].checked, false);
    assert.equal(r3.steps[0].toggled, true);
    assert.equal(cb.checked, false);

    const s1 = injectedExecuteSteps([{ action: "fill", ref: 11, value: "on" }]);
    assert.equal(s1.ok, true);
    assert.equal(s1.steps[0].checked, true);
    assert.equal(s1.steps[0].toggled, true);
    assert.equal(sw.getAttribute("aria-checked"), "true");

    const s2 = injectedExecuteSteps([{ action: "fill", ref: 11, value: "true" }]);
    assert.equal(s2.ok, true);
    assert.equal(s2.steps[0].toggled, false);
    assert.equal(swClicks, 1);

    const s3 = injectedExecuteSteps([{ action: "fill", ref: 11, value: "off" }]);
    assert.equal(s3.ok, true);
    assert.equal(s3.steps[0].checked, false);
    assert.equal(s3.steps[0].toggled, true);
    assert.equal(sw.getAttribute("aria-checked"), "false");
  });
});

test("injectedExecuteSteps: disabled-element fail-fast on click, fill, and select", () => {
  withMockDom(({ win, doc }) => {
    const disBtn = makeMockEl(doc, { tagName: "BUTTON", disabled: true });
    const ariaDisInput = makeMockEl(doc, { tagName: "INPUT", attrs: { "aria-disabled": "true" }, value: "" });
    const disSelect = makeMockEl(doc, { tagName: "SELECT", disabled: true, options: [] });
    win.__mcpRefMap.set("20", disBtn);
    win.__mcpRefMap.set("21", ariaDisInput);
    win.__mcpRefMap.set("22", disSelect);

    const cRes = injectedExecuteSteps([{ action: "click", ref: 20 }]);
    assert.equal(cRes.ok, false);
    assert.equal(cRes.steps[0].disabled, true);
    assert.equal(cRes.steps[0].error, "Target element is disabled");
    assert.ok(cRes.steps[0].hint.includes("force:true"));
    assert.equal(Boolean(disBtn._clicked), false);

    const fRes = injectedExecuteSteps([{ action: "fill", ref: 21, value: "abc" }]);
    assert.equal(fRes.ok, false);
    assert.equal(fRes.steps[0].disabled, true);

    const sRes = injectedExecuteSteps([{ action: "select", ref: 22, value: "us" }]);
    assert.equal(sRes.ok, false);
    assert.equal(sRes.steps[0].disabled, true);

    // force:true bypasses disabled fail-fast
    const forced = injectedExecuteSteps([{ action: "click", ref: 20, force: true }]);
    assert.equal(forced.ok, true);
    assert.equal(disBtn._clicked, true);
  });
});

test("injectedProbeBlockersCleared: targeted modal selector and shadow-host traversal without wildcard *", () => {
  const prevWin = globalThis.window;
  const prevDoc = globalThis.document;
  const prevLoc = globalThis.location;
  try {
    const seenSelectors = [];
    const makeNode = (tagName, opts = {}) => ({
      nodeType: 1,
      tagName,
      id: opts.id || "",
      className: opts.className || "",
      isConnected: true,
      children: opts.children || [],
      shadowRoot: opts.shadowRoot || null,
      ownerDocument: null,
      getAttribute: (k) => (opts.attrs && k in opts.attrs ? opts.attrs[k] : null),
      getBoundingClientRect: () => opts.rect || { width: 1280, height: 800, left: 0, top: 0 },
      _style: opts.style || { display: "block", visibility: "visible", opacity: "1", position: "fixed", pointerEvents: "auto" },
    });
    const win = {
      innerWidth: 1280,
      innerHeight: 800,
      getComputedStyle: (el) => el._style,
    };
    const modalEl = makeNode("DIV", { id: "paywall-modal", className: "modal-overlay" });
    const shadowPassword = makeNode("INPUT", { attrs: { type: "password" }, rect: { width: 200, height: 30, left: 10, top: 10 } });
    const shadowRoot = {
      children: [],
      querySelectorAll: (sel) => {
        seenSelectors.push(sel);
        if (sel === 'input[type="password"]') return [shadowPassword];
        return [];
      },
    };
    const shadowHost = makeNode("CUSTOM-LOGIN", { shadowRoot });

    let mode = "modal";
    const doc = {
      title: "Blocker Test",
      body: { children: [shadowHost] },
      querySelectorAll: (sel) => {
        seenSelectors.push(sel);
        if (mode === "modal" && sel.includes('modal')) return [modalEl];
        return [];
      },
    };
    globalThis.window = win;
    globalThis.document = doc;
    globalThis.location = { href: "https://example.test/page" };

    // 1. Detects targeted modal overlay without scanning "*"
    const rModal = injectedProbeBlockersCleared();
    assert.equal(rModal.cleared, false);
    assert.equal(seenSelectors.includes("*"), false, "must never call querySelectorAll('*')");

    // 2. Detects password input inside Shadow DOM via lightweight shadow-host walk
    mode = "shadow";
    const rShadow = injectedProbeBlockersCleared();
    assert.equal(rShadow.cleared, false);
    assert.equal(seenSelectors.includes("*"), false, "must never call querySelectorAll('*')");

    // 3. Reports cleared:true when no blockers exist
    shadowHost.shadowRoot = null;
    mode = "clean";
    const rClean = injectedProbeBlockersCleared();
    assert.equal(rClean.cleared, true);
  } finally {
    globalThis.window = prevWin;
    globalThis.document = prevDoc;
    globalThis.location = prevLoc;
  }
});

// ---------------------------------------------------------------------------
// tabs.js: list filtering, limiting, and claim-mismatch DX
// ---------------------------------------------------------------------------
test("applyTabListFilterAndLimit: unfiltered within limit is zero-bloat passthrough", () => {
  const sample = [
    { tab_id: "1", title: "GitHub Issues", url: "https://github.com/org/repo/issues" },
    { tab_id: "2", title: "Q4 Plan - Google Docs", url: "https://docs.google.com/document/d/abc" },
    { tab_id: "3", title: "Billing", url: "https://console.example.com/billing" },
  ];
  const res = applyTabListFilterAndLimit(sample, {});
  assert.equal(res.count, 3);
  assert.equal(res.tabs.length, 3);
  assert.equal("filtered" in res, false);
  assert.equal("truncated" in res, false);
  assert.equal("hint" in res, false);

  const blank = applyTabListFilterAndLimit(sample, { filter: "   " });
  assert.equal(blank.count, 3);
  assert.equal("filtered" in blank, false);
});

test("applyTabListFilterAndLimit: filter and query alias match title/url case-insensitively", () => {
  const sample = [
    { tab_id: "1", title: "GitHub Issues", url: "https://github.com/org/repo/issues" },
    { tab_id: "2", title: "Q4 Plan - Google Docs", url: "https://docs.google.com/document/d/abc" },
    { tab_id: "3", title: "Billing Dashboard", url: "https://console.example.com/billing" },
    { tab_id: "4", title: "Pull Requests", url: "https://github.com/org/repo/pulls" },
  ];

  const byFilter = applyTabListFilterAndLimit(sample, { filter: "GITHUB.COM" });
  assert.equal(byFilter.count, 2);
  assert.equal(byFilter.total_tabs, 4);
  assert.equal(byFilter.returned_tabs, 2);
  assert.equal(byFilter.filtered, true);
  assert.equal(byFilter.truncated, false);
  assert.equal("hint" in byFilter, false);

  const byQuery = applyTabListFilterAndLimit(sample, { query: "  billing  " });
  assert.equal(byQuery.count, 1);
  assert.equal(byQuery.tabs[0].tab_id, "3");
  assert.equal(byQuery.total_tabs, 4);
  assert.equal(byQuery.returned_tabs, 1);
  assert.equal(byQuery.filtered, true);
  assert.equal(byQuery.truncated, false);
});

test("applyTabListFilterAndLimit: limit truncation, combined filter+limit, and limit=0 unlimited", () => {
  const many = Array.from({ length: 60 }, (_, i) => ({
    tab_id: String(i + 1),
    title: i % 2 === 0 ? `Docs Page ${i + 1}` : `Other Page ${i + 1}`,
    url: `https://example.com/p/${i + 1}`,
  }));

  // Default limit=50 truncates 60 -> 50
  const def = applyTabListFilterAndLimit(many, {});
  assert.equal(def.count, 50);
  assert.equal(def.total_tabs, 60);
  assert.equal(def.returned_tabs, 50);
  assert.equal(def.filtered, false);
  assert.equal(def.truncated, true);
  assert.ok(def.hint.includes("Showing 50 of 60"));
  assert.ok(def.hint.includes("limit=0"));

  // limit=0 means unlimited
  const unlim = applyTabListFilterAndLimit(many, { limit: 0 });
  assert.equal(unlim.count, 60);
  assert.equal("truncated" in unlim, false);

  // filter + limit=2 truncates 30 matching -> 2
  const both = applyTabListFilterAndLimit(many, { filter: "docs", limit: 2 });
  assert.equal(both.count, 2);
  assert.equal(both.total_tabs, 60);
  assert.equal(both.returned_tabs, 2);
  assert.equal(both.filtered, true);
  assert.equal(both.truncated, true);
  assert.ok(both.hint.includes("Showing 2 of 30 matching tabs"));
});

test("verifyTabClaim: mismatch errors include actionable recovery hint and force=true bypasses", () => {
  const tab = { id: 42, url: "https://other.example.com/home", title: "Other Home" };

  assert.throws(
    () => verifyTabClaim(tab, { expected_url: "docs.google.com" }),
    (err) =>
      err.message.includes("Tab claim mismatch") &&
      err.message.includes("Hint:") &&
      err.message.includes("force=true") &&
      err.message.includes('browser_tabs(action="open")')
  );

  assert.throws(
    () => verifyTabClaim(tab, { expected_title: "Q4 Plan" }),
    (err) =>
      err.message.includes("Tab claim mismatch") &&
      err.message.includes("Hint:") &&
      err.message.includes('browser_tabs(action="list"')
  );

  assert.equal(verifyTabClaim(tab, { expected_url: "docs.google.com", force: true }), false);
  assert.equal(verifyTabClaim(tab, { expected_url: "other.example.com" }), true);
});

test("popup.html: tab-actions target size >= 24px and status card live region", () => {
  const popupHtml = readFileSync(new URL("../extension/popup.html", import.meta.url), "utf8");
  const ruleMatch = popupHtml.match(/\.tab-actions\s+button\s*\{([^}]+)\}/);
  assert.ok(ruleMatch, "expected .tab-actions button CSS rule in extension/popup.html");
  const minHeightMatch = ruleMatch[1].match(/min-height\s*:\s*(\d+)px/);
  assert.ok(minHeightMatch, "expected min-height on .tab-actions button");
  assert.ok(
    Number(minHeightMatch[1]) >= 24,
    `expected .tab-actions button min-height >= 24px, got ${minHeightMatch[1]}px`
  );
  assert.ok(
    /<div\s+class="card"[^>]*role="status"[^>]*aria-live="polite"[^>]*aria-atomic="true"/.test(popupHtml),
    "expected status card with role=status, aria-live=polite, and aria-atomic=true"
  );
  assert.equal(/\bon[a-z]+\s*=/i.test(popupHtml), false, "popup.html must not contain inline on*= handlers");
});

test("popup.html & popup.js: Current Tab card, Copy Tab ID / Copy for Agent, and 2-click takeover confirm", () => {
  const popupHtml = readFileSync(new URL("../extension/popup.html", import.meta.url), "utf8");
  const popupJs = readFileSync(new URL("../extension/popup.js", import.meta.url), "utf8");

  assert.ok(popupHtml.includes('id="current-tab-card"'), "expected Current Tab card in popup.html");
  assert.ok(popupHtml.includes('id="copy-tab-id-btn"'), "expected Copy Tab ID button in popup.html");
  assert.ok(popupHtml.includes('id="copy-agent-prompt-btn"'), "expected Copy for Agent button in popup.html");

  assert.ok(popupJs.includes("chrome.tabs.query({ active: true, currentWindow: true })"));
  assert.ok(popupJs.includes('Work on Chrome tab_id ${activeTabInfo.id}'));
  assert.ok(popupJs.includes('"Copy ID"'), "expected Copy ID button on controlled tab rows");
  assert.ok(popupJs.includes('"Confirm takeover?"'), "expected 2-click takeover confirmation label");
  assert.ok(popupJs.includes("Confirm taking control of this tab"));
  assert.ok(popupJs.includes("3500"), "expected 3.5s auto-cancel timer on armed takeover");
  assert.ok(popupJs.includes('e.key === "Escape"') && popupJs.includes("clearArmedTakeover()"));
});

test("visuals.js: Skydive-inspired double-Escape instant stop (repeat-guarded, cleaned up, <= 550 LOC)", () => {
  const visualsJs = readFileSync(new URL("../extension/lib/visuals.js", import.meta.url), "utf8");
  const loc = visualsJs.split(/\r?\n/).length;
  assert.ok(loc <= 550, `expected visuals.js <= 550 LOC, got ${loc}`);
  assert.ok(visualsJs.includes("onDoubleEscape"), "expected double-Escape listener in visuals.js");
  assert.ok(visualsJs.includes("e.repeat"), "expected key-repeat guard in double-Escape handler");
  assert.ok(visualsJs.includes("450"), "expected 450ms double-Escape window");
  assert.ok(visualsJs.includes("Esc ×2"), "expected Esc x2 hint in HUD");
  assert.ok(
    visualsJs.includes('window.addEventListener("keydown", onDoubleEscape, { capture: true, passive: false, signal })'),
    "expected double-Escape listener bound to AbortController signal for cleanup"
  );
});

import { injectedExtractText } from "../extension/lib/extract_text.js";

test("extract_text.js: shared single-source text extractor imported by inspect.js and embedded in dom_js.rs", () => {
  assert.equal(typeof injectedExtractText, "function", "injectedExtractText must be an exported function");

  const extractSrc = readFileSync(new URL("../extension/lib/extract_text.js", import.meta.url), "utf8");
  const inspectSrc = readFileSync(new URL("../extension/lib/inspect.js", import.meta.url), "utf8");
  const domJsSrc = readFileSync(new URL("../src/browser/dom_js.rs", import.meta.url), "utf8");

  const loc = extractSrc.split(/\r?\n/).length;
  assert.ok(loc <= 200, `expected extract_text.js <= 200 LOC, got ${loc}`);
  assert.ok(extractSrc.includes('"SVG"'), "extract_text.js must skip SVG elements");
  assert.ok(extractSrc.includes("checkVisibility(VIS_OPTS)"), "extract_text.js must include checkVisibility fast path");
  assert.ok(inspectSrc.includes('import { injectedExtractText } from "./extract_text.js"'), "inspect.js must import injectedExtractText");
  assert.ok(
    domJsSrc.includes('include_str!("../../extension/lib/extract_text.js")'),
    "src/browser/dom_js.rs must embed extension/lib/extract_text.js via include_str!"
  );

  // Run injectedExtractText against a lightweight synthetic DOM tree (block, inline, hidden, SVG, shadow, slot)
  const prevDoc = globalThis.document;
  const prevLoc = globalThis.location;
  const prevWin = globalThis.window;
  const makeEl = (tag, { hidden = false, ariaHidden = null, display = "block", children = [], shadowRoot = null, assigned = null } = {}) => ({
    nodeType: 1,
    tagName: tag,
    hidden,
    childNodes: children,
    shadowRoot,
    getAttribute: (k) => (k === "aria-hidden" ? ariaHidden : null),
    hasAttribute: () => false,
    checkVisibility: () => !hidden && display !== "none",
    assignedNodes: assigned ? () => assigned : undefined,
    ownerDocument: null,
  });
  const txt = (v) => ({ nodeType: 3, nodeValue: v });
  try {
    const slotChild = txt("Slotted Item");
    const shadowFrag = {
      nodeType: 11,
      childNodes: [
        makeEl("H2", { children: [txt("Shadow Heading")] }),
        makeEl("SLOT", { assigned: [slotChild] }),
      ],
    };
    const body = makeEl("BODY", {
      children: [
        makeEl("H1", { children: [txt("Main Title")] }),
        makeEl("DIV", { hidden: true, children: [txt("Hidden Secret")] }),
        makeEl("SPAN", { ariaHidden: "true", children: [txt("Aria Hidden")] }),
        makeEl("SVG", { children: [txt("Svg Noise")] }),
        makeEl("X-CARD", { shadowRoot: shadowFrag }),
        makeEl("TABLE", {
          children: [
            makeEl("TR", {
              children: [
                makeEl("TD", { children: [txt("ColA")] }),
                makeEl("TD", { children: [txt("ColB")] }),
              ],
            }),
          ],
        }),
      ],
    });
    globalThis.document = { body, title: "Synthetic Page" };
    globalThis.location = { href: "https://example.test/page" };
    globalThis.window = { getComputedStyle: () => ({ display: "block", visibility: "visible" }) };

    const out = injectedExtractText({ maxChars: 500 });
    assert.equal(out.url, "https://example.test/page");
    assert.equal(out.title, "Synthetic Page");
    assert.equal(out.truncated, false);
    assert.ok(out.text.includes("Main Title"), "expected Main Title");
    assert.ok(out.text.includes("Shadow Heading"), "expected Shadow Heading");
    assert.ok(out.text.includes("Slotted Item"), "expected Slotted Item");
    assert.ok(out.text.includes("ColA ColB"), "expected table cells separated by space");
    assert.equal(out.text.includes("Hidden Secret"), false, "hidden node must be excluded");
    assert.equal(out.text.includes("Aria Hidden"), false, "aria-hidden node must be excluded");
    assert.equal(out.text.includes("Svg Noise"), false, "SVG node must be excluded");
  } finally {
    globalThis.document = prevDoc;
    globalThis.location = prevLoc;
    globalThis.window = prevWin;
  }
});

import {
  deferReconnectForRestart,
  getStatusSnapshot,
  setTransportHandlers,
} from "../extension/lib/transport.js";

test("transport.js & background.js: graceful daemon_restarting defers reconnect without ERR_CONNECTION_REFUSED", () => {
  const prevSetTimeout = globalThis.setTimeout;
  const prevClearTimeout = globalThis.clearTimeout;
  const scheduled = [];
  let cleared = 0;
  let disconnectCalls = 0;

  try {
    globalThis.setTimeout = (fn, ms) => {
      const id = scheduled.length + 1;
      scheduled.push({ id, fn, ms });
      return id;
    };
    globalThis.clearTimeout = () => {
      cleared += 1;
    };
    setTransportHandlers({ onDisconnect: () => { disconnectCalls += 1; } });

    // Default delay -> 4000ms
    assert.equal(deferReconnectForRestart(), 4000);
    assert.equal(disconnectCalls, 1);
    assert.equal(scheduled[0].ms, 4000);
    let snap = getStatusSnapshot();
    assert.equal(snap.connected, false);
    assert.equal(snap.connecting, false);
    assert.equal(snap.lastError, null);
    assert.equal(typeof snap.nextRetryAt, "number");

    // Clamps low (<1500) to 1500 and high (>15000) to 15000, clearing prior timer
    assert.equal(deferReconnectForRestart(200), 1500);
    assert.ok(cleared >= 1, "expected prior reconnectTimer to be cleared");
    assert.equal(deferReconnectForRestart(99999), 15000);
    assert.equal(deferReconnectForRestart(NaN), 4000);
  } finally {
    globalThis.setTimeout = prevSetTimeout;
    globalThis.clearTimeout = prevClearTimeout;
    setTransportHandlers({ onDisconnect: () => {} });
  }

  const bgSrc = readFileSync(new URL("../extension/background.js", import.meta.url), "utf8");
  assert.ok(bgSrc.includes('msg.type === "daemon_restarting"'));
  assert.ok(bgSrc.includes('nMethod === "daemon_restarting"'));
  assert.ok(bgSrc.includes("deferReconnectForRestart("));
});

import { injectedUpdateVisualIndicator } from "../extension/lib/visuals.js";

test("visuals.js: 2-click shield takeover confirmation, timeout disarm, explicit button, double-Escape, and zero onActivated takeover", () => {
  // Static check: chrome.tabs.onActivated must never trigger takeover
  const visualsSrc = readFileSync(new URL("../extension/lib/visuals.js", import.meta.url), "utf8");
  const bgSrc = readFileSync(new URL("../extension/background.js", import.meta.url), "utf8");
  assert.equal(visualsSrc.includes("onActivated"), false, "visuals.js must not bind chrome.tabs.onActivated");
  assert.equal(bgSrc.includes("onActivated"), false, "background.js must not bind chrome.tabs.onActivated");

  const prevWin = globalThis.window;
  const prevDoc = globalThis.document;
  const prevChrome = globalThis.chrome;
  const prevSetTimeout = globalThis.setTimeout;
  const prevClearTimeout = globalThis.clearTimeout;
  const prevDateNow = Date.now;

  const sentMessages = [];
  const timers = new Map();
  let nextTimerId = 1;
  let nowMs = 10_000;

  const makeNode = (tag) => {
    const attrs = new Map();
    const listeners = new Map();
    const children = [];
    const node = {
      tagName: String(tag).toUpperCase(),
      id: "",
      className: "",
      title: "",
      _text: "",
      style: { cssText: "" },
      children,
      shadowRoot: null,
      parentNode: null,
      get textContent() { return this._text; },
      set textContent(v) {
        this._text = String(v ?? "");
        if (v === "") children.length = 0;
      },
      setAttribute(k, v) {
        const s = String(v);
        attrs.set(k, s);
        if (k === "id") this.id = s;
        if (k === "class") this.className = s;
      },
      getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
      removeAttribute(k) { attrs.delete(k); },
      append(...nodes) {
        for (const n of nodes) {
          n.parentNode = this;
          children.push(n);
        }
      },
      appendChild(n) { n.parentNode = this; children.push(n); return n; },
      remove() {
        if (this.parentNode) {
          const idx = this.parentNode.children.indexOf(this);
          if (idx >= 0) this.parentNode.children.splice(idx, 1);
          this.parentNode = null;
        }
      },
      attachShadow() {
        this.shadowRoot = makeNode("#shadow");
        return this.shadowRoot;
      },
      addEventListener(type, fn, opts) {
        if (!listeners.has(type)) listeners.set(type, []);
        const list = listeners.get(type);
        list.push(fn);
        if (opts?.signal) {
          opts.signal.addEventListener("abort", () => {
            const idx = list.indexOf(fn);
            if (idx >= 0) list.splice(idx, 1);
          }, { once: true });
        }
      },
      dispatch(type, evt = {}) {
        const e = {
          type,
          isTrusted: true,
          repeat: false,
          preventDefault() { this.defaultPrevented = true; },
          stopPropagation() { this.propagationStopped = true; },
          stopImmediatePropagation() { this.immediateStopped = true; },
          ...evt,
        };
        for (const fn of [...(listeners.get(type) || [])]) fn(e);
        return e;
      },
      querySelector(sel) {
        const match = (n) => {
          if (sel.startsWith(".")) {
            const cls = sel.slice(1);
            return String(n.className || "").split(/\s+/).includes(cls);
          }
          if (sel.startsWith("[") && sel.endsWith("]")) {
            return n.getAttribute(sel.slice(1, -1)) !== null;
          }
          return false;
        };
        const walk = (root) => {
          for (const c of root.children) {
            if (match(c)) return c;
            const found = walk(c);
            if (found) return found;
          }
          return null;
        };
        return walk(this);
      },
    };
    return node;
  };

  try {
    const winListeners = new Map();
    const docEl = makeNode("html");
    const headEl = makeNode("head");
    globalThis.window = {
      addEventListener(type, fn, opts) {
        if (!winListeners.has(type)) winListeners.set(type, []);
        const list = winListeners.get(type);
        list.push(fn);
        if (opts?.signal) {
          opts.signal.addEventListener("abort", () => {
            const idx = list.indexOf(fn);
            if (idx >= 0) list.splice(idx, 1);
          }, { once: true });
        }
      },
      dispatch(type, evt = {}) {
        const e = {
          type,
          isTrusted: true,
          repeat: false,
          preventDefault() { this.defaultPrevented = true; },
          stopPropagation() { this.propagationStopped = true; },
          stopImmediatePropagation() { this.immediateStopped = true; },
          ...evt,
        };
        for (const fn of [...(winListeners.get(type) || [])]) fn(e);
        return e;
      },
    };
    globalThis.document = {
      documentElement: docEl,
      head: headEl,
      createElement: (tag) => makeNode(tag),
      getElementById: (id) => docEl.children.find((c) => c.id === id) || null,
      querySelectorAll: () => [],
      querySelector: () => null,
    };
    globalThis.chrome = {
      runtime: { sendMessage: (m) => sentMessages.push(m) },
    };
    globalThis.setTimeout = (fn, ms) => {
      const id = nextTimerId++;
      timers.set(id, { fn, ms });
      return id;
    };
    globalThis.clearTimeout = (id) => { timers.delete(id); };
    Date.now = () => nowMs;

    const visual = { enabled: true, show_border: true, show_cursor: false, name: "Agent", color: "#E84A27" };
    injectedUpdateVisualIndicator(visual, null, { mode: "working" });

    const host = globalThis.document.getElementById("__mini_mcp_ind__");
    assert.ok(host, "expected visual overlay host element");
    const shield = host.shadowRoot.querySelector(".shield");
    const dock = host.shadowRoot.querySelector(".dock");
    assert.ok(shield && dock, "expected shield and dock inside shadowRoot");

    // (a) Single click on shield arms confirmation WITHOUT triggering takeover
    shield.dispatch("click", { isTrusted: true });
    assert.equal(sentMessages.length, 0, "single click must NOT trigger takeover");
    assert.equal(host.getAttribute("data-takeover-armed"), "1");
    assert.equal(dock.className, "dock armed");
    assert.ok(dock.querySelector(".sub").textContent.includes("click again within 3.5s"));
    assert.equal(dock.querySelector("[data-mini-takeover]").textContent, "Take Over");
    assert.equal(timers.size, 1, "expected 3.5s disarm timer to be scheduled");
    const [timerId, timerEntry] = Array.from(timers.entries())[0];
    assert.equal(timerEntry.ms, 3500);

    // (c) Timeout disarms without triggering takeover
    timers.delete(timerId);
    timerEntry.fn();
    assert.equal(sentMessages.length, 0, "timeout must NOT trigger takeover");
    assert.equal(host.getAttribute("data-takeover-armed"), "0");
    assert.equal(dock.className, "dock");
    assert.equal(dock.querySelector("[data-mini-takeover]").textContent, "Take control");

    // (b) First click arms, second click within window triggers takeover
    shield.dispatch("click", { isTrusted: true });
    assert.equal(sentMessages.length, 0);
    assert.equal(host.getAttribute("data-takeover-armed"), "1");
    shield.dispatch("click", { isTrusted: true });
    assert.equal(sentMessages.length, 1);
    assert.deepEqual(sentMessages[0], { type: "mini_control", action: "take_control" });
    assert.equal(host.getAttribute("data-takeover-armed"), "0");
    assert.equal(timers.size, 0, "confirm timer must be cleared after second click");

    // Explicit Take Over button triggers takeover immediately
    dock.querySelector("[data-mini-takeover]").dispatch("click", { isTrusted: true });
    assert.equal(sentMessages.length, 2);
    assert.deepEqual(sentMessages[1], { type: "mini_control", action: "take_control" });

    // (d) Double-Escape still works as emergency stop (repeat-guarded)
    globalThis.window.dispatch("keydown", { key: "Escape", isTrusted: true, repeat: false });
    assert.equal(sentMessages.length, 2, "single Escape must not trigger takeover");
    nowMs += 200;
    globalThis.window.dispatch("keydown", { key: "Escape", isTrusted: true, repeat: true });
    assert.equal(sentMessages.length, 2, "key-repeat Escape must not trigger takeover");
    globalThis.window.dispatch("keydown", { key: "Escape", isTrusted: true, repeat: false });
    assert.equal(sentMessages.length, 3, "second Escape within 450ms must trigger emergency stop");
    assert.deepEqual(sentMessages[2], { type: "mini_control", action: "take_control" });

    // Clean up abort controller
    globalThis.window.__mcpVisualAbort?.abort();
  } finally {
    globalThis.window = prevWin;
    globalThis.document = prevDoc;
    globalThis.chrome = prevChrome;
    globalThis.setTimeout = prevSetTimeout;
    globalThis.clearTimeout = prevClearTimeout;
    Date.now = prevDateNow;
  }
});

// ---------------------------------------------------------------------------
// Deterministic property/fuzz invariant tests (260 seeded cases)
// Covers: parseFrameRef, formatFrameRef, isCrossOriginFrameUrl, mergeChildFrameSnapshots
// ---------------------------------------------------------------------------
function mulberry32(seed) {
  let a = seed >>> 0;
  return function next() {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick(rng, arr) {
  return arr[Math.floor(rng() * arr.length)];
}

function randInt(rng, min, max) {
  return min + Math.floor(rng() * (max - min + 1));
}

test("property/fuzz (80 seeded cases): parseFrameRef & formatFrameRef round-trip and adversarial frame IDs", () => {
  const rng = mulberry32(0xc0de_f001);
  const localRefGenerators = [
    () => String(randInt(rng, 1, 9999)),
    () => `el_${randInt(rng, 0, 999)}`,
    () => `r${randInt(rng, 1, 50)}:sub${randInt(rng, 1, 50)}`,
    () => `btn-${randInt(rng, 1, 500)}`,
  ];
  const adversarialInputs = [
    null,
    undefined,
    "",
    "   ",
    "[]",
    "[   ]",
    "f:12",
    "f0:12",
    "f000:42",
    "[f0:9]",
    "f-1:12",
    "f-999:1",
    "[f-7:3]",
    "f7:",
    "f7:   ",
    "fNaN:1",
    "fInfinity:1",
    "f1.5:2",
    "f 7:12",
    "f7 :12",
    "[unclosed",
    "unopened]",
    0,
    -5,
    NaN,
    Infinity,
    true,
    false,
    {},
    [],
    ["f4:8"],
    "f9999999999999999999999999999999:1",
  ];

  for (let i = 0; i < 80; i += 1) {
    // 1. Positive frameId round-trip invariant
    const frameId = randInt(rng, 1, 250000);
    const localRef = pick(rng, localRefGenerators)();
    const formatted = formatFrameRef(frameId, localRef);
    assert.equal(formatted, `f${frameId}:${localRef}`, `case ${i}: formatFrameRef positive`);

    const parsed = parseFrameRef(formatted);
    assert.deepEqual(parsed, { frameId, localRef }, `case ${i}: parseFrameRef round-trip`);

    // Case-insensitive + bracketed + padded round-trip
    const prefix = rng() < 0.5 ? "f" : "F";
    const padL = rng() < 0.5 ? "  " : "\t";
    const padR = rng() < 0.5 ? " " : "\n";
    const bracketed = `${padL}[${padR}${prefix}${frameId}:${localRef}${padL}]${padR}`;
    assert.deepEqual(
      parseFrameRef(bracketed),
      { frameId, localRef },
      `case ${i}: bracketed/case-insensitive round-trip`
    );

    // 2. Main-frame (0 / null / undefined) formatting invariant
    const mainId = pick(rng, [0, null, undefined]);
    const numericLocal = String(randInt(rng, 1, 9999));
    const formattedMain = formatFrameRef(mainId, numericLocal);
    assert.equal(formattedMain, numericLocal, `case ${i}: formatFrameRef main frame`);
    assert.deepEqual(
      parseFrameRef(formattedMain),
      { frameId: null, localRef: numericLocal },
      `case ${i}: parseFrameRef main frame`
    );

    // 3. Adversarial input invariants (never throws, valid return shape)
    const adv =
      i < adversarialInputs.length
        ? adversarialInputs[i]
        : `${pick(rng, ["f", "F", "x", "[", ""])}${pick(rng, ["-", "0", "", "abc", String(randInt(rng, -50, 50))])}${pick(rng, [":", "::", "", " "])}${pick(rng, ["", "   ", "1", "a:b", "]"])}`;
    const res = parseFrameRef(adv);
    assert.equal(typeof res, "object", `case ${i}: result must be object`);
    assert.equal(typeof res.localRef, "string", `case ${i}: localRef must be string`);
    assert.ok(
      res.frameId === null || (typeof res.frameId === "number" && Number.isFinite(res.frameId) && res.frameId > 0),
      `case ${i}: frameId must be null or positive finite number, got ${res.frameId} for ${JSON.stringify(adv)}`
    );
  }
});

test("property/fuzz (80 seeded cases): isCrossOriginFrameUrl scheme, origin, port, and invalid URL invariants", () => {
  const rng = mulberry32(0xc0de_f002);
  const hosts = [
    "app.example.com",
    "checkout.stripe.com",
    "cdn.partner.org",
    "127.0.0.1",
    "localhost",
    "sub.a.b.test",
  ];
  const badSchemes = [
    "javascript:alert(1)",
    "javascript:void(0)",
    "data:text/html,<script>alert(1)</script>",
    "data:text/plain;base64,SGVsbG8=",
    "blob:https://evil.example.org/550e8400-e29b-41d4-a716-446655440000",
    "blob:null/1234",
    "chrome-extension://abcdefghijklmnop/popup.html",
    "chrome://settings",
    "about:blank",
    "about:srcdoc",
    "file:///etc/passwd",
    "ftp://files.example.org/pub",
    "ws://socket.example.org/live",
    "wss://socket.example.org/live",
    "mailto:user@example.org",
    "tel:+15551234567",
    "vbscript:msgbox(1)",
    "filesystem:https://other.example.org/temporary/a.html",
  ];
  const malformed = [
    "",
    "   ",
    null,
    undefined,
    0,
    42,
    true,
    {},
    [],
    "not-a-url",
    "//evil.example.org/frame",
    "https://",
    "http://[invalid-ipv6",
    "http://exa mple.com/a",
  ];

  for (let i = 0; i < 80; i += 1) {
    const schemeA = rng() < 0.5 ? "https:" : "http:";
    const hostA = pick(rng, hosts);
    const portA = pick(rng, ["", ":8080", ":3000", ":8443", schemeA === "https:" ? ":443" : ":80"]);
    const pathA = `/p/${randInt(rng, 1, 999)}?k=${randInt(rng, 1, 99)}#h${i}`;
    const mainUrl = `${schemeA}//${hostA}${portA}${pathA}`;

    // Same-origin with different path/query/hash (and default port normalization) -> MUST be false
    const defaultPort = schemeA === "https:" ? ":443" : ":80";
    const samePort = portA === "" ? (rng() < 0.5 ? defaultPort : "") : portA === defaultPort ? "" : portA;
    const sameOriginUrl = `${schemeA}//${hostA}${samePort}/other/${i}?x=1#frag`;
    assert.equal(
      isCrossOriginFrameUrl(mainUrl, sameOriginUrl),
      false,
      `case ${i}: same-origin must be false (${mainUrl} vs ${sameOriginUrl})`
    );

    // Cross-origin via host, port, or scheme change -> MUST be true and symmetric
    const mutation = i % 3;
    let crossUrl;
    if (mutation === 0) {
      const otherHost = hosts[(hosts.indexOf(hostA) + 1 + (i % (hosts.length - 1))) % hosts.length];
      crossUrl = `${schemeA}//${otherHost}${portA}/embed/${i}`;
    } else if (mutation === 1) {
      const otherScheme = schemeA === "https:" ? "http:" : "https:";
      crossUrl = `${otherScheme}//${hostA}/embed/${i}`;
    } else {
      const otherPort = portA === ":9090" ? ":9091" : ":9090";
      crossUrl = `${schemeA}//${hostA}${otherPort}/embed/${i}`;
    }
    assert.equal(
      isCrossOriginFrameUrl(mainUrl, crossUrl),
      true,
      `case ${i}: cross-origin must be true (${mainUrl} vs ${crossUrl})`
    );
    assert.equal(
      isCrossOriginFrameUrl(crossUrl, mainUrl),
      true,
      `case ${i}: cross-origin must be symmetric (${crossUrl} vs ${mainUrl})`
    );

    // Malicious / non-http(s) scheme -> MUST be false
    const badSchemeUrl = badSchemes[i % badSchemes.length];
    assert.equal(
      isCrossOriginFrameUrl(mainUrl, badSchemeUrl),
      false,
      `case ${i}: non-http(s) scheme must be rejected (${badSchemeUrl})`
    );

    // Malformed / non-string frameUrl or mainUrl -> MUST be false (never throws)
    const badVal = malformed[i % malformed.length];
    assert.equal(
      isCrossOriginFrameUrl(mainUrl, badVal),
      false,
      `case ${i}: malformed frameUrl must be false (${JSON.stringify(badVal)})`
    );
    assert.equal(
      isCrossOriginFrameUrl(badVal, crossUrl),
      false,
      `case ${i}: malformed mainUrl must be false (${JSON.stringify(badVal)})`
    );
  }
});

test("property/fuzz (100 seeded cases): mergeChildFrameSnapshots cap, origin, sanitization, and blocker-dedup invariants", () => {
  const rng = mulberry32(0xc0de_f003);
  const blockerPool = [
    "cookie_banner",
    "captcha_iframe",
    "login_wall",
    "paywall",
    "modal_backdrop",
    "age_gate",
    "newsletter_popup",
  ];
  const maliciousUrls = [
    "javascript:alert(1)",
    "data:text/html,<b>x</b>",
    "chrome-extension://abcdefghijklmnop/frame.html",
    "about:blank",
    "file:///etc/hosts",
    "blob:https://evil.example.org/abc",
    "not-a-url",
    "",
  ];

  for (let c = 0; c < 100; c += 1) {
    const mainScheme = rng() < 0.7 ? "https:" : "http:";
    const mainHost = `host-${c % 5}.example.com`;
    const mainUrl = `${mainScheme}//${mainHost}/page/${c}?token=main`;

    const mainRowCount = randInt(rng, 0, 4);
    const mainRows = [];
    for (let r = 1; r <= mainRowCount; r += 1) {
      mainRows.push(`[${r}] button "Main ${c}-${r}"`);
    }
    const mainBlockers = [];
    const mainBlockerCount = randInt(rng, 0, 4);
    for (let b = 0; b < mainBlockerCount; b += 1) {
      mainBlockers.push(pick(rng, blockerPool));
    }
    const mainResult = {
      url: mainUrl,
      rows: [...mainRows],
      blockers: [...mainBlockers],
    };

    const entryCount = randInt(rng, 0, 18);
    const frameEntries = [];
    const expectedForbiddenOrigins = new Set([new URL(mainUrl).origin]);

    for (let e = 0; e < entryCount; e += 1) {
      const kind = rng();
      if (kind < 0.1) {
        // Malformed entry
        frameEntries.push(pick(rng, [null, undefined, { frameId: 500 + e, result: null }, { frameId: "7", result: { url: "https://x.example.org/", rows: ['[1] button "X"'] } }]));
        continue;
      }
      if (kind < 0.22) {
        // Adversarial frameId (0, -0, negative integers)
        frameEntries.push({
          frameId: pick(rng, [0, -0, -1, -randInt(rng, 2, 50)]),
          result: {
            url: `https://adv-${e}.example.org/f`,
            rows: ['[1] button "Adversarial"'],
            blockers: ["should_never_appear_adv"],
          },
        });
        continue;
      }
      if (kind < 0.36) {
        // Same-origin child frame (must be skipped along with its blockers)
        frameEntries.push({
          frameId: 100 + e,
          result: {
            url: `${mainScheme}//${mainHost}/same-origin-${e}?q=1`,
            rows: ['[1] input "Same Origin"'],
            blockers: ["should_never_appear_same_origin"],
          },
        });
        continue;
      }
      if (kind < 0.5) {
        // Malicious / non-http(s) URL scheme (must be skipped along with its blockers)
        frameEntries.push({
          frameId: 200 + e,
          result: {
            url: pick(rng, maliciousUrls),
            rows: ['[1] button "Malicious"'],
            blockers: ["should_never_appear_malicious"],
          },
        });
        continue;
      }

      // Valid cross-origin frame (sometimes empty rows, sometimes large row count)
      const frameId = e + 1;
      const crossUrl = `https://widget-${c}-${e}.partner.org/embed/${e}?secret=tok_${e}#frag_${e}`;
      const rowCount = rng() < 0.15 ? 0 : randInt(rng, 1, 14);
      const rows = [];
      for (let r = 1; r <= rowCount; r += 1) {
        if (rng() < 0.1) rows.push(pick(rng, [null, ""]));
        rows.push(`[${r}] button "W${frameId}-${r}"`);
      }
      const blockers = [];
      const bCount = randInt(rng, 0, 4);
      for (let b = 0; b < bCount; b += 1) {
        blockers.push(rng() < 0.2 ? pick(rng, ["", null, 42]) : pick(rng, blockerPool));
      }
      frameEntries.push({
        frameId,
        result: { url: crossUrl, rows, blockers },
      });
    }

    // Exercise default caps on most cases and custom tighter caps on every 5th case
    const useCustomCaps = c % 5 === 0;
    const opts = useCustomCaps
      ? { maxFrames: randInt(rng, 2, 6), maxRowsPerFrame: randInt(rng, 2, 5), maxTotalChildRows: randInt(rng, 5, 15) }
      : {};
    const maxFramesLimit = useCustomCaps ? opts.maxFrames : 8;
    const maxRowsPerFrameLimit = useCustomCaps ? opts.maxRowsPerFrame : 40;
    const maxTotalChildRowsLimit = useCustomCaps ? opts.maxTotalChildRows : 160;

    const merged = mergeChildFrameSnapshots(mainResult, frameEntries, mainUrl, opts);

    // Invariant 1: Input arrays not mutated & main rows preserved at start
    assert.deepEqual(mainResult.rows, mainRows, `case ${c}: mainResult.rows must not be mutated`);
    assert.deepEqual(mainResult.blockers, mainBlockers, `case ${c}: mainResult.blockers must not be mutated`);
    assert.deepEqual(
      merged.rows.slice(0, mainRows.length),
      mainRows,
      `case ${c}: main rows must be preserved verbatim at prefix`
    );

    // Invariant 2: 8-frame cap (or configured maxFrames) strictly enforced
    assert.ok(
      merged.frames.length <= maxFramesLimit,
      `case ${c}: frames.length (${merged.frames.length}) exceeded cap ${maxFramesLimit}`
    );

    // Invariant 3: Per-frame and total child row caps strictly enforced
    let totalChildRows = 0;
    const frameIdsInOutput = new Set();
    for (const f of merged.frames) {
      assert.ok(typeof f.frame_id === "number" && f.frame_id > 0, `case ${c}: invalid frame_id ${f.frame_id}`);
      assert.equal(
        isCrossOriginFrameUrl(mainUrl, f.url),
        true,
        `case ${c}: merged frame must be cross-origin http(s): ${f.url}`
      );
      assert.ok(
        !expectedForbiddenOrigins.has(new URL(f.url).origin),
        `case ${c}: same-origin leaked into merged.frames`
      );
      assert.ok(
        f.count >= 1 && f.count <= maxRowsPerFrameLimit,
        `case ${c}: frame count ${f.count} outside [1, ${maxRowsPerFrameLimit}]`
      );
      totalChildRows += f.count;
      frameIdsInOutput.add(f.frame_id);
    }
    assert.ok(
      totalChildRows <= maxTotalChildRowsLimit,
      `case ${c}: totalChildRows (${totalChildRows}) exceeded cap ${maxTotalChildRowsLimit}`
    );

    // Invariant 4: Child rows headers strip query/hash & rewritten refs round-trip via parseFrameRef
    const childRows = merged.rows.slice(mainRows.length);
    let currentFrameId = null;
    for (const row of childRows) {
      if (row === "[truncated: frame_cap]") continue;
      if (row.startsWith("# frame f")) {
        const hm = /^# frame f(\d+) \((.+)\)$/.exec(row);
        assert.ok(hm, `case ${c}: malformed frame header row: ${row}`);
        currentFrameId = Number.parseInt(hm[1], 10);
        const headerUrl = hm[2];
        assert.ok(frameIdsInOutput.has(currentFrameId), `case ${c}: header frameId ${currentFrameId} not in frames`);
        assert.ok(!headerUrl.includes("?"), `case ${c}: header URL leaked query string: ${headerUrl}`);
        assert.ok(!headerUrl.includes("#"), `case ${c}: header URL leaked hash fragment: ${headerUrl}`);
      } else {
        const rm = /^\[(f\d+:\d+)\]/.exec(row);
        assert.ok(rm, `case ${c}: child row missing rewritten [f<id>:<n>] ref: ${row}`);
        const parsed = parseFrameRef(rm[1]);
        assert.equal(parsed.frameId, currentFrameId, `case ${c}: ref frameId mismatch for row ${row}`);
      }
    }

    // Invariant 5: Blocker deduplication & zero leakage from skipped frames
    const uniqueBlockers = new Set(merged.blockers);
    assert.equal(
      uniqueBlockers.size,
      merged.blockers.length,
      `case ${c}: duplicate blockers found: ${JSON.stringify(merged.blockers)}`
    );
    for (const b of merged.blockers) {
      assert.equal(typeof b, "string", `case ${c}: non-string blocker leaked: ${JSON.stringify(b)}`);
      assert.ok(b.length > 0, `case ${c}: empty blocker leaked`);
      assert.ok(!b.startsWith("should_never_appear_"), `case ${c}: skipped-frame blocker leaked: ${b}`);
    }
  }
});

test("mergeChildFrameSnapshots ignores NaN, Infinity, and non-integer frameIds", () => {
  const main = { url: "https://main.example/app", rows: ["[1] btn Main"], blockers: [] };
  const merged = mergeChildFrameSnapshots(main, [
    { frameId: NaN, url: "https://evil.example/a", result: { url: "https://evil.example/a", rows: ["[1] btn BadNaN"] } },
    { frameId: Infinity, url: "https://evil.example/b", result: { url: "https://evil.example/b", rows: ["[1] btn BadInf"] } },
    { frameId: 2.5, url: "https://evil.example/c", result: { url: "https://evil.example/c", rows: ["[1] btn BadFloat"] } },
    { frameId: 7, url: "https://good.example/d", result: { url: "https://good.example/d", rows: ["[1] btn Good"] } },
  ]);
  assert.equal(merged.frames.length, 1);
  assert.equal(merged.frames[0].frame_id, 7);
  assert.ok(merged.rows.some((r) => r.includes("[f7:1] btn Good")));
  assert.ok(!merged.rows.some((r) => r.includes("BadNaN") || r.includes("BadInf") || r.includes("BadFloat")));
});

// ---------------------------------------------------------------------------
// Zero-Debugger, Zero-Focus-Steal Background Chrome Architecture
// ---------------------------------------------------------------------------
async function testAsync(name, fn) {
  try {
    await fn();
    passed += 1;
  } catch (err) {
    failed += 1;
    console.error(`[FAIL] ${name}: ${err && err.stack ? err.stack : err}`);
  }
}

async function withMockChrome(fn) {
  const savedChrome = globalThis.chrome;
  const savedWindows = new Map(agentWindows);
  const savedOpened = new Map(agentOpenedTabs);
  agentWindows.clear();
  agentOpenedTabs.clear();
  const calls = {
    windowsCreate: [],
    windowsUpdate: [],
    tabsCreate: [],
    tabsUpdate: [],
    captureVisibleTab: [],
    executeScript: [],
    debuggerAttach: [],
  };
  let nextWinId = 900;
  let nextTabId = 500;
  const tabsById = new Map();
  const windowsById = new Map();

  const mockChrome = {
    storage: {
      session: { set: async () => {}, get: async () => ({}) },
      local: { set: async () => {}, get: async () => ({}) },
    },
    windows: {
      create: async (opts) => {
        calls.windowsCreate.push(opts);
        const wid = nextWinId++;
        const tid = nextTabId++;
        const tab = {
          id: tid,
          windowId: wid,
          url: opts.url || "about:blank",
          title: "Agent Tab",
          active: true,
          status: "complete",
        };
        tabsById.set(tid, tab);
        windowsById.set(wid, { id: wid, focused: Boolean(opts.focused), tabs: [tab] });
        return windowsById.get(wid);
      },
      get: async (wid) => {
        const w = windowsById.get(wid);
        if (!w) throw new Error(`No window ${wid}`);
        return w;
      },
      update: async (wid, opts) => {
        calls.windowsUpdate.push({ windowId: wid, opts });
        return { id: wid, ...opts };
      },
    },
    tabs: {
      create: async (opts) => {
        calls.tabsCreate.push(opts);
        const tid = nextTabId++;
        const wid = opts.windowId ?? 1;
        const tab = {
          id: tid,
          windowId: wid,
          url: opts.url || "about:blank",
          title: "New Tab",
          active: Boolean(opts.active),
          status: "complete",
        };
        tabsById.set(tid, tab);
        return tab;
      },
      get: async (tid) => {
        const t = tabsById.get(tid);
        if (!t) throw new Error(`No tab ${tid}`);
        return t;
      },
      update: async (tid, opts) => {
        calls.tabsUpdate.push({ tabId: tid, opts });
        const t = tabsById.get(tid);
        if (t) Object.assign(t, opts);
        return t || { id: tid, ...opts };
      },
      query: async () => Array.from(tabsById.values()),
      captureVisibleTab: async (wid, opts) => {
        calls.captureVisibleTab.push({ windowId: wid, opts });
        return "data:image/jpeg;base64,ZmFrZWpwZWc=";
      },
      onUpdated: { addListener: () => {}, removeListener: () => {} },
      onRemoved: { addListener: () => {}, removeListener: () => {} },
    },
    scripting: {
      executeScript: async (details) => {
        calls.executeScript.push(details);
        return [
          {
            frameId: 0,
            result: {
              url: "https://example.com/bg",
              title: "Background User Tab",
              rows: ['[1] button "Silent Read"'],
              blockers: [],
              total_interactive: 1,
              som_rendered: Boolean(details.args && details.args[3]),
            },
          },
        ];
      },
    },
    debugger: {
      attach: async (...args) => {
        calls.debuggerAttach.push(args);
        throw new Error("chrome.debugger.attach must never be called for screenshots");
      },
    },
  };

  globalThis.chrome = mockChrome;
  try {
    await fn({ calls, tabsById, windowsById });
  } finally {
    agentWindows.clear();
    for (const [k, v] of savedWindows.entries()) agentWindows.set(k, v);
    agentOpenedTabs.clear();
    for (const [k, v] of savedOpened.entries()) agentOpenedTabs.set(k, v);
    if (savedChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = savedChrome;
  }
}

await testAsync("tabs.js: isAgentWindow + open defaults to zero-flash background tab and supports explicit isolated_window: true", async () => {
  await withMockChrome(async ({ calls }) => {
    assert.equal(isAgentWindow(900), false);
    assert.equal(isAgentWindow(null), false);

    // Default open creates an inactive background tab in the existing window (ZERO new OS window flash)
    const resDefault = await rpcTabs({ action: "open", url: "https://example.com", wait_for_load: false });
    assert.equal(calls.windowsCreate.length, 0);
    assert.equal(calls.tabsCreate.length, 1);
    assert.equal(calls.tabsCreate[0].active, false);
    assert.equal(resDefault.agent_id, null);
    assert.equal(resDefault.visibility, "background");

    // Explicit isolated_window: true creates a dedicated minimized agent window
    const res1 = await rpcTabs({
      action: "open",
      url: "https://example.com",
      isolated_window: true,
      wait_for_load: false,
    });
    assert.equal(calls.windowsCreate.length, 1);
    assert.equal(calls.windowsCreate[0].focused, false);
    assert.equal(calls.windowsCreate[0].state, "minimized");
    assert.equal(calls.windowsCreate[0].width, undefined);
    assert.equal(res1.agent_id, "__isolated__");
    assert.equal(res1.visibility, "background");
    assert.equal(isAgentWindow(res1.window_id), true);

    // Subsequent isolated open reuses the same unfocused agent window without activating/flashing taskbar
    const res2 = await rpcTabs({
      action: "open",
      url: "https://example.org",
      isolated_window: true,
      wait_for_load: false,
    });
    assert.equal(calls.windowsCreate.length, 1);
    assert.equal(res2.window_id, res1.window_id);
    assert.equal(calls.tabsCreate.length, 2);
    assert.equal(calls.tabsCreate[1].windowId, res1.window_id);
    assert.equal(calls.tabsCreate[1].active, false);

    // Explicit current_window: true bypasses isolated window and opens in background
    const res3 = await rpcTabs({
      action: "open",
      url: "https://example.net",
      current_window: true,
      wait_for_load: false,
    });
    assert.equal(res3.agent_id, null);
    assert.equal(calls.tabsCreate.length, 3);
    assert.equal(calls.tabsCreate[2].active, false);
    assert.equal(calls.windowsUpdate.length, 0);

    // Explicit visibility: "visible" opens active tab directly in the user's current window (zero new-window flash)
    const res4 = await rpcTabs({
      action: "open",
      url: "https://example.edu",
      visibility: "visible",
      wait_for_load: false,
    });
    assert.equal(res4.agent_id, null);
    assert.equal(res4.visibility, "visible");
    assert.equal(calls.windowsCreate.length, 1);
    assert.equal(calls.tabsCreate.length, 4);
    assert.equal(calls.tabsCreate[3].active, true);
  });
});

await testAsync("tabs.js: ensureAgentWindow falls back cleanly if state: minimized is rejected", async () => {
  await withMockChrome(async ({ calls }) => {
    const origCreate = globalThis.chrome.windows.create;
    let attempt = 0;
    globalThis.chrome.windows.create = async (opts) => {
      attempt += 1;
      if (attempt === 1 && opts.state === "minimized") {
        throw new Error("minimized unsupported on mock WM");
      }
      return origCreate(opts);
    };
    const res = await rpcTabs({
      action: "open",
      url: "https://fallback.example",
      visibility: "background",
      isolated_window: true,
      wait_for_load: false,
    });
    assert.equal(attempt, 2);
    assert.equal(calls.windowsCreate.length, 1);
    assert.equal(calls.windowsCreate[0].focused, false);
    assert.equal(calls.windowsCreate[0].width, 1280);
    assert.equal(res.visibility, "background");
  });
});

await testAsync("tabs.js: open targets existing normal window (skipping popup/minimized) and tracks agentOpenedTabs for close(all=true)", async () => {
  await withMockChrome(async ({ calls, tabsById, windowsById }) => {
    const removedIds = [];
    globalThis.chrome.tabs.remove = async (tid) => {
      removedIds.push(tid);
      tabsById.delete(tid);
    };
    windowsById.set(10, { id: 10, type: "popup", state: "normal", focused: true, tabs: [] });
    windowsById.set(20, { id: 20, type: "normal", state: "minimized", focused: false, tabs: [] });
    windowsById.set(30, { id: 30, type: "normal", state: "normal", focused: false, tabs: [] });
    globalThis.chrome.windows.getAll = async () => Array.from(windowsById.values());

    // Pre-existing user tab that must NOT be closed by close(all=true)
    tabsById.set(101, {
      id: 101,
      windowId: 30,
      url: "https://mail.google.com",
      title: "User Mail",
      active: true,
      status: "complete",
    });

    const open1 = await rpcTabs({ action: "open", url: "https://a.example", wait_for_load: false });
    const open2 = await rpcTabs({ action: "open", url: "https://b.example", wait_for_load: false });

    assert.equal(calls.windowsCreate.length, 0);
    assert.equal(calls.tabsCreate[0].windowId, 30);
    assert.equal(calls.tabsCreate[0].active, false);
    assert.equal(open1.opened_by_agent, true);
    assert.ok(typeof open1.cleanup_hint === "string" && open1.cleanup_hint.includes("close"));

    const listed = await rpcTabs({ action: "list" });
    const userRow = listed.tabs.find((t) => t.tab_id === "101");
    const agentRow1 = listed.tabs.find((t) => t.tab_id === open1.tab_id);
    assert.equal(userRow.opened_by_agent, false);
    assert.equal(agentRow1.opened_by_agent, true);

    // Releasing open1 hands it to the user so close(all=true) will NOT close it
    await rpcTabs({ action: "release", tab_id: open1.tab_id });
    const closed = await rpcTabs({ action: "close", all: true });
    assert.equal(closed.count, 1);
    assert.deepEqual(closed.tab_ids, [open2.tab_id]);
    assert.ok(tabsById.has(101));
    assert.ok(tabsById.has(Number(open1.tab_id)));
    assert.ok(!tabsById.has(Number(open2.tab_id)));
    assert.deepEqual(removedIds, [Number(open2.tab_id)]);
  });
});

await testAsync("tabs.js: findBestNormalWindowId avoids incognito, agentOpenedTabs scopes agent_id/_visual.id, onRemoved prunes, and restoreAgentWindows merges safely", async () => {
  await withMockChrome(async ({ calls, tabsById, windowsById }) => {
    const removedIds = [];
    let onRemovedCb = null;
    let persistedSnapshots = [];
    globalThis.chrome.tabs.remove = async (tid) => {
      removedIds.push(tid);
      tabsById.delete(tid);
    };
    globalThis.chrome.tabs.onRemoved = {
      addListener: (cb) => { onRemovedCb = cb; },
      removeListener: () => {},
    };
    globalThis.chrome.storage.session.set = async (obj) => {
      persistedSnapshots.push(obj);
    };
    // Focused incognito window vs unfocused normal window -> must pick non-incognito normal window 40
    windowsById.set(35, { id: 35, type: "normal", state: "normal", focused: true, incognito: true, tabs: [] });
    windowsById.set(40, { id: 40, type: "normal", state: "normal", focused: false, incognito: false, tabs: [] });
    globalThis.chrome.windows.getAll = async () => Array.from(windowsById.values());

    registerVisualListeners();

    const a1 = await rpcTabs({
      action: "open",
      url: "https://a1.example",
      agent_id: "agent-a",
      _visual: { id: "vis-a", enabled: false },
      wait_for_load: false,
    });
    const b1 = await rpcTabs({
      action: "open",
      url: "https://b1.example",
      agent_id: "agent-b",
      _visual: { id: "vis-b", enabled: false },
      wait_for_load: false,
    });
    assert.equal(calls.tabsCreate[0].windowId, 40);
    assert.equal(calls.tabsCreate[1].windowId, 40);

    // close(all=true, agent_id="agent-a") must close ONLY agent-a's non-isolated background tab
    const closedA = await rpcTabs({
      action: "close",
      all: true,
      agent_id: "agent-a",
      _visual: { id: "vis-a", enabled: false },
    });
    assert.equal(closedA.count, 1);
    assert.deepEqual(closedA.tab_ids, [a1.tab_id]);
    assert.ok(!tabsById.has(Number(a1.tab_id)));
    assert.ok(tabsById.has(Number(b1.tab_id)));

    // onRemoved prunes b1 from agentOpenedTabs
    assert.equal(agentOpenedTabs.has(Number(b1.tab_id)), true);
    onRemovedCb(Number(b1.tab_id));
    assert.equal(agentOpenedTabs.has(Number(b1.tab_id)), false);

    // restoreAgentWindows restores live tab 701, prunes dead tab 702, and preserves concurrently opened tab 703
    tabsById.set(701, { id: 701, windowId: 40, url: "https://live.example", title: "Live", active: false, status: "complete" });
    tabsById.set(703, { id: 703, windowId: 40, url: "https://concurrent.example", title: "Concurrent", active: false, status: "complete" });
    agentOpenedTabs.set(703, { agentId: "live-agent", visualId: null });
    globalThis.chrome.storage.session.get = async () => ({
      agentOpenedTabs: [
        [701, { agentId: "restored-agent", visualId: "v1" }],
        [702, { agentId: "dead-agent", visualId: null }],
      ],
    });
    await restoreAgentWindows();
    assert.equal(agentOpenedTabs.has(701), true);
    assert.equal(agentOpenedTabs.get(701).agentId, "restored-agent");
    assert.equal(agentOpenedTabs.has(702), false);
    assert.equal(agentOpenedTabs.has(703), true);
    assert.ok(persistedSnapshots.length > 0);

    // Parameter inference when action is omitted: url -> open, url + tab_id -> navigate
    const inferredOpen = await rpcTabs({ url: "https://inferred.example", wait_for_load: false });
    assert.equal(inferredOpen.action, "open");
    assert.equal(inferredOpen.url, "https://inferred.example");
    const inferredNav = await rpcTabs({
      url: "https://inferred-nav.example",
      tab_id: inferredOpen.tab_id,
      wait_for_load: false,
    });
    assert.equal(inferredNav.action, "navigate");
    assert.equal(inferredNav.url, "https://inferred-nav.example");
  });
});

await testAsync("tabs.js: findBestNormalWindowId returns null when only incognito windows exist and opens non-incognito minimized window", async () => {
  await withMockChrome(async ({ calls, windowsById }) => {
    windowsById.set(55, { id: 55, type: "normal", state: "normal", focused: true, incognito: true, tabs: [] });
    globalThis.chrome.windows.getAll = async () => Array.from(windowsById.values());

    await rpcTabs({ action: "open", url: "https://no-incognito-leak.example", wait_for_load: false });
    assert.equal(calls.tabsCreate.length, 0);
    assert.equal(calls.windowsCreate.length, 1);
    assert.equal(calls.windowsCreate[0].incognito, false);
    assert.equal(calls.windowsCreate[0].focused, false);
    assert.equal(calls.windowsCreate[0].state, "minimized");
  });
});

await testAsync("tabs_windows.js: !tab fallback after windows.create passes windowId: win.id", async () => {
  await withMockChrome(async ({ calls, windowsById }) => {
    windowsById.set(55, { id: 55, type: "normal", state: "normal", focused: true, incognito: true, tabs: [] });
    globalThis.chrome.windows.getAll = async () => Array.from(windowsById.values());
    globalThis.chrome.windows.create = async (opts) => {
      calls.windowsCreate.push(opts);
      return { id: 912, focused: false, tabs: [] };
    };

    await rpcTabs({ action: "open", url: "https://empty-win-tabs.example", wait_for_load: false });
    assert.equal(calls.windowsCreate.length, 1);
    assert.equal(calls.tabsCreate.length, 1);
    assert.equal(calls.tabsCreate[0].windowId, 912);
    assert.equal(calls.tabsCreate[0].active, false);
  });
});

await testAsync("tabs_windows.js: transient windows.getAll error fails closed to incognito: false window", async () => {
  await withMockChrome(async ({ calls }) => {
    globalThis.chrome.windows.getAll = async () => {
      throw new Error("transient windows API failure");
    };
    globalThis.chrome.windows.create = async (opts) => {
      calls.windowsCreate.push(opts);
      return { id: 915, focused: false, tabs: [{ id: 9150, windowId: 915, url: opts.url, active: false, status: "complete" }] };
    };

    await rpcTabs({ action: "open", url: "https://getall-error.example", wait_for_load: false });
    assert.equal(calls.windowsCreate.length, 1);
    assert.equal(calls.windowsCreate[0].incognito, false);
    assert.equal(calls.windowsCreate[0].state, "minimized");
    assert.equal(calls.tabsCreate.length, 0);
  });
});

await testAsync("tabs_windows.js: ensureAgentWindow passes explicit incognito: false on primary and fallback windows.create", async () => {
  await withMockChrome(async ({ calls }) => {
    let attempt = 0;
    globalThis.chrome.windows.create = async (opts) => {
      calls.windowsCreate.push(opts);
      attempt += 1;
      if (attempt === 1) throw new Error("minimized unsupported");
      return { id: 920, focused: false, tabs: [{ id: 9200, windowId: 920, url: opts.url, active: false, status: "complete" }] };
    };

    await rpcTabs({ action: "open", url: "https://agent-win.example", isolated_window: true, agent_id: "incog-check", wait_for_load: false });
    assert.equal(calls.windowsCreate.length, 2);
    assert.equal(calls.windowsCreate[0].incognito, false);
    assert.equal(calls.windowsCreate[0].state, "minimized");
    assert.equal(calls.windowsCreate[1].incognito, false);
  });
});

await testAsync("tabs_windows.js: !tab fallback reuses existing tab from tabs.query(windowId) without creating duplicate", async () => {
  await withMockChrome(async ({ calls, tabsById, windowsById }) => {
    windowsById.set(55, { id: 55, type: "normal", state: "normal", focused: true, incognito: true, tabs: [] });
    globalThis.chrome.windows.getAll = async () => Array.from(windowsById.values());
    globalThis.chrome.windows.create = async (opts) => {
      calls.windowsCreate.push(opts);
      tabsById.set(9300, { id: 9300, windowId: 930, url: opts.url, active: false, status: "complete" });
      return { id: 930, focused: false, tabs: [] };
    };

    const res = await rpcTabs({ action: "open", url: "https://reuse-win-tab.example", wait_for_load: false });
    assert.equal(calls.windowsCreate.length, 1);
    assert.equal(calls.tabsCreate.length, 0);
    assert.equal(res.tab_id, "9300");
  });
});

await testAsync("tabs.js: select and claim never focus window unless focused: true; focus defaults focused: true", async () => {
  await withMockChrome(async ({ calls, tabsById }) => {
    tabsById.set(77, { id: 77, windowId: 1, url: "https://user.app", title: "User Tab", active: false, status: "complete" });

    const selDefault = await rpcTabs({ action: "select", tab_id: "77" });
    assert.equal(selDefault.focused, false);
    assert.equal(calls.windowsUpdate.length, 0);

    const claimDefault = await rpcTabs({ action: "claim", tab_id: "77" });
    assert.equal(claimDefault.focused, false);
    assert.equal(calls.windowsUpdate.length, 0);

    const selExplicit = await rpcTabs({ action: "select", tab_id: "77", focused: true });
    assert.equal(selExplicit.focused, true);
    assert.equal(calls.windowsUpdate.length, 1);
    assert.deepEqual(calls.windowsUpdate[0], { windowId: 1, opts: { focused: true } });

    const focusDefault = await rpcTabs({ action: "focus", tab_id: "77" });
    assert.equal(focusDefault.focused, true);
    assert.equal(calls.windowsUpdate.length, 2);
  });
});

await testAsync("snapshot.js: never activates background tab in user window, skips screenshot cleanly, and never uses chrome.debugger", async () => {
  await withMockChrome(async ({ calls, tabsById }) => {
    const userBgTab = {
      id: 42,
      windowId: 1,
      url: "https://example.com/bg",
      title: "Background User Tab",
      active: false,
      status: "complete",
    };
    tabsById.set(42, userBgTab);

    // Visual mode on user background tab -> skips screenshot, zero tab activation, zero debugger
    const vis = await rpcSnapshot({ mode: "visual", tab_id: "42" });
    assert.equal(vis.screenshot_skipped, "background_tab_no_focus_steal");
    assert.equal(vis.screenshot_jpeg_b64, undefined);
    assert.ok(vis.hint.includes("mode='semantic'"));
    assert.equal(calls.tabsUpdate.length, 0);
    assert.equal(calls.captureVisibleTab.length, 0);
    assert.equal(calls.debuggerAttach.length, 0);

    // Hybrid mode on user background tab -> runs semantic walk silently with wantSom=false, skips screenshot
    const hyb = await rpcSnapshot({ mode: "hybrid", tab_id: "42" });
    assert.equal(hyb.screenshot_skipped, "background_tab_no_focus_steal");
    assert.equal(hyb.screenshot_jpeg_b64, undefined);
    assert.deepEqual(hyb.rows, ['[1] button "Silent Read"']);
    assert.equal(calls.tabsUpdate.length, 0);
    assert.equal(calls.captureVisibleTab.length, 0);
    assert.equal(calls.executeScript.length, 1);
    assert.equal(calls.executeScript[0].args[3], false);
    assert.equal(calls.debuggerAttach.length, 0);

    // Agent background window tab -> captures silently via captureVisibleTab without debugger
    agentWindows.set("__isolated__", 900);
    const agentBgTab = {
      id: 88,
      windowId: 900,
      url: "https://example.com/agent",
      title: "Agent Tab",
      active: false,
      status: "complete",
    };
    tabsById.set(88, agentBgTab);
    const agentVis = await rpcSnapshot({ mode: "visual", tab_id: "88" });
    assert.equal(agentVis.screenshot_skipped, undefined);
    assert.equal(agentVis.screenshot_jpeg_b64, "ZmFrZWpwZWc=");
    assert.equal(calls.captureVisibleTab.length, 1);
    assert.equal(calls.captureVisibleTab[0].windowId, 900);
    assert.equal(calls.debuggerAttach.length, 0);
  });

  // Static check: snapshot.js never calls chrome.debugger
  const snapSrc = readFileSync(new URL("../extension/lib/snapshot.js", import.meta.url), "utf8");
  assert.equal(snapSrc.includes("chrome.debugger"), false, "snapshot.js must never call chrome.debugger");
});

test("actions_injected: INTERACTIVE_SEL covers all ARIA roles and Enter respects preventDefault & textarea", () => {
  const injSrc = readFileSync(new URL("../extension/lib/actions_injected.js", import.meta.url), "utf8");
  for (const role of ["combobox", "listbox", "option", "switch", "slider", "spinbutton"]) {
    assert.ok(
      injSrc.includes(`[role="${role}"]`),
      `actions_injected.js INTERACTIVE_SEL missing [role="${role}"]`
    );
  }
  assert.ok(injSrc.includes("kdNotCancelled"), "dispatchKey must check keydown preventDefault()");
  assert.ok(injSrc.includes('target.tagName !== "TEXTAREA"'), "dispatchKey must not requestSubmit on TEXTAREA");

  const bgSrc = readFileSync(new URL("../extension/background.js", import.meta.url), "utf8");
  assert.ok(bgSrc.includes("bootPromise = null;"), "ensureBooted must reset rejected bootPromise");
});

await testAsync("debugger: executeScriptWithDialogGuard returns timedOut=true and blocked=false when no dialog opens", async () => {
  const { executeScriptWithDialogGuard } = await import("../extension/lib/debugger.js");
  await withMockChrome(async () => {
    const origExec = globalThis.chrome.scripting.executeScript;
    globalThis.chrome.scripting.executeScript = () => new Promise(() => {});
    try {
      const res = await executeScriptWithDialogGuard(99, { func: () => 1 }, 15);
      assert.equal(res.blocked, false, "timeout without dialog must not report blocked=true");
      assert.equal(res.timedOut, true, "timeout without dialog must set timedOut=true");
      assert.equal(res.dialog, null);
    } finally {
      globalThis.chrome.scripting.executeScript = origExec;
    }
  });
});

test("actions_nav: stepMayNavigate excludes select and uses shared onUpdated listener", () => {
  const navSrc = readFileSync(new URL("../extension/lib/actions_nav.js", import.meta.url), "utf8");
  assert.equal(
    /action === "select"/.test(navSrc),
    false,
    "stepMayNavigate must not treat select as always-navigating"
  );
  assert.ok(
    navSrc.includes("tabUpdateSubscribers"),
    "actions_nav.js must multiplex chrome.tabs.onUpdated via a single shared subscriber map"
  );
});

await testAsync("debugger: executeScriptWithDialogGuard suppresses late rejection after timeout", async () => {
  const { executeScriptWithDialogGuard } = await import("../extension/lib/debugger.js");
  await withMockChrome(async () => {
    let rejectScript;
    const origExec = globalThis.chrome.scripting.executeScript;
    globalThis.chrome.scripting.executeScript = () =>
      new Promise((_, reject) => {
        rejectScript = reject;
      });
    let unhandled = 0;
    const onUnhandled = () => {
      unhandled += 1;
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const res = await executeScriptWithDialogGuard(101, { func: () => 1 }, 10);
      assert.equal(res.timedOut, true);
      rejectScript(new Error("Tab was closed"));
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(unhandled, 0, "late script rejection after timeout must not trigger unhandledRejection");
    } finally {
      process.off("unhandledRejection", onUnhandled);
      globalThis.chrome.scripting.executeScript = origExec;
    }
  });
});

await testAsync("snapshot: missing target frame maps to root_ref_not_found, non-frame errors propagate, and somCleanup targets frameIds", async () => {
  const { rpcSnapshot } = await import("../extension/lib/snapshot.js");
  await withMockChrome(async ({ tabsById }) => {
    tabsById.set(102, {
      id: 102,
      windowId: 1,
      url: "https://example.com",
      title: "Example",
      active: true,
      status: "complete",
    });
    const origExec = globalThis.chrome.scripting.executeScript;
    const origCap = globalThis.chrome.tabs.captureVisibleTab;
    try {
      globalThis.chrome.scripting.executeScript = async () => {
        throw new Error("No frame with id 9 in tab 102");
      };
      const res = await rpcSnapshot({ tab_id: "102", root_ref: "f9:5" });
      assert.equal(res.ok, false);
      assert.equal(res.error, "root_ref_not_found");

      globalThis.chrome.scripting.executeScript = async () => {
        throw new Error("Cannot access contents of url");
      };
      await assert.rejects(
        () => rpcSnapshot({ tab_id: "102", root_ref: "f9:5" }),
        /Cannot access contents of url/
      );

      const targets = [];
      globalThis.chrome.tabs.captureVisibleTab = async () => "data:image/jpeg;base64,AAAA";
      globalThis.chrome.scripting.executeScript = async (inj) => {
        targets.push(inj.target);
        if (targets.length === 1) {
          return [{
            frameId: 9,
            result: {
              url: "https://example.com/frame",
              title: "Frame",
              rows: ['[5] button "Go"'],
              total_interactive: 1,
              som_rendered: true,
            },
          }];
        }
        return [{ frameId: 9, result: null }];
      };
      const hybridRes = await rpcSnapshot({ tab_id: "102", mode: "hybrid", root_ref: "f9:5" });
      assert.equal(hybridRes.tree, '[f9:5] button "Go"');
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(targets.length, 2, "hybrid snapshot should invoke somCleanup");
      assert.deepEqual(targets[1], { tabId: 102, frameIds: [9] });
    } finally {
      globalThis.chrome.scripting.executeScript = origExec;
      globalThis.chrome.tabs.captureVisibleTab = origCap;
    }
  });
});

await testAsync("actions_injected: strict numeric ref parsing, disabled type fail-fast, and non-empty fingerprint healing", async () => {
  const { injectedExecuteSteps } = await import("../extension/lib/actions_injected.js");
  const prevWin = globalThis.window;
  const prevDoc = globalThis.document;
  const prevLoc = globalThis.location;
  const makeEl = ({ tagName = "INPUT", disabled = false, text = "" } = {}) => ({
    nodeType: 1,
    tagName,
    disabled,
    value: "",
    textContent: text,
    innerText: text,
    isConnected: true,
    isContentEditable: false,
    ownerDocument: null,
    getAttribute() { return null; },
    hasAttribute() { return false; },
    setAttribute() {},
    closest() { return null; },
    matches(sel) { return sel === ":disabled" ? Boolean(this.disabled) : true; },
    getBoundingClientRect() { return { left: 10, top: 10, width: 100, height: 30, right: 110, bottom: 40 }; },
    scrollIntoView() {},
    focus() {},
    click() {},
    dispatchEvent() { return true; },
  });
  try {
    const el0 = makeEl({ tagName: "BUTTON", text: "Zero" });
    const elDup = makeEl({ tagName: "BUTTON", text: "Zero" });
    const disabledInput = makeEl({ tagName: "INPUT", disabled: true });
    const doc = {
      title: "Test",
      body: { textContent: "Zero" },
      activeElement: null,
      defaultView: null,
      elementFromPoint() { return el0; },
      querySelector() { return null; },
      querySelectorAll() { return [el0, elDup, disabledInput]; },
      getElementsByTagName() { return [el0, elDup, disabledInput]; },
    };
    const win = {
      location: { href: "https://example.com" },
      innerWidth: 1280,
      innerHeight: 800,
      __mcpRefMap: new Map([["0", el0], ["5", disabledInput]]),
      __mcpRefMeta: new Map([["99", {}], ["98", { name: "   " }], ["97", { tag: "button", name: "zero" }]]),
      getComputedStyle() { return { display: "block", visibility: "visible", opacity: "1" }; },
      Event: class { constructor(t) { this.type = t; } },
      InputEvent: class { constructor(t) { this.type = t; } },
      KeyboardEvent: class { constructor(t) { this.type = t; } },
      PointerEvent: class { constructor(t) { this.type = t; } },
      MouseEvent: class { constructor(t) { this.type = t; } },
      HTMLInputElement: { prototype: {} },
      HTMLTextAreaElement: { prototype: {} },
      HTMLSelectElement: { prototype: {} },
    };
    doc.defaultView = win;
    el0.ownerDocument = doc;
    elDup.ownerDocument = doc;
    disabledInput.ownerDocument = doc;
    globalThis.window = win;
    globalThis.document = doc;
    globalThis.location = win.location;

    for (const badRef of ["", " ", "+0", "-1", "1e1", "1.5", "[0", "0]", Number.MAX_SAFE_INTEGER + 1]) {
      const r = injectedExecuteSteps([{ action: "click", ref: badRef }]);
      assert.equal(r.ok, false, `bad ref ${JSON.stringify(badRef)} must fail`);
      assert.match(r.steps[0].error || "", /Invalid ref/, `bad ref ${JSON.stringify(badRef)} must report Invalid ref`);
    }

    for (const goodRef of [0, "[0]"]) {
      const r = injectedExecuteSteps([{ action: "click", ref: goodRef }]);
      assert.equal(r.ok, true, `valid ref ${JSON.stringify(goodRef)} must resolve`);
    }

    const typeDisabled = injectedExecuteSteps([{ action: "type", ref: 5, text: "hi" }]);
    assert.equal(typeDisabled.ok, false, "type on disabled input must fail fast");
    assert.equal(typeDisabled.steps[0].disabled, true, "type on disabled input must set disabled: true");

    const typeForced = injectedExecuteSteps([{ action: "type", ref: 5, text: "hi", force: true }]);
    assert.equal(typeForced.ok, true, "type with force: true must bypass disabled guard");

    for (const badFpRef of [99, 98]) {
      const emptyFp = injectedExecuteSteps([{ action: "click", ref: badFpRef }]);
      assert.equal(emptyFp.ok, false, `empty/whitespace fingerprint ref ${badFpRef} must not heal`);
      assert.equal(emptyFp.steps[0].stale_ref, true, `empty/whitespace fingerprint ref ${badFpRef} must report stale_ref: true`);
    }

    const ambigFp = injectedExecuteSteps([{ action: "click", ref: 97 }]);
    assert.equal(ambigFp.ok, false, "ambiguous >=2 fingerprint matches must not heal");
    assert.equal(ambigFp.steps[0].stale_ref, true, "ambiguous fingerprint must report stale_ref: true");
    assert.equal(ambigFp.steps[0].candidate_count, 2, "ambiguous fingerprint must short-circuit at candidate_count 2");
  } finally {
    globalThis.window = prevWin;
    globalThis.document = prevDoc;
    globalThis.location = prevLoc;
  }
});

test("actions_nav + actions_injected: retryable actionability, top-level stop_on_error, shadow-host aria-disabled & inert", () => {
  assert.equal(typeof actionsNav.isRetryableActionabilityFailure, "function", "actions_nav must export isRetryableActionabilityFailure");
  assert.equal(typeof actionsNav.shouldStopOnError, "function", "actions_nav must export shouldStopOnError");

  assert.equal(actionsNav.isRetryableActionabilityFailure({ ok: false, disabled: true }), true);
  assert.equal(actionsNav.isRetryableActionabilityFailure({ ok: false, occluded: true }), true);
  assert.equal(actionsNav.isRetryableActionabilityFailure({ ok: false, error: "click failed: element not found" }), true);
  assert.equal(actionsNav.isRetryableActionabilityFailure({ ok: false, error: "Invalid ref" }), false);
  assert.equal(actionsNav.isRetryableActionabilityFailure({ ok: true, disabled: true }), false);

  assert.equal(actionsNav.shouldStopOnError({}, {}), true);
  assert.equal(actionsNav.shouldStopOnError({}, { stop_on_error: false }), false);
  assert.equal(actionsNav.shouldStopOnError({ stop_on_error: null }, { stop_on_error: false }), false);
  assert.equal(actionsNav.shouldStopOnError({ stop_on_error: true }, { stop_on_error: false }), true);
  assert.equal(actionsNav.shouldStopOnError({ stop_on_error: false }, { stop_on_error: true }), false);

  const prevWin = globalThis.window;
  const prevDoc = globalThis.document;
  const prevLoc = globalThis.location;
  try {
    const doc = {
      title: "ShadowTest",
      body: { textContent: "" },
      activeElement: null,
      defaultView: null,
      elementFromPoint() { return inertBtn; },
      querySelector() { return null; },
      querySelectorAll() { return []; },
      getElementsByTagName() { return []; },
    };
    const shadowHost = {
      nodeType: 1,
      parentElement: null,
      getAttribute(k) { return k === "aria-disabled" ? "true" : null; },
      hasAttribute() { return false; },
      getRootNode() { return doc; },
    };
    const shadowRoot = { nodeType: 11, host: shadowHost };
    const shadowBtn = {
      nodeType: 1,
      tagName: "BUTTON",
      isConnected: true,
      disabled: false,
      parentElement: null,
      getRootNode() { return shadowRoot; },
      getAttribute() { return null; },
      hasAttribute() { return false; },
      matches() { return false; },
      closest() { return null; },
      scrollIntoView() {},
      getBoundingClientRect() { return { left: 10, top: 10, width: 80, height: 30, right: 90, bottom: 40 }; },
      focus() {},
      click() {},
      dispatchEvent() { return true; },
    };
    const inertWrapper = {
      nodeType: 1,
      inert: true,
      parentElement: null,
      getAttribute() { return null; },
      hasAttribute(k) { return k === "inert"; },
      getRootNode() { return doc; },
    };
    const inertBtn = {
      ...shadowBtn,
      parentElement: inertWrapper,
      getRootNode() { return doc; },
    };
    const slotEl = {
      nodeType: 1,
      parentElement: inertWrapper,
      getAttribute() { return null; },
      hasAttribute() { return false; },
      getRootNode() { return doc; },
    };
    const slottedBtn = {
      ...shadowBtn,
      parentElement: null,
      assignedSlot: slotEl,
      getRootNode() { return doc; },
    };
    const detachedAnchor = {
      ...shadowBtn,
      tagName: "A",
      host: "example.com",
      parentElement: null,
      getRootNode() { return detachedAnchor; },
    };
    const win = {
      location: { href: "https://example.com" },
      innerWidth: 1280,
      innerHeight: 800,
      __mcpRefMap: new Map([["1", shadowBtn], ["2", inertBtn], ["3", slottedBtn], ["4", detachedAnchor]]),
      getComputedStyle() { return { display: "block", visibility: "visible", opacity: "1" }; },
      Event: class { constructor(t) { this.type = t; } },
      InputEvent: class { constructor(t) { this.type = t; } },
      KeyboardEvent: class { constructor(t) { this.type = t; } },
      PointerEvent: class { constructor(t) { this.type = t; } },
      MouseEvent: class { constructor(t) { this.type = t; } },
      HTMLInputElement: { prototype: {} },
      HTMLTextAreaElement: { prototype: {} },
      HTMLSelectElement: { prototype: {} },
    };
    doc.defaultView = win;
    shadowBtn.ownerDocument = doc;
    inertBtn.ownerDocument = doc;
    globalThis.window = win;
    globalThis.document = doc;
    globalThis.location = win.location;

    const rShadow = injectedExecuteSteps([{ action: "click", ref: 1 }]);
    assert.equal(rShadow.ok, false, "click inside aria-disabled shadow host must fail");
    assert.equal(rShadow.steps[0].disabled, true, "click inside aria-disabled shadow host must report disabled: true");

    const rInert = injectedExecuteSteps([{ action: "click", ref: 2 }]);
    assert.equal(rInert.ok, false, "click inside inert ancestor must fail");
    assert.equal(rInert.steps[0].disabled, true, "click inside inert ancestor must report disabled: true");

    const rInertForced = injectedExecuteSteps([{ action: "click", ref: 2, force: true }]);
    assert.equal(rInertForced.ok, true, "click inside inert ancestor with force: true must proceed");

    const rSlotted = injectedExecuteSteps([{ action: "click", ref: 3 }]);
    assert.equal(rSlotted.ok, false, "click on element slotted inside inert ancestor must fail");
    assert.equal(rSlotted.steps[0].disabled, true, "slotted element under inert ancestor must report disabled: true");

    doc.elementFromPoint = () => detachedAnchor;
    detachedAnchor.ownerDocument = doc;
    slottedBtn.ownerDocument = doc;
    const rAnchor = injectedExecuteSteps([{ action: "click", ref: 4 }]);
    assert.equal(rAnchor.ok, true, "detached anchor with string host must not crash or loop in isAncDisabled");
  } finally {
    globalThis.window = prevWin;
    globalThis.document = prevDoc;
    globalThis.location = prevLoc;
  }
});

await testAsync("actions_probe + actions_cdp: wait_for probe split, upload file-type/shadow-inert check, and shadow-piercing drag", async () => {
  const { injectedWaitForProbe } = await import("../extension/lib/actions_probe.js");
  const { buildUploadCheckExpr, dragEndpointSelector, handleUploadStep, injectedDispatchDrag, injectedResolveDragTarget, parseFiniteNumberStrict, parseWaitMsStrict } = await import("../extension/lib/actions_cdp.js");
  assert.equal(typeof injectedWaitForProbe, "function", "injectedWaitForProbe must be exported from actions_probe.js");
  assert.equal(typeof buildUploadCheckExpr, "function", "buildUploadCheckExpr must be exported from actions_cdp.js");
  assert.equal(typeof injectedDispatchDrag, "function", "injectedDispatchDrag must be exported from actions_cdp.js");
  assert.equal(typeof injectedResolveDragTarget, "function", "injectedResolveDragTarget must be exported from actions_cdp.js");

  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  const prevPE = globalThis.PointerEvent;
  const prevME = globalThis.MouseEvent;
  try {
    const events = [];
    class FakeEvt {
      constructor(type, init = {}) { this.type = type; Object.assign(this, init); }
    }
    globalThis.PointerEvent = FakeEvt;
    globalThis.MouseEvent = FakeEvt;

    // 1. injectedWaitForProbe tests selector + shadow text + url_contains
    const shadowChild = { nodeType: 1, tagName: "SPAN", innerText: "Upload Ready", textContent: "Upload Ready", querySelector: () => null, querySelectorAll: () => [] };
    const shadowRoot = { nodeType: 11, querySelector: (s) => (s === ".ready" ? shadowChild : null), querySelectorAll: () => [shadowChild], textContent: "Upload Ready" };
    const hostEl = { nodeType: 1, tagName: "DIV", shadowRoot, querySelector: () => null, querySelectorAll: () => [] };
    globalThis.location = { href: "https://example.com/upload" };
    globalThis.document = {
      readyState: "complete",
      title: "Upload",
      body: { innerText: "" },
      querySelector: () => null,
      querySelectorAll: () => [hostEl],
    };
    globalThis.window = { location: globalThis.location };
    const probeOk = injectedWaitForProbe({ selector: ".ready", text: "upload ready", url_contains: "/upload" });
    assert.equal(probeOk.matched, true, "injectedWaitForProbe must match shadow selector, text, and url_contains");
    const probeMiss = injectedWaitForProbe({ selector: ".missing", text: "upload ready", url_contains: "/upload" });
    assert.equal(probeMiss.matched, false, "injectedWaitForProbe must return matched: false when selector missing");

    // 2. buildUploadCheckExpr: wrong element type vs inert shadow host vs force:true
    const divEl = { nodeType: 1, tagName: "DIV", type: "", disabled: false, matches: () => false, hasAttribute: () => false, getAttribute: () => null };
    globalThis.document.querySelector = (s) => (s === "#not-file" ? divEl : null);
    const wrongRes = eval(buildUploadCheckExpr("#not-file", false));
    assert.equal(wrongRes.ok, false, "non-file input must fail upload check");
    assert.equal(wrongRes.wrong_type, true, "non-file input must report wrong_type: true");

    const inertHost = { nodeType: 1, tagName: "SECTION", inert: true, hasAttribute: (a) => a === "inert", getAttribute: () => null, parentElement: null };
    const inertShadowRoot = { nodeType: 11, host: inertHost };
    const fileInput = {
      nodeType: 1, tagName: "INPUT", type: "file", disabled: false,
      matches: () => false, hasAttribute: () => false, getAttribute: () => null,
      parentElement: null, assignedSlot: null, getRootNode: () => inertShadowRoot,
    };
    globalThis.document.querySelector = (s) => (s === "#file-in" ? fileInput : null);
    const blockedUpload = eval(buildUploadCheckExpr("#file-in", false));
    assert.equal(blockedUpload.ok, false, "file input inside inert shadow host must be blocked");
    assert.equal(blockedUpload.disabled, true, "file input inside inert shadow host must report disabled: true");
    const forcedUpload = eval(buildUploadCheckExpr("#file-in", true));
    assert.equal(forcedUpload.ok, true, "file input inside inert shadow host with force: true must succeed");

    // 3. injectedDispatchDrag: shadow-DOM piercing + disabled/inert guard
    const dragChild = {
      nodeType: 1, tagName: "DIV", draggable: false, disabled: false,
      matches: () => false, hasAttribute: () => false, getAttribute: () => null,
      parentElement: null, assignedSlot: null, getRootNode: () => dragShadowRoot,
      dispatchEvent: (e) => { events.push({ target: "dragChild", type: e.type }); return true; },
    };
    const dragHost = {
      nodeType: 1, tagName: "X-CARD", inert: false, disabled: false,
      matches: () => false, hasAttribute: () => false, getAttribute: () => null,
      parentElement: null, assignedSlot: null,
      shadowRoot: null,
      dispatchEvent: (e) => { events.push({ target: "dragHost", type: e.type }); return true; },
    };
    const dragShadowRoot = { nodeType: 11, host: dragHost, elementFromPoint: () => dragChild };
    dragHost.shadowRoot = dragShadowRoot;
    globalThis.document.elementFromPoint = () => dragHost;
    const dragOk = injectedDispatchDrag(10, 10, 80, 80, false);
    assert.equal(dragOk.ok, true, "shadow-piercing drag on enabled element must succeed");
    assert.ok(events.some((e) => e.target === "dragChild" && e.type === "pointerdown"), "drag must pierce shadowRoot to dispatch pointerdown on inner child");

    dragHost.inert = true;
    const dragBlocked = injectedDispatchDrag(10, 10, 80, 80, false);
    assert.equal(dragBlocked.ok, false, "drag from inert shadow host must be blocked without force");
    assert.equal(dragBlocked.disabled, true, "drag from inert shadow host must report disabled: true");
    const dragForced = injectedDispatchDrag(10, 10, 80, 80, true);
    assert.equal(dragForced.ok, true, "drag from inert shadow host with force: true must succeed");

    // 4. injectedResolveDragTarget: resolves center + checks disabled/inert
    const targetBox = {
      nodeType: 1, tagName: "DIV", disabled: false,
      matches: () => false, hasAttribute: () => false, getAttribute: () => null,
      parentElement: dragHost, assignedSlot: null,
      scrollIntoView: () => {},
      getBoundingClientRect: () => ({ left: 40, top: 60, width: 20, height: 10 }),
    };
    globalThis.document.querySelector = (s) => (s === "#drag-src" ? targetBox : null);
    const resBlocked = injectedResolveDragTarget({ selector: "#drag-src", force: false });
    assert.equal(resBlocked.ok, false, "injectedResolveDragTarget must block inert ancestor");
    assert.equal(resBlocked.disabled, true, "injectedResolveDragTarget must report disabled: true");
    dragHost.inert = false;
    const resOk = injectedResolveDragTarget({ selector: "#drag-src", force: false });
    assert.equal(resOk.ok, true, "injectedResolveDragTarget must succeed when enabled");
    assert.equal(resOk.x, 50);
    assert.equal(resOk.y, 65);

    // 5. Strict numeric / waitMs parsing + subframe ref rejection + strict upload files
    assert.ok(Number.isNaN(parseFiniteNumberStrict(null)), "null must not coerce to 0");
    assert.ok(Number.isNaN(parseFiniteNumberStrict("")), "empty string must not coerce to 0");
    assert.ok(Number.isNaN(parseFiniteNumberStrict("   ")), "whitespace string must not coerce to 0");
    assert.ok(Number.isNaN(parseFiniteNumberStrict(false)), "boolean must not coerce to 0");
    assert.equal(parseFiniteNumberStrict(0), 0);
    assert.equal(parseFiniteNumberStrict("42.5"), 42.5);

    assert.equal(parseWaitMsStrict({ waitForSelectorMs: null }, {}), 1500, "null waitForSelectorMs must default to 1500");
    assert.equal(parseWaitMsStrict({ waitForSelectorMs: "" }, {}), 1500, "empty waitForSelectorMs must default to 1500");
    assert.equal(parseWaitMsStrict({ waitForSelectorMs: 0 }, {}), 0, "explicit 0 waitForSelectorMs must be honored");
    assert.equal(parseWaitMsStrict({}, { wait_for_selector_ms: 2500 }), 2500);
    assert.equal(parseWaitMsStrict({ waitForSelectorMs: 99999 }, {}), 15000);

    const subDrag = dragEndpointSelector({ from_ref: "f2:5" }, "from_ref", "from_selector");
    assert.ok(subDrag.error && subDrag.error.includes("subframe ref"), "subframe drag ref must return explicit error");
    const okDragRef = dragEndpointSelector({ from_ref: 7 }, "from_ref", "from_selector");
    assert.equal(okDragRef.error, null);
    assert.equal(okDragRef.selector, '[data-mcp-ref="7"]');

    const subUp = await handleUploadStep(1, { files: ["/tmp/a.pdf"], ref: "f2:5" }, 0);
    assert.equal(subUp.result.ok, false);
    assert.ok(subUp.result.error.includes("subframe ref"), "subframe upload ref must fail explicitly");
    const blankUp = await handleUploadStep(1, { files: ["/tmp/a.pdf", "   "], ref: 5 }, 0);
    assert.equal(blankUp.result.ok, false);
    assert.ok(blankUp.result.error.includes("files[1]"), "blank file entry must fail explicitly");
    const badTypeUp = await handleUploadStep(1, { files: [123], ref: 5 }, 0);
    assert.equal(badTypeUp.result.ok, false);
    assert.ok(badTypeUp.result.error.includes("files[0]"), "non-string file entry must fail explicitly");
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
    globalThis.location = prevLoc;
    globalThis.PointerEvent = prevPE;
    globalThis.MouseEvent = prevME;
  }
});

test("actions_scroll.js: scroll supports to='into_view', strict validation, and shadow-piercing scrollable ancestor", () => {
  const src = readFileSync(new URL("../extension/lib/actions_scroll.js", import.meta.url), "utf8");
  assert.ok(src.includes("findScrollableAncestor"), "actions_scroll.js scroll must walk to nearest scrollable ancestor");
  assert.ok(src.includes('to === "into_view"'), "actions_scroll.js scroll must support normalized to='into_view'");
  assert.ok(src.includes("auto|scroll|overlay"), "actions_scroll.js scroll must check auto|scroll|overlay overflow");

  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  try {
    let scrolledBy = null;
    let visibleScrolled = false;
    let intoViewCalled = false;
    let winScrolledBy = null;
    const scrollBox = {
      nodeType: 1, tagName: "DIV", isConnected: true,
      scrollHeight: 800, clientHeight: 200, scrollWidth: 300, clientWidth: 300,
      scrollLeft: 0, scrollTop: 120, parentElement: null, assignedSlot: null,
      scrollBy: (opts) => { scrolledBy = opts; scrollBox.scrollTop += opts.top || 0; },
      scrollTo: (opts) => { scrollBox.scrollTop = opts.top || 0; },
    };
    const shadowRoot = { nodeType: 11, host: scrollBox };
    const visibleWrapper = {
      nodeType: 1, tagName: "DIV", isConnected: true,
      scrollHeight: 600, clientHeight: 200, scrollWidth: 300, clientWidth: 300,
      scrollLeft: 0, scrollTop: 0, parentElement: null, assignedSlot: null,
      getRootNode: () => shadowRoot,
      scrollBy: () => { visibleScrolled = true; },
      scrollTo: () => { visibleScrolled = true; },
    };
    const leaf = {
      nodeType: 1, tagName: "SPAN", isConnected: true,
      scrollHeight: 20, clientHeight: 20, scrollWidth: 100, clientWidth: 100,
      parentElement: visibleWrapper, assignedSlot: null, getRootNode: () => shadowRoot,
      scrollIntoView: () => { intoViewCalled = true; },
    };
    globalThis.location = { href: "https://example.com/scroll" };
    globalThis.document = {
      documentElement: { scrollHeight: 2000 },
      scrollingElement: { scrollHeight: 2000 },
      body: { innerText: "" },
      querySelector: (s) => (s === "#leaf" ? leaf : null),
      querySelectorAll: () => [],
      getElementsByTagName: () => [],
    };
    globalThis.window = {
      scrollX: 0, scrollY: 0,
      getComputedStyle: (el) =>
        el === scrollBox
          ? { overflowY: "auto", overflowX: "visible" }
          : { overflowY: "visible", overflowX: "visible" },
      scrollBy: (opts) => { winScrolledBy = opts; globalThis.window.scrollY += opts.top || 0; },
      scrollTo: (opts) => { globalThis.window.scrollY = opts.top || 0; },
    };

    const r1 = injectedExecuteScroll({ action: "scroll", selector: "#leaf", direction: "down", amount: "" });
    assert.equal(r1.ok, true);
    assert.equal(r1.steps[0].scrolled_container, true, "must scroll nearest scrollable shadow ancestor");
    assert.equal(visibleScrolled, false, "overflow:visible wrapper must not be misclassified as scrollable");
    assert.equal(scrolledBy.top, 500, "empty amount string must default to 500, not 0");

    const r2 = injectedExecuteScroll({ action: "scroll", selector: "#leaf", to: "INTO_VIEW" });
    assert.equal(r2.ok, true);
    assert.equal(r2.steps[0].into_view, true);
    assert.equal(intoViewCalled, true);

    const r3 = injectedExecuteScroll({ action: "scroll", direction: "up", amount: 200 });
    assert.equal(r3.ok, true);
    assert.equal(winScrolledBy.top, -200);

    for (const badStep of [
      { action: "scroll", to: "into_view" },
      { action: "scroll", to: "sideways" },
      { action: "scroll", direction: "diagonal", dy: 100 },
      { action: "scroll", amount: "abc" },
      { action: "scroll", delta_x: 10, dx: "bad" },
    ]) {
      const badRes = injectedExecuteScroll(badStep);
      assert.equal(badRes.ok, false, `expected failure for invalid scroll step: ${JSON.stringify(badStep)}`);
    }
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
    globalThis.location = prevLoc;
  }
});

test("actions_injected.js: press_key parses chords, enforces explicit selector errors, and fails fast on disabled targets", () => {
  withMockDom(({ win, doc }) => {
    let lastEvent = null;
    const input = makeMockEl(doc, {
      tagName: "INPUT",
      type: "text",
      dispatchEvent: (ev) => {
        if (ev.type === "keydown") lastEvent = ev;
        return true;
      },
    });
    const disabledInput = makeMockEl(doc, {
      tagName: "INPUT",
      type: "text",
      disabled: true,
    });
    win.__mcpRefMap.set("31", input);
    win.__mcpRefMap.set("32", disabledInput);

    // Chord parsing: Ctrl+Shift+Enter -> key="Enter", ctrlKey=true, shiftKey=true
    const chordRes = injectedExecuteSteps([{ action: "press_key", ref: 31, key: "Ctrl+Shift+Enter" }]);
    assert.equal(chordRes.ok, true);
    assert.equal(chordRes.steps[0].key, "Enter");
    assert.equal(lastEvent.key, "Enter");
    assert.equal(lastEvent.ctrlKey, true);
    assert.equal(lastEvent.shiftKey, true);
    assert.equal(lastEvent.altKey, false);
    assert.equal(lastEvent.metaKey, false);

    // Literal "+" chord: Control++ -> key="+", ctrlKey=true
    const plusRes = injectedExecuteSteps([{ action: "press_key", ref: 31, key: "Control++" }]);
    assert.equal(plusRes.ok, true);
    assert.equal(plusRes.steps[0].key, "+");
    assert.equal(lastEvent.key, "+");
    assert.equal(lastEvent.ctrlKey, true);

    // Missing explicit selector must fail (not silently press on document.body)
    const missingSel = injectedExecuteSteps([{ action: "press_key", selector: "#does-not-exist", key: "Enter" }]);
    assert.equal(missingSel.ok, false, "press_key with missing selector must fail so autowait can retry");

    // Disabled target must fail fast unless force:true
    const disRes = injectedExecuteSteps([{ action: "press_key", ref: 32, key: "Enter" }]);
    assert.equal(disRes.ok, false);
    assert.equal(disRes.steps[0].disabled, true);

    const forcedRes = injectedExecuteSteps([{ action: "press_key", ref: 32, key: "Enter", force: true }]);
    assert.equal(forcedRes.ok, true);

    // Option modifier parity + empty key / malformed ++ chords / non-string selector rejection
    const optRes = injectedExecuteSteps([{ action: "press_key", ref: 31, key: "Option+a" }]);
    assert.equal(optRes.ok, true);
    assert.equal(lastEvent.key, "a");
    assert.equal(lastEvent.altKey, true);

    for (const badStep of [
      { action: "press_key", ref: 31, key: "" },
      { action: "press_key", ref: 31, key: "   " },
      { action: "press_key", ref: 31, key: "++" },
      { action: "press_key", ref: 31, key: "+++" },
      { action: "press_key", ref: 31, key: "+Control++" },
      { action: "press_key", ref: 31, key: "Control+++" },
      { action: "press_key", selector: 123, key: "Enter" },
    ]) {
      const r = injectedExecuteSteps([badStep]);
      assert.equal(r.ok, false, `expected failure for ${JSON.stringify(badStep)}`);
    }
  });
});

await testAsync("actions.js: rpcAct dispatches scroll via injectedExecuteScroll without auto-wait ReferenceError", async () => {
  const prevChrome = globalThis.chrome;
  try {
    let executedFn = null;
    const fakeTab = { id: 707, url: "https://example.com/scroll-rpc", title: "Scroll", status: "complete" };
    globalThis.chrome = {
      tabs: {
        get: async () => fakeTab,
        query: async () => [fakeTab],
      },
      scripting: {
        executeScript: async ({ func, args }) => {
          executedFn = func;
          if (func === injectedExecuteScroll) {
            return [{
              result: {
                ok: true,
                steps: [{ index: 0, action: "scroll", ok: true, y: 500, x: 0 }],
                preState: { url: fakeTab.url, title: fakeTab.title, dom_len: 10 },
                postState: { url: fakeTab.url, title: fakeTab.title, dom_len: 10 },
              },
            }];
          }
          return [{ result: { url: fakeTab.url, title: fakeTab.title, dom_len: 10 } }];
        },
      },
    };
    const res = await rpcAct({ tab_id: 707, steps: [{ action: "scroll", direction: "down", amount: 500 }] });
    assert.equal(res.ok, true, `rpcAct scroll failed: ${JSON.stringify(res)}`);
    assert.equal(executedFn, injectedExecuteScroll);
    assert.equal(res.steps[0].action, "scroll");
    assert.equal(res.steps[0].ok, true);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

test("actions_injected.js: hover enforces occlusion/visibility parity while allowing disabled targets, and press_key rejects non-string key & respects preventDefault", () => {
  withMockDom(({ win, doc }) => {
    const hoverEvents = [];
    const disabledBtn = makeMockEl(doc, {
      tagName: "BUTTON",
      disabled: true,
      getBoundingClientRect: () => ({ left: 10, top: 10, width: 80, height: 30, right: 90, bottom: 40 }),
      dispatchEvent: (ev) => {
        hoverEvents.push({ type: ev.type, buttons: ev.buttons, bubbles: ev.bubbles });
        return true;
      },
    });
    const blocker = makeMockEl(doc, { tagName: "DIV", innerText: "Modal" });
    const occludedBtn = makeMockEl(doc, {
      tagName: "BUTTON",
      getBoundingClientRect: () => ({ left: 10, top: 60, width: 80, height: 30, right: 90, bottom: 90 }),
      dispatchEvent: () => true,
    });
    const keyEvents = [];
    const input = makeMockEl(doc, {
      tagName: "INPUT",
      type: "text",
      dispatchEvent: (ev) => {
        keyEvents.push(ev.type);
        if (ev.type === "keydown") return false; // simulate preventDefault()
        return true;
      },
    });
    doc.elementFromPoint = (x, y) => (y >= 60 ? blocker : disabledBtn);
    win.__mcpRefMap.set("41", disabledBtn);
    win.__mcpRefMap.set("42", occludedBtn);
    win.__mcpRefMap.set("43", input);

    // Hover on disabled button must succeed (tooltips on disabled controls) with buttons:0 and no click/down events
    const disHover = injectedExecuteSteps([{ action: "hover", ref: 41 }]);
    assert.equal(disHover.ok, true, "hover on disabled target must succeed");
    assert.deepEqual(
      hoverEvents.map((e) => e.type),
      ["pointerover", "pointerenter", "mouseover", "mouseenter", "mousemove"]
    );
    assert.ok(hoverEvents.every((e) => e.buttons === 0), "hover events must report buttons === 0");
    assert.equal(hoverEvents.find((e) => e.type === "pointerenter")?.bubbles, false);
    assert.equal(hoverEvents.find((e) => e.type === "mouseenter")?.bubbles, false);

    // Hover on occluded target must fail with occluded:true unless force:true
    const occHover = injectedExecuteSteps([{ action: "hover", ref: 42 }]);
    assert.equal(occHover.ok, false, "hover on occluded target must fail");
    assert.equal(occHover.steps[0].occluded, true);
    const forcedHover = injectedExecuteSteps([{ action: "hover", ref: 42, force: true }]);
    assert.equal(forcedHover.ok, true, "hover with force:true must bypass occlusion");

    // press_key: bare "+" succeeds, non-string key fails, cancelled keydown suppresses keypress
    const barePlus = injectedExecuteSteps([{ action: "press_key", ref: 43, key: "+" }]);
    assert.equal(barePlus.ok, true);
    assert.equal(barePlus.steps[0].key, "+");
    assert.deepEqual(keyEvents, ["keydown", "keyup"], "preventDefault on keydown must suppress keypress");

    for (const badKey of [123, true, {}, []]) {
      const r = injectedExecuteSteps([{ action: "press_key", ref: 43, key: badKey }]);
      assert.equal(r.ok, false, `non-string key ${JSON.stringify(badKey)} must fail`);
    }
  });
});

await testAsync("actions.js: wait_for short-circuits on activeDialogs and guards NaN timeout_ms", async () => {
  const prevChrome = globalThis.chrome;
  try {
    const fakeTab = { id: 808, url: "https://example.com/wait-test", title: "Wait", status: "complete" };
    let execCalls = 0;
    let throwWithDialog = false;
    globalThis.chrome = {
      tabs: {
        get: async () => fakeTab,
        query: async () => [fakeTab],
        onUpdated: { addListener: () => {}, removeListener: () => {} },
      },
      scripting: {
        executeScript: async () => {
          execCalls += 1;
          if (throwWithDialog) {
            activeDialogs.set(808, { type: "alert", message: "Mid-probe dialog" });
            throw new Error("Execution interrupted by dialog");
          }
          return [{
            result: { matched: true, ready_state: "complete", url: fakeTab.url, title: fakeTab.title },
          }];
        },
      },
    };

    // 1. Active JS dialog at loop top must short-circuit wait_for without invoking executeScript
    activeDialogs.set(808, { type: "confirm", message: "Delete item?" });
    const dlgRes = await rpcAct({ tab_id: 808, steps: [{ action: "wait_for", selector: "#done", timeout_ms: 500 }] });
    assert.equal(dlgRes.ok, false);
    assert.equal(execCalls, 0, "executeScript must not run when activeDialogs already has a dialog");
    assert.equal(dlgRes.steps[0].blocked_by_dialog, true, `expected blocked_by_dialog:true, got ${JSON.stringify(dlgRes.steps[0])}`);
    assert.equal(dlgRes.steps[0].dialog?.type, "confirm");
    assert.match(dlgRes.steps[0].error || "", /blocked by active confirm dialog/);
    activeDialogs.delete(808);

    // 2. Dialog opened mid-probe (catch branch) must short-circuit immediately
    throwWithDialog = true;
    const catchDlgRes = await rpcAct({ tab_id: 808, steps: [{ action: "wait_for", selector: "#done", timeout_ms: 500 }] });
    throwWithDialog = false;
    assert.equal(catchDlgRes.ok, false);
    assert.equal(execCalls, 1);
    assert.equal(catchDlgRes.steps[0].blocked_by_dialog, true);
    assert.equal(catchDlgRes.steps[0].dialog?.type, "alert");
    assert.match(catchDlgRes.steps[0].error || "", /blocked by active alert dialog/);
    activeDialogs.delete(808);

    // 3. Non-numeric / empty / boolean / array / Infinity timeout_ms must fall back cleanly
    for (const badTimeout of ["bad", "", "   ", false, [], Infinity, -Infinity]) {
      const res = await rpcAct({ tab_id: 808, steps: [{ action: "wait_for", url_contains: "/wait-test", timeout_ms: badTimeout }] });
      assert.equal(res.ok, true, `timeout_ms=${JSON.stringify(badTimeout)} should fall back cleanly, got ${JSON.stringify(res)}`);
    }
  } finally {
    activeDialogs.delete(808);
    globalThis.chrome = prevChrome;
  }
});

await testAsync("actions.js: wait_ms and navigate guard NaN/empty/boolean/array timeout values", async () => {
  const prevChrome = globalThis.chrome;
  const origSetTimeout = globalThis.setTimeout;
  const origClearTimeout = globalThis.clearTimeout;
  const recordedDelays = [];
  try {
    globalThis.setTimeout = (fn, delay, ...args) => {
      recordedDelays.push(delay);
      return origSetTimeout(() => fn(...args), 0);
    };
    globalThis.clearTimeout = (id) => origClearTimeout(id);

    const fakeTab = { id: 809, url: "https://example.com/start", title: "Start", status: "complete" };
    globalThis.chrome = {
      tabs: {
        get: async () => ({ ...fakeTab }),
        query: async () => [{ ...fakeTab }],
        update: async (_id, props) => {
          fakeTab.url = props.url || fakeTab.url;
          fakeTab.status = "loading";
          return { ...fakeTab };
        },
        onUpdated: { addListener: () => {}, removeListener: () => {} },
        onRemoved: { addListener: () => {}, removeListener: () => {} },
      },
      scripting: {
        executeScript: async () => [{ result: { ok: true } }],
      },
    };

    // 1. wait_ms must never produce NaN waited_ms on malformed inputs, and must clamp bounds + truncate floats
    for (const badMs of ["bad", "", "   ", false, true, [], {}, null, undefined, Infinity, -Infinity]) {
      recordedDelays.length = 0;
      const res = await rpcAct({ tab_id: 809, steps: [{ action: "wait_ms", ms: badMs }] });
      assert.equal(res.ok, true);
      assert.equal(res.steps[0].waited_ms, 250, `expected fallback 250 for ms=${JSON.stringify(badMs)}, got ${res.steps[0].waited_ms}`);
      assert.deepEqual(recordedDelays, [250], `setTimeout must receive finite 250 for ms=${JSON.stringify(badMs)}`);
    }
    const negRes = await rpcAct({ tab_id: 809, steps: [{ action: "wait_ms", ms: -50 }] });
    assert.equal(negRes.ok, true);
    assert.equal(negRes.steps[0].waited_ms, 0);

    const capRes = await rpcAct({ tab_id: 809, steps: [{ action: "wait_ms", ms: 999_999 }] });
    assert.equal(capRes.ok, true);
    assert.equal(capRes.steps[0].waited_ms, 15_000);

    const aliasRes = await rpcAct({ tab_id: 809, steps: [{ action: "wait_ms", wait_ms: 12.7 }] });
    assert.equal(aliasRes.ok, true);
    assert.equal(aliasRes.steps[0].waited_ms, 12);

    // 2. navigate with malformed timeout_ms must pass finite 10_000 fallback (never NaN) to waitForTabComplete
    recordedDelays.length = 0;
    const navRes = await rpcAct({
      tab_id: 809,
      steps: [{ action: "navigate", url: "https://example.com/next", timeout_ms: "bad" }],
    });
    assert.equal(navRes.ok, true);
    assert.equal(navRes.steps[0].url, "https://example.com/next");
    assert.ok(
      recordedDelays.includes(10_000) && recordedDelays.every((d) => Number.isFinite(d)),
      `navigate must pass finite 10_000 timeout to waitForTabComplete, got ${JSON.stringify(recordedDelays)}`
    );

    // 3. navigate respects wait_ms alias and clamps to [500, 20_000]
    recordedDelays.length = 0;
    await rpcAct({
      tab_id: 809,
      steps: [{ action: "navigate", url: "https://example.com/alias", wait_ms: 1500 }],
    });
    assert.ok(
      recordedDelays.includes(1500),
      `navigate wait_ms alias must pass 1500, got ${JSON.stringify(recordedDelays)}`
    );
  } finally {
    globalThis.setTimeout = origSetTimeout;
    globalThis.clearTimeout = origClearTimeout;
    globalThis.chrome = prevChrome;
  }
});

await testAsync("actions_cdp.js & tabs.js: emulate validates metrics/non-empty spec and waitForTabComplete guards non-finite timeouts", async () => {
  const { handleEmulateStep } = await import("../extension/lib/actions_cdp.js");
  const { waitForTabComplete } = await import("../extension/lib/tabs.js");
  const prevChrome = globalThis.chrome;
  const origSetTimeout = globalThis.setTimeout;
  const origClearTimeout = globalThis.clearTimeout;
  const recordedDelays = [];
  const attachCalls = [];
  const sendCalls = [];
  try {
    globalThis.setTimeout = (fn, delay, ...args) => {
      recordedDelays.push(delay);
      return origSetTimeout(() => fn(...args), 0);
    };
    globalThis.clearTimeout = (id) => origClearTimeout(id);

    const fakeTab = { id: 810, url: "https://example.com", title: "Ex", status: "loading" };
    globalThis.chrome = {
      tabs: {
        get: async () => ({ ...fakeTab }),
        onUpdated: { addListener: () => {}, removeListener: () => {} },
        onRemoved: { addListener: () => {}, removeListener: () => {} },
      },
      debugger: {
        attach: async (target, version) => {
          attachCalls.push({ target, version });
        },
        sendCommand: async (target, method, params) => {
          sendCalls.push({ target, method, params });
          return {};
        },
      },
    };

    // 1. emulate must reject invalid specs without attaching debugger or sending CDP commands
    for (const badStep of [
      { action: "emulate" },
      { action: "emulate", width: 1280 },
      { action: "emulate", height: 720 },
      { action: "emulate", width: 0, height: 720 },
      { action: "emulate", width: 1280, height: -10 },
      { action: "emulate", width: 16_385, height: 720 },
      { action: "emulate", width: 1280, height: 16_385 },
      { action: "emulate", width: "1280", height: 720 },
      { action: "emulate", width: Number.NaN, height: 720 },
      { action: "emulate", width: 1280, height: 720, device_scale_factor: 0 },
      { action: "emulate", width: 1280, height: 720, device_scale_factor: -2 },
      { action: "emulate", width: 1280, height: 720, device_scale_factor: Infinity },
      { action: "emulate", width: 1280, height: 720, device_scale_factor: 12 },
      { action: "emulate", width: 1280, height: 720, mobile: "yes" },
      { action: "emulate", dark_mode: "true" },
      { action: "emulate", reduced_motion: 1 },
      { action: "emulate", dark_mode: true, device_scale_factor: 2 },
      { action: "emulate", dark_mode: true, mobile: true },
    ]) {
      attachCalls.length = 0;
      sendCalls.length = 0;
      const out = await handleEmulateStep(810, badStep, 0);
      assert.equal(out.result.ok, false, `emulate must reject ${JSON.stringify(badStep)}`);
      assert.ok(out.result.error, `emulate rejection must include error for ${JSON.stringify(badStep)}`);
      assert.equal(attachCalls.length, 0, `emulate must not attach debugger for ${JSON.stringify(badStep)}`);
      assert.equal(sendCalls.length, 0, `emulate must not send CDP commands for ${JSON.stringify(badStep)}`);
    }

    // 2. emulate happy paths: viewport-only, media-only, and combined CDP payloads
    attachCalls.length = 0;
    sendCalls.length = 0;
    const vpRes = await handleEmulateStep(811, { action: "emulate", width: 390.4, height: 844.6 }, 1);
    assert.deepEqual(vpRes, { result: { index: 1, action: "emulate", ok: true }, resetsPostState: false });
    assert.equal(attachCalls.length, 1);
    assert.deepEqual(sendCalls, [
      {
        target: { tabId: 811 },
        method: "Emulation.setDeviceMetricsOverride",
        params: { width: 390, height: 845, deviceScaleFactor: 1, mobile: false },
      },
    ]);

    sendCalls.length = 0;
    const mediaRes = await handleEmulateStep(
      811,
      { action: "emulate", width: null, height: null, dark_mode: false, reduced_motion: true },
      2
    );
    assert.deepEqual(mediaRes, { result: { index: 2, action: "emulate", ok: true }, resetsPostState: false });
    assert.deepEqual(sendCalls, [
      {
        target: { tabId: 811 },
        method: "Emulation.setEmulatedMedia",
        params: {
          features: [
            { name: "prefers-color-scheme", value: "light" },
            { name: "prefers-reduced-motion", value: "reduce" },
          ],
        },
      },
    ]);

    sendCalls.length = 0;
    const bothRes = await handleEmulateStep(
      811,
      { action: "emulate", width: 1280, height: 720, device_scale_factor: 2, mobile: true, dark_mode: true },
      3
    );
    assert.deepEqual(bothRes, { result: { index: 3, action: "emulate", ok: true }, resetsPostState: false });
    assert.deepEqual(sendCalls, [
      {
        target: { tabId: 811 },
        method: "Emulation.setDeviceMetricsOverride",
        params: { width: 1280, height: 720, deviceScaleFactor: 2, mobile: true },
      },
      {
        target: { tabId: 811 },
        method: "Emulation.setEmulatedMedia",
        params: { features: [{ name: "prefers-color-scheme", value: "dark" }] },
      },
    ]);

    // 3. waitForTabComplete must fall back to 10_000 on non-finite/blank/null/object timeouts and clamp valid boundaries
    for (const badTimeout of [true, false, null, undefined, Infinity, -Infinity, "", "   ", {}, []]) {
      recordedDelays.length = 0;
      await waitForTabComplete(810, badTimeout);
      assert.deepEqual(
        recordedDelays,
        [10_000],
        `waitForTabComplete must fall back to 10_000 for timeout=${JSON.stringify(badTimeout)}, got ${JSON.stringify(recordedDelays)}`
      );
    }
    for (const [input, expected] of [
      ["1500", 1500],
      [100, 250],
      [60_000, 30_000],
    ]) {
      recordedDelays.length = 0;
      await waitForTabComplete(810, input);
      assert.deepEqual(
        recordedDelays,
        [expected],
        `waitForTabComplete expected ${expected} for timeout=${JSON.stringify(input)}, got ${JSON.stringify(recordedDelays)}`
      );
    }
  } finally {
    globalThis.setTimeout = origSetTimeout;
    globalThis.clearTimeout = origClearTimeout;
    globalThis.chrome = prevChrome;
  }
});

await testAsync("actions_cdp.js: block_urls and dialog reject malformed inputs without attaching debugger and emit exact CDP payloads", async () => {
  const { handleBlockUrlsStep, handleDialogStep } = await import("../extension/lib/actions_cdp.js");
  const prevChrome = globalThis.chrome;
  const attachCalls = [];
  const sendCalls = [];
  try {
    globalThis.chrome = {
      debugger: {
        attach: async (target, version) => {
          attachCalls.push({ target, version });
        },
        sendCommand: async (target, method, params) => {
          sendCalls.push({ target, method, params });
          return {};
        },
      },
    };

    // 1. block_urls rejects missing/non-array/non-string/blank patterns without attaching debugger
    for (const badStep of [
      { action: "block_urls" },
      { action: "block_urls", patterns: null },
      { action: "block_urls", patterns: "*.png" },
      { action: "block_urls", patterns: 123 },
      { action: "block_urls", patterns: [123] },
      { action: "block_urls", patterns: [null] },
      { action: "block_urls", patterns: [{}] },
      { action: "block_urls", patterns: [""] },
      { action: "block_urls", patterns: ["   "] },
      { action: "block_urls", patterns: ["*.png", "  "] },
    ]) {
      attachCalls.length = 0;
      sendCalls.length = 0;
      const out = await handleBlockUrlsStep(820, badStep, 0);
      assert.equal(out.result.ok, false, `block_urls must reject ${JSON.stringify(badStep)}`);
      assert.ok(out.result.error, `block_urls rejection must include error for ${JSON.stringify(badStep)}`);
      assert.equal(attachCalls.length, 0, `block_urls must not attach debugger for ${JSON.stringify(badStep)}`);
      assert.equal(sendCalls.length, 0, `block_urls must not send CDP commands for ${JSON.stringify(badStep)}`);
    }

    // 2. dialog rejects malformed accept / prompt_text without attaching debugger
    for (const badStep of [
      { action: "dialog", accept: "false" },
      { action: "dialog", accept: 0 },
      { action: "dialog", accept: {} },
      { action: "dialog", prompt_text: 123 },
      { action: "dialog", prompt_text: true },
      { action: "dialog", prompt_text: [] },
    ]) {
      attachCalls.length = 0;
      sendCalls.length = 0;
      const out = await handleDialogStep(820, badStep, 0);
      assert.equal(out.result.ok, false, `dialog must reject ${JSON.stringify(badStep)}`);
      assert.ok(out.result.error, `dialog rejection must include error for ${JSON.stringify(badStep)}`);
      assert.equal(attachCalls.length, 0, `dialog must not attach debugger for ${JSON.stringify(badStep)}`);
      assert.equal(sendCalls.length, 0, `dialog must not send CDP commands for ${JSON.stringify(badStep)}`);
    }

    // 3. block_urls happy paths: explicit [] clears, trimmed strings pass through
    attachCalls.length = 0;
    sendCalls.length = 0;
    const clearRes = await handleBlockUrlsStep(821, { action: "block_urls", patterns: [] }, 1);
    assert.deepEqual(clearRes, {
      result: { index: 1, action: "block_urls", count: 0, ok: true },
      resetsPostState: false,
    });
    assert.equal(attachCalls.length, 1);
    assert.deepEqual(sendCalls, [
      { target: { tabId: 821 }, method: "Network.enable", params: {} },
      { target: { tabId: 821 }, method: "Network.setBlockedURLs", params: { urls: [] } },
    ]);

    sendCalls.length = 0;
    const trimRes = await handleBlockUrlsStep(
      821,
      { action: "block_urls", patterns: [" *://ads.invalid/* ", "*.gif"] },
      2
    );
    assert.deepEqual(trimRes, {
      result: { index: 2, action: "block_urls", count: 2, ok: true },
      resetsPostState: false,
    });
    assert.deepEqual(sendCalls, [
      { target: { tabId: 821 }, method: "Network.enable", params: {} },
      {
        target: { tabId: 821 },
        method: "Network.setBlockedURLs",
        params: { urls: ["*://ads.invalid/*", "*.gif"] },
      },
    ]);

    // 4. dialog happy paths: default/null accept=true, explicit false + prompt_text
    sendCalls.length = 0;
    const defDlg = await handleDialogStep(821, { action: "dialog", accept: null, prompt_text: null }, 3);
    assert.deepEqual(defDlg, {
      result: { index: 3, action: "dialog", accept: true, ok: true },
      resetsPostState: true,
    });
    assert.deepEqual(sendCalls, [
      { target: { tabId: 821 }, method: "Page.enable", params: {} },
      { target: { tabId: 821 }, method: "Page.handleJavaScriptDialog", params: { accept: true } },
    ]);

    sendCalls.length = 0;
    const dismissDlg = await handleDialogStep(
      821,
      { action: "dialog", accept: false, prompt_text: "cancel" },
      4
    );
    assert.deepEqual(dismissDlg, {
      result: { index: 4, action: "dialog", accept: false, ok: true },
      resetsPostState: true,
    });
    assert.deepEqual(sendCalls, [
      { target: { tabId: 821 }, method: "Page.enable", params: {} },
      {
        target: { tabId: 821 },
        method: "Page.handleJavaScriptDialog",
        params: { accept: false, promptText: "cancel" },
      },
    ]);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

// 62. Beta 15: fill, type, and select strict payload validation (no silent "" or coercion)
await test("Beta 15: fill, type, and select reject missing/null/non-string payloads without mutating DOM", () => {
  const prevWin = globalThis.window;
  const prevDoc = globalThis.document;
  const prevLoc = globalThis.location;
  try {
    const dispatched = [];
    const makeEl = (tag, extra = {}) => ({
      tagName: tag,
      nodeType: 1,
      isConnected: true,
      disabled: false,
      style: {},
      value: extra.value ?? "",
      textContent: extra.textContent ?? "",
      scrollIntoView() {},
      focus() {},
      matches() { return false; },
      getAttribute() { return null; },
      hasAttribute() { return false; },
      dispatchEvent(ev) { dispatched.push(ev.type); return true; },
      ...extra,
    });
    const inputEl = makeEl("INPUT", { type: "text", value: "keep-me" });
    const selectEl = makeEl("SELECT", {
      selectedIndex: 1,
      value: "us",
      options: [
        { value: "", text: "-- Select --", label: "-- Select --" },
        { value: "us", text: "United States", label: "United States" },
        { value: "ca", text: "Canada", label: "Canada" },
      ],
    });
    const refMap = new Map([["1", inputEl], ["2", selectEl]]);
    class FakeEvent { constructor(type, opts) { this.type = type; Object.assign(this, opts); } }
    const fakeWin = {
      __mcpRefMap: refMap,
      Event: FakeEvent,
      InputEvent: FakeEvent,
      KeyboardEvent: FakeEvent,
      HTMLInputElement: { prototype: {} },
      HTMLTextAreaElement: { prototype: {} },
      HTMLSelectElement: { prototype: {} },
      getComputedStyle() { return { display: "block", visibility: "visible", opacity: "1" }; },
    };
    const fakeDoc = {
      title: "Test",
      body: { textContent: "" },
      activeElement: inputEl,
      getElementsByTagName() { return []; },
      querySelector() { return null; },
      querySelectorAll() { return []; },
    };
    globalThis.window = fakeWin;
    globalThis.document = fakeDoc;
    globalThis.location = { href: "https://example.test/form" };

    // 1. fill rejects missing/null/non-string without mutating inputEl.value
    for (const badStep of [
      { action: "fill", ref: 1 },
      { action: "fill", ref: 1, value: null, text: null },
      { action: "fill", ref: 1, value: 123 },
      { action: "fill", ref: 1, value: true },
      { action: "fill", ref: 1, value: { a: 1 } },
      { action: "fill", ref: 1, text: [] },
    ]) {
      const res = injectedExecuteSteps([badStep]);
      assert.equal(res.ok, false, `fill must reject ${JSON.stringify(badStep)}`);
      assert.equal(res.steps[0].ok, false);
      assert.ok(res.steps[0].error);
      assert.equal(inputEl.value, "keep-me", `fill must not mutate input for ${JSON.stringify(badStep)}`);
    }
    // fill null-shadowed alias + explicit empty string
    const fillAlias = injectedExecuteSteps([{ action: "fill", ref: 1, value: null, text: "hello" }]);
    assert.equal(fillAlias.ok, true);
    assert.equal(inputEl.value, "hello");
    const fillEmpty = injectedExecuteSteps([{ action: "fill", ref: 1, value: "" }]);
    assert.equal(fillEmpty.ok, true);
    assert.equal(inputEl.value, "");

    // 2. type rejects missing/null/non-string without mutating inputEl.value
    inputEl.value = "base";
    for (const badStep of [
      { action: "type", ref: 1 },
      { action: "type", ref: 1, text: null, value: null },
      { action: "type", ref: 1, text: 42 },
      { action: "type", ref: 1, value: false },
      { action: "type", ref: 1, text: {} },
    ]) {
      const res = injectedExecuteSteps([badStep]);
      assert.equal(res.ok, false, `type must reject ${JSON.stringify(badStep)}`);
      assert.equal(inputEl.value, "base", `type must not mutate input for ${JSON.stringify(badStep)}`);
    }
    const typeAlias = injectedExecuteSteps([{ action: "type", ref: 1, text: null, value: "!" }]);
    assert.equal(typeAlias.ok, true);
    assert.equal(inputEl.value, "base!");

    // 3. select rejects missing/null/non-string even when <option value=""> exists
    for (const badStep of [
      { action: "select", ref: 2 },
      { action: "select", ref: 2, value: null, text: null, label: null },
      { action: "select", ref: 2, value: 123 },
      { action: "select", ref: 2, text: true },
      { action: "select", ref: 2, label: {} },
    ]) {
      const res = injectedExecuteSteps([badStep]);
      assert.equal(res.ok, false, `select must reject ${JSON.stringify(badStep)}`);
      assert.equal(selectEl.selectedIndex, 1, `select must not change selection for ${JSON.stringify(badStep)}`);
    }
    const selAlias = injectedExecuteSteps([{ action: "select", ref: 2, value: null, text: null, label: "Canada" }]);
    assert.equal(selAlias.ok, true);
    assert.equal(selectEl.selectedIndex, 2);
    assert.equal(selectEl.value, "ca");
    const selByText = injectedExecuteSteps([{ action: "select", ref: 2, value: null, text: "-- Select --" }]);
    assert.equal(selByText.ok, true);
    assert.equal(selectEl.selectedIndex, 0);
    const selEmpty = injectedExecuteSteps([{ action: "select", ref: 2, value: "" }]);
    assert.equal(selEmpty.ok, false);
    assert.match(selEmpty.steps[0].error, /not found/i);
  } finally {
    globalThis.window = prevWin;
    globalThis.document = prevDoc;
    globalThis.location = prevLoc;
  }
});

test("actions_injected.js & actions_scroll.js: strict pointer/scroll x/y coordinate and selector validation parity", () => {
  const prevWin = globalThis.window;
  const prevDoc = globalThis.document;
  const prevLoc = globalThis.location;
  let pointerCalls = 0;
  let scrollCalls = 0;
  try {
    const btn = {
      nodeType: 1,
      tagName: "BUTTON",
      isConnected: true,
      disabled: false,
      getBoundingClientRect: () => ({ left: 10, top: 10, right: 90, bottom: 50, width: 80, height: 40 }),
      getAttribute: () => null,
      scrollIntoView: () => {},
      focus: () => {},
      dispatchEvent: () => { pointerCalls += 1; return true; },
      scrollHeight: 400,
      clientHeight: 100,
      scrollWidth: 100,
      clientWidth: 100,
      scrollTop: 0,
      scrollLeft: 0,
      scrollBy: () => { scrollCalls += 1; },
      scrollTo: () => { scrollCalls += 1; },
    };
    const fakeWin = {
      scrollX: 0,
      scrollY: 0,
      scrollBy: () => { scrollCalls += 1; },
      scrollTo: () => { scrollCalls += 1; },
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1", pointerEvents: "auto", overflowY: "auto", overflowX: "hidden" }),
      PointerEvent: class PointerEvent { constructor(t, o) { this.type = t; Object.assign(this, o); } },
      MouseEvent: class MouseEvent { constructor(t, o) { this.type = t; Object.assign(this, o); } },
      __mcpRefMap: new Map(),
    };
    btn.ownerDocument = { defaultView: fakeWin };
    const fakeDoc = {
      body: { textContent: "ok", scrollHeight: 1000 },
      documentElement: { scrollHeight: 1000 },
      scrollingElement: { scrollHeight: 1000 },
      title: "CoordTest",
      getElementsByTagName: () => [],
      querySelector: () => null,
      querySelectorAll: () => [],
      getElementById: () => null,
      elementFromPoint: (x, y) => (x >= 0 && y >= 0 ? btn : null),
    };
    btn.ownerDocument = { ...fakeDoc, defaultView: fakeWin };
    globalThis.window = fakeWin;
    globalThis.document = fakeDoc;
    globalThis.location = { href: "https://example.test/coords" };

    // 1. injectedExecuteSteps rejects half-pair, non-number, NaN, Infinity, negative x/y, and non-string selector
    for (const [badStep, re] of [
      [{ action: "click", x: 20 }, /requires both 'x' and 'y'/i],
      [{ action: "click", y: 20 }, /requires both 'x' and 'y'/i],
      [{ action: "hover", x: 20, y: null }, /requires both 'x' and 'y'/i],
      [{ action: "click", x: "20", y: 20 }, /'x' must be a non-negative finite number/i],
      [{ action: "click", x: 20, y: "20" }, /'y' must be a non-negative finite number/i],
      [{ action: "click", x: Number.NaN, y: 20 }, /'x' must be a non-negative finite number/i],
      [{ action: "click", x: 20, y: Number.POSITIVE_INFINITY }, /'y' must be a non-negative finite number/i],
      [{ action: "click", x: -1, y: 20 }, /'x' must be a non-negative finite number/i],
      [{ action: "click", x: 20, y: -0.5 }, /'y' must be a non-negative finite number/i],
      [{ action: "click", selector: 123 }, /'selector' must be a string/i],
    ]) {
      const res = injectedExecuteSteps([badStep]);
      assert.equal(res.ok, false, `injectedExecuteSteps must reject ${JSON.stringify(badStep)}`);
      assert.match(res.steps[0].error || "", re, `error mismatch for ${JSON.stringify(badStep)}`);
    }
    assert.equal(pointerCalls, 0, "invalid click/hover coords or selector must not dispatch pointer events");

    const okClick = injectedExecuteSteps([{ action: "click", x: 25, y: 25 }]);
    assert.equal(okClick.ok, true);
    assert.ok(pointerCalls > 0);

    // 2. injectedExecuteScroll rejects half-pair, non-number, NaN, Infinity, negative x/y without scrolling
    for (const [badStep, re] of [
      [{ action: "scroll", x: 20 }, /requires both 'x' and 'y'/i],
      [{ action: "scroll", y: 20 }, /requires both 'x' and 'y'/i],
      [{ action: "scroll", x: "20", y: 20 }, /'x' must be a non-negative finite number/i],
      [{ action: "scroll", x: 20, y: true }, /'y' must be a non-negative finite number/i],
      [{ action: "scroll", x: Number.NaN, y: 20 }, /'x' must be a non-negative finite number/i],
      [{ action: "scroll", x: 20, y: Number.POSITIVE_INFINITY }, /'y' must be a non-negative finite number/i],
      [{ action: "scroll", x: -5, y: 20 }, /'x' must be a non-negative finite number/i],
      [{ action: "scroll", x: 20, y: -1 }, /'y' must be a non-negative finite number/i],
    ]) {
      const res = injectedExecuteScroll(badStep);
      assert.equal(res.ok, false, `injectedExecuteScroll must reject ${JSON.stringify(badStep)}`);
      assert.match(res.steps[0].error || "", re, `scroll error mismatch for ${JSON.stringify(badStep)}`);
    }
    assert.equal(scrollCalls, 0, "invalid scroll coords must not mutate scroll position");

    const okScroll = injectedExecuteScroll({ action: "scroll", x: 25, y: 25, dy: 120 });
    assert.equal(okScroll.ok, true);
    assert.equal(scrollCalls, 1);
  } finally {
    globalThis.window = prevWin;
    globalThis.document = prevDoc;
    globalThis.location = prevLoc;
  }
});

test("actions_injected.js: press_key strictly validates modifiers, boolean shorthands, code, Option alias, and Shift+letter parity", () => {
  const prevWin = globalThis.window;
  const prevDoc = globalThis.document;
  const prevLoc = globalThis.location;
  try {
    const events = [];
    class FakeKeyboardEvent {
      constructor(type, init = {}) {
        this.type = type;
        Object.assign(this, init);
      }
    }
    const fakeWin = {
      KeyboardEvent: FakeKeyboardEvent,
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1", pointerEvents: "auto" }),
    };
    const fakeInput = {
      nodeType: 1,
      tagName: "INPUT",
      ownerDocument: { defaultView: fakeWin },
      focus() {},
      dispatchEvent(ev) { events.push(ev); return true; },
    };
    globalThis.window = fakeWin;
    globalThis.document = {
      activeElement: fakeInput,
      body: fakeInput,
      querySelector: () => fakeInput,
      querySelectorAll: () => [fakeInput],
      getElementsByTagName: () => [fakeInput],
    };
    globalThis.location = { href: "https://example.test/keys" };

    for (const [badStep, re] of [
      [{ action: "press_key", key: "a", modifiers: "Control" }, /'modifiers' must be an array/i],
      [{ action: "press_key", key: "a", modifiers: 123 }, /'modifiers' must be an array/i],
      [{ action: "press_key", key: "a", modifiers: ["Control", 42] }, /'modifiers\[1\]' must be a modifier string/i],
      [{ action: "press_key", key: "a", modifiers: ["Cntrl"] }, /unknown modifier 'Cntrl'/i],
      [{ action: "press_key", key: "a", modifiers: [""] }, /unknown modifier ''/i],
      [{ action: "press_key", key: "a", ctrl: "false" }, /'ctrl' must be a boolean/i],
      [{ action: "press_key", key: "a", shiftKey: 1 }, /'shiftKey' must be a boolean/i],
      [{ action: "press_key", key: "a", alt: "true" }, /'alt' must be a boolean/i],
      [{ action: "press_key", key: "a", metaKey: {} }, /'metaKey' must be a boolean/i],
      [{ action: "press_key", key: "a", code: 123 }, /'code' must be a non-empty string/i],
      [{ action: "press_key", key: "a", code: "   " }, /'code' must be a non-empty string/i],
    ]) {
      const res = injectedExecuteSteps([badStep]);
      assert.equal(res.ok, false, `press_key must reject ${JSON.stringify(badStep)}`);
      assert.match(res.steps[0].error || "", re, `error mismatch for ${JSON.stringify(badStep)}`);
    }
    assert.equal(events.length, 0, "invalid press_key modifiers/flags/code must not dispatch KeyboardEvents");

    // Option alias + whitespace trimming in modifiers[] + trimmed code override
    const optRes = injectedExecuteSteps([{ action: "press_key", key: "a", modifiers: [" Option "], code: " KeyA " }]);
    assert.equal(optRes.ok, true);
    assert.equal(events[0].altKey, true);
    assert.equal(events[0].code, "KeyA");
    assert.equal(events[0].key, "a");

    // Shift+letter uppercases single ASCII letter when no Ctrl/Alt/Meta is held (CDP parity)
    events.length = 0;
    const shiftRes = injectedExecuteSteps([{ action: "press_key", key: "a", shift: true }]);
    assert.equal(shiftRes.ok, true);
    assert.equal(events[0].key, "A");
    assert.equal(events[0].shiftKey, true);
  } finally {
    globalThis.window = prevWin;
    globalThis.document = prevDoc;
    globalThis.location = prevLoc;
  }
});

await testAsync("actions_cdp.js: drag and upload strictly validate numeric refs, selectors, and non-negative finite coords", async () => {
  const { dragEndpointSelector, handleDragStep, handleUploadStep } = await import("../extension/lib/actions_cdp.js");

  // 1. dragEndpointSelector rejects negative, fractional, NaN, Infinity numeric refs
  for (const badRef of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    const r = dragEndpointSelector({ from_ref: badRef }, "from_ref", "from_selector");
    assert.ok(r.error, `dragEndpointSelector must reject from_ref=${String(badRef)}`);
    assert.match(r.error, /non-negative integer/i);
  }
  assert.equal(dragEndpointSelector({ from_ref: 0 }, "from_ref", "from_selector").error, null);

  // 2. handleDragStep rejects negative, string, NaN, Infinity coords without touching chrome.scripting
  for (const badStep of [
    { action: "drag", from_x: -1, from_y: 20, to_x: 30, to_y: 40 },
    { action: "drag", from_x: 10, from_y: -0.5, to_x: 30, to_y: 40 },
    { action: "drag", from_x: 10, from_y: 20, to_x: -5, to_y: 40 },
    { action: "drag", from_x: 10, from_y: 20, to_x: 30, to_y: -1 },
    { action: "drag", from_x: "10", from_y: 20, to_x: 30, to_y: 40 },
    { action: "drag", from_x: 10, from_y: 20, to_x: Number.NaN, to_y: 40 },
    { action: "drag", from_x: 10, from_y: 20, to_x: 30, to_y: Number.POSITIVE_INFINITY },
  ]) {
    const { result } = await handleDragStep(1, badStep, 0);
    assert.equal(result.ok, false, `handleDragStep must reject ${JSON.stringify(badStep)}`);
    assert.match(result.error || "", /non-negative finite numeric/i);
  }

  // 3. handleUploadStep rejects negative/fractional/NaN numeric ref and non-string/blank selector
  for (const badRef of [-1, 2.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    const { result } = await handleUploadStep(1, { files: ["/tmp/a.txt"], ref: badRef }, 0);
    assert.equal(result.ok, false, `handleUploadStep must reject ref=${String(badRef)}`);
    assert.match(result.error || "", /non-negative integer/i);
  }
  for (const badSel of [123, true, "", "   "]) {
    const { result } = await handleUploadStep(1, { files: ["/tmp/a.txt"], selector: badSel }, 0);
    assert.equal(result.ok, false, `handleUploadStep must reject selector=${JSON.stringify(badSel)}`);
    assert.match(result.error || "", /upload 'selector' must be a non-empty string/i);
  }
});

await testAsync("actions.js: wait_for and navigate strictly validate condition strings and booleans", async () => {
  const { rpcAct } = await import("../extension/lib/actions.js");
  const prevChrome = globalThis.chrome;
  try {
    const fakeTab = { id: 819, url: "https://example.com/beta19", title: "Beta19", status: "complete" };
    let execCalls = 0;
    let updateCalls = 0;
    globalThis.chrome = {
      tabs: {
        get: async () => fakeTab,
        query: async () => [fakeTab],
        update: async (_id, info) => {
          updateCalls += 1;
          return { ...fakeTab, url: info.url };
        },
        onUpdated: { addListener: () => {}, removeListener: () => {} },
      },
      scripting: {
        executeScript: async () => {
          execCalls += 1;
          return [{ result: { matched: true, ready_state: "complete", url: fakeTab.url, title: fakeTab.title } }];
        },
      },
    };

    for (const [step, pattern] of [
      [{ action: "wait_for", selector: 123, text: "ok" }, /wait_for 'selector' must be a non-empty string/],
      [{ action: "wait_for", selector: "   ", text: "ok" }, /wait_for 'selector' must be a non-empty string/],
      [{ action: "wait_for", text: 42 }, /wait_for 'text' must be a non-empty string/],
      [{ action: "wait_for", text: "   " }, /wait_for 'text' must be a non-empty string/],
      [{ action: "wait_for", url_contains: true }, /wait_for 'url_contains' must be a non-empty string/],
      [{ action: "wait_for", url_not_contains: ["login"] }, /wait_for 'url_not_contains' must be a non-empty string/],
      [{ action: "wait_for", selector: "#ready", blocker_cleared: "true" }, /wait_for 'blocker_cleared' must be a boolean/],
      [{ action: "wait_for", blocker_cleared: 1 }, /wait_for 'blocker_cleared' must be a boolean/],
    ]) {
      const res = await rpcAct({ tab_id: 819, steps: [step] });
      assert.equal(res.ok, false, `wait_for must reject ${JSON.stringify(step)}`);
      assert.match(res.steps[0].error || "", pattern);
    }
    assert.equal(execCalls, 0, "invalid wait_for steps must fail fast before executeScript");

    for (const badWfl of ["false", 0, 1, {}]) {
      const res = await rpcAct({
        tab_id: 819,
        steps: [{ action: "navigate", url: "https://example.com/next", wait_for_load: badWfl }],
      });
      assert.equal(res.ok, false, `navigate must reject wait_for_load=${JSON.stringify(badWfl)}`);
      assert.match(res.steps[0].error || "", /navigate 'wait_for_load' must be a boolean/);
    }
    assert.equal(updateCalls, 0, "invalid navigate steps must fail fast before chrome.tabs.update");

    // Null optional fields remain accepted as defaults
    const okWait = await rpcAct({
      tab_id: 819,
      steps: [{ action: "wait_for", selector: null, url_contains: "/beta19", blocker_cleared: null }],
    });
    assert.equal(okWait.ok, true, `null optionals in wait_for should pass, got ${JSON.stringify(okWait)}`);

    const okNav = await rpcAct({
      tab_id: 819,
      steps: [{ action: "navigate", url: "about:blank", wait_for_load: null }],
    });
    assert.equal(okNav.ok, true, `null wait_for_load in navigate should pass, got ${JSON.stringify(okNav)}`);
    assert.equal(updateCalls, 1);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

await testAsync("actions_nav + actions.js: rpcAct strictly validates steps[], action, and stop_on_error fail-fast", async () => {
  const { validateActParams } = await import("../extension/lib/actions_nav.js");
  const { rpcAct } = await import("../extension/lib/actions.js");
  const prevChrome = globalThis.chrome;
  try {
    let tabGetCalls = 0;
    let execCalls = 0;
    const fakeTab = { id: 820, url: "https://example.com/beta20", title: "Beta20", status: "complete" };
    globalThis.chrome = {
      tabs: {
        get: async () => {
          tabGetCalls += 1;
          return fakeTab;
        },
        query: async () => {
          tabGetCalls += 1;
          return [fakeTab];
        },
        onUpdated: { addListener: () => {}, removeListener: () => {} },
      },
      scripting: {
        executeScript: async () => {
          execCalls += 1;
          return [{ result: { steps: [{ action: "click", ok: true }], url: fakeTab.url, title: fakeTab.title } }];
        },
      },
    };

    for (const [badParams, pattern] of [
      [null, /act params must be an object/],
      [["click"], /act params must be an object/],
      ["click", /act params must be an object/],
      [{ action: "click", stop_on_error: "false" }, /act 'stop_on_error' must be a boolean/],
      [{ action: "click", stop_on_error: 0 }, /act 'stop_on_error' must be a boolean/],
      [{ steps: [] }, /act 'steps' must be a non-empty array/],
      [{ steps: "click" }, /act 'steps' must be a non-empty array/],
      [{ steps: { action: "click" } }, /act 'steps' must be a non-empty array/],
      [{ steps: [{ action: "click" }, null] }, /act 'steps\[1\]' must be an object/],
      [{ steps: [{ action: "click" }, "click"] }, /act 'steps\[1\]' must be an object/],
      [{ steps: [{ action: "click" }, []] }, /act 'steps\[1\]' must be an object/],
      [{ steps: [{ action: "click" }, {}] }, /act 'steps\[1\]\.action' must be a non-empty string/],
      [{ steps: [{ action: "click" }, { action: "   " }] }, /act 'steps\[1\]\.action' must be a non-empty string/],
      [{ steps: [{ action: "click" }, { action: 123 }] }, /act 'steps\[1\]\.action' must be a non-empty string/],
      [{ steps: [{ action: "click" }, { action: "fill", stop_on_error: "false" }] }, /act 'steps\[1\]\.stop_on_error' must be a boolean/],
      [{}, /act 'action' must be a non-empty string/],
      [{ steps: null }, /act 'action' must be a non-empty string/],
      [{ action: "   " }, /act 'action' must be a non-empty string/],
      [{ action: 42 }, /act 'action' must be a non-empty string/],
    ]) {
      assert.throws(() => validateActParams(badParams), pattern);
      await assert.rejects(() => rpcAct(badParams), pattern);
    }

    assert.equal(tabGetCalls, 0, "invalid rpcAct params must fail fast before resolveTab");
    assert.equal(execCalls, 0, "invalid rpcAct params must fail fast before executeScript");

    const single = validateActParams({ action: "click", ref: 1, steps: null, stop_on_error: null });
    assert.equal(single.length, 1);
    assert.equal(single[0].action, "click");

    const batch = validateActParams({
      stop_on_error: false,
      steps: [
        { action: "fill", ref: 1, value: "hi" },
        { action: "click", ref: 2, stop_on_error: true },
      ],
    });
    assert.equal(batch.length, 2);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

await testAsync("inspect.js: rpcEval strictly validates params, fetch_url, method, body, and expression fail-fast", async () => {
  const { validateEvalParams, rpcEval } = await import("../extension/lib/inspect.js");
  const prevChrome = globalThis.chrome;
  try {
    let tabGetCalls = 0;
    let execCalls = 0;
    const fakeTab = { id: 821, url: "https://example.com/beta21", title: "Beta21", status: "complete" };
    globalThis.chrome = {
      tabs: {
        get: async () => {
          tabGetCalls += 1;
          return fakeTab;
        },
        query: async () => {
          tabGetCalls += 1;
          return [fakeTab];
        },
      },
      scripting: {
        executeScript: async () => {
          execCalls += 1;
          return [{ result: { ok: true, value: "Beta21" } }];
        },
      },
    };

    assert.throws(() => validateEvalParams(undefined), /eval params must be an object/);
    await assert.rejects(() => rpcEval(undefined), /eval requires a non-empty 'expression' or 'fetch_url'/);

    for (const [badParams, pattern] of [
      [null, /eval params must be an object/],
      [["1 + 1"], /eval params must be an object/],
      ["1 + 1", /eval params must be an object/],
      [{ fetch_url: "" }, /eval 'fetch_url' must be a non-empty string/],
      [{ fetch_url: "   " }, /eval 'fetch_url' must be a non-empty string/],
      [{ fetch_url: 123 }, /eval 'fetch_url' must be a non-empty string/],
      [{ fetch_url: "https://example.com/api", method: "" }, /eval 'method' must be a non-empty string/],
      [{ fetch_url: "https://example.com/api", method: "   " }, /eval 'method' must be a non-empty string/],
      [{ fetch_url: "https://example.com/api", method: 42 }, /eval 'method' must be a non-empty string/],
      [{ fetch_url: "https://example.com/api", body: { a: 1 } }, /eval 'body' must be a string/],
      [{ fetch_url: "https://example.com/api", body: 123 }, /eval 'body' must be a string/],
      [{}, /eval requires a non-empty 'expression' or 'fetch_url'/],
      [{ fetch_url: null, expression: null }, /eval requires a non-empty 'expression' or 'fetch_url'/],
      [{ expression: "" }, /eval 'expression' must be a non-empty string/],
      [{ expression: "   \n\t  " }, /eval 'expression' must be a non-empty string/],
      [{ expression: 123 }, /eval 'expression' must be a non-empty string/],
    ]) {
      assert.throws(() => validateEvalParams(badParams), pattern);
      await assert.rejects(() => rpcEval(badParams), pattern);
    }

    assert.equal(tabGetCalls, 0, "invalid rpcEval params must fail fast before resolveTab");
    assert.equal(execCalls, 0, "invalid rpcEval params must fail fast before executeScript");

    assert.deepEqual(
      validateEvalParams({ fetch_url: "  https://example.com/api  ", method: null, body: null }),
      { kind: "fetch", url: "https://example.com/api", method: "GET", body: null }
    );
    assert.deepEqual(
      validateEvalParams({ fetch_url: "https://example.com/api", method: " POST ", body: "" }),
      { kind: "fetch", url: "https://example.com/api", method: "POST", body: "" }
    );
    assert.deepEqual(
      validateEvalParams({ fetch_url: null, expression: "  document.title  " }),
      { kind: "expression", expression: "  document.title  " }
    );
  } finally {
    globalThis.chrome = prevChrome;
  }
});

await testAsync("snapshot.js: rpcSnapshot strictly validates params fail-fast before resolveTab", async () => {
  const { validateSnapshotParams, rpcSnapshot } = await import("../extension/lib/snapshot.js");
  const prevChrome = globalThis.chrome;
  try {
    let tabGetCalls = 0;
    let execCalls = 0;
    const fakeTab = { id: 822, windowId: 1, active: true, url: "https://example.com/beta22", title: "Beta22", status: "complete" };
    globalThis.chrome = {
      tabs: {
        get: async () => {
          tabGetCalls += 1;
          return fakeTab;
        },
        query: async () => {
          tabGetCalls += 1;
          return [fakeTab];
        },
      },
      scripting: {
        executeScript: async () => {
          execCalls += 1;
          return [{ frameId: 0, result: { url: fakeTab.url, title: fakeTab.title, rows: [], blockers: [] } }];
        },
      },
    };

    assert.throws(() => validateSnapshotParams(undefined), /snapshot params must be an object/);
    for (const [badParams, pattern] of [
      [null, /snapshot params must be an object/],
      [["semantic"], /snapshot params must be an object/],
      ["semantic", /snapshot params must be an object/],
      [{ mode: "screenshot" }, /snapshot 'mode' must be 'semantic', 'hybrid', or 'visual'/],
      [{ mode: "" }, /snapshot 'mode' must be 'semantic', 'hybrid', or 'visual'/],
      [{ mode: 42 }, /snapshot 'mode' must be 'semantic', 'hybrid', or 'visual'/],
      [{ screenshot_format: "png" }, /snapshot 'screenshot_format' must be 'jpeg' or 'webp'/],
      [{ screenshot_format: 123 }, /snapshot 'screenshot_format' must be 'jpeg' or 'webp'/],
      [{ since: "yesterday" }, /snapshot 'since' must be 'latest'/],
      [{ since: "" }, /snapshot 'since' must be 'latest'/],
      [{ since: true }, /snapshot 'since' must be 'latest'/],
      [{ max_elements: 0 }, /snapshot 'max_elements' must be an integer between 1 and 5000/],
      [{ max_elements: -5 }, /snapshot 'max_elements' must be an integer between 1 and 5000/],
      [{ max_elements: 5001 }, /snapshot 'max_elements' must be an integer between 1 and 5000/],
      [{ max_elements: 12.5 }, /snapshot 'max_elements' must be an integer between 1 and 5000/],
      [{ max_elements: "150" }, /snapshot 'max_elements' must be an integer between 1 and 5000/],
      [{ query: 123 }, /snapshot 'query' must be a string/],
      [{ query: [] }, /snapshot 'query' must be a string/],
      [{ root_ref: "" }, /snapshot 'root_ref' must be a positive integer or non-empty string/],
      [{ root_ref: "   " }, /snapshot 'root_ref' must be a positive integer or non-empty string/],
      [{ root_ref: 0 }, /snapshot 'root_ref' must be a positive integer or non-empty string/],
      [{ root_ref: -2 }, /snapshot 'root_ref' must be a positive integer or non-empty string/],
      [{ root_ref: 1.5 }, /snapshot 'root_ref' must be a positive integer or non-empty string/],
      [{ root_ref: true }, /snapshot 'root_ref' must be a positive integer or non-empty string/],
      [{ viewport_only: "true" }, /snapshot 'viewport_only' must be a boolean/],
      [{ interactive_only: 1 }, /snapshot 'interactive_only' must be a boolean/],
      [{ include_screenshot: "yes" }, /snapshot 'include_screenshot' must be a boolean/],
      [{ include_frames: 0 }, /snapshot 'include_frames' must be a boolean/],
      [{ allow_activate: "true" }, /snapshot 'allow_activate' must be a boolean/],
      [{ annotate: 1 }, /snapshot 'annotate' must be a boolean/],
      [{ quality: 0 }, /snapshot 'quality' must be an integer between 1 and 100/],
      [{ quality: 101 }, /snapshot 'quality' must be an integer between 1 and 100/],
      [{ quality: "55" }, /snapshot 'quality' must be an integer between 1 and 100/],
      [{ screenshot_quality: 150 }, /snapshot 'screenshot_quality' must be an integer between 1 and 100/],
      [{ screenshot_quality: false }, /snapshot 'screenshot_quality' must be an integer between 1 and 100/],
    ]) {
      assert.throws(() => validateSnapshotParams(badParams), pattern);
      await assert.rejects(() => rpcSnapshot(badParams), pattern);
    }

    assert.equal(tabGetCalls, 0, "invalid rpcSnapshot params must fail fast before resolveTab");
    assert.equal(execCalls, 0, "invalid rpcSnapshot params must fail fast before executeScript");

    assert.deepEqual(
      validateSnapshotParams({
        mode: null,
        screenshot_format: null,
        since: null,
        max_elements: null,
        query: null,
        root_ref: null,
        viewport_only: null,
        interactive_only: null,
        include_screenshot: null,
        include_frames: null,
        allow_activate: null,
        annotate: null,
        quality: null,
        screenshot_quality: null,
      }),
      {
        mode: "semantic",
        screenshotFormat: "jpeg",
        diffMode: false,
        maxElements: 120,
        query: "",
        rootRef: null,
        viewportOnly: false,
        interactiveOnly: false,
        includeScreenshot: false,
        includeFrames: true,
        allowActivate: false,
        annotate: false,
        quality: 55,
      }
    );

    assert.deepEqual(
      validateSnapshotParams({
        mode: " HYBRID ",
        screenshot_format: " WEBP ",
        since: " LATEST ",
        max_elements: 80,
        query: "Checkout",
        root_ref: 42,
        viewport_only: true,
        interactive_only: true,
        include_screenshot: true,
        include_frames: false,
        allow_activate: true,
        annotate: true,
        quality: 5,
      }),
      {
        mode: "hybrid",
        screenshotFormat: "webp",
        diffMode: true,
        maxElements: 80,
        query: "Checkout",
        rootRef: "42",
        viewportOnly: true,
        interactiveOnly: true,
        includeScreenshot: true,
        includeFrames: false,
        allowActivate: true,
        annotate: true,
        quality: 20,
      }
    );

    const aliasValid = validateSnapshotParams({
      mode: "visual",
      root_ref: "  f2:7  ",
      screenshot_quality: 100,
    });
    assert.equal(aliasValid.mode, "visual");
    assert.equal(aliasValid.rootRef, "f2:7");
    assert.equal(aliasValid.quality, 95);
    assert.equal(aliasValid.includeFrames, false);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

await testAsync("inspect.js: rpcInspect strictly validates params fail-fast before resolveTab", async () => {
  const { rpcInspect, validateInspectParams } = await import("../extension/lib/inspect.js");
  assert.equal(typeof validateInspectParams, "function");

  const prevChrome = globalThis.chrome;
  let tabGetCalls = 0;
  let execCalls = 0;
  let debuggerCalls = 0;
  globalThis.chrome = {
    tabs: {
      get: async () => {
        tabGetCalls += 1;
        return { id: 1, windowId: 1, url: "https://example.com", title: "Example" };
      },
      query: async () => {
        tabGetCalls += 1;
        return [{ id: 1, windowId: 1, url: "https://example.com", title: "Example" }];
      },
    },
    scripting: {
      executeScript: async () => {
        execCalls += 1;
        return [{ result: { ok: true } }];
      },
    },
    debugger: {
      attach: async () => {
        debuggerCalls += 1;
      },
      sendCommand: async () => {
        debuggerCalls += 1;
        return {};
      },
    },
    cookies: {
      getAll: async () => [],
    },
  };

  try {
    assert.throws(() => validateInspectParams(null), /inspect params must be an object/);
    assert.throws(() => validateInspectParams([]), /inspect params must be an object/);
    assert.throws(() => validateInspectParams("text"), /inspect params must be an object/);
    assert.throws(() => validateInspectParams(42), /inspect params must be an object/);
    await assert.rejects(() => rpcInspect(null), /inspect params must be an object/);
    await assert.rejects(() => rpcInspect([]), /inspect params must be an object/);

    for (const [badParams, pattern] of [
      [{ mode: "" }, /inspect 'mode' must be a non-empty string/],
      [{ mode: "   " }, /inspect 'mode' must be a non-empty string/],
      [{ mode: 123 }, /inspect 'mode' must be a non-empty string/],
      [{ mode: "bogus", bypass_sw: true }, /Unsupported inspect mode: bogus/],
      [{ mode: "console", bypass_sw: true }, /Unsupported inspect mode: console/],
      [{ bypass_sw: "true" }, /inspect 'bypass_sw' must be a boolean/],
      [{ bypass_sw: 1 }, /inspect 'bypass_sw' must be a boolean/],
      [{ all: "true" }, /inspect 'all' must be a boolean/],
      [{ all: 1 }, /inspect 'all' must be a boolean/],
      [{ max_chars: 0 }, /inspect 'max_chars' must be an integer between 1 and 1000000/],
      [{ max_chars: -5 }, /inspect 'max_chars' must be an integer between 1 and 1000000/],
      [{ max_chars: 1_000_001 }, /inspect 'max_chars' must be an integer between 1 and 1000000/],
      [{ max_chars: 12.5 }, /inspect 'max_chars' must be an integer between 1 and 1000000/],
      [{ max_chars: "24000" }, /inspect 'max_chars' must be an integer between 1 and 1000000/],
      [{ filter: 123 }, /inspect 'filter' must be a string/],
      [{ domain: ["example.com"] }, /inspect 'domain' must be a string/],
      [{ url: 99 }, /inspect 'url' must be a string/],
    ]) {
      assert.throws(() => validateInspectParams(badParams), pattern);
      await assert.rejects(() => rpcInspect(badParams), pattern);
    }

    assert.equal(tabGetCalls, 0, "invalid rpcInspect params must fail fast before resolveTab");
    assert.equal(execCalls, 0, "invalid rpcInspect params must fail fast before executeScript");
    assert.equal(debuggerCalls, 0, "invalid rpcInspect params must fail fast before applyBypassServiceWorker");

    assert.deepEqual(
      validateInspectParams({
        mode: null,
        bypass_sw: null,
        all: null,
        max_chars: null,
        filter: null,
        domain: null,
        url: null,
      }),
      {
        mode: "text",
        bypassSw: false,
        all: false,
        maxChars: 24_000,
        filter: "",
        domain: "",
        url: "",
      }
    );

    assert.deepEqual(
      validateInspectParams({
        mode: "  YOUTUBE_TRANSCRIPT  ",
        bypass_sw: true,
        all: true,
        max_chars: 12_000,
        filter: "  ES  ",
        domain: "  example.com  ",
        url: "  https://example.com/a  ",
      }),
      {
        mode: "youtube_transcript",
        bypassSw: true,
        all: true,
        maxChars: 12_000,
        filter: "es",
        domain: "example.com",
        url: "https://example.com/a",
      }
    );
  } finally {
    globalThis.chrome = prevChrome;
  }
});

await testAsync("tabs.js: rpcTabs strictly validates params fail-fast before Chrome tab/window APIs", async () => {
  const tabsMod = await import("../extension/lib/tabs.js");
  const { validateTabsParams } = tabsMod;
  assert.equal(typeof validateTabsParams, "function", "validateTabsParams must be exported");

  const prevChrome = globalThis.chrome;
  let tabApiCalls = 0;
  let winApiCalls = 0;
  globalThis.chrome = {
    tabs: {
      query: async () => {
        tabApiCalls += 1;
        return [{ id: 1, windowId: 1, url: "https://example.com", title: "Example" }];
      },
      get: async () => {
        tabApiCalls += 1;
        return { id: 1, windowId: 1, url: "https://example.com", title: "Example" };
      },
      create: async () => {
        tabApiCalls += 1;
        return { id: 2, windowId: 1, url: "about:blank", title: "" };
      },
      update: async () => {
        tabApiCalls += 1;
        return { id: 1, windowId: 1, url: "https://example.com", title: "Example" };
      },
      remove: async () => {
        tabApiCalls += 1;
      },
    },
    windows: {
      get: async () => {
        winApiCalls += 1;
        return { id: 1 };
      },
      create: async () => {
        winApiCalls += 1;
        return { id: 2, tabs: [{ id: 2, windowId: 2, url: "about:blank" }] };
      },
      update: async () => {
        winApiCalls += 1;
        return { id: 1 };
      },
    },
  };

  try {
    for (const nonObj of [null, [], "list", 42, true]) {
      assert.throws(() => validateTabsParams(nonObj), /tabs params must be an object/);
      await assert.rejects(() => rpcTabs(nonObj), /tabs params must be an object/);
    }

    for (const [badParams, pattern] of [
      [{ action: "" }, /tabs 'action' must be a non-empty string/],
      [{ action: "   " }, /tabs 'action' must be a non-empty string/],
      [{ action: 123 }, /tabs 'action' must be a non-empty string/],
      [{ action: "bogus" }, /Unsupported tabs action: bogus/],
      [{ visibility: "popup" }, /unknown visibility 'popup'; use headless, background, or visible/],
      [{ visibility: true }, /visibility must be a string; use headless, background, or visible/],
      [{ wait_for_load: "true" }, /tabs 'wait_for_load' must be a boolean/],
      [{ force: 1 }, /tabs 'force' must be a boolean/],
      [{ focused: "yes" }, /tabs 'focused' must be a boolean/],
      [{ all: "true" }, /tabs 'all' must be a boolean/],
      [{ active: 1 }, /tabs 'active' must be a boolean/],
      [{ isolated_window: "true" }, /tabs 'isolated_window' must be a boolean/],
      [{ current_window: 0 }, /tabs 'current_window' must be a boolean/],
      [{ limit: -1 }, /tabs 'limit' must be an integer between 0 and 5000/],
      [{ limit: 5001 }, /tabs 'limit' must be an integer between 0 and 5000/],
      [{ limit: 12.5 }, /tabs 'limit' must be an integer between 0 and 5000/],
      [{ limit: "10" }, /tabs 'limit' must be an integer between 0 and 5000/],
      [{ wait_ms: -5 }, /tabs 'wait_ms' must be an integer between 0 and 300000/],
      [{ wait_ms: 300_001 }, /tabs 'wait_ms' must be an integer between 0 and 300000/],
      [{ wait_ms: 1.5 }, /tabs 'wait_ms' must be an integer between 0 and 300000/],
      [{ wait_ms: "1000" }, /tabs 'wait_ms' must be an integer between 0 and 300000/],
      [{ window_id: -1 }, /tabs 'window_id' must be a non-negative integer/],
      [{ window_id: 1.2 }, /tabs 'window_id' must be a non-negative integer/],
      [{ window_id: "1" }, /tabs 'window_id' must be a non-negative integer/],
      [{ filter: 123 }, /tabs 'filter' must be a string/],
      [{ query: ["a"] }, /tabs 'query' must be a string/],
      [{ expected_url: 42 }, /tabs 'expected_url' must be a string/],
      [{ expected_title: true }, /tabs 'expected_title' must be a string/],
      [{ url: 99 }, /tabs 'url' must be a string/],
      [{ agent_id: 7 }, /tabs 'agent_id' must be a string/],
      [{ tab_id: "" }, /tabs 'tab_id' must be a non-empty string or non-negative integer/],
      [{ tab_id: "   " }, /tabs 'tab_id' must be a non-empty string or non-negative integer/],
      [{ tab_id: -1 }, /tabs 'tab_id' must be a non-empty string or non-negative integer/],
      [{ tab_id: 1.5 }, /tabs 'tab_id' must be a non-empty string or non-negative integer/],
      [{ tab_id: true }, /tabs 'tab_id' must be a non-empty string or non-negative integer/],
      [{ action: "navigate" }, /tabs navigate requires 'url'/],
      [{ action: "navigate", url: "   " }, /tabs navigate requires 'url'/],
    ]) {
      assert.throws(() => validateTabsParams(badParams), pattern);
      await assert.rejects(() => rpcTabs(badParams), pattern);
    }

    assert.equal(tabApiCalls, 0, "invalid rpcTabs params must fail fast before chrome.tabs APIs");
    assert.equal(winApiCalls, 0, "invalid rpcTabs params must fail fast before chrome.windows APIs");

    assert.deepEqual(validateTabsParams({}), {
      action: "list",
      visibility: "",
      limit: 50,
      waitForLoad: true,
      waitMs: 10_000,
      windowId: null,
      force: false,
      focused: null,
      all: false,
      active: null,
      isolatedWindow: false,
      currentWindow: false,
      filter: "",
      query: "",
      expectedUrl: "",
      expectedTitle: "",
      url: "",
      agentId: null,
      tabId: null,
    });

    assert.deepEqual(
      validateTabsParams({
        action: "  NAVIGATE  ",
        url: "  https://example.com/a  ",
        visibility: "  VISIBLE ",
        limit: 0,
        wait_ms: 5000,
        window_id: 7,
        wait_for_load: false,
        force: true,
        focused: true,
        all: false,
        active: true,
        isolated_window: true,
        current_window: false,
        filter: "  docs  ",
        query: "  plan  ",
        expected_url: "  example.com  ",
        expected_title: "  Home  ",
        agent_id: "  agent-1  ",
        tab_id: 42,
      }),
      {
        action: "navigate",
        visibility: "visible",
        limit: 0,
        waitForLoad: false,
        waitMs: 5000,
        windowId: 7,
        force: true,
        focused: true,
        all: false,
        active: true,
        isolatedWindow: true,
        currentWindow: false,
        filter: "docs",
        query: "plan",
        expectedUrl: "example.com",
        expectedTitle: "Home",
        url: "https://example.com/a",
        agentId: "agent-1",
        tabId: "42",
      }
    );
  } finally {
    globalThis.chrome = prevChrome;
  }
});

await testAsync("actions_nav + actions.js: rpcAct strictly validates action enum, observe, tab_id, agent_id, and force fail-fast", async () => {
  const { validateActParams } = await import("../extension/lib/actions_nav.js");
  const { rpcAct } = await import("../extension/lib/actions.js");
  const prevChrome = globalThis.chrome;
  let tabApiCalls = 0;
  let execCalls = 0;

  globalThis.chrome = {
    tabs: {
      get: async () => {
        tabApiCalls += 1;
        return { id: 1, windowId: 1, url: "https://example.com", title: "Example" };
      },
      query: async () => {
        tabApiCalls += 1;
        return [{ id: 1, windowId: 1, active: true, url: "https://example.com", title: "Example" }];
      },
    },
    scripting: {
      executeScript: async () => {
        execCalls += 1;
        return [{ result: { ok: true, steps: [] } }];
      },
    },
  };

  try {
    const invalidCases = [
      [{ action: "bogus" }, /act 'action' is unsupported:/],
      [{ action: "submit" }, /act 'action' is unsupported:/],
      [{ action: "ask_user" }, /act 'action' is unsupported:/],
      [{ steps: [{ action: "click", ref: 1 }, { action: "bogus" }] }, /act 'steps\[1\]\.action' is unsupported:/],
      [{ steps: [{ action: "click", ref: 1 }, { action: "ask_user" }] }, /act 'steps\[1\]\.action' is unsupported:/],
      [{ action: "click", observe: "" }, /act 'observe' must be a boolean or one of: diff, semantic, hybrid/],
      [{ action: "click", observe: "   " }, /act 'observe' must be a boolean or one of: diff, semantic, hybrid/],
      [{ action: "click", observe: "visual" }, /act 'observe' must be a boolean or one of: diff, semantic, hybrid/],
      [{ action: "click", observe: 123 }, /act 'observe' must be a boolean or one of: diff, semantic, hybrid/],
      [{ action: "click", observe: [] }, /act 'observe' must be a boolean or one of: diff, semantic, hybrid/],
      [{ action: "click", observe: {} }, /act 'observe' must be a boolean or one of: diff, semantic, hybrid/],
      [{ action: "click", tab_id: "" }, /act 'tab_id' must be a non-empty string or non-negative integer/],
      [{ action: "click", tab_id: "   " }, /act 'tab_id' must be a non-empty string or non-negative integer/],
      [{ action: "click", tab_id: -1 }, /act 'tab_id' must be a non-empty string or non-negative integer/],
      [{ action: "click", tab_id: 1.5 }, /act 'tab_id' must be a non-empty string or non-negative integer/],
      [{ action: "click", tab_id: true }, /act 'tab_id' must be a non-empty string or non-negative integer/],
      [{ action: "click", tab_id: [] }, /act 'tab_id' must be a non-empty string or non-negative integer/],
      [{ action: "click", agent_id: 42 }, /act 'agent_id' must be a string/],
      [{ action: "click", agent_id: true }, /act 'agent_id' must be a string/],
      [{ action: "click", agent_id: {} }, /act 'agent_id' must be a string/],
      [{ action: "click", force: "true" }, /act 'force' must be a boolean/],
      [{ action: "click", force: 1 }, /act 'force' must be a boolean/],
      [{ steps: [{ action: "click", ref: 1 }, { action: "hover", ref: 2, force: "yes" }] }, /act 'steps\[1\]\.force' must be a boolean/],
      [{ steps: [{ action: "click", ref: 1 }, { action: "hover", ref: 2, force: 0 }] }, /act 'steps\[1\]\.force' must be a boolean/],
    ];

    for (const [badParams, pattern] of invalidCases) {
      assert.throws(() => validateActParams(badParams), pattern);
      await assert.rejects(() => rpcAct(badParams), pattern);
    }

    assert.equal(tabApiCalls, 0, "invalid rpcAct params must fail fast before resolveTab");
    assert.equal(execCalls, 0, "invalid rpcAct params must fail fast before executeScript");

    const rawSingle = {
      action: "  CLICK ",
      observe: " HYBRID ",
      tab_id: 42,
      agent_id: "agent-1",
      force: true,
    };
    const normSingle = validateActParams(rawSingle);
    assert.equal(normSingle.length, 1);
    assert.equal(normSingle[0].action, "click");
    assert.equal(rawSingle.action, "  CLICK ", "validateActParams must not mutate caller input");

    const normBatch = validateActParams({
      observe: false,
      tab_id: " tab-9 ",
      steps: [
        { action: " Navigate ", url: "https://example.com" },
        { action: "WAIT_FOR", selector: "#done", force: false },
      ],
    });
    assert.equal(normBatch[0].action, "navigate");
    assert.equal(normBatch[1].action, "wait_for");
  } finally {
    globalThis.chrome = prevChrome;
  }
});

await testAsync("inspect.js + snapshot.js: rpcInspect, rpcEval, and rpcSnapshot validate tab_id and agent_id fail-fast", async () => {
  const { validateInspectParams, rpcInspect, validateEvalParams, rpcEval } = await import(
    "../extension/lib/inspect.js"
  );
  const { validateSnapshotParams, rpcSnapshot } = await import("../extension/lib/snapshot.js");
  const prevChrome = globalThis.chrome;
  let tabApiCalls = 0;
  let execCalls = 0;

  globalThis.chrome = {
    tabs: {
      get: async () => {
        tabApiCalls += 1;
        return { id: 1, windowId: 1, url: "https://example.com", title: "Example" };
      },
      query: async () => {
        tabApiCalls += 1;
        return [{ id: 1, windowId: 1, active: true, url: "https://example.com", title: "Example" }];
      },
    },
    scripting: {
      executeScript: async () => {
        execCalls += 1;
        return [{ result: { ok: true } }];
      },
    },
  };

  try {
    const badTabs = ["", "   ", -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, true, [], {}];
    const badAgents = [42, true, [], {}];

    for (const badTab of badTabs) {
      assert.throws(
        () => validateInspectParams({ mode: "text", tab_id: badTab }),
        /inspect 'tab_id' must be a non-empty string or non-negative integer/
      );
      await assert.rejects(
        () => rpcInspect({ mode: "text", tab_id: badTab }),
        /inspect 'tab_id' must be a non-empty string or non-negative integer/
      );
      assert.throws(
        () => validateEvalParams({ expression: "1 + 1", tab_id: badTab }),
        /eval 'tab_id' must be a non-empty string or non-negative integer/
      );
      await assert.rejects(
        () => rpcEval({ expression: "1 + 1", tab_id: badTab }),
        /eval 'tab_id' must be a non-empty string or non-negative integer/
      );
      assert.throws(
        () => validateSnapshotParams({ mode: "semantic", tab_id: badTab }),
        /snapshot 'tab_id' must be a non-empty string or non-negative integer/
      );
      await assert.rejects(
        () => rpcSnapshot({ mode: "semantic", tab_id: badTab }),
        /snapshot 'tab_id' must be a non-empty string or non-negative integer/
      );
    }

    for (const badAgent of badAgents) {
      assert.throws(
        () => validateInspectParams({ mode: "text", agent_id: badAgent }),
        /inspect 'agent_id' must be a string/
      );
      await assert.rejects(
        () => rpcInspect({ mode: "text", agent_id: badAgent }),
        /inspect 'agent_id' must be a string/
      );
      assert.throws(
        () => validateEvalParams({ expression: "1 + 1", agent_id: badAgent }),
        /eval 'agent_id' must be a string/
      );
      await assert.rejects(
        () => rpcEval({ expression: "1 + 1", agent_id: badAgent }),
        /eval 'agent_id' must be a string/
      );
      assert.throws(
        () => validateSnapshotParams({ mode: "semantic", agent_id: badAgent }),
        /snapshot 'agent_id' must be a string/
      );
      await assert.rejects(
        () => rpcSnapshot({ mode: "semantic", agent_id: badAgent }),
        /snapshot 'agent_id' must be a string/
      );
    }

    assert.equal(tabApiCalls, 0, "invalid tab_id/agent_id must fail fast before resolveTab");
    assert.equal(execCalls, 0, "invalid tab_id/agent_id must fail fast before executeScript");

    for (const validTab of [null, undefined, 0, 42, " tab-7 "]) {
      assert.doesNotThrow(() =>
        validateInspectParams({ mode: "text", tab_id: validTab, agent_id: "agent-1" })
      );
      assert.doesNotThrow(() =>
        validateEvalParams({ expression: "1 + 1", tab_id: validTab, agent_id: null })
      );
      assert.doesNotThrow(() =>
        validateSnapshotParams({ mode: "semantic", tab_id: validTab, agent_id: undefined })
      );
    }

    // Pin intentional agent_id parity with browser_tabs / browser_act (empty/whitespace strings accepted)
    for (const okAgent of ["", "   "]) {
      assert.doesNotThrow(() => validateInspectParams({ mode: "text", agent_id: okAgent }));
      assert.doesNotThrow(() => validateEvalParams({ expression: "1 + 1", agent_id: okAgent }));
      assert.doesNotThrow(() => validateSnapshotParams({ mode: "semantic", agent_id: okAgent }));
    }

    // Verify resolveTab handles numeric and whitespace-trimmed numeric tab_id consistently
    const { resolveTab } = await import("../extension/lib/tabs.js");
    const requestedTabIds = [];
    globalThis.chrome.tabs.get = async (id) => {
      requestedTabIds.push(id);
      return { id, windowId: 1, url: "https://example.com", title: "Example" };
    };
    const resolvedNum = await resolveTab({ tab_id: 42 });
    const resolvedTrimmed = await resolveTab({ tab_id: " 42 " });
    assert.equal(resolvedNum.id, 42);
    assert.equal(resolvedTrimmed.id, 42);
    assert.deepEqual(requestedTabIds, [42, 42]);
  } finally {
    globalThis.chrome = prevChrome;
  }
});

await testAsync("state.js + all 5 browser RPCs: validate transport and profile fail-fast", async () => {
  const { validateTabsParams, rpcTabs } = await import("../extension/lib/tabs.js");
  const { validateActParams } = await import("../extension/lib/actions_nav.js");
  const { rpcAct } = await import("../extension/lib/actions.js");
  const { validateInspectParams, rpcInspect, validateEvalParams, rpcEval } = await import(
    "../extension/lib/inspect.js"
  );
  const { validateSnapshotParams, rpcSnapshot } = await import("../extension/lib/snapshot.js");
  const prevChrome = globalThis.chrome;
  let apiCalls = 0;

  globalThis.chrome = {
    tabs: {
      get: async () => {
        apiCalls += 1;
        return { id: 1, windowId: 1, url: "https://example.com", title: "Example" };
      },
      query: async () => {
        apiCalls += 1;
        return [{ id: 1, windowId: 1, active: true, url: "https://example.com", title: "Example" }];
      },
    },
    scripting: {
      executeScript: async () => {
        apiCalls += 1;
        return [{ result: { ok: true } }];
      },
    },
  };

  try {
    const badTransports = ["", "   ", "ext", "ws", 123, true, [], {}];
    const badProfiles = ["", "   ", "admin", "guest", 123, false, [], {}];

    for (const badT of badTransports) {
      assert.throws(
        () => validateTabsParams({ action: "list", transport: badT }),
        /tabs 'transport' must be one of: auto, extension, cdp/
      );
      await assert.rejects(
        () => rpcTabs({ action: "list", transport: badT }),
        /tabs 'transport' must be one of: auto, extension, cdp/
      );
      assert.throws(
        () => validateActParams({ action: "click", ref: 1, transport: badT }),
        /act 'transport' must be one of: auto, extension, cdp/
      );
      await assert.rejects(
        () => rpcAct({ action: "click", ref: 1, transport: badT }),
        /act 'transport' must be one of: auto, extension, cdp/
      );
      assert.throws(
        () => validateEvalParams({ expression: "1+1", transport: badT }),
        /eval 'transport' must be one of: auto, extension, cdp/
      );
      await assert.rejects(
        () => rpcEval({ expression: "1+1", transport: badT }),
        /eval 'transport' must be one of: auto, extension, cdp/
      );
      assert.throws(
        () => validateInspectParams({ mode: "text", transport: badT }),
        /inspect 'transport' must be one of: auto, extension, cdp/
      );
      await assert.rejects(
        () => rpcInspect({ mode: "text", transport: badT }),
        /inspect 'transport' must be one of: auto, extension, cdp/
      );
      assert.throws(
        () => validateSnapshotParams({ mode: "semantic", transport: badT }),
        /snapshot 'transport' must be one of: auto, extension, cdp/
      );
      await assert.rejects(
        () => rpcSnapshot({ mode: "semantic", transport: badT }),
        /snapshot 'transport' must be one of: auto, extension, cdp/
      );
    }

    for (const badP of badProfiles) {
      assert.throws(
        () => validateTabsParams({ action: "list", profile: badP }),
        /tabs 'profile' must be one of: auto, user, agent/
      );
      await assert.rejects(
        () => rpcTabs({ action: "list", profile: badP }),
        /tabs 'profile' must be one of: auto, user, agent/
      );
      assert.throws(
        () => validateActParams({ action: "click", ref: 1, profile: badP }),
        /act 'profile' must be one of: auto, user, agent/
      );
      await assert.rejects(
        () => rpcAct({ action: "click", ref: 1, profile: badP }),
        /act 'profile' must be one of: auto, user, agent/
      );
      assert.throws(
        () => validateEvalParams({ expression: "1+1", profile: badP }),
        /eval 'profile' must be one of: auto, user, agent/
      );
      await assert.rejects(
        () => rpcEval({ expression: "1+1", profile: badP }),
        /eval 'profile' must be one of: auto, user, agent/
      );
      assert.throws(
        () => validateInspectParams({ mode: "text", profile: badP }),
        /inspect 'profile' must be one of: auto, user, agent/
      );
      await assert.rejects(
        () => rpcInspect({ mode: "text", profile: badP }),
        /inspect 'profile' must be one of: auto, user, agent/
      );
      assert.throws(
        () => validateSnapshotParams({ mode: "semantic", profile: badP }),
        /snapshot 'profile' must be one of: auto, user, agent/
      );
      await assert.rejects(
        () => rpcSnapshot({ mode: "semantic", profile: badP }),
        /snapshot 'profile' must be one of: auto, user, agent/
      );
    }

    assert.equal(apiCalls, 0, "invalid transport/profile must fail fast before any Chrome API call");

    for (const okT of [undefined, null, "auto", " AUTO ", "extension", "Extension", "cdp", " CDP "]) {
      for (const okP of [undefined, null, "auto", " AUTO ", "user", "User", "agent", " AGENT "]) {
        assert.doesNotThrow(() => validateTabsParams({ action: "list", transport: okT, profile: okP }));
        assert.doesNotThrow(() => validateActParams({ action: "click", ref: 1, transport: okT, profile: okP }));
        assert.doesNotThrow(() => validateEvalParams({ expression: "1+1", transport: okT, profile: okP }));
        assert.doesNotThrow(() => validateInspectParams({ mode: "text", transport: okT, profile: okP }));
        assert.doesNotThrow(() => validateSnapshotParams({ mode: "semantic", transport: okT, profile: okP }));
      }
    }
  } finally {
    globalThis.chrome = prevChrome;
  }
});

await testAsync("findBestNormalWindowId logs ignored error and fails closed when windows.getAll rejects", async () => {
  const prevChrome = globalThis.chrome;
  const prevDebug = console.debug;
  const debugLogs = [];
  console.debug = (...args) => debugLogs.push(args.join(" "));
  globalThis.chrome = {
    windows: {
      getAll: async () => {
        throw new Error("synthetic windows.getAll failure");
      },
    },
  };
  try {
    const winId = await findBestNormalWindowId();
    assert.equal(winId, null, "must fail closed to null on windows.getAll rejection");
    assert.ok(
      debugLogs.some((line) => line.includes("ignored (tabs.findBestNormalWindow)")),
      `expected logIgnored(tabs.findBestNormalWindow), got: ${JSON.stringify(debugLogs)}`
    );
  } finally {
    console.debug = prevDebug;
    globalThis.chrome = prevChrome;
  }
});

await testAsync("ensureAgentWindow logs ignored error when minimized creation rejects and falls back with incognito:false", async () => {
  const prevChrome = globalThis.chrome;
  const prevDebug = console.debug;
  const debugLogs = [];
  const createCalls = [];
  console.debug = (...args) => debugLogs.push(args.join(" "));
  globalThis.chrome = {
    storage: {
      session: {
        set: async () => {},
      },
    },
    windows: {
      create: async (opts) => {
        createCalls.push(opts);
        if (opts.state === "minimized") {
          throw new Error("minimized state unsupported");
        }
        return { id: 707, tabs: [{ id: 808, windowId: 707, url: opts.url }] };
      },
    },
  };
  try {
    const res = await ensureAgentWindow("agent-log-ignored-test", "https://example.com");
    assert.equal(res.windowId, 707);
    assert.equal(res.created, true);
    assert.equal(createCalls.length, 2);
    assert.equal(createCalls[0].incognito, false);
    assert.equal(createCalls[1].incognito, false);
    assert.ok(
      debugLogs.some((line) => line.includes("ignored (tabs.ensureAgentWindowMinimized)")),
      `expected logIgnored(tabs.ensureAgentWindowMinimized), got: ${JSON.stringify(debugLogs)}`
    );
  } finally {
    agentWindows.delete("agent-log-ignored-test");
    console.debug = prevDebug;
    globalThis.chrome = prevChrome;
  }
});

await testAsync("openTabInNormalOrNewWindow logs and creates window-scoped tab when tabs.query rejects", async () => {
  const prevChrome = globalThis.chrome;
  const prevDebug = console.debug;
  const debugLogs = [];
  const tabCreateCalls = [];
  console.debug = (...args) => debugLogs.push(args.join(" "));
  globalThis.chrome = {
    windows: {
      getAll: async () => [],
      create: async () => ({ id: 909, tabs: [] }),
    },
    tabs: {
      query: async () => {
        throw new Error("synthetic tabs.query failure");
      },
      create: async (opts) => {
        tabCreateCalls.push(opts);
        return { id: 910, windowId: opts.windowId, url: opts.url };
      },
    },
  };
  try {
    const tab = await openTabInNormalOrNewWindow("https://example.org", false);
    assert.equal(tab.id, 910);
    assert.equal(tabCreateCalls.length, 1);
    assert.equal(tabCreateCalls[0].windowId, 909);
    assert.equal(tabCreateCalls[0].active, false);
    assert.ok(
      debugLogs.some((line) => line.includes("ignored (tabs.queryNewWindow)")),
      `expected logIgnored(tabs.queryNewWindow), got: ${JSON.stringify(debugLogs)}`
    );
  } finally {
    console.debug = prevDebug;
    globalThis.chrome = prevChrome;
  }
});

await testAsync("actions_nav + actions.js: executeScriptNavSafe and rpcAct return canonical blocked_by_dialog payloads", async () => {
  const prevChrome = globalThis.chrome;
  const tabId = 919;
  const fakeTab = { id: tabId, windowId: 77, url: "https://example.com/dlg-act", title: "Dlg", status: "complete" };
  try {
    // 1. Pre-existing active dialog short-circuits executeScriptNavSafe without invoking executeScript
    let execCalls = 0;
    globalThis.chrome = {
      tabs: {
        get: async () => fakeTab,
        query: async () => [fakeTab],
        onUpdated: { addListener: () => {}, removeListener: () => {} },
      },
      scripting: {
        executeScript: async () => {
          execCalls += 1;
          return [{ result: { steps: [{ action: "click", ok: true }] } }];
        },
      },
    };
    activeDialogs.set(tabId, {
      type: "confirm",
      message: "Leave page?",
      default_prompt: "",
      url: fakeTab.url,
    });
    const preBlocked = await actionsNav.executeScriptNavSafe(tabId, () => {}, [], { timeoutMs: 500 });
    assert.equal(preBlocked.blockedByDialog, true, "pre-existing dialog must set blockedByDialog=true");
    assert.equal(preBlocked.dialog?.type, "confirm");
    assert.equal(execCalls, 0, "executeScript must not run when activeDialogs already holds a dialog");

    // 2. rpcAct across click (single), fill (batch), and scroll surfaces canonical step + top-level dialog metadata
    for (const [label, step] of [
      ["click", { action: "click", selector: "#go" }],
      ["fill", { action: "fill", selector: "#name", value: "Ada" }],
      ["scroll", { action: "scroll", direction: "down", amount: 200 }],
    ]) {
      const out = await rpcAct({ tab_id: tabId, steps: [step] });
      assert.equal(out.ok, false, `${label} must report ok=false`);
      assert.equal(out.blocked_by_dialog, true, `${label} must set top-level blocked_by_dialog=true`);
      assert.equal(out.dialog_type, "confirm", `${label} must set top-level dialog_type`);
      assert.equal(out.dialog_message, "Leave page?", `${label} must set top-level dialog_message`);
      assert.equal(out.pending_dialog?.type, "confirm", `${label} must set top-level pending_dialog`);
      assert.ok(typeof out.hint === "string" && out.hint.includes("dialog"), `${label} must set top-level hint`);
      assert.equal(out.steps[0].blocked_by_dialog, true, `${label} step must set blocked_by_dialog=true`);
      assert.equal(out.steps[0].dialog_type, "confirm");
      assert.equal(out.steps[0].dialog_message, "Leave page?");
      if (label === "click" || label === "fill") {
        assert.equal(out.delta?.dialog?.type, "confirm", `${label} must surface delta.dialog without hanging captureMicroState`);
      }
    }

    // 2b. stop_on_error: false still stops unconditionally when wait_for hits a dialog (with canonical step fields)
    const waitBlocked = await rpcAct({
      tab_id: tabId,
      stop_on_error: false,
      steps: [
        { action: "wait_for", selector: "#ready", timeout_ms: 200 },
        { action: "click", selector: "#should-not-run" },
      ],
    });
    assert.equal(waitBlocked.ok, false);
    assert.equal(waitBlocked.blocked_by_dialog, true);
    assert.equal(waitBlocked.steps.length, 1, "wait_for dialog block must stop subsequent steps even when stop_on_error=false");
    assert.equal(waitBlocked.steps[0].dialog_type, "confirm");
    assert.equal(waitBlocked.steps[0].dialog_message, "Leave page?");
    assert.ok(typeof waitBlocked.steps[0].hint === "string" && waitBlocked.steps[0].hint.includes("dialog"));
    assert.equal(execCalls, 0, "none of the dialog-blocked rpcAct calls should invoke executeScript");
    activeDialogs.delete(tabId);

    // 2c. pollSingleStepAutoWait hitting a dialog mid-retry stops subsequent steps even with stop_on_error=false
    let retryExecCalls = 0;
    globalThis.chrome.scripting.executeScript = async () => {
      retryExecCalls += 1;
      if (retryExecCalls === 1) {
        activeDialogs.set(tabId, {
          type: "prompt",
          message: "Enter code",
          default_prompt: "",
          url: fakeTab.url,
        });
        return [{ result: { steps: [{ action: "click", ok: false, error: "Element not found: #delayed" }] } }];
      }
      return [{ result: { steps: [{ action: "click", ok: true }] } }];
    };
    const autoWaitBlocked = await rpcAct({
      tab_id: tabId,
      stop_on_error: false,
      timeout_ms: 400,
      steps: [
        { action: "click", selector: "#delayed" },
        { action: "click", selector: "#after-delayed" },
      ],
    });
    assert.equal(autoWaitBlocked.ok, false);
    assert.equal(autoWaitBlocked.blocked_by_dialog, true);
    assert.equal(autoWaitBlocked.dialog_type, "prompt");
    assert.equal(autoWaitBlocked.steps.length, 1, "auto-wait dialog block must stop subsequent steps even when stop_on_error=false");
    assert.equal(autoWaitBlocked.steps[0].blocked_by_dialog, true);
    assert.equal(autoWaitBlocked.steps[0].dialog_type, "prompt");
    assert.equal(retryExecCalls, 1, "auto-wait retry must short-circuit on activeDialogs without re-calling executeScript");
    activeDialogs.delete(tabId);

    // 3. Timeout in executeScriptNavSafe probes debugger and returns blockedByDialog=true when dialog opens
    let debuggerAttached = false;
    globalThis.chrome = {
      tabs: {
        get: async () => fakeTab,
        query: async () => [fakeTab],
        onUpdated: { addListener: () => {}, removeListener: () => {} },
      },
      scripting: {
        executeScript: () => new Promise(() => {}),
      },
      debugger: {
        attach: async () => { debuggerAttached = true; },
        detach: async () => { debuggerAttached = false; },
        sendCommand: async (_target, method) => {
          if (method === "Page.enable") {
            activeDialogs.set(tabId, {
              type: "alert",
              message: "Saved!",
              default_prompt: "",
              url: fakeTab.url,
            });
          }
          return {};
        },
      },
    };
    const timeoutBlocked = await actionsNav.executeScriptNavSafe(tabId, () => {}, [], { timeoutMs: 500 });
    assert.equal(timeoutBlocked.blockedByDialog, true, "timeout with debugger-discovered dialog must resolve blockedByDialog=true");
    assert.equal(timeoutBlocked.dialog?.type, "alert");
    assert.equal(timeoutBlocked.dialog?.message, "Saved!");
    assert.equal(debuggerAttached, false, "temporary probe attach must detach cleanly");
    activeDialogs.delete(tabId);

    // 4. Timeout with no dialog still rejects with timeout error
    globalThis.chrome.debugger.sendCommand = async () => ({});
    await assert.rejects(
      () => actionsNav.executeScriptNavSafe(tabId, () => {}, [], { timeoutMs: 500 }),
      /Step execution timed out after 500ms/
    );
  } finally {
    activeDialogs.delete(tabId);
    globalThis.chrome = prevChrome;
  }
});

await testAsync("inspect.js: rpcEval (expression + fetch_url) returns canonical blocked_by_dialog and timeout payloads", async () => {
  const { rpcEval } = await import("../extension/lib/inspect.js");
  const prevChrome = globalThis.chrome;
  const tabId = 920;
  const fakeTab = { id: tabId, windowId: 78, url: "https://example.com/eval-dlg", title: "EvalDlg", status: "complete" };
  try {
    // 1. Pre-existing active dialog short-circuits both expression and fetch_url with 0 executeScript calls
    let execCalls = 0;
    globalThis.chrome = {
      tabs: {
        get: async () => fakeTab,
        query: async () => [fakeTab],
      },
      scripting: {
        executeScript: async () => {
          execCalls += 1;
          return [{ result: { ok: true, value: 42 } }];
        },
      },
    };
    activeDialogs.set(tabId, {
      type: "confirm",
      message: "Confirm eval?",
      default_prompt: "",
      url: fakeTab.url,
    });
    for (const [mode, params] of [
      ["eval", { tab_id: tabId, expression: "1 + 1" }],
      ["fetch", { tab_id: tabId, fetch_url: "https://example.com/api" }],
    ]) {
      const out = await rpcEval(params);
      assert.equal(out.blocked_by_dialog, true, `${mode} must return blocked_by_dialog=true`);
      assert.equal(out.mode, mode, `${mode} must preserve mode`);
      assert.equal(out.dialog_type, "confirm");
      assert.equal(out.dialog_message, "Confirm eval?");
      assert.equal(out.pending_dialog?.type, "confirm");
      assert.ok(typeof out.hint === "string" && out.hint.includes("dialog"));
    }
    assert.equal(execCalls, 0, "pre-existing dialog must short-circuit rpcEval without calling executeScript");
    activeDialogs.delete(tabId);

    // 2. Hanging executeScript discovers dialog via debugger probe on both expression and fetch_url
    let debuggerAttached = false;
    globalThis.chrome = {
      tabs: {
        get: async () => fakeTab,
        query: async () => [fakeTab],
      },
      scripting: {
        executeScript: () => new Promise(() => {}),
      },
      debugger: {
        attach: async () => { debuggerAttached = true; },
        detach: async () => { debuggerAttached = false; },
        sendCommand: async (_target, method) => {
          if (method === "Page.enable") {
            activeDialogs.set(tabId, {
              type: "alert",
              message: "Eval blocked",
              default_prompt: "",
              url: fakeTab.url,
            });
          }
          return {};
        },
      },
    };
    for (const [mode, params] of [
      ["eval", { tab_id: tabId, expression: "alert('hi')", timeout_ms: 200 }],
      ["fetch", { tab_id: tabId, fetch_url: "https://example.com/api", timeout_ms: 200 }],
    ]) {
      const out = await rpcEval(params);
      assert.equal(out.blocked_by_dialog, true, `${mode} timeout probe must return blocked_by_dialog=true`);
      assert.equal(out.mode, mode);
      assert.equal(out.dialog_type, "alert");
      assert.equal(out.dialog_message, "Eval blocked");
      assert.equal(debuggerAttached, false, `${mode} temporary debugger probe must detach cleanly`);
      activeDialogs.delete(tabId);
    }

    // 3. Hanging executeScript with no dialog returns canonical script timeout response for both eval & fetch
    globalThis.chrome.debugger.sendCommand = async () => ({});
    for (const [mode, params] of [
      ["eval", { tab_id: tabId, expression: "new Promise(() => {})", timeout_ms: 200 }],
      ["fetch", { tab_id: tabId, fetch_url: "https://example.com/slow", timeout_ms: 200 }],
    ]) {
      const timedOut = await rpcEval(params);
      assert.equal(timedOut.ok, false, `${mode} timeout with no dialog must set ok=false`);
      assert.equal(timedOut.error, "script_timeout", `${mode} timeout must set error=script_timeout`);
      assert.equal(timedOut.mode, mode);
      assert.equal(timedOut.blocked_by_dialog, undefined);
    }

    // 4. Happy paths for expression and fetch_url still work
    globalThis.chrome.scripting.executeScript = async ({ args }) => {
      if (args?.[0] === "https://example.com/api") {
        return [{ result: { status: 200, ok: true, body: "ok" } }];
      }
      return [{ result: { ok: true, value: 42 } }];
    };
    const okEval = await rpcEval({ tab_id: tabId, expression: "40 + 2" });
    assert.equal(okEval.value, 42);
    assert.equal(okEval.tab_id, String(tabId));
    const okFetch = await rpcEval({ tab_id: tabId, fetch_url: "https://example.com/api" });
    assert.equal(okFetch.fetch?.status, 200);
    assert.equal(okFetch.fetch?.body, "ok");

    // 5. CSP-blocked evalViaDebugger fallback: dialog block, timeout, and happy path
    globalThis.chrome.scripting.executeScript = async () => [
      { result: { ok: false, cspBlocked: true, error: "Refused to evaluate a string as JavaScript" } },
    ];
    // 5a. Dialog opens during CSP debugger fallback -> canonical blocked_by_dialog
    globalThis.chrome.debugger.sendCommand = async (_target, method) => {
      if (method === "Page.enable") return {};
      if (method === "Runtime.evaluate") {
        activeDialogs.set(tabId, {
          type: "prompt",
          message: "CSP prompt",
          default_prompt: "",
          url: fakeTab.url,
        });
        return new Promise(() => {});
      }
      return {};
    };
    const cspDialogOut = await rpcEval({ tab_id: tabId, expression: "prompt('x')", timeout_ms: 200 });
    assert.equal(cspDialogOut.blocked_by_dialog, true, "CSP fallback dialog must return blocked_by_dialog=true");
    assert.equal(cspDialogOut.dialog_type, "prompt");
    assert.equal(cspDialogOut.dialog_message, "CSP prompt");
    assert.equal(cspDialogOut.mode, "eval");
    activeDialogs.delete(tabId);

    // 5b. Hanging CSP debugger fallback with no dialog -> canonical script_timeout
    globalThis.chrome.debugger.sendCommand = async (_target, method) => {
      if (method === "Runtime.evaluate") return new Promise(() => {});
      return {};
    };
    const cspTimeoutOut = await rpcEval({ tab_id: tabId, expression: "new Promise(() => {})", timeout_ms: 200 });
    assert.equal(cspTimeoutOut.ok, false);
    assert.equal(cspTimeoutOut.error, "script_timeout");
    assert.equal(cspTimeoutOut.mode, "eval");

    // 5c. Happy CSP debugger fallback -> returns value + via=debugger
    globalThis.chrome.debugger.sendCommand = async (_target, method) => {
      if (method === "Runtime.evaluate") return { result: { value: 99 } };
      return {};
    };
    const cspOkOut = await rpcEval({ tab_id: tabId, expression: "90 + 9", timeout_ms: 200 });
    assert.equal(cspOkOut.value, 99);
    assert.equal(cspOkOut.via, "debugger");
  } finally {
    activeDialogs.delete(tabId);
    globalThis.chrome = prevChrome;
  }
});

await testAsync("actions_cdp + actions.js: drag and captureMicroState return canonical blocked_by_dialog payloads and never hang", async () => {
  const { captureMicroState } = await import("../extension/lib/actions_cdp.js");
  const prevChrome = globalThis.chrome;
  const tabId = 921;
  const fakeTab = { id: tabId, windowId: 79, url: "https://example.com/drag-dlg", title: "DragDlg", status: "complete" };
  try {
    // 1. Pre-existing active dialog short-circuits drag (selector & coords) with 0 executeScript calls
    //    and stops subsequent steps unconditionally even when stop_on_error: false
    let execCalls = 0;
    globalThis.chrome = {
      tabs: {
        get: async () => fakeTab,
        query: async () => [fakeTab],
        onUpdated: { addListener: () => {}, removeListener: () => {} },
      },
      scripting: {
        executeScript: async () => {
          execCalls += 1;
          return [{ result: { ok: true, x: 10, y: 20 } }];
        },
      },
    };
    activeDialogs.set(tabId, {
      type: "confirm",
      message: "Confirm drop?",
      default_prompt: "",
      url: fakeTab.url,
    });
    for (const [label, step] of [
      ["drag-selector", { action: "drag", from_selector: "#a", to_selector: "#b" }],
      ["drag-coords", { action: "drag", from_x: 10, from_y: 20, to_x: 100, to_y: 200 }],
    ]) {
      const out = await rpcAct({
        tab_id: tabId,
        stop_on_error: false,
        steps: [step, { action: "click", selector: "#should-not-run" }],
      });
      assert.equal(out.ok, false, `${label} must report ok=false`);
      assert.equal(out.blocked_by_dialog, true, `${label} must set top-level blocked_by_dialog=true`);
      assert.equal(out.dialog_type, "confirm", `${label} must set top-level dialog_type`);
      assert.equal(out.dialog_message, "Confirm drop?", `${label} must set top-level dialog_message`);
      assert.equal(out.pending_dialog?.type, "confirm");
      assert.ok(typeof out.hint === "string" && out.hint.includes("dialog"));
      assert.equal(out.steps.length, 1, `${label} dialog block must stop subsequent steps even with stop_on_error=false`);
      assert.equal(out.steps[0].action, "drag");
      assert.equal(out.steps[0].blocked_by_dialog, true);
      assert.equal(out.steps[0].dialog_type, "confirm");
    }
    assert.equal(execCalls, 0, "pre-existing dialog must short-circuit drag without invoking executeScript");
    activeDialogs.delete(tabId);

    // 2. Hanging executeScript during drag probes debugger and returns canonical blocked_by_dialog
    let debuggerAttached = false;
    globalThis.chrome = {
      tabs: {
        get: async () => fakeTab,
        query: async () => [fakeTab],
        onUpdated: { addListener: () => {}, removeListener: () => {} },
      },
      scripting: {
        executeScript: () => new Promise(() => {}),
      },
      debugger: {
        attach: async () => { debuggerAttached = true; },
        detach: async () => { debuggerAttached = false; },
        sendCommand: async (_target, method) => {
          if (method === "Page.enable") {
            activeDialogs.set(tabId, {
              type: "alert",
              message: "Dropped!",
              default_prompt: "",
              url: fakeTab.url,
            });
          }
          return {};
        },
      },
    };
    const dropDlgOut = await rpcAct({
      tab_id: tabId,
      steps: [{ action: "drag", from_x: 10, from_y: 20, to_x: 50, to_y: 60 }],
    });
    assert.equal(dropDlgOut.ok, false);
    assert.equal(dropDlgOut.blocked_by_dialog, true, "hanging drag with dialog must return blocked_by_dialog=true");
    assert.equal(dropDlgOut.dialog_type, "alert");
    assert.equal(dropDlgOut.dialog_message, "Dropped!");
    assert.equal(dropDlgOut.steps[0].blocked_by_dialog, true);
    assert.equal(debuggerAttached, false, "temporary debugger probe must detach cleanly");
    activeDialogs.delete(tabId);

    // 3. Hanging executeScript in captureMicroState falls back cleanly instead of hanging
    const micro = await captureMicroState(tabId, fakeTab.url, fakeTab.title);
    assert.equal(micro.url, fakeTab.url);
    assert.equal(micro.title, fakeTab.title);
    assert.equal(micro.dom_len, null);
    activeDialogs.delete(tabId);

    // 4. Happy-path drag still succeeds
    globalThis.chrome.scripting.executeScript = async () => [{ result: { ok: true } }];
    const okDrag = await rpcAct({
      tab_id: tabId,
      steps: [{ action: "drag", from_x: 10, from_y: 20, to_x: 50, to_y: 60 }],
    });
    assert.equal(okDrag.ok, true);
    assert.equal(okDrag.steps[0].action, "drag");
    assert.equal(okDrag.steps[0].ok, true);
  } finally {
    activeDialogs.delete(tabId);
    globalThis.chrome = prevChrome;
  }
});

if (failed > 0) {
  console.error(`ext_unit_tests: ${passed} passed, ${failed} failed`);
  process.exit(1);
}

console.log(`ext_unit_tests: ${passed}/${passed} passed`);
process.exit(0);
