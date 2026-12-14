import assert from "node:assert/strict";
import {
  parseFrameRef,
  formatFrameRef,
  isCrossOriginFrameUrl,
  mergeChildFrameSnapshots,
} from "../extension/lib/frame_routing.js";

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

if (failed > 0) {
  console.error(`ext_unit_tests: ${passed} passed, ${failed} failed`);
  process.exit(1);
}

console.log(`ext_unit_tests: ${passed}/${passed} passed`);
process.exit(0);
