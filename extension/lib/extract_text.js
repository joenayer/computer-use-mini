// Single-source page text extraction walker shared by:
//   - MV3 Extension Adapter (`extension/lib/inspect.js` via ES import + `chrome.scripting.executeScript`)
//   - CDP Adapter (`src/browser/dom_js.rs` via `include_str!("../../extension/lib/extract_text.js")`)
// Must remain completely self-contained (zero imports or module-scoped helpers) so Chrome can serialize it.

export function injectedExtractText(opts = {}) {
  const limit =
    typeof opts === "number"
      ? opts
      : Number(opts && (opts.maxChars ?? opts.limit)) || 24_000;
  const hardLimit = limit + 512;
  const SKIP = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG", "HEAD", "META", "LINK", "TITLE"]);
  const BLOCK = new Set([
    "ADDRESS", "ARTICLE", "ASIDE", "BLOCKQUOTE", "DD", "DETAILS", "DIALOG", "DIV", "DL", "DT",
    "FIELDSET", "FIGCAPTION", "FIGURE", "FOOTER", "FORM", "H1", "H2", "H3", "H4", "H5", "H6",
    "HEADER", "LI", "MAIN", "NAV", "OL", "P", "PRE", "SECTION", "SUMMARY", "TABLE", "TBODY",
    "TFOOT", "THEAD", "TR", "UL",
  ]);
  const INLINE = new Set([
    "SPAN", "A", "B", "I", "EM", "STRONG", "SMALL", "CODE", "LABEL", "TIME", "ABBR", "SUP", "SUB", "MARK",
  ]);
  const hasCheckVis =
    typeof Element !== "undefined" &&
    typeof Element.prototype.checkVisibility === "function";
  const VIS_OPTS = { checkOpacity: false, checkVisibilityCSS: true };
  const visited = new Set();
  const chunks = [];
  let approxLen = 0;

  function pushSep(sep) {
    if (chunks.length === 0) return;
    const last = chunks[chunks.length - 1];
    if (sep === "\n") {
      if (last !== "\n") {
        chunks.push("\n");
        approxLen += 1;
      }
    } else if (last !== "\n" && last !== " ") {
      chunks.push(" ");
      approxLen += 1;
    }
  }

  function walkText(node, hidden) {
    if (!node || approxLen >= hardLimit) return;
    if (node.nodeType === 3) {
      if (hidden) return;
      const s = (node.nodeValue || "").replace(/\s+/g, " ").trim();
      if (s) {
        if (
          chunks.length > 0 &&
          chunks[chunks.length - 1] !== "\n" &&
          chunks[chunks.length - 1] !== " "
        ) {
          chunks.push(" ");
          approxLen += 1;
        }
        chunks.push(s);
        approxLen += s.length;
      }
      return;
    }
    if (node.nodeType === 9 || node.nodeType === 11) {
      for (const c of node.childNodes) {
        if (approxLen >= hardLimit) break;
        walkText(c, hidden);
      }
      return;
    }
    if (node.nodeType !== 1 || visited.has(node)) return;
    visited.add(node);

    const tag = (node.tagName || "").toUpperCase();
    if (SKIP.has(tag)) return;
    if (
      node.hidden === true ||
      (node.getAttribute && node.getAttribute("aria-hidden") === "true")
    ) {
      return;
    }
    if (
      node.id === "__mcp_som_overlay__" ||
      node.id === "__mini_mcp_ind__" ||
      (node.hasAttribute && node.hasAttribute("data-mcp-som"))
    ) {
      return;
    }

    let style = null;
    let isHidden = hidden;
    const canCheckVis =
      hasCheckVis && tag !== "SLOT" && typeof node.checkVisibility === "function";
    if (canCheckVis) {
      let visible = true;
      try {
        visible = node.checkVisibility(VIS_OPTS);
      } catch (err) {
        if (typeof logIgnored === "function") logIgnored("injected.walkText.checkVisibility", err);
      }
      if (!visible) return;
      isHidden = false;
    } else {
      const view = (node.ownerDocument && node.ownerDocument.defaultView) || window;
      try {
        style = view.getComputedStyle(node);
      } catch (err) {
        if (typeof logIgnored === "function") logIgnored("injected.walkText.getComputedStyle", err);
      }
      if (style && style.display === "none") return;
      isHidden = style
        ? style.visibility === "hidden" || style.visibility === "collapse"
        : hidden;
    }

    if (tag === "BR" || tag === "HR") {
      pushSep("\n");
      return;
    }

    let isBlock = BLOCK.has(tag) || tag.includes("-");
    if (!isBlock && !INLINE.has(tag) && tag !== "TD" && tag !== "TH" && tag !== "SLOT") {
      if (!style) {
        const view = (node.ownerDocument && node.ownerDocument.defaultView) || window;
        try {
          style = view.getComputedStyle(node);
        } catch (err) {
          if (typeof logIgnored === "function") logIgnored("injected.walkText.getComputedStyle", err);
        }
      }
      const disp = style ? style.display : "";
      isBlock =
        disp === "block" ||
        disp === "flex" ||
        disp === "grid" ||
        disp === "list-item" ||
        disp === "table" ||
        disp === "table-row";
    }
    if (isBlock) pushSep("\n");

    if (node.shadowRoot) {
      walkText(node.shadowRoot, isHidden);
    } else if (tag === "SLOT" && typeof node.assignedNodes === "function") {
      const assigned = node.assignedNodes({ flatten: true });
      const list = assigned.length > 0 ? assigned : node.childNodes;
      for (const c of list) {
        if (approxLen >= hardLimit) break;
        walkText(c, isHidden);
      }
    } else {
      for (const c of node.childNodes) {
        if (approxLen >= hardLimit) break;
        walkText(c, isHidden);
      }
    }

    if (isBlock) pushSep("\n");
    else if (tag === "TD" || tag === "TH") pushSep(" ");
  }

  const root = document.body || document.documentElement;
  if (root) walkText(root, false);
  const cleaned = chunks
    .join("")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n[ \t]+/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
  const truncated = cleaned.length > limit;
  return {
    url: location.href,
    title: document.title,
    char_count: cleaned.length,
    truncated,
    text: truncated ? cleaned.slice(0, limit) : cleaned,
  };
}
