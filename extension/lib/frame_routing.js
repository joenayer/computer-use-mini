// Cross-origin iframe ref parsing, formatting, origin filtering, and snapshot merging.

const DEFAULT_MAX_CHILD_FRAMES = 8;
const DEFAULT_MAX_ROWS_PER_FRAME = 40;
const DEFAULT_MAX_TOTAL_CHILD_ROWS = 160;

/**
 * Parse a standard ref ("12", "[12]", 12) or a frame-scoped ref ("f7:12", "[f7:12]").
 * Returns { frameId: number | null, localRef: string }.
 */
export function parseFrameRef(ref) {
  if (ref === null || ref === undefined) {
    return { frameId: null, localRef: "" };
  }
  let raw = String(ref).trim();
  if (raw.startsWith("[") && raw.endsWith("]")) {
    raw = raw.slice(1, -1).trim();
  }
  const match = /^f(\d+):(.+)$/i.exec(raw);
  if (match) {
    const parsedId = Number.parseInt(match[1], 10);
    const localRef = match[2].trim();
    return {
      frameId: Number.isFinite(parsedId) && parsedId > 0 ? parsedId : null,
      localRef,
    };
  }
  return { frameId: null, localRef: raw };
}

/**
 * Format a ref for a frameId + localRef.
 * Frame 0 or null/undefined returns String(localRef); positive frameId returns "f<id>:<localRef>".
 */
export function formatFrameRef(frameId, localRef) {
  return frameId && frameId !== 0 ? `f${frameId}:${localRef}` : String(localRef);
}

/**
 * Return true iff frameUrl is http:/https: and has a different origin from mainUrl.
 * Never returns true for chrome-extension://, about:blank, javascript:, or invalid URLs.
 */
export function isCrossOriginFrameUrl(mainUrl, frameUrl) {
  if (typeof frameUrl !== "string" || !frameUrl) return false;
  let parsedFrame;
  try {
    parsedFrame = new URL(frameUrl);
  } catch (err) {
    // Invalid child frame URL cannot be cross-origin http/https.
    return false;
  }
  if (parsedFrame.protocol !== "http:" && parsedFrame.protocol !== "https:") {
    return false;
  }
  if (!parsedFrame.origin || parsedFrame.origin === "null") {
    return false;
  }
  if (typeof mainUrl !== "string" || !mainUrl) return false;
  let parsedMain;
  try {
    parsedMain = new URL(mainUrl);
  } catch (err) {
    // Invalid main URL cannot be compared safely.
    return false;
  }
  return parsedMain.origin !== parsedFrame.origin;
}

/**
 * Merge cross-origin child frame results from chrome.scripting.executeScript({ allFrames: true })
 * into the main-frame snapshot rows and blockers.
 */
export function mergeChildFrameSnapshots(mainResult, frameEntries, mainUrl, options = {}) {
  const rows = Array.isArray(mainResult?.rows) ? [...mainResult.rows] : [];
  const blockerSet = new Set(Array.isArray(mainResult?.blockers) ? mainResult.blockers : []);
  const frames = [];

  if (!Array.isArray(frameEntries) || frameEntries.length === 0) {
    return { rows, frames, blockers: Array.from(blockerSet) };
  }

  const resolvedMainUrl =
    typeof mainUrl === "string" && mainUrl
      ? mainUrl
      : typeof mainResult?.url === "string"
        ? mainResult.url
        : "";

  const maxFrames =
    Number.isFinite(options.maxFrames) && options.maxFrames > 0
      ? Math.floor(options.maxFrames)
      : DEFAULT_MAX_CHILD_FRAMES;
  const maxRowsPerFrame =
    Number.isFinite(options.maxRowsPerFrame) && options.maxRowsPerFrame > 0
      ? Math.floor(options.maxRowsPerFrame)
      : DEFAULT_MAX_ROWS_PER_FRAME;
  let remainingChildRows =
    Number.isFinite(options.maxTotalChildRows) && options.maxTotalChildRows > 0
      ? Math.floor(options.maxTotalChildRows)
      : DEFAULT_MAX_TOTAL_CHILD_ROWS;

  for (const entry of frameEntries) {
    if (!entry || typeof entry.frameId !== "number" || entry.frameId <= 0) {
      continue;
    }
    const res = entry.result;
    if (!res || typeof res !== "object") {
      continue;
    }
    const frameUrl = typeof res.url === "string" ? res.url : "";
    if (!isCrossOriginFrameUrl(resolvedMainUrl, frameUrl)) {
      continue;
    }

    if (Array.isArray(res.blockers)) {
      for (const b of res.blockers) {
        if (typeof b === "string" && b) blockerSet.add(b);
      }
    }

    const rawRows = Array.isArray(res.rows)
      ? res.rows.filter((r) => typeof r === "string" && r.length > 0)
      : [];
    if (rawRows.length === 0) {
      continue;
    }

    if (frames.length >= maxFrames || remainingChildRows <= 0) {
      break;
    }

    const rowLimit = Math.min(maxRowsPerFrame, remainingChildRows);
    const sliced = rawRows.slice(0, rowLimit);
    const frameId = entry.frameId;
    const rewritten = sliced.map((line) =>
      line.replace(/^\[(\d+)\]/, (_, localNum) => `[${formatFrameRef(frameId, localNum)}]`)
    );

    let headerUrl = frameUrl;
    try {
      const u = new URL(frameUrl);
      headerUrl = `${u.origin}${u.pathname}`;
    } catch (err) {
      // Fall back to raw URL if parsing fails unexpectedly.
      headerUrl = frameUrl;
    }

    rows.push(`# frame f${frameId} (${headerUrl})`);
    rows.push(...rewritten);
    if (rawRows.length > sliced.length) {
      rows.push(`[truncated: frame_cap]`);
    }

    frames.push({
      frame_id: frameId,
      url: frameUrl,
      count: rewritten.length,
    });
    remainingChildRows -= rewritten.length;
  }

  return {
    rows,
    frames,
    blockers: Array.from(blockerSet),
  };
}
