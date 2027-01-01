use super::{clamp_snippet, MAX_HINT_SNIPPET_CHARS};

const MAX_ANCHOR_PROBES: usize = 4;
const MAX_ANCHOR_CANDIDATES: usize = 64;
const MIN_DISTINCTIVE_ANCHOR_CHARS: usize = 4;

pub(super) fn multiline_anchor_hint(
    content: &str,
    needle_lines: &[(usize, &str)],
    crlf_note: &str,
) -> Option<String> {
    if needle_lines.len() < 2 {
        return None;
    }
    let first_off = needle_lines[0].0;
    let rel: Vec<(usize, &str)> = needle_lines
        .iter()
        .map(|&(o, t)| (o - first_off, t))
        .collect();
    let mut order: Vec<usize> = (0..rel.len()).collect();
    order.sort_by(|&a, &b| {
        rel[b]
            .1
            .chars()
            .count()
            .cmp(&rel[a].1.chars().count())
            .then(a.cmp(&b))
    });

    let lines: Vec<&str> = content.lines().map(str::trim).collect();
    let mut fallback: Option<(usize, &str, Vec<usize>)> = None;
    let mut chosen: Option<(usize, &str, Vec<usize>)> = None;
    for &i in order.iter().take(MAX_ANCHOR_PROBES) {
        let (off, txt) = rel[i];
        let mut hits: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter_map(|(li, &l)| (l == txt).then_some(li))
            .take(MAX_ANCHOR_CANDIDATES + 1)
            .collect();
        if hits.is_empty() {
            continue;
        }
        if hits.len() <= MAX_ANCHOR_CANDIDATES {
            chosen = Some((off, txt, hits));
            break;
        }
        if fallback.is_none() {
            hits.truncate(MAX_ANCHOR_CANDIDATES);
            fallback = Some((off, txt, hits));
        }
    }
    let (anchor_off, anchor_txt, candidates) = chosen.or(fallback)?;

    let (mut best_exact, mut best_nearby, mut best_start, mut best_anchor) = (0, 0, 0, 0);
    for c_idx in candidates {
        let delta = c_idx as isize - anchor_off as isize;
        let (mut exact, mut nearby) = (0usize, 0usize);
        for &(off, txt) in &rel {
            let t = delta + off as isize;
            if t >= 0 && lines.get(t as usize) == Some(&txt) {
                exact += 1;
            } else if (t > 0 && lines.get((t - 1) as usize) == Some(&txt))
                || (t >= 0 && lines.get((t + 1) as usize) == Some(&txt))
            {
                nearby += 1;
            }
        }
        if (exact, nearby) > (best_exact, best_nearby) {
            (best_exact, best_nearby, best_start, best_anchor) =
                (exact, nearby, c_idx.saturating_sub(anchor_off), c_idx);
        }
    }
    if best_exact <= 1 && anchor_txt.chars().count() < MIN_DISTINCTIVE_ANCHOR_CHARS {
        return None;
    }

    let (start_ln, anchor_ln) = (best_start + 1, best_anchor + 1);
    if best_exact == rel.len() {
        let preview = clamp_snippet(
            lines.get(best_start).copied().unwrap_or(anchor_txt),
            MAX_HINT_SNIPPET_CHARS,
        );
        Some(format!(
            "{crlf_note} — Hint: all {} trimmed lines match starting at line {start_ln} (check indentation/whitespace): `{preview}`. Re-read around line {start_ln} with fs_read.",
            rel.len()
        ))
    } else {
        let preview = clamp_snippet(anchor_txt, MAX_HINT_SNIPPET_CHARS);
        Some(format!(
            "{crlf_note} — Hint: matched {best_exact}/{} trimmed lines near line {start_ln} (anchor `{preview}` at line {anchor_ln}). Re-read around line {start_ln} with fs_read.",
            rel.len()
        ))
    }
}
