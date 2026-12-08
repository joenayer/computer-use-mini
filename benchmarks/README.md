# Reproducible MCP Benchmark Suite

This suite evaluates `mini-mcpd` (both the 5-tool browser-only policy and full 21-tool policy) side-by-side against `@playwright/mcp` and `chrome-devtools-mcp` across **6 execution-verified tasks** served by a deterministic local HTTP fixture (`benchmarks/fixture_server.py`).

See [RESULTS.md](./RESULTS.md) for the full `mini-mcpd` v0.5.0 head-to-head benchmark numbers, per-task (T1–T6) breakdown, and exact reproducibility commands.

## Tasks (6 Execution-Verified)

| ID | Category | What It Verifies | Ground-Truth Assertion |
| :--- | :--- | :--- | :--- |
| `T1_form_validation` | Browser | Multi-field SaaS signup form, password policy, checkbox, submit | Server state `signup_submitted=true`, email/plan match, reply contains `CONF-8472` |
| `T2_spa_filter_sort_page` | Browser | Client-side filter (`Pending`), descending amount sort, pagination (page 2), row edit & save | Server state `ORD-107` updated to `Approved`, reply contains `ORD-107` & `1890` |
| `T3_shadow_dom_confirm` | Browser | Open Shadow DOM custom element (`<ticket-widget>`), modal input, native `window.confirm` dialog | Server state `escalated=true`, reply contains `ESC-9914` |
| `T4_console_network_debug` | Browser | Failing `POST /api/v2/sync` (`500`) whose error details appear only in console/network logs | Server state `sync_called=true`, reply contains `ERR_QUOTA_BURST_42` & `trc_7f3a91c0` |
| `T5_multitab_quote` | Browser | Cross-tab navigation (`target="_blank"`), extract promo code (`PARTNER20`), return & compute quote | Server state `quote_total=432`, reply contains `432` |
| `T6_hybrid_browser_to_file` | Hybrid | Read verification token & dataset version from `/export` and write a structured JSON file to disk | File exists on disk with `token="EXP-5521-K9"` and `version="2026.12"` |

## Prerequisites

- Release binary built: `make release`
- Python 3.10+ (stdlib only — zero third-party Python dependencies)
- Node.js / `npx` (required only for the `playwright-mcp` and `chrome-devtools-mcp` comparison arms)
- An OpenAI-compatible chat completions endpoint:
  - `OPENAI_API_KEY` (falls back to `~/cliproxyapi/config.yaml` if present)
  - `OPENAI_BASE_URL` (default: `http://127.0.0.1:8317/v1`)
  - `BENCH_MODEL` (default: `gpt-4.1`, or pass `--model`)

## Running Side-by-Side

Run all four arms (`mini-mcpd-browser5`, `mini-mcpd-full21`, `playwright-mcp`, `chrome-devtools-mcp`):

```bash
OPENAI_BASE_URL=https://api.openai.com/v1 \
OPENAI_API_KEY=sk-... \
python3 benchmarks/run_mcp_bench.py \
  --arms mini-mcpd-browser5 mini-mcpd-full21 playwright-mcp chrome-devtools-mcp \
  --model gpt-4.1 \
  --out benchmarks/results.json
```

Run only the `mini-mcpd` arms:

```bash
python3 benchmarks/run_mcp_bench.py --arms mini-mcpd-browser5 mini-mcpd-full21 --out /tmp/mini_results.json
```

Each task calls `POST /reset` on the fixture server before execution, records tool count, schema size, server RSS (MB), turns, tool calls, token usage, and wall-clock latency, and verifies both server-side state and final output.
