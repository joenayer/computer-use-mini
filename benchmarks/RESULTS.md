# MCP Benchmark Results (`mini-mcpd` v0.10.18)

## Live `v0.9.5` / `v0.9.6` Verified Summary (Linux + Windows 11)

Measured live on Ubuntu 24.04 LTS x86_64 and headless Windows 11 x86_64 (`CREATE_NO_WINDOW`) hosts running `mini-mcpd` with Chrome MV3 extension connected:

| Metric | `mini-mcpd` (`v0.9.5`–`v0.9.6`) | Baseline (`v0.9.3`) | Improvement / Status |
| :--- | :---: | :---: | :---: |
| **Linux Warm `system_info` (p50)** | **0.22–0.48 ms** | 102.31 ms | **213x–463x faster** |
| **Windows 11 Warm `system_info` (p50)** | **0.422 ms** | 228.57 ms | **541x faster** |
| **Windows 11 4-Tool Parallel `batch`** | **29.16 ms** | 224.15 ms | **7.7x faster** |
| **Windows 11 Headless Footprint** | **1 proc · `MainWindowHandle=0` · 12.7–13.3 MB PrivateMemory** (`19.8–20.8 MB` WorkingSet) | 13.45–14.46 MB PrivateMemory | **0 console windows** |
| **Live E2E, Rust & CI Guardrail Gate** | **43/43 E2E PASS · 207/207 Rust tests · 18/18 guardrails · 0 CVEs · 0 warnings** | — | **100% PASS** |

---

## Live `v0.9.3` Task Completion & Footprint (Linux + Windows 11)

Measured live on production Ubuntu 24.04 LTS x86_64 and headless Windows 11 x86_64 (`CREATE_NO_WINDOW`) hosts running `mini-mcpd` `v0.9.3` with Chrome MV3 extension `v0.9.3` connected (2026-12-08):

### Transport & Browser Latency Highlights (`v0.9.3` vs. `v0.6.0`)

| Metric | `mini-mcpd` `v0.6.0` | `mini-mcpd` `v0.9.3` | Improvement |
| :--- | :---: | :---: | :---: |
| **Native CDP 7-op Cycle (p50)** | 239.9 ms | **149.7 ms** | **-37.6%** |
| **MV3 Extension `browser_tabs(close)` (p50)** | 51.3 ms | **0.6 ms** | **85.5x faster** |

### Windows 11 Live Private RAM Footprint (`v0.9.3` vs. Competing Stacks)

| Stack | Process Count | Private RAM | Ratio vs. `mini-mcpd` |
| :--- | :---: | :---: | :---: |
| **`mini-mcpd` `v0.9.3` (headless)** | **1 proc** | **13.45–14.46 MB** | **1.0x (baseline)** |
| `browser-use` | multi-proc | 107.6 MB | 7.4x–8.0x higher |
| Legacy desktop MCP + `supergateway` | multi-proc | 155.2 MB | 10.7x–11.5x higher |
| `cua-driver` + proxy | multi-proc | 155.7 MB | 10.8x–11.6x higher |
| `winremote` | multi-proc | 290.5 MB | 20.1x–21.6x higher |

---

## Live Windows & Linux Footprint and Latency (`mini-mcpd` v0.8.1)

Measured live across production Linux (Ubuntu 24.04 LTS x86_64) and Windows 11 (x86_64 headless `CREATE_NO_WINDOW`) hosts running `mini-mcpd` `v0.8.1` with Chrome MV3 extension v0.8.1 connected:

| Metric | `mini-mcpd` v0.8.1 | Legacy Multi-Process Stacks | Improvement |
| :--- | :---: | :---: | :---: |
| **Process Count & RAM Footprint** | **1 proc / 12.4 MB RAM** | 3–6 procs / **176.8–753.7 MB RAM** | **14.3x–60.8x less RAM** |
| **`fs_list` Latency** | **1 ms** | 40–160 ms | **40x+ faster** |
| **`browser_tabs` Latency** | **1 ms** | 45–180 ms | **45x+ faster** |
| **3-Tool `batch` Round-Trip** | **3 ms** | 120–450 ms (3 sequential RPCs) | **40x+ faster** |
| **`system_info` Latency** | **4 ms** | 95–260 ms | **24x+ faster** |
| **`desktop_observe` Latency** | **56 ms** | 180–520 ms | **3.2x–9.3x faster** |

---

## 4-Arm Execution-Verified Suite (`mini-mcpd` vs. Competing Browser MCP Servers)

Deterministic, execution-verified head-to-head benchmark comparing **`mini-mcpd`** (both its 5-tool browser-only policy and its full 21-tool unified computer-use policy) against **`@playwright/mcp` `0.0.86`** and **`chrome-devtools-mcp` `1.15.0`**.

All runs were executed on an **Ubuntu 24.04 LTS x86_64 workstation** against the local deterministic HTTP fixture (`benchmarks/fixture_server.py`) with model `gpt-6.2-sol` and a 14-turn cap per task. Every task resets fixture state via `POST /reset` before execution and validates both server-side state mutations and the agent's final reply.

## Headline Comparison

| Arm | Browser Pass (T1–T5) | Overall Pass (T1–T6) | Browser Total Tokens (T1–T5) | Token Savings vs. `@playwright/mcp` | Token Savings vs. `chrome-devtools-mcp` | Browser Avg Wall Time | Browser Avg Turns | Schema Size (Tools / Chars) | Server RSS |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`mini-mcpd` v0.5.0 (`browser-5`)** | **5/5 (100%)** | 5/6 (83.3%)\* | **64,924** | **-58.6%** (`2.42x` fewer) | **-72.2%** (`3.60x` fewer) | 18.51 s | **7.2** | **5 / 5,697** | **10.82 MB** |
| **`mini-mcpd` v0.5.0 (`full-21`)** | **5/5 (100%)** | **6/6 (100%)** | 161,290 | +2.8% | **-31.0%** (`1.45x` fewer) | 19.69 s | 8.2 | 21 / 17,625 | **11.69 MB** |
| `@playwright/mcp` `0.0.86` | 5/5 (100%) | 6/6 (100%) | 156,928 | baseline | -32.9% | 13.87 s | 8.6 | 25 / 22,260 | 124.57 MB |
| `chrome-devtools-mcp` `1.15.0` | 5/5 (100%) | 6/6 (100%) | 233,700 | +48.9% | baseline | **12.43 s** | 7.8 | 33 / 34,688 | 125.30 MB |

\* `mini-mcpd` (`browser-5`) enforces a strict 5-tool browser-only policy with no filesystem write tool. On hybrid task `T6_hybrid_browser_to_file`, it verified both values on `/export` and explicitly reported that its policy does not permit writing local files. Enabling the unified `full-21` policy adds native filesystem, shell, PTY, and desktop tools and passes **6/6 (100%)**.

### Key Takeaways

- **58.6%–72.2% lower token consumption in browser-only mode:** Scoping `mini-mcpd` to its 5-tool browser policy (`5,697` schema chars—74.4% smaller than `@playwright/mcp` and 83.6% smaller than `chrome-devtools-mcp`) cuts total T1–T5 token usage to `64,924` tokens (`12,985` avg/task), compared to `156,928` (`31,386` avg/task) for `@playwright/mcp` and `233,700` (`46,740` avg/task) for `chrome-devtools-mcp`.
- **~11x smaller server memory footprint:** Both `mini-mcpd` configurations run as a single native Rust binary at `10.82–11.69 MB` RSS, versus `124.57 MB` (`11.5x` higher than `browser-5`) for `@playwright/mcp` and `125.30 MB` (`11.6x` higher than `browser-5`) for `chrome-devtools-mcp`.
- **Full computer-use parity at lower schema overhead:** `mini-mcpd` (`full-21`) exposes browser, filesystem, shell, PTY, and desktop automation in `21` tools (`17,625` schema chars)—still fewer tools and smaller schema than browser-only `@playwright/mcp` (`25` tools / `22,260` chars) and `chrome-devtools-mcp` (`33` tools / `34,688` chars)—while passing 6/6 tasks with `31.0%` fewer browser tokens than `chrome-devtools-mcp`.

## Per-Task Breakdown (T1–T6)

| Task | Category | `mini-mcpd` v0.5.0 (`browser-5`) | `mini-mcpd` v0.5.0 (`full-21`) | `@playwright/mcp` `0.0.86` | `chrome-devtools-mcp` `1.15.0` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`T1_form_validation`** | Browser | **PASS** · 8,084 tok · 5 turns · 36.42 s | **PASS** · 31,174 tok · 8 turns · 36.52 s | **PASS** · 21,170 tok · 6 turns · 11.40 s | **PASS** · 35,384 tok · 6 turns · 10.66 s |
| **`T2_spa_filter_sort_page`** | Browser | **PASS** · 21,721 tok · 10 turns · 19.39 s | **PASS** · 38,051 tok · 9 turns · 16.46 s | **PASS** · 53,961 tok · 13 turns · 20.28 s | **PASS** · 67,064 tok · 10 turns · 16.23 s |
| **`T3_shadow_dom_confirm`** | Browser | **PASS** · 11,659 tok · 7 turns · 12.18 s | **PASS** · 34,663 tok · 9 turns · 15.87 s | **PASS** · 30,487 tok · 9 turns · 12.70 s | **PASS** · 51,595 tok · 9 turns · 12.99 s |
| **`T4_console_network_debug`** | Browser | **PASS** · 6,958 tok · 5 turns · 9.02 s | **PASS** · 17,845 tok · 5 turns · 11.77 s | **PASS** · 15,568 tok · 5 turns · 7.60 s | **PASS** · 27,516 tok · 5 turns · 6.77 s |
| **`T5_multitab_quote`** | Browser | **PASS** · 16,502 tok · 9 turns · 15.55 s | **PASS** · 39,557 tok · 10 turns · 17.84 s | **PASS** · 35,742 tok · 10 turns · 17.37 s | **PASS** · 52,141 tok · 9 turns · 15.48 s |
| **`T6_hybrid_browser_to_file`** | Hybrid | **FAIL\*** · 5,432 tok · 4 turns · 7.93 s | **PASS** · 20,978 tok · 6 turns · 10.50 s | **PASS** · 20,768 tok · 6 turns · 17.51 s | **PASS** · 27,897 tok · 5 turns · 10.27 s |
| **Browser Subtotal (T1–T5)** | Browser | **5/5** · **64,924 tok** · 7.2 avg turns · 18.51 s avg | **5/5** · 161,290 tok · 8.2 avg turns · 19.69 s avg | **5/5** · 156,928 tok · 8.6 avg turns · 13.87 s avg | **5/5** · 233,700 tok · 7.8 avg turns · 12.43 s avg |
| **All Tasks Total (T1–T6)** | All | 5/6 · 70,356 tok | **6/6** · 182,268 tok | **6/6** · 177,696 tok | **6/6** · 261,597 tok |

\* Expected policy boundary failure: `browser-5` does not expose local filesystem write tools.

## Reproducibility

The entire suite uses Python 3.10+ standard library only (zero third-party Python dependencies) and a deterministic local HTTP fixture.

### 1. Build the release binary

```bash
make release
```

### 2. Run the full 4-arm side-by-side benchmark

`benchmarks/run_mcp_bench.py` automatically launches `benchmarks/fixture_server.py` on `--fixture-port` (default `18920`), resets server state between tasks, measures schema size and server RSS, and writes structured JSON output:

```bash
OPENAI_BASE_URL=https://api.openai.com/v1 \
OPENAI_API_KEY=sk-... \
python3 benchmarks/run_mcp_bench.py \
  --arms mini-mcpd-browser5 mini-mcpd-full21 playwright-mcp chrome-devtools-mcp \
  --model gpt-4.1 \
  --fixture-port 18920 \
  --out benchmarks/results.json
```

To benchmark only `mini-mcpd` (no Node.js / `npx` required):

```bash
OPENAI_BASE_URL=https://api.openai.com/v1 \
OPENAI_API_KEY=sk-... \
python3 benchmarks/run_mcp_bench.py \
  --arms mini-mcpd-browser5 mini-mcpd-full21 \
  --model gpt-4.1 \
  --out /tmp/mini_results.json
```

### 3. Run the fixture server standalone (optional manual inspection)

```bash
python3 benchmarks/fixture_server.py 18920
```

Once running, the deterministic task pages are served on `http://127.0.0.1:18920/` and state can be reset at any time with `curl -X POST http://127.0.0.1:18920/reset`.

## Context: Public Third-Party Leaderboards

The numbers above come strictly from this repository's local 6-task deterministic harness so every server is evaluated under identical DOM complexity, network latency, and state-verification rules. For broader live-web context across external browser-automation servers and tool-efficiency trade-offs, see:

- **Browser Use Tool-Efficiency Leaderboard:** Tracks end-to-end task success rate alongside token and step efficiency across real-world web workflows, highlighting how compact tool schemas and semantic DOM snapshots reduce context bloat.
- **Hinaser Browser MCP Benchmark:** Evaluates popular browser MCP servers (including Playwright MCP and Chrome DevTools MCP) on standardized browser automation scenarios, illustrating the same schema-overhead vs. token-consumption trade-off observed in this suite.


## MV3 Extension vs. Native CDP Transport Micro-Benchmark (`mini-mcpd` v0.6.0)

Head-to-head transport round-trip latency and hybrid screenshot payload comparison between the **MV3 Browser Extension** (`transport="extension"`) and **Native CDP** (`transport="cdp"`) over 5 measured iterations of a 7-operation cycle against the local deterministic `/signup` fixture (`benchmarks/bench_transport.py`, `http://127.0.0.1:8790`, headless Chromium `1280x800`).

| Operation | MV3 Extension p50 (ms) | MV3 Extension p95 (ms) | Native CDP p50 (ms) | Native CDP p95 (ms) | Speedup (CDP / Ext p50) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `browser_tabs(open)` | 47.9 | 134.7 | 89.6 | 123.1 | 1.87x |
| `browser_snapshot(semantic)` | 13.3 | 15.8 | 9.1 | 17.4 | 0.69x |
| `browser_snapshot(hybrid, q=55)` | 100.4 | 680.7 | 63.4 | 95.7 | 0.63x |
| `browser_act(steps[3], observe)` | 16.6 | 38.1 | 70.9 | 101.8 | 4.27x |
| `browser_eval(document.title)` | 4.4 | 5.7 | 3.0 | 15.7 | 0.68x |
| `browser_inspect(text)` | 3.6 | 4.8 | 1.9 | 5.6 | 0.52x |
| `browser_tabs(close)` | 51.3 | 57.1 | 2.0 | 4.7 | 0.04x |
| **Total (7-op cycle)** | **237.5** | **936.9** | **239.9** | **363.8** | **1.01x** |

- **Hybrid JPEG payload (`quality=55`, p50):** MV3 Extension `17,719` bytes (17.3 KiB) vs. Native CDP `20,745` bytes (20.3 KiB).
- **Reproduce:** Start the fixture server (`python3 benchmarks/fixture_server.py 18925`), launch Chromium with `--load-extension=extension`, and run `make bench-transport`.
