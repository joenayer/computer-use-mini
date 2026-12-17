# 6 Everyday & Developer Workflows

`computer-use-mini` handles real workflows that single-purpose `stdio` servers, logged-out Playwright containers, and focus-stealing GUI agents struggle with.

---

## 1. Give Gemini, ChatGPT, or Claude.ai Full Computer Use via One Link

**The problem:** Cloud AI assistants have zero native access to your local machine, terminal, files, or desktop apps, and their custom MCP connectors only accept a single HTTPS URL without multi-step OAuth or local `stdio` spawning.

**How `computer-use-mini` solves it:** Start `mini-mcpd --gui`, click **Start Quick Tunnel** (or attach your permanent Cloudflare Tunnel), copy one high-entropy capability URL, and paste it into Gemini, ChatGPT, or Claude.ai. Your cloud agent immediately has 21 full-stack tools on your Linux or Windows workstation.

> **Try this prompt:** *"Check which Docker containers are running on my workstation, inspect the last 50 lines of the failing service log, fix the config typo with rollback enabled, and verify the health endpoint returns 200."*

---

## 2. Automate Signed-In SaaS & Internal Dashboards Without 2FA Walls

**The problem:** Playwright MCP and Chrome DevTools MCP launch fresh, logged-out headless browsers. The moment your agent tries to check Gmail, Jira, Stripe, AWS, GitHub, or an internal admin portal, it slams into a login + 2FA + CAPTCHA wall.

**How `computer-use-mini` solves it:** Load the zero-dependency MV3 extension (`extension/`) into your daily Chrome. Your agent runs inside your **real signed-in browser** in an isolated, color-coded Tab Group (`Agent`) with an animated cursor, and you can still request a clean sandbox anytime via `profile="agent"`.

> **Try this prompt:** *"Open my already-signed-in GitHub notifications and Jira sprint board in your tab group, cross-reference the 3 open bugs against my local repo with `fs_search`, and run the failing unit test in a persistent PTY."*

---

## 3. Run a Multi-Agent Fleet With Per-Agent Permissions & Zero Restarts

**The problem:** Giving every AI client blanket root shell and browser access is reckless, yet running separate MCP servers per agent multiplies RAM and config sprawl.

**How `computer-use-mini` solves it:** In the localhost Control Center (`/ui`), mint separate single-link URLs with distinct colors and live `Off` / `RO` / `Scoped` / `Full` tool matrices:
- **Gemini Research** (Blue) → `browser_*` Read-Only + `fs_read` Scoped, `shell_exec` Off.
- **Claude Code** (Amber) → `shell_exec`, `pty_*`, `fs_*` Full, `desktop_*` Off.
- **Ops Agent** (Emerald) → Full stack with `audit.jsonl` logging and Protected Path Guard.

---

## 4. Control Your Home Linux or Windows PC From Your Phone

**The problem:** You're away from your desk and need to restart a build, inspect a local spreadsheet, or check a browser tab on your home workstation.

**How `computer-use-mini` solves it:** Pair `mini-mcpd` with a permanent Cloudflare Tunnel on your headless Linux or Windows 11 machine (`MainWindowHandle=0`, ~11–13 MB RAM). Open Gemini or Claude on your phone, trigger your connected MCP link, and run builds, read PDFs/XLSX files, or inspect tabs from anywhere.

---

## 5. Non-Focus-Stealing Background Desktop & Document Workflows

**The problem:** Traditional computer-use agents take over your real mouse and keyboard so you have to sit hands-off while they click around.

**How `computer-use-mini` solves it:** On Linux (X11/AT-SPI2) and headless Windows (UIA), `desktop_observe` and `desktop_act` operate in the background without stealing window focus, while `fs_read` natively extracts text from PDF, DOCX, and XLSX files and `batch` chains multi-step browser + filesystem + shell actions in one round-trip.

---

## 6. Reclaim 1.5 GB RAM & 65,000+ Context Tokens on Local-LLM Rigs

**The problem:** Running local models (`ollama`, `llama.cpp`, `vLLM`) alongside 4–5 Node/Python MCP servers + a Playwright Docker container wastes 500 MB–2 GB of RAM and burns 70,000+ tokens on bloated tool schemas before your first prompt.

**How `computer-use-mini` solves it:** One 7.7 MB static Rust binary idles at **~11–13 MB RAM** and exposes **21 strict-schema tools in ~4.0k–4.7k tokens**. leaving your VRAM, RAM, and context window for the model.

---

## 7. Signed-In Browser Data Extraction (Read-Only)

**The problem:** You want a quick summary of recent orders or invoices from a portal that only works in your already-signed-in browser, without giving an AI account access or risking an accidental click.

**How `computer-use-mini` solves it:** `browser_tabs` opens the portal in an isolated agent tab group using your real Chrome profile, `browser_inspect` extracts clean page text, and `fs_write` saves a short local brief. Every portal change stays out of scope because the prompt is limited to reading.

**Copy-paste prompt:**

```text
Using my signed-in Chrome, open https://example.com/billing in a new agent tab.
List the three most recent invoices with date, amount, and status, then save
a short Markdown summary with a Sources section to ~/Documents/invoice-brief.md.
Do not click Pay, change settings, or download anything. If a 2FA prompt or
CAPTCHA appears, call browser_act with action="ask_user" and wait for me.
```

**Tools exercised:** `browser_tabs`, `browser_snapshot`, `browser_act`, `browser_inspect` (`mode="text"`), `fs_write`, `fs_read`.

**Safety notes:** Use `profile="user"` for your signed-in Chrome and keep the task read-only. `browser_act(action="ask_user")` pauses for 2FA/CAPTCHA in the Control Pill and `/ui` instead of guessing. The symlink-aware Protected Path Guard blocks `fs_write` from sensitive paths. Finish with `browser_tabs(action="release")` to leave the tab open without the agent attached. Never paste passwords, tokens, or full account numbers into the saved brief.

---

## 8. Multi-Tab Portal Reconciliation (Draft Only)

**The problem:** Checking an order in one portal against a shipping or fulfillment portal means jumping between two logged-in tabs and carefully copying values into a form, where a wrong click can submit the wrong thing.

**How `computer-use-mini` solves it:** `browser_tabs` opens and selects both tabs in the agent group, `browser_snapshot` reads each page (using `since="latest"` for small follow-up reads), and `browser_act` runs a sequence of clicks, fills, and waits with a final stop before submit.

**Copy-paste prompt:**

```text
Open https://example.com/orders and https://example.org/shipping in separate
agent tabs. Compare the five newest orders and flag any status mismatches.
For the first mismatch, fill in the dispute form on the shipping portal but
stop before the Submit button. Show me the filled values and ask for approval
before any submission. Verify the open tab's title and URL before filling.
```

**Tools exercised:** `browser_tabs`, `browser_snapshot`, `browser_act` (`steps[]`, `wait_for`, `observe`), `browser_inspect`, `batch`.

**Safety notes:** Use `expected_url`/`expected_title` on `browser_tabs` actions so a wrong tab fails closed. Never click Submit or a destructive control without explicit approval; use `browser_act(action="ask_user")` for 2FA and final confirmation. Keep `browser_eval` out of form entry unless the site requires it. Release both tabs when done.

---

## 9. Local File + Terminal Batch Workflow

**The problem:** A small config bug needs a surgical edit, a test run, and a clean rollback path if the edit is wrong; doing it manually across an editor and terminal is slow.

**How `computer-use-mini` solves it:** `fs_search` finds the offending line with ripgrep speed, `fs_read(mode="outline")` shows code structure, `fs_edit` supports `dry_run` and rollback IDs, and `shell_exec` or a persistent PTY runs the verification command in the same workflow.

**Copy-paste prompt:**

```text
In the repository at ~/projects/sample-app, find where the health-check timeout
is configured and show the file and line. Replace the invalid timeout value with
a valid one, run the shortest relevant test command, then report the unified
diff and test output. Use dry_run first for the edit and include the rollback_id.
Do not touch files outside ~/projects/sample-app.
```

**Tools exercised:** `fs_list`, `fs_search`, `fs_read`, `fs_edit`, `shell_exec`, `pty_start`, `pty_io`, `batch`.

**Safety notes:** Run `fs_edit` with `dry_run: true` first and keep the returned `rollback_id` for undo. The Protected Path Guard blocks writes to sensitive paths, including symlink aliases. Read-only diagnostics do not need `confirm_destructive`; leave it unset for this recipe. Avoid printing environment files or credentials in command output.

---

## 10. Background Desktop App Inspection and Edit

**The problem:** Some data lives only in a desktop app window, and taking over the mouse and keyboard to update one field disrupts whoever is using the machine.

**How `computer-use-mini` solves it:** On Linux (X11/AT-SPI2) and Windows (UIA), `desktop_observe` reads windows and controls through the accessibility tree, and `desktop_act` sends background input with `expected_title` verification so a wrong window fails closed.

**Copy-paste prompt:**

```text
Inspect the open window titled "Budget.ods" without bringing it to the foreground.
Find the row for "January" and the "Notes" column, replace the note with
"Reviewed", then verify the new value. If the window title does not match
exactly, stop and tell me instead of acting.
```

**Tools exercised:** `desktop_observe` (`mode="windows"`, `mode="window"`, `mode="hybrid"`), `desktop_act` (`steps[]`, `set_value`, `expected_title`, `observe`), `desktop_clipboard`, `fs_read` (if exporting a document).

**Safety notes:** Always pass the exact `window_title` and `expected_title`; `desktop_act` fails closed on a mismatch. Do not type passwords, recovery codes, or payment details through desktop automation. Save or export only with human approval, and remember the Protected Path Guard still applies to any file written or read via `fs_*`.

---

## 11. Remote Machine Health Check (Read-Only Triage)

**The problem:** You need a quick check of a home or work machine while away from it, without risking a restart or config change from a phone chat.

**How `computer-use-mini` solves it:** `system_info` returns a live hardware, disk, port, service, Docker and Tailscale snapshot; `shell_exec` runs read-only diagnostics; and `pty_manage(action="processes")` shows top processes. The prompt writes one concise local report.

**Copy-paste prompt:**

```text
Check this machine's health without changing anything: CPU, RAM, disk usage,
listening ports, Docker containers, and any failed systemd services if present.
Also list the top five processes by memory. Write a short Markdown report with
three findings and suggested next steps to ~/Desktop/health-report.md.
Do not stop, restart, or modify any service or container.
```

**Tools exercised:** `system_info`, `shell_exec`, `pty_manage` (`action="processes"`), `fs_write`, `batch`.

**Safety notes:** Keep every command read-only and never pass `confirm_destructive=true` for triage. The Protected Path Guard applies to the report path. Redact hostnames, tokens, and log lines that may contain credentials before saving. The same prompt works over a private capability URL or tunnel, so no public port or open proxy is required.

---

## 12. Multi-Source Research With Parallel `batch`

**The problem:** Comparing a handful of public pages or docs takes several round-trips, and each fetch can flood the model context with navigation chrome.

**How `computer-use-mini` solves it:** `batch(parallel=true)` fans out `browser_inspect(mode="fast_fetch")` calls in one tool call, and `fs_write` saves a compact brief with sources.

**Copy-paste prompt:**

```text
Fetch these three URLs in parallel: https://example.com/a, https://example.com/b,
and https://example.com/c. Extract their main points about rate limiting,
compare where they disagree, and save a Markdown brief with a Sources section
to ~/notes/rate-limit-brief.md.
```

**Tools exercised:** `batch`, `browser_inspect` (`mode="fast_fetch"`, `mode="text"`), `browser_tabs`, `fs_write`, `fs_read`.

**Safety notes:** `browser_inspect` uses the SSRF-safe fetch path and returns bounded text (`max_chars`). Do not save cookies, authenticated URLs, or private query strings in the brief. Verify the cited pages before trusting a summary, and keep writes within allowed folders.
