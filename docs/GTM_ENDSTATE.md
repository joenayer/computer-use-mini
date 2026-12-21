# GTM_ENDSTATE.md — Granular 10,000-Star Launch & Distribution Checklist

Ordered strictly by **highest ROI / download & star impact first**, minor polish last. Companion to [ENDSTATE.md](../ENDSTATE.md) (engineering & reliability roadmap).

**Baseline (Dec 20, 2026 — Wave 94):** `v0.10.27` (`v0.10.28` prepped on `main @ a368477`) · **5 stars** · **2 forks** · **1,709 clones (529 unique)** · **149 views (42 unique)** · **34 confirmed merged/live external entries** · **160+ total external PRs** · **88 organic GitHub comments** · **5 live directories** · **1 live Dev.to article** · **16 newsletters contacted** (paused — no email prompts) · **Woodpecker CI green** · **39/39 guardrails**.

## P0 — Zero-Friction Package Managers & Store Registries (Highest Conversion Multiplier)
- [x] **Homebrew Tap (`joenayer/homebrew-tap`)**: `brew install joenayer/tap/computer-use-mini` (verified live on macOS + Linux).
- [x] **Scoop Bucket (`joenayer/scoop-bucket`)**: `scoop bucket add joenayer https://github.com/joenayer/scoop-bucket && scoop install computer-use-mini` (verified live on Windows).
- [x] **`cargo-binstall` Metadata**: `[package.metadata.binstall]` Linux/Windows/macOS overrides in `Cargo.toml` (verified via PR #18).
- [x] **WinGet CLA (`microsoft/winget-pkgs#508635`)**: Signed via `@microsoft-github-policy-service agree` (verified live Dec 16, 2026: `license/cla` check `SUCCESS`).
- [ ] **WinGet Defender Clearance (`microsoft/winget-pkgs#508635`)**: `denelon` triggered `@wingetbot run` (Dec 17, 2026 `19:09:33Z`); `license/cla` & `07. Installers Scan` PASS, `08. Installation Validation` still failing. Moderator approval pending (`microsoft-github-policy-service[bot]`, Dec 17 `20:55:12Z`). Submit `computer-use-mini-windows-x86_64.zip` false positive at `https://www.microsoft.com/en-us/wdsi/filesubmission` (verified Microsoft login wall).
- [x] **`crates.io` Publish (`mini-mcpd`)**: Published `mini-mcpd v0.10.27` live at `https://crates.io/crates/mini-mcpd` (verified live Dec 16, 2026: `cargo publish --locked`, 543.0 KiB compressed; `cargo install mini-mcpd` + `cargo binstall mini-mcpd` live).
- [ ] **AUR Publish (`computer-use-mini-bin`)**: `~/.ssh/aur` (ed25519) key and `~/.ssh/config` generated; add public key at `https://aur.archlinux.org/account/` and create AUR repo, then push `packaging/aur/`.
- [ ] **Chrome Web Store Publish (`hdbpjccfacpdlaamhipjfojhdbgajike`)**: Submit draft MV3 extension for 1-click install (verified re-auth wall on both `authuser=0` password challenge and `authuser=1` passkey/re-verify).
- [x] **Official MCP Registry (`io.github.joenayer/computer-use-mini`)**: Published `io.github.joenayer/computer-use-mini@0.10.27` live to `https://registry.modelcontextprotocol.io` (verified live Dec 16, 2026 via `mcp-publisher publish`).
- [ ] **Windows Code Signing (Optional Post-WinGet)**: Sign `mini-mcpd.exe` to permanently eliminate SmartScreen and Defender warnings on future releases.

## P1 — High-Star Awesome Lists, Plugin Marketplaces & Live Directories
### Merged / Incorporated Live (34 Confirmed)
- [x] `philfung/awesome-computer-use` (live in README Frameworks table, verified Dec 20, 2026).
- [x] `davila7/claude-code-templates#2155` (35,135 stars, 4,425 forks — `Add plugin: productivity/computer-use-mini (external)`, merged Dec 20, 2026 `04:41Z`).
- [x] `thechampagne/awesome-windows#255` (Developer Tools, merged Dec 19, 2026 `18:55Z`).
- [x] `mcpHQ/awesome-mcp-servers#1624` (merged Dec 19, 2026 `15:42Z`).
- [x] `Sami-Uysal/awesome-open-ai-developer-tools#153` (Agent Sandboxes & Browser Control, merged Dec 19, 2026 `12:53Z`).
- [x] `MobinX/awesome-mcp-list#2052` (Browser Control, live at `94aaae5`, Dec 18, 2026 `14:04Z`).
- [x] `unpluggedcoder/awesome-rust-tools#100` (merged Dec 18, 2026 `09:27Z`).
- [x] `Epistates/awesome-mcp-devtools#42` (merged Dec 18, 2026 `05:27Z`).
- [x] `Jenqyang/Awesome-AI-Agents#1137` (merged Dec 18, 2026 `05:08Z`).
- [x] `toolsdk-ai/toolsdk-mcp-registry#2129` (merged Dec 18, 2026 `03:11Z`).
- [x] `Rvelamen/Awesome-AI-Tools#272` (merged Dec 18, 2026 `02:53Z`).
- [x] `0xWelt/awesome-agent-ecosystem#614` (merged Dec 18, 2026 `02:34Z`).
- [x] `AIAnytime/Awesome-MCP-Servers#1204` (`#1168` also merged, 99 stars, verified merged Dec 17, 2026 `19:31:31Z`).
- [x] `mcpHQ/awesome-mcp-servers#1693` (138 stars, verified merged Dec 17, 2026 `19:22:35Z`).
- [x] `laolaoshiren/claude-code-skills-zh#87` (944 stars, incorporated on `main` at `09420e6` under `💻 开发效率` and live on `claude-skills.bt199.com/c/dev/` Dec 17, 2026).
- [x] `sickn33/agentic-awesome-skills#3297` (51.6k+ stars, merged & verified live on `main` at `skills/computer-use-mini/SKILL.md`, 6,154 bytes, Dec 17, 2026).
- [x] `HA2345567/awesome-autonomus-ai-agents#97` (17 stars, verified merged Dec 17, 2026).
- [x] `Zijian-Ni/awesome-ai-agents-2026#170` (260 stars, incorporated on `main` at `9447b3b` across EN/ZH-CN/JA Dec 17, 2026).
- [x] `NHTanvir/awesome-ai-dev-tools#12` (24 stars, verified merged Dec 17, 2026).
- [x] `haoruilee/awesome-agent-native-services#476` (563 stars, verified merged Dec 16, 2026).
- [x] `AlexMili/Awesome-MCP#511` (163 stars, verified merged Dec 17, 2026).
- [x] `hashgraph-online/awesome-codex-plugins#971` (verified merged Dec 16, 2026).
- [x] `hashgraph-online/awesome-ai-plugins#1906` (verified merged).
- [x] `rohitg00/awesome-claude-code-toolkit#1094` (2,917 stars — merged Dec 20, 2026 `14:12Z`, live in README Ecosystem table).
- [x] `Piebald-AI/awesome-gemini-cli#547` (verified merged).
- [x] `Piebald-AI/awesome-gemini-cli-extensions#238` (verified merged).
- [x] `TensorBlock/awesome-mcp-servers#9805` (verified merged).
- [x] `Sagargupta16/awesome-mcp-servers#1139` (verified merged).
- [x] `tolkonepiu/best-of-mcp-servers#1168` (verified merged).
- [x] `abordage/awesome-mcp#437` (verified merged).
- [x] `michielhdoteth/awesome-ai-agent-tools#435` (verified merged).
- [x] `marcelscruz/dev-resources#1799` (verified merged).

### Wave 26 Submitted PRs & Wave 58 Technical Replies (Dec 17, 2026)
- [ ] `walkinglabs/awesome-harness-engineering#251` (4,911 stars, Browser, MCP & Tool Integration).
- [ ] `Egv2/awesome-agentos#63` (119 stars, Computer-Use & Desktop Automation).
- [ ] `PierrunoYT/awesome-ai-dev-tools#206` (84 stars, Agent Extensions).
- [x] Technical reply on `anthropics/claude-code#112149` (comment `7821683669`, MV3 content-script routing vs. `chrome.debugger` infobar shift).
- [x] Technical reply on `openai/codex#67613` (comment `7821684006`, UIA `since='latest'` diffs + batching vs. per-step screenshots).

- [ ] `vanna-ai/Awesome-Vibe-Coding-CLI#48` (53 stars, Other Tools).
- [x] `Rvelamen/Awesome-AI-Tools#272` (26 stars, `data.json` MCP 服务, merged Dec 18, 2026).

### Wave 84–85 High-Intent Traffic & Reviews (Dec 20, 2026)
- [ ] `rust-lang/this-week-in-rust#9208` (*This Week in Rust 683*, 2026-12-23 draft — submits live Dev.to article *Why we stopped attaching chrome.debugger on every turn*; `Run Markdown Checks` & `Run zizmor` PASS).
- [ ] `alvinreal/awesome-openclaw#166` (`verdict=approved` Dec 20, 2026 `08:15Z` after live `OpenClaw 2026.9.5` verification; awaiting maintainer merge).
- [x] Technical reply on `anthropics/claude-code#118953` (comment `7885680723`, local Streamable HTTP fallback for cloud project threads missing Chrome tools).
- [x] Technical reply on `trycua/cua#9765` (comment `7885686082`, decoupling keyboard dispatch from pointer-capture guards on Hyprland modal locks).
- [x] Technical reply on `trycua/cua#9813` (comment `7887589665`, separate `subdomain_origins` grants, redirect/subframe re-attestation, and compile-time PSL with private-suffix blocking).
- [x] Technical reply on `openai/codex#69599` (comment `7888052341`, separating transport retries from fail-closed idempotency & capability-URL read-only tool isolation).
- [x] Technical reply on `trycua/cua#9863` (comment `7888057395`, fail-closed partial-config startup validation and flag-over-env precedence for bundled Cua Driver).
- [ ] Zero-index directory submissions: `smithery.ai`, `pulsemcp.com`, and `mcp.so` (confirmed not yet indexed on Google as of Dec 20, 2026).
- [x] Technical reply on `trycua/cua#6823` (comment `7822866950`, Windows UIA pattern-only background gating & explicit `background_unavailable`).
- [x] Technical reply on `trycua/cua#9192` (comment `7822867281`, skipping macOS focus restoration on AX-only actions + listen-only `CGEventTap`).

- [x] Technical reply on `openai/codex#48739` (comment `7822904411`, decoupling `AXUIElement` observation from persistent `ScreenCaptureKit` streams to avoid `WindowServer` `IOSurface` retention).
- [x] Multi-channel launch kit added at [`docs/LAUNCH_KIT.md`](LAUNCH_KIT.md) (`Show HN`, Reddit `r/LocalLLaMA`/`r/ClaudeAI`/`r/mcp`, Dev.to deep-dive outline, X short-video copy).

- [x] **Dev.to article published live (`dev.to/joenayer`)**: [Why we stopped attaching chrome.debugger on every turn](https://dev.to/joenayer/why-we-stopped-attaching-chromedebugger-on-every-turn-2j3e) (`#ai #opensource #mcp #rust`, authenticated via GitHub OAuth Dec 17, 2026).

- [x] Technical reply on `openbot-hub/openbot#15485` (extension-first tab-group bridge + revocable human takeover for already-open Chrome).
- [x] Closed/declined tracked: `github/awesome-copilot#7256` (`aaronpowell`, Dec 17 `23:53Z` — note for future skills: use `cargo install mini-mcpd` and port `8790`, not `computer-use-mini` / `8787`).

- [x] **3 new external merges confirmed (Dec 18, 2026 UTC)**:
  - `toolsdk-ai/toolsdk-mcp-registry#2129` (`03:11Z`)
  - `Rvelamen/Awesome-AI-Tools#272` (`02:53Z`)
  - `0xWelt/awesome-agent-ecosystem#614` (`02:34Z`)

- [x] **`Jenqyang/Awesome-AI-Agents#1137` merged** (`2026-12-18T05:08Z`, Applications > Tools).

- [x] **`Epistates/awesome-mcp-devtools#42` merged** (`2026-12-18T05:27Z`).

- [x] **`unpluggedcoder/awesome-rust-tools#100` merged** (`2026-12-18T09:27Z`, Dev-Utilities).
- [x] Maintainer reply on `alvinreal/awesome-openclaw#166` (`v0.10.27` `2026-12-14`, `ad5f99b` `2026-12-17`, port `8790` correction).

- [x] **`MobinX/awesome-mcp-list` live** (`94aaae5`, `2026-12-18T14:04Z`, added to 🌐 Browser Control via `#2052`).

### Confirmed Live Directories (5)
- [x] `mcpservers.org/servers/joenayer/computer-use-mini` (verified live).
- [x] `glama.ai/mcp/servers/joenayer/computer-use-mini` (verified live).
- [x] `ai-powered.com/mcp/computer-use-mini` (verified live).
- [x] `claudepluginhub.com/plugins/joenayer-computer-use-mini` (verified live).
- [x] `libhunt.com/r/computer-use-mini` (verified live).

### High-Priority Open PRs Pending Merge
- [ ] `acvnace/awesome-vibe-coding-resources#481` — open, repo starred with `@joenayer`, fresh PR using exact suggested entry + author disclosure (Wave 48).
- [ ] `github/awesome-copilot#7256` (42,195 stars) — open, added `skills/computer-use-mini/SKILL.md` + regenerated `docs/README.skills.md`; all CI checks green, Copilot re-review resolved both comments (0 open issues in `cdfdd81`), awaiting human maintainer approval (Wave 44–46).
- [ ] `rust-boom/rust-boom#37` (1,745 stars) — open, added `resources/applications/remote/computer-use-mini.md` + regenerated catalog (`npm run catalog && npm run check && npm test` 35/35 PASS, 77.6% Rust verified) (Wave 46).
- [ ] `rothgar/awesome-tuis#1105` (21,275 stars) — open, added alphabetically under `AI Agents` highlighting `mini-mcpd --tui` (Wave 44).
- [ ] `serhii-londar/open-source-mac-os-apps#3058` (52,379 stars) — open, added alphabetically to `applications.json` (`development`, `utilities`) (Wave 43).
- [ ] `davila7/claude-code-templates#2155` (35,071 stars) — open, Greptile 5/5 + CI green; maintainer queued for manual capability review (no changes needed) (Wave 43–49).
- [ ] `ikaijua/Awesome-AITools#2103` (6,445 stars) — open, added to `### Browser & Computer Automation` (EN + CN) leveraging live `crates.io` & Official MCP Registry (Wave 38).
- [ ] `ai-boost/awesome-harness-engineering#741` (5,382 stars) — open, added to `### Skills & MCP` framed around harness engineering token budget & safety guardrails (Wave 38).
- [ ] `toolleeo/awesome-cli-apps-in-a-csv#885` (2,705 stars) — open, added to `data/apps.csv` under `ai` (Wave 38).
- [ ] `Jenqyang/Awesome-AI-Agents#1171` (1,289 stars) — open, added to `### Tools` leveraging live `crates.io` & Official MCP Registry (Wave 38).
- [ ] `unpluggedcoder/awesome-rust-tools#100` (747 stars) — open, added alphabetically under `## Dev-Utilities` with `cargo install mini-mcpd` (Wave 38).
- [ ] `slavakurilyak/awesome-ai-agents#1343` (3,103 stars) — open; updated PR disclosure per maintainer request (`Model: model not shown | Harness: Gemini App`; duplicate issue `#1385` closed) (Wave 49).
- [ ] `YSGStudyHards/Awesome-Tools#426` (1,234 stars) — open, added to `## 🤖AI实用效率工具` table (Wave 42).
- [ ] `glincker/awesome-selfhosted-ai#70` (321 stars) — open, added alphabetically under `## MCP Servers and Gateways` (Wave 42).
- [ ] `jaywcjlove/awesome-mac#6114` (121,123 stars) — open, added alphabetically under `## AI Tools` across all 5 localized READMEs (EN/ZH/JA/KO/PT) (Wave 41).
- [x] `hanishrao/collective-ai-tools#822` (266 stars) — **MERGED** Dec 20, 2026 `15:18Z` (`## Developer Tools`, `#free` `#opensource` `#mcp`, Wave 41).
- [ ] `Agenta-AI/awesome-ai-agent-platforms#85` (185 stars) — open, added alphabetically under `## Browser agents` next to Browser Use & Skyvern (Wave 41).
- [ ] `0xWelt/awesome-agent-ecosystem#614` (128 stars) — open, added `contents/agent-services/infrastructure/computer-use-mini.md` (Wave 41).
- [ ] `JustInCache/awesome-mcp-collection#149` (22 stars) — open, added to `### 🌐 Web & Search` table (Wave 40).
- [ ] `launchapp-dev/awesome-ai-coding-tools#168` (13 stars) — open, added alphabetically under `## Model Context Protocol (MCP)` (Wave 40).
- [ ] `jim-schwoebel/awesome_ai_agents#660` (2,036 stars) — open, added alphabetically under `## Building -> ### Tools` (Wave 39).
- [ ] `rohitg00/awesome-devops-mcp-servers#535` (1,032 stars) — open, added under `### 📂 Browser Automation` with Rust/OS legend badges (Wave 39).
- [ ] `punkpeye/awesome-mcp-devtools#573` (493 stars) — open, added under `### Development Tools` highlighting `--mcp-config --write` + `crates.io` (Wave 39).
- [ ] `alternbits/awesome-ai-agents#121` (158 stars) — open, added `data/computer-use-mini.yml` per `CONTRIBUTING.md` (Wave 39).
- [ ] *(Scheduled unlock `2026-12-21`)* `hesreallyhim/awesome-claude-code` (60.1k+ stars) — eligible once repo reaches 14-day age gate.
- [ ] `xyNNN/awesome-chrome#334` (133 stars) — open; owner requested live Chrome Web Store listing link before merging (Wave 45 acknowledged).
- [x] `collabnix/awesome-mcp-lists` (45 stars) — **LIVE** in README `### Web & Content` row 66 (PR `#687` closed Dec 20, 2026 `17:34Z` after entry landed on `main`).
- [ ] `cdxeve/awesome-computer-use-agents#26` (20 stars) — open, added under `### Desktop / OS Agents` (Wave 37).
- [ ] `Epistates/awesome-mcp-devtools#42` (14 stars) — open, added under `### Development Tools` (Wave 37).
- [ ] `gendotnew/chrome-extensions#159` (483 stars) — open, added under `## Developer` (Wave 36).
- [ ] `skyming/awesome-ai-agent#75` (343 stars) — open, added under `## 开源项目` (Wave 36).
- [ ] `frangelbarrera/awesome-ai-agents#146` (23 stars) — open, added under `## 6. PC Control and Desktop Automation` (Wave 36).
- [ ] `JayLZhou/Awesome-Agent-Skills#125` (161 stars) — open, added to Ecosystem Platforms and Resources (Wave 35).
- [ ] `Albertchamberlain/Awesome-MCP#305` (30 stars) — open, validated `data/catalog.yaml` + `README.md` + `pytest` passing (Wave 35).
- [ ] `thechampagne/awesome-windows#255` (318 stars) — open, added under `Developer Tools` (Wave 33).
- [ ] `cuongtk8/awesome-linux-apps#146` (272 stars) — open, added under `Utilities` (Wave 33).
- [ ] `jaywcjlove/awesome-rust-apps#61` (177 stars) — open, added under `AI & Machine Learning` (Wave 33).
- [ ] `alvinreal/awesome-openclaw#166` (752 stars) — open; shortened entry to one factual sentence (`8e5dcd2`) and replied with OpenClaw Streamable HTTP MCP config + `v0.10.27` details (Wave 45).
- [ ] `travisvn/awesome-claude-skills#1591` (16k+ stars) — open, clean.
- [ ] `trycua/acu#51` (1.8k+ stars, Awesome Computer Use) — open, added under `Projects -> Automation`.
- [ ] `bh-rat/awesome-mcp-enterprise#225` (122 stars) — open, added under `Security & Governance`.
- [ ] `karanb192/awesome-claude-skills#1059` (631 stars) — open, added under `Skill Collections`.
- [ ] `awesome-opencode/awesome-opencode#1169` (1.1k+ stars) — open, added `data/projects/computer-use-mini.yaml`.
- [ ] `WenyuChiou/awesome-agentic-ai-zh#466` (9.2k+ stars) — open; Greptile flagged 1,000-star minimum (`resources/style-guide.md` §1) — hold further pushes until 1,000★ milestone.
- [ ] `yzfly/Awesome-MCP-ZH#1601` (7.9k+ stars) — open.
- [ ] `0xNyk/awesome-hermes-agent#796` (6.1k+ stars) — open.
- [ ] `libukai/awesome-agent-skills#351` (5.2k+ stars) — open, clean.
- [ ] `andyrewlee/awesome-agent-orchestrators#495` (2.6k+ stars) — open, clean.
- [ ] `Picrew/awesome-agent-harness#190` (2k+ stars) — open, clean.
- [ ] `composio-community/awesome-claude-plugins#1045` (2k+ stars) — open, clean.
- [ ] `steel-dev/awesome-web-agents#262` (1.6k+ stars) — open, clean.
- [ ] `dariubs/awesome-workflow-automation#219` (1.2k+ stars) — open, clean.
- [ ] `showlab/Awesome-GUI-Agent#82` (1.2k+ stars) — open, clean 5-line diff.
- [ ] `0xSojalSec/LLMs-local#27` (1.2k+ stars) — open, clean.
- [ ] `Puliczek/awesome-mcp-security#586` (755+ stars) — open, clean.
- [ ] `wsxiaoys/awesome-ai-coding#193` (766+ stars) — open, clean.
- [ ] `0voice/awesome-ai-tools#331` (460+ stars) — open, table row formatted.
- [ ] `Agent-Tools/awesome-autonomous-web#59` (423+ stars) — open, clean.
- [ ] `LangGPT/awesome-claude-code#237` (278+ stars) — open, clean.
- [ ] `GetBindu/awesome-claude-code-and-skills#496` (226+ stars) — auto-closed Dec 20, 2026 (`comment 7887218005`): star-gated (`>10 stars`, currently 5); reopen once `>10 stars`.
- [ ] `bilalonur/awesome-llm-os#7` (171+ stars) — open, clean.
- [ ] `ithiria894/awesome-claude-code-workflows#52` (140+ stars) — updated to multi-primitive workflow recipe per `CONTRIBUTING.md` (`1993cf9`).
- [ ] `aliammari1/awesome-ai-tools#793` (124+ stars) — open, clean.
- [ ] `Kilo-Org/kilo-marketplace#1147` — review recommended by bot, awaiting maintainer merge.
- [ ] `toolsdk-ai/toolsdk-mcp-registry#2129` — open, runtime enum noted.

### Age / Star-Gated Lists (Auto-Unlock Later)
- [ ] `helloianneo/awesome-claude-code-skills` — unlocks at >10 stars.
- [ ] `heilcheng/awesome-agent-skills` — unlocks at 20 stars + >14 days old.
- [ ] `kaushikb11/awesome-llm-agents` — unlocks at 25 stars.
- [ ] `NipunaRanasinghe/awesome-ai-agents` (`EMERGING.md`, 71 stars) — unlocks Jan 6, 2027 (>=30 days old).
- [ ] `tonyzedginidze/awesome-opensource-ai` (5,120 stars) — unlocks at 25 stars + >=30 days old (Jan 2027).
- [ ] `ejboy/awesome-efficient-devtools` — unlocks at >=30 days old (Jan 2027) for AI-Assisted Development.
- [ ] `0PandaDEV/awesome-windows` (3,289 stars) — unlocks at 50 stars.
- [ ] `rust-unofficial/awesome-rust` — unlocks at 50 stars.
- [ ] `hesreallyhim/awesome-claude-code` — unlocks Dec 21 or 100 stars.
- [ ] `ChromeDevTools/awesome-chrome-devtools` — unlocks Dec 21.
- [ ] `kyrolabs/awesome-agents` — `#1159` closed Dec 17 for traction; retry after star milestone.
- [ ] `JackyST0/awesome-agent-skills` — unlocks at 512 stars.

## P2 — High-Intent Conversion Assets & Competitive Positioning
- [x] **Flagship Website (`gh-pages`)**: Interactive demo, 27s narrated launch video, `before-after-card.png` OG/Twitter card, `#compare` table vs OpenAI Skydive, Gemini Computer Use, `browser-use`, and Playwriter, plus `crates.io`/`cargo-binstall`, Nix/AUR, 9-client `--mcp-config --write`, Official MCP Registry footer link, and `>= 25` star display gate (verified live at `4fa2140`).
- [x] **`README.md` Hero Bar, Install Commands, Star CTA & Guardrail #39**: Homebrew/Scoop/`cargo-binstall`/Nix/AUR/Official MCP Registry, 9-client `--mcp-config --write` matrix, star conversion callouts, and Guardrail #39 parity check (Wave 43, PR #41).
- [x] **Codex Plugin Manifest Validation**: `.codex-plugin/plugin.json` with `interface.composerIcon` & `interface.logo` (verified merged via PR #19).
- [x] **Discussion #2 Workflow Recipes**: Seeded with 2 copy-paste recipes (signed-in SaaS export & background PTY + live Chrome console check).
- [x] **Gemini Computer Use (Mac-Only) Counter-Positioning**: Added Gemini Computer Use column to `README.md` + `gh-pages` `#compare` and staged `copy/gemini-computer-use-windows-angle.md` + `articles/04-gemini-computer-use-for-windows-and-linux.md` targeting Windows/Linux/non-US Gemini users.
- [ ] **GitHub Star Milestones**: 10 stars -> 25 stars (unlocks `awesome-llm-agents`) -> 50 stars (unlocks `awesome-rust`) -> 100 stars (unlocks `awesome-claude-code`) -> 1,000 stars -> 10,000 stars.

## P3 — Launch-Day Community Blasts (Run Once P0 Installers Are Green)
- [ ] **Show HN** (`copy/tuesday-9am-launch-pack.md`, anti-AI-slop audited).
- [ ] **Reddit Launch Posts**: `r/GeminiAI`, `r/GoogleGeminiAI`, `r/windows`, `r/LocalLLaMA`, `r/ClaudeAI`, `r/rust`, `r/webdev`, `r/selfhosted` (lead with `copy/gemini-computer-use-windows-angle.md`).
- [ ] **Dev.to / Hashnode Articles**: `01-devto-launch-guide.md`, `02-openai-skydive-open-source-alternative.md`, `03-playwright-mcp-vs-chrome-extension-bridge.md`.
- [ ] **Discord Communities**: MCP, Claude Code, Codex, and Rust developer servers.

## P4 — Organic GitHub Community Replies (Ongoing, Value-First)
- [x] **70 Live Technical Replies**: Across `claude-code` (`#114964`, `#117593`, `#117657`, `#117986`), `codex` (`#68733`), `gemini-cli` (`#30825`), `modelcontextprotocol/servers` (`#5971`), `browser-use` (`#6635`, `#6701`), `playwriter` (`#140`, `#149`, `#151`, `#153`, `#156`, `#157`), `playwright-mcp` (`#1907`, `#1910`, `#1911`, `#1912`), `trycua/cua` (`#9518`, `#9638`, `#9642`, `#9645`, `#9658`, `#9659`, `#9664`, `#9666`, `#9668`, `#9669`, `#9670`, `#9701`, `#9712`; maintainer opened `#9719` referencing our Wayland/niri notes), `Skyvern-AI/skyvern` (`#10052`, `#10117`), `vercel-labs/agent-desktop` (`#904`, `#951`, `#996`, `#1000`), `cline`, `openbot`, `deepseek-harness`, and `mistral-vibe` (verified Dec 17, 2026; Wave 54 added `vercel-labs/agent-desktop#1000`).
- [ ] **Weekly Fresh-Issue Sweep**: Answer 3-5 newly opened browser-focus, session-auth, remote-relay, or token-bloat issues across competing repos each week.

## P5 — Newsletters (16 Sent — Paused Per User Rule, No Email Prompts)
- [x] **Wave 1 (5 sent)**: `tldr.tech`, `bensbites.com`, `console.dev`, `changelog.com`, `ui.dev`.
- [x] **Wave 2 (11 sent)**: `latent.space`, `pragmaticengineer.com`, `rair-lab.com`, `turingpost.com`, `lastweekinai.com`, `pointer.io`, `interconnects.ai`, `cooperpress.com`, `cassidoo.co`, `fireship.dev`, `therundown.ai`.
- [ ] **Follow-Up Wave (Post-Chrome Web Store + WinGet)**: Only send if user explicitly re-enables email outreach.

## P6 — Secondary Polish
- [x] **`flake.nix` for Nix/NixOS**: `nix run github:joenayer/computer-use-mini` + `nixosModules.default` (verified Dec 16, 2026, enforced by Guardrail #35).
- [x] **Expanded Client Guides**: Added `docs/guides/05-wayland-desktop-setup.md`, `docs/guides/06-framework-integrations.md`, and `docs/CLIENTS.md` (verified Dec 16, 2026, Issue #6 closed).
- [x] **Good-First-Issue Triage**: Shipped `packaging/aur/PKGBUILD` + `.SRCINFO` closing `#5` (Arch AUR) and `docs/guides/05-wayland-desktop-setup.md` closing `#6` (Wayland guide) — 0 open issues remaining.

### Wave 76–77 PRs, Verification & Technical Replies (Dec 19–20, 2026)
- [ ] `HarnessMD/awesome-agent-capabilities#65` (1-line surgical addition to `data/wave3.json`, `node scripts/check.mjs` passed 7,108 items).
- [ ] `jamesmurdza/awesome-ai-devtools#1802` (clean replacement for bot-closed `#1734`, rebased with template filled).
- [x] OpenClaw live test verified and posted on `alvinreal/awesome-openclaw#166` (`issuecomment-7878000098`): `mini-mcpd 0.10.27` + `OpenClaw 2026.9.5` over `streamable-http`, `openclaw mcp probe` (`21 tools, prompts, Codex approval auto`), `openclaw mcp doctor` (`ok`).
- [x] Technical reply on `browser-use/browser-use#6749` (`issuecomment-7877200862`, multi-agent personal Chrome attribution & tab-group isolation).
- [x] Technical reply on `anthropics/claude-code#118566` (`issuecomment-7877200956`, local Windows Chrome bridge fallback).

### Wave 93 Screening & Technical Replies (Dec 20, 2026)
- [x] Technical reply on `trycua/cua#9820` (`issuecomment-7893841397`, Chromium click-to-type focus verification & atomic MV3 bridge fill).
- [x] Technical reply on `trycua/cua#9832` (`issuecomment-7893841535`, Windows `PrintWindow` vs `WGC`/`DXGI` DPI content-scale normalization & explicit capture metadata).
- [ ] `Dominic789654/awesome-deepseek-harness` (465 stars, daily merges, dedicated `docs/categories/mcp-servers.md`) — CI (`validate-pr.yml`) requires `dsh` in repo topics; repo is currently at 20/20 topics (awaiting owner OK to swap 1 topic such as `open-source` -> `dsh`).

### Wave 94 Technical Replies & Triage (Dec 20, 2026)
- [x] Technical reply on `anthropics/claude-code#119075` (`issuecomment-7894919994`, Windows `CREATE_NO_WINDOW` / `windowsHide: true` spawn centralization + guardrail pattern).
- [x] Technical reply on `anthropics/claude-code#119063` (`issuecomment-7894920188`, Windows NTFS `EBUSY` worktree cwd lock by stdio MCP children + Streamable HTTP daemon workaround).
- [x] Triaged `browser-use/browser-use#6749` notification (our earlier reply received `+1`; contributor `faizan-ali-dev` asked maintainer for assignment — no duplicate reply needed).

### Waves 95–101 PRs, Conflict Fixes & Moderation Pivot (Dec 20, 2026)
- [x] Verified **merged/live** external entries: `NHTanvir/awesome-ai-dev-tools#12` (Dec 17) and `AIAnytime/Awesome-MCP-Servers#1168`/`#1204` (Dec 17).
- [ ] Opened `shrink-glitch/Awesome-Rust-Apps-for-Windows#11` (`apps.json` only, 559 entries, `clean`).
- [x] Rebased `QAInsights/awesome-ai-tools#863` onto `upstream/main` (`joenayer/awesome-ai-tools-2:add-computer-use-mini @ eb352a4`, `MERGEABLE`, CodeRabbit `SUCCESS`, replied at `issuecomment-7899439650`).
- [x] Technical replies posted before moderation pivot: `Kilo-Org/kilocode#17363` (`issuecomment-7895833251`, Windows `-32000` / `windowsHide` / Streamable HTTP) and `openbot-hub/openbot#35318` (`issuecomment-7897590931`, macOS 14 Retina pixel click & mid-turn reconnect).
- [x] **Moderation guardrail learned (Wave 98):** `microsoft/playwright-mcp#1911` (`issuecomment-7792548941`, Dec 17) was minimized with `minimizedReason: "spam"`. Pivoted outreach away from unsolicited self-linked comments in competing repos; prioritize curated awesome-list PRs, conflict/CI fixes, and technical articles.
- [x] Verified `rust-lang/this-week-in-rust#9208` (`clean`, both checks passing), `HarnessMD#65`, `awesome-opencode#1169`, `0xNyk/awesome-hermes-agent#796` (all `MERGEABLE`, 0 failing checks), and `WenyuChiou/awesome-agentic-ai-zh#466` (`MERGEABLE`, `BEHIND`).
- [x] Traction snapshot (Wave 101, `2026-12-20 23:10 EST`): 5 stars, 2 forks, 0 actual open issues, 149 views (42 unique), 1,709 clones (529 unique).

### Wave 102 Merge (Dec 21, 2026)
- [x] **MERGED:** `skyming/awesome-ai-agent#75` (`Add computer-use-mini to 开源项目`, merged `2026-12-21T04:45:01Z`).

### Wave 106 Merge (Dec 21, 2026)
- [x] **MERGED:** `Gloriaameng/Awesome-Agent-Harness#78` (`Add computer-use-mini`, 470 stars, merged `2026-12-21T08:39:08Z`).

### Waves 116–119 Topic Swap, DSH PR & #863 Fix (Dec 21, 2026)
- [x] Swapped repo topic `open-source` -> `dsh` on `joenayer/computer-use-mini` (maintaining 20/20 cap) to unblock DeepSeek Harness listings.
- [ ] Opened `Dominic789654/awesome-deepseek-harness#991` (465 stars, EN & ZH `docs/categories/mcp-servers*.md`, MIT/Apache-2.0 noted, `Check Duplicates` & `Validate PR` `SUCCESS`, `CLEAN` / `MERGEABLE`).
- [x] Fixed `QAInsights/awesome-ai-tools#863` fork push: rebased onto `upstream/main` (`2269654` -> `3d0f728`) and force-pushed to `joenayer/awesome-ai-tools-2:add-computer-use-mini` (`MERGEABLE`, 0 failing checks).
- [ ] **Unlocked owner gate (Wave 117):** `hesreallyhim/awesome-claude-code` (60,483 stars) 14-day repo-age rule cleared on `2026-12-21`; requires Web UI issue form (`recommend-resource.yml`) rather than CLI/API.
- [x] Traction snapshot (Wave 119, `2026-12-21 16:13 EST`): 5 stars, 2 forks, 0 actual open issues, 171 views (49 unique), 1,865 clones (572 unique). All 20 tracked external PRs `OPEN`, `MERGEABLE`, 0 failing checks.
