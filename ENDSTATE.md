# ENDSTATE.md — `computer-use-mini` GTM & 10,000-Star Roadmap

This document tracks the end-state launch and distribution roadmap for `joenayer/computer-use-mini`, ordered strictly from highest-impact distribution, package-registry, and community channels down to lower-leverage polish.

## P0 — Package Managers & Zero-Friction Install Registries (Highest Impact)
- [x] **Homebrew Tap (`joenayer/homebrew-tap`)**: `brew install joenayer/tap/computer-use-mini` (macOS + Linux).
- [x] **Scoop Bucket (`joenayer/scoop-bucket`)**: `scoop bucket add joenayer https://github.com/joenayer/scoop-bucket && scoop install computer-use-mini` (Windows).
- [x] **`cargo-binstall` Metadata**: `[package.metadata.binstall]` Linux/Windows overrides in `Cargo.toml` (PR #18).
- [ ] **WinGet (`microsoft/winget-pkgs#508635`)**: `winget install joenayer.ComputerUseMini`. Blocked on:
  1. Owner CLA comment (`@microsoft-github-policy-service agree`) on PR #508635.
  2. Microsoft Defender false-positive scan (`validationDefender`) submission at Microsoft Security Intelligence.
- [ ] **crates.io (`cargo install` / `cargo binstall mini-mcpd`)**: Requires `cargo login` token (`~/.cargo/credentials.toml`) to publish `mini-mcpd`.
- [ ] **AUR (`computer-use-mini-bin`)**: `PKGBUILD` and `.SRCINFO` ready; requires AUR account + SSH key (`~/.ssh/aur`) to push.
- [ ] **Chrome Web Store (`hdbpjccfacpdlaamhipjfojhdbgajike`)**: Publish companion MV3 extension for 1-click browser install.

## P1 — High-Star Awesome Lists, Plugin Marketplaces & Directories
- [x] **10 Merged Awesome-List & Plugin PRs**:
  - `hashgraph-online/awesome-codex-plugins#971`
  - `hashgraph-online/awesome-ai-plugins#1906`
  - `Piebald-AI/awesome-gemini-cli#547`
  - `Piebald-AI/awesome-gemini-cli-extensions#238`
  - `TensorBlock/awesome-mcp-servers#9805`
  - `Sagargupta16/awesome-mcp-servers#1139`
  - `tolkonepiu/best-of-mcp-servers#1168`
  - `abordage/awesome-mcp#437`
  - `michielhdoteth/awesome-ai-agent-tools#435`
  - `marcelscruz/dev-resources#1799`
- [x] **5 Confirmed Live Directories**: `mcpservers.org`, `glama.ai`, `ai-powered.com`, `claudepluginhub.com`, `libhunt.com`.
- [ ] **Active High-Star Open PRs (CI Green / Maintainer Review)**:
  - `travisvn/awesome-claude-skills#1591` (16k+ stars), `WenyuChiou/awesome-agentic-ai-zh#466` (9.2k+ stars), `yzfly/Awesome-MCP-ZH#1601` (7.9k+ stars), `0xNyk/awesome-hermes-agent#796` (6.1k+ stars), `libukai/awesome-agent-skills#351` (5.2k+ stars), `kyrolabs/awesome-agents#1159` (3k+ stars), `andyrewlee/awesome-agent-orchestrators#495` (2.6k+ stars), `composio-community/awesome-claude-plugins#1045` (2k+ stars), `Picrew/awesome-agent-harness#190` (2k+ stars), `steel-dev/awesome-web-agents#262` (1.6k+ stars), `dariubs/awesome-workflow-automation#219` (1.2k+ stars), `showlab/Awesome-GUI-Agent#82` (1.2k+ stars), `0xSojalSec/LLMs-local#27` (1.2k+ stars), `Puliczek/awesome-mcp-security#586` (755+ stars).
- [ ] **Star/Age-Gated Lists (Auto-Unlock at Thresholds)**:
  - `heilcheng/awesome-agent-skills` (20 stars + >14 days), `kaushikb11/awesome-llm-agents` (25 stars), `rust-unofficial/awesome-rust` (50 stars), `hesreallyhim/awesome-claude-code` (Dec 21 / 100 stars), `ChromeDevTools/awesome-chrome-devtools` (Dec 21).

## P2 — Competitive Positioning, Launch Channels & Community Conversion
- [x] **Flagship Website (`gh-pages`)**: Interactive demo, 27s narrated launch video, OG/Twitter preview card, and `#compare` table vs OpenAI Skydive, `browser-use`, and Playwriter.
- [x] **`README.md` Conversion**: Hero link bar, Homebrew/Scoop/binstall install commands, `gpt-6.2-sol` benchmark table, and side-by-side comparison vs OpenAI Skydive, `browser-use`, and Playwriter.
- [x] **Community & Discussions**: Seeded Discussion #2 (`Show what you automated with computer-use-mini`) and posted 27+ organic technical replies across `claude-code`, `codex`, `gemini-cli`, `browser-use`, `playwriter`, and `playwright-mcp`.
- [ ] **Launch Day Blasts (Show HN, r/LocalLLaMA, r/ClaudeAI, r/rust, Dev.to)**: Scheduled after WinGet + Chrome Web Store + `crates.io` install paths are all 1-click green.

## P3 — Secondary Polish
- [ ] `flake.nix` for Nix/NixOS users.
- [ ] Additional framework/client guides in `docs/guides/`.
