# ENDSTATE.md — Canonical Project End-State & Priority Roadmap

> **Mandatory Pre-Work Read**: Every contributor and AI agent must read this file alongside `AGENTS.md` and `CONSTRAINTS.md` before starting work. Focus on the **highest-priority unchecked (`- [ ]`) item** first—core reliability and end-to-end capabilities before small optimizations.
> **Verification Rule**: Only mark an item `- [x]` after live or CI verification passes; every `- [x]` item must include concrete verification evidence in parentheses.

## P0 — Core Cross-Platform Reliability & Live End-to-End Parity
- [x] **Headless Linux & Windows 11 Daemon Parity**: `mini-mcpd` v0.10.27 running 24/7 on Linux (`systemd --user`, `17.3 MB` RSS) and Windows 11 Drive D (`ComputerUseMiniMcp`, `hwnd=0`, `13.56 MB` WS) with `CREATE_NO_WINDOW` enforced everywhere (verified live Dec 16, 2026: `mini-mcpd --doctor --json` `ok: true` on both hosts).
- [x] **Signed-In Chrome MV3 Extension & Hostile-DOM Parity**: Extension connected on Linux Chrome 156 and Windows Chrome 158, zero `chrome.debugger` banners, 45/45 extension unit tests and 15/15 hostile-DOM E2E checks passing (verified Dec 16, 2026).
- [x] **Windows Tailscale & Guardrail Hardening**: Default Tailscale install-path fallback on Windows/macOS, expanded `~` path guard, Windows `rd /s/q` + `find -O3` guard blocks, atomic update `OwnedMutexGuard`, streaming SHA-256 (verified Dec 16, 2026: 331/331 Rust tests, `tailscale_ipv4: "100.70.23.31"` live on Windows).
- [x] **Windows 11 Live E2E Suite Parity (`tests/e2e_suite.py`)**: `tests/e2e_suite.py` made 100% Windows-portable (`IS_WINDOWS` binary/secret-path/PowerShell/ConPTY/protected-path/`window_id` handling + UTF-8 output) and passed live against `DESKTOP-59PPD4C` (`http://127.0.0.1:8790`) (verified Dec 16, 2026: 43/43 PASS, 0 FAILED; `20-Burst p50=3.4 ms`, warm `system_info` `2.70 ms`).

## P1 — CI/CD, Repo Engineering & Automated Guardrails
- [x] **Repo Contract Parity (`AGENTS.md`, `CONSTRAINTS.md`, `ENDSTATE.md`)**: Canonical engineering invariants, numeric quality thresholds, and prioritized end-state roadmap linked together and enforced by `scripts/check_guardrails.sh` (verified Dec 16, 2026: 34/34 guardrails).
- [ ] **Woodpecker CI Active Pipeline Registration**: Register `joenayer/computer-use-mini` in the Woodpecker CI server (`http://127.0.0.1:8000`) so every push and PR automatically executes `.woodpecker/ci.yml` (currently 4 sibling repos are active; `computer-use-mini` is not yet registered in Woodpecker).

## P2 — Full MCP, CLI Agent & Package Registry Parity
- [x] **Multi-Client MCP Config & Doctor CLI**: `--mcp-config --client <claude|cursor|vscode|gemini>` and `--doctor --json` verified on Linux and Windows (verified Dec 16, 2026).
- [x] **Homebrew, Scoop & `cargo-binstall` Distribution**: `brew install joenayer/tap/computer-use-mini`, `scoop install computer-use-mini`, and `[package.metadata.binstall]` overrides in `Cargo.toml` (verified via PR #18 & tap/bucket repos).
- [ ] **Codex CLI `--mcp-config --client codex` Support**: Add `codex` client config generation alongside `.codex-plugin/plugin.json` and cover with unit tests.
- [ ] **End-to-End Self-Update & Auto-Reload Verification**: Verify `--update` + Control Center update flow + automatic Chrome extension reload on both Linux and Windows on the next public release.
- [ ] **WinGet (`microsoft/winget-pkgs#508635`), `crates.io` & AUR (`computer-use-mini-bin`)**: Complete owner CLA comment + Microsoft Defender scan review for PR #508635, `cargo login` publish for `mini-mcpd`, and AUR SSH push.

## P3 — Chrome Web Store, Awesome Lists & Community Launch

> Granular trackable GTM & 10,000-star distribution checklist: [docs/GTM_ENDSTATE.md](docs/GTM_ENDSTATE.md).

- [x] **Flagship Website (`gh-pages`), `README.md` & 10 Merged Awesome-List PRs**: Interactive demo, 27s narrated launch video, 5 live directories (`mcpservers.org`, `glama.ai`, `ai-powered.com`, `claudepluginhub.com`, `libhunt.com`), and 10 merged external PRs (verified Dec 16, 2026).
- [ ] **Chrome Web Store Submission (`hdbpjccfacpdlaamhipjfojhdbgajike`)**: Publish draft extension via the Chrome Web Store Developer Dashboard (manual owner action).
- [ ] **Community Issues (#5 Arch AUR PKGBUILD, #6 Wayland Guide) & Launch Blasts**: Merge community PRs for Arch Linux AUR and Wayland setup docs, then run launch-day posts (Show HN, r/LocalLLaMA, r/ClaudeAI, r/rust, Dev.to) once 1-click registries are green.

## P4 — Footprint & Secondary Polish Optimizations
- [x] **Low Idle Memory & Sub-Millisecond Warm Probes**: Daemon RSS `< 20 MB` on both OSes and warm `system_info` `< 2 ms` (`0.82 ms` on Linux, `2.70 ms` on Windows, verified Dec 16, 2026).
- [ ] **MCP Schema Token Headroom `< 4,500 / 5,000`**: Trim remaining redundant schema prose below 4,500 estimated tokens (currently `4,742 / 5,000`).
- [ ] **Nix/NixOS `flake.nix` & Additional Client Guides**: Add `flake.nix` and expanded framework guides in `docs/guides/`.
