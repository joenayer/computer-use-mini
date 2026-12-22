#!/usr/bin/env bash
# Single-source release version manager for computer-use-mini (mini-mcpd).
#
# Usage:
#   bash scripts/bump_version.sh --check       Verify all version-pinned files match Cargo.toml
#   bash scripts/bump_version.sh <X.Y.Z>       Atomically update all version-pinned files and verify
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/bump_version.sh --check   Verify all version-pinned files match Cargo.toml
  bash scripts/bump_version.sh <X.Y.Z>   Update all version-pinned files atomically and verify
EOF
}

if [ $# -ne 1 ]; then
  usage >&2
  exit 2
fi

ARG="$1"
case "$ARG" in
  -h|--help)
    usage
    exit 0
    ;;
esac

python3 - "$ROOT" "$ARG" <<'PY'
import json
import os
import pathlib
import re
import sys
import tempfile

root = pathlib.Path(sys.argv[1])
arg = sys.argv[2]

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")


def read_cargo_version() -> str:
    p = root / "Cargo.toml"
    text = p.read_text(encoding="utf-8")
    m = re.search(r'(?ms)^\[package\].*?^version\s*=\s*"([^"]+)"', text)
    if not m:
        raise RuntimeError("Could not parse [package].version from Cargo.toml")
    return m.group(1)


def atomic_write(path: pathlib.Path, new_text: str) -> bool:
    old_text = path.read_text(encoding="utf-8")
    if old_text == new_text:
        return False
    mode = path.stat().st_mode & 0o777
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(new_text)
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return True


def check_and_prepare(target_ver: str | None):
    """
    Inspect all version-pinned files.
    When target_ver is None (--check mode), compares every file against Cargo.toml.
    When target_ver is set, prepares updated contents for every file in memory.
    Returns (expected_ver, rows, planned_writes) where each row is (label, actual, ok).
    """
    canonical = read_cargo_version()
    expected = target_ver if target_ver is not None else canonical
    rows: list[tuple[str, str, bool]] = []
    planned: dict[pathlib.Path, str] = {}

    def apply_regex(rel: str, label: str, pattern: str, flags: int = 0, expected_count: int = 1):
        path = root / rel
        if not path.is_file():
            rows.append((label, "<missing>", False))
            return
        text = planned.get(path, path.read_text(encoding="utf-8"))
        rx = re.compile(pattern, flags)
        matches = list(rx.finditer(text))
        if len(matches) != expected_count:
            rows.append((label, f"<found {len(matches)} match(es), expected {expected_count}>", False))
            return
        actual_vals = [m.group(2) for m in matches]
        unique = sorted(set(actual_vals))
        actual_str = ", ".join(unique)
        ok = all(v == expected for v in actual_vals)
        rows.append((label, actual_str, ok))
        if target_ver is not None:
            new_text = rx.sub(lambda m: f"{m.group(1)}{target_ver}{m.group(3)}", text)
            planned[path] = new_text

    # 1. Cargo.toml ([package].version)
    apply_regex(
        "Cargo.toml",
        "Cargo.toml ([package].version)",
        r'(^\[package\].*?^version\s*=\s*")([^"]+)(")',
        flags=re.MULTILINE | re.DOTALL,
        expected_count=1,
    )

    # 2. Cargo.lock (mini-mcpd package entry)
    apply_regex(
        "Cargo.lock",
        "Cargo.lock (mini-mcpd)",
        r'(^\[\[package\]\]\nname = "mini-mcpd"\nversion = ")([^"]+)(")',
        flags=re.MULTILINE,
        expected_count=1,
    )

    # 3. server.json
    srv_path = root / "server.json"
    if not srv_path.is_file():
        rows.append(("server.json", "<missing>", False))
    else:
        srv_ver = json.loads(srv_path.read_text(encoding="utf-8")).get("version")
        rows.append(("server.json", str(srv_ver), srv_ver == expected))
        if target_ver is not None:
            text = srv_path.read_text(encoding="utf-8")
            rx = re.compile(r'(^\s*"version"\s*:\s*")([^"]+)(")', re.MULTILINE)
            if not rx.search(text):
                raise RuntimeError("Could not locate top-level version field in server.json")
            planned[srv_path] = rx.sub(lambda m: f"{m.group(1)}{target_ver}{m.group(3)}", text, count=1)

    # 4. extension/manifest.json
    ext_path = root / "extension/manifest.json"
    if not ext_path.is_file():
        rows.append(("extension/manifest.json", "<missing>", False))
    else:
        ext_ver = json.loads(ext_path.read_text(encoding="utf-8")).get("version")
        rows.append(("extension/manifest.json", str(ext_ver), ext_ver == expected))
        if target_ver is not None:
            text = ext_path.read_text(encoding="utf-8")
            rx = re.compile(r'(^\s*"version"\s*:\s*")([^"]+)(")', re.MULTILINE)
            if not rx.search(text):
                raise RuntimeError("Could not locate version field in extension/manifest.json")
            planned[ext_path] = rx.sub(lambda m: f"{m.group(1)}{target_ver}{m.group(3)}", text, count=1)

    # 5. CITATION.cff
    apply_regex(
        "CITATION.cff",
        "CITATION.cff",
        r'(^version:\s*")([^"]+)(")',
        flags=re.MULTILINE,
        expected_count=1,
    )

    # 6. README.md (release badge URL, badge alt text, and MINI_MCP_VERSION pin)
    apply_regex(
        "README.md",
        "README.md (badge)",
        r'(release-v)(\d+\.\d+\.\d+)(-)',
        expected_count=1,
    )
    apply_regex(
        "README.md",
        "README.md (badge alt)",
        r'(alt="v)(\d+\.\d+\.\d+)(")',
        expected_count=1,
    )
    apply_regex(
        "README.md",
        "README.md (MINI_MCP_VERSION)",
        r'(MINI_MCP_VERSION=v)(\d+\.\d+\.\d+)()',
        expected_count=1,
    )

    # 7. scripts/install.sh
    apply_regex(
        "scripts/install.sh",
        "scripts/install.sh (MINI_MCP_VERSION)",
        r'(MINI_MCP_VERSION=v)(\d+\.\d+\.\d+)()',
        expected_count=1,
    )

    # 8. scripts/install.ps1
    apply_regex(
        "scripts/install.ps1",
        "scripts/install.ps1 (MINI_MCP_VERSION)",
        r"(MINI_MCP_VERSION\s*=\s*'v)(\d+\.\d+\.\d+)(')",
        expected_count=1,
    )

    # 9. AGENTS.md
    apply_regex(
        "AGENTS.md",
        "AGENTS.md (header)",
        r'(^# AGENTS\.md — computer-use-mini \(`mini-mcpd` v)(\d+\.\d+\.\d+)(\))',
        flags=re.MULTILINE,
        expected_count=1,
    )

    # 10. ARCHITECTURE.md
    apply_regex(
        "ARCHITECTURE.md",
        "ARCHITECTURE.md (header)",
        r'(^# Architecture \(`v)(\d+\.\d+\.\d+)(`\))',
        flags=re.MULTILINE,
        expected_count=1,
    )

    # 11. benchmarks/RESULTS.md
    apply_regex(
        "benchmarks/RESULTS.md",
        "benchmarks/RESULTS.md (header)",
        r'(^# MCP Benchmark Results \(`mini-mcpd` v)(\d+\.\d+\.\d+)(\))',
        flags=re.MULTILINE,
        expected_count=1,
    )

    # 12. .claude-plugin/plugin.json
    apply_regex(
        ".claude-plugin/plugin.json",
        ".claude-plugin/plugin.json",
        r'(^\s*"version"\s*:\s*")([^"]+)(")',
        flags=re.MULTILINE,
        expected_count=1,
    )

    # 13. .claude-plugin/marketplace.json (metadata.version + plugins[0].version)
    apply_regex(
        ".claude-plugin/marketplace.json",
        ".claude-plugin/marketplace.json",
        r'(^\s*"version"\s*:\s*")([^"]+)(")',
        flags=re.MULTILINE,
        expected_count=2,
    )

    # 14. .cursor-plugin/plugin.json
    apply_regex(
        ".cursor-plugin/plugin.json",
        ".cursor-plugin/plugin.json",
        r'(^\s*"version"\s*:\s*")([^"]+)(")',
        flags=re.MULTILINE,
        expected_count=1,
    )

    # 15. gemini-extension.json
    apply_regex(
        "gemini-extension.json",
        "gemini-extension.json",
        r'(^\s*"version"\s*:\s*")([^"]+)(")',
        flags=re.MULTILINE,
        expected_count=1,
    )

    # 16. .codex-plugin/plugin.json
    apply_regex(
        ".codex-plugin/plugin.json",
        ".codex-plugin/plugin.json",
        r'(^\s*"version"\s*:\s*")([^"]+)(")',
        flags=re.MULTILINE,
        expected_count=1,
    )

    # 17. plugins/claude-directory/.claude-plugin/plugin.json
    apply_regex(
        "plugins/claude-directory/.claude-plugin/plugin.json",
        "plugins/claude-directory/.claude-plugin/plugin.json",
        r'(^\s*"version"\s*:\s*")([^"]+)(")',
        flags=re.MULTILINE,
        expected_count=1,
    )

    # 18. llms-install.md
    apply_regex(
        "llms-install.md",
        "llms-install.md",
        r'(`computer-use-mini`\s*\(`v)([0-9]+\.[0-9]+\.[0-9]+)(`\))',
        expected_count=1,
    )

    # 19. llms.txt (header + server.json bullet)
    apply_regex(
        "llms.txt",
        "llms.txt (header)",
        r'(^# computer-use-mini \(`mini-mcpd` v)(\d+\.\d+\.\d+)(\))',
        flags=re.MULTILINE,
        expected_count=1,
    )
    apply_regex(
        "llms.txt",
        "llms.txt (server.json)",
        r'(`io\.github\.joenayer/computer-use-mini` v)(\d+\.\d+\.\d+)(\))',
        expected_count=1,
    )

    # 20. packaging/aur/PKGBUILD
    apply_regex(
        "packaging/aur/PKGBUILD",
        "packaging/aur/PKGBUILD (pkgver)",
        r'(^pkgver=)(\d+\.\d+\.\d+)($)',
        flags=re.MULTILINE,
        expected_count=1,
    )

    # 21. packaging/aur/.SRCINFO (pkgver + 3 source lines with 2 occurrences each or 1)
    apply_regex(
        "packaging/aur/.SRCINFO",
        "packaging/aur/.SRCINFO (pkgver)",
        r'(^\tpkgver = )(\d+\.\d+\.\d+)($)',
        flags=re.MULTILINE,
        expected_count=1,
    )
    apply_regex(
        "packaging/aur/.SRCINFO",
        "packaging/aur/.SRCINFO (source URLs)",
        r'(-|v)(\d+\.\d+\.\d+)(\.tar\.gz::|/computer-use-mini-linux-x86_64\.tar\.gz|\.service::|/systemd/mini-mcpd\.service|::https://raw\.githubusercontent\.com|/LICENSE-APACHE)',
        expected_count=6,
    )

    # 22. skills/computer-use-mini/SKILL.md (frontmatter metadata.version)
    apply_regex(
        "skills/computer-use-mini/SKILL.md",
        "skills/computer-use-mini/SKILL.md",
        r'(\A---\n(?:.*\n)*?metadata:\n(?:[ \t]+[^\n]+\n)*?[ \t]+version:[ \t]*")(\d+\.\d+\.\d+)(")',
        expected_count=1,
    )

    return expected, rows, planned


def print_table(expected: str, rows: list[tuple[str, str, bool]], stream) -> None:
    col1 = max(len("FILE"), *(len(r[0]) for r in rows))
    col2 = max(len("EXPECTED"), len(expected))
    col3 = max(len("ACTUAL"), *(len(r[1]) for r in rows))
    header = f"{'FILE':<{col1}}  {'EXPECTED':<{col2}}  {'ACTUAL':<{col3}}  STATUS"
    sep = f"{'-' * col1}  {'-' * col2}  {'-' * col3}  ------"
    print(header, file=stream)
    print(sep, file=stream)
    for label, actual, ok in rows:
        status = "OK" if ok else "DRIFT"
        print(f"{label:<{col1}}  {expected:<{col2}}  {actual:<{col3}}  {status}", file=stream)


if arg == "--check":
    expected, rows, _ = check_and_prepare(None)
    drifted = [r for r in rows if not r[2]]
    if drifted:
        print(f"Version drift detected against Cargo.toml (v{expected}):", file=sys.stderr)
        print_table(expected, rows, sys.stderr)
        sys.exit(1)
    print(f"Version parity OK (v{expected} across {len(rows)} version-pinned files):")
    print_table(expected, rows, sys.stdout)
    sys.exit(0)

new_ver = arg[1:] if arg.startswith("v") else arg
if not SEMVER_RE.match(new_ver):
    print(f"Error: version must be strict semver X.Y.Z (got '{arg}')", file=sys.stderr)
    sys.exit(2)

expected, rows, planned = check_and_prepare(new_ver)
missing_or_broken = [r for r in rows if r[1].startswith("<")]
if missing_or_broken:
    print("Aborting bump: could not locate expected version markers:", file=sys.stderr)
    print_table(expected, rows, sys.stderr)
    sys.exit(1)

changed_files = []
for path, content in planned.items():
    if atomic_write(path, content):
        changed_files.append(path.relative_to(root).as_posix())

# Re-verify atomically with --check logic
check_expected, check_rows, _ = check_and_prepare(None)
if any(not r[2] for r in check_rows) or check_expected != new_ver:
    print("Post-bump verification FAILED:", file=sys.stderr)
    print_table(new_ver, check_rows, sys.stderr)
    sys.exit(1)

if changed_files:
    print(f"Updated {len(changed_files)} file(s) to v{new_ver}: {', '.join(changed_files)}")
else:
    print(f"All {len(check_rows)} version-pinned files already at v{new_ver} (no changes needed).")
print_table(check_expected, check_rows, sys.stdout)
PY
