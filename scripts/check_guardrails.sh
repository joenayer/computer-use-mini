#!/usr/bin/env bash
# Automated CI & local engineering guardrails for computer-use-mini (mini-mcpd).
# Enforces all 40 non-negotiable repository invariants.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FAIL=0
pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1" >&2; FAIL=1; }

# -----------------------------------------------------------------------------
# 1. GitHub Actions CI only: allowlist .github/workflows/{ci.yml,release-windows.yml}
# -----------------------------------------------------------------------------
EXTRA_GHA=""
if [ -d .github/workflows ]; then
  EXTRA_GHA="$(find .github/workflows -maxdepth 2 \( -type f -o -type l \) ! -path '.github/workflows/ci.yml' ! -path '.github/workflows/release-windows.yml' | sort)"
fi
if [ -n "$EXTRA_GHA" ]; then
  fail "1/45: unexpected workflow(s) under .github/workflows/ (only ci.yml and release-windows.yml are permitted): $EXTRA_GHA"
elif [ ! -f .github/workflows/ci.yml ]; then
  fail "1/45: .github/workflows/ci.yml is missing"
elif [ ! -f .github/workflows/release-windows.yml ]; then
  fail "1/45: .github/workflows/release-windows.yml is missing"
else
  pass "1/45: GitHub Actions workflows allowlisted (.github/workflows/ci.yml + release-windows.yml)"
fi

# -----------------------------------------------------------------------------
# 2. Zero unsafe Rust
# -----------------------------------------------------------------------------
if ! grep -Eq '^[[:space:]]*unsafe_code[[:space:]]*=[[:space:]]*"forbid"' Cargo.toml; then
  fail "2/45: Cargo.toml must declare unsafe_code = \"forbid\""
else
  UNSAFE_HITS="$(python3 - <<'PY'
import pathlib, re

pat = re.compile(r'\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)')
hits = []
for p in sorted(pathlib.Path("src").rglob("*.rs")):
    in_block = False
    for lineno, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        line = raw
        if in_block:
            if "*/" in line:
                line = line.split("*/", 1)[1]
                in_block = False
            else:
                continue
        while "/*" in line:
            before, after = line.split("/*", 1)
            if "*/" in after:
                line = before + after.split("*/", 1)[1]
            else:
                line = before
                in_block = True
                break
        line = line.split("//", 1)[0]
        # Strip quoted strings so doc/test literals don't false-positive
        line = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
        if pat.search(line):
            hits.append(f"{p}:{lineno}: {raw.strip()}")
print("\n".join(hits))
PY
)"
  if [ -n "$UNSAFE_HITS" ]; then
    fail "2/45: raw unsafe blocks/items detected in src/:\n$UNSAFE_HITS"
  else
    pass "2/45: unsafe_code = \"forbid\" in Cargo.toml and zero raw unsafe in src/"
  fi
fi

# -----------------------------------------------------------------------------
# 3. Full version parity (via scripts/bump_version.sh --check) + compile-time UI version
# -----------------------------------------------------------------------------
if [ ! -x scripts/bump_version.sh ]; then
  fail "3/45: scripts/bump_version.sh is missing or not executable"
elif ! bash scripts/bump_version.sh --check >/dev/null; then
  fail "3/45: version parity check failed (run 'bash scripts/bump_version.sh --check' for diff table)"
elif PARITY_OUT="$(python3 - <<'PY'
import pathlib, re, sys

cargo_txt = pathlib.Path("Cargo.toml").read_text(encoding="utf-8")
m = re.search(r'(?ms)^\[package\].*?^version\s*=\s*"([^"]+)"', cargo_txt)
if not m:
    print("Could not parse [package].version from Cargo.toml", file=sys.stderr)
    sys.exit(1)
cargo_ver = m.group(1)

admin_candidates = []
if pathlib.Path("src/admin_ui/mod.rs").is_file():
    admin_candidates.extend(sorted(pathlib.Path("src/admin_ui").rglob("*.rs")))
if pathlib.Path("src/admin_ui.rs").is_file():
    admin_candidates.append(pathlib.Path("src/admin_ui.rs"))

if not admin_candidates:
    print("Neither src/admin_ui/mod.rs nor src/admin_ui.rs found", file=sys.stderr)
    sys.exit(1)

if not any('env!("CARGO_PKG_VERSION")' in p.read_text(encoding="utf-8") for p in admin_candidates):
    print('env!("CARGO_PKG_VERSION") missing from admin_ui module', file=sys.stderr)
    sys.exit(1)

print(f"v{cargo_ver}")
PY
)"; then
  pass "3/45: 18-file version parity ($PARITY_OUT via scripts/bump_version.sh --check) and compile-time admin_ui version"
else
  fail "3/45: manifest version parity / admin_ui version check failed"
fi

# -----------------------------------------------------------------------------
# 4. Windows CREATE_NO_WINDOW (0x0800_0000 / 0x08000000) audit
# -----------------------------------------------------------------------------
if WIN_OUT="$(python3 - <<'PY'
import pathlib, re, sys

unix_cfg_re = re.compile(
    r'#\[cfg\([^)]*(?:unix|target_os\s*=\s*"(?:linux|macos)"|not\(\s*(?:windows|target_os\s*=\s*"windows")\s*\))'
)
unix_only_bins = (
    '"/bin/kill"', '"/bin/bash"', '"sudo"', '"which"',
    '"xinput"', '"xrandr"', '"xdg-open"', '"google-chrome"',
)
no_win_re = re.compile(r'0x0800_?0000|CREATE_NO_WINDOW')
creation_re = re.compile(r'\.creation_flags\s*\([^)]*(?:CREATE_NO_WINDOW|0x0800_?0000)')
cmd_re = re.compile(r'\bCommand::new\s*\(')

violations = []

for path in sorted(pathlib.Path("src").rglob("*.rs")):
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    has_const_or_hex = bool(re.search(r'0x0800_?0000', text))

    # Track brace-scoped cfg blocks (unix-only or #[cfg(test)])
    brace_depth = 0
    pending_skip_cfg = False
    skip_scopes = []  # stack of brace depths where a skipped scope opened
    pending_single_stmt_skip = False

    for idx, raw in enumerate(lines):
        lineno = idx + 1
        code = raw.split("//", 1)[0]
        stripped = code.strip()

        if re.search(r'#\[cfg\(\s*test\s*\)\]', stripped) or unix_cfg_re.search(stripped):
            pending_skip_cfg = True

        in_skip = bool(skip_scopes) or pending_single_stmt_skip

        if not in_skip and cmd_re.search(code):
            if not any(b in code for b in unix_only_bins):
                window = "\n".join(lines[idx : min(len(lines), idx + 30)])
                if not creation_re.search(window) or (not has_const_or_hex and "CREATE_NO_WINDOW" in window):
                    violations.append(f"{path}:{lineno}: {raw.strip()}")

        opens = code.count("{")
        closes = code.count("}")

        if pending_skip_cfg:
            if opens > 0:
                skip_scopes.append(brace_depth)
                pending_skip_cfg = False
            elif stripped.endswith(";"):
                pending_skip_cfg = False
            elif stripped and not stripped.startswith("#["):
                pending_single_stmt_skip = True
                pending_skip_cfg = False

        brace_depth += opens - closes
        while skip_scopes and brace_depth <= skip_scopes[-1]:
            skip_scopes.pop()
        if pending_single_stmt_skip and stripped.endswith(";"):
            pending_single_stmt_skip = False

if violations:
    print("\n".join(violations), file=sys.stderr)
    sys.exit(1)
PY
)"; then
  pass "4/45: All Windows-reachable Command::new() calls enforce CREATE_NO_WINDOW"
else
  fail "4/45: Windows-reachable Command::new() missing CREATE_NO_WINDOW (0x0800_0000)"
fi

# -----------------------------------------------------------------------------
# 5. Zero tracked build/log/secret clutter
# -----------------------------------------------------------------------------
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  CLUTTER="$(git ls-files | grep -E '^(dist|logs|target|secrets)/|\.(pyc|zip|tar\.gz|exe)$|(^|/)policy\.json$' || true)"
  if [ -n "$CLUTTER" ]; then
    fail "5/45: tracked build/log/secret clutter detected:\n$CLUTTER"
  else
    pass "5/45: Zero tracked build/log/secret clutter"
  fi
else
  pass "5/45: Skipped git tracked clutter check (not a git work tree)"
fi

# -----------------------------------------------------------------------------
# 6. Zero personal paths/context leakage in tracked files (+ optional local deny regex)
# -----------------------------------------------------------------------------
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  PERSONAL_HITS="$(python3 - <<'PY'
import os, pathlib, re, subprocess

files = subprocess.check_output(["git", "ls-files"], text=True).splitlines()
patterns = [
    re.compile(r'/home/(?!user\b|runner\b|alice\b|example\b)[a-zA-Z0-9._-]+'),
    re.compile(r'C:\\\\?Users\\\\?(?!\.\.|user\b|alice\b|example\b|runner\b|YourName\b|<)[a-zA-Z0-9._-]+', re.IGNORECASE),
    re.compile(r'mcp-stack(?:-v2)?|gemini-url\.txt|cliproxyapi', re.IGNORECASE),
]

extra_regex = os.environ.get("MINI_MCP_PRIVATE_DENY_REGEX", "").strip()
local_file = pathlib.Path(".guardrails.local.regex")
if not extra_regex and local_file.is_file():
    lines = [l.strip() for l in local_file.read_text(encoding="utf-8").splitlines() if l.strip() and not l.strip().startswith("#")]
    if lines:
        extra_regex = "|".join(lines)
if extra_regex:
    patterns.append(re.compile(extra_regex, re.IGNORECASE))

hits = []
for f in files:
    if f in ("scripts/check_guardrails.sh", "AGENTS.md"):
        continue
    p = pathlib.Path(f)
    if not p.is_file():
        continue
    try:
        data = p.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue
    for lineno, line in enumerate(data.splitlines(), 1):
        for pat in patterns:
            if pat.search(line):
                hits.append(f"{f}:{lineno}: {line.strip()[:120]}")
                break
if hits:
    print("\n".join(hits))
PY
)"
  if [ -n "$PERSONAL_HITS" ]; then
    fail "6/45: personal paths or private context references found in tracked files:\n$PERSONAL_HITS"
  else
    pass "6/45: Zero personal paths or private context leakage in tracked files"
  fi
else
  pass "6/45: Skipped git tracked privacy check (not a git work tree)"
fi

# -----------------------------------------------------------------------------
# 7. Shell syntax, executable installer, and Python bytecode compilation
# -----------------------------------------------------------------------------
SYNTAX_OK=1
for shf in scripts/*.sh; do
  if ! bash -n "$shf"; then
    fail "7/45: bash -n failed on $shf"
    SYNTAX_OK=0
  fi
done
if [ ! -x scripts/install.sh ]; then
  fail "7/45: scripts/install.sh is not executable"
  SYNTAX_OK=0
fi
if ! python3 -m py_compile benchmarks/*.py tests/*.py; then
  fail "7/45: python3 -m py_compile failed on benchmarks/*.py or tests/*.py"
  SYNTAX_OK=0
fi
if [ "$SYNTAX_OK" -eq 1 ]; then
  pass "7/45: scripts/*.sh syntax OK, scripts/install.sh executable, benchmarks/*.py & tests/*.py compile"
fi

# -----------------------------------------------------------------------------
# 8. src/ file-size ratchet
# -----------------------------------------------------------------------------
if SIZE_OUT="$(python3 - <<'PY'
import pathlib, sys

MAX_NEW = 1000
CEILINGS = {
    "src/mcp.rs": 520,
    "src/mcp/protocol.rs": 280,
    "src/mcp/ergonomics_tests.rs": 260,
    "src/guard.rs": 620,
    "src/browser/act_steps.rs": 640,
    "src/fs_ops/edit.rs": 340,
    "src/desktop/observe.rs": 500,
}

violations = []
for p in sorted(pathlib.Path("src").rglob("*.rs")):
    rel = p.as_posix()
    lines = len(p.read_text(encoding="utf-8").splitlines())
    limit = CEILINGS.get(rel, MAX_NEW)
    if lines > limit:
        violations.append(f"{rel}: {lines} lines (limit {limit})")

if violations:
    print("\n".join(violations), file=sys.stderr)
    sys.exit(1)
PY
)"; then
  pass "8/45: All src/**/*.rs files within file-size ratchet ceilings"
else
  fail "8/45: src/ file-size ratchet exceeded"
fi

# -----------------------------------------------------------------------------
# 9. Admin UI HTML integrity (size, zero CDN, version placeholder, CSS, JS)
# -----------------------------------------------------------------------------
if UI_OUT="$(python3 - <<'PY'
import pathlib, re, shutil, subprocess, sys, tempfile

ui_path = pathlib.Path("src/admin_ui/ui.html")
if not ui_path.is_file():
    print("src/admin_ui/ui.html is missing", file=sys.stderr)
    sys.exit(1)

raw_bytes = ui_path.read_bytes()
size = len(raw_bytes)
errors = []

if size > 76800:
    errors.append(f"size {size} bytes exceeds 76800 bytes (75 KB)")

html = raw_bytes.decode("utf-8")
# Check the embedded source, including every module the UI shell assembles.
for module in sorted(ui_path.parent.iterdir()):
    if module.suffix not in {".css", ".js"}:
        continue
    marker = f"/* {module.name} */"
    if html.count(marker) != 1:
        errors.append(f"missing or duplicate module {module.name}")
    source = module.read_text(encoding="utf-8")
    limit = 196608 if module.name == "catalog.js" else 76800
    if len(source.encode("utf-8")) > limit:
        errors.append(f"{module.name} exceeds {limit} bytes")
    html = html.replace(marker, source)
size = len(html.encode("utf-8"))
if size > 327680:
    errors.append("embedded admin page exceeds 320 KB including offline logos")

cdn_patterns = [
    (r'<script[^>]+src=', "external <script src=...>"),
    (r'<link[^>]+href=[^\n>]*https?://', "external <link href=http(s)://...>"),
    (r'fonts\.googleapis', "fonts.googleapis reference"),
    (r'cdn\.jsdelivr', "cdn.jsdelivr reference"),
    (r'unpkg\.com', "unpkg.com reference"),
    (r'cdnjs\.cloudflare\.com', "cdnjs.cloudflare.com reference"),
]
for pat, label in cdn_patterns:
    if re.search(pat, html, re.IGNORECASE):
        errors.append(f"forbidden external asset: {label}")

if "__MINI_MCP_VERSION__" not in html:
    errors.append("missing __MINI_MCP_VERSION__ placeholder")

if re.search(r'transition\s*:\s*all\b', html, re.IGNORECASE):
    errors.append("forbidden CSS 'transition: all' found")

style_match = re.search(r'<style(?:\s[^>]*)?>(.*?)</style>', html, re.DOTALL | re.IGNORECASE)
if style_match:
    style_css = style_match.group(1)
    self_ref = re.search(r'--([a-zA-Z0-9_-]+)\s*:\s*var\(--\1\)', style_css)
    if self_ref:
        errors.append(f"self-referential CSS variable detected: {self_ref.group(0)}")
    unitless_mq = re.search(r'@media\s*\(\s*(?:max|min)-(?:width|height)\s*:\s*[1-9]\d*\s*\)', style_css)
    if unitless_mq:
        errors.append(f"unitless @media query length detected (missing px): {unitless_mq.group(0)}")

node_bin = shutil.which("node")
js_note = "node not installed (JS syntax check skipped)"
if node_bin:
    scripts = re.findall(r'<script(?:\s[^>]*)?>(.*?)</script>', html, re.DOTALL | re.IGNORECASE)
    for idx, block in enumerate(scripts, 1):
        if not block.strip():
            continue
        res = subprocess.run([node_bin, "--check"], input=block.encode("utf-8"), capture_output=True)
        if res.returncode != 0:
            errors.append(f"inline <script> #{idx} failed node --check: {res.stderr.decode().strip()}")
    js_note = f"{len(scripts)} inline <script> block(s) passed node --check"

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"{size} bytes, zero external CDNs, {js_note}")
PY
)"; then
  pass "9/45: src/admin_ui/ui.html valid ($UI_OUT)"
else
  fail "9/45: src/admin_ui/ui.html guardrail failed"
fi

# -----------------------------------------------------------------------------
# 10. README version pin parity + Admin UI favicon declaration
# -----------------------------------------------------------------------------
if DOCS_UI_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []

cargo_txt = pathlib.Path("Cargo.toml").read_text(encoding="utf-8")
m = re.search(r'(?ms)^\[package\].*?^version\s*=\s*"([^"]+)"', cargo_txt)
if not m:
    errors.append("Could not parse [package].version from Cargo.toml")
    cargo_ver = None
else:
    cargo_ver = m.group(1)

readme_path = pathlib.Path("README.md")
if not readme_path.is_file():
    errors.append("README.md is missing")
    pins = []
else:
    readme_txt = readme_path.read_text(encoding="utf-8")
    pins = re.findall(r'MINI_MCP_VERSION=(v\d+\.\d+\.\d+(?:-[A-Za-z0-9._-]+)?)', readme_txt)
    if cargo_ver is not None:
        expected = f"v{cargo_ver}"
        for pin in pins:
            if pin != expected:
                errors.append(f"README.md MINI_MCP_VERSION={pin} does not match Cargo.toml {expected}")
        for script_rel in ("scripts/install.sh", "scripts/install.ps1"):
            sp = pathlib.Path(script_rel)
            if sp.is_file():
                s_txt = sp.read_text(encoding="utf-8")
                for m in re.findall(r"MINI_MCP_VERSION\s*=\s*['\"]?(v\d+\.\d+\.\d+)['\"]?", s_txt):
                    if m != expected:
                        errors.append(f"{script_rel} MINI_MCP_VERSION={m} does not match Cargo.toml {expected}")

ui_path = pathlib.Path("src/admin_ui/ui.html")
if not ui_path.is_file():
    errors.append("src/admin_ui/ui.html is missing")
else:
    ui_html = ui_path.read_text(encoding="utf-8")
    if '<link rel="icon"' not in ui_html:
        errors.append('src/admin_ui/ui.html missing <link rel="icon" declaration')

main_path = pathlib.Path("src/main.rs")
if not main_path.is_file():
    errors.append("src/main.rs is missing")
else:
    main_rs = main_path.read_text(encoding="utf-8")
    if 'path == "/favicon.ico"' not in main_rs:
        errors.append('src/main.rs missing /favicon.ico route to admin_ui')

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

pin_summary = f"{len(pins)} README pin(s) match v{cargo_ver}" if pins else f"0 README pins (Cargo.toml v{cargo_ver})"
print(f"{pin_summary}, ui.html favicon link & src/main.rs /favicon.ico route present")
PY
)"; then
  pass "10/45: README version pin parity and ui.html favicon link ($DOCS_UI_OUT)"
else
  fail "10/45: README version pin parity / ui.html favicon check failed"
fi

# -----------------------------------------------------------------------------
# 11. Canonical release-asset filename parity across installers, Makefile, CI
# -----------------------------------------------------------------------------
if ASSET_OUT="$(python3 - <<'PY'
import pathlib, sys

checks = [
    (
        "scripts/install.sh",
        ["computer-use-mini-linux-x86_64.tar.gz", "SHA256SUMS.txt"],
        ["${BIN_NAME}-${TAG}-linux-x86_64.tar.gz", "x86_64-unknown-linux-gnu.tar.gz"],
    ),
    (
        "scripts/install.ps1",
        [
            "computer-use-mini-windows-x86_64.zip",
            "computer-use-mini-chrome-extension.zip",
            "SHA256SUMS.txt",
        ],
        ["mini-mcpd-$Tag-windows-x86_64.zip", "computer-use-mini-extension.zip"],
    ),
    (
        "Makefile",
        ["computer-use-mini-chrome-extension.zip"],
        ["computer-use-mini-extension.zip"],
    ),
    (
        "scripts/package_release.sh",
        [
            "computer-use-mini-linux-x86_64.tar.gz",
            "computer-use-mini-windows-x86_64.zip",
            "computer-use-mini-chrome-extension.zip",
            "SHA256SUMS.txt",
        ],
        [
            "mini-mcpd-linux-x86_64.tar.gz",
            "mini-mcpd-windows-x86_64.zip",
            "mini-mcp-chrome-extension.zip",
            "computer-use-mini-extension.zip",
        ],
    ),
    (
        ".woodpecker/ci.yml",
        [
            "computer-use-mini-linux-x86_64.tar.gz",
            "computer-use-mini-chrome-extension.zip",
            "SHA256SUMS.txt",
        ],
        ["x86_64-unknown-linux-gnu", ".tar.gz.sha256"],
    ),
]

errors = []
for rel, required, forbidden in checks:
    p = pathlib.Path(rel)
    if not p.is_file():
        errors.append(f"{rel} is missing")
        continue
    text = p.read_text(encoding="utf-8")
    for token in required:
        if token not in text:
            errors.append(f"{rel} missing canonical release asset '{token}'")
    for bad in forbidden:
        if bad in text:
            errors.append(f"{rel} contains legacy release asset '{bad}'")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("install.sh, install.ps1, package_release.sh, Makefile, and .woodpecker/ci.yml match canonical release assets")
PY
)"; then
  pass "11/45: Canonical release-asset filename parity ($ASSET_OUT)"
else
  fail "11/45: Canonical release-asset filename parity check failed"
fi

# -----------------------------------------------------------------------------
# 12. Extension version hygiene (no hardcoded version literals)
# -----------------------------------------------------------------------------
if EXT_VER_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []

popup_path = pathlib.Path("extension/popup.html")
if not popup_path.is_file():
    errors.append("extension/popup.html is missing")
else:
    popup_txt = popup_path.read_text(encoding="utf-8")
    hits = re.findall(r'v[0-9]+\.[0-9]+\.[0-9]+', popup_txt)
    if hits:
        errors.append(
            f"extension/popup.html contains hardcoded version literal(s): {', '.join(sorted(set(hits)))}"
        )

bg_path = pathlib.Path("extension/background.js")
if not bg_path.is_file():
    errors.append("extension/background.js is missing")
else:
    for jsf in sorted(pathlib.Path("extension").rglob("*.js")):
        js_txt = jsf.read_text(encoding="utf-8")
        if '"0.6.0"' in js_txt or "'0.6.0'" in js_txt:
            errors.append(f'{jsf.as_posix()} contains hardcoded fallback version "0.6.0"')

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print('extension/popup.html has no hardcoded vX.Y.Z literal and extension/background.js has no "0.6.0" fallback')
PY
)"; then
  pass "12/45: Extension version hygiene ($EXT_VER_OUT)"
else
  fail "12/45: Extension version hygiene check failed"
fi

# -----------------------------------------------------------------------------
# 13. Public OSS community files & zero private legacy ops scripts
# -----------------------------------------------------------------------------
if OSS_OUT="$(python3 - <<'PY'
import json, pathlib, sys

required = [
    "README.md",
    "LICENSE",
    "LICENSE-APACHE",
    "CITATION.cff",
    "llms.txt",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CODE_OF_CONDUCT.md",
    "AGENTS.md",
    "CLAUDE.md",
    "ARCHITECTURE.md",
    "CHANGELOG.md",
    "docs/CLIENTS.md",
    "docs/USE_CASES.md",
    "docs/PRIVACY.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
]
forbidden = [
    "scripts/cutover.sh",
    "scripts/rollback.sh",
    "systemd/mini-mcp-oauth.service",
]
errors = []
for rel in required:
    if not pathlib.Path(rel).is_file():
        errors.append(f"missing required OSS file: {rel}")
for rel in forbidden:
    if pathlib.Path(rel).exists():
        errors.append(f"forbidden private legacy file present: {rel}")

cargo_txt = pathlib.Path("Cargo.toml").read_text(encoding="utf-8")
if 'license = "MIT OR Apache-2.0"' not in cargo_txt:
    errors.append('Cargo.toml must declare license = "MIT OR Apache-2.0"')

ext = json.loads(pathlib.Path("extension/manifest.json").read_text(encoding="utf-8"))
if not ext.get("homepage_url"):
    errors.append("extension/manifest.json missing homepage_url")

svc_path = pathlib.Path("systemd/mini-mcpd.service")
if svc_path.is_file():
    svc_txt = svc_path.read_text(encoding="utf-8")
    if "mini-mcp-oauth.service" in svc_txt or "OAUTH_UPSTREAM=http://127.0.0.1:8792" in svc_txt:
        errors.append("systemd/mini-mcpd.service must not reference legacy mini-mcp-oauth.service or hardcoded OAUTH_UPSTREAM=http://127.0.0.1:8792")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
print("all 15 OSS/AI-SEO docs present, dual MIT/Apache-2.0 license verified, zero private legacy scripts, extension homepage_url set")
PY
)"; then
  pass "13/45: Public OSS community & hygiene checks ($OSS_OUT)"
else
  fail "13/45: Public OSS community & hygiene check failed"
fi

# -----------------------------------------------------------------------------
# 14. Zero non-regex prod .unwrap() / .expect() in src/**/*.rs
# -----------------------------------------------------------------------------
if UNWRAP_OUT="$(python3 - <<'PY'
import pathlib, re, sys

unwrap_re = re.compile(r'\.(unwrap|expect)\s*\(')
cfg_test_re = re.compile(r'#\[cfg\(\s*test\s*\)\]')
str_re = re.compile(r'"(?:\\.|[^"\\])*"')
char_re = re.compile(r"'(?:\\.|[^'\\])'")

violations = []
for path in sorted(pathlib.Path("src").rglob("*.rs")):
    if path.name.endswith("_tests.rs") or path.name.startswith("tests"):
        continue
    lines = path.read_text(encoding="utf-8").splitlines()
    brace_depth = 0
    pending_test_cfg = False
    test_scopes = []
    in_block_comment = False

    for idx, raw in enumerate(lines, 1):
        code = raw
        if in_block_comment:
            if "*/" in code:
                code = code.split("*/", 1)[1]
                in_block_comment = False
            else:
                continue
        while "/*" in code:
            before, after = code.split("/*", 1)
            if "*/" in after:
                code = before + after.split("*/", 1)[1]
            else:
                code = before
                in_block_comment = True
                break
        code = code.split("//", 1)[0]
        stripped = code.strip()

        if cfg_test_re.search(stripped):
            pending_test_cfg = True

        in_test = bool(test_scopes) or pending_test_cfg
        scrubbed = char_re.sub("''", str_re.sub('""', code))

        if not in_test and unwrap_re.search(scrubbed):
            ctx = " ".join(l.strip() for l in lines[max(0, idx - 4) : idx])
            if "Regex::new" not in ctx and "RegexBuilder::new" not in ctx:
                violations.append(f"{path}:{idx}: {raw.strip()}")

        opens = scrubbed.count("{")
        closes = scrubbed.count("}")

        if pending_test_cfg:
            if opens > 0:
                test_scopes.append(brace_depth)
                pending_test_cfg = False
            elif stripped.endswith(";"):
                pending_test_cfg = False

        brace_depth += opens - closes
        while test_scopes and brace_depth <= test_scopes[-1]:
            test_scopes.pop()

if violations:
    print("\n".join(violations), file=sys.stderr)
    sys.exit(1)
print("0 non-regex prod .unwrap()/.expect() across all src/**/*.rs")
PY
)"; then
  pass "14/45: Panic-free production Rust ($UNWRAP_OUT)"
else
  fail "14/45: Non-regex prod .unwrap()/.expect() detected in src/"
fi

# -----------------------------------------------------------------------------
# 15. Zero panic! / todo! / unimplemented! / dbg! in non-test production Rust
# -----------------------------------------------------------------------------
if PANIC_MACRO_OUT="$(python3 - <<'PY'
import pathlib, re, sys

macro_re = re.compile(r'\b(panic|todo|unimplemented|dbg)\s*!')
cfg_test_re = re.compile(r'#\[cfg\(\s*test\s*\)\]')
str_re = re.compile(r'"(?:\\.|[^"\\])*"')
char_re = re.compile(r"'(?:\\.|[^'\\])'")

violations = []
for path in sorted(pathlib.Path("src").rglob("*.rs")):
    if path.name.endswith("_tests.rs") or path.name.startswith("tests"):
        continue
    lines = path.read_text(encoding="utf-8").splitlines()
    brace_depth = 0
    pending_test_cfg = False
    test_scopes = []
    in_block_comment = False

    for idx, raw in enumerate(lines, 1):
        code = raw
        if in_block_comment:
            if "*/" in code:
                code = code.split("*/", 1)[1]
                in_block_comment = False
            else:
                continue
        while "/*" in code:
            before, after = code.split("/*", 1)
            if "*/" in after:
                code = before + after.split("*/", 1)[1]
            else:
                code = before
                in_block_comment = True
                break
        code = code.split("//", 1)[0]
        stripped = code.strip()

        if cfg_test_re.search(stripped):
            pending_test_cfg = True

        in_test = bool(test_scopes) or pending_test_cfg
        scrubbed = char_re.sub("''", str_re.sub('""', code))

        if not in_test and macro_re.search(scrubbed):
            violations.append(f"{path}:{idx}: {raw.strip()}")

        opens = scrubbed.count("{")
        closes = scrubbed.count("}")

        if pending_test_cfg:
            if opens > 0:
                test_scopes.append(brace_depth)
                pending_test_cfg = False
            elif stripped.endswith(";"):
                pending_test_cfg = False

        brace_depth += opens - closes
        while test_scopes and brace_depth <= test_scopes[-1]:
            test_scopes.pop()

if violations:
    print("\n".join(violations), file=sys.stderr)
    sys.exit(1)
print("0 prod panic!/todo!/unimplemented!/dbg! across all src/**/*.rs")
PY
)"; then
  pass "15/45: Zero panic!/todo!/unimplemented!/dbg! in production Rust ($PANIC_MACRO_OUT)"
else
  fail "15/45: Forbidden panic!/todo!/unimplemented!/dbg! macro detected in production src/"
fi

# -----------------------------------------------------------------------------
# 16. Chrome extension JS syntax, manifest asset integrity & zero bare catch (_) {}
# -----------------------------------------------------------------------------
if EXT_ASSET_OUT="$(python3 - <<'PY'
import json, pathlib, re, shutil, subprocess, sys

ext_dir = pathlib.Path("extension")
manifest_path = ext_dir / "manifest.json"
errors = []

if not manifest_path.is_file():
    print("extension/manifest.json is missing", file=sys.stderr)
    sys.exit(1)

try:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
except Exception as exc:
    print(f"extension/manifest.json failed JSON parse: {exc}", file=sys.stderr)
    sys.exit(1)

referenced = []
sw = (manifest.get("background") or {}).get("service_worker")
if sw:
    referenced.append(("background.service_worker", sw))
else:
    errors.append("manifest.json missing background.service_worker")

popup = (manifest.get("action") or {}).get("default_popup")
if popup:
    referenced.append(("action.default_popup", popup))
else:
    errors.append("manifest.json missing action.default_popup")

icons = manifest.get("icons")
if isinstance(icons, dict) and icons:
    for size, rel in sorted(icons.items()):
        referenced.append((f"icons.{size}", rel))
else:
    errors.append("manifest.json missing icons map")

default_icon = (manifest.get("action") or {}).get("default_icon")
if isinstance(default_icon, dict):
    for size, rel in sorted(default_icon.items()):
        referenced.append((f"action.default_icon.{size}", rel))
elif isinstance(default_icon, str):
    referenced.append(("action.default_icon", default_icon))

for key, rel in referenced:
    target = ext_dir / rel
    if not target.is_file():
        errors.append(f"manifest.json {key} references missing file: extension/{rel}")

js_files = sorted(ext_dir.rglob("*.js"))
node_bin = shutil.which("node")
if node_bin:
    for jsf in js_files:
        res = subprocess.run([node_bin, "--check", str(jsf)], capture_output=True, text=True)
        if res.returncode != 0:
            errors.append(f"{jsf} failed node --check: {res.stderr.strip()}")
    js_note = f"{len(js_files)} JS file(s) passed node --check"
else:
    js_note = "node not installed (JS syntax check skipped)"

for jsf in js_files:
    js_txt = jsf.read_text(encoding="utf-8")
    for m in re.finditer(r"\bcatch\s*\(\s*_\s*\)\s*\{\s*\}", js_txt):
        lineno = js_txt.count("\n", 0, m.start()) + 1
        errors.append(f"{jsf.as_posix()}:{lineno}: bare catch (_) {{}} block is forbidden")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"{len(referenced)} manifest asset(s) verified, {js_note}, 0 bare catch (_) {{}} across extension/**/*.js")
PY
)"; then
  pass "16/45: Chrome extension JS syntax, manifest assets & catch hygiene valid ($EXT_ASSET_OUT)"
else
  fail "16/45: Chrome extension JS syntax, manifest asset, or bare catch check failed"
fi

# -----------------------------------------------------------------------------
# 17. Zero raw DOM HTML injection sinks in Chrome extension & Admin UI JS
# -----------------------------------------------------------------------------
if DOM_SINK_OUT="$(python3 - <<'PY'
import pathlib, re, sys

sink_re = re.compile(r"\.(?:innerHTML|outerHTML|insertAdjacentHTML)\b|\bdocument\.write\s*\(")
violations = []
audited_hits = 0

scan_files = sorted(pathlib.Path("extension").rglob("*.js")) + sorted(pathlib.Path("src/admin_ui").glob("*.js"))

for path in scan_files:
    rel = path.as_posix()
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    in_block = False
    for idx, raw in enumerate(lines, 1):
        code = raw
        if in_block:
            if "*/" in code:
                code = code.split("*/", 1)[1]
                in_block = False
            else:
                continue
        while "/*" in code:
            before, after = code.split("/*", 1)
            if "*/" in after:
                code = before + after.split("*/", 1)[1]
            else:
                code = before
                in_block = True
                break
        # Strip single-line comments only when not inside http:// / https://
        code = re.sub(r"(?<!:)//.*", "", code)
        if sink_re.search(code):
            # Allow ONLY the single audited `el.innerHTML = markup;` inside setHtml() in src/admin_ui/portal.js
            ctx = "\n".join(lines[max(0, idx - 4) : idx])
            if (
                rel == "src/admin_ui/portal.js"
                and code.strip() == "el.innerHTML = markup;"
                and "function setHtml(el, markup)" in ctx
            ):
                audited_hits += 1
                continue
            violations.append(f"{rel}:{idx}: {raw.strip()}")

if audited_hits != 1:
    violations.append(
        f"src/admin_ui/portal.js: expected exactly 1 audited setHtml innerHTML sink, found {audited_hits}"
    )

if violations:
    print("\n".join(violations), file=sys.stderr)
    sys.exit(1)

print("0 raw innerHTML/outerHTML/insertAdjacentHTML/document.write sinks across extension/**/*.js & src/admin_ui/*.js (1 audited setHtml helper)")
PY
)"; then
  pass "17/45: Zero raw DOM HTML injection sinks in extension & Admin UI JS ($DOM_SINK_OUT)"
else
  fail "17/45: Raw DOM HTML injection sink detected in extension/*.js or src/admin_ui/*.js"
fi

# -----------------------------------------------------------------------------
# 18. Single-source SSRF IP guard (src/net_guard.rs) & lowercase PROTECTED_SERVICES
# -----------------------------------------------------------------------------
if SSRF_GUARD_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []

# (a) `fn is_blocked_ip(` must live ONLY in src/net_guard.rs
ip_fn_hits = []
for path in sorted(pathlib.Path("src").rglob("*.rs")):
    text = path.read_text(encoding="utf-8")
    for idx, line in enumerate(text.splitlines(), 1):
        if re.search(r"\bfn\s+is_blocked_ip\s*\(", line):
            ip_fn_hits.append(f"{path.as_posix()}:{idx}")

if ip_fn_hits != ["src/net_guard.rs:" + ip_fn_hits[0].split(":")[1]] if ip_fn_hits else True:
    errors.append(
        f"fn is_blocked_ip() must be defined only in src/net_guard.rs, found: {ip_fn_hits}"
    )

# (b) Every entry in PROTECTED_SERVICES in src/guard.rs must be lowercase
guard_text = pathlib.Path("src/guard.rs").read_text(encoding="utf-8")
m = re.search(r"const\s+PROTECTED_SERVICES\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];", guard_text, re.S)
if not m:
    errors.append("PROTECTED_SERVICES constant not found in src/guard.rs")
else:
    entries = re.findall(r'"([^"]+)"', m.group(1))
    bad = [e for e in entries if e != e.lower()]
    if bad:
        errors.append(f"PROTECTED_SERVICES contains non-lowercase entries: {bad}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"is_blocked_ip single-sourced in src/net_guard.rs, {len(entries)} PROTECTED_SERVICES all lowercase")
PY
)"; then
  pass "18/45: Single-source SSRF guard & lowercase PROTECTED_SERVICES ($SSRF_GUARD_OUT)"
else
  fail "18/45: SSRF single-source or PROTECTED_SERVICES casing check failed"
fi

# -----------------------------------------------------------------------------
# 19. Extension manifest permission budget (<= 8 permissions)
# -----------------------------------------------------------------------------
if EXT_PERM_OUT="$(python3 - <<'PY'
import json, pathlib, sys

manifest_path = pathlib.Path("extension/manifest.json")
if not manifest_path.is_file():
    print("extension/manifest.json is missing", file=sys.stderr)
    sys.exit(1)

manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
perms = manifest.get("permissions", [])
if not isinstance(perms, list):
    print("extension/manifest.json permissions must be a list", file=sys.stderr)
    sys.exit(1)
if len(perms) > 8:
    print(f"extension/manifest.json has {len(perms)} permissions (limit <= 8): {perms}", file=sys.stderr)
    sys.exit(1)

print(f"{len(perms)}/8 permissions ({', '.join(perms)})")
PY
)"; then
  pass "19/45: Extension manifest permission budget <= 8 ($EXT_PERM_OUT)"
else
  fail "19/45: Extension manifest exceeds 8-permission budget"
fi

# -----------------------------------------------------------------------------
# 20. Extension visuals.js size ceiling (<= 550 LOC)
# -----------------------------------------------------------------------------
if VISUALS_LOC_OUT="$(python3 - <<'PY'
import pathlib, sys

p = pathlib.Path("extension/lib/visuals.js")
if not p.is_file():
    print("extension/lib/visuals.js is missing", file=sys.stderr)
    sys.exit(1)
lines = len(p.read_text(encoding="utf-8").splitlines())
if lines > 550:
    print(f"extension/lib/visuals.js has {lines} lines (limit <= 550)", file=sys.stderr)
    sys.exit(1)
print(f"{lines}/550 LOC")
PY
)"; then
  pass "20/45: extension/lib/visuals.js within 550 LOC ceiling ($VISUALS_LOC_OUT)"
else
  fail "20/45: extension/lib/visuals.js exceeds 550 LOC ceiling"
fi

# -----------------------------------------------------------------------------
# 21. Single-source DOM walker (dom_walker.js embedded via include_str! in dom_js.rs)
# -----------------------------------------------------------------------------
if DOM_WALKER_OUT="$(python3 - <<'PY'
import pathlib, re, sys

walker_path = pathlib.Path("extension/lib/dom_walker.js")
dom_js_path = pathlib.Path("src/browser/dom_js.rs")
errors = []

if not walker_path.is_file():
    errors.append("extension/lib/dom_walker.js is missing")
else:
    walker_txt = walker_path.read_text(encoding="utf-8")
    if "[value redacted]" not in walker_txt:
        errors.append("extension/lib/dom_walker.js missing '[value redacted]' sensitive redaction")
    if "WeakMap" not in walker_txt:
        errors.append("extension/lib/dom_walker.js missing WeakMap stable element refs")
    has_time_budget = bool(
        re.search(r"performance\.now|Date\.now|timeBudget|deadline|MAX_.*MS|budgetMs", walker_txt, re.IGNORECASE)
    )
    has_node_budget = bool(
        re.search(r"maxNodes|nodeLimit|nodeBudget|MAX_NODES|nodesVisited|nodeCount", walker_txt, re.IGNORECASE)
    )
    if not has_time_budget:
        errors.append("extension/lib/dom_walker.js missing time budget guard")
    if not has_node_budget:
        errors.append("extension/lib/dom_walker.js missing node budget guard")

if not dom_js_path.is_file():
    errors.append("src/browser/dom_js.rs is missing")
else:
    dom_js_txt = dom_js_path.read_text(encoding="utf-8")
    if not re.search(r'include_str!\s*\([^)]*dom_walker\.js', dom_js_txt):
        errors.append("src/browser/dom_js.rs must embed extension/lib/dom_walker.js via include_str!")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("extension/lib/dom_walker.js embedded via include_str! in src/browser/dom_js.rs with redaction, WeakMap refs, and time/node budgets")
PY
)"; then
  pass "21/45: Single-source DOM walker invariant ($DOM_WALKER_OUT)"
else
  fail "21/45: Single-source DOM walker invariant check failed"
fi

# -----------------------------------------------------------------------------
# 22. Hostile-DOM headless Chrome E2E suite syntax check
# -----------------------------------------------------------------------------
if [ ! -f tests/hostile_dom_e2e.mjs ]; then
  fail "22/45: tests/hostile_dom_e2e.mjs is missing"
elif ! command -v node >/dev/null 2>&1; then
  fail "22/45: node binary not found to verify tests/hostile_dom_e2e.mjs"
elif node --check tests/hostile_dom_e2e.mjs 2>&1; then
  pass "22/45: tests/hostile_dom_e2e.mjs present and passes node --check"
else
  fail "22/45: tests/hostile_dom_e2e.mjs failed node --check"
fi

# -----------------------------------------------------------------------------
# 23. Zero bare catch (_) {} or eval( in extension chrome.scripting JS files
# -----------------------------------------------------------------------------
if EXT_HYGIENE_OUT="$(python3 - <<'PY'
import pathlib, re, sys

bad_catch_re = re.compile(r'catch\s*\(\s*_\s*\)\s*\{\s*\}')
eval_re = re.compile(r'\beval\s*\(')
violations = []
checked = 0

for path in sorted(pathlib.Path("extension").rglob("*.js")):
    checked += 1
    in_block = False
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw
        if in_block:
            if "*/" in line:
                line = line.split("*/", 1)[1]
                in_block = False
            else:
                continue
        while "/*" in line:
            before, after = line.split("/*", 1)
            if "*/" in after:
                line = before + after.split("*/", 1)[1]
            else:
                line = before
                in_block = True
                break
        code = line.split("//", 1)[0]
        if bad_catch_re.search(code):
            violations.append(f"{path.as_posix()}:{idx}: bare catch (_) {{}}")
        if eval_re.search(code):
            violations.append(f"{path.as_posix()}:{idx}: forbidden eval(")

if violations:
    print("\n".join(violations), file=sys.stderr)
    sys.exit(1)

print(f"{checked} extension JS files checked: 0 bare catch (_) {{}} and 0 eval(")
PY
)"; then
  pass "23/45: Extension JS hygiene ($EXT_HYGIENE_OUT)"
else
  fail "23/45: Extension JS hygiene check failed (bare catch (_) {} or eval( detected)"
fi

# 24. Extension JS module size ceiling (<= 850 LOC per file in extension/lib/*.js)
EXT_LOC_BAD=""
for f in extension/lib/*.js; do
  lines=$(wc -l < "$f")
  if [ "$lines" -gt 850 ]; then
    EXT_LOC_BAD="${EXT_LOC_BAD} ${f}(${lines})"
  fi
done
if [ -z "$EXT_LOC_BAD" ]; then
  pass "24/45: All extension/lib/*.js modules <= 850 LOC"
else
  fail "24/45: Extension JS module(s) exceed 850 LOC:${EXT_LOC_BAD}"
fi

# -----------------------------------------------------------------------------
# 25. Chrome extension JS unit tests (tests/ext_unit_tests.mjs)
# -----------------------------------------------------------------------------
if [ ! -f tests/ext_unit_tests.mjs ]; then
  fail "25/45: tests/ext_unit_tests.mjs is missing"
elif ! command -v node >/dev/null 2>&1; then
  fail "25/45: node binary not found to run tests/ext_unit_tests.mjs"
elif EXT_UNIT_OUT="$(node tests/ext_unit_tests.mjs 2>&1)"; then
  pass "25/45: Extension JS unit tests passed ($EXT_UNIT_OUT)"
else
  fail "25/45: tests/ext_unit_tests.mjs failed:\n$EXT_UNIT_OUT"
fi

# -----------------------------------------------------------------------------
# 26. MCP tool schema token budget (< 5,000 est. tokens, matching tests/e2e_suite.py)
# -----------------------------------------------------------------------------
if SCHEMA_BUDGET_OUT="$(python3 - <<'PY'
import json, pathlib, re, sys

tool_defs_path = pathlib.Path("src/mcp/tool_defs.rs")
if not tool_defs_path.is_file():
    print("src/mcp/tool_defs.rs is missing", file=sys.stderr)
    sys.exit(1)

txt = tool_defs_path.read_text(encoding="utf-8")
m = re.search(
    r"fn\s+build_tool_definitions\s*\(\s*\)\s*->\s*Value\s*\{\s*json!\((\[.*?\])\)\s*\}",
    txt,
    re.S,
)
if not m:
    print("Could not locate build_tool_definitions() json!([...]) in src/mcp/tool_defs.rs", file=sys.stderr)
    sys.exit(1)

raw = m.group(1)
expanded = re.sub(
    r"ann\(\s*(true|false)\s*,\s*(true|false)\s*,\s*(true|false)\s*,\s*(true|false)\s*\)",
    lambda g: json.dumps({
        "readOnlyHint": g.group(1) == "true",
        "destructiveHint": g.group(2) == "true",
        "idempotentHint": g.group(3) == "true",
        "openWorldHint": g.group(4) == "true",
    }),
    raw,
)
# Allow Rust-style trailing commas inside json!()
expanded = re.sub(r",(\s*[\]}])", r"\1", expanded)
try:
    tools = json.loads(expanded)
except json.JSONDecodeError as exc:
    print(f"Failed to parse expanded tool_defs.rs JSON: {exc}", file=sys.stderr)
    sys.exit(1)

if not isinstance(tools, list) or len(tools) == 0:
    print("Parsed tool_defs.rs did not yield a non-empty list", file=sys.stderr)
    sys.exit(1)

# Exact formula used by tests/e2e_suite.py: len(json.dumps(tools)) / 4.0
serialized_len = len(json.dumps(tools))
est_tokens = serialized_len / 4.0
if est_tokens >= 5000.0:
    print(
        f"MCP tool schema budget exceeded: {est_tokens:.0f} est. tokens >= 5000 "
        f"({len(tools)} tools, {serialized_len} chars)",
        file=sys.stderr,
    )
    sys.exit(1)

warn = " [WARN >95% budget]" if est_tokens >= 4750.0 else ""
print(f"{len(tools)} tools, {serialized_len} chars, {est_tokens:.0f}/5000 est. tokens{warn}")
PY
)"; then
  pass "26/45: MCP tool schema token budget < 5,000 ($SCHEMA_BUDGET_OUT)"
else
  fail "26/45: MCP tool schema token budget check failed (>= 5,000 est. tokens)"
fi

# -----------------------------------------------------------------------------
# 27. All extension/test JS syntax (node --check) & zero stray dbg!( in src/
# -----------------------------------------------------------------------------
if JS_DBG_OUT="$(python3 - <<'PY'
import pathlib, re, shutil, subprocess, sys

errors = []

node_bin = shutil.which("node")
js_targets = (
    sorted(pathlib.Path("extension").glob("*.js"))
    + sorted(pathlib.Path("extension/lib").glob("*.js"))
    + sorted(pathlib.Path("tests").glob("*.mjs"))
)
if not js_targets:
    errors.append("no JS/MJS targets found under extension/*.js, extension/lib/*.js, or tests/*.mjs")
elif not node_bin:
    errors.append("node binary not found to verify JS/MJS syntax")
else:
    for jsf in js_targets:
        res = subprocess.run([node_bin, "--check", str(jsf)], capture_output=True, text=True)
        if res.returncode != 0:
            errors.append(f"{jsf.as_posix()} failed node --check: {res.stderr.strip()}")

dbg_re = re.compile(r"\bdbg\s*!\s*\(")
str_re = re.compile(r'"(?:\\.|[^"\\])*"')
char_re = re.compile(r"'(?:\\.|[^'\\])'")
rs_files = sorted(pathlib.Path("src").rglob("*.rs"))
for path in rs_files:
    in_block = False
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        code = raw
        if in_block:
            if "*/" in code:
                code = code.split("*/", 1)[1]
                in_block = False
            else:
                continue
        while "/*" in code:
            before, after = code.split("/*", 1)
            if "*/" in after:
                code = before + after.split("*/", 1)[1]
            else:
                code = before
                in_block = True
                break
        code = code.split("//", 1)[0]
        scrubbed = char_re.sub("''", str_re.sub('""', code))
        if dbg_re.search(scrubbed):
            errors.append(f"{path.as_posix()}:{idx}: stray dbg!( macro detected: {raw.strip()}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"{len(js_targets)} JS/MJS files passed node --check, 0 stray dbg!( across {len(rs_files)} src/**/*.rs files")
PY
)"; then
  pass "27/45: JS/MJS syntax cleanliness & zero stray dbg!( in src/ ($JS_DBG_OUT)"
else
  fail "27/45: JS/MJS syntax or stray dbg!( check failed"
fi

# -----------------------------------------------------------------------------
# 28. Zero dom_walker innerText layout thrashing & zero inline on*= HTML handlers
# -----------------------------------------------------------------------------
if SPEED_CSP_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []

# (a) extension/lib/dom_walker.js must not regress to forced synchronous layout via .innerText
walker_path = pathlib.Path("extension/lib/dom_walker.js")
if not walker_path.is_file():
    errors.append("extension/lib/dom_walker.js is missing")
else:
    inner_text_re = re.compile(r"\.\s*innerText\b")
    in_block = False
    for idx, raw in enumerate(walker_path.read_text(encoding="utf-8").splitlines(), 1):
        code = raw
        if in_block:
            if "*/" in code:
                code = code.split("*/", 1)[1]
                in_block = False
            else:
                continue
        while "/*" in code:
            before, after = code.split("/*", 1)
            if "*/" in after:
                code = before + after.split("*/", 1)[1]
            else:
                code = before
                in_block = True
                break
        code = re.sub(r"(?<!:)//.*", "", code)
        if inner_text_re.search(code):
            errors.append(f"extension/lib/dom_walker.js:{idx}: forbidden .innerText layout thrashing: {raw.strip()}")

# (b) extension/popup.html and src/admin_ui/ui.html must contain zero inline on*= event handlers
inline_handler_re = re.compile(r"\bon(?:click|change|input|submit|load|error)\s*=", re.IGNORECASE)
html_targets = [
    pathlib.Path("extension/popup.html"),
    pathlib.Path("src/admin_ui/ui.html"),
]
for html_path in html_targets:
    if not html_path.is_file():
        errors.append(f"{html_path.as_posix()} is missing")
        continue
    text = html_path.read_text(encoding="utf-8")
    for idx, line in enumerate(text.splitlines(), 1):
        m = inline_handler_re.search(line)
        if m:
            errors.append(f"{html_path.as_posix()}:{idx}: forbidden inline handler '{m.group(0)}'")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("0 .innerText calls in extension/lib/dom_walker.js, 0 inline on*= handlers in extension/popup.html & src/admin_ui/ui.html")
PY
)"; then
  pass "28/45: Speed & CSP hygiene ($SPEED_CSP_OUT)"
else
  fail "28/45: Speed & CSP hygiene check failed (dom_walker .innerText or inline on*= handler detected)"
fi

# -----------------------------------------------------------------------------
# 29. Release CI hardening, rollback runbook, and AGENTS.md guardrail-count parity
# -----------------------------------------------------------------------------
if CI_ROLLBACK_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []
expected_total = 40

readme_path = pathlib.Path("README.md")
if not readme_path.is_file():
    errors.append("README.md is missing")
else:
    readme = readme_path.read_text(encoding="utf-8")
    if "mini-mcpd.bak" not in readme:
        errors.append("README.md must document manual binary rollback via mini-mcpd.bak")
    if "--update --version" not in readme:
        errors.append("README.md must document pinned downgrade via --update --version")

ci_path = pathlib.Path(".woodpecker/ci.yml")
if not ci_path.is_file():
    errors.append(".woodpecker/ci.yml is missing")
else:
    ci = ci_path.read_text(encoding="utf-8")
    if "--deny warnings" not in ci:
        errors.append(".woodpecker/ci.yml must enforce '--deny warnings' on cargo audit")
    if "x86_64-pc-windows-gnu" not in ci:
        errors.append(".woodpecker/ci.yml must include Windows cross-compile clippy target x86_64-pc-windows-gnu")

agents_path = pathlib.Path("AGENTS.md")
if not agents_path.is_file():
    errors.append("AGENTS.md is missing")
else:
    agents = agents_path.read_text(encoding="utf-8")
    if not re.search(rf"\*\*{expected_total}\*\*\s+repository guardrails", agents):
        errors.append(f"AGENTS.md must reference '**{expected_total}** repository guardrails'")
    if not re.search(rf"—\s*{expected_total}\s+Guardrails", agents):
        errors.append(f"AGENTS.md must reference '— {expected_total} Guardrails'")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"README rollback runbook, Woodpecker CI (--deny warnings + x86_64-pc-windows-gnu), and AGENTS.md ({expected_total} guardrails) verified")
PY
)"; then
  pass "29/45: Release CI, rollback runbook & AGENTS.md guardrail parity ($CI_ROLLBACK_OUT)"
else
  fail "29/45: Release CI, rollback runbook & AGENTS.md guardrail parity check failed"
fi

# -----------------------------------------------------------------------------
# 30. Zero #[allow(...)] lint/dead-code suppressions in production src/**/*.rs
# -----------------------------------------------------------------------------
if ALLOW_OUT="$(python3 - <<'PY'
import pathlib, re, sys

allow_re = re.compile(r'#!?\[\s*allow\s*\(')
cfg_test_re = re.compile(r'#\[cfg\(\s*test\s*\)\]')
str_re = re.compile(r'"(?:\\.|[^"\\])*"')
char_re = re.compile(r"'(?:\\.|[^'\\])'")

violations = []
checked = 0
for path in sorted(pathlib.Path("src").rglob("*.rs")):
    if path.name.endswith("_tests.rs") or path.name.startswith("tests"):
        continue
    checked += 1
    lines = path.read_text(encoding="utf-8").splitlines()
    brace_depth = 0
    pending_test_cfg = False
    test_scopes = []
    in_block_comment = False

    for idx, raw in enumerate(lines, 1):
        code = raw
        if in_block_comment:
            if "*/" in code:
                code = code.split("*/", 1)[1]
                in_block_comment = False
            else:
                continue
        while "/*" in code:
            before, after = code.split("/*", 1)
            if "*/" in after:
                code = before + after.split("*/", 1)[1]
            else:
                code = before
                in_block_comment = True
                break
        code = code.split("//", 1)[0]
        stripped = code.strip()

        if cfg_test_re.search(stripped):
            pending_test_cfg = True

        in_test = bool(test_scopes) or pending_test_cfg
        scrubbed = char_re.sub("''", str_re.sub('""', code))

        if not in_test and allow_re.search(scrubbed):
            violations.append(f"{path.as_posix()}:{idx}: {raw.strip()}")

        opens = scrubbed.count("{")
        closes = scrubbed.count("}")

        if pending_test_cfg:
            if opens > 0:
                test_scopes.append(brace_depth)
                pending_test_cfg = False
            elif stripped.endswith(";"):
                pending_test_cfg = False

        brace_depth += opens - closes
        while test_scopes and brace_depth <= test_scopes[-1]:
            test_scopes.pop()

if violations:
    print(f"{len(violations)} production #[allow(...)] suppression(s) found:", file=sys.stderr)
    print("\n".join(violations), file=sys.stderr)
    sys.exit(1)
print(f"0 #[allow(...)] suppressions across {checked} production src/**/*.rs files")
PY
)"; then
  pass "30/45: Zero #[allow(...)] suppressions in production Rust ($ALLOW_OUT)"
else
  fail "30/45: Forbidden #[allow(...)] lint/dead-code suppression(s) detected in production src/"
fi

# -----------------------------------------------------------------------------
# 31. Offline Portal Demo build verification (in-memory, zero files written)
# -----------------------------------------------------------------------------
if [ ! -f scripts/portal_demo.cjs ]; then
  fail "31/45: scripts/portal_demo.cjs is missing"
elif ! command -v node >/dev/null 2>&1; then
  fail "31/45: node binary not found to verify scripts/portal_demo.cjs"
elif PORTAL_DEMO_OUT="$(node -e "
  const { buildDemo } = require('./scripts/portal_demo.cjs');
  const views = ['activity', 'desk', 'setup', 'console', 'settings'];
  let totalBytes = 0;
  for (const view of views) {
    const html = buildDemo(view);
    if (typeof html !== 'string' || !html.includes('const demoReady') || html.includes('/api/admin')) {
      throw new Error('Invalid offline portal demo HTML for view: ' + view);
    }
    totalBytes += Buffer.byteLength(html, 'utf8');
  }
  console.log(views.length + ' views built in-memory (' + totalBytes + ' total bytes, 0 files written)');
" 2>&1)"; then
  pass "31/45: Offline Portal Demo build verified ($PORTAL_DEMO_OUT)"
else
  fail "31/45: Offline Portal Demo build verification failed:\n$PORTAL_DEMO_OUT"
fi

# -----------------------------------------------------------------------------
# 32. MCP multi-text content block coalescing in src/mcp.rs
# -----------------------------------------------------------------------------
if COALESCE_OUT="$(python3 - <<'PY'
import pathlib, re, sys

mcp_path = pathlib.Path("src/mcp.rs")
if not mcp_path.is_file():
    print("src/mcp.rs is missing", file=sys.stderr)
    sys.exit(1)

text = mcp_path.read_text(encoding="utf-8")
prod = text.split('#[path = "mcp_tests.rs"]', 1)[0]
if not re.search(r'\bfn\s+coalesce_text_content_blocks\s*\(', prod):
    print("src/mcp.rs must define coalesce_text_content_blocks(...)", file=sys.stderr)
    sys.exit(1)
if not re.search(r'\bcoalesce_text_content_blocks\s*\(\s*&mut\s+\w+\s*\)', prod):
    print("src/mcp.rs must invoke coalesce_text_content_blocks(&mut ...) in handle_jsonrpc", file=sys.stderr)
    sys.exit(1)

print("coalesce_text_content_blocks defined and invoked in production src/mcp.rs")
PY
)"; then
  pass "32/45: MCP multi-text content block coalescing ($COALESCE_OUT)"
else
  fail "32/45: coalesce_text_content_blocks missing or not invoked in src/mcp.rs"
fi

# -----------------------------------------------------------------------------
# 33. Plugin & extension JSON manifests parse cleanly and relative icon/logo assets exist
# -----------------------------------------------------------------------------
if MANIFEST_OUT="$(python3 - <<'PY'
import json, pathlib, sys

manifests = [
    ".codex-plugin/plugin.json",
    ".claude-plugin/plugin.json",
    ".claude-plugin/marketplace.json",
    ".cursor-plugin/plugin.json",
    "plugins/claude-directory/.claude-plugin/plugin.json",
    "gemini-extension.json",
    "server.json",
    "extension/manifest.json",
]

errors = []
checked_assets = 0
for rel in manifests:
    p = pathlib.Path(rel)
    if not p.is_file():
        errors.append(f"missing manifest: {rel}")
        continue
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"invalid JSON in {rel}: {exc}")
        continue
    # Walk dict recursively for relative asset paths in icon/logo fields
    def walk(obj, base_dir):
        global checked_assets
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in ("composerIcon", "logo", "icon") and isinstance(v, str) and v.startswith("./"):
                    checked_assets += 1
                    target_root = pathlib.Path(v[2:])
                    target_rel = base_dir / v[2:]
                    if not target_root.is_file() and not target_rel.is_file():
                        errors.append(f"{rel}: asset '{v}' not found on disk")
                else:
                    walk(v, base_dir)
        elif isinstance(obj, list):
            for item in obj:
                walk(item, base_dir)
    walk(data, p.parent)

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"{len(manifests)} manifests parsed, {checked_assets} relative icon/logo asset(s) verified")
PY
)"; then
  pass "33/45: Plugin & extension JSON manifests & assets ($MANIFEST_OUT)"
else
  fail "33/45: Plugin & extension JSON manifest / asset validation failed"
fi

# -----------------------------------------------------------------------------
# 34. ENDSTATE.md & CONSTRAINTS.md parity and checked-off item verification
# -----------------------------------------------------------------------------
if ENDSTATE_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []
endstate_path = pathlib.Path("ENDSTATE.md")
constraints_path = pathlib.Path("CONSTRAINTS.md")
agents_path = pathlib.Path("AGENTS.md")

if not constraints_path.is_file():
    errors.append("CONSTRAINTS.md is missing")
if not endstate_path.is_file():
    errors.append("ENDSTATE.md is missing")
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

agents = agents_path.read_text(encoding="utf-8") if agents_path.is_file() else ""
if "ENDSTATE.md" not in agents:
    errors.append("AGENTS.md must link ENDSTATE.md as a mandatory pre-work read")
if "CONSTRAINTS.md" not in agents:
    errors.append("AGENTS.md must link CONSTRAINTS.md")

text = endstate_path.read_text(encoding="utf-8")
lines = text.splitlines()
headings = [l.strip() for l in lines if l.startswith("## P")]
expected_prefixes = ["## P0 ", "## P1 ", "## P2 ", "## P3 ", "## P4 "]
if len(headings) < len(expected_prefixes) or any(
    not headings[i].startswith(expected_prefixes[i]) for i in range(len(expected_prefixes))
):
    errors.append("ENDSTATE.md must order sections strictly from P0 through P4")

checked = 0
unchecked = 0
for idx, line in enumerate(lines, 1):
    s = line.strip()
    if s.startswith("- [x]") or s.startswith("- [X]"):
        checked += 1
        if "verified" not in s.lower():
            errors.append(f"ENDSTATE.md:{idx}: checked item must include verification evidence ('verified ...')")
        if "tbd" in s.lower() or "todo" in s.lower():
            errors.append(f"ENDSTATE.md:{idx}: checked item contains placeholder text")
    elif s.startswith("- [ ]"):
        unchecked += 1
        if len(s) < 12:
            errors.append(f"ENDSTATE.md:{idx}: unchecked item is too vague/empty")

if checked == 0:
    errors.append("ENDSTATE.md must contain verified [x] baseline items")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"{checked} verified [x] items, {unchecked} pending [ ] items, P0..P4 order & AGENTS.md link OK")
PY
)"; then
  pass "34/45: ENDSTATE.md & CONSTRAINTS.md parity ($ENDSTATE_OUT)"
else
  fail "34/45: ENDSTATE.md & CONSTRAINTS.md parity check failed"
fi

# -----------------------------------------------------------------------------
# 35. Woodpecker YAML ${VAR} safety, flake.nix Cargo.toml binding & guides index
# -----------------------------------------------------------------------------
if CI_DOCS_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []
allowed_wp_prefixes = ("CI_", "DRONE_")
var_re = re.compile(r'(?<!\$)\$\{([A-Za-z_][A-Za-z0-9_]*)\}')

wp_files = sorted(pathlib.Path(".woodpecker").glob("*.yml")) + sorted(pathlib.Path(".woodpecker").glob("*.yaml"))
for wf in wp_files:
    for lineno, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        for m in var_re.finditer(line):
            name = m.group(1)
            if not name.startswith(allowed_wp_prefixes):
                errors.append(
                    f"{wf}:{lineno}: unescaped ${{{name}}} in Woodpecker YAML (Woodpecker expands ${{VAR}} at parse time; use literal value or $${{{name}}})"
                )

flake_path = pathlib.Path("flake.nix")
if not flake_path.is_file():
    errors.append("flake.nix is missing")
else:
    flake = flake_path.read_text(encoding="utf-8")
    if "builtins.fromTOML (builtins.readFile ./Cargo.toml)" not in flake:
        errors.append("flake.nix must read package metadata dynamically via builtins.fromTOML (builtins.readFile ./Cargo.toml)")

guides_dir = pathlib.Path("docs/guides")
readme_path = guides_dir / "README.md"
if not readme_path.is_file():
    errors.append("docs/guides/README.md is missing")
else:
    readme = readme_path.read_text(encoding="utf-8")
    numbered = sorted(f.name for f in guides_dir.glob("[0-9][0-9]-*.md"))
    for name in numbered:
        if f"({name})" not in readme:
            errors.append(f"docs/guides/README.md is missing link to {name}")
    for target in re.findall(r'\]\(([0-9A-Za-z._/-]+\.md)\)', readme):
        resolved = (guides_dir / target).resolve()
        if not resolved.is_file():
            errors.append(f"docs/guides/README.md links to missing file: {target}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"{len(wp_files)} Woodpecker YAML(s) safe, flake.nix dynamic, {len(numbered)} numbered guides synced")
PY
)"; then
  pass "35/45: Woodpecker YAML \${VAR} safety, flake.nix & docs/guides index ($CI_DOCS_OUT)"
else
  fail "35/45: Woodpecker YAML \${VAR} safety, flake.nix & docs/guides index check failed"
fi

# -----------------------------------------------------------------------------
# 36. AUR PKGBUILD/.SRCINFO version parity with Cargo.toml & self-update E2E syntax
# -----------------------------------------------------------------------------
if AUR_OUT="$(python3 - <<'PY'
import pathlib, re, subprocess, sys

errors = []
cargo = pathlib.Path("Cargo.toml").read_text(encoding="utf-8")
m_ver = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.M)
if not m_ver:
    errors.append("Cargo.toml missing package version")
    ver = ""
else:
    ver = m_ver.group(1)

pkgbuild = pathlib.Path("packaging/aur/PKGBUILD")
srcinfo = pathlib.Path("packaging/aur/.SRCINFO")
for p in (pkgbuild, srcinfo):
    if not p.is_file():
        errors.append(f"missing AUR file: {p}")

if pkgbuild.is_file():
    txt = pkgbuild.read_text(encoding="utf-8")
    if f"pkgver={ver}" not in txt:
        errors.append(f"packaging/aur/PKGBUILD pkgver does not match Cargo.toml ({ver})")
    res = subprocess.run(["bash", "-n", str(pkgbuild)], capture_output=True, text=True)
    if res.returncode != 0:
        errors.append(f"bash -n packaging/aur/PKGBUILD failed: {res.stderr.strip()}")

if srcinfo.is_file():
    txt = srcinfo.read_text(encoding="utf-8")
    if f"pkgver = {ver}" not in txt:
        errors.append(f"packaging/aur/.SRCINFO pkgver does not match Cargo.toml ({ver})")

e2e_upd = pathlib.Path("tests/e2e_self_update.py")
if not e2e_upd.is_file():
    errors.append("tests/e2e_self_update.py is missing")
else:
    res = subprocess.run([sys.executable, "-m", "py_compile", str(e2e_upd)], capture_output=True, text=True)
    if res.returncode != 0:
        errors.append(f"py_compile tests/e2e_self_update.py failed: {res.stderr.strip()}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"AUR PKGBUILD/.SRCINFO synced to v{ver} & tests/e2e_self_update.py syntax OK")
PY
)"; then
  pass "36/45: AUR PKGBUILD/.SRCINFO parity & self-update E2E syntax ($AUR_OUT)"
else
  fail "36/45: AUR PKGBUILD/.SRCINFO parity & self-update E2E syntax check failed"
fi

# 37. crates.io packaging & Official MCP Registry manifest parity
if CRATES_REG_OUT="$(python3 - << 'PY'
import fnmatch, json, pathlib, sys, tomllib

errors = []
cargo = tomllib.loads(pathlib.Path("Cargo.toml").read_text(encoding="utf-8"))
pkg = cargo.get("package", {})
ver = pkg.get("version", "")
inc = pkg.get("include", [])
if not isinstance(inc, list) or not inc:
    errors.append("Cargo.toml must define an explicit non-empty package.include list for crates.io")
else:
    required_assets = [
        "docs/assets/icon.png",
        "extension/lib/dom_walker.js",
        "extension/lib/extract_text.js",
    ]
    for asset in required_assets:
        if not any(fnmatch.fnmatch(asset, pat) for pat in inc):
            errors.append(f"Cargo.toml package.include missing required embedded asset: {asset}")

keywords = pkg.get("keywords", [])
if len(keywords) > 5:
    errors.append(f"Cargo.toml has {len(keywords)} keywords (crates.io max is 5)")
for kw in keywords:
    if len(kw) > 20:
        errors.append(f"Cargo.toml keyword '{kw}' exceeds crates.io 20-char limit ({len(kw)} chars)")

srv_path = pathlib.Path("server.json")
if not srv_path.is_file():
    errors.append("server.json is missing")
else:
    srv = json.loads(srv_path.read_text(encoding="utf-8"))
    if srv.get("name") != "io.github.joenayer/computer-use-mini":
        errors.append(f"server.json name mismatch: {srv.get('name')!r}")
    if srv.get("version") != ver:
        errors.append(f"server.json version ({srv.get('version')}) != Cargo.toml ({ver})")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"Cargo.toml include ({len(inc)} entries), {len(keywords)} keywords <= 20 chars, server.json v{ver} OK")
PY
)"; then
  pass "37/45: crates.io packaging & Official MCP Registry manifest parity ($CRATES_REG_OUT)"
else
  fail "37/45: crates.io packaging & Official MCP Registry manifest parity check failed"
fi


# 38. AI-SEO & onboarding parity (llms.txt, llms-install.md, docs/CLIENTS.md)
if AISEO_OUT="$(python3 - << 'PY'
import json, pathlib, re, sys, tomllib

errors = []
cargo = tomllib.loads(pathlib.Path("Cargo.toml").read_text(encoding="utf-8"))
ver = cargo.get("package", {}).get("version", "")
srv = json.loads(pathlib.Path("server.json").read_text(encoding="utf-8"))
reg_name = srv.get("name", "")

llms_txt = pathlib.Path("llms.txt").read_text(encoding="utf-8")
llms_inst = pathlib.Path("llms-install.md").read_text(encoding="utf-8")
clients_md = pathlib.Path("docs/CLIENTS.md").read_text(encoding="utf-8")

for name, txt in (("llms.txt", llms_txt), ("llms-install.md", llms_inst)):
    if f"v{ver}" not in txt:
        errors.append(f"{name} missing version pin v{ver}")
    for needle in ("cargo install mini-mcpd", "cargo binstall mini-mcpd", reg_name, "nix run github:joenayer/computer-use-mini", "computer-use-mini-bin"):
        if needle not in txt:
            errors.append(f"{name} missing required registry/install reference: {needle}")

clients = ("claude", "cursor", "vscode", "gemini", "codex", "opencode", "windsurf", "zed", "cline")
flags = ("--write", "--dry-run", "--output", "--server-name")
for doc_name, txt in (("llms.txt", llms_txt), ("llms-install.md", llms_inst), ("docs/CLIENTS.md", clients_md)):
    low = txt.lower()
    for c in clients:
        if c not in low:
            errors.append(f"{doc_name} missing supported client: {c}")
    for f in flags:
        if f not in txt:
            errors.append(f"{doc_name} missing --mcp-config flag: {f}")

if "config.toml" not in clients_md or "[mcp_servers.computer-use-mini]" not in clients_md:
    errors.append("docs/CLIENTS.md missing ~/.codex/config.toml [mcp_servers.computer-use-mini] reference")

for comp in ("Gemini Computer Use", "OpenAI Skydive", "browser-use", "Playwriter", "@playwright/mcp"):
    if comp not in llms_txt:
        errors.append(f"llms.txt missing competitive positioning reference: {comp}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"llms.txt, llms-install.md & docs/CLIENTS.md synced to v{ver} (9 clients, --write flags, crates.io + MCP Registry)")
PY
)"; then
  pass "38/45: AI-SEO & onboarding parity ($AISEO_OUT)"
else
  fail "38/45: AI-SEO & onboarding parity check failed"
fi

# 39. README.md conversion, install, client & guardrail-count parity
if README_PARITY_OUT="$(python3 - << 'PY'
import json, pathlib, re, sys

errors = []
readme = pathlib.Path("README.md").read_text(encoding="utf-8")
script = pathlib.Path("scripts/check_guardrails.sh").read_text(encoding="utf-8")
srv = json.loads(pathlib.Path("server.json").read_text(encoding="utf-8"))
reg_name = srv.get("name", "")

for needle in (
    "cargo install mini-mcpd",
    "cargo binstall mini-mcpd",
    "nix run github:joenayer/computer-use-mini",
    reg_name,
    "--mcp-config --client",
    "--write",
):
    if needle not in readme:
        errors.append(f"README.md missing required install/onboarding reference: {needle}")

low = readme.lower()
for client in ("claude", "cursor", "vscode", "gemini", "codex", "opencode", "windsurf", "zed", "cline"):
    if client not in low:
        errors.append(f"README.md missing supported --client target: {client}")

m = re.search(r"All (\d+) guardrails PASSED\.", script)
if not m:
    errors.append("scripts/check_guardrails.sh missing 'All N guardrails PASSED.' summary")
else:
    expected = int(m.group(1))
    counts = [int(x[0]) for x in re.findall(r"\b(\d+)/(\d+)\s+(?:codified\s+)?guardrails\b", readme) if x[0] == x[1]]
    if not counts:
        errors.append(f"README.md missing '{expected}/{expected} guardrails' reference")
    for n in counts:
        if n != expected:
            errors.append(f"README.md has stale guardrail count {n}/{n} (expected {expected}/{expected})")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"README.md synced (crates.io, Nix, MCP Registry, 9 clients --write, {expected}/{expected} guardrails)")
PY
)"; then
  pass "39/45: README.md conversion, install & guardrail-count parity ($README_PARITY_OUT)"
else
  fail "39/45: README.md conversion, install & guardrail-count parity check failed"
fi


# 40. Desktop safety & Local Unbypassable Confirm Gate invariants
if DESKTOP_SAFETY_OUT="$(python3 - << 'PY'
import pathlib, sys

errors = []
required_files = [
    "src/desktop/frame_fence.rs",
    "src/desktop/takeover.rs",
    "src/desktop/safety_tests.rs",
    "src/confirm_gate.rs",
    "src/confirm_gate_classifier.rs",
    "src/confirm_gate_tests.rs",
]
for rel in required_files:
    if not pathlib.Path(rel).is_file():
        errors.append(f"missing required safety module: {rel}")

if not errors:
    ff = pathlib.Path("src/desktop/frame_fence.rs").read_text(encoding="utf-8")
    tk = pathlib.Path("src/desktop/takeover.rs").read_text(encoding="utf-8")
    obs = pathlib.Path("src/desktop/observe.rs").read_text(encoding="utf-8")
    act = pathlib.Path("src/desktop/actions.rs").read_text(encoding="utf-8")
    defs = pathlib.Path("src/mcp/tool_defs.rs").read_text(encoding="utf-8")
    cg = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
    cgc = pathlib.Path("src/confirm_gate_classifier.rs").read_text(encoding="utf-8")
    mcp_rs = pathlib.Path("src/mcp.rs").read_text(encoding="utf-8")
    handoff_rs = pathlib.Path("src/handoff.rs").read_text(encoding="utf-8")
    admin_handlers_rs = pathlib.Path("src/admin_ui/handlers.rs").read_text(encoding="utf-8")

    for needle in ('"stale_frame"', "expected_frame_id", "record_and_tag_frame", "check_expected_frame", "is_valid_frame_id", "tokio::time::timeout"):
        if needle not in ff:
            errors.append(f"src/desktop/frame_fence.rs missing required invariant: {needle}")
    for needle in ('"paused_by_user"', '"kill_switch"', "CURSOR_DEADBAND_PX", "DOUBLE_ESC_WINDOW_MS", "release_held_modifiers", '"key_up"'):
        if needle not in tk:
            errors.append(f"src/desktop/takeover.rs missing required invariant: {needle}")
    if "record_and_tag_frame" not in obs:
        errors.append("src/desktop/observe.rs does not invoke record_and_tag_frame")
    for needle in ("check_foreground_takeover", "check_expected_frame", "clean_step_for_driver", "run_steps_chunk", "handle_possible_driver_interrupt", "handle_takeover_advanced_op", "is_paused()"):
        if needle not in act:
            errors.append(f"src/desktop/actions.rs missing required safety wiring: {needle}")
    for needle in ('"expected_frame_id"', '"resume"'):
        if needle not in defs:
            errors.append(f"src/mcp/tool_defs.rs missing desktop_act safety schema token: {needle}")
    for needle in (
        "SYNTHETIC_INPUT_COOLDOWN_MS",
        "MAX_CONFIRM_ATTEMPTS",
        "ConstantTimeEq",
        "verify_approval_attestation",
        "is_locked_during_confirm_gate",
        "enforce_dispatch_gate",
        "classify_scoped_high_risk",
        "mod tests;",
    ):
        if needle not in cg:
            errors.append(f"src/confirm_gate.rs missing required Confirm Gate invariant: {needle}")
    for needle in (
        "MAX_SHELL_SUBSTITUTION_DEPTH",
        '"excessive_shell_nesting"',
        '"git_destructive_ref"',
        '"admin_api_access"',
        "unescape_backtick_inner",
        "contains_admin_api_path",
        "classify_scoped_high_risk",
    ):
        if needle not in cgc:
            errors.append(f"src/confirm_gate_classifier.rs missing required classifier invariant: {needle}")
    for needle in (
        "enforce_dispatch_gate",
        "is_synthetic_desktop_input",
        "record_synthetic_input",
        "record_gate_locked",
    ):
        if needle not in mcp_rs:
            errors.append(f"src/mcp.rs missing required Confirm Gate dispatch wiring: {needle}")
    for needle in (
        "resolve_with_attestation",
        "verify_approval_attestation",
        "has_pending_confirm_gate",
        "MAX_CONFIRM_ATTEMPTS",
    ):
        if needle not in handoff_rs:
            errors.append(f"src/handoff.rs missing required Confirm Gate attestation wiring: {needle}")
    for needle in (
        "ConfirmAttestation",
        "resolve_with_attestation",
        "&state.confirm_gate",
    ):
        if needle not in admin_handlers_rs:
            errors.append(f"src/admin_ui/handlers.rs missing required Confirm Gate UI wiring: {needle}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("frame_fence, takeover, confirm_gate, confirm_gate_classifier, tests & wiring verified")
PY
)"; then
  pass "40/45: Desktop safety & Local Unbypassable Confirm Gate invariants ($DESKTOP_SAFETY_OUT)"
else
  fail "40/45: Desktop safety & Local Unbypassable Confirm Gate invariants check failed"
fi

# 41. One-command `mini-mcpd connect <client>` auto-registration, rollback & disconnect invariants
if CONNECT_OUT="$(python3 - << 'PY'
import pathlib, sys

errors = []
cli_rs = pathlib.Path("src/cli.rs").read_text(encoding="utf-8")
dispatch_rs = pathlib.Path("src/cli_dispatch.rs").read_text(encoding="utf-8")
write_rs = pathlib.Path("src/cli_mcp_write.rs").read_text(encoding="utf-8")
inspect_rs = pathlib.Path("src/cli_mcp_inspect.rs").read_text(encoding="utf-8")

for needle in ("ClaudeCode", "claude-code", "parse_connect_args", "ConnectAction", "ConnectAction::List", "config_section_key"):
    if needle not in cli_rs:
        errors.append(f"src/cli.rs missing connect invariant: {needle}")
for needle in ('"connect" | "--connect" | "disconnect" | "--disconnect"', "rollback_mcp_config_write", "remove_mcp_config_entry", "inspect_all_clients", "format_connect_list_json", "format_connect_list_table"):
    if needle not in dispatch_rs:
        errors.append(f"src/cli_dispatch.rs missing connect dispatch invariant: {needle}")
for needle in ("rollback_mcp_config_write", "remove_mcp_config_entry", "inspect_regular_or_missing", "is_symlink", ".claude.json"):
    if needle not in write_rs:
        errors.append(f"src/cli_mcp_write.rs missing safe-write/rollback invariant: {needle}")
for needle in ("inspect_client_config", "inspect_all_clients", "format_connect_list_json", "format_connect_list_table", "sanitize_inspect_io_error"):
    if needle not in inspect_rs:
        errors.append(f"src/cli_mcp_inspect.rs missing connect inspection invariant: {needle}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("connect/disconnect/rollback CLI, 10 clients (incl. claude-code), and symlink guard verified")
PY
)"; then
  pass "41/45: One-command connect auto-registration & rollback invariants ($CONNECT_OUT)"
else
  fail "41/45: One-command connect auto-registration & rollback invariants check failed"
fi

# 42. First-party Agent Skill (skills/computer-use-mini/SKILL.md), glama.json & agent install prompt
if SKILL_GLAMA_OUT="$(python3 - << 'PY'
import json, pathlib, re, sys, tomllib

errors = []
cargo = tomllib.loads(pathlib.Path("Cargo.toml").read_text(encoding="utf-8"))
ver = cargo.get("package", {}).get("version", "")
if not ver:
    errors.append("Cargo.toml missing [package].version")

skill_path = pathlib.Path("skills/computer-use-mini/SKILL.md")
if not skill_path.is_file():
    errors.append("missing skills/computer-use-mini/SKILL.md")
else:
    raw = skill_path.read_text(encoding="utf-8")
    lines = raw.splitlines()
    if len(lines) > 500:
        errors.append(f"skills/computer-use-mini/SKILL.md exceeds 500-line progressive-disclosure budget ({len(lines)} lines)")
    fm_match = re.match(r"\A---\n(.*?)\n---\n(.*)\Z", raw, re.DOTALL)
    if not fm_match:
        errors.append("skills/computer-use-mini/SKILL.md missing valid YAML frontmatter delimited by ---")
    else:
        fm_text, body = fm_match.group(1), fm_match.group(2)
        name_m = re.search(r'(?m)^name:[ \t]*"?([a-z0-9-]+)"?[ \t]*$', fm_text)
        if not name_m:
            errors.append("skills/computer-use-mini/SKILL.md frontmatter missing valid lowercase hyphenated 'name'")
        else:
            skill_name = name_m.group(1)
            if skill_name != skill_path.parent.name:
                errors.append(f"SKILL.md name '{skill_name}' must match parent directory '{skill_path.parent.name}'")
            if len(skill_name) > 64 or skill_name.startswith("-") or skill_name.endswith("-") or "--" in skill_name:
                errors.append(f"SKILL.md name '{skill_name}' violates Agent Skills naming spec")
        desc_m = re.search(r"(?m)^description:[ \t]*(.+)$", fm_text)
        if not desc_m:
            errors.append("skills/computer-use-mini/SKILL.md frontmatter missing 'description'")
        else:
            desc_val = desc_m.group(1).strip()
            if len(desc_val) >= 2 and desc_val[0] == desc_val[-1] and desc_val[0] in ('"', "'"):
                desc_val = desc_val[1:-1]
            if len(desc_val) < 40 or len(desc_val) > 1024:
                errors.append(f"SKILL.md description length {len(desc_val)} outside [40, 1024]")
        if not re.search(r'(?m)^license:[ \t]*MIT OR Apache-2\.0[ \t]*$', fm_text):
            errors.append("SKILL.md frontmatter missing 'license: MIT OR Apache-2.0'")
        if ver and not re.search(rf'(?m)^metadata:\n(?:[ \t]+[^\n]+\n)*?[ \t]+version:[ \t]*"{re.escape(ver)}"[ \t]*$', fm_text):
            errors.append(f'SKILL.md frontmatter metadata.version missing or not "{ver}"')
        for needle in (
            "mini-mcpd connect",
            "--doctor --json",
            "since=",
            "ask_user",
            "expected_frame_id",
            "paused_by_user",
            "shell_exec",
            "browser_eval",
        ):
            if needle not in body:
                errors.append(f"skills/computer-use-mini/SKILL.md body missing required workflow guidance: {needle}")

glama_path = pathlib.Path("glama.json")
if not glama_path.is_file():
    errors.append("missing root glama.json")
else:
    try:
        glama = json.loads(glama_path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"glama.json invalid JSON: {exc}")
    else:
        if glama.get("$schema") != "https://glama.ai/mcp/schemas/server.json":
            errors.append(f"glama.json $schema mismatch: {glama.get('$schema')!r}")
        maintainers = glama.get("maintainers")
        if (
            not isinstance(maintainers, list)
            or not maintainers
            or not all(isinstance(m, str) and m.strip() for m in maintainers)
            or "joenayer" not in maintainers
        ):
            errors.append("glama.json maintainers must be a non-empty list of strings containing 'joenayer'")

readme_path = pathlib.Path("README.md")
if not readme_path.is_file():
    errors.append("missing README.md")
else:
    readme = readme_path.read_text(encoding="utf-8")
    for needle in (
        "npx skills add joenayer/computer-use-mini",
        "docs/assets/demo.gif",
        "launch-video-16x9-narrated.mp4",
        "llms-install.md",
    ):
        if needle not in readme:
            errors.append(f"README.md missing required skill/agent-install/demo reference: {needle}")

for doc_name in ("llms.txt", "llms-install.md"):
    doc_path = pathlib.Path(doc_name)
    if not doc_path.is_file():
        errors.append(f"missing {doc_name}")
        continue
    txt = doc_path.read_text(encoding="utf-8")
    for needle in ("npx skills add joenayer/computer-use-mini", "glama.json"):
        if needle not in txt:
            errors.append(f"{doc_name} missing required reference: {needle}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"skills/computer-use-mini/SKILL.md ({len(lines)} lines, v{ver}), glama.json, README & llms*.md verified")
PY
)"; then
  pass "42/45: First-party Agent Skill, glama.json & agent install prompt ($SKILL_GLAMA_OUT)"
else
  fail "42/45: First-party Agent Skill, glama.json & agent install prompt check failed"
fi

# 43. Doctor policy JSON validation & MCP client audit wiring
if DOCTOR_GUARD_OUT="$(python3 - << 'PY'
import pathlib, re, sys

def strip_line_comments(src: str) -> str:
    return "\n".join(line.split("//", 1)[0] for line in src.splitlines())

errors = []
doc_path = pathlib.Path("src/cli_doctor.rs")
checks_path = pathlib.Path("src/cli_doctor_checks.rs")
test_path = pathlib.Path("src/cli_doctor_tests.rs")
for p in (doc_path, checks_path, test_path):
    if not p.is_file():
        errors.append(f"missing {p}")

if not errors:
    doc = strip_line_comments(doc_path.read_text(encoding="utf-8"))
    for needle in ("check_policy_file(", "check_mcp_clients(", "mod checks;", "mod tests;"):
        if needle not in doc:
            errors.append(f"src/cli_doctor.rs missing required doctor wiring: {needle}")

    checks = strip_line_comments(checks_path.read_text(encoding="utf-8"))
    for needle in (
        "MAX_POLICY_FILE_BYTES",
        "symlink_metadata",
        ".is_symlink()",
        ".is_file()",
        "custom_flags(",
        ".take(MAX_POLICY_FILE_BYTES + 1)",
        "serde_json::from_slice",
        "policy::PolicyConfig",
        "inspect_all_clients(",
        "classify_mcp_clients(",
    ):
        if needle not in checks:
            errors.append(f"src/cli_doctor_checks.rs missing required invariant: {needle}")

    tests = strip_line_comments(test_path.read_text(encoding="utf-8"))
    for fn_name in (
        "policy_check_warns_when_missing",
        "policy_check_fails_on_invalid_json_without_leaking_secrets",
        "policy_check_fails_on_symlink",
        "policy_check_fails_on_directory",
        "policy_check_enforces_exact_512_kib_size_boundary",
        "policy_check_reports_agent_summary_permissions_and_redacts_secrets",
        "mcp_clients_check_classifies_connected_empty_and_errors",
        "mcp_clients_check_reports_zero_connected_with_multiple_errors",
    ):
        pat = rf"#\[test\](?:\s*#\[(?!ignore\b)[^\]]+\])*\s*fn\s+{re.escape(fn_name)}\s*\("
        if not re.search(pat, tests):
            errors.append(f"src/cli_doctor_tests.rs missing active #[test] fn {fn_name}()")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("cli_doctor.rs + cli_doctor_checks.rs policy JSON/symlink/O_NOFOLLOW/size validation + 10-client MCP audit + 8 tests verified")
PY
)"; then
  pass "43/45: Doctor policy JSON validation & MCP client audit ($DOCTOR_GUARD_OUT)"
else
  fail "43/45: Doctor policy JSON validation & MCP client audit check failed"
fi

# 44. PolicyStore fail-closed safe I/O invariants (symlink/FIFO/size/non-object/redaction)
if POLICY_IO_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def strip_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return "\n".join(re.sub(r"//.*$", "", line) for line in src.splitlines())

errors = []
mod_path = pathlib.Path("src/policy/mod.rs")
io_path = pathlib.Path("src/policy/io.rs")
persist_path = pathlib.Path("src/policy/persist.rs")
tests_path = pathlib.Path("src/policy_tests.rs")

for fp in (mod_path, io_path, persist_path, tests_path):
    if not fp.is_file():
        errors.append(f"missing required file: {fp}")

if not errors:
    mod_src = strip_comments(mod_path.read_text(encoding="utf-8"))
    io_src = strip_comments(io_path.read_text(encoding="utf-8"))
    persist_src = strip_comments(persist_path.read_text(encoding="utf-8"))
    tests_src = strip_comments(tests_path.read_text(encoding="utf-8"))

    if "mod io;" not in mod_src:
        errors.append("src/policy/mod.rs must declare 'mod io;'")

    if "fs::read_to_string(" in persist_src:
        errors.append("src/policy/persist.rs must not use raw fs::read_to_string(); use read_policy_file_strict()")

    strict_calls = len(re.findall(r"\bread_policy_file_strict\s*\(", persist_src))
    if strict_calls < 2:
        errors.append(f"src/policy/persist.rs must call read_policy_file_strict() in both load_from and reload (found {strict_calls})")

    for needle in (
        "MAX_POLICY_FILE_BYTES",
        "symlink_metadata",
        ".is_symlink()",
        ".is_file()",
        "custom_flags(",
        ".take(MAX_POLICY_FILE_BYTES + 1)",
        "serde_json::from_slice",
        ".is_object()",
    ):
        if needle not in io_src:
            errors.append(f"src/policy/io.rs missing fail-closed I/O invariant: {needle}")

    if len(re.findall(r"serde_json::from_slice\s*\(", io_src)) < 2:
        errors.append("src/policy/io.rs must call serde_json::from_slice() for both Value root check and direct PolicyConfig deserialization (rejecting duplicate keys)")

    required_tests = (
        "policy_store_reload_rejects_non_object_json_and_preserves_active_policy",
        "policy_store_reload_and_load_reject_symlink_and_preserve_active_policy",
        "policy_store_reload_rejects_fifo_without_blocking",
        "policy_store_reload_rejects_duplicate_keys_and_preserves_active_policy",
        "policy_store_reload_rejects_directory_and_preserves_active_policy",
        "policy_store_reload_enforces_512kib_boundary",
        "policy_store_reload_redacts_secrets_on_syntax_and_schema_errors",
        "policy_store_reload_missing_file_resets_to_default",
    )
    for tname in required_tests:
        m = re.search(rf"((?:#\[[^\]]+\]\s*)+)fn\s+{re.escape(tname)}\s*\(", tests_src)
        if not m:
            errors.append(f"src/policy_tests.rs missing #[test] fn {tname}()")
        else:
            attrs = m.group(1)
            if not re.search(r"#\[test\]", attrs):
                errors.append(f"src/policy_tests.rs fn {tname}() missing #[test] attribute")
            if re.search(r"#\[ignore\b", attrs):
                errors.append(f"src/policy_tests.rs fn {tname}() must not be #[ignore]")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("PolicyStore fail-closed I/O (no symlink/FIFO/OOM/non-object/dup-key/secret-leak, 8 active tests) verified")
PY
)"; then
  pass "44/45: PolicyStore fail-closed I/O invariants ($POLICY_IO_OUT)"
else
  fail "44/45: PolicyStore fail-closed I/O invariants check failed"
fi

# 45. Daemon secret-path, capability URL & icon fail-closed safe I/O invariants
if SECRET_IO_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def strip_rust_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)

errors = []
main_p = pathlib.Path("src/main.rs")
io_p = pathlib.Path("src/secret_io.rs")
tests_p = pathlib.Path("src/main_tests.rs")

for p in (main_p, io_p, tests_p):
    if not p.exists():
        errors.append(f"missing {p}")

if not errors:
    main_code = strip_rust_comments(main_p.read_text())
    io_code = strip_rust_comments(io_p.read_text())
    tests_src = tests_p.read_text()

    if "mod secret_io;" not in main_code:
        errors.append("src/main.rs missing `mod secret_io;`")
    for banned in ("fs::read_to_string(", "fs::read(", "OpenOptions::new("):
        if banned in main_code:
            errors.append(f"src/main.rs must not call raw `{banned}` directly; use secret_io helpers")
    for required_wire in (
        "secret_io::read_secret_path_from(",
        "secret_io::resolve_base_url_from(",
        "secret_io::read_icon_file_safe(",
    ):
        if required_wire not in main_code:
            errors.append(f"src/main.rs missing `{required_wire}` wiring")

    for tok in (
        "MAX_SECRET_FILE_BYTES",
        "MAX_ICON_FILE_BYTES",
        "UNIX_NOFOLLOW_FLAGS",
        "UNIX_CREATE_FLAGS",
        "UNIX_ELOOP",
        "custom_flags(UNIX_NOFOLLOW_FLAGS)",
        "custom_flags(UNIX_CREATE_FLAGS)",
        "symlink_metadata(",
        "is_symlink()",
        "is_file()",
        ".take(max_bytes.saturating_add(1))",
        "String::from_utf8(",
    ):
        if tok not in io_code:
            errors.append(f"src/secret_io.rs missing fail-closed I/O invariant `{tok}`")

    if io_code.count("ensure_target_safe_to_replace(") < 3:
        errors.append("src/secret_io.rs must call ensure_target_safe_to_replace() before write AND before rename")

    for fn_name in (
        "secret_path_rejects_symlink_url_and_persisted_files",
        "secret_path_rejects_oversized_url_and_persisted_files",
        "persist_secret_path_atomic_refuses_existing_symlink_and_directory",
        "secret_path_accepts_exact_16_kib_boundary_and_rejects_16_kib_plus_1",
        "secret_path_rejects_unix_fifo_without_blocking",
        "resolve_base_url_from_rejects_symlink_fifo_and_oversized_url_file",
        "read_icon_file_safe_enforces_size_and_regular_file_invariants",
        "read_secret_path_from_rejects_dangling_symlink_and_invalid_utf8",
    ):
        pat = rf"#\[test\](?:\s*#\[(?!ignore\b)[^\]]+\])*\s*fn\s+{re.escape(fn_name)}\s*\("
        if not re.search(pat, tests_src):
            errors.append(f"src/main_tests.rs missing active #[test] fn {fn_name}()")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("main.rs + secret_io.rs fail-closed secret/URL/icon I/O (no symlink/FIFO/OOM/clobber, 8 active tests) verified")
PY
)"; then
  pass "45/45: Daemon secret/URL/icon fail-closed safe I/O invariants ($SECRET_IO_OUT)"
else
  fail "45/45: Daemon secret/URL/icon fail-closed safe I/O invariants check failed"
fi

# ---------------------------------------------------------------------------
# 46/46: Silent browser visibility routing (headless/minimized/visible) & concise MCP instructions
# ---------------------------------------------------------------------------
if VIS_OUT="$(python3 - << 'PY'
import re, sys
from pathlib import Path

errors = []
sysinfo_src = Path("src/sysinfo_mod.rs").read_text()
tabs_rs_src = Path("src/browser/tabs.rs").read_text()
tool_defs_src = Path("src/mcp/tool_defs.rs").read_text()
tabs_js_src = Path("extension/lib/tabs.js").read_text()
tabs_windows_src = Path("extension/lib/tabs_windows.js").read_text()

for tok in (
    "fast_fetch",
    'visibility=\\"headless\\"',
    'visibility=\\"background\\"',
    'visibility=\\"visible\\"',
    "desktop_observe",
    'browser_tabs(action=\\"finish\\")',
):
    if tok not in sysinfo_src:
        errors.append(f"src/sysinfo_mod.rs server_instructions missing `{tok}`")

for tok in ("validate_tabs_visibility", "effective_tabs_args", '"headless"', '"background"', '"visible"'):
    if tok not in tabs_rs_src:
        errors.append(f"src/browser/tabs.rs missing visibility routing invariant `{tok}`")

if '"visibility"' not in tool_defs_src:
    errors.append("src/mcp/tool_defs.rs browser_tabs schema missing `visibility` enum")

if 'state: "minimized"' not in tabs_windows_src:
    errors.append('extension/lib/tabs_windows.js ensureAgentWindow must create background window with `state: "minimized"`')

if 'visibility === "visible"' not in tabs_js_src:
    errors.append('extension/lib/tabs.js open handler must route `visibility === "visible"` into current window')

mcp_tests_src = Path("src/mcp_tests.rs").read_text()
if not re.search(r"#\[test\]\s*fn\s+server_instructions_is_concise_and_covers_routing_ladder\s*\(", mcp_tests_src):
    errors.append("src/mcp_tests.rs missing active #[test] server_instructions_is_concise_and_covers_routing_ladder")

if not re.search(r"#\[test\]\s*fn\s+browser_tabs_visibility_validates_and_routes_headless_to_agent_cdp\s*\(", tabs_rs_src):
    errors.append("src/browser/tabs.rs missing active #[test] browser_tabs_visibility_validates_and_routes_headless_to_agent_cdp")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("browser visibility (headless/minimized/visible) + concise MCP instructions verified")
PY
)"; then
  pass "46/47: Silent browser visibility routing & concise built-in MCP instructions ($VIS_OUT)"
else
  fail "46/47: Silent browser visibility routing & concise built-in MCP instructions check failed"
fi

if SEC_OUT="$(python3 - <<'PY'
import re
import sys
from pathlib import Path

secret_io_src = Path("src/secret_io.rs").read_text()
updater_src = Path("src/updater/mod.rs").read_text()
doctor_src = Path("src/cli_doctor.rs").read_text()
doctor_checks_src = Path("src/cli_doctor_checks.rs").read_text()
main_tests_src = Path("src/main_tests.rs").read_text()

errors = []
for tok in ("pub(crate) fn audit_secret_files", "pub(crate) fn check_secret_files_preflight"):
    if tok not in secret_io_src:
        errors.append(f"src/secret_io.rs missing `{tok}`")

if "check_secret_files_preflight(" not in updater_src:
    errors.append("src/updater/mod.rs must call check_secret_files_preflight before swapping/restarting")

if "check_secret_files(" not in doctor_src or "fn check_secret_files(" not in doctor_checks_src:
    errors.append("cli_doctor must expose and run check_secret_files")

if not re.search(r"#\[test\]\s*fn\s+secret_files_preflight_blocks_symlink_and_invalid_without_leaking_secret\s*\(", main_tests_src):
    errors.append("src/main_tests.rs missing active #[test] secret_files_preflight_blocks_symlink_and_invalid_without_leaking_secret")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("updater preflight & doctor secret-file stability invariants verified")
PY
)"; then
  pass "47/48: Secret-path stability pre-flight gate & doctor check ($SEC_OUT)"
else
  fail "47/48: Secret-path stability pre-flight gate & doctor check failed"
fi

if PERF_OUT="$(python3 - <<'PY'
import re
import sys
from pathlib import Path

cargo_toml = Path("Cargo.toml").read_text()
transport_rs = Path("src/browser/transport.rs").read_text()
edit_rs = Path("src/fs_ops/edit.rs").read_text()
pty_rs = Path("src/shell/pty.rs").read_text()
debugger_js = Path("extension/lib/debugger.js").read_text()
dom_walker_js = Path("extension/lib/dom_walker.js").read_text()
settle_rs = Path("src/browser/autowait_settle.rs").read_text()

errors = []
if '"brotli"' in cargo_toml:
    errors.append('Cargo.toml must not re-enable unused reqwest "brotli" feature')
if 'tokio-tungstenite = "0.26"' in cargo_toml:
    errors.append("Cargo.toml must keep tokio-tungstenite unified with axum (0.29+)")
if 'obj.remove("rows")' not in transport_rs:
    errors.append("src/browser/transport.rs must strip duplicate rows when tree is present")
if "MAX_EDIT_FILE_BYTES" not in edit_rs:
    errors.append("src/fs_ops/edit.rs must enforce MAX_EDIT_FILE_BYTES before reading")
if "removed.release_slot()" in pty_rs:
    errors.append("src/shell/pty.rs must not release PTY semaphore slot on reap timeout")
if "blocked: Boolean(dlg)" not in debugger_js:
    errors.append("extension/lib/debugger.js must not report timedOut without dialog as blocked: true")
if "same_origin_frame" not in dom_walker_js or "rootRef" not in dom_walker_js:
    errors.append("extension/lib/dom_walker.js must skip same-origin child walks and support rootRef")
probe_line = next((l for l in settle_rs.splitlines() if "const SPA_SETTLE_PROBE_JS:" in l), "")
if "MutationObserver" not in probe_line or "textContent" in probe_line:
    errors.append("src/browser/autowait_settle.rs must use MutationObserver instead of full-body textContent polling")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("beta3 perf/lightness/reliability invariants verified")
PY
)"; then
  pass "48/49: Snapshot token strip, root_ref/interactive_only, binary dedup, fs_edit cap & PTY reap slot ($PERF_OUT)"
else
  fail "48/49: Snapshot token strip, root_ref/interactive_only, binary dedup, fs_edit cap & PTY reap slot check failed"
fi

if HEAL_OUT="$(python3 - <<'PY'
import sys
from pathlib import Path

dom_js = Path("src/browser/dom_js.rs").read_text()
snap_rs = Path("src/browser/snapshot.rs").read_text()
debugger_js = Path("extension/lib/debugger.js").read_text()
snap_js = Path("extension/lib/snapshot.js").read_text()

errors = []
for tok in ("fn parse_step_ref(", ".isConnected", "window.__mcpRefMeta", "matches.length === 1", "ox+fr.left"):
    if tok not in dom_js:
        errors.append(f"src/browser/dom_js.rs missing `{tok}`")
if "fn is_missing_frame_cdp_error(" not in snap_rs or "Err(e) if is_missing_frame_cdp_error(&e)" not in snap_rs:
    errors.append("src/browser/snapshot.rs must map only missing-frame Page.createIsolatedWorld failures to root_ref_not_found")
if "debugger.executeScript.lateReject" not in debugger_js:
    errors.append("extension/lib/debugger.js must suppress late scriptPromise rejection after timeout")
if "MISSING_FRAME_ERR_RE" not in snap_js or "Number.isInteger(targetFrameId) && targetFrameId > 0" not in snap_js:
    errors.append("extension/lib/snapshot.js must gate targetFrameId catch on MISSING_FRAME_ERR_RE and scope somCleanup via integer guard")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP ref auto-healing, string refs, frame-error mapping & late-reject guard verified")
PY
)"; then
  pass "49/51: CDP ref auto-healing parity, missing-frame root_ref_not_found & late-reject guard ($HEAL_OUT)"
else
  fail "49/51: CDP ref auto-healing parity, missing-frame root_ref_not_found & late-reject guard check failed"
fi

if ACT_OUT="$(python3 - <<'PY'
import re, sys
from pathlib import Path

act_rs = Path("src/browser/act.rs").read_text()
act_steps = Path("src/browser/act_steps.rs").read_text()
act_cdp = Path("src/browser/act_cdp_ops.rs").read_text()
dom_js = Path("src/browser/dom_js.rs").read_text()
injected = Path("extension/lib/actions_injected.js").read_text()

errors = []
if "fn step_should_halt_batch(" not in act_rs or "if halt_on_fail {" not in act_rs:
    errors.append("src/browser/act.rs must halt multi-step batches on ok:false via step_should_halt_batch")
act_classify = Path("src/browser/act_cdp_classify.rs").read_text()
for fn_name in ("fn classify_locate_result(", "fn classify_text_focus_result(", "fn classify_select_result("):
    if fn_name not in act_classify:
        errors.append(f"src/browser/act_cdp_classify.rs missing `{fn_name}`")
    call_name = fn_name.replace("fn ", "")
    if call_name not in act_steps:
        errors.append(f"src/browser/act_steps.rs must call `{call_name}`")
if 'pt["x"].as_f64().unwrap_or(0.0)' in act_steps:
    errors.append("src/browser/act_steps.rs must not default missing locate coordinates to (0.0, 0.0)")
if not re.search(r"fn focus_and_clear_js\([^)]*force:\s*bool", dom_js, re.S):
    errors.append("src/browser/dom_js.rs focus_and_clear_js must accept force: bool")
if not re.search(r"fn select_option_js\([^)]*force:\s*bool", dom_js, re.S):
    errors.append("src/browser/dom_js.rs select_option_js must accept force: bool")
if not re.search(r'if\s*\(isDisabled\s*&&[^\n]*action\s*===\s*"type"', injected):
    errors.append('extension/lib/actions_injected.js isDisabled guard must include action === "type"')
for tok in (r'/^\d+$/', "Number.isSafeInteger(", "hasField(meta.tag)", "matches.length >= 2"):
    if tok not in injected:
        errors.append(f"extension/lib/actions_injected.js missing `{tok}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP + MV3 actionability, disabled/force parity & strict ref parsing verified")
PY
)"; then
  pass "50/51: CDP + MV3 actionability, disabled/force parity & strict ref parsing ($ACT_OUT)"
else
  fail "50/51: CDP + MV3 actionability, disabled/force parity & strict ref parsing check failed"
fi

if ACT2_OUT="$(python3 - <<'PY'
import re, sys
from pathlib import Path

act_rs = Path("src/browser/act.rs").read_text()
act_steps = Path("src/browser/act_steps.rs").read_text()
dom_js = Path("src/browser/dom_js.rs").read_text()
actions_nav = Path("extension/lib/actions_nav.js").read_text()
actions_js = Path("extension/lib/actions.js").read_text()
injected = Path("extension/lib/actions_injected.js").read_text()

errors = []
if '.and_then(|v| v.as_bool())\n        .or_else(|| args.get("stop_on_error").and_then(|v| v.as_bool()))' not in act_rs:
    errors.append("src/browser/act.rs step_should_halt_batch must parse step stop_on_error as_bool before falling back to args")
if "fn is_retryable_actionability_block(" not in act_steps or act_steps.count("is_retryable_actionability_block(&blocked)") < 3:
    errors.append("src/browser/act_steps.rs must poll retryable actionability blocks (disabled/occluded) in pointer/text/select")
cdp_disabled_m = re.search(r"const CDP_IS_DISABLED_JS: &str = r#\"([^\n]+)\"#;", dom_js)
if not cdp_disabled_m:
    errors.append("src/browser/dom_js.rs missing CDP_IS_DISABLED_JS constant")
else:
    cdp_disabled = cdp_disabled_m.group(1)
    for pat in (r"new Set\(\)", r"assignedSlot", r"r\.nodeType===11&&r\.host", r"hasAttribute\(['\"]inert['\"]\)"):
        if not re.search(pat, cdp_disabled):
            errors.append(f"src/browser/dom_js.rs CDP_IS_DISABLED_JS missing `{pat}`")
if "function isRetryableActionabilityFailure(" not in actions_nav or "function shouldStopOnError(" not in actions_nav:
    errors.append("extension/lib/actions_nav.js must define isRetryableActionabilityFailure and shouldStopOnError")
if actions_js.count("isRetryableActionabilityFailure(") < 3 or "isRetryableActionabilityFailure(stepRes) && batchResults.length <= k + 1" not in actions_js:
    errors.append("extension/lib/actions.js must use isRetryableActionabilityFailure across poll, guarded batch, and single-step retries")
actions_js_nocmt = re.sub(r"//.*", "", actions_js)
if "shouldStopOnError(" not in actions_js or re.search(r"stop_on_error\s*!==\s*false", actions_js_nocmt):
    errors.append("extension/lib/actions.js must route all stop_on_error checks through shouldStopOnError(step, params)")
if 'typeof b.step.stop_on_error !== "boolean"' not in actions_js or 'typeof rawSingleStep.stop_on_error !== "boolean"' not in actions_js:
    errors.append("extension/lib/actions.js must propagate top-level stop_on_error whenever step stop_on_error is not boolean")
inj_anc_m = re.search(r"function isAncDisabled\(n\) \{[^\n]+\}", injected)
if not inj_anc_m:
    errors.append("extension/lib/actions_injected.js missing isAncDisabled helper")
else:
    inj_anc = inj_anc_m.group(0)
    for pat in (r"new Set\(\)", r"assignedSlot", r"r\.nodeType === 11 && r\.host", r"hasAttribute\(['\"]inert['\"]\)"):
        if not re.search(pat, inj_anc):
            errors.append(f"extension/lib/actions_injected.js isAncDisabled missing `{pat}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP + MV3 autowait on disabled/occluded, top-level stop_on_error & shadow/inert parity verified")
PY
)"; then
  pass "51/51: CDP + MV3 autowait on disabled/occluded, top-level stop_on_error & shadow/inert parity ($ACT2_OUT)"
else
  fail "51/51: CDP + MV3 autowait on disabled/occluded, top-level stop_on_error & shadow/inert parity check failed"
fi

# 52. Beta 7: step_upload / step_drag actionability & shadow-DOM parity + modular split
if ACT3_OUT="$(python3 - <<'PY'
from pathlib import Path
import re, sys

errors = []
dom_js = Path("src/browser/dom_js.rs").read_text()
act_ops = Path("src/browser/act_cdp_ops.rs").read_text()
autowait = Path("src/browser/autowait.rs").read_text()
actions_js = Path("extension/lib/actions.js").read_text()
actions_cdp = Path("extension/lib/actions_cdp.js").read_text()
actions_probe = Path("extension/lib/actions_probe.js")
actions_inj = Path("extension/lib/actions_injected.js").read_text()

if not actions_probe.is_file():
    errors.append("extension/lib/actions_probe.js missing (wait_for probe split)")
else:
    probe_txt = actions_probe.read_text()
    if "function injectedWaitForProbe(" not in probe_txt:
        errors.append("extension/lib/actions_probe.js must define injectedWaitForProbe")
if "__wait_for_probe" in actions_inj:
    errors.append("extension/lib/actions_injected.js must not retain __wait_for_probe after split to actions_probe.js")
if "injectedWaitForProbe" not in actions_js:
    errors.append("extension/lib/actions.js must invoke injectedWaitForProbe from actions_probe.js")
if "pub(super) fn upload_check_js(" not in dom_js:
    errors.append("src/browser/dom_js.rs must define upload_check_js")
if "upload_check_js(" not in act_ops or "resolve_drag_step_spec(" not in act_ops or "DRAG_MOVE_STEPS" not in act_ops:
    errors.append("src/browser/act_cdp_ops.rs must wire upload_check_js, resolve_drag_step_spec, and interpolated DRAG_MOVE_STEPS")
if '"drag"' not in autowait or "from_selector" not in autowait:
    errors.append("src/browser/autowait.rs selector_autowait_timeout_ms must cover drag from_selector/to_selector")
for fn_name in ("function buildUploadCheckExpr(", "function injectedResolveDragTarget(", "function injectedDispatchDrag(", "function deepElementFromPoint("):
    if fn_name not in actions_cdp:
        errors.append(f"extension/lib/actions_cdp.js missing `{fn_name}`")
if not re.search(r"shadowRoot\s*&&\s*typeof\s+hit\.shadowRoot\.elementFromPoint", actions_cdp):
    errors.append("extension/lib/actions_cdp.js injectedDispatchDrag must pierce shadowRoot.elementFromPoint")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP + MV3 upload/drag actionability, shadow-DOM parity & modular split verified")
PY
)"; then
  pass "52/52: CDP + MV3 upload/drag actionability, shadow-DOM parity & modular split ($ACT3_OUT)"
else
  fail "52/52: CDP + MV3 upload/drag actionability, shadow-DOM parity & modular split check failed"
fi

# ---------------------------------------------------------------------------
# 53. Beta 8: CDP + MV3 scroll parity (target/ancestor/into_view) & snapshot/act_steps modular split
# ---------------------------------------------------------------------------
if ACT4_OUT="$(python3 - <<'PY'
import pathlib, sys

root = pathlib.Path(".")
snap = (root / "src/browser/snapshot.rs").read_text()
snap_tests = root / "src/browser/snapshot_tests.rs"
act_steps = (root / "src/browser/act_steps.rs").read_text()
act_steps_tests = root / "src/browser/act_steps_tests.rs"
dom_js = (root / "src/browser/dom_js.rs").read_text()
autowait = (root / "src/browser/autowait.rs").read_text()
actions_inj = (root / "extension/lib/actions_injected.js").read_text()

errors = []
if not snap_tests.is_file() or '#[path = "snapshot_tests.rs"]' not in snap:
    errors.append("src/browser/snapshot.rs must split tests into src/browser/snapshot_tests.rs")
if len(snap.splitlines()) > 800:
    errors.append(f"src/browser/snapshot.rs must be <= 800 LOC after split (got {len(snap.splitlines())})")
if not act_steps_tests.is_file() or '#[path = "act_steps_tests.rs"]' not in act_steps:
    errors.append("src/browser/act_steps.rs must split tests into src/browser/act_steps_tests.rs")
if len(act_steps.splitlines()) > 640:
    errors.append(f"src/browser/act_steps.rs must be <= 640 LOC after split (got {len(act_steps.splitlines())})")
if len(actions_inj.splitlines()) > 850:
    errors.append(f"extension/lib/actions_injected.js must be <= 850 LOC (got {len(actions_inj.splitlines())})")
for needle in ("pub(super) fn scroll_js(", "findScrollableAncestor", "scrollIntoView", "auto|scroll|overlay"):
    if needle not in dom_js:
        errors.append(f"src/browser/dom_js.rs missing `{needle}`")
for needle in ("pub(super) fn parse_scroll_spec(", "dom_js::scroll_js("):
    if needle not in act_steps:
        errors.append(f"src/browser/act_steps.rs missing `{needle}`")
if '"scroll"' not in autowait:
    errors.append("src/browser/autowait.rs selector_autowait_timeout_ms must cover scroll selector")
actions_scroll = (root / "extension/lib/actions_scroll.js").read_text()
for needle in ("findScrollableAncestor", "parseScrollNum", 'to === "into_view"', "auto|scroll|overlay"):
    if needle not in actions_scroll:
        errors.append(f"extension/lib/actions_scroll.js missing `{needle}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP + MV3 scroll parity & snapshot/act_steps modular split verified")
PY
)"; then
  pass "53/53: CDP + MV3 scroll parity & snapshot/act_steps modular split ($ACT4_OUT)"
else
  fail "53/53: CDP + MV3 scroll parity & snapshot/act_steps modular split check failed"
fi

if ACT5_OUT="$(python3 - <<'PY'
import sys
from pathlib import Path

root = Path(".")
actions_inj = (root / "extension/lib/actions_injected.js").read_text()
actions_scroll = root / "extension/lib/actions_scroll.js"
actions_js = (root / "extension/lib/actions.js").read_text()
transport = (root / "src/browser/transport.rs").read_text()
act_cdp_ops = (root / "src/browser/act_cdp_ops.rs").read_text()
autowait = (root / "src/browser/autowait.rs").read_text()

errors = []
if not actions_scroll.is_file():
    errors.append("extension/lib/actions_scroll.js must exist after actions_injected.js modular split")
else:
    scroll_lines = len(actions_scroll.read_text().splitlines())
    if scroll_lines > 250:
        errors.append(f"extension/lib/actions_scroll.js must be <= 250 LOC (got {scroll_lines})")
inj_lines = len(actions_inj.splitlines())
if inj_lines > 800:
    errors.append(f"extension/lib/actions_injected.js must be <= 800 LOC after split (got {inj_lines})")
if "injectedExecuteScroll" not in actions_js:
    errors.append("extension/lib/actions.js must wire injectedExecuteScroll")
if "pub(super) fn parse_key_chord(" not in transport:
    errors.append("src/browser/transport.rs missing parse_key_chord")
for needle in ("parse_key_chord(", "focus_and_clear_js(", "is_dialog_opened("):
    if needle not in act_cdp_ops:
        errors.append(f"src/browser/act_cdp_ops.rs missing `{needle}` in step_press_key")
if '"press_key"' not in autowait:
    errors.append("src/browser/autowait.rs selector_autowait_timeout_ms must cover press_key")
for needle in ("function parseKeyChord(", "isElementDisabled(el)"):
    if needle not in actions_inj:
        errors.append(f"extension/lib/actions_injected.js missing `{needle}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP + MV3 press_key chord/target/disabled/dialog parity & actions_injected.js split verified")
PY
)"; then
  pass "54/54: CDP + MV3 press_key parity & actions_injected.js modular split ($ACT5_OUT)"
else
  fail "54/54: CDP + MV3 press_key parity & actions_injected.js modular split check failed"
fi

if ACT6_OUT="$(python3 - <<'PY'
import re, sys
from pathlib import Path

root = Path(".")
classify = root / "src/browser/act_cdp_classify.rs"
ops = (root / "src/browser/act_cdp_ops.rs").read_text()
steps = (root / "src/browser/act_steps.rs").read_text()
dom_js = (root / "src/browser/dom_js.rs").read_text()
actions_inj = (root / "extension/lib/actions_injected.js").read_text()

errors = []
if not classify.is_file():
    errors.append("src/browser/act_cdp_classify.rs must exist after act_cdp_ops.rs modular split")
ops_lines = len(ops.splitlines())
if ops_lines > 820:
    errors.append(f"src/browser/act_cdp_ops.rs must be <= 820 LOC after split (got {ops_lines})")
if "fn locate_element_center_js_with_options(" not in dom_js:
    errors.append("src/browser/dom_js.rs missing locate_element_center_js_with_options")
if 'action == "hover"' not in steps or "locate_element_center_js_with_options(" not in steps:
    errors.append("src/browser/act_steps.rs step_pointer must wire allow_disabled for hover")
if (
    not re.search(r"async fn dispatch_mouse\([^)]*\)\s*->\s*Result<bool>", ops, re.S)
    or not re.search(r"async fn dispatch_mouse_click\([^)]*\)\s*->\s*Result<bool>", ops, re.S)
    or "if opened_dialog {" not in steps
):
    errors.append("dispatch_mouse/dispatch_mouse_click and step_pointer must propagate dialog_opened")
if 'mode === "hover"' not in actions_inj or 'typeof rawKey !== "string"' not in actions_inj:
    errors.append("extension/lib/actions_injected.js missing hover occlusion parity or non-string key guard")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("hover occlusion/disabled parity, dialog-aware pointer dispatch & act_cdp_ops.rs split verified")
PY
)"; then
  pass "55/55: CDP + MV3 hover/dialog parity & act_cdp_ops.rs modular split ($ACT6_OUT)"
else
  fail "55/55: CDP + MV3 hover/dialog parity & act_cdp_ops.rs modular split check failed"
fi

if ACT7_OUT="$(python3 - <<'PY'
import re, sys
from pathlib import Path

root = Path(".")
classify = (root / "src/browser/act_cdp_classify.rs").read_text()
ops = (root / "src/browser/act_cdp_ops.rs").read_text()
steps = (root / "src/browser/act_steps.rs").read_text()
actions_js = (root / "extension/lib/actions.js").read_text()

errors = []
if "fn is_dialog_opened(" not in classify:
    errors.append("src/browser/act_cdp_classify.rs missing is_dialog_opened helper")
if "is_dialog_opened(" not in ops or "is_dialog_opened(" not in steps:
    errors.append("src/browser/act_cdp_ops.rs and act_steps.rs must use is_dialog_opened")
broken_re = re.compile(
    r'(?:\.get\("dialog_opened"\)\s*(?:\.and_then\([^)]*as_bool\(\)\)|\?\s*\.as_bool\(\))|\[\s*"dialog_opened"\s*\]\s*\.as_bool\(\))',
    re.S,
)
for rs_file in sorted((root / "src/browser").rglob("*.rs")):
    if broken_re.search(rs_file.read_text()):
        errors.append(f"{rs_file} still uses broken boolean-only dialog_opened check (dialog_opened is a JSON object)")
if 'step_dialog_blocked("select",' not in steps:
    errors.append('src/browser/act_steps.rs step_select must return canonical step_dialog_blocked("select", ...) on dialog_opened')
wait_for_m = re.search(r"const handleWaitFor = async.*?(?=\n  const |\n  for \(let i = 0)", actions_js, re.S)
if not wait_for_m:
    errors.append("extension/lib/actions.js missing handleWaitFor block")
else:
    wf = wait_for_m.group(0)
    if ("Number.isFinite(rawTimeout)" not in wf and "parseClampedMs(" not in wf) or "blocked_by_dialog: true" not in wf:
        errors.append("extension/lib/actions.js handleWaitFor must guard NaN timeout_ms and short-circuit on activeDialogs")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("unified dialog_opened object helper & MV3 wait_for dialog/NaN guards verified")
PY
)"; then
  pass "56/56: CDP dialog_opened object helper & MV3 wait_for dialog/NaN parity ($ACT7_OUT)"
else
  fail "56/56: CDP dialog_opened object helper & MV3 wait_for dialog/NaN parity check failed"
fi

if ACT8_OUT="$(python3 - <<'PY'
import re, sys
from pathlib import Path

root = Path(".")
classify = (root / "src/browser/act_cdp_classify.rs").read_text()
steps = (root / "src/browser/act_steps.rs").read_text()
actions_js = (root / "extension/lib/actions.js").read_text()

errors = []
for needle in ("pub(super) fn parse_wait_for_spec(", "pub(super) fn parse_wait_ms(", ".clamp(100, max_timeout)", "!s.trim().is_empty()"):
    if needle not in classify:
        errors.append(f"src/browser/act_cdp_classify.rs missing `{needle}`")
for needle in ("parse_wait_for_spec(ctx.step)", "parse_wait_ms(step)"):
    if needle not in steps:
        errors.append(f"src/browser/act_steps.rs missing `{needle}`")
helper_m = re.search(r"const parseClampedMs =.*?\n  \};", actions_js, re.S)
if not helper_m:
    errors.append("extension/lib/actions.js missing parseClampedMs helper block")
else:
    hb = helper_m.group(0)
    if 'rawVal.trim() !== ""' not in hb or "Number.isFinite(rawNum)" not in hb:
        errors.append("extension/lib/actions.js parseClampedMs must reject blank strings and check Number.isFinite(rawNum)")
for label, pat in (
    ("handleWaitFor", r"const handleWaitFor = async \(s, index\) => \{.*?\n  \};"),
    ("navigate", r'if \(action === "navigate"\) \{.*?\n    \}'),
    ("wait_ms", r'if \(action === "wait_ms"\) \{.*?\n    \}'),
):
    m = re.search(pat, actions_js, re.S)
    if not m or "parseClampedMs(" not in m.group(0):
        errors.append(f"extension/lib/actions.js `{label}` block must call parseClampedMs(")
for forbidden in ("Number(s.timeout_ms", "Number(s.wait_ms", "Number(s.ms"):
    if forbidden in actions_js:
        errors.append(f"extension/lib/actions.js must not call raw `{forbidden}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP wait_for/wait_ms spec parity & MV3 parseClampedMs timeout guards verified")
PY
)"; then
  pass "57/57: CDP wait_for/wait_ms spec parity & MV3 parseClampedMs timeout guards ($ACT8_OUT)"
else
  fail "57/57: CDP wait_for/wait_ms spec parity & MV3 parseClampedMs timeout guards check failed"
fi

if ACT9_OUT="$(python3 - <<'PY'
import re, sys
from pathlib import Path

root = Path(".")
classify = (root / "src/browser/act_cdp_classify.rs").read_text()
ops = (root / "src/browser/act_cdp_ops.rs").read_text()
actions_cdp = (root / "extension/lib/actions_cdp.js").read_text()
tabs_js = (root / "extension/lib/tabs.js").read_text()

errors = []
for needle in ("pub(super) fn parse_navigate_spec(", "pub(super) fn parse_emulate_spec(", ".clamp(500, 20_000)", "16_384.0", "*x <= 10.0"):
    if needle not in classify:
        errors.append(f"src/browser/act_cdp_classify.rs missing `{needle}`")
for needle in ("parse_navigate_spec(ctx.step)", "parse_emulate_spec(ctx.step)"):
    if needle not in ops:
        errors.append(f"src/browser/act_cdp_ops.rs missing `{needle}`")
em_m = re.search(r"async function handleEmulateStep\(.*?\n\}", actions_cdp, re.S)
if (
    "function parseEmulateSpec(" not in actions_cdp
    or "16_384" not in actions_cdp
    or "s.device_scale_factor > 10" not in actions_cdp
    or not em_m
    or "parseEmulateSpec(step)" not in em_m.group(0)
    or em_m.group(0).index("parseEmulateSpec(step)") > em_m.group(0).index("ensureDebuggerAttached")
):
    errors.append("extension/lib/actions_cdp.js handleEmulateStep must validate bounds via parseEmulateSpec(step) before ensureDebuggerAttached")
wt_m = re.search(r"async function waitForTabComplete\(.*?\n\}", tabs_js, re.S)
if not wt_m or "Number.isFinite(rawNum)" not in wt_m.group(0) or "Number(timeoutMs) || 10_000" in wt_m.group(0):
    errors.append("extension/lib/tabs.js waitForTabComplete must guard non-finite timeoutMs via Number.isFinite(rawNum)")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 navigate & emulate validation parity + waitForTabComplete finite guard verified")
PY
)"; then
  pass "58/58: CDP/MV3 navigate & emulate validation parity + waitForTabComplete finite guard ($ACT9_OUT)"
else
  fail "58/58: CDP/MV3 navigate & emulate validation parity + waitForTabComplete finite guard check failed"
fi

if ACT10_OUT="$(python3 - <<'PY'
import re, sys
from pathlib import Path

root = Path(".")
classify = (root / "src/browser/act_cdp_classify.rs").read_text()
ops = (root / "src/browser/act_cdp_ops.rs").read_text()
actions_cdp = (root / "extension/lib/actions_cdp.js").read_text()

errors = []
for needle in ("pub(super) fn parse_block_urls_spec(", "pub(super) fn parse_dialog_spec("):
    if needle not in classify:
        errors.append(f"src/browser/act_cdp_classify.rs missing `{needle}`")
for needle in ("parse_block_urls_spec(ctx.step)", "parse_dialog_spec(ctx.step)"):
    if needle not in ops:
        errors.append(f"src/browser/act_cdp_ops.rs missing `{needle}`")
bu_m = re.search(r"async function handleBlockUrlsStep\(.*?\n\}", actions_cdp, re.S)
if (
    "function parseBlockUrlsSpec(" not in actions_cdp
    or not bu_m
    or "parseBlockUrlsSpec(step)" not in bu_m.group(0)
    or bu_m.group(0).index("parseBlockUrlsSpec(step)") > bu_m.group(0).index("ensureDebuggerAttached")
):
    errors.append("extension/lib/actions_cdp.js handleBlockUrlsStep must validate via parseBlockUrlsSpec(step) before ensureDebuggerAttached")
dlg_m = re.search(r"async function handleDialogStep\(.*?\n\}", actions_cdp, re.S)
if (
    "function parseDialogSpec(" not in actions_cdp
    or not dlg_m
    or "parseDialogSpec(step)" not in dlg_m.group(0)
    or dlg_m.group(0).index("parseDialogSpec(step)") > dlg_m.group(0).index("withDebugger")
):
    errors.append("extension/lib/actions_cdp.js handleDialogStep must validate via parseDialogSpec(step) before withDebugger")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 block_urls & dialog strict spec validation parity verified")
PY
)"; then
  pass "59/59: CDP/MV3 block_urls & dialog strict spec validation parity ($ACT10_OUT)"
else
  fail "59/59: CDP/MV3 block_urls & dialog strict spec validation parity check failed"
fi

if ACT11_OUT="$(python3 - <<'PY'
import sys
from pathlib import Path

root = Path(".")
classify = (root / "src/browser/act_cdp_classify.rs").read_text()
steps = (root / "src/browser/act_steps.rs").read_text()
inj = (root / "extension/lib/actions_injected.js").read_text()

errors = []
for needle in ("pub(super) fn parse_text_input_value<", "pub(super) fn parse_select_value("):
    if needle not in classify:
        errors.append(f"src/browser/act_cdp_classify.rs missing `{needle}`")
for needle in ("parse_text_input_value(ctx.step, action)", "parse_select_value(ctx.step)"):
    if needle not in steps:
        errors.append(f"src/browser/act_steps.rs missing `{needle}`")
for needle in (
    "const readStrField = (s, keys, act) => {",
    'readStrField(step, ["value", "text"], "fill")',
    'readStrField(step, ["text", "value"], "type")',
    'readStrField(step, ["value", "text", "label"], "select")',
):
    if needle not in inj:
        errors.append(f"extension/lib/actions_injected.js missing `{needle}`")
for forbidden in (
    'String(step.value ?? step.text ?? "")',
    'String(step.text ?? step.value ?? "")',
    'String(step.value ?? step.text ?? step.label ?? "")',
):
    if forbidden in inj:
        errors.append(f"extension/lib/actions_injected.js must not silently coerce via `{forbidden}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 fill/type/select strict string payload validation parity verified")
PY
)"; then
  pass "60/60: CDP/MV3 fill/type/select strict string payload validation parity ($ACT11_OUT)"
else
  fail "60/60: CDP/MV3 fill/type/select strict string payload validation parity check failed"
fi

if ACT12_OUT="$(python3 - <<'PY'
import sys
from pathlib import Path

root = Path(".")
classify = (root / "src/browser/act_cdp_classify.rs").read_text()
steps = (root / "src/browser/act_steps.rs").read_text()
dom = (root / "src/browser/dom_js.rs").read_text()
inj = (root / "extension/lib/actions_injected.js").read_text()
scroll = (root / "extension/lib/actions_scroll.js").read_text()

errors = []
if "pub(super) fn parse_pointer_coords(" not in classify:
    errors.append("src/browser/act_cdp_classify.rs missing `parse_pointer_coords`")
if "parse_pointer_coords(ctx.step, action)" not in steps:
    errors.append("src/browser/act_steps.rs missing `parse_pointer_coords(ctx.step, action)`")
if "step 'selector' must be a string" not in dom:
    errors.append("src/browser/dom_js.rs missing non-string selector rejection")
for label, src in (("actions_injected.js", inj), ("actions_scroll.js", scroll)):
    for needle in (
        "requires both 'x' and 'y' coordinates",
        "'x' must be a non-negative finite number",
        "'y' must be a non-negative finite number",
    ):
        if needle not in src:
            errors.append(f"extension/lib/{label} missing `{needle}`")
if "'selector' must be a string" not in inj:
    errors.append("extension/lib/actions_injected.js missing non-string selector rejection")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 pointer/scroll x/y coordinate & selector strict validation parity verified")
PY
)"; then
  pass "61/61: CDP/MV3 pointer/scroll x/y coordinate & selector strict validation parity ($ACT12_OUT)"
else
  fail "61/61: CDP/MV3 pointer/scroll x/y coordinate & selector strict validation parity check failed"
fi

if ACT13_OUT="$(python3 - <<'PY'
import sys
from pathlib import Path

root = Path(".")
transport = (root / "src/browser/transport.rs").read_text()
ops = (root / "src/browser/act_cdp_ops.rs").read_text()
inj = (root / "extension/lib/actions_injected.js").read_text()

errors = []
for needle in (
    "pub(super) fn parse_modifiers_strict(",
    "press_key 'modifiers' must be an array of modifier strings",
    "press_key 'code' must be a non-empty string",
    "if let Ok(mods) = parse_modifiers_strict(step)",
):
    if needle not in transport:
        errors.append(f"src/browser/transport.rs missing `{needle}`")
if "press_key 'key' must be a string" not in ops or "chord.code.as_deref()" not in ops:
    errors.append("src/browser/act_cdp_ops.rs missing strict non-string key or code override handling")
for needle in (
    "press_key 'modifiers' must be an array of modifier strings",
    "press_key 'code' must be a non-empty string",
    "must be a boolean",
    "finalKey.toUpperCase()",
):
    if needle not in inj:
        errors.append(f"extension/lib/actions_injected.js missing `{needle}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 press_key strict modifiers/flags/code & Shift+letter parity verified")
PY
)"; then
  pass "62/62: CDP/MV3 press_key strict modifiers/flags/code & Shift+letter parity ($ACT13_OUT)"
else
  fail "62/62: CDP/MV3 press_key strict modifiers/flags/code & Shift+letter parity check failed"
fi

if ACT14_OUT="$(python3 - <<'PY'
import sys
from pathlib import Path

root = Path(".")
classify = (root / "src/browser/act_cdp_classify.rs").read_text()
ops = (root / "src/browser/act_cdp_ops.rs").read_text()
cdp_js = (root / "extension/lib/actions_cdp.js").read_text()

errors = []
for needle in (
    "drag '{sel_key}' must be a non-empty string",
    "drag '{x_key}' must be a non-negative finite number",
    "drag '{y_key}' must be a non-negative finite number",
):
    if needle not in classify:
        errors.append(f"src/browser/act_cdp_classify.rs missing `{needle}`")
if 'upload requires \'ref\' or \'selector\' targeting an <input type=\\"file\\">' not in ops:
    errors.append("src/browser/act_cdp_ops.rs step_upload missing fail-fast missing-target check")
for needle in (
    "must be a non-negative integer or non-empty ref string",
    "drag requires non-negative finite numeric",
    "upload 'selector' must be a non-empty string",
):
    if needle not in cdp_js:
        errors.append(f"extension/lib/actions_cdp.js missing `{needle}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 drag & upload strict ref/selector/coord validation parity verified")
PY
)"; then
  pass "63/63: CDP/MV3 drag & upload strict ref/selector/coord validation parity ($ACT14_OUT)"
else
  fail "63/63: CDP/MV3 drag & upload strict ref/selector/coord validation parity check failed"
fi

if ACT15_OUT="$(python3 - <<'PY'
import sys
from pathlib import Path

root = Path(".")
classify = (root / "src/browser/act_cdp_classify.rs").read_text()
actions_js = (root / "extension/lib/actions.js").read_text()

errors = []
for needle in (
    "fn parse_optional_non_empty_str(",
    "fn parse_optional_bool(",
    "{action} '{key}' must be a non-empty string",
    "{action} '{key}' must be a boolean",
    'parse_optional_bool(step, "navigate", "wait_for_load", true)',
):
    if needle not in classify:
        errors.append(f"src/browser/act_cdp_classify.rs missing `{needle}`")
for needle in (
    "parseOptionalNonEmptyStr",
    "parseOptionalBool",
    "${action} '${key}' must be a non-empty string",
    "${action} '${key}' must be a boolean",
    'parseOptionalBool(s, "navigate", "wait_for_load", true)',
):
    if needle not in actions_js:
        errors.append(f"extension/lib/actions.js missing `{needle}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 wait_for & navigate strict condition/boolean validation parity verified")
PY
)"; then
  pass "64/64: CDP/MV3 wait_for & navigate strict condition/boolean validation parity ($ACT15_OUT)"
else
  fail "64/64: CDP/MV3 wait_for & navigate strict condition/boolean validation parity check failed"
fi

if ACT16_OUT="$(python3 - <<'PY'
import sys
from pathlib import Path

root = Path(".")
act_rs = (root / "src/browser/act.rs").read_text()
nav_js = (root / "extension/lib/actions_nav.js").read_text()
actions_js = (root / "extension/lib/actions.js").read_text()

errors = []
for needle in (
    "pub(super) fn validate_act_request(",
    "act params must be an object",
    "act 'steps' must be a non-empty array",
    "act 'steps[{idx}]' must be an object",
    "act 'steps[{idx}].action' must be a non-empty string",
    "act 'action' must be a non-empty string",
    "let steps = validate_act_request(args)?;",
):
    if needle not in act_rs:
        errors.append(f"src/browser/act.rs missing `{needle}`")
for needle in (
    "function validateActParams(",
    "act params must be an object",
    "act 'steps' must be a non-empty array",
    "act 'steps[${i}]' must be an object",
    "act 'steps[${i}].action' must be a non-empty string",
    "act 'steps[${i}].stop_on_error' must be a boolean",
    "act 'stop_on_error' must be a boolean",
    "act 'action' must be a non-empty string",
):
    if needle not in nav_js:
        errors.append(f"extension/lib/actions_nav.js missing `{needle}`")
if "const steps = validateActParams(params);" not in actions_js:
    errors.append("extension/lib/actions.js rpcAct missing fail-fast `validateActParams(params)` call")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 browser_act fail-fast steps/action/stop_on_error validation parity verified")
PY
)"; then
  pass "65/65: CDP/MV3 browser_act fail-fast steps/action/stop_on_error validation parity ($ACT16_OUT)"
else
  fail "65/65: CDP/MV3 browser_act fail-fast steps/action/stop_on_error validation parity check failed"
fi

if ACT17_OUT="$(python3 - <<'PY'
import sys
from pathlib import Path

root = Path(".")
inspect_rs = (root / "src/browser/inspect.rs").read_text()
inspect_js = (root / "extension/lib/inspect.js").read_text()

errors = []
for needle in (
    "pub(super) enum EvalRequest",
    "pub(super) fn validate_eval_request(",
    "eval params must be an object",
    "eval 'fetch_url' must be a non-empty string",
    "eval 'method' must be a non-empty string",
    "eval 'body' must be a string",
    "eval requires a non-empty 'expression' or 'fetch_url'",
    "eval 'expression' must be a non-empty string",
    "let req = validate_eval_request(args)?;",
):
    if needle not in inspect_rs:
        errors.append(f"src/browser/inspect.rs missing `{needle}`")

eval_fn_idx = inspect_rs.find("pub async fn eval(&self, args: &Value)")
validate_rs_idx = inspect_rs.find("let req = validate_eval_request(args)?;", eval_fn_idx if eval_fn_idx >= 0 else 0)
ext_rs_idx = inspect_rs.find("ExtensionCommand::eval(args)", eval_fn_idx if eval_fn_idx >= 0 else 0)
if eval_fn_idx < 0 or validate_rs_idx < 0 or ext_rs_idx < 0 or validate_rs_idx > ext_rs_idx:
    errors.append("src/browser/inspect.rs eval() must call validate_eval_request(args)? before ExtensionCommand::eval / resolve_profile")

for needle in (
    "function validateEvalParams(",
    "eval params must be an object",
    "eval 'fetch_url' must be a non-empty string",
    "eval 'method' must be a non-empty string",
    "eval 'body' must be a string",
    "eval requires a non-empty 'expression' or 'fetch_url'",
    "eval 'expression' must be a non-empty string",
    "const req = validateEvalParams(params);",
):
    if needle not in inspect_js:
        errors.append(f"extension/lib/inspect.js missing `{needle}`")

rpc_eval_idx = inspect_js.find("async function rpcEval(")
validate_js_idx = inspect_js.find("const req = validateEvalParams(params);", rpc_eval_idx if rpc_eval_idx >= 0 else 0)
resolve_js_idx = inspect_js.find("resolveTab(params)", rpc_eval_idx if rpc_eval_idx >= 0 else 0)
if rpc_eval_idx < 0 or validate_js_idx < 0 or resolve_js_idx < 0 or validate_js_idx > resolve_js_idx:
    errors.append("extension/lib/inspect.js rpcEval() must call validateEvalParams(params) before resolveTab(params)")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 browser_eval fail-fast params/fetch_url/method/body/expression validation parity verified")
PY
)"; then
  pass "66/66: CDP/MV3 browser_eval fail-fast validation parity ($ACT17_OUT)"
else
  fail "66/66: CDP/MV3 browser_eval fail-fast validation parity check failed"
fi

if ACT18_OUT="$(python3 - <<'PY'
import sys
from pathlib import Path

root = Path(".")
snap_rs = (root / "src/browser/snapshot.rs").read_text()
snap_val_rs = (root / "src/browser/snapshot_validate.rs").read_text()
snap_js = (root / "extension/lib/snapshot.js").read_text()

errors = []
for needle in (
    "pub(super) struct SnapshotRequest",
    "pub(super) fn validate_snapshot_request(",
    "snapshot params must be an object",
    "snapshot 'mode' must be 'semantic', 'hybrid', or 'visual'",
    "snapshot 'screenshot_format' must be 'jpeg' or 'webp'",
    "snapshot 'since' must be 'latest'",
    "snapshot 'max_elements' must be an integer between 1 and 5000",
    "snapshot 'query' must be a string",
    "snapshot 'root_ref' must be a positive integer or non-empty string",
    "snapshot 'quality' must be an integer between 1 and 100",
    "snapshot 'screenshot_quality' must be an integer between 1 and 100",
):
    if needle not in snap_val_rs:
        errors.append(f"src/browser/snapshot_validate.rs missing `{needle}`")

if "let _ = validate_snapshot_request(args)?;" not in snap_rs:
    errors.append("src/browser/snapshot.rs missing `let _ = validate_snapshot_request(args)?;`")

snap_fn_idx = snap_rs.find("pub async fn snapshot(&self, args: &Value)")
validate_rs_idx = snap_rs.find("let _ = validate_snapshot_request(args)?;", snap_fn_idx if snap_fn_idx >= 0 else 0)
ext_rs_idx = snap_rs.find("ExtensionCommand::snapshot(args)", snap_fn_idx if snap_fn_idx >= 0 else 0)
if snap_fn_idx < 0 or validate_rs_idx < 0 or ext_rs_idx < 0 or validate_rs_idx > ext_rs_idx:
    errors.append("src/browser/snapshot.rs snapshot() must call validate_snapshot_request(args)? before ExtensionCommand::snapshot")

for needle in (
    "function validateSnapshotParams(",
    "snapshot params must be an object",
    "snapshot 'mode' must be 'semantic', 'hybrid', or 'visual'",
    "snapshot 'screenshot_format' must be 'jpeg' or 'webp'",
    "snapshot 'since' must be 'latest'",
    "snapshot 'max_elements' must be an integer between 1 and 5000",
    "snapshot 'query' must be a string",
    "snapshot 'root_ref' must be a positive integer or non-empty string",
    "snapshot 'quality' must be an integer between 1 and 100",
    "snapshot 'screenshot_quality' must be an integer between 1 and 100",
    "const req = validateSnapshotParams(params);",
):
    if needle not in snap_js:
        errors.append(f"extension/lib/snapshot.js missing `{needle}`")

rpc_snap_idx = snap_js.find("async function rpcSnapshot(")
validate_js_idx = snap_js.find("const req = validateSnapshotParams(params);", rpc_snap_idx if rpc_snap_idx >= 0 else 0)
resolve_js_idx = snap_js.find("resolveTab(params)", rpc_snap_idx if rpc_snap_idx >= 0 else 0)
if rpc_snap_idx < 0 or validate_js_idx < 0 or resolve_js_idx < 0 or validate_js_idx > resolve_js_idx:
    errors.append("extension/lib/snapshot.js rpcSnapshot() must call validateSnapshotParams(params) before resolveTab(params)")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 browser_snapshot fail-fast validation parity verified")
PY
)"; then
  pass "67/67: CDP/MV3 browser_snapshot fail-fast validation parity ($ACT18_OUT)"
else
  fail "67/67: CDP/MV3 browser_snapshot fail-fast validation parity check failed"
fi

if ACT19_OUT="$(python3 - <<'PY'
import pathlib, sys

errors = []
inspect_rs = pathlib.Path("src/browser/inspect.rs").read_text(encoding="utf-8")
validate_rs = pathlib.Path("src/browser/inspect_validate.rs").read_text(encoding="utf-8")
inspect_js = pathlib.Path("extension/lib/inspect.js").read_text(encoding="utf-8")

for needle in (
    "pub(super) fn validate_inspect_request(args: &Value) -> Result<InspectRequest>",
    "inspect params must be an object",
    "inspect 'mode' must be a non-empty string",
    "unknown inspect mode '{mode}'; use text, fast_fetch, downloads, wait_download, console, network, cookies, set_cookies, sync_cookies, perf, pdf, youtube_transcript, workspace_export, or webmcp",
    "inspect '{field}' must be a boolean",
    "inspect 'max_chars' must be an integer between 1 and {MAX_ALLOWED_CHARS}",
    "inspect 'limit' must be an integer between 1 and {MAX_ALLOWED_LIMIT}",
    "inspect 'timeout_ms' must be an integer between 0 and {MAX_ALLOWED_TIMEOUT_MS}",
    "inspect 'since_ms' must be a non-negative integer",
    "inspect '{field}' must be a string",
    "inspect 'urls' must be an array of non-empty strings",
    "inspect 'cookies' entries must be objects",
    "inspect 'output_path' must be a non-empty string",
):
    if needle not in validate_rs:
        errors.append(f"src/browser/inspect_validate.rs missing `{needle}`")

fn_inspect_idx = inspect_rs.find("pub async fn inspect(&self, args: &Value)")
validate_rs_idx = inspect_rs.find("let req = validate_inspect_request(args)?;", fn_inspect_idx if fn_inspect_idx >= 0 else 0)
dl_rs_idx = inspect_rs.find("inspect_downloads(mode, args)", fn_inspect_idx if fn_inspect_idx >= 0 else 0)
if fn_inspect_idx < 0 or validate_rs_idx < 0 or dl_rs_idx < 0 or validate_rs_idx > dl_rs_idx:
    errors.append("src/browser/inspect.rs inspect() must call validate_inspect_request(args)? before inspect_downloads/transport")

for needle in (
    "function validateInspectParams(params = {})",
    "inspect params must be an object",
    "inspect 'mode' must be a non-empty string",
    "Unsupported inspect mode: ${mode}",
    "inspect '${field}' must be a boolean",
    "inspect 'max_chars' must be an integer between 1 and 1000000",
    "inspect '${field}' must be a string",
    "const req = validateInspectParams(params);",
):
    if needle not in inspect_js:
        errors.append(f"extension/lib/inspect.js missing `{needle}`")

rpc_inspect_idx = inspect_js.find("async function rpcInspect(")
validate_js_idx = inspect_js.find("const req = validateInspectParams(params);", rpc_inspect_idx if rpc_inspect_idx >= 0 else 0)
resolve_js_idx = inspect_js.find("resolveTab(params)", rpc_inspect_idx if rpc_inspect_idx >= 0 else 0)
if rpc_inspect_idx < 0 or validate_js_idx < 0 or resolve_js_idx < 0 or validate_js_idx > resolve_js_idx:
    errors.append("extension/lib/inspect.js rpcInspect() must call validateInspectParams(params) before resolveTab(params)")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 browser_inspect fail-fast validation parity verified")
PY
)"; then
  pass "68/69: CDP/MV3 browser_inspect fail-fast validation parity ($ACT19_OUT)"
else
  fail "68/69: CDP/MV3 browser_inspect fail-fast validation parity check failed"
fi

if ACT20_OUT="$(python3 - <<'PY'
import pathlib, sys

errors = []
tabs_rs = pathlib.Path("src/browser/tabs.rs").read_text(encoding="utf-8")
validate_rs = pathlib.Path("src/browser/tabs_validate.rs").read_text(encoding="utf-8")
tabs_js = pathlib.Path("extension/lib/tabs.js").read_text(encoding="utf-8")

for needle in (
    "pub(super) struct TabsRequest",
    "pub(super) fn validate_tabs_request(args: &Value) -> Result<TabsRequest>",
    "tabs params must be an object",
    "tabs 'action' must be a non-empty string",
    "tabs '{field}' must be a boolean",
    "tabs 'limit' must be an integer between 0 and {MAX_ALLOWED_LIMIT}",
    "tabs 'wait_ms' must be an integer between 0 and {MAX_ALLOWED_WAIT_MS}",
    "tabs 'window_id' must be a non-negative integer",
    "tabs '{field}' must be a string",
    "tabs 'tab_id' must be a non-empty string or non-negative integer",
    "missing 'url' for navigate",
):
    if needle not in validate_rs:
        errors.append(f"src/browser/tabs_validate.rs missing `{needle}`")

fn_tabs_idx = tabs_rs.find("pub async fn tabs(&self, args: &Value)")
validate_rs_idx = tabs_rs.find("let req = validate_tabs_request(args)?;", fn_tabs_idx if fn_tabs_idx >= 0 else 0)
ext_rs_idx = tabs_rs.find("ExtensionCommand::tabs(args)", fn_tabs_idx if fn_tabs_idx >= 0 else 0)
if fn_tabs_idx < 0 or validate_rs_idx < 0 or ext_rs_idx < 0 or validate_rs_idx > ext_rs_idx:
    errors.append("src/browser/tabs.rs tabs() must call validate_tabs_request(args)? before ExtensionCommand::tabs")

for needle in (
    "function validateTabsParams(params = {})",
    "tabs params must be an object",
    "tabs 'action' must be a non-empty string",
    "Unsupported tabs action: ${action}",
    "tabs '${field}' must be a boolean",
    "tabs 'limit' must be an integer between 0 and 5000",
    "tabs 'wait_ms' must be an integer between 0 and 300000",
    "tabs 'window_id' must be a non-negative integer",
    "tabs '${field}' must be a string",
    "tabs 'tab_id' must be a non-empty string or non-negative integer",
    "tabs navigate requires 'url'",
    "const req = validateTabsParams(params);",
):
    if needle not in tabs_js:
        errors.append(f"extension/lib/tabs.js missing `{needle}`")

rpc_tabs_idx = tabs_js.find("async function rpcTabs(")
validate_js_idx = tabs_js.find("const req = validateTabsParams(params);", rpc_tabs_idx if rpc_tabs_idx >= 0 else 0)
switch_js_idx = tabs_js.find("switch (action)", rpc_tabs_idx if rpc_tabs_idx >= 0 else 0)
if rpc_tabs_idx < 0 or validate_js_idx < 0 or switch_js_idx < 0 or validate_js_idx > switch_js_idx:
    errors.append("extension/lib/tabs.js rpcTabs() must call validateTabsParams(params) before switch (action)")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 browser_tabs fail-fast validation parity verified")
PY
)"; then
  pass "69/69: CDP/MV3 browser_tabs fail-fast validation parity ($ACT20_OUT)"
else
  fail "69/69: CDP/MV3 browser_tabs fail-fast validation parity check failed"
fi

if ACT21_OUT="$(python3 - <<'PY'
import sys
from pathlib import Path

root = Path(".")
act_rs = (root / "src/browser/act.rs").read_text()
nav_js = (root / "extension/lib/actions_nav.js").read_text()
actions_js = (root / "extension/lib/actions.js").read_text()

errors = []
for needle in (
    "const SUPPORTED_ACT_ACTIONS: &[&str]",
    "fn validate_act_observe(",
    "fn validate_act_tab_id(",
    "fn validate_act_agent_id(",
    "fn normalize_act_step(",
    "act 'observe' must be a boolean or one of: diff, semantic, hybrid",
    "act 'tab_id' must be a non-empty string or non-negative integer",
    "act 'agent_id' must be a string",
    "act '{action_label}' is unsupported: '{normalized}'; supported: {SUPPORTED_ACT_ACTIONS_LIST}",
    "validate_optional_bool_field(args, \"force\", \"force\")?",
    "validate_optional_bool_field(step, \"force\", &format!(\"steps[{idx}].force\"))?",
):
    if needle not in act_rs:
        errors.append(f"src/browser/act.rs missing `{needle}`")

fn_act_idx = act_rs.find("pub async fn act(&self, args: &Value)")
validate_rs_idx = act_rs.find("let steps = validate_act_request(args)?;", fn_act_idx if fn_act_idx >= 0 else 0)
ext_rs_idx = act_rs.find("self.act_extension(args, observe_mode)", fn_act_idx if fn_act_idx >= 0 else 0)
if fn_act_idx < 0 or validate_rs_idx < 0 or ext_rs_idx < 0 or validate_rs_idx > ext_rs_idx:
    errors.append("src/browser/act.rs act() must call validate_act_request(args)? before act_extension")

for needle in (
    "const SUPPORTED_ACT_ACTIONS = new Set([",
    "function validateActObserve(params)",
    "function validateActTabId(params)",
    "function validateActAgentId(params)",
    "function normalizeActStep(step, actionLabel)",
    "act 'observe' must be a boolean or one of: diff, semantic, hybrid",
    "act 'tab_id' must be a non-empty string or non-negative integer",
    "act 'agent_id' must be a string",
    "act '${actionLabel}' is unsupported: '${normalized}'; supported: ${SUPPORTED_ACT_ACTIONS_LIST}",
    "validateOptionalBoolField(params, \"force\", \"force\");",
    "validateOptionalBoolField(step, \"force\", `steps[${i}].force`);",
):
    if needle not in nav_js:
        errors.append(f"extension/lib/actions_nav.js missing `{needle}`")

rpc_act_idx = actions_js.find("async function rpcAct(")
validate_js_idx = actions_js.find("const steps = validateActParams(params);", rpc_act_idx if rpc_act_idx >= 0 else 0)
resolve_js_idx = actions_js.find("await resolveTab(params);", rpc_act_idx if rpc_act_idx >= 0 else 0)
if rpc_act_idx < 0 or validate_js_idx < 0 or resolve_js_idx < 0 or validate_js_idx > resolve_js_idx:
    errors.append("extension/lib/actions.js rpcAct() must call validateActParams(params) before resolveTab(params)")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 browser_act fail-fast action enum/observe/tab_id/agent_id/force validation parity verified")
PY
)"; then
  pass "70/70: CDP/MV3 browser_act fail-fast action enum/observe/tab_id/agent_id/force validation parity ($ACT21_OUT)"
else
  fail "70/70: CDP/MV3 browser_act fail-fast action enum/observe/tab_id/agent_id/force validation parity check failed"
fi

if TAB_AGENT_PARITY_OUT="$(python3 - <<'PY'
import sys
from pathlib import Path

root = Path(".")
mod_rs = (root / "src/browser/mod.rs").read_text()
inspect_rs = (root / "src/browser/inspect.rs").read_text()
inspect_val_rs = (root / "src/browser/inspect_validate.rs").read_text()
snapshot_rs = (root / "src/browser/snapshot.rs").read_text()
snapshot_val_rs = (root / "src/browser/snapshot_validate.rs").read_text()
state_js = (root / "extension/lib/state.js").read_text()
inspect_js = (root / "extension/lib/inspect.js").read_text()
snapshot_js = (root / "extension/lib/snapshot.js").read_text()

errors = []
for needle in (
    "pub(super) fn validate_optional_tab_id(",
    "pub(super) fn validate_optional_agent_id(",
    "{tool} 'tab_id' must be a non-empty string or non-negative integer",
    "{tool} 'agent_id' must be a string",
):
    if needle not in mod_rs:
        errors.append(f"src/browser/mod.rs missing `{needle}`")

for needle in (
    'validate_optional_tab_id(args, "eval")?',
    'validate_optional_agent_id(args, "eval")?',
    'validate_optional_tab_id(args, "inspect")?',
    "tab_id_arg.as_deref()",
):
    if needle not in inspect_rs:
        errors.append(f"src/browser/inspect.rs missing `{needle}`")
if 'args.get("tab_id").and_then(|v| v.as_str())' in inspect_rs:
    errors.append("src/browser/inspect.rs still uses raw args.get(\"tab_id\").and_then(|v| v.as_str())")

# Bounded Rust fail-fast ordering checks
rs_eval_start = inspect_rs.find("pub async fn eval(&self, args: &Value)")
rs_inspect_start = inspect_rs.find("pub async fn inspect(&self, args: &Value)")
if rs_eval_start < 0 or rs_inspect_start < 0 or rs_eval_start >= rs_inspect_start:
    errors.append("src/browser/inspect.rs missing pub async fn eval() / inspect()")
else:
    rs_eval_body = inspect_rs[rs_eval_start:rs_inspect_start]
    v_idx = rs_eval_body.find("validate_eval_request(args)?;")
    p_idx = rs_eval_body.find("resolve_profile(args)")
    if v_idx < 0 or p_idx < 0 or v_idx > p_idx:
        errors.append("src/browser/inspect.rs eval() must call validate_eval_request(args)? before resolve_profile(args)")
    rs_inspect_body = inspect_rs[rs_inspect_start:]
    v_idx = rs_inspect_body.find("validate_inspect_request(args)?;")
    p_idx = rs_inspect_body.find("resolve_profile(args)")
    if v_idx < 0 or p_idx < 0 or v_idx > p_idx:
        errors.append("src/browser/inspect.rs inspect() must call validate_inspect_request(args)? before resolve_profile(args)")

for needle in (
    'super::super::validate_optional_tab_id(args, "inspect")?',
    'super::super::validate_optional_agent_id(args, "inspect")?',
):
    if needle not in inspect_val_rs:
        errors.append(f"src/browser/inspect_validate.rs missing `{needle}`")

for needle in (
    'super::super::validate_optional_tab_id(args, "snapshot")?',
    'super::super::validate_optional_agent_id(args, "snapshot")?',
):
    if needle not in snapshot_val_rs:
        errors.append(f"src/browser/snapshot_validate.rs missing `{needle}`")

for needle in (
    'super::validate_optional_tab_id(args, "snapshot")?',
    "tab_id_arg.as_deref()",
):
    if needle not in snapshot_rs:
        errors.append(f"src/browser/snapshot.rs missing `{needle}`")
if 'args.get("tab_id").and_then(|v| v.as_str())' in snapshot_rs:
    errors.append("src/browser/snapshot.rs still uses raw args.get(\"tab_id\").and_then(|v| v.as_str())")

rs_snap_start = snapshot_rs.find("pub async fn snapshot(&self, args: &Value)")
rs_snap_end = snapshot_rs.find("pub(super) async fn snapshot_on_session(", rs_snap_start if rs_snap_start >= 0 else 0)
if rs_snap_start < 0 or rs_snap_end <= rs_snap_start:
    errors.append("src/browser/snapshot.rs missing bounded pub async fn snapshot()")
else:
    rs_snap_body = snapshot_rs[rs_snap_start:rs_snap_end]
    v_idx = rs_snap_body.find("validate_snapshot_request(args)?;")
    p_idx = rs_snap_body.find("resolve_profile(args)")
    if v_idx < 0 or p_idx < 0 or v_idx > p_idx:
        errors.append("src/browser/snapshot.rs snapshot() must call validate_snapshot_request(args)? before resolve_profile(args)")

for needle in (
    "function validateOptionalTabId(params, tool)",
    "function validateOptionalAgentId(params, tool)",
    "  validateOptionalTabId,",
    "  validateOptionalAgentId,",
    "${tool} 'tab_id' must be a non-empty string or non-negative integer",
    "${tool} 'agent_id' must be a string",
):
    if needle not in state_js:
        errors.append(f"extension/lib/state.js missing `{needle}`")

for needle in (
    'validateOptionalTabId(params, "inspect");',
    'validateOptionalAgentId(params, "inspect");',
    'validateOptionalTabId(params, "eval");',
    'validateOptionalAgentId(params, "eval");',
):
    if needle not in inspect_js:
        errors.append(f"extension/lib/inspect.js missing `{needle}`")

rpc_inspect_idx = inspect_js.find("async function rpcInspect(")
rpc_eval_idx = inspect_js.find("async function rpcEval(")
if rpc_inspect_idx < 0 or rpc_eval_idx < 0 or rpc_inspect_idx >= rpc_eval_idx:
    errors.append("extension/lib/inspect.js missing bounded rpcInspect() / rpcEval()")
else:
    rpc_inspect_body = inspect_js[rpc_inspect_idx:rpc_eval_idx]
    val_inspect_idx = rpc_inspect_body.find("validateInspectParams(params);")
    res_inspect_idx = rpc_inspect_body.find("await resolveTab(params);")
    if val_inspect_idx < 0 or res_inspect_idx < 0 or val_inspect_idx > res_inspect_idx:
        errors.append("extension/lib/inspect.js rpcInspect() must call validateInspectParams(params) before resolveTab(params)")

    rpc_eval_end = inspect_js.find("export {", rpc_eval_idx)
    rpc_eval_body = inspect_js[rpc_eval_idx:rpc_eval_end] if rpc_eval_end > rpc_eval_idx else inspect_js[rpc_eval_idx:]
    val_eval_idx = rpc_eval_body.find("validateEvalParams(params);")
    res_eval_idx = rpc_eval_body.find("await resolveTab(params);")
    if val_eval_idx < 0 or res_eval_idx < 0 or val_eval_idx > res_eval_idx:
        errors.append("extension/lib/inspect.js rpcEval() must call validateEvalParams(params) before resolveTab(params)")

for needle in (
    'validateOptionalTabId(params, "snapshot");',
    'validateOptionalAgentId(params, "snapshot");',
):
    if needle not in snapshot_js:
        errors.append(f"extension/lib/snapshot.js missing `{needle}`")

rpc_snap_idx = snapshot_js.find("async function rpcSnapshot(")
rpc_snap_end = snapshot_js.find("export {", rpc_snap_idx if rpc_snap_idx >= 0 else 0)
if rpc_snap_idx < 0 or rpc_snap_end <= rpc_snap_idx:
    errors.append("extension/lib/snapshot.js missing bounded rpcSnapshot()")
else:
    rpc_snap_body = snapshot_js[rpc_snap_idx:rpc_snap_end]
    val_snap_idx = rpc_snap_body.find("validateSnapshotParams(params);")
    res_snap_idx = rpc_snap_body.find("await resolveTab(params)")
    if val_snap_idx < 0 or res_snap_idx < 0 or val_snap_idx > res_snap_idx:
        errors.append("extension/lib/snapshot.js rpcSnapshot() must call validateSnapshotParams(params) before resolveTab(params)")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 browser_eval/inspect/snapshot tab_id & agent_id fail-fast validation parity verified")
PY
)"; then
  pass "71/71: CDP/MV3 browser_eval/inspect/snapshot tab_id & agent_id fail-fast validation parity ($TAB_AGENT_PARITY_OUT)"
else
  fail "71/71: CDP/MV3 browser_eval/inspect/snapshot tab_id & agent_id fail-fast validation parity check failed"
fi

if TRANSPORT_PROFILE_PARITY_OUT="$(python3 - <<'PY'
import sys
from pathlib import Path

root = Path(".")
mod_rs = (root / "src/browser/mod.rs").read_text()
transport_rs = (root / "src/browser/transport.rs").read_text()
launcher_rs = (root / "src/browser/cdp/launcher.rs").read_text()
tabs_val_rs = (root / "src/browser/tabs_validate.rs").read_text()
act_rs = (root / "src/browser/act.rs").read_text()
inspect_rs = (root / "src/browser/inspect.rs").read_text()
inspect_val_rs = (root / "src/browser/inspect_validate.rs").read_text()
snapshot_val_rs = (root / "src/browser/snapshot_validate.rs").read_text()
state_js = (root / "extension/lib/state.js").read_text()
tabs_js = (root / "extension/lib/tabs.js").read_text()
actions_nav_js = (root / "extension/lib/actions_nav.js").read_text()
inspect_js = (root / "extension/lib/inspect.js").read_text()
snapshot_js = (root / "extension/lib/snapshot.js").read_text()

errors = []
for needle in (
    "pub(in crate::browser) fn validate_optional_transport(",
    "pub(in crate::browser) fn validate_optional_profile(",
    "{tool} 'transport' must be one of: auto, extension, cdp",
    "{tool} 'profile' must be one of: auto, user, agent",
):
    if needle not in mod_rs:
        errors.append(f"src/browser/mod.rs missing `{needle}`")

for needle in (
    "match raw.trim().to_ascii_lowercase().as_str()",
    '!profile.trim().eq_ignore_ascii_case("agent")',
):
    if needle not in transport_rs:
        errors.append(f"src/browser/transport.rs missing `{needle}`")

if 'super::super::validate_optional_profile(args, "browser")?' not in launcher_rs:
    errors.append("src/browser/cdp/launcher.rs resolve_profile must use validate_optional_profile")

rust_checks = [
    ("src/browser/tabs_validate.rs", tabs_val_rs, 'validate_optional_transport(args, "tabs")?', 'validate_optional_profile(args, "tabs")?'),
    ("src/browser/act.rs", act_rs, 'validate_optional_transport(args, "act")?', 'validate_optional_profile(args, "act")?'),
    ("src/browser/inspect.rs", inspect_rs, 'validate_optional_transport(args, "eval")?', 'validate_optional_profile(args, "eval")?'),
    ("src/browser/inspect_validate.rs", inspect_val_rs, 'validate_optional_transport(args, "inspect")?', 'validate_optional_profile(args, "inspect")?'),
    ("src/browser/snapshot_validate.rs", snapshot_val_rs, 'validate_optional_transport(args, "snapshot")?', 'validate_optional_profile(args, "snapshot")?'),
]
for fname, src, n1, n2 in rust_checks:
    if n1 not in src:
        errors.append(f"{fname} missing `{n1}`")
    if n2 not in src:
        errors.append(f"{fname} missing `{n2}`")

for needle in (
    "function validateOptionalTransport(params, tool)",
    "function validateOptionalProfile(params, tool)",
    "  validateOptionalTransport,",
    "  validateOptionalProfile,",
    "${tool} 'transport' must be one of: auto, extension, cdp",
    "${tool} 'profile' must be one of: auto, user, agent",
):
    if needle not in state_js:
        errors.append(f"extension/lib/state.js missing `{needle}`")

js_checks = [
    ("extension/lib/tabs.js", tabs_js, 'validateOptionalTransport(params, "tabs");', 'validateOptionalProfile(params, "tabs");'),
    ("extension/lib/actions_nav.js", actions_nav_js, 'validateOptionalTransport(params, "act");', 'validateOptionalProfile(params, "act");'),
    ("extension/lib/inspect.js", inspect_js, 'validateOptionalTransport(params, "inspect");', 'validateOptionalProfile(params, "inspect");'),
    ("extension/lib/inspect.js", inspect_js, 'validateOptionalTransport(params, "eval");', 'validateOptionalProfile(params, "eval");'),
    ("extension/lib/snapshot.js", snapshot_js, 'validateOptionalTransport(params, "snapshot");', 'validateOptionalProfile(params, "snapshot");'),
]
for fname, src, n1, n2 in js_checks:
    if n1 not in src:
        errors.append(f"{fname} missing `{n1}`")
    if n2 not in src:
        errors.append(f"{fname} missing `{n2}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP/MV3 all-5 browser tools transport & profile fail-fast validation + case-insensitive profile isolation verified")
PY
)"; then
  pass "72/72: CDP/MV3 browser transport & profile fail-fast validation parity ($TRANSPORT_PROFILE_PARITY_OUT)"
else
  fail "72/72: CDP/MV3 browser transport & profile fail-fast validation parity check failed"
fi

if BATCH_VALIDATION_PARITY_OUT="$(python3 - <<'PY'
import re
import sys
from pathlib import Path

root = Path(".")
batch_rs = (root / "src/mcp/batch.rs").read_text()
policy_eval_rs = (root / "src/policy/eval.rs").read_text()

def strip_rust_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)

def extract_brace_block(src: str, header: str) -> str:
    idx = src.find(header)
    if idx < 0:
        return ""
    start = src.find("{", idx)
    if start < 0:
        return ""
    depth = 0
    for pos in range(start, len(src)):
        ch = src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start:pos + 1]
    return ""

errors = []
for needle in (
    "struct ValidatedBatchCall",
    "fn parse_optional_bool(",
    "fn parse_return_mode(",
    "fn parse_optional_step_id(",
    "fn parse_optional_u64_range(",
    'parse_optional_bool(args, "parallel")',
    'parse_optional_bool(args, "continue_on_error")',
    'parse_optional_u64_range(obj, i, "retries", 0, 3, 0)',
    'parse_optional_u64_range(obj, i, "retry_delay_ms", 50, 3_000, 250)',
    "None | Some(Value::Null) => json!({}),",
):
    if needle not in batch_rs:
        errors.append(f"src/mcp/batch.rs missing `{needle}`")

policy_batch_block = extract_brace_block(strip_rust_comments(policy_eval_rs), 'if tool == "batch"')
if not policy_batch_block:
    errors.append('src/policy/eval.rs missing `if tool == "batch"` block')
else:
    for needle in (
        ".map(str::trim)",
        'call.get_mut("args").filter(|v| !v.is_null())',
    ):
        if needle not in policy_batch_block:
            errors.append(f'src/policy/eval.rs `if tool == "batch"` block missing `{needle}`')

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("batch fail-fast schema validation + trimmed nested-batch policy & null-args hardening verified")
PY
)"; then
  pass "73/73: batch fail-fast validation & trimmed nested-batch policy hardening ($BATCH_VALIDATION_PARITY_OUT)"
else
  fail "73/73: batch fail-fast validation & trimmed nested-batch policy hardening check failed"
fi

if SHELL_VALIDATION_OUT="$(python3 - <<'PY'
import re
import sys
from pathlib import Path

root = Path(".")

def strip_rust_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)

def extract_brace_block(src: str, header: str) -> str:
    idx = src.find(header)
    if idx < 0:
        return ""
    start = src.find("{", idx)
    if start < 0:
        return ""
    depth = 0
    for pos in range(start, len(src)):
        ch = src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start:pos + 1]
    return ""

val_rs = strip_rust_comments((root / "src/shell/validate.rs").read_text())
exec_rs = strip_rust_comments((root / "src/shell/exec.rs").read_text())
pty_rs = strip_rust_comments((root / "src/shell/pty.rs").read_text())
manage_rs = strip_rust_comments((root / "src/shell/pty_manage.rs").read_text())
policy_eval_rs = strip_rust_comments((root / "src/policy/eval.rs").read_text())

errors = []
for needle in (
    "pub(super) fn parse_optional_bool(",
    "pub(super) fn parse_optional_u64(",
    "pub(super) fn parse_optional_u32(",
    "pub(super) fn parse_optional_str<'a>(",
    "pub(super) fn parse_optional_nonempty_str<'a>(",
    "pub(super) fn parse_required_nonempty_str<'a>(",
    "pub(super) fn parse_shell_env(",
    "pub(super) fn parse_pty_read_mode(",
):
    if needle not in val_rs:
        errors.append(f"src/shell/validate.rs missing `{needle}`")

for needle in (
    'parse_required_nonempty_str(args, "shell_exec", "command")?',
    'parse_optional_bool(args, "shell_exec", "sudo")?',
    'parse_optional_bool(args, "shell_exec", "confirm_destructive")?',
    'parse_optional_nonempty_str(args, "shell_exec", "cwd")?',
    'parse_optional_u64(args, "shell_exec", "timeout_ms")?',
    'parse_optional_u64(args, "shell_exec", "max_output_chars")?',
    "parse_shell_env(args)?",
):
    if needle not in exec_rs:
        errors.append(f"src/shell/exec.rs missing `{needle}`")

for needle in (
    'parse_optional_nonempty_str(args, "pty_start", "command")?',
    'parse_optional_nonempty_str(args, "pty_start", "cwd")?',
    'parse_optional_u64(args, "pty_start", "cols")?',
    'parse_optional_u64(args, "pty_start", "rows")?',
    'parse_optional_u64(args, "pty_start", "wait_ms")?',
    'parse_optional_bool(args, "pty_start", "confirm_destructive")?',
    "super::exec::validate_cwd(dir)?",
    'parse_required_nonempty_str(args, "pty_io", "session_id")?',
    'parse_optional_str(args, "pty_io", "input")?',
    'parse_optional_bool(args, "pty_io", "send_enter")?',
    'parse_optional_bool(args, "pty_io", "confirm_destructive")?',
    'parse_optional_nonempty_str(args, "pty_io", "signal")?',
    "parse_pty_read_mode(args)?",
    'parse_optional_u64(args, "pty_io", "wait_ms")?',
    'parse_optional_u64(args, "pty_io", "wait_idle_ms")?',
    'parse_optional_u64(args, "pty_io", "max_output_chars")?',
    'parse_optional_u64(args, "pty_io", "cols")?',
    'parse_optional_u64(args, "pty_io", "rows")?',
    'parse_optional_str(args, "pty_io", "wait_for")?',
):
    if needle not in pty_rs:
        errors.append(f"src/shell/pty.rs missing `{needle}`")

io_block = extract_brace_block(pty_rs, "pub async fn io(")
if not io_block:
    errors.append("src/shell/pty.rs missing `pub async fn io(` block")
else:
    wf_pos = io_block.find('parse_optional_str(args, "pty_io", "wait_for")?')
    re_pos = io_block.find("RegexBuilder::new(pat)")
    sess_pos = io_block.find("self.sessions.lock()")
    if wf_pos < 0 or re_pos < 0 or sess_pos < 0 or not (wf_pos < re_pos < sess_pos):
        errors.append("src/shell/pty.rs PtyManager::io must validate wait_for and compile regex before session lookup/writes")

for needle in (
    'parse_optional_nonempty_str(args, "pty_manage", "action")?',
    'parse_optional_bool(args, "pty_manage", "confirm_destructive")?',
    'parse_optional_nonempty_str(args, "pty_manage", "session_id")?',
    'parse_optional_u32(args, "pty_manage", "pid")?',
    'parse_optional_str(args, "pty_manage", "filter")?',
    'parse_optional_u64(args, "pty_manage", "limit")?',
):
    if needle not in manage_rs:
        errors.append(f"src/shell/pty_manage.rs missing `{needle}`")

pty_manage_policy = extract_brace_block(policy_eval_rs, '"pty_manage" =>')
if not pty_manage_policy:
    errors.append('src/policy/eval.rs missing `"pty_manage" =>` block')
else:
    for needle in ('None | Some(Value::Null) => "list"', "Some(Value::String(s)) => s.trim()", 'Some(_) => ""'):
        if needle not in pty_manage_policy:
            errors.append(f'src/policy/eval.rs `"pty_manage" =>` block missing `{needle}`')

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("all-4 shell/PTY tools fail-fast param validation, env/cwd/wait_for preflight & fail-closed pty_manage policy parity verified")
PY
)"; then
  pass "74/74: shell_exec & PTY fail-fast parameter validation ($SHELL_VALIDATION_OUT)"
else
  fail "74/74: shell_exec & PTY fail-fast parameter validation check failed"
fi

# 75. fs_ops fail-fast parameter validation & READ_ONLY policy fail-closed parity (Beta 30)
if FS_VALIDATION_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def strip_rust_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)

def extract_brace_block(src: str, marker: str) -> str:
    idx = src.find(marker)
    if idx < 0:
        return ""
    start = src.find("{", idx)
    if start < 0:
        return ""
    depth = 0
    for pos in range(start, len(src)):
        ch = src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start:pos + 1]
    return ""

val_rs = strip_rust_comments(pathlib.Path("src/fs_ops/validate.rs").read_text())
mod_rs = strip_rust_comments(pathlib.Path("src/fs_ops/mod.rs").read_text())
read_rs = strip_rust_comments(pathlib.Path("src/fs_ops/read.rs").read_text())
edit_rs = strip_rust_comments(pathlib.Path("src/fs_ops/edit.rs").read_text())
search_rs = strip_rust_comments(pathlib.Path("src/fs_ops/search.rs").read_text())
policy_rs = strip_rust_comments(pathlib.Path("src/policy/eval.rs").read_text())

errors = []

for fn_name in (
    "fn opt_bool(",
    "fn opt_u64(",
    "fn opt_i64(",
    "fn opt_str<",
    "fn opt_nonempty_str<",
    "fn req_nonempty_str<",
    "fn opt_nonempty_string_array(",
):
    if fn_name not in val_rs:
        errors.append(f"src/fs_ops/validate.rs missing `{fn_name}`")

for needle in (
    'validate::opt_str(args, "action", "fs_write")?',
    'validate::opt_bool(args, "confirm_destructive", false, "fs_write")?',
    'validate::req_nonempty_str(args, "path", "fs_write")?',
    'validate::opt_str(args, "content", "fs_write")?',
    'validate::opt_nonempty_str(args, "destination", "fs_write")?',
):
    if needle not in mod_rs:
        errors.append(f"src/fs_ops/mod.rs missing `{needle}`")

for needle in (
    'super::validate::opt_i64(args, "offset", 0, "fs_read")?',
    'super::validate::opt_u64(args, "limit", 500, "fs_read")?',
    'super::validate::opt_u64(args, "max_chars", 32_000, "fs_read")?',
    'super::validate::opt_str(args, "mode", "fs_read")?',
    'super::validate::opt_nonempty_str(args, "url", "fs_read")?',
    'super::validate::opt_nonempty_string_array(args, "paths", "fs_read")?',
    'super::validate::opt_nonempty_str(args, "path", "fs_read")?',
):
    if needle not in read_rs:
        errors.append(f"src/fs_ops/read.rs missing `{needle}`")

for needle in (
    'validate::opt_bool(args, "confirm_destructive", false, "fs_edit")?',
    'validate::opt_nonempty_str(args, "rollback_id", "fs_edit")?',
    'validate::opt_bool(args, "dry_run", false, "fs_edit")?',
    'validate::opt_nonempty_str(args, "path", "fs_edit")?',
    'validate::opt_bool(args, "replace_all", false, "fs_edit")?',
    'validate::opt_str(args, "old_string", "fs_edit")?',
    'validate::opt_str(args, "new_string", "fs_edit")?',
    'validate::opt_u64(args, "expected_replacements", 1, "fs_edit")?',
    "if !edit.is_object()",
    'validate::opt_nonempty_str(edit, "path", &ctx)?',
    'validate::opt_str(edit, "old_string", &ctx)?',
    'validate::opt_str(edit, "new_string", &ctx)?',
    'validate::opt_u64(edit, "expected_replacements", 1, &ctx)?',
    'validate::opt_bool(edit, "replace_all", default_replace_all, &ctx)?',
):
    if needle not in edit_rs:
        errors.append(f"src/fs_ops/edit.rs missing `{needle}`")

for needle in (
    'validate::opt_nonempty_str(args, "path", "fs_search")?',
    'validate::opt_str(args, "pattern", "fs_search")?',
    'validate::opt_str(args, "mode", "fs_search")?',
    'matches!(mode.as_str(), "content" | "files")',
    'validate::opt_bool(args, "ignore_case", true, "fs_search")?',
    'validate::opt_bool(args, "literal", false, "fs_search")?',
    'validate::opt_bool(args, "include_hidden", false, "fs_search")?',
    'validate::opt_u64(args, "max_results", 100, "fs_search")?.min(2_000) as usize',
    'validate::opt_nonempty_str(args, "glob", "fs_search")?',
    'validate::opt_nonempty_str(args, "path", "fs_list")?',
    'validate::opt_u64(args, "depth", 2, "fs_list")?.min(6) as usize',
    'validate::opt_u64(args, "max_items", 200, "fs_list")?.min(10_000) as usize',
    'validate::opt_bool(args, "include_hidden", false, "fs_list")?',
):
    if needle not in search_rs:
        errors.append(f"src/fs_ops/search.rs missing `{needle}`")

for marker, default_val in (
    ('"browser_tabs" =>', '"list".to_string()'),
    ('"browser_inspect" =>', '"text".to_string()'),
):
    blk = extract_brace_block(policy_rs, marker)
    if not blk:
        errors.append(f"src/policy/eval.rs missing `{marker}` block")
    else:
        for needle in (
            f"None | Some(Value::Null) => {default_val}",
            "Some(Value::String(s)) => s.trim().to_ascii_lowercase()",
            "Some(_) => String::new()",
        ):
            if needle not in blk:
                errors.append(f"src/policy/eval.rs `{marker}` block missing `{needle}`")

fs_edit_blk = extract_brace_block(policy_rs, '"fs_edit" =>')
if (
    not fs_edit_blk
    or 'matches!(args.get("rollback_id"), None | Some(Value::Null))' not in fs_edit_blk
    or '.get("dry_run")' not in fs_edit_blk
    or '.and_then(|v| v.as_bool())' not in fs_edit_blk
):
    errors.append('src/policy/eval.rs `"fs_edit" =>` block must treat null rollback_id safely and require exact bool dry_run')

net_fetch_blk = extract_brace_block(policy_rs, "if !perms.allow_network_fetch")
if (
    not net_fetch_blk
    or ".map(|s| s.trim().to_ascii_lowercase())" not in net_fetch_blk
    or '== Some("fast_fetch")' not in net_fetch_blk
):
    errors.append("src/policy/eval.rs `if !perms.allow_network_fetch` block must enforce case-insensitive trimmed fast_fetch network fetch gate")

fs_list_blk = extract_brace_block(policy_rs, 'if tool == "fs_list"')
if not fs_list_blk or "if let Some(cur) = v.as_u64()" not in fs_list_blk:
    errors.append('src/policy/eval.rs `if tool == "fs_list"` block must preserve invalid non-u64 depth values')

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("all-5 fs_ops tools fail-fast param validation & fail-closed READ_ONLY policy parity verified")
PY
)"; then
  pass "75/75: fs_ops fail-fast parameter validation & policy parity ($FS_VALIDATION_OUT)"
else
  fail "75/75: fs_ops fail-fast parameter validation check failed"
fi

if DESKTOP_VALIDATION_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def strip_comments(src: str) -> str:
    out, i, n = [], 0, len(src)
    in_str, esc, block, raw_hashes = False, False, 0, None
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if block:
            if c == "/" and nxt == "*":
                block += 1; i += 2
            elif c == "*" and nxt == "/":
                block -= 1; i += 2
            else:
                if c == "\n":
                    out.append("\n")
                i += 1
            continue
        if raw_hashes is not None:
            out.append(c)
            if c == '"' and src[i + 1 : i + 1 + raw_hashes] == "#" * raw_hashes:
                out.append("#" * raw_hashes)
                i += 1 + raw_hashes
                raw_hashes = None
            else:
                i += 1
            continue
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            i += 1
            continue
        if c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and nxt == "*":
            block = 1; i += 2; continue
        if c == "r" and i + 1 < n and src[i + 1] in ('"', "#"):
            j = i + 1
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                raw_hashes = j - (i + 1)
                out.append(src[i : j + 1])
                i = j + 1
                continue
        if c == "'" and i + 2 < n:
            if src[i + 1] == "\\" and i + 3 < n and src[i + 3] == "'":
                out.append(src[i : i + 4]); i += 4; continue
            if src[i + 1] != "'" and src[i + 2] == "'":
                out.append(src[i : i + 3]); i += 3; continue
        if c == '"':
            in_str = True
        out.append(c); i += 1
    return "".join(out)

def extract_brace_block_at(src: str, idx: int) -> str:
    start = src.find("{", idx)
    if start < 0:
        return ""
    depth, i, n = 0, start, len(src)
    in_str, esc = False, False
    while i < n:
        c = src[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            i += 1
            continue
        if c == "'" and i + 2 < n:
            if src[i + 1] == "\\" and i + 3 < n and src[i + 3] == "'":
                i += 4; continue
            if src[i + 1] != "'" and src[i + 2] == "'":
                i += 3; continue
        if c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return src[start : i + 1]
        i += 1
    return ""

val_rs = strip_comments(pathlib.Path("src/desktop/validate.rs").read_text())
act_rs = strip_comments(pathlib.Path("src/desktop/actions.rs").read_text())
obs_rs = strip_comments(pathlib.Path("src/desktop/observe.rs").read_text())
pol_rs = strip_comments(pathlib.Path("src/policy/eval.rs").read_text())

errors = []

for fn_name in (
    "fn opt_bool(",
    "fn opt_bool_opt(",
    "fn opt_u64(",
    "fn opt_u64_opt(",
    "fn opt_str<",
    "fn opt_nonempty_str<",
    "fn req_nonempty_str<",
    "fn opt_object(",
    "fn opt_finite_number(",
    "fn opt_window_id(",
):
    if fn_name not in val_rs:
        errors.append(f"src/desktop/validate.rs missing `{fn_name}`")

for needle in (
    'validate::opt_bool(args, "confirm_destructive", false, "desktop_act")?',
    'validate::opt_str(args, "action", "desktop_act")?',
    'validate::opt_bool(step, "confirm_destructive", confirm, &ctx)?',
    'validate::opt_u64(step, "ms", 250, &ctx)?',
    'validate::opt_u64(&normalized, "ms", 250, "desktop_act")?',
    'validate::opt_str(args, "action", "desktop_clipboard")?',
    'validate::opt_bool(args, "include_text", true, "desktop_clipboard")?',
    'validate::opt_str(args, "text", "desktop_clipboard")?',
    'validate::opt_nonempty_str(args, "image_path", "desktop_clipboard")?',
    'validate::opt_nonempty_str(args, "file_path", "desktop_clipboard")?',
    'validate::req_nonempty_str(args, "op", "desktop_advanced")?',
    'validate::opt_object(args, "params", "desktop_advanced")?',
    'validate::opt_bool_opt(args, "confirm_destructive", "desktop_advanced")?',
    'validate::opt_bool_opt(&params, "confirm_destructive", "desktop_advanced")?',
    'validate::opt_str(&params, "script", "desktop_advanced")?',
    'validate::opt_str(&params, "code", "desktop_advanced")?',
    'validate::opt_str(&params, "command", "desktop_advanced")?',
):
    if needle not in act_rs:
        errors.append(f"src/desktop/actions.rs missing `{needle}`")

for needle in (
    "Some(Value::String(s)) => s.trim().to_ascii_lowercase()",
    'validate::opt_str(args, "filter", "desktop_observe")?',
    'validate::opt_u64(args, "limit", 50, "desktop_observe")?.min(10_000) as usize',
    'validate::opt_bool_opt(args, "on_screen_only", "desktop_observe")?',
    'validate::opt_u64_opt(args, "limit", "desktop_observe")?',
    ".map(|n| n.min(10_000) as usize)",
    'validate::opt_u64_opt(args, "pid", "desktop_observe")?',
    'validate::opt_window_id(args, "window_id", "desktop_observe")?',
    'validate::opt_finite_number(args, "timeout_ms", "desktop_observe")?',
    'validate::opt_bool_opt(args, "include_screenshot", "desktop_observe")?',
    'validate::opt_bool_opt(args, "include_accessibility_tree", "desktop_observe")?',
):
    if needle not in obs_rs:
        errors.append(f"src/desktop/observe.rs missing `{needle}`")

adv_sudo_ok = False
pos = 0
marker = 'if tool == "desktop_advanced"'
while True:
    idx = pol_rs.find(marker, pos)
    if idx < 0:
        break
    brace = pol_rs.find("{", idx)
    cond = pol_rs[idx:brace] if brace > idx else ""
    blk = extract_brace_block_at(pol_rs, idx)
    if (
        ".map(|s| s.trim().to_ascii_lowercase())" in cond
        and '== Some("run_script")' in cond
        and '["script", "code", "command"]' in blk
        and "contains_sudo_word" in blk
        and "!perms.allow_sudo || level == ToolLevel::Scoped" in blk
    ):
        adv_sudo_ok = True
        break
    pos = idx + len(marker)
if not adv_sudo_ok:
    errors.append('src/policy/eval.rs `if tool == "desktop_advanced"` run_script block must trim+lowercase op and enforce allow_sudo on script/code/command')

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("all-4 desktop tools fail-fast param validation & run_script sudo policy parity verified")
PY
)"; then
  pass "76/76: desktop tools fail-fast parameter validation & policy parity ($DESKTOP_VALIDATION_OUT)"
else
  fail "76/76: desktop tools fail-fast parameter validation check failed"
fi

# ── 77. MCP dispatch, system_info & prompts/get fail-fast validation (Beta 32) ─
if MCP_VALIDATION_OUT="$(python3 - <<'PY'
import pathlib, sys

mcp_rs = pathlib.Path("src/mcp.rs").read_text(encoding="utf-8")
prompts_rs = pathlib.Path("src/mcp/prompts.rs").read_text(encoding="utf-8")
mcp_tests = pathlib.Path("src/mcp_tests.rs").read_text(encoding="utf-8")

errors = []
for needle in (
    "const MAX_SYSTEM_INFO_SECTIONS: usize = 32;",
    "fn parse_system_info_sections(args: &Value) -> anyhow::Result<Option<Vec<String>>>",
    "let sections = parse_system_info_sections(args)?;",
    "fn extract_tool_call_name(params: &Value) -> Option<&str>",
    "let Some(name) = extract_tool_call_name(&params) else {",
    "fn negotiate_protocol_version(params: &Value) -> Result<&'static str, &'static str>",
    "\"initialize\" => match negotiate_protocol_version(&params) {",
    ".filter(|s| !s.trim().is_empty())",
):
    if needle not in mcp_rs:
        errors.append(f"src/mcp.rs missing `{needle}`")

for needle in (
    "fn opt_arg_str<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, String>",
    "argument '{key}' must be a string",
    "Invalid params: 'arguments' must be a JSON object",
    "prompts_get_rejects_blank_name_and_non_object_or_non_string_args",
):
    if needle not in prompts_rs:
        errors.append(f"src/mcp/prompts.rs missing `{needle}`")

for needle in (
    "fn system_info_sections_validation_rejects_bad_types_and_trims()",
    "fn jsonrpc_envelope_rejects_blank_method()",
    "fn tools_call_name_validation_rejects_whitespace_only()",
    "fn initialize_protocol_version_rejects_non_string()",
):
    if needle not in mcp_tests:
        errors.append(f"src/mcp_tests.rs missing `{needle}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("MCP envelope, initialize, tools/call, system_info & prompts/get fail-fast validation verified")
PY
)"; then
  pass "77/77: MCP dispatch, system_info & prompts/get fail-fast validation ($MCP_VALIDATION_OUT)"
else
  fail "77/77: MCP dispatch, system_info & prompts/get fail-fast validation check failed"
fi

# ── 78. Canonical preset parity, custom perm normalization & guard-test sudo parity (Beta 33) ─
if PRESET_GUARD_OUT="$(python3 - <<'PY'
import pathlib, sys

pol_mod = pathlib.Path("src/policy/mod.rs").read_text(encoding="utf-8")
pol_persist = pathlib.Path("src/policy/persist.rs").read_text(encoding="utf-8")
handlers = pathlib.Path("src/admin_ui/handlers.rs").read_text(encoding="utf-8")
route_tests = pathlib.Path("src/admin_ui/tests_routes.rs").read_text(encoding="utf-8")

errors = []
for needle in (
    "pub const KNOWN_PRESETS: &[&str] = &[",
    "\"browser-desktop\",",
    "pub fn is_known_preset(preset: &str) -> bool",
):
    if needle not in pol_mod:
        errors.append(f"src/policy/mod.rs missing `{needle}`")

for needle in (
    "let preset = preset.trim().to_ascii_lowercase();",
    "if !super::is_known_preset(&preset)",
    "perms.normalize_for_preset(&preset);",
):
    if needle not in pol_persist:
        errors.append(f"src/policy/persist.rs missing `{needle}`")

for needle in (
    "if value.trim().is_empty()",
    "crate::shell::contains_sudo_word(value)",
    "(!perms.allow_sudo || shell_level == ToolLevel::Scoped)",
    "if !crate::policy::is_known_preset(&preset)",
):
    if needle not in handlers:
        errors.append(f"src/admin_ui/handlers.rs missing `{needle}`")

for needle in (
    "async fn admin_preset_and_agent_creation_support_browser_desktop_and_normalize_custom_perms()",
    "async fn admin_guard_test_enforces_sudo_policy_and_rejects_empty_value()",
):
    if needle not in route_tests:
        errors.append(f"src/admin_ui/tests_routes.rs missing `{needle}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("canonical KNOWN_PRESETS (incl. browser-desktop), custom perms normalization & guard-test sudo parity verified")
PY
)"; then
  pass "78/78: canonical preset parity & admin guard-test sudo parity ($PRESET_GUARD_OUT)"
else
  fail "78/78: canonical preset parity & admin guard-test sudo parity check failed"
fi

# ── 79. Admin Policy PUT integrity, RFC 9110 If-Match & trailing-slash URL parity (Beta 34) ─
if POLICY_PUT_GUARD_OUT="$(python3 - <<'PY'
import pathlib, sys

pol_mod = pathlib.Path("src/policy/mod.rs").read_text(encoding="utf-8")
admin_mod = pathlib.Path("src/admin_ui/mod.rs").read_text(encoding="utf-8")
handlers = pathlib.Path("src/admin_ui/handlers.rs").read_text(encoding="utf-8")
update_tests = pathlib.Path("src/admin_ui/tests_routes_update.rs").read_text(encoding="utf-8")

errors = []
for needle in (
    "pub fn validate_for_save(",
    "fallback_primary_path: Option<&str>",
    "fn is_valid_secret_path(path: &str) -> bool",
    "path.contains(\"//\")",
    "id.eq_ignore_ascii_case(\"primary\")",
    "duplicate agent id",
    "duplicate secret_path",
):
    if needle not in pol_mod:
        errors.append(f"src/policy/mod.rs missing `{needle}`")

for needle in (
    "fn parse_if_match_revision(headers: &HeaderMap) -> Option<String>",
    "cfg.validate_for_save(Some(&self.state.secret_path))",
    "self.base_url.trim_end_matches('/')",
):
    if needle not in admin_mod:
        errors.append(f"src/admin_ui/mod.rs missing `{needle}`")

for needle in (
    "base_url.trim_end_matches('/')",
    "local.trim_end_matches('/')",
):
    if needle not in handlers:
        errors.append(f"src/admin_ui/handlers.rs missing `{needle}`")

for needle in (
    "async fn admin_policy_put_rejects_invalid_agents_and_reserved_secret_paths()",
    "async fn admin_policy_put_if_match_accepts_weak_etag_whitespace_and_wildcard()",
    "async fn admin_agent_urls_strip_trailing_slash_from_base_url()",
):
    if needle not in update_tests:
        errors.append(f"src/admin_ui/tests_routes_update.rs missing `{needle}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("Admin Policy PUT integrity, RFC 9110 If-Match & trailing-slash URL parity verified")
PY
)"; then
  pass "79/79: admin policy PUT integrity, If-Match & trailing-slash URL parity ($POLICY_PUT_GUARD_OUT)"
else
  fail "79/79: admin policy PUT integrity, If-Match & trailing-slash URL parity check failed"
fi

# ── 80. Admin primary/global case-insensitive parity, state base_url & monitor bounds (Beta 35) ─
if ADMIN_PARITY_80_OUT="$(python3 - <<'PY'
import pathlib, sys

admin_mod = pathlib.Path("src/admin_ui/mod.rs").read_text(encoding="utf-8")
handlers = pathlib.Path("src/admin_ui/handlers.rs").read_text(encoding="utf-8")
persist = pathlib.Path("src/policy/persist.rs").read_text(encoding="utf-8")
parity_tests = pathlib.Path("src/admin_ui/tests_routes_parity.rs").read_text(encoding="utf-8")

errors = []
if admin_mod.count('agent_id.eq_ignore_ascii_case("primary")') < 3:
    errors.append("src/admin_ui/mod.rs must check agent_id.eq_ignore_ascii_case(\"primary\") across rotate/patch/delete")
if '"base_url": self.base_url.trim_end_matches(\'/\'),' not in admin_mod:
    errors.append("src/admin_ui/mod.rs handle_state missing base_url.trim_end_matches('/')")

for needle in (
    't.eq_ignore_ascii_case("primary") || t.eq_ignore_ascii_case("global")',
    'target_raw.eq_ignore_ascii_case("primary")',
    'target_raw.eq_ignore_ascii_case("global")',
):
    if needle not in handlers:
        errors.append(f"src/admin_ui/handlers.rs missing `{needle}`")

if "!(320..=7680).contains(&mon_width) || !(240..=4320).contains(&mon_height)" not in persist:
    errors.append("src/policy/persist.rs missing monitor dimension bounds (320..=7680 x 240..=4320)")

for needle in (
    "async fn admin_primary_global_targets_are_case_insensitive()",
    "async fn admin_state_strips_trailing_slash_from_base_url()",
    "async fn admin_agent_create_rejects_out_of_range_monitor_dimensions()",
):
    if needle not in parity_tests:
        errors.append(f"src/admin_ui/tests_routes_parity.rs missing `{needle}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("Admin primary/global case-insensitive parity, state base_url & monitor bounds verified")
PY
)"; then
  pass "80/80: admin primary/global parity, state base_url & monitor bounds ($ADMIN_PARITY_80_OUT)"
else
  fail "80/80: admin primary/global parity, state base_url & monitor bounds check failed"
fi

# ── 81. Public base URL scheme/port/query hardening & CLI --init preset/name parity (Beta 36) ─
if URL_INIT_81_OUT="$(python3 - <<'PY'
import pathlib, sys

tunnel = pathlib.Path("src/admin_ui/tunnel.rs").read_text(encoding="utf-8")
cli_init = pathlib.Path("src/cli_init.rs").read_text(encoding="utf-8")

errors = []
for needle in (
    "let scheme_lc = scheme.to_ascii_lowercase();",
    "normalized.contains('?') || normalized.contains('#') || normalized.contains('\\\\')",
    "\"%2e\" | \"%2e%2e\"",
    "p.chars().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0)",
    "fn normalize_public_base_url_lowercases_scheme_and_rejects_bad_ports_query_fragment()",
):
    if needle not in tunnel:
        errors.append(f"src/admin_ui/tunnel.rs missing `{needle}`")

for needle in (
    '"screen" => Ok("screen".to_string()),',
    "pub fn normalize_agent_name(",
    "trimmed.chars().count() > 128",
    "fn parse_init_args_supports_screen_preset_and_rejects_oversized_name()",
):
    if needle not in cli_init:
        errors.append(f"src/cli_init.rs missing `{needle}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("Public base URL scheme/port/query hardening & CLI --init preset/name parity verified")
PY
)"; then
  pass "81/81: public base URL hardening & CLI --init preset/name parity ($URL_INIT_81_OUT)"
else
  fail "81/81: public base URL hardening & CLI --init preset/name parity check failed"
fi

# ── 82. SSRF userinfo/port-0/internal-host hardening & policy validate_for_save parity (Beta 37) ─
if SSRF_POLICY_82_OUT="$(python3 - <<'PY'
import pathlib, sys

net_guard = pathlib.Path("src/net_guard.rs").read_text(encoding="utf-8")
policy_mod = pathlib.Path("src/policy/mod.rs").read_text(encoding="utf-8")

errors = []
for needle in (
    "pub fn is_blocked_hostname(",
    "!parsed.username().is_empty() || parsed.password().is_some()",
    "parsed.port() == Some(0)",
    "is_6to4_relay",
    "is_discard",
    "is_benchmark_v6",
    "async fn blocks_userinfo_port_zero_internal_hosts_and_reserved_ranges()",
):
    if needle not in net_guard:
        errors.append(f"src/net_guard.rs missing `{needle}`")

for needle in (
    "if self.listen_port == Some(0)",
    "crate::admin_ui::normalize_public_base_url(raw_url)",
    "!(320..=7680).contains(&mon_w) || !(240..=4320).contains(&mon_h)",
    "fn validate_for_save_rejects_zero_port_bad_public_url_and_bad_monitor_bounds()",
):
    if needle not in policy_mod:
        errors.append(f"src/policy/mod.rs missing `{needle}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("SSRF userinfo/port-0/internal-host hardening & policy validate_for_save parity verified")
PY
)"; then
  pass "82/82: SSRF hardening & policy validate_for_save parity ($SSRF_POLICY_82_OUT)"
else
  fail "82/82: SSRF hardening & policy validate_for_save parity check failed"
fi

# ── 83. Secret path/capability URL hardening & doctor semantic policy validation (Beta 38) ────
if SECRET_DOC_83_OUT="$(python3 - <<'PY'
import pathlib, sys

secret_io = pathlib.Path("src/secret_io.rs").read_text(encoding="utf-8")
doctor_checks = pathlib.Path("src/cli_doctor_checks.rs").read_text(encoding="utf-8")
doctor_tests = pathlib.Path("src/cli_doctor_tests.rs").read_text(encoding="utf-8")

errors = []
for needle in (
    "crate::policy::is_valid_secret_path(&candidate)",
    "rest_after_scheme.contains(\"//\")",
    "crate::admin_ui::normalize_public_base_url(raw_base)",
    "crate::policy::is_valid_secret_path(&seg_path)",
    "fn normalize_secret_path_and_split_capability_url_reject_unsafe_inputs()",
):
    if needle not in secret_io:
        errors.append(f"src/secret_io.rs missing `{needle}`")

for needle in (
    "cfg.validate_for_save(None)",
    "redact_secret_paths_in_error(&err, &cfg)",
    "DoctorStatus::Fail",
):
    if needle not in doctor_checks:
        errors.append(f"src/cli_doctor_checks.rs missing `{needle}`")

if "fn doctor_policy_check_fails_on_semantic_policy_validation_errors()" not in doctor_tests:
    errors.append("src/cli_doctor_tests.rs missing `doctor_policy_check_fails_on_semantic_policy_validation_errors`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("Secret path/capability URL hardening & doctor semantic policy validation verified")
PY
)"; then
  pass "83/83: secret_io hardening & doctor semantic policy validation ($SECRET_DOC_83_OUT)"
else
  fail "83/83: secret_io hardening & doctor semantic policy validation check failed"
fi

# ── 84. TOML array-of-tables boundary & control-char injection hardening (Beta 39) ────
if TOML_HARDEN_84_OUT="$(python3 - <<'PY'
import pathlib, sys

toml_mod = pathlib.Path("src/cli_mcp_toml.rs").read_text(encoding="utf-8")
write_tests = pathlib.Path("src/cli_mcp_write_tests.rs").read_text(encoding="utf-8")

errors = []
for needle in (
    "fn find_closing_double_bracket(",
    "fn is_toml_table_boundary(",
    "is_toml_table_boundary(line)",
    "c.is_whitespace() || c.is_control()",
    "server_name.chars().any(char::is_control)",
):
    if needle not in toml_mod:
        errors.append(f"src/cli_mcp_toml.rs missing `{needle}`")

if "fn codex_toml_preserves_array_of_tables_and_rejects_control_char_injection()" not in write_tests:
    errors.append("src/cli_mcp_write_tests.rs missing `codex_toml_preserves_array_of_tables_and_rejects_control_char_injection`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("TOML [[array_of_tables]] boundary & control-char injection hardening verified")
PY
)"; then
  pass "84/84: TOML array-of-tables boundary & control-char injection hardening ($TOML_HARDEN_84_OUT)"
else
  fail "84/84: TOML array-of-tables boundary & control-char injection hardening check failed"
fi

# ── 85. TOML single-bracket quoted header & symmetric entrypoint validation (Beta 40) ────
if TOML_HARDEN_85_OUT="$(python3 - <<'PY'
import pathlib, sys

toml_mod = pathlib.Path("src/cli_mcp_toml.rs").read_text(encoding="utf-8")
write_tests = pathlib.Path("src/cli_mcp_write_tests.rs").read_text(encoding="utf-8")

errors = []
for needle in (
    "fn find_closing_bracket(",
    "fn find_closing_single_bracket(",
    "fn validate_toml_server_name(",
    "if inner.is_empty()",
    "!server_name.contains('\\'')",
):
    if needle not in toml_mod:
        errors.append(f"src/cli_mcp_toml.rs missing `{needle}`")

if toml_mod.count("validate_toml_server_name(server_name)?") < 3:
    errors.append("src/cli_mcp_toml.rs must call validate_toml_server_name across merge, remove, and inspect")

if "fn codex_toml_handles_quoted_single_bracket_headers_and_validates_all_entrypoints()" not in write_tests:
    errors.append("src/cli_mcp_write_tests.rs missing `codex_toml_handles_quoted_single_bracket_headers_and_validates_all_entrypoints`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("TOML single-bracket quoted header & symmetric entrypoint validation verified")
PY
)"; then
  pass "85/85: TOML single-bracket quoted header & symmetric validation ($TOML_HARDEN_85_OUT)"
else
  fail "85/85: TOML single-bracket quoted header & symmetric validation check failed"
fi

# ── 86. Confirm Gate lockout parity for browser_tabs, desktop_clipboard & batch (Beta 41) ────
if CONFIRM_LOCK_86_OUT="$(python3 - <<'PY'
import pathlib, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
confirm_tests = (
    pathlib.Path("src/confirm_gate_tests.rs").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("src/confirm_gate_wrapper_tests.rs").read_text(encoding="utf-8")
)

errors = []
for needle in (
    "fn is_read_only_action_or_default(",
    "Some(_) => false,",
    "let tool_norm = tool.trim().to_ascii_lowercase();",
    "\"browser_tabs\" => !is_read_only_action_or_default(args, \"list\")",
    "\"desktop_clipboard\" => !is_read_only_action_or_default(args, \"read\")",
    "\"batch\" => {",
    "if sub_tool.eq_ignore_ascii_case(\"batch\") {",
    "is_locked_during_confirm_gate(sub_tool, sub_args, _level)",
):
    if needle not in confirm_gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

if "fn confirm_gate_locks_mutating_browser_tabs_clipboard_and_batch_fail_closed()" not in confirm_tests:
    errors.append("src/confirm_gate_tests.rs missing `confirm_gate_locks_mutating_browser_tabs_clipboard_and_batch_fail_closed`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("Confirm Gate lockout parity for browser_tabs, desktop_clipboard & batch verified")
PY
)"; then
  pass "86/86: Confirm Gate lockout parity for browser_tabs, desktop_clipboard & batch ($CONFIRM_LOCK_86_OUT)"
else
  fail "86/86: Confirm Gate lockout parity check failed"
fi

# ── 87. Recursive wrapped-shell & eval classification in Confirm Gate (Beta 42) ────
if WRAP_SHELL_87_OUT="$(python3 - <<'PY'
import pathlib, sys

classifier = (
    pathlib.Path("src/confirm_gate_classifier.rs").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
)
confirm_tests = (
    pathlib.Path("src/confirm_gate_tests.rs").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("src/confirm_gate_wrapper_tests.rs").read_text(encoding="utf-8")
)

errors = []
for needle in (
    "fn extract_wrapped_shell_payloads(",
    "let mut saw_c = false;",
    "ch == 'o' || ch == 'O'",
    "let mut takes_next = false;",
    "--init-command",
    "fn is_high_risk_shell_command_depth(",
    "if depth > MAX_SHELL_SUBSTITUTION_DEPTH {",
    "let segments = match split_shell_segments_depth(cmd, depth)",
    "extract_wrapped_shell_payloads(&base, args)",
    "is_high_risk_shell_command_depth(&wrapped, depth + 1)",
    "let tool_norm = tool.trim().to_ascii_lowercase();",
):
    if needle not in classifier:
        errors.append(f"src/confirm_gate_classifier.rs missing `{needle}`")

if "fn classifies_wrapped_shell_and_eval_commands_recursively()" not in confirm_tests:
    errors.append("src/confirm_gate_tests.rs missing `classifies_wrapped_shell_and_eval_commands_recursively`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("Recursive wrapped-shell & eval classification verified")
PY
)"; then
  pass "87/87: Recursive wrapped-shell & eval classification ($WRAP_SHELL_87_OUT)"
else
  fail "87/87: Recursive wrapped-shell & eval classification check failed"
fi

# ── 88. Top-level batch Confirm Gate lockout enforcement in MCP dispatch (Beta 43) ─
if BATCH_GATE_88_OUT="$(python3 - <<'PY'
import pathlib, sys

mcp_src = pathlib.Path("src/mcp.rs").read_text(encoding="utf-8")
main_tests = pathlib.Path("src/main_tests.rs").read_text(encoding="utf-8")

errors = []
batch_idx = mcp_src.find('if name == "batch"')
handle_idx = mcp_src.find("handle_batch(", batch_idx) if batch_idx != -1 else -1
if batch_idx == -1 or handle_idx == -1:
    errors.append("src/mcp.rs missing `if name == \"batch\"` or `handle_batch(`")
else:
    batch_head = mcp_src[batch_idx:handle_idx]
    for needle in (
        "crate::confirm_gate::enforce_dispatch_gate(",
        'perms.level_for("batch")',
        '"batch"',
        "&batch_args",
    ):
        if needle not in batch_head:
            errors.append(f"src/mcp.rs batch dispatch missing `{needle}` before handle_batch")

if "async fn batch_tools_call_enforces_top_level_confirm_gate_lockout()" not in main_tests:
    errors.append("src/main_tests.rs missing `batch_tools_call_enforces_top_level_confirm_gate_lockout`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("Top-level batch Confirm Gate lockout wiring verified")
PY
)"; then
  pass "88/88: Top-level batch Confirm Gate lockout enforcement ($BATCH_GATE_88_OUT)"
else
  fail "88/88: Top-level batch Confirm Gate lockout enforcement check failed"
fi

# ── 89. Recursive xargs & find -exec/-execdir/-ok/-okdir classification (Beta 44) ─
if XARGS_FIND_89_OUT="$(python3 - <<'PY'
import pathlib, sys

classifier = (
    pathlib.Path("src/confirm_gate_classifier.rs").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("src/confirm_gate_shell_helpers.rs").read_text(encoding="utf-8")
)
confirm_tests = (
    pathlib.Path("src/confirm_gate_tests.rs").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("src/confirm_gate_wrapper_tests.rs").read_text(encoding="utf-8")
)

errors = []
for needle in (
    "fn quote_shell_argv(",
    '"xargs" =>',
    '"find" =>',
    '"-exec" | "-execdir" | "-ok" | "-okdir"',
    "quote_shell_argv(&args[i..])",
    "quote_shell_argv(&args[start..j])",
):
    if needle not in classifier:
        errors.append(f"src/confirm_gate_classifier.rs missing `{needle}`")

if "fn classifies_xargs_and_find_exec_commands_recursively()" not in confirm_tests:
    errors.append("src/confirm_gate_tests.rs missing `classifies_xargs_and_find_exec_commands_recursively`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("Recursive xargs & find -exec classification verified")
PY
)"; then
  pass "89/89: Recursive xargs & find -exec classification ($XARGS_FIND_89_OUT)"
else
  fail "89/89: Recursive xargs & find -exec classification check failed"
fi

# ── 90. find -delete, strict {} + termination & GNU xargs long-option prefixes (Beta 45) ─
if FIND_XARGS_90_OUT="$(python3 - <<'PY'
import pathlib, sys

classifier = (
    pathlib.Path("src/confirm_gate_classifier.rs").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
)
confirm_tests = (
    pathlib.Path("src/confirm_gate_tests.rs").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("src/confirm_gate_wrapper_tests.rs").read_text(encoding="utf-8")
)

errors = []
for needle in (
    "fn xargs_long_opt_takes_value(",
    "fn find_primary_arity(",
    "fn find_exec_clause_end(",
    "fn find_has_delete_primary(",
    'if cmd == "find" && super::wrappers::find_has_delete_primary(args)',
    'allows_plus && tok == "+" && j > start && args[j - 1] == "{}"',
):
    if needle not in classifier:
        errors.append(f"src/confirm_gate_classifier.rs missing `{needle}`")

if "fn classifies_find_delete_strict_plus_and_xargs_long_prefixes()" not in confirm_tests:
    errors.append("src/confirm_gate_tests.rs missing `classifies_find_delete_strict_plus_and_xargs_long_prefixes`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("find -delete, strict {} + termination & GNU xargs long-option prefixes verified")
PY
)"; then
  pass "90/90: find -delete, strict {} + termination & GNU xargs prefixes ($FIND_XARGS_90_OUT)"
else
  fail "90/90: find -delete, strict {} + termination & GNU xargs prefixes check failed"
fi

# ── 91. Modular confirm_gate_wrappers + find `--` & strict `-newerXY` hardening (Beta 46) ─
if FIND_MOD_91_OUT="$(python3 - <<'PY'
import pathlib, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
classifier_lines = pathlib.Path("src/confirm_gate_classifier.rs").read_text(encoding="utf-8").splitlines()
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
confirm_tests = (
    pathlib.Path("src/confirm_gate_tests.rs").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("src/confirm_gate_wrapper_tests.rs").read_text(encoding="utf-8")
)

errors = []
if '#[path = "confirm_gate_wrappers.rs"]' not in confirm_gate:
    errors.append('src/confirm_gate.rs missing `#[path = "confirm_gate_wrappers.rs"]`')
if len(classifier_lines) > 800:
    errors.append(f"src/confirm_gate_classifier.rs exceeded 800 LOC modular ceiling ({len(classifier_lines)} LOC)")
for needle in (
    "fn find_skip_leading_options(",
    "fn is_valid_newer_xy(",
    "matches!(bytes[0], b'a' | b'B' | b'c' | b'm')",
    "matches!(bytes[1], b'a' | b'B' | b'c' | b'm' | b't')",
    'if tok == "--" {',
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")
if "fn classifies_find_leading_options_strict_newerxy_and_edge_cases()" not in confirm_tests:
    errors.append("src/confirm_gate_tests.rs missing `classifies_find_leading_options_strict_newerxy_and_edge_cases`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"confirm_gate_wrappers split ({len(classifier_lines)}L classifier), find -- & strict -newerXY verified")
PY
)"; then
  pass "91/91: Modular confirm_gate_wrappers, find -- & strict -newerXY ($FIND_MOD_91_OUT)"
else
  fail "91/91: Modular confirm_gate_wrappers, find -- & strict -newerXY check failed"
fi

# ── 92. Recursive env -S/--split-string, su -c, and script -c wrapper classification (Beta 47) ─
if ENV_SU_SCRIPT_92_OUT="$(python3 - <<'PY'
import pathlib, sys

classifier = pathlib.Path("src/confirm_gate_classifier.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
confirm_tests = (
    pathlib.Path("src/confirm_gate_tests.rs").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("src/confirm_gate_wrapper_tests.rs").read_text(encoding="utf-8")
)

errors = []
if '"env" if super::wrappers::env_has_split_string(&seg[idx + 1..]) =>' not in classifier:
    errors.append("src/confirm_gate_classifier.rs missing env_has_split_string routing in unwrap_command_segment")
for needle in (
    "pub(super) fn env_has_split_string(",
    "fn find_env_split_string(",
    "fn decode_env_split_string(",
    "fn extract_env_split_string_payloads(",
    "fn extract_flag_c_wrapper_payloads(",
    '"env" =>',
    '"su" =>',
    '"script" =>',
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")
if "fn classifies_env_split_string_su_and_script_wrappers_recursively()" not in confirm_tests:
    errors.append("src/confirm_gate_tests.rs missing `classifies_env_split_string_su_and_script_wrappers_recursively`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("Recursive env -S, su -c & script -c wrapper classification verified")
PY
)"; then
  pass "92/92: Recursive env -S, su -c & script -c classification ($ENV_SU_SCRIPT_92_OUT)"
else
  fail "92/92: Recursive env -S, su -c & script -c classification check failed"
fi

# ── 93. Modular confirm_gate_wrapper_tests + watch & env -S escape hardening (Beta 48) ─
if WATCH_ENV_93_OUT="$(python3 - <<'PY'
import pathlib, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = (
    pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("src/confirm_gate_exec_wrappers.rs").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("src/confirm_gate_exec_wrappers_ext.rs").read_text(encoding="utf-8")
)
core_test_lines = pathlib.Path("src/confirm_gate_tests.rs").read_text(encoding="utf-8").splitlines()
wrapper_tests_path = pathlib.Path("src/confirm_gate_wrapper_tests.rs")
wrapper_test_lines = wrapper_tests_path.read_text(encoding="utf-8").splitlines() if wrapper_tests_path.exists() else []
wrapper_tests = "\n".join(wrapper_test_lines)

errors = []
if '#[path = "confirm_gate_wrapper_tests.rs"]' not in confirm_gate:
    errors.append('src/confirm_gate.rs missing `#[path = "confirm_gate_wrapper_tests.rs"]`')
if len(core_test_lines) > 800:
    errors.append(f"src/confirm_gate_tests.rs exceeded 800 LOC modular ceiling ({len(core_test_lines)} LOC)")
if len(wrapper_test_lines) > 800:
    errors.append(f"src/confirm_gate_wrapper_tests.rs exceeded 800 LOC modular ceiling ({len(wrapper_test_lines)} LOC)")
for needle in (
    "fn extract_watch_payloads(",
    '"watch" =>',
    "let mut in_double = false;",
):
    if needle not in wrappers:
        errors.append(f"confirm_gate wrapper modules missing `{needle}`")
if "fn classifies_watch_and_env_split_string_escape_edge_cases()" not in wrapper_tests:
    errors.append("src/confirm_gate_wrapper_tests.rs missing `classifies_watch_and_env_split_string_escape_edge_cases`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"confirm_gate_wrapper_tests split ({len(core_test_lines)}L core / {len(wrapper_test_lines)}L wrapper), watch & env -S escapes verified")
PY
)"; then
  pass "93/93: Modular confirm_gate_wrapper_tests, watch & env -S escapes ($WATCH_ENV_93_OUT)"
else
  fail "93/93: Modular confirm_gate_wrapper_tests, watch & env -S escapes check failed"
fi

# ── 94. GNU watch abbreviations, POSIX \<newline> & setsid/stdbuf/ionice/flock/runuser (Beta 49) ─
if EXEC_WRAPPERS_94_OUT="$(python3 - <<'PY'
import pathlib, sys

classifier = pathlib.Path("src/confirm_gate_classifier.rs").read_text(encoding="utf-8")
wrappers = (
    pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("src/confirm_gate_exec_wrappers.rs").read_text(encoding="utf-8")
    + "\n"
    + pathlib.Path("src/confirm_gate_exec_wrappers_ext.rs").read_text(encoding="utf-8")
)
wrapper_tests_path = pathlib.Path("src/confirm_gate_wrapper_tests.rs")

errors = []
if not wrapper_tests_path.exists():
    errors.append("src/confirm_gate_wrapper_tests.rs is missing")
    wrapper_tests = ""
else:
    wrapper_tests = wrapper_tests_path.read_text(encoding="utf-8")

for needle in (
    "Some('$' | '`' | '\"' | '\\\\' | '\\n')",
    "pub(super) fn short_flag_takes_next(",
    "pub(super) fn match_long_opt<",
    '"setsid"',
    '"stdbuf"',
    '"ionice"',
):
    if needle not in classifier:
        errors.append(f"src/confirm_gate_classifier.rs missing `{needle}`")

for needle in (
    "fn watch_long_opt_kind(",
    "fn flock_long_opt_kind(",
    "fn runuser_long_opt_kind(",
    "fn extract_flock_payloads(",
    "fn extract_runuser_payloads(",
    '"flock" =>',
    '"runuser" =>',
):
    if needle not in wrappers:
        errors.append(f"confirm_gate wrapper modules missing `{needle}`")

if "fn classifies_watch_abbrevs_env_double_quotes_and_exec_wrappers()" not in wrapper_tests:
    errors.append("src/confirm_gate_wrapper_tests.rs missing `classifies_watch_abbrevs_env_double_quotes_and_exec_wrappers`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("POSIX \\<newline>, GNU watch abbrevs & setsid/stdbuf/ionice/flock/runuser wrappers verified")
PY
)"; then
  pass "94/94: GNU watch abbrevs, POSIX \\<newline> & setsid/stdbuf/ionice/flock/runuser ($EXEC_WRAPPERS_94_OUT)"
else
  fail "94/94: GNU watch abbrevs, POSIX \\<newline> & exec wrapper classification check failed"
fi

# ── 95. Modular confirm_gate_exec_wrappers + chroot/taskset/chrt/unshare/nsenter & flock v2 (Beta 50) ─
if EXEC_WRAPPERS_95_OUT="$(python3 - <<'PY'
import pathlib, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
classifier = pathlib.Path("src/confirm_gate_classifier.rs").read_text(encoding="utf-8")
wrappers_lines = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8").splitlines()
exec_wrappers_path = pathlib.Path("src/confirm_gate_exec_wrappers.rs")
exec_tests_path = pathlib.Path("src/confirm_gate_exec_wrapper_tests.rs")

errors = []
if '#[path = "confirm_gate_exec_wrappers.rs"]' not in confirm_gate:
    errors.append('src/confirm_gate.rs missing `#[path = "confirm_gate_exec_wrappers.rs"]`')
if '#[path = "confirm_gate_exec_wrapper_tests.rs"]' not in confirm_gate:
    errors.append('src/confirm_gate.rs missing `#[path = "confirm_gate_exec_wrapper_tests.rs"]`')
if len(wrappers_lines) > 800:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 800 LOC modular ceiling ({len(wrappers_lines)} LOC)")

exec_wrappers = exec_wrappers_path.read_text(encoding="utf-8") if exec_wrappers_path.exists() else ""
exec_wrapper_lines = exec_wrappers.splitlines()
if not exec_wrappers_path.exists():
    errors.append("src/confirm_gate_exec_wrappers.rs is missing")
elif len(exec_wrapper_lines) > 800:
    errors.append(f"src/confirm_gate_exec_wrappers.rs exceeded 800 LOC modular ceiling ({len(exec_wrapper_lines)} LOC)")

exec_tests = exec_tests_path.read_text(encoding="utf-8") if exec_tests_path.exists() else ""
if not exec_tests_path.exists():
    errors.append("src/confirm_gate_exec_wrapper_tests.rs is missing")
elif len(exec_tests.splitlines()) > 800:
    errors.append(f"src/confirm_gate_exec_wrapper_tests.rs exceeded 800 LOC modular ceiling ({len(exec_tests.splitlines())} LOC)")

for needle in ('"unshare"', '"nsenter"', "exec_wrapper_flag_takes_value("):
    if needle not in classifier:
        errors.append(f"src/confirm_gate_classifier.rs missing `{needle}`")

for needle in (
    "pub(super) fn exec_wrapper_flag_takes_value(",
    "UNSHARE_LONG_OPTS",
    "NSENTER_LONG_OPTS",
    "FlockLongOptKind::Fd",
    "enum TasksetLongOptKind",
    "fn extract_chroot_payloads(",
    "fn extract_taskset_payloads(",
    "fn extract_chrt_payloads(",
    '"--net-socket"',
    '"--load-interp"',
    '"--clamp-min"',
    '"--fd"',
    '"--start"',
    '"--length"',
    '"--fcntl"',
):
    if needle not in exec_wrappers:
        errors.append(f"src/confirm_gate_exec_wrappers.rs missing `{needle}`")

if "fn classifies_chroot_taskset_chrt_unshare_nsenter_and_flock_v2()" not in exec_tests:
    errors.append("src/confirm_gate_exec_wrapper_tests.rs missing `classifies_chroot_taskset_chrt_unshare_nsenter_and_flock_v2`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"confirm_gate_exec_wrappers split ({len(wrappers_lines)}L wrappers / {len(exec_wrapper_lines)}L exec_wrappers), chroot/taskset/chrt/unshare/nsenter verified")
PY
)"; then
  pass "95/95: Modular confirm_gate_exec_wrappers & chroot/taskset/chrt/unshare/nsenter ($EXEC_WRAPPERS_95_OUT)"
else
  fail "95/95: Modular confirm_gate_exec_wrappers & chroot/taskset/chrt/unshare/nsenter check failed"
fi

# Guardrail 96: GNU time flag hardening + util-linux prlimit/setpriv/setarch/linux32/linux64/uname26 wrappers
if EXEC_WRAPPERS_96_OUT="$(python3 - <<'PY'
import pathlib, sys

classifier = pathlib.Path("src/confirm_gate_classifier.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers = pathlib.Path("src/confirm_gate_exec_wrappers.rs").read_text(encoding="utf-8")
exec_tests = pathlib.Path("src/confirm_gate_exec_wrapper_tests.rs").read_text(encoding="utf-8")

errors = []
for name, text in (
    ("src/confirm_gate_classifier.rs", classifier),
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers.rs", exec_wrappers),
    ("src/confirm_gate_exec_wrapper_tests.rs", exec_tests),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC ceiling ({loc} LOC)")

for needle in ('"prlimit"', '"setpriv"'):
    if needle not in classifier:
        errors.append(f"src/confirm_gate_classifier.rs missing `{needle}`")

for needle in (
    '"setarch"',
    '"linux32" | "linux64" | "uname26"',
    "extract_setarch_payloads(args, true, &mut payloads)",
    "extract_setarch_payloads(args, false, &mut payloads)",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "TIME_LONG_OPTS",
    "PRLIMIT_LONG_OPTS",
    "SETPRIV_LONG_OPTS",
    "SETARCH_LONG_OPTS",
    "fn extract_setarch_payloads(",
    "fn is_setarch_arch_name(",
    '"--landlock-access"',
    '"--ptracer"',
    '"--seccomp-filter"',
    '"--list-caps"',
    "SetarchLongOptKind::TakesValue",
    '"--nofile"',
    '"--addr-no-randomize"',
):
    if needle not in exec_wrappers:
        errors.append(f"src/confirm_gate_exec_wrappers.rs missing `{needle}`")

if "fn beta51_time_prlimit_setpriv_setarch_wrappers_classified()" not in exec_tests:
    errors.append("src/confirm_gate_exec_wrapper_tests.rs missing `beta51_time_prlimit_setpriv_setarch_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"time/prlimit/setpriv/setarch/linux32/linux64/uname26 hardened ({len(exec_wrappers.splitlines())}/800L exec_wrappers)")
PY
)"; then
  pass "96/96: GNU time & util-linux prlimit/setpriv/setarch wrappers ($EXEC_WRAPPERS_96_OUT)"
else
  fail "96/96: GNU time & util-linux prlimit/setpriv/setarch wrappers check failed"
fi

# Guardrail 97: Modular confirm_gate_exec_wrappers_ext split + strace/systemd-run/busybox wrappers (Beta 52)
if EXEC_WRAPPERS_97_OUT="$(python3 - <<'PY'
import pathlib, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers = pathlib.Path("src/confirm_gate_exec_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_ext_path = pathlib.Path("src/confirm_gate_exec_wrappers_ext.rs")
exec_tests = pathlib.Path("src/confirm_gate_exec_wrapper_tests.rs").read_text(encoding="utf-8")

errors = []
if '#[path = "confirm_gate_exec_wrappers_ext.rs"]' not in confirm_gate:
    errors.append('src/confirm_gate.rs missing `#[path = "confirm_gate_exec_wrappers_ext.rs"]`')
if not exec_wrappers_ext_path.exists():
    errors.append("src/confirm_gate_exec_wrappers_ext.rs is missing")
    exec_wrappers_ext = ""
else:
    exec_wrappers_ext = exec_wrappers_ext_path.read_text(encoding="utf-8")

for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers.rs", exec_wrappers),
    ("src/confirm_gate_exec_wrappers_ext.rs", exec_wrappers_ext),
    ("src/confirm_gate_exec_wrapper_tests.rs", exec_tests),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    '"strace" =>',
    '"systemd-run" =>',
    '"busybox" =>',
    "super::exec_wrappers_ext::extract_strace_payloads(",
    "super::exec_wrappers_ext::extract_systemd_run_payloads(",
    "super::exec_wrappers_ext::extract_busybox_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn push_pipe_payload(",
    "PosixWrapperLongOptKind::OutputPipe",
    "fn scan_posix_wrapper_payloads(",
    "fn extract_strace_payloads(",
    "fn extract_systemd_run_payloads(",
    "fn extract_busybox_payloads(",
    "STRACE_LONG_OPTS",
    "SYSTEMD_RUN_LONG_OPTS",
    '"--attach"',
    '"--decode-pids"',
    '"--on-active"',
    '"--working-directory"',
    '"--background"',
    '"--job-mode"',
    '"--root-directory"',
):
    if needle not in exec_wrappers_ext:
        errors.append(f"src/confirm_gate_exec_wrappers_ext.rs missing `{needle}`")

if "fn beta52_strace_systemd_run_and_busybox_wrappers_classified()" not in exec_tests:
    errors.append("src/confirm_gate_exec_wrapper_tests.rs missing `beta52_strace_systemd_run_and_busybox_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"confirm_gate_exec_wrappers split ({len(exec_wrappers.splitlines())}/800L core / "
    f"{len(exec_wrappers_ext.splitlines())}/800L ext) + strace/systemd-run/busybox verified"
)
PY
)"; then
  pass "97/97: Modular confirm_gate_exec_wrappers_ext & strace/systemd-run/busybox wrappers ($EXEC_WRAPPERS_97_OUT)"
else
  fail "97/97: Modular confirm_gate_exec_wrappers_ext & strace/systemd-run/busybox wrappers check failed"
fi

# 98. Beta 53: systemd-inhibit, aa-exec & fakeroot wrapper hardening + 800 LOC ceiling
if EXEC_WRAPPERS_98_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_ext = pathlib.Path("src/confirm_gate_exec_wrappers_ext.rs").read_text(encoding="utf-8")
exec_tests = pathlib.Path("src/confirm_gate_exec_wrapper_tests.rs").read_text(encoding="utf-8")

errors = []
for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_ext.rs", exec_wrappers_ext),
    ("src/confirm_gate_exec_wrapper_tests.rs", exec_tests),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    '"systemd-inhibit" =>',
    '"aa-exec" =>',
    '"fakeroot" =>',
    "super::exec_wrappers_ext::extract_systemd_inhibit_payloads(",
    "super::exec_wrappers_ext::extract_aa_exec_payloads(",
    "super::exec_wrappers_ext::extract_fakeroot_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_systemd_inhibit_payloads(",
    "fn extract_aa_exec_payloads(",
    "fn extract_fakeroot_payloads(",
    "fn push_exec_value_payload(",
    "PosixWrapperLongOptKind::ExecValue",
    "SYSTEMD_INHIBIT_LONG_OPTS",
    "AA_EXEC_LONG_OPTS",
    "FAKEROOT_LONG_OPTS",
    '"--json"',
    '"--no-ask-password"',
    '"--signal"',
    '"--what"',
    '"--mode"',
    '"--profile"',
    '"--namespace"',
    '"--faked"',
    '"--fd-base"',
):
    if needle not in exec_wrappers_ext:
        errors.append(f"src/confirm_gate_exec_wrappers_ext.rs missing `{needle}`")

if "fn beta53_systemd_inhibit_aa_exec_and_fakeroot_wrappers_classified()" not in exec_tests:
    errors.append("src/confirm_gate_exec_wrapper_tests.rs missing `beta53_systemd_inhibit_aa_exec_and_fakeroot_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"systemd-inhibit/aa-exec/fakeroot hardened "
    f"({len(exec_wrappers_ext.splitlines())}/800L ext / {len(exec_tests.splitlines())}/800L tests)"
)
PY
)"; then
  pass "98/98: systemd-inhibit, aa-exec & fakeroot wrappers ($EXEC_WRAPPERS_98_OUT)"
else
  fail "98/98: systemd-inhibit, aa-exec & fakeroot wrappers check failed"
fi

# 99. Beta 54: bubblewrap (bwrap) sandbox wrapper hardening + 800 LOC ceiling
if EXEC_WRAPPERS_99_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_ext = pathlib.Path("src/confirm_gate_exec_wrappers_ext.rs").read_text(encoding="utf-8")
exec_tests = pathlib.Path("src/confirm_gate_exec_wrapper_tests.rs").read_text(encoding="utf-8")

errors = []
for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_ext.rs", exec_wrappers_ext),
    ("src/confirm_gate_exec_wrapper_tests.rs", exec_tests),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    '"bwrap" =>',
    "super::exec_wrappers_ext::extract_bwrap_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_bwrap_payloads(",
    '"--overlay"',
    '"--ro-bind"',
    '"--dev-bind"',
    '"--setenv"',
    '"--chmod"',
    '"--overlay-src"',
    '"--tmp-overlay"',
    '"--ro-overlay"',
    '"--umask"',
):
    if needle not in exec_wrappers_ext:
        errors.append(f"src/confirm_gate_exec_wrappers_ext.rs missing `{needle}`")

if "fn beta54_bwrap_wrapper_classified()" not in exec_tests:
    errors.append("src/confirm_gate_exec_wrapper_tests.rs missing `beta54_bwrap_wrapper_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"bwrap hardened ({len(exec_wrappers_ext.splitlines())}/800L ext / "
    f"{len(exec_tests.splitlines())}/800L tests)"
)
PY
)"; then
  pass "99/99: bubblewrap (bwrap) sandbox wrapper ($EXEC_WRAPPERS_99_OUT)"
else
  fail "99/99: bubblewrap (bwrap) sandbox wrapper check failed"
fi

# 100. Beta 55: pkexec, dbus-run-session & ssh-agent wrappers + 800 LOC ceiling
if EXEC_WRAPPERS_100_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_ext = pathlib.Path("src/confirm_gate_exec_wrappers_ext.rs").read_text(encoding="utf-8")
exec_tests = pathlib.Path("src/confirm_gate_exec_wrapper_tests.rs").read_text(encoding="utf-8")

errors = []
for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_ext.rs", exec_wrappers_ext),
    ("src/confirm_gate_exec_wrapper_tests.rs", exec_tests),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    '"pkexec" =>',
    "super::exec_wrappers_ext::extract_pkexec_payloads(",
    '"dbus-run-session" =>',
    "super::exec_wrappers_ext::extract_dbus_run_session_payloads(",
    '"ssh-agent" =>',
    "super::exec_wrappers_ext::extract_ssh_agent_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_pkexec_payloads(",
    "fn extract_dbus_run_session_payloads(",
    "fn extract_ssh_agent_payloads(",
    '"--disable-internal-agent"',
    '"--keep-cwd"',
    '"-u"',
    '"--config-file"',
    '"--dbus-daemon"',
    '"-h"',
    '"-?"',
    '"AEaOPt"',
    '"kuV"',
):
    if needle not in exec_wrappers_ext:
        errors.append(f"src/confirm_gate_exec_wrappers_ext.rs missing `{needle}`")

if "fn beta55_pkexec_dbus_run_session_and_ssh_agent_wrappers_classified()" not in exec_tests:
    errors.append("src/confirm_gate_exec_wrapper_tests.rs missing `beta55_pkexec_dbus_run_session_and_ssh_agent_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"pkexec/dbus-run-session/ssh-agent hardened ({len(exec_wrappers_ext.splitlines())}/800L ext / "
    f"{len(exec_tests.splitlines())}/800L tests)"
)
PY
)"; then
  pass "100/100: pkexec, dbus-run-session & ssh-agent wrappers ($EXEC_WRAPPERS_100_OUT)"
else
  fail "100/100: pkexec, dbus-run-session & ssh-agent wrappers check failed"
fi

# 101. Beta 56: xvfb-run, numactl & sg exec wrappers + modular exec_wrapper_ext_tests split
if EXEC_WRAPPERS_101_OUT="$(python3 - <<'PY'
import pathlib, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_ext = pathlib.Path("src/confirm_gate_exec_wrappers_ext.rs").read_text(encoding="utf-8")
exec_tests_ext = pathlib.Path("src/confirm_gate_exec_wrapper_ext_tests.rs").read_text(encoding="utf-8")

errors = []
for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_ext.rs", exec_wrappers_ext),
    ("src/confirm_gate_exec_wrapper_ext_tests.rs", exec_tests_ext),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if "mod exec_wrapper_ext_tests;" not in confirm_gate:
    errors.append("src/confirm_gate.rs missing `mod exec_wrapper_ext_tests;`")

for needle in (
    '"xvfb-run" =>',
    "super::exec_wrappers_ext::extract_xvfb_run_payloads(",
    '"numactl" =>',
    "super::exec_wrappers_ext::extract_numactl_payloads(",
    '"sg" =>',
    "super::exec_wrappers_ext::extract_sg_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_xvfb_run_payloads(",
    "fn extract_numactl_payloads(",
    "fn extract_sg_payloads(",
    '"--auto-display"',
    '"efnpsw"',
    '"--weighted-interleave"',
    '"iwpPCNcmLoMISf"',
    '"sHV"',
):
    if needle not in exec_wrappers_ext:
        errors.append(f"src/confirm_gate_exec_wrappers_ext.rs missing `{needle}`")

if "fn beta56_xvfb_run_numactl_and_sg_wrappers_classified()" not in exec_tests_ext:
    errors.append("src/confirm_gate_exec_wrapper_ext_tests.rs missing `beta56_xvfb_run_numactl_and_sg_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"xvfb-run/numactl/sg hardened ({len(exec_wrappers_ext.splitlines())}/800L ext / "
    f"{len(exec_tests_ext.splitlines())}/800L ext_tests)"
)
PY
)"; then
  pass "101/101: xvfb-run, numactl & sg wrappers ($EXEC_WRAPPERS_101_OUT)"
else
  fail "101/101: xvfb-run, numactl & sg wrappers check failed"
fi

# 102. Beta 57: Modular confirm_gate_exec_wrappers_extra split + capsh/start-stop-daemon/ltrace wrappers
if EXEC_WRAPPERS_102_OUT="$(python3 - <<'PY'
import pathlib, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_ext = pathlib.Path("src/confirm_gate_exec_wrappers_ext.rs").read_text(encoding="utf-8")
exec_wrappers_extra_path = pathlib.Path("src/confirm_gate_exec_wrappers_extra.rs")
exec_tests_ext = pathlib.Path("src/confirm_gate_exec_wrapper_ext_tests.rs").read_text(encoding="utf-8")

errors = []
if not exec_wrappers_extra_path.exists():
    errors.append("src/confirm_gate_exec_wrappers_extra.rs is missing")
    exec_wrappers_extra = ""
else:
    exec_wrappers_extra = exec_wrappers_extra_path.read_text(encoding="utf-8")

for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_ext.rs", exec_wrappers_ext),
    ("src/confirm_gate_exec_wrappers_extra.rs", exec_wrappers_extra),
    ("src/confirm_gate_exec_wrapper_ext_tests.rs", exec_tests_ext),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if '#[path = "confirm_gate_exec_wrappers_extra.rs"]' not in confirm_gate:
    errors.append('src/confirm_gate.rs missing `#[path = "confirm_gate_exec_wrappers_extra.rs"]`')

for needle in (
    '"capsh" =>',
    "super::exec_wrappers_extra::extract_capsh_payloads(",
    '"start-stop-daemon" =>',
    "super::exec_wrappers_extra::extract_start_stop_daemon_payloads(",
    '"ltrace" =>',
    "super::exec_wrappers_extra::extract_ltrace_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_capsh_payloads(",
    "fn extract_start_stop_daemon_payloads(",
    "fn extract_ltrace_payloads(",
    '"--shell="',
    '"--startas"',
    '"--pidof"',
    "StartStopOptKind::NonExec",
    '"pnugcsrdNPIkOR"',
    '"aAdDeFlnopsuwx"',
    '"hV"',
):
    if needle not in exec_wrappers_extra:
        errors.append(f"src/confirm_gate_exec_wrappers_extra.rs missing `{needle}`")

if "fn beta57_capsh_start_stop_daemon_and_ltrace_wrappers_classified()" not in exec_tests_ext:
    errors.append("src/confirm_gate_exec_wrapper_ext_tests.rs missing `beta57_capsh_start_stop_daemon_and_ltrace_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_extra split ({len(exec_wrappers_ext.splitlines())}/800L ext / "
    f"{len(exec_wrappers_extra.splitlines())}/800L extra / "
    f"{len(exec_tests_ext.splitlines())}/800L ext_tests) + capsh/start-stop-daemon/ltrace hardened"
)
PY
)"; then
  pass "102/102: Modular confirm_gate_exec_wrappers_extra & capsh/start-stop-daemon/ltrace ($EXEC_WRAPPERS_102_OUT)"
else
  fail "102/102: Modular confirm_gate_exec_wrappers_extra & capsh/start-stop-daemon/ltrace check failed"
fi

# 103. Beta 58: sshpass, gosu/su-exec & proxychains/proxychains4 exec wrappers
if EXEC_WRAPPERS_103_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_extra = pathlib.Path("src/confirm_gate_exec_wrappers_extra.rs").read_text(encoding="utf-8")
exec_tests_ext = pathlib.Path("src/confirm_gate_exec_wrapper_ext_tests.rs").read_text(encoding="utf-8")

errors = []
for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_extra.rs", exec_wrappers_extra),
    ("src/confirm_gate_exec_wrapper_ext_tests.rs", exec_tests_ext),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    '"sshpass" =>',
    "super::exec_wrappers_extra::extract_sshpass_payloads(",
    '"gosu" | "su-exec" =>',
    "super::exec_wrappers_extra::extract_gosu_su_exec_payloads(",
    '"proxychains" | "proxychains4" =>',
    "super::exec_wrappers_extra::extract_proxychains_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_sshpass_payloads(",
    "fn extract_gosu_su_exec_payloads(",
    "fn extract_proxychains_payloads(",
    "'f' | 'd' | 'p' | 'P'",
    '"--help" | "-h" | "-?" | "--version" | "-v"',
):
    if needle not in exec_wrappers_extra:
        errors.append(f"src/confirm_gate_exec_wrappers_extra.rs missing `{needle}`")

if "fn beta58_sshpass_gosu_su_exec_and_proxychains_wrappers_classified()" not in exec_tests_ext:
    errors.append("src/confirm_gate_exec_wrapper_ext_tests.rs missing `beta58_sshpass_gosu_su_exec_and_proxychains_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"sshpass/gosu/su-exec/proxychains hardened ({len(exec_wrappers_extra.splitlines())}/800L extra / "
    f"{len(exec_tests_ext.splitlines())}/800L ext_tests)"
)
PY
)"; then
  pass "103/103: sshpass, gosu/su-exec & proxychains/proxychains4 wrappers ($EXEC_WRAPPERS_103_OUT)"
else
  fail "103/103: sshpass, gosu/su-exec & proxychains/proxychains4 wrappers check failed"
fi

# 104. Beta 59: eatmydata, torsocks & chpst exec wrappers
if EXEC_WRAPPERS_104_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_extra = pathlib.Path("src/confirm_gate_exec_wrappers_extra.rs").read_text(encoding="utf-8")
exec_tests_ext = pathlib.Path("src/confirm_gate_exec_wrapper_ext_tests.rs").read_text(encoding="utf-8")

errors = []
for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_extra.rs", exec_wrappers_extra),
    ("src/confirm_gate_exec_wrapper_ext_tests.rs", exec_tests_ext),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    '"eatmydata" =>',
    "super::exec_wrappers_extra::extract_eatmydata_payloads(",
    '"torsocks" =>',
    "super::exec_wrappers_extra::extract_torsocks_payloads(",
    '"chpst" =>',
    "super::exec_wrappers_extra::extract_chpst_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_eatmydata_payloads(",
    "fn extract_torsocks_payloads(",
    "fn extract_chpst_payloads(",
    'Some("--")',
    "TORSOCKS_LONG_OPTS",
    '"--address"',
    '"--pass"',
    '"--port"',
    '"--user"',
    '"--shell"',
    '"upaP", "h"',
    '"uUbeC/nlLmdopfcrtas"',
    '"V"',
):
    if needle not in exec_wrappers_extra:
        errors.append(f"src/confirm_gate_exec_wrappers_extra.rs missing `{needle}`")

if "fn beta59_eatmydata_torsocks_and_chpst_wrappers_classified()" not in exec_tests_ext:
    errors.append("src/confirm_gate_exec_wrapper_ext_tests.rs missing `beta59_eatmydata_torsocks_and_chpst_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"eatmydata/torsocks/chpst hardened ({len(wrappers.splitlines())}/800L wrappers / "
    f"{len(exec_wrappers_extra.splitlines())}/800L extra / "
    f"{len(exec_tests_ext.splitlines())}/800L ext_tests)"
)
PY
)"; then
  pass "104/104: eatmydata, torsocks & chpst wrappers ($EXEC_WRAPPERS_104_OUT)"
else
  fail "104/104: eatmydata, torsocks & chpst wrappers check failed"
fi

# 105. Beta 60: chronic, unbuffer & daemontools/runit exec wrappers
if EXEC_WRAPPERS_105_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_extra = pathlib.Path("src/confirm_gate_exec_wrappers_extra.rs").read_text(encoding="utf-8")
exec_tests_ext = pathlib.Path("src/confirm_gate_exec_wrapper_ext_tests.rs").read_text(encoding="utf-8")

errors = []
for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_extra.rs", exec_wrappers_extra),
    ("src/confirm_gate_exec_wrapper_ext_tests.rs", exec_tests_ext),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    '"chronic" =>',
    "super::exec_wrappers_extra::extract_chronic_payloads(",
    '"unbuffer" =>',
    "super::exec_wrappers_extra::extract_unbuffer_payloads(",
    '"softlimit" =>',
    "super::exec_wrappers_extra::extract_softlimit_payloads(",
    '"setlock" =>',
    "super::exec_wrappers_extra::extract_setlock_payloads(",
    '"setuidgid" | "envuidgid" | "envdir" =>',
    "super::exec_wrappers_extra::extract_daemontools_one_arg_payloads(",
    '"pgrphack" =>',
    "super::exec_wrappers_extra::extract_pgrphack_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_chronic_payloads(",
    "fn extract_unbuffer_payloads(",
    "fn extract_softlimit_payloads(",
    "fn extract_setlock_payloads(",
    "fn extract_daemontools_one_arg_payloads(",
    "fn extract_pgrphack_payloads(",
    "CHRONIC_LONG_OPTS",
    'Some("-p")',
    '"mdslaopfcrtuUe/n"',
    "i + 1 < args.len()",
    "rest.len() >= 2",
    "extract_eatmydata_payloads(args, payloads);",
):
    if needle not in exec_wrappers_extra:
        errors.append(f"src/confirm_gate_exec_wrappers_extra.rs missing `{needle}`")

if "fn beta60_chronic_unbuffer_and_daemontools_wrappers_classified()" not in exec_tests_ext:
    errors.append("src/confirm_gate_exec_wrapper_ext_tests.rs missing `beta60_chronic_unbuffer_and_daemontools_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"chronic/unbuffer/daemontools hardened ({len(wrappers.splitlines())}/800L wrappers / "
    f"{len(exec_wrappers_extra.splitlines())}/800L extra / "
    f"{len(exec_tests_ext.splitlines())}/800L ext_tests)"
)
PY
)"; then
  pass "105/105: chronic, unbuffer & daemontools wrappers ($EXEC_WRAPPERS_105_OUT)"
else
  fail "105/105: chronic, unbuffer & daemontools wrappers check failed"
fi

# 106. Beta 61: runcon, caffeinate, dumb-init & tini exec wrappers
if EXEC_WRAPPERS_106_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_extra = pathlib.Path("src/confirm_gate_exec_wrappers_extra.rs").read_text(encoding="utf-8")
exec_tests_ext = pathlib.Path("src/confirm_gate_exec_wrapper_ext_tests.rs").read_text(encoding="utf-8")

errors = []
for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_extra.rs", exec_wrappers_extra),
    ("src/confirm_gate_exec_wrapper_ext_tests.rs", exec_tests_ext),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    '"runcon" =>',
    "super::exec_wrappers_extra::extract_runcon_payloads(",
    '"caffeinate" =>',
    "super::exec_wrappers_extra::extract_caffeinate_payloads(",
    '"dumb-init" =>',
    "super::exec_wrappers_extra::extract_dumb_init_payloads(",
    '"tini" =>',
    "super::exec_wrappers_extra::extract_tini_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_runcon_payloads(",
    "fn extract_caffeinate_payloads(",
    "fn extract_dumb_init_payloads(",
    "fn extract_tini_payloads(",
    "RUNCON_LONG_OPTS",
    "DUMB_INIT_LONG_OPTS",
    "has_context_opt",
    '"tw", "h"',
    '"r", "hV"',
    '"pe", "hl"',
    '"--version"',
):
    if needle not in exec_wrappers_extra:
        errors.append(f"src/confirm_gate_exec_wrappers_extra.rs missing `{needle}`")

if "fn beta61_runcon_caffeinate_dumb_init_and_tini_wrappers_classified()" not in exec_tests_ext:
    errors.append("src/confirm_gate_exec_wrapper_ext_tests.rs missing `beta61_runcon_caffeinate_dumb_init_and_tini_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"runcon/caffeinate/dumb-init/tini hardened ({len(wrappers.splitlines())}/800L wrappers / "
    f"{len(exec_wrappers_extra.splitlines())}/800L extra / "
    f"{len(exec_tests_ext.splitlines())}/800L ext_tests)"
)
PY
)"; then
  pass "106/106: runcon, caffeinate, dumb-init & tini wrappers ($EXEC_WRAPPERS_106_OUT)"
else
  fail "106/106: runcon, caffeinate, dumb-init & tini wrappers check failed"
fi

# 107. Confirm Gate: ifne, entr, sandbox-exec & arch exec wrappers
if EXEC_WRAPPERS_107_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_extra = pathlib.Path("src/confirm_gate_exec_wrappers_extra.rs").read_text(encoding="utf-8")
exec_tests_ext = pathlib.Path("src/confirm_gate_exec_wrapper_ext_tests.rs").read_text(encoding="utf-8")

errors = []
for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_extra.rs", exec_wrappers_extra),
    ("src/confirm_gate_exec_wrapper_ext_tests.rs", exec_tests_ext),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    '"ifne" =>',
    "super::exec_wrappers_extra::extract_ifne_payloads(",
    '"entr" =>',
    "super::exec_wrappers_extra::extract_entr_payloads(",
    '"sandbox-exec" =>',
    "super::exec_wrappers_extra::extract_sandbox_exec_payloads(",
    '"arch" =>',
    "super::exec_wrappers_extra::extract_arch_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_ifne_payloads(",
    "fn extract_entr_payloads(",
    "fn extract_sandbox_exec_payloads(",
    "fn extract_arch_payloads(",
    "shell_mode",
    '"fnpDt"',
    '"-arch" | "-d" | "-e"',
):
    if needle not in exec_wrappers_extra:
        errors.append(f"src/confirm_gate_exec_wrappers_extra.rs missing `{needle}`")

if "fn beta62_ifne_entr_sandbox_exec_and_arch_wrappers_classified()" not in exec_tests_ext:
    errors.append("src/confirm_gate_exec_wrapper_ext_tests.rs missing `beta62_ifne_entr_sandbox_exec_and_arch_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"ifne/entr/sandbox-exec/arch hardened ({len(wrappers.splitlines())}/800L wrappers / "
    f"{len(exec_wrappers_extra.splitlines())}/800L extra / "
    f"{len(exec_tests_ext.splitlines())}/800L ext_tests)"
)
PY
)"; then
  pass "107/107: ifne, entr, sandbox-exec & arch wrappers ($EXEC_WRAPPERS_107_OUT)"
else
  fail "107/107: ifne, entr, sandbox-exec & arch wrappers check failed"
fi

# 108. Confirm Gate: flatpak-spawn, valgrind & firejail exec wrappers + modular test split
if EXEC_WRAPPERS_108_OUT="$(python3 - <<'PY'
import pathlib, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_extra = pathlib.Path("src/confirm_gate_exec_wrappers_extra.rs").read_text(encoding="utf-8")
exec_tests_ext = pathlib.Path("src/confirm_gate_exec_wrapper_ext_tests.rs").read_text(encoding="utf-8")
exec_tests_extra = pathlib.Path("src/confirm_gate_exec_wrapper_extra_tests.rs").read_text(encoding="utf-8")

errors = []
for needle in (
    '#[path = "confirm_gate_exec_wrapper_extra_tests.rs"]',
    "mod exec_wrapper_extra_tests;",
):
    if needle not in confirm_gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_extra.rs", exec_wrappers_extra),
    ("src/confirm_gate_exec_wrapper_ext_tests.rs", exec_tests_ext),
    ("src/confirm_gate_exec_wrapper_extra_tests.rs", exec_tests_extra),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    '"flatpak-spawn" =>',
    "super::exec_wrappers_extra::extract_flatpak_spawn_payloads(",
    '"valgrind" =>',
    "super::exec_wrappers_extra::extract_valgrind_payloads(",
    '"firejail" =>',
    "super::exec_wrappers_extra::extract_firejail_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_flatpak_spawn_payloads(",
    "fn extract_valgrind_payloads(",
    "fn extract_firejail_payloads(",
    "FLATPAK_SPAWN_LONG_OPTS",
    "VALGRIND_LONG_OPTS",
    '"--shell=none"',
    'arg.starts_with("--shell=")',
    '"--debug-syscall-groups"',
):
    if needle not in exec_wrappers_extra:
        errors.append(f"src/confirm_gate_exec_wrappers_extra.rs missing `{needle}`")

if "fn guardrail_108_flatpak_spawn_valgrind_and_firejail_wrappers_classified()" not in exec_tests_extra:
    errors.append("src/confirm_gate_exec_wrapper_extra_tests.rs missing `guardrail_108_flatpak_spawn_valgrind_and_firejail_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"flatpak-spawn/valgrind/firejail hardened ({len(wrappers.splitlines())}/800L wrappers / "
    f"{len(exec_wrappers_extra.splitlines())}/800L extra / "
    f"{len(exec_tests_ext.splitlines())}/800L ext_tests / "
    f"{len(exec_tests_extra.splitlines())}/800L extra_tests)"
)
PY
)"; then
  pass "108/108: flatpak-spawn, valgrind & firejail wrappers ($EXEC_WRAPPERS_108_OUT)"
else
  fail "108/108: flatpak-spawn, valgrind & firejail wrappers check failed"
fi

# 109. Confirm Gate: modular confirm_gate_exec_wrappers_more split + watchexec & proot wrappers
if EXEC_WRAPPERS_109_OUT="$(python3 - <<'PY'
import pathlib, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_extra = pathlib.Path("src/confirm_gate_exec_wrappers_extra.rs").read_text(encoding="utf-8")
exec_wrappers_more = pathlib.Path("src/confirm_gate_exec_wrappers_more.rs").read_text(encoding="utf-8")
exec_tests_extra = pathlib.Path("src/confirm_gate_exec_wrapper_extra_tests.rs").read_text(encoding="utf-8")

errors = []
for needle in (
    '#[path = "confirm_gate_exec_wrappers_more.rs"]',
    "mod exec_wrappers_more;",
):
    if needle not in confirm_gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_extra.rs", exec_wrappers_extra),
    ("src/confirm_gate_exec_wrappers_more.rs", exec_wrappers_more),
    ("src/confirm_gate_exec_wrapper_extra_tests.rs", exec_tests_extra),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    '"watchexec" =>',
    "super::exec_wrappers_more::extract_watchexec_payloads(",
    '"proot" =>',
    "super::exec_wrappers_more::extract_proot_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_watchexec_payloads(",
    "fn scan_watchexec_from(",
    "fn extract_proot_payloads(",
    "OPTIONAL_VALUE_LONG_OPTS",
    "PROOT_LONG_OPTS",
    '"rbmqwvkipRS"',
    "args.first().is_some_and(|a| a.starts_with('@'))",
    'strip_prefix("--shell=")',
    'arg == "--shell"',
    'shell_val == "none"',
    '"--only-emit-events"',
):
    if needle not in exec_wrappers_more:
        errors.append(f"src/confirm_gate_exec_wrappers_more.rs missing `{needle}`")

if "fn guardrail_109_watchexec_and_proot_wrappers_classified()" not in exec_tests_extra:
    errors.append("src/confirm_gate_exec_wrapper_extra_tests.rs missing `guardrail_109_watchexec_and_proot_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_more split ({len(wrappers.splitlines())}/800L wrappers / "
    f"{len(exec_wrappers_extra.splitlines())}/800L extra / "
    f"{len(exec_wrappers_more.splitlines())}/800L more / "
    f"{len(exec_tests_extra.splitlines())}/800L extra_tests) + watchexec/proot hardened"
)
PY
)"; then
  pass "109/109: Modular confirm_gate_exec_wrappers_more & watchexec/proot wrappers ($EXEC_WRAPPERS_109_OUT)"
else
  fail "109/109: Modular confirm_gate_exec_wrappers_more & watchexec/proot wrappers check failed"
fi

# 110. Confirm Gate: modular confirm_gate_exec_wrappers_debug split + nsjail, perf, gdb & lldb wrappers
if EXEC_WRAPPERS_110_OUT="$(python3 - <<'PY'
import pathlib, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_more = pathlib.Path("src/confirm_gate_exec_wrappers_more.rs").read_text(encoding="utf-8")
exec_wrappers_debug = pathlib.Path("src/confirm_gate_exec_wrappers_debug.rs").read_text(encoding="utf-8")
exec_tests_extra = pathlib.Path("src/confirm_gate_exec_wrapper_extra_tests.rs").read_text(encoding="utf-8")

errors = []
for needle in (
    '#[path = "confirm_gate_exec_wrappers_debug.rs"]',
    "mod exec_wrappers_debug;",
):
    if needle not in confirm_gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_more.rs", exec_wrappers_more),
    ("src/confirm_gate_exec_wrappers_debug.rs", exec_wrappers_debug),
    ("src/confirm_gate_exec_wrapper_extra_tests.rs", exec_tests_extra),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    '"nsjail" =>',
    "super::exec_wrappers_more::extract_nsjail_payloads(",
    '"perf" =>',
    "super::exec_wrappers_more::extract_perf_payloads(",
    '"gdb" =>',
    "super::exec_wrappers_debug::extract_gdb_payloads(",
    '"lldb" =>',
    "super::exec_wrappers_debug::extract_lldb_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_nsjail_payloads(",
    "NSJAIL_LONG_OPTS",
    '"--exec_file"',
    "fn extract_perf_payloads(",
    "PERF_VALUE_LONG_OPTS",
    'arg == "record"',
    "payloads.truncate(start_len)",
    'strip_prefix("--pre=")',
    'strip_prefix("--post=")',
):
    if needle not in exec_wrappers_more:
        errors.append(f"src/confirm_gate_exec_wrappers_more.rs missing `{needle}`")

for needle in (
    "fn extract_gdb_payloads(",
    "fn gdb_match_opt(",
    "fn push_python_inline_exec_payloads(",
    "fn push_gdb_eval_payload(",
    '"--no-escape-args"',
    "fn extract_lldb_payloads(",
    "fn push_lldb_one_line_payload(",
    '"--one-line-before-file"',
    "payloads.truncate(start_len)",
):
    if needle not in exec_wrappers_debug:
        errors.append(f"src/confirm_gate_exec_wrappers_debug.rs missing `{needle}`")

if "fn guardrail_110_nsjail_perf_gdb_and_lldb_wrappers_classified()" not in exec_tests_extra:
    errors.append("src/confirm_gate_exec_wrapper_extra_tests.rs missing `guardrail_110_nsjail_perf_gdb_and_lldb_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_debug split ({len(wrappers.splitlines())}/800L wrappers / "
    f"{len(exec_wrappers_more.splitlines())}/800L more / "
    f"{len(exec_wrappers_debug.splitlines())}/800L debug / "
    f"{len(exec_tests_extra.splitlines())}/800L extra_tests) + nsjail/perf/gdb/lldb hardened"
)
PY
)"; then
  pass "110/110: Modular confirm_gate_exec_wrappers_debug & nsjail/perf/gdb/lldb wrappers ($EXEC_WRAPPERS_110_OUT)"
else
  fail "110/110: Modular confirm_gate_exec_wrappers_debug & nsjail/perf/gdb/lldb wrappers check failed"
fi

# 111. Confirm Gate: modular confirm_gate_exec_wrappers_sys split + ip, tmux & cgexec wrappers
if EXEC_WRAPPERS_111_OUT="$(python3 - <<'PY'
import pathlib, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_sys = pathlib.Path("src/confirm_gate_exec_wrappers_sys.rs").read_text(encoding="utf-8")
exec_tests_extra = pathlib.Path("src/confirm_gate_exec_wrapper_extra_tests.rs").read_text(encoding="utf-8")

errors = []
for needle in (
    '#[path = "confirm_gate_exec_wrappers_sys.rs"]',
    "mod exec_wrappers_sys;",
):
    if needle not in confirm_gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_sys.rs", exec_wrappers_sys),
    ("src/confirm_gate_exec_wrapper_extra_tests.rs", exec_tests_extra),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    '"ip" =>',
    "super::exec_wrappers_sys::extract_ip_payloads(",
    '"tmux" =>',
    "super::exec_wrappers_sys::extract_tmux_payloads(",
    '"cgexec" =>',
    "super::exec_wrappers_sys::extract_cgexec_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_ip_payloads(",
    '"netns".starts_with(obj)',
    '"vrf".starts_with(obj)',
    "fn extract_tmux_payloads(",
    "fn dispatch_tmux_command_string(",
    "fn push_tmux_subcommand_payload(",
    "payloads.truncate(start_len)",
    "fn extract_cgexec_payloads(",
    "CGEXEC_LONG_OPTS",
):
    if needle not in exec_wrappers_sys:
        errors.append(f"src/confirm_gate_exec_wrappers_sys.rs missing `{needle}`")

if "fn guardrail_111_ip_tmux_and_cgexec_wrappers_classified()" not in exec_tests_extra:
    errors.append("src/confirm_gate_exec_wrapper_extra_tests.rs missing `guardrail_111_ip_tmux_and_cgexec_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_sys split ({len(wrappers.splitlines())}/800L wrappers / "
    f"{len(exec_wrappers_sys.splitlines())}/800L sys / "
    f"{len(exec_tests_extra.splitlines())}/800L extra_tests) + ip/tmux/cgexec hardened"
)
PY
)"; then
  pass "111/111: Modular confirm_gate_exec_wrappers_sys & ip/tmux/cgexec wrappers ($EXEC_WRAPPERS_111_OUT)"
else
  fail "111/111: Modular confirm_gate_exec_wrappers_sys & ip/tmux/cgexec wrappers check failed"
fi

# 112. Confirm Gate: screen, gpg-agent & dbus-launch wrappers in confirm_gate_exec_wrappers_sys
if EXEC_WRAPPERS_112_OUT="$(python3 - <<'PY'
import pathlib, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_sys = pathlib.Path("src/confirm_gate_exec_wrappers_sys.rs").read_text(encoding="utf-8")
exec_tests_sys = pathlib.Path("src/confirm_gate_exec_wrapper_sys_tests.rs").read_text(encoding="utf-8")

errors = []
for needle in (
    '#[path = "confirm_gate_exec_wrapper_sys_tests.rs"]',
    "mod exec_wrapper_sys_tests;",
):
    if needle not in confirm_gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_sys.rs", exec_wrappers_sys),
    ("src/confirm_gate_exec_wrapper_sys_tests.rs", exec_tests_sys),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    'wrapper @ ("screen" | "gpg-agent" | "dbus-launch") =>',
    "super::exec_wrappers_sys::extract_sys_session_payloads(",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

for needle in (
    "fn extract_sys_session_payloads(",
    "fn extract_screen_payloads(",
    "fn push_screen_x_payload(",
    '"at" =>',
    "saw_query",
    "fn extract_gpg_agent_payloads(",
    "GPG_AGENT_VALUE_OPTS",
    "fn extract_dbus_launch_payloads(",
    "DBUS_LAUNCH_LONG_OPTS",
):
    if needle not in exec_wrappers_sys:
        errors.append(f"src/confirm_gate_exec_wrappers_sys.rs missing `{needle}`")

if "fn guardrail_112_screen_gpg_agent_and_dbus_launch_wrappers_classified()" not in exec_tests_sys:
    errors.append("src/confirm_gate_exec_wrapper_sys_tests.rs missing `guardrail_112_screen_gpg_agent_and_dbus_launch_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_sys ({len(wrappers.splitlines())}/800L wrappers / "
    f"{len(exec_wrappers_sys.splitlines())}/800L sys / "
    f"{len(exec_tests_sys.splitlines())}/800L sys_tests) + screen/gpg-agent/dbus-launch hardened"
)
PY
)"; then
  pass "112/112: Confirm Gate screen, gpg-agent & dbus-launch wrappers ($EXEC_WRAPPERS_112_OUT)"
else
  fail "112/112: Confirm Gate screen, gpg-agent & dbus-launch wrappers check failed"
fi

# 113. Confirm Gate: systemd-cat, dtach & rlwrap wrappers in confirm_gate_exec_wrappers_sys
if EXEC_WRAPPERS_113_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_sys = pathlib.Path("src/confirm_gate_exec_wrappers_sys.rs").read_text(encoding="utf-8")
exec_tests_sys = pathlib.Path("src/confirm_gate_exec_wrapper_sys_tests.rs").read_text(encoding="utf-8")

errors = []
for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_sys.rs", exec_wrappers_sys),
    ("src/confirm_gate_exec_wrapper_sys_tests.rs", exec_tests_sys),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper @ ("systemd-cat" | "dtach" | "rlwrap") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `systemd-cat` / `dtach` / `rlwrap` arm")

for needle in (
    "fn extract_systemd_cat_payloads(",
    "SYSTEMD_CAT_LONG_OPTS",
    '"--namespace"',
    "fn extract_dtach_payloads(",
    "'a' | 'p' if !saw_exec_mode => return,",
    "fn extract_rlwrap_payloads(",
    "RLWRAP_LONG_OPTS",
    '"--extra-char-after-completion"',
    '"--multi-line-ext"',
    '"--only-cook"',
    '"bCDefgHlMOPqsStw"',
    "'a' | 'A' | 'm' | 'p' => break,",
):
    if needle not in exec_wrappers_sys:
        errors.append(f"src/confirm_gate_exec_wrappers_sys.rs missing `{needle}`")

if "fn guardrail_113_systemd_cat_dtach_and_rlwrap_wrappers_classified()" not in exec_tests_sys:
    errors.append("src/confirm_gate_exec_wrapper_sys_tests.rs missing `guardrail_113_systemd_cat_dtach_and_rlwrap_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_sys ({len(wrappers.splitlines())}/800L wrappers / "
    f"{len(exec_wrappers_sys.splitlines())}/800L sys / "
    f"{len(exec_tests_sys.splitlines())}/800L sys_tests) + systemd-cat/dtach/rlwrap hardened"
)
PY
)"; then
  pass "113/113: Confirm Gate systemd-cat, dtach & rlwrap wrappers ($EXEC_WRAPPERS_113_OUT)"
else
  fail "113/113: Confirm Gate systemd-cat, dtach & rlwrap wrappers check failed"
fi

# 114. Confirm Gate: modular confirm_gate_exec_wrappers_proc split + cpulimit, trickle & authbind wrappers
if EXEC_WRAPPERS_114_OUT="$(python3 - <<'PY'
import pathlib, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_ext = pathlib.Path("src/confirm_gate_exec_wrappers_ext.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_tests_sys = pathlib.Path("src/confirm_gate_exec_wrapper_sys_tests.rs").read_text(encoding="utf-8")

errors = []
for needle in (
    '#[path = "confirm_gate_exec_wrappers_proc.rs"]',
    "mod exec_wrappers_proc;",
):
    if needle not in confirm_gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_ext.rs", exec_wrappers_ext),
    ("src/confirm_gate_exec_wrappers_proc.rs", exec_wrappers_proc),
    ("src/confirm_gate_exec_wrapper_sys_tests.rs", exec_tests_sys),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if "Some(PosixWrapperLongOptKind::NonExec) => return," not in exec_wrappers_ext:
    errors.append("src/confirm_gate_exec_wrappers_ext.rs missing `Some(PosixWrapperLongOptKind::NonExec) => return,`")

if 'wrapper @ ("cpulimit" | "trickle" | "authbind") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `cpulimit` / `trickle` / `authbind` arm")

for needle in (
    "fn extract_proc_limit_payloads(",
    "fn extract_cpulimit_payloads(",
    "CPULIMIT_LONG_OPTS",
    '"hpeP"',
    "fn extract_trickle_payloads(",
    '"duwtln"',
    "fn extract_authbind_payloads(",
    '"--depth"',
):
    if needle not in exec_wrappers_proc:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing `{needle}`")

if "fn guardrail_114_cpulimit_trickle_and_authbind_wrappers_classified()" not in exec_tests_sys:
    errors.append("src/confirm_gate_exec_wrapper_sys_tests.rs missing `guardrail_114_cpulimit_trickle_and_authbind_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_proc split ({len(wrappers.splitlines())}/800L wrappers / "
    f"{len(exec_wrappers_proc.splitlines())}/800L proc / "
    f"{len(exec_tests_sys.splitlines())}/800L sys_tests) + cpulimit/trickle/authbind hardened"
)
PY
)"; then
  pass "114/114: Modular confirm_gate_exec_wrappers_proc & cpulimit/trickle/authbind wrappers ($EXEC_WRAPPERS_114_OUT)"
else
  fail "114/114: Modular confirm_gate_exec_wrappers_proc & cpulimit/trickle/authbind wrappers check failed"
fi

# 115. Confirm Gate: run0, choom & uclampset exec wrappers
if EXEC_WRAPPERS_115_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_tests_sys = pathlib.Path("src/confirm_gate_exec_wrapper_sys_tests.rs").read_text(encoding="utf-8")

errors = []
for name, text in (
    ("src/confirm_gate_wrappers.rs", wrappers),
    ("src/confirm_gate_exec_wrappers_proc.rs", exec_wrappers_proc),
    ("src/confirm_gate_exec_wrapper_sys_tests.rs", exec_tests_sys),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper @ ("run0" | "choom" | "uclampset") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `run0` / `choom` / `uclampset` arm")

for needle in (
    "fn extract_run0_payloads(",
    "RUN0_LONG_OPTS",
    "Run0LongOptKind::NonExec => return,",
    '"--via-shell"',
    "fn extract_choom_payloads(",
    "CHOOM_LONG_OPTS",
    '"phV"',
    "fn extract_uclampset_payloads(",
    "UCLAMPSET_LONG_OPTS",
    '"pshV"',
):
    if needle not in exec_wrappers_proc:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing `{needle}`")

if "fn guardrail_115_run0_choom_and_uclampset_wrappers_classified()" not in exec_tests_sys:
    errors.append("src/confirm_gate_exec_wrapper_sys_tests.rs missing `guardrail_115_run0_choom_and_uclampset_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_proc ({len(wrappers.splitlines())}/800L wrappers / "
    f"{len(exec_wrappers_proc.splitlines())}/800L proc / "
    f"{len(exec_tests_sys.splitlines())}/800L sys_tests) + run0/choom/uclampset hardened"
)
PY
)"; then
  pass "115/115: Confirm Gate run0, choom & uclampset wrappers ($EXEC_WRAPPERS_115_OUT)"
else
  fail "115/115: Confirm Gate run0, choom & uclampset wrappers check failed"
fi

# 116. Confirm Gate: schedtool, daemonize & abduco exec wrappers + dispatch headroom
if EXEC_WRAPPERS_116_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_tests_sys = pathlib.Path("src/confirm_gate_exec_wrapper_sys_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 720:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 720 LOC post-consolidation ceiling ({wrappers_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_proc.rs", exec_wrappers_proc),
    ("src/confirm_gate_exec_wrapper_sys_tests.rs", exec_tests_sys),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper @ ("schedtool" | "daemonize" | "abduco") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `schedtool` / `daemonize` / `abduco` arm")

for needle in (
    "fn extract_schedtool_payloads(",
    "'h' => return,",
    "'M' | 'a' | 'p' | 'n' => {",
    "fn extract_daemonize_payloads(",
    '"ceopluE"',
    "fn extract_abduco_payloads(",
    "if action != AbducoAction::Exec {",
):
    if needle not in exec_wrappers_proc:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing `{needle}`")

if "fn guardrail_116_schedtool_daemonize_and_abduco_wrappers_classified()" not in exec_tests_sys:
    errors.append("src/confirm_gate_exec_wrapper_sys_tests.rs missing `guardrail_116_schedtool_daemonize_and_abduco_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_proc ({wrappers_loc}/720L wrappers / "
    f"{len(exec_wrappers_proc.splitlines())}/800L proc / "
    f"{len(exec_tests_sys.splitlines())}/800L sys_tests) + schedtool/daemonize/abduco hardened"
)
PY
)"; then
  pass "116/116: Confirm Gate schedtool, daemonize & abduco wrappers ($EXEC_WRAPPERS_116_OUT)"
else
  fail "116/116: Confirm Gate schedtool, daemonize & abduco wrappers check failed"
fi

# 117. Confirm Gate: direnv, lockf & s6-applyuidgid exec wrappers
if EXEC_WRAPPERS_117_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_wrappers_s6 = pathlib.Path("src/confirm_gate_exec_wrappers_s6.rs").read_text(encoding="utf-8")
exec_wrappers_all = exec_wrappers_proc + "\n" + exec_wrappers_s6
exec_tests_sys = pathlib.Path("src/confirm_gate_exec_wrapper_sys_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 720:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 720 LOC post-consolidation ceiling ({wrappers_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_proc.rs", exec_wrappers_proc),
    ("src/confirm_gate_exec_wrapper_sys_tests.rs", exec_tests_sys),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper @ ("direnv" | "lockf") =>' not in wrappers or 'wrapper if wrapper.starts_with("s6-") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `direnv` / `lockf` or `s6-*` arm")

for needle in (
    "fn extract_direnv_payloads(",
    'args.first().map(String::as_str) != Some("exec")',
    "fn extract_lockf_payloads(",
    "if ch == 't' {",
    "fn extract_s6_applyuidgid_payloads(",
    '"ugG"',
):
    if needle not in exec_wrappers_all:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing `{needle}`")

if "fn guardrail_117_direnv_lockf_and_s6_applyuidgid_wrappers_classified()" not in exec_tests_sys:
    errors.append("src/confirm_gate_exec_wrapper_sys_tests.rs missing `guardrail_117_direnv_lockf_and_s6_applyuidgid_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_proc ({wrappers_loc}/720L wrappers / "
    f"{len(exec_wrappers_proc.splitlines())}/800L proc / "
    f"{len(exec_tests_sys.splitlines())}/800L sys_tests) + direnv/lockf/s6-applyuidgid hardened"
)
PY
)"; then
  pass "117/117: Confirm Gate direnv, lockf & s6-applyuidgid wrappers ($EXEC_WRAPPERS_117_OUT)"
else
  fail "117/117: Confirm Gate direnv, lockf & s6-applyuidgid wrappers check failed"
fi

# 118. Confirm Gate: s6-softlimit, s6-setlock & s6-setuidgid exec wrappers
if EXEC_WRAPPERS_118_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_wrappers_s6 = pathlib.Path("src/confirm_gate_exec_wrappers_s6.rs").read_text(encoding="utf-8")
exec_wrappers_all = exec_wrappers_proc + "\n" + exec_wrappers_s6
exec_tests_sys = pathlib.Path("src/confirm_gate_exec_wrapper_sys_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 720:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 720 LOC post-consolidation ceiling ({wrappers_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_proc.rs", exec_wrappers_proc),
    ("src/confirm_gate_exec_wrapper_sys_tests.rs", exec_tests_sys),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper if wrapper.starts_with("s6-") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `s6-softlimit` / `s6-setlock` / `s6-setuidgid` arm")

for needle in (
    "fn extract_s6_softlimit_payloads(",
    '"acdflmoPprst"',
    "fn extract_s6_setlock_payloads(",
    "if matches!(ch, 't' | 'd') {",
    "fn extract_s6_setuidgid_payloads(",
    "if args.len() >= 2 {",
):
    if needle not in exec_wrappers_all:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing `{needle}`")

if "fn guardrail_118_s6_softlimit_setlock_and_setuidgid_wrappers_classified()" not in exec_tests_sys:
    errors.append("src/confirm_gate_exec_wrapper_sys_tests.rs missing `guardrail_118_s6_softlimit_setlock_and_setuidgid_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_proc ({wrappers_loc}/720L wrappers / "
    f"{len(exec_wrappers_proc.splitlines())}/800L proc / "
    f"{len(exec_tests_sys.splitlines())}/800L sys_tests) + s6-softlimit/s6-setlock/s6-setuidgid hardened"
)
PY
)"; then
  pass "118/118: Confirm Gate s6-softlimit, s6-setlock & s6-setuidgid wrappers ($EXEC_WRAPPERS_118_OUT)"
else
  fail "118/118: Confirm Gate s6-softlimit, s6-setlock & s6-setuidgid wrappers check failed"
fi

# 119. Confirm Gate: s6-envdir, s6-envuidgid & s6-fghack exec wrappers
if EXEC_WRAPPERS_119_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_wrappers_s6 = pathlib.Path("src/confirm_gate_exec_wrappers_s6.rs").read_text(encoding="utf-8")
exec_wrappers_all = exec_wrappers_proc + "\n" + exec_wrappers_s6
exec_tests_proc = pathlib.Path("src/confirm_gate_exec_wrapper_proc_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 720:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 720 LOC post-consolidation ceiling ({wrappers_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_proc.rs", exec_wrappers_proc),
    ("src/confirm_gate_exec_wrapper_proc_tests.rs", exec_tests_proc),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper if wrapper.starts_with("s6-") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `s6-envdir` / `s6-envuidgid` / `s6-fghack` arm")

for needle in (
    "fn extract_s6_envdir_payloads(",
    "if ch == 'c' {",
    "fn extract_s6_envuidgid_payloads(",
    "if ch == 'D' {",
    "fn extract_s6_fghack_payloads(",
    "if !args.is_empty() {",
):
    if needle not in exec_wrappers_all:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing `{needle}`")

if "fn guardrail_119_s6_envdir_envuidgid_and_fghack_wrappers_classified()" not in exec_tests_proc:
    errors.append("src/confirm_gate_exec_wrapper_proc_tests.rs missing `guardrail_119_s6_envdir_envuidgid_and_fghack_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_proc ({wrappers_loc}/720L wrappers / "
    f"{len(exec_wrappers_proc.splitlines())}/800L proc / "
    f"{len(exec_tests_proc.splitlines())}/800L proc_tests) + s6-envdir/s6-envuidgid/s6-fghack hardened"
)
PY
)"; then
  pass "119/119: Confirm Gate s6-envdir, s6-envuidgid & s6-fghack wrappers ($EXEC_WRAPPERS_119_OUT)"
else
  fail "119/119: Confirm Gate s6-envdir, s6-envuidgid & s6-fghack wrappers check failed"
fi

# 120. Confirm Gate: s6-ipcclient, s6-sudod & s6-notifyoncheck exec wrappers
if EXEC_WRAPPERS_120_OUT="$(python3 - <<'PY'
import pathlib, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_wrappers_s6 = pathlib.Path("src/confirm_gate_exec_wrappers_s6.rs").read_text(encoding="utf-8")
exec_wrappers_all = exec_wrappers_proc + "\n" + exec_wrappers_s6
exec_tests_proc = pathlib.Path("src/confirm_gate_exec_wrapper_proc_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 720:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 720 LOC post-consolidation ceiling ({wrappers_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_proc.rs", exec_wrappers_proc),
    ("src/confirm_gate_exec_wrapper_proc_tests.rs", exec_tests_proc),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper if wrapper.starts_with("s6-") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `s6-ipcclient` / `s6-sudod` / `s6-notifyoncheck` arm")

for needle in (
    '"s6-ipcclient" => extract_s6_ipcclient_payloads(args, payloads),',
    '"s6-sudod" => extract_s6_sudod_payloads(args, payloads),',
    '"s6-notifyoncheck" => extract_s6_notifyoncheck_payloads(args, payloads),',
):
    if needle not in exec_wrappers_all:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing dispatch arm `{needle}`")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    nxt = src.find("\nfn ", idx + len(sig))
    return src[idx:] if nxt < 0 else src[idx:nxt]

for sig, required in (
    ("fn extract_s6_ipcclient_payloads(", ("if matches!(ch, 'p' | 'l') {",)),
    ("fn extract_s6_sudod_payloads(", ('scan_posix_wrapper_payloads(args, &[], "t", "", None, None, payloads);',)),
    ("fn extract_s6_notifyoncheck_payloads(", ("if ch == 'c' {", "if matches!(ch, '3' | 's' | 'T' | 't' | 'w' | 'n') {")),
):
    body = fn_body(exec_wrappers_all, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_proc.rs `{sig}` missing `{needle}`")

if "fn guardrail_120_s6_ipcclient_sudod_and_notifyoncheck_wrappers_classified()" not in exec_tests_proc:
    errors.append("src/confirm_gate_exec_wrapper_proc_tests.rs missing `guardrail_120_s6_ipcclient_sudod_and_notifyoncheck_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_proc ({wrappers_loc}/720L wrappers / "
    f"{len(exec_wrappers_proc.splitlines())}/800L proc / "
    f"{len(exec_tests_proc.splitlines())}/800L proc_tests) + s6-ipcclient/s6-sudod/s6-notifyoncheck hardened"
)
PY
)"; then
  pass "120/120: Confirm Gate s6-ipcclient, s6-sudod & s6-notifyoncheck wrappers ($EXEC_WRAPPERS_120_OUT)"
else
  fail "120/120: Confirm Gate s6-ipcclient, s6-sudod & s6-notifyoncheck wrappers check failed"
fi

# 121. Confirm Gate: s6-ipcserverd, s6-ipcserver-socketbinder & s6-ipcserver-access exec wrappers
if EXEC_WRAPPERS_121_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_wrappers_s6 = pathlib.Path("src/confirm_gate_exec_wrappers_s6.rs").read_text(encoding="utf-8")
exec_wrappers_all = exec_wrappers_proc + "\n" + exec_wrappers_s6
exec_tests_proc = pathlib.Path("src/confirm_gate_exec_wrapper_proc_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 720:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 720 LOC post-consolidation ceiling ({wrappers_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_proc.rs", exec_wrappers_proc),
    ("src/confirm_gate_exec_wrapper_proc_tests.rs", exec_tests_proc),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper if wrapper.starts_with("s6-") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `s6-ipcserverd` / `s6-ipcserver-socketbinder` / `s6-ipcserver-access` arm")

for needle in (
    '"s6-ipcserverd" => extract_s6_ipcserverd_payloads(args, payloads),',
    '"s6-ipcserver-socketbinder" => extract_s6_ipcserver_socketbinder_payloads(args, payloads),',
    '"s6-ipcserver-access" => extract_s6_ipcserver_access_payloads(args, payloads),',
):
    if needle not in exec_wrappers_all:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing dispatch arm `{needle}`")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

for sig, required in (
    ("fn extract_s6_ipcserverd_payloads(", ('scan_posix_wrapper_payloads(args, &[], "vcC", "", None, None, payloads);',)),
    ("fn extract_s6_ipcserver_socketbinder_payloads(", ("if matches!(ch, 'b' | 'a') {",)),
    ("fn extract_s6_ipcserver_access_payloads(", ('scan_posix_wrapper_payloads(args, &[], "vlix", "", None, None, payloads);',)),
):
    body = fn_body(exec_wrappers_all, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_proc.rs `{sig}` missing `{needle}`")

if "fn guardrail_121_s6_ipcserver_family_wrappers_classified()" not in exec_tests_proc:
    errors.append("src/confirm_gate_exec_wrapper_proc_tests.rs missing `guardrail_121_s6_ipcserver_family_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_proc ({wrappers_loc}/720L wrappers / "
    f"{len(exec_wrappers_proc.splitlines())}/800L proc / "
    f"{len(exec_tests_proc.splitlines())}/800L proc_tests) + s6-ipcserverd/socketbinder/access hardened"
)
PY
)"; then
  pass "121/121: Confirm Gate s6-ipcserverd, s6-ipcserver-socketbinder & s6-ipcserver-access wrappers ($EXEC_WRAPPERS_121_OUT)"
else
  fail "121/121: Confirm Gate s6-ipcserverd, s6-ipcserver-socketbinder & s6-ipcserver-access wrappers check failed"
fi

# 122. Confirm Gate: modular shell_helpers split + s6-ipcserver, s6-svlisten1 & s6-ftrig-listen1 wrappers
if EXEC_WRAPPERS_122_OUT="$(python3 - <<'PY'
import pathlib, re, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
shell_helpers = pathlib.Path("src/confirm_gate_shell_helpers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_wrappers_s6 = pathlib.Path("src/confirm_gate_exec_wrappers_s6.rs").read_text(encoding="utf-8")
exec_wrappers_all = exec_wrappers_proc + "\n" + exec_wrappers_s6
exec_tests_proc = pathlib.Path("src/confirm_gate_exec_wrapper_proc_tests.rs").read_text(encoding="utf-8")

errors = []
if '#[path = "confirm_gate_shell_helpers.rs"]' not in confirm_gate:
    errors.append('src/confirm_gate.rs missing `#[path = "confirm_gate_shell_helpers.rs"]`')

wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 640:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 640 LOC post-split ceiling ({wrappers_loc} LOC)")

shell_helpers_loc = len(shell_helpers.splitlines())
if shell_helpers_loc > 200:
    errors.append(f"src/confirm_gate_shell_helpers.rs exceeded 200 LOC ceiling ({shell_helpers_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_proc.rs", exec_wrappers_proc),
    ("src/confirm_gate_exec_wrapper_proc_tests.rs", exec_tests_proc),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper if wrapper.starts_with("s6-") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `s6-ipcserver` / `s6-svlisten1` / `s6-ftrig-listen1` arm")

for needle in (
    '"s6-ipcserver" => extract_s6_ipcserver_payloads(args, payloads),',
    '"s6-svlisten1" => extract_s6_svlisten1_payloads(args, payloads),',
    '"s6-ftrig-listen1" => extract_s6_ftrig_listen1_payloads(args, payloads),',
):
    if needle not in exec_wrappers_all:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing dispatch arm `{needle}`")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

for sig, required in (
    ("fn scan_s6_positional_wrapper_payloads(", ("if i.saturating_add(skip_positionals) < args.len() {",)),
    ("fn extract_s6_ipcserver_payloads(", ('scan_s6_positional_wrapper_payloads(args, "acCbGgu", 1, payloads);',)),
    ("fn extract_s6_svlisten1_payloads(", ('scan_s6_positional_wrapper_payloads(args, "t", 1, payloads);',)),
    ("fn extract_s6_ftrig_listen1_payloads(", ('scan_s6_positional_wrapper_payloads(args, "t", 2, payloads);',)),
):
    body = fn_body(exec_wrappers_all, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_proc.rs `{sig}` missing `{needle}`")

if "fn guardrail_122_s6_ipcserver_svlisten1_and_ftrig_listen1_wrappers_classified()" not in exec_tests_proc:
    errors.append("src/confirm_gate_exec_wrapper_proc_tests.rs missing `guardrail_122_s6_ipcserver_svlisten1_and_ftrig_listen1_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"shell_helpers split ({wrappers_loc}/640L wrappers / {shell_helpers_loc}/200L shell_helpers / "
    f"{len(exec_wrappers_proc.splitlines())}/800L proc / "
    f"{len(exec_tests_proc.splitlines())}/800L proc_tests) + s6-ipcserver/svlisten1/ftrig-listen1 hardened"
)
PY
)"; then
  pass "122/122: Confirm Gate shell_helpers split + s6-ipcserver/svlisten1/ftrig-listen1 ($EXEC_WRAPPERS_122_OUT)"
else
  fail "122/122: Confirm Gate shell_helpers split + s6-ipcserver/svlisten1/ftrig-listen1 check failed"
fi

# 123. Confirm Gate: s6-tcpserver, s6-tcpclient & s6-tcpserver-socketbinder exec wrappers
if EXEC_WRAPPERS_123_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_wrappers_s6 = pathlib.Path("src/confirm_gate_exec_wrappers_s6.rs").read_text(encoding="utf-8")
exec_wrappers_all = exec_wrappers_proc + "\n" + exec_wrappers_s6
exec_tests_proc = pathlib.Path("src/confirm_gate_exec_wrapper_s6_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 640:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 640 LOC ceiling ({wrappers_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_proc.rs", exec_wrappers_proc),
    ("src/confirm_gate_exec_wrapper_s6_tests.rs", exec_tests_proc),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper if wrapper.starts_with("s6-") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `s6-tcpserver` / `s6-tcpclient` / `s6-tcpserver-socketbinder` arm")

for needle in (
    '"s6-tcpserver" => extract_s6_tcpserver_payloads(args, payloads),',
    '"s6-tcpclient" => extract_s6_tcpclient_payloads(args, payloads),',
    '"s6-tcpserver-socketbinder" => extract_s6_tcpserver_socketbinder_payloads(args, payloads),',
):
    if needle not in exec_wrappers_all:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing dispatch arm `{needle}`")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

for sig, required in (
    ("fn extract_s6_tcpserver_payloads(", ('scan_s6_positional_wrapper_payloads(args, "cCbGgu", 2, payloads);',)),
    ("fn extract_s6_tcpclient_payloads(", ('scan_s6_positional_wrapper_payloads(args, "tiplT", 2, payloads);',)),
    ("fn extract_s6_tcpserver_socketbinder_payloads(", ('scan_s6_positional_wrapper_payloads(args, "b", 2, payloads);',)),
):
    body = fn_body(exec_wrappers_all, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_proc.rs `{sig}` missing `{needle}`")

if "fn guardrail_123_s6_tcpserver_tcpclient_and_socketbinder_wrappers_classified()" not in exec_tests_proc:
    errors.append("src/confirm_gate_exec_wrapper_s6_tests.rs missing `guardrail_123_s6_tcpserver_tcpclient_and_socketbinder_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"{wrappers_loc}/640L wrappers / {len(exec_wrappers_proc.splitlines())}/800L proc / "
    f"{len(exec_tests_proc.splitlines())}/800L proc_tests + s6-tcpserver/tcpclient/socketbinder hardened"
)
PY
)"; then
  pass "123/123: Confirm Gate s6-tcpserver, s6-tcpclient & s6-tcpserver-socketbinder ($EXEC_WRAPPERS_123_OUT)"
else
  fail "123/123: Confirm Gate s6-tcpserver, s6-tcpclient & s6-tcpserver-socketbinder check failed"
fi

# 124. Confirm Gate: s6-tcpserverd, s6-tcpserver-access & s6-tlsclient exec wrappers
if EXEC_WRAPPERS_124_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_wrappers_s6 = pathlib.Path("src/confirm_gate_exec_wrappers_s6.rs").read_text(encoding="utf-8")
exec_wrappers_all = exec_wrappers_proc + "\n" + exec_wrappers_s6
exec_tests_proc = pathlib.Path("src/confirm_gate_exec_wrapper_s6_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 640:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 640 LOC ceiling ({wrappers_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_proc.rs", exec_wrappers_proc),
    ("src/confirm_gate_exec_wrapper_s6_tests.rs", exec_tests_proc),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper if wrapper.starts_with("s6-") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `s6-tcpserverd` / `s6-tcpserver-access` / `s6-tlsclient` arm")

for needle in (
    '"s6-tcpserverd" => extract_s6_tcpserverd_payloads(args, payloads),',
    '"s6-tcpserver-access" => extract_s6_tcpserver_access_payloads(args, payloads),',
    '"s6-tlsclient" => extract_s6_tlsclient_payloads(args, payloads),',
):
    if needle not in exec_wrappers_all:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing dispatch arm `{needle}`")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

for sig, required in (
    ("fn extract_s6_tcpserverd_payloads(", ('scan_s6_positional_wrapper_payloads(args, "vcC", 0, payloads);',)),
    ("fn extract_s6_tcpserver_access_payloads(", ('scan_s6_positional_wrapper_payloads(args, "vlBtix", 0, payloads);',)),
    ("fn extract_s6_tlsclient_payloads(", ('scan_s6_positional_wrapper_payloads(args, "tiplTkK", 2, payloads);',)),
):
    body = fn_body(exec_wrappers_all, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_proc.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_proc.rs `{sig}` missing `{needle}`")

if "fn guardrail_124_s6_tcpserverd_access_and_tlsclient_wrappers_classified()" not in exec_tests_proc:
    errors.append("src/confirm_gate_exec_wrapper_s6_tests.rs missing `guardrail_124_s6_tcpserverd_access_and_tlsclient_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"{wrappers_loc}/640L wrappers / {len(exec_wrappers_proc.splitlines())}/800L proc / "
    f"{len(exec_tests_proc.splitlines())}/800L proc_tests + s6-tcpserverd/access/tlsclient hardened"
)
PY
)"; then
  pass "124/124: Confirm Gate s6-tcpserverd, s6-tcpserver-access & s6-tlsclient ($EXEC_WRAPPERS_124_OUT)"
else
  fail "124/124: Confirm Gate s6-tcpserverd, s6-tcpserver-access & s6-tlsclient check failed"
fi

# 125. Confirm Gate: dedicated exec_wrappers_s6 module split + s6-tlsserver, s6-tlsc & s6-tlsd wrappers
if EXEC_WRAPPERS_125_OUT="$(python3 - <<'PY'
import pathlib, re, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_wrappers_s6 = pathlib.Path("src/confirm_gate_exec_wrappers_s6.rs").read_text(encoding="utf-8")
exec_tests_proc = pathlib.Path("src/confirm_gate_exec_wrapper_s6_tests.rs").read_text(encoding="utf-8")

errors = []
if '#[path = "confirm_gate_exec_wrappers_s6.rs"]' not in confirm_gate:
    errors.append('src/confirm_gate.rs missing `#[path = "confirm_gate_exec_wrappers_s6.rs"]`')

wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 620 LOC post-split ceiling ({wrappers_loc} LOC)")

proc_loc = len(exec_wrappers_proc.splitlines())
if proc_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_proc.rs exceeded 450 LOC post-split ceiling ({proc_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_s6.rs", exec_wrappers_s6),
    ("src/confirm_gate_exec_wrapper_s6_tests.rs", exec_tests_proc),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper if wrapper.starts_with("s6-") =>' not in wrappers or 'super::exec_wrappers_s6::extract_s6_payloads(wrapper, args, &mut payloads);' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `s6-*` delegation to `exec_wrappers_s6::extract_s6_payloads`")

for needle in (
    '"s6-tlsserver" => extract_s6_tlsserver_payloads(args, payloads),',
    '"s6-tlsc" => extract_s6_tlsc_payloads(args, payloads),',
    '"s6-tlsd" => extract_s6_tlsd_payloads(args, payloads),',
):
    if needle not in exec_wrappers_s6:
        errors.append(f"src/confirm_gate_exec_wrappers_s6.rs missing dispatch arm `{needle}`")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

for sig, required in (
    ("fn extract_s6_tlsserver_payloads(", ('scan_s6_positional_wrapper_payloads(args, "cCblBtixKkugG", 2, payloads);',)),
    ("fn extract_s6_tlsc_payloads(", ('scan_s6_positional_wrapper_payloads(args, "vKk67", 0, payloads);',)),
    ("fn extract_s6_tlsd_payloads(", ('scan_s6_positional_wrapper_payloads(args, "vKk", 0, payloads);',)),
):
    body = fn_body(exec_wrappers_s6, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_s6.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_s6.rs `{sig}` missing `{needle}`")

if "fn guardrail_125_s6_tlsserver_tlsc_and_tlsd_wrappers_classified()" not in exec_tests_proc:
    errors.append("src/confirm_gate_exec_wrapper_s6_tests.rs missing `guardrail_125_s6_tlsserver_tlsc_and_tlsd_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrappers_s6 split ({wrappers_loc}/620L wrappers / {proc_loc}/450L proc / "
    f"{len(exec_wrappers_s6.splitlines())}/800L s6 / {len(exec_tests_proc.splitlines())}/800L proc_tests) "
    f"+ s6-tlsserver/tlsc/tlsd hardened"
)
PY
)"; then
  pass "125/125: Confirm Gate exec_wrappers_s6 split + s6-tlsserver/tlsc/tlsd ($EXEC_WRAPPERS_125_OUT)"
else
  fail "125/125: Confirm Gate exec_wrappers_s6 split + s6-tlsserver/tlsc/tlsd check failed"
fi

# 126. Confirm Gate: s6-ucspitlsc, s6-ucspitlsd & s6-setsid wrappers
if EXEC_WRAPPERS_126_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_wrappers_s6 = pathlib.Path("src/confirm_gate_exec_wrappers_s6.rs").read_text(encoding="utf-8")
exec_tests_proc = pathlib.Path("src/confirm_gate_exec_wrapper_s6_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 620 LOC ceiling ({wrappers_loc} LOC)")

proc_loc = len(exec_wrappers_proc.splitlines())
if proc_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_proc.rs exceeded 450 LOC ceiling ({proc_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_s6.rs", exec_wrappers_s6),
    ("src/confirm_gate_exec_wrapper_s6_tests.rs", exec_tests_proc),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper if wrapper.starts_with("s6-") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `s6-*` delegation arm")

for needle in (
    '"s6-ucspitlsc" => extract_s6_ucspitlsc_payloads(args, payloads),',
    '"s6-ucspitlsd" => extract_s6_ucspitlsd_payloads(args, payloads),',
    '"s6-setsid" => extract_s6_setsid_payloads(args, payloads),',
):
    if needle not in exec_wrappers_s6:
        errors.append(f"src/confirm_gate_exec_wrappers_s6.rs missing dispatch arm `{needle}`")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

for sig, required in (
    ("fn extract_s6_ucspitlsc_payloads(", ('scan_s6_positional_wrapper_payloads(args, "vKk67", 0, payloads);',)),
    ("fn extract_s6_ucspitlsd_payloads(", ('scan_s6_positional_wrapper_payloads(args, "vKk", 0, payloads);',)),
    ("fn extract_s6_setsid_payloads(", ('scan_s6_positional_wrapper_payloads(args, "d", 0, payloads);',)),
):
    body = fn_body(exec_wrappers_s6, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_s6.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_s6.rs `{sig}` missing `{needle}`")

if "fn guardrail_126_s6_ucspitlsc_ucspitlsd_and_setsid_wrappers_classified()" not in exec_tests_proc:
    errors.append("src/confirm_gate_exec_wrapper_s6_tests.rs missing `guardrail_126_s6_ucspitlsc_ucspitlsd_and_setsid_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"s6-ucspitlsc/ucspitlsd/setsid hardened ({wrappers_loc}/620L wrappers / {proc_loc}/450L proc / "
    f"{len(exec_wrappers_s6.splitlines())}/800L s6 / {len(exec_tests_proc.splitlines())}/800L proc_tests)"
)
PY
)"; then
  pass "126/126: Confirm Gate s6-ucspitlsc, s6-ucspitlsd & s6-setsid wrappers ($EXEC_WRAPPERS_126_OUT)"
else
  fail "126/126: Confirm Gate s6-ucspitlsc, s6-ucspitlsd & s6-setsid wrappers check failed"
fi

# 127. Confirm Gate: exec_wrapper_s6_tests split + s6-env, s6-nice & s6-chroot wrappers
if EXEC_WRAPPERS_127_OUT="$(python3 - <<'PY'
import pathlib, re, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_wrappers_s6 = pathlib.Path("src/confirm_gate_exec_wrappers_s6.rs").read_text(encoding="utf-8")
exec_tests_proc = pathlib.Path("src/confirm_gate_exec_wrapper_proc_tests.rs").read_text(encoding="utf-8")
exec_tests_s6 = pathlib.Path("src/confirm_gate_exec_wrapper_s6_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 620 LOC ceiling ({wrappers_loc} LOC)")

proc_loc = len(exec_wrappers_proc.splitlines())
if proc_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_proc.rs exceeded 450 LOC ceiling ({proc_loc} LOC)")

proc_tests_loc = len(exec_tests_proc.splitlines())
if proc_tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_proc_tests.rs exceeded 450 LOC ceiling after s6 test split ({proc_tests_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_s6.rs", exec_wrappers_s6),
    ("src/confirm_gate_exec_wrapper_s6_tests.rs", exec_tests_s6),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

for needle in (
    '#[path = "confirm_gate_exec_wrapper_s6_tests.rs"]',
    "mod exec_wrapper_s6_tests;",
):
    if needle not in confirm_gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

if 'wrapper if wrapper.starts_with("s6-") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `s6-*` delegation arm")

for needle in (
    '"s6-env" => extract_s6_env_payloads(args, payloads),',
    '"s6-nice" => extract_s6_nice_payloads(args, payloads),',
    '"s6-chroot" => extract_s6_chroot_payloads(args, payloads),',
):
    if needle not in exec_wrappers_s6:
        errors.append(f"src/confirm_gate_exec_wrappers_s6.rs missing dispatch arm `{needle}`")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

for sig, required in (
    ("fn extract_s6_env_payloads(", ("args[i].contains('=')", "quote_shell_argv(&args[i..])")),
    ("fn extract_s6_nice_payloads(", ('scan_s6_positional_wrapper_payloads(args, "n", 0, payloads);',)),
    ("fn extract_s6_chroot_payloads(", ("args.len() > 1", "quote_shell_argv(&args[1..])")),
):
    body = fn_body(exec_wrappers_s6, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_s6.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_s6.rs `{sig}` missing `{needle}`")

if "fn guardrail_127_s6_env_nice_and_chroot_wrappers_classified()" not in exec_tests_s6:
    errors.append("src/confirm_gate_exec_wrapper_s6_tests.rs missing `guardrail_127_s6_env_nice_and_chroot_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"exec_wrapper_s6_tests split ({wrappers_loc}/620L wrappers / {proc_loc}/450L proc / "
    f"{len(exec_wrappers_s6.splitlines())}/800L s6 / {proc_tests_loc}/450L proc_tests / "
    f"{len(exec_tests_s6.splitlines())}/800L s6_tests) + s6-env/nice/chroot hardened"
)
PY
)"; then
  pass "127/127: Confirm Gate exec_wrapper_s6_tests split + s6-env/nice/chroot ($EXEC_WRAPPERS_127_OUT)"
else
  fail "127/127: Confirm Gate exec_wrapper_s6_tests split + s6-env/nice/chroot check failed"
fi

# 128. Confirm Gate: s6-maximumtime, s6-permafailon & s6-sudo wrappers
if EXEC_WRAPPERS_128_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_wrappers_s6 = pathlib.Path("src/confirm_gate_exec_wrappers_s6.rs").read_text(encoding="utf-8")
exec_tests_proc = pathlib.Path("src/confirm_gate_exec_wrapper_proc_tests.rs").read_text(encoding="utf-8")
exec_tests_s6 = pathlib.Path("src/confirm_gate_exec_wrapper_s6_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 620 LOC ceiling ({wrappers_loc} LOC)")

proc_loc = len(exec_wrappers_proc.splitlines())
if proc_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_proc.rs exceeded 450 LOC ceiling ({proc_loc} LOC)")

proc_tests_loc = len(exec_tests_proc.splitlines())
if proc_tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_proc_tests.rs exceeded 450 LOC ceiling ({proc_tests_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_s6.rs", exec_wrappers_s6),
    ("src/confirm_gate_exec_wrapper_s6_tests.rs", exec_tests_s6),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper if wrapper.starts_with("s6-") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `s6-*` delegation arm")

for needle in (
    '"s6-maximumtime" => extract_s6_maximumtime_payloads(args, payloads),',
    '"s6-permafailon" => extract_s6_permafailon_payloads(args, payloads),',
    '"s6-sudo" => extract_s6_sudo_payloads(args, payloads),',
):
    if needle not in exec_wrappers_s6:
        errors.append(f"src/confirm_gate_exec_wrappers_s6.rs missing dispatch arm `{needle}`")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

for sig, required in (
    ("fn extract_s6_maximumtime_payloads(", ('scan_s6_positional_wrapper_payloads(args, "", 1, payloads);',)),
    ("fn extract_s6_permafailon_payloads(", ("args.len() > 3", "quote_shell_argv(&args[3..])")),
    ("fn extract_s6_sudo_payloads(", ('scan_s6_positional_wrapper_payloads(args, "pltT", 1, payloads);',)),
):
    body = fn_body(exec_wrappers_s6, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_s6.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_s6.rs `{sig}` missing `{needle}`")

if "fn guardrail_128_s6_maximumtime_permafailon_and_sudo_wrappers_classified()" not in exec_tests_s6:
    errors.append("src/confirm_gate_exec_wrapper_s6_tests.rs missing `guardrail_128_s6_maximumtime_permafailon_and_sudo_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"s6-maximumtime/permafailon/sudo hardened ({wrappers_loc}/620L wrappers / {proc_loc}/450L proc / "
    f"{len(exec_wrappers_s6.splitlines())}/800L s6 / {proc_tests_loc}/450L proc_tests / "
    f"{len(exec_tests_s6.splitlines())}/800L s6_tests)"
)
PY
)"; then
  pass "128/128: Confirm Gate s6-maximumtime, s6-permafailon & s6-sudo wrappers ($EXEC_WRAPPERS_128_OUT)"
else
  fail "128/128: Confirm Gate s6-maximumtime, s6-permafailon & s6-sudo wrappers check failed"
fi

# 129. Confirm Gate: s6-pivotchroot, s6-connlimit & s6-background-watch wrappers
if EXEC_WRAPPERS_129_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_wrappers_s6 = pathlib.Path("src/confirm_gate_exec_wrappers_s6.rs").read_text(encoding="utf-8")
exec_tests_proc = pathlib.Path("src/confirm_gate_exec_wrapper_proc_tests.rs").read_text(encoding="utf-8")
exec_tests_s6 = pathlib.Path("src/confirm_gate_exec_wrapper_s6_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 620 LOC ceiling ({wrappers_loc} LOC)")

proc_loc = len(exec_wrappers_proc.splitlines())
if proc_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_proc.rs exceeded 450 LOC ceiling ({proc_loc} LOC)")

proc_tests_loc = len(exec_tests_proc.splitlines())
if proc_tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_proc_tests.rs exceeded 450 LOC ceiling ({proc_tests_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_s6.rs", exec_wrappers_s6),
    ("src/confirm_gate_exec_wrapper_s6_tests.rs", exec_tests_s6),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper if wrapper.starts_with("s6-") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `s6-*` delegation arm")

for needle in (
    '"s6-pivotchroot" => extract_s6_pivotchroot_payloads(args, payloads),',
    '"s6-connlimit" => extract_s6_connlimit_payloads(args, payloads),',
    '"s6-background-watch" => extract_s6_background_watch_payloads(args, payloads),',
):
    if needle not in exec_wrappers_s6:
        errors.append(f"src/confirm_gate_exec_wrappers_s6.rs missing dispatch arm `{needle}`")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

for sig, required in (
    ("fn extract_s6_pivotchroot_payloads(", ("args.len() > 2", "quote_shell_argv(&args[2..])")),
    ("fn extract_s6_connlimit_payloads(", ("!args.is_empty()", "quote_shell_argv(args)")),
    (
        "fn extract_s6_background_watch_payloads(",
        ('"timeout-ready" | "notification-fd"', "matches!(ch, 't' | 'd')", "quote_shell_argv(&args[i + 1..])"),
    ),
):
    body = fn_body(exec_wrappers_s6, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_s6.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_s6.rs `{sig}` missing `{needle}`")

if "fn guardrail_129_s6_pivotchroot_connlimit_and_background_watch_wrappers_classified()" not in exec_tests_s6:
    errors.append("src/confirm_gate_exec_wrapper_s6_tests.rs missing `guardrail_129_s6_pivotchroot_connlimit_and_background_watch_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"s6-pivotchroot/connlimit/background-watch hardened ({wrappers_loc}/620L wrappers / {proc_loc}/450L proc / "
    f"{len(exec_wrappers_s6.splitlines())}/800L s6 / {proc_tests_loc}/450L proc_tests / "
    f"{len(exec_tests_s6.splitlines())}/800L s6_tests)"
)
PY
)"; then
  pass "129/129: Confirm Gate s6-pivotchroot, s6-connlimit & s6-background-watch wrappers ($EXEC_WRAPPERS_129_OUT)"
else
  fail "129/129: Confirm Gate s6-pivotchroot, s6-connlimit & s6-background-watch wrappers check failed"
fi

# 130. Confirm Gate: s6-notify-fd-from-socket, s6-notify-socket-from-fd, s6-svlisten & s6-ftrig-listen wrappers
if EXEC_WRAPPERS_130_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_proc = pathlib.Path("src/confirm_gate_exec_wrappers_proc.rs").read_text(encoding="utf-8")
exec_wrappers_s6 = pathlib.Path("src/confirm_gate_exec_wrappers_s6.rs").read_text(encoding="utf-8")
exec_tests_proc = pathlib.Path("src/confirm_gate_exec_wrapper_proc_tests.rs").read_text(encoding="utf-8")
exec_tests_s6 = pathlib.Path("src/confirm_gate_exec_wrapper_s6_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 620 LOC ceiling ({wrappers_loc} LOC)")

proc_loc = len(exec_wrappers_proc.splitlines())
if proc_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_proc.rs exceeded 450 LOC ceiling ({proc_loc} LOC)")

proc_tests_loc = len(exec_tests_proc.splitlines())
if proc_tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_proc_tests.rs exceeded 450 LOC ceiling ({proc_tests_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_s6.rs", exec_wrappers_s6),
    ("src/confirm_gate_exec_wrapper_s6_tests.rs", exec_tests_s6),
):
    loc = len(text.splitlines())
    if loc > 800:
        errors.append(f"{name} exceeded 800 LOC modular ceiling ({loc} LOC)")

if 'wrapper if wrapper.starts_with("s6-") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `s6-*` delegation arm")

for needle in (
    '"s6-notify-fd-from-socket" => extract_s6_notify_fd_from_socket_payloads(args, payloads),',
    '"s6-notify-socket-from-fd" => extract_s6_notify_socket_from_fd_payloads(args, payloads),',
    '"s6-svlisten" => extract_s6_svlisten_payloads(args, payloads),',
    '"s6-ftrig-listen" => extract_s6_ftrig_listen_payloads(args, payloads),',
):
    if needle not in exec_wrappers_s6:
        errors.append(f"src/confirm_gate_exec_wrappers_s6.rs missing dispatch arm `{needle}`")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

for sig, required in (
    ("fn extract_s6_notify_fd_from_socket_payloads(", ('scan_s6_gol_wrapper_index(args, "3t", &["notification-fd", "timeout"])',)),
    ("fn extract_s6_notify_socket_from_fd_payloads(", ('scan_s6_gol_wrapper_index(args, "dt", &["notification-fd", "timeout"])',)),
    ("fn extract_s6_svlisten_payloads(", ('scan_s6_gol_wrapper_index(args, "t", &[])', "extract_s6_el_block_payloads(args, i, payloads)")),
    ("fn extract_s6_ftrig_listen_payloads(", ('scan_s6_gol_wrapper_index(args, "t", &["timeout"])', "extract_s6_el_block_payloads(args, i, payloads)")),
):
    body = fn_body(exec_wrappers_s6, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_s6.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_s6.rs `{sig}` missing `{needle}`")

if "fn guardrail_130_s6_notify_and_el_block_listen_wrappers_classified()" not in exec_tests_s6:
    errors.append("src/confirm_gate_exec_wrapper_s6_tests.rs missing `guardrail_130_s6_notify_and_el_block_listen_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"s6-notify-fd/socket & svlisten/ftrig-listen hardened ({wrappers_loc}/620L wrappers / {proc_loc}/450L proc / "
    f"{len(exec_wrappers_s6.splitlines())}/800L s6 / {proc_tests_loc}/450L proc_tests / "
    f"{len(exec_tests_s6.splitlines())}/800L s6_tests)"
)
PY
)"; then
  pass "130/130: Confirm Gate s6-notify-fd/socket & s6-svlisten/ftrig-listen wrappers ($EXEC_WRAPPERS_130_OUT)"
else
  fail "130/130: Confirm Gate s6-notify-fd/socket & s6-svlisten/ftrig-listen wrappers check failed"
fi

# 131. Confirm Gate: skarnet execline wrappers (execlineb, redirfd, fdmove, fdclose)
if EXEC_WRAPPERS_131_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_execline = pathlib.Path("src/confirm_gate_exec_wrappers_execline.rs").read_text(encoding="utf-8")
exec_tests_execline = pathlib.Path("src/confirm_gate_exec_wrapper_execline_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 620 LOC ceiling ({wrappers_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_execline.rs", exec_wrappers_execline),
    ("src/confirm_gate_exec_wrapper_execline_tests.rs", exec_tests_execline),
):
    loc = len(text.splitlines())
    if loc > 450:
        errors.append(f"{name} exceeded 450 LOC modular ceiling ({loc} LOC)")

if 'wrapper @ ("execlineb" | "redirfd" | "fdmove" | "fdclose") =>' not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `execline` delegation arm")

for needle in (
    '"execlineb" => extract_execlineb_payloads(args, payloads),',
    '"redirfd" => extract_redirfd_payloads(args, payloads),',
    '"fdmove" => extract_fdmove_payloads(args, payloads),',
    '"fdclose" => extract_fdclose_payloads(args, payloads),',
):
    if needle not in exec_wrappers_execline:
        errors.append(f"src/confirm_gate_exec_wrappers_execline.rs missing dispatch arm `{needle}`")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

for sig, required in (
    ("fn extract_execlineb_payloads(", ("if ch == 'c'", "matches!(ch, 'S' | 's')")),
    ("fn extract_redirfd_payloads(", ("skip_bool_opts_index(args, true)", "i.saturating_add(2) < args.len()")),
    ("fn extract_fdmove_payloads(", ("skip_bool_opts_index(args, false)", "i.saturating_add(2) < args.len()")),
    ("fn extract_fdclose_payloads(", ("args.len() > 1", "quote_shell_argv(&args[1..])")),
):
    body = fn_body(exec_wrappers_execline, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_execline.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_execline.rs `{sig}` missing `{needle}`")

if "fn guardrail_131_execline_wrappers_classified()" not in exec_tests_execline:
    errors.append("src/confirm_gate_exec_wrapper_execline_tests.rs missing `guardrail_131_execline_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"execlineb/redirfd/fdmove/fdclose hardened ({wrappers_loc}/620L wrappers / "
    f"{len(exec_wrappers_execline.splitlines())}/450L execline / "
    f"{len(exec_tests_execline.splitlines())}/450L execline_tests)"
)
PY
)"; then
  pass "131/131: Confirm Gate execline wrappers (execlineb, redirfd, fdmove, fdclose) ($EXEC_WRAPPERS_131_OUT)"
else
  fail "131/131: Confirm Gate execline wrappers check failed"
fi

# 132. Confirm Gate: skarnet execline env & state wrappers (emptyenv, export, unexport, cd, umask)
if EXEC_WRAPPERS_132_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_execline = pathlib.Path("src/confirm_gate_exec_wrappers_execline.rs").read_text(encoding="utf-8")
exec_tests_execline = pathlib.Path("src/confirm_gate_exec_wrapper_execline_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 620 LOC ceiling ({wrappers_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_execline.rs", exec_wrappers_execline),
    ("src/confirm_gate_exec_wrapper_execline_tests.rs", exec_tests_execline),
):
    loc = len(text.splitlines())
    if loc > 450:
        errors.append(f"{name} exceeded 450 LOC modular ceiling ({loc} LOC)")

if (
    "wrapper if super::exec_wrappers_execline::is_execline_wrapper(wrapper) => {\n"
    "            super::exec_wrappers_execline::extract_execline_payloads(wrapper, args, &mut payloads);"
) not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing `is_execline_wrapper` delegation arm")

for needle in (
    '"emptyenv" => extract_emptyenv_payloads(args, payloads),',
    '"export" => extract_export_payloads(args, payloads),',
    '"unexport" => extract_unexport_payloads(args, payloads),',
    '"cd" | "execline-cd" => extract_cd_payloads(args, payloads),',
    '"umask" | "execline-umask" => extract_umask_payloads(args, payloads),',
):
    if needle not in exec_wrappers_execline:
        errors.append(f"src/confirm_gate_exec_wrappers_execline.rs missing dispatch arm `{needle}`")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

for sig, required in (
    ("fn extract_emptyenv_payloads(", ("skip_bool_opts_index(args, true)", "quote_shell_argv(&args[i..])")),
    ("fn extract_export_payloads(", ("args.len() >= 3", "!args[0].contains('=')", "quote_shell_argv(&args[2..])")),
    ("fn extract_unexport_payloads(", ("args.len() >= 2", "!args[0].contains('=')", "quote_shell_argv(&args[1..])")),
    ("fn extract_cd_payloads(", ("args.len() > 1", "quote_shell_argv(&args[1..])")),
    ("fn extract_umask_payloads(", ("skip_bool_opts_index(args, true)", "i.saturating_add(1) < args.len()")),
):
    body = fn_body(exec_wrappers_execline, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_execline.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_execline.rs `{sig}` missing `{needle}`")

if "fn guardrail_132_execline_env_and_state_wrappers_classified()" not in exec_tests_execline:
    errors.append("src/confirm_gate_exec_wrapper_execline_tests.rs missing `guardrail_132_execline_env_and_state_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"emptyenv/export/unexport/cd/umask hardened ({wrappers_loc}/620L wrappers / "
    f"{len(exec_wrappers_execline.splitlines())}/450L execline / "
    f"{len(exec_tests_execline.splitlines())}/450L execline_tests)"
)
PY
)"; then
  pass "132/132: Confirm Gate execline env & state wrappers ($EXEC_WRAPPERS_132_OUT)"
else
  fail "132/132: Confirm Gate execline env & state wrappers check failed"
fi

# 133. Confirm Gate: skarnet execline FD, envfile & process-var wrappers (fdswap, fdblock, fdreserve, heredoc, envfile, getcwd, getpid)
if EXEC_WRAPPERS_133_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_execline = pathlib.Path("src/confirm_gate_exec_wrappers_execline.rs").read_text(encoding="utf-8")
exec_tests_execline = pathlib.Path("src/confirm_gate_exec_wrapper_execline_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 620 LOC ceiling ({wrappers_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_execline.rs", exec_wrappers_execline),
    ("src/confirm_gate_exec_wrapper_execline_tests.rs", exec_tests_execline),
):
    loc = len(text.splitlines())
    if loc > 450:
        errors.append(f"{name} exceeded 450 LOC modular ceiling ({loc} LOC)")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

is_wrapper_body = fn_body(exec_wrappers_execline, "fn is_execline_wrapper(")
if is_wrapper_body is None:
    errors.append("src/confirm_gate_exec_wrappers_execline.rs missing `fn is_execline_wrapper(`")
else:
    for name in ("fdswap", "fdblock", "fdreserve", "heredoc", "envfile", "getcwd", "getpid"):
        if f'"{name}"' not in is_wrapper_body:
            errors.append(f"`is_execline_wrapper` missing `\"{name}\"`")

for needle in (
    '"fdswap" => extract_fdswap_payloads(args, payloads),',
    '"fdblock" => extract_fdblock_payloads(args, payloads),',
    '"fdreserve" => extract_fdreserve_payloads(args, payloads),',
    '"heredoc" => extract_heredoc_payloads(args, payloads),',
    '"envfile" => extract_envfile_payloads(args, payloads),',
    '"getcwd" | "getpid" => extract_execline_var_payloads(args, payloads),',
):
    if needle not in exec_wrappers_execline:
        errors.append(f"src/confirm_gate_exec_wrappers_execline.rs missing dispatch arm `{needle}`")

for sig, required in (
    ("fn extract_fdswap_payloads(", ("args.len() > 2", "quote_shell_argv(&args[2..])")),
    ("fn extract_fdblock_payloads(", ("skip_bool_opts_index(args, false)", "i.saturating_add(1) < args.len()")),
    ("fn extract_fdreserve_payloads(", ("args.len() > 1", "quote_shell_argv(&args[1..])")),
    ("fn extract_heredoc_payloads(", ("skip_bool_opts_index(args, false)", "i.saturating_add(2) < args.len()")),
    ("fn extract_envfile_payloads(", ("skip_bool_opts_index(args, false)", "i.saturating_add(1) < args.len()")),
    ("fn extract_execline_var_payloads(", ("skip_bool_opts_index(args, false)", "!args[i].is_empty()", "!args[i].contains('=')")),
):
    body = fn_body(exec_wrappers_execline, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_execline.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_execline.rs `{sig}` missing `{needle}`")

if "fn guardrail_133_execline_fd_envfile_and_var_wrappers_classified()" not in exec_tests_execline:
    errors.append("src/confirm_gate_exec_wrapper_execline_tests.rs missing `guardrail_133_execline_fd_envfile_and_var_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"fdswap/fdblock/fdreserve/heredoc/envfile/getcwd/getpid hardened ({wrappers_loc}/620L wrappers / "
    f"{len(exec_wrappers_execline.splitlines())}/450L execline / "
    f"{len(exec_tests_execline.splitlines())}/450L execline_tests)"
)
PY
)"; then
  pass "133/133: Confirm Gate execline FD/envfile/var wrappers ($EXEC_WRAPPERS_133_OUT)"
else
  fail "133/133: Confirm Gate execline FD/envfile/var wrappers check failed"
fi

# 134) Confirm Gate execline subst/positional/pipe/stdin wrappers (importas, define, elglob,
# elgetpositionals, shift, elgetopt, piperw, withstdinas) with modular LOC ceilings
if EXEC_WRAPPERS_134_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_execline = pathlib.Path("src/confirm_gate_exec_wrappers_execline.rs").read_text(encoding="utf-8")
exec_tests_execline = pathlib.Path("src/confirm_gate_exec_wrapper_execline_tests.rs").read_text(encoding="utf-8")
exec_tests_execline_ext = pathlib.Path("src/confirm_gate_exec_wrapper_execline_ext_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 620 LOC ceiling ({wrappers_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_execline.rs", exec_wrappers_execline),
    ("src/confirm_gate_exec_wrapper_execline_tests.rs", exec_tests_execline),
    ("src/confirm_gate_exec_wrapper_execline_ext_tests.rs", exec_tests_execline_ext),
):
    loc = len(text.splitlines())
    if loc > 450:
        errors.append(f"{name} exceeded 450 LOC modular ceiling ({loc} LOC)")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

is_wrapper_body = fn_body(exec_wrappers_execline, "fn is_execline_wrapper(")
if is_wrapper_body is None:
    errors.append("src/confirm_gate_exec_wrappers_execline.rs missing `fn is_execline_wrapper(`")
else:
    for name in ("importas", "define", "elglob", "elgetpositionals", "shift", "elgetopt", "piperw", "withstdinas"):
        if f'"{name}"' not in is_wrapper_body:
            errors.append(f"`is_execline_wrapper` missing `\"{name}\"`")

dispatch_body = fn_body(exec_wrappers_execline, "fn extract_execline_payloads(")
if dispatch_body is None:
    errors.append("src/confirm_gate_exec_wrappers_execline.rs missing `fn extract_execline_payloads(`")
else:
    for needle in (
        '"importas" => extract_importas_payloads(args, payloads),',
        '"define" | "elglob" => extract_define_or_elglob_payloads(args, payloads),',
        '"elgetpositionals" => extract_elgetpositionals_payloads(args, payloads),',
        '"shift" => extract_shift_payloads(args, payloads),',
        '"elgetopt" => extract_elgetopt_payloads(args, payloads),',
        '"piperw" => extract_piperw_payloads(args, payloads),',
        '"withstdinas" => extract_withstdinas_payloads(args, payloads),',
    ):
        if needle not in dispatch_body:
            errors.append(f"`extract_execline_payloads` missing dispatch arm `{needle}`")

for sig, required in (
    ("fn skip_short_opts_index(", ("value_opts.contains(&ch)", "flag_to_track == Some(ch)")),
    ("fn extract_importas_payloads(", ("skip_short_opts_index(args, &['D', 'd'], Some('S'))", "!args[i].is_empty()")),
    ("fn extract_define_or_elglob_payloads(", ("skip_short_opts_index(args, &['d'], None)", "i.saturating_add(2) < args.len()", "!args[i].is_empty()")),
    ("fn extract_elgetpositionals_payloads(", ("skip_short_opts_index(args, &['P'], None)", "i < args.len()")),
    ("fn extract_shift_payloads(", ("skip_short_opts_index(args, &['n', 'b'], None)", "i < args.len()")),
    ("fn extract_elgetopt_payloads(", ("skip_short_opts_index(args, &['D'], None)", "i.saturating_add(1) < args.len()")),
    ("fn extract_piperw_payloads(", ("args.len() > 2", "quote_shell_argv(&args[2..])")),
    ("fn extract_withstdinas_payloads(", ("skip_short_opts_index(args, &['D'], None)", "!args[i].is_empty()", "!args[i].contains('=')")),
):
    body = fn_body(exec_wrappers_execline, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_execline.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_execline.rs `{sig}` missing `{needle}`")

if "fn guardrail_134_execline_subst_positional_pipe_and_stdin_wrappers_classified()" not in exec_tests_execline_ext:
    errors.append("src/confirm_gate_exec_wrapper_execline_ext_tests.rs missing `guardrail_134_execline_subst_positional_pipe_and_stdin_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"importas/define/elglob/elgetpositionals/shift/elgetopt/piperw/withstdinas hardened ({wrappers_loc}/620L wrappers / "
    f"{len(exec_wrappers_execline.splitlines())}/450L execline / "
    f"{len(exec_tests_execline.splitlines())}/450L execline_tests / "
    f"{len(exec_tests_execline_ext.splitlines())}/450L execline_ext_tests)"
)
PY
)"; then
  pass "134/134: Confirm Gate execline subst/positional/pipe/stdin wrappers ($EXEC_WRAPPERS_134_OUT)"
else
  fail "134/134: Confirm Gate execline subst/positional/pipe/stdin wrappers check failed"
fi

# 135) Confirm Gate execline block control-flow wrappers (foreground, background, pipeline,
# backtick, ifelse, ifthenelse, ifte, tryexec) in sibling module with <=450L ceilings
if EXEC_WRAPPERS_135_OUT="$(python3 - <<'PY'
import pathlib, re, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_execline = pathlib.Path("src/confirm_gate_exec_wrappers_execline.rs").read_text(encoding="utf-8")
exec_wrappers_blocks = pathlib.Path("src/confirm_gate_exec_wrappers_execline_blocks.rs").read_text(encoding="utf-8")
exec_tests_execline = pathlib.Path("src/confirm_gate_exec_wrapper_execline_tests.rs").read_text(encoding="utf-8")
exec_tests_execline_ext = pathlib.Path("src/confirm_gate_exec_wrapper_execline_ext_tests.rs").read_text(encoding="utf-8")

errors = []
if 'mod exec_wrappers_execline_blocks;' not in confirm_gate:
    errors.append("src/confirm_gate.rs missing `mod exec_wrappers_execline_blocks;`")

wrappers_loc = len(wrappers.splitlines())
if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 620 LOC ceiling ({wrappers_loc} LOC)")

for name, text in (
    ("src/confirm_gate_exec_wrappers_execline.rs", exec_wrappers_execline),
    ("src/confirm_gate_exec_wrappers_execline_blocks.rs", exec_wrappers_blocks),
    ("src/confirm_gate_exec_wrapper_execline_tests.rs", exec_tests_execline),
    ("src/confirm_gate_exec_wrapper_execline_ext_tests.rs", exec_tests_execline_ext),
):
    loc = len(text.splitlines())
    if loc > 450:
        errors.append(f"{name} exceeded 450 LOC modular ceiling ({loc} LOC)")

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

is_wrapper_body = fn_body(exec_wrappers_execline, "fn is_execline_wrapper(")
if is_wrapper_body is None or "is_execline_block_wrapper(bin)" not in is_wrapper_body:
    errors.append("`is_execline_wrapper` missing delegation to `is_execline_block_wrapper(bin)`")

extract_wrapper_body = fn_body(exec_wrappers_execline, "fn extract_execline_payloads(")
if (
    extract_wrapper_body is None
    or "extract_execline_block_payloads(" not in extract_wrapper_body
    or "bin, args, payloads" not in extract_wrapper_body
):
    errors.append(
        "`extract_execline_payloads` missing delegation to `extract_execline_block_payloads(bin, args, payloads)`"
    )

block_wrapper_body = fn_body(exec_wrappers_blocks, "fn is_execline_block_wrapper(")
if block_wrapper_body is None:
    errors.append("src/confirm_gate_exec_wrappers_execline_blocks.rs missing `fn is_execline_block_wrapper(`")
else:
    for name in ("foreground", "background", "pipeline", "backtick", "ifelse", "ifthenelse", "ifte", "tryexec"):
        if f'"{name}"' not in block_wrapper_body:
            errors.append(f"`is_execline_block_wrapper` missing `\"{name}\"`")

block_dispatch_body = fn_body(exec_wrappers_blocks, "fn extract_execline_block_payloads(")
if block_dispatch_body is None:
    errors.append("src/confirm_gate_exec_wrappers_execline_blocks.rs missing `fn extract_execline_block_payloads(`")
else:
    for name in ("foreground", "background", "pipeline", "backtick", "ifelse", "ifthenelse", "ifte", "tryexec"):
        needle = f'"{name}" => extract_{name}_payloads(args, payloads),'
        if needle not in block_dispatch_body:
            errors.append(f"`extract_execline_block_payloads` missing dispatch arm `{needle}`")

for sig, required in (
    ("fn parse_execline_block(", ('if first == "{"', "args[j].strip_prefix(' ')")),
    ("fn extract_foreground_payloads(", ("parse_execline_block(args, 0)",)),
    ("fn extract_background_payloads(", ("skip_bool_opts_index(args, false)", "b1.is_empty()")),
    ("fn extract_pipeline_payloads(", ("skip_bool_opts_index(args, false)", "next >= args.len()")),
    ("fn extract_backtick_payloads(", ("skip_short_opts_index(args, &['D'], None)", "var.contains('=')")),
    ("fn extract_ifelse_payloads(", ("skip_bool_opts_index(args, false)", "parse_execline_block(args, next1)")),
    ("fn extract_ifthenelse_payloads(", ("skip_bool_opts_index(args, false)", "parse_execline_block(args, next2)")),
    ("fn extract_ifte_payloads(", ("skip_bool_opts_index(args, false)", "next2 >= args.len()")),
    ("fn extract_tryexec_payloads(", ("skip_short_opts_index(args, &['a'], Some('n'))", "negated && next >= args.len()")),
):
    body = fn_body(exec_wrappers_blocks, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_execline_blocks.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_execline_blocks.rs `{sig}` missing `{needle}`")

if "fn guardrail_135_execline_block_control_flow_wrappers_classified()" not in exec_tests_execline_ext:
    errors.append("src/confirm_gate_exec_wrapper_execline_ext_tests.rs missing `guardrail_135_execline_block_control_flow_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"foreground/background/pipeline/backtick/ifelse/ifthenelse/ifte/tryexec hardened ({wrappers_loc}/620L wrappers / "
    f"{len(exec_wrappers_execline.splitlines())}/450L execline / "
    f"{len(exec_wrappers_blocks.splitlines())}/450L execline_blocks / "
    f"{len(exec_tests_execline.splitlines())}/450L execline_tests / "
    f"{len(exec_tests_execline_ext.splitlines())}/450L execline_ext_tests)"
)
PY
)"; then
  pass "135/135: Confirm Gate execline block control-flow wrappers ($EXEC_WRAPPERS_135_OUT)"
else
  fail "135/135: Confirm Gate execline block control-flow wrappers check failed"
fi

# ── Guardrail 136: Confirm Gate skarnet execline loop/dispatch/substitution wrappers ──
if EXEC_WRAPPERS_136_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
exec_wrappers_blocks = pathlib.Path("src/confirm_gate_exec_wrappers_execline_blocks.rs").read_text(encoding="utf-8")
exec_tests_blocks = pathlib.Path("src/confirm_gate_exec_wrapper_execline_blocks_tests.rs").read_text(encoding="utf-8")
confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
blocks_loc = len(exec_wrappers_blocks.splitlines())
tests_loc = len(exec_tests_blocks.splitlines())

if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 620 LOC modular ceiling ({wrappers_loc} lines)")
if blocks_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_execline_blocks.rs exceeded 450 LOC modular ceiling ({blocks_loc} lines)")
if tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_execline_blocks_tests.rs exceeded 450 LOC modular ceiling ({tests_loc} lines)")

if '#[path = "confirm_gate_exec_wrapper_execline_blocks_tests.rs"]' not in confirm_gate:
    errors.append('src/confirm_gate.rs missing `#[path = "confirm_gate_exec_wrapper_execline_blocks_tests.rs"]`')

def fn_body(src, sig):
    idx = src.find(sig)
    if idx < 0:
        return None
    m = re.search(r"\n(?:pub(?:\([^)]*\))?\s+)?fn ", src[idx + len(sig):])
    return src[idx:] if not m else src[idx:idx + len(sig) + m.start()]

block_wrapper_body = fn_body(exec_wrappers_blocks, "fn is_execline_block_wrapper(")
if block_wrapper_body is None:
    errors.append("src/confirm_gate_exec_wrappers_execline_blocks.rs missing `fn is_execline_block_wrapper(`")
else:
    for name in ("forx", "forstdin", "forbacktickx", "loopwhilex", "multidefine", "multisubstitute", "export-array", "runblock"):
        if f'"{name}"' not in block_wrapper_body:
            errors.append(f"`is_execline_block_wrapper` missing `\"{name}\"`")

block_dispatch_body = fn_body(exec_wrappers_blocks, "fn extract_execline_block_payloads(")
if block_dispatch_body is None:
    errors.append("src/confirm_gate_exec_wrappers_execline_blocks.rs missing `fn extract_execline_block_payloads(`")
else:
    for name, fn_name in (
        ("forx", "extract_forx_payloads"),
        ("forstdin", "extract_forstdin_payloads"),
        ("forbacktickx", "extract_forbacktickx_payloads"),
        ("loopwhilex", "extract_loopwhilex_payloads"),
        ("multidefine", "extract_multidefine_payloads"),
        ("multisubstitute", "extract_multisubstitute_payloads"),
        ("export-array", "extract_export_array_payloads"),
        ("runblock", "extract_runblock_payloads"),
    ):
        needle = f'"{name}" => {fn_name}(args, payloads),'
        if needle not in block_dispatch_body:
            errors.append(f"`extract_execline_block_payloads` missing dispatch arm `{needle}`")

for sig, required in (
    ("fn extract_forx_payloads(", ("skip_short_opts_index(args, &['P', 'o', 'x'], None)", "b1.is_empty() || next >= args.len()")),
    ("fn extract_forstdin_payloads(", ("skip_short_opts_index(args, &['P', 'd', 'o', 'x'], None)", "i + 1 >= args.len()")),
    ("fn extract_forbacktickx_payloads(", ("skip_short_opts_index(args, &['P', 'd', 'o', 'x'], None)", "var.is_empty()", "push_non_empty_argv(&b1, payloads)")),
    ("fn extract_loopwhilex_payloads(", ('"--ok-codes"', '"--exclude-codes"', "matches!(ch, 'o' | 'x')")),
    ("fn extract_multidefine_payloads(", ("skip_short_opts_index(args, &['d'], None)", "b1.is_empty() || next >= args.len()")),
    ("fn extract_multisubstitute_payloads(", ("parse_execline_block(args, 0)", "next >= args.len()")),
    ("fn extract_export_array_payloads(", ("skip_short_opts_index(args, &['d'], None)", "var.contains('=')")),
    ("fn extract_runblock_payloads(", ("skip_short_opts_index(args, &['n'], Some('r'))", "n == 0 && !flagr")),
):
    body = fn_body(exec_wrappers_blocks, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_execline_blocks.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_execline_blocks.rs `{sig}` missing `{needle}`")

if "fn guardrail_136_execline_loop_and_substitution_wrappers_classified()" not in exec_tests_blocks:
    errors.append("src/confirm_gate_exec_wrapper_execline_blocks_tests.rs missing `guardrail_136_execline_loop_and_substitution_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"forx/forstdin/forbacktickx/loopwhilex/multidefine/multisubstitute/export-array/runblock hardened "
    f"({wrappers_loc}/620L wrappers / {blocks_loc}/450L execline_blocks / {tests_loc}/450L execline_blocks_tests)"
)
PY
)"; then
  pass "136/136: Confirm Gate execline loop/dispatch/substitution wrappers ($EXEC_WRAPPERS_136_OUT)"
else
  fail "136/136: Confirm Gate execline loop/dispatch/substitution wrappers check failed"
fi

# ── Guardrail 137: Confirm Gate secret-injection & credential-exec wrappers ──
if EXEC_WRAPPERS_137_OUT="$(python3 - <<'PY'
from pathlib import Path
import sys

gate = Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
secrets = Path("src/confirm_gate_exec_wrappers_secrets.rs").read_text(encoding="utf-8")
secrets_tests = Path("src/confirm_gate_exec_wrapper_secrets_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
secrets_loc = len(secrets.splitlines())
tests_loc = len(secrets_tests.splitlines())

if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeds 620 LOC ceiling ({wrappers_loc} LOC)")
if secrets_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_secrets.rs exceeds 450 LOC ceiling ({secrets_loc} LOC)")
if tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_secrets_tests.rs exceeds 450 LOC ceiling ({tests_loc} LOC)")

for needle in (
    '#[path = "confirm_gate_exec_wrappers_secrets.rs"]',
    "mod exec_wrappers_secrets;",
    '#[path = "confirm_gate_exec_wrapper_secrets_tests.rs"]',
    "mod exec_wrapper_secrets_tests;",
):
    if needle not in gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

for needle in (
    "wrapper if super::exec_wrappers_secrets::is_secrets_wrapper(wrapper) => {",
    "super::exec_wrappers_secrets::extract_secrets_payloads(wrapper, args, &mut payloads);",
):
    if needle not in wrappers:
        errors.append(f"src/confirm_gate_wrappers.rs missing `{needle}`")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start == -1:
        return None
    brace = src.find("{", start)
    if brace == -1:
        return None
    depth = 0
    for idx in range(brace, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[brace : idx + 1]
    return None

pred_body = fn_body(secrets, "pub(super) fn is_secrets_wrapper(")
if pred_body is None:
    errors.append("src/confirm_gate_exec_wrappers_secrets.rs missing `pub(super) fn is_secrets_wrapper(`")
else:
    for name in ("op", "doppler", "infisical", "dotenvx", "aws-vault", "chamber", "sops"):
        if f'"{name}"' not in pred_body:
            errors.append(f"`is_secrets_wrapper` missing `\"{name}\"`")

dispatch_body = fn_body(secrets, "pub(super) fn extract_secrets_payloads(")
if dispatch_body is None:
    errors.append("src/confirm_gate_exec_wrappers_secrets.rs missing `pub(super) fn extract_secrets_payloads(`")
else:
    for name, fn_name in (
        ("op", "extract_op_payloads"),
        ("doppler", "extract_doppler_payloads"),
        ("infisical", "extract_infisical_payloads"),
        ("dotenvx", "extract_dotenvx_payloads"),
        ("aws-vault", "extract_aws_vault_payloads"),
        ("chamber", "extract_chamber_payloads"),
        ("sops", "extract_sops_payloads"),
    ):
        needle = f'"{name}" => {fn_name}(args, payloads),'
        if needle not in dispatch_body:
            errors.append(f"`extract_secrets_payloads` missing dispatch arm `{needle}`")

for sig, required in (
    ("fn extract_run_subcommand_payloads(", ("shell_cmds", "extract_short_c_command")),
    ("fn extract_op_payloads(", ("--env-file", "--environment", "extract_run_subcommand_payloads")),
    ("fn extract_doppler_payloads(", ("allow_long_command: true", 'non_exec_subcmd: Some("clean")')),
    ("fn extract_infisical_payloads(", ("allow_long_command: true", "allow_short_c_command: true")),
    ("fn extract_dotenvx_payloads(", ('two_char_val: &["-fk", "-fv"]', "v_is_version: false")),
    ("fn extract_aws_vault_payloads(", ("saw_profile", 'arg == "--json"', "short_bundle_has_flag")),
    ("fn extract_chamber_payloads(", ("service_count > 0", "--strict-value", "&['r', 'b'], false)")),
    ("fn extract_sops_payloads(", ('"exec-env" | "exec-file"', "i + 2 == args.len()")),
):
    body = fn_body(secrets, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_secrets.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_secrets.rs `{sig}` missing `{needle}`")

if "fn guardrail_137_secret_injection_wrappers_classified()" not in secrets_tests:
    errors.append("src/confirm_gate_exec_wrapper_secrets_tests.rs missing `guardrail_137_secret_injection_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"op/doppler/infisical/dotenvx/aws-vault/chamber/sops hardened "
    f"({wrappers_loc}/620L wrappers / {secrets_loc}/450L secrets / {tests_loc}/450L secrets_tests)"
)
PY
)"; then
  pass "137/137: Confirm Gate secret-injection & credential-exec wrappers ($EXEC_WRAPPERS_137_OUT)"
else
  fail "137/137: Confirm Gate secret-injection & credential-exec wrappers check failed"
fi

# ── Guardrail 138: Confirm Gate dev-runtime & environment-exec wrappers ──
if EXEC_WRAPPERS_138_OUT="$(python3 - <<'PY'
from pathlib import Path
import sys

gate = Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
dev = Path("src/confirm_gate_exec_wrappers_dev.rs").read_text(encoding="utf-8")
dev_tests = Path("src/confirm_gate_exec_wrapper_dev_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
dev_loc = len(dev.splitlines())
tests_loc = len(dev_tests.splitlines())

if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeds 620 LOC ceiling ({wrappers_loc} LOC)")
if dev_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_dev.rs exceeds 450 LOC ceiling ({dev_loc} LOC)")
if tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_dev_tests.rs exceeds 450 LOC ceiling ({tests_loc} LOC)")

for needle in (
    '#[path = "confirm_gate_exec_wrappers_dev.rs"]',
    "mod exec_wrappers_dev;",
    '#[path = "confirm_gate_exec_wrapper_dev_tests.rs"]',
    "mod exec_wrapper_dev_tests;",
):
    if needle not in gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

if "super::exec_wrappers_dev::extract_dev_payloads(cmd, args, &mut payloads)" not in wrappers:
    errors.append("src/confirm_gate_wrappers.rs missing dev wrapper dispatch")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start == -1:
        return None
    brace = src.find("{", start)
    if brace == -1:
        return None
    depth = 0
    for idx in range(brace, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[brace : idx + 1]
    return None

dispatch_body = fn_body(dev, "pub(super) fn extract_dev_payloads(")
if dispatch_body is None:
    errors.append("src/confirm_gate_exec_wrappers_dev.rs missing `pub(super) fn extract_dev_payloads(`")
else:
    for needle in (
        '"uv" => extract_uv_payloads(args, payloads),',
        '"poetry" => extract_poetry_payloads(args, payloads),',
        '"pipenv" => extract_pipenv_payloads(args, payloads),',
        '"conda" | "mamba" | "micromamba" => extract_conda_payloads(args, payloads),',
        '"mise" => extract_mise_payloads(args, payloads),',
        '"asdf" => extract_asdf_payloads(args, payloads),',
        '"bundle" | "bundler" => extract_bundle_payloads(args, payloads),',
        '"nix" => extract_nix_payloads(args, payloads),',
        '"nix-shell" => extract_nix_shell_payloads(args, payloads),',
    ):
        if needle not in dispatch_body:
            errors.append(f"`extract_dev_payloads` missing dispatch arm `{needle}`")

for sig, required in (
    ("fn extract_uv_payloads(", ('subcmd: "run"', "v_is_version: false", "--python-preference", "--preview-features")),
    ("fn extract_poetry_payloads(", ('subcmd: "run"', "v_is_version: false")),
    ("fn extract_pipenv_payloads(", ('subcmd: "run"', "v_is_version: false", "--pypi-mirror")),
    ("fn extract_conda_payloads(", ('subcmd: "run"', "v_is_version: false", "--log-level", "--console")),
    ("fn extract_asdf_payloads(", ('subcmd: "exec"', "v_is_version: false")),
    ("fn extract_bundle_payloads(", ('subcmd: "exec"', "v_is_version: true", "upper_v_is_version: false", "--retry")),
    ("fn extract_mise_payloads(", ('"exec" | "x"', "shell_cmds", "extract_short_c_command")),
    ("fn extract_nix_payloads(", ('"develop" | "shell"', "scan_nix_short_bundle", "--arg-from-file", "--override-flake", "NixShortScan::TwoArg")),
    ("fn extract_nix_shell_payloads(", ("--run", "--command", "shell_cmds")),
):
    body = fn_body(dev, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_dev.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_dev.rs `{sig}` missing `{needle}`")

if "fn guardrail_138_dev_runtime_wrappers_classified()" not in dev_tests:
    errors.append("src/confirm_gate_exec_wrapper_dev_tests.rs missing `guardrail_138_dev_runtime_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"uv/poetry/pipenv/conda/mamba/micromamba/mise/asdf/bundle/nix/nix-shell hardened "
    f"({wrappers_loc}/620L wrappers / {dev_loc}/450L dev / {tests_loc}/450L dev_tests)"
)
PY
)"; then
  pass "138/138: Confirm Gate dev-runtime & environment-exec wrappers ($EXEC_WRAPPERS_138_OUT)"
else
  fail "138/138: Confirm Gate dev-runtime & environment-exec wrappers check failed"
fi

if EXEC_WRAPPERS_139_OUT="$(python3 - <<'PY'
import pathlib, sys

errors = []
wrappers_path = pathlib.Path("src/confirm_gate_wrappers.rs")
dev_path = pathlib.Path("src/confirm_gate_exec_wrappers_dev.rs")
container_path = pathlib.Path("src/confirm_gate_exec_wrappers_container.rs")
tests_path = pathlib.Path("src/confirm_gate_exec_wrapper_container_tests.rs")

for p in (wrappers_path, dev_path, container_path, tests_path):
    if not p.exists():
        errors.append(f"missing {p}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

wrappers = wrappers_path.read_text()
dev = dev_path.read_text()
container = container_path.read_text()
container_tests = tests_path.read_text()

wrappers_loc = len(wrappers.splitlines())
dev_loc = len(dev.splitlines())
container_loc = len(container.splitlines())
tests_loc = len(container_tests.splitlines())

if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs grew to {wrappers_loc}L (max 620L)")
if dev_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_dev.rs grew to {dev_loc}L (max 450L)")
if container_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_container.rs grew to {container_loc}L (max 450L)")
if tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_container_tests.rs grew to {tests_loc}L (max 450L)")

if "#[allow(" in container:
    errors.append("src/confirm_gate_exec_wrappers_container.rs must not contain #[allow(...)]")
for forbidden in ("unsafe", ".unwrap(", ".expect(", "panic!", "todo!", "unimplemented!", "dbg!"):
    if forbidden in container:
        errors.append(f"src/confirm_gate_exec_wrappers_container.rs must not contain `{forbidden}`")

if "super::exec_wrappers_container::extract_container_payloads(bin, args, payloads)" not in dev:
    errors.append("src/confirm_gate_exec_wrappers_dev.rs must delegate fallback to `extract_container_payloads`")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start == -1:
        return None
    brace = src.find("{", start)
    if brace == -1:
        return None
    depth = 0
    for idx in range(brace, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[brace : idx + 1]
    return None

dispatch_body = fn_body(container, "pub(super) fn extract_container_payloads(")
if dispatch_body is None:
    errors.append("src/confirm_gate_exec_wrappers_container.rs missing `pub(super) fn extract_container_payloads(`")
else:
    for needle in (
        '"docker" | "podman" | "nerdctl" => extract_oci_payloads(args, payloads),',
        '"docker-compose" => extract_compose_payloads(args, payloads, true),',
        '"podman-compose" => extract_compose_payloads(args, payloads, false),',
        '"kubectl" | "oc" => extract_kubectl_payloads(args, payloads),',
        '"incus" | "lxc" => extract_incus_payloads(args, payloads),',
        '"distrobox" => extract_distrobox_payloads(args, payloads),',
        '"distrobox-enter" => extract_distrobox_enter_payloads(args, payloads),',
        '"toolbox" => extract_toolbox_payloads(args, payloads),',
    ):
        if needle not in dispatch_body:
            errors.append(f"`extract_container_payloads` missing dispatch arm `{needle}`")

for sig, required in (
    ("fn extract_after_one_target(", ("target_omitted", "--latest", "--cidfile")),
    ("fn extract_oci_payloads(", ('"exec"', '"container"', '"compose"', "--preserve-fds", "GLOBAL_LONG")),
    ("fn extract_compose_payloads(", ('"exec"', '"run"', "--project-name")),
    ("fn extract_compose_run_payloads(", ("--entrypoint", "--volume", "--platform", "entrypoint")),
    ("fn extract_kubectl_payloads(", ('"exec"', "--kubeconfig", "--kuberc", "--proxy-url", "--loglevel", "extract_cobra_exec_payloads")),
    ("fn extract_incus_payloads(", ('"exec"', "--project", "--cwd", "extract_cobra_exec_payloads")),
    ("fn extract_distrobox_payloads(", ('"enter"', "extract_distrobox_enter_payloads")),
    ("fn extract_distrobox_enter_payloads(", ("short_bundle_contains(arg, 'e', VAL_SHORT)", "--additional-flags")),
    ("fn extract_toolbox_payloads(", ('"run"', "--preserve-fds", "--log-level", "GLOBAL_LONG")),
):
    body = fn_body(container, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_container.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_container.rs `{sig}` missing `{needle}`")

if "fn guardrail_139_container_k8s_vm_wrappers_classified()" not in container_tests:
    errors.append("src/confirm_gate_exec_wrapper_container_tests.rs missing `guardrail_139_container_k8s_vm_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"docker/podman/nerdctl/compose/kubectl/oc/incus/lxc/distrobox/toolbox hardened "
    f"({wrappers_loc}/620L wrappers / {dev_loc}/450L dev / {container_loc}/450L container / {tests_loc}/450L container_tests)"
)
PY
)"; then
  pass "139/139: Confirm Gate container, Kubernetes & VM exec wrappers ($EXEC_WRAPPERS_139_OUT)"
else
  fail "139/139: Confirm Gate container, Kubernetes & VM exec wrappers check failed"
fi

if EXEC_WRAPPERS_140_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
container = pathlib.Path("src/confirm_gate_exec_wrappers_container.rs").read_text(encoding="utf-8")
vm = pathlib.Path("src/confirm_gate_exec_wrappers_vm.rs").read_text(encoding="utf-8")
vm_tests = pathlib.Path("src/confirm_gate_exec_wrapper_vm_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
container_loc = len(container.splitlines())
vm_loc = len(vm.splitlines())
tests_loc = len(vm_tests.splitlines())

if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs grew to {wrappers_loc} lines (max 620)")
if container_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_container.rs grew to {container_loc} lines (max 450)")
if vm_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_vm.rs grew to {vm_loc} lines (max 450)")
if tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_vm_tests.rs grew to {tests_loc} lines (max 450)")

for pat, label in (
    (r"\bunsafe\b", "unsafe"),
    (r"#\[allow\(", "#[allow(...)]"),
    (r"\.unwrap\(", ".unwrap("),
    (r"\.expect\(", ".expect("),
    (r"\b(?:panic|todo|unimplemented|unreachable|dbg)!", "panicking/debug macro"),
):
    if re.search(pat, vm):
        errors.append(f"src/confirm_gate_exec_wrappers_vm.rs contains forbidden `{label}`")

if "super::exec_wrappers_vm::extract_vm_payloads(bin, args, payloads)" not in container:
    errors.append("src/confirm_gate_exec_wrappers_container.rs must delegate fallback to `extract_vm_payloads`")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start == -1:
        return None
    brace = src.find("{", start)
    if brace == -1:
        return None
    depth = 0
    for idx in range(brace, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[brace : idx + 1]
    return None

dispatch_body = fn_body(vm, "pub(super) fn extract_vm_payloads(")
if dispatch_body is None:
    errors.append("src/confirm_gate_exec_wrappers_vm.rs missing `pub(super) fn extract_vm_payloads(`")
else:
    for needle in (
        '"wsl" | "wsl.exe" => extract_wsl_payloads(args, payloads),',
        '"multipass" => extract_multipass_payloads(args, payloads),',
        '"limactl" => extract_limactl_payloads(args, payloads),',
        '"lima" => extract_lima_payloads(args, payloads),',
        '"colima" => extract_colima_payloads(args, payloads),',
        '"orb" => extract_orb_payloads(args, payloads, false),',
        '"orbctl" => extract_orb_payloads(args, payloads, true),',
        '"vagrant" => extract_vagrant_payloads(args, payloads),',
        '"devcontainer" => extract_devcontainer_payloads(args, payloads),',
        '"finch" => super::exec_wrappers_container::extract_oci_payloads(args, payloads),',
    ):
        if needle not in dispatch_body:
            errors.append(f"`extract_vm_payloads` missing dispatch arm `{needle}`")

for sig, required in (
    ("fn extract_wsl_payloads(", ("--distribution", "--distribution-id", "--shell-type", "--exec", "--shutdown")),
    ("fn extract_multipass_payloads(", ('"exec"', "--working-directory", "extract_after_one_target")),
    ("fn extract_limactl_payloads(", ('"shell"', "--log-level", "LIMA_VAL_LONG")),
    ("fn extract_lima_payloads(", ("extract_direct_payloads", "LIMA_VAL_LONG")),
    ("fn extract_colima_payloads(", ('"ssh" | "exec" | "x"', "--profile", "is_colima_profile_flag")),
    ("fn extract_orb_payloads(", ('"run"', "--machine", "--workdir", "MGMT_SUBS")),
    ("fn extract_vagrant_payloads(", ('"ssh"', "--command", "'B'", "SSH_VAL_SHORT")),
    ("fn extract_devcontainer_payloads(", ('"exec"', "--workspace-folder", "--remote-env")),
):
    body = fn_body(vm, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_vm.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_vm.rs `{sig}` missing `{needle}`")

if "fn guardrail_140_vm_wsl_dev_env_wrappers_classified()" not in vm_tests:
    errors.append("src/confirm_gate_exec_wrapper_vm_tests.rs missing `guardrail_140_vm_wsl_dev_env_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"wsl/multipass/limactl/lima/colima/orb/orbctl/vagrant/devcontainer/finch hardened "
    f"({wrappers_loc}/620L wrappers / {container_loc}/450L container / {vm_loc}/450L vm / {tests_loc}/450L vm_tests)"
)
PY
)"; then
  pass "140/140: Confirm Gate VM, WSL & dev-environment exec wrappers ($EXEC_WRAPPERS_140_OUT)"
else
  fail "140/140: Confirm Gate VM, WSL & dev-environment exec wrappers check failed"
fi

# 141. Confirm Gate JS/TS package-runner & toolchain version-manager exec wrappers
#      (volta, fnm, nvm, pyenv, rbenv, proto, npm, npx, pnpm, pnpx, yarn, bun, bunx).
if EXEC_WRAPPERS_141_OUT="$(python3 - << 'PY'
import pathlib, re, sys

gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
vm = pathlib.Path("src/confirm_gate_exec_wrappers_vm.rs").read_text(encoding="utf-8")
pkg = pathlib.Path("src/confirm_gate_exec_wrappers_pkg.rs").read_text(encoding="utf-8")
pkg_tests = pathlib.Path("src/confirm_gate_exec_wrapper_pkg_tests.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
vm_loc = len(vm.splitlines())
pkg_loc = len(pkg.splitlines())
tests_loc = len(pkg_tests.splitlines())

if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeded 620L ceiling ({wrappers_loc}L)")
if vm_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_vm.rs exceeded 450L ceiling ({vm_loc}L)")
if pkg_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_pkg.rs exceeded 450L ceiling ({pkg_loc}L)")
if tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_pkg_tests.rs exceeded 450L ceiling ({tests_loc}L)")

for needle in (
    '#[path = "confirm_gate_exec_wrappers_pkg.rs"]',
    "mod exec_wrappers_pkg;",
    '#[path = "confirm_gate_exec_wrapper_pkg_tests.rs"]',
    "mod exec_wrapper_pkg_tests;",
):
    if needle not in gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

if "super::exec_wrappers_pkg::extract_pkg_payloads(bin, args, payloads)" not in vm:
    errors.append("src/confirm_gate_exec_wrappers_vm.rs missing fallback to `extract_pkg_payloads`")

for label, pat in (
    ("unsafe", r"\bunsafe\b"),
    ("#[allow(...)]", r"#\s*\[\s*allow\s*\("),
    (".unwrap()/.expect()", r"\.\s*(?:unwrap|expect)\s*\("),
    ("panicking macro", r"\b(?:panic|todo|unimplemented|unreachable|dbg)!"),
):
    if re.search(pat, pkg):
        errors.append(f"src/confirm_gate_exec_wrappers_pkg.rs contains forbidden `{label}`")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start < 0:
        return None
    brace = src.find("{", start)
    if brace < 0:
        return None
    depth = 0
    for idx in range(brace, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    return None

dispatch_body = fn_body(pkg, "pub(super) fn extract_pkg_payloads(")
if dispatch_body is None:
    errors.append("src/confirm_gate_exec_wrappers_pkg.rs missing `extract_pkg_payloads`")
else:
    for needle in (
        '"volta"',
        '"fnm"',
        '"nvm"',
        '"pyenv" | "rbenv"',
        '"proto"',
        '"npm"',
        '"npx"',
        '"pnpm"',
        '"pnpx"',
        '"yarn"',
        '"bun"',
        '"bunx"',
    ):
        if needle not in dispatch_body:
            errors.append(f"`extract_pkg_payloads` missing dispatch arm `{needle}`")

for sig, required in (
    ("fn extract_volta_payloads(", ('"run"', "--node", "--npm", "--pnpm", "--yarn", "--env")),
    ("fn extract_fnm_payloads(", ('"exec"', "--using", "--fnm-dir", "--version-file-strategy")),
    ("fn extract_nvm_payloads(", ('"exec"', "--lts", "is_nvm_version_token")),
    ("fn extract_shim_exec_payloads(", ('"exec"',)),
    ("fn extract_proto_payloads(", ('"exec"', '"run"', "--on-missing")),
    ("fn extract_npm_payloads(", ('"exec" | "x"', "extract_npm_exec_body", "--node-options", "'L'")),
    ("fn extract_npm_exec_body(", ("--call", "--package", "--node-options", "char_indices")),
    ("fn extract_pnpm_payloads(", ('"exec"', '"dlx"', "--shell-mode", "extract_pnpm_sub_body")),
    ("fn extract_pnpm_sub_body(", ("--shell-mode", "short_bundle_has", "push_pnpm_payload")),
    ("fn extract_yarn_payloads(", ('"exec"', '"dlx"', "--cwd", "--package")),
    ("fn extract_bun_payloads(", ('"x"', "--require", "'p'", "extract_bunx_body")),
    ("fn extract_bunx_body(", ("--minimum-release-age", "extract_after_flags")),
):
    body = fn_body(pkg, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_pkg.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_pkg.rs `{sig}` missing `{needle}`")

if "fn guardrail_141_pkg_and_version_manager_wrappers_classified()" not in pkg_tests:
    errors.append("src/confirm_gate_exec_wrapper_pkg_tests.rs missing `guardrail_141_pkg_and_version_manager_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"volta/fnm/nvm/pyenv/rbenv/proto/npm/npx/pnpm/pnpx/yarn/bun/bunx hardened "
    f"({wrappers_loc}/620L wrappers / {vm_loc}/450L vm / {pkg_loc}/450L pkg / {tests_loc}/450L pkg_tests)"
)
PY
)"; then
  pass "141/141: Confirm Gate JS/TS package-runner & version-manager exec wrappers ($EXEC_WRAPPERS_141_OUT)"
else
  fail "141/141: Confirm Gate JS/TS package-runner & version-manager exec wrappers check failed"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "Guardrails FAILED." >&2
  exit 1
fi

# 142. Guardrail #142: Confirm Gate Cloud/PaaS & HPC/cluster exec wrappers
if EXEC_WRAPPERS_142_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers_path = pathlib.Path("src/confirm_gate_wrappers.rs")
pkg_path = pathlib.Path("src/confirm_gate_exec_wrappers_pkg.rs")
cloud_path = pathlib.Path("src/confirm_gate_exec_wrappers_cloud.rs")
tests_path = pathlib.Path("src/confirm_gate_exec_wrapper_cloud_tests.rs")
confirm_gate_path = pathlib.Path("src/confirm_gate.rs")

errors = []
for p in (wrappers_path, pkg_path, cloud_path, tests_path, confirm_gate_path):
    if not p.exists():
        errors.append(f"Missing required file: {p}")
if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

wrappers = wrappers_path.read_text(encoding="utf-8")
pkg = pkg_path.read_text(encoding="utf-8")
cloud = cloud_path.read_text(encoding="utf-8")
cloud_tests = tests_path.read_text(encoding="utf-8")
confirm_gate = confirm_gate_path.read_text(encoding="utf-8")

wrappers_loc = len(wrappers.splitlines())
pkg_loc = len(pkg.splitlines())
cloud_loc = len(cloud.splitlines())
tests_loc = len(cloud_tests.splitlines())

if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeds 620L ceiling ({wrappers_loc}L)")
if pkg_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_pkg.rs exceeds 450L ceiling ({pkg_loc}L)")
if cloud_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_cloud.rs exceeds 450L ceiling ({cloud_loc}L)")
if tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_cloud_tests.rs exceeds 450L ceiling ({tests_loc}L)")

if re.search(r"\bunsafe\b", cloud):
    errors.append("src/confirm_gate_exec_wrappers_cloud.rs must not contain unsafe")
if "#[allow(" in cloud:
    errors.append("src/confirm_gate_exec_wrappers_cloud.rs must not contain #[allow(...)]")
if re.search(r"\.\s*(?:unwrap|expect)\s*\(", cloud) or re.search(
    r"\b(?:panic|todo|unimplemented|unreachable|dbg)!", cloud
):
    errors.append("src/confirm_gate_exec_wrappers_cloud.rs must not use panicking macros/unwrap/expect")

for needle in (
    '#[path = "confirm_gate_exec_wrappers_cloud.rs"]',
    "mod exec_wrappers_cloud;",
    '#[path = "confirm_gate_exec_wrapper_cloud_tests.rs"]',
    "mod exec_wrapper_cloud_tests;",
):
    if needle not in confirm_gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")
if 'super::exec_wrappers_cloud::extract_cloud_payloads(' not in pkg:
    errors.append("src/confirm_gate_exec_wrappers_pkg.rs must delegate fallback to `extract_cloud_payloads`")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start < 0:
        return None
    brace = src.find("{", start)
    if brace < 0:
        return None
    depth = 0
    for idx in range(brace, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    return None

dispatch_body = fn_body(cloud, "pub(super) fn extract_cloud_payloads(")
if dispatch_body is None:
    errors.append("src/confirm_gate_exec_wrappers_cloud.rs missing `extract_cloud_payloads`")
else:
    for needle in (
        '"fly" | "flyctl"',
        '"railway"',
        '"heroku"',
        '"gcloud"',
        '"doctl"',
        '"srun" | "salloc"',
        '"mpirun" | "mpiexec" | "orterun"',
    ):
        if needle not in dispatch_body:
            errors.append(f"`extract_cloud_payloads` missing dispatch arm `{needle}`")

for sig, required in (
    ("fn extract_fly_payloads(", ('"ssh"', '"console"', "--command", "char_indices")),
    ("fn extract_railway_payloads(", ('"run"', "--service", "--environment", "--project")),
    ("fn extract_heroku_payloads(", ('"run" | "run:detached"', "--app", "--size", "--env")),
    ("fn extract_gcloud_payloads(", ('"compute"', '"ssh"', "--command", "OPENSSH_VAL_SHORT")),
    ("fn extract_doctl_payloads(", ('"compute"', '"ssh"', "--ssh-command", "--ssh-port")),
    ("fn extract_slurm_payloads(", ("--partition", "--ntasks", "--cpus-per-task", "--wait", "'F'", "'W'", "(false, true)", "extract_after_flags")),
    ("fn extract_mpi_payloads(", ('":"', '"mca"', "ONE_VAL_NAMES")),
):
    body = fn_body(cloud, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_cloud.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_cloud.rs `{sig}` missing `{needle}`")

if "fn guardrail_142_cloud_and_cluster_wrappers_classified()" not in cloud_tests:
    errors.append("src/confirm_gate_exec_wrapper_cloud_tests.rs missing `guardrail_142_cloud_and_cluster_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"fly/flyctl/railway/heroku/gcloud/doctl/srun/salloc/mpirun/mpiexec/orterun hardened "
    f"({wrappers_loc}/620L wrappers / {pkg_loc}/450L pkg / {cloud_loc}/450L cloud / {tests_loc}/450L cloud_tests)"
)
PY
)"; then
  pass "142/142: Confirm Gate Cloud/PaaS & HPC/cluster exec wrappers ($EXEC_WRAPPERS_142_OUT)"
else
  fail "142/142: Confirm Gate Cloud/PaaS & HPC/cluster exec wrappers check failed"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "Guardrails FAILED." >&2
  exit 1
fi

# 143. Guardrail #143: Confirm Gate Remote SSH, Bastion & Parallel-SSH exec wrappers
if EXEC_WRAPPERS_143_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wrappers_path = pathlib.Path("src/confirm_gate_wrappers.rs")
cloud_path = pathlib.Path("src/confirm_gate_exec_wrappers_cloud.rs")
ssh_path = pathlib.Path("src/confirm_gate_exec_wrappers_ssh.rs")
tests_path = pathlib.Path("src/confirm_gate_exec_wrapper_ssh_tests.rs")
confirm_gate_path = pathlib.Path("src/confirm_gate.rs")

errors = []
for p in (wrappers_path, cloud_path, ssh_path, tests_path, confirm_gate_path):
    if not p.exists():
        errors.append(f"Missing required file: {p}")
if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

wrappers = wrappers_path.read_text(encoding="utf-8")
cloud = cloud_path.read_text(encoding="utf-8")
ssh = ssh_path.read_text(encoding="utf-8")
ssh_tests = tests_path.read_text(encoding="utf-8")
confirm_gate = confirm_gate_path.read_text(encoding="utf-8")

wrappers_loc = len(wrappers.splitlines())
cloud_loc = len(cloud.splitlines())
ssh_loc = len(ssh.splitlines())
tests_loc = len(ssh_tests.splitlines())

if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeds 620L ceiling ({wrappers_loc}L)")
if cloud_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_cloud.rs exceeds 450L ceiling ({cloud_loc}L)")
if ssh_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_ssh.rs exceeds 450L ceiling ({ssh_loc}L)")
if tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_ssh_tests.rs exceeds 450L ceiling ({tests_loc}L)")

if re.search(r"\bunsafe\b", ssh):
    errors.append("src/confirm_gate_exec_wrappers_ssh.rs must not contain unsafe")
if re.search(r"#\s*\[\s*allow\s*\(", ssh):
    errors.append("src/confirm_gate_exec_wrappers_ssh.rs must not contain #[allow(...)]")
if re.search(r"\.\s*(?:unwrap|expect)\s*\(", ssh) or re.search(
    r"\b(?:panic|todo|unimplemented|unreachable|dbg)!", ssh
):
    errors.append("src/confirm_gate_exec_wrappers_ssh.rs must not use panicking macros/unwrap/expect")

for needle in (
    '#[path = "confirm_gate_exec_wrappers_ssh.rs"]',
    "mod exec_wrappers_ssh;",
    '#[path = "confirm_gate_exec_wrapper_ssh_tests.rs"]',
    "mod exec_wrapper_ssh_tests;",
):
    if needle not in confirm_gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")
if 'super::exec_wrappers_ssh::extract_ssh_payloads(' not in cloud:
    errors.append("src/confirm_gate_exec_wrappers_cloud.rs must delegate fallback to `extract_ssh_payloads`")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start < 0:
        return None
    brace = src.find("{", start)
    if brace < 0:
        return None
    depth = 0
    for idx in range(brace, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    return None

dispatch_body = fn_body(ssh, "pub(super) fn extract_ssh_payloads(")
if dispatch_body is None:
    errors.append("src/confirm_gate_exec_wrappers_ssh.rs missing `extract_ssh_payloads`")
else:
    for needle in (
        '"ssh"',
        '"autossh"',
        '"tailscale"',
        '"gh"',
        '"tsh"',
        '"pdsh"',
        '"pssh" | "parallel-ssh"',
        '"mosh"',
        '"mosh-server"',
    ):
        if needle not in dispatch_body:
            errors.append(f"`extract_ssh_payloads` missing dispatch arm `{needle}`")

for sig, required in (
    ("fn extract_ssh_option_cmd(", ("proxycommand", "localcommand", "remotecommand", '"match"')),
    ("fn extract_openssh_style(", ("extract_ssh_option_cmd", "saw_no_remote", "push_remote_cmd")),
    ("fn extract_autossh_payloads(", ("AUTOSSH_VAL_SHORT", "'M'")),
    ("fn extract_tailscale_payloads(", ('"--socket"', '"ssh"')),
    ("fn extract_gh_payloads(", ('"codespace" | "cs"', '"ssh"', '"--config=true"', "PERSISTENT_LONG")),
    ("fn extract_tsh_payloads(", ('"ssh"', "--proxy", "extract_openssh_style")),
    ("fn extract_pdsh_payloads(", ("NON_EXEC_SHORT", "'q'", "'L'", "'P'", "'j'", "extract_openssh_style")),
    ("fn extract_pssh_payloads(", ("--hosts", "'h'", "Some('O')", "extract_openssh_style")),
    ("fn extract_mosh_payloads(", ("--port", '"--ssh"', '"--client"', '"--server"', "push_argv_payload")),
    ("fn extract_mosh_server_payloads(", ('"new"', "push_argv_payload")),
):
    body = fn_body(ssh, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_ssh.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_ssh.rs `{sig}` missing `{needle}`")

if "fn guardrail_143_ssh_and_parallel_ssh_wrappers_classified()" not in ssh_tests:
    errors.append("src/confirm_gate_exec_wrapper_ssh_tests.rs missing `guardrail_143_ssh_and_parallel_ssh_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"ssh/autossh/tailscale/gh/tsh/pdsh/pssh/parallel-ssh/mosh/mosh-server hardened "
    f"({wrappers_loc}/620L wrappers / {cloud_loc}/450L cloud / {ssh_loc}/450L ssh / {tests_loc}/450L ssh_tests)"
)
PY
)"; then
  pass "143/143: Confirm Gate Remote SSH, Bastion & Parallel-SSH exec wrappers ($EXEC_WRAPPERS_143_OUT)"
else
  fail "143/143: Confirm Gate Remote SSH, Bastion & Parallel-SSH exec wrappers check failed"
fi

# 144. Confirm Gate: Infra, Orchestration & Config-Management exec wrappers
#      (ansible, salt, salt-ssh, nomad, consul, envconsul, consul-template, aws, az, fab)
if EXEC_WRAPPERS_144_OUT="$(python3 - <<'PY'
import pathlib, re, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
ssh = pathlib.Path("src/confirm_gate_exec_wrappers_ssh.rs").read_text(encoding="utf-8")
infra = pathlib.Path("src/confirm_gate_exec_wrappers_infra.rs").read_text(encoding="utf-8")
cloud = pathlib.Path("src/confirm_gate_exec_wrappers_infra_cloud.rs").read_text(encoding="utf-8")
infra_tests = pathlib.Path("src/confirm_gate_exec_wrapper_infra_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
ssh_loc = len(ssh.splitlines())
infra_loc = len(infra.splitlines())
cloud_loc = len(cloud.splitlines())
tests_loc = len(infra_tests.splitlines())

if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeds 620L ceiling ({wrappers_loc}L)")
if ssh_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_ssh.rs exceeds 450L ceiling ({ssh_loc}L)")
if infra_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_infra.rs exceeds 450L ceiling ({infra_loc}L)")
if cloud_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_infra_cloud.rs exceeds 450L ceiling ({cloud_loc}L)")
if tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_infra_tests.rs exceeds 450L ceiling ({tests_loc}L)")

for fname, src in (
    ("src/confirm_gate_exec_wrappers_infra.rs", infra),
    ("src/confirm_gate_exec_wrappers_infra_cloud.rs", cloud),
):
    if re.search(r"#\s*\[\s*allow\s*\(", src):
        errors.append(f"{fname} must not contain #[allow(...)]")
    if re.search(r"\bunsafe\b", src):
        errors.append(f"{fname} must not contain `unsafe`")
    for forbidden in (".unwrap()", ".expect(", "panic!(", "todo!(", "unimplemented!(", "unreachable!(", "dbg!("):
        if forbidden in src:
            errors.append(f"{fname} must not contain `{forbidden}`")

for needle in (
    '#[path = "confirm_gate_exec_wrappers_infra.rs"]',
    "mod exec_wrappers_infra;",
    '#[path = "confirm_gate_exec_wrapper_infra_tests.rs"]',
    "mod exec_wrapper_infra_tests;",
):
    if needle not in confirm_gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

if "super::exec_wrappers_infra::extract_infra_payloads(bin, args, payloads)" not in ssh:
    errors.append("src/confirm_gate_exec_wrappers_ssh.rs missing delegation to `exec_wrappers_infra::extract_infra_payloads`")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start < 0:
        return None
    brace = src.find("{", start)
    if brace < 0:
        return None
    depth = 0
    for idx in range(brace, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    return None

dispatch_body = fn_body(infra, "pub(super) fn extract_infra_payloads(")
if dispatch_body is None:
    errors.append("src/confirm_gate_exec_wrappers_infra.rs missing `extract_infra_payloads`")
else:
    for needle in (
        '"ansible"',
        '"salt"',
        '"salt-ssh"',
        '"nomad"',
        '"consul"',
        '"envconsul"',
        '"consul-template"',
        '"aws"',
        '"az"',
        '"fab"',
    ):
        if needle not in dispatch_body:
            errors.append(f"`extract_infra_payloads` missing dispatch arm `{needle}`")

for src, fname, sig, required in (
    (infra, "confirm_gate_exec_wrappers_infra.rs", "fn extract_ansible_payloads(", ('"--list-hosts"', '"--module-name"', '"--args"', "ansible.builtin.shell", "ansible.builtin.script", '"cmd="')),
    (infra, "confirm_gate_exec_wrappers_infra.rs", "fn extract_salt_payloads(", ('"--raw"', '"cmd.run"', '"cmd.run_chroot"', '"cmd.exec_code"', '"cmd.powershell"')),
    (infra, "confirm_gate_exec_wrappers_infra.rs", "fn extract_nomad_payloads(", ('"alloc"', '"exec"', 'Some("command")', 'Some("job")', "scan_go_tail_payloads")),
    (infra, "confirm_gate_exec_wrappers_infra.rs", "fn extract_consul_payloads(", ('"exec"', '"lock"', "lock-delay", "scan_go_tail_payloads")),
    (infra, "confirm_gate_exec_wrappers_infra.rs", "fn extract_envconsul_payloads(", ("consul-addr", "scan_go_tail_payloads")),
    (infra, "confirm_gate_exec_wrappers_infra.rs", "fn extract_consul_template_payloads(", ('Some("exec")', "parse_template_hook: true", "scan_go_tail_payloads")),
    (cloud, "confirm_gate_exec_wrappers_infra_cloud.rs", "pub(super) fn extract_aws_payloads(", ('"ecs"', '"execute-command"', '"ssm"', '"send-command"', '"--parameters"', "extract_flag_values")),
    (cloud, "confirm_gate_exec_wrappers_infra_cloud.rs", "pub(super) fn extract_az_payloads(", ('"container"', '"--exec-command"', '"aks"', '"--scripts"', "find_subcommand_index", "extract_flag_values")),
    (infra, "confirm_gate_exec_wrappers_infra.rs", "fn extract_fab_payloads(", ('"--"', '"--list"', "push_cmd_tail")),
):
    body = fn_body(src, sig)
    if body is None:
        errors.append(f"src/{fname} missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/{fname} `{sig}` missing `{needle}`")

if "fn guardrail_144_infra_and_orchestration_wrappers_classified()" not in infra_tests:
    errors.append("src/confirm_gate_exec_wrapper_infra_tests.rs missing `guardrail_144_infra_and_orchestration_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"ansible/salt/salt-ssh/nomad/consul/envconsul/consul-template/aws/az/fab hardened "
    f"({wrappers_loc}/620L wrappers / {ssh_loc}/450L ssh / {infra_loc}/450L infra / {cloud_loc}/450L cloud / {tests_loc}/450L infra_tests)"
)
PY
)"; then
  pass "144/144: Confirm Gate Infra, Orchestration & Config-Management exec wrappers ($EXEC_WRAPPERS_144_OUT)"
else
  fail "144/144: Confirm Gate Infra, Orchestration & Config-Management exec wrappers check failed"
fi

# 145. Confirm Gate Parallel, Watcher, Benchmark & Procfile exec wrappers
if EXEC_WRAPPERS_145_OUT="$(python3 - <<'PY'
import pathlib, re, sys

confirm_gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
infra = pathlib.Path("src/confirm_gate_exec_wrappers_infra.rs").read_text(encoding="utf-8")
runners = pathlib.Path("src/confirm_gate_exec_wrappers_runners.rs").read_text(encoding="utf-8")
runners_tests = pathlib.Path("src/confirm_gate_exec_wrapper_runners_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
infra_loc = len(infra.splitlines())
runners_loc = len(runners.splitlines())
tests_loc = len(runners_tests.splitlines())

if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeds 620L ceiling ({wrappers_loc}L)")
if infra_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_infra.rs exceeds 450L ceiling ({infra_loc}L)")
if runners_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_runners.rs exceeds 450L ceiling ({runners_loc}L)")
if tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_runners_tests.rs exceeds 450L ceiling ({tests_loc}L)")

if re.search(r"#\s*\[\s*allow\s*\(", runners):
    errors.append("src/confirm_gate_exec_wrappers_runners.rs must not contain #[allow(...)]")
if re.search(r"\bunsafe\b", runners):
    errors.append("src/confirm_gate_exec_wrappers_runners.rs must not contain `unsafe`")
for forbidden in (".unwrap()", ".expect(", "panic!(", "todo!(", "unimplemented!(", "unreachable!(", "dbg!("):
    if forbidden in runners:
        errors.append(f"src/confirm_gate_exec_wrappers_runners.rs must not contain `{forbidden}`")

for needle in (
    '#[path = "confirm_gate_exec_wrappers_runners.rs"]',
    "mod exec_wrappers_runners;",
    '#[path = "confirm_gate_exec_wrapper_runners_tests.rs"]',
    "mod exec_wrapper_runners_tests;",
):
    if needle not in confirm_gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

if "super::exec_wrappers_runners::extract_runner_payloads(bin, args, payloads)" not in infra:
    errors.append("src/confirm_gate_exec_wrappers_infra.rs missing delegation to `exec_wrappers_runners::extract_runner_payloads`")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start < 0:
        return None
    brace = src.find("{", start)
    if brace < 0:
        return None
    depth = 0
    for idx in range(brace, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    return None

dispatch_body = fn_body(runners, "pub(super) fn extract_runner_payloads(")
if dispatch_body is None:
    errors.append("src/confirm_gate_exec_wrappers_runners.rs missing `extract_runner_payloads`")
else:
    for needle in (
        '"parallel"',
        '"fd" | "fdfind"',
        '"hyperfine"',
        '"nodemon"',
        '"reflex"',
        '"cargo-watch"',
        '"concurrently"',
        '"chokidar"',
        '"foreman" | "overmind" | "honcho"',
    ):
        if needle not in dispatch_body:
            errors.append(f"`extract_runner_payloads` missing dispatch arm `{needle}`")

for sig, required in (
    ("fn scan_short_exec_flag(", ("non_exec_chars", "exec_chars", "ShortExec::Handled")),
    ("fn extract_flag_cmd_payloads(", ("scan_short_exec_flag", "step_flag_token", "push_cmd_tail")),
    ("fn extract_parallel_payloads(", ('":::"', "--dry-run", "(false, true)", "push_cmd_tail")),
    ("fn extract_fd_payloads(", ('"--exec"', '"--exec-batch"', "step_flag_token", "push_cmd_tail")),
    ("fn extract_hyperfine_payloads(", ('"--prepare"', '"--cleanup"', '"--setup"', '"--conclude"', '"--parameter-list="', "(false, true)")),
    ("fn extract_reflex_payloads(", ("inverse-regex", "push_cmd_tail")),
    ("fn extract_cargo_watch_payloads(", ('"--shell"', "(false, true)", "extract_flag_cmd_payloads")),
    ("fn extract_concurrently_payloads(", ('"--"', "step_flag_token", "(true, false)")),
    ("fn extract_procfile_run_payloads(", ('"run"', "find_subcommand_index", "push_cmd_tail")),
):
    body = fn_body(runners, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_runners.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_runners.rs `{sig}` missing `{needle}`")

if "fn guardrail_145_parallel_watcher_benchmark_and_runner_wrappers_classified()" not in runners_tests:
    errors.append("src/confirm_gate_exec_wrapper_runners_tests.rs missing `guardrail_145_parallel_watcher_benchmark_and_runner_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"parallel/fd/fdfind/hyperfine/nodemon/reflex/cargo-watch/concurrently/chokidar/foreman/overmind/honcho hardened "
    f"({wrappers_loc}/620L wrappers / {infra_loc}/450L infra / {runners_loc}/450L runners / {tests_loc}/450L runners_tests)"
)
PY
)"; then
  pass "145/145: Confirm Gate Parallel, Watcher, Benchmark & Procfile exec wrappers ($EXEC_WRAPPERS_145_OUT)"
else
  fail "145/145: Confirm Gate Parallel, Watcher, Benchmark & Procfile exec wrappers check failed"
fi

# 146. Confirm Gate Sandbox, Multiplexer, Task-Queue & Moreutils exec wrappers (Guardrail #146):
#    systemd-nspawn, machinectl, jexec, flatpak, zellij, byobu, byobu-tmux, byobu-screen,
#    pueue, ts, tsp, nq, mispipe, pee, expect.
if EXEC_WRAPPERS_146_OUT="$(python3 - <<'PY'
import pathlib, re, sys

gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")
runners = pathlib.Path("src/confirm_gate_exec_wrappers_runners.rs").read_text(encoding="utf-8")
sandbox = pathlib.Path("src/confirm_gate_exec_wrappers_sandbox.rs").read_text(encoding="utf-8")
sandbox_tests = pathlib.Path("src/confirm_gate_exec_wrapper_sandbox_tests.rs").read_text(encoding="utf-8")

errors = []
wrappers_loc = len(wrappers.splitlines())
runners_loc = len(runners.splitlines())
sandbox_loc = len(sandbox.splitlines())
tests_loc = len(sandbox_tests.splitlines())

if wrappers_loc > 620:
    errors.append(f"src/confirm_gate_wrappers.rs exceeds 620L ceiling ({wrappers_loc}L)")
if runners_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_runners.rs exceeds 450L ceiling ({runners_loc}L)")
if sandbox_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_sandbox.rs exceeds 450L ceiling ({sandbox_loc}L)")
if tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_sandbox_tests.rs exceeds 450L ceiling ({tests_loc}L)")

for bad in ("#[allow(", ".unwrap()", ".expect(", "panic!(", "todo!(", "unimplemented!(", "unreachable!(", "dbg!("):
    if bad in sandbox:
        errors.append(f"src/confirm_gate_exec_wrappers_sandbox.rs contains forbidden `{bad}`")
if re.search(r"\bunsafe\b", sandbox):
    errors.append("src/confirm_gate_exec_wrappers_sandbox.rs contains forbidden `unsafe`")

if not re.search(r'#\[path\s*=\s*"confirm_gate_exec_wrappers_sandbox\.rs"\]\s*mod\s+exec_wrappers_sandbox;', gate):
    errors.append("src/confirm_gate.rs missing `exec_wrappers_sandbox` module declaration")
if not re.search(r'#\[path\s*=\s*"confirm_gate_exec_wrapper_sandbox_tests\.rs"\]\s*mod\s+exec_wrapper_sandbox_tests;', gate):
    errors.append("src/confirm_gate.rs missing `exec_wrapper_sandbox_tests` test module declaration")
if "super::exec_wrappers_sandbox::extract_sandbox_payloads(bin, args, payloads)" not in runners:
    errors.append("src/confirm_gate_exec_wrappers_runners.rs does not delegate to `extract_sandbox_payloads`")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start < 0:
        return None
    brace = src.find("{", start)
    if brace < 0:
        return None
    depth = 0
    for idx in range(brace, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    return None

dispatch_body = fn_body(sandbox, "pub(super) fn extract_sandbox_payloads(")
if dispatch_body is None:
    errors.append("src/confirm_gate_exec_wrappers_sandbox.rs missing `extract_sandbox_payloads`")
else:
    for needle in (
        '"systemd-nspawn"',
        '"machinectl"',
        '"jexec"',
        '"flatpak"',
        '"zellij"',
        '"byobu" | "byobu-tmux" | "byobu-screen"',
        '"pueue"',
        '"ts" | "tsp"',
        '"nq"',
        '"mispipe" | "pee"',
        '"expect"',
    ):
        if needle not in dispatch_body:
            errors.append(f"`extract_sandbox_payloads` missing dispatch arm `{needle}`")

for sig, required in (
    ("fn extract_tail_after_opts(", ("step_flag_token", "push_cmd_tail", "skip_positionals")),
    ("fn extract_machinectl_shell_payloads(", ('"shell"', "find_subcommand_index", "extract_tail_after_opts")),
    ("fn extract_flatpak_run_payloads(", ('"--command="', '"run"', "find_subcommand_index", "push_cmd_tail")),
    ("fn extract_zellij_run_payloads(", ('"run" | "r"', "find_subcommand_index", "(false, true)")),
    ("fn extract_byobu_payloads(", ('"new-session"', '"split-window"', '"run-shell"', '"respawn-pane"', "(false, true)", "(true, true)", "(false, false)")),
    ("fn extract_pueue_add_payloads(", ('"add"', "find_subcommand_index", "(false, true)")),
    ("fn extract_ts_payloads(", ("QUERY_SHORT", "step_flag_token", "push_cmd_tail")),
    ("fn extract_multi_shell_arg_payloads(", ('"--"', "step_flag_token")),
    ("fn extract_expect_payloads(", ('"spawn "', '"exec "', '"system "', "(true, false)")),
):
    body = fn_body(sandbox, sig)
    if body is None:
        errors.append(f"src/confirm_gate_exec_wrappers_sandbox.rs missing `{sig}`")
    else:
        for needle in required:
            if needle not in body:
                errors.append(f"src/confirm_gate_exec_wrappers_sandbox.rs `{sig}` missing `{needle}`")

if "fn guardrail_146_sandbox_mux_queue_and_moreutils_wrappers_classified()" not in sandbox_tests:
    errors.append("src/confirm_gate_exec_wrapper_sandbox_tests.rs missing `guardrail_146_sandbox_mux_queue_and_moreutils_wrappers_classified`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"systemd-nspawn/machinectl/jexec/flatpak/zellij/byobu/pueue/ts/tsp/nq/mispipe/pee/expect hardened "
    f"({wrappers_loc}/620L wrappers / {runners_loc}/450L runners / {sandbox_loc}/450L sandbox / {tests_loc}/450L sandbox_tests)"
)
PY
)"; then
  pass "146/146: Confirm Gate Sandbox, Multiplexer, Task-Queue & Moreutils exec wrappers ($EXEC_WRAPPERS_146_OUT)"
else
  fail "146/146: Confirm Gate Sandbox, Multiplexer, Task-Queue & Moreutils exec wrappers check failed"
fi

if EXEC_WRAPPERS_147_OUT="$(python3 - <<'PY'
import pathlib, re, sys

gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
sandbox = pathlib.Path("src/confirm_gate_exec_wrappers_sandbox.rs").read_text(encoding="utf-8")
gtfo = pathlib.Path("src/confirm_gate_exec_wrappers_gtfo.rs").read_text(encoding="utf-8")
gtfo_ext = pathlib.Path("src/confirm_gate_exec_wrappers_gtfo_ext.rs").read_text(encoding="utf-8")
gtfo_tests = pathlib.Path("src/confirm_gate_exec_wrapper_gtfo_tests.rs").read_text(encoding="utf-8")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start == -1:
        return None
    brace = src.find("{", start)
    if brace == -1:
        return None
    depth, idx, in_str, in_chr, esc = 0, brace, False, False, False
    while idx < len(src):
        ch = src[idx]
        if esc:
            esc = False
        elif in_str:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif in_chr:
            if ch == "\\":
                esc = True
            elif ch == "'":
                in_chr = False
        elif ch == '"':
            in_str = True
        elif ch == "'" and idx + 2 < len(src) and (src[idx + 2] == "'" or (src[idx + 1] == "\\" and idx + 3 < len(src) and src[idx + 3] == "'")):
            in_chr = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[brace : idx + 1]
        idx += 1
    return None

errors = []
gtfo_loc = len(gtfo.splitlines())
gtfo_ext_loc = len(gtfo_ext.splitlines())
tests_loc = len(gtfo_tests.splitlines())
sandbox_loc = len(sandbox.splitlines())

if sandbox_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_sandbox.rs exceeds 450L ceiling ({sandbox_loc}L)")
if gtfo_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_gtfo.rs exceeds 450L ceiling ({gtfo_loc}L)")
if gtfo_ext_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrappers_gtfo_ext.rs exceeds 450L ceiling ({gtfo_ext_loc}L)")
if tests_loc > 450:
    errors.append(f"src/confirm_gate_exec_wrapper_gtfo_tests.rs exceeds 450L ceiling ({tests_loc}L)")

FORBIDDEN_PATTERNS = (
    (r"#\s*!?\s*\[\s*allow\s*\(", "#[allow("),
    (r"\.\s*unwrap\s*\(", ".unwrap("),
    (r"\.\s*expect\s*\(", ".expect("),
    (r"\b(?:panic|todo|unimplemented|unreachable|dbg)\s*!\s*[\(\[\{]", "panic/debug macro"),
    (r"\bunsafe\b", "unsafe"),
)
for fname, src in (
    ("src/confirm_gate_exec_wrappers_gtfo.rs", gtfo),
    ("src/confirm_gate_exec_wrappers_gtfo_ext.rs", gtfo_ext),
):
    for pat, label in FORBIDDEN_PATTERNS:
        if re.search(pat, src):
            errors.append(f"{fname} contains forbidden `{label}`")

if not re.search(r'#\[path\s*=\s*"confirm_gate_exec_wrappers_gtfo\.rs"\]\s*mod\s+exec_wrappers_gtfo;', gate):
    errors.append("src/confirm_gate.rs missing `exec_wrappers_gtfo` module declaration")
if not re.search(r'#\[path\s*=\s*"confirm_gate_exec_wrappers_gtfo_ext\.rs"\]\s*mod\s+exec_wrappers_gtfo_ext;', gate):
    errors.append("src/confirm_gate.rs missing `exec_wrappers_gtfo_ext` module declaration")
if not re.search(r'#\[path\s*=\s*"confirm_gate_exec_wrapper_gtfo_tests\.rs"\]\s*mod\s+exec_wrapper_gtfo_tests;', gate):
    errors.append("src/confirm_gate.rs missing `exec_wrapper_gtfo_tests` test module declaration")

sandbox_dispatch = fn_body(sandbox, "pub(super) fn extract_sandbox_payloads(")
if sandbox_dispatch is None or "super::exec_wrappers_gtfo::extract_gtfo_payloads(bin, args, payloads)" not in sandbox_dispatch:
    errors.append("`extract_sandbox_payloads` does not delegate to `extract_gtfo_payloads`")

gtfo_dispatch = fn_body(gtfo, "pub(super) fn extract_gtfo_payloads(")
if gtfo_dispatch is None:
    errors.append("src/confirm_gate_exec_wrappers_gtfo.rs missing `extract_gtfo_payloads`")
else:
    for needle in (
        '"tar" | "gtar"',
        '"rsync"',
        '"git"',
        '"make" | "gmake" | "bmake"',
        "super::exec_wrappers_gtfo_ext::extract_gtfo_ext_payloads(bin, args, payloads)",
    ):
        if needle not in gtfo_dispatch:
            errors.append(f"`extract_gtfo_payloads` missing `{needle}`")

gtfo_ext_dispatch = fn_body(gtfo_ext, "pub(super) fn extract_gtfo_ext_payloads(")
if gtfo_ext_dispatch is None:
    errors.append("src/confirm_gate_exec_wrappers_gtfo_ext.rs missing `extract_gtfo_ext_payloads`")
else:
    for needle in (
        '"sqlite3"',
        '"psql"',
        '"mysql" | "mariadb"',
        '"nc" | "ncat" | "netcat"',
        '"socat"',
        '"snap"',
        '"bpftrace"',
        '"dtrace"',
    ):
        if needle not in gtfo_ext_dispatch:
            errors.append(f"`extract_gtfo_ext_payloads` missing `{needle}`")

make_shell_body = fn_body(gtfo, "fn push_make_shell_exprs(")
if make_shell_body is None or 'bytes[i..].starts_with(b"$(shell ")' not in make_shell_body:
    errors.append("`push_make_shell_exprs` must use byte-slice UTF-8-safe prefix matching")

c_sys_body = fn_body(gtfo_ext, "fn push_c_system_calls(")
if c_sys_body is None or 'bytes[i..].starts_with(b"system")' not in c_sys_body:
    errors.append("`push_c_system_calls` must use byte-slice UTF-8-safe prefix matching")

for test_fn in (
    "fn guardrail_147_archive_transfer_vcs_db_net_trace_build_wrappers_classified()",
    "fn guardrail_147_round2_bypass_and_hardening_regressions()",
    "fn guardrail_147_utf8_and_short_prefix_safety()",
    "fn guardrail_147_pty_start_symmetry_and_double_dash_stops()",
):
    if test_fn not in gtfo_tests:
        errors.append(f"src/confirm_gate_exec_wrapper_gtfo_tests.rs missing `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"tar/rsync/git/make/sqlite3/psql/mysql/nc/socat/snap/bpftrace/dtrace hardened "
    f"({gtfo_loc}/450L gtfo / {gtfo_ext_loc}/450L gtfo_ext / {tests_loc}/450L gtfo_tests)"
)
PY
)"; then
  pass "147/147: Confirm Gate Archive, Transfer, VCS, DB, Network, Snap, Tracing & Build exec wrappers ($EXEC_WRAPPERS_147_OUT)"
else
  fail "147/147: Confirm Gate Archive, Transfer, VCS, DB, Network, Snap, Tracing & Build exec wrappers check failed"
fi

# 148. Confirm Gate: Classic Unix GTFOBins CLI exec wrappers (awk, sed, vim, emacs, zip, sort, split, tcpdump, scp, man, less, php, lua)
if EXEC_WRAPPERS_148_OUT="$(python3 - <<'PY'
import pathlib, re, sys

gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
gtfo_ext = pathlib.Path("src/confirm_gate_exec_wrappers_gtfo_ext.rs").read_text(encoding="utf-8")
unix_mod = pathlib.Path("src/confirm_gate_exec_wrappers_gtfo_unix.rs").read_text(encoding="utf-8")
unix_ext = pathlib.Path("src/confirm_gate_exec_wrappers_gtfo_unix_ext.rs").read_text(encoding="utf-8")
unix_tests = pathlib.Path("src/confirm_gate_exec_wrapper_gtfo_unix_tests.rs").read_text(encoding="utf-8")

errors = []
for name, text in (
    ("src/confirm_gate_exec_wrappers_gtfo_ext.rs", gtfo_ext),
    ("src/confirm_gate_exec_wrappers_gtfo_unix.rs", unix_mod),
    ("src/confirm_gate_exec_wrappers_gtfo_unix_ext.rs", unix_ext),
    ("src/confirm_gate_exec_wrapper_gtfo_unix_tests.rs", unix_tests),
):
    loc = len(text.splitlines())
    if loc > 450:
        errors.append(f"{name} exceeded 450 LOC modular ceiling ({loc} LOC)")

FORBIDDEN_PATTERNS = (
    (r"#\s*!?\s*\[\s*(?:allow\s*\(|cfg_attr\s*\([^]]*\ballow\s*\()", "#[allow( / cfg_attr allow"),
    (r"\.\s*(?:unwrap|expect)(?:_unchecked)?\s*\(", ".unwrap/.expect/_unchecked("),
    (r"\b(?:panic|todo|unimplemented|unreachable|dbg)\s*!\s*[\(\[\{]", "panic/debug macro"),
    (r"\bunsafe\b", "unsafe"),
)
for fname, src in (
    ("src/confirm_gate_exec_wrappers_gtfo_unix.rs", unix_mod),
    ("src/confirm_gate_exec_wrappers_gtfo_unix_ext.rs", unix_ext),
):
    for pat, label in FORBIDDEN_PATTERNS:
        if re.search(pat, src):
            errors.append(f"{fname} contains forbidden `{label}`")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start == -1:
        return None
    brace = src.find("{", start)
    if brace == -1:
        return None
    depth, idx, in_str, in_chr, in_line_cmt, in_blk_cmt, esc = 0, brace, False, False, False, False, False
    while idx < len(src):
        ch = src[idx]
        nxt = src[idx + 1] if idx + 1 < len(src) else ""
        if in_line_cmt:
            if ch == "\n":
                in_line_cmt = False
        elif in_blk_cmt:
            if ch == "*" and nxt == "/":
                in_blk_cmt = False
                idx += 1
        elif esc:
            esc = False
        elif in_str:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif in_chr:
            if ch == "\\":
                esc = True
            elif ch == "'":
                in_chr = False
        elif ch == "/" and nxt == "/":
            in_line_cmt = True
            idx += 1
        elif ch == "/" and nxt == "*":
            in_blk_cmt = True
            idx += 1
        elif ch == '"':
            in_str = True
        elif ch == "'" and idx + 2 < len(src) and (src[idx + 2] == "'" or (src[idx + 1] == "\\" and idx + 3 < len(src) and src[idx + 3] == "'")):
            in_chr = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[brace : idx + 1]
        idx += 1
    return None

for needle in (
    '#[path = "confirm_gate_exec_wrappers_gtfo_unix.rs"]',
    'mod exec_wrappers_gtfo_unix;',
    '#[path = "confirm_gate_exec_wrappers_gtfo_unix_ext.rs"]',
    'mod exec_wrappers_gtfo_unix_ext;',
    '#[path = "confirm_gate_exec_wrapper_gtfo_unix_tests.rs"]',
    'mod exec_wrapper_gtfo_unix_tests;',
):
    if needle not in gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

ext_disp = fn_body(gtfo_ext, "pub(super) fn extract_gtfo_ext_payloads(")
if not ext_disp or "exec_wrappers_gtfo_unix::extract_gtfo_unix_payloads" not in ext_disp:
    errors.append("extract_gtfo_ext_payloads missing delegation to exec_wrappers_gtfo_unix::extract_gtfo_unix_payloads")

unix_disp = fn_body(unix_mod, "pub(super) fn extract_gtfo_unix_payloads(")
for arm in ('"awk" | "gawk" | "mawk" | "nawk"', '"sed" | "gsed"', '"vim" | "vi" | "nvim" | "ex" | "view" | "vimdiff"', "extract_gtfo_unix_ext_payloads"):
    if not unix_disp or arm not in unix_disp:
        errors.append(f"extract_gtfo_unix_payloads missing `{arm}`")

unix_ext_disp = fn_body(unix_ext, "pub(super) fn extract_gtfo_unix_ext_payloads(")
for arm in ('"emacs" | "emacsclient"', '"zip"', '"sort"', '"split"', '"tcpdump"', '"scp"', '"man"', '"less" | "more"', '"php"', '"lua" | "luajit"'):
    if not unix_ext_disp or arm not in unix_ext_disp:
        errors.append(f"extract_gtfo_unix_ext_payloads missing `{arm}`")

vim_fn = fn_body(unix_mod, "fn push_vim_ex_segment(")
if not vim_fn or not re.search(r"as_bytes\(\)\s*\.get\(\.\.prefix\.len\(\)\)", vim_fn):
    errors.append("push_vim_ex_segment missing UTF-8-safe byte-slice prefix matching")

for test_fn in (
    "fn guardrail_148_awk_sed_vim_emacs_wrappers_classified()",
    "fn guardrail_148_zip_sort_split_tcpdump_scp_man_less_wrappers_classified()",
    "fn guardrail_148_php_and_lua_wrappers_classified()",
    "fn guardrail_148_utf8_double_dash_and_pty_start_symmetry()",
):
    if test_fn not in unix_tests:
        errors.append(f"src/confirm_gate_exec_wrapper_gtfo_unix_tests.rs missing `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"awk/sed/vim/emacs/zip/sort/split/tcpdump/scp/man/less/php/lua hardened "
    f"({len(unix_mod.splitlines())}/450L gtfo_unix / {len(unix_ext.splitlines())}/450L gtfo_unix_ext / {len(unix_tests.splitlines())}/450L gtfo_unix_tests)"
)
PY
)"; then
  pass "148/148: Confirm Gate Classic Unix GTFOBins CLI exec wrappers ($EXEC_WRAPPERS_148_OUT)"
else
  fail "148/148: Confirm Gate Classic Unix GTFOBins CLI exec wrappers check failed"
fi

# Guardrail 149: Confirm Gate Polyglot, Scientific, Package-Manager & Interactive GTFOBins CLI Exec Wrappers
if EXEC_WRAPPERS_149_OUT="$(python3 - <<'PY'
import pathlib, re, sys

gate = pathlib.Path("src/confirm_gate.rs").read_text()
unix_ext = pathlib.Path("src/confirm_gate_exec_wrappers_gtfo_unix_ext.rs").read_text()
poly = pathlib.Path("src/confirm_gate_exec_wrappers_gtfo_polyglot.rs").read_text()
poly_ext = pathlib.Path("src/confirm_gate_exec_wrappers_gtfo_polyglot_ext.rs").read_text()
poly_tests = pathlib.Path("src/confirm_gate_exec_wrapper_gtfo_polyglot_tests.rs").read_text()

errors = []
for fname, src, limit in (
    ("src/confirm_gate_exec_wrappers_gtfo_unix_ext.rs", unix_ext, 450),
    ("src/confirm_gate_exec_wrappers_gtfo_polyglot.rs", poly, 450),
    ("src/confirm_gate_exec_wrappers_gtfo_polyglot_ext.rs", poly_ext, 450),
    ("src/confirm_gate_exec_wrapper_gtfo_polyglot_tests.rs", poly_tests, 450),
):
    lines = len(src.splitlines())
    if lines > limit:
        errors.append(f"{fname} exceeds {limit} LOC ({lines}L)")

FORBIDDEN_PATTERNS = (
    (r"#\s*!?\s*\[\s*(?:cfg_attr\s*\(.*,\s*)?allow\s*\(", "#[allow(...)] / cfg_attr allow"),
    (r"\.\s*(?:unwrap|expect)(?:_err|_unchecked)?\s*\(", ".unwrap/.expect/_err/_unchecked("),
    (r"\b(?:panic|todo|unimplemented|unreachable|dbg)\s*!\s*[\(\[\{]", "panic/debug macro"),
    (r"\bunsafe\b", "unsafe"),
)
for fname, src in (
    ("src/confirm_gate_exec_wrappers_gtfo_polyglot.rs", poly),
    ("src/confirm_gate_exec_wrappers_gtfo_polyglot_ext.rs", poly_ext),
):
    for pat, label in FORBIDDEN_PATTERNS:
        if re.search(pat, src):
            errors.append(f"{fname} contains forbidden `{label}`")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start == -1:
        return None
    brace = src.find("{", start)
    if brace == -1:
        return None
    depth, idx, in_str, in_chr, in_line_cmt, in_blk_cmt, raw_hashes, esc = 0, brace, False, False, False, False, -1, False
    while idx < len(src):
        ch = src[idx]
        nxt = src[idx + 1] if idx + 1 < len(src) else ""
        if in_line_cmt:
            if ch == "\n":
                in_line_cmt = False
        elif in_blk_cmt:
            if ch == "*" and nxt == "/":
                in_blk_cmt = False
                idx += 1
        elif raw_hashes >= 0:
            if ch == '"' and src[idx + 1 : idx + 1 + raw_hashes] == "#" * raw_hashes:
                idx += raw_hashes
                raw_hashes = -1
        elif esc:
            esc = False
        elif in_str:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif in_chr:
            if ch == "\\":
                esc = True
            elif ch == "'":
                in_chr = False
        elif ch == "/" and nxt == "/":
            in_line_cmt = True
            idx += 1
        elif ch == "/" and nxt == "*":
            in_blk_cmt = True
            idx += 1
        elif ch == "r" and (nxt == '"' or nxt == "#"):
            h = 0
            k = idx + 1
            while k < len(src) and src[k] == "#":
                h += 1
                k += 1
            if k < len(src) and src[k] == '"':
                raw_hashes = h
                idx = k
        elif ch == '"':
            in_str = True
        elif ch == "'" and idx + 2 < len(src) and (src[idx + 2] == "'" or (src[idx + 1] == "\\" and idx + 3 < len(src) and src[idx + 3] == "'")):
            in_chr = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[brace : idx + 1]
        idx += 1
    return None

for needle in (
    '#[path = "confirm_gate_exec_wrappers_gtfo_polyglot.rs"]',
    'mod exec_wrappers_gtfo_polyglot;',
    '#[path = "confirm_gate_exec_wrappers_gtfo_polyglot_ext.rs"]',
    'mod exec_wrappers_gtfo_polyglot_ext;',
    '#[path = "confirm_gate_exec_wrapper_gtfo_polyglot_tests.rs"]',
    'mod exec_wrapper_gtfo_polyglot_tests;',
):
    if needle not in gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

unix_ext_disp = fn_body(unix_ext, "pub(super) fn extract_gtfo_unix_ext_payloads(")
if not unix_ext_disp or "exec_wrappers_gtfo_polyglot::extract_gtfo_polyglot_payloads" not in unix_ext_disp:
    errors.append("extract_gtfo_unix_ext_payloads missing delegation to exec_wrappers_gtfo_polyglot::extract_gtfo_polyglot_payloads")

poly_disp = fn_body(poly, "pub(super) fn extract_gtfo_polyglot_payloads(")
for arm in ('"apt" | "apt-get"', '"rpm"', '"sftp"', '"fzf"', "extract_gtfo_polyglot_ext_payloads"):
    if not poly_disp or arm not in poly_disp:
        errors.append(f"extract_gtfo_polyglot_payloads missing `{arm}`")

poly_ext_disp = fn_body(poly_ext, "pub(super) fn extract_gtfo_polyglot_ext_payloads(")
for arm in ('"rscript" | "r"', '"julia"', '"elixir"', '"erl"', '"gnuplot"', '"octave" | "octave-cli"', '"guile"', '"dc"'):
    if not poly_ext_disp or arm not in poly_ext_disp:
        errors.append(f"extract_gtfo_polyglot_ext_payloads missing `{arm}`")

for test_fn in (
    "fn guardrail_149_apt_rpm_sftp_fzf_wrappers_classified()",
    "fn guardrail_149_r_julia_elixir_erl_wrappers_classified()",
    "fn guardrail_149_gnuplot_octave_guile_dc_wrappers_classified()",
    "fn guardrail_149_utf8_double_dash_and_pty_start_symmetry()",
):
    if test_fn not in poly_tests:
        errors.append(f"src/confirm_gate_exec_wrapper_gtfo_polyglot_tests.rs missing `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"apt/rpm/sftp/fzf/R/julia/elixir/erl/gnuplot/octave/guile/dc hardened "
    f"({len(poly.splitlines())}/450L gtfo_polyglot / {len(poly_ext.splitlines())}/450L gtfo_polyglot_ext / {len(poly_tests.splitlines())}/450L gtfo_polyglot_tests)"
)
PY
)"; then
  pass "149/149: Confirm Gate Polyglot/Scientific/Pkg/Interactive GTFOBins CLI exec wrappers ($EXEC_WRAPPERS_149_OUT)"
else
  fail "149/149: Confirm Gate Polyglot/Scientific/Pkg/Interactive GTFOBins CLI exec wrappers check failed"
fi

# Guardrail 150: Confirm Gate VCS, Mail, Transfer, Editor, DB, Modern-Shell, Lisp & TeX GTFOBins CLI Exec Wrappers
if EXEC_WRAPPERS_150_OUT="$(python3 - <<'PY'
import pathlib, re, sys

gate = pathlib.Path("src/confirm_gate.rs").read_text()
poly_ext = pathlib.Path("src/confirm_gate_exec_wrappers_gtfo_polyglot_ext.rs").read_text()
vcs = pathlib.Path("src/confirm_gate_exec_wrappers_gtfo_vcs.rs").read_text()
shells = pathlib.Path("src/confirm_gate_exec_wrappers_gtfo_shells.rs").read_text()
vcs_tests = pathlib.Path("src/confirm_gate_exec_wrapper_gtfo_vcs_tests.rs").read_text()

errors = []
for fname, src, limit in (
    ("src/confirm_gate_exec_wrappers_gtfo_polyglot_ext.rs", poly_ext, 450),
    ("src/confirm_gate_exec_wrappers_gtfo_vcs.rs", vcs, 450),
    ("src/confirm_gate_exec_wrappers_gtfo_shells.rs", shells, 450),
    ("src/confirm_gate_exec_wrapper_gtfo_vcs_tests.rs", vcs_tests, 450),
):
    lines = len(src.splitlines())
    if lines > limit:
        errors.append(f"{fname} exceeds {limit} LOC ({lines}L)")

FORBIDDEN_PATTERNS = (
    (r"#\s*!?\s*\[\s*(?:cfg_attr\s*\(.*?,\s*)?allow\s*\(", "#[allow(...)] / cfg_attr allow"),
    (r"\.\s*(?:unwrap|expect)(?:_err|_unchecked)?\s*\(", ".unwrap/.expect/_err/_unchecked("),
    (r"\b(?:panic|todo|unimplemented|unreachable|dbg)\s*!\s*[\(\[\{]|\bpanic_any\s*\(", "panic/debug macro"),
    (r"\bunsafe\b", "unsafe"),
)
for fname, src in (
    ("src/confirm_gate_exec_wrappers_gtfo_polyglot_ext.rs", poly_ext),
    ("src/confirm_gate_exec_wrappers_gtfo_vcs.rs", vcs),
    ("src/confirm_gate_exec_wrappers_gtfo_shells.rs", shells),
):
    for pat, label in FORBIDDEN_PATTERNS:
        if re.search(pat, src, re.DOTALL):
            errors.append(f"{fname} contains forbidden `{label}`")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start == -1:
        return None
    brace = src.find("{", start)
    if brace == -1:
        return None
    depth, idx, in_str, in_chr, in_line_cmt, in_blk_cmt, raw_hashes, esc = 0, brace, False, False, False, False, -1, False
    while idx < len(src):
        ch = src[idx]
        nxt = src[idx + 1] if idx + 1 < len(src) else ""
        if in_line_cmt:
            if ch == "\n":
                in_line_cmt = False
        elif in_blk_cmt:
            if ch == "*" and nxt == "/":
                in_blk_cmt = False
                idx += 1
        elif raw_hashes >= 0:
            if ch == '"' and src[idx + 1 : idx + 1 + raw_hashes] == "#" * raw_hashes:
                idx += raw_hashes
                raw_hashes = -1
        elif esc:
            esc = False
        elif in_str:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif in_chr:
            if ch == "\\":
                esc = True
            elif ch == "'":
                in_chr = False
        elif ch == "/" and nxt == "/":
            in_line_cmt = True
            idx += 1
        elif ch == "/" and nxt == "*":
            in_blk_cmt = True
            idx += 1
        elif ch == "r" and (nxt == '"' or nxt == "#"):
            h = 0
            k = idx + 1
            while k < len(src) and src[k] == "#":
                h += 1
                k += 1
            if k < len(src) and src[k] == '"':
                raw_hashes = h
                idx = k
        elif ch == '"':
            in_str = True
        elif ch == "'" and idx + 2 < len(src) and (src[idx + 2] == "'" or (src[idx + 1] == "\\" and idx + 3 < len(src) and src[idx + 3] == "'")):
            in_chr = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[brace : idx + 1]
        idx += 1
    return None

for needle in (
    '#[path = "confirm_gate_exec_wrappers_gtfo_vcs.rs"]',
    'mod exec_wrappers_gtfo_vcs;',
    '#[path = "confirm_gate_exec_wrappers_gtfo_shells.rs"]',
    'mod exec_wrappers_gtfo_shells;',
    '#[cfg(test)]\n#[path = "confirm_gate_exec_wrapper_gtfo_vcs_tests.rs"]\nmod exec_wrapper_gtfo_vcs_tests;',
):
    if needle not in gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

poly_ext_disp = fn_body(poly_ext, "pub(super) fn extract_gtfo_polyglot_ext_payloads(")
if not poly_ext_disp or "exec_wrappers_gtfo_vcs::extract_gtfo_vcs_payloads" not in poly_ext_disp:
    errors.append("extract_gtfo_polyglot_ext_payloads missing delegation to exec_wrappers_gtfo_vcs::extract_gtfo_vcs_payloads")

vcs_disp = fn_body(vcs, "pub(super) fn extract_gtfo_vcs_payloads(")
for arm in ('"hg"', '"svn"', '"mutt" | "neomutt"', '"lftp"', '"ed" | "red"', '"duckdb"', "extract_gtfo_shells_payloads"):
    if not vcs_disp or arm not in vcs_disp:
        errors.append(f"extract_gtfo_vcs_payloads missing `{arm}`")

shells_disp = fn_body(shells, "pub(super) fn extract_gtfo_shells_payloads(")
for arm in ('"mongosh" | "mongo"', '"nu" | "nushell"', '"elvish"', '"xonsh"', '"racket"', '"sbcl"', '"pdflatex" | "latex" | "xelatex" | "lualatex"'):
    if not shells_disp or arm not in shells_disp:
        errors.append(f"extract_gtfo_shells_payloads missing `{arm}`")

for test_fn in (
    "#[test]\nfn guardrail_150_hg_svn_mutt_lftp_wrappers_classified()",
    "#[test]\nfn guardrail_150_ed_duckdb_mongosh_modern_shells_classified()",
    "#[test]\nfn guardrail_150_racket_sbcl_latex_wrappers_classified()",
    "#[test]\nfn guardrail_150_utf8_double_dash_and_pty_start_symmetry()",
):
    if test_fn not in vcs_tests:
        errors.append(f"src/confirm_gate_exec_wrapper_gtfo_vcs_tests.rs missing `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"hg/svn/mutt/lftp/ed/duckdb/mongosh/nu/elvish/xonsh/racket/sbcl/latex hardened "
    f"({len(vcs.splitlines())}/450L gtfo_vcs / {len(shells.splitlines())}/450L gtfo_shells / {len(vcs_tests.splitlines())}/450L gtfo_vcs_tests)"
)
PY
)"; then
  pass "150/150: Confirm Gate VCS/Mail/Transfer/Editor/DB/Modern-Shell/Lisp/TeX GTFOBins CLI exec wrappers ($EXEC_WRAPPERS_150_OUT)"
else
  fail "150/150: Confirm Gate VCS/Mail/Transfer/Editor/DB/Modern-Shell/Lisp/TeX GTFOBins CLI exec wrappers check failed"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "Guardrails FAILED." >&2
  exit 1
fi

# Guardrail 151: Confirm Gate Polyglot Language Runtime, Extended Shell, Multi-Call & Mail GTFOBins CLI Exec Wrappers
if EXEC_WRAPPERS_151_OUT="$(python3 - <<'PY'
import pathlib, re, sys

gate = pathlib.Path("src/confirm_gate.rs").read_text(encoding="utf-8")
shells = pathlib.Path("src/confirm_gate_exec_wrappers_gtfo_shells.rs").read_text(encoding="utf-8")
langs = pathlib.Path("src/confirm_gate_exec_wrappers_gtfo_langs.rs").read_text(encoding="utf-8")
shells_ext = pathlib.Path("src/confirm_gate_exec_wrappers_gtfo_shells_ext.rs").read_text(encoding="utf-8")
langs_tests = pathlib.Path("src/confirm_gate_exec_wrapper_gtfo_langs_tests.rs").read_text(encoding="utf-8")
wrappers = pathlib.Path("src/confirm_gate_wrappers.rs").read_text(encoding="utf-8")

errors = []
for fname, src, limit in (
    ("src/confirm_gate_wrappers.rs", wrappers, 620),
    ("src/confirm_gate_exec_wrappers_gtfo_shells.rs", shells, 450),
    ("src/confirm_gate_exec_wrappers_gtfo_langs.rs", langs, 450),
    ("src/confirm_gate_exec_wrappers_gtfo_shells_ext.rs", shells_ext, 450),
    ("src/confirm_gate_exec_wrapper_gtfo_langs_tests.rs", langs_tests, 450),
):
    loc = len(src.splitlines())
    if loc > limit:
        errors.append(f"{fname} exceeds {limit}L ceiling ({loc}L)")

FORBIDDEN_PATTERNS = (
    (r"\bunsafe\b", "unsafe"),
    (r"#!?\[(?:cfg_attr\([^)]*,\s*)?allow\(", "#[allow(...)]"),
    (r"\.unwrap\s*\(", ".unwrap()"),
    (r"\.expect\s*\(", ".expect()"),
    (r"\.unwrap_err\s*\(", ".unwrap_err()"),
    (r"\.expect_err\s*\(", ".expect_err()"),
    (r"\.unwrap_unchecked\s*\(", ".unwrap_unchecked()"),
    (r"\bpanic!\s*\(", "panic!()"),
    (r"\bpanic_any\s*\(", "panic_any()"),
    (r"\btodo!\s*\(", "todo!()"),
    (r"\bunimplemented!\s*\(", "unimplemented!()"),
    (r"\bunreachable!\s*\(", "unreachable!()"),
    (r"\bdbg!\s*\(", "dbg!()"),
)
for fname, src in (
    ("src/confirm_gate_exec_wrappers_gtfo_shells.rs", shells),
    ("src/confirm_gate_exec_wrappers_gtfo_langs.rs", langs),
    ("src/confirm_gate_exec_wrappers_gtfo_shells_ext.rs", shells_ext),
):
    for pat, label in FORBIDDEN_PATTERNS:
        if re.search(pat, src, re.DOTALL):
            errors.append(f"{fname} contains forbidden `{label}`")

def fn_body(src: str, sig: str):
    start = src.find(sig)
    if start == -1:
        return None
    brace = src.find("{", start)
    if brace == -1:
        return None
    depth, idx, in_str, in_chr, in_line_cmt, in_blk_cmt, raw_hashes, esc = 0, brace, False, False, False, False, -1, False
    while idx < len(src):
        ch = src[idx]
        nxt = src[idx + 1] if idx + 1 < len(src) else ""
        if in_line_cmt:
            if ch == "\n":
                in_line_cmt = False
        elif in_blk_cmt:
            if ch == "*" and nxt == "/":
                in_blk_cmt = False
                idx += 1
        elif raw_hashes >= 0:
            if ch == '"' and src[idx + 1 : idx + 1 + raw_hashes] == "#" * raw_hashes:
                idx += raw_hashes
                raw_hashes = -1
        elif esc:
            esc = False
        elif in_str:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif in_chr:
            if ch == "\\":
                esc = True
            elif ch == "'":
                in_chr = False
        elif ch == "/" and nxt == "/":
            in_line_cmt = True
            idx += 1
        elif ch == "/" and nxt == "*":
            in_blk_cmt = True
            idx += 1
        elif ch == "r" and (nxt == '"' or nxt == "#"):
            h = 0
            k = idx + 1
            while k < len(src) and src[k] == "#":
                h += 1
                k += 1
            if k < len(src) and src[k] == '"':
                raw_hashes = h
                idx = k
        elif ch == '"':
            in_str = True
        elif ch == "'" and idx + 2 < len(src) and (src[idx + 2] == "'" or (src[idx + 1] == "\\" and idx + 3 < len(src) and src[idx + 3] == "'")):
            in_chr = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[brace : idx + 1]
        idx += 1
    return None

for needle in (
    '#[path = "confirm_gate_exec_wrappers_gtfo_langs.rs"]',
    'mod exec_wrappers_gtfo_langs;',
    '#[path = "confirm_gate_exec_wrappers_gtfo_shells_ext.rs"]',
    'mod exec_wrappers_gtfo_shells_ext;',
    '#[cfg(test)]\n#[path = "confirm_gate_exec_wrapper_gtfo_langs_tests.rs"]\nmod exec_wrapper_gtfo_langs_tests;',
):
    if needle not in gate:
        errors.append(f"src/confirm_gate.rs missing `{needle}`")

shells_disp = fn_body(shells, "pub(super) fn extract_gtfo_shells_payloads(")
if not shells_disp or "exec_wrappers_gtfo_langs::extract_gtfo_langs_payloads" not in shells_disp:
    errors.append("extract_gtfo_shells_payloads missing delegation to exec_wrappers_gtfo_langs::extract_gtfo_langs_payloads")

langs_disp = fn_body(langs, "pub(super) fn extract_gtfo_langs_payloads(")
for arm in ('"ghci"', '"swipl"', '"groovy"', '"gforth"', '"clisp"', "extract_gtfo_shells_ext_payloads"):
    if not langs_disp or arm not in langs_disp:
        errors.append(f"extract_gtfo_langs_payloads missing `{arm}`")

shells_ext_disp = fn_body(shells_ext, "pub(super) fn extract_gtfo_shells_ext_payloads(")
for arm in ('"csi"', '"rake"', '"csh" | "tcsh"', '"ksh93" | "mksh" | "oksh" | "pdksh"', '"rc"', '"yash" | "osh" | "ysh" | "ion"', '"toybox"', '"mail" | "mailx" | "s-nail"'):
    if not shells_ext_disp or arm not in shells_ext_disp:
        errors.append(f"extract_gtfo_shells_ext_payloads missing `{arm}`")

for test_fn in (
    "#[test]\nfn guardrail_151_ghci_swipl_groovy_gforth_wrappers_classified()",
    "#[test]\nfn guardrail_151_clisp_csi_rake_wrappers_classified()",
    "#[test]\nfn guardrail_151_ext_shells_toybox_mail_wrappers_classified()",
    "#[test]\nfn guardrail_151_utf8_double_dash_and_pty_start_symmetry()",
):
    if test_fn not in langs_tests:
        errors.append(f"src/confirm_gate_exec_wrapper_gtfo_langs_tests.rs missing `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"ghci/swipl/groovy/gforth/clisp/csi/rake/csh/ksh93/rc/yash/toybox/mail hardened "
    f"({len(langs.splitlines())}/450L gtfo_langs / {len(shells_ext.splitlines())}/450L gtfo_shells_ext / {len(langs_tests.splitlines())}/450L gtfo_langs_tests)"
)
PY
)"; then
  pass "151/151: Confirm Gate Polyglot Language Runtime, Extended Shell, Multi-Call & Mail GTFOBins CLI exec wrappers ($EXEC_WRAPPERS_151_OUT)"
else
  fail "151/151: Confirm Gate Polyglot Language Runtime, Extended Shell, Multi-Call & Mail GTFOBins CLI exec wrappers check failed"
fi

# 152. Zero-flash background tabs, incognito isolation, agentOpenedTabs (NO timer auto-close),
#      CDP missing-session accuracy, desktop_act browser guard, and modular LOC ceilings.
if ZERO_FLASH_152_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []

ext_tabs = pathlib.Path("extension/lib/tabs.js").read_text(encoding="utf-8")
ext_tabs_win = pathlib.Path("extension/lib/tabs_windows.js").read_text(encoding="utf-8")
ext_state = pathlib.Path("extension/lib/state.js").read_text(encoding="utf-8")
browser_tabs = pathlib.Path("src/browser/tabs.rs").read_text(encoding="utf-8")
browser_tabs_helpers = pathlib.Path("src/browser/tabs_helpers.rs").read_text(encoding="utf-8")
desktop_val = pathlib.Path("src/desktop/validate.rs").read_text(encoding="utf-8")
desktop_steps = pathlib.Path("src/desktop/steps.rs").read_text(encoding="utf-8")
desktop_actions = pathlib.Path("src/desktop/actions.rs").read_text(encoding="utf-8")
sysinfo = pathlib.Path("src/sysinfo_mod.rs").read_text(encoding="utf-8")
sysinfo_tests = pathlib.Path("src/sysinfo_mod_tests.rs").read_text(encoding="utf-8")
tabs_validate = pathlib.Path("src/browser/tabs_validate.rs").read_text(encoding="utf-8")

# 1. Incognito isolation in findBestNormalWindowId + non-incognito minimized window fallback
if "if (nonIncognito.length === 0) return null;" not in ext_tabs_win:
    errors.append("extension/lib/tabs_windows.js findBestNormalWindowId must return null when only incognito windows exist")
if "nonIncognito.length > 0 ? nonIncognito : normalWins" in (ext_tabs + ext_tabs_win):
    errors.append("extension/lib/tabs*.js must NOT fall back to incognito windows")
if "incognito: false" not in ext_tabs_win:
    errors.append("extension/lib/tabs_windows.js must create an explicit incognito: false window when no normal window exists")
if "windowId: win.id" not in ext_tabs_win:
    errors.append("extension/lib/tabs_windows.js !tab fallback must pass windowId: win.id")

# 2. agentOpenedTabs tracking with strictly ZERO timer-based auto-close
if "agentOpenedTabs" not in ext_state or "agentOpenedTabs" not in ext_tabs:
    errors.append("agentOpenedTabs tracking missing from extension/lib/state.js or tabs.js")
for forbidden in ("autoClose", "auto_close", "AUTO_CLOSE", "idleClose", "closeIdleTabs"):
    if forbidden in ext_tabs or forbidden in ext_tabs_win or forbidden in ext_state:
        errors.append(f"forbidden timer-based auto-close symbol `{forbidden}` found in extension")
for name, src in (
    ("extension/lib/tabs.js", ext_tabs),
    ("extension/lib/tabs_windows.js", ext_tabs_win),
    ("extension/lib/state.js", ext_state),
):
    if re.search(r"chrome\.alarms", src):
        errors.append(f"{name} must not schedule chrome.alarms (no timer-based auto-close)")
    if re.search(r"(setTimeout|setInterval)[\s\S]{0,200}tabs\.remove", src):
        errors.append(f"{name} must not pair setTimeout/setInterval with chrome.tabs.remove")

# 3. CDP Target.createTarget background param + missing-session accuracy
for needle in ("cdp_create_target_params", '"background"', "mark_missing_cdp_session"):
    if needle not in browser_tabs:
        errors.append(f"src/browser/tabs.rs missing `{needle}`")

# 4. desktop_act browser-window guard + Arc suffix markers + allow_browser_desktop stripping
for needle in ("check_browser_window_guard", 'ends_with("- arc")', 'ends_with("— arc")'):
    if needle not in desktop_val:
        errors.append(f"src/desktop/validate.rs missing `{needle}`")
if 'out.remove("allow_browser_desktop")' not in desktop_steps:
    errors.append("src/desktop/steps.rs normalize_step must strip allow_browser_desktop")
if 'remove("allow_browser_desktop")' not in desktop_actions:
    errors.append("src/desktop/actions.rs must strip top-level allow_browser_desktop")

# 5. browser_tabs omitted-action inference
if "inferred_open" not in tabs_validate or "inferred_nav" not in tabs_validate:
    errors.append("src/browser/tabs_validate.rs missing omitted-action inference coverage")

# 6. Modular LOC ceilings
sysinfo_loc = len(sysinfo.splitlines())
ext_tabs_loc = len(ext_tabs.splitlines())
ext_tabs_win_loc = len(ext_tabs_win.splitlines())
browser_tabs_loc = len(browser_tabs.splitlines())
browser_tabs_helpers_loc = len(browser_tabs_helpers.splitlines())
if sysinfo_loc > 850:
    errors.append(f"src/sysinfo_mod.rs exceeds 850L ceiling ({sysinfo_loc}L)")
if ext_tabs_loc > 850:
    errors.append(f"extension/lib/tabs.js exceeds 850L ceiling ({ext_tabs_loc}L)")
if ext_tabs_win_loc > 850:
    errors.append(f"extension/lib/tabs_windows.js exceeds 850L ceiling ({ext_tabs_win_loc}L)")
if browser_tabs_loc > 1000:
    errors.append(f"src/browser/tabs.rs exceeds 1000L ceiling ({browser_tabs_loc}L)")
if browser_tabs_helpers_loc > 1000:
    errors.append(f"src/browser/tabs_helpers.rs exceeds 1000L ceiling ({browser_tabs_helpers_loc}L)")
if '#[path = "sysinfo_mod_tests.rs"]' not in sysinfo or not sysinfo_tests.strip():
    errors.append("src/sysinfo_mod.rs must delegate unit tests to src/sysinfo_mod_tests.rs")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"zero-flash + incognito isolation + no-auto-close + CDP/desktop guards verified "
    f"(tabs.js {ext_tabs_loc}/850L, tabs_windows.js {ext_tabs_win_loc}/850L, browser/tabs.rs {browser_tabs_loc}/1000L, tabs_helpers.rs {browser_tabs_helpers_loc}/1000L, sysinfo_mod.rs {sysinfo_loc}/850L)"
)
PY
)"; then
  pass "152/152: Zero-Flash Background Tabs, Incognito Isolation, Agent Tab Hygiene & Browser Desktop Guard ($ZERO_FLASH_152_OUT)"
else
  fail "152/152: Zero-Flash Background Tabs, Incognito Isolation, Agent Tab Hygiene & Browser Desktop Guard check failed"
fi


if MODULAR_HARDENING_153_OUT="$(python3 - <<'PY'
import pathlib, re, sys

tabs_win_raw = pathlib.Path("extension/lib/tabs_windows.js").read_text(encoding="utf-8")
transport = pathlib.Path("src/browser/transport.rs").read_text(encoding="utf-8")
transport_tests_path = pathlib.Path("src/browser/transport_tests.rs")
cli_write = pathlib.Path("src/cli_mcp_write.rs").read_text(encoding="utf-8")
cli_inspect_path = pathlib.Path("src/cli_mcp_inspect.rs")
win_select = pathlib.Path("src/desktop/window_select.rs").read_text(encoding="utf-8")
win_select_tests_path = pathlib.Path("src/desktop/window_select_tests.rs")

errors = []

# Strip JS line and block comments via shared string/template/regex-aware scanner
sys.path.insert(0, "scripts")
from js_strip_comments import strip_js_comments
tabs_win = strip_js_comments(tabs_win_raw)

def extract_js_fn(src, name):
    m = re.search(rf"(?:async\s+)?function\s+{re.escape(name)}\s*\([^)]*\)\s*\{{", src)
    if not m:
        return None
    i = m.end() - 1
    depth = 0
    for j in range(i, len(src)):
        ch = src[j]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[m.start():j + 1]
    return None

def extract_balanced_calls(src, prefix):
    calls = []
    pos = 0
    while True:
        idx = src.find(prefix, pos)
        if idx < 0:
            break
        open_idx = idx + len(prefix) - 1
        depth = 0
        end_idx = None
        for j in range(open_idx, len(src)):
            ch = src[j]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    end_idx = j + 1
                    break
        if end_idx is None:
            errors.append(f"unbalanced call for `{prefix}` in extension/lib/tabs_windows.js")
            break
        calls.append(src[idx:end_idx])
        pos = end_idx
    return calls

# 1a. Every chrome.windows.create(...) call in tabs_windows.js must explicitly pass incognito: false
win_create_calls = extract_balanced_calls(tabs_win, "chrome.windows.create(")
if len(win_create_calls) < 4:
    errors.append(f"extension/lib/tabs_windows.js expected >=4 chrome.windows.create() calls, found {len(win_create_calls)}")
for idx, call_src in enumerate(win_create_calls, start=1):
    if not re.search(r"\bincognito\s*:\s*false\b", call_src):
        errors.append(f"extension/lib/tabs_windows.js chrome.windows.create() call #{idx} missing explicit `incognito: false`")

# 1b. Per-function fail-closed & logIgnored observability invariants
fn_find = extract_js_fn(tabs_win, "findBestNormalWindowId")
if not fn_find:
    errors.append("extension/lib/tabs_windows.js missing `findBestNormalWindowId`")
elif not re.search(r"catch\s*\([^)]*\)\s*\{[^}]*logIgnored\(\"tabs\.findBestNormalWindow\"[^}]*return\s+null", fn_find, re.DOTALL):
    errors.append("findBestNormalWindowId catch block must call logIgnored(\"tabs.findBestNormalWindow\", ...) and fail closed with `return null`")

fn_ensure = extract_js_fn(tabs_win, "ensureAgentWindow")
if not fn_ensure:
    errors.append("extension/lib/tabs_windows.js missing `ensureAgentWindow`")
elif not re.search(r"catch\s*\([^)]*\)\s*\{[^}]*logIgnored\(\"tabs\.ensureAgentWindowMinimized\"", fn_ensure, re.DOTALL):
    errors.append("ensureAgentWindow catch block must call logIgnored(\"tabs.ensureAgentWindowMinimized\", ...)")

fn_open = extract_js_fn(tabs_win, "openTabInNormalOrNewWindow")
if not fn_open:
    errors.append("extension/lib/tabs_windows.js missing `openTabInNormalOrNewWindow`")
else:
    if not re.search(r"await\s+chrome\.tabs\.query\s*\(\s*\{\s*windowId\s*:\s*win\.id\s*\}\s*\)", fn_open):
        errors.append("openTabInNormalOrNewWindow must await chrome.tabs.query({ windowId: win.id }) before creating fallback tab")
    if not re.search(r"catch\s*\([^)]*\)\s*\{[^}]*logIgnored\(\"tabs\.queryNewWindow\"", fn_open, re.DOTALL):
        errors.append("openTabInNormalOrNewWindow catch block must call logIgnored(\"tabs.queryNewWindow\", ...)")

# 2. Modular LOC ceilings on BOTH parent files and extracted sibling modules
transport_loc = len(transport.splitlines())
cli_write_loc = len(cli_write.splitlines())
win_select_loc = len(win_select.splitlines())

transport_tests = transport_tests_path.read_text(encoding="utf-8") if transport_tests_path.exists() else ""
cli_inspect = cli_inspect_path.read_text(encoding="utf-8") if cli_inspect_path.exists() else ""
win_select_tests = win_select_tests_path.read_text(encoding="utf-8") if win_select_tests_path.exists() else ""

transport_tests_loc = len(transport_tests.splitlines())
cli_inspect_loc = len(cli_inspect.splitlines())
win_select_tests_loc = len(win_select_tests.splitlines())

if transport_loc > 850:
    errors.append(f"src/browser/transport.rs exceeds 850L ceiling ({transport_loc}L)")
if '#[path = "transport_tests.rs"]' not in transport or not transport_tests.strip():
    errors.append("src/browser/transport.rs must delegate unit tests to src/browser/transport_tests.rs")
if transport_tests_loc > 850:
    errors.append(f"src/browser/transport_tests.rs exceeds 850L ceiling ({transport_tests_loc}L)")

if cli_write_loc > 850:
    errors.append(f"src/cli_mcp_write.rs exceeds 850L ceiling ({cli_write_loc}L)")
if '#[path = "cli_mcp_inspect.rs"]' not in cli_write or not cli_inspect.strip():
    errors.append("src/cli_mcp_write.rs must delegate client inspection/formatting to src/cli_mcp_inspect.rs")
if cli_inspect_loc > 850:
    errors.append(f"src/cli_mcp_inspect.rs exceeds 850L ceiling ({cli_inspect_loc}L)")

if win_select_loc > 900:
    errors.append(f"src/desktop/window_select.rs exceeds 900L ceiling ({win_select_loc}L)")
if '#[path = "window_select_tests.rs"]' not in win_select or not win_select_tests.strip():
    errors.append("src/desktop/window_select.rs must delegate unit tests to src/desktop/window_select_tests.rs")
if win_select_tests_loc > 850:
    errors.append(f"src/desktop/window_select_tests.rs exceeds 850L ceiling ({win_select_tests_loc}L)")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"tabs_windows per-call incognito:false ({len(win_create_calls)} calls) + per-fn logIgnored + modular ceilings verified "
    f"(transport.rs {transport_loc}/850L + transport_tests.rs {transport_tests_loc}/850L, "
    f"cli_mcp_write.rs {cli_write_loc}/850L + cli_mcp_inspect.rs {cli_inspect_loc}/850L, "
    f"window_select.rs {win_select_loc}/900L + window_select_tests.rs {win_select_tests_loc}/850L)"
)
PY
)"; then
  pass "153/153: Tabs-Windows Fail-Closed Observability & Modular Split Ceilings ($MODULAR_HARDENING_153_OUT)"
else
  fail "153/153: Tabs-Windows Fail-Closed Observability & Modular Split Ceilings check failed"
fi

if MODULAR_HARDENING_154_OUT="$(python3 - <<'PY'
import pathlib, sys

sys.path.insert(0, "scripts")
from js_strip_comments import strip_js_comments

win_select = pathlib.Path("src/desktop/window_select.rs").read_text(encoding="utf-8")
win_filter_path = pathlib.Path("src/desktop/window_filter.rs")
win_filter = win_filter_path.read_text(encoding="utf-8") if win_filter_path.exists() else ""
guardrails_src = pathlib.Path("scripts/check_guardrails.sh").read_text(encoding="utf-8")
stripper_path = pathlib.Path("scripts/js_strip_comments.py")

errors = []

# 1. Tightened split ceilings (700L/400L vs Guardrail #153's pre-split 900L ceiling)
win_select_loc = len(win_select.splitlines())
win_filter_loc = len(win_filter.splitlines())
if win_select_loc > 700:
    errors.append(f"src/desktop/window_select.rs exceeds 700L ceiling ({win_select_loc}L)")
if '#[path = "window_filter.rs"]' not in win_select or not win_filter.strip():
    errors.append("src/desktop/window_select.rs must delegate filtering/annotation to src/desktop/window_filter.rs")
if win_filter_loc > 400:
    errors.append(f"src/desktop/window_filter.rs exceeds 400L ceiling ({win_filter_loc}L)")

# 2. Guardrail #153 must invoke the shared strip_js_comments helper tested below
if not stripper_path.exists():
    errors.append("scripts/js_strip_comments.py missing")
if "from js_strip_comments import strip_js_comments" not in guardrails_src or "strip_js_comments(tabs_win_raw)" not in guardrails_src:
    errors.append("Guardrail #153 must use shared strip_js_comments(tabs_win_raw)")

# 3. Direct self-test of the live strip_js_comments helper (URLs, escapes, line-continuations, nested templates, regex literals, multiline comments)
sample = (
    'const a = "https://example.com/a"; // strip line\n'
    "const b = 'http://127.0.0.1:8790'; /* strip block */\n"
    "const c = `https://foo.test/*keep*/ ${`inner // keep2`} /*keep3*/`; // end\n"
    'const d = "escaped \\" // keep3" + "\\\\"; // strip4\n'
    'const e = "line1\\\n// keep4"; // strip5\n'
    "const r1 = /https:\\/\\//; keepAfterRegex();\n"
    "const r2 = /[/*]/; keepAfterClass();\n"
    "const r3 = /'/; // strip6\n"
    "const x = 'y';\n"
    "/* multi\nline\ncomment */ const z = 1 / 2;\n"
)
stripped = strip_js_comments(sample)
for keep in (
    '"https://example.com/a"',
    "'http://127.0.0.1:8790'",
    "`https://foo.test/*keep*/ ${`inner // keep2`} /*keep3*/`",
    '"escaped \\" // keep3"',
    '"line1\\\n// keep4"',
    "/https:\\/\\//; keepAfterRegex();",
    "/[/*]/; keepAfterClass();",
    "const x = 'y';",
    "const z = 1 / 2;",
):
    if keep not in stripped:
        errors.append(f"strip_js_comments corrupted literal/code `{keep}` -> got:\n{stripped}")
for drop in ("strip line", "strip block", "strip4", "strip5", "strip6", "multi\nline\ncomment"):
    if drop in stripped:
        errors.append(f"strip_js_comments failed to strip comment `{drop}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"window_select/window_filter split + shared regex-safe strip_js_comments verified "
    f"(window_select.rs {win_select_loc}/700L, window_filter.rs {win_filter_loc}/400L)"
)
PY
)"; then
  pass "154/154: Window Filter Split, Frontmost App Fallback & Regex-Safe JS Comment Stripper ($MODULAR_HARDENING_154_OUT)"
else
  fail "154/154: Window Filter Split, Frontmost App Fallback & Regex-Safe JS Comment Stripper check failed"
fi

if MODULAR_HARDENING_155_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def strip_rust_comments(src: str) -> str:
    out, i, n = [], 0, len(src)
    in_str, esc, block, raw_hashes = False, False, 0, None
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if block:
            if c == "/" and nxt == "*":
                block += 1; i += 2
            elif c == "*" and nxt == "/":
                block -= 1; i += 2
            else:
                if c == "\n":
                    out.append("\n")
                i += 1
            continue
        if raw_hashes is not None:
            out.append(c)
            if c == '"' and src[i + 1 : i + 1 + raw_hashes] == "#" * raw_hashes:
                out.append("#" * raw_hashes)
                i += 1 + raw_hashes
                raw_hashes = None
            else:
                i += 1
            continue
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            i += 1
            continue
        if c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and nxt == "*":
            block = 1; i += 2; continue
        if c == "r" and i + 1 < n and src[i + 1] in ('"', "#"):
            j = i + 1
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                raw_hashes = j - (i + 1)
                out.append(src[i : j + 1])
                i = j + 1
                continue
        if c == "'" and i + 2 < n:
            if src[i + 1] == "\\" and i + 3 < n and src[i + 3] == "'":
                out.append(src[i : i + 4]); i += 4; continue
            if src[i + 1] != "'" and src[i + 2] == "'":
                out.append(src[i : i + 3]); i += 3; continue
        if c == '"':
            in_str = True
        out.append(c)
        i += 1
    return "".join(out)

actions_path = pathlib.Path("src/desktop/actions.rs")
guards_path = pathlib.Path("src/desktop/action_guards.rs")
win_select_path = pathlib.Path("src/desktop/window_select.rs")

actions_src = actions_path.read_text(encoding="utf-8")
guards_src = guards_path.read_text(encoding="utf-8") if guards_path.exists() else ""
win_select_src = win_select_path.read_text(encoding="utf-8")

actions_clean = strip_rust_comments(actions_src)
guards_clean = strip_rust_comments(guards_src)
win_select_clean = strip_rust_comments(win_select_src)

errors = []

# 1. Modular split ceilings & extracted helper verification for desktop/actions.rs + desktop/action_guards.rs
actions_loc = len(actions_src.splitlines())
guards_loc = len(guards_src.splitlines())
if actions_loc > 780:
    errors.append(f"src/desktop/actions.rs exceeds 780L ceiling ({actions_loc}L)")
if '#[path = "action_guards.rs"]' not in actions_clean or not guards_clean.strip():
    errors.append("src/desktop/actions.rs must delegate guard/title helpers to src/desktop/action_guards.rs")
if guards_loc > 300:
    errors.append(f"src/desktop/action_guards.rs exceeds 300L ceiling ({guards_loc}L)")
for sig in ("fn verify_expected_window_title", "fn check_kill_app_guard", "fn clean_step_for_driver"):
    if sig not in guards_clean:
        errors.append(f"src/desktop/action_guards.rs missing extracted helper `{sig}`")

# 2. select_auto_hybrid_window must delegate app-name resolution to window_app_name() without duplicating alias literals
m = re.search(
    r"(?m)^(?:pub(?:\([^)]*\))?\s+)?fn\s+select_auto_hybrid_window\b.*?(?=\n(?:#\[|(?:\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+|const\s+|unsafe\s+)?fn\s+))|\Z)",
    win_select_clean,
    re.S,
)
if not m:
    errors.append("select_auto_hybrid_window not found in src/desktop/window_select.rs")
else:
    fn_body = m.group(0)
    if "window_app_name(" not in fn_body:
        errors.append("select_auto_hybrid_window must call window_app_name() instead of duplicating alias arrays")
    for dup_alias in ('"process_name"', '"processName"', '"app_name"', '"appName"'):
        if dup_alias in fn_body:
            errors.append(f"select_auto_hybrid_window duplicates inline alias literal {dup_alias}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"desktop/actions split + select_auto_hybrid_window alias unification verified "
    f"(actions.rs {actions_loc}/780L, action_guards.rs {guards_loc}/300L)"
)
PY
)"; then
  pass "155/155: Desktop Action Guards Split & Auto-Hybrid App Alias Unification ($MODULAR_HARDENING_155_OUT)"
else
  fail "155/155: Desktop Action Guards Split & Auto-Hybrid App Alias Unification check failed"
fi

if MODULAR_HARDENING_156_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def strip_rust_comments(src: str) -> str:
    out, i, n = [], 0, len(src)
    in_str, esc, block, raw_hashes = False, False, 0, None
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if block:
            if c == "/" and nxt == "*":
                block += 1; i += 2
            elif c == "*" and nxt == "/":
                block -= 1; i += 2
            else:
                if c == "\n":
                    out.append("\n")
                i += 1
            continue
        if raw_hashes is not None:
            out.append(c)
            if c == '"' and src[i + 1 : i + 1 + raw_hashes] == "#" * raw_hashes:
                out.append("#" * raw_hashes)
                i += 1 + raw_hashes
                raw_hashes = None
            else:
                i += 1
            continue
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            i += 1
            continue
        if c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and nxt == "*":
            block = 1; i += 2; continue
        if c == "r" and i + 1 < n and src[i + 1] in ('"', "#"):
            j = i + 1
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                raw_hashes = j - (i + 1)
                out.append(src[i : j + 1])
                i = j + 1
                continue
        if c == "'" and i + 2 < n:
            if src[i + 1] == "\\" and i + 3 < n and src[i + 3] == "'":
                out.append(src[i : i + 4]); i += 4; continue
            if src[i + 1] != "'" and src[i + 2] == "'":
                out.append(src[i : i + 3]); i += 3; continue
        if c == '"':
            in_str = True
        out.append(c)
        i += 1
    return "".join(out)

batch_path = pathlib.Path("src/mcp/batch.rs")
tpl_path = pathlib.Path("src/mcp/batch_template.rs")
tests_path = pathlib.Path("src/mcp/batch_tests.rs")

batch_src = batch_path.read_text(encoding="utf-8") if batch_path.exists() else ""
tpl_src = tpl_path.read_text(encoding="utf-8") if tpl_path.exists() else ""
tests_src = tests_path.read_text(encoding="utf-8") if tests_path.exists() else ""

batch_clean = strip_rust_comments(batch_src)
tpl_clean = strip_rust_comments(tpl_src)
tests_clean = strip_rust_comments(tests_src)

def extract_fn_body(src: str, name: str):
    m = re.search(
        rf"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|const|unsafe)\s+)*fn\s+{name}\b",
        src,
    )
    if not m:
        return None
    brace = src.find("{", m.end())
    if brace < 0:
        return None
    depth, i, n = 0, brace, len(src)
    in_str, esc, raw_hashes = False, False, None
    while i < n:
        c = src[i]
        if raw_hashes is not None:
            if c == '"' and src[i + 1 : i + 1 + raw_hashes] == "#" * raw_hashes:
                i += 1 + raw_hashes
                raw_hashes = None
            else:
                i += 1
            continue
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            i += 1
            continue
        if c == "r" and i + 1 < n and src[i + 1] in ('"', "#"):
            j = i + 1
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                raw_hashes = j - (i + 1)
                i = j + 1
                continue
        if c == "'" and i + 2 < n:
            if src[i + 1] == "\\" and i + 3 < n and src[i + 3] == "'":
                i += 4
                continue
            if src[i + 1] != "'" and src[i + 2] == "'":
                i += 3
                continue
        if c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return src[brace : i + 1]
        i += 1
    return None

errors = []

# 1. Modular split ceilings & full attributed wiring for mcp/batch.rs + batch_template.rs + batch_tests.rs
batch_loc = len(batch_src.splitlines())
tpl_loc = len(tpl_src.splitlines())
tests_loc = len(tests_src.splitlines())

if not batch_clean.strip():
    errors.append("src/mcp/batch.rs is missing or empty")
if batch_loc > 580:
    errors.append(f"src/mcp/batch.rs exceeds 580L ceiling ({batch_loc}L)")
if not re.search(r'#\[path\s*=\s*"batch_template\.rs"\]\s*mod\s+batch_template\s*;', batch_clean) or not tpl_clean.strip():
    errors.append("src/mcp/batch.rs must declare `#[path = \"batch_template.rs\"] mod batch_template;`")
if not re.search(r'#\[cfg\(test\)\]\s*#\[path\s*=\s*"batch_tests\.rs"\]\s*mod\s+tests\s*;', batch_clean) or not tests_clean.strip():
    errors.append("src/mcp/batch.rs must declare `#[cfg(test)] #[path = \"batch_tests.rs\"] mod tests;`")
if tpl_loc > 220:
    errors.append(f"src/mcp/batch_template.rs exceeds 220L ceiling ({tpl_loc}L)")
if tests_loc > 400:
    errors.append(f"src/mcp/batch_tests.rs exceeds 400L ceiling ({tests_loc}L)")

for sig in (
    "fn interpolate_value",
    "fn lookup_dot_path",
    "fn value_contains_step_template",
    "fn value_contains_step_template_depth",
):
    if sig not in tpl_clean:
        errors.append(f"src/mcp/batch_template.rs missing extracted helper `{sig}`")

# 2. value_contains_step_template must be depth-bounded by MAX_INTERPOLATE_DEPTH (brace-counted body extraction)
outer_body = extract_fn_body(tpl_clean, "value_contains_step_template")
inner_body = extract_fn_body(tpl_clean, "value_contains_step_template_depth")
if not outer_body or "value_contains_step_template_depth(" not in outer_body or "value_contains_step_template(" in outer_body:
    errors.append("value_contains_step_template must delegate directly to value_contains_step_template_depth")
if not inner_body or not re.search(r"\bif\s+depth\s*>=\s*MAX_INTERPOLATE_DEPTH\b", inner_body):
    errors.append("value_contains_step_template_depth must enforce `if depth >= MAX_INTERPOLATE_DEPTH`")
if not inner_body or not re.search(r"\bdepth\s*\+\s*1\b|\bdepth\.saturating_add\(\s*1\s*\)", inner_body):
    errors.append("value_contains_step_template_depth must advance depth (`depth + 1` or `saturating_add(1)`) on recursive calls")
if not re.search(r"#\[test\]\s*fn\s+value_contains_step_template_respects_max_interpolate_depth\b", tests_clean):
    errors.append("src/mcp/batch_tests.rs missing non-ignored `#[test] fn value_contains_step_template_respects_max_interpolate_depth`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"mcp/batch split + depth-bounded value_contains_step_template verified "
    f"(batch.rs {batch_loc}/580L, batch_template.rs {tpl_loc}/220L, batch_tests.rs {tests_loc}/400L)"
)
PY
)"; then
  pass "156/156: MCP Batch Modular Split & Depth-Bounded Template Scanner ($MODULAR_HARDENING_156_OUT)"
else
  fail "156/156: MCP Batch Modular Split & Depth-Bounded Template Scanner check failed"
fi

# 157. Desktop Frame Fence Modular Split, Depth-Bounded Geometry Parser & Whitespace Title Mode Fallback
if MODULAR_HARDENING_157_OUT="$(python3 - << 'PY'
import pathlib, re, sys

ff_path = pathlib.Path("src/desktop/frame_fence.rs")
parse_path = pathlib.Path("src/desktop/frame_fence_parse.rs")
tests_path = pathlib.Path("src/desktop/frame_fence_tests.rs")

ff_src = ff_path.read_text(encoding="utf-8") if ff_path.exists() else ""
parse_src = parse_path.read_text(encoding="utf-8") if parse_path.exists() else ""
tests_src = tests_path.read_text(encoding="utf-8") if tests_path.exists() else ""

def skip_char_literal(src: str, i: int) -> int:
    n = len(src)
    if i >= n or src[i] != "'":
        return 0
    if i + 2 < n and src[i + 1] != "\\" and src[i + 1] != "'" and src[i + 2] == "'":
        return 3
    if i + 3 < n and src[i + 1] == "\\":
        esc = src[i + 2]
        if esc == "x" and i + 5 < n and src[i + 5] == "'" and all(c in "0123456789abcdefABCDEF" for c in src[i + 3 : i + 5]):
            return 6
        if esc == "u" and i + 4 < n and src[i + 3] == "{":
            close = src.find("}", i + 4)
            if close != -1 and close + 1 < n and src[close + 1] == "'":
                return close + 2 - i
        if src[i + 3] == "'":
            return 4
    return 0

def strip_rust_comments(src: str) -> str:
    out, i, n = [], 0, len(src)
    in_str, esc, block_depth = False, False, 0
    raw_hashes = None
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if c == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif c == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if c == "\n":
                    out.append("\n")
                i += 1
            continue
        if raw_hashes is not None:
            out.append(c)
            if c == '"' and src[i + 1 : i + 1 + raw_hashes] == "#" * raw_hashes:
                out.append("#" * raw_hashes)
                i += 1 + raw_hashes
                raw_hashes = None
            else:
                i += 1
            continue
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            i += 1
            continue
        if c == "r" and nxt in ('"', "#"):
            j = i + 1
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                raw_hashes = j - (i + 1)
                out.append(src[i : j + 1])
                i = j + 1
                continue
        ch_len = skip_char_literal(src, i)
        if ch_len:
            out.append(src[i : i + ch_len])
            i += ch_len
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif c == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
        elif c == "/" and nxt == "*":
            block_depth = 1
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)

ff_clean = strip_rust_comments(ff_src)
parse_clean = strip_rust_comments(parse_src)
tests_clean = strip_rust_comments(tests_src)

def extract_fn_body(src: str, name: str):
    m = re.search(
        rf"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|const|unsafe)\s+)*fn\s+{name}\b",
        src,
    )
    if not m:
        return None
    brace = src.find("{", m.end())
    if brace < 0:
        return None
    depth, i, n = 0, brace, len(src)
    in_str, esc, raw_hashes = False, False, None
    while i < n:
        c = src[i]
        if raw_hashes is not None:
            if c == '"' and src[i + 1 : i + 1 + raw_hashes] == "#" * raw_hashes:
                i += 1 + raw_hashes
                raw_hashes = None
            else:
                i += 1
            continue
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            i += 1
            continue
        if c == "r" and i + 1 < n and src[i + 1] in ('"', "#"):
            j = i + 1
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                raw_hashes = j - (i + 1)
                i = j + 1
                continue
        ch_len = skip_char_literal(src, i)
        if ch_len:
            i += ch_len
            continue
        if c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return src[brace : i + 1]
        i += 1
    return None

errors = []

# 1. Modular split ceilings & full attributed wiring for desktop/frame_fence.rs + frame_fence_parse.rs + frame_fence_tests.rs
ff_loc = len(ff_src.splitlines())
parse_loc = len(parse_src.splitlines())
tests_loc = len(tests_src.splitlines())

if not ff_clean.strip():
    errors.append("src/desktop/frame_fence.rs is missing or empty")
if ff_loc > 480:
    errors.append(f"src/desktop/frame_fence.rs exceeds 480L ceiling ({ff_loc}L)")
if not re.search(r'#\[path\s*=\s*"frame_fence_parse\.rs"\]\s*mod\s+frame_fence_parse\s*;', ff_clean) or not parse_clean.strip():
    errors.append('src/desktop/frame_fence.rs must declare `#[path = "frame_fence_parse.rs"] mod frame_fence_parse;`')
if not re.search(r'#\[cfg\(test\)\]\s*#\[path\s*=\s*"frame_fence_tests\.rs"\]\s*mod\s+tests\s*;', ff_clean) or not tests_clean.strip():
    errors.append('src/desktop/frame_fence.rs must declare `#[cfg(test)] #[path = "frame_fence_tests.rs"] mod tests;`')
if parse_loc > 420:
    errors.append(f"src/desktop/frame_fence_parse.rs exceeds 420L ceiling ({parse_loc}L)")
if tests_loc > 280:
    errors.append(f"src/desktop/frame_fence_tests.rs exceeds 280L ceiling ({tests_loc}L)")

for sig in (
    "fn extract_geometry_from_json",
    "fn extract_geometry_from_json_depth",
    "fn parse_geometry_from_text",
    "fn select_target_window_signature",
    "fn extract_frame_signature",
):
    if sig not in parse_clean:
        errors.append(f"src/desktop/frame_fence_parse.rs missing extracted helper `{sig}`")

# 2. extract_geometry_from_json must be depth-bounded by MAX_GEOMETRY_JSON_DEPTH and visit-budgeted
outer_body = extract_fn_body(parse_clean, "extract_geometry_from_json")
inner_body = extract_fn_body(parse_clean, "extract_geometry_from_json_depth")
if (
    not outer_body
    or not re.search(r"extract_geometry_from_json_depth\(\s*[^,]+,\s*0\b", outer_body)
    or "extract_geometry_from_json(" in outer_body
):
    errors.append("extract_geometry_from_json must delegate directly to extract_geometry_from_json_depth(..., 0, ...)")
if not inner_body or "extract_geometry_from_json(" in inner_body:
    errors.append("extract_geometry_from_json_depth must not re-enter extract_geometry_from_json(")
if not inner_body or not re.search(r"\bif\s+depth\s*>=\s*MAX_GEOMETRY_JSON_DEPTH\b", inner_body):
    errors.append("extract_geometry_from_json_depth must enforce `if depth >= MAX_GEOMETRY_JSON_DEPTH`")
if not inner_body or "MAX_GEOMETRY_JSON_VISITS" not in inner_body:
    errors.append("extract_geometry_from_json_depth must enforce MAX_GEOMETRY_JSON_VISITS")
recursive_calls = re.findall(r"extract_geometry_from_json_depth\(([^)]*)\)", inner_body or "")
if not recursive_calls:
    errors.append("extract_geometry_from_json_depth must recursively call extract_geometry_from_json_depth(...)")
else:
    for call_args in recursive_calls:
        parts = [p.strip() for p in call_args.split(",")]
        if len(parts) < 2 or not re.fullmatch(r"depth\s*\+\s*1|depth\.saturating_add\(\s*1\s*\)", parts[1]):
            errors.append(
                f"recursive extract_geometry_from_json_depth call must pass `depth + 1` or `depth.saturating_add(1)`, got: ({call_args})"
            )

# 3. compute_frame_id must track non-empty normalized title and hash mode when title is empty/whitespace-only
compute_body = extract_fn_body(ff_clean, "compute_frame_id")
if not compute_body or "sig.title.is_none()" in compute_body:
    errors.append("compute_frame_id must track non-empty normalized title instead of checking `sig.title.is_none()`")
if not compute_body or not re.search(r"\bhas_title\s*=\s*true\b", compute_body):
    errors.append("compute_frame_id must set `has_title = true` only for non-empty normalized titles")
if not compute_body or not re.search(
    r"sig\.window_id\.is_none\(\)\s*&&\s*sig\.pid\.is_none\(\)\s*&&\s*!has_title\s*&&\s*sig\.geometry\.is_none\(\)",
    compute_body,
):
    errors.append("compute_frame_id must guard mode fallback on `sig.window_id.is_none() && sig.pid.is_none() && !has_title && sig.geometry.is_none()`")
if not compute_body or not re.search(r'fnv1a_field\(\s*h\s*,\s*"mode"\s*,\s*&sig\.mode\s*\)', compute_body):
    errors.append('compute_frame_id must call `fnv1a_field(h, "mode", &sig.mode)` on fallback')

# 4. Non-ignored regression tests in frame_fence_tests.rs (full preceding attribute block check)
for test_fn in (
    "extract_geometry_from_json_respects_max_depth",
    "extract_geometry_from_json_respects_visit_budget",
    "compute_frame_id_hashes_mode_when_title_is_whitespace_only",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n)+)\s*fn\s+{test_fn}\b", tests_clean)
    attrs = m.group(1) if m else ""
    if not m or "#[test]" not in attrs or re.search(r"#\[\s*ignore\b", attrs):
        errors.append(f"src/desktop/frame_fence_tests.rs missing non-ignored `#[test] fn {test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"desktop/frame_fence split + depth-bounded geometry parser + whitespace title mode fallback verified "
    f"(frame_fence.rs {ff_loc}/480L, frame_fence_parse.rs {parse_loc}/420L, frame_fence_tests.rs {tests_loc}/280L)"
)
PY
)"; then
  pass "157/157: Desktop Frame Fence Modular Split, Depth-Bounded Geometry Parser & Whitespace Title Fallback ($MODULAR_HARDENING_157_OUT)"
else
  fail "157/157: Desktop Frame Fence Modular Split, Depth-Bounded Geometry Parser & Whitespace Title Fallback check failed"
fi

# 158. Guard Modular Split (guard_paths.rs), Windows rm Long/Cluster Flags & Trailing Dot/Space Path Hardening
if MODULAR_HARDENING_158_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []
guard_path = pathlib.Path("src/guard.rs")
paths_path = pathlib.Path("src/guard_paths.rs")
tests_path = pathlib.Path("src/guard_tests.rs")

for p in (guard_path, paths_path, tests_path):
    if not p.exists():
        errors.append(f"missing required file: {p}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

guard_src = guard_path.read_text(encoding="utf-8")
paths_src = paths_path.read_text(encoding="utf-8")
tests_src = tests_path.read_text(encoding="utf-8")

def skip_char_literal(src: str, i: int) -> int:
    n = len(src)
    if i >= n or src[i] != "'":
        return 0
    if i + 2 < n and src[i + 1] != "\\" and src[i + 1] != "'" and src[i + 2] == "'":
        return 3
    if i + 3 < n and src[i + 1] == "\\":
        esc = src[i + 2]
        if esc == "x" and i + 5 < n and src[i + 5] == "'" and all(c in "0123456789abcdefABCDEF" for c in src[i + 3:i + 5]):
            return 6
        if esc == "u" and i + 4 < n and src[i + 3] == "{":
            close = src.find("}", i + 4)
            if close != -1 and close + 1 < n and src[close + 1] == "'":
                return (close + 2) - i
        if src[i + 3] == "'":
            return 4
    return 0

def strip_rust_comments(src: str) -> str:
    out = []
    i = 0
    n = len(src)
    in_str = False
    raw_hashes = None
    block_depth = 0
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if raw_hashes is not None:
            if ch == '"' and src[i + 1:i + 1 + raw_hashes] == "#" * raw_hashes:
                out.append(src[i:i + 1 + raw_hashes])
                i += 1 + raw_hashes
                raw_hashes = None
            else:
                out.append(ch)
                i += 1
            continue
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        if ch == "r":
            j = i + 1
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                raw_hashes = j - (i + 1)
                out.append(src[i:j + 1])
                i = j + 1
                continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        clen = skip_char_literal(src, i)
        if clen > 0:
            out.append(src[i:i + clen])
            i += clen
            continue
        out.append(ch)
        i += 1
    return "".join(out)

def extract_fn_body(src_clean: str, fn_name: str):
    m = re.search(rf"\bfn\s+{re.escape(fn_name)}\b", src_clean)
    if not m:
        return None
    brace_start = src_clean.find("{", m.end())
    if brace_start < 0:
        return None
    depth = 0
    i = brace_start
    n = len(src_clean)
    in_str = False
    raw_hashes = None
    while i < n:
        ch = src_clean[i]
        if raw_hashes is not None:
            if ch == '"' and src_clean[i + 1:i + 1 + raw_hashes] == "#" * raw_hashes:
                i += 1 + raw_hashes
                raw_hashes = None
            else:
                i += 1
            continue
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "r":
            j = i + 1
            while j < n and src_clean[j] == "#":
                j += 1
            if j < n and src_clean[j] == '"':
                raw_hashes = j - (i + 1)
                i = j + 1
                continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        clen = skip_char_literal(src_clean, i)
        if clen > 0:
            i += clen
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src_clean[brace_start:i + 1]
        i += 1
    return None

guard_clean = strip_rust_comments(guard_src)
paths_clean = strip_rust_comments(paths_src)
tests_clean = strip_rust_comments(tests_src)

# 1. Modular LOC ceilings & attributed module wiring
guard_loc = len(guard_src.splitlines())
paths_loc = len(paths_src.splitlines())
tests_loc = len(tests_src.splitlines())

if guard_loc > 620:
    errors.append(f"src/guard.rs exceeded 620L ceiling ({guard_loc}L)")
if paths_loc > 360:
    errors.append(f"src/guard_paths.rs exceeded 360L ceiling ({paths_loc}L)")
if tests_loc > 460:
    errors.append(f"src/guard_tests.rs exceeded 460L ceiling ({tests_loc}L)")

if not re.search(r'#\[path\s*=\s*"guard_paths\.rs"\]\s*mod\s+paths\s*;', guard_clean):
    errors.append('src/guard.rs missing `#[path = "guard_paths.rs"] mod paths;` wiring')
if not re.search(r'#\[cfg\(test\)\]\s*#\[path\s*=\s*"guard_tests\.rs"\]\s*mod\s+tests\s*;', guard_clean):
    errors.append('src/guard.rs missing `#[cfg(test)] #[path = "guard_tests.rs"] mod tests;` wiring')
for sym in ("check_path_guard", "PROTECTED_PATHS", "is_protected_windows_path", "normalize_windows_path", "resolve_canonical_path"):
    if not re.search(rf"pub(?:\(crate\))?\s+use\s+paths::(?:\{{[^}}]*\b{sym}\b[^}}]*\}}|{sym}\s*;)", guard_clean):
        errors.append(f"src/guard.rs missing re-export of `paths::{sym}`")

# 2. matches_windows_destructive_rm must catch --force, --recursive, and combined Unix rm short-flag clusters
win_rm_body = extract_fn_body(guard_clean, "matches_windows_destructive_rm")
if not win_rm_body:
    errors.append("src/guard.rs missing `fn matches_windows_destructive_rm`")
else:
    if '"--force"' not in win_rm_body:
        errors.append('matches_windows_destructive_rm must match `"--force"`')
    if '"--recursive"' not in win_rm_body:
        errors.append('matches_windows_destructive_rm must match `"--recursive"`')
    if not re.search(r"matches!\(\s*b\s*,\s*b'r'\s*\|\s*b'f'\s*\|\s*b'i'\s*\|\s*b'v'\s*\|\s*b'd'\s*\)", win_rm_body):
        errors.append("matches_windows_destructive_rm must handle combined Unix rm short-flag clusters (`r|f|i|v|d`)")

# 3. normalize_windows_path must strip Win32 trailing dots/spaces AFTER handling `..`
norm_win_body = extract_fn_body(paths_clean, "normalize_windows_path")
if not norm_win_body:
    errors.append("src/guard_paths.rs missing `fn normalize_windows_path`")
else:
    dotdot_pos = norm_win_body.find('seg == ".."')
    trim_pos = norm_win_body.find("trim_end_matches(['.', ' '])")
    if dotdot_pos < 0 or trim_pos < 0 or trim_pos < dotdot_pos:
        errors.append("normalize_windows_path must handle `seg == \"..\"` before `trim_end_matches(['.', ' '])`")
    if "cleaned.is_empty()" not in norm_win_body:
        errors.append("normalize_windows_path must skip empty cleaned segments after stripping trailing dots/spaces")

# 4. Non-ignored regression tests in src/guard_tests.rs (full preceding attribute block check)
for test_fn in (
    "blocks_windows_rm_long_flags_and_short_flag_clusters",
    "blocks_windows_trailing_dot_and_space_path_evasion",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n)+)\s*fn\s+{test_fn}\b", tests_clean)
    attrs = m.group(1) if m else ""
    if not m or "#[test]" not in attrs or re.search(r"#\[\s*ignore\b", attrs):
        errors.append(f"src/guard_tests.rs missing non-ignored `#[test] fn {test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"guard/guard_paths split + Windows rm long/cluster flags + trailing dot/space path hardening verified "
    f"(guard.rs {guard_loc}/620L, guard_paths.rs {paths_loc}/360L, guard_tests.rs {tests_loc}/460L)"
)
PY
)"; then
  pass "158/158: Guard Modular Split, Windows rm Long/Cluster Flags & Trailing Dot/Space Path Hardening ($MODULAR_HARDENING_158_OUT)"
else
  fail "158/158: Guard Modular Split, Windows rm Long/Cluster Flags & Trailing Dot/Space Path Hardening check failed"
fi

# 159. Act Steps Modular Split, Micro-Delta Clamp & Frame-Ref Validation Hardening
if MODULAR_HARDENING_159_OUT="$(python3 - <<'PY'
import pathlib, re, sys

root = pathlib.Path(".")
steps_p = root / "src/browser/act_steps.rs"
state_p = root / "src/browser/act_steps_state.rs"
tests_p = root / "src/browser/act_steps_tests.rs"

errors = []
for p in (steps_p, state_p, tests_p):
    if not p.is_file():
        errors.append(f"missing required file `{p}`")
if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

steps_src = steps_p.read_text(encoding="utf-8")
state_src = state_p.read_text(encoding="utf-8")
tests_src = tests_p.read_text(encoding="utf-8")

steps_loc = len(steps_src.splitlines())
state_loc = len(state_src.splitlines())
tests_loc = len(tests_src.splitlines())

if steps_loc > 640:
    errors.append(f"src/browser/act_steps.rs exceeded 640 LOC ceiling ({steps_loc} LOC)")
if state_loc > 360:
    errors.append(f"src/browser/act_steps_state.rs exceeded 360 LOC ceiling ({state_loc} LOC)")
if tests_loc > 300:
    errors.append(f"src/browser/act_steps_tests.rs exceeded 300 LOC ceiling ({tests_loc} LOC)")

def strip_rust_comments(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        ch = src[i]
        if ch == '/' and i + 1 < n and src[i + 1] == '/':
            i += 2
            while i < n and src[i] != '\n':
                i += 1
        elif ch == '/' and i + 1 < n and src[i + 1] == '*':
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i] == '/' and i + 1 < n and src[i + 1] == '*':
                    depth += 1
                    i += 2
                elif src[i] == '*' and i + 1 < n and src[i + 1] == '/':
                    depth -= 1
                    i += 2
                else:
                    if src[i] == '\n':
                        out.append('\n')
                    i += 1
        elif ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                out.append(src[i])
                if src[i] == '\\' and i + 1 < n:
                    i += 1
                    out.append(src[i])
                elif src[i] == '"':
                    i += 1
                    break
                i += 1
        elif ch == 'r' and i + 1 < n and src[i + 1] in ('#', '"'):
            j = i + 1
            while j < n and src[j] == '#':
                j += 1
            if j < n and src[j] == '"':
                hashes = j - (i + 1)
                close = '"' + ('#' * hashes)
                end = src.find(close, j + 1)
                if end == -1:
                    out.append(src[i:])
                    break
                out.append(src[i:end + len(close)])
                i = end + len(close)
            else:
                out.append(ch)
                i += 1
        elif ch == "'":
            if i + 2 < n and src[i + 1] == '\\':
                j = i + 2
                if j < n and src[j] == 'u' and j + 1 < n and src[j + 1] == '{':
                    end_b = src.find('}', j + 2)
                    if end_b != -1 and end_b + 1 < n and src[end_b + 1] == "'":
                        out.append(src[i:end_b + 2])
                        i = end_b + 2
                        continue
                elif j < n and src[j] == 'x' and j + 3 < n and src[j + 3] == "'":
                    out.append(src[i:j + 4])
                    i = j + 4
                    continue
                elif j + 1 < n and src[j + 1] == "'":
                    out.append(src[i:j + 2])
                    i = j + 2
                    continue
            elif i + 2 < n and src[i + 1] != "'" and src[i + 2] == "'":
                out.append(src[i:i + 3])
                i += 3
                continue
            out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)

def extract_fn_body(clean_src: str, fn_name: str):
    m = re.search(rf"\bfn\s+{re.escape(fn_name)}\b", clean_src)
    if not m:
        return None
    i = clean_src.find('{', m.end())
    if i < 0:
        return None
    depth, start, n = 0, i, len(clean_src)
    while i < n:
        ch = clean_src[i]
        if ch == '"':
            i += 1
            while i < n:
                if clean_src[i] == '\\' and i + 1 < n:
                    i += 2
                    continue
                if clean_src[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "'":
            if i + 2 < n and clean_src[i + 1] == '\\':
                j = i + 2
                if j < n and clean_src[j] == 'u' and j + 1 < n and clean_src[j + 1] == '{':
                    end_b = clean_src.find('}', j + 2)
                    if end_b != -1 and end_b + 1 < n and clean_src[end_b + 1] == "'":
                        i = end_b + 2
                        continue
                elif j < n and clean_src[j] == 'x' and j + 3 < n and clean_src[j + 3] == "'":
                    i = j + 4
                    continue
                elif j + 1 < n and clean_src[j + 1] == "'":
                    i = j + 2
                    continue
            elif i + 2 < n and clean_src[i + 1] != "'" and clean_src[i + 2] == "'":
                i += 3
                continue
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0:
                return clean_src[start:i + 1]
        i += 1
    return None

steps_clean = strip_rust_comments(steps_src)
state_clean = strip_rust_comments(state_src)
tests_clean = strip_rust_comments(tests_src)

FORBIDDEN = [
    (r"\bunsafe\b", "unsafe"),
    (r"#\[\s*allow\s*\(", "#[allow(...)]"),
    (r"\.unwrap\s*\(\s*\)", ".unwrap()"),
    (r"\.expect\s*\(", ".expect(...)"),
    (r"\b(?:std::panic::)?panic(?:_any)?!\s*\(", "panic!"),
    (r"\btodo!\s*\(", "todo!"),
    (r"\bunimplemented!\s*\(", "unimplemented!"),
    (r"\bunreachable!\s*\(", "unreachable!"),
    (r"\bdbg!\s*\(", "dbg!"),
]
for label, clean in (("src/browser/act_steps.rs", steps_clean), ("src/browser/act_steps_state.rs", state_clean)):
    for pat, desc in FORBIDDEN:
        if re.search(pat, clean):
            errors.append(f"{label} contains forbidden `{desc}`")

# 1. Modular wiring & re-exports in act_steps.rs
if '#[path = "act_steps_state.rs"]' not in steps_clean or "mod state;" not in steps_clean:
    errors.append('src/browser/act_steps.rs must wire `#[path = "act_steps_state.rs"] mod state;`')
for sym in ("compute_micro_delta", "resolve_step_target_js", "steps_are_mutating", "is_mutating_action", "parse_cdp_frame_ref", "MicroState"):
    if not re.search(rf"pub\(super\)\s+use\s+state::\{{[^}}]*\b{sym}\b", steps_clean, re.S):
        errors.append(f"src/browser/act_steps.rs missing `pub(super) use state::{{...{sym}...}}` re-export")

# 2. compute_micro_delta must clamp i128 delta to i64::MIN..=i64::MAX without raw `diff as i64`
delta_body = extract_fn_body(state_clean, "compute_micro_delta")
if not delta_body:
    errors.append("src/browser/act_steps_state.rs missing `fn compute_micro_delta`")
else:
    if not re.search(r"let\s+clamped\s*=\s*diff\.clamp\(\s*i64::MIN\s+as\s+i128\s*,\s*i64::MAX\s+as\s+i128\s*\)\s+as\s+i64", delta_body):
        errors.append("compute_micro_delta must clamp diff to i64::MIN..=i64::MAX via `let clamped = diff.clamp(...) as i64`")
    if re.search(r"\bdiff\s+as\s+i64\b", delta_body):
        errors.append("compute_micro_delta must not cast unclamped `diff as i64`")
    if 'json!(clamped)' not in delta_body or 'format!("dom +{clamped}")' not in delta_body or 'format!("dom {clamped}")' not in delta_body:
        errors.append("compute_micro_delta must use `clamped` for both `dom_delta` JSON and summary formatting")

# 3. resolve_step_target_js must fail closed on malformed frame-scoped refs
target_body = extract_fn_body(state_clean, "resolve_step_target_js")
if not target_body:
    errors.append("src/browser/act_steps_state.rs missing `fn resolve_step_target_js`")
else:
    if not re.search(r"if\s+frame_idx\.is_some\(\)\s*\{[^}]*anyhow::bail!\s*\(\s*\"invalid frame-scoped ref", target_body, re.S):
        errors.append("resolve_step_target_js must bail with `invalid frame-scoped ref` when frame_idx.is_some() and local_ref is non-numeric")

# 4. Non-ignored regression tests in src/browser/act_steps_tests.rs
for test_fn in (
    "compute_micro_delta_clamps_extreme_dom_len_deltas_without_wraparound",
    "resolve_step_target_js_rejects_malformed_frame_scoped_refs",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n)+)\s*fn\s+{test_fn}\b", tests_clean)
    attrs = m.group(1) if m else ""
    if not m or "#[test]" not in attrs or re.search(r"#\[\s*ignore\b", attrs):
        errors.append(f"src/browser/act_steps_tests.rs missing non-ignored `#[test] fn {test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"act_steps/act_steps_state split + micro-delta clamp + frame-ref validation verified "
    f"(act_steps.rs {steps_loc}/640L, act_steps_state.rs {state_loc}/360L, act_steps_tests.rs {tests_loc}/300L)"
)
PY
)"; then
  pass "159/159: Act Steps Modular Split, Micro-Delta Clamp & Frame-Ref Validation ($MODULAR_HARDENING_159_OUT)"
else
  fail "159/159: Act Steps Modular Split, Micro-Delta Clamp & Frame-Ref Validation check failed"
fi

# -----------------------------------------------------------------------------
# 160. fs_edit Modular Split, Canonical Path Coalescing & Hint Bounds (Slice 160)
# -----------------------------------------------------------------------------
if MODULAR_HARDENING_160_OUT="$(python3 - <<'PY'
import pathlib, re, sys

edit_path = pathlib.Path("src/fs_ops/edit.rs")
hints_path = pathlib.Path("src/fs_ops/edit_hints.rs")
tests_path = pathlib.Path("src/fs_ops/edit_tests.rs")

errors = []
for p in (edit_path, hints_path, tests_path):
    if not p.is_file():
        errors.append(f"missing required file: {p.as_posix()}")
if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

edit_src = edit_path.read_text(encoding="utf-8")
hints_src = hints_path.read_text(encoding="utf-8")
tests_src = tests_path.read_text(encoding="utf-8")

edit_loc = len(edit_src.splitlines())
hints_loc = len(hints_src.splitlines())
tests_loc = len(tests_src.splitlines())

if edit_loc > 340:
    errors.append(f"src/fs_ops/edit.rs is {edit_loc} lines (limit 340)")
if hints_loc > 240:
    errors.append(f"src/fs_ops/edit_hints.rs is {hints_loc} lines (limit 240)")
if tests_loc > 600:
    errors.append(f"src/fs_ops/edit_tests.rs is {tests_loc} lines (limit 600)")

def strip_rust_comments(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        ch = src[i]
        if ch == '/' and i + 1 < n and src[i + 1] == '/':
            i += 2
            while i < n and src[i] != '\n':
                i += 1
        elif ch == '/' and i + 1 < n and src[i + 1] == '*':
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == '/' and i + 1 < n and src[i + 1] == '*':
                    depth += 1
                    i += 2
                elif src[i] == '*' and i + 1 < n and src[i + 1] == '/':
                    depth -= 1
                    i += 2
                else:
                    if src[i] == '\n':
                        out.append('\n')
                    i += 1
        elif ch in ('r', 'b') and (
            (ch == 'r' and i + 1 < n and src[i + 1] in ('"', '#'))
            or (ch == 'b' and i + 2 < n and src[i + 1] == 'r' and src[i + 2] in ('"', '#'))
        ):
            start = i
            j = i + (2 if ch == 'b' else 1)
            hashes = 0
            while j < n and src[j] == '#':
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                j += 1
                end_seq = '"' + ('#' * hashes)
                end_idx = src.find(end_seq, j)
                if end_idx != -1:
                    out.append(src[start:end_idx + len(end_seq)])
                    i = end_idx + len(end_seq)
                    continue
            out.append(ch)
            i += 1
        elif ch == '"':
            start = i
            i += 1
            while i < n:
                if src[i] == '\\' and i + 1 < n:
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                i += 1
            out.append(src[start:i])
        elif ch == "'":
            if i + 2 < n and src[i + 1] == '\\':
                j = i + 2
                if j < n and src[j] == 'u' and j + 1 < n and src[j + 1] == '{':
                    end_b = src.find('}', j + 2)
                    if end_b != -1 and end_b + 1 < n and src[end_b + 1] == "'":
                        out.append(src[i:end_b + 2])
                        i = end_b + 2
                        continue
                elif j < n and src[j] == 'x' and j + 3 < n and src[j + 3] == "'":
                    out.append(src[i:j + 4])
                    i = j + 4
                    continue
                elif j + 1 < n and src[j + 1] == "'":
                    out.append(src[i:j + 2])
                    i = j + 2
                    continue
            elif i + 2 < n and src[i + 1] != "'" and src[i + 2] == "'":
                out.append(src[i:i + 3])
                i += 3
                continue
            out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)

def extract_fn_body(clean_src: str, fn_name: str):
    m = re.search(rf"\bfn\s+{re.escape(fn_name)}\b", clean_src)
    if not m:
        return None
    i = clean_src.find('{', m.end())
    if i < 0:
        return None
    depth, start, n = 0, i, len(clean_src)
    while i < n:
        ch = clean_src[i]
        if ch in ('r', 'b') and (
            (ch == 'r' and i + 1 < n and clean_src[i + 1] in ('"', '#'))
            or (ch == 'b' and i + 2 < n and clean_src[i + 1] == 'r' and clean_src[i + 2] in ('"', '#'))
        ):
            j = i + (2 if ch == 'b' else 1)
            hashes = 0
            while j < n and clean_src[j] == '#':
                hashes += 1
                j += 1
            if j < n and clean_src[j] == '"':
                j += 1
                end_seq = '"' + ('#' * hashes)
                end_idx = clean_src.find(end_seq, j)
                if end_idx != -1:
                    i = end_idx + len(end_seq)
                    continue
        if ch == '"':
            i += 1
            while i < n:
                if clean_src[i] == '\\' and i + 1 < n:
                    i += 2
                    continue
                if clean_src[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "'":
            if i + 2 < n and clean_src[i + 1] == '\\':
                j = i + 2
                if j < n and clean_src[j] == 'u' and j + 1 < n and clean_src[j + 1] == '{':
                    end_b = clean_src.find('}', j + 2)
                    if end_b != -1 and end_b + 1 < n and clean_src[end_b + 1] == "'":
                        i = end_b + 2
                        continue
                elif j < n and clean_src[j] == 'x' and j + 3 < n and clean_src[j + 3] == "'":
                    i = j + 4
                    continue
                elif j + 1 < n and clean_src[j + 1] == "'":
                    i = j + 2
                    continue
            elif i + 2 < n and clean_src[i + 1] != "'" and clean_src[i + 2] == "'":
                i += 3
                continue
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0:
                return clean_src[start:i + 1]
        i += 1
    return None

edit_clean = strip_rust_comments(edit_src)
hints_clean = strip_rust_comments(hints_src)
tests_clean = strip_rust_comments(tests_src)

FORBIDDEN = [
    (r"\bunsafe\b", "unsafe"),
    (r"#!?\[\s*allow\s*\(", "#[allow(...)] / #![allow(...)]"),
    (r"\.unwrap\s*\(\s*\)", ".unwrap()"),
    (r"\.expect\s*\(", ".expect(...)"),
    (r"\b(?:std::panic::)?panic(?:_any)?!\s*\(", "panic!"),
    (r"\btodo!\s*\(", "todo!"),
    (r"\bunimplemented!\s*\(", "unimplemented!"),
    (r"\bunreachable!\s*\(", "unreachable!"),
    (r"\bdbg!\s*\(", "dbg!"),
]
for label, clean in (("src/fs_ops/edit.rs", edit_clean), ("src/fs_ops/edit_hints.rs", hints_clean)):
    for pat, desc in FORBIDDEN:
        if re.search(pat, clean):
            errors.append(f"{label} contains forbidden `{desc}`")

# 1. Modular wiring in src/fs_ops/edit.rs
if '#[path = "edit_hints.rs"]' not in edit_clean or "mod hints;" not in edit_clean:
    errors.append('src/fs_ops/edit.rs must wire `#[path = "edit_hints.rs"] mod hints;`')
if '#[path = "edit_tests.rs"]' not in edit_clean or "mod tests;" not in edit_clean:
    errors.append('src/fs_ops/edit.rs must wire `#[cfg(test)] #[path = "edit_tests.rs"] mod tests;`')

# 2. fs_edit must canonicalize target paths, re-run path guard on canonical path, and stage by canonical path
edit_body = extract_fn_body(edit_clean, "fs_edit")
if not edit_body:
    errors.append("src/fs_ops/edit.rs missing `fn fs_edit`")
else:
    if "fs::canonicalize(&p)" not in edit_body:
        errors.append("fs_edit must canonicalize target paths via `fs::canonicalize(&p)`")
    if "guard::check_path_guard(&canon.to_string_lossy(), confirm)" not in edit_body:
        errors.append("fs_edit must re-check `guard::check_path_guard(&canon.to_string_lossy(), confirm)` on canonicalized paths")
    if "read_edit_file_bounded(&p, MAX_EDIT_FILE_BYTES)" not in edit_body or "resolved_ops.push((canon," not in edit_body:
        errors.append("fs_edit must stage edits by canonicalized path and read via `read_edit_file_bounded(&p, MAX_EDIT_FILE_BYTES)`")

# 3. clamp_snippet must guard max_chars <= 3 and closest_line_hint must bound fuzzy char-diff
clamp_body = extract_fn_body(hints_clean, "clamp_snippet")
if not clamp_body:
    errors.append("src/fs_ops/edit_hints.rs missing `fn clamp_snippet`")
else:
    if not re.search(r"if\s+max_chars\s*<=\s*3\s*\{", clamp_body):
        errors.append("clamp_snippet must guard `if max_chars <= 3` so small limits never overflow with `...`")

hint_body = extract_fn_body(hints_clean, "closest_line_hint")
if not hint_body:
    errors.append("src/fs_ops/edit_hints.rs missing `fn closest_line_hint`")
else:
    for sym in ("MAX_FUZZY_LINE_CHARS", "MAX_FUZZY_SCAN_LINES"):
        if sym not in hint_body:
            errors.append(f"closest_line_hint must bound fuzzy TextDiff::from_chars with `{sym}`")

# 4. Non-ignored regression tests in src/fs_ops/edit_tests.rs
for test_fn, attr_needle in (
    ("fs_edit_coalesces_aliased_paths_in_multi_edit_batch", "#[tokio::test]"),
    ("clamp_snippet_never_exceeds_max_chars_for_small_limits", "#[test]"),
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", tests_clean)
    attrs = m.group(1) if m else ""
    if not m or attr_needle not in attrs or re.search(r"#\[\s*ignore\b", attrs):
        errors.append(f"src/fs_ops/edit_tests.rs missing non-ignored `{attr_needle}` for `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"fs_edit/edit_hints/edit_tests split + canonical coalescing + hint bounds verified "
    f"(edit.rs {edit_loc}/340L, edit_hints.rs {hints_loc}/240L, edit_tests.rs {tests_loc}/600L)"
)
PY
)"; then
  pass "160/160: fs_edit Modular Split, Canonical Path Coalescing & Hint Bounds ($MODULAR_HARDENING_160_OUT)"
else
  fail "160/160: fs_edit Modular Split, Canonical Path Coalescing & Hint Bounds check failed"
fi

# -----------------------------------------------------------------------------
# 161. desktop_observe Modular Split, Word-Boundary PID Lookup & Error Preservation (Slice 161)
# -----------------------------------------------------------------------------
if MODULAR_HARDENING_161_OUT="$(python3 - <<'PY'
import pathlib, re, sys

observe_path = pathlib.Path("src/desktop/observe.rs")
parse_path = pathlib.Path("src/desktop/observe_parse.rs")
tests_path = pathlib.Path("src/desktop/observe_tests.rs")

errors = []
for p in (observe_path, parse_path, tests_path):
    if not p.is_file():
        errors.append(f"missing required file: {p.as_posix()}")
if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

observe_src = observe_path.read_text(encoding="utf-8")
parse_src = parse_path.read_text(encoding="utf-8")
tests_src = tests_path.read_text(encoding="utf-8")

observe_loc = len(observe_src.splitlines())
parse_loc = len(parse_src.splitlines())
tests_loc = len(tests_src.splitlines())

if observe_loc > 500:
    errors.append(f"src/desktop/observe.rs is {observe_loc} lines (limit 500)")
if parse_loc > 480:
    errors.append(f"src/desktop/observe_parse.rs is {parse_loc} lines (limit 480)")
if tests_loc > 300:
    errors.append(f"src/desktop/observe_tests.rs is {tests_loc} lines (limit 300)")

def strip_rust_comments(src: str, mask_strings: bool = False) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        ch = src[i]
        if ch == '/' and i + 1 < n and src[i + 1] == '/':
            i += 2
            while i < n and src[i] != '\n':
                i += 1
        elif ch == '/' and i + 1 < n and src[i + 1] == '*':
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == '/' and i + 1 < n and src[i + 1] == '*':
                    depth += 1
                    i += 2
                elif src[i] == '*' and i + 1 < n and src[i + 1] == '/':
                    depth -= 1
                    i += 2
                else:
                    if src[i] == '\n':
                        out.append('\n')
                    i += 1
        elif ch in ('r', 'b') and (
            (ch == 'r' and i + 1 < n and src[i + 1] in ('"', '#'))
            or (ch == 'b' and i + 2 < n and src[i + 1] == 'r' and src[i + 2] in ('"', '#'))
        ):
            start = i
            j = i + (2 if ch == 'b' else 1)
            hashes = 0
            while j < n and src[j] == '#':
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                j += 1
                end_seq = '"' + ('#' * hashes)
                end_idx = src.find(end_seq, j)
                if end_idx != -1:
                    seg = src[start:end_idx + len(end_seq)]
                    if mask_strings:
                        out.append('""' + ('\n' * seg.count('\n')))
                    else:
                        out.append(seg)
                    i = end_idx + len(end_seq)
                    continue
            out.append(ch)
            i += 1
        elif ch == '"':
            start = i
            i += 1
            while i < n:
                if src[i] == '\\' and i + 1 < n:
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                i += 1
            seg = src[start:i]
            if mask_strings:
                out.append('""' + ('\n' * seg.count('\n')))
            else:
                out.append(seg)
        elif ch == "'":
            if i + 2 < n and src[i + 1] == '\\':
                j = i + 2
                if j < n and src[j] == 'u' and j + 1 < n and src[j + 1] == '{':
                    end_b = src.find('}', j + 2)
                    if end_b != -1 and end_b + 1 < n and src[end_b + 1] == "'":
                        out.append(src[i:end_b + 2])
                        i = end_b + 2
                        continue
                elif j < n and src[j] == 'x' and j + 3 < n and src[j + 3] == "'":
                    out.append(src[i:j + 4])
                    i = j + 4
                    continue
                elif j + 1 < n and src[j + 1] == "'":
                    out.append(src[i:j + 2])
                    i = j + 2
                    continue
            elif i + 2 < n and src[i + 1] != "'" and src[i + 2] == "'":
                out.append(src[i:i + 3])
                i += 3
                continue
            out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)

def extract_fn_body(clean_src: str, fn_name: str):
    m = re.search(rf"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+{re.escape(fn_name)}\b", clean_src)
    if not m:
        return None
    i = clean_src.find('{', m.end())
    if i < 0:
        return None
    depth, start, n = 0, i, len(clean_src)
    while i < n:
        ch = clean_src[i]
        if ch in ('r', 'b') and (
            (ch == 'r' and i + 1 < n and clean_src[i + 1] in ('"', '#'))
            or (ch == 'b' and i + 2 < n and clean_src[i + 1] == 'r' and clean_src[i + 2] in ('"', '#'))
        ):
            j = i + (2 if ch == 'b' else 1)
            hashes = 0
            while j < n and clean_src[j] == '#':
                hashes += 1
                j += 1
            if j < n and clean_src[j] == '"':
                j += 1
                end_seq = '"' + ('#' * hashes)
                end_idx = clean_src.find(end_seq, j)
                if end_idx != -1:
                    i = end_idx + len(end_seq)
                    continue
        if ch == '"':
            i += 1
            while i < n:
                if clean_src[i] == '\\' and i + 1 < n:
                    i += 2
                    continue
                if clean_src[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "'":
            if i + 2 < n and clean_src[i + 1] == '\\':
                j = i + 2
                if j < n and clean_src[j] == 'u' and j + 1 < n and clean_src[j + 1] == '{':
                    end_b = clean_src.find('}', j + 2)
                    if end_b != -1 and end_b + 1 < n and clean_src[end_b + 1] == "'":
                        i = end_b + 2
                        continue
                elif j < n and clean_src[j] == 'x' and j + 3 < n and clean_src[j + 3] == "'":
                    i = j + 4
                    continue
                elif j + 1 < n and clean_src[j + 1] == "'":
                    i = j + 2
                    continue
            elif i + 2 < n and clean_src[i + 1] != "'" and clean_src[i + 2] == "'":
                i += 3
                continue
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0:
                return clean_src[start:i + 1]
        i += 1
    return None

observe_clean = strip_rust_comments(observe_src)
observe_code = strip_rust_comments(observe_src, mask_strings=True)
parse_code = strip_rust_comments(parse_src, mask_strings=True)
tests_clean = strip_rust_comments(tests_src)

FORBIDDEN = [
    (r"\bunsafe\b", "unsafe"),
    (r"#!?\[\s*allow\s*\(", "#[allow(...)] / #![allow(...)]"),
    (r"\.unwrap\s*\(\s*\)", ".unwrap()"),
    (r"\.expect\s*\(", ".expect(...)"),
    (r"\b(?:std::panic::)?panic(?:_any)?!\s*\(", "panic!"),
    (r"\btodo!\s*\(", "todo!"),
    (r"\bunimplemented!\s*\(", "unimplemented!"),
    (r"\bunreachable!\s*\(", "unreachable!"),
    (r"\bdbg!\s*\(", "dbg!"),
]
for label, clean in (("src/desktop/observe.rs", observe_code), ("src/desktop/observe_parse.rs", parse_code)):
    for pat, desc in FORBIDDEN:
        if re.search(pat, clean):
            errors.append(f"{label} contains forbidden `{desc}`")

# 1. Modular wiring in src/desktop/observe.rs (adjacent attribute + mod declaration)
if not re.search(r'(?m)^\s*#\[\s*path\s*=\s*"observe_parse\.rs"\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+parse\s*;', observe_clean):
    errors.append('src/desktop/observe.rs must wire `#[path = "observe_parse.rs"] mod parse;`')
if not re.search(r'(?m)^\s*#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*#\[\s*path\s*=\s*"observe_tests\.rs"\s*\]\s*mod\s+tests\s*;', observe_clean):
    errors.append('src/desktop/observe.rs must wire `#[cfg(test)] #[path = "observe_tests.rs"] mod tests;`')

# 2. token_matches_after_prefix must check word boundary before prefix (code-only view)
tok_body = extract_fn_body(parse_code, "token_matches_after_prefix")
if not tok_body:
    errors.append("src/desktop/observe_parse.rs missing `fn token_matches_after_prefix`")
else:
    if not re.search(r"\bif\s+is_word_boundary_before\s*\(\s*line\s*,\s*abs_idx\s*\)", tok_body):
        errors.append("token_matches_after_prefix must enforce `if is_word_boundary_before(line, abs_idx)`")

# 3. filter_apps_result must preserve MCP tool error payloads untouched before filtering (code-only view)
apps_body = extract_fn_body(parse_code, "filter_apps_result")
if not apps_body:
    errors.append("src/desktop/observe_parse.rs missing `fn filter_apps_result`")
else:
    if not re.search(r"^\{\s*if\s+is_mcp_tool_error\s*\(\s*&res\s*\)\s*\{\s*return\s+res;\s*\}", apps_body):
        errors.append("filter_apps_result must short-circuit `if is_mcp_tool_error(&res) { return res; }` at function entry")

# 4. Non-ignored regression tests in src/desktop/observe_tests.rs
for test_fn in (
    "find_pid_for_window_id_ignores_prefixed_window_id_keys",
    "filter_apps_result_preserves_mcp_tool_error_payload_untouched",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", tests_clean)
    attrs = m.group(1) if m else ""
    if not m or "#[test]" not in attrs or re.search(r"#\[\s*(?:ignore\b|cfg_attr\s*\([^\]]*,\s*ignore\b)", attrs):
        errors.append(f"src/desktop/observe_tests.rs missing non-ignored `#[test]` for `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"desktop_observe/observe_parse/observe_tests split + boundary PID lookup + error preservation verified "
    f"(observe.rs {observe_loc}/500L, observe_parse.rs {parse_loc}/480L, observe_tests.rs {tests_loc}/300L)"
)
PY
)"; then
  pass "161/161: desktop_observe Modular Split, Word-Boundary PID Lookup & Error Preservation ($MODULAR_HARDENING_161_OUT)"
else
  fail "161/161: desktop_observe Modular Split, Word-Boundary PID Lookup & Error Preservation check failed"
fi

# ── 162. mcp.rs Modular Split, Nested Error Objects & MCP structuredContent Error Extraction ─
if MODULAR_HARDENING_162_OUT="$(python3 - <<'PY'
import pathlib, re, sys

mcp_path = pathlib.Path("src/mcp.rs")
proto_path = pathlib.Path("src/mcp/protocol.rs")
tests_path = pathlib.Path("src/mcp/ergonomics_tests.rs")

errors = []
for p in (mcp_path, proto_path, tests_path):
    if not p.exists():
        errors.append(f"missing required file: {p}")
if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

mcp_src = mcp_path.read_text(encoding="utf-8")
proto_src = proto_path.read_text(encoding="utf-8")
tests_src = tests_path.read_text(encoding="utf-8")

mcp_loc = len(mcp_src.splitlines())
proto_loc = len(proto_src.splitlines())
tests_loc = len(tests_src.splitlines())

if mcp_loc > 520:
    errors.append(f"src/mcp.rs exceeded 520 lines ({mcp_loc}L)")
if proto_loc > 280:
    errors.append(f"src/mcp/protocol.rs exceeded 280 lines ({proto_loc}L)")
if tests_loc > 260:
    errors.append(f"src/mcp/ergonomics_tests.rs exceeded 260 lines ({tests_loc}L)")

def mask_preserving_newlines(s: str) -> str:
    return ''.join('\n' if c == '\n' else ' ' for c in s)

def strip_rust_comments(src: str, mask_strings: bool = False) -> str:
    out = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == '/' and i + 1 < n and src[i + 1] == '/':
            i += 2
            while i < n and src[i] != '\n':
                i += 1
            continue
        if ch == '/' and i + 1 < n and src[i + 1] == '*':
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == '/' and i + 1 < n and src[i + 1] == '*':
                    depth += 1
                    i += 2
                elif src[i] == '*' and i + 1 < n and src[i + 1] == '/':
                    depth -= 1
                    i += 2
                else:
                    if src[i] == '\n':
                        out.append('\n')
                    i += 1
            continue
        if ch == 'r' or (ch == 'b' and i + 1 < n and src[i + 1] == 'r'):
            j = i + (2 if ch == 'b' else 1)
            hashes = 0
            while j < n and src[j] == '#':
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                start_q = j
                j += 1
                end_seq = '"' + ('#' * hashes)
                end_idx = src.find(end_seq, j)
                if end_idx != -1:
                    raw = src[i:end_idx + len(end_seq)]
                    if mask_strings:
                        inner = src[start_q + 1:end_idx]
                        out.append(src[i:start_q + 1] + mask_preserving_newlines(inner) + end_seq)
                    else:
                        out.append(raw)
                    i = end_idx + len(end_seq)
                    continue
        if ch == '"':
            start = i
            i += 1
            while i < n:
                if src[i] == '\\' and i + 1 < n:
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                i += 1
            lit = src[start:i]
            if mask_strings and len(lit) >= 2 and lit.endswith('"'):
                out.append('"' + mask_preserving_newlines(lit[1:-1]) + '"')
            else:
                out.append(lit)
            continue
        if ch == "'":
            if i + 2 < n and src[i + 1] == '\\':
                j = i + 2
                if j < n and src[j] == 'u' and j + 1 < n and src[j + 1] == '{':
                    end_b = src.find('}', j + 2)
                    if end_b != -1 and end_b + 1 < n and src[end_b + 1] == "'":
                        lit = src[i:end_b + 2]
                        out.append("'" + mask_preserving_newlines(lit[1:-1]) + "'" if mask_strings else lit)
                        i = end_b + 2
                        continue
                elif j < n and src[j] == 'x' and j + 3 < n and src[j + 3] == "'":
                    lit = src[i:j + 4]
                    out.append("'" + mask_preserving_newlines(lit[1:-1]) + "'" if mask_strings else lit)
                    i = j + 4
                    continue
                elif j + 1 < n and src[j + 1] == "'":
                    lit = src[i:j + 2]
                    out.append("'" + mask_preserving_newlines(lit[1:-1]) + "'" if mask_strings else lit)
                    i = j + 2
                    continue
            elif i + 2 < n and src[i + 1] != "'" and src[i + 2] == "'":
                out.append("' '" if mask_strings else src[i:i + 3])
                i += 3
                continue
        out.append(ch)
        i += 1
    return ''.join(out)

def extract_unique_fn_span(code_src: str, fn_name: str):
    matches = list(re.finditer(rf"\bfn\s+{re.escape(fn_name)}\b", code_src))
    if len(matches) != 1:
        return None, len(matches)
    m = matches[0]
    idx = code_src.find('{', m.end())
    if idx == -1:
        return None, 1
    depth = 0
    i = idx
    n = len(code_src)
    while i < n:
        ch = code_src[i]
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0:
                return (idx, i + 1), 1
        i += 1
    return None, 1

mcp_clean = strip_rust_comments(mcp_src)
mcp_code = strip_rust_comments(mcp_src, mask_strings=True)
proto_clean = strip_rust_comments(proto_src)
proto_code = strip_rust_comments(proto_src, mask_strings=True)
tests_clean = strip_rust_comments(tests_src)

FORBIDDEN = [
    (r"\bunsafe\b", "unsafe"),
    (r"#!?\[\s*allow\s*\(", "#[allow(...)] / #![allow(...)]"),
    (r"\.unwrap\s*\(\s*\)", ".unwrap()"),
    (r"\.expect\s*\(", ".expect(...)"),
    (r"\b(?:std::panic::)?panic(?:_any)?!\s*\(", "panic!"),
    (r"\btodo!\s*\(", "todo!"),
    (r"\bunimplemented!\s*\(", "unimplemented!"),
    (r"\bunreachable!\s*\(", "unreachable!"),
    (r"\bdbg!\s*\(", "dbg!"),
]
for label, clean in (("src/mcp.rs", mcp_code), ("src/mcp/protocol.rs", proto_code)):
    for pat, desc in FORBIDDEN:
        if re.search(pat, clean):
            errors.append(f"{label} contains forbidden `{desc}`")

# 1. Modular wiring in src/mcp.rs (matched on string-masked mcp_code, literal verified on aligned mcp_clean)
if not re.search(r'(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+protocol\s*;', mcp_code):
    errors.append('src/mcp.rs must wire `mod protocol;`')
ergo_m = re.search(
    r'(?m)^\s*#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*#\[\s*path\s*=\s*"\s*"\s*\]\s*mod\s+ergonomics_tests\s*;',
    mcp_code,
)
if not ergo_m or '"mcp/ergonomics_tests.rs"' not in mcp_clean[ergo_m.start():ergo_m.end()]:
    errors.append('src/mcp.rs must wire `#[cfg(test)] #[path = "mcp/ergonomics_tests.rs"] mod ergonomics_tests;`')

# 2. extract_error_field must support nested object `error` payloads (unique fn, string-masked)
field_span, field_cnt = extract_unique_fn_span(proto_code, "extract_error_field")
if not field_span:
    errors.append(f"src/mcp/protocol.rs must define unique `fn extract_error_field` (found {field_cnt})")
else:
    field_body_code = proto_code[field_span[0]:field_span[1]]
    if not re.search(r"\bfield\.is_object\s*\(\s*\)", field_body_code):
        errors.append("extract_error_field must inspect nested object error payloads via `field.is_object()`")

# 3. extract_result_error must check top-level extract_error_field and MCP structuredContent (unique fn, span-aligned)
err_span, err_cnt = extract_unique_fn_span(proto_code, "extract_result_error")
if not err_span:
    errors.append(f"src/mcp/protocol.rs must define unique `fn extract_result_error` (found {err_cnt})")
else:
    err_body_code = proto_code[err_span[0]:err_span[1]]
    err_body_clean = proto_clean[err_span[0]:err_span[1]]
    if not re.search(r"\bextract_error_field\s*\(\s*v\s*\)", err_body_code):
        errors.append("extract_result_error must invoke `extract_error_field(v)`")
    sc_m = re.search(r'\bv\.get\s*\(\s*"\s*"\s*\)\s*\.and_then\s*\(\s*extract_error_field\s*\)', err_body_code)
    if not sc_m or '"structuredContent"' not in err_body_clean[sc_m.start():sc_m.end()]:
        errors.append('extract_result_error must check `v.get("structuredContent").and_then(extract_error_field)`')

# 4. Unconditional non-ignored regression tests in src/mcp/ergonomics_tests.rs
for test_fn in (
    "extract_result_error_reads_nested_error_object_top_level_and_in_content_json",
    "extract_result_error_reads_mcp_structured_content_error",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", tests_clean)
    attrs = m.group(1) if m else ""
    if not m or "#[test]" not in attrs or re.search(r"#\[\s*(?:ignore\b|cfg\s*\(|cfg_attr\s*\()", attrs):
        errors.append(f"src/mcp/ergonomics_tests.rs missing unconditional non-ignored `#[test]` for `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"mcp/protocol/ergonomics_tests split + nested error & structuredContent extraction verified "
    f"(mcp.rs {mcp_loc}/520L, protocol.rs {proto_loc}/280L, ergonomics_tests.rs {tests_loc}/260L)"
)
PY
)"; then
  pass "162/162: mcp.rs Modular Split, Nested Error Objects & MCP structuredContent Extraction ($MODULAR_HARDENING_162_OUT)"
else
  fail "162/162: mcp.rs Modular Split, Nested Error Objects & MCP structuredContent Extraction check failed"
fi

# 163/163: GitHub Actions PR & Push CI Workflow Integrity (.github/workflows/ci.yml)
if CI_WORKFLOW_163_OUT="$(python3 - <<'PY'
import pathlib, re, sys

wf = pathlib.Path(".github/workflows/ci.yml")
if not wf.is_file():
    print("missing .github/workflows/ci.yml", file=sys.stderr)
    sys.exit(1)

raw = wf.read_text(encoding="utf-8")
errors = []

try:
    import yaml  # type: ignore
    doc = yaml.safe_load(raw)
    if not isinstance(doc, dict):
        errors.append(".github/workflows/ci.yml did not parse as a YAML mapping")
        doc = None
except ImportError:
    doc = None
except Exception as exc:
    errors.append(f".github/workflows/ci.yml invalid YAML: {exc}")
    doc = None

def strip_hash_comments(text: str) -> str:
    out_lines = []
    for line in text.splitlines():
        in_sq = False
        in_dq = False
        escaped = False
        buf = []
        for idx, ch in enumerate(line):
            if in_dq:
                buf.append(ch)
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_dq = False
            elif in_sq:
                buf.append(ch)
                if ch == "'":
                    in_sq = False
            else:
                if ch == '"':
                    in_dq = True
                    buf.append(ch)
                elif ch == "'":
                    in_sq = True
                    buf.append(ch)
                elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
                    break
                else:
                    buf.append(ch)
        out_lines.append("".join(buf).rstrip())
    return "\n".join(out_lines)

def strip_run_blocks(yaml_text: str) -> str:
    out = []
    block_indent = None
    for line in yaml_text.splitlines():
        if block_indent is not None:
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent > block_indent:
                continue
            block_indent = None
        if re.match(r"^\s*-?\s*run:\s*[|>][+-]?\s*$", line):
            block_indent = len(line) - len(line.lstrip(" "))
            continue
        if re.match(r"^\s*-?\s*run:\s*\S", line):
            continue
        out.append(line)
    return "\n".join(out)

def is_disabled_if(val) -> bool:
    if val is False:
        return True
    if isinstance(val, str):
        return bool(re.match(r"^\s*(?:\$\{\{\s*)?false(?:\s*\}\})?\s*$", val, re.IGNORECASE))
    return False

clean = strip_hash_comments(raw)
non_run_clean = strip_run_blocks(clean)

# 1. Triggers: pull_request + push targeting main (no branches-ignore/paths-ignore bypass)
if doc is not None:
    on_cfg = doc.get("on", doc.get(True))
    if not isinstance(on_cfg, dict):
        errors.append("ci.yml must define mapping `on:` with `pull_request` and `push`")
    else:
        for ev in ("pull_request", "push"):
            if ev not in on_cfg:
                errors.append(f"ci.yml `on:` missing `{ev}` trigger")
            else:
                ev_cfg = on_cfg.get(ev)
                if isinstance(ev_cfg, dict):
                    if "branches" in ev_cfg:
                        branches = ev_cfg.get("branches")
                        if not isinstance(branches, list) or "main" not in branches:
                            errors.append(f"ci.yml `on.{ev}.branches` must be a list including `main`")
                    b_ign = ev_cfg.get("branches-ignore")
                    if (isinstance(b_ign, list) and "main" in b_ign) or b_ign == "main":
                        errors.append(f"ci.yml `on.{ev}.branches-ignore` must not ignore `main`")
                    p_ign = ev_cfg.get("paths-ignore")
                    if isinstance(p_ign, list) and any(p in ("**", "*") for p in p_ign):
                        errors.append(f"ci.yml `on.{ev}.paths-ignore` must not ignore all paths")
else:
    if not re.search(r"(?m)^on:\s*$", non_run_clean):
        errors.append("ci.yml missing top-level `on:`")
    if not re.search(r"(?m)^\s{2}pull_request:", non_run_clean):
        errors.append("ci.yml `on:` missing `pull_request`")
    if not re.search(r"(?m)^\s{2}push:", non_run_clean):
        errors.append("ci.yml `on:` missing `push`")
    if re.search(r"(?m)^\s+branches-ignore:[^\n]*\bmain\b", non_run_clean):
        errors.append("ci.yml must not ignore `main` via `branches-ignore`")
    if re.search(r"(?m)^\s+paths-ignore:[^\n]*\*\*", non_run_clean):
        errors.append("ci.yml must not ignore all paths via `paths-ignore`")

# 2. Least-privilege permissions, job timeouts & no disabled/silenced jobs
if doc is not None:
    top_perms = doc.get("permissions")
    if top_perms not in ({}, {"contents": "read"}):
        errors.append(f"ci.yml top-level permissions must be `{{}}` or `{{'contents': 'read'}}`, got {top_perms!r}")
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        errors.append("ci.yml must define at least one job")
        jobs = {}
    for jname, jcfg in jobs.items():
        if not isinstance(jcfg, dict):
            errors.append(f"ci.yml job `{jname}` must be a mapping")
            continue
        jperms = jcfg.get("permissions")
        if jperms is not None and jperms not in ({}, {"contents": "read"}):
            errors.append(f"ci.yml job `{jname}` permissions must be read-only (`contents: read`), got {jperms!r}")
        tm = jcfg.get("timeout-minutes")
        if isinstance(tm, bool) or not isinstance(tm, int) or tm <= 0:
            errors.append(f"ci.yml job `{jname}` must set positive integer `timeout-minutes`")
        if is_disabled_if(jcfg.get("if")):
            errors.append(f"ci.yml job `{jname}` must not be disabled via `if: false`")
        if jcfg.get("continue-on-error") is True:
            errors.append(f"ci.yml job `{jname}` must not set `continue-on-error: true`")
else:
    if not re.search(r"(?m)^permissions:\s*(\{\s*\}|\{\s*contents\s*:\s*read\s*\}|\n\s+contents:\s*read\s*$)", non_run_clean):
        errors.append("ci.yml must declare top-level least-privilege `permissions: {}` or `permissions: contents: read`")
    if re.search(r"(?im)\bpermissions\s*:\s*\{[^}]*:\s*write\b", non_run_clean) or re.search(
        r"(?im)^\s*[a-z0-9_-]+\s*:\s*write\b|\bwrite-all\b", non_run_clean
    ):
        errors.append("ci.yml must not grant any write or write-all permissions")
    jobs_m = re.search(r"(?m)^jobs:\s*\n(.*)", non_run_clean, re.DOTALL)
    jobs_sec = jobs_m.group(1) if jobs_m else ""
    job_count = len(re.findall(r"(?m)^  [A-Za-z0-9_-]+:\s*$", jobs_sec))
    tm_count = len(re.findall(r"(?m)^    timeout-minutes:\s*[1-9][0-9]*\s*$", jobs_sec))
    if job_count == 0 or tm_count < job_count:
        errors.append(f"ci.yml every job must set positive `timeout-minutes` (jobs={job_count}, timeouts={tm_count})")
    if re.search(r"(?im)^\s*if:\s*(?:\$\{\{\s*)?false(?:\s*\}\})?\s*$", non_run_clean):
        errors.append("ci.yml must not disable jobs/steps via `if: false`")
    if re.search(r"(?im)^\s*continue-on-error:\s*true\s*$", non_run_clean):
        errors.append("ci.yml must not silence gates via `continue-on-error: true`")

# 3. Concurrency cancellation (must not be `cancel-in-progress: false`)
if doc is not None:
    conc = doc.get("concurrency")
    if not isinstance(conc, dict):
        errors.append("ci.yml must define top-level `concurrency:` mapping")
    else:
        grp = conc.get("group")
        cip = conc.get("cancel-in-progress")
        if not isinstance(grp, str) or not grp.strip():
            errors.append("ci.yml `concurrency.group` must be a non-empty string")
        cip_ok = (cip is True) or (isinstance(cip, str) and bool(re.match(r"^\s*\$\{\{.+\}\}\s*$", cip)))
        if not cip_ok:
            errors.append(f"ci.yml `concurrency.cancel-in-progress` must be `true` or an expression, got {cip!r}")
else:
    if not re.search(r"(?m)^concurrency:\s*(?:$|\{)", non_run_clean):
        errors.append("ci.yml must define top-level `concurrency:`")
    if not re.search(r"(?m)\bgroup:\s*\S+", non_run_clean):
        errors.append("ci.yml `concurrency` must define `group:`")
    if not re.search(r"(?im)\bcancel-in-progress:\s*(?:true|\$\{\{[^}]+\}\})", non_run_clean):
        errors.append("ci.yml `concurrency.cancel-in-progress` must be `true` or a `${{ ... }}` expression")

# 4. Every `uses:` action pinned to a full 40-hex commit SHA + checkout persist-credentials: false
uses_matches = []
if doc is not None and isinstance(doc.get("jobs"), dict):
    for jname, jcfg in doc["jobs"].items():
        if not isinstance(jcfg, dict):
            continue
        if isinstance(jcfg.get("uses"), str):
            uses_matches.append(jcfg["uses"])
        for step in (jcfg.get("steps") or []):
            if not isinstance(step, dict):
                continue
            if is_disabled_if(step.get("if")):
                errors.append(f"ci.yml job `{jname}` has a step disabled via `if: false`")
            if step.get("continue-on-error") is True:
                errors.append(f"ci.yml job `{jname}` has a step with `continue-on-error: true`")
            u = step.get("uses")
            if isinstance(u, str):
                uses_matches.append(u)
                if u.startswith("actions/checkout@"):
                    step_with = step.get("with") or {}
                    if not isinstance(step_with, dict) or step_with.get("persist-credentials") is not False:
                        errors.append(f"ci.yml job `{jname}` actions/checkout must set `persist-credentials: false`")
else:
    uses_matches = re.findall(r"(?m)^\s*-?\s*uses:\s*([^\s,}]+)", non_run_clean)

if not uses_matches:
    errors.append("ci.yml must contain `uses:` steps")
sha_pin_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$")
for ref in uses_matches:
    if not sha_pin_re.match(ref):
        errors.append(f"ci.yml action `{ref}` is not pinned to a 40-hex commit SHA")

for required_action in ("actions/checkout@", "dtolnay/rust-toolchain@", "Swatinem/rust-cache@", "actions/setup-node@"):
    if not any(u.startswith(required_action) for u in uses_matches):
        errors.append(f"ci.yml missing SHA-pinned `{required_action}<sha>`")

# 5. All 5 required gates wired in actual non-comment, non-swallowed commands
run_lines = []
if doc is not None and isinstance(doc.get("jobs"), dict):
    for jcfg in doc["jobs"].values():
        if not isinstance(jcfg, dict):
            continue
        for step in (jcfg.get("steps") or []):
            if isinstance(step, dict) and isinstance(step.get("run"), str):
                run_lines.extend(strip_hash_comments(step["run"]).splitlines())
else:
    run_lines = clean.splitlines()

required_cmds = [
    (r"\bcargo\s+fmt\b[^\n]*--check\b", "cargo fmt --check"),
    (r"\bcargo\s+clippy\b[^\n]*-D\s+warnings\b", "cargo clippy ... -- -D warnings"),
    (r"\bcargo\s+test\b", "cargo test"),
    (r"(?:\bmake\s+test-ext\b|\bnode\s+tests/ext_unit_tests\.mjs\b)", "Chrome extension unit tests"),
    (r"\bscripts/check_guardrails\.sh\b", "scripts/check_guardrails.sh"),
]
for pat, label in required_cmds:
    valid_hit = False
    for line in run_lines:
        s = line.strip()
        if not s or re.match(r"^(?:echo|printf)\b", s):
            continue
        if re.search(pat, s):
            if re.search(r"\|\|\s*(?:true\b|:\s*$)", s):
                errors.append(f"ci.yml gate `{label}` must not swallow failures with `|| true`")
            else:
                valid_hit = True
    if not valid_hit:
        errors.append(f"ci.yml missing required CI gate: {label}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f".github/workflows/ci.yml verified ({len(uses_matches)} SHA-pinned actions, least-privilege permissions, concurrency, 5/5 gates)")
PY
)"; then
  pass "163/163: GitHub Actions PR & Push CI Workflow Integrity ($CI_WORKFLOW_163_OUT)"
else
  fail "163/163: GitHub Actions PR & Push CI Workflow Integrity check failed"
fi

# ── 164. src/browser/inspect.rs Modular Split (Downloads + Extractors) ──────────────────────
if MODULAR_HARDENING_164_OUT="$(python3 - <<'PY'
import pathlib, re, sys

inspect_path = pathlib.Path("src/browser/inspect.rs")
downloads_path = pathlib.Path("src/browser/inspect_downloads.rs")
extractors_path = pathlib.Path("src/browser/inspect_extractors.rs")
validate_path = pathlib.Path("src/browser/inspect_validate.rs")
tests_path = pathlib.Path("src/browser/inspect_tests.rs")

errors = []
for p in (inspect_path, downloads_path, extractors_path, validate_path, tests_path):
    if not p.is_file():
        errors.append(f"missing required file: {p}")
if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

inspect_src = inspect_path.read_text(encoding="utf-8")
downloads_src = downloads_path.read_text(encoding="utf-8")
extractors_src = extractors_path.read_text(encoding="utf-8")
validate_src = validate_path.read_text(encoding="utf-8")
tests_src = tests_path.read_text(encoding="utf-8")

inspect_loc = len(inspect_src.splitlines())
downloads_loc = len(downloads_src.splitlines())
extractors_loc = len(extractors_src.splitlines())
validate_loc = len(validate_src.splitlines())
tests_loc = len(tests_src.splitlines())

if inspect_loc > 520:
    errors.append(f"src/browser/inspect.rs exceeded 520 lines ({inspect_loc}L)")
if downloads_loc > 260:
    errors.append(f"src/browser/inspect_downloads.rs exceeded 260 lines ({downloads_loc}L)")
if extractors_loc > 240:
    errors.append(f"src/browser/inspect_extractors.rs exceeded 240 lines ({extractors_loc}L)")
if validate_loc > 300:
    errors.append(f"src/browser/inspect_validate.rs exceeded 300 lines ({validate_loc}L)")
if tests_loc > 680:
    errors.append(f"src/browser/inspect_tests.rs exceeded 680 lines ({tests_loc}L)")

CHAR_LIT_RE = re.compile(
    r"'(?:[^'\\\n]|\\(?:[nrt0'\"\\]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}))'"
)

def strip_rust_comments(src: str, mask_strings: bool = False) -> str:
    out = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        prev_is_ident = i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_")
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        # Byte char literal: b'...'
        if not prev_is_ident and ch == "b" and i + 1 < n and src[i + 1] == "'":
            m = CHAR_LIT_RE.match(src, i + 1)
            if m:
                seg = src[i : m.end()]
                i = m.end()
                out.append(" " * len(seg) if mask_strings else seg)
                continue
        # Char literal: '...' (never consumes lifetimes like 'a or 'static)
        if ch == "'":
            m = CHAR_LIT_RE.match(src, i)
            if m:
                seg = m.group(0)
                i = m.end()
                out.append(" " * len(seg) if mask_strings else seg)
                continue
        # Raw strings: r#"..."#, br#"..."#, cr#"..."#
        if not prev_is_ident and (
            ch == "r" or (ch in ("b", "c") and i + 1 < n and src[i + 1] == "r")
        ):
            start = i
            j = i + (2 if ch in ("b", "c") else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                j += 1
                end_seq = '"' + ("#" * hashes)
                end_idx = src.find(end_seq, j)
                if end_idx == -1:
                    raw_seg = src[start:]
                    i = n
                else:
                    raw_seg = src[start : end_idx + len(end_seq)]
                    i = end_idx + len(end_seq)
                if mask_strings:
                    out.append("".join("\n" if c == "\n" else " " for c in raw_seg))
                else:
                    out.append(raw_seg)
                continue
        # Normal strings: "...", b"...", c"..."
        if ch == '"' or (not prev_is_ident and ch in ("b", "c") and i + 1 < n and src[i + 1] == '"'):
            start = i
            j = i + (2 if ch in ("b", "c") else 1)
            while j < n:
                if src[j] == "\\" and j + 1 < n:
                    j += 2
                elif src[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            seg = src[start:j]
            i = j
            if mask_strings:
                out.append("".join("\n" if c == "\n" else " " for c in seg))
            else:
                out.append(seg)
            continue
        out.append(ch)
        i += 1
    return "".join(out)

def extract_fn_body(masked_src: str, fn_pat: str) -> str:
    m = re.search(fn_pat, masked_src)
    if not m:
        return ""
    brace_start = masked_src.find("{", m.end())
    if brace_start == -1:
        return ""
    depth = 0
    for idx in range(brace_start, len(masked_src)):
        c = masked_src[idx]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return masked_src[brace_start : idx + 1]
    return ""

inspect_clean = strip_rust_comments(inspect_src, mask_strings=False)
inspect_masked = strip_rust_comments(inspect_src, mask_strings=True)
downloads_masked = strip_rust_comments(downloads_src, mask_strings=True)
extractors_masked = strip_rust_comments(extractors_src, mask_strings=True)
validate_masked = strip_rust_comments(validate_src, mask_strings=True)
tests_masked = strip_rust_comments(tests_src, mask_strings=True)

# 1. Module wiring in src/browser/inspect.rs (allows intermediate #[...] attributes)
for mod_file, mod_name in (
    ("inspect_downloads.rs", "downloads"),
    ("inspect_extractors.rs", "extractors"),
    ("inspect_validate.rs", "validate"),
    ("inspect_tests.rs", "tests"),
):
    pat = rf'#\[path\s*=\s*"{re.escape(mod_file)}"\](?:\s*#\[[^\]]*\])*\s*mod\s+{mod_name}\s*;'
    if not re.search(pat, inspect_clean):
        errors.append(f"src/browser/inspect.rs missing module wiring `#[path = \"{mod_file}\"] mod {mod_name};`")

# 2. Prevent re-inlining extracted symbols back into src/browser/inspect.rs (string-masked)
for forbidden_pat, label in (
    (r"\bstruct\s+DownloadEntry\b", "struct DownloadEntry"),
    (r"\bfn\s+is_in_progress_download\b", "fn is_in_progress_download"),
    (r"\bfn\s+resolve_downloads_dir\b", "fn resolve_downloads_dir"),
    (r"\bfn\s+scan_downloads_sync\b", "fn scan_downloads_sync"),
    (r"\basync\s+fn\s+inspect_downloads\b", "async fn inspect_downloads"),
    (r"\bfn\s+youtube_transcript_js\b", "fn youtube_transcript_js"),
    (r"\bfn\s+workspace_export_js\b", "fn workspace_export_js"),
    (r"\bconst\s+WEBMCP_INSPECT_JS\b", "const WEBMCP_INSPECT_JS"),
):
    if re.search(forbidden_pat, inspect_masked):
        errors.append(f"src/browser/inspect.rs must not re-inline `{label}` (keep it in its extracted submodule)")

# 3. Verify extracted submodules own their symbols + scoped check_path_guard inside resolve_downloads_dir
for pat, label in (
    (r"\bstruct\s+DownloadEntry\b", "struct DownloadEntry"),
    (r"\bfn\s+is_in_progress_download\b", "fn is_in_progress_download"),
    (r"\bpub\(super\)\s+fn\s+resolve_downloads_dir\b", "pub(super) fn resolve_downloads_dir"),
    (r"\bfn\s+scan_downloads_sync\b", "fn scan_downloads_sync"),
    (r"\bpub\(super\)\s+async\s+fn\s+inspect_downloads\b", "pub(super) async fn inspect_downloads"),
):
    if not re.search(pat, downloads_masked):
        errors.append(f"src/browser/inspect_downloads.rs missing `{label}`")

resolve_body = extract_fn_body(downloads_masked, r"\bpub\(super\)\s+fn\s+resolve_downloads_dir\b")
if not resolve_body or not re.search(r"\bcheck_path_guard\s*\(", resolve_body):
    errors.append("src/browser/inspect_downloads.rs resolve_downloads_dir must invoke check_path_guard(...)")

for pat, label in (
    (r"\bpub\(super\)\s+fn\s+youtube_transcript_js\b", "pub(super) fn youtube_transcript_js"),
    (r"\bpub\(super\)\s+fn\s+workspace_export_js\b", "pub(super) fn workspace_export_js"),
    (r"\bpub\(super\)\s+const\s+WEBMCP_INSPECT_JS\b", "pub(super) const WEBMCP_INSPECT_JS"),
):
    if not re.search(pat, extractors_masked):
        errors.append(f"src/browser/inspect_extractors.rs missing `{label}`")

# 4. Verify public surface remains intact in src/browser/inspect.rs (tolerates rustfmt wrapping)
for pat, label in (
    (r"\bpub\(super\)\s+enum\s+EvalRequest\b", "pub(super) enum EvalRequest"),
    (r"\bpub\(super\)\s+fn\s+validate_eval_request\b", "pub(super) fn validate_eval_request"),
    (r"\bpub\s+async\s+fn\s+eval\s*\(\s*&self\s*,\s*args\s*:\s*&Value\s*,?\s*\)\s*->\s*Result<Value>", "pub async fn eval"),
    (r"\bpub\s+async\s+fn\s+inspect\s*\(\s*&self\s*,\s*args\s*:\s*&Value\s*,?\s*\)\s*->\s*Result<Value>", "pub async fn inspect"),
):
    if not re.search(pat, inspect_masked):
        errors.append(f"src/browser/inspect.rs missing `{label}`")

# 5. Zero unsafe code in all five browser/inspect modules
for fname, masked in (
    ("src/browser/inspect.rs", inspect_masked),
    ("src/browser/inspect_downloads.rs", downloads_masked),
    ("src/browser/inspect_extractors.rs", extractors_masked),
    ("src/browser/inspect_validate.rs", validate_masked),
    ("src/browser/inspect_tests.rs", tests_masked),
):
    if re.search(r"\bunsafe\b", masked):
        errors.append(f"{fname} must not contain `unsafe`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"inspect.rs {inspect_loc}/520L + inspect_downloads.rs {downloads_loc}/260L + "
    f"inspect_extractors.rs {extractors_loc}/240L + inspect_validate.rs {validate_loc}/300L + "
    f"inspect_tests.rs {tests_loc}/680L, zero unsafe"
)
PY
)"; then
  pass "164/164: Browser Inspect Modular Split (Downloads + Extractors) ($MODULAR_HARDENING_164_OUT)"
else
  fail "164/164: Browser Inspect Modular Split (Downloads + Extractors) check failed"
fi

# 165. Guardrail #165: Shell Timeout Test Flake Prevention (CI Runner Contention)
# Prevents sub-second/tight `timeout_ms` budgets in `src/shell/tests.rs` tests
# that spawn a shell and assert partial stdout/stderr before timing out (e.g.
# 300ms flaked on 2-vCPU GitHub Actions runners before `/bin/bash` flushed
# `PARTIAL_OUT`). Requires >= 1500ms and intact partial-output assertions.
if SHELL_TIMEOUT_165_OUT="$(python3 - <<'PY'
import pathlib, re, sys

tests_path = pathlib.Path("src/shell/tests.rs")
if not tests_path.exists():
    print("missing src/shell/tests.rs", file=sys.stderr)
    sys.exit(1)

src = tests_path.read_text(encoding="utf-8")

CHAR_LIT_RE = re.compile(
    r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|['\"\\nrt0])|[^'\\\n])'"
)

def strip_rust_comments(text: str, mask_strings: bool = False) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        prev_is_ident = i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        if not prev_is_ident and ch == "b" and i + 1 < n and text[i + 1] == "'":
            m = CHAR_LIT_RE.match(text, i + 1)
            if m:
                seg = text[i : m.end()]
                i = m.end()
                out.append(" " * len(seg) if mask_strings else seg)
                continue
        if ch == "'":
            m = CHAR_LIT_RE.match(text, i)
            if m:
                seg = m.group(0)
                i = m.end()
                out.append(" " * len(seg) if mask_strings else seg)
                continue
        if not prev_is_ident and (
            ch == "r" or (ch in ("b", "c") and i + 1 < n and text[i + 1] == "r")
        ):
            start = i
            j = i + (2 if ch in ("b", "c") else 1)
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                j += 1
                end_seq = '"' + ("#" * hashes)
                end_idx = text.find(end_seq, j)
                if end_idx == -1:
                    raw_seg = text[start:]
                    i = n
                else:
                    raw_seg = text[start : end_idx + len(end_seq)]
                    i = end_idx + len(end_seq)
                if mask_strings:
                    out.append("".join("\n" if c == "\n" else " " for c in raw_seg))
                else:
                    out.append(raw_seg)
                continue
        if ch == '"' or (not prev_is_ident and ch in ("b", "c") and i + 1 < n and text[i + 1] == '"'):
            start = i
            j = i + (2 if ch in ("b", "c") else 1)
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                elif text[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            seg = text[start:j]
            i = j
            if mask_strings:
                out.append("".join("\n" if c == "\n" else " " for c in seg))
            else:
                out.append(seg)
            continue
        out.append(ch)
        i += 1
    return "".join(out)

# Note: both clean and masked have identical lengths because mask_strings
# replaces string/char content 1:1 with spaces/newlines.
clean = strip_rust_comments(src, mask_strings=False)
masked = strip_rust_comments(src, mask_strings=True)
assert len(clean) == len(masked), "tokenizer length invariant violated"

MIN_PARTIAL_TIMEOUT_MS = 1500
CANONICAL_TEST = "shell_exec_timeout_includes_diagnostics_partial_output_and_hint"
errors = []

# Extract every fn declaration with a body as (name, attr_block, fn_start, brace_start, brace_end).
# Skips body-less declarations (`;` before `{`) and preserves duplicate names in nested mods.
FN_RE = re.compile(
    r"(?P<attrs>(?:#\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\("
)
fn_entries = []
fn_body_ranges = []
for m in FN_RE.finditer(masked):
    name = m.group("name")
    attrs = m.group("attrs") or ""
    # Walk from `(` to find the body `{`, stopping if `;` appears at top level (body-less fn).
    brace_start = -1
    p_depth = 0
    for idx in range(m.end() - 1, len(masked)):
        c = masked[idx]
        if c == "(":
            p_depth += 1
        elif c == ")":
            p_depth -= 1
        elif p_depth == 0:
            if c == ";":
                break
            if c == "{":
                brace_start = idx
                break
    if brace_start == -1:
        continue
    depth = 0
    brace_end = -1
    for idx in range(brace_start, len(masked)):
        c = masked[idx]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                brace_end = idx + 1
                break
    if brace_end != -1:
        fn_entries.append((name, attrs, m.start(), brace_start, brace_end))
        fn_body_ranges.append((brace_start, brace_end))

def in_any_fn_body(pos: int) -> bool:
    return any(s <= pos < e for s, e in fn_body_ranges)

# Collect unambiguous module-level `const` integer bindings (outside fn bodies).
CONST_INT_RE = re.compile(
    r"\bconst\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*[A-Za-z0-9_<>]+\s*=\s*([0-9][0-9_]*)(?:u64|u32|usize)?\s*;"
)
module_consts = {}
ambiguous_module_consts = set()
for cm in CONST_INT_RE.finditer(masked):
    if in_any_fn_body(cm.start()):
        continue
    cname = cm.group(1)
    cval = int(cm.group(2).replace("_", ""))
    if cname in module_consts:
        ambiguous_module_consts.add(cname)
    else:
        module_consts[cname] = cval

# Parse local `const`/`let` bindings inside a function body, tracking positions & rejecting duplicates/shadowing/mutation.
LOCAL_BIND_RE = re.compile(
    r"\b(?:const|let(?:\s+mut)?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[A-Za-z0-9_<>]+\s*)?=\s*([^;]+);"
)
INT_LIT_RE = re.compile(r"^([0-9][0-9_]*)(?:u64|u32|usize)?$")
IDENT_ONLY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)$")

def parse_local_bindings(body_masked: str):
    bindings = {}       # name -> (int_val, pos)
    ambiguous = set()   # shadowed, non-integer, or mutated
    for bm in LOCAL_BIND_RE.finditer(body_masked):
        bname = bm.group(1)
        expr = bm.group(2).strip()
        if bname in bindings or bname in ambiguous:
            ambiguous.add(bname)
            bindings.pop(bname, None)
            continue
        im = INT_LIT_RE.match(expr)
        if im:
            bindings[bname] = (int(im.group(1).replace("_", "")), bm.start())
        else:
            ambiguous.add(bname)
    # Reject any `name = ...` or compound `name -= ...` reassignment (e.g. `let mut t = 2000; t -= 1700;`)
    for bname in list(bindings.keys()):
        if len(re.findall(rf"\b{re.escape(bname)}\s*(?::\s*[A-Za-z0-9_<>]+\s*)?(?:\+|-|\*|/|%|&|\||\^|<<|>>)?=(?!=)", body_masked)) > 1:
            ambiguous.add(bname)
            bindings.pop(bname, None)
    return bindings, ambiguous

def unwrap_json_macro(expr: str) -> str:
    s = expr.strip()
    m = re.match(r"^json!\s*\((.*)\)$", s, re.DOTALL)
    return m.group(1).strip() if m else s

def validate_timeout_expr(test_name: str, raw_expr: str, use_pos: int, local_bindings: dict, local_ambig: set):
    expr = unwrap_json_macro(raw_expr)
    im = INT_LIT_RE.match(expr)
    if im:
        val = int(im.group(1).replace("_", ""))
    else:
        idm = IDENT_ONLY_RE.match(expr)
        if not idm:
            errors.append(
                f"src/shell/tests.rs::{test_name} uses non-literal/compound timeout_ms expression `{expr}`; require an explicit integer literal or unambiguous const >= {MIN_PARTIAL_TIMEOUT_MS}"
            )
            return
        ident = idm.group(1)
        if ident in local_ambig:
            errors.append(
                f"src/shell/tests.rs::{test_name} uses shadowed/ambiguous/mutated timeout_ms binding `{ident}`"
            )
            return
        if ident in local_bindings:
            val, bind_pos = local_bindings[ident]
            if bind_pos > use_pos:
                errors.append(
                    f"src/shell/tests.rs::{test_name} references timeout_ms binding `{ident}` before its declaration"
                )
                return
        elif ident in module_consts and ident not in ambiguous_module_consts:
            val = module_consts[ident]
        else:
            errors.append(
                f"src/shell/tests.rs::{test_name} uses non-constant timeout_ms `{ident}`; require an explicit integer >= {MIN_PARTIAL_TIMEOUT_MS}"
            )
            return
    if val < MIN_PARTIAL_TIMEOUT_MS:
        errors.append(
            f"src/shell/tests.rs::{test_name} uses brittle timeout_ms={val} (< {MIN_PARTIAL_TIMEOUT_MS}ms floor for partial-output capture under 2-vCPU CI contention)"
        )

canonical_entries = [e for e in fn_entries if e[0] == CANONICAL_TEST]
if not canonical_entries:
    errors.append(f"src/shell/tests.rs missing canonical timeout test `{CANONICAL_TEST}`")
elif len(canonical_entries) > 1:
    errors.append(f"src/shell/tests.rs has duplicate `{CANONICAL_TEST}` definitions")
else:
    _, c_attrs, _, c_start, c_end = canonical_entries[0]
    c_body_clean = clean[c_start:c_end]
    c_body_masked = masked[c_start:c_end]
    if not re.search(r"#\[(?:tokio::)?test\b", c_attrs):
        errors.append(f"src/shell/tests.rs::{CANONICAL_TEST} must carry #[tokio::test] or #[test]")
    if re.search(r"#\[ignore\b", c_attrs):
        errors.append(f"src/shell/tests.rs::{CANONICAL_TEST} must not be #[ignore]")
    if re.search(r"#\[cfg\s*\(", c_attrs):
        errors.append(f"src/shell/tests.rs::{CANONICAL_TEST} must not be conditionally disabled via #[cfg(...)]")
    if not re.search(r"\bshell_exec\s*\(", c_body_masked):
        errors.append(f"src/shell/tests.rs::{CANONICAL_TEST} must invoke shell_exec(...)")
    for req_tok in ("PARTIAL_OUT", "PARTIAL_ERR", '"timed_out"', '"hint"', '"timeout_ms"'):
        if req_tok not in c_body_clean:
            errors.append(f"src/shell/tests.rs::{CANONICAL_TEST} missing required assertion token {req_tok}")

JSON_TIMEOUT_RE = re.compile(r'"timeout_ms"\s*:\s*([^,}\)\n]+)')
INSERT_TIMEOUT_RE = re.compile(
    r'\.insert\s*\(\s*"timeout_ms"(?:\.[A-Za-z_][A-Za-z0-9_]*\(\))?\s*,\s*(json!\s*\([^,\)\n]+\)|[^,\)\n]+)\s*\)'
)
INDEX_TIMEOUT_RE = re.compile(r'\[\s*"timeout_ms"\s*\]\s*=\s*([^;\n]+);')

checked_tests = []
for name, attrs, _, b_start, b_end in fn_entries:
    body_clean = clean[b_start:b_end]
    body_masked = masked[b_start:b_end]
    if not re.search(r"\bshell_exec\s*\(", body_masked):
        continue
    # Only tests that assert BOTH a timeout and partial stdout/stderr capture are subject to the flush race.
    has_timed_out = '"timed_out"' in body_clean
    has_partial_io = any(tok in body_clean for tok in ('"stdout"', '"stderr"', "PARTIAL_OUT", "PARTIAL_ERR"))
    if not (has_timed_out and has_partial_io):
        continue

    checked_tests.append(name)
    if re.search(r"#\[ignore\b", attrs):
        errors.append(f"src/shell/tests.rs::{name} must not be #[ignore]")
    if re.search(r"#\[cfg\s*\(\s*(?:any\s*\(\s*\)|not\s*\()", attrs):
        errors.append(f"src/shell/tests.rs::{name} must not be disabled via #[cfg(...)]")

    local_bindings, local_ambig = parse_local_bindings(body_masked)
    timeout_uses = []
    for rx in (JSON_TIMEOUT_RE, INSERT_TIMEOUT_RE, INDEX_TIMEOUT_RE):
        for tm in rx.finditer(body_clean):
            timeout_uses.append((tm.group(1), tm.start()))
    if not timeout_uses:
        errors.append(
            f"src/shell/tests.rs::{name} asserts timed_out + partial stdout/stderr without an explicit integer `timeout_ms` >= {MIN_PARTIAL_TIMEOUT_MS}"
        )
        continue
    for raw_expr, use_pos in timeout_uses:
        validate_timeout_expr(name, raw_expr, use_pos, local_bindings, local_ambig)

if CANONICAL_TEST not in checked_tests:
    errors.append(f"src/shell/tests.rs::{CANONICAL_TEST} was not exercised by Guardrail #165 timeout check")
if not checked_tests:
    errors.append("Guardrail #165 matched 0 partial-output timeout tests in src/shell/tests.rs")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"{len(checked_tests)} partial-output timeout test(s) verified >= {MIN_PARTIAL_TIMEOUT_MS}ms ({', '.join(checked_tests)})")
PY
)"; then
  pass "165/165: Shell Timeout Test Flake Prevention ($SHELL_TIMEOUT_165_OUT)"
else
  fail "165/165: Shell Timeout Test Flake Prevention check failed"
fi

# 166. Guardrail #166: Updater Apply Modular Split (Windows + Unix)
# Prevents `src/updater/apply.rs` from re-growing into a cross-platform
# monolith by enforcing module boundaries and LOC ceilings across
# `apply.rs`, `apply_windows.rs`, `apply_unix.rs`, and sibling `src/updater/`
# modules, preserving the public/crate surface, quoting/BOM/path-guard
# invariants, and zero `unsafe` across `src/updater/`.
if UPDATER_SPLIT_166_OUT="$(python3 - <<'PY'
import pathlib, re, sys

caps = [
    ("src/updater/apply.rs", 480),
    ("src/updater/apply_windows.rs", 260),
    ("src/updater/apply_unix.rs", 260),
    ("src/updater/extract.rs", 640),
    ("src/updater/github.rs", 780),
    ("src/updater/mod.rs", 700),
    ("src/updater/tests.rs", 540),
]

sources = {}
locs = {}
errors = []
for rel, cap in caps:
    p = pathlib.Path(rel)
    if not p.exists():
        errors.append(f"missing {rel}")
        continue
    text = p.read_text(encoding="utf-8")
    sources[rel] = text
    loc = len(text.splitlines())
    locs[rel] = loc
    if loc > cap:
        errors.append(f"{rel} is {loc}L > {cap}L cap")

if len(sources) != len(caps):
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

CHAR_LIT_RE = re.compile(
    r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|['\"\\nrt0])|[^'\\\n])'"
)

def strip_rust_comments(text: str, mask_strings: bool = False) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        prev_is_ident = i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        if not prev_is_ident and ch == "b" and i + 1 < n and text[i + 1] == "'":
            m = CHAR_LIT_RE.match(text, i + 1)
            if m:
                seg = text[i : m.end()]
                i = m.end()
                out.append(" " * len(seg) if mask_strings else seg)
                continue
        if ch == "'":
            m = CHAR_LIT_RE.match(text, i)
            if m:
                seg = m.group(0)
                i = m.end()
                out.append(" " * len(seg) if mask_strings else seg)
                continue
        if not prev_is_ident and (
            ch == "r" or (ch in ("b", "c") and i + 1 < n and text[i + 1] == "r")
        ):
            start = i
            j = i + (2 if ch in ("b", "c") else 1)
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                j += 1
                end_seq = '"' + ("#" * hashes)
                end_idx = text.find(end_seq, j)
                if end_idx == -1:
                    raw_seg = text[start:]
                    i = n
                else:
                    raw_seg = text[start : end_idx + len(end_seq)]
                    i = end_idx + len(end_seq)
                if mask_strings:
                    out.append("".join("\n" if c == "\n" else " " for c in raw_seg))
                else:
                    out.append(raw_seg)
                continue
        if ch == '"' or (not prev_is_ident and ch in ("b", "c") and i + 1 < n and text[i + 1] == '"'):
            start = i
            j = i + (2 if ch in ("b", "c") else 1)
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                elif text[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            seg = text[start:j]
            i = j
            if mask_strings:
                out.append("".join("\n" if c == "\n" else " " for c in seg))
            else:
                out.append(seg)
            continue
        out.append(ch)
        i += 1
    return "".join(out)

DISABLED_CFG_RE = re.compile(
    r"#\[\s*cfg\s*\(\s*(?:any\s*\(\s*\)|not\s*\(\s*all\s*\(\s*\)\s*\)|false\b)"
)

def extract_active_fn_bodies(masked_src: str, fn_pat: str) -> list:
    bodies = []
    attr_prefix_re = re.compile(r"(?:#\[[^\]]*\]\s*)*\Z")
    for m in re.finditer(fn_pat, masked_src):
        prefix = masked_src[max(0, m.start() - 512) : m.start()]
        am = attr_prefix_re.search(prefix)
        attrs = am.group(0) if am else ""
        if DISABLED_CFG_RE.search(attrs):
            continue
        brace_start = -1
        p_depth = 0
        for idx in range(m.end(), len(masked_src)):
            c = masked_src[idx]
            if c == "(":
                p_depth += 1
            elif c == ")":
                if p_depth > 0:
                    p_depth -= 1
            elif c == "{" and p_depth == 0:
                brace_start = idx
                break
            elif c == ";" and p_depth == 0:
                break
        if brace_start == -1:
            continue
        depth = 0
        for idx in range(brace_start, len(masked_src)):
            c = masked_src[idx]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    bodies.append((brace_start, idx + 1, masked_src[brace_start : idx + 1]))
                    break
    return bodies

apply_clean = strip_rust_comments(sources["src/updater/apply.rs"], mask_strings=False)
win_clean = strip_rust_comments(sources["src/updater/apply_windows.rs"], mask_strings=False)
masked_map = {rel: strip_rust_comments(src, mask_strings=True) for rel, src in sources.items()}
apply_masked = masked_map["src/updater/apply.rs"]
win_masked = masked_map["src/updater/apply_windows.rs"]
unix_masked = masked_map["src/updater/apply_unix.rs"]
assert len(apply_clean) == len(apply_masked), "apply.rs tokenizer length invariant violated"
assert len(win_clean) == len(win_masked), "apply_windows.rs tokenizer length invariant violated"

# 1. Module wiring in src/updater/apply.rs: scan apply_masked so raw/normal strings
# cannot spoof `#[path = "..."] mod ...;`, then verify exact path & non-disabled cfg
# on the matched outer attributes in apply_clean.
for mod_file, mod_name in (
    ("apply_windows.rs", "apply_windows"),
    ("apply_unix.rs", "apply_unix"),
):
    mod_decl_re = re.compile(rf"((?:#\[[^\]]*\]\s*)*)\bmod\s+{mod_name}\s*;")
    path_attr_re = re.compile(rf'#\[\s*path\s*=\s*"{re.escape(mod_file)}"\s*\]')
    valid_wiring = False
    for m in mod_decl_re.finditer(apply_masked):
        attrs_clean = apply_clean[m.start(1) : m.end(1)]
        if path_attr_re.search(attrs_clean) and not DISABLED_CFG_RE.search(attrs_clean):
            valid_wiring = True
            break
    if not valid_wiring:
        errors.append(
            f'src/updater/apply.rs missing active module wiring `#[path = "{mod_file}"] mod {mod_name};`'
        )

# 2. Prevent re-inlining extracted Windows/Unix symbols back into src/updater/apply.rs
for forbidden_pat, label in (
    (r"\bfn\s+ps_single_quote\b", "fn ps_single_quote"),
    (r"\bstruct\s+WindowsSwapSpec\b", "struct WindowsSwapSpec"),
    (r"\bfn\s+build_windows_swap_script\b", "fn build_windows_swap_script"),
    (r"\bfn\s+write_ps1_with_utf8_bom\b", "fn write_ps1_with_utf8_bom"),
    (r"\bfn\s+is_managed_by_systemd_user_service\b", "fn is_managed_by_systemd_user_service"),
    (r"\bfn\s+sh_single_quote\b", "fn sh_single_quote"),
    (r"\bfn\s+build_unix_rollback_watchdog_script\b", "fn build_unix_rollback_watchdog_script"),
    (r"\bfn\s+spawn_sh_script\b", "fn spawn_sh_script"),
    (r"\bfn\s+spawn_unix_rollback_watchdog\b", "fn spawn_unix_rollback_watchdog"),
    (r"\bfn\s+spawn_detached_unix_restart\b", "fn spawn_detached_unix_restart"),
    (r"\bfn\s+wait_for_local_health\b", "fn wait_for_local_health"),
    (r"\bfn\s+rollback_unix_backup\b", "fn rollback_unix_backup"),
):
    if re.search(forbidden_pat, apply_masked):
        errors.append(f"src/updater/apply.rs must not re-inline `{label}` (keep it in its extracted platform submodule)")

# 3. Verify extracted submodules own their symbols + scoped safety invariants
for pat, label in (
    (r"\bfn\s+ps_single_quote\b", "fn ps_single_quote"),
    (r"\bpub\(crate\)\s+struct\s+WindowsSwapSpec\b", "pub(crate) struct WindowsSwapSpec"),
    (r"\bpub\(crate\)\s+fn\s+build_windows_swap_script\b", "pub(crate) fn build_windows_swap_script"),
    (r"\bpub\(crate\)\s+fn\s+write_ps1_with_utf8_bom\b", "pub(crate) fn write_ps1_with_utf8_bom"),
):
    if not re.search(pat, win_masked):
        errors.append(f"src/updater/apply_windows.rs missing `{label}`")

win_script_bodies = extract_active_fn_bodies(win_masked, r"\bpub\(crate\)\s+fn\s+build_windows_swap_script\b")
if len(win_script_bodies) != 1 or not re.search(r"\bps_single_quote\s*\(", win_script_bodies[0][2]):
    errors.append("src/updater/apply_windows.rs build_windows_swap_script must have 1 active definition invoking ps_single_quote(...)")

bom_bodies = extract_active_fn_bodies(win_masked, r"\bpub\(crate\)\s+fn\s+write_ps1_with_utf8_bom\b")
if len(bom_bodies) != 1:
    errors.append("src/updater/apply_windows.rs write_ps1_with_utf8_bom must have 1 active definition")
else:
    b_start, b_end, b_masked = bom_bodies[0]
    b_clean = win_clean[b_start:b_end]
    has_bom_array = re.search(r"\[\s*0x[eE][fF]\s*,\s*0x[bB][bB]\s*,\s*0x[bB][fF]\s*\]", b_masked)
    has_bom_bytes = re.search(r'b"\\x[eE][fF]\\x[bB][bB]\\x[bB][fF]"', b_clean)
    if not (has_bom_array or has_bom_bytes):
        errors.append("src/updater/apply_windows.rs write_ps1_with_utf8_bom must prepend UTF-8 BOM [0xEF, 0xBB, 0xBF]")

for pat, label in (
    (r"\bpub\(super\)\s+fn\s+is_managed_by_systemd_user_service\b", "pub(super) fn is_managed_by_systemd_user_service"),
    (r"\bpub\(crate\)\s+fn\s+sh_single_quote\b", "pub(crate) fn sh_single_quote"),
    (r"\bpub\(crate\)\s+fn\s+build_unix_rollback_watchdog_script\b", "pub(crate) fn build_unix_rollback_watchdog_script"),
    (r"\bpub\(super\)\s+fn\s+spawn_unix_rollback_watchdog\b", "pub(super) fn spawn_unix_rollback_watchdog"),
    (r"\bpub\(super\)\s+fn\s+spawn_detached_unix_restart\b", "pub(super) fn spawn_detached_unix_restart"),
    (r"\bpub\(super\)\s+async\s+fn\s+wait_for_local_health\b", "pub(super) async fn wait_for_local_health"),
    (r"\bpub\(super\)\s+fn\s+rollback_unix_backup\b", "pub(super) fn rollback_unix_backup"),
):
    if not re.search(pat, unix_masked):
        errors.append(f"src/updater/apply_unix.rs missing `{label}`")

unix_script_bodies = extract_active_fn_bodies(unix_masked, r"\bpub\(crate\)\s+fn\s+build_unix_rollback_watchdog_script\b")
if len(unix_script_bodies) != 1 or not re.search(r"\bsh_single_quote\s*\(", unix_script_bodies[0][2]):
    errors.append("src/updater/apply_unix.rs build_unix_rollback_watchdog_script must have 1 active definition invoking sh_single_quote(...)")

# 4. Verify public / pub(crate) surface + scoped ensure_within_root guard in src/updater/apply.rs
for pat, label in (
    (r"\bpub\s+const\s+CHECKSUMS_ASSET_NAME\b", "pub const CHECKSUMS_ASSET_NAME"),
    (r"\bpub\(crate\)\s+fn\s+resolve_install_root\b", "pub(crate) fn resolve_install_root"),
    (r"\bpub\s+fn\s+watchdog_disabled_flag_path\b", "pub fn watchdog_disabled_flag_path"),
    (r"\bpub\s+fn\s+is_auto_restart_enabled\b", "pub fn is_auto_restart_enabled"),
    (r"\bpub\s+fn\s+set_auto_restart_enabled\b", "pub fn set_auto_restart_enabled"),
    (r"\bpub\(crate\)\s+fn\s+binary_asset_name_for\b", "pub(crate) fn binary_asset_name_for"),
    (r"\bpub\s+fn\s+platform_binary_asset_name\b", "pub fn platform_binary_asset_name"),
    (r"\bpub\s+fn\s+create_staging_dir\b", "pub fn create_staging_dir"),
    (r"\bpub\s+fn\s+version_output_matches\b", "pub fn version_output_matches"),
    (r"\bpub\s+async\s+fn\s+verify_staged_binary\b", "pub async fn verify_staged_binary"),
    (r"\bpub\s+fn\s+find_asset\b", "pub fn find_asset"),
    (r"\bpub\s+async\s+fn\s+apply_staged_binary_and_restart\b", "pub async fn apply_staged_binary_and_restart"),
):
    if not re.search(pat, apply_masked):
        errors.append(f"src/updater/apply.rs missing `{label}`")

apply_fn_bodies = extract_active_fn_bodies(apply_masked, r"\bpub\s+async\s+fn\s+apply_staged_binary_and_restart\b")
if len(apply_fn_bodies) != 1 or not re.search(r"\bensure_within_root\s*\(", apply_fn_bodies[0][2]):
    errors.append("src/updater/apply.rs apply_staged_binary_and_restart must have 1 active definition invoking ensure_within_root(...)")

# 5. Zero unsafe code in all seven src/updater/ modules
for rel, m_src in masked_map.items():
    if re.search(r"\bunsafe\b", m_src):
        errors.append(f"{rel} must not contain `unsafe`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"apply.rs {locs['src/updater/apply.rs']}/480L + "
    f"apply_windows.rs {locs['src/updater/apply_windows.rs']}/260L + "
    f"apply_unix.rs {locs['src/updater/apply_unix.rs']}/260L, zero unsafe"
)
PY
)"; then
  pass "166/166: Updater Apply Modular Split (Windows + Unix) ($UPDATER_SPLIT_166_OUT)"
else
  fail "166/166: Updater Apply Modular Split (Windows + Unix) check failed"
fi

# 167. Guardrail #167: Handoff Modular Split & Desktop Notification Hardening
# Prevents `src/handoff.rs` from re-growing into a monolith by enforcing module
# boundaries and LOC ceilings across `handoff.rs`, `handoff_notify.rs`, and
# `handoff_tests.rs`, preserving the public HandoffHub / Confirm Gate surface,
# Linux `notify-send --` option-injection separation, macOS AppleScript
# control-character/quote escaping, and zero `unsafe`.
if HANDOFF_SPLIT_167_OUT="$(python3 - <<'PY'
import pathlib, re, sys

caps = [
    ("src/handoff.rs", 620),
    ("src/handoff_notify.rs", 120),
    ("src/handoff_tests.rs", 300),
]

sources = {}
locs = {}
errors = []
for rel, cap in caps:
    p = pathlib.Path(rel)
    if not p.exists():
        errors.append(f"missing {rel}")
        continue
    text = p.read_text(encoding="utf-8")
    sources[rel] = text
    loc = len(text.splitlines())
    locs[rel] = loc
    if loc > cap:
        errors.append(f"{rel} is {loc}L > {cap}L cap")

if len(sources) != len(caps):
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

CHAR_LIT_RE = re.compile(
    r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|['\"\\nrt0])|[^'\\\n])'"
)

def strip_rust_comments(text: str, mask_strings: bool = False) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        prev_is_ident = i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        if not prev_is_ident and ch == "b" and i + 1 < n and text[i + 1] == "'":
            m = CHAR_LIT_RE.match(text, i + 1)
            if m:
                seg = text[i : m.end()]
                i = m.end()
                out.append(" " * len(seg) if mask_strings else seg)
                continue
        if ch == "'":
            m = CHAR_LIT_RE.match(text, i)
            if m:
                seg = m.group(0)
                i = m.end()
                out.append(" " * len(seg) if mask_strings else seg)
                continue
        if not prev_is_ident and (
            ch == "r" or (ch in ("b", "c") and i + 1 < n and text[i + 1] == "r")
        ):
            start = i
            j = i + (2 if ch in ("b", "c") else 1)
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                j += 1
                end_seq = '"' + ("#" * hashes)
                end_idx = text.find(end_seq, j)
                if end_idx == -1:
                    raw_seg = text[start:]
                    i = n
                else:
                    raw_seg = text[start : end_idx + len(end_seq)]
                    i = end_idx + len(end_seq)
                if mask_strings:
                    out.append("".join("\n" if c == "\n" else " " for c in raw_seg))
                else:
                    out.append(raw_seg)
                continue
        if ch == '"' or (not prev_is_ident and ch in ("b", "c") and i + 1 < n and text[i + 1] == '"'):
            start = i
            j = i + (2 if ch in ("b", "c") else 1)
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                elif text[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            seg = text[start:j]
            i = j
            if mask_strings:
                out.append("".join("\n" if c == "\n" else " " for c in seg))
            else:
                out.append(seg)
            continue
        out.append(ch)
        i += 1
    return "".join(out)

def extract_cfg_exprs(attr_block: str) -> list:
    exprs = []
    for m in re.finditer(r"#\[\s*cfg\s*\(", attr_block):
        start = m.end()
        depth = 1
        i = start
        n = len(attr_block)
        in_str = False
        while i < n and depth > 0:
            c = attr_block[i]
            if in_str:
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == '"':
                    in_str = False
            else:
                if c == '"':
                    in_str = True
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        exprs.append(attr_block[start:i])
                        break
            i += 1
    return exprs

def _split_top_level_commas(s: str) -> list:
    parts = []
    buf = []
    depth = 0
    in_str = False
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if in_str:
            buf.append(c)
            if c == "\\" and i + 1 < n:
                buf.append(s[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        else:
            if c == '"':
                in_str = True
                buf.append(c)
            elif c == "(":
                depth += 1
                buf.append(c)
            elif c == ")":
                if depth > 0:
                    depth -= 1
                buf.append(c)
            elif c == "," and depth == 0:
                item = "".join(buf).strip()
                if item:
                    parts.append(item)
                buf = []
                i += 1
                continue
            else:
                buf.append(c)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts

def _eval_cfg(expr: str, non_test_mode: bool = False):
    e = expr.strip()
    if not e:
        return None
    if e == "false":
        return False
    if e == "true":
        return True
    if non_test_mode and e == "test":
        return False
    m = re.match(r"^(all|any|not)\s*\((.*)\)\s*$", e, re.S)
    if m:
        op = m.group(1)
        args = _split_top_level_commas(m.group(2))
        if op == "not":
            if len(args) != 1:
                return None
            v = _eval_cfg(args[0], non_test_mode)
            return None if v is None else (not v)
        if op == "any":
            if not args:
                return False
            vals = [_eval_cfg(a, non_test_mode) for a in args]
            if any(v is True for v in vals):
                return True
            if all(v is False for v in vals):
                return False
            return None
        if op == "all":
            if not args:
                return True
            vals = [_eval_cfg(a, non_test_mode) for a in args]
            if any(v is False for v in vals):
                return False
            # Detect contradictory target_os = "..." or X + not(X) inside all(...)
            os_vals = set()
            pos_atoms = set()
            neg_atoms = set()
            for a in args:
                a_norm = re.sub(r"\s+", "", a)
                om = re.match(r'^target_os="([^"]+)"$', a_norm)
                if om:
                    os_vals.add(om.group(1))
                nm = re.match(r"^not\((.+)\)$", a_norm)
                if nm:
                    neg_atoms.add(nm.group(1))
                else:
                    pos_atoms.add(a_norm)
            if len(os_vals) > 1 or (pos_atoms & neg_atoms):
                return False
            if all(v is True for v in vals):
                return True
            return None
    return None

def has_disabling_cfg(attr_block: str, disallow_test: bool = False) -> bool:
    for expr in extract_cfg_exprs(attr_block):
        if _eval_cfg(expr, non_test_mode=disallow_test) is False:
            return True
    return False

def preceding_attrs(masked_src: str, clean_src: str, pos: int) -> str:
    end = pos
    cur = pos
    while cur > 0:
        i = cur - 1
        while i >= 0 and masked_src[i].isspace():
            i -= 1
        if i < 0 or masked_src[i] != "]":
            break
        depth = 1
        i -= 1
        while i >= 0 and depth > 0:
            if masked_src[i] == "]":
                depth += 1
            elif masked_src[i] == "[":
                depth -= 1
            i -= 1
        if depth != 0 or i < 0 or masked_src[i] != "#":
            break
        cur = i
    return clean_src[cur:end]

def brace_depth_at(masked_src: str, pos: int) -> int:
    prefix = masked_src[:pos]
    return prefix.count("{") - prefix.count("}")

def extract_active_fn_bodies(masked_src: str, clean_src: str, fn_pat: str) -> list:
    bodies = []
    for m in re.finditer(fn_pat, masked_src):
        attrs = preceding_attrs(masked_src, clean_src, m.start())
        if has_disabling_cfg(attrs, disallow_test=False):
            continue
        brace_start = -1
        p_depth = 0
        for idx in range(m.end(), len(masked_src)):
            c = masked_src[idx]
            if c == "(":
                p_depth += 1
            elif c == ")":
                if p_depth > 0:
                    p_depth -= 1
            elif c == "{" and p_depth == 0:
                brace_start = idx
                break
            elif c == ";" and p_depth == 0:
                break
        if brace_start == -1:
            continue
        depth = 0
        for idx in range(brace_start, len(masked_src)):
            c = masked_src[idx]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    bodies.append((brace_start, idx + 1, masked_src[brace_start : idx + 1]))
                    break
    return bodies

clean_map = {rel: strip_rust_comments(src, mask_strings=False) for rel, src in sources.items()}
masked_map = {rel: strip_rust_comments(src, mask_strings=True) for rel, src in sources.items()}
for rel in sources:
    assert len(clean_map[rel]) == len(masked_map[rel]), f"{rel} tokenizer length invariant violated"

handoff_clean = clean_map["src/handoff.rs"]
handoff_masked = masked_map["src/handoff.rs"]
notify_clean = clean_map["src/handoff_notify.rs"]
notify_masked = masked_map["src/handoff_notify.rs"]

# 1. Active root-level module wiring in src/handoff.rs (rejects disabled cfg & #[cfg(test)] on mod notify)
for mod_file, mod_name, disallow_test in (
    ("handoff_notify.rs", "notify", True),
    ("handoff_tests.rs", "tests", False),
):
    mod_decl_re = re.compile(rf"\bmod\s+{mod_name}\s*;")
    path_attr_re = re.compile(rf'#\[\s*path\s*=\s*"{re.escape(mod_file)}"\s*\]')
    valid_wiring = False
    for m in mod_decl_re.finditer(handoff_masked):
        if brace_depth_at(handoff_masked, m.start()) != 0:
            continue
        attrs_clean = preceding_attrs(handoff_masked, handoff_clean, m.start())
        if path_attr_re.search(attrs_clean) and not has_disabling_cfg(attrs_clean, disallow_test=disallow_test):
            valid_wiring = True
            break
    if not valid_wiring:
        errors.append(
            f'src/handoff.rs missing active root-level module wiring `#[path = "{mod_file}"] mod {mod_name};`'
        )

# 2. Prevent re-inlining notification logic, direct notify-send/osascript calls, or inline mod tests into src/handoff.rs
for forbidden_pat, src_view, label in (
    (r"\bfn\s+send_desktop_notification\b", handoff_masked, "fn send_desktop_notification"),
    (r"\bfn\s+escape_applescript_string\b", handoff_masked, "fn escape_applescript_string"),
    (r"\bfn\s+build_macos_notification_script\b", handoff_masked, "fn build_macos_notification_script"),
    (r"\bmod\s+tests\s*\{", handoff_masked, "inline mod tests { ... }"),
    (r'Command::new\s*\(\s*"notify-send"\s*\)', handoff_clean, 'Command::new("notify-send")'),
    (r'Command::new\s*\(\s*"osascript"\s*\)', handoff_clean, 'Command::new("osascript")'),
):
    if re.search(forbidden_pat, src_view):
        errors.append(f"src/handoff.rs must not re-inline `{label}`")

# 3. Verify src/handoff_notify.rs symbols + Linux `--` option-injection separation + macOS AppleScript escaping
esc_bodies = extract_active_fn_bodies(notify_masked, notify_clean, r"\bpub\(super\)\s+fn\s+escape_applescript_string\b")
if len(esc_bodies) != 1:
    errors.append("src/handoff_notify.rs escape_applescript_string must have 1 active definition")
else:
    e_start, e_end, e_masked = esc_bodies[0]
    e_clean = notify_clean[e_start:e_end]
    if not re.search(r"\.is_control\s*\(\s*\)", e_masked):
        errors.append("src/handoff_notify.rs escape_applescript_string must strip control chars via .is_control()")
    if not (re.search(r"'\\\\'", e_clean) and re.search(r'"\\\\\\\\"', e_clean)):
        errors.append("src/handoff_notify.rs escape_applescript_string must escape backslashes")
    if not (re.search(r"'\"'", e_clean) and re.search(r'"\\\\\\\""', e_clean)):
        errors.append("src/handoff_notify.rs escape_applescript_string must escape double quotes")

macos_bodies = extract_active_fn_bodies(notify_masked, notify_clean, r"\bpub\(super\)\s+fn\s+build_macos_notification_script\b")
if len(macos_bodies) != 1 or len(re.findall(r"\bescape_applescript_string\s*\(", macos_bodies[0][2])) < 2:
    errors.append("src/handoff_notify.rs build_macos_notification_script must have 1 active definition escaping both title and body via escape_applescript_string(...)")

send_bodies = extract_active_fn_bodies(notify_masked, notify_clean, r"\bpub\(super\)\s+fn\s+send_desktop_notification\b")
if len(send_bodies) != 1:
    errors.append("src/handoff_notify.rs send_desktop_notification must have 1 active definition")
else:
    s_start, s_end, s_masked = send_bodies[0]
    s_clean = notify_clean[s_start:s_end]
    if has_disabling_cfg(s_clean, disallow_test=True):
        errors.append("src/handoff_notify.rs send_desktop_notification must not contain disabling #[cfg(...)] blocks")
    notify_cmd_matches = list(re.finditer(r'Command::new\s*\(\s*"notify-send"\s*\)', s_clean))
    if not notify_cmd_matches:
        errors.append('src/handoff_notify.rs send_desktop_notification must invoke Command::new("notify-send")')
    for idx_m, nm in enumerate(notify_cmd_matches):
        seg_end = notify_cmd_matches[idx_m + 1].start() if idx_m + 1 < len(notify_cmd_matches) else len(s_clean)
        stmt_end = s_clean.find(";", nm.end(), seg_end)
        call_seg = s_clean[nm.start() : (stmt_end if stmt_end != -1 else seg_end)]
        if not re.search(r'\.args\s*\(\s*\[\s*"--app-name=computer-use-mini"\s*,\s*"--"\s*,', call_seg):
            errors.append('src/handoff_notify.rs every notify-send call must pass "--" end-of-options separator')
    if not re.search(r"\bbuild_macos_notification_script\s*\(", s_masked):
        errors.append("src/handoff_notify.rs send_desktop_notification must invoke build_macos_notification_script(...)")

# 4. Verify active public HandoffHub / Confirm Gate surface in src/handoff.rs
for pat, label, disallow_test in (
    (r"\bpub\s+const\s+DEFAULT_HANDOFF_TIMEOUT_MS\b", "pub const DEFAULT_HANDOFF_TIMEOUT_MS", True),
    (r"\bpub\s+struct\s+PendingHandoffView\b", "pub struct PendingHandoffView", True),
    (r"\bpub\s+enum\s+ResolveResult\b", "pub enum ResolveResult", True),
    (r"\bpub\s+struct\s+HandoffResolution\b", "pub struct HandoffResolution", True),
    (r"\bpub\s+struct\s+HandoffRequest\b", "pub struct HandoffRequest", True),
    (r"\bpub\s+struct\s+HandoffHub\b", "pub struct HandoffHub", True),
    (r"\bpub\s+struct\s+HandoffOutcome\b", "pub struct HandoffOutcome", True),
    (r"\bpub\s+fn\s+clamp_timeout_ms\b", "pub fn clamp_timeout_ms", True),
    (r"\bpub\s+fn\s+list_pending\b", "pub fn list_pending", True),
    (r"\bpub\s+fn\s+has_pending_confirm_gate\b", "pub fn has_pending_confirm_gate", True),
    (r"\bpub\s+fn\s+resolve\b", "pub fn resolve", True),
    (r"\bpub\s+fn\s+resolve_with_attestation\b", "pub fn resolve_with_attestation", True),
    (r"\bpub\s+async\s+fn\s+request_with_bridge\b", "pub async fn request_with_bridge", True),
    (r"\bpub\s+async\s+fn\s+request\b", "pub async fn request", False),
    (r"\bpub\s+async\s+fn\s+request_confirm_gate\b", "pub async fn request_confirm_gate", True),
    (r"\bpub\s+async\s+fn\s+handle_browser_ask_user\b", "pub async fn handle_browser_ask_user", True),
):
    found_active = False
    for m in re.finditer(pat, handoff_masked):
        attrs_clean = preceding_attrs(handoff_masked, handoff_clean, m.start())
        if not has_disabling_cfg(attrs_clean, disallow_test=disallow_test):
            found_active = True
            break
    if not found_active:
        errors.append(f"src/handoff.rs missing active `{label}`")

# 5. Zero unsafe code in all three src/handoff*.rs modules
for rel, m_src in masked_map.items():
    if re.search(r"\bunsafe\b", m_src):
        errors.append(f"{rel} must not contain `unsafe`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"handoff.rs {locs['src/handoff.rs']}/620L + "
    f"handoff_notify.rs {locs['src/handoff_notify.rs']}/120L + "
    f"handoff_tests.rs {locs['src/handoff_tests.rs']}/300L, zero unsafe"
)
PY
)"; then
  pass "167/167: Handoff Modular Split & Desktop Notification Hardening ($HANDOFF_SPLIT_167_OUT)"
else
  fail "167/167: Handoff Modular Split & Desktop Notification Hardening check failed"
fi

# 168. Guardrail #168: TUI Modular Split, Bounded Admin HTTP Reads & Terminal Sanitization
# Prevents `src/tui.rs` from re-growing into a monolith by enforcing module
# boundaries and LOC ceilings across `tui.rs`, `tui_render.rs`, and `tui_tests.rs`,
# preserving bounded admin HTTP response reads (`MAX_ADMIN_HTTP_RESPONSE_BYTES`),
# terminal escape-sequence/control-character sanitization in `tui_render.rs`,
# active public surface (`run_tui`, `notify_daemon_reload`), and zero `unsafe`.
if TUI_SPLIT_168_OUT="$(python3 - <<'PY'
import pathlib, re, sys

caps = [
    ("src/tui.rs", 560),
    ("src/tui_render.rs", 300),
    ("src/tui_tests.rs", 240),
]

sources = {}
locs = {}
errors = []
for rel, cap in caps:
    p = pathlib.Path(rel)
    if not p.exists():
        errors.append(f"missing {rel}")
        continue
    text = p.read_text(encoding="utf-8")
    sources[rel] = text
    loc = len(text.splitlines())
    locs[rel] = loc
    if loc > cap:
        errors.append(f"{rel} is {loc}L > {cap}L cap")

if len(sources) != len(caps):
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

CHAR_LIT_RE = re.compile(
    r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|['\"\\nrt0])|[^'\\\n])'"
)

def strip_rust_comments(text: str, mask_strings: bool = False) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        prev_is_ident = i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            i += 2
            out.append(" ")
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        if not prev_is_ident and ch == "b" and i + 1 < n and text[i + 1] == "'":
            m = CHAR_LIT_RE.match(text, i + 1)
            if m:
                seg = text[i : m.end()]
                i = m.end()
                out.append(" " * len(seg) if mask_strings else seg)
                continue
        if ch == "'":
            m = CHAR_LIT_RE.match(text, i)
            if m:
                seg = m.group(0)
                i = m.end()
                out.append(" " * len(seg) if mask_strings else seg)
                continue
        if not prev_is_ident and (
            ch == "r" or (ch in ("b", "c") and i + 1 < n and text[i + 1] == "r")
        ):
            start = i
            j = i + (2 if ch in ("b", "c") else 1)
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                j += 1
                end_seq = '"' + ("#" * hashes)
                end_idx = text.find(end_seq, j)
                if end_idx == -1:
                    raw_seg = text[start:]
                    i = n
                else:
                    raw_seg = text[start : end_idx + len(end_seq)]
                    i = end_idx + len(end_seq)
                if mask_strings:
                    out.append("".join("\n" if c == "\n" else " " for c in raw_seg))
                else:
                    out.append(raw_seg)
                continue
        if ch == '"' or (not prev_is_ident and ch in ("b", "c") and i + 1 < n and text[i + 1] == '"'):
            start = i
            j = i + (2 if ch in ("b", "c") else 1)
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                elif text[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            seg = text[start:j]
            i = j
            if mask_strings:
                out.append("".join("\n" if c == "\n" else " " for c in seg))
            else:
                out.append(seg)
            continue
        out.append(ch)
        i += 1
    return "".join(out)

def extract_cfg_exprs(attr_block: str) -> list:
    exprs = []
    for m in re.finditer(r"#\[\s*cfg\s*\(", attr_block):
        start = m.end()
        depth = 1
        i = start
        n = len(attr_block)
        in_str = False
        while i < n and depth > 0:
            c = attr_block[i]
            if in_str:
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == '"':
                    in_str = False
            else:
                if c == '"':
                    in_str = True
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        exprs.append(attr_block[start:i])
                        break
            i += 1
    return exprs

def _split_top_level_commas(s: str) -> list:
    parts = []
    buf = []
    depth = 0
    in_str = False
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if in_str:
            buf.append(c)
            if c == "\\" and i + 1 < n:
                buf.append(s[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        else:
            if c == '"':
                in_str = True
                buf.append(c)
            elif c == "(":
                depth += 1
                buf.append(c)
            elif c == ")":
                if depth > 0:
                    depth -= 1
                buf.append(c)
            elif c == "," and depth == 0:
                item = "".join(buf).strip()
                if item:
                    parts.append(item)
                buf = []
                i += 1
                continue
            else:
                buf.append(c)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts

def _eval_cfg(expr: str, non_test_mode: bool = False):
    e = expr.strip()
    if not e:
        return None
    if e == "false":
        return False
    if e == "true":
        return True
    if non_test_mode and e == "test":
        return False
    m = re.match(r"^(all|any|not)\s*\((.*)\)\s*$", e, re.S)
    if m:
        op = m.group(1)
        args = _split_top_level_commas(m.group(2))
        if op == "not":
            if len(args) != 1:
                return None
            v = _eval_cfg(args[0], non_test_mode)
            return None if v is None else (not v)
        if op == "any":
            if not args:
                return False
            vals = [_eval_cfg(a, non_test_mode) for a in args]
            if any(v is True for v in vals):
                return True
            if all(v is False for v in vals):
                return False
            return None
        if op == "all":
            if not args:
                return True
            vals = [_eval_cfg(a, non_test_mode) for a in args]
            if any(v is False for v in vals):
                return False
            os_vals = set()
            fam_vals = set()
            pos_atoms = set()
            neg_atoms = set()
            for a in args:
                a_norm = re.sub(r"\s+", "", a)
                om = re.match(r'^target_os="([^"]+)"$', a_norm)
                if om:
                    os_vals.add(om.group(1))
                fm = re.match(r'^target_family="([^"]+)"$', a_norm)
                if fm:
                    fam_vals.add(fm.group(1))
                if a_norm == "unix":
                    fam_vals.add("unix")
                elif a_norm == "windows":
                    fam_vals.add("windows")
                nm = re.match(r"^not\((.+)\)$", a_norm)
                if nm:
                    neg_atoms.add(nm.group(1))
                else:
                    pos_atoms.add(a_norm)
            if len(os_vals) > 1 or len(fam_vals) > 1 or (pos_atoms & neg_atoms):
                return False
            if ("windows" in fam_vals and (os_vals - {"windows"})) or (
                "unix" in fam_vals and "windows" in os_vals
            ):
                return False
            if all(v is True for v in vals):
                return True
            return None
    return None

def preceding_attr_spans(masked_src: str, pos: int) -> list:
    spans = []
    cur = pos
    while cur > 0:
        i = cur - 1
        while i >= 0 and masked_src[i].isspace():
            i -= 1
        if i < 0 or masked_src[i] != "]":
            break
        attr_end = i + 1
        depth = 1
        i -= 1
        while i >= 0 and depth > 0:
            if masked_src[i] == "]":
                depth += 1
            elif masked_src[i] == "[":
                depth -= 1
            i -= 1
        if depth != 0 or i < 0 or masked_src[i] != "#":
            break
        spans.append((i, attr_end))
        cur = i
    spans.reverse()
    return spans

def _single_attr_disables(masked_attr: str, clean_attr: str, disallow_test: bool) -> bool:
    if re.match(r"^#!?\[\s*cfg\s*\(", masked_attr):
        for expr in extract_cfg_exprs(clean_attr.replace("#![", "#[", 1)):
            if _eval_cfg(expr, non_test_mode=disallow_test) is False:
                return True
    elif re.match(r"^#!?\[\s*cfg_attr\s*\(", masked_attr):
        inner_m = re.match(r"^#!?\[\s*cfg_attr\s*\((.*)\)\s*\]\s*$", clean_attr, re.S)
        if inner_m:
            parts = _split_top_level_commas(inner_m.group(1))
            if parts:
                cond_val = _eval_cfg(parts[0], non_test_mode=disallow_test)
                if cond_val is not False:
                    for meta in parts[1:]:
                        if re.match(r"^cfg\s*\(", meta.strip()):
                            return True
    return False

def has_disabling_attrs(masked_src: str, clean_src: str, pos: int, disallow_test: bool = False) -> bool:
    for a_start, a_end in preceding_attr_spans(masked_src, pos):
        if _single_attr_disables(masked_src[a_start:a_end], clean_src[a_start:a_end], disallow_test):
            return True
    return False

def has_disabling_inner_cfg(masked_src: str, clean_src: str, disallow_test: bool = True) -> bool:
    for m in re.finditer(r"#!\[\s*(?:cfg|cfg_attr)\s*\(", masked_src):
        start = m.start()
        depth = 0
        end = start
        for idx in range(start + 2, len(masked_src)):
            c = masked_src[idx]
            if c == "[":
                depth += 1
            elif c == "]":
                depth -= 1
                if depth == 0:
                    end = idx + 1
                    break
        if end > start and _single_attr_disables(masked_src[start:end], clean_src[start:end], disallow_test):
            return True
    return False

def has_exact_path_attr(masked_src: str, clean_src: str, pos: int, expected_file: str) -> bool:
    for a_start, a_end in preceding_attr_spans(masked_src, pos):
        m_attr = masked_src[a_start:a_end].strip()
        if not re.match(r"^#\[\s*path\s*=", m_attr):
            continue
        c_attr = clean_src[a_start:a_end].strip()
        if re.fullmatch(rf'#\[\s*path\s*=\s*"{re.escape(expected_file)}"\s*\]', c_attr):
            return True
    return False

def brace_depth_at(masked_src: str, pos: int) -> int:
    prefix = masked_src[:pos]
    return prefix.count("{") - prefix.count("}")

def extract_active_fn_bodies(masked_src: str, clean_src: str, fn_pat: str, disallow_test: bool = True) -> list:
    bodies = []
    for m in re.finditer(fn_pat, masked_src):
        if has_disabling_attrs(masked_src, clean_src, m.start(), disallow_test=disallow_test):
            continue
        brace_start = -1
        p_depth = 0
        for idx in range(m.end(), len(masked_src)):
            c = masked_src[idx]
            if c == "(":
                p_depth += 1
            elif c == ")":
                if p_depth > 0:
                    p_depth -= 1
            elif c == "{" and p_depth == 0:
                brace_start = idx
                break
            elif c == ";" and p_depth == 0:
                break
        if brace_start == -1:
            continue
        depth = 0
        for idx in range(brace_start, len(masked_src)):
            c = masked_src[idx]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    bodies.append((brace_start, idx + 1, masked_src[brace_start : idx + 1]))
                    break
    return bodies

clean_map = {rel: strip_rust_comments(src, mask_strings=False) for rel, src in sources.items()}
masked_map = {rel: strip_rust_comments(src, mask_strings=True) for rel, src in sources.items()}
for rel in sources:
    assert len(clean_map[rel]) == len(masked_map[rel]), f"{rel} tokenizer length invariant violated"

tui_clean = clean_map["src/tui.rs"]
tui_masked = masked_map["src/tui.rs"]
render_clean = clean_map["src/tui_render.rs"]
render_masked = masked_map["src/tui_render.rs"]

# 0. Reject disabling inner #![cfg(...)] / #![cfg_attr(...)] in production modules
for rel, m_src, c_src in (
    ("src/tui.rs", tui_masked, tui_clean),
    ("src/tui_render.rs", render_masked, render_clean),
):
    if has_disabling_inner_cfg(m_src, c_src, disallow_test=True):
        errors.append(f"{rel} must not contain disabling inner `#![cfg(...)]` / `#![cfg_attr(...)]`")

# 1. Active root-level module wiring in src/tui.rs (parses individual attributes, rejects doc-string spoofs)
for mod_file, mod_name, disallow_test in (
    ("tui_render.rs", "render", True),
    ("tui_tests.rs", "tests", False),
):
    mod_decl_re = re.compile(rf"\bmod\s+{mod_name}\s*;")
    valid_wiring = False
    for m in mod_decl_re.finditer(tui_masked):
        if brace_depth_at(tui_masked, m.start()) != 0:
            continue
        if has_exact_path_attr(tui_masked, tui_clean, m.start(), mod_file) and not has_disabling_attrs(
            tui_masked, tui_clean, m.start(), disallow_test=disallow_test
        ):
            valid_wiring = True
            break
    if not valid_wiring:
        errors.append(
            f'src/tui.rs missing active root-level module wiring `#[path = "{mod_file}"] mod {mod_name};`'
        )

# 2. Prevent re-inlining renderer or inline mod tests back into src/tui.rs
for forbidden_pat, label in (
    (r"\bstruct\s+DrawState\b", "struct DrawState"),
    (r"\bfn\s+draw\b", "fn draw"),
    (r"\bfn\s+sanitize_terminal_text\b", "fn sanitize_terminal_text"),
    (r"\bmod\s+tests\s*\{", "inline mod tests { ... }"),
):
    if re.search(forbidden_pat, tui_masked):
        errors.append(f"src/tui.rs must not re-inline `{label}`")

# 3. Verify bounded admin HTTP response read in src/tui.rs (rejects shadowing & unguarded reads)
const_matches = list(
    re.finditer(
        r"\bconst\s+MAX_ADMIN_HTTP_RESPONSE_BYTES\s*:\s*usize\s*=\s*([^;]+);",
        tui_masked,
    )
)
root_const_valid = False
for cm in const_matches:
    if brace_depth_at(tui_masked, cm.start()) != 0:
        errors.append("src/tui.rs must not shadow MAX_ADMIN_HTTP_RESPONSE_BYTES inside a nested scope")
        continue
    if has_disabling_attrs(tui_masked, tui_clean, cm.start(), disallow_test=True):
        errors.append("src/tui.rs MAX_ADMIN_HTTP_RESPONSE_BYTES must not be cfg-disabled")
        continue
    expr_txt = cm.group(1).replace("_", "").strip()
    if not re.fullmatch(r"[0-9]+(?:\s*\*\s*[0-9]+)*", expr_txt):
        errors.append(f"src/tui.rs MAX_ADMIN_HTTP_RESPONSE_BYTES must be a simple integer product, got `{expr_txt}`")
        continue
    val = 1
    for tok in re.split(r"\s*\*\s*", expr_txt):
        val *= int(tok)
    if val <= 0 or val > 1024 * 1024:
        errors.append(f"src/tui.rs MAX_ADMIN_HTTP_RESPONSE_BYTES={val} outside (0, 1 MiB]")
        continue
    root_const_valid = True
if not root_const_valid:
    errors.append("src/tui.rs missing active root-level `const MAX_ADMIN_HTTP_RESPONSE_BYTES: usize = ...;`")

bounded_bodies = extract_active_fn_bodies(tui_masked, tui_clean, r"\bfn\s+read_bounded_http_response\b", disallow_test=True)
if len(bounded_bodies) != 1:
    errors.append("src/tui.rs read_bounded_http_response must have 1 active definition")
else:
    b_body = bounded_bodies[0][2]
    if not re.search(r"\.take\s*\(\s*MAX_ADMIN_HTTP_RESPONSE_BYTES\s+as\s+u64\s*\)\s*\.read_to_end\s*\(", b_body):
        errors.append("src/tui.rs read_bounded_http_response must chain .take(MAX_ADMIN_HTTP_RESPONSE_BYTES as u64).read_to_end(...)")
    if len(re.findall(r"\.read_to_end\s*\(", b_body)) != 1:
        errors.append("src/tui.rs read_bounded_http_response must have exactly 1 bounded .read_to_end(...) call")
    if re.search(r"(?:\.read_to_string|::read_to_end|::read_to_string)\s*\(", b_body):
        errors.append("src/tui.rs read_bounded_http_response must not call unguarded read_to_string/UFCS read_to_end")

req_bodies = extract_active_fn_bodies(tui_masked, tui_clean, r"\bfn\s+admin_http_request\b", disallow_test=True)
if len(req_bodies) != 1:
    errors.append("src/tui.rs admin_http_request must have 1 active definition")
else:
    r_body = req_bodies[0][2]
    if not re.search(r"\bread_bounded_http_response\s*\(\s*&mut\s+stream\s*\)", r_body):
        errors.append("src/tui.rs admin_http_request must invoke read_bounded_http_response(&mut stream)")
    if re.search(r"(?:\.read_to_end|\.read_to_string|::read_to_end|::read_to_string)\s*\(", r_body):
        errors.append("src/tui.rs admin_http_request must not call unbounded read_to_end/read_to_string directly")

# 4. Verify terminal escape sanitization in src/tui_render.rs (rejects no-op bodies)
san_bodies = extract_active_fn_bodies(render_masked, render_clean, r"\bpub\(super\)\s+fn\s+sanitize_terminal_text\b", disallow_test=True)
if len(san_bodies) != 1:
    errors.append("src/tui_render.rs sanitize_terminal_text must have 1 active definition")
else:
    s_start, s_end, s_masked = san_bodies[0]
    s_clean = render_clean[s_start:s_end]
    if not re.search(r"\bc\s+if\s+c\.is_control\s*\(\s*\)\s*=>\s*\{\s*\}", s_masked):
        errors.append("src/tui_render.rs sanitize_terminal_text must drop control chars via `c if c.is_control() => {}`")
    if not re.search(r"'\\r'[^=]*'\\n'[^=]*=>\s*out\.push\s*\(\s*' '\s*\)", s_clean):
        errors.append("src/tui_render.rs sanitize_terminal_text must normalize CR/LF line breaks to spaces")

draw_bodies = extract_active_fn_bodies(render_masked, render_clean, r"\bpub\(super\)\s+fn\s+draw\b", disallow_test=True)
if len(draw_bodies) != 1:
    errors.append("src/tui_render.rs draw must have 1 active definition")
else:
    d_body = draw_bodies[0][2]
    if not (
        re.search(r"\bsanitize_terminal_text\s*\(\s*status\s*\)", d_body)
        and re.search(r"\bsanitize_terminal_text\s*\(\s*base_url\s*\)", d_body)
        and len(re.findall(r"\bsanitize_terminal_text\s*\(", d_body)) >= 4
    ):
        errors.append("src/tui_render.rs draw must sanitize status, base_url, and dynamic display strings via sanitize_terminal_text(...)")

# 5. Verify active root-level public surface in src/tui.rs
for pat, label in (
    (r"\bpub\s+fn\s+run_tui\b", "pub fn run_tui"),
    (r"\bpub\(crate\)\s+fn\s+notify_daemon_reload\b", "pub(crate) fn notify_daemon_reload"),
):
    found_active = False
    for m in re.finditer(pat, tui_masked):
        if brace_depth_at(tui_masked, m.start()) != 0:
            continue
        if not has_disabling_attrs(tui_masked, tui_clean, m.start(), disallow_test=True):
            found_active = True
            break
    if not found_active:
        errors.append(f"src/tui.rs missing active root-level `{label}`")

# 6. Zero unsafe code in all three src/tui*.rs modules
for rel, m_src in masked_map.items():
    if re.search(r"\bunsafe\b", m_src):
        errors.append(f"{rel} must not contain `unsafe`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"tui.rs {locs['src/tui.rs']}/560L + "
    f"tui_render.rs {locs['src/tui_render.rs']}/300L + "
    f"tui_tests.rs {locs['src/tui_tests.rs']}/240L, zero unsafe"
)
PY
)"; then
  pass "168/168: TUI Modular Split, Bounded Admin HTTP Reads & Terminal Sanitization ($TUI_SPLIT_168_OUT)"
else
  fail "168/168: TUI Modular Split, Bounded Admin HTTP Reads & Terminal Sanitization check failed"
fi

# 169. PTY I/O Modular Split & Pending-Line Empty-Input / Line-Discipline Guard
if PTY_SPLIT_169_OUT="$(python3 - <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(".")
files = {
    "src/shell/pty.rs": 560,
    "src/shell/pty_io_ops.rs": 380,
    "src/shell/pty_io_ops_tests.rs": 220,
}

def strip_rust_comments(src: str, *, mask_strings: bool = False) -> str:
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue
        if c in ("r", "b", "c") and (
            (c == "r" and (nxt == '"' or nxt == "#"))
            or (c in ("b", "c") and nxt == "r" and i + 2 < n and src[i + 2] in ('"', "#"))
        ):
            start = i
            j = i + (2 if c in ("b", "c") else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                j += 1
                closing = '"' + ("#" * hashes)
                end_pos = src.find(closing, j)
                end = (end_pos + len(closing)) if end_pos != -1 else n
                chunk = src[start:end]
                if mask_strings:
                    out.append("".join("\n" if ch == "\n" else " " for ch in chunk))
                else:
                    out.append(chunk)
                i = end
                continue
        if c == '"' or (c in ("b", "c") and nxt == '"'):
            start = i
            j = i + (2 if c in ("b", "c") else 1)
            while j < n:
                if src[j] == "\\":
                    j += 2
                elif src[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            chunk = src[start:j]
            if mask_strings:
                out.append("".join("\n" if ch == "\n" else " " for ch in chunk))
            else:
                out.append(chunk)
            i = j
            continue
        if c == "'" or (c == "b" and nxt == "'"):
            m_ch = re.match(r"b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\])'", src[i:])
            if m_ch:
                chunk = m_ch.group(0)
                if mask_strings:
                    out.append("".join("\n" if ch == "\n" else " " for ch in chunk))
                else:
                    out.append(chunk)
                i += len(chunk)
                continue
        out.append(c)
        i += 1
    return "".join(out)

def brace_depth_at(masked_src: str, pos: int) -> int:
    return masked_src[:pos].count("{") - masked_src[:pos].count("}")

def preceding_attr_spans(masked_src: str, pos: int) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    cur = pos
    while cur > 0:
        j = cur - 1
        while j >= 0 and masked_src[j].isspace():
            j -= 1
        if j < 0 or masked_src[j] != "]":
            break
        depth = 0
        k = j
        while k >= 0:
            if masked_src[k] == "]":
                depth += 1
            elif masked_src[k] == "[":
                depth -= 1
                if depth == 0:
                    break
            k -= 1
        if depth != 0:
            break
        p = k - 1
        while p >= 0 and masked_src[p].isspace():
            p -= 1
        if p < 0 or masked_src[p] != "#":
            break
        # Reject inner attributes `#![...]`
        if masked_src[p + 1 : k].strip() == "!":
            break
        spans.append((p, j + 1))
        cur = p
    spans.reverse()
    return spans

def _split_cfg_args(expr: str) -> list[str]:
    parts, buf, depth = [], [], 0
    for ch in expr:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts

def _eval_cfg(expr: str, *, disallow_test: bool) -> bool | None:
    s = expr.strip()
    if not s or s == "true":
        return True
    if s == "false":
        return False
    if s == "test":
        return False if disallow_test else True
    m = re.match(r"^(not|all|any)\s*\((.*)\)$", s, re.S)
    if not m:
        return None
    op, inner = m.group(1), m.group(2).strip()
    if op == "not":
        v = _eval_cfg(inner, disallow_test=disallow_test)
        return (not v) if v is not None else None
    args = _split_cfg_args(inner)
    if op == "all":
        if not args:
            return True
        vals = [_eval_cfg(a, disallow_test=disallow_test) for a in args]
        if any(v is False for v in vals):
            return False
        os_vals = set()
        fam_vals = set()
        single_kv: dict[str, set[str]] = {}
        pos_atoms = set()
        neg_atoms = set()
        has_unix = False
        has_windows = False
        unix_oses = {
            "linux", "macos", "freebsd", "openbsd", "netbsd",
            "dragonfly", "solaris", "illumos", "haiku", "redox",
            "android", "ios",
        }
        for a in args:
            a_s = a.strip()
            norm_a = re.sub(r"\s+", "", a_s)
            mn = re.match(r"^not\s*\((.*)\)$", a_s, re.S)
            if mn:
                neg_atoms.add(re.sub(r"\s+", "", mn.group(1).strip()))
            else:
                pos_atoms.add(norm_a)
            mo = re.match(r'^target_os\s*=\s*"([^"]+)"$', a_s)
            if mo:
                os_vals.add(mo.group(1))
                if mo.group(1) == "windows":
                    has_windows = True
                elif mo.group(1) in unix_oses:
                    has_unix = True
            mf = re.match(r'^target_family\s*=\s*"([^"]+)"$', a_s)
            if mf:
                fam_vals.add(mf.group(1))
                if mf.group(1) == "unix":
                    has_unix = True
                elif mf.group(1) == "windows":
                    has_windows = True
            mkv = re.match(
                r'^(target_arch|target_endian|target_pointer_width|target_env|target_vendor)\s*=\s*"([^"]+)"$',
                a_s,
            )
            if mkv:
                single_kv.setdefault(mkv.group(1), set()).add(mkv.group(2))
            if a_s == "unix":
                has_unix = True
            elif a_s == "windows":
                has_windows = True
        if (
            len(os_vals) > 1
            or len(fam_vals) > 1
            or (has_unix and has_windows)
            or bool(pos_atoms & neg_atoms)
            or any(len(vs) > 1 for vs in single_kv.values())
        ):
            return False
        return True if all(v is True for v in vals) else None
    if op == "any":
        if not args:
            return False
        vals = [_eval_cfg(a, disallow_test=disallow_test) for a in args]
        if any(v is True for v in vals):
            return True
        if all(v is False for v in vals):
            return False
        return None
    return None

def _cfg_clause_disables(clause: str, *, disallow_test: bool) -> bool:
    c = clause.strip()
    if re.match(r"^cfg\s*\(", c):
        so = c.find("(")
        sc = c.rfind(")")
        if so != -1 and sc > so:
            return _eval_cfg(c[so + 1 : sc], disallow_test=disallow_test) is False
    elif re.match(r"^cfg_attr\s*\(", c):
        so = c.find("(")
        sc = c.rfind(")")
        if so != -1 and sc > so:
            parts = _split_cfg_args(c[so + 1 : sc])
            if len(parts) >= 2:
                cond_val = _eval_cfg(parts[0], disallow_test=disallow_test)
                if cond_val is not False:
                    for sub in parts[1:]:
                        if _cfg_clause_disables(sub, disallow_test=disallow_test):
                            return True
    return False

def _single_attr_disables(masked_attr: str, clean_attr: str, *, disallow_test: bool) -> bool:
    if re.match(r"^#\s*!?\s*\[\s*(?:cfg|cfg_attr)\s*\(", masked_attr):
        lb = clean_attr.find("[")
        rb = clean_attr.rfind("]")
        if lb != -1 and rb > lb:
            return _cfg_clause_disables(clean_attr[lb + 1 : rb], disallow_test=disallow_test)
    return False

def has_disabling_attrs(masked_src: str, clean_src: str, pos: int, *, disallow_test: bool) -> bool:
    for a_s, a_e in preceding_attr_spans(masked_src, pos):
        if _single_attr_disables(masked_src[a_s:a_e], clean_src[a_s:a_e], disallow_test=disallow_test):
            return True
    return False

def has_exact_path_attr(masked_src: str, clean_src: str, pos: int, expected_file: str) -> bool:
    pat_clean = re.compile(rf'^#\s*\[\s*path\s*=\s*"{re.escape(expected_file)}"\s*\]$')
    for a_s, a_e in preceding_attr_spans(masked_src, pos):
        m_attr = masked_src[a_s:a_e]
        if re.match(r"^#\s*\[\s*path\s*=", m_attr):
            if pat_clean.match(clean_src[a_s:a_e].strip()):
                return True
    return False

def has_test_cfg_attr(masked_src: str, clean_src: str, pos: int) -> bool:
    for a_s, a_e in preceding_attr_spans(masked_src, pos):
        m_attr = masked_src[a_s:a_e]
        if re.match(r"^#\s*\[\s*cfg\s*\(", m_attr):
            if re.match(r"^#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]$", clean_src[a_s:a_e].strip()):
                return True
    return False

def has_disabling_inner_cfg(masked_src: str, clean_src: str, *, disallow_test: bool) -> bool:
    for m in re.finditer(r"#\s*!\s*\[", masked_src):
        if brace_depth_at(masked_src, m.start()) != 0:
            continue
        depth = 0
        j = m.end() - 1
        while j < len(masked_src):
            if masked_src[j] == "[":
                depth += 1
            elif masked_src[j] == "]":
                depth -= 1
                if depth == 0:
                    if _single_attr_disables(
                        masked_src[m.start() : j + 1],
                        clean_src[m.start() : j + 1],
                        disallow_test=disallow_test,
                    ):
                        return True
                    break
            j += 1
    return False

def extract_active_fn_bodies(
    masked_src: str,
    clean_src: str,
    fn_pat: str,
    *,
    disallow_test: bool,
    require_depth: int | None = 0,
) -> list[tuple[int, int, str]]:
    bodies = []
    for m in re.finditer(fn_pat, masked_src):
        if require_depth is not None and brace_depth_at(masked_src, m.start()) != require_depth:
            continue
        if has_disabling_attrs(masked_src, clean_src, m.start(), disallow_test=disallow_test):
            continue
        brace = masked_src.find("{", m.end())
        if brace == -1:
            continue
        depth = 0
        j = brace
        while j < len(masked_src):
            if masked_src[j] == "{":
                depth += 1
            elif masked_src[j] == "}":
                depth -= 1
                if depth == 0:
                    bodies.append((brace, j + 1, masked_src[brace : j + 1]))
                    break
            j += 1
    return bodies

errors = []
locs = {}
clean_map = {}
masked_map = {}

for rel, cap in files.items():
    p = root / rel
    if not p.exists():
        errors.append(f"missing required PTY split module: {rel}")
        continue
    raw = p.read_text(encoding="utf-8")
    loc = len(raw.splitlines())
    locs[rel] = loc
    if loc > cap:
        errors.append(f"{rel} exceeds {cap}L ceiling ({loc}L)")
    c_src = strip_rust_comments(raw, mask_strings=False)
    m_src = strip_rust_comments(raw, mask_strings=True)
    if len(c_src) != len(m_src):
        errors.append(f"internal tokenizer invariant violated for {rel}")
    clean_map[rel] = c_src
    masked_map[rel] = m_src

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

pty_clean, pty_masked = clean_map["src/shell/pty.rs"], masked_map["src/shell/pty.rs"]
ops_clean, ops_masked = clean_map["src/shell/pty_io_ops.rs"], masked_map["src/shell/pty_io_ops.rs"]

# 0. Reject disabling inner #![cfg(...)] / #![cfg_attr(...)] in production modules
if has_disabling_inner_cfg(pty_masked, pty_clean, disallow_test=True):
    errors.append("src/shell/pty.rs must not contain a disabling inner #![cfg(...)] attribute")
if has_disabling_inner_cfg(ops_masked, ops_clean, disallow_test=True):
    errors.append("src/shell/pty_io_ops.rs must not contain a disabling inner #![cfg(...)] attribute")

# 1. Verify root-level #[path = "pty_io_ops.rs"] mod io_ops; in src/shell/pty.rs
io_ops_wired = False
for m in re.finditer(r"\bmod\s+io_ops\s*;", pty_masked):
    if brace_depth_at(pty_masked, m.start()) != 0:
        continue
    if has_exact_path_attr(pty_masked, pty_clean, m.start(), "pty_io_ops.rs") and not has_disabling_attrs(
        pty_masked, pty_clean, m.start(), disallow_test=True
    ):
        io_ops_wired = True
        break
if not io_ops_wired:
    errors.append('src/shell/pty.rs must wire root-level #[path = "pty_io_ops.rs"] mod io_ops; without disabling cfg')

# 2. Verify root-level #[cfg(test)] #[path = "pty_io_ops_tests.rs"] mod tests; in src/shell/pty_io_ops.rs
tests_wired = False
for m in re.finditer(r"\bmod\s+tests\s*;", ops_masked):
    if brace_depth_at(ops_masked, m.start()) != 0:
        continue
    if (
        has_exact_path_attr(ops_masked, ops_clean, m.start(), "pty_io_ops_tests.rs")
        and has_test_cfg_attr(ops_masked, ops_clean, m.start())
        and not has_disabling_attrs(ops_masked, ops_clean, m.start(), disallow_test=False)
    ):
        tests_wired = True
        break
if not tests_wired:
    errors.append('src/shell/pty_io_ops.rs must wire root-level #[cfg(test)] #[path = "pty_io_ops_tests.rs"] mod tests;')

# 3. Forbid re-inlining extracted PTY I/O helpers in src/shell/pty.rs
for pat, label in (
    (r"\bwrite_all\s*\(\s*&\s*\[\s*0x03\s*\]", "inline SIGINT 0x03 write"),
    (r"\bwrite_all\s*\(\s*&\s*\[\s*0x04\s*\]", "inline EOF 0x04 write"),
    (r"\bpty_enter_bytes\s*\(", "inline pty_enter_bytes() write"),
    (r"\.resize\s*\(\s*PtySize\b", "inline PtySize resize"),
    (r'"/bin/kill"', "inline /bin/kill SIGTERM"),
    (r'"taskkill"', "inline taskkill SIGTERM"),
):
    haystack = pty_clean if label.startswith("inline /") or label.startswith("inline taskkill") else pty_masked
    if re.search(pat, haystack):
        errors.append(f"src/shell/pty.rs must delegate to src/shell/pty_io_ops.rs rather than re-inlining {label}")

# 4. Extract active root-level `impl PtyManager { ... }` blocks and verify start() & io() delegation
impl_blocks = extract_active_fn_bodies(
    pty_masked, pty_clean, r"\bimpl\s+PtyManager\s*(?=\{)", disallow_test=True, require_depth=0
)
if not impl_blocks:
    errors.append("src/shell/pty.rs missing active root-level `impl PtyManager` block")

io_bodies = []
start_bodies = []
for b_start, b_end, _ in impl_blocks:
    im_m = pty_masked[b_start:b_end]
    im_c = pty_clean[b_start:b_end]
    io_bodies.extend(
        extract_active_fn_bodies(im_m, im_c, r"\bpub\s+async\s+fn\s+io\s*\(", disallow_test=True, require_depth=1)
    )
    start_bodies.extend(
        extract_active_fn_bodies(im_m, im_c, r"\bpub\s+async\s+fn\s+start\s*\(", disallow_test=True, require_depth=1)
    )

if len(io_bodies) != 1:
    errors.append("src/shell/pty.rs must have 1 active `pub async fn io(` inside an active `impl PtyManager`")
else:
    io_body = io_bodies[0][2]
    for fn_name in (
        "dispatch_pty_signal",
        "write_pty_input_or_enter",
        "resize_pty",
        "wait_for_pty_output",
        "read_and_format_pty_output",
    ):
        if not re.search(rf"\bio_ops::{fn_name}\s*\(", io_body):
            errors.append(f"src/shell/pty.rs PtyManager::io must delegate to io_ops::{fn_name}(...)")

# 5. Verify write_pty_input_or_enter empty-input normalization & split-line/line-discipline guard invariant
w_bodies = extract_active_fn_bodies(
    ops_masked, ops_clean, r"\bpub\(super\)\s+async\s+fn\s+write_pty_input_or_enter\s*\(", disallow_test=True, require_depth=0
)
if len(w_bodies) != 1:
    errors.append("src/shell/pty_io_ops.rs must have 1 active root-level `pub(super) async fn write_pty_input_or_enter(`")
else:
    w_start, w_end, w_masked = w_bodies[0]
    w_clean = ops_clean[w_start:w_end]
    m_norm = re.search(
        r"\blet\s+input\s*=\s*input\.filter\s*\(\s*\|\s*([A-Za-z_]\w*)\s*\|\s*!\s*\1\.is_empty\s*\(\s*\)\s*\)\s*;",
        w_masked,
    )
    m_if_input = re.search(r"\bif\s+let\s+Some\s*\(\s*text\s*\)\s*=\s*input\b", w_masked)
    if not m_norm or not m_if_input or m_norm.start() >= m_if_input.start():
        errors.append(
            "src/shell/pty_io_ops.rs write_pty_input_or_enter must normalize empty input via `let input = input.filter(|s| !s.is_empty());` before `if let Some(text) = input`"
        )
    if re.search(r"\bcheck_command_guard\s*\(", w_masked):
        errors.append("src/shell/pty_io_ops.rs write_pty_input_or_enter must use check_split_line_guard (not raw check_command_guard) so line-discipline decoys are cooked")
    if len(re.findall(r"\bif\s+let\s+Some\s*\(\s*[A-Za-z_]\w*\s*\)\s*=\s*check_split_line_guard\s*\(", w_masked)) < 2:
        errors.append("src/shell/pty_io_ops.rs write_pty_input_or_enter must inspect check_split_line_guard(...) via `if let Some(...)` in both input and bare send_enter branches")
    m_else = re.search(r"\belse\s+if\s+send_enter\b", w_masked)
    if not m_else:
        errors.append("src/shell/pty_io_ops.rs write_pty_input_or_enter missing `else if send_enter` branch")
    else:
        else_tail_masked = w_masked[m_else.start():]
        else_tail_clean = w_clean[m_else.start():]
        m_bare_guard = re.search(
            r"\bif\s+let\s+Some\s*\(\s*[A-Za-z_]\w*\s*\)\s*=\s*check_split_line_guard\s*\(\s*&\s*pending_snapshot\s*,([^,]+),\s*confirm\s*\)",
            else_tail_masked,
        )
        if not m_bare_guard:
            errors.append('src/shell/pty_io_ops.rs bare send_enter branch must inspect check_split_line_guard(&pending_snapshot, "", confirm) in executable code')
        else:
            arg2_clean = else_tail_clean[m_bare_guard.start(1) : m_bare_guard.end(1)].strip()
            if arg2_clean != '""':
                errors.append(f'src/shell/pty_io_ops.rs bare send_enter check_split_line_guard 2nd arg must be "", got {arg2_clean!r}')
            g_pos = m_bare_guard.start()
            e_pos = else_tail_masked.find("pty_enter_bytes()")
            if e_pos == -1 or g_pos >= e_pos:
                errors.append("src/shell/pty_io_ops.rs bare send_enter branch must run check_split_line_guard before pty_enter_bytes()")
            if re.search(r"\bwrite_all\s*\(", else_tail_masked[:g_pos]):
                errors.append("src/shell/pty_io_ops.rs bare send_enter branch must not call write_all(...) before check_split_line_guard")

# 6. Verify active root-level PtyManager & start() public surface in src/shell/pty.rs
found_mgr = False
for m in re.finditer(r"\bpub\s+struct\s+PtyManager\b", pty_masked):
    if brace_depth_at(pty_masked, m.start()) == 0 and not has_disabling_attrs(pty_masked, pty_clean, m.start(), disallow_test=True):
        found_mgr = True
        break
if not found_mgr:
    errors.append("src/shell/pty.rs missing active root-level `pub struct PtyManager`")

if len(start_bodies) != 1:
    errors.append("src/shell/pty.rs missing active `pub async fn start(` inside an active `impl PtyManager`")

# 7. Zero unsafe code across all three PTY split files
for rel, m_src in masked_map.items():
    if re.search(r"\bunsafe\b", m_src):
        errors.append(f"{rel} must not contain `unsafe`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"pty.rs {locs['src/shell/pty.rs']}/560L + "
    f"pty_io_ops.rs {locs['src/shell/pty_io_ops.rs']}/380L + "
    f"pty_io_ops_tests.rs {locs['src/shell/pty_io_ops_tests.rs']}/220L, zero unsafe"
)
PY
)"; then
  pass "169/169: PTY I/O Modular Split & Pending-Line Empty-Input/Line-Discipline Guard ($PTY_SPLIT_169_OUT)"
else
  fail "169/169: PTY I/O Modular Split & Pending-Line Empty-Input/Line-Discipline Guard check failed"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "Guardrails FAILED." >&2
  exit 1
fi

# 170. fs_read Rich-Format Modular Split, Bounded Image/Office Reads & Python -I Isolation
if FS_READ_170_OUT="$(python3 - <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(".")
files = {
    "src/fs_ops/read.rs": 500,
    "src/fs_ops/read_rich.rs": 260,
    "src/fs_ops/read_tests.rs": 400,
}

def strip_rust_comments(src: str, *, mask_strings: bool = False) -> str:
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue
        if c in ("r", "b", "c") and (
            (c == "r" and (nxt == '"' or nxt == "#"))
            or (c in ("b", "c") and nxt == "r" and i + 2 < n and src[i + 2] in ('"', "#"))
        ):
            start = i
            j = i + (2 if c in ("b", "c") else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                j += 1
                closing = '"' + ("#" * hashes)
                end_pos = src.find(closing, j)
                end = (end_pos + len(closing)) if end_pos != -1 else n
                chunk = src[start:end]
                if mask_strings:
                    out.append("".join("\n" if ch == "\n" else " " for ch in chunk))
                else:
                    out.append(chunk)
                i = end
                continue
        if c == '"' or (c in ("b", "c") and nxt == '"'):
            start = i
            j = i + (2 if c in ("b", "c") else 1)
            while j < n:
                if src[j] == "\\":
                    j += 2
                elif src[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            chunk = src[start:j]
            if mask_strings:
                out.append("".join("\n" if ch == "\n" else " " for ch in chunk))
            else:
                out.append(chunk)
            i = j
            continue
        if c == "'" or (c == "b" and nxt == "'"):
            m_ch = re.match(r"b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\])'", src[i:])
            if m_ch:
                chunk = m_ch.group(0)
                if mask_strings:
                    out.append("".join("\n" if ch == "\n" else " " for ch in chunk))
                else:
                    out.append(chunk)
                i += len(chunk)
                continue
        out.append(c)
        i += 1
    return "".join(out)

def brace_depth_at(masked_src: str, pos: int) -> int:
    return masked_src[:pos].count("{") - masked_src[:pos].count("}")

def preceding_attr_spans(masked_src: str, pos: int) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    cur = pos
    while cur > 0:
        j = cur - 1
        while j >= 0 and masked_src[j].isspace():
            j -= 1
        if j < 0 or masked_src[j] != "]":
            break
        depth = 0
        k = j
        while k >= 0:
            if masked_src[k] == "]":
                depth += 1
            elif masked_src[k] == "[":
                depth -= 1
                if depth == 0:
                    break
            k -= 1
        if depth != 0:
            break
        p = k - 1
        while p >= 0 and masked_src[p].isspace():
            p -= 1
        if p < 0 or masked_src[p] != "#":
            break
        if masked_src[p + 1 : k].strip() == "!":
            break
        spans.append((p, j + 1))
        cur = p
    spans.reverse()
    return spans

def _split_cfg_args(expr: str) -> list[str]:
    parts, buf, depth = [], [], 0
    for ch in expr:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts

def _eval_cfg(expr: str, *, disallow_test: bool) -> bool | None:
    s = expr.strip()
    if not s or s == "true":
        return True
    if s == "false":
        return False
    if s == "test":
        return False if disallow_test else True
    m = re.match(r"^(not|all|any)\s*\((.*)\)$", s, re.S)
    if not m:
        return None
    op, inner = m.group(1), m.group(2).strip()
    if op == "not":
        v = _eval_cfg(inner, disallow_test=disallow_test)
        return (not v) if v is not None else None
    args = _split_cfg_args(inner)
    if op == "all":
        if not args:
            return True
        vals = [_eval_cfg(a, disallow_test=disallow_test) for a in args]
        if any(v is False for v in vals):
            return False
        os_vals, fam_vals = set(), set()
        single_kv: dict[str, set[str]] = {}
        pos_atoms, neg_atoms = set(), set()
        has_unix = has_windows = False
        neg_unix = neg_windows = False
        unix_oses = {
            "linux", "macos", "freebsd", "openbsd", "netbsd",
            "dragonfly", "solaris", "illumos", "haiku", "redox",
            "android", "ios",
        }
        for a in args:
            a_s = a.strip()
            norm_a = re.sub(r"\s+", "", a_s)
            mn = re.match(r"^not\s*\((.*)\)$", a_s, re.S)
            if mn:
                neg_inner = mn.group(1).strip()
                neg_norm = re.sub(r"\s+", "", neg_inner)
                neg_atoms.add(neg_norm)
                if neg_inner == "unix" or re.match(r'^target_family\s*=\s*"unix"$', neg_inner):
                    neg_unix = True
                elif neg_inner == "windows" or re.match(r'^target_family\s*=\s*"windows"$', neg_inner):
                    neg_windows = True
            else:
                pos_atoms.add(norm_a)
            mo = re.match(r'^target_os\s*=\s*"([^"]+)"$', a_s)
            if mo:
                os_vals.add(mo.group(1))
                if mo.group(1) == "windows":
                    has_windows = True
                elif mo.group(1) in unix_oses:
                    has_unix = True
            mf = re.match(r'^target_family\s*=\s*"([^"]+)"$', a_s)
            if mf:
                fam_vals.add(mf.group(1))
                if mf.group(1) == "unix":
                    has_unix = True
                elif mf.group(1) == "windows":
                    has_windows = True
            mkv = re.match(
                r'^(target_arch|target_endian|target_pointer_width|target_env|target_vendor)\s*=\s*"([^"]+)"$',
                a_s,
            )
            if mkv:
                single_kv.setdefault(mkv.group(1), set()).add(mkv.group(2))
            if a_s == "unix":
                has_unix = True
            elif a_s == "windows":
                has_windows = True
        if (
            len(os_vals) > 1
            or len(fam_vals) > 1
            or (has_unix and has_windows)
            or (has_unix and neg_unix)
            or (has_windows and neg_windows)
            or bool(pos_atoms & neg_atoms)
            or any(len(vs) > 1 for vs in single_kv.values())
        ):
            return False
        return True if all(v is True for v in vals) else None
    if op == "any":
        if not args:
            return False
        vals = [_eval_cfg(a, disallow_test=disallow_test) for a in args]
        if any(v is True for v in vals):
            return True
        if all(v is False for v in vals):
            return False
        return None
    return None

def _cfg_clause_disables(clause: str, *, disallow_test: bool) -> bool:
    c = clause.strip()
    if re.match(r"^cfg\s*\(", c):
        so, sc = c.find("("), c.rfind(")")
        if so != -1 and sc > so:
            return _eval_cfg(c[so + 1 : sc], disallow_test=disallow_test) is False
    elif re.match(r"^cfg_attr\s*\(", c):
        so, sc = c.find("("), c.rfind(")")
        if so != -1 and sc > so:
            parts = _split_cfg_args(c[so + 1 : sc])
            if len(parts) >= 2:
                cond_val = _eval_cfg(parts[0], disallow_test=disallow_test)
                if cond_val is not False:
                    for sub in parts[1:]:
                        if _cfg_clause_disables(sub, disallow_test=disallow_test):
                            return True
    return False

def _single_attr_disables(masked_attr: str, clean_attr: str, *, disallow_test: bool) -> bool:
    if re.match(r"^#\s*!?\s*\[\s*(?:cfg|cfg_attr)\s*\(", masked_attr):
        b_open = clean_attr.find("[")
        b_close = clean_attr.rfind("]")
        if b_open != -1 and b_close > b_open:
            return _cfg_clause_disables(clean_attr[b_open + 1 : b_close], disallow_test=disallow_test)
    return False

def has_disabling_attrs(masked_src: str, clean_src: str, pos: int, *, disallow_test: bool) -> bool:
    for s, e in preceding_attr_spans(masked_src, pos):
        if _single_attr_disables(masked_src[s:e], clean_src[s:e], disallow_test=disallow_test):
            return True
    return False

def has_disabling_inner_cfg(masked_src: str, clean_src: str, *, disallow_test: bool) -> bool:
    for m in re.finditer(r"#\s*!\s*\[", masked_src):
        if brace_depth_at(masked_src, m.start()) != 0:
            continue
        depth = 0
        k = m.end() - 1
        while k < len(masked_src):
            if masked_src[k] == "[":
                depth += 1
            elif masked_src[k] == "]":
                depth -= 1
                if depth == 0:
                    if _single_attr_disables(
                        masked_src[m.start() : k + 1],
                        clean_src[m.start() : k + 1],
                        disallow_test=disallow_test,
                    ):
                        return True
                    break
            k += 1
    return False

def extract_active_root_fns(masked_src: str, clean_src: str, fn_sig_re: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for m in re.finditer(fn_sig_re, masked_src):
        if brace_depth_at(masked_src, m.start()) != 0:
            continue
        if has_disabling_attrs(masked_src, clean_src, m.start(), disallow_test=True):
            continue
        b_open = masked_src.find("{", m.end())
        if b_open == -1:
            continue
        depth = 0
        k = b_open
        while k < len(masked_src):
            if masked_src[k] == "{":
                depth += 1
            elif masked_src[k] == "}":
                depth -= 1
                if depth == 0:
                    out.append((masked_src[b_open : k + 1], clean_src[b_open : k + 1]))
                    break
            k += 1
    return out

errors: list[str] = []
locs: dict[str, int] = {}
clean_map: dict[str, str] = {}
masked_map: dict[str, str] = {}

for rel, max_lines in files.items():
    p = root / rel
    if not p.is_file():
        errors.append(f"missing required split file: {rel}")
        continue
    raw = p.read_text(encoding="utf-8")
    loc = len(raw.splitlines())
    locs[rel] = loc
    if loc > max_lines:
        errors.append(f"{rel} exceeds {max_lines} LOC ceiling (got {loc})")
    clean_map[rel] = strip_rust_comments(raw, mask_strings=False)
    masked_map[rel] = strip_rust_comments(raw, mask_strings=True)

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

r_clean, r_masked = clean_map["src/fs_ops/read.rs"], masked_map["src/fs_ops/read.rs"]
rr_clean, rr_masked = clean_map["src/fs_ops/read_rich.rs"], masked_map["src/fs_ops/read_rich.rs"]

# 1. No disabling inner #![cfg(...)] on read.rs or read_rich.rs
for rel in ("src/fs_ops/read.rs", "src/fs_ops/read_rich.rs"):
    if has_disabling_inner_cfg(masked_map[rel], clean_map[rel], disallow_test=True):
        errors.append(f"{rel} must not contain a disabling inner #![cfg(...)] attribute")

# 2. Root-level module wiring in src/fs_ops/read.rs + no inline mod tests
found_rich_mod = False
for m in re.finditer(r"\bmod\s+rich\s*;", r_masked):
    if brace_depth_at(r_masked, m.start()) != 0:
        continue
    if has_disabling_attrs(r_masked, r_clean, m.start(), disallow_test=True):
        continue
    attrs_clean = [r_clean[s:e] for s, e in preceding_attr_spans(r_masked, m.start())]
    if any(re.search(r'\bpath\s*=\s*"read_rich\.rs"', a) for a in attrs_clean):
        found_rich_mod = True
        break
if not found_rich_mod:
    errors.append('src/fs_ops/read.rs missing active root-level `#[path = "read_rich.rs"] mod rich;`')

found_tests_mod = False
for m in re.finditer(r"\bmod\s+tests\s*;", r_masked):
    if brace_depth_at(r_masked, m.start()) != 0:
        continue
    if has_disabling_attrs(r_masked, r_clean, m.start(), disallow_test=False):
        continue
    attrs_clean = [r_clean[s:e] for s, e in preceding_attr_spans(r_masked, m.start())]
    if any(re.search(r'\bpath\s*=\s*"read_tests\.rs"', a) for a in attrs_clean) and any(
        re.search(r"\bcfg\s*\(\s*test\s*\)", a) for a in attrs_clean
    ):
        found_tests_mod = True
        break
if not found_tests_mod:
    errors.append('src/fs_ops/read.rs missing root-level `#[cfg(test)] #[path = "read_tests.rs"] mod tests;`')

if re.search(r"\bmod\s+tests\s*\{", r_masked):
    errors.append("src/fs_ops/read.rs must not contain inline `mod tests {` after extraction")

# 3. Active fs_read and read_single_file invariants in src/fs_ops/read.rs
fs_read_fns = extract_active_root_fns(r_masked, r_clean, r"\bpub\s+async\s+fn\s+fs_read\s*\(")
if len(fs_read_fns) != 1:
    errors.append("src/fs_ops/read.rs missing active root-level `pub async fn fs_read(`")

rsf_fns = extract_active_root_fns(r_masked, r_clean, r"\bfn\s+read_single_file\s*\(")
if len(rsf_fns) != 1:
    errors.append("src/fs_ops/read.rs missing active root-level `fn read_single_file(`")
else:
    rsf_m, _ = rsf_fns[0]
    rsf_norm = re.sub(r"\s+", "", rsf_m)
    for needle, desc in [
        ("meta.is_dir()", "directory rejection (`meta.is_dir()`)"),
        ("rich::read_image_file(", "rich image delegation"),
        ("rich::read_pdf_file(", "rich PDF delegation"),
        ("rich::read_office_file(", "rich Office delegation"),
        ("start.saturating_add(limit)", "overflow-safe `start.saturating_add(limit)`"),
    ]:
        if needle not in rsf_norm:
            errors.append(f"src/fs_ops/read.rs read_single_file missing {desc}")
    if re.search(r"\bstart\s*\+\s*limit\b", rsf_m):
        errors.append("src/fs_ops/read.rs read_single_file must not use unchecked `start + limit`")

# 4. Zero unbounded fs::read / read_to_string / aliased imports across read.rs and read_rich.rs
for rel in ("src/fs_ops/read.rs", "src/fs_ops/read_rich.rs"):
    m_src = masked_map[rel]
    if re.search(r"\bfs::read(?:_to_string)?\s*(?:\(|::)", m_src) or re.search(
        r"\buse\s+(?:std::)?fs::read(?:_to_string)?\b", m_src
    ):
        errors.append(f"{rel} must not use unbounded `fs::read` / `fs::read_to_string`")

def extract_rust_raw_strings(clean_src: str) -> list[str]:
    out_s: list[str] = []
    i = 0
    n = len(clean_src)
    while i < n:
        if clean_src[i] == "r" and (i == 0 or not (clean_src[i - 1].isalnum() or clean_src[i - 1] == "_")):
            j = i + 1
            hashes = 0
            while j < n and clean_src[j] == "#":
                hashes += 1
                j += 1
            if hashes > 0 and j < n and clean_src[j] == '"':
                j += 1
                closing = '"' + ("#" * hashes)
                end_pos = clean_src.find(closing, j)
                if end_pos != -1:
                    out_s.append(clean_src[j:end_pos])
                    i = end_pos + len(closing)
                    continue
        i += 1
    return out_s

def strip_py_comments(py_src: str) -> str:
    out_p: list[str] = []
    i = 0
    n = len(py_src)
    while i < n:
        ch = py_src[i]
        if ch in ("'", '"'):
            q = py_src[i : i + 3] if py_src[i : i + 3] in ("'''", '"""') else ch
            out_p.append(q)
            i += len(q)
            while i < n:
                if py_src[i] == "\\" and i + 1 < n:
                    out_p.append(py_src[i : i + 2])
                    i += 2
                elif py_src[i : i + len(q)] == q:
                    out_p.append(q)
                    i += len(q)
                    break
                else:
                    out_p.append(py_src[i])
                    i += 1
            continue
        if ch == "#":
            while i < n and py_src[i] != "\n":
                i += 1
            continue
        out_p.append(ch)
        i += 1
    return "".join(out_p)

# 5. Active bounded/isolated rich-format helpers in src/fs_ops/read_rich.rs
img_fns = extract_active_root_fns(rr_masked, rr_clean, r"\bpub\s*\(\s*super\s*\)\s+fn\s+read_image_file\s*\(")
if len(img_fns) != 1 or "read_image_file_bounded(path,ext,MAX_IMAGE_BYTES)" not in re.sub(r"\s+", "", img_fns[0][0]):
    errors.append("src/fs_ops/read_rich.rs read_image_file must delegate to read_image_file_bounded(..., MAX_IMAGE_BYTES)")

img_b_fns = extract_active_root_fns(rr_masked, rr_clean, r"\bpub\s*\(\s*super\s*\)\s+fn\s+read_image_file_bounded\s*\(")
if len(img_b_fns) != 1 or ".take(max_bytes.saturating_add(1)).read_to_end(" not in re.sub(r"\s+", "", img_b_fns[0][0]):
    errors.append("src/fs_ops/read_rich.rs read_image_file_bounded must enforce `.take(max_bytes.saturating_add(1)).read_to_end(`")

pdf_fns = extract_active_root_fns(rr_masked, rr_clean, r"\bpub\s*\(\s*super\s*\)\s+fn\s+read_pdf_file\s*\(")
if len(pdf_fns) != 1:
    errors.append("src/fs_ops/read_rich.rs missing active `read_pdf_file`")
else:
    pdf_norm = re.sub(r"\s+", "", pdf_fns[0][0])
    if "safe_cli_path(path)" not in pdf_norm or "paginate_extracted_text(" not in pdf_norm:
        errors.append("src/fs_ops/read_rich.rs read_pdf_file must call safe_cli_path(path) and paginate_extracted_text(")

off_fns = extract_active_root_fns(rr_masked, rr_clean, r"\bpub\s*\(\s*super\s*\)\s+fn\s+read_office_file\s*\(")
if len(off_fns) != 1:
    errors.append("src/fs_ops/read_rich.rs missing active `read_office_file`")
else:
    off_norm = re.sub(r"\s+", "", off_fns[0][0])
    if "extract_office_text_bounded(path,ext,MAX_OFFICE_XML_BYTES)" not in off_norm or "paginate_extracted_text(" not in off_norm:
        errors.append("src/fs_ops/read_rich.rs read_office_file must call extract_office_text_bounded(..., MAX_OFFICE_XML_BYTES) and paginate_extracted_text(")

ext_fns = extract_active_root_fns(rr_masked, rr_clean, r"\bpub\s*\(\s*super\s*\)\s+fn\s+extract_office_text_bounded\s*\(")
if len(ext_fns) != 1:
    errors.append("src/fs_ops/read_rich.rs missing active `extract_office_text_bounded`")
else:
    ext_m, ext_c = ext_fns[0]
    # Verify actual Command::new(py) -> cmd.arg("-I").arg("-c").arg(py_script) chain on masked spans
    m_chain = re.search(
        r"\blet\s+mut\s+(\w+)\s*=\s*Command::new\s*\(\s*py\s*\)\s*;.*?\b\1\s*\.arg\s*\(([^)]*)\)\s*\.arg\s*\(([^)]*)\)\s*\.arg\s*\(\s*py_script\s*\)",
        ext_m,
        re.S,
    )
    if not m_chain:
        errors.append('src/fs_ops/read_rich.rs extract_office_text_bounded missing `Command::new(py)` -> `.arg("-I").arg("-c").arg(py_script)` chain')
    else:
        arg1_c = ext_c[m_chain.start(2) : m_chain.end(2)].strip()
        arg2_c = ext_c[m_chain.start(3) : m_chain.end(3)].strip()
        if arg1_c != '"-I"' or arg2_c != '"-c"':
            errors.append(
                f'src/fs_ops/read_rich.rs extract_office_text_bounded Command chain must pass `"-I"` then `"-c"` before `py_script` (got {arg1_c!r}, {arg2_c!r})'
            )

    py_scripts = extract_rust_raw_strings(ext_c)
    if len(py_scripts) != 2:
        errors.append(f"src/fs_ops/read_rich.rs extract_office_text_bounded must embed exactly 2 raw Python scripts (docx + xlsx, got {len(py_scripts)})")
    else:
        docx_py, xlsx_py = (strip_py_comments(s) for s in py_scripts)
        for label, py_body in (("docx", docx_py), ("xlsx", xlsx_py)):
            py_norm = re.sub(r"\s+", "", py_body)
            if "sys.stdout.reconfigure(encoding='utf-8',errors='replace')" not in py_norm:
                errors.append(f"src/fs_ops/read_rich.rs {label} script missing UTF-8 stdout reconfigure for Windows `-I`")
            if "defread_capped(" not in py_norm or "f.read(budget+1)" not in py_norm:
                errors.append(f"src/fs_ops/read_rich.rs {label} script missing `def read_capped` with `f.read(budget + 1)`")
            if "b'<!doctype'inlow" not in py_norm or "b'<!entity'inlow" not in py_norm:
                errors.append(f"src/fs_ops/read_rich.rs {label} script missing DTD/entity rejection in `read_capped`")
            if re.search(r"\.\s*read\b(?!\s*\(\s*budget\s*\+\s*1\s*\))", py_body):
                errors.append(f"src/fs_ops/read_rich.rs {label} script contains unbudgeted or aliased `.read` call")
        if "read_capped(z,'word/document.xml',max_bytes)" not in re.sub(r"\s+", "", docx_py):
            errors.append("src/fs_ops/read_rich.rs docx script must read `word/document.xml` via `read_capped`")
        xlsx_norm = re.sub(r"\s+", "", xlsx_py)
        if "read_capped(z,'xl/sharedStrings.xml')" not in xlsx_norm or "read_capped(z,sh)" not in xlsx_norm:
            errors.append("src/fs_ops/read_rich.rs xlsx script must read `xl/sharedStrings.xml` and sheets via `read_capped`")

# 6. Zero unsafe code across all three files
for rel, m_src in masked_map.items():
    if re.search(r"\bunsafe\b", m_src):
        errors.append(f"{rel} must not contain `unsafe`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"read.rs {locs['src/fs_ops/read.rs']}/500L + "
    f"read_rich.rs {locs['src/fs_ops/read_rich.rs']}/260L + "
    f"read_tests.rs {locs['src/fs_ops/read_tests.rs']}/400L, zero unsafe"
)
PY
)"; then
  pass "170/170: fs_read Rich-Format Split, Bounded Image/Office Reads & Python -I Isolation ($FS_READ_170_OUT)"
else
  fail "170/170: fs_read Rich-Format Split, Bounded Image/Office Reads & Python -I Isolation check failed"
fi

# 171. fs_search/fs_list Modular Split, Bounded File Reads, Symlink Skip, Glob Cap & Exact Truncation
if FS_SEARCH_171_OUT="$(python3 - <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(".")
files = {
    "src/fs_ops/search.rs": 420,
    "src/fs_ops/search_tests.rs": 620,
}

def strip_rust_comments(src: str, *, mask_strings: bool = False) -> str:
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue
        if c in ("r", "b", "c") and (
            (c == "r" and (nxt == '"' or nxt == "#"))
            or (c in ("b", "c") and nxt == "r" and i + 2 < n and src[i + 2] in ('"', "#"))
        ):
            start = i
            j = i + (2 if c in ("b", "c") else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                j += 1
                closing = '"' + ("#" * hashes)
                end_pos = src.find(closing, j)
                end = (end_pos + len(closing)) if end_pos != -1 else n
                chunk = src[start:end]
                if mask_strings:
                    out.append("".join("\n" if ch == "\n" else " " for ch in chunk))
                else:
                    out.append(chunk)
                i = end
                continue
        if c == '"' or (c in ("b", "c") and nxt == '"'):
            start = i
            j = i + (2 if c in ("b", "c") else 1)
            while j < n:
                if src[j] == "\\":
                    j += 2
                elif src[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            chunk = src[start:j]
            if mask_strings:
                out.append("".join("\n" if ch == "\n" else " " for ch in chunk))
            else:
                out.append(chunk)
            i = j
            continue
        if c == "'" or (c == "b" and nxt == "'"):
            m_ch = re.match(r"b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\])'", src[i:])
            if m_ch:
                chunk = m_ch.group(0)
                if mask_strings:
                    out.append("".join("\n" if ch == "\n" else " " for ch in chunk))
                else:
                    out.append(chunk)
                i += len(chunk)
                continue
        out.append(c)
        i += 1
    return "".join(out)

def normalize_raw_idents(src: str) -> str:
    return re.sub(r"\br#([A-Za-z_]\w*)", r"\1", src)

def eval_uint_expr(expr: str) -> int | None:
    cleaned = expr.replace("_", "").strip()
    if not re.fullmatch(r"[0-9\s*+]+", cleaned):
        return None
    total = 0
    for term in cleaned.split("+"):
        prod = 1
        for factor in term.split("*"):
            f = factor.strip()
            if not f.isdigit():
                return None
            prod *= int(f)
        total += prod
    return total

def brace_depth_at(masked_src: str, pos: int) -> int:
    return masked_src[:pos].count("{") - masked_src[:pos].count("}")

def preceding_attr_spans(masked_src: str, pos: int) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    cur = pos
    while cur > 0:
        j = cur - 1
        while j >= 0 and masked_src[j].isspace():
            j -= 1
        if j < 0 or masked_src[j] != "]":
            break
        depth = 0
        k = j
        while k >= 0:
            if masked_src[k] == "]":
                depth += 1
            elif masked_src[k] == "[":
                depth -= 1
                if depth == 0:
                    break
            k -= 1
        if depth != 0:
            break
        p = k - 1
        while p >= 0 and masked_src[p].isspace():
            p -= 1
        if p < 0 or masked_src[p] != "#":
            break
        if masked_src[p + 1 : k].strip() == "!":
            break
        spans.append((p, j + 1))
        cur = p
    spans.reverse()
    return spans

def _split_cfg_args(expr: str) -> list[str]:
    parts, buf, depth = [], [], 0
    for ch in expr:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts

def _eval_cfg(expr: str, *, disallow_test: bool) -> bool | None:
    s = expr.strip()
    if not s or s == "true":
        return True
    if s == "false":
        return False
    if s == "test":
        return False if disallow_test else True
    m = re.match(r"^(not|all|any)\s*\((.*)\)$", s, re.S)
    if not m:
        return None
    op, inner = m.group(1), m.group(2).strip()
    if op == "not":
        mi = re.match(r"^(not|all|any)\s*\((.*)\)$", inner, re.S)
        if mi:
            sub_op, sub_inner = mi.group(1), mi.group(2).strip()
            if sub_op == "not":
                return _eval_cfg(sub_inner, disallow_test=disallow_test)
            sub_args = _split_cfg_args(sub_inner)
            if sub_op == "any":
                if not sub_args:
                    return True
                return _eval_cfg(
                    "all(" + ", ".join(f"not({a})" for a in sub_args) + ")",
                    disallow_test=disallow_test,
                )
            if sub_op == "all":
                if not sub_args:
                    return False
                return _eval_cfg(
                    "any(" + ", ".join(f"not({a})" for a in sub_args) + ")",
                    disallow_test=disallow_test,
                )
        v = _eval_cfg(inner, disallow_test=disallow_test)
        return (not v) if v is not None else None
    args = _split_cfg_args(inner)
    if op == "all":
        flat_args: list[str] = []
        for a in args:
            a_s = a.strip()
            while True:
                mnn = re.match(r"^not\s*\(\s*not\s*\((.*)\)\s*\)$", a_s, re.S)
                if not mnn:
                    break
                a_s = mnn.group(1).strip()
            ma = re.match(r"^all\s*\((.*)\)$", a_s, re.S)
            if ma:
                flat_args.extend(_split_cfg_args(ma.group(1)))
                continue
            mna = re.match(r"^not\s*\(\s*any\s*\((.*)\)\s*\)$", a_s, re.S)
            if mna:
                flat_args.extend(f"not({x})" for x in _split_cfg_args(mna.group(1)))
                continue
            flat_args.append(a_s)
        args = flat_args
        if not args:
            return True
        vals = [_eval_cfg(a, disallow_test=disallow_test) for a in args]
        if any(v is False for v in vals):
            return False
        os_vals, fam_vals = set(), set()
        single_kv: dict[str, set[str]] = {}
        pos_atoms, neg_atoms = set(), set()
        has_unix = has_windows = False
        neg_unix = neg_windows = False
        unix_oses = {
            "linux", "macos", "freebsd", "openbsd", "netbsd",
            "dragonfly", "solaris", "illumos", "haiku", "redox",
            "android", "ios",
        }
        for a in args:
            a_s = a.strip()
            norm_a = re.sub(r"\s+", "", a_s)
            mn = re.match(r"^not\s*\((.*)\)$", a_s, re.S)
            if mn:
                neg_inner = mn.group(1).strip()
                neg_norm = re.sub(r"\s+", "", neg_inner)
                neg_atoms.add(neg_norm)
                if neg_inner == "unix" or re.match(r'^target_family\s*=\s*"unix"$', neg_inner):
                    neg_unix = True
                elif neg_inner == "windows" or re.match(r'^target_family\s*=\s*"windows"$', neg_inner):
                    neg_windows = True
            else:
                pos_atoms.add(norm_a)
            mo = re.match(r'^target_os\s*=\s*"([^"]+)"$', a_s)
            if mo:
                os_vals.add(mo.group(1))
                if mo.group(1) == "windows":
                    has_windows = True
                elif mo.group(1) in unix_oses:
                    has_unix = True
            mf = re.match(r'^target_family\s*=\s*"([^"]+)"$', a_s)
            if mf:
                fam_vals.add(mf.group(1))
                if mf.group(1) == "unix":
                    has_unix = True
                elif mf.group(1) == "windows":
                    has_windows = True
            mkv = re.match(
                r'^(target_arch|target_endian|target_pointer_width|target_env|target_vendor)\s*=\s*"([^"]+)"$',
                a_s,
            )
            if mkv:
                single_kv.setdefault(mkv.group(1), set()).add(mkv.group(2))
            if a_s == "unix":
                has_unix = True
            elif a_s == "windows":
                has_windows = True
        if (
            len(os_vals) > 1
            or len(fam_vals) > 1
            or (has_unix and has_windows)
            or (has_unix and neg_unix)
            or (has_windows and neg_windows)
            or bool(pos_atoms & neg_atoms)
            or any(len(vs) > 1 for vs in single_kv.values())
        ):
            return False
        return True if all(v is True for v in vals) else None
    if op == "any":
        if not args:
            return False
        vals = [_eval_cfg(a, disallow_test=disallow_test) for a in args]
        if any(v is True for v in vals):
            return True
        pos_a, neg_a = set(), set()
        for a in args:
            a_s = a.strip()
            mn = re.match(r"^not\s*\((.*)\)$", a_s, re.S)
            if mn:
                neg_a.add(re.sub(r"\s+", "", mn.group(1)))
            else:
                pos_a.add(re.sub(r"\s+", "", a_s))
        if pos_a & neg_a:
            return True
        if all(v is False for v in vals):
            return False
        return None
    return None

def _cfg_clause_disables(clause: str, *, disallow_test: bool) -> bool:
    c = clause.strip()
    if re.match(r"^cfg\s*\(", c):
        so, sc = c.find("("), c.rfind(")")
        if so != -1 and sc > so:
            return _eval_cfg(c[so + 1 : sc], disallow_test=disallow_test) is False
    elif re.match(r"^cfg_attr\s*\(", c):
        so, sc = c.find("("), c.rfind(")")
        if so != -1 and sc > so:
            parts = _split_cfg_args(c[so + 1 : sc])
            if len(parts) >= 2:
                cond_val = _eval_cfg(parts[0], disallow_test=disallow_test)
                if cond_val is not False:
                    for sub in parts[1:]:
                        if _cfg_clause_disables(sub, disallow_test=disallow_test):
                            return True
    return False

def _single_attr_disables(masked_attr: str, clean_attr: str, *, disallow_test: bool) -> bool:
    if re.match(r"^#\s*!?\s*\[\s*(?:cfg|cfg_attr)\s*\(", masked_attr):
        b_open = clean_attr.find("[")
        b_close = clean_attr.rfind("]")
        if b_open != -1 and b_close > b_open:
            return _cfg_clause_disables(clean_attr[b_open + 1 : b_close], disallow_test=disallow_test)
    return False

def has_disabling_attrs(masked_src: str, clean_src: str, pos: int, *, disallow_test: bool) -> bool:
    for s, e in preceding_attr_spans(masked_src, pos):
        if _single_attr_disables(masked_src[s:e], clean_src[s:e], disallow_test=disallow_test):
            return True
    return False

def has_disabling_inner_cfg(masked_src: str, clean_src: str, *, disallow_test: bool) -> bool:
    for m in re.finditer(r"#\s*!\s*\[", masked_src):
        if brace_depth_at(masked_src, m.start()) != 0:
            continue
        depth = 0
        k = m.end() - 1
        while k < len(masked_src):
            if masked_src[k] == "[":
                depth += 1
            elif masked_src[k] == "]":
                depth -= 1
                if depth == 0:
                    if _single_attr_disables(
                        masked_src[m.start() : k + 1],
                        clean_src[m.start() : k + 1],
                        disallow_test=disallow_test,
                    ):
                        return True
                    break
            k += 1
    return False

def extract_active_root_fns(
    masked_src: str, clean_src: str, fn_sig_re: str
) -> list[tuple[str, str, int, int]]:
    out: list[tuple[str, str, int, int]] = []
    qual_re = r"(?:pub(?:\s*\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?"
    full_re = qual_re + fn_sig_re
    for m in re.finditer(full_re, masked_src):
        if brace_depth_at(masked_src, m.start()) != 0:
            continue
        if has_disabling_attrs(masked_src, clean_src, m.start(), disallow_test=True):
            continue
        b_open = masked_src.find("{", m.end())
        if b_open == -1:
            continue
        depth = 0
        k = b_open
        while k < len(masked_src):
            if masked_src[k] == "{":
                depth += 1
            elif masked_src[k] == "}":
                depth -= 1
                if depth == 0:
                    out.append((masked_src[b_open : k + 1], clean_src[b_open : k + 1], b_open, k + 1))
                    break
            k += 1
    return out

errors: list[str] = []
locs: dict[str, int] = {}
clean_map: dict[str, str] = {}
masked_map: dict[str, str] = {}

for rel, max_lines in files.items():
    p = root / rel
    if not p.is_file():
        errors.append(f"missing required split file: {rel}")
        continue
    raw = p.read_text(encoding="utf-8")
    loc = len(raw.splitlines())
    locs[rel] = loc
    if loc > max_lines:
        errors.append(f"{rel} exceeds {max_lines} LOC ceiling (got {loc})")
    clean_map[rel] = strip_rust_comments(raw, mask_strings=False)
    masked_map[rel] = strip_rust_comments(raw, mask_strings=True)

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

s_clean, s_masked = clean_map["src/fs_ops/search.rs"], masked_map["src/fs_ops/search.rs"]

# 1. No disabling inner #![cfg(...)] on search.rs
if has_disabling_inner_cfg(s_masked, s_clean, disallow_test=True):
    errors.append("src/fs_ops/search.rs must not contain a disabling inner #![cfg(...)] attribute")

# 2. Root-level #[cfg(test)] #[path = "search_tests.rs"] mod tests; + no inline mod tests {
found_tests_mod = False
for m in re.finditer(r"\bmod\s+tests\s*;", s_masked):
    if brace_depth_at(s_masked, m.start()) != 0:
        continue
    if has_disabling_attrs(s_masked, s_clean, m.start(), disallow_test=False):
        continue
    attrs_clean = [s_clean[s:e] for s, e in preceding_attr_spans(s_masked, m.start())]
    if any(re.search(r'\bpath\s*=\s*"search_tests\.rs"', a) for a in attrs_clean) and any(
        re.search(r"\bcfg\s*\(\s*test\s*\)", a) for a in attrs_clean
    ):
        found_tests_mod = True
        break
if not found_tests_mod:
    errors.append('src/fs_ops/search.rs missing root-level `#[cfg(test)] #[path = "search_tests.rs"] mod tests;`')

if re.search(r"\bmod\s+tests\s*\{", s_masked):
    errors.append("src/fs_ops/search.rs must not contain inline `mod tests {` after extraction")

# 3. Constant upper bounds (MAX_SEARCH_FILE_BYTES <= 16 MiB, MAX_GLOB_LEN <= 4096, MAX_GLOB_REGEX_BYTES <= 8 MiB)
for cname, max_val in (
    ("MAX_SEARCH_FILE_BYTES", 16 * 1024 * 1024),
    ("MAX_GLOB_LEN", 4096),
    ("MAX_GLOB_REGEX_BYTES", 8 * 1024 * 1024),
):
    mc = re.search(rf"\bconst\s+{cname}\s*:\s*(?:u64|usize)\s*=\s*([^;]+);", s_masked)
    if not mc:
        errors.append(f"src/fs_ops/search.rs missing `const {cname}`")
    else:
        val = eval_uint_expr(mc.group(1))
        if val is None or val <= 0 or val > max_val:
            errors.append(f"src/fs_ops/search.rs `const {cname}` out of bounds (got {val!r}, max {max_val})")

# 4. Active read_search_file_bounded enforcing O_NOFOLLOW/O_NONBLOCK, is_file(), .take(max_bytes.saturating_add(1)).read_to_end(...), cap & NUL check
rsf_fns = extract_active_root_fns(s_masked, s_clean, r"\bfn\s+read_search_file_bounded\s*\(")
rsf_span: tuple[int, int] | None = None
if len(rsf_fns) != 1:
    errors.append("src/fs_ops/search.rs missing active root-level `fn read_search_file_bounded(`")
else:
    rsf_m, _, rsf_s, rsf_e = rsf_fns[0]
    rsf_span = (rsf_s, rsf_e)
    if re.search(r"\bif\s+false\s*\{", rsf_m):
        errors.append("src/fs_ops/search.rs read_search_file_bounded must not contain dead `if false {`")
    rsf_norm = re.sub(r"\s+", "", rsf_m)
    for needle, desc in [
        ("opts.custom_flags(UNIX_NOFOLLOW_FLAGS)", "Unix `O_NOFOLLOW | O_NONBLOCK` custom_flags"),
        ("!file.metadata().ok()?.is_file()", "post-open `is_file()` regular-file check"),
        (".take(max_bytes.saturating_add(1)).read_to_end(", "`.take(max_bytes.saturating_add(1)).read_to_end(`"),
        ("bytes.len()asu64>max_bytes", "post-read `bytes.len() as u64 > max_bytes` cap"),
        (".contains(&0)", "NUL-byte binary check `.contains(&0)`"),
    ]:
        if needle not in rsf_norm:
            errors.append(f"src/fs_ops/search.rs read_search_file_bounded missing {desc}")

# 5. Zero unbounded fs::read / read_to_string / aliased/braced/glob imports / File::open outside read_search_file_bounded
s_masked_ident = normalize_raw_idents(s_masked)
fs_aliases = {"fs"}
for mu in re.finditer(r"\buse\s+([^;]+);", s_masked_ident, re.S):
    stmt = mu.group(1)
    if re.search(r"\b(?:std::|tokio::)?fs\b", stmt):
        if re.search(r"\bread(?:_to_string)?\b", stmt) or "*" in stmt:
            errors.append("src/fs_ops/search.rs must not import `fs::read`, `fs::read_to_string`, or `fs::*`")
        for ma in re.finditer(r"\b(?:std::|tokio::)?fs\s+as\s+(\w+)", stmt):
            fs_aliases.add(ma.group(1))
    if re.search(r"\b(?:std::|tokio::)?io\b", stmt) and (
        re.search(r"\bread_to_string\b", stmt) or "*" in stmt
    ):
        errors.append("src/fs_ops/search.rs must not import `io::read_to_string` or `io::*`")

alias_alt = "|".join(re.escape(a) for a in sorted(fs_aliases))
if re.search(rf"\b(?:{alias_alt})::read(?:_to_string)?\s*(?:\(|::)", s_masked_ident) or re.search(
    r"\bio::read_to_string\s*(?:\(|::)", s_masked_ident
):
    errors.append("src/fs_ops/search.rs must not call unbounded `fs::read` / `fs::read_to_string` / `io::read_to_string`")

outside_rsf = normalize_raw_idents(
    (s_masked[: rsf_span[0]] + " " + s_masked[rsf_span[1] :])
    if rsf_span
    else s_masked
)
if re.search(r"\b(?:File::open|OpenOptions::new)\s*(?:\(|::)|\.\s*read_to_(?:end|string)\s*\(", outside_rsf):
    errors.append("src/fs_ops/search.rs must not open/read files directly outside `read_search_file_bounded`")

# 6. Active glob_to_regex enforcing MAX_GLOB_LEN and RegexBuilder size_limit + build
glob_fns = extract_active_root_fns(s_masked, s_clean, r"\bfn\s+glob_to_regex\s*\(")
if len(glob_fns) != 1:
    errors.append("src/fs_ops/search.rs missing active root-level `fn glob_to_regex(`")
else:
    if re.search(r"\bif\s+false\s*\{", glob_fns[0][0]):
        errors.append("src/fs_ops/search.rs glob_to_regex must not contain dead `if false {`")
    glob_norm = re.sub(r"\s+", "", glob_fns[0][0])
    if "glob.len()>MAX_GLOB_LEN" not in glob_norm:
        errors.append("src/fs_ops/search.rs glob_to_regex missing `glob.len() > MAX_GLOB_LEN` length cap")
    if "RegexBuilder::new(&re).size_limit(MAX_GLOB_REGEX_BYTES).build(" not in glob_norm:
        errors.append("src/fs_ops/search.rs glob_to_regex missing `RegexBuilder::new(&re).size_limit(MAX_GLOB_REGEX_BYTES).build(`")

# 7. Active fs_search enforcing symlink skip, path scope, and bounded file reads
search_fns = extract_active_root_fns(s_masked, s_clean, r"\bfn\s+fs_search\s*\(")
if len(search_fns) != 1:
    errors.append("src/fs_ops/search.rs missing active root-level `pub async fn fs_search(`")
else:
    if re.search(r"\bif\s+false\s*\{", search_fns[0][0]):
        errors.append("src/fs_ops/search.rs fs_search must not contain dead `if false {`")
    sf_norm = re.sub(r"\s+", "", search_fns[0][0])
    for needle, desc in [
        ("!ft.is_file()||ft.is_symlink()", "`!ft.is_file() || ft.is_symlink()` symlink skip"),
        ("crate::policy::check_path_scope(", "`crate::policy::check_path_scope(`"),
        ("read_search_file_bounded(p,MAX_SEARCH_FILE_BYTES)", "`read_search_file_bounded(p, MAX_SEARCH_FILE_BYTES)`"),
    ]:
        if needle not in sf_norm:
            errors.append(f"src/fs_ops/search.rs fs_search missing {desc}")

# 8. Active list_dir_recursive and fs_list exact truncation tracking + path scope
rec_fns = extract_active_root_fns(s_masked, s_clean, r"\bfn\s+list_dir_recursive\s*\(")
if len(rec_fns) != 1:
    errors.append("src/fs_ops/search.rs missing active root-level `fn list_dir_recursive(`")
else:
    if re.search(r"\bif\s+false\s*\{", rec_fns[0][0]):
        errors.append("src/fs_ops/search.rs list_dir_recursive must not contain dead `if false {`")
    rec_norm = re.sub(r"\s+", "", rec_fns[0][0])
    if "ifstate.out.len()>=state.max_items{state.truncated=true;return;}" not in rec_norm:
        errors.append("src/fs_ops/search.rs list_dir_recursive missing exact-boundary `state.truncated = true` guard")
    if "crate::policy::check_path_scope(" not in rec_norm:
        errors.append("src/fs_ops/search.rs list_dir_recursive missing `crate::policy::check_path_scope(`")

list_fns = extract_active_root_fns(s_masked, s_clean, r"\bfn\s+fs_list\s*\(")
if len(list_fns) != 1:
    errors.append("src/fs_ops/search.rs missing active root-level `pub async fn fs_list(`")
else:
    if re.search(r"\bif\s+false\s*\{", list_fns[0][0]):
        errors.append("src/fs_ops/search.rs fs_list must not contain dead `if false {`")
    lf_norm = re.sub(r"\s+", "", list_fns[0][0])
    lf_clean_norm = re.sub(r"\s+", "", list_fns[0][1])
    if '"truncated":state.truncated' not in lf_clean_norm:
        errors.append('src/fs_ops/search.rs fs_list must bind `"truncated": state.truncated`')
    if re.search(r"(?:state\.)?out\.len\(\)>=(?:state\.)?max_items", lf_norm):
        errors.append("src/fs_ops/search.rs fs_list must not compute `truncated` via `out.len() >= max_items`")
    if "crate::policy::check_path_scope(" not in lf_norm:
        errors.append("src/fs_ops/search.rs fs_list missing `crate::policy::check_path_scope(`")

# 9. Zero unsafe code across both files
for rel, m_src in masked_map.items():
    if re.search(r"\bunsafe\b", normalize_raw_idents(m_src)):
        errors.append(f"{rel} must not contain `unsafe`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(
    f"search.rs {locs['src/fs_ops/search.rs']}/420L + "
    f"search_tests.rs {locs['src/fs_ops/search_tests.rs']}/620L, zero unsafe"
)
PY
)"; then
  pass "171/171: fs_search/fs_list Split, Bounded Reads, Symlink Skip, Glob Cap & Exact Truncation ($FS_SEARCH_171_OUT)"
else
  fail "171/171: fs_search/fs_list Split, Bounded Reads, Symlink Skip, Glob Cap & Exact Truncation check failed"
fi

# -----------------------------------------------------------------------------
# 172. fs_edit Fail-Closed Bounded I/O, Windows Release Compile Gate & Cross-Target CI (Slice 172)
# -----------------------------------------------------------------------------
if FS_EDIT_WIN_172_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []

def strip_rust_comments_and_strings(src: str) -> str:
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        if c == "r" and i + 1 < n and src[i + 1] in ('"', "#"):
            j = i + 1
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                j += 1
                end_tok = '"' + ("#" * hashes)
                end = src.find(end_tok, j)
                if end == -1:
                    break
                out.append('""')
                i = end + len(end_tok)
                continue
        if c == '"':
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                i += 1
            out.append('""')
            continue
        out.append(c)
        i += 1
    return "".join(out)

def normalize_raw_idents(s: str) -> str:
    return re.sub(r"\br#([A-Za-z_][A-Za-z0-9_]*)", r"\1", s)

def extract_fn_body(src: str, fn_name: str):
    m = re.search(rf"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+{fn_name}\b", src)
    if not m:
        return None
    brace = src.find("{", m.end())
    if brace == -1:
        return None
    depth = 0
    for idx in range(brace, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[brace : idx + 1]
    return None

# 1. src/guard.rs must gate normalize_windows_path under #[cfg(any(not(windows), test))]
guard_src = pathlib.Path("src/guard.rs").read_text(encoding="utf-8")
guard_clean = normalize_raw_idents(strip_rust_comments_and_strings(guard_src))
if not re.search(
    r"#\[\s*cfg\s*\(\s*any\s*\(\s*(?:not\s*\(\s*windows\s*\)\s*,\s*test|test\s*,\s*not\s*\(\s*windows\s*\))\s*\)\s*\)\s*\]\s*pub\s*\(\s*crate\s*\)\s*use\s+paths::normalize_windows_path\s*;",
    guard_clean,
):
    errors.append("src/guard.rs must gate `pub(crate) use paths::normalize_windows_path;` with `#[cfg(any(not(windows), test))]`")

# 2. src/fs_ops/edit.rs fail-closed read_edit_file_bounded invariants
edit_path = pathlib.Path("src/fs_ops/edit.rs")
edit_raw = edit_path.read_text(encoding="utf-8")
edit_clean = normalize_raw_idents(strip_rust_comments_and_strings(edit_raw))
edit_loc = len(edit_raw.splitlines())
if edit_loc > 340:
    errors.append(f"src/fs_ops/edit.rs is {edit_loc} LOC (limit <= 340)")

for plat_cfg, expected_flags in (
    ('target_os = "macos"', "0x0100 | 0x0100_0000 | 0x0004"),
    ('all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86"))', "0x20000 | 0x80000 | 0x0800"),
    ('all(target_os = "linux", target_arch = "aarch64")', "0x8000 | 0x80000 | 0x0800"),
):
    if plat_cfg not in edit_raw or expected_flags not in edit_raw:
        errors.append(f"src/fs_ops/edit.rs missing UNIX_NOFOLLOW_FLAGS definition for {plat_cfg}")

if "compile_error!" not in edit_clean:
    errors.append("src/fs_ops/edit.rs must guard unsupported Unix targets with `compile_error!`")

if not re.search(
    r"\bconst\s+MAX_EDIT_FILE_BYTES\s*:\s*u64\s*=\s*(?:16\s*\*\s*1024\s*\*\s*1024|16_777_216|16777216)\s*;",
    edit_clean,
):
    errors.append("src/fs_ops/edit.rs must pin `const MAX_EDIT_FILE_BYTES: u64 = 16 * 1024 * 1024;`")

for alias_pat, desc in (
    (r"\buse\s+(?:std::)?fs\s+as\b", "`use std::fs as ...` aliasing"),
    (r"\buse\s+(?:std::)?fs::\{[^}]*\bas\b", "`use std::fs::{... as ...}` aliasing"),
    (r"\buse\s+(?:std::)?fs::(?:read_to_string|read|metadata|File|OpenOptions)\b", "direct `std::fs::*` helper import"),
    (r"\btokio::fs\b", "`tokio::fs` bypass"),
):
    if re.search(alias_pat, edit_clean):
        errors.append(f"src/fs_ops/edit.rs contains forbidden {desc}")

rb_body = extract_fn_body(edit_clean, "read_edit_file_bounded")
if not rb_body:
    errors.append("src/fs_ops/edit.rs missing `fn read_edit_file_bounded`")
else:
    rb_norm = re.sub(r"\s+", "", rb_body)
    for needle, desc in (
        ("OpenOptions::new()", "OpenOptions::new()"),
        ("custom_flags(UNIX_NOFOLLOW_FLAGS)", "custom_flags(UNIX_NOFOLLOW_FLAGS)"),
        ("!meta.is_file()", "!meta.is_file() regular-file check"),
        ("meta.len()>max_bytes", "meta.len() > max_bytes pre-check"),
        (".take(max_bytes.saturating_add(1))", ".take(max_bytes.saturating_add(1))"),
        (".read_to_end(&mutbytes)", ".read_to_end(&mut bytes)"),
        ("(bytes.len()asu64)>max_bytes", "post-read > max_bytes rejection"),
        ("String::from_utf8(bytes)", "String::from_utf8(bytes)"),
    ):
        if needle not in rb_norm:
            errors.append(f"read_edit_file_bounded missing `{desc}`")

fs_edit_body = extract_fn_body(edit_clean, "fs_edit")
if not fs_edit_body:
    errors.append("src/fs_ops/edit.rs missing `fn fs_edit`")
else:
    fe_norm = re.sub(r"\s+", "", fs_edit_body)
    if "read_edit_file_bounded(&p,MAX_EDIT_FILE_BYTES)" not in fe_norm:
        errors.append("fs_edit must load files via `read_edit_file_bounded(&p, MAX_EDIT_FILE_BYTES)`")
    if re.search(r"\b(?:const|let)\s+MAX_EDIT_FILE_BYTES\b", fs_edit_body):
        errors.append("fs_edit must not shadow `MAX_EDIT_FILE_BYTES`")
    for banned_pat, desc in (
        (r"\bfs::read_to_string\b|::read_to_string\s*\(|\bread_to_string\s*\(", "raw read_to_string in fs_edit"),
        (r"\bfs::read\b|::read\s*\(", "raw fs::read in fs_edit"),
        (r"\bfs::metadata\b|::metadata\s*\(", "TOCTOU fs::metadata in fs_edit"),
        (r"\bFile::open\b|::open\s*\(", "raw File::open in fs_edit"),
        (r"\bOpenOptions::new\b|\bOpenOptions\b", "raw OpenOptions in fs_edit"),
    ):
        if re.search(banned_pat, fs_edit_body):
            errors.append(f"fs_edit contains forbidden `{desc}`")

# 3. Non-ignored TDD tests in src/fs_ops/edit_tests.rs
tests_raw = pathlib.Path("src/fs_ops/edit_tests.rs").read_text(encoding="utf-8")
tests_clean = normalize_raw_idents(strip_rust_comments_and_strings(tests_raw))
for test_fn, attr_needle in (
    ("fs_edit_rejects_unix_fifo_without_blocking", "#[tokio::test]"),
    ("read_edit_file_bounded_enforces_exact_size_utf8_and_non_regular_rejection", "#[test]"),
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", tests_clean)
    attrs = m.group(1) if m else ""
    if not m or attr_needle not in attrs or re.search(r"#\[\s*ignore\b", attrs):
        errors.append(f"src/fs_ops/edit_tests.rs missing non-ignored `{attr_needle}` for `{test_fn}`")

# 4. .github/workflows/ci.yml must structurally enforce Windows release target check (-D warnings) in rust-lint
ci_raw = pathlib.Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
def strip_yaml_comments(text: str) -> str:
    cleaned = []
    for line in text.splitlines():
        in_sq = in_dq = False
        cut = len(line)
        for idx, ch in enumerate(line):
            if ch == "'" and not in_dq:
                in_sq = not in_sq
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
            elif ch == "#" and not in_sq and not in_dq and (idx == 0 or line[idx - 1].isspace()):
                cut = idx
                break
        cleaned.append(line[:cut].rstrip())
    return "\n".join(cleaned)

ci_active = strip_yaml_comments(ci_raw)
try:
    import yaml  # type: ignore
    wf = yaml.safe_load(ci_raw) or {}
    job = (wf.get("jobs") or {}).get("rust-lint")
    if not isinstance(job, dict):
        errors.append(".github/workflows/ci.yml missing `jobs.rust-lint`")
    else:
        if job.get("continue-on-error") is True:
            errors.append(".github/workflows/ci.yml `rust-lint` job must not set `continue-on-error: true`")
        job_env = job.get("env") or {}
        steps = job.get("steps") or []
        has_win_target = False
        has_win_check = False
        for step in steps:
            if not isinstance(step, dict):
                continue
            with_cfg = step.get("with") or {}
            targets_val = str(with_cfg.get("targets") or "")
            if "x86_64-pc-windows-gnu" in targets_val.split() or "x86_64-pc-windows-gnu" in targets_val.replace(",", " ").split():
                if step.get("continue-on-error") is not True:
                    has_win_target = True
            run_cmd = str(step.get("run") or "")
            if re.search(r"cargo\s+check\s+--release\s+--locked\s+--target\s+x86_64-pc-windows-gnu\b", run_cmd):
                if step.get("continue-on-error") is True:
                    errors.append(".github/workflows/ci.yml Windows release check step must not set `continue-on-error: true`")
                if re.search(r"\|\|\s*(?:true|:)\b|\bset\s+\+e\b", run_cmd):
                    errors.append(".github/workflows/ci.yml Windows release check must not swallow errors (`|| true` / `set +e`)")
                step_env = step.get("env") or {}
                rustflags = str(step_env.get("RUSTFLAGS") or job_env.get("RUSTFLAGS") or "")
                inline_rf = re.search(r'RUSTFLAGS\s*=\s*["\']?-D\s+warnings["\']?', run_cmd)
                if "-D warnings" not in rustflags and not inline_rf:
                    errors.append('.github/workflows/ci.yml Windows release check step must set `RUSTFLAGS: "-D warnings"`')
                has_win_check = True
        if not has_win_target:
            errors.append(".github/workflows/ci.yml `rust-lint` must install `targets: x86_64-pc-windows-gnu`")
        if not has_win_check:
            errors.append(".github/workflows/ci.yml `rust-lint` must run `cargo check --release --locked --target x86_64-pc-windows-gnu`")
except ImportError:
    m_job = re.search(r"(?ms)^  rust-lint:\n(.*?)(?=^  [A-Za-z0-9_-]+:|\Z)", ci_active)
    if not m_job:
        errors.append(".github/workflows/ci.yml missing `jobs.rust-lint`")
    else:
        job_txt = m_job.group(1)
        if re.search(r"continue-on-error\s*:\s*true\b", job_txt, re.I):
            errors.append(".github/workflows/ci.yml `rust-lint` must not set `continue-on-error: true`")
        if not re.search(r"(?m)^\s+targets\s*:\s*[^\n]*\bx86_64-pc-windows-gnu\b", job_txt):
            errors.append(".github/workflows/ci.yml `rust-lint` must install `targets: x86_64-pc-windows-gnu`")
        step_blocks = re.split(r"(?m)^      - ", job_txt)[1:]
        win_step = next(
            (b for b in step_blocks if re.search(r"cargo\s+check\s+--release\s+--locked\s+--target\s+x86_64-pc-windows-gnu\b", b)),
            None,
        )
        if not win_step:
            errors.append(".github/workflows/ci.yml `rust-lint` must run `cargo check --release --locked --target x86_64-pc-windows-gnu`")
        else:
            if re.search(r"\|\|\s*(?:true|:)\b|\bset\s+\+e\b", win_step):
                errors.append(".github/workflows/ci.yml Windows release check must not swallow errors (`|| true` / `set +e`)")
            if not re.search(r'RUSTFLAGS\s*[:=]\s*["\']?-D\s+warnings["\']?', win_step):
                errors.append('.github/workflows/ci.yml Windows release check step must set `RUSTFLAGS: "-D warnings"`')

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"edit.rs {edit_loc}/340L bounded O_NOFOLLOW I/O + guard.rs Windows cfg gate + ci.yml Windows -D warnings check verified")
PY
)"; then
  pass "172/172: fs_edit Fail-Closed Bounded I/O, Windows Release Compile Gate & Cross-Target CI ($FS_EDIT_WIN_172_OUT)"
else
  fail "172/172: fs_edit Fail-Closed Bounded I/O, Windows Release Compile Gate & Cross-Target CI check failed"
fi

# 173. Fail-Closed fs_write (append O_NOFOLLOW/O_NONBLOCK + Windows symlink guard, atomic_write, EXDEV move guard)
if FS_WRITE_173_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []

def strip_rust_comments_and_strings(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and nxt == "*":
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1; i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1; i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        if c == "b" and nxt == "r" and i + 2 < n and src[i + 2] in ('#', '"'):
            j = i + 2
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1; j += 1
            if j < n and src[j] == '"':
                j += 1
                end_tok = '"' + ("#" * hashes)
                end_pos = src.find(end_tok, j)
                if end_pos == -1:
                    break
                out.append('""')
                i = end_pos + len(end_tok)
                continue
        if c == "r" and nxt in ('#', '"'):
            j = i + 1
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1; j += 1
            if j < n and src[j] == '"':
                j += 1
                end_tok = '"' + ("#" * hashes)
                end_pos = src.find(end_tok, j)
                if end_pos == -1:
                    break
                out.append('""')
                i = end_pos + len(end_tok)
                continue
        # Handle Rust char/byte-char literals ('a', '\n', '\'', '"', '\x7f', '\u{...}') without touching lifetimes ('a)
        if c == "'" and i + 1 < n:
            if src[i + 1] == "\\" and i + 2 < n:
                j = i + 3
                while j < n and src[j] not in ("'", "\n"):
                    j += 1
                if j < n and src[j] == "'":
                    out.append("''")
                    i = j + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "\n":
                out.append("''")
                i += 3
                continue
        if c == '"':
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2; continue
                if src[i] == '"':
                    i += 1; break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append('""')
            continue
        out.append(c)
        i += 1
    return "".join(out)

def normalize_raw_idents(src: str) -> str:
    return re.sub(r"\br#([A-Za-z_][A-Za-z0-9_]*)", r"\1", src)

def strip_cfg_test_mods(src: str) -> str:
    out, pos = [], 0
    pat = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{")
    for m in pat.finditer(src):
        if m.start() < pos:
            continue
        out.append(src[pos : m.start()])
        depth, idx = 0, m.end() - 1
        while idx < len(src):
            if src[idx] == "{":
                depth += 1
            elif src[idx] == "}":
                depth -= 1
                if depth == 0:
                    idx += 1
                    break
            idx += 1
        pos = idx
    out.append(src[pos:])
    return "".join(out)

def extract_fn_body(src: str, fn_name: str) -> str:
    m = re.search(rf"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+{fn_name}\b[^{{]*\{{", src)
    if not m:
        return ""
    start = m.end() - 1
    depth = 0
    for idx in range(start, len(src)):
        if src[idx] == "{":
            depth += 1
        elif src[idx] == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    return ""

# 1. src/fs_ops/edit.rs exports pub(super|crate) const UNIX_NOFOLLOW_FLAGS across all 3 platforms
edit_raw = pathlib.Path("src/fs_ops/edit.rs").read_text(encoding="utf-8")
edit_clean = normalize_raw_idents(strip_rust_comments_and_strings(edit_raw))
pub_flags_count = len(re.findall(r"\bpub\s*\(\s*(?:super|crate)\s*\)\s+const\s+UNIX_NOFOLLOW_FLAGS\s*:\s*i32\b", edit_clean))
if pub_flags_count != 3:
    errors.append(f"src/fs_ops/edit.rs must define 3 `pub(super|crate) const UNIX_NOFOLLOW_FLAGS: i32` constants (found {pub_flags_count})")

# 2. src/fs_ops/mod.rs fail-closed invariants
mod_raw = pathlib.Path("src/fs_ops/mod.rs").read_text(encoding="utf-8")
mod_clean = normalize_raw_idents(strip_rust_comments_and_strings(mod_raw))
mod_prod = strip_cfg_test_mods(mod_clean)

for alias_pat, desc in (
    (r"\buse\s+(?:std::)?fs\s+as\b", "`use std::fs as ...` aliasing"),
    (r"\buse\s+std::\{[^}]*\bfs\s+as\b", "`use std::{..., fs as ...}` aliasing"),
    (r"\buse\s+(?:std::)?fs::\{[^}]*\bas\b", "`use std::fs::{... as ...}` aliasing"),
    (r"\buse\s+(?:std::)?fs::[A-Za-z_][A-Za-z0-9_]*\s+as\b", "`use std::fs::X as Y` aliasing"),
    (r"\buse\s+(?:std::)?fs::(?:metadata|OpenOptions|File|write|copy)\b", "direct `std::fs::*` helper import"),
    (r"\btokio::fs\b", "`tokio::fs` bypass"),
):
    if re.search(alias_pat, mod_prod):
        errors.append(f"src/fs_ops/mod.rs contains forbidden {desc}")

aw_body = extract_fn_body(mod_prod, "atomic_write")
if not aw_body:
    errors.append("src/fs_ops/mod.rs missing `fn atomic_write`")
else:
    aw_norm = re.sub(r"\s+", "", aw_body)
    if "fs::symlink_metadata(path)" not in aw_norm and "path.symlink_metadata()" not in aw_norm:
        errors.append("atomic_write must inspect target via `symlink_metadata`")
    if "meta.file_type().is_symlink()||!meta.is_file()" not in aw_norm:
        errors.append("atomic_write must reject symlinks and non-regular files")
    if re.search(r"\.\s*metadata\s*\(|\bmetadata\s*\(", aw_body):
        errors.append("atomic_write must not call symlink-following `metadata(...)`")

af_body = extract_fn_body(mod_prod, "append_file_safe")
if not af_body:
    errors.append("src/fs_ops/mod.rs missing `fn append_file_safe`")
else:
    af_norm = re.sub(r"\s+", "", af_body)
    for needle, desc in (
        ("#[cfg(not(unix))]", "#[cfg(not(unix))] Windows symlink pre-check"),
        ("fs::symlink_metadata(path)", "non-Unix fs::symlink_metadata(path)"),
        ("meta.file_type().is_symlink()||!meta.is_file()", "non-Unix symlink/non-regular rejection"),
        ("OpenOptions::new()", "OpenOptions::new()"),
        (".create(true)", ".create(true)"),
        (".append(true)", ".append(true)"),
        ("custom_flags(edit::UNIX_NOFOLLOW_FLAGS)", "custom_flags(edit::UNIX_NOFOLLOW_FLAGS)"),
        ("!meta.is_file()", "!meta.is_file() post-open regular-file check"),
        (".write_all(bytes)", ".write_all(bytes)"),
        (".sync_all()", ".sync_all()"),
    ):
        if needle not in af_norm:
            errors.append(f"append_file_safe missing `{desc}`")

mv_body = extract_fn_body(mod_prod, "move_cross_device_safe")
if not mv_body:
    errors.append("src/fs_ops/mod.rs missing `fn move_cross_device_safe`")
else:
    mv_norm = re.sub(r"\s+", "", mv_body)
    for needle, desc in (
        ("path.symlink_metadata()", "source path.symlink_metadata()"),
        ("src_meta.file_type().is_symlink()||!src_meta.is_file()", "EXDEV source symlink/non-regular check"),
        ("dest.symlink_metadata()", "destination dest.symlink_metadata()"),
        ("dest_meta.file_type().is_symlink()||!dest_meta.is_file()", "EXDEV destination symlink/non-regular check"),
    ):
        if needle not in mv_norm:
            errors.append(f"move_cross_device_safe missing `{desc}`")
    if re.search(r"\.\s*metadata\s*\(|\bmetadata\s*\(", mv_body):
        errors.append("move_cross_device_safe must not call symlink-following `metadata(...)`")

fw_body = extract_fn_body(mod_prod, "fs_write")
if not fw_body:
    errors.append("src/fs_ops/mod.rs missing `fn fs_write`")
else:
    fw_norm = re.sub(r"\s+", "", fw_body)
    if "append_file_safe(&path,content.as_bytes())" not in fw_norm:
        errors.append("fs_write append arm must delegate to `append_file_safe(&path, content.as_bytes())`")
    if "move_cross_device_safe(&path,&dest)" not in fw_norm:
        errors.append("fs_write cross-device move fallback must delegate to `move_cross_device_safe(&path, &dest)`")
    for banned_pat, desc in (
        (r"\bOpenOptions\b", "raw OpenOptions in fs_write"),
        (r"\bFile::(?:open|create|options)\b", "raw File::open/create/options in fs_write"),
        (r"\b(?:fs::)?(?:write|copy)\s*\(", "raw fs::write/copy in fs_write"),
    ):
        if re.search(banned_pat, fw_body):
            errors.append(f"fs_write contains forbidden `{desc}`")

# 3. Non-ignored TDD tests in src/fs_ops/mod.rs
for test_fn in (
    "fs_write_append_rejects_unix_fifo_and_symlink_without_blocking",
    "atomic_write_rejects_non_regular_files_and_symlinks",
    "fs_write_append_creates_and_appends_regular_file",
    "move_cross_device_safe_rejects_symlinks_and_non_regular_files_and_moves_regular_file",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", mod_clean)
    attrs = m.group(1) if m else ""
    if not m or "#[tokio::test]" not in attrs or re.search(r"#\[\s*(?:ignore\b|cfg_attr\([^]]*\bignore\b)", attrs):
        errors.append(f"src/fs_ops/mod.rs missing non-ignored `#[tokio::test]` for `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("append_file_safe O_NOFOLLOW/O_NONBLOCK+Win + atomic_write + move_cross_device_safe + 4 TDD tests verified")
PY
)"; then
  pass "173/173: Fail-Closed fs_write (append O_NOFOLLOW/O_NONBLOCK, atomic_write & EXDEV Move Guard) ($FS_WRITE_173_OUT)"
else
  fail "173/173: Fail-Closed fs_write (append O_NOFOLLOW/O_NONBLOCK, atomic_write & EXDEV Move Guard) check failed"
fi

# 174. Fail-Closed fs_read: Non-Blocking Regular-File Guard for Plain, Image, PDF & Office Reads
if FS_READ_174_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []

def strip_rust_comments_and_strings(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1; i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1; i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        if c == "b" and i + 1 < n and src[i + 1] == '"':
            i += 2
            while i < n:
                if src[i] == "\\":
                    i += 2; continue
                if src[i] == '"':
                    i += 1; break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append('b""')
            continue
        if (c == "r" or (c == "b" and i + 1 < n and src[i + 1] == "r")) and (
            i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")
        ):
            j = i + (2 if c == "b" else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1; j += 1
            if j < n and src[j] == '"':
                j += 1
                end_tok = '"' + "#" * hashes
                k = src.find(end_tok, j)
                if k == -1:
                    break
                out.append("\n" * src[j:k].count("\n"))
                out.append('""')
                i = k + len(end_tok)
                continue
        if c == "'" and i + 1 < n:
            if src[i + 1] == "\\":
                j = i + 2
                if j < n:
                    j += 1  # consume escaped char (handles '\'' and '\\')
                while j < n and src[j] != "'" and src[j] != "\n":
                    j += 1
                if j < n and src[j] == "'":
                    out.append("''")
                    i = j + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "\n":
                out.append("''")
                i += 3
                continue
        if c == '"':
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2; continue
                if src[i] == '"':
                    i += 1; break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append('""')
            continue
        out.append(c)
        i += 1
    return "".join(out)

def normalize_raw_idents(src: str) -> str:
    return re.sub(r"\br#([A-Za-z_][A-Za-z0-9_]*)", r"\1", src)

def strip_cfg_test_mods(src: str) -> str:
    out, pos = [], 0
    pat = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{")
    for m in pat.finditer(src):
        if m.start() < pos:
            continue
        out.append(src[pos : m.start()])
        depth, idx = 0, m.end() - 1
        while idx < len(src):
            if src[idx] == "{":
                depth += 1
            elif src[idx] == "}":
                depth -= 1
                if depth == 0:
                    idx += 1
                    break
            idx += 1
        pos = idx
    out.append(src[pos:])
    return "".join(out)

def extract_fn_body(src: str, fn_name: str) -> str:
    m = re.search(rf"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+{fn_name}\b[^{{]*\{{", src)
    if not m:
        return ""
    start = m.end() - 1
    depth = 0
    for idx in range(start, len(src)):
        if src[idx] == "{":
            depth += 1
        elif src[idx] == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    return ""

read_raw = pathlib.Path("src/fs_ops/read.rs").read_text(encoding="utf-8")
read_clean = normalize_raw_idents(strip_rust_comments_and_strings(read_raw))
read_prod = strip_cfg_test_mods(read_clean)

rich_raw = pathlib.Path("src/fs_ops/read_rich.rs").read_text(encoding="utf-8")
rich_clean = normalize_raw_idents(strip_rust_comments_and_strings(rich_raw))
rich_prod = strip_cfg_test_mods(rich_clean)

for rel, prod in (("src/fs_ops/read.rs", read_prod), ("src/fs_ops/read_rich.rs", rich_prod)):
    for alias_pat, desc in (
        (r"\buse\s+(?:std::)?fs\s+as\b", "`use std::fs as ...` aliasing"),
        (r"\buse\s+std::\{[^}]*\bfs\s+as\b", "`use std::{..., fs as ...}` aliasing"),
        (r"\buse\s+(?:std::)?fs::\{[^}]*\bas\b", "`use std::fs::{... as ...}` aliasing"),
        (r"\buse\s+(?:std::)?fs::[A-Za-z_][A-Za-z0-9_]*\s+as\b", "`use std::fs::X as Y` aliasing"),
        (r"\buse\s+(?:std::)?fs::(?:metadata|OpenOptions|File|read|read_to_string)\b", "direct `std::fs::*` helper import"),
        (r"\btokio::fs\b", "`tokio::fs` bypass"),
    ):
        if re.search(alias_pat, prod):
            errors.append(f"{rel} contains forbidden {desc}")

# 1. Platform UNIX_READ_NONBLOCK_FLAGS constants + unsupported-Unix compile_error!
read_norm = re.sub(r"\s+", "", read_prod)
for needle, desc in (
    ("constUNIX_READ_NONBLOCK_FLAGS:i32=0x0100_0000|0x0004;", "macOS UNIX_READ_NONBLOCK_FLAGS (O_CLOEXEC | O_NONBLOCK)"),
    ("constUNIX_READ_NONBLOCK_FLAGS:i32=0x80000|0x0800;", "Linux UNIX_READ_NONBLOCK_FLAGS (O_CLOEXEC | O_NONBLOCK)"),
    ("compile_error!(", "unsupported-Unix compile_error!"),
):
    if needle not in read_norm:
        errors.append(f"src/fs_ops/read.rs missing `{desc}`")

# 2. open_regular_file_nonblocking invariants
op_body = extract_fn_body(read_prod, "open_regular_file_nonblocking")
if not op_body:
    errors.append("src/fs_ops/read.rs missing `fn open_regular_file_nonblocking`")
else:
    op_norm = re.sub(r"\s+", "", op_body)
    for needle, desc in (
        ("OpenOptions::new()", "OpenOptions::new()"),
        (".read(true)", ".read(true)"),
        ("custom_flags(UNIX_READ_NONBLOCK_FLAGS)", "custom_flags(UNIX_READ_NONBLOCK_FLAGS)"),
        ("file.metadata()", "file.metadata() fstat check"),
        ("meta.is_dir()", "meta.is_dir() directory check"),
        ("!meta.is_file()", "!meta.is_file() non-regular rejection"),
    ):
        if needle not in op_norm:
            errors.append(f"open_regular_file_nonblocking missing `{desc}`")

# 3. read_single_file must delegate to open_regular_file_nonblocking with zero raw fs::metadata/File::open
rsf_body = extract_fn_body(read_prod, "read_single_file")
if not rsf_body:
    errors.append("src/fs_ops/read.rs missing `fn read_single_file`")
else:
    rsf_norm = re.sub(r"\s+", "", rsf_body)
    if "open_regular_file_nonblocking(&path)" not in rsf_norm:
        errors.append("read_single_file must open target via `open_regular_file_nonblocking(&path)`")
    for banned_pat, desc in (
        (r"\b(?:fs::)?metadata\s*\(", "raw fs::metadata(...)"),
        (r"\bFile::(?:open|options)\b", "raw File::open/options"),
        (r"\bOpenOptions\b", "raw OpenOptions"),
        (r"\bfs::read(?:_to_string)?\s*\(", "raw fs::read/read_to_string"),
    ):
        if re.search(banned_pat, rsf_body):
            errors.append(f"read_single_file contains forbidden `{desc}`")

# 4. read_rich.rs read_image_file_bounded must delegate to super::open_regular_file_nonblocking
img_body = extract_fn_body(rich_prod, "read_image_file_bounded")
if not img_body:
    errors.append("src/fs_ops/read_rich.rs missing `fn read_image_file_bounded`")
else:
    img_norm = re.sub(r"\s+", "", img_body)
    if "super::open_regular_file_nonblocking(path)" not in img_norm:
        errors.append("read_image_file_bounded must open target via `super::open_regular_file_nonblocking(path)`")
    for banned_pat, desc in (
        (r"\bFile::(?:open|options)\b", "raw File::open/options"),
        (r"\bOpenOptions\b", "raw OpenOptions"),
        (r"\b(?:fs::)?metadata\s*\(", "raw fs::metadata(...)"),
        (r"\bfs::read(?:_to_string)?\s*\(", "raw fs::read/read_to_string"),
    ):
        if re.search(banned_pat, img_body):
            errors.append(f"read_image_file_bounded contains forbidden `{desc}`")

# 5. Non-ignored TDD test in src/fs_ops/read_tests.rs
tests_raw = pathlib.Path("src/fs_ops/read_tests.rs").read_text(encoding="utf-8")
tests_clean = normalize_raw_idents(strip_rust_comments_and_strings(tests_raw))
test_fn = "fs_read_rejects_fifo_without_blocking_and_allows_regular_symlink"
m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", tests_clean)
attrs = m.group(1) if m else ""
if not m or "#[tokio::test]" not in attrs or re.search(r"#\[\s*(?:ignore\b|cfg_attr\([^]]*\bignore\b)", attrs):
    errors.append(f"src/fs_ops/read_tests.rs missing non-ignored `#[tokio::test]` for `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("open_regular_file_nonblocking (O_CLOEXEC|O_NONBLOCK + fstat) wired across read.rs & read_rich.rs + FIFO/device TDD verified")
PY
)"; then
  pass "174/174: Fail-Closed fs_read (Non-Blocking Regular-File Guard for Plain, Image, PDF & Office Reads) ($FS_READ_174_OUT)"
else
  fail "174/174: Fail-Closed fs_read (Non-Blocking Regular-File Guard for Plain, Image, PDF & Office Reads) check failed"
fi

# 175. Fail-Closed Browser File I/O (atomic_write_bytes symlink/non-regular guard + bounded non-blocking DevToolsActivePort read)
if BROWSER_IO_175_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []

def strip_rust_comments_and_strings(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1; i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1; i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        if c in ("b", "c") and i + 1 < n and src[i + 1] == '"' and (
            i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")
        ):
            prefix = c
            i += 2
            while i < n:
                if src[i] == "\\":
                    i += 2; continue
                if src[i] == '"':
                    i += 1; break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append(f'{prefix}""')
            continue
        if (c == "r" or (c in ("b", "c") and i + 1 < n and src[i + 1] == "r")) and (
            i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")
        ):
            j = i + (2 if c in ("b", "c") else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1; j += 1
            if j < n and src[j] == '"':
                j += 1
                end_tok = '"' + "#" * hashes
                k = src.find(end_tok, j)
                if k == -1:
                    break
                out.append("\n" * src[j:k].count("\n"))
                out.append('""')
                i = k + len(end_tok)
                continue
        if c == "'" and i + 1 < n:
            if src[i + 1] == "\\":
                j = i + 2
                if j < n:
                    j += 1
                while j < n and src[j] != "'" and src[j] != "\n":
                    j += 1
                if j < n and src[j] == "'":
                    out.append("''")
                    i = j + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "\n":
                out.append("''")
                i += 3
                continue
        if c == '"':
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2; continue
                if src[i] == '"':
                    i += 1; break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append('""')
            continue
        out.append(c)
        i += 1
    return "".join(out)

def normalize_raw_idents(src: str) -> str:
    return re.sub(r"\br#([A-Za-z_][A-Za-z0-9_]*)", r"\1", src)

def strip_cfg_test_mods(src: str) -> str:
    out, pos = [], 0
    pat = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{")
    for m in pat.finditer(src):
        if m.start() < pos:
            continue
        out.append(src[pos : m.start()])
        depth, idx = 0, m.end() - 1
        while idx < len(src):
            if src[idx] == "{":
                depth += 1
            elif src[idx] == "}":
                depth -= 1
                if depth == 0:
                    idx += 1
                    break
            idx += 1
        pos = idx
    out.append(src[pos:])
    return "".join(out)

def extract_unique_fn_body(src: str, fn_name: str, file_label: str) -> str:
    matches = list(re.finditer(rf"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+{fn_name}\b[^{{]*\{{", src))
    if len(matches) != 1:
        errors.append(f"{file_label} expected exactly 1 `fn {fn_name}`, found {len(matches)}")
        return ""
    start = matches[0].end() - 1
    depth = 0
    for idx in range(start, len(src)):
        if src[idx] == "{":
            depth += 1
        elif src[idx] == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    errors.append(f"{file_label} unterminated body for `fn {fn_name}`")
    return ""

BARE_FS_IMPORT_RE = r"\buse\s+(?:std|tokio)::fs::[^;]*\b(?:write|read|read_to_string|rename|OpenOptions|File|metadata)\b"

# 1. src/browser/mod.rs atomic_write_bytes must delegate directly to crate::fs_ops::atomic_write with zero raw file I/O
mod_raw = pathlib.Path("src/browser/mod.rs").read_text(encoding="utf-8")
mod_clean = normalize_raw_idents(strip_rust_comments_and_strings(mod_raw))
mod_prod = strip_cfg_test_mods(mod_clean)
awb_body = extract_unique_fn_body(mod_prod, "atomic_write_bytes", "src/browser/mod.rs")
if awb_body:
    awb_norm = re.sub(r"\s+", "", awb_body)
    if awb_norm != "{crate::fs_ops::atomic_write(path,bytes)}":
        errors.append("atomic_write_bytes must delegate directly to `{ crate::fs_ops::atomic_write(path, bytes) }`")

for banned_pat, desc in (
    (BARE_FS_IMPORT_RE, "bare std/tokio::fs item import"),
    (r"\bfs::write\s*\(", "raw fs::write(...)"),
    (r"\bfs::rename\s*\(", "raw fs::rename(...)"),
    (r"\bOpenOptions\b", "raw OpenOptions"),
    (r"\bFile::(?:create(?:_new)?|open|options)\b", "raw File::create/create_new/open/options"),
    (r"\b(?:fs::)?metadata\s*\(", "raw fs::metadata(...)"),
):
    if re.search(banned_pat, mod_prod):
        errors.append(f"src/browser/mod.rs production code contains forbidden `{desc}`")

# 2. src/browser/cdp/launcher.rs read_active_port_bounded & probe_user_chrome
launcher_raw = pathlib.Path("src/browser/cdp/launcher.rs").read_text(encoding="utf-8")
launcher_clean = normalize_raw_idents(strip_rust_comments_and_strings(launcher_raw))
launcher_prod = strip_cfg_test_mods(launcher_clean)

if not re.search(
    r"\bconst\s+MAX_ACTIVE_PORT_BYTES\s*:\s*u64\s*=\s*(?:16\s*\*\s*1024|16_?384|0x4000)\s*;",
    launcher_prod,
):
    errors.append("src/browser/cdp/launcher.rs missing `const MAX_ACTIVE_PORT_BYTES: u64 = 16 * 1024;`")

if re.search(BARE_FS_IMPORT_RE, launcher_prod):
    errors.append("src/browser/cdp/launcher.rs production code contains forbidden bare std/tokio::fs item import")

rap_body = extract_unique_fn_body(launcher_prod, "read_active_port_bounded", "src/browser/cdp/launcher.rs")
if rap_body:
    rap_norm = re.sub(r"\s+", "", rap_body)
    for needle, desc in (
        ("let(file,meta)=crate::fs_ops::open_regular_file_nonblocking(path)?;", "open_regular_file_nonblocking(path)? binding"),
        ("ifmeta.len()>MAX_ACTIVE_PORT_BYTES{returnErr(", "pre-read meta.len() > MAX_ACTIVE_PORT_BYTES error return"),
        ("file.take(MAX_ACTIVE_PORT_BYTES+1).read_to_end(&mutbuf)?;", "bounded file.take(MAX_ACTIVE_PORT_BYTES + 1).read_to_end"),
        ("ifbuf.len()asu64>MAX_ACTIVE_PORT_BYTES{returnErr(", "post-read buf.len() > MAX_ACTIVE_PORT_BYTES error return"),
    ):
        if needle not in rap_norm:
            errors.append(f"read_active_port_bounded missing `{desc}`")
    for banned_pat, desc in (
        (r"\bfs::read(?:_to_string)?\s*\(", "raw fs::read/read_to_string"),
        (r"\bFile::(?:create(?:_new)?|open|options)\b", "raw File::create/create_new/open/options"),
        (r"\bOpenOptions\b", "raw OpenOptions"),
        (r"\b(?:fs::)?metadata\s*\(", "raw fs::metadata(...)"),
    ):
        if re.search(banned_pat, rap_body):
            errors.append(f"read_active_port_bounded contains forbidden `{desc}`")

puc_body = extract_unique_fn_body(launcher_prod, "probe_user_chrome", "src/browser/cdp/launcher.rs")
if puc_body:
    puc_norm = re.sub(r"\s+", "", puc_body)
    if "read_active_port_bounded(&active_port_file)" not in puc_norm:
        errors.append("probe_user_chrome must read DevToolsActivePort via `read_active_port_bounded(&active_port_file)`")
    for banned_pat, desc in (
        (r"\bfs::read(?:_to_string)?\s*\(", "raw fs::read/read_to_string"),
        (r"\bFile::(?:create(?:_new)?|open|options)\b", "raw File::create/create_new/open/options"),
        (r"\bOpenOptions\b", "raw OpenOptions"),
        (r"\b(?:fs::)?metadata\s*\(", "raw fs::metadata(...)"),
    ):
        if re.search(banned_pat, puc_body):
            errors.append(f"probe_user_chrome contains forbidden `{desc}`")

# 3. Non-ignored, non-disabled TDD tests in src/browser/mod.rs and src/browser/cdp/launcher.rs
for rel, clean_src, test_fn in (
    ("src/browser/mod.rs", mod_clean, "atomic_write_bytes_writes_regular_file_and_rejects_symlinks_and_dirs"),
    ("src/browser/cdp/launcher.rs", launcher_clean, "read_active_port_bounded_reads_valid_rejects_oversized_and_unix_fifo"),
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", clean_src)
    attrs = m.group(1) if m else ""
    if (
        not m
        or "#[test]" not in attrs
        or re.search(r"#\[\s*(?:ignore\b|cfg_attr\([^]]*\bignore\b)", attrs)
        or re.search(r"#\[\s*cfg\s*\(\s*(?:any\s*\(\s*\)|false)\s*\)\s*\]", attrs)
    ):
        errors.append(f"{rel} missing active non-ignored `#[test]` for `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("browser::atomic_write_bytes -> fs_ops::atomic_write + read_active_port_bounded (O_NONBLOCK + 16 KiB cap) + 2 TDD tests verified")
PY
)"; then
  pass "175/175: Fail-Closed Browser File I/O (atomic_write_bytes & Bounded Non-Blocking DevToolsActivePort Read) ($BROWSER_IO_175_OUT)"
else
  fail "175/175: Fail-Closed Browser File I/O (atomic_write_bytes & Bounded Non-Blocking DevToolsActivePort Read) check failed"
fi

# 176. Fail-Closed Admin UI & Updater File I/O (Non-Blocking Audit/SHA-256 Reads & Atomic Symlink-Safe Updater Writes)
if ADMIN_UPDATER_IO_176_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []

def strip_rust_comments_and_strings(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1; i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1; i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        if c in ("b", "c") and i + 1 < n and src[i + 1] == '"' and (
            i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")
        ):
            prefix = c
            i += 2
            while i < n:
                if src[i] == "\\":
                    i += 2; continue
                if src[i] == '"':
                    i += 1; break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append(f'{prefix}""')
            continue
        if (c == "r" or (c in ("b", "c") and i + 1 < n and src[i + 1] == "r")) and (
            i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")
        ):
            j = i + (2 if c in ("b", "c") else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1; j += 1
            if j < n and src[j] == '"':
                j += 1
                end_tok = '"' + "#" * hashes
                k = src.find(end_tok, j)
                if k == -1:
                    break
                out.append("\n" * src[j:k].count("\n"))
                out.append('""')
                i = k + len(end_tok)
                continue
        if c == "'" and i + 1 < n:
            if src[i + 1] == "\\":
                j = i + 2
                if j < n:
                    j += 1
                while j < n and src[j] != "'" and src[j] != "\n":
                    j += 1
                if j < n and src[j] == "'":
                    out.append("''")
                    i = j + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "\n":
                out.append("''")
                i += 3
                continue
        if c == '"':
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2; continue
                if src[i] == '"':
                    i += 1; break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append('""')
            continue
        out.append(c)
        i += 1
    return "".join(out)

def normalize_raw_idents(src: str) -> str:
    return re.sub(r"\br#([A-Za-z_][A-Za-z0-9_]*)", r"\1", src)

def strip_cfg_test_mods(src: str) -> str:
    out, pos = [], 0
    pat = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{")
    for m in pat.finditer(src):
        if m.start() < pos:
            continue
        out.append(src[pos : m.start()])
        depth, idx = 0, m.end() - 1
        while idx < len(src):
            if src[idx] == "{":
                depth += 1
            elif src[idx] == "}":
                depth -= 1
                if depth == 0:
                    idx += 1
                    break
            idx += 1
        pos = idx
    out.append(src[pos:])
    return "".join(out)

def extract_unique_fn_body(src: str, fn_name: str, file_label: str) -> str:
    matches = list(re.finditer(rf"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+{fn_name}\b[^{{]*\{{", src))
    if len(matches) != 1:
        errors.append(f"{file_label} expected exactly 1 `fn {fn_name}`, found {len(matches)}")
        return ""
    start = matches[0].end() - 1
    depth = 0
    for idx in range(start, len(src)):
        if src[idx] == "{":
            depth += 1
        elif src[idx] == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    errors.append(f"{file_label} unterminated body for `fn {fn_name}`")
    return ""

BARE_FS_IMPORT_RE = r"\buse\s+(?:std|tokio)::fs::[^;]*\b(?:write|read|read_to_string|rename|OpenOptions|File|metadata)\b"

def load_clean_prod(rel: str):
    raw = pathlib.Path(rel).read_text(encoding="utf-8")
    clean = normalize_raw_idents(strip_rust_comments_and_strings(raw))
    prod = strip_cfg_test_mods(clean)
    return clean, prod

# 1. src/admin_ui/present.rs: read_audit_entries_filtered must use open_regular_file_nonblocking
present_clean, present_prod = load_clean_prod("src/admin_ui/present.rs")
raef_body = extract_unique_fn_body(present_prod, "read_audit_entries_filtered", "src/admin_ui/present.rs")
if raef_body:
    raef_norm = re.sub(r"\s+", "", raef_body)
    if "letOk((mutfile,meta))=crate::fs_ops::open_regular_file_nonblocking(path)else{returnVec::new();};" not in raef_norm:
        errors.append("read_audit_entries_filtered must open audit log via `crate::fs_ops::open_regular_file_nonblocking(path)`")
for banned_pat, desc in (
    (BARE_FS_IMPORT_RE, "bare std/tokio::fs item import"),
    (r"\bfs::read(?:_to_string)?\s*\(", "raw fs::read/read_to_string"),
    (r"\bFile::(?:create(?:_new)?|open|options)\b", "raw File::create/create_new/open/options"),
    (r"\bOpenOptions\b", "raw OpenOptions"),
    (r"\b(?:fs::)?metadata\s*\(", "raw fs::metadata(...)"),
):
    if re.search(banned_pat, present_prod):
        errors.append(f"src/admin_ui/present.rs production code contains forbidden `{desc}`")

# 2. src/updater/github.rs: sha256_file_hex must use open_regular_file_nonblocking & preserve NotFound
github_clean, github_prod = load_clean_prod("src/updater/github.rs")
sha_body = extract_unique_fn_body(github_prod, "sha256_file_hex", "src/updater/github.rs")
if sha_body:
    sha_norm = re.sub(r"\s+", "", sha_body)
    if "let(mutfile,_meta)=crate::fs_ops::open_regular_file_nonblocking(path)" not in sha_norm:
        errors.append("sha256_file_hex must open target via `crate::fs_ops::open_regular_file_nonblocking(path)`")
    if "ErrorKind::NotFound" not in sha_norm:
        errors.append("sha256_file_hex must preserve `ErrorKind::NotFound` when mapping open_regular_file_nonblocking errors")
for banned_pat, desc in (
    (BARE_FS_IMPORT_RE, "bare std/tokio::fs item import"),
    (r"\bfs::read(?:_to_string)?\s*\(", "raw fs::read/read_to_string"),
    (r"\bFile::(?:create(?:_new)?|open|options)\b", "raw File::create/create_new/open/options"),
    (r"\bOpenOptions\b", "raw OpenOptions"),
):
    if re.search(banned_pat, github_prod):
        errors.append(f"src/updater/github.rs production code contains forbidden `{desc}`")

# 3. src/updater/apply_windows.rs: write_ps1_with_utf8_bom must use crate::fs_ops::atomic_write
aw_clean, aw_prod = load_clean_prod("src/updater/apply_windows.rs")
wp_body = extract_unique_fn_body(aw_prod, "write_ps1_with_utf8_bom", "src/updater/apply_windows.rs")
if wp_body:
    wp_norm = re.sub(r"\s+", "", wp_body)
    if "crate::fs_ops::atomic_write(path,&bytes)" not in wp_norm:
        errors.append("write_ps1_with_utf8_bom must write via `crate::fs_ops::atomic_write(path, &bytes)`")
for banned_pat, desc in (
    (BARE_FS_IMPORT_RE, "bare std/tokio::fs item import"),
    (r"\bfs::write\s*\(", "raw fs::write(...)"),
    (r"\bfs::rename\s*\(", "raw fs::rename(...)"),
    (r"\bFile::(?:create(?:_new)?|open|options)\b", "raw File::create/create_new/open/options"),
    (r"\bOpenOptions\b", "raw OpenOptions"),
):
    if re.search(banned_pat, aw_prod):
        errors.append(f"src/updater/apply_windows.rs production code contains forbidden `{desc}`")

# 4. src/updater/extract.rs: update_extension_if_enabled must use atomic_write for zip & reload marker
ext_clean, ext_prod = load_clean_prod("src/updater/extract.rs")
ue_body = extract_unique_fn_body(ext_prod, "update_extension_if_enabled", "src/updater/extract.rs")
if ue_body:
    ue_norm = re.sub(r"\s+", "", ue_body)
    if "crate::fs_ops::atomic_write(&zip_path,&bytes)?;" not in ue_norm:
        errors.append("update_extension_if_enabled must write extension zip via `crate::fs_ops::atomic_write(&zip_path, &bytes)?;`")
    if "crate::fs_ops::atomic_write(&marker," not in ue_norm:
        errors.append("update_extension_if_enabled must write reload marker via `crate::fs_ops::atomic_write(&marker, ...)`")
for banned_pat, desc in (
    (r"\buse\s+(?:std|tokio)::fs::[^;]*\bwrite\b", "bare std/tokio::fs::write import"),
    (r"\bfs::write\s*\(", "raw fs::write(...)"),
):
    if re.search(banned_pat, ext_prod):
        errors.append(f"src/updater/extract.rs production code contains forbidden `{desc}`")

# 5. Active non-ignored, non-disabled TDD tests (and io_tests module wiring)
updater_mod_clean, _ = load_clean_prod("src/updater/mod.rs")
if not re.search(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*mod\s+io_tests\s*;", updater_mod_clean):
    errors.append("src/updater/mod.rs missing `#[cfg(test)] mod io_tests;`")
updater_tests_clean, _ = load_clean_prod("src/updater/io_tests.rs")
for rel, clean_src, test_fn in (
    ("src/admin_ui/present.rs", present_clean, "read_audit_entries_filtered_reads_regular_and_rejects_dir_and_unix_fifo"),
    ("src/updater/io_tests.rs", updater_tests_clean, "write_ps1_with_utf8_bom_rejects_symlinks_and_dirs"),
    ("src/updater/io_tests.rs", updater_tests_clean, "sha256_file_hex_hashes_regular_and_rejects_missing_dir_and_unix_fifo"),
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", clean_src)
    attrs = m.group(1) if m else ""
    if (
        not m
        or "#[test]" not in attrs
        or re.search(r"#\[\s*(?:ignore\b|cfg_attr\([^]]*\bignore\b)", attrs)
        or re.search(r"#\[\s*cfg\s*\(\s*(?:any\s*\(\s*\)|false)\s*\)\s*\]", attrs)
    ):
        errors.append(f"{rel} missing active non-ignored `#[test]` for `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("present::read_audit_entries_filtered + github::sha256_file_hex (O_NONBLOCK) + apply_windows/extract atomic_write + 3 TDD tests verified")
PY
)"; then
  pass "176/176: Fail-Closed Admin UI & Updater File I/O ($ADMIN_UPDATER_IO_176_OUT)"
else
  fail "176/176: Fail-Closed Admin UI & Updater File I/O check failed"
fi

# 177. Fail-Closed Audit Writer (O_NOFOLLOW/O_NONBLOCK + fstat + Handle 0600) & Handle-Based Tunnel Config Permissions
if AUDIT_TUNNEL_IO_177_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []

def strip_rust_comments_and_strings(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1; i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1; i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        if c in ("b", "c") and i + 1 < n and src[i + 1] == '"' and (
            i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")
        ):
            prefix = c
            i += 2
            while i < n:
                if src[i] == "\\":
                    i += 2; continue
                if src[i] == '"':
                    i += 1; break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append(f'{prefix}""')
            continue
        if (c == "r" or (c in ("b", "c") and i + 1 < n and src[i + 1] == "r")) and (
            i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")
        ):
            j = i + (2 if c in ("b", "c") else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1; j += 1
            if j < n and src[j] == '"':
                j += 1
                end_tok = '"' + "#" * hashes
                k = src.find(end_tok, j)
                if k == -1:
                    break
                out.append("\n" * src[j:k].count("\n"))
                out.append('""')
                i = k + len(end_tok)
                continue
        if c == "'" and i + 1 < n:
            if src[i + 1] == "\\":
                j = i + 2
                if j < n:
                    j += 1
                while j < n and src[j] != "'" and src[j] != "\n":
                    j += 1
                if j < n and src[j] == "'":
                    out.append("''")
                    i = j + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "\n":
                out.append("''")
                i += 3
                continue
        if c == '"':
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2; continue
                if src[i] == '"':
                    i += 1; break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append('""')
            continue
        out.append(c)
        i += 1
    return "".join(out)

def normalize_raw_idents(src: str) -> str:
    return re.sub(r"\br#([A-Za-z_][A-Za-z0-9_]*)", r"\1", src)

def strip_cfg_test_mods(src: str) -> str:
    out, pos = [], 0
    pat = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{")
    for m in pat.finditer(src):
        if m.start() < pos:
            continue
        out.append(src[pos : m.start()])
        depth, idx = 0, m.end() - 1
        while idx < len(src):
            if src[idx] == "{":
                depth += 1
            elif src[idx] == "}":
                depth -= 1
                if depth == 0:
                    idx += 1
                    break
            idx += 1
        pos = idx
    out.append(src[pos:])
    return "".join(out)

def extract_unique_fn_body(src: str, fn_name: str, file_label: str) -> str:
    matches = list(re.finditer(rf"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+{fn_name}\b[^{{]*\{{", src))
    if len(matches) != 1:
        errors.append(f"{file_label} expected exactly 1 `fn {fn_name}`, found {len(matches)}")
        return ""
    start = matches[0].end() - 1
    depth = 0
    for idx in range(start, len(src)):
        if src[idx] == "{":
            depth += 1
        elif src[idx] == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    errors.append(f"{file_label} unterminated body for `fn {fn_name}`")
    return ""

def load_clean_prod(rel: str):
    raw = pathlib.Path(rel).read_text(encoding="utf-8")
    clean = normalize_raw_idents(strip_rust_comments_and_strings(raw))
    prod = strip_cfg_test_mods(clean)
    return clean, prod

# 1. src/guard_audit.rs: open_audit_writer must use UNIX_NOFOLLOW_FLAGS + non-Unix symlink_metadata + fstat is_file + handle 0o600
audit_clean, audit_prod = load_clean_prod("src/guard_audit.rs")
oaw_body = extract_unique_fn_body(audit_prod, "open_audit_writer", "src/guard_audit.rs")
if oaw_body:
    oaw_norm = re.sub(r"\s+", "", oaw_body)
    for needle, desc in (
        ("fs::symlink_metadata(path)", "non-Unix symlink_metadata check"),
        ("meta.file_type().is_symlink()||!meta.is_file()", "symlink/non-regular file rejection"),
        (".custom_flags(crate::fs_ops::UNIX_NOFOLLOW_FLAGS)", "O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK open flags"),
        ("letmeta=file.metadata()?;if!meta.is_file(){returnErr(", "post-open fstat is_file() error return"),
        ("file.set_permissions(fs::Permissions::from_mode(0o600))", "handle-based 0o600 chmod"),
    ):
        if needle not in oaw_norm:
            errors.append(f"src/guard_audit.rs open_audit_writer missing `{desc}`")
for banned_pat, desc in (
    (r"\bfs::set_permissions\s*\(", "path-based fs::set_permissions(...)"),
    (r"\bfs::write\s*\(", "raw fs::write(...)"),
):
    if re.search(banned_pat, audit_prod):
        errors.append(f"src/guard_audit.rs production code contains forbidden `{desc}`")

# 2. src/admin_ui/tunnel.rs: create_private_tunnel_config must use UNIX_NOFOLLOW_FLAGS + handle-based 0o600 chmod
tunnel_clean, tunnel_prod = load_clean_prod("src/admin_ui/tunnel.rs")
cptc_body = extract_unique_fn_body(tunnel_prod, "create_private_tunnel_config", "src/admin_ui/tunnel.rs")
if cptc_body:
    cptc_norm = re.sub(r"\s+", "", cptc_body)
    for needle, desc in (
        (".create_new(true)", "O_EXCL create_new(true)"),
        (".custom_flags(crate::fs_ops::UNIX_NOFOLLOW_FLAGS)", "O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK open flags"),
        ("file.set_permissions(fs::Permissions::from_mode(0o600))", "handle-based 0o600 chmod"),
    ):
        if needle not in cptc_norm:
            errors.append(f"src/admin_ui/tunnel.rs create_private_tunnel_config missing `{desc}`")
if re.search(r"\bfs::set_permissions\s*\(", tunnel_prod):
    errors.append("src/admin_ui/tunnel.rs production code contains forbidden path-based `fs::set_permissions(...)`")

# 3. Active non-ignored, non-disabled TDD tests
for rel, clean_src, test_fn in (
    ("src/guard_audit.rs", audit_clean, "open_audit_writer_creates_0600_regular_and_rejects_symlink_dir_and_unix_fifo"),
    ("src/admin_ui/tunnel.rs", tunnel_clean, "quick_tunnel_config_path_permissions_and_cleanup"),
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", clean_src)
    attrs = m.group(1) if m else ""
    if (
        not m
        or "#[test]" not in attrs
        or re.search(r"#\[\s*(?:ignore\b|cfg_attr\([^]]*\bignore\b)", attrs)
        or re.search(r"#\[\s*cfg\s*\(\s*(?:any\s*\(\s*\)|false)\s*\)\s*\]", attrs)
    ):
        errors.append(f"{rel} missing active non-ignored `#[test]` for `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("guard_audit::open_audit_writer (O_NOFOLLOW/O_NONBLOCK + fstat + handle 0600) + tunnel::create_private_tunnel_config handle chmod + 2 TDD tests verified")
PY
)"; then
  pass "177/177: Fail-Closed Audit Writer & Handle-Based Tunnel Config Permissions ($AUDIT_TUNNEL_IO_177_OUT)"
else
  fail "177/177: Fail-Closed Audit Writer & Handle-Based Tunnel Config Permissions check failed"
fi

# 178. Fail-Closed Updater Pause/Chmod & Bounded Desktop cua.env Read
if UPDATER_DESKTOP_IO_178_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []

def strip_rust_comments_and_strings(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1; i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1; i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        if c in ("b", "c") and i + 1 < n and src[i + 1] == '"' and (
            i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")
        ):
            prefix = c
            i += 2
            while i < n:
                if src[i] == "\\":
                    i += 2; continue
                if src[i] == '"':
                    i += 1; break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append(f'{prefix}""')
            continue
        if (c == "r" or (c in ("b", "c") and i + 1 < n and src[i + 1] == "r")) and (
            i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")
        ):
            j = i + (2 if c in ("b", "c") else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1; j += 1
            if j < n and src[j] == '"':
                j += 1
                end_tok = '"' + "#" * hashes
                k = src.find(end_tok, j)
                if k == -1:
                    break
                out.append("\n" * src[j:k].count("\n"))
                out.append('""')
                i = k + len(end_tok)
                continue
        if c == "'" and i + 1 < n:
            if src[i + 1] == "\\":
                j = i + 2
                if j < n:
                    j += 1
                while j < n and src[j] != "'" and src[j] != "\n":
                    j += 1
                if j < n and src[j] == "'":
                    out.append("''")
                    i = j + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "\n":
                out.append("''")
                i += 3
                continue
        if c == '"':
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2; continue
                if src[i] == '"':
                    i += 1; break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append('""')
            continue
        out.append(c)
        i += 1
    return "".join(out)

def normalize_raw_idents(src: str) -> str:
    return re.sub(r"\br#([A-Za-z_][A-Za-z0-9_]*)", r"\1", src)

def strip_cfg_test_mods(src: str) -> str:
    out, pos = [], 0
    pat = re.compile(
        r"#\[\s*cfg\s*\(\s*test\s*\)\s*\](?:\s*#\[[^\]]*\])*\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{"
    )
    for m in pat.finditer(src):
        if m.start() < pos:
            continue
        out.append(src[pos : m.start()])
        depth, idx = 0, m.end() - 1
        while idx < len(src):
            if src[idx] == "{":
                depth += 1
            elif src[idx] == "}":
                depth -= 1
                if depth == 0:
                    idx += 1
                    break
            idx += 1
        pos = idx
    out.append(src[pos:])
    return "".join(out)

def extract_unique_fn_body(src: str, fn_name: str, file_label: str) -> str:
    matches = list(re.finditer(rf"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+{fn_name}\b[^{{]*\{{", src))
    if len(matches) != 1:
        errors.append(f"{file_label} expected exactly 1 `fn {fn_name}`, found {len(matches)}")
        return ""
    start = matches[0].end() - 1
    depth = 0
    for idx in range(start, len(src)):
        if src[idx] == "{":
            depth += 1
        elif src[idx] == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    errors.append(f"{file_label} unterminated body for `fn {fn_name}`")
    return ""

def load_clean_prod(rel: str):
    raw = pathlib.Path(rel).read_text(encoding="utf-8")
    clean = normalize_raw_idents(strip_rust_comments_and_strings(raw))
    prod = strip_cfg_test_mods(clean)
    return clean, prod

# 1. src/updater/apply.rs: atomic_write for watchdog pause flag + handle-based O_NOFOLLOW chmod 0755
apply_clean, apply_prod = load_clean_prod("src/updater/apply.rs")
wwf_body = extract_unique_fn_body(apply_prod, "write_watchdog_disabled_flag", "src/updater/apply.rs")
if wwf_body:
    wwf_norm = re.sub(r"\s+", "", wwf_body)
    if "crate::fs_ops::atomic_write(path," not in wwf_norm:
        errors.append("src/updater/apply.rs write_watchdog_disabled_flag must use crate::fs_ops::atomic_write(path, ...)")

chmod_body = extract_unique_fn_body(apply_prod, "chmod_regular_file_0755", "src/updater/apply.rs")
if chmod_body:
    chmod_norm = re.sub(r"\s+", "", chmod_body)
    for needle, desc in (
        (".custom_flags(crate::fs_ops::UNIX_NOFOLLOW_FLAGS)", "O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK open flags"),
        ("if!meta.is_file(){returnErr(", "post-open fstat is_file() rejection"),
        ("file.set_permissions(fs::Permissions::from_mode(0o755))", "handle-based 0o755 chmod"),
    ):
        if needle not in chmod_norm:
            errors.append(f"src/updater/apply.rs chmod_regular_file_0755 missing `{desc}`")

for caller_fn, expected_call in (
    ("set_auto_restart_enabled", "write_watchdog_disabled_flag(&path,enabled)"),
    ("verify_staged_binary", "chmod_regular_file_0755(staged_bin)?"),
    ("apply_staged_binary_and_restart", "chmod_regular_file_0755(&verified_staged_bin)?"),
):
    c_body = extract_unique_fn_body(apply_prod, caller_fn, "src/updater/apply.rs")
    if c_body and expected_call not in re.sub(r"\s+", "", c_body):
        errors.append(f"src/updater/apply.rs {caller_fn} must invoke `{expected_call}`")

for banned_pat, desc in (
    (r"(?<!\.)\bset_permissions\s*\(", "path-based set_permissions(...)"),
    (r"\bfs::write\s*\(", "raw fs::write(...)"),
    (r"\buse\s+std::fs::\{?[^;\n]*\b(?:write|set_permissions)\b", "bare std::fs::{write,set_permissions} import"),
):
    if re.search(banned_pat, apply_prod):
        errors.append(f"src/updater/apply.rs production code contains forbidden `{desc}`")

# 2. src/desktop/mod.rs: bounded non-blocking cua.env read via secret_io::read_bounded_regular_utf8
desktop_clean, desktop_prod = load_clean_prod("src/desktop/mod.rs")
cap_m = re.search(r"\bconst\s+MAX_CUA_ENV_BYTES\s*:\s*u64\s*=\s*([^;]+);", desktop_prod)
if not cap_m:
    errors.append("src/desktop/mod.rs missing `const MAX_CUA_ENV_BYTES: u64 = ...;`")
else:
    rhs = re.sub(r"[\s_]", "", cap_m.group(1))
    if not re.fullmatch(r"\d+(?:\*\d+)*", rhs):
        errors.append(f"src/desktop/mod.rs MAX_CUA_ENV_BYTES must be a simple numeric cap (got `{cap_m.group(1).strip()}`)")
    else:
        val = 1
        for part in rhs.split("*"):
            val *= int(part)
        if not (1024 <= val <= 64 * 1024):
            errors.append(f"src/desktop/mod.rs MAX_CUA_ENV_BYTES={val} outside [1024, 65536]")

cua_body = extract_unique_fn_body(desktop_prod, "read_cua_env_token_from_file", "src/desktop/mod.rs")
if cua_body:
    cua_norm = re.sub(r"\s+", "", cua_body)
    if "crate::secret_io::read_bounded_regular_utf8(path,MAX_CUA_ENV_BYTES)" not in cua_norm:
        errors.append("src/desktop/mod.rs read_cua_env_token_from_file must use crate::secret_io::read_bounded_regular_utf8(path, MAX_CUA_ENV_BYTES)")

new_body = extract_unique_fn_body(desktop_prod, "new", "src/desktop/mod.rs")
if new_body and "read_cua_env_token_from_file(&env_path)" not in re.sub(r"\s+", "", new_body):
    errors.append("src/desktop/mod.rs CuaClient::new must call read_cua_env_token_from_file(&env_path)")

for banned_pat, desc in (
    (r"\bfs::read_to_string\s*\(", "raw fs::read_to_string(...)"),
    (r"\bfs::read\s*\(", "raw fs::read(...)"),
    (r"\buse\s+std::fs::\{?[^;\n]*\b(?:read|read_to_string)\b", "bare std::fs::{read,read_to_string} import"),
):
    if re.search(banned_pat, desktop_prod):
        errors.append(f"src/desktop/mod.rs production code contains forbidden `{desc}`")

# 3. Active non-ignored, non-disabled TDD tests
updater_tests_clean, _ = load_clean_prod("src/updater/io_tests.rs")
desktop_tests_clean, _ = load_clean_prod("src/desktop/safety_tests.rs")
for rel, clean_src, test_fn in (
    ("src/updater/io_tests.rs", updater_tests_clean, "write_watchdog_disabled_flag_atomic_and_rejects_symlink_and_dir"),
    ("src/updater/io_tests.rs", updater_tests_clean, "chmod_regular_file_0755_sets_mode_and_rejects_symlink_dir_and_fifo"),
    ("src/desktop/safety_tests.rs", desktop_tests_clean, "read_cua_env_token_from_file_bounded_and_rejects_oversize_symlink_dir_and_fifo"),
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", clean_src)
    attrs = m.group(1) if m else ""
    if (
        not m
        or "#[test]" not in attrs
        or re.search(r"#\[\s*(?:ignore\b|cfg_attr\([^]]*\bignore\b)", attrs)
        or re.search(r"#\[\s*cfg\s*\(\s*(?:any\s*\(\s*\)|false)\s*\)\s*\]", attrs)
    ):
        errors.append(f"{rel} missing active non-ignored `#[test]` for `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("updater::apply (atomic_write pause flag + handle 0755 chmod) + desktop::read_cua_env_token_from_file (bounded 64 KiB) + 3 TDD tests verified")
PY
)"; then
  pass "178/178: Fail-Closed Updater Pause/Chmod & Bounded Desktop cua.env Read ($UPDATER_DESKTOP_IO_178_OUT)"
else
  fail "178/178: Fail-Closed Updater Pause/Chmod & Bounded Desktop cua.env Read check failed"
fi

# 179. Handle-Based Temp Permissions & Atomic Non-Blocking Cross-Device Move
if FS_SECRET_IO_179_OUT="$(python3 - <<'PY'
import pathlib, re, sys

errors = []

def strip_rust_comments_and_strings(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1; i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1; i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        if c in ("b", "c") and i + 1 < n and src[i + 1] == '"' and (
            i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")
        ):
            prefix = c
            i += 2
            while i < n:
                if src[i] == "\\":
                    i += 2; continue
                if src[i] == '"':
                    i += 1; break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append(f'{prefix}""')
            continue
        if (c == "r" or (c in ("b", "c") and i + 1 < n and src[i + 1] == "r")) and (
            i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")
        ):
            j = i + (2 if c in ("b", "c") else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1; j += 1
            if j < n and src[j] == '"':
                j += 1
                end_tok = '"' + "#" * hashes
                k = src.find(end_tok, j)
                if k == -1:
                    break
                out.append("\n" * src[j:k].count("\n"))
                out.append('""')
                i = k + len(end_tok)
                continue
        if c == "'" and i + 1 < n:
            if src[i + 1] == "\\":
                j = i + 2
                if j < n:
                    j += 1
                while j < n and src[j] != "'" and src[j] != "\n":
                    j += 1
                if j < n and src[j] == "'":
                    out.append("''")
                    i = j + 1
                    continue
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "\n":
                out.append("''")
                i += 3
                continue
        if c == '"':
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2; continue
                if src[i] == '"':
                    i += 1; break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append('""')
            continue
        out.append(c)
        i += 1
    return "".join(out)

def normalize_raw_idents(src: str) -> str:
    return re.sub(r"\br#([A-Za-z_][A-Za-z0-9_]*)", r"\1", src)

def strip_cfg_test_mods(src: str) -> str:
    out, pos = [], 0
    pat = re.compile(
        r"#\[\s*cfg\s*\(\s*test\s*\)\s*\](?:\s*#\[[^\]]*\])*\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{"
    )
    for m in pat.finditer(src):
        if m.start() < pos:
            continue
        out.append(src[pos : m.start()])
        depth, idx = 0, m.end() - 1
        while idx < len(src):
            if src[idx] == "{":
                depth += 1
            elif src[idx] == "}":
                depth -= 1
                if depth == 0:
                    idx += 1
                    break
            idx += 1
        pos = idx
    out.append(src[pos:])
    return "".join(out)

def extract_unique_fn_body(src: str, fn_name: str, file_label: str) -> str:
    matches = list(re.finditer(rf"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+{fn_name}\b[^{{]*\{{", src))
    if len(matches) != 1:
        errors.append(f"{file_label} expected exactly 1 `fn {fn_name}`, found {len(matches)}")
        return ""
    start = matches[0].end() - 1
    depth = 0
    for idx in range(start, len(src)):
        if src[idx] == "{":
            depth += 1
        elif src[idx] == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    errors.append(f"{file_label} unterminated body for `fn {fn_name}`")
    return ""

def load_clean_prod(rel: str):
    raw = pathlib.Path(rel).read_text(encoding="utf-8")
    clean = normalize_raw_idents(strip_rust_comments_and_strings(raw))
    prod = strip_cfg_test_mods(clean)
    return clean, prod

# 1. src/fs_ops/mod.rs: handle-based temp permissions in atomic_write + atomic non-blocking move_cross_device_safe
fs_clean, fs_prod = load_clean_prod("src/fs_ops/mod.rs")
aw_body = extract_unique_fn_body(fs_prod, "atomic_write", "src/fs_ops/mod.rs")
if aw_body:
    aw_norm = re.sub(r"\s+", "", aw_body)
    for needle, desc in (
        ("opts.custom_flags(edit::UNIX_NOFOLLOW_FLAGS)", "O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK temp open"),
        ("f.set_permissions(perms)", "handle-based f.set_permissions(perms)"),
        ("f.sync_all()?", "f.sync_all()?"),
    ):
        if needle not in aw_norm:
            errors.append(f"src/fs_ops/mod.rs atomic_write missing `{desc}`")
    p1 = aw_norm.find("f.set_permissions(perms)")
    p2 = aw_norm.find("f.sync_all()?")
    if p1 != -1 and p2 != -1 and p1 > p2:
        errors.append("src/fs_ops/mod.rs atomic_write must apply f.set_permissions(perms) before f.sync_all()")

mv_body = extract_unique_fn_body(fs_prod, "move_cross_device_safe", "src/fs_ops/mod.rs")
if mv_body:
    mv_norm = re.sub(r"\s+", "", mv_body)
    for needle, desc in (
        ("open_regular_file_nonblocking(path)", "non-blocking O_NOFOLLOW regular-file source open"),
        (".create_new(true)", "create_new(true) sibling temp file"),
        ("opts.custom_flags(edit::UNIX_NOFOLLOW_FLAGS)", "O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK temp open"),
        ("std::io::copy(&mutsrc_file,&muttmp_file)?", "stream copy from open handle"),
        ("tmp_file.set_permissions(src_open_meta.permissions())", "handle-based temp permissions"),
        ("tmp_file.sync_all()?", "temp file sync_all"),
        ("drop(src_file);", "explicit drop(src_file) before remove_file(path)"),
        ("fs::rename(&tmp_path,dest)", "atomic rename into dest"),
    ):
        if needle not in mv_norm:
            errors.append(f"src/fs_ops/mod.rs move_cross_device_safe missing `{desc}`")
    m1 = mv_norm.find("tmp_file.set_permissions(src_open_meta.permissions())")
    m2 = mv_norm.find("tmp_file.sync_all()?")
    m3 = mv_norm.find("drop(src_file);")
    m4 = mv_norm.find("fs::rename(&tmp_path,dest)")
    m5 = mv_norm.find("fs::remove_file(path)")
    if m1 != -1 and m2 != -1 and m1 > m2:
        errors.append("src/fs_ops/mod.rs move_cross_device_safe must apply tmp_file.set_permissions before tmp_file.sync_all()")
    if m2 != -1 and m4 != -1 and m2 > m4:
        errors.append("src/fs_ops/mod.rs move_cross_device_safe must call tmp_file.sync_all() before fs::rename")
    if m3 != -1 and m5 != -1 and m3 > m5:
        errors.append("src/fs_ops/mod.rs move_cross_device_safe must drop(src_file) before fs::remove_file(path)")

for banned_pat, desc in (
    (r"(?<!\.)\bset_permissions\s*\(", "path-based set_permissions(...)"),
    (r"\bfs::copy\s*\(", "raw fs::copy(...)"),
    (r"\buse\s+std::fs::(?:\*|\{?[^;]*\b(?:set_permissions|copy)\b)", "bare/glob std::fs::{set_permissions,copy,*} import"),
):
    if re.search(banned_pat, fs_prod):
        errors.append(f"src/fs_ops/mod.rs production code contains forbidden `{desc}`")

# 2. src/secret_io.rs: handle-based 0o600 permissions before write_all & sync_all in persist_secret_path_atomic
sec_clean, sec_prod = load_clean_prod("src/secret_io.rs")
ps_body = extract_unique_fn_body(sec_prod, "persist_secret_path_atomic", "src/secret_io.rs")
if ps_body:
    ps_norm = re.sub(r"\s+", "", ps_body)
    for needle, desc in (
        ("f.set_permissions(fs::Permissions::from_mode(0o600))?", "fail-closed handle-based f.set_permissions(0o600)?"),
        ("f.write_all(", "f.write_all(...)"),
        ("f.sync_all()", "f.sync_all()"),
    ):
        if needle not in ps_norm:
            errors.append(f"src/secret_io.rs persist_secret_path_atomic missing `{desc}`")
    s1 = ps_norm.find("f.set_permissions(fs::Permissions::from_mode(0o600))?")
    s2 = ps_norm.find("f.write_all(")
    s3 = ps_norm.find("f.sync_all()")
    if s1 != -1 and s2 != -1 and s1 > s2:
        errors.append("src/secret_io.rs persist_secret_path_atomic must apply f.set_permissions(0o600) before f.write_all")
    if s2 != -1 and s3 != -1 and s2 > s3:
        errors.append("src/secret_io.rs persist_secret_path_atomic must call f.write_all before f.sync_all")

for banned_pat, desc in (
    (r"(?<!\.)\bset_permissions\s*\(", "path-based set_permissions(...)"),
    (r"\buse\s+std::fs::(?:\*|\{?[^;]*\bset_permissions\b)", "bare/glob std::fs::{set_permissions,*} import"),
):
    if re.search(banned_pat, sec_prod):
        errors.append(f"src/secret_io.rs production code contains forbidden `{desc}`")

# 3. Active non-ignored, non-disabled TDD tests
for rel, clean_src, test_fn in (
    ("src/fs_ops/mod.rs", fs_clean, "move_cross_device_safe_replaces_readonly_dest_atomically_preserves_mode_and_rejects_fifo"),
    ("src/fs_ops/mod.rs", fs_clean, "atomic_write_preserves_existing_mode_via_open_handle"),
    ("src/secret_io.rs", sec_clean, "persist_secret_path_atomic_sets_0600_on_open_handle_and_replaces_readonly_target"),
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", clean_src)
    attrs = m.group(1) if m else ""
    if (
        not m
        or "#[test]" not in attrs
        or re.search(r"#\[\s*(?:ignore\b|cfg_attr\([^]]*\bignore\b)", attrs)
        or re.search(r"#\[\s*cfg\s*\(\s*(?:any\s*\(\s*\)|false)\s*\)\s*\]", attrs)
    ):
        errors.append(f"{rel} missing active non-ignored `#[test]` for `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("fs_ops (handle-based atomic_write + atomic non-blocking move_cross_device_safe) + secret_io (handle 0600) + 3 TDD tests verified")
PY
)"; then
  pass "179/179: Handle-Based Temp Permissions & Atomic Non-Blocking Cross-Device Move ($FS_SECRET_IO_179_OUT)"
else
  fail "179/179: Handle-Based Temp Permissions & Atomic Non-Blocking Cross-Device Move check failed"
fi

# 180. Guardrail #180: On-Disk Failed-Action Telemetry, Secret Redaction & Test-Log Isolation
if FAILURE_LOG_180_OUT="$(python3 - << 'PY'
import pathlib, re, sys

root = pathlib.Path(".")
errors = []

def read_text(rel: str) -> str:
    p = root / rel
    if not p.is_file():
        errors.append(f"missing required file: {rel}")
        return ""
    return p.read_text(encoding="utf-8")

# 1. Test-log isolation in src/guard_audit.rs
ga = read_text("src/guard_audit.rs")
if "#[cfg(test)]" not in ga or "mini-mcpd-test-logs-" not in ga:
    errors.append("src/guard_audit.rs must isolate default #[cfg(test)] logs into temp_dir() (mini-mcpd-test-logs-)")

# 2. src/failure_log.rs + src/failure_log_tests.rs ceilings and core invariants
fl = read_text("src/failure_log.rs")
flt = read_text("src/failure_log_tests.rs")
fl_lines = len(fl.splitlines())
flt_lines = len(flt.splitlines())
if fl_lines > 650:
    errors.append(f"src/failure_log.rs exceeds 650L modular ceiling ({fl_lines}L)")
if flt_lines > 300:
    errors.append(f"src/failure_log_tests.rs exceeds 300L modular ceiling ({flt_lines}L)")

for needle, desc in (
    ("crate::guard::open_log_writer", "0o600/O_NOFOLLOW open_log_writer"),
    ("crate::fs_ops::open_regular_file_nonblocking", "non-blocking regular-file tail reader"),
    ("redact_error_text", "secret redaction"),
    ("classify_failure", "failure categorization"),
    ("extract_arg_keys", "key-only argument logging"),
    ("tool-failures.jsonl", "dedicated tool-failures.jsonl log"),
):
    if needle not in fl:
        errors.append(f"src/failure_log.rs missing `{desc}` ({needle})")

# 3. Wiring across mcp, confirm_gate, shutdown, CLI, and Admin UI
for rel, needle, desc in (
    ("src/mcp.rs", "failure_log::record_tool_failure", "MCP dispatch failure hook"),
    ("src/confirm_gate.rs", "failure_log::record_tool_failure", "Confirm Gate failure hook"),
    ("src/main.rs", "failure_log::flush_failure_log", "shutdown failure log flush"),
    ("src/admin_ui/handlers_update.rs", "failure_log::flush_failure_log", "admin shutdown failure log flush"),
    ("src/cli_dispatch.rs", '"failures" | "--failures"', "CLI failures subcommand"),
    ("src/admin_ui/mod.rs", '"/api/admin/failures"', "Admin UI /api/admin/failures route"),
    ("src/admin_ui/utilities.js", "failures: '/failures'", "Admin UI failures panel route"),
    ("src/admin_ui/utilities_activity.js", 'data-util-filter="window"', "Admin UI failures window selector"),
    ("src/admin_ui/utilities_activity.js", "failures:'Review failed", "Admin UI failures help text"),
    ("src/cli_dispatch.rs", "failures [--window 24h|7d|all]", "CLI --help failures entry"),
):
    txt = read_text(rel)
    if needle not in txt:
        errors.append(f"{rel} missing {desc} (`{needle}`)")

# 4. Active non-ignored TDD tests
routes_tests = read_text("src/admin_ui/tests_routes_parity.rs")
for rel, src, test_fn in (
    ("src/failure_log_tests.rs", flt, "test_log_isolation_never_targets_real_home_config"),
    ("src/failure_log_tests.rs", flt, "redact_error_text_strips_secrets_urls_and_caps_length"),
    ("src/failure_log_tests.rs", flt, "summarize_failures_filters_by_window_groups_patterns_and_formats_text"),
    ("src/failure_log_tests.rs", flt, "record_tool_failure_persists_redacted_jsonl_to_isolated_test_log"),
    ("src/admin_ui/tests_routes_parity.rs", routes_tests, "admin_failures_route_returns_summary_and_rejects_invalid_window"),
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", src)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or "ignore" in attrs:
        errors.append(f"{rel} missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"tool-failures.jsonl + redaction + test isolation + CLI/Admin UI verified (failure_log.rs {fl_lines}/650L, failure_log_tests.rs {flt_lines}/300L)")
PY
)"; then
  pass "180/180: On-Disk Failed-Action Telemetry, Secret Redaction & Test-Log Isolation ($FAILURE_LOG_180_OUT)"
else
  fail "180/180: On-Disk Failed-Action Telemetry, Secret Redaction & Test-Log Isolation check failed"
fi

# 181. Forgiving Input Normalization & Self-Healing Error Hints (Slice 181)
if ERGONOMICS_181_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    return pathlib.Path(rel).read_text(encoding="utf-8", errors="ignore")

errors = []
erg = read_text("src/mcp/ergonomics.rs")
erg_tests = read_text("src/mcp/ergonomics_hints_tests.rs")
mcp = read_text("src/mcp.rs")

erg_lines = len(erg.splitlines())
erg_test_lines = len(erg_tests.splitlines())
if erg_lines > 300:
    errors.append(f"src/mcp/ergonomics.rs exceeds 300L modular ceiling ({erg_lines}L)")
if erg_test_lines > 240:
    errors.append(f"src/mcp/ergonomics_hints_tests.rs exceeds 240L modular ceiling ({erg_test_lines}L)")

for needle, desc in (
    ("pub(crate) fn normalize_tool_args", "forgiving alias normalizer"),
    ("pub(crate) fn recovery_hint_for_error", "actionable recovery hint classifier"),
    ("pub(crate) fn attach_recovery_hint", "idempotent Err hint wrapper"),
    ("pub(crate) fn enrich_error_result", "MCP content error hint enricher"),
    ("result_is_blocked", "blocked payload skip guard"),
):
    if needle not in erg:
        errors.append(f"src/mcp/ergonomics.rs missing {desc} (`{needle}`)")

# Security invariant: normalize_tool_args must run BEFORE enforce_tool_policy in src/mcp.rs (single & batch)
norm_pos = mcp.find("normalize_tool_args(name, &mut effective_args)")
policy_pos = mcp.find("policy::enforce_tool_policy(perms, name, &mut effective_args)")
if norm_pos < 0:
    errors.append("src/mcp.rs missing normalize_tool_args(name, &mut effective_args) call")
elif policy_pos < 0 or norm_pos > policy_pos:
    errors.append("src/mcp.rs must run normalize_tool_args BEFORE policy::enforce_tool_policy")

bnorm_pos = mcp.find('normalize_tool_args("batch", &mut batch_args)')
bpolicy_pos = mcp.find('policy::enforce_tool_policy(perms, "batch", &mut batch_args)')
if bnorm_pos < 0:
    errors.append('src/mcp.rs missing normalize_tool_args("batch", &mut batch_args) call')
elif bpolicy_pos < 0 or bnorm_pos > bpolicy_pos:
    errors.append('src/mcp.rs must run normalize_tool_args("batch", ...) BEFORE batch policy check')

for needle, desc in (
    ("enrich_error_result(name, &mut val)", "structured isError hint enrichment"),
    ("attach_recovery_hint(name,", "Err(e) hint attachment"),
):
    if needle not in mcp:
        errors.append(f"src/mcp.rs missing {desc} (`{needle}`)")

for test_fn in (
    "normalize_tool_args_maps_common_aliases_without_overwriting_canonical",
    "normalize_tool_args_preserves_canonical_and_runs_before_policy",
    "normalize_tool_args_handles_browser_act_top_level_and_steps",
    "recovery_hint_for_error_gives_actionable_guidance",
    "attach_recovery_hint_is_idempotent_and_concise",
    "enrich_error_result_adds_hint_and_skips_blocked_payloads",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", erg_tests)
    attrs = m.group(1) if m else ""
    if not m or "#[test]" not in attrs or "ignore" in attrs:
        errors.append(f"src/mcp/ergonomics_hints_tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"alias normalization (pre-policy, single+batch) + self-healing hints verified (ergonomics.rs {erg_lines}/300L, ergonomics_hints_tests.rs {erg_test_lines}/240L)")
PY
)"; then
  pass "181/181: Forgiving Input Normalization & Self-Healing Error Hints ($ERGONOMICS_181_OUT)"
else
  fail "181/181: Forgiving Input Normalization & Self-Healing Error Hints check failed"
fi

# 182. Action Aliases, Semantic Tool Suggestions & Batch/Hint Polish (Slice 182)
if ALIASES_182_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    return pathlib.Path(rel).read_text(encoding="utf-8", errors="ignore")

errors = []
al = read_text("src/mcp/ergonomics_aliases.rs")
al_tests = read_text("src/mcp/ergonomics_aliases_tests.rs")
erg = read_text("src/mcp/ergonomics.rs")
proto = read_text("src/mcp/protocol.rs")

al_lines = len(al.splitlines())
al_test_lines = len(al_tests.splitlines())
if al_lines > 180:
    errors.append(f"src/mcp/ergonomics_aliases.rs exceeds 180L modular ceiling ({al_lines}L)")
if al_test_lines > 180:
    errors.append(f"src/mcp/ergonomics_aliases_tests.rs exceeds 180L modular ceiling ({al_test_lines}L)")

for needle, desc in (
    ("pub(crate) fn semantic_tool_alias", "semantic unknown-tool alias mapper"),
    ("pub(super) fn normalize_action_alias", "action enum alias normalizer"),
):
    if needle not in al:
        errors.append(f"src/mcp/ergonomics_aliases.rs missing {desc} (`{needle}`)")

if "semantic_tool_alias(&needle)" not in proto:
    errors.append("src/mcp/protocol.rs must consult semantic_tool_alias in suggest_closest_tool_in")
if ".map(str::trim)" not in erg:
    errors.append("src/mcp/ergonomics.rs must trim batch sub_tool before normalization")
if 'low.contains("\\"hint\\":")' not in erg:
    errors.append('src/mcp/ergonomics.rs must check "\\"hint\\":" alongside "hint:" in enrich_error_result')

for test_fn in (
    "normalize_action_aliases_across_fs_browser_desktop_and_pty",
    "normalize_batch_trims_sub_tool_and_enforces_policy_precheck",
    "enrich_error_result_dedupes_json_hint_in_content_blocks",
    "semantic_tool_alias_suggests_canonical_and_respects_filtered_defs",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", al_tests)
    attrs = m.group(1) if m else ""
    if not m or "#[test]" not in attrs or "ignore" in attrs:
        errors.append(f"src/mcp/ergonomics_aliases_tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"action aliases + semantic tool suggestions + batch/hint polish verified (ergonomics_aliases.rs {al_lines}/180L, ergonomics_aliases_tests.rs {al_test_lines}/180L)")
PY
)"; then
  pass "182/182: Action Aliases, Semantic Tool Suggestions & Batch/Hint Polish ($ALIASES_182_OUT)"
else
  fail "182/182: Action Aliases, Semantic Tool Suggestions & Batch/Hint Polish check failed"
fi

# 183. Permission-Scoped Unknown-Tool Errors & Safe Scalar Coercion (Slice 183)
if SCALAR_183_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    return pathlib.Path(rel).read_text(encoding="utf-8", errors="ignore")

errors = []
al = read_text("src/mcp/ergonomics_aliases.rs")
al_tests = read_text("src/mcp/ergonomics_aliases_tests.rs")
proto = read_text("src/mcp/protocol.rs")
mcp = read_text("src/mcp.rs")

if "pub(super) fn unknown_tool_error_for_perms" not in proto:
    errors.append("src/mcp/protocol.rs missing unknown_tool_error_for_perms")
if "filtered_tool_definitions(perms)" not in proto:
    errors.append("src/mcp/protocol.rs must use filtered_tool_definitions(perms) in unknown_tool_error_for_perms")
if "unknown_tool_error_for_perms(name, perms)" not in mcp:
    errors.append("src/mcp.rs must call unknown_tool_error_for_perms(name, perms)")
mcp_prod = mcp.split("#[cfg(test)]", 1)[0]
if re.search(r"\bunknown_tool_error\s*\(", mcp_prod):
    errors.append("src/mcp.rs non-test code must not call legacy unknown_tool_error(")

if "pub(super) fn coerce_common_scalars" not in al:
    errors.append("src/mcp/ergonomics_aliases.rs missing coerce_common_scalars")
# Security & schema invariant: coerce_common_scalars must NEVER list sudo, confirm_destructive, or string tab_id
coerce_idx = al.find("pub(super) fn coerce_common_scalars")
coerce_tail = al[coerce_idx:] if coerce_idx >= 0 else ""
coerce_end = coerce_tail.find("\n}\n")
coerce_body = coerce_tail[: coerce_end + 3] if coerce_end >= 0 else coerce_tail
for forbidden in ('"sudo"', '"confirm_destructive"', '"tab_id"'):
    if forbidden in coerce_body:
        errors.append(f"coerce_common_scalars must NEVER coerce {forbidden}")

test_fn = "coerce_common_scalars_parses_safe_fields_and_never_touches_security_flags"
m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", al_tests)
attrs = m.group(1) if m else ""
if not m or "#[test]" not in attrs or "ignore" in attrs:
    errors.append(f"src/mcp/ergonomics_aliases_tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"permission-scoped unknown_tool_error + safe scalar coercion verified (ergonomics_aliases.rs {len(al.splitlines())}/180L, protocol.rs {len(proto.splitlines())}/280L)")
PY
)"; then
  pass "183/183: Permission-Scoped Unknown-Tool Errors & Safe Scalar Coercion ($SCALAR_183_OUT)"
else
  fail "183/183: Permission-Scoped Unknown-Tool Errors & Safe Scalar Coercion check failed"
fi

# 184. Batch Call Aliases & CamelCase Post-Promotion Coercion (Slice 184)
if CAMEL_184_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    return pathlib.Path(rel).read_text(encoding="utf-8", errors="ignore")

errors = []
erg = read_text("src/mcp/ergonomics.rs")
al = read_text("src/mcp/ergonomics_aliases.rs")
hints_tests = read_text("src/mcp/ergonomics_hints_tests.rs")

for needle in (
    'promote_alias(call_obj, "tool", &["name"])',
    'promote_alias(call_obj, "args", &["arguments", "params"])',
    'promote_alias(obj, "continue_on_error", &["continueOnError"])',
    'promote_alias(obj, "timeout_ms", &["timeoutMs"])',
):
    if needle not in erg:
        errors.append(f"src/mcp/ergonomics.rs missing `{needle}`")

for forbidden in ('"confirmDestructive"', '"confirm_destructive"', '"sudo"'):
    if forbidden in erg:
        errors.append(f"src/mcp/ergonomics.rs must NEVER alias or touch security flag {forbidden}")
    if forbidden in al:
        errors.append(f"src/mcp/ergonomics_aliases.rs must NEVER alias or touch security flag {forbidden}")

# Ordering invariant: coerce_common_scalars(obj) must run strictly AFTER `match tool { ... }` at function top-level depth
def strip_rust_comments_and_strings(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
        elif c == "/" and nxt == "*":
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
        elif c == "r" and i + 1 < n and (src[i + 1] == '"' or src[i + 1] == "#"):
            j = i + 1
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                hashes = j - (i + 1)
                closing = '"' + ("#" * hashes)
                end_pos = src.find(closing, j + 1)
                out.append('""')
                i = (end_pos + len(closing)) if end_pos >= 0 else n
            else:
                out.append(c)
                i += 1
        elif c == "'" and i + 2 < n:
            if src[i + 1] == "\\" and i + 3 < n and src[i + 3] == "'":
                out.append("''")
                i += 4
            elif src[i + 1] != "'" and src[i + 2] == "'":
                out.append("''")
                i += 3
            else:
                out.append(c)
                i += 1
        elif c == '"':
            out.append('"')
            i += 1
            while i < n and src[i] != '"':
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    i += 1
            if i < n:
                out.append('"')
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)

erg_clean = strip_rust_comments_and_strings(erg)
norm_sig = erg_clean.find("pub(crate) fn normalize_tool_args")
if norm_sig < 0:
    errors.append("src/mcp/ergonomics.rs missing pub(crate) fn normalize_tool_args")
else:
    fn_open = erg_clean.find("{", norm_sig)
    depth = 0
    fn_end = -1
    match_start = erg_clean.find("match tool {", fn_open)
    match_close = -1
    in_match = False
    for idx in range(fn_open, len(erg_clean)):
        ch = erg_clean[idx]
        if ch == "{":
            depth += 1
            if match_start >= 0 and idx == match_start + len("match tool "):
                in_match = True
        elif ch == "}":
            depth -= 1
            if in_match and depth == 1:
                match_close = idx
                in_match = False
            if depth == 0:
                fn_end = idx
                break
    if fn_end < 0 or match_start < 0 or match_close < 0 or match_close >= fn_end:
        errors.append("normalize_tool_args missing complete `match tool { ... }` block")
    else:
        tail = erg_clean[match_close + 1 : fn_end]
        # Verify coerce_common_scalars(obj); appears at top-level depth (0 relative to fn body) after match_close
        rel_depth = 0
        found_top_level = False
        target = "aliases::coerce_common_scalars(obj);"
        for idx in range(len(tail)):
            ch = tail[idx]
            if ch == "{":
                rel_depth += 1
            elif ch == "}":
                rel_depth -= 1
            elif rel_depth == 0 and tail.startswith(target, idx):
                found_top_level = True
                break
        if not found_top_level:
            errors.append("normalize_tool_args must call aliases::coerce_common_scalars(obj); at top-level AFTER `match tool { ... }`")

test_fn = "normalize_batch_mcp_aliases_and_camelcase_coercion"
m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", hints_tests)
attrs = m.group(1) if m else ""
if not m or "#[test]" not in attrs or "ignore" in attrs:
    errors.append(f"src/mcp/ergonomics_hints_tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"batch MCP aliases + camelCase post-promotion coercion verified (ergonomics.rs {len(erg.splitlines())}/300L, ergonomics_aliases.rs {len(al.splitlines())}/180L)")
PY
)"; then
  pass "184/184: Batch Call Aliases & CamelCase Post-Promotion Coercion ($CAMEL_184_OUT)"
else
  fail "184/184: Batch Call Aliases & CamelCase Post-Promotion Coercion check failed"
fi

# 185. Unknown-Parameter Typo Hints & CamelCase Coverage (Slice 185)
if PARAMS_185_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    p = pathlib.Path(rel)
    if not p.exists():
        return ""
    return p.read_text(encoding="utf-8", errors="ignore")

def strip_rust_comments_and_strings(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
        elif c == "/" and nxt == "*":
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
        elif c == "r" and i + 1 < n and (src[i + 1] == '"' or src[i + 1] == "#"):
            j = i + 1
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                hashes = j - (i + 1)
                closing = '"' + ("#" * hashes)
                end_pos = src.find(closing, j + 1)
                out.append('""')
                i = (end_pos + len(closing)) if end_pos >= 0 else n
            else:
                out.append(c)
                i += 1
        elif c == "'" and i + 2 < n:
            if src[i + 1] == "\\" and i + 3 < n and src[i + 3] == "'":
                out.append("''")
                i += 4
            elif src[i + 1] != "'" and src[i + 2] == "'":
                out.append("''")
                i += 3
            else:
                out.append(c)
                i += 1
        elif c == '"':
            out.append('"')
            i += 1
            while i < n and src[i] != '"':
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    i += 1
            if i < n:
                out.append('"')
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)

errors = []
params = read_text("src/mcp/ergonomics_params.rs")
ptests = read_text("src/mcp/ergonomics_params_tests.rs")
proto = read_text("src/mcp/protocol.rs")
mcp = read_text("src/mcp.rs")
erg = read_text("src/mcp/ergonomics.rs")

if not params:
    errors.append("missing src/mcp/ergonomics_params.rs")
elif len(params.splitlines()) > 160:
    errors.append(f"src/mcp/ergonomics_params.rs exceeds 160L ceiling ({len(params.splitlines())}L)")

if not ptests:
    errors.append("missing src/mcp/ergonomics_params_tests.rs")
elif len(ptests.splitlines()) > 180:
    errors.append(f"src/mcp/ergonomics_params_tests.rs exceeds 180L ceiling ({len(ptests.splitlines())}L)")

if len(mcp.splitlines()) > 520:
    errors.append(f"src/mcp.rs exceeds 520L ceiling ({len(mcp.splitlines())}L)")
if len(erg.splitlines()) > 300:
    errors.append(f"src/mcp/ergonomics.rs exceeds 300L ceiling ({len(erg.splitlines())}L)")

if "pub(super) fn levenshtein(" not in strip_rust_comments_and_strings(proto):
    errors.append("src/mcp/protocol.rs must expose `pub(super) fn levenshtein(`")

params_clean = strip_rust_comments_and_strings(params)
for needle in (
    "pub(crate) fn unknown_param_hint",
    "pub(crate) fn attach_unknown_param_hint",
    "pub(crate) fn enrich_unknown_param_hint",
    "if result_is_blocked(val)",
    "filtered_tool_definitions(perms)",
):
    if needle not in params_clean:
        errors.append(f"src/mcp/ergonomics_params.rs missing `{needle}`")

mcp_prod = strip_rust_comments_and_strings(mcp.split("#[cfg(test)]", 1)[0])
if "enrich_unknown_param_hint(name, &args, perms, &mut val)" not in mcp_prod:
    errors.append("src/mcp.rs missing `enrich_unknown_param_hint(name, &args, perms, &mut val)`")
if mcp_prod.count("attach_unknown_param_hint(") < 2:
    errors.append("src/mcp.rs must call `attach_unknown_param_hint(` on both non-content and Err paths")

for test_fn in (
    "normalize_camelcase_aliases_for_fs_read_fs_search_and_pty_start",
    "unknown_param_hint_suggests_typos_and_ignores_aliases_and_internal_keys",
    "attach_and_enrich_unknown_param_hint_merge_idempotently_and_skip_blocked",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", ptests)
    attrs = m.group(1) if m else ""
    if not m or "#[test]" not in attrs or "ignore" in attrs:
        errors.append(f"src/mcp/ergonomics_params_tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"unknown-param typo hints + camelCase coverage verified (ergonomics_params.rs {len(params.splitlines())}/160L, ergonomics_params_tests.rs {len(ptests.splitlines())}/180L, mcp.rs {len(mcp.splitlines())}/520L)")
PY
)"; then
  pass "185/185: Unknown-Parameter Typo Hints & CamelCase Coverage ($PARAMS_185_OUT)"
else
  fail "185/185: Unknown-Parameter Typo Hints & CamelCase Coverage check failed"
fi

# 186. Batch Sub-Call Recovery & Unknown-Parameter Hints (Slice 186)
if BATCH_186_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    p = pathlib.Path(rel)
    return p.read_text(encoding="utf-8", errors="ignore") if p.exists() else ""

def strip_rust(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        c, nxt = src[i], (src[i + 1] if i + 1 < n else "")
        if c == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
        elif c == "/" and nxt == "*":
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1; i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1; i += 2
                else:
                    if src[i] == "\n": out.append("\n")
                    i += 1
        elif c == "r" and i + 1 < n and (src[i + 1] == '"' or src[i + 1] == "#"):
            j = i + 1
            while j < n and src[j] == "#": j += 1
            if j < n and src[j] == '"':
                closing = '"' + ("#" * (j - (i + 1)))
                end_pos = src.find(closing, j + 1)
                out.append('""')
                i = (end_pos + len(closing)) if end_pos >= 0 else n
            else:
                out.append(c); i += 1
        elif c == "'" and i + 2 < n:
            if src[i + 1] == "\\" and i + 3 < n and src[i + 3] == "'":
                out.append("''"); i += 4
            elif src[i + 1] != "'" and src[i + 2] == "'":
                out.append("''"); i += 3
            else:
                out.append(c); i += 1
        elif c == '"':
            out.append('"'); i += 1
            while i < n and src[i] != '"':
                i += 2 if (src[i] == "\\" and i + 1 < n) else 1
            if i < n: out.append('"'); i += 1
        else:
            out.append(c); i += 1
    return "".join(out)

errors = []
batch = read_text("src/mcp/batch.rs")
btests = read_text("src/mcp/batch_tests.rs")
params = read_text("src/mcp/ergonomics_params.rs")

if len(batch.splitlines()) > 580:
    errors.append(f"src/mcp/batch.rs exceeds 580L ceiling ({len(batch.splitlines())}L)")
if len(btests.splitlines()) > 400:
    errors.append(f"src/mcp/batch_tests.rs exceeds 400L ceiling ({len(btests.splitlines())}L)")

batch_prod = strip_rust(batch)
for needle in (
    "handle_batch_with_perms(args, Some(perms),",
    "fn enrich_batch_step_ok(",
    "fn enrich_batch_step_err(",
    "!result_is_blocked(val) && result_is_error(val)",
    "attach_unknown_param_hint(",
    "attach_recovery_hint(",
):
    if needle not in batch_prod:
        errors.append(f"src/mcp/batch.rs missing `{needle}`")

# Must invoke both helpers on both parallel and sequential paths (1 def + >=2 calls = >=3 occurrences)
if batch_prod.count("enrich_batch_step_ok(") < 3:
    errors.append("src/mcp/batch.rs must call enrich_batch_step_ok on both parallel and sequential paths")
if batch_prod.count("enrich_batch_step_err(") < 3:
    errors.append("src/mcp/batch.rs must call enrich_batch_step_err on both parallel and sequential paths")

params_clean = strip_rust(params)
if "c_len >= 3" not in params_clean:
    errors.append("src/mcp/ergonomics_params.rs must guard substring matching with `c_len >= 3`")

for test_fn in (
    "batch_subcall_errors_attach_recovery_and_unknown_param_hints_seq_and_par",
    "batch_subcall_hints_skip_blocked_and_respect_disabled_tools",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", btests)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "tokio::test" not in attrs) or "ignore" in attrs:
        errors.append(f"src/mcp/batch_tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"batch sub-call hints + c_len>=3 guard verified (batch.rs {len(batch.splitlines())}/580L, batch_tests.rs {len(btests.splitlines())}/400L, ergonomics_params.rs {len(params.splitlines())}/160L)")
PY
)"; then
  pass "186/186: Batch Sub-Call Recovery & Unknown-Parameter Hints ($BATCH_186_OUT)"
else
  fail "186/186: Batch Sub-Call Recovery & Unknown-Parameter Hints check failed"
fi

# 187. Admin UI LF Normalization & WHATWG HTML5 CSP Hash Integrity (Slice 187)
if UI_CSP_187_OUT="$(python3 - <<'PY'
import re, sys
from pathlib import Path

def read_text(rel: str) -> str:
    return Path(rel).read_text(encoding="utf-8")

def strip_rust_comments(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        c, nxt = src[i], (src[i + 1] if i + 1 < n else "")
        if c == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
        elif c == "/" and nxt == "*":
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1; i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1; i += 2
                else:
                    if src[i] == "\n": out.append("\n")
                    i += 1
        elif c == "r" and i + 1 < n and (src[i + 1] == '"' or src[i + 1] == "#"):
            j = i + 1
            while j < n and src[j] == "#": j += 1
            if j < n and src[j] == '"':
                closing = '"' + ("#" * (j - (i + 1)))
                end_pos = src.find(closing, j + 1)
                end_idx = (end_pos + len(closing)) if end_pos >= 0 else n
                out.append(src[i:end_idx]); i = end_idx
            else:
                out.append(c); i += 1
        elif c == '"':
            start = i; i += 1
            while i < n and src[i] != '"':
                i += 2 if (src[i] == "\\" and i + 1 < n) else 1
            if i < n: i += 1
            out.append(src[start:i])
        else:
            out.append(c); i += 1
    return "".join(out)

errors = []
mod_rs = strip_rust_comments(read_text("src/admin_ui/mod.rs"))
http_rs = strip_rust_comments(read_text("src/admin_ui/http.rs"))
tests_rs = read_text("src/admin_ui/tests.rs")
gitattrs = read_text(".gitattributes")

if "fn normalize_html_newlines(" not in mod_rs:
    errors.append("src/admin_ui/mod.rs missing `fn normalize_html_newlines(`")
if '.replace("\\r\\n", "\\n").replace(\'\\r\', "\\n")' not in mod_rs:
    errors.append("src/admin_ui/mod.rs normalize_html_newlines must normalize both CRLF and bare CR to LF")

render_m = re.search(r"fn\s+render_admin_html\s*\(\)\s*->\s*String\s*\{(.*?)\n\}", mod_rs, re.S)
if not render_m or "normalize_html_newlines(" not in render_m.group(1):
    errors.append("src/admin_ui/mod.rs render_admin_html() must normalize newlines via normalize_html_newlines()")

csp_m = re.search(r"fn\s+build_ui_csp\s*\([^)]*\)\s*->\s*String\s*\{(.*?)\n\}", http_rs, re.S)
if not csp_m:
    errors.append("src/admin_ui/http.rs missing fn build_ui_csp()")
else:
    csp_body = csp_m.group(1)
    norm_idx = csp_body.find("normalize_html_newlines(")
    sha_idx = csp_body.find("sha256_bytes(")
    if norm_idx < 0 or sha_idx < 0 or norm_idx >= sha_idx:
        errors.append("src/admin_ui/http.rs build_ui_csp() must call normalize_html_newlines() before sha256_bytes()")

if "src/admin_ui/** text=auto eol=lf" not in gitattrs:
    errors.append(".gitattributes must pin `src/admin_ui/** text=auto eol=lf`")

for test_fn in (
    "admin_ui_csp_hash_normalizes_crlf_and_cr_line_endings",
    "admin_ui_render_html_contains_no_carriage_returns_and_matches_lf_csp",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*fn\s+{test_fn}\b", tests_rs)
    attrs = m.group(1) if m else ""
    if not m or "#[test]" not in attrs or "ignore" in attrs:
        errors.append(f"src/admin_ui/tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("Admin UI LF normalization + WHATWG HTML5 CSP hash integrity + .gitattributes verified")
PY
)"; then
  pass "187/187: Admin UI LF Normalization & CSP Hash Integrity ($UI_CSP_187_OUT)"
else
  fail "187/187: Admin UI LF Normalization & CSP Hash Integrity check failed"
fi

# 188. Browser CDP Tab-ID Auto-Routing & Extension-Tab CDP-Only Inspect Error (Slice 188)
if BROWSER_188_OUT="$(python3 - <<'PY'
import re, sys
from pathlib import Path

def read_text(rel: str) -> str:
    return Path(rel).read_text(encoding="utf-8")

def strip_rust_comments(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        c, nxt = src[i], (src[i + 1] if i + 1 < n else "")
        if c == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
        elif c == "/" and nxt == "*":
            depth, i = 1, i + 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1; i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1; i += 2
                else:
                    if src[i] == "\n": out.append("\n")
                    i += 1
        elif c == "r" and i + 1 < n and (src[i + 1] == '"' or src[i + 1] == "#"):
            j = i + 1
            while j < n and src[j] == "#": j += 1
            if j < n and src[j] == '"':
                closing = '"' + ("#" * (j - (i + 1)))
                end_pos = src.find(closing, j + 1)
                end_idx = (end_pos + len(closing)) if end_pos >= 0 else n
                out.append(src[i:end_idx]); i = end_idx
            else:
                out.append(c); i += 1
        elif c == '"':
            start = i; i += 1
            while i < n and src[i] != '"':
                i += 2 if (src[i] == "\\" and i + 1 < n) else 1
            if i < n: i += 1
            out.append(src[start:i])
        else:
            out.append(c); i += 1
    return "".join(out)

errors = []
transport = strip_rust_comments(read_text("src/browser/transport.rs"))
inspect = strip_rust_comments(read_text("src/browser/inspect.rs"))
ttests = read_text("src/browser/transport_tests.rs")

for needle in (
    "fn is_cdp_only_inspect_mode(",
    "fn is_cdp_target_id(",
    "fn is_extension_tab_id(",
    "fn cdp_only_inspect_extension_tab_error(",
    "fn select_with_tab_state(",
    "tab_id.is_some_and(is_cdp_target_id)",
):
    if needle not in transport:
        errors.append(f"src/browser/transport.rs missing `{needle}`")

if transport.count("select_with_tab_state(") < 3:
    errors.append("src/browser/transport.rs must call select_with_tab_state() from both select() and select_for_inspect()")

inspect_fn = re.search(r"pub\s+async\s+fn\s+inspect\s*\(.*?\n    \}", inspect, re.S)
if not inspect_fn:
    errors.append("src/browser/inspect.rs missing pub async fn inspect()")
else:
    body = inspect_fn.group(0)
    err_idx = body.find("cdp_only_inspect_extension_tab_error(")
    prof_idx = body.find("self.resolve_profile(args)")
    if err_idx < 0 or prof_idx < 0 or err_idx >= prof_idx:
        errors.append("src/browser/inspect.rs inspect() must check cdp_only_inspect_extension_tab_error() before resolve_profile(args)")

for test_fn in (
    "auto_transport_routes_cdp_hex_tab_id_to_cdp_and_preserves_explicit_override",
    "cdp_only_inspect_mode_rejects_extension_tab_id_with_actionable_error",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*fn\s+{test_fn}\b", ttests)
    attrs = m.group(1) if m else ""
    if not m or "#[test]" not in attrs or "ignore" in attrs:
        errors.append(f"src/browser/transport_tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("CDP hex tab_id auto-routing + CDP-only inspect extension-tab guard verified")
PY
)"; then
  pass "188/188: Browser CDP Tab-ID Auto-Routing & Inspect Guard ($BROWSER_188_OUT)"
else
  fail "188/188: Browser CDP Tab-ID Auto-Routing & Inspect Guard check failed"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "Guardrails FAILED." >&2
  exit 1
fi

# Guardrail 189: fs_edit multi-line anchor hint disambiguation & single-source inspect mode classification
if EDIT_189_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    p = pathlib.Path(rel)
    if not p.exists():
        print(f"missing {rel}", file=sys.stderr)
        sys.exit(1)
    return p.read_text(encoding="utf-8")

errors = []
hints = read_text("src/fs_ops/edit_hints.rs")
ml = read_text("src/fs_ops/edit_hints_multiline.rs")
etests = read_text("src/fs_ops/edit_hints_tests.rs")
transport = read_text("src/browser/transport.rs")
itests = read_text("src/browser/inspect_tests.rs")

for needle in (
    "fn multiline_anchor_hint(",
    "MAX_ANCHOR_PROBES",
    "MAX_ANCHOR_CANDIDATES",
    "MIN_DISTINCTIVE_ANCHOR_CHARS",
):
    if needle not in ml:
        errors.append(f"src/fs_ops/edit_hints_multiline.rs missing `{needle}`")

if "multiline::multiline_anchor_hint(" not in hints:
    errors.append("src/fs_ops/edit_hints.rs must call multiline::multiline_anchor_hint() from closest_line_hint()")

for needle in (
    "enum InspectTransportSupport",
    "fn classify_inspect_mode(",
):
    if needle not in transport:
        errors.append(f"src/browser/transport.rs missing `{needle}`")

if transport.count("classify_inspect_mode(") < 3:
    errors.append("src/browser/transport.rs must use classify_inspect_mode() in both is_extension_inspect_mode() and is_cdp_only_inspect_mode()")

for test_fn in (
    "closest_line_hint_disambiguates_generic_first_line_in_multiline_needle",
    "closest_line_hint_anchors_on_subsequent_line_when_first_line_drifted",
    "closest_line_hint_reports_all_trimmed_lines_match_for_indentation_only_multiline_diff",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*fn\s+{test_fn}\b", etests)
    attrs = m.group(1) if m else ""
    if not m or "#[test]" not in attrs or "ignore" in attrs:
        errors.append(f"src/fs_ops/edit_hints_tests.rs missing active non-ignored test `{test_fn}`")

if "cdp_only_ext_tab_err" not in itests:
    errors.append("src/browser/inspect_tests.rs missing async fail-fast cdp_only_ext_tab_err assertion")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("multiline_anchor_hint + unified classify_inspect_mode + async inspect fail-fast verified")
PY
)"; then
  pass "189/189: fs_edit Multiline Anchor Hints & Unified Inspect Mode Classification ($EDIT_189_OUT)"
else
  fail "189/189: fs_edit Multiline Anchor Hints & Unified Inspect Mode Classification check failed"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "Guardrails FAILED." >&2
  exit 1
fi

# Guardrail 190: fs_read & fs_edit NotFound self-healing sibling/ancestor path hints
if PATH_190_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    p = pathlib.Path(rel)
    if not p.exists():
        print(f"missing {rel}", file=sys.stderr)
        sys.exit(1)
    return p.read_text(encoding="utf-8")

errors = []
ph = read_text("src/fs_ops/path_hints.rs")
pht = read_text("src/fs_ops/path_hints_tests.rs")
read_rs = read_text("src/fs_ops/read.rs")
edit_rs = read_text("src/fs_ops/edit.rs")

for needle in (
    "fn missing_path_hint(",
    "MAX_SUGGEST_DIR_ENTRIES",
    "MAX_SUGGESTIONS",
    "MAX_ANCESTOR_WALK",
    "wants_dotfile",
):
    if needle not in ph:
        errors.append(f"src/fs_ops/path_hints.rs missing `{needle}`")

if "path_hints::missing_path_hint(" not in read_rs:
    errors.append("src/fs_ops/read.rs must call path_hints::missing_path_hint() on NotFound")
if "path_hints::missing_path_hint(" not in edit_rs:
    errors.append("src/fs_ops/edit.rs must call path_hints::missing_path_hint() on NotFound")

for test_fn in (
    "fs_read_not_found_suggests_closest_sibling_filename_and_preserves_prefix",
    "fs_read_not_found_suggests_case_insensitive_match",
    "fs_edit_not_found_suggests_closest_sibling_filename",
    "fs_read_not_found_missing_parent_suggests_nearest_existing_ancestor",
    "missing_path_hint_skips_unrelated_files_and_sensitive_dotfiles",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", pht)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or "ignore" in attrs:
        errors.append(f"src/fs_ops/path_hints_tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("missing_path_hint wired in fs_read + fs_edit with dotfile guard and 5 active tests verified")
PY
)"; then
  pass "190/190: fs_read & fs_edit NotFound Self-Healing Path Hints ($PATH_190_OUT)"
else
  fail "190/190: fs_read & fs_edit NotFound Self-Healing Path Hints check failed"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "Guardrails FAILED." >&2
  exit 1
fi

# Guardrail 191: fs_search, fs_list & shell_exec/pty_start validate_cwd NotFound path hints
if PATH_191_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    p = pathlib.Path(rel)
    if not p.exists():
        print(f"missing {rel}", file=sys.stderr)
        sys.exit(1)
    return p.read_text(encoding="utf-8")

errors = []
ph = read_text("src/fs_ops/path_hints.rs")
pht = read_text("src/fs_ops/path_hints_tests.rs")
search_rs = read_text("src/fs_ops/search.rs")
exec_rs = read_text("src/shell/exec.rs")

for needle in ("fn missing_dir_hint(", "fn missing_path_hint_scoped(", "check_path_scope"):
    if needle not in ph:
        errors.append(f"src/fs_ops/path_hints.rs missing `{needle}`")

parts = search_rs.split("pub async fn fs_list(", 1)
if len(parts) != 2:
    errors.append("src/fs_ops/search.rs missing `pub async fn fs_list(`")
else:
    search_part, list_part = parts
    if "missing_path_hint_scoped(" not in search_part:
        errors.append("src/fs_ops/search.rs must wire missing_path_hint_scoped() in fs_search")
    if "missing_path_hint_scoped(" not in list_part:
        errors.append("src/fs_ops/search.rs must wire missing_path_hint_scoped() in fs_list")
if "crate::fs_ops::missing_dir_hint(" not in exec_rs:
    errors.append("src/shell/exec.rs must wire crate::fs_ops::missing_dir_hint() in validate_cwd()")

for test_fn in (
    "fs_search_not_found_errors_with_sibling_hint_instead_of_empty_matches",
    "fs_list_not_found_suggests_closest_sibling_and_preserves_prefix",
    "fs_search_and_list_hints_respect_denied_paths",
    "shell_exec_invalid_cwd_not_found_suggests_directory_only_and_skips_files",
    "shell_exec_invalid_cwd_missing_parent_suggests_nearest_existing_ancestor",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", pht)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or "ignore" in attrs:
        errors.append(f"src/fs_ops/path_hints_tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("missing_path_hint_scoped + missing_dir_hint wired in fs_search, fs_list, and validate_cwd with 5 active tests verified")
PY
)"; then
  pass "191/191: fs_search, fs_list & validate_cwd NotFound Path Hints ($PATH_191_OUT)"
else
  fail "191/191: fs_search, fs_list & validate_cwd NotFound Path Hints check failed"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "Guardrails FAILED." >&2
  exit 1
fi

# Guardrail 192: browser_eval dialog-aware CDP dispatch & exception parity
if EVAL_192_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    p = pathlib.Path(rel)
    if not p.exists():
        print(f"missing {rel}", file=sys.stderr)
        sys.exit(1)
    return p.read_text(encoding="utf-8")

errors = []
inspect_rs = read_text("src/browser/inspect.rs")
tests_rs = read_text("src/browser/inspect_tests.rs")

if "fn format_eval_cdp_response(" not in inspect_rs:
    errors.append("src/browser/inspect.rs missing `fn format_eval_cdp_response(`")

m_eval = re.search(r"pub async fn eval\b.*?(?=pub async fn inspect\b)", inspect_rs, re.S)
if not m_eval:
    errors.append("src/browser/inspect.rs missing `pub async fn eval` block")
else:
    eval_body = m_eval.group(0)
    for needle in (
        "pending_dialog_snapshot()",
        "call_tab_cdp_dialog_aware(",
        "is_cdp_timeout_error(",
        "format_eval_cdp_response(",
    ):
        if needle not in eval_body:
            errors.append(f"BrowserEngine::eval missing `{needle}`")
    if re.search(r"\bcall_tab_cdp\s*\(", eval_body):
        errors.append("BrowserEngine::eval must not call raw call_tab_cdp(); use call_tab_cdp_dialog_aware()")

for test_fn in (
    "eval_cdp_response_formats_dialog_opened_as_blocked_payload",
    "eval_cdp_response_surfaces_fetch_and_expression_exceptions",
    "eval_cdp_response_extracts_result_and_fetch_values_or_null",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", tests_rs)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or "ignore" in attrs:
        errors.append(f"src/browser/inspect_tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("browser_eval dialog-aware CDP dispatch + format_eval_cdp_response + 3 active tests verified")
PY
)"; then
  pass "192/192: browser_eval Dialog-Aware CDP Dispatch & Exception Parity ($EVAL_192_OUT)"
else
  fail "192/192: browser_eval Dialog-Aware CDP Dispatch & Exception Parity check failed"
fi

# Guardrail 193: dialog-aware Page.navigate & errorText parity in browser_act & browser_tabs
if NAV_193_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    p = pathlib.Path(rel)
    if not p.exists():
        print(f"missing {rel}", file=sys.stderr)
        sys.exit(1)
    return p.read_text(encoding="utf-8")

def extract_brace_block(src: str, start_idx: int) -> str:
    brace = src.find("{", start_idx)
    if brace == -1:
        return ""
    depth = 0
    for i in range(brace, len(src)):
        ch = src[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start_idx : i + 1]
    return ""

errors = []
ops_rs = read_text("src/browser/act_cdp_ops.rs")
ops_tests = read_text("src/browser/act_cdp_ops_tests.rs")
tabs_rs = read_text("src/browser/tabs.rs")
tabs_helpers = read_text("src/browser/tabs_helpers.rs")

if "fn classify_navigate_cdp_result(" not in ops_rs:
    errors.append("src/browser/act_cdp_ops.rs missing `fn classify_navigate_cdp_result(`")

m_step = re.search(r"pub\(super\)\s+async\s+fn\s+step_navigate\b", ops_rs)
if not m_step:
    errors.append("src/browser/act_cdp_ops.rs missing `step_navigate`")
else:
    step_body = extract_brace_block(ops_rs, m_step.start())
    for needle in (
        "pending_dialog_snapshot()",
        "call_tab_cdp_dialog_aware(",
        "is_cdp_timeout_error(",
        "classify_navigate_cdp_result(",
    ):
        if needle not in step_body:
            errors.append(f"BrowserEngine::step_navigate missing `{needle}`")
    if re.search(r"\bcall_tab_cdp\s*\(", step_body):
        errors.append("BrowserEngine::step_navigate must not call raw call_tab_cdp()")

if "fn format_tabs_navigate_response(" not in tabs_helpers:
    errors.append("src/browser/tabs_helpers.rs missing `fn format_tabs_navigate_response(`")

m_tabs_nav = re.search(r'"navigate"\s*=>\s*\{', tabs_rs)
if not m_tabs_nav:
    errors.append('src/browser/tabs.rs missing `"navigate" => {` arm')
else:
    nav_body = extract_brace_block(tabs_rs, m_tabs_nav.start())
    for needle in (
        "pending_dialog_snapshot()",
        "call_tab_cdp_dialog_aware(",
        "is_cdp_timeout_error(",
        "format_tabs_navigate_response(",
    ):
        if needle not in nav_body:
            errors.append(f'browser_tabs `"navigate"` arm missing `{needle}`')
    if re.search(r"\bcall_tab_cdp\s*\(", nav_body):
        errors.append('browser_tabs `"navigate"` arm must not call raw call_tab_cdp()')

for path_label, content, test_fn in (
    ("src/browser/act_cdp_ops_tests.rs", ops_tests, "navigate_cdp_result_blocks_on_dialog_and_errors_on_error_text"),
    ("src/browser/act_cdp_ops_tests.rs", ops_tests, "navigate_cdp_result_succeeds_when_no_dialog_and_no_error_text"),
    ("src/browser/tabs_helpers.rs", tabs_helpers, "tabs_navigate_cdp_response_handles_dialog_error_and_success"),
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", content)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or "ignore" in attrs:
        errors.append(f"{path_label} missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("dialog-aware Page.navigate + errorText parity wired in step_navigate and browser_tabs with 3 active tests verified")
PY
)"; then
  pass "193/193: Dialog-Aware Page.navigate & errorText Parity ($NAV_193_OUT)"
else
  fail "193/193: Dialog-Aware Page.navigate & errorText Parity check failed"
fi

# Guardrail 194: dialog-aware browser_tabs(open) & browser_inspect(pdf) parity
if OPEN_PDF_194_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    p = pathlib.Path(rel)
    if not p.exists():
        print(f"missing {rel}", file=sys.stderr)
        sys.exit(1)
    return p.read_text(encoding="utf-8")

def extract_brace_block(src: str, start_idx: int) -> str:
    brace = src.find("{", start_idx)
    if brace == -1:
        return ""
    depth = 0
    for i in range(brace, len(src)):
        ch = src[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start_idx : i + 1]
    return ""

errors = []
tabs_rs = read_text("src/browser/tabs.rs")
tabs_helpers = read_text("src/browser/tabs_helpers.rs")
inspect_rs = read_text("src/browser/inspect.rs")
inspect_extractors = read_text("src/browser/inspect_extractors.rs")

for fn_name in (
    "fn classify_tabs_open_navigate_result(",
    "fn apply_tabs_open_dialog_overlay(",
):
    if fn_name not in tabs_helpers:
        errors.append(f"src/browser/tabs_helpers.rs missing `{fn_name}`")

m_open = re.search(r'"open"\s*=>\s*\{', tabs_rs)
if not m_open:
    errors.append('src/browser/tabs.rs missing `"open" => {` arm')
else:
    open_body = extract_brace_block(tabs_rs, m_open.start())
    for needle in (
        "pending_dialog_snapshot()",
        "call_tab_cdp_dialog_aware(",
        "is_cdp_timeout_error(",
        "classify_tabs_open_navigate_result(",
        "apply_tabs_open_dialog_overlay(",
    ):
        if needle not in open_body:
            errors.append(f'browser_tabs `"open"` arm missing `{needle}`')
    if re.search(r"\bcall_tab_cdp\s*\(", open_body):
        errors.append('browser_tabs `"open"` arm must not call raw call_tab_cdp()')

if "fn classify_inspect_pdf_cdp_result(" not in inspect_extractors:
    errors.append("src/browser/inspect_extractors.rs missing `fn classify_inspect_pdf_cdp_result(`")

m_pdf = re.search(r'"pdf"\s*=>\s*\{', inspect_rs)
if not m_pdf:
    errors.append('src/browser/inspect.rs missing `"pdf" => {` arm')
else:
    pdf_body = extract_brace_block(inspect_rs, m_pdf.start())
    for needle in (
        "guard::check_path_guard(",
        "pending_dialog_snapshot()",
        "call_tab_cdp_dialog_aware(",
        "is_cdp_timeout_error(",
        "classify_inspect_pdf_cdp_result(",
    ):
        if needle not in pdf_body:
            errors.append(f'browser_inspect `"pdf"` arm missing `{needle}`')
    idx_guard = pdf_body.find("guard::check_path_guard(")
    idx_snap = pdf_body.find("pending_dialog_snapshot()")
    idx_cdp = pdf_body.find("call_tab_cdp_dialog_aware(")
    if min(idx_guard, idx_snap, idx_cdp) != -1 and not (idx_guard < idx_snap < idx_cdp):
        errors.append('browser_inspect `"pdf"` arm must run guard::check_path_guard before dialog check and CDP')
    if re.search(r"\bcall_tab_cdp\s*\(", pdf_body):
        errors.append('browser_inspect `"pdf"` arm must not call raw call_tab_cdp()')

for path_label, content, test_fn in (
    ("src/browser/tabs_helpers.rs", tabs_helpers, "tabs_open_navigate_result_classifies_dialog_error_and_success"),
    ("src/browser/tabs_helpers.rs", tabs_helpers, "tabs_open_dialog_overlay_preserves_open_fields_and_dialog_metadata"),
    ("src/browser/inspect_extractors.rs", inspect_extractors, "inspect_pdf_cdp_result_blocks_on_dialog_and_extracts_b64"),
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", content)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or "ignore" in attrs:
        errors.append(f"{path_label} missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("dialog-aware browser_tabs(open) + browser_inspect(pdf) parity wired with 3 active tests verified")
PY
)"; then
  pass "194/194: Dialog-Aware browser_tabs(open) & browser_inspect(pdf) Parity ($OPEN_PDF_194_OUT)"
else
  fail "194/194: Dialog-Aware browser_tabs(open) & browser_inspect(pdf) Parity check failed"
fi

# Guardrail 195: dialog-aware browser_act step_upload & unified step dialog-metadata parity
if ACT_UPLOAD_195_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    p = pathlib.Path(rel)
    if not p.exists():
        print(f"missing {rel}", file=sys.stderr)
        sys.exit(1)
    return p.read_text(encoding="utf-8")

def extract_brace_block(src: str, start_idx: int) -> str:
    brace = src.find("{", start_idx)
    if brace == -1:
        return ""
    depth = 0
    for i in range(brace, len(src)):
        ch = src[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start_idx : i + 1]
    return ""

errors = []
act_ops = read_text("src/browser/act_cdp_ops.rs")
act_ops_tests = read_text("src/browser/act_cdp_ops_tests.rs")
act_rs = read_text("src/browser/act.rs")

for fn_name in (
    "fn upload_dialog_blocked_step(",
    "fn classify_upload_cdp_result(",
):
    if fn_name not in act_ops:
        errors.append(f"src/browser/act_cdp_ops.rs missing `{fn_name}`")

m_upload = re.search(r"async\s+fn\s+step_upload\s*\(", act_ops)
if not m_upload:
    errors.append("src/browser/act_cdp_ops.rs missing `async fn step_upload(`")
else:
    upload_body = extract_brace_block(act_ops, m_upload.start())
    for needle in (
        "pending_dialog_snapshot()",
        "call_tab_cdp_dialog_aware(",
        "is_cdp_timeout_error(",
        "upload_dialog_blocked_step(",
        "classify_upload_cdp_result(",
    ):
        if needle not in upload_body:
            errors.append(f"step_upload missing `{needle}`")
    if re.search(r"\bcall_tab_cdp\s*\(", upload_body):
        errors.append("step_upload must not call raw call_tab_cdp()")

if "fn enrich_act_step_dialog_metadata(" not in act_rs:
    errors.append("src/browser/act.rs missing `fn enrich_act_step_dialog_metadata(`")
else:
    m_enrich = re.search(r"fn\s+enrich_act_step_dialog_metadata\s*\(", act_rs)
    enrich_body = extract_brace_block(act_rs, m_enrich.start()) if m_enrich else ""
    if "build_dialog_blocked_payload(" not in enrich_body:
        errors.append("enrich_act_step_dialog_metadata must delegate blocked steps to build_dialog_blocked_payload(")

if "enrich_act_step_dialog_metadata(step_res, dlg.as_ref())" not in act_rs:
    errors.append("src/browser/act.rs step loop must call enrich_act_step_dialog_metadata(step_res, dlg.as_ref())")

for path_label, content, test_fn in (
    ("src/browser/act_cdp_ops_tests.rs", act_ops_tests, "upload_cdp_result_blocks_on_dialog_and_succeeds_when_clean"),
    ("src/browser/act.rs", act_rs, "enrich_act_step_dialog_metadata_populates_blocked_and_preserves_succeeded_steps"),
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", content)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or "ignore" in attrs:
        errors.append(f"{path_label} missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("dialog-aware step_upload + unified act step dialog-metadata parity wired with 2 active tests verified")
PY
)"; then
  pass "195/195: Dialog-Aware step_upload & Unified browser_act Dialog-Metadata Parity ($ACT_UPLOAD_195_OUT)"
else
  fail "195/195: Dialog-Aware step_upload & Unified browser_act Dialog-Metadata Parity check failed"
fi

# Guardrail 196: dialog-aware browser_snapshot visual/hybrid/SoM screenshot parity
if SNAP_SHOT_196_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    p = pathlib.Path(rel)
    if not p.exists():
        print(f"missing {rel}", file=sys.stderr)
        sys.exit(1)
    return p.read_text(encoding="utf-8")

def extract_brace_block(src: str, start_idx: int) -> str:
    brace = src.find("{", start_idx)
    if brace == -1:
        return ""
    depth = 0
    for i in range(brace, len(src)):
        ch = src[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start_idx : i + 1]
    return ""

errors = []
snap_rs = read_text("src/browser/snapshot.rs")
snap_tests = read_text("src/browser/snapshot_tests.rs")

if "fn format_snapshot_screenshot_response(" not in snap_rs:
    errors.append("src/browser/snapshot.rs missing `fn format_snapshot_screenshot_response(`")

for label, pattern, needles in (
    (
        'mode == "visual"',
        r'if\s+mode\s*==\s*"visual"\s*\{',
        (
            "call_tab_cdp_dialog_aware(",
            "is_cdp_timeout_error(",
            "pending_dialog_snapshot()",
            "format_snapshot_screenshot_response(",
        ),
    ),
    (
        "use_som_hybrid || include_screenshot",
        r"if\s+use_som_hybrid\s*\|\|\s*include_screenshot\s*\{",
        (
            "pending_dialog_snapshot()",
            "call_tab_cdp_dialog_aware(",
            "is_cdp_timeout_error(",
            "format_snapshot_screenshot_response(",
        ),
    ),
):
    m = re.search(pattern, snap_rs)
    if not m:
        errors.append(f"src/browser/snapshot.rs missing `{label}` block")
        continue
    body = extract_brace_block(snap_rs, m.start())
    for needle in needles:
        if needle not in body:
            errors.append(f"snapshot `{label}` block missing `{needle}`")
    pre_idx = body.find("pending_dialog_snapshot()")
    cdp_idx = body.find("call_tab_cdp_dialog_aware(")
    if pre_idx != -1 and cdp_idx != -1 and pre_idx > cdp_idx:
        errors.append(f"snapshot `{label}` block must check pending_dialog_snapshot() before call_tab_cdp_dialog_aware()")
    if re.search(r"\bcall_tab_cdp\s*\(", body):
        errors.append(f"snapshot `{label}` block must not call raw call_tab_cdp()")

for test_fn in (
    "snapshot_screenshot_response_blocks_on_dialog_for_visual_and_hybrid",
    "snapshot_screenshot_response_returns_image_envelope_or_meta_when_clean",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", snap_tests)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or "ignore" in attrs:
        errors.append(f"src/browser/snapshot_tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("dialog-aware snapshot visual/hybrid/SoM screenshot parity wired with 2 active tests verified")
PY
)"; then
  pass "196/196: Dialog-Aware browser_snapshot Visual/Hybrid/SoM Screenshot Parity ($SNAP_SHOT_196_OUT)"
else
  fail "196/196: Dialog-Aware browser_snapshot Visual/Hybrid/SoM Screenshot Parity check failed"
fi

# Guardrail 197: dialog-aware browser_inspect cookies & bypass_sw full CDP parity
if INSPECT_197_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    p = pathlib.Path(rel)
    if not p.exists():
        print(f"missing {rel}", file=sys.stderr)
        sys.exit(1)
    return p.read_text(encoding="utf-8")

def extract_brace_block(src: str, start_idx: int) -> str:
    brace = src.find("{", start_idx)
    if brace == -1:
        return ""
    depth = 0
    for i in range(brace, len(src)):
        ch = src[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start_idx : i + 1]
    return ""

errors = []
inspect_rs = read_text("src/browser/inspect.rs")
cookies_rs = read_text("src/browser/inspect_cookies.rs")

for rel, src in (
    ("src/browser/inspect.rs", inspect_rs),
    ("src/browser/inspect_cookies.rs", cookies_rs),
):
    if re.search(r"\bcall_tab_cdp\s*\(", src):
        errors.append(f"{rel} must not call raw call_tab_cdp() anywhere")

for sym in (
    "async fn call_inspect_cdp_dialog_aware(",
    "fn classify_inspect_cdp_result(",
    "fn format_inspect_cookies_response(",
):
    if sym not in cookies_rs:
        errors.append(f"src/browser/inspect_cookies.rs missing `{sym}`")

m_helper = re.search(r"async\s+fn\s+call_inspect_cdp_dialog_aware\s*\(", cookies_rs)
if m_helper:
    hbody = extract_brace_block(cookies_rs, m_helper.start())
    for needle in ("pending_dialog_snapshot()", "call_tab_cdp_dialog_aware(", "is_cdp_timeout_error(", "classify_inspect_cdp_result("):
        if needle not in hbody:
            errors.append(f"call_inspect_cdp_dialog_aware missing `{needle}`")
    pre_idx = hbody.find("pending_dialog_snapshot()")
    cdp_idx = hbody.find("call_tab_cdp_dialog_aware(")
    if pre_idx != -1 and cdp_idx != -1 and pre_idx > cdp_idx:
        errors.append("call_inspect_cdp_dialog_aware must check pending_dialog_snapshot() before call_tab_cdp_dialog_aware()")

for label, pattern, needle in (
    ("bypass_sw", r"if\s+req\.bypass_sw\s*\{", "inspect_bypass_sw("),
    ('mode "cookies"', r'"cookies"\s*=>\s*\{', "inspect_cookies("),
    ('mode "set_cookies"', r'"set_cookies"\s*=>\s*\{', "inspect_set_cookies("),
    ('mode "sync_cookies"', r'"sync_cookies"\s*=>\s*\{', "inspect_sync_cookies("),
):
    m = re.search(pattern, inspect_rs)
    if not m:
        errors.append(f"src/browser/inspect.rs missing `{label}` block")
        continue
    body = extract_brace_block(inspect_rs, m.start())
    if needle not in body:
        errors.append(f"inspect `{label}` block missing `{needle}`")

for fn_name, min_calls, extra_needles in (
    ("inspect_bypass_sw", 2, ()),
    ("inspect_cookies", 1, ("format_inspect_cookies_response(",)),
    ("inspect_set_cookies", 1, ()),
    ("inspect_sync_cookies", 2, ()),
):
    m = re.search(rf"async\s+fn\s+{fn_name}\s*\(", cookies_rs)
    if not m:
        errors.append(f"src/browser/inspect_cookies.rs missing `{fn_name}`")
        continue
    body = extract_brace_block(cookies_rs, m.start())
    calls = len(re.findall(r"\bcall_inspect_cdp_dialog_aware\s*\(", body))
    if calls < min_calls:
        errors.append(f"{fn_name} must call call_inspect_cdp_dialog_aware() at least {min_calls} time(s) (found {calls})")
    for extra in extra_needles:
        if extra not in body:
            errors.append(f"{fn_name} missing `{extra}`")

for test_fn in (
    "inspect_cdp_dialog_classifier_blocks_on_dialog_and_passes_clean_results",
    "inspect_cookies_response_blocks_on_dialog_and_filters_domain_when_clean",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", cookies_rs)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or "ignore" in attrs:
        errors.append(f"src/browser/inspect_cookies.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("100% dialog-aware inspect.rs + inspect_cookies.rs CDP parity (zero raw call_tab_cdp + 2 active tests) verified")
PY
)"; then
  pass "197/197: Dialog-Aware browser_inspect Cookies & bypass_sw Full CDP Parity ($INSPECT_197_OUT)"
else
  fail "197/197: Dialog-Aware browser_inspect Cookies & bypass_sw Full CDP Parity check failed"
fi

# Guardrail 198: dialog-aware browser_act step_emulate & step_block_urls full CDP parity
if ACT_198_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    p = pathlib.Path(rel)
    if not p.exists():
        print(f"missing {rel}", file=sys.stderr)
        sys.exit(1)
    return p.read_text(encoding="utf-8")

def extract_brace_block(src: str, start_idx: int) -> str:
    brace = src.find("{", start_idx)
    if brace == -1:
        return ""
    depth = 0
    for i in range(brace, len(src)):
        ch = src[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start_idx : i + 1]
    return ""

errors = []
ops_rs = read_text("src/browser/act_cdp_ops.rs")
classify_rs = read_text("src/browser/act_cdp_classify.rs")
ops_tests = read_text("src/browser/act_cdp_ops_tests.rs")

raw_cdp_matches = list(re.finditer(r"\bcall_tab_cdp\s*\(", ops_rs))
m_dlg = re.search(r"async\s+fn\s+step_dialog\s*\(", ops_rs)
if not m_dlg:
    errors.append("src/browser/act_cdp_ops.rs missing `async fn step_dialog(`")
else:
    dlg_block = extract_brace_block(ops_rs, m_dlg.start())
    dlg_end = m_dlg.start() + len(dlg_block)
    non_dialog_raw = [m for m in raw_cdp_matches if not (m_dlg.start() <= m.start() < dlg_end)]
    if non_dialog_raw:
        errors.append(f"src/browser/act_cdp_ops.rs must not call raw call_tab_cdp() outside step_dialog (found {len(non_dialog_raw)})")
    if "Page.handleJavaScriptDialog" not in dlg_block:
        errors.append("step_dialog must invoke Page.handleJavaScriptDialog")

if re.search(r"\bcall_tab_cdp\s*\(", classify_rs):
    errors.append("src/browser/act_cdp_classify.rs must not call raw call_tab_cdp()")

for sym in (
    "fn simple_step_dialog_blocked(",
    "fn classify_simple_step_cdp_result(",
    "async fn call_step_cdp_dialog_aware(",
):
    if sym not in classify_rs:
        errors.append(f"src/browser/act_cdp_classify.rs missing `{sym}`")

m_helper = re.search(r"async\s+fn\s+call_step_cdp_dialog_aware\s*\(", classify_rs)
if m_helper:
    hbody = extract_brace_block(classify_rs, m_helper.start())
    for needle in (
        "pending_dialog_snapshot()",
        "call_tab_cdp_dialog_aware(",
        "is_cdp_timeout_error(",
        "classify_simple_step_cdp_result_with_fallback(",
    ):
        if needle not in hbody:
            errors.append(f"call_step_cdp_dialog_aware missing `{needle}`")
    pre_idx = hbody.find("pending_dialog_snapshot()")
    cdp_idx = hbody.find("call_tab_cdp_dialog_aware(")
    if pre_idx != -1 and cdp_idx != -1 and pre_idx > cdp_idx:
        errors.append("call_step_cdp_dialog_aware must check pending_dialog_snapshot() before call_tab_cdp_dialog_aware()")

for fn_name, min_calls, cdp_methods in (
    ("step_emulate", 2, ("Emulation.setDeviceMetricsOverride", "Emulation.setEmulatedMedia")),
    ("step_block_urls", 1, ("Network.setBlockedURLs",)),
):
    m = re.search(rf"async\s+fn\s+{fn_name}\s*\(", ops_rs)
    if not m:
        errors.append(f"src/browser/act_cdp_ops.rs missing `{fn_name}`")
        continue
    body = extract_brace_block(ops_rs, m.start())
    if re.search(r"\bcall_tab_cdp\s*\(", body):
        errors.append(f"{fn_name} must not call raw call_tab_cdp()")
    pre_idx = body.find("pending_dialog_snapshot()")
    cdp_idx = body.find("call_step_cdp_dialog_aware(")
    if pre_idx == -1:
        errors.append(f"{fn_name} missing upfront pending_dialog_snapshot() pre-check")
    elif cdp_idx != -1 and pre_idx > cdp_idx:
        errors.append(f"{fn_name} must check pending_dialog_snapshot() before call_step_cdp_dialog_aware()")
    calls = len(re.findall(r"\bcall_step_cdp_dialog_aware\s*\(", body))
    if calls < min_calls:
        errors.append(f"{fn_name} must call call_step_cdp_dialog_aware() at least {min_calls} time(s) (found {calls})")
    for method in cdp_methods:
        if method not in body:
            errors.append(f"{fn_name} missing CDP method `{method}`")

for test_fn in (
    "simple_step_cdp_result_blocks_on_dialog_object_and_bool_for_emulate_and_block_urls",
    "simple_step_cdp_result_returns_none_for_clean_and_false_dialog_payloads",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", ops_tests)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or "ignore" in attrs:
        errors.append(f"src/browser/act_cdp_ops_tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("100% dialog-aware non-dialog browser_act CDP parity (step_emulate + step_block_urls + 2 active tests) verified")
PY
)"; then
  pass "198/198: Dialog-Aware browser_act step_emulate & step_block_urls Full CDP Parity ($ACT_198_OUT)"
else
  fail "198/198: Dialog-Aware browser_act step_emulate & step_block_urls Full CDP Parity check failed"
fi

# Guardrail 199: dialog-aware browser_act cross-origin frame context resolution (act_steps_state.rs)
if FRAME_199_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    p = pathlib.Path(rel)
    if not p.exists():
        print(f"missing {rel}", file=sys.stderr)
        sys.exit(1)
    return p.read_text(encoding="utf-8")

def extract_brace_block(src: str, start_idx: int) -> str:
    brace = src.find("{", start_idx)
    if brace == -1:
        return ""
    depth = 0
    for i in range(brace, len(src)):
        ch = src[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start_idx : i + 1]
    return ""

errors = []
state_rs = read_text("src/browser/act_steps_state.rs")
classify_rs = read_text("src/browser/act_cdp_classify.rs")
steps_tests = read_text("src/browser/act_steps_tests.rs")

if re.search(r"\bcall_tab_cdp\s*\(", state_rs):
    errors.append("src/browser/act_steps_state.rs must not call raw call_tab_cdp() anywhere")

for sym in (
    "fn format_frame_dialog_blocked_error(",
    "fn ensure_frame_cdp_not_dialog_blocked(",
):
    if sym not in classify_rs:
        errors.append(f"src/browser/act_cdp_classify.rs missing `{sym}`")

m_helper = re.search(r"async\s+fn\s+call_frame_cdp_dialog_aware\s*\(", state_rs)
if not m_helper:
    errors.append("src/browser/act_steps_state.rs missing `async fn call_frame_cdp_dialog_aware(`")
else:
    hbody = extract_brace_block(state_rs, m_helper.start())
    for needle in (
        "pending_dialog_snapshot()",
        "call_tab_cdp_dialog_aware(",
        "is_cdp_timeout_error(",
        "ensure_frame_cdp_not_dialog_blocked(",
    ):
        if needle not in hbody:
            errors.append(f"call_frame_cdp_dialog_aware missing `{needle}`")
    pre_idx = hbody.find("pending_dialog_snapshot()")
    cdp_idx = hbody.find("call_tab_cdp_dialog_aware(")
    if pre_idx != -1 and cdp_idx != -1 and pre_idx > cdp_idx:
        errors.append("call_frame_cdp_dialog_aware must check pending_dialog_snapshot() before call_tab_cdp_dialog_aware()")

m_ctx = re.search(r"async\s+fn\s+resolve_cdp_frame_context\s*\(", state_rs)
if not m_ctx:
    errors.append("src/browser/act_steps_state.rs missing `async fn resolve_cdp_frame_context(`")
else:
    cbody = extract_brace_block(state_rs, m_ctx.start())
    calls = len(re.findall(r"\bcall_frame_cdp_dialog_aware\s*\(", cbody))
    if calls < 2:
        errors.append(f"resolve_cdp_frame_context must call call_frame_cdp_dialog_aware() at least 2 times (found {calls})")
    for method in ("Page.getFrameTree", "Page.createIsolatedWorld", "dialog_blocked:"):
        if method not in cbody:
            errors.append(f"resolve_cdp_frame_context missing `{method}`")

m_off = re.search(r"async\s+fn\s+resolve_frame_offset\s*\(", state_rs)
if not m_off:
    errors.append("src/browser/act_steps_state.rs missing `async fn resolve_frame_offset(`")
else:
    obody = extract_brace_block(state_rs, m_off.start())
    if "pending_dialog_snapshot()" not in obody:
        errors.append("resolve_frame_offset missing upfront pending_dialog_snapshot() pre-check")
    calls = len(re.findall(r"\bcall_tab_cdp_dialog_aware\s*\(", obody))
    if calls < 2:
        errors.append(f"resolve_frame_offset must call call_tab_cdp_dialog_aware() at least 2 times (found {calls})")
    for method in ("DOM.getFrameOwner", "DOM.getContentQuads", "is_dialog_opened("):
        if method not in obody:
            errors.append(f"resolve_frame_offset missing `{method}`")

for test_fn in (
    "frame_cdp_dialog_guard_blocks_on_dialog_object_and_bool_with_recovery_hint",
    "frame_cdp_dialog_guard_allows_clean_null_and_false_payloads",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", steps_tests)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or re.search(r"#\[\s*ignore\b", attrs):
        errors.append(f"src/browser/act_steps_tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("100% dialog-aware act_steps_state.rs cross-origin frame CDP parity (zero raw call_tab_cdp + 2 active tests) verified")
PY
)"; then
  pass "199/199: Dialog-Aware browser_act Cross-Origin Frame Context CDP Parity ($FRAME_199_OUT)"
else
  fail "199/199: Dialog-Aware browser_act Cross-Origin Frame Context CDP Parity check failed"
fi

# Guardrail 200: dialog-aware browser_snapshot cross-origin frame-tree CDP parity (snapshot.rs + snapshot_validate.rs)
if SNAP_200_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(rel: str) -> str:
    p = pathlib.Path(rel)
    if not p.exists():
        print(f"missing {rel}", file=sys.stderr)
        sys.exit(1)
    return p.read_text(encoding="utf-8")

def extract_brace_block(src: str, start_idx: int) -> str:
    brace = src.find("{", start_idx)
    if brace == -1:
        return ""
    depth = 0
    for i in range(brace, len(src)):
        ch = src[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start_idx : i + 1]
    return ""

errors = []
snap_rs = read_text("src/browser/snapshot.rs")
val_rs = read_text("src/browser/snapshot_validate.rs")
snap_tests = read_text("src/browser/snapshot_tests.rs")

if re.search(r"\bcall_tab_cdp\s*\(", snap_rs):
    errors.append("src/browser/snapshot.rs must not call raw call_tab_cdp() anywhere")
if re.search(r"\bcall_tab_cdp\s*\(", val_rs):
    errors.append("src/browser/snapshot_validate.rs must not call raw call_tab_cdp() anywhere")

for sym in (
    "enum SnapshotFrameCdp",
    "fn snapshot_frame_cdp_dialog_blocked_payload(",
    "async fn call_snapshot_frame_cdp_dialog_aware(",
):
    if sym not in val_rs:
        errors.append(f"src/browser/snapshot_validate.rs missing `{sym}`")

m_helper = re.search(r"async\s+fn\s+call_snapshot_frame_cdp_dialog_aware\s*\(", val_rs)
if m_helper:
    hbody = extract_brace_block(val_rs, m_helper.start())
    for needle in (
        "pending_dialog_snapshot()",
        "call_tab_cdp_dialog_aware(",
        "is_cdp_timeout_error(",
        "snapshot_frame_cdp_dialog_blocked_payload(",
    ):
        if needle not in hbody:
            errors.append(f"call_snapshot_frame_cdp_dialog_aware missing `{needle}`")
    pre_idx = hbody.find("pending_dialog_snapshot()")
    cdp_idx = hbody.find("call_tab_cdp_dialog_aware(")
    if pre_idx != -1 and cdp_idx != -1 and pre_idx > cdp_idx:
        errors.append("call_snapshot_frame_cdp_dialog_aware must check pending_dialog_snapshot() before call_tab_cdp_dialog_aware()")

scoped_calls = len(re.findall(r"\bcall_snapshot_frame_cdp_dialog_aware\s*\(", snap_rs))
if scoped_calls < 2:
    errors.append(f"src/browser/snapshot.rs must call call_snapshot_frame_cdp_dialog_aware() at least 2 times (found {scoped_calls})")

for needle in (
    "Page.getFrameTree",
    "Page.createIsolatedWorld",
    "SnapshotFrameCdp::DialogBlocked",
    "Err(e) if is_missing_frame_cdp_error(&e)",
    "is_dialog_opened(&world)",
    "is_dialog_opened(&child_eval)",
):
    if needle not in snap_rs:
        errors.append(f"src/browser/snapshot.rs missing `{needle}`")

for test_fn in (
    "snapshot_frame_cdp_dialog_guard_blocks_on_dialog_object_and_bool_with_fallback",
    "snapshot_frame_cdp_dialog_guard_returns_none_for_clean_null_and_false_payloads",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", snap_tests)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or re.search(r"#\[\s*ignore\b", attrs):
        errors.append(f"src/browser/snapshot_tests.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("100% dialog-aware snapshot.rs cross-origin frame-tree CDP parity (zero raw call_tab_cdp + 2 active tests) verified")
PY
)"; then
  pass "200/200: Dialog-Aware browser_snapshot Cross-Origin Frame-Tree CDP Parity ($SNAP_200_OUT)"
else
  fail "200/200: Dialog-Aware browser_snapshot Cross-Origin Frame-Tree CDP Parity check failed"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "Guardrails FAILED." >&2
  exit 1
fi

# 201/201: 100% Repo-Wide Non-Dialog Dialog-Aware CDP Parity (tabs.rs + mod.rs + repo scan)
if REPO_201_OUT="$(python3 - <<'PY'
import pathlib, re, sys

def read_text(p):
    return pathlib.Path(p).read_text(encoding="utf-8")

def extract_brace_block(src, start_idx):
    brace = src.find("{", start_idx)
    if brace == -1:
        return ""
    depth = 0
    for i in range(brace, len(src)):
        ch = src[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start_idx : i + 1]
    return ""

errors = []
for rs_file in sorted(pathlib.Path("src").rglob("*.rs")):
    rel = rs_file.as_posix()
    text = rs_file.read_text(encoding="utf-8")
    matches = list(re.finditer(r"\bcall_tab_cdp\s*\(", text))
    if not matches:
        continue
    if rel == "src/browser/cdp/mod.rs":
        if len(matches) != 1 or not re.search(r"\bpub(?:\([^)]*\))?\s+async\s+fn\s+call_tab_cdp\s*\(", text):
            errors.append(f"{rel} must contain only the `call_tab_cdp(` definition (found {len(matches)} matches)")
    elif rel == "src/browser/act_cdp_ops.rs":
        if len(matches) != 1:
            errors.append(f"{rel} must contain only 1 raw call_tab_cdp() for Page.handleJavaScriptDialog (found {len(matches)})")
        else:
            ctx = text[matches[0].start() : matches[0].start() + 260]
            if "Page.handleJavaScriptDialog" not in ctx:
                errors.append(f"{rel} raw call_tab_cdp() must only be used for Page.handleJavaScriptDialog")
    else:
        errors.append(f"{rel} must not call raw call_tab_cdp() ({len(matches)} raw call(s) found)")

tabs_rs = read_text("src/browser/tabs.rs")
mod_rs = read_text("src/browser/mod.rs")

for needle in (
    "pending_dialog_snapshot()",
    "call_tab_cdp_dialog_aware(",
    "\"Page.bringToFront\"",
    "is_dialog_opened(&res)",
    "is_cdp_timeout_error(&e)",
    "apply_tabs_open_dialog_overlay(out, Some(&dlg))",
):
    if needle not in tabs_rs:
        errors.append(f"src/browser/tabs.rs missing `{needle}`")

for sym in (
    "fn format_pdf_render_dialog_blocked_error(",
    "fn ensure_pdf_render_cdp_not_dialog_blocked(",
    "async fn call_pdf_render_cdp_dialog_aware(",
):
    if sym not in mod_rs:
        errors.append(f"src/browser/mod.rs missing `{sym}`")

m_pdf = re.search(r"async\s+fn\s+call_pdf_render_cdp_dialog_aware\s*\(", mod_rs)
if m_pdf:
    pbody = extract_brace_block(mod_rs, m_pdf.start())
    for needle in (
        "pending_dialog_snapshot()",
        "call_tab_cdp_dialog_aware(",
        "is_cdp_timeout_error(&e)",
        "ensure_pdf_render_cdp_not_dialog_blocked(",
    ):
        if needle not in pbody:
            errors.append(f"call_pdf_render_cdp_dialog_aware missing `{needle}`")
    pre_idx = pbody.find("pending_dialog_snapshot()")
    cdp_idx = pbody.find("call_tab_cdp_dialog_aware(")
    if pre_idx != -1 and cdp_idx != -1 and pre_idx > cdp_idx:
        errors.append("call_pdf_render_cdp_dialog_aware must check pending_dialog_snapshot() before call_tab_cdp_dialog_aware()")

pdf_calls = len(re.findall(r"\bcall_pdf_render_cdp_dialog_aware\s*\(", mod_rs))
if pdf_calls < 3:
    errors.append(f"src/browser/mod.rs must define + call call_pdf_render_cdp_dialog_aware() for Page.navigate and Page.printToPDF (found {pdf_calls} occurrences)")

for test_fn in (
    "pdf_render_cdp_dialog_guard_blocks_on_dialog_object_and_bool_with_fallback",
    "pdf_render_cdp_dialog_guard_allows_clean_null_and_false_payloads",
):
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", mod_rs)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or re.search(r"#\[\s*ignore\b", attrs):
        errors.append(f"src/browser/mod.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("100% repo-wide non-dialog dialog-aware CDP parity (zero non-dialog raw call_tab_cdp across src/**/*.rs + tabs.rs + mod.rs + 2 active tests) verified")
PY
)"; then
  pass "201/202: Repo-Wide Non-Dialog Dialog-Aware CDP Parity ($REPO_201_OUT)"
else
  fail "201/202: Repo-Wide Non-Dialog Dialog-Aware CDP Parity check failed"
fi

if DLG_202_OUT="$(python3 - <<'PY'
import pathlib, re, sys

root = pathlib.Path(".")
errors = []

def strip_rust_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    return src

def strip_cfg_test_tail(src: str) -> str:
    m = re.search(r"(?m)^\s*#\[cfg\(test\)\]\s*\n\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+tests\b", src)
    return src[:m.start()] if m else src

for path in sorted((root / "src").rglob("*.rs")):
    rel = path.relative_to(root).as_posix()
    if rel.endswith("_tests.rs") or rel.endswith("/tests.rs"):
        continue
    text = strip_rust_comments(strip_cfg_test_tail(path.read_text(encoding="utf-8")))
    matches = list(re.finditer(r'(?:\.get(?:_mut)?\(\s*"dialog_opened"\s*\)|\[\s*"dialog_opened"\s*\])', text))
    if not matches:
        continue
    if rel == "src/browser/act_cdp_classify.rs":
        if len(matches) != 1:
            errors.append(f"{rel} must contain only 1 raw dialog_opened lookup inside dialog_opened_value() (found {len(matches)})")
    else:
        errors.append(f"{rel} must use canonical is_dialog_opened()/dialog_opened_metadata() instead of raw dialog_opened lookup ({len(matches)} found)")

classify_rs = (root / "src/browser/act_cdp_classify.rs").read_text(encoding="utf-8")
for sym in (
    "fn dialog_opened_value(",
    "fn is_dialog_opened(",
    "fn dialog_opened_metadata<",
):
    if sym not in classify_rs:
        errors.append(f"src/browser/act_cdp_classify.rs missing `{sym}`")

for rel, test_fn in (
    ("src/browser/act_cdp_classify.rs", "canonical_dialog_opened_helpers_classify_and_resolve_metadata"),
    ("src/browser/inspect_cookies.rs", "inspect_pdf_cdp_result_ignores_dialog_opened_false_and_normalizes_bool_true"),
    ("src/browser/tabs_helpers.rs", "tabs_navigate_helpers_ignore_dialog_opened_false_and_normalize_bool_true"),
):
    src = (root / rel).read_text(encoding="utf-8")
    m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", src)
    attrs = m.group(1) if m else ""
    if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or re.search(r"#\[\s*ignore\b", attrs):
        errors.append(f"{rel} missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("100% repo-wide canonical dialog_opened classification & empty-object fallback parity (zero raw .get(\"dialog_opened\") outside act_cdp_classify.rs + 3 active tests) verified")
PY
)"; then
  pass "202/203: Canonical dialog_opened Classification & Fallback Parity ($DLG_202_OUT)"
else
  fail "202/203: Canonical dialog_opened Classification & Fallback Parity check failed"
fi

if FILL_203_OUT="$(python3 - <<'PY'
import pathlib, re, sys

root = pathlib.Path(".")
errors = []

def strip_rust_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    return src

def strip_cfg_test_tail(src: str) -> str:
    m = re.search(r"(?m)^\s*#\[cfg\(test\)\]\s*\n\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+tests\b", src)
    return src[:m.start()] if m else src

# 1. Verify zero discarded statement-level call_tab_cdp_dialog_aware(...).await?; calls across src/**/*.rs
for path in sorted((root / "src").rglob("*.rs")):
    rel = path.relative_to(root).as_posix()
    if rel.endswith("_tests.rs") or rel.endswith("/tests.rs"):
        continue
    text = strip_rust_comments(strip_cfg_test_tail(path.read_text(encoding="utf-8")))
    for m in re.finditer(r"(?m)^\s*self\s*\.\s*call_tab_cdp_dialog_aware\s*\(", text):
        # Scan balanced parentheses from the opening `(` of call_tab_cdp_dialog_aware(...)
        depth = 0
        i = m.end() - 1
        end = len(text)
        while i < len(text):
            ch = text[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
            i += 1
        after = text[end:end + 32]
        if re.match(r"\s*\.await\s*\?\s*;", after):
            errors.append(f"{rel} has discarded statement-level self.call_tab_cdp_dialog_aware(...).await?;")

# 2. Verify step_text_input routes Input.insertText and Input.dispatchKeyEvent through call_step_cdp_dialog_aware
steps_rs = strip_rust_comments(strip_cfg_test_tail((root / "src/browser/act_steps.rs").read_text(encoding="utf-8")))
m_fn = re.search(r"async fn step_text_input\b(.*?)(?=\n\s*(?:pub(?:\([^)]*\))?\s+)?async fn\s|\Z)", steps_rs, flags=re.S)
if not m_fn:
    errors.append("src/browser/act_steps.rs missing step_text_input")
else:
    body = m_fn.group(1)
    if "call_tab_cdp_dialog_aware(" in body:
        errors.append("step_text_input must not call raw call_tab_cdp_dialog_aware() directly")
    for method in ('"Input.insertText"', '"Input.dispatchKeyEvent"'):
        if not re.search(rf"call_step_cdp_dialog_aware\s*\([^;]*{re.escape(method)}", body, flags=re.S):
            errors.append(f"step_text_input must route {method} through call_step_cdp_dialog_aware()")

# 3. Verify call_step_cdp_dialog_aware wires live pending_dialog_snapshot() fallback
classify_rs = strip_rust_comments(strip_cfg_test_tail((root / "src/browser/act_cdp_classify.rs").read_text(encoding="utf-8")))
if "fn classify_simple_step_cdp_result_with_fallback(" not in classify_rs:
    errors.append("src/browser/act_cdp_classify.rs missing `fn classify_simple_step_cdp_result_with_fallback(`")
if not re.search(
    r"fn call_step_cdp_dialog_aware\b.*?let\s+live\s*=\s*sess\.pending_dialog_snapshot\(\)\s*;.*?classify_simple_step_cdp_result_with_fallback\s*\(\s*action\s*,\s*&res\s*,\s*live\.as_ref\(\)",
    classify_rs,
    flags=re.S,
):
    errors.append("call_step_cdp_dialog_aware must bind live = sess.pending_dialog_snapshot() and pass live.as_ref() to classify_simple_step_cdp_result_with_fallback")

# 4. Verify active non-ignored unit test
tests_rs = (root / "src/browser/act_cdp_classify.rs").read_text(encoding="utf-8")
test_fn = "fill_type_step_cdp_dialog_classifier_handles_object_bool_empty_fallback_and_clean"
m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", tests_rs)
attrs = m.group(1) if m else ""
if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or re.search(r"#\[\s*ignore\b", attrs):
    errors.append(f"src/browser/act_cdp_classify.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("zero discarded call_tab_cdp_dialog_aware results + fill/type call_step_cdp_dialog_aware parity + live fallback + active test verified")
PY
)"; then
  pass "203/204: Fill/Type Dialog-Blocked Parity & Zero Discarded Dialog-Aware CDP Results ($FILL_203_OUT)"
else
  fail "203/204: Fill/Type Dialog-Blocked Parity & Zero Discarded Dialog-Aware CDP Results check failed"
fi

if STEP_204_OUT="$(python3 - <<'PY'
import pathlib, re, sys

root = pathlib.Path(".")
errors = []

def strip_rust_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    return src

def strip_cfg_test_tail(src: str) -> str:
    m = re.search(r"(?m)^\s*#\[cfg\(test\)\]\s*\n\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+tests\b", src)
    return src[:m.start()] if m else src

# 1. Verify zero bare `"blocked_by_dialog": true` JSON literals in production Rust code
for path in sorted((root / "src").rglob("*.rs")):
    rel = path.relative_to(root).as_posix()
    if rel.endswith("_tests.rs") or rel.endswith("/tests.rs"):
        continue
    text = strip_rust_comments(strip_cfg_test_tail(path.read_text(encoding="utf-8")))
    matches = list(re.finditer(r'"blocked_by_dialog"\s*:\s*true', text))
    if matches:
        errors.append(
            f'{rel} has {len(matches)} bare `"blocked_by_dialog": true` literal(s); use canonical step_dialog_blocked() / build_dialog_blocked_payload()'
        )

# 2. Verify canonical step_dialog_blocked_with_res + step_dialog_blocked helpers in act_cdp_classify.rs
classify_rs = strip_rust_comments(strip_cfg_test_tail((root / "src/browser/act_cdp_classify.rs").read_text(encoding="utf-8")))
for sym in ("fn step_dialog_blocked_with_res(", "fn step_dialog_blocked("):
    if sym not in classify_rs:
        errors.append(f"src/browser/act_cdp_classify.rs missing `{sym}`")
if not re.search(
    r"fn step_dialog_blocked_with_res\b.*?dialog_opened_metadata\s*\(.*?simple_step_dialog_blocked\s*\(",
    classify_rs,
    flags=re.S,
):
    errors.append("step_dialog_blocked_with_res must delegate to dialog_opened_metadata() and simple_step_dialog_blocked()")

# 3. Verify act_steps.rs and act_cdp_ops.rs route dialog-blocked step returns through step_dialog_blocked()
for rel, min_calls in (
    ("src/browser/act_steps.rs", 7),
    ("src/browser/act_cdp_ops.rs", 8),
):
    src = strip_rust_comments(strip_cfg_test_tail((root / rel).read_text(encoding="utf-8")))
    count = len(re.findall(r"\bstep_dialog_blocked\s*\(", src))
    if count < min_calls:
        errors.append(f"{rel} expected >= {min_calls} step_dialog_blocked() calls (found {count})")

# 4. Verify active non-ignored unit test in act.rs
act_rs = (root / "src/browser/act.rs").read_text(encoding="utf-8")
test_fn = "step_dialog_blocked_with_res_preserves_cdp_metadata_and_live_fallback"
m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", act_rs)
attrs = m.group(1) if m else ""
if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or re.search(r"#\[\s*ignore\b", attrs):
    errors.append(f"src/browser/act.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("zero bare blocked_by_dialog literals across src/**/*.rs + 15 canonical step_dialog_blocked() sites + active test verified")
PY
)"; then
  pass "204/205: Canonical Dialog-Blocked Step Payloads & Zero Bare blocked_by_dialog Literals ($STEP_204_OUT)"
else
  fail "204/205: Canonical Dialog-Blocked Step Payloads & Zero Bare blocked_by_dialog Literals check failed"
fi

if FALLBACK_205_OUT="$(python3 - <<'PY'
import pathlib, re, sys

root = pathlib.Path(".")
errors = []

def strip_rust_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    return src

def strip_cfg_test_tail(src: str) -> str:
    m = re.search(r"(?m)^\s*#\[cfg\(test\)\]\s*\n\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+tests\b", src)
    return src[:m.start()] if m else src

# 1. Verify zero production `dialog_opened_metadata(..., None)` calls across src/**/*.rs
for path in sorted((root / "src").rglob("*.rs")):
    rel = path.relative_to(root).as_posix()
    if rel.endswith("_tests.rs") or rel.endswith("/tests.rs"):
        continue
    text = strip_rust_comments(strip_cfg_test_tail(path.read_text(encoding="utf-8")))
    matches = list(re.finditer(r"\bdialog_opened_metadata\s*\([^;{}]*,\s*None\s*\)", text))
    if matches:
        errors.append(
            f"{rel} has {len(matches)} production dialog_opened_metadata(..., None) call(s); pass live sess.pending_dialog_snapshot() fallback"
        )

# 2. Verify all 8 browser CDP classifiers/formatters accept fallback_dlg and callers wire pending_dialog_snapshot()
for rel, fn_name in (
    ("src/browser/act_cdp_ops.rs", "classify_upload_cdp_result"),
    ("src/browser/act_cdp_ops.rs", "classify_navigate_cdp_result"),
    ("src/browser/inspect.rs", "format_eval_cdp_response"),
    ("src/browser/inspect_extractors.rs", "classify_inspect_pdf_cdp_result"),
    ("src/browser/inspect_cookies.rs", "classify_inspect_cdp_result"),
    ("src/browser/inspect_cookies.rs", "format_inspect_cookies_response"),
    ("src/browser/snapshot.rs", "format_snapshot_screenshot_response"),
    ("src/browser/tabs_helpers.rs", "classify_tabs_open_navigate_result"),
    ("src/browser/tabs_helpers.rs", "format_tabs_navigate_response"),
):
    src = strip_rust_comments(strip_cfg_test_tail((root / rel).read_text(encoding="utf-8")))
    m = re.search(rf"fn\s+{fn_name}\s*\(([^)]*)\)", src, flags=re.S)
    if not m or "Option<&" not in m.group(1):
        errors.append(f"{rel}::{fn_name} must accept Option<&Value> live dialog fallback")

# 3. Verify active non-ignored unit test in act.rs
act_rs = (root / "src/browser/act.rs").read_text(encoding="utf-8")
test_fn = "live_dialog_fallback_preserves_metadata_for_upload_and_navigate"
m = re.search(rf"(?m)((?:^\s*#\[[^\]]*\]\s*\n+)+)\s*(?:async\s+)?fn\s+{test_fn}\b", act_rs)
attrs = m.group(1) if m else ""
if not m or ("#[test]" not in attrs and "#[tokio::test]" not in attrs) or re.search(r"#\[\s*ignore\b", attrs):
    errors.append(f"src/browser/act.rs missing active non-ignored test `{test_fn}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("zero production dialog_opened_metadata(..., None) across src/**/*.rs + 9 fallback-wired browser classifiers + active test verified")
PY
)"; then
  pass "205/205: Live Dialog Fallback Parity Across All Browser CDP Classifiers ($FALLBACK_205_OUT)"
else
  fail "205/205: Live Dialog Fallback Parity Across All Browser CDP Classifiers check failed"
fi

if EXT_DLG_206_OUT="$(python3 - <<'PY'
import pathlib, re, sys

root = pathlib.Path(".")
errors = []

nav = (root / "extension/lib/actions_nav.js").read_text(encoding="utf-8")
act = (root / "extension/lib/actions.js").read_text(encoding="utf-8")
ext_tests = (root / "tests/ext_unit_tests.mjs").read_text(encoding="utf-8")

# 1. Verify actions_nav.js defines & exports canonical dialog helpers and guards executeScriptNavSafe
for needle in (
    "function buildDialogBlockedStep(",
    "function applyTopLevelDialogBlocked(",
    "activeDialogs.get(tabId)",
    "probeDialogViaDebugger(tabId",
    "blockedByDialog: true",
):
    if needle not in nav:
        errors.append(f"extension/lib/actions_nav.js missing `{needle}`")

# 2. Verify actions.js imports and wires canonical dialog-blocked step + top-level parity across all DOM step paths
if "buildDialogBlockedStep(" not in act:
    errors.append("extension/lib/actions.js must call buildDialogBlockedStep(...)")
if "applyTopLevelDialogBlocked(" not in act:
    errors.append("extension/lib/actions.js must call applyTopLevelDialogBlocked(...)")
blocked_checks = len(re.findall(r"\.blockedByDialog\b", act))
if blocked_checks < 6:
    errors.append(
        f"extension/lib/actions.js expected >= 6 `.blockedByDialog` checks (auto-wait, wait_for probe/blocker, scroll, batch, single), found {blocked_checks}"
    )

# 3. Verify active unit test in tests/ext_unit_tests.mjs
test_name = "actions_nav + actions.js: executeScriptNavSafe and rpcAct return canonical blocked_by_dialog payloads"
if test_name not in ext_tests:
    errors.append(f"tests/ext_unit_tests.mjs missing active test `{test_name}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"MV3 executeScriptNavSafe dialog guard + {blocked_checks} rpcAct blockedByDialog paths + top-level parity + active test verified")
PY
)"; then
  pass "206/206: MV3 Extension browser_act Dialog-Blocked Parity ($EXT_DLG_206_OUT)"
else
  fail "206/206: MV3 Extension browser_act Dialog-Blocked Parity check failed"
fi

if EXT_DLG_207_OUT="$(python3 - <<'PY'
import pathlib, re, sys

root = pathlib.Path(".")
errors = []

inspect_src = (root / "extension/lib/inspect.js").read_text(encoding="utf-8")
ext_tests = (root / "tests/ext_unit_tests.mjs").read_text(encoding="utf-8")

# 1. Zero raw chrome.scripting.executeScript calls anywhere in extension/lib/inspect.js
raw_exec = len(re.findall(r"chrome\.scripting\.executeScript\s*\(", inspect_src))
if raw_exec != 0:
    errors.append(
        f"extension/lib/inspect.js must have 0 raw chrome.scripting.executeScript calls (use executeScriptWithDialogGuard), found {raw_exec}"
    )

# 2. Extract rpcEval and verify dialog + timeout guards
m = re.search(r"async function rpcEval\b.*", inspect_src, re.S)
if not m:
    errors.append("extension/lib/inspect.js missing `async function rpcEval`")
else:
    rpc_eval = m.group(0)
    for needle in (
        "activeDialogs.get(tab.id)",
        "executeScriptWithDialogGuard(",
        "buildDialogBlockedResponse(",
        "buildScriptTimeoutResponse(",
    ):
        if needle not in rpc_eval:
            errors.append(f"rpcEval in extension/lib/inspect.js missing `{needle}`")
    guard_calls = len(re.findall(r"\bexecuteScriptWithDialogGuard\s*\(", rpc_eval))
    if guard_calls < 2:
        errors.append(
            f"rpcEval expected >= 2 executeScriptWithDialogGuard calls (fetch + expression), found {guard_calls}"
        )

# 3. Verify active unit test in tests/ext_unit_tests.mjs
test_name = "inspect.js: rpcEval (expression + fetch_url) returns canonical blocked_by_dialog and timeout payloads"
if test_name not in ext_tests:
    errors.append(f"tests/ext_unit_tests.mjs missing active test `{test_name}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print("0 raw chrome.scripting.executeScript in inspect.js + rpcEval fetch/expression dialog & timeout guards + active test verified")
PY
)"; then
  pass "207/207: MV3 Extension browser_eval (rpcEval) Dialog-Blocked Parity ($EXT_DLG_207_OUT)"
else
  fail "207/207: MV3 Extension browser_eval (rpcEval) Dialog-Blocked Parity check failed"
fi

if EXT_DLG_208_OUT="$(python3 - <<'PY'
import pathlib, re, sys

root = pathlib.Path(".")
errors = []

cdp = (root / "extension/lib/actions_cdp.js").read_text(encoding="utf-8")
act = (root / "extension/lib/actions.js").read_text(encoding="utf-8")
ext_tests = (root / "tests/ext_unit_tests.mjs").read_text(encoding="utf-8")

# 1. Zero raw chrome.scripting.executeScript calls in extension/lib/actions_cdp.js
raw_exec = len(re.findall(r"chrome\.scripting\.executeScript\s*\(", cdp))
if raw_exec != 0:
    errors.append(
        f"extension/lib/actions_cdp.js must have 0 raw chrome.scripting.executeScript calls (use executeScriptWithDialogGuard), found {raw_exec}"
    )

# 2. Verify actions_cdp.js uses executeScriptWithDialogGuard (>= 3) and buildDialogBlockedStep
guard_calls = len(re.findall(r"\bexecuteScriptWithDialogGuard\s*\(", cdp))
if guard_calls < 3:
    errors.append(
        f"extension/lib/actions_cdp.js expected >= 3 executeScriptWithDialogGuard calls (captureMicroState, resolveDragEndpointExt, handleDragStep), found {guard_calls}"
    )
if "buildDialogBlockedStep(" not in cdp:
    errors.append("extension/lib/actions_cdp.js must call buildDialogBlockedStep(...)")

# 3. Verify actions.js executeCdpSpecialStep caller breaks unconditionally on blocked_by_dialog
if "special.result.blocked_by_dialog || shouldStopOnError(" not in act:
    errors.append(
        "extension/lib/actions.js executeCdpSpecialStep caller must guard with `special.result.blocked_by_dialog || shouldStopOnError(...)`"
    )

# 4. Verify active unit test in tests/ext_unit_tests.mjs
test_name = "actions_cdp + actions.js: drag and captureMicroState return canonical blocked_by_dialog payloads and never hang"
if test_name not in ext_tests:
    errors.append(f"tests/ext_unit_tests.mjs missing active test `{test_name}`")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)

print(f"0 raw chrome.scripting.executeScript in actions_cdp.js + {guard_calls} dialog-guarded sites + unconditional special-step break + active test verified")
PY
)"; then
  pass "208/208: MV3 Extension actions_cdp.js Dialog-Blocked Parity ($EXT_DLG_208_OUT)"
else
  fail "208/208: MV3 Extension actions_cdp.js Dialog-Blocked Parity check failed"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "Guardrails FAILED." >&2
  exit 1
fi
echo "All 208 guardrails PASSED."
