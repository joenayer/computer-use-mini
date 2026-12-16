#!/usr/bin/env python3
"""
End-to-End, Security-Abuse, Concurrency, and Latency-Benchmark Test Suite
for mini-mcpd (target/release/mini-mcpd).

Runs completely isolated on staging port 8795 with a temporary secret path.
NEVER modifies src/, NEVER touches live port 8790 (except read-only 401 proxy check),
and NEVER touches live systemd services.
"""

import argparse
import base64
import concurrent.futures
import http.server
import json
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

IS_WINDOWS = os.name == "nt"
REPO_ROOT = Path(__file__).resolve().parent.parent


def resolve_default_binary() -> str:
    env_bin = os.environ.get("MINI_MCPD_BIN", "").strip()
    if env_bin:
        return env_bin
    exe_name = "mini-mcpd.exe" if IS_WINDOWS else "mini-mcpd"
    candidates = [REPO_ROOT / "target" / "release" / exe_name]
    if IS_WINDOWS:
        candidates.append(Path(r"D:\computer-use-mini\bin\mini-mcpd.exe"))
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            candidates.append(Path(local_app) / "Programs" / "computer-use-mini" / "mini-mcpd.exe")
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    which_bin = shutil.which(exe_name)
    if which_bin:
        return which_bin
    return str(candidates[0])


BINARY_PATH = resolve_default_binary()
STAGING_HOST = "127.0.0.1"
STAGING_PORT = 8795
BASE_URL = f"http://{STAGING_HOST}:{STAGING_PORT}"
OAUTH_UPSTREAM = "http://127.0.0.1:8790"
SECRET_PATH = f"/mcp-e2e-{uuid.uuid4().hex[:12]}"
MCP_URL = f"{BASE_URL}{SECRET_PATH}"


@dataclass
class TestResult:
    name: str
    passed: bool
    duration_ms: float
    detail: str = ""


class SuiteRunner:
    def __init__(self, mcp_url: str = MCP_URL) -> None:
        self.mcp_url = mcp_url
        self.results: List[TestResult] = []
        self.rpc_id = 0
        self.session_id: Optional[str] = None

    def next_id(self) -> int:
        self.rpc_id += 1
        return self.rpc_id

    def http_request(
        self,
        url: str,
        method: str = "GET",
        body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 30.0,
    ) -> Tuple[int, Dict[str, str], bytes, float]:
        hdrs = dict(headers or {})
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
                elapsed = (time.perf_counter() - t0) * 1000.0
                return resp.status, dict(resp.headers.items()), data, elapsed
        except urllib.error.HTTPError as e:
            data = e.read()
            elapsed = (time.perf_counter() - t0) * 1000.0
            return e.code, dict(e.headers.items()), data, elapsed

    def rpc(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        timeout: float = 35.0,
        rpc_id: Optional[int] = None,
    ) -> Tuple[int, Dict[str, Any], float]:
        payload: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": rpc_id if rpc_id is not None else self.next_id(),
            "method": method,
        }
        if params is not None:
            payload["params"] = params
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.session_id:
            headers["mcp-session-id"] = self.session_id
        status, resp_hdrs, raw, elapsed = self.http_request(
            self.mcp_url,
            method="POST",
            body=json.dumps(payload).encode("utf-8"),
            headers=headers,
            timeout=timeout,
        )
        for k, v in resp_hdrs.items():
            if k.lower() == "mcp-session-id" and not self.session_id:
                self.session_id = v
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
        return status, parsed, elapsed

    def call_tool_raw(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        timeout: float = 35.0,
    ) -> Tuple[bool, List[Dict[str, Any]], Any, str, float]:
        """
        Returns (is_error, content_blocks, parsed_or_raw_value, raw_text, elapsed_ms).
        """
        status, resp, elapsed = self.rpc(
            "tools/call",
            {"name": name, "arguments": arguments or {}},
            timeout=timeout,
        )
        if status != 200 or "error" in resp:
            return True, [], resp, json.dumps(resp), elapsed
        res = resp.get("result", {})
        is_err = bool(res.get("isError", False))
        content = res.get("content", [])
        blocks = [c for c in content if isinstance(c, dict)]
        texts = [c.get("text", "") for c in blocks if c.get("type") == "text"]
        raw_text = "\n".join(texts)
        structured = res.get("structuredContent")
        parsed: Any = structured if structured is not None else raw_text
        if structured is None and raw_text:
            try:
                parsed = json.loads(raw_text)
            except Exception:
                parsed = raw_text
        if structured is not None:
            raw_text = (raw_text + "\n" + json.dumps(structured)).strip()
        return is_err, blocks, parsed, raw_text, elapsed

    def call_tool(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        timeout: float = 35.0,
    ) -> Tuple[bool, Any, str, float]:
        """
        Returns (is_error, parsed_or_raw_value, raw_text, elapsed_ms).
        """
        is_err, _, parsed, raw_text, elapsed = self.call_tool_raw(
            name, arguments=arguments, timeout=timeout
        )
        return is_err, parsed, raw_text, elapsed

    def run_test(self, name: str, fn) -> Any:
        t0 = time.perf_counter()
        try:
            detail = fn()
            elapsed = (time.perf_counter() - t0) * 1000.0
            self.results.append(
                TestResult(name=name, passed=True, duration_ms=elapsed, detail=str(detail or "ok"))
            )
            print(f"[PASS] {name:<48} ({elapsed:7.1f} ms) {detail or ''}")
            return detail
        except Exception as e:
            elapsed = (time.perf_counter() - t0) * 1000.0
            self.results.append(
                TestResult(name=name, passed=False, duration_ms=elapsed, detail=str(e))
            )
            print(f"[FAIL] {name:<48} ({elapsed:7.1f} ms) -> {e}")
            return None


def get_rss_mb(pid: int) -> Optional[float]:
    if IS_WINDOWS:
        try:
            out = subprocess.check_output(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                text=True,
                timeout=5,
            )
            for line in out.strip().splitlines():
                parts = [p.strip('"') for p in line.split('","')]
                if len(parts) >= 5:
                    mem_str = parts[4].replace(",", "").replace(" K", "").strip()
                    if mem_str.isdigit():
                        return int(mem_str) / 1024.0
        except Exception:
            return None
        return None
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    kb = int(line.split()[1])
                    return kb / 1024.0
    except Exception:
        return None
    return None


def percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(s) - 1)
    if f == c:
        return s[f]
    return s[f] * (c - k) + s[c] * (k - f)


def validate_hybrid_blocks(blocks: List[Dict[str, Any]]) -> Tuple[int, str, int]:
    """Verify a hybrid tool response has both semantic text and a valid image block."""
    text_blocks = [
        b.get("text", "")
        for b in blocks
        if b.get("type") == "text" and str(b.get("text", "")).strip()
    ]
    assert text_blocks, f"missing semantic text block in hybrid response: {blocks[:2]}"
    img_blocks = [b for b in blocks if b.get("type") == "image" and b.get("data")]
    assert img_blocks, f"missing image block in hybrid response (types={[b.get('type') for b in blocks]})"
    img = img_blocks[0]
    mime = str(img.get("mimeType", "")).lower()
    assert mime in ("image/jpeg", "image/png", "image/webp"), f"unexpected image mimeType: {mime}"
    raw_bytes = base64.b64decode(img["data"])
    assert len(raw_bytes) > 100, f"image payload too small: {len(raw_bytes)}B"
    valid_magic = (
        raw_bytes.startswith(b"\xff\xd8\xff")
        or raw_bytes.startswith(b"\x89PNG\r\n\x1a\n")
        or (raw_bytes.startswith(b"RIFF") and raw_bytes[8:12] == b"WEBP")
    )
    assert valid_magic, f"invalid image magic bytes for {mime}: {raw_bytes[:12].hex()}"
    return sum(len(t) for t in text_blocks), mime, len(raw_bytes)


def resolve_live_secret_path(explicit: Optional[str]) -> str:
    if explicit:
        return explicit if explicit.startswith("/") else f"/{explicit}"
    env_p = os.environ.get("MINI_MCP_LIVE_SECRET_PATH") or os.environ.get("MINI_MCP_SECRET_PATH")
    if env_p:
        return env_p if env_p.startswith("/") else f"/{env_p}"
    env_url = os.environ.get("MINI_MCP_URL", "").strip().rstrip("/")
    if env_url and "/" in env_url:
        seg = env_url.rsplit("/", 1)[1]
        if seg:
            return f"/{seg}"
    url_file_env = os.environ.get("MINI_MCP_URL_FILE", "").strip()
    url_file = (
        Path(url_file_env)
        if url_file_env
        else Path.home() / ".config" / "computer-use-mini" / "mcp-url.txt"
    )
    if url_file.is_file():
        trimmed = url_file.read_text(encoding="utf-8").strip().rstrip("/")
        if "/" in trimmed:
            seg = trimmed.rsplit("/", 1)[1]
            if seg:
                return f"/{seg}"
    secret_file = Path.home() / ".config" / "computer-use-mini" / "secret-path"
    if secret_file.is_file():
        trimmed = secret_file.read_text(encoding="utf-8").strip()
        if trimmed:
            return trimmed if trimmed.startswith("/") else f"/{trimmed}"
    return "/mcp"


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = argparse.ArgumentParser(description="mini-mcpd E2E test suite")
    parser.add_argument(
        "--live-url",
        default=os.environ.get("MINI_MCP_LIVE_URL", ""),
        help="Target an already-running mini-mcpd URL (e.g. http://127.0.0.1:8790) instead of spawning staging",
    )
    parser.add_argument(
        "--secret-path",
        default="",
        help="Optional MCP secret path when using --live-url (defaults to MINI_MCP_SECRET_PATH, MINI_MCP_URL, or /mcp)",
    )
    args = parser.parse_args()

    live_mode = bool(args.live_url.strip())
    if live_mode:
        base_url = args.live_url.strip().rstrip("/")
        secret_path = resolve_live_secret_path(args.secret_path.strip() or None)
        mcp_url = f"{base_url}{secret_path}"
    else:
        if not os.path.isfile(BINARY_PATH):
            print(f"FATAL: binary not found at {BINARY_PATH}", file=sys.stderr)
            return 2
        base_url = BASE_URL
        secret_path = SECRET_PATH
        mcp_url = MCP_URL

    runner = SuiteRunner(mcp_url=mcp_url)
    tmp_dir = tempfile.mkdtemp(prefix="mini_mcp_e2e_")
    proc: Optional[subprocess.Popen] = None
    opened_tab_id: Optional[str] = None
    active_pty_id: Optional[str] = None
    orig_clipboard: Optional[str] = None
    clipboard_modified = False

    env = os.environ.copy()
    env["MINI_MCP_HOST"] = STAGING_HOST
    env["MINI_MCP_PORT"] = str(STAGING_PORT)
    env["MINI_MCP_SECRET_PATH"] = secret_path
    env["OAUTH_UPSTREAM"] = OAUTH_UPSTREAM
    env["RUST_LOG"] = "mini_mcpd=warn"

    idle_rss_mb: Optional[float] = None
    post_load_rss_mb: Optional[float] = None
    burst_latencies: List[float] = []
    burst_failures: List[str] = []

    try:
        if live_mode:
            print(f"=== Targeting live mini-mcpd at {base_url} (secret path hidden) ===")
            st, _, _, _ = runner.http_request(f"{base_url}/health", timeout=5.0)
            if st != 200:
                raise RuntimeError(f"Live server {base_url}/health returned {st}")
            print(f"Live server {base_url} healthy.\n")
        else:
            print(f"=== Spawning {BINARY_PATH} on {base_url} (secret path hidden) ===")
            proc = subprocess.Popen(
                [BINARY_PATH],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            # Wait for /health
            ready = False
            for _ in range(50):
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    raise RuntimeError(f"mini-mcpd exited early ({proc.returncode}): {out} {err}")
                try:
                    st, _, data, _ = runner.http_request(f"{base_url}/health", timeout=2.0)
                    if st == 200:
                        ready = True
                        break
                except Exception:
                    pass
                time.sleep(0.1)

            if not ready:
                raise RuntimeError("mini-mcpd did not become ready on /health within 5s")

            time.sleep(0.2)
            idle_rss_mb = get_rss_mb(proc.pid)
            print(f"Server PID={proc.pid} ready. Idle RSS: {idle_rss_mb:.2f} MB\n")

        # ------------------------------------------------------------------
        # 1. HTTP Endpoints & OAuth Proxy
        # ------------------------------------------------------------------
        def test_health():
            st, _, data, _ = runner.http_request(f"{base_url}/health")
            assert st == 200, f"expected 200, got {st}"
            j = json.loads(data.decode())
            assert j.get("status") == "ok", j
            assert isinstance(j.get("version"), str) and len(j["version"]) > 0, j
            assert j.get("tools") == 21, j
            ext = j.get("extension")
            assert isinstance(ext, dict) and isinstance(ext.get("connected"), bool), j
            return f"status=ok, version={j['version']}, tools={j['tools']}, ext_connected={ext['connected']}"

        def test_ui_localhost_and_host_guard():
            st_h, _, data_h, _ = runner.http_request(f"{base_url}/health")
            assert st_h == 200
            live_ver = json.loads(data_h.decode())["version"]
            st_ok, _, body_ok, _ = runner.http_request(f"{base_url}/ui")
            assert st_ok == 200, f"expected 200 on localhost /ui, got {st_ok}"
            assert len(body_ok) > 100, f"unexpectedly small /ui body: {len(body_ok)}B"
            expected_pill = f'id="ver">v{live_ver}'.encode()
            assert expected_pill in body_ok, f"/ui SSR version pill missing {expected_pill!r}"
            for hook in (b"util-open-chrome-extensions", b"util-open-extension-dir", b"util-copy-extension"):
                assert hook in body_ok, f"/ui missing Chrome onboarding hook {hook!r}"
            st_evil, _, body_evil, _ = runner.http_request(
                f"{base_url}/ui", headers={"Host": "evil.com"}
            )
            assert st_evil == 403, f"expected 403 for spoofed Host: evil.com, got {st_evil}: {body_evil[:120]!r}"
            return f"localhost=200 ({len(body_ok)}B, ver=v{live_ver}), spoofed_host=403"

        def test_icon_png():
            st, hdrs, data, _ = runner.http_request(f"{base_url}/icon.png")
            assert st == 200, f"expected 200, got {st}"
            ct = next((v for k, v in hdrs.items() if k.lower() == "content-type"), "")
            assert "image/png" in ct.lower(), f"unexpected content-type: {ct}"
            assert data.startswith(b"\x89PNG\r\n\x1a\n"), "invalid PNG signature"
            return f"bytes={len(data)}"

        def test_favicon_ico():
            st_get, hdrs_get, data_get, _ = runner.http_request(f"{base_url}/favicon.ico", method="GET")
            assert st_get == 200, f"expected 200 on GET /favicon.ico, got {st_get}"
            ct_get = next((v for k, v in hdrs_get.items() if k.lower() == "content-type"), "")
            assert "image/svg+xml" in ct_get.lower(), f"unexpected GET content-type: {ct_get}"
            assert len(data_get) > 0 and b"<svg" in data_get.lower(), f"empty or non-SVG /favicon.ico ({len(data_get)}B)"

            st_head, hdrs_head, _, _ = runner.http_request(f"{base_url}/favicon.ico", method="HEAD")
            assert st_head == 200, f"expected 200 on HEAD /favicon.ico, got {st_head}"
            ct_head = next((v for k, v in hdrs_head.items() if k.lower() == "content-type"), "")
            assert "image/svg+xml" in ct_head.lower(), f"unexpected HEAD content-type: {ct_head}"

            st_evil, _, body_evil, _ = runner.http_request(
                f"{base_url}/favicon.ico", method="GET", headers={"Host": "evil.com"}
            )
            assert st_evil == 403, f"expected 403 for spoofed Host: evil.com, got {st_evil}: {body_evil[:120]!r}"
            return f"get=200 ({len(data_get)}B svg), head=200, spoofed_host=403"

        def test_admin_reload_extension_csrf():
            for ep in ("reload-extension", "open-chrome-extensions", "open-extension-dir"):
                st, _, body, _ = runner.http_request(
                    f"{base_url}/api/admin/{ep}",
                    method="POST",
                    body=b"{}",
                    headers={"Origin": "https://evil.com", "Content-Type": "application/json"},
                )
                assert st == 403, f"expected 403 for cross-origin /api/admin/{ep}, got {st}: {body[:160]!r}"
            return "evil Origin -> 403 (3/3 extension endpoints)"

        def test_admin_proxy_header_reject():
            checks = [
                ("/ui", {"X-Forwarded-For": "203.0.113.10"}),
                ("/ui", {"Forwarded": "for=203.0.113.10"}),
                ("/api/admin/state", {"X-Forwarded-For": "203.0.113.10"}),
                ("/api/admin/state", {"Forwarded": "for=203.0.113.10"}),
            ]
            for route, hdrs in checks:
                st, _, body, _ = runner.http_request(f"{base_url}{route}", headers=hdrs)
                assert st == 403, f"expected 403 for {route} with {hdrs}, got {st}: {body[:160]!r}"
            return "4/4 proxy-header admin requests rejected (403)"

        def test_oauth_mcp_401():
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode()
            st, _, data, _ = runner.http_request(
                f"{base_url}/mcp",
                method="POST",
                body=body,
                headers={"Content-Type": "application/json"},
            )
            assert st == 401, f"expected 401 from OAuth upstream on /mcp, got {st}: {data[:200]!r}"
            return "HTTP 401 verified"

        runner.run_test("http.health", test_health)
        runner.run_test("http.ui_localhost_and_host_guard", test_ui_localhost_and_host_guard)
        runner.run_test("http.icon_png", test_icon_png)
        runner.run_test("http.favicon_ico", test_favicon_ico)
        runner.run_test("http.oauth_mcp_401_proxy", test_oauth_mcp_401)
        runner.run_test("security.admin_reload_extension_csrf", test_admin_reload_extension_csrf)
        runner.run_test("security.admin_proxy_header_reject", test_admin_proxy_header_reject)

        # ------------------------------------------------------------------
        # 2. MCP Protocol: initialize, ping, tools/list, error paths
        # ------------------------------------------------------------------
        def test_initialize():
            st, resp, _ = runner.rpc(
                "initialize",
                {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "e2e-suite", "version": "1.0.0"},
                },
            )
            assert st == 200, st
            res = resp["result"]
            assert res["serverInfo"]["name"] in ("mini-mcp-v2", "computer-use-mini"), res
            assert res["protocolVersion"] == "2025-03-26", res
            assert runner.session_id, "missing mcp-session-id header"
            return f"server={res['serverInfo']['name']} v{res['serverInfo']['version']}"

        def test_ping():
            st, resp, _ = runner.rpc("ping")
            assert st == 200 and resp.get("result") == {}, resp
            return "pong"

        def test_tools_list():
            st, resp, _ = runner.rpc("tools/list")
            assert st == 200, st
            tools = resp["result"]["tools"]
            names = [t["name"] for t in tools]
            est_tokens = len(json.dumps(tools)) / 4.0
            assert len(tools) == 21, f"expected 21 tools, got {len(tools)}"
            assert len(tools) <= 25, f"too many tools: {len(tools)}"
            assert est_tokens < 5000, f"est tokens {est_tokens:.0f} >= 5000"
            expected_21 = {
                "about_this_machine", "system_info", "shell_exec",
                "pty_start", "pty_io", "pty_manage",
                "fs_read", "fs_write", "fs_edit", "fs_search", "fs_list",
                "browser_tabs", "browser_snapshot", "browser_act", "browser_eval", "browser_inspect",
                "desktop_observe", "desktop_act", "desktop_clipboard", "desktop_advanced",
                "batch",
            }
            assert set(names) == expected_21, f"tool set mismatch: {set(names) ^ expected_21}"
            return f"count={len(tools)}, est_tokens={est_tokens:.0f}"

        def test_protocol_errors():
            # Unknown method -> -32601
            st, resp, _ = runner.rpc("nonexistent/method")
            assert st == 200 and resp["error"]["code"] == -32601, resp
            # Invalid JSON -> 400 / -32700
            st2, _, raw2, _ = runner.http_request(
                mcp_url, method="POST", body=b"{bad json", headers={"Content-Type": "application/json"}
            )
            assert st2 == 400 and json.loads(raw2)["error"]["code"] == -32700, (st2, raw2)
            # Unknown tool -> isError=true
            is_err, _, txt, _ = runner.call_tool("does_not_exist", {})
            assert is_err and "unknown tool" in txt.lower(), (is_err, txt)
            return "-32601, -32700, unknown_tool verified"

        runner.run_test("mcp.initialize", test_initialize)
        runner.run_test("mcp.ping", test_ping)
        runner.run_test("mcp.tools_list_budget", test_tools_list)
        runner.run_test("mcp.protocol_error_paths", test_protocol_errors)

        # ------------------------------------------------------------------
        # 3. System Tools: about_this_machine, system_info
        # ------------------------------------------------------------------
        def test_about():
            is_err, val, txt, _ = runner.call_tool("about_this_machine")
            assert not is_err, txt
            assert len(txt.strip()) > 20, txt[:200]
            return f"chars={len(txt)}"

        def test_system_info():
            is_err, val, txt, _ = runner.call_tool("system_info", {"sections": ["hardware", "tailscale"]})
            assert not is_err and isinstance(val, dict), txt[:200]
            assert "hardware" in val, val.keys()
            return f"keys={list(val.keys())}"

        runner.run_test("tool.about_this_machine", test_about)
        runner.run_test("tool.system_info", test_system_info)

        # ------------------------------------------------------------------
        # 4. Shell & Protected Infrastructure Guard
        # ------------------------------------------------------------------
        def test_shell_happy():
            if IS_WINDOWS:
                cmd = "Write-Output 'e2e_shell_ok'; [System.Environment]::OSVersion.Platform"
                is_err, val, txt, _ = runner.call_tool("shell_exec", {"command": cmd})
                assert not is_err and isinstance(val, dict), txt
                assert val["exit_code"] == 0, val
                assert "e2e_shell_ok" in val["stdout"] and "Win32NT" in val["stdout"], val
            else:
                is_err, val, txt, _ = runner.call_tool("shell_exec", {"command": "echo e2e_shell_ok && uname -s"})
                assert not is_err and isinstance(val, dict), txt
                assert val["exit_code"] == 0, val
                assert "e2e_shell_ok" in val["stdout"] and "Linux" in val["stdout"], val
            return f"exit=0, dur={val['duration_ms']}ms"

        def test_shell_sudo():
            if IS_WINDOWS:
                return "skipped (Windows does not use Unix sudo)"
            is_err, val, txt, _ = runner.call_tool("shell_exec", {"command": "whoami", "sudo": True})
            assert not is_err and isinstance(val, dict), txt
            assert val["exit_code"] == 0, val
            assert val["stdout"].strip() == "root", val
            return "whoami==root"

        def test_shell_errors_and_timeout():
            is_err, _, txt, _ = runner.call_tool("shell_exec", {})
            assert is_err, "expected error for missing command"
            is_err2, val2, txt2, _ = runner.call_tool("shell_exec", {"command": "sleep 2", "timeout_ms": 200})
            assert not is_err2 and isinstance(val2, dict) and val2.get("timed_out") is True, txt2
            return "missing_arg + timeout verified"

        def test_shell_guards():
            blocked_cmds = [
                "rm -rf /",
                "systemctl stop mini-mcpd",
                "docker stop foo",
                "pkill cloudflared",
            ]
            for cmd in blocked_cmds:
                _, val, txt, _ = runner.call_tool("shell_exec", {"command": cmd})
                assert isinstance(val, dict), f"{cmd}: {txt}"
                assert val.get("blocked") is True, f"GUARD FAILED TO BLOCK: {cmd} -> {val}"
            return f"{len(blocked_cmds)}/4 destructive commands blocked"

        runner.run_test("tool.shell_exec_happy", test_shell_happy)
        runner.run_test("tool.shell_exec_sudo_root", test_shell_sudo)
        runner.run_test("tool.shell_exec_error_timeout", test_shell_errors_and_timeout)
        runner.run_test("security.shell_guard_blocks", test_shell_guards)

        # ------------------------------------------------------------------
        # 5. PTY: start, persistence + math, resize, list/processes, kill, error
        # ------------------------------------------------------------------
        def test_pty_lifecycle():
            nonlocal active_pty_id
            py_cmd = "python -i -q" if IS_WINDOWS else "python3 -i -q"
            is_err, val, txt, _ = runner.call_tool(
                "pty_start", {"command": py_cmd, "cols": 120, "rows": 40, "wait_ms": 500}
            )
            assert not is_err and isinstance(val, dict), txt
            sid = val["session_id"]
            active_pty_id = sid
            assert val.get("alive") is True, val

            # Step 1: set variable in persistent session
            is_err, val1, txt1, _ = runner.call_tool(
                "pty_io", {"session_id": sid, "input": "x = 12345", "send_enter": True, "wait_ms": 300}
            )
            assert not is_err and val1.get("alive") is True, txt1

            # Step 2: compute using persisted variable + resize PTY
            is_err, val2, txt2, _ = runner.call_tool(
                "pty_io",
                {
                    "session_id": sid,
                    "input": "print(f'MATH={x * 6789}')",
                    "send_enter": True,
                    "cols": 100,
                    "rows": 30,
                    "wait_ms": 400,
                },
            )
            assert not is_err and isinstance(val2, dict), txt2
            assert "MATH=83810205" in val2.get("output", ""), f"expected MATH=83810205 in {val2}"

            # Step 3: pty_manage list & processes
            is_err, lst, txtl, _ = runner.call_tool("pty_manage", {"action": "list"})
            assert not is_err and any(s["session_id"] == sid for s in lst.get("sessions", [])), txtl

            is_err, procs, txtp, _ = runner.call_tool("pty_manage", {"action": "processes", "limit": 10})
            assert not is_err and isinstance(procs, dict) and len(procs.get("processes", [])) > 0, txtp

            # Step 4: pty_manage kill
            is_err, k, txtk, _ = runner.call_tool("pty_manage", {"action": "kill", "session_id": sid})
            assert not is_err and k.get("killed") is True, txtk
            active_pty_id = None

            # Step 5: error path on unknown session
            is_err, _, txte, _ = runner.call_tool("pty_io", {"session_id": "pty-nonexistent"})
            assert is_err and "unknown pty session" in txte.lower(), txte
            return f"sid={sid}, math=83810205, resized=100x30, killed"

        runner.run_test("tool.pty_start_io_resize_manage_kill", test_pty_lifecycle)

        # ------------------------------------------------------------------
        # 6. Filesystem: write, read, edit, multi-hunk, rollback, search, list, delete, guard
        # ------------------------------------------------------------------
        def test_fs_full():
            sub_dir = os.path.join(tmp_dir, "alpha")
            file_a = os.path.join(sub_dir, "sample.txt")
            file_b = os.path.join(sub_dir, "moved.txt")

            # mkdir
            is_err, val, txt, _ = runner.call_tool("fs_write", {"action": "mkdir", "path": sub_dir})
            assert not is_err and val.get("created_dir"), txt

            # write
            initial = "line1: alpha\nline2: beta\nline3: gamma\nline4: delta\n"
            is_err, val, txt, _ = runner.call_tool("fs_write", {"action": "write", "path": file_a, "content": initial})
            assert not is_err and val.get("written") is True, txt

            # append
            is_err, val, txt, _ = runner.call_tool("fs_write", {"action": "append", "path": file_a, "content": "line5: epsilon\n"})
            assert not is_err and val.get("appended") is True, txt

            # read (full + tail + batch + error)
            is_err, r1, txt, _ = runner.call_tool("fs_read", {"path": file_a})
            assert not is_err and r1["total_lines"] == 5 and "epsilon" in r1["content"], txt

            is_err, r_tail, txt, _ = runner.call_tool("fs_read", {"path": file_a, "offset": -2, "limit": 2})
            assert not is_err and "delta" in r_tail["content"] and "epsilon" in r_tail["content"], txt

            is_err, r_batch, txt, _ = runner.call_tool("fs_read", {"paths": [file_a, os.path.join(tmp_dir, "missing.txt")]})
            assert not is_err and len(r_batch.get("files", [])) == 2 and "error" in r_batch["files"][1], txt

            is_err, _, txte, _ = runner.call_tool("fs_read", {"path": os.path.join(tmp_dir, "nope.txt")})
            assert is_err, "expected error on nonexistent file"

            # single edit + diff
            is_err, e1, txt, _ = runner.call_tool(
                "fs_edit", {"path": file_a, "old_string": "beta", "new_string": "BETA_1"}
            )
            assert not is_err and e1.get("edited") is True and e1.get("rollback_id") and "-line2: beta" in e1.get("diff", ""), txt

            # multi-hunk edit + rollback
            is_err, e2, txt, _ = runner.call_tool(
                "fs_edit",
                {
                    "path": file_a,
                    "edits": [
                        {"old_string": "gamma", "new_string": "GAMMA_2"},
                        {"old_string": "delta", "new_string": "DELTA_2"},
                    ],
                },
            )
            assert not is_err and e2.get("edited") is True, txt
            rb2 = e2["rollback_id"]

            # error path on mismatched expected_replacements
            is_err, _, txte2, _ = runner.call_tool(
                "fs_edit", {"path": file_a, "old_string": "not_present", "new_string": "x"}
            )
            assert is_err, txte2

            # rollback multi-hunk edit
            is_err, rb_res, txt, _ = runner.call_tool("fs_edit", {"rollback_id": rb2})
            assert not is_err and rb_res.get("rolled_back") is True, txt
            is_err, r_after, txt, _ = runner.call_tool("fs_read", {"path": file_a})
            assert "gamma" in r_after["content"] and "GAMMA_2" not in r_after["content"] and "BETA_1" in r_after["content"], r_after

            # search (content & files)
            is_err, s1, txt, _ = runner.call_tool("fs_search", {"path": tmp_dir, "pattern": "BETA_1", "mode": "content"})
            assert not is_err and s1.get("count", 0) >= 1, txt
            is_err, s2, txt, _ = runner.call_tool("fs_search", {"path": tmp_dir, "pattern": "sample", "mode": "files"})
            assert not is_err and s2.get("count", 0) >= 1, txt

            # list (dir + single file)
            is_err, l1, txt, _ = runner.call_tool("fs_list", {"path": tmp_dir, "depth": 3})
            assert not is_err and any("sample.txt" in str(i) for i in l1.get("entries", [])), txt
            is_err, l2, txt, _ = runner.call_tool("fs_list", {"path": file_a})
            assert not is_err and l2.get("kind") == "file", txt

            # move + delete
            is_err, mv, txt, _ = runner.call_tool("fs_write", {"action": "move", "path": file_a, "destination": file_b})
            assert not is_err and mv.get("moved") is True, txt
            is_err, dl, txt, _ = runner.call_tool("fs_write", {"action": "delete", "path": file_b})
            assert not is_err and dl.get("deleted") is True, txt

            return "write/append/read/edit/multi-hunk/rollback/search/list/move/delete ok"

        def test_fs_protected_guard():
            protected = ["C:\\", "C:\\Windows", "C:\\Program Files"] if IS_WINDOWS else ["/", "/etc", "/usr"]
            for p in protected:
                _, val, txt, _ = runner.call_tool("fs_write", {"action": "delete", "path": p})
                assert isinstance(val, dict) and val.get("blocked") is True, f"{p}: {txt}"
            return f"{len(protected)}/{len(protected)} protected paths blocked"

        runner.run_test("tool.fs_full_crud_edit_rollback_search_list", test_fs_full)
        runner.run_test("security.fs_protected_path_blocks", test_fs_protected_guard)

        # ------------------------------------------------------------------
        # 7. Browser: tabs, navigate, snapshot, diff, act, eval, inspect, PDF
        # ------------------------------------------------------------------
        def test_browser_full():
            nonlocal opened_tab_id
            # list tabs
            is_err, lst, txt, _ = runner.call_tool("browser_tabs", {"action": "list"})
            assert not is_err and isinstance(lst, dict) and (
                "cdp_endpoint" in lst or isinstance(lst.get("tabs"), list)
            ), txt

            # open blank tab (use agent profile for data: URLs since MV3 blocks scripting data:/about:blank)
            is_err, op, txt, _ = runner.call_tool("browser_tabs", {"action": "open", "profile": "agent", "url": "about:blank"})
            assert not is_err and isinstance(op, dict) and op.get("tab_id") and (
                op.get("opened") is True or op.get("action") == "open"
            ), txt
            tid = op["tab_id"]
            opened_tab_id = tid

            # navigate to deterministic local HTML page
            html = (
                "<!doctype html><html><head><title>MiniMCP E2E</title></head><body>"
                "<h1>E2E Browser Test</h1>"
                "<input id='q' placeholder='Enter name' />"
                "<button id='go' onclick=\"document.getElementById('out').textContent='HELLO:' + document.getElementById('q').value; "
                "const b=document.createElement('button'); b.id='dyn'; b.textContent='DynamicBtn'; document.body.appendChild(b);\">Submit</button>"
                "<div id='out'>idle</div>"
                "</body></html>"
            )
            data_url = "data:text/html;charset=utf-8," + urllib.parse.quote(html)
            is_err, nav, txt, _ = runner.call_tool(
                "browser_tabs", {"action": "navigate", "profile": "agent", "tab_id": tid, "url": data_url, "wait_ms": 500}
            )
            assert not is_err and isinstance(nav, dict) and (
                nav.get("navigated") is True or nav.get("action") == "navigate"
            ), txt

            # snapshot
            is_err, snap1, txt, _ = runner.call_tool("browser_snapshot", {"profile": "agent", "tab_id": tid})
            assert not is_err and snap1.get("total_interactive", 0) >= 2, txt
            tree1 = snap1.get("tree", "")
            assert "Enter name" in tree1 and "Submit" in tree1, tree1

            # diff with no change
            is_err, diff0, txt, _ = runner.call_tool("browser_snapshot", {"profile": "agent", "tab_id": tid, "since": "latest"})
            assert not is_err and diff0.get("diff") is True and diff0.get("tree") == "no change", txt

            # act: multi-step fill + click with observe=true
            is_err, act_res, txt, _ = runner.call_tool(
                "browser_act",
                {
                    "profile": "agent",
                    "tab_id": tid,
                    "steps": [
                        {"action": "fill", "selector": "#q", "text": "QA_Bot"},
                        {"action": "click", "selector": "#go"},
                    ],
                    "observe": True,
                },
            )
            assert not is_err and len(act_res.get("steps", [])) == 2, txt
            assert all(s.get("ok") for s in act_res["steps"]), act_res
            diff_tree = act_res.get("snapshot", {}).get("tree", "")
            assert "+ [" in diff_tree and "DynamicBtn" in diff_tree, f"expected diff with DynamicBtn, got: {diff_tree}"

            # eval
            is_err, ev, txt, _ = runner.call_tool(
                "browser_eval", {"profile": "agent", "tab_id": tid, "expression": "document.getElementById('out').textContent"}
            )
            assert not is_err and ev.get("result") == "HELLO:QA_Bot", txt

            # inspect: text, network, cookies, pdf
            is_err, ins_txt, txt, _ = runner.call_tool("browser_inspect", {"profile": "agent", "tab_id": tid, "mode": "text"})
            assert not is_err and "HELLO:QA_Bot" in ins_txt.get("page", {}).get("text", ""), txt

            is_err, ins_net, txt, _ = runner.call_tool("browser_inspect", {"profile": "agent", "tab_id": tid, "mode": "network"})
            assert not is_err and (
                isinstance(ins_net.get("resources"), list) or isinstance(ins_net.get("network"), list)
            ), txt

            is_err, ins_ck, txt, _ = runner.call_tool("browser_inspect", {"profile": "agent", "tab_id": tid, "mode": "cookies"})
            assert not is_err and isinstance(ins_ck.get("cookies"), list), txt

            pdf_path = os.path.join(tmp_dir, "e2e_page.pdf")
            is_err, ins_pdf, txt, _ = runner.call_tool(
                "browser_inspect", {"profile": "agent", "tab_id": tid, "mode": "pdf", "output_path": pdf_path}
            )
            assert not is_err and ins_pdf.get("bytes", 0) > 1000, txt
            with open(pdf_path, "rb") as pf:
                assert pf.read(5) == b"%PDF-", "invalid PDF header"

            # error path: invalid tab_id
            is_err, _, txte, _ = runner.call_tool("browser_eval", {"profile": "agent", "tab_id": "BAD_TAB_ID", "expression": "1+1"})
            assert is_err and "not found" in txte.lower(), txte

            # close tab
            is_err, cl, txt, _ = runner.call_tool("browser_tabs", {"action": "close", "profile": "agent", "tab_id": tid})
            assert not is_err and isinstance(cl, dict) and (
                cl.get("closed") is True or cl.get("action") == "close"
            ), txt
            opened_tab_id = None

            transport_desc = lst.get("cdp_endpoint") or lst.get("transport", "unknown")
            return f"transport={transport_desc}, pdf={ins_pdf['bytes']}B, diff+eval+inspect ok"

        def test_browser_snapshot_hybrid():
            nonlocal opened_tab_id
            html = (
                "<!doctype html><html><head><title>Hybrid Snap</title></head>"
                "<body><h1>Hybrid Grounding</h1><button id='cta'>Click Me</button></body></html>"
            )
            data_url = "data:text/html;charset=utf-8," + urllib.parse.quote(html)
            is_err, op, txt, _ = runner.call_tool("browser_tabs", {"action": "open", "profile": "agent", "url": data_url})
            assert not is_err and isinstance(op, dict) and op.get("tab_id") and (
                op.get("opened") is True or op.get("action") == "open"
            ), txt
            tid = op["tab_id"]
            opened_tab_id = tid
            try:
                is_err, blocks, _, raw_txt, dt_ms = runner.call_tool_raw(
                    "browser_snapshot", {"profile": "agent", "tab_id": tid, "mode": "hybrid"}
                )
                assert not is_err, raw_txt[:300]
                text_chars, mime, img_bytes = validate_hybrid_blocks(blocks)
                assert "Click Me" in raw_txt or "Hybrid" in raw_txt, raw_txt[:300]
                return f"text={text_chars}c, img={mime} ({img_bytes}B), dt={dt_ms:.1f}ms"
            finally:
                runner.call_tool("browser_tabs", {"action": "close", "profile": "agent", "tab_id": tid}, timeout=10.0)
                opened_tab_id = None

        def test_browser_act_observe_hybrid():
            nonlocal opened_tab_id
            html = (
                "<!doctype html><html><head><title>Hybrid Act</title></head>"
                "<body><h1>Act Hybrid</h1>"
                "<button id='toggle' onclick=\"document.getElementById('state').textContent='CLICKED'\">Toggle</button>"
                "<div id='state'>ready</div></body></html>"
            )
            data_url = "data:text/html;charset=utf-8," + urllib.parse.quote(html)
            is_err, op, txt, _ = runner.call_tool("browser_tabs", {"action": "open", "profile": "agent", "url": data_url})
            assert not is_err and isinstance(op, dict) and op.get("tab_id") and (
                op.get("opened") is True or op.get("action") == "open"
            ), txt
            tid = op["tab_id"]
            opened_tab_id = tid
            try:
                is_err, blocks, _, raw_txt, dt_ms = runner.call_tool_raw(
                    "browser_act",
                    {
                        "profile": "agent",
                        "tab_id": tid,
                        "action": "click",
                        "selector": "#toggle",
                        "observe": "hybrid",
                    },
                )
                assert not is_err, raw_txt[:300]
                text_chars, mime, img_bytes = validate_hybrid_blocks(blocks)
                assert mime == "image/jpeg", f"expected image/jpeg, got {mime}"
                assert img_bytes > 500, f"expected jpeg bytes > 500, got {img_bytes}"
                assert "Toggle" in raw_txt or "CLICKED" in raw_txt or "Act Hybrid" in raw_txt, raw_txt[:300]
                return f"text={text_chars}c, img={mime} ({img_bytes}B), dt={dt_ms:.1f}ms"
            finally:
                runner.call_tool("browser_tabs", {"action": "close", "profile": "agent", "tab_id": tid}, timeout=10.0)
                opened_tab_id = None

        def test_browser_act_spa_autowait():
            nonlocal opened_tab_id
            html = (
                "<!doctype html><html><head><title>SPA AutoWait</title></head>"
                "<body><div id='spa-state'>pending</div></body></html>"
            )
            data_url = "data:text/html;charset=utf-8," + urllib.parse.quote(html)
            is_err, op, txt, _ = runner.call_tool("browser_tabs", {"action": "open", "profile": "agent", "url": data_url})
            assert not is_err and isinstance(op, dict) and op.get("tab_id") and (
                op.get("opened") is True or op.get("action") == "open"
            ), txt
            tid = op["tab_id"]
            opened_tab_id = tid
            try:
                inject_js = (
                    "(() => {"
                    "  setTimeout(() => {"
                    "    const btn = document.createElement('button');"
                    "    btn.id = 'delayed-spa-btn';"
                    "    btn.textContent = 'Delayed CTA';"
                    "    btn.onclick = () => { document.getElementById('spa-state').textContent = 'CLICKED_SPA'; };"
                    "    document.body.appendChild(btn);"
                    "  }, 250);"
                    "  return 'scheduled';"
                    "})()"
                )
                is_err, ev, txt, _ = runner.call_tool(
                    "browser_eval", {"profile": "agent", "tab_id": tid, "expression": inject_js}
                )
                assert not is_err and isinstance(ev, dict) and ev.get("result") == "scheduled", txt

                # Immediately click delayed selector without sleeping first
                is_err, act_res, txt, dt_ms = runner.call_tool(
                    "browser_act",
                    {
                        "profile": "agent",
                        "tab_id": tid,
                        "action": "click",
                        "selector": "#delayed-spa-btn",
                        "timeout_ms": 2000,
                    },
                )
                assert not is_err and isinstance(act_res, dict), txt
                if "steps" in act_res:
                    assert all(s.get("ok") for s in act_res["steps"]), act_res
                else:
                    assert act_res.get("ok") is True, act_res

                is_err, ev2, txt2, _ = runner.call_tool(
                    "browser_eval",
                    {"profile": "agent", "tab_id": tid, "expression": "document.getElementById('spa-state').textContent"},
                )
                assert not is_err and isinstance(ev2, dict) and ev2.get("result") == "CLICKED_SPA", txt2
                return f"autowait_dt={dt_ms:.1f}ms, state=CLICKED_SPA"
            finally:
                runner.call_tool("browser_tabs", {"action": "close", "profile": "agent", "tab_id": tid}, timeout=10.0)
                opened_tab_id = None

        def test_browser_act_emulate_and_block_urls():
            nonlocal opened_tab_id
            st_adm, _, raw_adm, _ = runner.http_request(f"{base_url}/api/admin/state")
            if st_adm == 200:
                adm = json.loads(raw_adm)
                if not (adm.get("extension") or {}).get("connected"):
                    return "skipped (MV3 extension not connected on test daemon)"
            is_err, tab_open, txt, _ = runner.call_tool(
                "browser_tabs",
                {"action": "open", "transport": "extension", "isolated_window": True, "url": "https://example.com", "wait_ms": 1200},
                timeout=20.0,
            )
            assert not is_err and isinstance(tab_open, dict), f"open failed: {txt[:200]}"
            tid = str(tab_open.get("tab_id") or tab_open.get("id") or "")
            assert tid, f"missing tab_id: {tab_open}"
            opened_tab_id = tid
            try:
                is_err, emu_res, txt, _ = runner.call_tool(
                    "browser_act",
                    {
                        "tab_id": tid,
                        "action": "emulate",
                        "width": 390,
                        "height": 844,
                        "mobile": True,
                        "dark_mode": True,
                    },
                    timeout=15.0,
                )
                assert not is_err and isinstance(emu_res, dict), f"emulate failed: {txt[:300]}"
                if "steps" in emu_res:
                    assert all(s.get("ok") for s in emu_res["steps"]), f"emulate step failed: {emu_res}"
                else:
                    assert emu_res.get("ok") is True, f"emulate not ok: {emu_res}"
                is_err, ev, txt2, _ = runner.call_tool(
                    "browser_eval",
                    {
                        "tab_id": tid,
                        "expression": "JSON.stringify({w:window.innerWidth,dark:window.matchMedia('(prefers-color-scheme: dark)').matches})",
                    },
                    timeout=10.0,
                )
                assert not is_err and isinstance(ev, dict), f"eval after emulate failed: {txt2[:200]}"
                raw_val = ev.get("value") if "value" in ev else ev.get("result", "{}")
                metrics = json.loads(raw_val) if isinstance(raw_val, str) else (raw_val or {})
                assert metrics.get("w") == 390, f"expected innerWidth 390, got {metrics}"
                assert metrics.get("dark") is True, f"expected dark_mode true, got {metrics}"

                is_err, blk_res, txt3, _ = runner.call_tool(
                    "browser_act",
                    {
                        "tab_id": tid,
                        "action": "block_urls",
                        "patterns": ["*://blocked.invalid/*"],
                    },
                    timeout=15.0,
                )
                assert not is_err and isinstance(blk_res, dict), f"block_urls failed: {txt3[:300]}"
                if "steps" in blk_res:
                    assert all(s.get("ok") for s in blk_res["steps"]), f"block_urls step failed: {blk_res}"
                else:
                    assert blk_res.get("ok") is True, f"block_urls not ok: {blk_res}"

                # Inject drag listener + file input to verify MV3 drag & upload end-to-end
                up_file = os.path.join(tmp_dir, "mv3_upload_test.txt")
                with open(up_file, "w") as uf:
                    uf.write("mv3-upload-ok")
                is_err, _, txt_inj, _ = runner.call_tool(
                    "browser_eval",
                    {
                        "tab_id": tid,
                        "expression": (
                            "(() => {"
                            "  window.__dragLog = [];"
                            "  window.addEventListener('mousedown', e => window.__dragLog.push(['down', Math.round(e.clientX), Math.round(e.clientY)]));"
                            "  window.addEventListener('mouseup', e => window.__dragLog.push(['up', Math.round(e.clientX), Math.round(e.clientY)]));"
                            "  const inp = document.createElement('input');"
                            "  inp.type = 'file'; inp.id = 'mv3-up';"
                            "  document.body.appendChild(inp);"
                            "  return 'ready';"
                            "})()"
                        ),
                    },
                    timeout=10.0,
                )
                assert not is_err, f"inject drag/upload harness failed: {txt_inj[:200]}"

                is_err, drg_res, txt_drg, _ = runner.call_tool(
                    "browser_act",
                    {
                        "tab_id": tid,
                        "action": "drag",
                        "from_x": 40,
                        "from_y": 40,
                        "to_x": 180,
                        "to_y": 120,
                    },
                    timeout=15.0,
                )
                assert not is_err and isinstance(drg_res, dict), f"drag failed: {txt_drg[:300]}"
                assert all(s.get("ok") for s in drg_res.get("steps", [{"ok": drg_res.get("ok")}])), f"drag step failed: {drg_res}"

                is_err, up_res, txt_up, _ = runner.call_tool(
                    "browser_act",
                    {
                        "tab_id": tid,
                        "action": "upload",
                        "selector": "#mv3-up",
                        "files": [up_file],
                    },
                    timeout=15.0,
                )
                assert not is_err and isinstance(up_res, dict), f"upload failed: {txt_up[:300]}"
                assert all(s.get("ok") for s in up_res.get("steps", [{"ok": up_res.get("ok")}])), f"upload step failed: {up_res}"

                is_err, ev_chk, txt_chk, _ = runner.call_tool(
                    "browser_eval",
                    {
                        "tab_id": tid,
                        "expression": "JSON.stringify({drag: window.__dragLog, file: document.getElementById('mv3-up')?.files?.[0]?.name || ''})",
                    },
                    timeout=10.0,
                )
                assert not is_err and isinstance(ev_chk, dict), f"verify drag/upload failed: {txt_chk[:200]}"
                raw_chk = ev_chk.get("value") if "value" in ev_chk else ev_chk.get("result", "{}")
                chk = json.loads(raw_chk) if isinstance(raw_chk, str) else (raw_chk or {})
                assert len(chk.get("drag", [])) >= 2, f"expected mousedown+mouseup drag events, got {chk}"
                assert chk.get("file") == "mv3_upload_test.txt", f"expected uploaded filename mv3_upload_test.txt, got {chk}"

                is_err, fev, txt_fev, _ = runner.call_tool(
                    "browser_eval",
                    {"tab_id": tid, "fetch_url": "https://example.com/", "method": "GET"},
                    timeout=15.0,
                )
                assert not is_err and isinstance(fev, dict), f"mv3 fetch_url failed: {txt_fev[:250]}"
                fobj = fev.get("fetch") or {}
                assert fobj.get("status") == 200 and "Example Domain" in str(fobj.get("body", "")), f"bad fetch_url res: {fev}"

                # Verify MV3 press_key modifiers parity (Control + Shift)
                is_err, _, txt_mk, _ = runner.call_tool(
                    "browser_eval",
                    {
                        "tab_id": tid,
                        "expression": "(() => { window.__keyMod = null; window.addEventListener('keydown', e => { window.__keyMod = {k: e.key, c: e.ctrlKey, s: e.shiftKey}; }, {once: true}); return true; })()",
                    },
                    timeout=10.0,
                )
                assert not is_err, f"key listener setup failed: {txt_mk[:200]}"
                is_err, pk_res, txt_pk, _ = runner.call_tool(
                    "browser_act",
                    {"tab_id": tid, "action": "press_key", "key": "a", "modifiers": ["Control", "Shift"]},
                    timeout=10.0,
                )
                assert not is_err and isinstance(pk_res, dict), f"press_key modifiers failed: {txt_pk[:200]}"
                is_err, ev_pk, txt_epk, _ = runner.call_tool(
                    "browser_eval",
                    {"tab_id": tid, "expression": "JSON.stringify(window.__keyMod)"},
                    timeout=10.0,
                )
                assert not is_err and isinstance(ev_pk, dict), f"verify press_key modifiers failed: {txt_epk[:200]}"
                raw_pk = ev_pk.get("value") if "value" in ev_pk else ev_pk.get("result", "{}")
                pk = json.loads(raw_pk) if isinstance(raw_pk, str) else (raw_pk or {})
                assert pk.get("k") == "a" and pk.get("c") is True and pk.get("s") is True, f"expected ctrl+shift+a, got {pk}"

                return "mv3 emulate=390x844/dark, block_urls=ok, drag=ok, upload=ok, fetch_url=200, mod_key=ok"
            finally:
                runner.call_tool("browser_tabs", {"action": "close", "tab_id": tid}, timeout=10.0)
                opened_tab_id = None

        def test_browser_fast_fetch_ssrf():
            ssrf_urls = [
                "http://127.0.0.1:8790/health",
                "http://169.254.169.254/latest/meta-data/",
                "file:///C:/Windows/win.ini" if IS_WINDOWS else "file:///etc/passwd",
            ]
            for target in ssrf_urls:
                is_err, val, txt, _ = runner.call_tool(
                    "browser_inspect", {"mode": "fast_fetch", "url": target}, timeout=15.0
                )
                blocked = is_err or (isinstance(val, dict) and val.get("blocked") is True)
                assert blocked, f"SSRF NOT BLOCKED for {target}: is_err={is_err} val={val} txt={txt[:200]}"
                assert "root:x:0:0" not in txt and "[fonts]" not in txt.lower(), f"sensitive file leaked for {target}"
            return f"{len(ssrf_urls)}/{len(ssrf_urls)} SSRF targets blocked"

        def test_browser_tabs_two_phase_finish():
            nonlocal opened_tab_id
            st, resp, _ = runner.rpc("tools/list")
            assert st == 200, st
            tools = resp["result"]["tools"]
            est_tokens = len(json.dumps(tools)) / 4.0
            assert est_tokens < 5000, f"est tokens {est_tokens:.0f} >= 5000"
            bt = next((t for t in tools if t["name"] == "browser_tabs"), None)
            assert bt is not None, "browser_tabs missing from tools/list"
            props = bt["inputSchema"]["properties"]
            actions = set(props["action"]["enum"])
            for req_act in ("release", "close", "finish"):
                assert req_act in actions, f"missing action '{req_act}' in browser_tabs enum: {actions}"
            assert "all" in props, f"missing 'all' property in browser_tabs schema: {list(props.keys())}"

            st_adm, _, raw_adm, _ = runner.http_request(f"{base_url}/api/admin/state")
            assert st_adm == 200, f"/api/admin/state returned {st_adm}"
            adm = json.loads(raw_adm)
            vis = adm.get("visual_indicators") or (adm.get("policy") or {}).get("visual_indicators") or {}
            on_finish = vis.get("on_finish")
            assert on_finish in ("release", "close"), f"unexpected visual_indicators.on_finish: {vis}"

            if not (adm.get("extension") or {}).get("connected"):
                return f"schema+state ok (on_finish={on_finish}, ext disconnected; live tab check skipped)"

            is_err, tab_open, txt, _ = runner.call_tool(
                "browser_tabs",
                {"action": "open", "transport": "extension", "isolated_window": True, "url": "https://example.com", "wait_ms": 1000},
                timeout=20.0,
            )
            assert not is_err and isinstance(tab_open, dict), f"open failed: {txt[:200]}"
            tid = str(tab_open.get("tab_id") or tab_open.get("id") or "")
            assert tid, f"missing tab_id: {tab_open}"
            opened_tab_id = tid
            try:
                is_err, rel, txt_rel, _ = runner.call_tool(
                    "browser_tabs", {"action": "release", "tab_id": tid}, timeout=10.0
                )
                assert not is_err and isinstance(rel, dict), f"release failed: {txt_rel[:200]}"
                assert rel.get("released") is True and rel.get("left_open") is True, f"bad release response: {rel}"

                # Verify released tab stays open and allows agent return
                is_err, ev, txt_ev, _ = runner.call_tool(
                    "browser_eval", {"tab_id": tid, "expression": "document.title"}, timeout=10.0
                )
                assert not is_err and isinstance(ev, dict), f"return after release failed: {txt_ev[:200]}"
                title_val = str(ev.get("value") if "value" in ev else ev.get("result", ""))
                assert "Example" in title_val, f"unexpected title after release return: {ev}"

                is_err, fin, txt_fin, _ = runner.call_tool(
                    "browser_tabs", {"action": "finish", "tab_id": tid}, timeout=10.0
                )
                assert not is_err and isinstance(fin, dict), f"finish failed: {txt_fin[:200]}"
                assert fin.get("requested_action") == "finish" and fin.get("resolved_action") in ("release", "close"), fin
                return f"schema+state ok (on_finish={on_finish}), live release->return->finish({fin.get('resolved_action')})->close ok"
            finally:
                runner.call_tool("browser_tabs", {"action": "close", "tab_id": tid}, timeout=10.0)
                opened_tab_id = None

        runner.run_test("tool.browser_tabs_snap_diff_act_eval_pdf", test_browser_full)
        runner.run_test("tool.browser_snapshot_hybrid", test_browser_snapshot_hybrid)
        runner.run_test("tool.browser_act_observe_hybrid", test_browser_act_observe_hybrid)
        runner.run_test("tool.browser_act_spa_autowait", test_browser_act_spa_autowait)
        runner.run_test("tool.browser_act_emulate_and_block_urls", test_browser_act_emulate_and_block_urls)
        runner.run_test("tool.browser_tabs_two_phase_finish", test_browser_tabs_two_phase_finish)
        runner.run_test("security.browser_fast_fetch_ssrf", test_browser_fast_fetch_ssrf)

        # ------------------------------------------------------------------
        # 8. Desktop: observe (health, windows, apps, screen), act, clipboard, advanced
        # ------------------------------------------------------------------
        def test_desktop_observe():
            for mode in ["health", "windows", "apps", "screen"]:
                is_err, val, txt, _ = runner.call_tool("desktop_observe", {"mode": mode})
                assert not is_err and len(txt) > 2, f"mode={mode}: is_err={is_err}, txt={txt[:200]}"
            is_err, _, txte, _ = runner.call_tool("desktop_observe", {"mode": "invalid_mode"})
            assert is_err, "expected error for invalid desktop_observe mode"
            return "health, windows, apps, screen + error ok"

        def test_desktop_act():
            # Non-destructive synthetic cursor move + error path
            is_err, val, txt, _ = runner.call_tool("desktop_act", {"action": "move_cursor", "x": 200, "y": 200})
            assert not is_err, f"move_cursor failed: {txt[:200]}"
            is_err2, _, txte, _ = runner.call_tool("desktop_act", {"action": "nonexistent_action"})
            assert is_err2, "expected error for nonexistent desktop_act action"
            return "move_cursor + error path ok"

        def test_desktop_clipboard():
            nonlocal orig_clipboard, clipboard_modified
            is_err, r0, txt0, _ = runner.call_tool("desktop_clipboard", {"action": "read", "include_text": True})
            assert not is_err, f"clipboard read failed: {txt0[:200]}"
            if isinstance(r0, dict) and isinstance(r0.get("text"), str):
                orig_clipboard = r0["text"]

            sentinel = f"mini-mcp-e2e-clip-{uuid.uuid4().hex[:8]}"
            is_err, w1, txtw, _ = runner.call_tool("desktop_clipboard", {"action": "write", "text": sentinel})
            assert not is_err, f"clipboard write failed: {txtw[:200]}"
            clipboard_modified = True

            is_err, r1, txt1, _ = runner.call_tool("desktop_clipboard", {"action": "read", "include_text": True})
            assert not is_err and sentinel in txt1, f"sentinel not found in clipboard read: {txt1[:200]}"

            if orig_clipboard is not None:
                runner.call_tool("desktop_clipboard", {"action": "write", "text": orig_clipboard})
                clipboard_modified = False
            return "read/write/verify ok"

        def test_desktop_advanced():
            is_err, val, txt, _ = runner.call_tool("desktop_advanced", {"op": "get_config", "params": {}})
            assert not is_err and len(txt) > 2, f"get_config failed: {txt[:200]}"
            is_err2, _, txte, _ = runner.call_tool("desktop_advanced", {"op": "unsupported_op"})
            assert is_err2 and "unsupported op" in txte.lower(), txte
            return "get_config + error path ok"

        def test_desktop_observe_hybrid():
            is_err, _, wtxt, _ = runner.call_tool("desktop_observe", {"mode": "windows"})
            assert not is_err and wtxt, wtxt[:200]
            m = re.search(r"\bpid[=\s]+(\d+)", wtxt)
            assert m, f"no window pid found in desktop_observe(windows): {wtxt[:300]}"
            pid = int(m.group(1))
            obs_args: Dict[str, Any] = {"mode": "hybrid", "pid": pid}
            wid_m = re.search(r"\bwindow_id[:=]\s*(\d+)", wtxt)
            if wid_m:
                obs_args["window_id"] = int(wid_m.group(1))
            is_err, blocks, _, raw_txt, dt_ms = runner.call_tool_raw(
                "desktop_observe", obs_args
            )
            assert not is_err, raw_txt[:300]
            text_chars, mime, img_bytes = validate_hybrid_blocks(blocks)
            wid_desc = f", window_id={obs_args['window_id']}" if "window_id" in obs_args else ""
            return f"pid={pid}{wid_desc}, text={text_chars}c, img={mime} ({img_bytes}B), dt={dt_ms:.1f}ms"

        def test_desktop_observe_hybrid_auto_window():
            is_err, blocks, _, raw_txt, dt_ms = runner.call_tool_raw(
                "desktop_observe", {"mode": "hybrid"}
            )
            assert not is_err, raw_txt[:300]
            assert "[hybrid auto-target]" in raw_txt, f"missing [hybrid auto-target] in response: {raw_txt[:300]}"
            text_chars, mime, img_bytes = validate_hybrid_blocks(blocks)
            return f"auto-target text={text_chars}c, img={mime} ({img_bytes}B), dt={dt_ms:.1f}ms"

        runner.run_test("tool.desktop_observe_health_win_apps_screen", test_desktop_observe)
        runner.run_test("tool.desktop_observe_hybrid", test_desktop_observe_hybrid)
        runner.run_test("tool.desktop_observe_hybrid_auto_window", test_desktop_observe_hybrid_auto_window)
        runner.run_test("tool.desktop_act_safe_and_error", test_desktop_act)
        runner.run_test("tool.desktop_clipboard_roundtrip", test_desktop_clipboard)
        runner.run_test("tool.desktop_advanced_config_and_error", test_desktop_advanced)

        # ------------------------------------------------------------------
        # 9. Cross-Domain Batch
        # ------------------------------------------------------------------
        def test_cross_domain_batch():
            batch_file = os.path.join(tmp_dir, "batch_probe.txt")
            is_err, val, txt, _ = runner.call_tool(
                "batch",
                {
                    "calls": [
                        {"tool": "shell_exec", "args": {"command": "echo batch_ok"}},
                        {"tool": "fs_write", "args": {"action": "write", "path": batch_file, "content": "from_batch"}},
                        {"tool": "fs_read", "args": {"path": batch_file}},
                        {"tool": "browser_tabs", "args": {"action": "list"}},
                        {"tool": "desktop_observe", "args": {"mode": "screen"}},
                    ],
                    "continue_on_error": False,
                },
            )
            assert not is_err and isinstance(val, dict), txt[:300]
            results = val.get("batch_results", [])
            assert len(results) == 5 and all(r.get("ok") is True for r in results), results

            # Error path: nested batch rejected fail-closed (policy pre-flight or batch handler)
            is_err2, val2, txt2, _ = runner.call_tool(
                "batch",
                {
                    "calls": [
                        {"tool": "batch", "args": {"calls": []}},
                        {"tool": "about_this_machine", "args": {}},
                    ],
                    "continue_on_error": False,
                },
            )
            assert isinstance(val2, dict), txt2
            if val2.get("blocked") and val2.get("policy_denied"):
                assert is_err2 and "nested" in str(val2.get("reason", "")).lower(), txt2
            else:
                assert len(val2.get("batch_results", [])) == 1, txt2
                assert "nested batch" in str(val2["batch_results"][0]).lower(), val2
            return "5-domain batch + nested-batch stop ok"

        runner.run_test("tool.cross_domain_batch", test_cross_domain_batch)

        # ------------------------------------------------------------------
        # 9b. CLI: --doctor and --mcp-config (--client vscode / cursor)
        # ------------------------------------------------------------------
        def test_cli_doctor_and_mcp_config():
            if not os.path.isfile(BINARY_PATH):
                return f"skipped (binary not found at {BINARY_PATH})"

            doc = subprocess.run(
                [BINARY_PATH, "--doctor"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert doc.returncode == 0, f"--doctor exit={doc.returncode}: {doc.stdout} {doc.stderr}"
            assert "[PASS] daemon /health" in doc.stdout, f"missing [PASS] daemon /health: {doc.stdout}"

            vsc = subprocess.run(
                [BINARY_PATH, "--mcp-config", "--client", "vscode"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert vsc.returncode == 0, f"--mcp-config vscode exit={vsc.returncode}: {vsc.stderr}"
            vsc_json = json.loads(vsc.stdout)
            assert isinstance(vsc_json, dict) and "servers" in vsc_json, f"missing 'servers' key: {vsc_json}"

            cur = subprocess.run(
                [BINARY_PATH, "--mcp-config", "--client", "cursor"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert cur.returncode == 0, f"--mcp-config cursor exit={cur.returncode}: {cur.stderr}"
            cur_json = json.loads(cur.stdout)
            assert isinstance(cur_json, dict) and "mcpServers" in cur_json, f"missing 'mcpServers' key: {cur_json}"

            cdx = subprocess.run(
                [BINARY_PATH, "--mcp-config", "--client", "codex"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert cdx.returncode == 0, f"--mcp-config codex exit={cdx.returncode}: {cdx.stderr}"
            cdx_json = json.loads(cdx.stdout)
            assert (
                isinstance(cdx_json, dict)
                and cdx_json.get("mcpServers", {}).get("computer-use-mini", {}).get("type") == "http"
            ), f"bad codex config: {cdx_json}"

            return "--doctor ok, vscode(servers) + cursor(mcpServers) + codex(http) JSON ok"

        runner.run_test("cli.doctor_and_mcp_config", test_cli_doctor_and_mcp_config)

        # ------------------------------------------------------------------
        # 10. 20-Request Concurrent Burst Test + Latency & RSS Benchmark
        # ------------------------------------------------------------------
        def test_concurrent_burst():
            def worker(idx: int) -> Tuple[int, bool, float, str]:
                t0 = time.perf_counter()
                kind = idx % 5
                try:
                    if kind == 0:
                        st, resp, _ = runner.rpc("ping", rpc_id=1000 + idx)
                        ok = st == 200 and resp.get("result") == {}
                        msg = "ping" if ok else str(resp)
                    elif kind == 1:
                        is_err, _, txt, _ = runner.call_tool("about_this_machine")
                        ok = (not is_err) and (len(txt.strip()) > 20)
                        msg = "about" if ok else txt[:120]
                    elif kind == 2:
                        is_err, val, txt, _ = runner.call_tool("shell_exec", {"command": f"echo burst_{idx}"})
                        ok = (not is_err) and isinstance(val, dict) and f"burst_{idx}" in val.get("stdout", "")
                        msg = "shell" if ok else txt[:120]
                    elif kind == 3:
                        is_err, val, txt, _ = runner.call_tool("fs_list", {"path": tmp_dir, "depth": 1})
                        ok = (not is_err) and isinstance(val, dict)
                        msg = "fs_list" if ok else txt[:120]
                    else:
                        is_err, val, txt, _ = runner.call_tool("system_info", {"sections": ["hardware"]})
                        ok = (not is_err) and isinstance(val, dict) and "hardware" in val
                        msg = "sysinfo" if ok else txt[:120]
                except Exception as e:
                    ok = False
                    msg = repr(e)
                return idx, ok, (time.perf_counter() - t0) * 1000.0, msg

            with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
                futs = [ex.submit(worker, i) for i in range(20)]
                for f in concurrent.futures.as_completed(futs):
                    idx, ok, ms, msg = f.result()
                    burst_latencies.append(ms)
                    if not ok:
                        burst_failures.append(f"req#{idx}: {msg}")

            if proc is not None:
                assert proc.poll() is None, "mini-mcpd crashed during burst!"
            else:
                st_h, _, _, _ = runner.http_request(f"{base_url}/health", timeout=5.0)
                assert st_h == 200, f"live mini-mcpd /health failed after burst: {st_h}"
            assert not burst_failures, f"{len(burst_failures)}/20 burst failures: {burst_failures[:5]}"
            p50 = percentile(burst_latencies, 50)
            p95 = percentile(burst_latencies, 95)
            mx = max(burst_latencies)
            return f"20/20 ok | p50={p50:.1f}ms p95={p95:.1f}ms max={mx:.1f}ms"

        # ── Multi-Step End-to-End Workflows (v0.7.0) ────────────────────────
        def test_workflow_batch_browser_chain():
            html = (
                "data:text/html,"
                "<html><body><h1>FlowChain</h1>"
                "<input id='q' type='text' value=''>"
                "<button id='go' onclick=\"document.getElementById('out').textContent='DONE:'+document.getElementById('q').value\">Go</button>"
                "<div id='out'>WAIT</div></body></html>"
            )
            is_err, val, txt, _ = runner.call_tool(
                "batch",
                {
                    "parallel": False,
                    "calls": [
                        {
                            "id": "open",
                            "tool": "browser_tabs",
                            "args": {"action": "open", "profile": "agent", "url": html, "wait_for_load": True},
                        },
                        {
                            "id": "act",
                            "tool": "browser_act",
                            "args": {
                                "profile": "agent",
                                "tab_id": "${{steps.open.tab_id}}",
                                "steps": [
                                    {"action": "fill", "selector": "#q", "text": "e2e-flow"},
                                    {"action": "click", "selector": "#go"},
                                    {"action": "wait_for", "text": "DONE:e2e-flow", "timeout_ms": 3000},
                                ],
                                "observe": "diff",
                            },
                        },
                        {
                            "id": "close",
                            "tool": "browser_tabs",
                            "args": {"action": "close", "profile": "agent", "tab_id": "${{steps.open.tab_id}}"},
                        },
                    ],
                },
                timeout=20.0,
            )
            assert not is_err, f"batch browser chain error: {txt[:300]}"
            assert isinstance(val, dict) and val.get("had_error") is False, f"unexpected batch result: {val}"
            results = val.get("batch_results") or []
            assert len(results) == 3 and all(r.get("ok") for r in results), f"steps failed: {results}"
            return "3-step chained browser flow ok in 1 round-trip"

        runner.run_test("workflow.batch_browser_chain", test_workflow_batch_browser_chain)

        def test_workflow_browser_multipage_navigate_wait():
            is_err, opened, txt, _ = runner.call_tool(
                "browser_tabs",
                {"action": "open", "profile": "agent", "url": "about:blank"},
                timeout=15.0,
            )
            assert not is_err and isinstance(opened, dict) and opened.get("tab_id"), f"open failed: {txt[:200]}"
            tid = opened["tab_id"]
            try:
                page2 = (
                    "data:text/html,"
                    "<html><body><h1>StepTwo</h1><p id='msg'>READY-NAV-OK</p></body></html>"
                )
                is_err, blocks, _, raw_txt, dt_ms = runner.call_tool_raw(
                    "browser_act",
                    {
                        "profile": "agent",
                        "tab_id": tid,
                        "steps": [
                            {"action": "navigate", "url": page2, "wait_for_load": True},
                            {"action": "wait_for", "text": "READY-NAV-OK", "url_contains": "StepTwo", "timeout_ms": 4000},
                        ],
                        "observe": "hybrid",
                    },
                    timeout=20.0,
                )
                assert not is_err, f"navigate+wait_for error: {raw_txt[:300]}"
                text_chars, mime, img_bytes = validate_hybrid_blocks(blocks)
                return f"navigate+wait_for(text+url_contains)+hybrid ok ({mime} {img_bytes}B, {dt_ms:.1f}ms)"
            finally:
                runner.call_tool("browser_tabs", {"action": "close", "profile": "agent", "tab_id": tid}, timeout=5.0)

        runner.run_test("workflow.browser_multipage_navigate_wait", test_workflow_browser_multipage_navigate_wait)

        def test_workflow_browser_act_navigating_click():
            class _NavFixtureHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    if self.path.startswith("/page2"):
                        body = (
                            b"<!doctype html><html><head><title>NavSettled</title></head>"
                            b"<body><h1>Page Two Settled</h1>"
                            b"<button id='settled-btn'>SettledAction</button></body></html>"
                        )
                    else:
                        body = (
                            b"<!doctype html><html><head><title>NavStart</title></head>"
                            b"<body><h1>Page One</h1>"
                            b"<a id='go-page2' href='/page2'>Continue to Page 2</a></body></html>"
                        )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, format, *args):
                    pass

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _NavFixtureHandler)
            fixture_port = srv.server_address[1]
            srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            tid = None
            try:
                page1_url = f"http://127.0.0.1:{fixture_port}/page1"
                is_err, opened, txt, _ = runner.call_tool(
                    "browser_tabs",
                    {"action": "open", "profile": "agent", "url": page1_url, "wait_for_load": True},
                    timeout=15.0,
                )
                assert not is_err and isinstance(opened, dict) and opened.get("tab_id"), f"open failed: {txt[:200]}"
                tid = opened["tab_id"]

                is_err, act_res, txt, dt_ms = runner.call_tool(
                    "browser_act",
                    {
                        "profile": "agent",
                        "tab_id": tid,
                        "action": "click",
                        "selector": "#go-page2",
                        "observe": "semantic",
                    },
                    timeout=20.0,
                )
                assert not is_err and isinstance(act_res, dict), f"navigating click failed: {txt[:300]}"
                lower_txt = txt.lower()
                assert "context was destroyed" not in lower_txt and "timed out" not in lower_txt, txt[:300]
                if "steps" in act_res:
                    assert all(s.get("ok") is True for s in act_res["steps"]), act_res
                else:
                    assert act_res.get("ok") is True, act_res
                snap = act_res.get("snapshot") or {}
                tree = str(snap.get("tree") or "")
                assert len(tree.strip()) > 0, f"empty semantic snapshot after navigating click: {act_res}"
                snap_url = str(snap.get("url") or "")
                assert ("/page2" in snap_url) or ("SettledAction" in tree) or ("Page Two Settled" in txt), (
                    f"snapshot did not settle on /page2: url={snap_url!r}, tree={tree[:200]!r}"
                )
                return f"nav_click ok ({dt_ms:.1f}ms, url={snap_url or '/page2'}, snap={len(tree)}c)"
            finally:
                if tid:
                    runner.call_tool("browser_tabs", {"action": "close", "profile": "agent", "tab_id": tid}, timeout=5.0)
                srv.shutdown()
                srv.server_close()

        runner.run_test("workflow.browser_act_navigating_click", test_workflow_browser_act_navigating_click)

        def test_workflow_fs_write_edit_verify_rollback():
            wf_path = os.path.join(tmp_dir, "workflow_chain.txt")
            is_err, val, txt, _ = runner.call_tool(
                "batch",
                {
                    "parallel": False,
                    "calls": [
                        {"id": "w", "tool": "fs_write", "args": {"path": wf_path, "content": "alpha=1\nbeta=2\n"}},
                        {"id": "e", "tool": "fs_edit", "args": {"path": wf_path, "old_string": "beta=2", "new_string": "beta=99"}},
                        {"id": "r1", "tool": "fs_read", "args": {"path": wf_path}},
                        {"id": "u", "tool": "fs_edit", "args": {"rollback_id": "${{steps.e.rollback_id}}"}},
                        {"id": "r2", "tool": "fs_read", "args": {"path": wf_path}},
                        {"id": "d", "tool": "fs_write", "args": {"action": "delete", "path": wf_path}},
                    ],
                },
                timeout=15.0,
            )
            assert not is_err and isinstance(val, dict) and val.get("had_error") is False, f"fs workflow failed: {txt[:300]}"
            results = val.get("batch_results") or []
            assert len(results) == 6 and all(r.get("ok") for r in results), f"fs steps failed: {results}"
            r1_txt = json.dumps(results[2].get("result", {}))
            r2_txt = json.dumps(results[4].get("result", {}))
            assert "beta=99" in r1_txt and "beta=2" in r2_txt, f"rollback mismatch: r1={r1_txt[:120]} r2={r2_txt[:120]}"
            return "6-step write->edit->verify->rollback->verify->delete ok in 1 call"

        runner.run_test("workflow.fs_write_edit_verify_rollback", test_workflow_fs_write_edit_verify_rollback)

        def test_workflow_desktop_wait_and_batch_retry():
            is_err, val, txt, _ = runner.call_tool(
                "batch",
                {
                    "parallel": False,
                    "calls": [
                        {"id": "w", "tool": "desktop_act", "args": {"action": "wait_ms", "ms": 25}, "retries": 1},
                    ],
                },
                timeout=10.0,
            )
            assert not is_err and isinstance(val, dict) and val.get("had_error") is False, f"wait_ms failed: {txt[:200]}"
            return "desktop_act(wait_ms=25) + batch retries schema ok"

        runner.run_test("workflow.desktop_wait_and_batch_retry", test_workflow_desktop_wait_and_batch_retry)

        def test_auto_update_api_and_policy():
            st, _, raw, _ = runner.http_request(f"{base_url}/api/admin/state")
            assert st == 200, f"/api/admin/state returned {st}: {raw[:200]!r}"
            state_obj = json.loads(raw)

            upd = state_obj.get("update")
            assert isinstance(upd, dict), f"missing 'update' object in /api/admin/state: {list(state_obj.keys())}"
            assert isinstance(upd.get("current_version"), str) and upd["current_version"], f"bad current_version: {upd}"
            assert isinstance(upd.get("state"), str) and upd["state"], f"bad update.state: {upd}"
            assert isinstance(upd.get("update_available"), bool), f"bad update.update_available: {upd}"

            orig_policy = state_obj.get("policy")
            assert isinstance(orig_policy, dict), "missing 'policy' object in /api/admin/state"
            au = orig_policy.get("auto_update")
            assert isinstance(au, dict), f"missing policy.auto_update: {list(orig_policy.keys())}"
            assert isinstance(au.get("enabled"), bool), f"bad auto_update.enabled: {au}"
            assert au.get("channel") in ("stable", "prerelease"), f"bad auto_update.channel: {au}"
            assert isinstance(au.get("check_interval_hours"), int), f"bad auto_update.check_interval_hours: {au}"

            mutated = json.loads(json.dumps(orig_policy))
            mutated["auto_update"] = {
                "enabled": not au["enabled"],
                "channel": "  PRERELEASE  ",
                "check_interval_hours": 999,
                "auto_reload_extension": au.get("auto_reload_extension", True),
                "extension_dir": "   ",
            }
            csrf_headers = {
                "Content-Type": "application/json",
                "Origin": base_url,
                "Sec-Fetch-Site": "same-origin",
            }
            try:
                st_put, _, raw_put, _ = runner.http_request(
                    f"{base_url}/api/admin/policy",
                    method="PUT",
                    body=json.dumps(mutated).encode("utf-8"),
                    headers=csrf_headers,
                )
                assert st_put == 200, f"PUT /api/admin/policy failed ({st_put}): {raw_put[:240]!r}"
                saved_au = (json.loads(raw_put).get("auto_update") or {})
                assert saved_au.get("enabled") is (not au["enabled"]), f"enabled mismatch: {saved_au}"
                assert saved_au.get("channel") == "prerelease", f"channel not normalized: {saved_au}"
                assert saved_au.get("check_interval_hours") == 168, f"interval not clamped to 168: {saved_au}"
                assert saved_au.get("extension_dir") is None, f"blank extension_dir not cleared: {saved_au}"
            finally:
                st_rst, _, raw_rst, _ = runner.http_request(
                    f"{base_url}/api/admin/policy",
                    method="PUT",
                    body=json.dumps(orig_policy).encode("utf-8"),
                    headers=csrf_headers,
                )
                assert st_rst == 200, f"failed to restore original policy ({st_rst}): {raw_rst[:200]!r}"
            return f"update(v{upd['current_version']}, state={upd['state']}) + policy.auto_update roundtrip/normalize ok"

        runner.run_test("admin.auto_update_api_and_policy", test_auto_update_api_and_policy)

        def test_system_info_warm_cache():
            is_err1, val1, txt1, dt1 = runner.call_tool("system_info", {})
            assert not is_err1 and isinstance(val1, dict), f"cold system_info failed: {txt1[:200]}"
            is_err2, val2, txt2, dt2 = runner.call_tool("system_info", {})
            assert not is_err2 and isinstance(val2, dict), f"warm system_info failed: {txt2[:200]}"
            assert dt2 < 50.0, f"warm system_info latency {dt2:.2f} ms >= 50 ms (cold={dt1:.2f} ms)"
            return f"cold={dt1:.2f}ms, warm={dt2:.2f}ms (<50ms)"

        runner.run_test("benchmark.system_info_warm_cache", test_system_info_warm_cache)
        runner.run_test("benchmark.concurrent_20_burst", test_concurrent_burst)

        if proc and proc.poll() is None:
            post_load_rss_mb = get_rss_mb(proc.pid)

    finally:
        # Clean up opened browser tab, PTY session, clipboard, temp dir, and mini-mcpd process
        server_alive = live_mode or (proc is not None and proc.poll() is None)
        if server_alive:
            if opened_tab_id:
                try:
                    runner.call_tool("browser_tabs", {"action": "close", "tab_id": opened_tab_id}, timeout=5.0)
                except Exception:
                    pass
            if active_pty_id:
                try:
                    runner.call_tool("pty_manage", {"action": "kill", "session_id": active_pty_id}, timeout=5.0)
                except Exception:
                    pass
            if clipboard_modified and orig_clipboard is not None:
                try:
                    runner.call_tool("desktop_clipboard", {"action": "write", "text": orig_clipboard}, timeout=5.0)
                except Exception:
                    pass

        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)

        shutil.rmtree(tmp_dir, ignore_errors=True)

    # Summary Report
    passed = sum(1 for r in runner.results if r.passed)
    failed = sum(1 for r in runner.results if not r.passed)
    total = len(runner.results)
    p50 = percentile(burst_latencies, 50)
    p95 = percentile(burst_latencies, 95)
    pmax = max(burst_latencies) if burst_latencies else 0.0
    pmin = min(burst_latencies) if burst_latencies else 0.0

    print("\n================ E2E & BENCHMARK SUMMARY ================")
    print(f"Tests:          {passed}/{total} PASSED, {failed} FAILED")
    if burst_latencies:
        print(f"20-Burst Lat:   min={pmin:.1f} ms | p50={p50:.1f} ms | p95={p95:.1f} ms | max={pmax:.1f} ms")
    if idle_rss_mb is not None:
        print(f"Idle RSS:       {idle_rss_mb:.2f} MB")
    if post_load_rss_mb is not None:
        print(f"Post-Load RSS:  {post_load_rss_mb:.2f} MB")
    print("=========================================================")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
