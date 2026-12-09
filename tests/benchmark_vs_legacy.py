#!/usr/bin/env python3
"""
Comprehensive E2E Verification + Head-to-Head Benchmark:
  Legacy Stack (127.0.0.1:8790 — Python FastMCP + Node Desktop Commander + Cua Driver)
  vs.
  Mini MCP v2.1.0 (127.0.0.1:8795 — Unified Native Rust mini-mcpd + Cua Driver)

Strictly read-only / /tmp-only against the live :8790 gateway. Never logs secret URLs.
"""

import base64
import concurrent.futures
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
MINI_MCPD_BIN = str(REPO_ROOT / "target" / "release" / "mini-mcpd")

LEGACY_PORT = 8790
V2_PORT = 8795
V2_URL = f"http://127.0.0.1:{V2_PORT}/mcp-staging"


def get_legacy_url():
    env_url = os.environ.get("MINI_MCP_URL", "").strip()
    if env_url:
        return env_url
    url_file = os.environ.get("MINI_MCP_URL_FILE", "").strip()
    if url_file and os.path.isfile(url_file):
        with open(url_file, "r", encoding="utf-8") as f:
            raw = f.read().strip().rstrip("/")
        if "/" in raw:
            seg = raw.rsplit("/", 1)[-1]
            if seg:
                return f"http://127.0.0.1:{LEGACY_PORT}/{seg}"
    return f"http://127.0.0.1:{LEGACY_PORT}/mcp"


def get_rss_mb(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except Exception:
        return 0.0
    return 0.0


def find_pids_by_pattern(pattern):
    out = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True).stdout.strip()
    return [int(x) for x in out.splitlines() if x.strip().isdigit()]


def http_post_raw(url, data_bytes, headers=None, timeout=30):
    hdrs = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data_bytes, headers=hdrs, method="POST")
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, dict(resp.headers), body, (time.perf_counter() - t0) * 1000.0
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        return e.code, dict(e.headers), body, (time.perf_counter() - t0) * 1000.0


def parse_mcp_body(body):
    s = body.strip()
    if s.startswith("{") or s.startswith("["):
        return json.loads(s)
    last = None
    for line in s.splitlines():
        if line.startswith("data:"):
            part = line[5:].strip()
            if part.startswith("{"):
                last = json.loads(part)
    return last


def rpc_call(url, method, params=None, req_id=1, sid=None):
    payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    hdrs = {}
    if sid:
        hdrs["Mcp-Session-Id"] = sid
    status, rh, body, ms = http_post_raw(url, json.dumps(payload).encode("utf-8"), headers=hdrs)
    parsed = parse_mcp_body(body) if body.strip() else None
    new_sid = None
    for k, v in rh.items():
        if k.lower() == "mcp-session-id":
            new_sid = v
    return status, rh, parsed, ms, new_sid


def tool_call(url, name, arguments=None, req_id=1, sid=None):
    status, rh, parsed, ms, new_sid = rpc_call(
        url,
        "tools/call",
        {"name": name, "arguments": arguments or {}},
        req_id=req_id,
        sid=sid,
    )
    return status, parsed, ms


def extract_tool_json(parsed):
    res = parsed.get("result", {})
    content = res.get("content", [])
    if not content:
        return res
    txt = content[0].get("text", "")
    try:
        return json.loads(txt)
    except Exception:
        return txt


def benchmark_legacy():
    url = get_legacy_url()
    metrics = {}

    # RSS of legacy processes
    gw_pids = find_pids_by_pattern(os.environ.get("LEGACY_GATEWAY_PATTERN", "gateway.py"))
    dc_pids = find_pids_by_pattern("desktop-commander")
    cua_pids = find_pids_by_pattern("cua-driver")
    metrics["rss_gateway_mb"] = round(sum(get_rss_mb(p) for p in gw_pids), 2)
    metrics["rss_dc_mb"] = round(sum(get_rss_mb(p) for p in dc_pids), 2)
    metrics["rss_cua_mb"] = round(sum(get_rss_mb(p) for p in cua_pids), 2)
    metrics["rss_total_mb"] = round(
        metrics["rss_gateway_mb"] + metrics["rss_dc_mb"] + metrics["rss_cua_mb"], 2
    )

    _, _, init_p, init_ms, sid = rpc_call(
        url,
        "initialize",
        {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "bench", "version": "1"}},
        req_id=1,
    )
    metrics["initialize_ms"] = round(init_ms, 2)
    # Send initialized notification
    http_post_raw(
        url,
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode(),
        headers={"Mcp-Session-Id": sid} if sid else {},
    )

    _, _, list_p, list_ms, _ = rpc_call(url, "tools/list", {}, req_id=2, sid=sid)
    tools = list_p.get("result", {}).get("tools", [])
    schema_bytes = len(json.dumps(tools).encode("utf-8"))
    metrics["tool_count"] = len(tools)
    metrics["schema_bytes"] = schema_bytes
    metrics["schema_est_tokens"] = round(schema_bytes / 4)
    metrics["tools_list_ms"] = round(list_ms, 2)

    _, _, about_ms = tool_call(url, "about_this_machine", {}, 3, sid)
    metrics["about_ms"] = round(about_ms, 2)

    _, _, sh_ms = tool_call(url, "dc_start_process", {"command": "echo legacy_bench", "timeout_ms": 5000}, 4, sid)
    metrics["shell_echo_ms"] = round(sh_ms, 2)

    tmp = tempfile.mkdtemp(prefix="mcp_leg_bench_")
    try:
        fpath = os.path.join(tmp, "sample.txt")
        _, _, wr_ms = tool_call(url, "dc_write_file", {"path": fpath, "content": "hello world\nline two\n"}, 5, sid)
        _, _, rd_ms = tool_call(url, "dc_read_file", {"path": fpath}, 6, sid)
        _, _, ed_ms = tool_call(url, "dc_edit_block", {"file_path": fpath, "old_string": "world", "new_string": "mini"}, 7, sid)
        metrics["fs_write_ms"] = round(wr_ms, 2)
        metrics["fs_read_ms"] = round(rd_ms, 2)
        metrics["fs_edit_ms"] = round(ed_ms, 2)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    _, _, win_ms = tool_call(url, "cua_list_windows", {}, 8, sid)
    metrics["desktop_windows_ms"] = round(win_ms, 2)

    # 20-request concurrent burst against legacy
    def one_req(i):
        if i % 2 == 0:
            _, _, ms = tool_call(url, "about_this_machine", {}, 100 + i, sid)
        else:
            _, _, ms = tool_call(url, "dc_start_process", {"command": "echo ok", "timeout_ms": 5000}, 100 + i, sid)
        return ms

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        lat = list(ex.map(one_req, range(20)))
    lat.sort()
    metrics["burst20_p50_ms"] = round(statistics.median(lat), 2)
    metrics["burst20_p95_ms"] = round(lat[int(0.95 * len(lat)) - 1], 2)
    return metrics


def run_v2_suite():
    # Stop any leftover staging process on 8795
    subprocess.run(["pkill", "-f", "MINI_MCP_PORT=8795"], check=False)
    for p in find_pids_by_pattern("target/release/mini-mcpd"):
        try:
            os.kill(p, 15)
        except Exception:
            pass
    time.sleep(0.3)

    env = os.environ.copy()
    env["MINI_MCP_PORT"] = str(V2_PORT)
    env["MINI_MCP_SECRET_PATH"] = "/mcp-staging"
    proc = subprocess.Popen(
        [MINI_MCPD_BIN],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.5)

    results = []
    metrics = {}
    tmp = tempfile.mkdtemp(prefix="mcp_v2_test_")

    def check(name, cond, detail=""):
        results.append((name, bool(cond), detail))
        if not cond:
            print(f"  [FAIL] {name}: {detail}")

    try:
        metrics["binary_mb"] = round(os.path.getsize(MINI_MCPD_BIN) / (1024 * 1024), 2)
        metrics["idle_rss_mb"] = round(get_rss_mb(proc.pid), 2)
        cua_pids = find_pids_by_pattern("cua-driver")
        metrics["cua_rss_mb"] = round(sum(get_rss_mb(p) for p in cua_pids), 2)

        # 1. GET returns 405 + Allow + security headers
        req = urllib.request.Request(V2_URL, method="GET")
        try:
            urllib.request.urlopen(req, timeout=5)
            check("http_get_405", False, "expected 405")
        except urllib.error.HTTPError as e:
            hdrs_l = {k.lower(): v for k, v in e.headers.items()}
            check(
                "http_get_405_and_headers",
                e.code == 405
                and "POST" in hdrs_l.get("allow", "")
                and hdrs_l.get("x-content-type-options") == "nosniff"
                and hdrs_l.get("cache-control") == "no-store"
                and hdrs_l.get("x-frame-options") == "DENY",
                f"code={e.code}, headers={hdrs_l}",
            )

        # 2. Parse error -> -32700 with id: null
        st, _, body, _ = http_post_raw(V2_URL, b"{bad json")
        p = json.loads(body)
        check("jsonrpc_parse_error", st == 400 and p.get("id") is None and p["error"]["code"] == -32700, str(p))

        # 3. Invalid request (missing jsonrpc 2.0) -> -32600
        st, _, body, _ = http_post_raw(V2_URL, json.dumps({"id": 9, "method": "ping"}).encode())
        p = json.loads(body)
        check("jsonrpc_invalid_request", p["error"]["code"] == -32600, str(p))

        # 4. Missing tool name -> -32602
        _, _, p, _, _ = rpc_call(V2_URL, "tools/call", {"arguments": {}}, req_id=10)
        check("jsonrpc_missing_tool_name", p["error"]["code"] == -32602, str(p))

        # 5. Initialize negotiates 2025-06-18 & returns session id; stateless ping does NOT mint session id
        _, rh, init_p, init_ms, sid = rpc_call(
            V2_URL,
            "initialize",
            {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "bench", "version": "1"}},
            req_id=1,
        )
        metrics["initialize_ms"] = round(init_ms, 2)
        check(
            "initialize_2025_06_18",
            init_p["result"]["protocolVersion"] == "2025-06-18" and bool(sid),
            str(init_p),
        )
        _, ping_rh, ping_p, _, ping_sid = rpc_call(V2_URL, "ping", {}, req_id=2, sid=None)
        check("stateless_no_random_sid", ping_sid is None and ping_p["result"] == {}, f"sid={ping_sid}")

        # 6. tools/list: 21 tools, all have annotations, zero untyped properties
        _, _, list_p, list_ms, _ = rpc_call(V2_URL, "tools/list", {}, req_id=3, sid=sid)
        tools = list_p["result"]["tools"]
        schema_bytes = len(json.dumps(tools).encode("utf-8"))
        metrics["tool_count"] = len(tools)
        metrics["schema_bytes"] = schema_bytes
        metrics["schema_est_tokens"] = round(schema_bytes / 4)
        metrics["tools_list_ms"] = round(list_ms, 2)
        all_annotated = all(
            isinstance(t.get("annotations"), dict)
            and "readOnlyHint" in t["annotations"]
            and "destructiveHint" in t["annotations"]
            for t in tools
        )
        untyped = []
        for t in tools:
            for k, v in t["inputSchema"].get("properties", {}).items():
                if not isinstance(v, dict) or "type" not in v:
                    untyped.append(f"{t['name']}.{k}")
        check("tools_schema_strict", len(tools) == 21 and all_annotated and not untyped, f"count={len(tools)} ann={all_annotated} untyped={untyped}")

        # 7. about_this_machine & system_info latency
        _, about_p, about_ms = tool_call(V2_URL, "about_this_machine", {}, 4, sid)
        metrics["about_ms"] = round(about_ms, 2)
        check("about_says_21_tools", "21 tools total" in about_p["result"]["content"][0]["text"])

        _, sys_p, sys_ms = tool_call(V2_URL, "system_info", {}, 5, sid)
        metrics["system_info_full_ms"] = round(sys_ms, 2)
        sys_data = extract_tool_json(sys_p)
        check("system_info_fast_and_complete", "hardware" in sys_data and "disks" in sys_data and sys_ms < 200, f"ms={sys_ms:.1f}")

        _, _, sys_hw_ms = tool_call(V2_URL, "system_info", {"sections": ["hardware"]}, 6, sid)
        metrics["system_info_hw_ms"] = round(sys_hw_ms, 2)

        # 8. shell_exec + sudo + command guard evasion tests
        _, sh_p, sh_ms = tool_call(V2_URL, "shell_exec", {"command": "echo v2_bench"}, 7, sid)
        metrics["shell_echo_ms"] = round(sh_ms, 2)
        check("shell_echo", extract_tool_json(sh_p).get("stdout", "").strip() == "v2_bench")

        _, sudo_p, sudo_ms = tool_call(V2_URL, "shell_exec", {"command": "whoami", "sudo": True}, 8, sid)
        metrics["shell_sudo_ms"] = round(sudo_ms, 2)
        check("shell_sudo_root", extract_tool_json(sudo_p).get("stdout", "").strip() == "root")

        _, ev1_p, _ = tool_call(V2_URL, "shell_exec", {"command": "/usr/bin/systemctl stop cloudflared"}, 9, sid)
        check("guard_cmd_path_evasion", extract_tool_json(ev1_p).get("blocked") is True)

        _, ev2_p, _ = tool_call(V2_URL, "shell_exec", {"command": "env rm -rf /etc"}, 10, sid)
        check("guard_cmd_env_evasion", extract_tool_json(ev2_p).get("blocked") is True)

        # 9. Symlink & prefix path guard tests
        sym_etc = os.path.join(tmp, "sym_etc")
        os.symlink("/etc", sym_etc)
        _, pg1, _ = tool_call(V2_URL, "fs_write", {"action": "write", "path": os.path.join(sym_etc, "mcp_test_blocked"), "content": "x"}, 11, sid)
        check("guard_symlink_write", extract_tool_json(pg1).get("blocked") is True, str(pg1))

        _, pg2, _ = tool_call(V2_URL, "fs_edit", {"path": "/etc/fstab", "old_string": "a", "new_string": "b"}, 12, sid)
        check("guard_etc_fstab_edit", extract_tool_json(pg2).get("blocked") is True, str(pg2))

        # 10. fs_write, fs_read (text + native MCP image block), multi-file atomic fs_edit + rollback, fs_search, fs_list
        f1 = os.path.join(tmp, "a.txt")
        f2 = os.path.join(tmp, "b.txt")
        _, _, wr_ms = tool_call(V2_URL, "fs_write", {"path": f1, "content": "alpha\nbeta\n"}, 13, sid)
        tool_call(V2_URL, "fs_write", {"path": f2, "content": "gamma\ndelta\n"}, 14, sid)
        metrics["fs_write_ms"] = round(wr_ms, 2)

        _, rd_p, rd_ms = tool_call(V2_URL, "fs_read", {"path": f1}, 15, sid)
        metrics["fs_read_ms"] = round(rd_ms, 2)
        check("fs_read_text", "alpha" in extract_tool_json(rd_p).get("content", ""))

        # Native MCP image block test (1x1 transparent PNG written in temp dir)
        sample_png = os.path.join(tmp, "sample.png")
        with open(sample_png, "wb") as png_fh:
            png_fh.write(
                base64.b64decode(
                    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
                )
            )
        _, img_p, _ = tool_call(V2_URL, "fs_read", {"path": sample_png}, 16, sid)
        img_blocks = img_p["result"]["content"]
        check(
            "fs_read_native_mcp_image",
            len(img_blocks) == 2 and img_blocks[1].get("type") == "image" and img_blocks[1].get("mimeType") == "image/png",
            str([b.get("type") for b in img_blocks]),
        )

        # Multi-file atomic edit + single rollback_id
        _, ed_p, ed_ms = tool_call(
            V2_URL,
            "fs_edit",
            {
                "edits": [
                    {"path": f1, "old_string": "alpha", "new_string": "ALPHA"},
                    {"path": f2, "old_string": "gamma", "new_string": "GAMMA"},
                ]
            },
            17,
            sid,
        )
        metrics["fs_edit_ms"] = round(ed_ms, 2)
        ed_j = extract_tool_json(ed_p)
        rb_id = ed_j.get("rollback_id")
        check("fs_edit_multifile", ed_j.get("files_modified") == 2 and bool(rb_id), str(ed_j))

        _, rb_p, _ = tool_call(V2_URL, "fs_edit", {"rollback_id": rb_id}, 18, sid)
        with open(f1) as fh1, open(f2) as fh2:
            check("fs_edit_multifile_rollback", "alpha" in fh1.read() and "gamma" in fh2.read(), str(rb_p))

        _, sr_p, sr_ms = tool_call(V2_URL, "fs_search", {"path": tmp, "pattern": "delta"}, 19, sid)
        metrics["fs_search_ms"] = round(sr_ms, 2)
        check("fs_search", extract_tool_json(sr_p).get("count") == 1)

        # 11. PTY start/io/manage + smart wait_for early-exit
        _, pty_p, _ = tool_call(V2_URL, "pty_start", {"command": "/bin/bash", "wait_ms": 200}, 20, sid)
        pty_id = extract_tool_json(pty_p).get("session_id")
        _, pty_io_p, pty_wf_ms = tool_call(
            V2_URL,
            "pty_io",
            {"session_id": pty_id, "input": "echo PTY_V2_OK", "send_enter": True, "wait_for": "PTY_V2_OK", "wait_ms": 3000},
            21,
            sid,
        )
        pty_io_j = extract_tool_json(pty_io_p)
        metrics["pty_wait_for_ms"] = round(pty_wf_ms, 2)
        check("pty_wait_for_early_exit", "PTY_V2_OK" in pty_io_j.get("output", "") and pty_io_j.get("matched_wait_for") is True and pty_wf_ms < 1000, f"ms={pty_wf_ms:.1f}")
        tool_call(V2_URL, "pty_manage", {"action": "kill", "session_id": pty_id}, 22, sid)

        # 11b. fs_edit fuzzy mismatch hint
        _, miss_p, _ = tool_call(V2_URL, "fs_edit", {"path": f1, "old_string": "alpah", "new_string": "ALPHA"}, 221, sid)
        miss_txt = miss_p["result"]["content"][0]["text"]
        check("fs_edit_fuzzy_hint", "closest line" in miss_txt, miss_txt)

        # 11c. CLI --check flag & /metrics endpoint
        cli_out = subprocess.run([MINI_MCPD_BIN, "--check"], capture_output=True, text=True).stdout
        cli_j = json.loads(cli_out)
        check("cli_check_flag", cli_j.get("ok") is True and cli_j.get("tools") == 21, str(cli_j))

        with urllib.request.urlopen(f"http://127.0.0.1:{V2_PORT}/metrics", timeout=5) as mresp:
            mj = json.loads(mresp.read().decode())
        check("metrics_endpoint", mj.get("total_requests", 0) > 10 and mj.get("guard_blocks", 0) >= 4, str(mj))

        # 11d. browser_inspect fast_fetch (browserless HTTP -> clean text)
        _, ff_p, ff_ms = tool_call(V2_URL, "browser_inspect", {"mode": "fast_fetch", "url": f"http://127.0.0.1:{V2_PORT}/health"}, 222, sid)
        ff_j = extract_tool_json(ff_p)
        metrics["fast_fetch_ms"] = round(ff_ms, 2)
        check("browser_fast_fetch", ff_j.get("browser_launched") is False and ff_j.get("status") == 200, str(ff_j))

        # 12. Dual-profile browser + persistent session (Shadow DOM, iframe, console, network, upload, dialog, native screenshot)
        _, usr_p, _ = tool_call(V2_URL, "browser_tabs", {"profile": "user", "action": "list"}, 23, sid)
        check("browser_user_profile_fails_loudly", usr_p["result"].get("isError") is True, str(usr_p))

        _, op_p, _ = tool_call(V2_URL, "browser_tabs", {"profile": "agent", "action": "open", "url": "about:blank"}, 24, sid)
        op_j = extract_tool_json(op_p)
        tab_id = op_j.get("tab_id")
        check("browser_agent_open", bool(tab_id) and op_j.get("profile") == "agent", str(op_j))

        test_html = """<!doctype html><html><head><title>V2 Test</title></head><body>
        <input id="txt" type="text" placeholder="Name" />
        <select id="sel"><option value="a">Alpha</option><option value="b">Beta</option></select>
        <input id="up" type="file" />
        <button id="dlgBtn" onclick="window.__dlgRes = confirm('Proceed?')">Ask</button>
        <div id="host"></div>
        <iframe id="ifr" srcdoc="<button id='ibtn' onclick='parent.window.__iframeClicked=true'>Inside Iframe</button>"></iframe>
        <script>
          console.log('MINI_MCP_CONSOLE_MARKER');
          const sr = document.getElementById('host').attachShadow({mode:'open'});
          sr.innerHTML = '<button id="sbtn">Shadow Click</button>';
          sr.getElementById('sbtn').addEventListener('click', () => { window.__shadowClicked = true; });
        </script></body></html>"""
        data_url = "data:text/html;charset=utf-8," + urllib.parse.quote(test_html)
        tool_call(V2_URL, "browser_tabs", {"profile": "agent", "action": "navigate", "tab_id": tab_id, "url": data_url, "wait_ms": 500}, 25, sid)

        _, snap_p, snap_ms = tool_call(V2_URL, "browser_snapshot", {"profile": "agent", "tab_id": tab_id, "include_screenshot": True}, 26, sid)
        metrics["browser_snapshot_with_img_ms"] = round(snap_ms, 2)
        snap_blocks = snap_p["result"]["content"]
        snap_meta = json.loads(snap_blocks[0]["text"])
        tree = snap_meta.get("tree", "")
        check(
            "browser_snapshot_shadow_iframe_img",
            "(shadow)" in tree and "(iframe)" in tree and len(snap_blocks) == 2 and snap_blocks[1].get("type") == "image",
            f"blocks={len(snap_blocks)} tree={tree[:200]}",
        )

        # Diff snapshot latency
        _, diff_p, diff_ms = tool_call(V2_URL, "browser_snapshot", {"profile": "agent", "tab_id": tab_id, "since": "latest"}, 27, sid)
        metrics["browser_snapshot_diff_ms"] = round(diff_ms, 2)
        check("browser_snapshot_diff", extract_tool_json(diff_p).get("tree") == "no change")

        # Click shadow DOM button by ref!
        shadow_ref = None
        for line in tree.splitlines():
            if "Shadow Click" in line:
                shadow_ref = int(line.split("]")[0].lstrip("["))
                break
        if shadow_ref:
            tool_call(V2_URL, "browser_act", {"profile": "agent", "tab_id": tab_id, "action": "click", "ref": shadow_ref}, 28, sid)
        _, ev_sh, _ = tool_call(V2_URL, "browser_eval", {"profile": "agent", "tab_id": tab_id, "expression": "window.__shadowClicked === true"}, 29, sid)
        check("browser_shadow_click", extract_tool_json(ev_sh).get("result") is True, str(ev_sh))

        # Upload file + select by label
        tool_call(V2_URL, "browser_act", {"profile": "agent", "tab_id": tab_id, "action": "upload", "selector": "#up", "files": [f1]}, 30, sid)
        tool_call(V2_URL, "browser_act", {"profile": "agent", "tab_id": tab_id, "action": "select", "selector": "#sel", "value": "Beta"}, 31, sid)
        _, ev_up, _ = tool_call(V2_URL, "browser_eval", {"profile": "agent", "tab_id": tab_id, "expression": "({file: document.getElementById('up').files[0]?.name, sel: document.getElementById('sel').value})"}, 32, sid)
        ev_up_r = extract_tool_json(ev_up).get("result", {})
        check("browser_upload_and_select", ev_up_r.get("file") == "a.txt" and ev_up_r.get("sel") == "b", str(ev_up_r))

        # Console capture from persistent session!
        _, con_p, _ = tool_call(V2_URL, "browser_inspect", {"profile": "agent", "tab_id": tab_id, "mode": "console"}, 33, sid)
        con_j = extract_tool_json(con_p)
        check("browser_console_capture", any("MINI_MCP_CONSOLE_MARKER" in str(c) for c in con_j.get("console", [])), str(con_j))

        # wait_for + emulate + block_urls
        _, wf_p, _ = tool_call(
            V2_URL,
            "browser_act",
            {
                "profile": "agent",
                "tab_id": tab_id,
                "steps": [
                    {"action": "wait_for", "selector": "#sbtn", "ms": 2000},
                    {"action": "emulate", "width": 390, "height": 844, "mobile": True, "dark_mode": True},
                    {"action": "block_urls", "patterns": ["*analytics*"]},
                ],
            },
            331,
            sid,
        )
        check("browser_wait_emulate_block", wf_p["result"].get("isError") is False and len(extract_tool_json(wf_p).get("steps", [])) == 3, str(wf_p))

        # fs_write write_pdf test
        pdf_path = os.path.join(tmp, "out.pdf")
        _, pdf_p, _ = tool_call(V2_URL, "fs_write", {"action": "write_pdf", "path": pdf_path, "content": "<h1>Mini MCP v2.1</h1>"}, 34, sid)
        check("fs_write_pdf", os.path.exists(pdf_path) and os.path.getsize(pdf_path) > 500, str(pdf_p))

        tool_call(V2_URL, "browser_tabs", {"profile": "agent", "action": "close", "tab_id": tab_id}, 35, sid)

        # 13. Desktop observe + advanced
        _, dw_p, dw_ms = tool_call(V2_URL, "desktop_observe", {"mode": "windows"}, 36, sid)
        metrics["desktop_windows_ms"] = round(dw_ms, 2)
        check("desktop_observe", dw_p["result"].get("isError") is not True)

        # 14. Batch with step id + template interpolation + parallel
        _, bat_p, _ = tool_call(
            V2_URL,
            "batch",
            {
                "calls": [
                    {"id": "s1", "tool": "shell_exec", "args": {"command": "printf hello_interp"}},
                    {"id": "s2", "tool": "shell_exec", "args": {"command": "echo GOT_${{steps.s1.stdout}}"}},
                ],
                "return_mode": "last",
            },
            37,
            sid,
        )
        bat_j = extract_tool_json(bat_p)
        check(
            "batch_interpolation_and_return_mode",
            len(bat_j["batch_results"]) == 1 and "GOT_hello_interp" in bat_j["batch_results"][0]["result"]["stdout"],
            str(bat_j),
        )

        # 15. 20-request concurrent burst (including 4 system_info calls!)
        def one_v2_req(i):
            if i % 5 == 0:
                _, _, ms = tool_call(V2_URL, "system_info", {"sections": ["hardware"]}, 200 + i, sid)
            elif i % 2 == 0:
                _, _, ms = tool_call(V2_URL, "about_this_machine", {}, 200 + i, sid)
            else:
                _, _, ms = tool_call(V2_URL, "shell_exec", {"command": "echo ok"}, 200 + i, sid)
            return ms

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            lat = list(ex.map(one_v2_req, range(20)))
        lat.sort()
        metrics["burst20_p50_ms"] = round(statistics.median(lat), 2)
        metrics["burst20_p95_ms"] = round(lat[int(0.95 * len(lat)) - 1], 2)
        metrics["post_burst_rss_mb"] = round(get_rss_mb(proc.pid), 2)
        metrics["total_stack_rss_mb"] = round(metrics["post_burst_rss_mb"] + metrics["cua_rss_mb"], 2)
        check("rss_under_30mb_after_burst", metrics["post_burst_rss_mb"] < 30.0, f"rss={metrics['post_burst_rss_mb']} MB")

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    return results, metrics


if __name__ == "__main__":
    print("=== Benchmarking Live Legacy Stack (:8790) ===")
    leg = benchmark_legacy()
    print(json.dumps(leg, indent=2))

    print("\n=== Running Mini MCP v2.1.0 E2E + Benchmark (:8795) ===")
    res, v2 = run_v2_suite()
    passed = sum(1 for _, ok, _ in res if ok)
    print(f"\nE2E Result: {passed}/{len(res)} PASSED")
    print(json.dumps(v2, indent=2))

    if passed != len(res):
        sys.exit(1)
