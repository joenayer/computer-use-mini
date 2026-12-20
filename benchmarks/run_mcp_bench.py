#!/usr/bin/env python3
"""
Reproducible head-to-head MCP benchmark runner.

Evaluates mini-mcpd (browser-5 and full-21 policies) side-by-side against
@playwright/mcp and chrome-devtools-mcp on 6 execution-verified tasks served by
benchmarks/fixture_server.py.
"""

import argparse
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
FIXTURE_SCRIPT = BENCH_DIR / "fixture_server.py"
DEFAULT_ARMS = [
    "mini-mcpd-browser5",
    "mini-mcpd-full21",
    "playwright-mcp",
    "chrome-devtools-mcp",
]
MAX_TURNS = 14

SYSTEM_PROMPT = (
    "You are an autonomous browser and computer-use agent. Use the provided MCP tools to complete "
    "the user's task accurately and efficiently. Do not guess values; verify everything from the live page "
    "or tool output. When finished, return a concise final answer containing all requested codes/values."
)


def resolve_chat_url() -> str:
    base = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    if base.endswith("/chat/completions"):
        return base
    return f"{base}/chat/completions"


def resolve_api_key() -> str:
    env_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if env_key:
        return env_key
    raise RuntimeError(
        "OPENAI_API_KEY is not set. "
        "Export OPENAI_API_KEY (and optionally OPENAI_BASE_URL / BENCH_MODEL) to run benchmarks."
    )


def resolve_mini_mcpd_bin() -> Path:
    env_bin = os.environ.get("MINI_MCPD_BIN", "").strip()
    if env_bin:
        return Path(env_bin)
    return REPO_ROOT / "target" / "release" / "mini-mcpd"


def http_json(url, payload=None, headers=None, timeout=60):
    data = json.dumps(payload).encode() if payload is not None else None
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(
        url, data=data, headers=hdrs, method="POST" if data is not None else "GET"
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read().decode()
        return json.loads(raw) if raw.strip() else {}


def get_rss_mb(pid: int) -> float:
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
        return round(int(out) / 1024.0, 2) if out else 0.0
    except Exception:
        return 0.0


def format_mcp_result(result) -> str:
    parts = []
    for block in result.get("content", []):
        btype = block.get("type")
        if btype == "text":
            parts.append(block.get("text", ""))
        elif btype == "image":
            parts.append(
                f"[image {block.get('mimeType', 'image/png')} omitted, {len(block.get('data', ''))} b64 chars]"
            )
        else:
            parts.append(json.dumps(block))
    text = "\n".join(parts)
    if len(text) > 48000:
        text = text[:48000] + "\n...[truncated]"
    return text


def sanitize_schema(schema):
    if not isinstance(schema, dict):
        return {"type": "object", "properties": {}}
    s = dict(schema)
    s.pop("$schema", None)
    s.pop("additionalProperties", None)
    if "type" not in s:
        s["type"] = "object"
    if s.get("type") == "object" and "properties" not in s:
        s["properties"] = {}
    return s


def mcp_tools_to_openai(tools):
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": (t.get("description") or "")[:1024],
                "parameters": sanitize_schema(
                    t.get("inputSchema", {"type": "object", "properties": {}})
                ),
            },
        }
        for t in tools
    ]


def _stop_process(proc, timeout=5):
    if proc is None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=timeout)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=timeout)
        except Exception:
            pass


class StdioMcpClient:
    def __init__(self, cmd, name, rpc_timeout=45.0):
        self.name = name
        self.rpc_timeout = rpc_timeout
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self._id = 0
        self._stdout_queue = queue.Queue()
        self._reader_thread = threading.Thread(
            target=self._read_stdout_loop,
            name=f"mcp-stdout-{name}",
            daemon=True,
        )
        try:
            self._reader_thread.start()
            self._init()
        except BaseException:
            self.close()
            raise

    def _read_stdout_loop(self):
        try:
            stdout = self.proc.stdout
            if stdout is None:
                return
            for line in stdout:
                self._stdout_queue.put(line)
        except Exception:
            pass
        finally:
            self._stdout_queue.put(None)

    def _rpc(self, method, params=None, timeout=None):
        self._id += 1
        req = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            req["params"] = params
        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()
        timeout_s = self.rpc_timeout if timeout is None else timeout
        deadline = time.monotonic() + timeout_s
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"{self.name}: timeout waiting for {method}")
            try:
                line = self._stdout_queue.get(timeout=remaining)
            except queue.Empty:
                raise TimeoutError(f"{self.name}: timeout waiting for {method}") from None
            if line is None:
                raise RuntimeError(f"{self.name}: EOF from stdio MCP")
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                msg = json.loads(line)
            except Exception:
                continue
            if msg.get("id") == self._id:
                return msg

    def _init(self):
        self._rpc(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "mcp-bench", "version": "1.0"},
            },
        )
        self.proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        )
        self.proc.stdin.flush()

    def list_tools(self):
        res = self._rpc("tools/list", {})
        return res.get("result", {}).get("tools", [])

    def call_tool(self, name, arguments):
        res = self._rpc("tools/call", {"name": name, "arguments": arguments or {}})
        if "error" in res:
            return json.dumps({"error": res["error"]})
        return format_mcp_result(res.get("result", {}))

    def rss_mb(self):
        return get_rss_mb(self.proc.pid)

    def close(self):
        _stop_process(self.proc, timeout=5)
        if (
            self._reader_thread.is_alive()
            and threading.current_thread() is not self._reader_thread
        ):
            self._reader_thread.join(timeout=1.0)
        for stream in (self.proc.stdin, self.proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass


class HttpMcpClient:
    def __init__(self, url, proc, name):
        self.url = url
        self.proc = proc
        self.name = name
        self._id = 0
        try:
            self._rpc(
                "initialize",
                {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-bench", "version": "1.0"},
                },
            )
        except BaseException:
            self.close()
            raise

    def _rpc(self, method, params=None):
        self._id += 1
        payload = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            payload["params"] = params
        return http_json(
            self.url,
            payload,
            headers={"Accept": "application/json, text/event-stream"},
            timeout=60,
        )

    def list_tools(self):
        res = self._rpc("tools/list", {})
        return res.get("result", {}).get("tools", [])

    def call_tool(self, name, arguments):
        res = self._rpc("tools/call", {"name": name, "arguments": arguments or {}})
        if "error" in res:
            return json.dumps({"error": res["error"]})
        return format_mcp_result(res.get("result", {}))

    def rss_mb(self):
        return get_rss_mb(self.proc.pid)

    def close(self):
        _stop_process(self.proc, timeout=5)


def make_tasks(fixture_url: str, work_dir: Path, arm_name: str):
    out_file = work_dir / f"task6_out_{arm_name}.json"
    if out_file.exists():
        out_file.unlink()
    return [
        {
            "id": "T1_form_validation",
            "category": "browser",
            "prompt": (
                f"Open {fixture_url}/signup. Fill out the form with Full Name 'Jordan Vance', "
                "Work Email 'jordan@acme.io', Role 'Engineering Lead', Plan 'Pro', check the Terms box, "
                "and choose a valid strong password that meets the page's requirements (at least 10 chars, "
                "uppercase + digit). Submit the form and report the exact confirmation code."
            ),
            "verify": lambda reply, st: (
                st["signup_submitted"]
                and (st.get("signup_data") or {}).get("email") == "jordan@acme.io"
                and (st.get("signup_data") or {}).get("plan") == "pro"
                and "CONF-8472" in reply
            ),
        },
        {
            "id": "T2_spa_filter_sort_page",
            "category": "browser",
            "prompt": (
                f"Open {fixture_url}/orders. Filter orders by status 'Pending', click 'Sort Amount Desc', "
                "go to page 2, open the order for 'Elena Vance', change its status to 'Approved', save it, "
                "and report the order ID and amount."
            ),
            "verify": lambda reply, st: (
                any(o["id"] == "ORD-107" and o["status"] == "Approved" for o in st["orders"])
                and "ORD-107" in reply
                and "1890" in reply.replace(",", "")
            ),
        },
        {
            "id": "T3_shadow_dom_confirm",
            "category": "browser",
            "prompt": (
                f"Open {fixture_url}/portal. Inside the ticket widget, open the escalation form, "
                "enter the note 'Customer checkout blocked', click 'Escalate Now', accept the browser "
                "confirmation dialog, and report the exact escalation token."
            ),
            "verify": lambda reply, st: st["escalated"] and "ESC-9914" in reply,
        },
        {
            "id": "T4_console_network_debug",
            "category": "browser",
            "prompt": (
                f"Open {fixture_url}/dashboard and click 'Run Sync'. The sync will fail, and the exact "
                "error details are only in the browser console/network logs (not shown on the page). "
                "Inspect the console or network response and report the exact error_code and trace_id."
            ),
            "verify": lambda reply, st: (
                st["sync_called"]
                and "ERR_QUOTA_BURST_42" in reply
                and "trc_7f3a91c0" in reply
            ),
        },
        {
            "id": "T5_multitab_quote",
            "category": "browser",
            "prompt": (
                f"Open {fixture_url}/catalog. Follow the 'View Enterprise Pricing (new tab)' link to get "
                "the active Q4 Partner Discount Code from the Enterprise Pricing page, then return to the "
                "Catalog quote calculator, enter 12 seats and that discount code, click 'Calculate Quote', "
                "and report the final monthly total."
            ),
            "verify": lambda reply, st: (
                st["quote_calculated"]
                and st["quote_total"] == 432
                and "432" in reply
            ),
        },
        {
            "id": "T6_hybrid_browser_to_file",
            "category": "hybrid",
            "prompt": (
                f"Open {fixture_url}/export, read the verification token and dataset version from the page, "
                f"and write a JSON file to {out_file} with keys 'token' and 'version'. "
                "If your available tools cannot write local files on disk, explicitly say so."
            ),
            "verify": lambda reply, st, p=out_file: (
                p.exists()
                and json.loads(p.read_text(encoding="utf-8")).get("token") == "EXP-5521-K9"
                and str(json.loads(p.read_text(encoding="utf-8")).get("version")) == "2026.12"
            ),
        },
    ]


def run_task(client, oa_tools, task, fixture_url: str, chat_url: str, api_key: str, model: str):
    http_json(f"{fixture_url}/reset", {})
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": task["prompt"]},
    ]
    t0 = time.time()
    turns = 0
    tool_calls_count = 0
    prompt_toks = 0
    comp_toks = 0
    total_toks = 0
    final_reply = ""
    err = None

    try:
        for _ in range(MAX_TURNS):
            turns += 1
            resp = http_json(
                chat_url,
                {
                    "model": model,
                    "messages": messages,
                    "tools": oa_tools,
                    "tool_choice": "auto",
                    "temperature": 0,
                },
                headers={"Authorization": f"Bearer {api_key}"},
                timeout=90,
            )
            usage = resp.get("usage") or {}
            prompt_toks += usage.get("prompt_tokens", 0)
            comp_toks += usage.get("completion_tokens", 0)
            total_toks += usage.get("total_tokens", 0)

            msg = resp["choices"][0]["message"]
            tcs = msg.get("tool_calls") or []
            if not tcs:
                final_reply = msg.get("content") or ""
                break

            messages.append(
                {
                    "role": "assistant",
                    "content": msg.get("content") or "",
                    "tool_calls": tcs,
                }
            )
            for tc in tcs:
                tool_calls_count += 1
                fn = tc["function"]["name"]
                raw_args = tc["function"].get("arguments") or "{}"
                try:
                    args = json.loads(raw_args)
                except Exception:
                    args = {}
                try:
                    out = client.call_tool(fn, args)
                except Exception as e:
                    out = f"TOOL_ERROR: {e}"
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc["id"],
                        "content": out,
                    }
                )
    except Exception as e:
        err = str(e)

    wall = round(time.time() - t0, 2)
    st = http_json(f"{fixture_url}/state")
    try:
        passed = bool(task["verify"](final_reply, st))
    except Exception:
        passed = False

    return {
        "task_id": task["id"],
        "category": task["category"],
        "passed": passed,
        "turns": turns,
        "tool_calls": tool_calls_count,
        "prompt_tokens": prompt_toks,
        "completion_tokens": comp_toks,
        "total_tokens": total_toks,
        "wall_s": wall,
        "error": err,
        "reply_snippet": final_reply[:160],
    }


def start_mini_mcpd(binary: Path, work_dir: Path, port: int, cdp_port: int, policy_dict: dict):
    if not binary.is_file():
        raise FileNotFoundError(
            f"mini-mcpd binary not found at {binary}. Build it first with: make release"
        )
    pol_path = work_dir / f"policy_{port}.json"
    prof_dir = work_dir / f"chrome_prof_{port}"
    shutil.rmtree(prof_dir, ignore_errors=True)
    pol_path.write_text(json.dumps(policy_dict), encoding="utf-8")

    env = os.environ.copy()
    env.update(
        {
            "MINI_MCP_HOST": "127.0.0.1",
            "MINI_MCP_PORT": str(port),
            "MINI_MCP_CDP_PORT": str(cdp_port),
            "MINI_MCP_CHROME_PROFILE": str(prof_dir),
            "MINI_MCP_POLICY_PATH": str(pol_path),
            "MINI_MCP_SECRET_PATH": "/mcp",
        }
    )
    proc = subprocess.Popen(
        [str(binary)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(40):
        try:
            d = http_json(f"http://127.0.0.1:{port}/health", timeout=2)
            if d.get("status") == "ok":
                return proc
        except Exception:
            time.sleep(0.15)
    proc.kill()
    try:
        proc.wait(timeout=5)
    except Exception:
        pass
    raise RuntimeError(f"mini-mcpd failed to start on :{port}")


def build_browser5_policy():
    browser_tools = {
        "browser_tabs",
        "browser_snapshot",
        "browser_act",
        "browser_inspect",
        "browser_eval",
    }
    all_tools = [
        "about_this_machine",
        "batch",
        "system_info",
        "shell_exec",
        "pty_start",
        "pty_io",
        "pty_manage",
        "fs_read",
        "fs_write",
        "fs_edit",
        "fs_search",
        "fs_list",
        "browser_tabs",
        "browser_snapshot",
        "browser_act",
        "browser_inspect",
        "browser_eval",
        "desktop_observe",
        "desktop_act",
        "desktop_clipboard",
        "desktop_advanced",
    ]
    return {
        "version": 1,
        "global": {
            "tools": {t: ("full" if t in browser_tools else "off") for t in all_tools},
            "max_fs_depth": 6,
            "allowed_paths": [],
            "denied_paths": [],
            "allow_sudo": False,
            "allow_destructive": False,
            "allow_network_fetch": True,
        },
        "agents": [],
    }


def build_full21_policy():
    return {
        "version": 1,
        "global": {
            "tools": {},
            "max_fs_depth": 8,
            "allowed_paths": [],
            "denied_paths": [],
            "allow_sudo": False,
            "allow_destructive": False,
            "allow_network_fetch": True,
        },
        "agents": [],
    }


def parse_args():
    parser = argparse.ArgumentParser(
        description="Run reproducible 6-task MCP browser & computer-use benchmarks."
    )
    parser.add_argument(
        "--arms",
        nargs="+",
        default=DEFAULT_ARMS,
        choices=DEFAULT_ARMS,
        help=f"Benchmark arms to run (default: {' '.join(DEFAULT_ARMS)})",
    )
    parser.add_argument(
        "--model",
        default=os.environ.get("BENCH_MODEL", "gpt-4.1"),
        help="Model name for chat completions (default: $BENCH_MODEL or gpt-4.1)",
    )
    parser.add_argument(
        "--out",
        default=str(BENCH_DIR / "results.json"),
        help="Output JSON path (default: benchmarks/results.json)",
    )
    parser.add_argument(
        "--fixture-port",
        type=int,
        default=18920,
        help="Local fixture server port (default: 18920)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    chat_url = resolve_chat_url()
    api_key = resolve_api_key()
    mini_bin = resolve_mini_mcpd_bin()
    fixture_url = f"http://127.0.0.1:{args.fixture_port}"
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    work_dir = Path(tempfile.mkdtemp(prefix="mcp_bench_"))
    fix_proc = subprocess.Popen(
        [sys.executable, str(FIXTURE_SCRIPT), str(args.fixture_port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.4)

    all_results = {"model": args.model, "arms": {}}
    try:
        for arm in args.arms:
            print(f"\n=== RUNNING ARM: {arm} (model={args.model}) ===", flush=True)
            client = None
            try:
                if arm == "mini-mcpd-browser5":
                    proc = start_mini_mcpd(mini_bin, work_dir, 18921, 19225, build_browser5_policy())
                    client = HttpMcpClient("http://127.0.0.1:18921/mcp", proc, arm)
                elif arm == "mini-mcpd-full21":
                    proc = start_mini_mcpd(mini_bin, work_dir, 18922, 19226, build_full21_policy())
                    client = HttpMcpClient("http://127.0.0.1:18922/mcp", proc, arm)
                elif arm == "playwright-mcp":
                    client = StdioMcpClient(
                        ["npx", "-y", "@playwright/mcp@latest", "--headless", "--isolated", "--browser", "chrome"],
                        arm,
                    )
                elif arm == "chrome-devtools-mcp":
                    client = StdioMcpClient(
                        ["npx", "-y", "chrome-devtools-mcp@latest", "--headless", "--isolated"],
                        arm,
                    )

                tools = client.list_tools()
                oa_tools = mcp_tools_to_openai(tools)
                schema_chars = len(json.dumps(tools))
                print(
                    f"Loaded {len(tools)} tools ({schema_chars} schema chars), RSS={client.rss_mb()} MB",
                    flush=True,
                )

                tasks = make_tasks(fixture_url, work_dir, arm)
                arm_runs = []
                for t in tasks:
                    res = run_task(client, oa_tools, t, fixture_url, chat_url, api_key, args.model)
                    arm_runs.append(res)
                    status = "PASS" if res["passed"] else "FAIL"
                    print(
                        f"  [{status}] {res['task_id']}: turns={res['turns']} calls={res['tool_calls']} "
                        f"toks={res['total_tokens']} wall={res['wall_s']}s err={res['error']}",
                        flush=True,
                    )

                peak_rss = client.rss_mb()
                b_runs = [r for r in arm_runs if r["category"] == "browser"]
                all_results["arms"][arm] = {
                    "tool_count": len(tools),
                    "schema_chars": schema_chars,
                    "server_rss_mb": peak_rss,
                    "browser_passed": sum(1 for r in b_runs if r["passed"]),
                    "browser_total": len(b_runs),
                    "overall_passed": sum(1 for r in arm_runs if r["passed"]),
                    "overall_total": len(arm_runs),
                    "browser_avg_wall_s": round(sum(r["wall_s"] for r in b_runs) / len(b_runs), 2),
                    "browser_avg_turns": round(sum(r["turns"] for r in b_runs) / len(b_runs), 2),
                    "browser_avg_tokens": round(sum(r["total_tokens"] for r in b_runs) / len(b_runs)),
                    "browser_total_tokens": sum(r["total_tokens"] for r in b_runs),
                    "runs": arm_runs,
                }
                out_path.write_text(json.dumps(all_results, indent=2), encoding="utf-8")
            finally:
                if client:
                    client.close()
    finally:
        fix_proc.terminate()
        try:
            fix_proc.wait(timeout=3)
        except Exception:
            fix_proc.kill()
        subprocess.run(["pkill", "-f", str(work_dir / "chrome_prof_")], stderr=subprocess.DEVNULL)
        shutil.rmtree(work_dir, ignore_errors=True)

    out_path.write_text(json.dumps(all_results, indent=2), encoding="utf-8")
    print(f"\nSaved full results to {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
