#!/usr/bin/env python3
"""Head-to-head MV3 Extension vs. Native CDP transport micro-benchmark for mini-mcpd.

Measures exact p50/p95 round-trip latency (ms) and hybrid JPEG payload bytes across
7 core browser tool operations against a live mini-mcpd instance and local fixture.
Stdlib Python 3 only (zero third-party dependencies).
"""

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


OPERATIONS = [
    ("browser_tabs(open)", "Open fixture tab"),
    ("browser_snapshot(semantic)", "ARIA+DOM semantic tree"),
    ("browser_snapshot(hybrid, q=55)", "Semantic tree + JPEG"),
    ("browser_act(steps[3], observe)", "fill + select + click + diff"),
    ("browser_eval(document.title)", "JS evaluation"),
    ("browser_inspect(text)", "Clean page text extraction"),
    ("browser_tabs(close)", "Close tab"),
]


def resolve_secret_path(explicit: Optional[str]) -> str:
    """Resolve the MCP endpoint path from CLI arg, env var, policy.json, or fallback."""
    if explicit:
        return explicit if explicit.startswith("/") else f"/{explicit}"

    for env_key in ("MINI_MCP_SECRET_PATH", "MINI_MCP_LIVE_SECRET_PATH"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val if val.startswith("/") else f"/{val}"

    policy_path = Path.home() / ".config" / "mini-mcp" / "policy.json"
    if policy_path.is_file():
        try:
            data = json.loads(policy_path.read_text(encoding="utf-8"))
            for key in ("secret_path", "mcp_path", "endpoint_path"):
                val = str(data.get(key, "")).strip()
                if val:
                    return val if val.startswith("/") else f"/{val}"
        except Exception:
            pass

    url_file = Path(os.environ.get("MINI_MCP_URL_FILE", str(Path.home() / ".config" / "computer-use-mini" / "mcp-url.txt")))
    if url_file.is_file():
        trimmed = url_file.read_text(encoding="utf-8").strip().rstrip("/")
        if "/" in trimmed:
            seg = trimmed.rsplit("/", 1)[1]
            if seg:
                return f"/{seg}"

    return "/mcp"


def percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = (len(ordered) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(ordered) - 1)
    if f == c:
        return ordered[f]
    return ordered[f] * (c - k) + ordered[c] * (k - f)


class McpClient:
    def __init__(self, base_url: str, secret_path: str, timeout: float = 35.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.mcp_url = f"{self.base_url}{secret_path}"
        self.timeout = timeout
        self.rpc_id = 0
        self.session_id: Optional[str] = None

    def get_health(self) -> Dict[str, Any]:
        req = urllib.request.Request(f"{self.base_url}/health", method="GET")
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def rpc(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        is_notification: bool = False,
    ) -> Tuple[int, Dict[str, Any], float]:
        payload: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if not is_notification:
            self.rpc_id += 1
            payload["id"] = self.rpc_id
        if params is not None:
            payload["params"] = params

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.session_id:
            headers["mcp-session-id"] = self.session_id

        req = urllib.request.Request(
            self.mcp_url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                for k, v in resp.headers.items():
                    if k.lower() == "mcp-session-id" and not self.session_id:
                        self.session_id = v
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
                return resp.status, parsed, elapsed_ms
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception:
                parsed = {"raw": raw.decode("utf-8", errors="replace")}
            return exc.code, parsed, elapsed_ms

    def initialize(self) -> None:
        status, resp, _ = self.rpc(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "bench-transport", "version": "1.0.0"},
            },
        )
        if status != 200 or "error" in resp:
            raise RuntimeError(f"MCP initialize failed (HTTP {status}): {resp}")
        self.rpc("notifications/initialized", {}, is_notification=True)

    def call_tool(
        self, name: str, arguments: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], Any, float]:
        status, resp, elapsed_ms = self.rpc(
            "tools/call", {"name": name, "arguments": arguments}
        )
        if status != 200 or "error" in resp:
            raise RuntimeError(f"{name} failed (HTTP {status}): {resp}")
        result = resp.get("result", {})
        if result.get("isError"):
            raise RuntimeError(f"{name} returned isError=true: {result}")
        blocks = [c for c in result.get("content", []) if isinstance(c, dict)]
        structured = result.get("structuredContent")
        if structured is not None:
            parsed: Any = structured
        else:
            texts = [b.get("text", "") for b in blocks if b.get("type") == "text"]
            joined = "\n".join(texts).strip()
            try:
                parsed = json.loads(joined) if joined else {}
            except Exception:
                parsed = joined
        return blocks, parsed, elapsed_ms


def extract_jpeg_bytes(blocks: List[Dict[str, Any]]) -> int:
    for block in blocks:
        if block.get("type") == "image" and block.get("data"):
            raw = base64.b64decode(block["data"])
            if not raw.startswith(b"\xff\xd8\xff"):
                raise RuntimeError(
                    f"Expected JPEG magic bytes in hybrid snapshot, got {raw[:4].hex()}"
                )
            return len(raw)
    raise RuntimeError(
        f"Missing image content block in hybrid snapshot (types={[b.get('type') for b in blocks]})"
    )


def run_transport_arm(
    client: McpClient, transport: str, fixture_url: str, runs: int
) -> Tuple[Dict[str, List[float]], List[int]]:
    latencies: Dict[str, List[float]] = {op: [] for op, _ in OPERATIONS}
    jpeg_sizes: List[int] = []

    for run_idx in range(1, runs + 1):
        tab_id: Optional[str] = None
        try:
            # 1. browser_tabs(open)
            _, opened, dt = client.call_tool(
                "browser_tabs",
                {
                    "action": "open",
                    "url": fixture_url,
                    "transport": transport,
                },
            )
            tab_id = str(opened.get("tab_id", ""))
            if not tab_id:
                raise RuntimeError(f"browser_tabs(open) returned no tab_id: {opened}")
            latencies["browser_tabs(open)"].append(dt)

            # 2. browser_snapshot(mode="semantic")
            _, snap_sem, dt = client.call_tool(
                "browser_snapshot",
                {
                    "tab_id": tab_id,
                    "mode": "semantic",
                    "transport": transport,
                },
            )
            if not isinstance(snap_sem, dict) or not snap_sem.get("tree"):
                raise RuntimeError(f"semantic snapshot missing tree: {snap_sem}")
            latencies["browser_snapshot(semantic)"].append(dt)

            # 3. browser_snapshot(mode="hybrid", quality=55)
            blocks, _, dt = client.call_tool(
                "browser_snapshot",
                {
                    "tab_id": tab_id,
                    "mode": "hybrid",
                    "quality": 55,
                    "transport": transport,
                },
            )
            jpeg_len = extract_jpeg_bytes(blocks)
            jpeg_sizes.append(jpeg_len)
            latencies["browser_snapshot(hybrid, q=55)"].append(dt)

            # 4. browser_act(steps=[fill, select, click], observe=true)
            _, act_res, dt = client.call_tool(
                "browser_act",
                {
                    "tab_id": tab_id,
                    "transport": transport,
                    "steps": [
                        {"action": "fill", "selector": "#name", "text": f"Bench User {run_idx}"},
                        {"action": "select", "selector": "#role", "value": "eng"},
                        {"action": "click", "selector": "#terms"},
                    ],
                    "observe": True,
                },
            )
            steps = act_res.get("steps", []) if isinstance(act_res, dict) else []
            if len(steps) != 3 or not all(s.get("ok") for s in steps):
                raise RuntimeError(f"browser_act steps failed: {act_res}")
            latencies["browser_act(steps[3], observe)"].append(dt)

            # 5. browser_eval("document.title")
            _, eval_res, dt = client.call_tool(
                "browser_eval",
                {
                    "tab_id": tab_id,
                    "expression": "document.title",
                    "transport": transport,
                },
            )
            eval_val = (
                eval_res.get("result")
                if isinstance(eval_res, dict) and "result" in eval_res
                else (eval_res.get("value") if isinstance(eval_res, dict) else None)
            )
            if eval_val != "SaaS Signup":
                raise RuntimeError(f"browser_eval unexpected result: {eval_res}")
            latencies["browser_eval(document.title)"].append(dt)

            # 6. browser_inspect(mode="text")
            _, ins_res, dt = client.call_tool(
                "browser_inspect",
                {
                    "tab_id": tab_id,
                    "mode": "text",
                    "transport": transport,
                },
            )
            page_text = ""
            if isinstance(ins_res, dict):
                if isinstance(ins_res.get("page"), dict):
                    page_text = str(ins_res["page"].get("text", ""))
                elif isinstance(ins_res.get("text"), str):
                    page_text = ins_res["text"]
            if "Workspace Signup" not in page_text:
                raise RuntimeError(f"browser_inspect(text) missing expected text: {ins_res}")
            latencies["browser_inspect(text)"].append(dt)

            # 7. browser_tabs(close)
            _, closed, dt = client.call_tool(
                "browser_tabs",
                {
                    "action": "close",
                    "tab_id": tab_id,
                    "transport": transport,
                },
            )
            if not isinstance(closed, dict) or not (
                closed.get("closed") is True or closed.get("action") == "close"
            ):
                raise RuntimeError(f"browser_tabs(close) unexpected response: {closed}")
            latencies["browser_tabs(close)"].append(dt)
            tab_id = None
        finally:
            if tab_id:
                try:
                    client.call_tool(
                        "browser_tabs",
                        {"action": "close", "tab_id": tab_id, "transport": transport},
                    )
                except Exception:
                    pass

    return latencies, jpeg_sizes


def format_markdown_table(
    ext_lat: Dict[str, List[float]],
    cdp_lat: Dict[str, List[float]],
    ext_jpeg: List[int],
    cdp_jpeg: List[int],
) -> str:
    lines = [
        "| Operation | MV3 Extension p50 (ms) | MV3 Extension p95 (ms) | Native CDP p50 (ms) | Native CDP p95 (ms) | Speedup (CDP / Ext p50) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    ext_total_p50 = 0.0
    cdp_total_p50 = 0.0
    ext_total_p95 = 0.0
    cdp_total_p95 = 0.0

    for op, _ in OPERATIONS:
        ep50 = percentile(ext_lat[op], 50)
        ep95 = percentile(ext_lat[op], 95)
        cp50 = percentile(cdp_lat[op], 50)
        cp95 = percentile(cdp_lat[op], 95)
        ext_total_p50 += ep50
        cdp_total_p50 += cp50
        ext_total_p95 += ep95
        cdp_total_p95 += cp95
        ratio = (cp50 / ep50) if ep50 > 0 else 0.0
        lines.append(
            f"| `{op}` | {ep50:.1f} | {ep95:.1f} | {cp50:.1f} | {cp95:.1f} | {ratio:.2f}x |"
        )

    total_ratio = (cdp_total_p50 / ext_total_p50) if ext_total_p50 > 0 else 0.0
    lines.append(
        f"| **Total (7-op cycle)** | **{ext_total_p50:.1f}** | **{ext_total_p95:.1f}** | **{cdp_total_p50:.1f}** | **{cdp_total_p95:.1f}** | **{total_ratio:.2f}x** |"
    )

    ext_jpg_p50 = int(round(percentile([float(x) for x in ext_jpeg], 50)))
    cdp_jpg_p50 = int(round(percentile([float(x) for x in cdp_jpeg], 50)))
    ext_jpg_kb = ext_jpg_p50 / 1024.0
    cdp_jpg_kb = cdp_jpg_p50 / 1024.0
    lines.append("")
    lines.append(
        f"- **Hybrid JPEG payload (`quality=55`, p50):** MV3 Extension `{ext_jpg_p50:,}` bytes ({ext_jpg_kb:.1f} KiB) vs. Native CDP `{cdp_jpg_p50:,}` bytes ({cdp_jpg_kb:.1f} KiB)."
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark MV3 Extension vs. Native CDP round-trip latency against mini-mcpd."
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=5,
        help="Number of measured iterations per transport (default: 5)",
    )
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8790",
        help="Base URL of live mini-mcpd server (default: http://127.0.0.1:8790)",
    )
    parser.add_argument(
        "--fixture-url",
        default="http://127.0.0.1:18925/signup",
        help="Fixture page URL to benchmark against (default: http://127.0.0.1:18925/signup)",
    )
    parser.add_argument(
        "--secret-path",
        default=None,
        help="Optional MCP endpoint path (auto-read from ~/.config/mini-mcp/policy.json or MINI_MCP_SECRET_PATH)",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional path to write raw JSON measurements",
    )
    args = parser.parse_args()

    if args.runs < 1:
        print("Error: --runs must be >= 1", file=sys.stderr)
        return 2

    secret_path = resolve_secret_path(args.secret_path)
    client = McpClient(args.url, secret_path)

    health = client.get_health()
    ext_info = health.get("extension", {}) if isinstance(health, dict) else {}
    if not ext_info.get("connected"):
        print(
            "Error: mini-mcpd reports extension.connected == false. "
            "Launch Chromium with --load-extension=extension before running this benchmark.",
            file=sys.stderr,
        )
        return 1

    client.initialize()

    ext_lat, ext_jpeg = run_transport_arm(client, "extension", args.fixture_url, args.runs)
    cdp_lat, cdp_jpeg = run_transport_arm(client, "cdp", args.fixture_url, args.runs)

    server_ver = health.get("version", "unknown")
    print(f"### MV3 Extension vs. Native CDP (`mini-mcpd` v{server_ver}, {args.runs} runs)\n")
    print(format_markdown_table(ext_lat, cdp_lat, ext_jpeg, cdp_jpeg))

    if args.json_out:
        out_payload = {
            "server_version": server_ver,
            "runs": args.runs,
            "fixture_url": args.fixture_url,
            "extension": {"latencies_ms": ext_lat, "hybrid_jpeg_bytes": ext_jpeg},
            "cdp": {"latencies_ms": cdp_lat, "hybrid_jpeg_bytes": cdp_jpeg},
        }
        Path(args.json_out).write_text(json.dumps(out_payload, indent=2) + "\n", encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
