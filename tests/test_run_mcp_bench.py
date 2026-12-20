#!/usr/bin/env python3
"""Regression tests for benchmarks/run_mcp_bench.py timeout & process-cleanup invariants."""

import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "benchmarks"))

import run_mcp_bench  # noqa: E402


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestRunMcpBench(unittest.TestCase):
    def test_stdio_rpc_times_out_when_server_hangs_silently(self):
        """StdioMcpClient._rpc must enforce its timeout even when stdout produces zero bytes."""
        # Answers initialize, ignores notification, then hangs silently on tools/list.
        server_code = (
            "import json, sys, time\n"
            "for raw in sys.stdin:\n"
            "    msg = json.loads(raw)\n"
            "    if msg.get('method') == 'initialize':\n"
            "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {}}) + '\\n')\n"
            "        sys.stdout.flush()\n"
            "    elif msg.get('method') == 'tools/list':\n"
            "        time.sleep(30)\n"
        )
        client = run_mcp_bench.StdioMcpClient(
            [sys.executable, "-u", "-c", server_code],
            "silent-hang-arm",
            rpc_timeout=0.35,
        )
        try:
            outcome = {}

            def _call():
                try:
                    client.list_tools()
                    outcome["result"] = "unexpected-success"
                except BaseException as exc:
                    outcome["exc"] = exc

            t0 = time.monotonic()
            t = threading.Thread(target=_call, daemon=True)
            t.start()
            t.join(timeout=2.5)
            elapsed = time.monotonic() - t0

            self.assertFalse(
                t.is_alive(),
                "list_tools() blocked past deadline waiting on silent stdout readline()",
            )
            self.assertIsInstance(outcome.get("exc"), TimeoutError)
            self.assertLess(elapsed, 2.0)
        finally:
            client.close()

    def test_stdio_init_timeout_stops_child_process(self):
        """If StdioMcpClient times out during initialize, it must raise TimeoutError and stop the child."""
        silent_code = "import time; time.sleep(30)"
        spawned = []
        real_popen = subprocess.Popen

        def _capture_popen(*args, **kwargs):
            p = real_popen(*args, **kwargs)
            spawned.append(p)
            return p

        outcome = {}

        def _construct():
            try:
                with mock.patch.object(run_mcp_bench.subprocess, "Popen", side_effect=_capture_popen):
                    c = run_mcp_bench.StdioMcpClient(
                        [sys.executable, "-u", "-c", silent_code],
                        "silent-init-arm",
                        rpc_timeout=0.3,
                    )
                    c.close()
                outcome["result"] = "unexpected-success"
            except BaseException as exc:
                outcome["exc"] = exc

        try:
            t0 = time.monotonic()
            t = threading.Thread(target=_construct, daemon=True)
            t.start()
            t.join(timeout=2.5)
            elapsed = time.monotonic() - t0

            self.assertFalse(
                t.is_alive(),
                "StdioMcpClient.__init__() blocked forever on silent child",
            )
            self.assertIsInstance(outcome.get("exc"), TimeoutError)
            self.assertLess(elapsed, 2.0)
            self.assertEqual(len(spawned), 1, "expected exactly one spawned stdio server process")
            self.assertIsNotNone(
                spawned[0].poll(),
                "StdioMcpClient leaked child process after initialize timeout",
            )
        finally:
            for p in spawned:
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)

    def test_http_client_stops_process_and_frees_port_on_init_failure(self):
        """If HttpMcpClient.__init__ fails on initialize, the passed server proc must be stopped and port freed."""
        port = _free_loopback_port()
        failing_http_server = (
            "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
            f"class H(BaseHTTPRequestHandler):\n"
            "    def do_POST(self):\n"
            "        self.send_response(500)\n"
            "        self.end_headers()\n"
            "    def log_message(self, *args):\n"
            "        pass\n"
            f"HTTPServer(('127.0.0.1', {port}), H).serve_forever()\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", failing_http_server],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            # Wait for server to bind and accept connections.
            ready = False
            for _ in range(40):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        ready = True
                        break
                except OSError:
                    time.sleep(0.05)
            self.assertTrue(ready, "fixture HTTP server failed to start")

            with self.assertRaises(urllib.error.HTTPError):
                run_mcp_bench.HttpMcpClient(f"http://127.0.0.1:{port}/mcp", proc, "failing-http")

            # Process must already be terminated by HttpMcpClient.__init__ on failure.
            self.assertIsNotNone(
                proc.poll(),
                "HttpMcpClient leaked server process after initialize failure",
            )

            # Port must be reusable immediately after cleanup.
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("127.0.0.1", port))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    def test_http_client_stops_process_on_connection_refused(self):
        """If HttpMcpClient cannot connect during initialize, the passed server proc must still be stopped."""
        unused_port = _free_loopback_port()
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            with self.assertRaises((urllib.error.URLError, OSError)):
                run_mcp_bench.HttpMcpClient(
                    f"http://127.0.0.1:{unused_port}/mcp", proc, "unreachable-http"
                )
            self.assertIsNotNone(
                proc.poll(),
                "HttpMcpClient leaked server process after connection-refused initialize failure",
            )
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
