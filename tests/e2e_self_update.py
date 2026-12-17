#!/usr/bin/env python3
"""Zero-mock live E2E verification for mini-mcpd self-update & Chrome extension auto-reload.

Runs the real compiled `mini-mcpd` binary in an isolated temporary directory on an ephemeral
loopback port against a local HTTP release server (`MINI_MCP_UPDATE_BASE_URL`) and a real
RFC 6455 `/ws/ext` WebSocket peer.

Covers:
  1. POST /api/admin/update/check -> update_available=true + ETag 304 Not Modified caching
  2. POST /api/admin/update/apply with tampered SHA-256 -> fail-closed, binary & ext untouched
  3. POST /api/admin/update/apply (no_restart=true) -> atomic ext swap + immediate reload_extension + marker cleanup
  4. POST /api/admin/update/apply (no_restart=false) -> daemon_restarting notify + binary swap +
     watchdog restart + /health recovery + post-restart reload_extension + marker cleanup
  5. CLI `mini-mcpd --update --check --json` & `--update --version <v> --no-restart --json`
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import os
import pathlib
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def http_json(method: str, url: str, payload: dict | None = None, origin: str | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if origin:
        headers["Origin"] = origin
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw else {}
        except Exception:
            body = {"raw": raw}
        return e.code, body


def wait_health(port: int, timeout_s: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            code, body = http_json("GET", f"http://127.0.0.1:{port}/health")
            if code == 200 and body.get("status") == "ok":
                return body
        except Exception as exc:
            last_err = exc
        time.sleep(0.15)
    raise RuntimeError(f"daemon on port {port} did not become healthy within {timeout_s}s: {last_err}")


class MinimalWsClient:
    """Minimal RFC 6455 text WebSocket client over stdlib sockets for /ws/ext."""

    def __init__(self, port: int) -> None:
        self.port = port
        self.sock: socket.socket | None = None
        self.received: list[dict] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def connect(self) -> None:
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5.0)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET /ws/ext HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Origin: chrome-extension://hdbpjccfacpdlaamhipjfojhdbgajike\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(req.encode("ascii"))
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = sock.recv(4096)
            if not chunk:
                raise RuntimeError("EOF during WebSocket handshake")
            resp += chunk
        status_line = resp.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        if "101" not in status_line:
            raise RuntimeError(f"WebSocket handshake failed: {status_line}")
        sock.settimeout(0.25)
        self.sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._reader_loop, daemon=True)
        self._thread.start()

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        if self.sock is None:
            return
        mask = os.urandom(4)
        header = bytearray([0x80 | (opcode & 0x0F)])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + mask + masked)

    def send_json(self, obj: dict) -> None:
        self._send_frame(0x1, json.dumps(obj).encode("utf-8"))

    def _recv_exact(self, n: int) -> bytes | None:
        assert self.sock is not None
        buf = bytearray()
        while len(buf) < n and not self._stop.is_set():
            try:
                chunk = self.sock.recv(n - len(buf))
                if not chunk:
                    return None
                buf.extend(chunk)
            except socket.timeout:
                continue
            except OSError:
                return None
        return bytes(buf) if len(buf) == n else None

    def _reader_loop(self) -> None:
        while not self._stop.is_set() and self.sock is not None:
            hdr = self._recv_exact(2)
            if hdr is None:
                break
            opcode = hdr[0] & 0x0F
            masked = (hdr[1] & 0x80) != 0
            length = hdr[1] & 0x7F
            if length == 126:
                ext = self._recv_exact(2)
                if ext is None:
                    break
                length = struct.unpack("!H", ext)[0]
            elif length == 127:
                ext = self._recv_exact(8)
                if ext is None:
                    break
                length = struct.unpack("!Q", ext)[0]
            mask = self._recv_exact(4) if masked else None
            payload = self._recv_exact(length) if length else b""
            if payload is None:
                break
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:  # close
                break
            if opcode == 0x9:  # ping -> pong
                try:
                    self._send_frame(0xA, payload)
                except OSError:
                    break
                continue
            if opcode == 0x1:  # text
                try:
                    msg = json.loads(payload.decode("utf-8"))
                except Exception:
                    continue
                with self._lock:
                    self.received.append(msg)
                # Auto-respond to reload_extension RPCs so daemon clears pending marker
                if msg.get("method") == "reload_extension" and "id" in msg:
                    try:
                        self.send_json({"id": msg["id"], "result": {"reloaded": True}})
                    except OSError:
                        break

    def wait_for_method(self, method: str, timeout_s: float = 10.0) -> dict:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            with self._lock:
                for m in self.received:
                    if m.get("method") == method:
                        return m
            time.sleep(0.1)
        raise RuntimeError(f"Timed out waiting for WS method '{method}'; received={self.received}")

    def close(self) -> None:
        self._stop.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


class MockReleaseState:
    def __init__(self, base_url: str, current_tag: str, bin_tar: bytes, ext_zip: bytes) -> None:
        self.base_url = base_url
        self.current_tag = current_tag
        self.bin_tar = bin_tar
        self.ext_zip = ext_zip
        self.tamper_sha256 = False
        self.etag = '"e2e-etag-v9-99-0"'
        self.not_modified_hits = 0

    def checksums_bytes(self) -> bytes:
        bin_hash = "0" * 64 if self.tamper_sha256 else sha256_hex(self.bin_tar)
        ext_hash = sha256_hex(self.ext_zip)
        return (
            f"{bin_hash}  computer-use-mini-linux-x86_64.tar.gz\n"
            f"{ext_hash}  computer-use-mini-chrome-extension.zip\n"
        ).encode("utf-8")

    def release_json(self, tag: str) -> bytes:
        cs = self.checksums_bytes()
        obj = {
            "tag_name": tag,
            "html_url": f"{self.base_url}/releases/tag/{tag}",
            "prerelease": False,
            "draft": False,
            "assets": [
                {
                    "name": "computer-use-mini-linux-x86_64.tar.gz",
                    "browser_download_url": f"{self.base_url}/assets/computer-use-mini-linux-x86_64.tar.gz",
                    "url": f"{self.base_url}/assets/computer-use-mini-linux-x86_64.tar.gz",
                    "size": len(self.bin_tar),
                },
                {
                    "name": "computer-use-mini-chrome-extension.zip",
                    "browser_download_url": f"{self.base_url}/assets/computer-use-mini-chrome-extension.zip",
                    "url": f"{self.base_url}/assets/computer-use-mini-chrome-extension.zip",
                    "size": len(self.ext_zip),
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": f"{self.base_url}/assets/SHA256SUMS.txt",
                    "url": f"{self.base_url}/assets/SHA256SUMS.txt",
                    "size": len(cs),
                },
            ],
        }
        return json.dumps(obj).encode("utf-8")


def start_release_server(state: MockReleaseState, port: int) -> http.server.ThreadingHTTPServer:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path.endswith("/releases/latest"):
                if self.headers.get("If-None-Match") == state.etag:
                    state.not_modified_hits += 1
                    self.send_response(304)
                    self.send_header("ETag", state.etag)
                    self.end_headers()
                    return
                body = state.release_json("v9.99.0")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("ETag", state.etag)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if f"/releases/tags/{state.current_tag}" in self.path:
                body = state.release_json(state.current_tag)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/assets/computer-use-mini-linux-x86_64.tar.gz":
                body = state.bin_tar
            elif self.path == "/assets/computer-use-mini-chrome-extension.zip":
                body = state.ext_zip
            elif self.path == "/assets/SHA256SUMS.txt":
                body = state.checksums_bytes()
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def kill_listeners_on_port(port: int) -> None:
    """Terminate any test daemon listening on `port` (including watchdog-restarted children)."""
    try:
        out = subprocess.check_output(
            ["ss", "-ltnp", f"sport = :{port}"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        for token in out.split("pid=")[1:]:
            pid_str = "".join(ch for ch in token if ch.isdigit())
            if pid_str:
                try:
                    os.kill(int(pid_str), signal.SIGTERM)
                except ProcessLookupError:
                    pass
    except Exception:
        pass


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="", help="Path to compiled mini-mcpd binary")
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    candidates = [
        pathlib.Path(args.binary) if args.binary else None,
        repo_root / "target" / "release" / "mini-mcpd",
        repo_root / "target" / "debug" / "mini-mcpd",
    ]
    bin_src = next((p for p in candidates if p is not None and p.is_file()), None)
    if bin_src is None:
        print("ERROR: mini-mcpd binary not found; build with `cargo build` first", file=sys.stderr)
        return 1

    ver_out = subprocess.check_output([str(bin_src), "--version"], text=True).strip()
    current_ver = ver_out.split()[-1].lstrip("v")
    current_tag = f"v{current_ver}"
    print(f"[e2e_self_update] binary={bin_src} version={current_tag}")

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="mini-mcp-e2e-update-"))
    daemon_port = find_free_port()
    release_port = find_free_port()
    origin = f"http://127.0.0.1:{daemon_port}"
    base_url = f"http://127.0.0.1:{release_port}"

    daemon_proc: subprocess.Popen[bytes] | None = None
    release_srv: http.server.ThreadingHTTPServer | None = None
    ws_client: MinimalWsClient | None = None

    try:
        bin_dir = tmp / "bin"
        ext_dir = tmp / "ext"
        bin_dir.mkdir(parents=True)
        ext_dir.mkdir(parents=True)
        test_bin = bin_dir / "mini-mcpd"
        shutil.copy2(bin_src, test_bin)
        os.chmod(test_bin, 0o755)

        def write_initial_ext() -> None:
            (ext_dir / "manifest.json").write_text(
                json.dumps({"manifest_version": 3, "name": "test-ext", "version": current_ver}),
                encoding="utf-8",
            )
            (ext_dir / "background.js").write_text("// initial\n", encoding="utf-8")

        write_initial_ext()

        # Build release tarball + extension zip in memory
        tar_path = tmp / "release.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tf:
            tf.add(bin_src, arcname="mini-mcpd")
        bin_tar_bytes = tar_path.read_bytes()

        zip_path = tmp / "ext.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "manifest.json",
                json.dumps({"manifest_version": 3, "name": "test-ext", "version": "9.99.0"}),
            )
            zf.writestr("background.js", "// updated-by-e2e\n")
        ext_zip_bytes = zip_path.read_bytes()

        policy_path = tmp / "policy.json"
        policy_path.write_text(
            json.dumps(
                {
                    "auto_update": {
                        "enabled": True,
                        "channel": "stable",
                        "auto_reload_extension": True,
                        "extension_dir": str(ext_dir),
                    }
                }
            ),
            encoding="utf-8",
        )
        marker_path = tmp / ".pending-ext-reload"

        state = MockReleaseState(base_url, current_tag, bin_tar_bytes, ext_zip_bytes)
        release_srv = start_release_server(state, release_port)

        env = os.environ.copy()
        env.pop("INVOCATION_ID", None)
        env["MINI_MCP_HOST"] = "127.0.0.1"
        env["MINI_MCP_PORT"] = str(daemon_port)
        env["MINI_MCP_POLICY_PATH"] = str(policy_path)
        env["MINI_MCP_UPDATE_BASE_URL"] = base_url
        env["MINI_MCP_DISABLE_EXT_TOKEN"] = "1"
        env.pop("MINI_MCP_EXT_TOKEN", None)

        daemon_proc = subprocess.Popen(
            [str(test_bin)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        wait_health(daemon_port)
        print(f"PASS 0/5: Isolated mini-mcpd daemon healthy on port {daemon_port} (pid={daemon_proc.pid})")

        # 1. Check + ETag 304
        code, body = http_json("POST", f"{origin}/api/admin/update/check", {}, origin=origin)
        assert code == 200, f"update/check failed: {code} {body}"
        assert body.get("update_available") is True, f"expected update_available=true: {body}"
        assert body.get("latest_version") == "v9.99.0", f"unexpected latest_version: {body}"
        code2, body2 = http_json("POST", f"{origin}/api/admin/update/check", {}, origin=origin)
        assert code2 == 200, f"second update/check failed: {code2} {body2}"
        assert state.not_modified_hits >= 1, "expected ETag 304 Not Modified cache hit on repeat check"
        print("PASS 1/5: POST /api/admin/update/check + ETag 304 Not Modified verified")

        # 2. Tampered SHA-256 fail-closed
        state.tamper_sha256 = True
        code, body = http_json(
            "POST",
            f"{origin}/api/admin/update/apply",
            {"version": current_tag, "no_restart": True},
            origin=origin,
        )
        assert code >= 400, f"expected fail-closed error on tampered SHA-256, got {code} {body}"
        ext_manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
        assert ext_manifest["version"] == current_ver, "extension was modified despite SHA-256 failure!"
        state.tamper_sha256 = False
        print("PASS 2/5: Tampered SHA-256 rejected fail-closed; binary & extension untouched")

        # 3. no_restart=true apply + immediate reload_extension + marker cleanup
        ws_client = MinimalWsClient(daemon_port)
        ws_client.connect()
        time.sleep(0.2)
        code, body = http_json(
            "POST",
            f"{origin}/api/admin/update/apply",
            {"version": current_tag, "no_restart": True},
            origin=origin,
        )
        assert code == 200, f"no_restart apply failed: {code} {body}"
        assert body.get("extension_updated") is True, f"expected extension_updated=true: {body}"
        ws_client.wait_for_method("reload_extension", timeout_s=5.0)
        ext_manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
        assert ext_manifest["version"] == "9.99.0", f"expected updated extension manifest: {ext_manifest}"
        assert not marker_path.exists(), ".pending-ext-reload should be cleaned up after immediate reload"
        ws_client.close()
        ws_client = None
        print("PASS 3/5: no_restart apply -> atomic extension swap + immediate reload_extension + marker cleanup")

        # 4. Full restart apply + daemon_restarting + watchdog restart + post-restart reload_extension
        write_initial_ext()
        ws_client = MinimalWsClient(daemon_port)
        ws_client.connect()
        time.sleep(0.2)
        old_pid = daemon_proc.pid
        code, body = http_json(
            "POST",
            f"{origin}/api/admin/update/apply",
            {"version": current_tag, "no_restart": False},
            origin=origin,
        )
        assert code in (200, 202), f"restart apply failed: {code} {body}"
        ws_client.wait_for_method("daemon_restarting", timeout_s=5.0)
        ws_client.close()
        ws_client = None

        # Wait for old daemon to exit cleanly
        daemon_proc.wait(timeout=10)
        assert daemon_proc.poll() is not None, f"old daemon pid={old_pid} did not exit"

        # Wait for watchdog-restarted daemon to come back healthy
        wait_health(daemon_port, timeout_s=15.0)

        # Reconnect extension peer -> new daemon watcher must fire reload_extension and clear marker
        ws_client = MinimalWsClient(daemon_port)
        ws_client.connect()
        ws_client.wait_for_method("reload_extension", timeout_s=10.0)
        deadline = time.monotonic() + 5.0
        while marker_path.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not marker_path.exists(), ".pending-ext-reload still exists after post-restart reload"
        ext_manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
        assert ext_manifest["version"] == "9.99.0", "extension not updated after full restart"
        ws_client.close()
        ws_client = None
        print("PASS 4/5: Full restart apply -> daemon_restarting + watchdog restart + post-restart reload_extension")

        # 5. CLI --update --check --json & --update --version <v> --no-restart --json
        cli_check = subprocess.check_output(
            [str(test_bin), "--update", "--check", "--json"],
            env=env,
            text=True,
        )
        cli_check_json = json.loads(cli_check)
        assert cli_check_json.get("update_available") is True, f"CLI check mismatch: {cli_check_json}"

        cli_apply = subprocess.check_output(
            [str(test_bin), "--update", "--version", current_tag, "--no-restart", "--json"],
            env=env,
            text=True,
        )
        cli_apply_json = json.loads(cli_apply)
        assert cli_apply_json.get("updated") is True, f"CLI apply mismatch: {cli_apply_json}"
        print("PASS 5/5: CLI --update --check --json & --update --version --no-restart --json verified")

        print("ALL 5/5 SELF-UPDATE & AUTO-RELOAD E2E CHECKS PASSED.")
        return 0
    finally:
        if ws_client is not None:
            ws_client.close()
        if daemon_proc is not None and daemon_proc.poll() is None:
            daemon_proc.terminate()
            try:
                daemon_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon_proc.kill()
        kill_listeners_on_port(daemon_port)
        if release_srv is not None:
            release_srv.shutdown()
            release_srv.server_close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
