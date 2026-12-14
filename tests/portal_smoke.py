"""Exercise the installed portal contract using a temporary, loopback-only daemon."""

import argparse
import http.client
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import time


def run(binary):
    with tempfile.TemporaryDirectory(prefix="mini-portal-") as tmp:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("MINI_MCP_") and k != "OAUTH_UPSTREAM"}
        env.update(HOME=tmp, MINI_MCP_PORT=str(port), MINI_MCP_HOST="127.0.0.1",
                   MINI_MCP_LOG_DIR=tmp, MINI_MCP_POLICY_PATH=str(pathlib.Path(tmp) / "test-policy.json"))
        process = subprocess.Popen(
            [str(binary.resolve())], env=env, cwd=tmp, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )

        def request(path, body=None, method=None, status=200, headers=None, *, agent=False):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                req_headers = {"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"}
                req_headers.update(headers or {})
                method = method or ("GET" if body is None else "POST")
                connection.request(method, path if agent or path == "/ui" else "/api/admin" + path,
                                   json.dumps(body) if body is not None else None, req_headers)
                res = connection.getresponse()
                raw = res.read()
                assert res.status == status, (method, "agent" if agent else path, res.status)
                return raw.decode() if path == "/ui" else json.loads(raw)
            finally:
                connection.close()

        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError("Local fixture stopped")
                try:
                    ui = request("/ui")
                    break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            else:
                raise TimeoutError("Local fixture did not start")
            state = request("/state")
            assert process.poll() is None and state["host"]["pid"] == process.pid
            assert len(state["tools"]) == 21 and not state["policy"]["agents"]
            assert not state["tunnel_active"] and "cloudflared_install" in state
            assert state["primary_url"] not in ui and "__MINI_MCP_VERSION__" not in ui
            assert all(hook in ui for hook in ("function guideView", "function deskView",
                                                "function renderUtilities", "const APPS ="))
            permissions = request("/preset", {"preset": "screen"})
            assert [k for k, v in permissions["tools"].items() if v != "off"] == ["desktop_observe"]
            created = request("/agents", {
                "name": "Test app", "app_id": "muse", "use_remote": False, "preset": "screen",
                "color": "#0082fb", "permissions": permissions,
            }, status=201)
            agent_path = "/agents/" + created["agent"]["id"]
            assert request("/test-link", {"url": created["url"]})["ok"]
            # Screen-only access must reject a request for system details before it can run.
            response = request(created["agent"]["secret_path"], {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "system_info", "arguments": {}}
            }, headers={"Accept": "application/json"}, agent=True)
            assert response["result"]["isError"]
            activity = request("/state")["recent_activity"][0]
            assert activity["agent_id"] == created["agent"]["id"] and activity["tool"] == "system_info"
            assert not activity["ok"] and activity["summary"].startswith("blocked:")
            assert "data-demo=" not in ui and "function openActivityEvent" in ui
            request("/policy", state["policy"], "PUT", 412, {"If-Match": '"' + state["revision"] + '"'})
            request(agent_path, {"name": "Renamed", "enabled": False}, "PATCH")
            updated = request("/state")
            agent = updated["policy"]["agents"][0]
            assert agent["app_id"] == "muse" and agent["color"] == "#0082fb"
            assert not agent["enabled"] and agent["permissions"] == permissions
            request(agent_path, {"enabled": True}, "PATCH")
            rotated = request(agent_path + "/rotate", {})
            assert created["url"] != rotated["url"]
            assert request("/test-link", {"url": rotated["url"]})["ok"]
            current = request("/state")
            policy = current["policy"]
            policy["agents"][0]["permissions"]["tools"]["desktop_observe"] = "off"
            request("/policy", policy, "PUT", headers={"If-Match": '"' + current["revision"] + '"'})
            assert request("/reload", {})["agents"][0]["permissions"]["tools"]["desktop_observe"] == "off"
            request(agent_path, method="DELETE")
            assert not request("/state")["policy"]["agents"]
            print("PASS: local portal, link test, blocked activity, permissions, rename, stale edit, pause, resume, rotation and removal")
        finally:
            process.terminate()
            process.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=pathlib.Path)
    run(parser.parse_args().binary)
