import http.client
import importlib.util
import io
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


host = load_module("open_agy_host_e2e", SCRIPTS / "gemini-host.py")
if str(Path(__file__).parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).parent))
import test_gemini_host_open_agy as fixtures  # noqa: E402  (module import: do not re-collect its tests)


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path, timeout=10):
        super().__init__("localhost", timeout=timeout)
        self._socket_path = str(socket_path)

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


MOCK_ACP_SCRIPT = """#!/usr/bin/env python3
import json
import os
import sys

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method", "")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": 1,
                "agentInfo": {"name": "antigravity-cli", "version": "1.6.4"},
                "agentCapabilities": {
                    "mcpCapabilities": {"http": True},
                    "promptCapabilities": {"image": True, "audio": True, "embeddedContext": True},
                    "sessionCapabilities": {"resume": {}, "close": {}, "load": {}, "list": {}},
                    "_meta": {"antigravity": {"tier": True, "systemPrompt": {"append": True}, "turnUsage": True}},
                },
            },
        }
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    elif method == "session/new":
        # Verify SSH_CONNECTION, isolated HOME/XDG, --sandbox, and NO --dangerously-skip-permissions!
        assert os.environ.get("SSH_CONNECTION") == "127.0.0.1 1 127.0.0.1 22"
        assert "DBUS_SESSION_BUS_ADDRESS" not in os.environ
        assert "GEMINI_API_KEY" not in os.environ
        assert "--dangerously-skip-permissions" not in sys.argv
        assert "--sandbox" in sys.argv
        assert "--settings" not in sys.argv
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "sess_e2e_1"}}
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    elif method == "session/prompt":
        notif = {
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "sess_e2e_1",
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": "hello from real kin-agy-kernel"},
                },
            },
        }
        sys.stdout.write(json.dumps(notif) + "\\n")
        sys.stdout.flush()
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "stopReason": "end_turn",
                "_meta": {
                    "antigravity": {
                        "turnUsage": {"inputTokens": 11, "outputTokens": 7, "cachedReadTokens": 0}
                    }
                },
            },
        }
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    elif method == "session/set_model":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}) + "\\n")
        sys.stdout.flush()
    elif method == "session/close":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}) + "\\n")
        sys.stdout.flush()
        break
    elif mid is not None:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}}) + "\\n")
        sys.stdout.flush()
"""


def find_kin_agy_kernel():
    for candidate in (
        ROOT / "target/debug/kin-agy-kernel",
        ROOT / "target/release/kin-agy-kernel",
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


class OpenAgyCrossLanguageE2ETests(unittest.TestCase):
    def test_hmac_fingerprint_matches_rust_canonical_vector(self):
        seed = bytes.fromhex("0123456789abcdef" * 4)
        env_id = "gemini-aaaaaaaaaaaaaaaaaaaaaaaa"
        derived = host.derive_open_agy_fingerprint(seed, env_id)
        self.assertEqual(derived["installation_id"], "88cb80fd-3f8c-498b-8cae-e1d4d5e047a5")
        self.assertEqual(derived["machine_id"], "dd24257de021cce55e67703ae2d40377")
        self.assertEqual(derived["hostname"], "node-meadow-cbb924")

    def test_python_launcher_boots_real_kin_agy_kernel_over_uds(self):
        kernel_bin = find_kin_agy_kernel()
        if kernel_bin is None:
            if os.environ.get("OPEN_AGY_REQUIRE_BINARY") == "1":
                self.fail("kin-agy-kernel binary not built in target/{debug,release}")
            self.skipTest("kin-agy-kernel binary not built yet")

        # Keep base temp dir short so macOS 104-byte sun_path limit is never exceeded.
        with tempfile.TemporaryDirectory(prefix="oagy-", dir="/tmp") as temp:
            root = Path(temp)
            native_dir = root / "n"
            native_dir.mkdir(mode=0o700)
            (native_dir / "acc").mkdir(mode=0o700)
            home_dir = root / "h"
            app_dir = home_dir / ".gemini/antigravity-cli"
            app_dir.mkdir(parents=True, mode=0o700)
            oauth = app_dir / "antigravity-oauth-token"
            # Match real gemini-host.py credential layout (`principal_email` + nested `token`).
            oauth.write_text(
                json.dumps({
                    "principal_email": "e2e@example.test",
                    "token": {"access_token": "dummy-e2e-token"},
                })
            )
            oauth.chmod(0o600)
            work_dir = root / "w"
            work_dir.mkdir(mode=0o700)

            mock_agy = root / "mock-agy"
            mock_agy.write_text(MOCK_ACP_SCRIPT)
            mock_agy.chmod(0o700)
            agy_sha = host._verified_open_agy_binary(mock_agy)
            self.assertIsNotNone(agy_sha)

            env_id = "gemini-aaaaaaaaaaaaaaaaaaaaaaaa"
            seed_hex = "0123456789abcdef" * 4
            fp = host.derive_open_agy_fingerprint(bytes.fromhex(seed_hex), env_id)
            token = "tok-e2e-open-agy-0123456789abcdef"
            sock_path = native_dir / "kernel.sock"

            pol = host.normalize_runtime_policy(None)
            self.assertEqual(pol["timeout_ms"], 0)
            config = {
                "kernel_backend": "open_agy",
                "run_dir": str(native_dir),
                "socket_path": str(sock_path),
                "internal_token": token,
                "session_id": env_id,
                "vm_id": env_id,
                "model": "gemini-4-neon",
                "agy_bin": str(mock_agy),
                "agy_sha256": agy_sha,
                "verify_agy_sha256": True,
                "timeout_ms": pol["timeout_ms"],
                "first_byte_timeout_ms": 10000,
                "idle_timeout_ms": 10000,
                "queue_timeout_ms": 5000,
                "mcp_tool_timeout_ms": 10000,
                "max_queue": 8,
                "max_request_bytes": 4 * 1024 * 1024,
                "max_response_bytes": 4 * 1024 * 1024,
                "max_event_bytes": 1024 * 1024,
                "sticky_enabled": True,
                "sticky_ttl_secs": 300,
                "max_live_acp_sessions_per_account": 4,
                "accounts": [
                    {
                        "account_id": env_id,
                        "env_id": env_id,
                        "agy_home": str(home_dir),
                        "gemini_dir": str(home_dir / ".gemini"),
                        "app_data_dir": "antigravity-cli",
                        "work_dir": str(work_dir),
                        "run_dir": str(native_dir / "acc"),
                        "proxy_id": "proxy-e2e",
                        "proxy_sha256": "e" * 64,
                        "proxy_url": "http://127.0.0.1:1",
                        "netns_transparent_egress": False,
                        "oauth_proxy_required": True,
                        "max_concurrency": 2,
                        "min_warm_slots": 0,
                        "session_idle_ttl_secs": 120,
                        "model": "gemini-4-neon",
                        "expected_email": "e2e@example.test",
                        "session_salt": fp["session_salt"],
                        "installation_id": fp["installation_id"],
                        "machine_id": fp["machine_id"],
                        "hostname": fp["hostname"],
                        "timezone": "America/New_York",
                        "locale": "en_US.UTF-8",
                        "enable_telemetry": False,
                        "include_default_customizations": False,
                        "enabled": True,
                    }
                ],
            }
            cfg_bytes = json.dumps(config, indent=2).encode("utf-8")

            launcher_env = dict(os.environ)
            launcher_env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/should-be-stripped"
            launcher_env["GEMINI_API_KEY"] = "must-not-leak"
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    (
                        "import sys; sys.path.insert(0, sys.argv[1]); "
                        "import gemini_host_native as m; "
                        "raise SystemExit(m._launch_native([], worker_bin=sys.argv[2], directory=sys.argv[3], startup_timeout=10, backend='open_agy', config_stdin=True))"
                    ),
                    str(SCRIPTS),
                    str(kernel_bin),
                    str(native_dir),
                ],
                env=launcher_env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=False,
            )
            proc.stdin.write(cfg_bytes)
            proc.stdin.flush()
            proc.stdin.close()
            try:
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    if sock_path.exists():
                        break
                    if proc.poll() is not None:
                        out, err = proc.communicate(timeout=2)
                        self.fail(f"launcher exited early ({proc.returncode}): {out}\n{err}")
                    time.sleep(0.05)
                self.assertTrue(sock_path.exists(), "kernel.sock was not created")
                self.assertEqual(stat.S_IMODE(sock_path.stat().st_mode), 0o660)

                # 1) Unauthenticated health fails closed with 401.
                conn = UnixHTTPConnection(sock_path)
                conn.request("GET", "/internal/health")
                resp = conn.getresponse()
                resp.read()
                conn.close()
                self.assertEqual(resp.status, 401)

                # 2) Authenticated health reflects open_agy + probed ACP 1.6.4 capabilities.
                conn = UnixHTTPConnection(sock_path)
                conn.request("GET", "/internal/health", headers={"x-kin-internal-token": token})
                resp = conn.getresponse()
                health = json.loads(resp.read().decode())
                conn.close()
                self.assertEqual(resp.status, 200)
                self.assertTrue(health["ready"])
                self.assertEqual(health["engine"], "open_agy")
                self.assertEqual(health["agy_version"], "1.6.4")
                self.assertTrue(health["credential_ready"])
                self.assertTrue(health["protocol_capabilities"]["acp_admission_v1"])
                self.assertFalse(health["protocol_capabilities"]["acp_custom_agent_v1"])
                self.assertTrue(health["protocol_capabilities"]["mcp_http_tools_v1"])

                # 3) Real streaming turn over UDS + deterministic installation_id seeding.
                envelope = {
                    "request_id": "gem_e2e_turn_1",
                    "stream": True,
                    "conversation_id": "conv_e2e_1",
                    "gateway_policy": {"first_byte_timeout_ms": 5000, "stream_idle_timeout_ms": 5000},
                    "body": {
                        "model": "gemini-4-neon",
                        "contents": [{"role": "user", "parts": [{"text": "ping"}]}],
                    },
                }
                conn = UnixHTTPConnection(sock_path)
                conn.request(
                    "POST",
                    f"/internal/v1/accounts/{env_id}/messages",
                    body=json.dumps(envelope).encode(),
                    headers={
                        "content-type": "application/json",
                        "x-kin-internal-token": token,
                        "x-craggemini-conversation-id": "conv_e2e_1",
                    },
                )
                resp = conn.getresponse()
                sse = resp.read().decode()
                conn.close()
                self.assertEqual(resp.status, 200)
                self.assertIn("hello from real kin-agy-kernel", sse)
                self.assertIn('"finishReason":"STOP"', sse)
                self.assertIn("event: kin_provider_result", sse)
                self.assertIn('"awaiting_tool_results":false', sse)

                install_file = app_dir / "installation_id"
                self.assertTrue(install_file.is_file())
                self.assertEqual(install_file.read_text().strip(), fp["installation_id"])
                self.assertEqual(stat.S_IMODE(install_file.stat().st_mode), 0o600)
                settings_file = app_dir / "settings.json"
                self.assertTrue(settings_file.is_file())
                self.assertEqual(stat.S_IMODE(settings_file.stat().st_mode), 0o600)
                settings_data = json.loads(settings_file.read_text())
                self.assertEqual(settings_data["toolPermission"], "strict")
                self.assertIn("command(*)", settings_data["permissions"]["deny"])
                self.assertIn("write_file(*)", settings_data["permissions"]["deny"])
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
            self.assertFalse(sock_path.exists(), "kernel.sock should be removed on clean SIGTERM")

    def test_python_launcher_boots_kin_agy_kernel_with_prebound_listen_fd(self):
        kernel_bin = find_kin_agy_kernel()
        if kernel_bin is None:
            if os.environ.get("OPEN_AGY_REQUIRE_BINARY") == "1":
                self.fail("kin-agy-kernel binary not built in target/{debug,release}")
            self.skipTest("kin-agy-kernel binary not built yet")

        with tempfile.TemporaryDirectory(prefix="oagyfd-", dir="/tmp") as temp:
            root = Path(temp)
            host_dir = root / "host"
            rt_dir = root / "rt"
            (rt_dir / "acc").mkdir(parents=True, mode=0o700)
            host_dir.mkdir(mode=0o700)
            rt_dir.chmod(0o700)
            home_dir = root / "h"
            app_dir = home_dir / ".gemini/antigravity-cli"
            app_dir.mkdir(parents=True, mode=0o700)
            oauth = app_dir / "antigravity-oauth-token"
            oauth.write_text(
                json.dumps({
                    "principal_email": "fd@example.test",
                    "token": {"access_token": "dummy-fd-token"},
                })
            )
            oauth.chmod(0o600)
            work_dir = root / "w"
            work_dir.mkdir(mode=0o700)

            mock_agy = root / "mock-agy"
            mock_agy.write_text(MOCK_ACP_SCRIPT)
            mock_agy.chmod(0o700)
            agy_sha = host._verified_open_agy_binary(mock_agy)
            self.assertIsNotNone(agy_sha)

            env_id = "gemini-bbbbbbbbbbbbbbbbbbbbbbbb"
            seed_hex = "fedcba9876543210" * 4
            fp = host.derive_open_agy_fingerprint(bytes.fromhex(seed_hex), env_id)
            token = "tok-e2e-prebound-fd-0123456789ab"
            host_sock_path = host_dir / "kernel.sock"

            listen_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listen_sock.bind(str(host_sock_path))
            listen_sock.listen(64)
            os.chmod(host_sock_path, 0o660)
            os.set_inheritable(listen_sock.fileno(), True)

            config = {
                "kernel_backend": "open_agy",
                "run_dir": str(rt_dir),
                "socket_path": str(rt_dir / "unused.sock"),
                "internal_token": token,
                "session_id": env_id,
                "vm_id": env_id,
                "model": "gemini-4-neon",
                "agy_bin": str(mock_agy),
                "agy_sha256": agy_sha,
                "verify_agy_sha256": True,
                "timeout_ms": 0,
                "first_byte_timeout_ms": 10000,
                "idle_timeout_ms": 10000,
                "queue_timeout_ms": 5000,
                "mcp_tool_timeout_ms": 10000,
                "accounts": [
                    {
                        "account_id": env_id,
                        "env_id": env_id,
                        "agy_home": str(home_dir),
                        "gemini_dir": str(home_dir / ".gemini"),
                        "app_data_dir": "antigravity-cli",
                        "work_dir": str(work_dir),
                        "run_dir": str(rt_dir / "acc"),
                        "proxy_id": "proxy-fd",
                        "proxy_sha256": "d" * 64,
                        "proxy_url": "http://127.0.0.1:1",
                        "netns_transparent_egress": False,
                        "oauth_proxy_required": True,
                        "max_concurrency": 2,
                        "model": "gemini-4-neon",
                        "expected_email": "fd@example.test",
                        "session_salt": fp["session_salt"],
                        "installation_id": fp["installation_id"],
                        "enabled": True,
                    }
                ],
            }
            cfg_bytes = json.dumps(config).encode("utf-8")

            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    (
                        "import sys; sys.path.insert(0, sys.argv[1]); "
                        "import gemini_host_native as m; "
                        "raise SystemExit(m._launch_native([], worker_bin=sys.argv[2], directory=sys.argv[3], startup_timeout=10, backend='open_agy', config_stdin=True, listen_fd=int(sys.argv[4])))"
                    ),
                    str(SCRIPTS),
                    str(kernel_bin),
                    str(rt_dir),
                    str(listen_sock.fileno()),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                pass_fds=(listen_sock.fileno(),),
            )
            listen_sock.close()
            proc.stdin.write(cfg_bytes)
            proc.stdin.flush()
            proc.stdin.close()
            try:
                # Poll /internal/health over host-owned pre-bound socket (never mounted inside rt_dir!).
                deadline = time.monotonic() + 10.0
                health = None
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        out, err = proc.communicate(timeout=2)
                        self.fail(f"prebound worker exited early ({proc.returncode}): {out}\n{err}")
                    conn = None
                    try:
                        conn = UnixHTTPConnection(host_sock_path, timeout=2)
                        conn.request("GET", "/internal/health", headers={"x-kin-internal-token": token})
                        resp = conn.getresponse()
                        body = resp.read().decode()
                        if resp.status == 200:
                            health = json.loads(body)
                            break
                    except OSError:
                        time.sleep(0.05)
                    finally:
                        if conn is not None:
                            conn.close()
                self.assertIsNotNone(health, "prebound kernel did not respond to /internal/health")
                self.assertTrue(health["ready"])
                self.assertTrue(health["credential_ready"])
                self.assertFalse((rt_dir / "unused.sock").exists())
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
            # Host-owned socket must NOT be unlinked by the unprivileged kernel on exit.
            self.assertTrue(host_sock_path.exists())

    def test_one_shot_session_with_host_generated_config_and_real_kernel(self):
        """Host launch code -> its own kernel.json/stdin/listen-fd -> real kernel -> answer.

        Only the `ip netns exec | setpriv | bwrap` wrapper is replaced: its bind mounts are
        applied to the config as path rewrites.
        """
        kernel_bin = find_kin_agy_kernel()
        if kernel_bin is None:
            if os.environ.get("OPEN_AGY_REQUIRE_BINARY") == "1":
                self.fail("kin-agy-kernel binary not built in target/{debug,release}")
            self.skipTest("kin-agy-kernel binary not built yet")
        real_popen = subprocess.Popen
        started = []

        with tempfile.TemporaryDirectory(prefix="oagyos-", dir="/tmp") as temp:
            root = Path(temp).resolve()

            def fake_bwrap(argv, **kwargs):
                if argv[0] != "ip":
                    return real_popen(argv, **kwargs)
                binds = {argv[i + 2]: argv[i + 1] for i, a in enumerate(argv) if a in ("--bind", "--ro-bind")}
                app_dir = Path(binds["/home/agy"]) / ".gemini/antigravity-cli"
                token = app_dir / "antigravity-oauth-token"
                token.write_text(json.dumps({"token": {"access_token": "dummy"}}))
                token.chmod(0o600)
                launcher = argv[argv.index("--launch-native"):]
                self.assertEqual(launcher[launcher.index("--directory") + 1], "/tmp/rt")
                (fd,) = kwargs["pass_fds"]
                self.assertEqual(launcher[launcher.index("--listen-fd") + 1], str(fd))
                proc = real_popen(
                    [
                        sys.executable, "-c",
                        "import sys; sys.path.insert(0, sys.argv[1]); import gemini_host_native as m; "
                        "raise SystemExit(m._launch_native([], worker_bin=sys.argv[2], directory=sys.argv[3], "
                        "backend='open_agy', config_stdin=True, listen_fd=int(sys.argv[4])))",
                        str(SCRIPTS), str(kernel_bin), binds["/tmp/rt"], str(fd),
                    ],
                    **kwargs,
                )
                started.append(proc)

                class ConfigPipe(io.BytesIO):
                    def close(self):
                        if self.closed:
                            return
                        config = self.getvalue().decode()
                        for inside in ("/tmp/rt", "/home/agy", "/work", "/opt/agy"):
                            config = config.replace(f'"{inside}', f'"{binds[inside]}')
                        super().close()
                        proc.stdin.write(config.encode())
                        proc.stdin.close()

                return SimpleNamespace(pid=proc.pid, stdin=ConfigPipe(), poll=proc.poll, wait=proc.wait, kill=proc.kill)

            helper = fixtures.OpenAgyHostTests()
            with patch.object(
                fixtures.OpenAgyHostTests, "executable",
                staticmethod(lambda path, content=None, mode=0o700: _write_script(path, mode)),
            ):
                run = helper.launched_session(
                    root, prompt="ping", popen=Mock(side_effect=fake_bwrap),
                    invocation=fixtures.native.NativeInvocation,
                )
            session = run.session
            try:
                deadline = time.monotonic() + 20
                result = session.poll()
                while result["state"] == "running" and time.monotonic() < deadline:
                    time.sleep(0.05)
                    result = session.poll()
                self.assertEqual(result["state"], "completed", result)
                self.assertEqual(result["text"], "hello from real kin-agy-kernel")
                self.assertEqual(result["usage"]["output_tokens"], 7)
            finally:
                session.native_invocation.close()
                for proc in started:
                    proc.terminate()
                    proc.wait(timeout=10)


def _write_script(path, mode):
    path.write_text(MOCK_ACP_SCRIPT)
    path.chmod(mode)
    return path


if __name__ == "__main__":
    unittest.main()
