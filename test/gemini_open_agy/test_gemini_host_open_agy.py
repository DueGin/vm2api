import importlib.util
import io
import json
import os
import socket
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


host = load_module("open_agy_host_under_test", SCRIPTS / "gemini-host.py")
account = load_module("open_agy_account_under_test", SCRIPTS / "gemini_host_account.py")
native = load_module("open_agy_native_under_test", SCRIPTS / "gemini_host_native.py")


class OpenAgyHostTests(unittest.TestCase):
    def host_stub(self, kernel, agy):
        instance = host.Host.__new__(host.Host)
        instance.kernel_backend = "open_agy"
        instance.open_agy_bin = Path(kernel)
        instance.agy_bin = Path(agy)
        instance.payload_mode = "legacy_release"
        instance.payload_state = "not_configured"
        instance.payload_issue = None
        instance.open_agy_sha256 = None
        instance.open_agy_agy_sha256 = None
        instance.payload_version = None
        instance.last_inference = {}
        return instance

    @staticmethod
    def executable(path, content=b"#!/bin/sh\nexit 0\n", mode=0o700):
        path.write_bytes(content)
        path.chmod(mode)
        return path

    def test_backend_default_and_invalid_selection(self):
        self.assertEqual(host.os.environ.get("KIN_GEMINI_KERNEL_BACKEND", "craggemini"), "craggemini")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            args = SimpleNamespace(
                state=root / "state", payload=root / "payload", payload_source=None,
                public_key=root / "pub", default_public_key=None,
                default_release_verifier=None, release_verifier=None,
                kernel_backend="unsupported", open_agy_bin=None, agy_bin=None,
            )
            with self.assertRaisesRegex(RuntimeError, "invalid Gemini kernel backend"):
                host.Host.__init__(host.Host.__new__(host.Host), args)

    def test_open_agy_binaries_fail_closed_when_missing_symlink_or_writable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            kernel = self.executable(root / "kernel")
            agy = self.executable(root / "agy")
            instance = self.host_stub(root / "missing-kernel", agy)
            with self.assertRaises(host.Failure) as caught:
                instance.payload_config()
            self.assertEqual(caught.exception.code, "gemini_open_agy_kernel_missing")
            self.assertEqual(instance.payload_mode, "open_agy")
            self.assertEqual(instance.payload_state, "not_configured")
            self.assertFalse(instance.release_activated(None))

            instance = self.host_stub(kernel, root / "missing-agy")
            with self.assertRaises(host.Failure) as caught:
                instance.payload_config()
            self.assertEqual(caught.exception.code, "gemini_agy_missing")
            self.assertEqual(instance.payload_state, "not_configured")
            self.assertFalse(instance.release_activated(None))

            symlink = root / "kernel-link"
            symlink.symlink_to(kernel)
            self.assertIsNone(host._verified_open_agy_binary(symlink))
            agy_link = root / "agy-link"
            agy_link.symlink_to(agy)
            self.assertIsNone(host._verified_open_agy_binary(agy_link))
            writable = self.executable(root / "writable", mode=0o720)
            self.assertIsNone(host._verified_open_agy_binary(writable))
            writable_agy = self.executable(root / "writable-agy", mode=0o702)
            self.assertIsNone(host._verified_open_agy_binary(writable_agy))
            self.assertIsNone(host._verified_open_agy_binary(Path("relative-kernel")))

    def test_payload_status_and_stock_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            kernel = self.executable(root / "kernel")
            agy = self.executable(root / "agy")
            instance = self.host_stub(kernel, agy)
            with patch.object(host, "agy_build", return_value=("9.9.9", None)):
                instance.payload_config()
            self.assertEqual(instance.payload_mode, "open_agy")
            self.assertEqual(instance.payload_state, "installed")
            self.assertTrue(instance.release_activated(None))
            self.assertEqual(instance.installed_agy_sha256(), host._verified_open_agy_binary(agy))
            self.assertFalse(instance.license_release_candidate({"id": "env"})["seat_required"])
            self.assertFalse(instance.license_status({"id": "env"})["seat_required"])

    def test_known_stock_agy_digest_mismatch_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            kernel = self.executable(root / "kernel")
            agy = self.executable(root / "agy", content=b"#!/bin/sh\n# wrong official build\n")
            instance = self.host_stub(kernel, agy)
            with patch.object(host, "agy_build", return_value=("1.6.0", None)):
                with self.assertRaises(host.Failure) as caught:
                    instance.payload_config()
            self.assertEqual(caught.exception.code, "gemini_payload_invalid")
            self.assertEqual(instance.payload_state, "invalid")

    def test_slot_seed_is_private_stable_and_environment_scoped(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / "state"
            state.mkdir(mode=0o700)
            instance = host.Host.__new__(host.Host)
            instance.directory = state
            instance._open_agy_fingerprints = {}
            env1 = {"id": "gemini-aaaaaaaaaaaaaaaaaaaaaaaa"}
            env2 = {"id": "gemini-bbbbbbbbbbbbbbbbbbbbbbbb"}
            home1 = root / "profile1" / "home"
            home2 = root / "profile2" / "home"
            home1.mkdir(parents=True)
            home2.mkdir(parents=True)
            real_open = os.open
            real_fstat = os.fstat
            seed_fds = set()

            def tracked_open(path, flags, *args, **kwargs):
                fd = real_open(path, flags, *args, **kwargs)
                if os.fspath(path).endswith("slot.seed") and flags & os.O_RDONLY == os.O_RDONLY:
                    seed_fds.add(fd)
                return fd

            def root_owned_fstat(fd):
                info = real_fstat(fd)
                if fd not in seed_fds:
                    return info
                seed_fds.remove(fd)
                return os.stat_result((
                    info.st_mode, info.st_ino, info.st_dev, info.st_nlink, 0,
                    info.st_gid, info.st_size, info.st_atime, info.st_mtime, info.st_ctime,
                ))

            with patch.object(host, "check_root_owned"), patch.object(host.os, "chown"), patch.object(
                host.os, "open", side_effect=tracked_open
            ), patch.object(host.os, "fstat", side_effect=root_owned_fstat):
                one = instance.open_agy_fingerprint(env1, home1, os.getuid())
                two = instance.open_agy_fingerprint(env2, home2, os.getuid())
            seed_path = state / env1["id"] / "slot.seed"
            self.assertEqual(stat.S_IMODE(seed_path.stat().st_mode), 0o600)
            with patch.object(host, "check_root_owned"), patch.object(host.os, "chown"), patch.object(
                host.os, "open", side_effect=tracked_open
            ), patch.object(host.os, "fstat", side_effect=root_owned_fstat):
                self.assertEqual(one, instance.open_agy_fingerprint(env1, home1, os.getuid()))
            self.assertNotEqual(one["installation_id"], two["installation_id"])
            self.assertNotEqual(one["machine_id"], two["machine_id"])
            expected_machine = host.hmac.new(
                bytes.fromhex(one["slot_seed"]),
                b"vm2api:open-agy:machine-id:v1:" + env1["id"].encode(),
                host.hashlib.sha256,
            ).hexdigest()[:32]
            self.assertEqual(one["machine_id"], expected_machine)
            self.assertRegex(one["installation_id"], r"^[0-9a-f]{8}-[0-9a-f-]{27}$")
            self.assertRegex(one["machine_id"], r"^[0-9a-f]{32}$")
            for identity in (one, two):
                name = identity["hostname"].lower()
                self.assertFalse(any(word in name for word in ("vm2api", "crag", "cage", "agy", "proxy", "slot")))
                self.assertRegex(name, r"^(ws|dev|node)-[a-z]+-[0-9a-f]{6}$")
            snapshot = {"kernel_backend": "open_agy", "payload_mode": "open_agy", "env": env1, "method": "oauth", "base": {"id": env1["id"]}}
            public_view = instance._finish_view_unlocked(snapshot)
            self.assertNotIn(one["slot_seed"], json.dumps(public_view))
            install_id = home1 / ".gemini/antigravity-cli/installation_id"
            self.assertEqual(install_id.read_text(), one["installation_id"])
            self.assertEqual(stat.S_IMODE(install_id.stat().st_mode), 0o600)

    def test_open_agy_kernel_config_and_sandbox_arguments(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            native_dir = root / "native"
            native_dir.mkdir(mode=0o700)
            kernel = self.executable(root / "kin-agy-kernel")
            agy = self.executable(root / "agy")
            host_stub = SimpleNamespace(
                kernel_backend="open_agy", directory=root, payload_mode="open_agy",
                payload=root / "commercial-payload", open_agy_bin=kernel, agy_bin=agy,
                open_agy_agy_sha256=host._verified_open_agy_binary(agy), runtime_policy=None,
                crag_host_dir=None, spawn=lambda callback: callback(),
                installed_agy_sha256=lambda: host._verified_open_agy_binary(agy),
                _allocate_native_dir=lambda uid, fallback, short: (native_dir, False),
            )
            env_id = "gemini-aaaaaaaaaaaaaaaaaaaaaaaa"
            instance = host.NativeAgy.__new__(host.NativeAgy)
            instance.host = host_stub
            instance.environment = {"id": env_id, "slot": 0, "proxy_id": "proxy-a", "account": {"email": "a@example.test"}}
            instance.proxy_url = "socks5h://proxy.example:1080"
            instance.model = "gemini-4-neon"
            instance.max_concurrency = 4
            instance.pool_mode = True
            instance.profile = root / "profile"
            instance.directory = root / "work"
            instance.directory.mkdir(mode=0o711)
            instance.prompt = None
            instance.attempt = "a" * 32
            instance.uid = os.getuid()
            instance.open_agy_identity = {
                "slot_seed": "b" * 64,
                "installation_id": "11111111-1111-4111-8111-111111111111",
                "machine_id": "2" * 32,
                "hostname": "ws-cedar",
            }
            instance.launch_args = lambda uid: ["ip", "netns", "exec", "vm2agy0"]
            instance.native_dir = None
            instance._owns_native_dir = False
            instance.native_exit_reader = None
            instance.credentials = ()
            with patch.object(host, "native_module", return_value=native), patch.object(host.os, "chown"), patch.object(
                host.subprocess, "Popen", return_value=SimpleNamespace(pid=42, poll=lambda: None)
            ) as popen:
                host.NativeAgy.launch_cli(instance, ["bwrap", "--clearenv"], (180, 40))
            config = json.loads((native_dir / "kernel.json").read_text())
            self.assertEqual(config["kernel_backend"], "open_agy")
            self.assertEqual(config["run_dir"], "/tmp/rt")
            self.assertEqual(config["socket_path"], "/tmp/rt/kernel.sock")
            self.assertEqual(config["agy_bin"], "/opt/agy")
            self.assertTrue(config["verify_agy_sha256"])
            self.assertNotIn("license_dir", config)
            self.assertNotIn("host_license_dir", config)
            # Root slot_seed must NEVER be written into kernel.json; only one-way session_salt.
            self.assertNotIn("slot_seed", config["accounts"][0])
            expected_salt = host.hmac.new(
                bytes.fromhex("b" * 64),
                b"vm2api:open-agy:session-salt:v1:" + env_id.encode(),
                host.hashlib.sha256,
            ).hexdigest()
            self.assertEqual(config["accounts"][0]["session_salt"], expected_salt)
            self.assertEqual(config["accounts"][0]["installation_id"], instance.open_agy_identity["installation_id"])
            agy_args = config["accounts"][0]["agy_args"]
            self.assertIn("--sandbox", agy_args)
            self.assertNotIn("--dangerously-skip-permissions", agy_args)
            self.assertNotIn("--settings", agy_args)
            # Host pre-bound kernel.sock and kept native_dir completely OUT of bwrap!
            self.assertTrue(stat.S_ISSOCK((native_dir / "kernel.sock").lstat().st_mode))
            argv = popen.call_args.args[0]
            pass_fds = popen.call_args.kwargs.get("pass_fds", ())
            self.assertEqual(len(pass_fds), 1)
            self.assertIn("/opt/kin-agy-kernel", argv)
            # Agy.start() already binds the official binary; launch_cli must not repeat it.
            self.assertNotIn("/opt/agy", argv)
            bind = argv.index("/tmp/rt", argv.index("--bind"))
            self.assertEqual(argv[bind - 1], str(instance.directory / "rt"))
            self.assertIn("--config-stdin", argv)
            self.assertIn("--listen-fd", argv)
            self.assertIn(str(pass_fds[0]), argv)
            self.assertIn("/etc/os-release", argv)
            self.assertNotIn("/tmp/craggemini", argv)
            self.assertNotIn(str(native_dir), argv)
            self.assertIn("SSH_CONNECTION", argv)
            self.assertIn("--clearenv", argv)
            self.assertIn("--unsetenv", argv)
            self.assertIn("DBUS_SESSION_BUS_ADDRESS", argv)
            self.assertNotIn("LD_PRELOAD", argv)
            self.assertNotIn("libagy_bridge.so", argv)
            self.assertNotIn("craggemini.payload.enc", argv)
            self.assertNotIn("crag-license-public.pem", argv)
            self.assertFalse(any("proxy.example" in str(value) for value in argv))

    # --- Round 3: launch / publish / close lifecycle -------------------------------------

    ENV_ID = "gemini-aaaaaaaaaaaaaaaaaaaaaaaa"
    IDENTITY = {
        "session_salt": "c" * 64,
        "installation_id": "11111111-1111-4111-8111-111111111111",
        "machine_id": "2" * 32,
        "hostname": "ws-cedar-0a1b2c",
    }

    def launched_session(self, root, *, prompt=None, popen=None, euid=None, gateway_gid=4242,
                         owns=True, invocation=None):
        """Run the real Agy.start() + NativeAgy.launch_cli() with only privileged calls faked."""
        state = root / "s"
        env_dir = state / self.ENV_ID
        profile = "p" * 32
        (env_dir / profile / "home/.gemini/antigravity-cli").mkdir(parents=True, mode=0o700)
        kernel = self.executable(root / "kernel")
        agy = self.executable(root / "agy")
        native_dir = root / "n"
        egress = SimpleNamespace(poll=lambda: None)

        def allocate(uid, fallback, short):
            native_dir.mkdir(mode=0o700)
            return native_dir, owns

        stub = SimpleNamespace(
            kernel_backend="open_agy", directory=state, payload_mode="open_agy",
            payload=root / "commercial-payload", open_agy_bin=kernel, agy_bin=agy,
            open_agy_agy_sha256=host._verified_open_agy_binary(agy), runtime_policy=None,
            crag_host_dir=None, spawn=lambda callback: callback(), gateway_gid=gateway_gid,
            uid_base=os.getuid(), egress_uid=os.getuid(),
            installed_agy_sha256=lambda: host._verified_open_agy_binary(agy),
            open_agy_fingerprint=lambda env, home, uid: dict(self.IDENTITY),
            acquire_slot_network=lambda *a, **k: {"lock": None, "egress": egress},
            release_slot_network=lambda *a: None,
            _allocate_native_dir=allocate,
        )
        environment = {"id": self.ENV_ID, "slot": 0, "profile": profile, "proxy_id": "px",
                       "account": {"email": "a@example.test"}}
        owners = {}
        events = []
        real_chmod = os.chmod

        def chown(path, uid, gid, **kwargs):
            owners[str(path)] = (uid, gid)
            events.append(("chown", str(path), uid, gid))

        def chmod(path, mode, **kwargs):
            events.append(("chmod", str(path), mode))
            return real_chmod(path, mode, **kwargs)

        native_impl = SimpleNamespace(
            ELIGIBILITY_LOG_FILE="x", read_launcher_exit_detail=native.read_launcher_exit_detail,
            NativeFailure=native.NativeFailure, NativeInvocation=invocation or Mock(),
            query_free_vt=Mock(side_effect=AssertionError("open_agy must never use openvt")),
        )
        popen = popen or Mock(return_value=SimpleNamespace(pid=42, stdin=io.BytesIO(), poll=lambda: None))
        with patch.object(host, "native_module", return_value=native_impl), patch.object(
            host.os, "chown", side_effect=chown
        ), patch.object(host.os, "chmod", side_effect=chmod), patch.object(
            host.os, "geteuid", return_value=os.geteuid() if euid is None else euid
        ), patch.object(host, "_set_fd_owner_mode"), patch.object(
            host, "resolve_bwrap_argv0", return_value="bwrap"
        ), patch.object(host, "_sandbox_tmpfs_args", return_value=["--tmpfs", "/tmp"]), patch.object(
            host.subprocess, "Popen", popen
        ):
            session = host.NativeAgy(
                stub, environment, "socks5h://192.0.2.1:1080", (("secret-token",), b""),
                "gemini-4-neon", prompt,
            )
        return SimpleNamespace(session=session, native_dir=native_dir, owners=owners, events=events,
                               popen=popen, native_impl=native_impl)

    def test_sandbox_argv_has_one_agy_mount_and_neutral_identity(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as temp:
            run = self.launched_session(Path(temp).resolve())
            argv = run.popen.call_args.args[0]
            self.assertEqual(argv.count("/opt/agy"), 1)
            env = {argv[i + 1]: argv[i + 2] for i, arg in enumerate(argv) if arg == "--setenv"}
            self.assertEqual((env["USER"], env["LOGNAME"]), ("user", "user"))
            passwd = (run.session.directory / "passwd").read_text()
            self.assertTrue(passwd.startswith("user:x:"))
            self.assertNotIn("Antigravity", passwd)
            self.assertTrue((run.session.directory / "group").read_text().startswith("user:x:"))
            # Neither the socket/config directory nor anything inside it is reachable.
            self.assertFalse(any(str(run.native_dir) in arg for arg in argv))

    def test_runtime_dir_is_traversable_by_the_slot_uid_and_separate_from_native_dir(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as temp:
            run = self.launched_session(Path(temp).resolve(), euid=0)
            session = run.session
            rt = session.directory / "rt"
            self.assertEqual(session.native_exit_dir, rt)
            self.assertFalse(rt.is_relative_to(run.native_dir))
            # bwrap runs as the slot UID: it needs x on the parent and ownership of the source.
            self.assertEqual(stat.S_IMODE(session.directory.stat().st_mode), 0o711)
            for path in (rt, rt / "acc"):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
                self.assertEqual(run.owners[str(path)], (session.uid, session.uid))

    def test_launch_keeps_native_dir_root_only_until_published(self):
        for gateway_gid, config_owner, config_mode in ((4242, (0, 4242), 0o640), (None, (0, 0), 0o600)):
            with self.subTest(gateway_gid=gateway_gid), tempfile.TemporaryDirectory(dir="/tmp") as temp:
                run = self.launched_session(Path(temp).resolve(), euid=0, gateway_gid=gateway_gid)
                native_dir, config = str(run.native_dir), str(run.native_dir / "kernel.json")
                sock = str(run.native_dir / "kernel.sock")
                self.assertEqual(run.owners[native_dir], (0, 0))
                self.assertEqual([e[2] for e in run.events if e[:2] == ("chmod", native_dir)], [0o700])
                self.assertEqual(stat.S_IMODE(run.native_dir.stat().st_mode), 0o700)
                self.assertEqual(run.owners[config], config_owner)
                self.assertEqual(stat.S_IMODE(os.stat(config).st_mode), config_mode)
                self.assertEqual(run.owners[sock], config_owner)
                self.assertEqual(stat.S_IMODE(os.stat(sock).st_mode), 0o660)
                # Locked before any secret is written into it.
                first_child = next(i for i, e in enumerate(run.events) if e[1] in (config, sock))
                self.assertLess(run.events.index(("chown", native_dir, 0, 0)), first_child)

    def expose(self, root, *, parent_uid=0, config="regular"):
        slot = root / "d" / "s0-abc"
        slot.mkdir(parents=True, mode=0o700)
        slot.chmod(0o700)
        config_path = slot / "kernel.json"
        if config == "symlink":
            (root / "elsewhere.json").write_text("{}")
            config_path.symlink_to(root / "elsewhere.json")
        elif config == "regular":
            config_path.write_text("{}")
            config_path.chmod(0o600)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(str(slot / "kernel.sock"))
        instance = host.Host.__new__(host.Host)
        instance.kernel_backend = "open_agy"
        instance.socket_path = root / "control.sock"
        instance.gateway_gid = 4242
        real_lstat, real_fstat = Path.lstat, os.fstat
        events = []

        def as_uid(info, uid):
            fields = list(info)
            fields[4] = uid
            return os.stat_result(fields)

        worker = SimpleNamespace(socket_path=str(slot / "kernel.sock"), uid=29000)
        with patch.object(host.os, "geteuid", return_value=0), patch.object(
            host.Path, "lstat", lambda path: as_uid(real_lstat(path), parent_uid if path == slot else 0)
        ), patch.object(host.os, "fstat", lambda fd: as_uid(real_fstat(fd), 0)), patch.object(
            host.os, "chown", lambda path, uid, gid: events.append((Path(path).name, uid, gid))
        ), patch.object(host.os, "fchown", lambda fd, uid, gid: events.append(("kernel.json", uid, gid))):
            result = instance._expose_direct_socket(worker)
        return result, slot, events

    def test_expose_publishes_contents_before_opening_the_directory(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as temp:
            result, slot, events = self.expose(Path(temp).resolve())
            self.assertTrue(result)
            self.assertEqual(events, [("kernel.json", 0, 4242), ("kernel.sock", 0, 4242), ("s0-abc", 0, 4242)])
            self.assertEqual(stat.S_IMODE(slot.stat().st_mode), 0o750)
            self.assertEqual(stat.S_IMODE((slot / "kernel.json").stat().st_mode), 0o640)
            self.assertEqual(stat.S_IMODE((slot / "kernel.sock").stat().st_mode), 0o660)

    def test_expose_fails_closed_on_untrusted_parent_or_config(self):
        for kwargs in ({"parent_uid": 29000}, {"config": "symlink"}, {"config": "missing"}):
            with self.subTest(**kwargs), tempfile.TemporaryDirectory(dir="/tmp") as temp:
                result, slot, events = self.expose(Path(temp).resolve(), **kwargs)
                self.assertFalse(result)
                self.assertEqual(events, [])
                self.assertEqual(stat.S_IMODE(slot.stat().st_mode), 0o700)

    def test_one_shot_prompt_runs_headless_with_listen_fd(self):
        fds = []

        def popen(argv, **kwargs):
            (fd,) = kwargs["pass_fds"]
            # Popen enables inheritance only in its own child. An inheritable FD here would
            # leak this slot's listener into any concurrently forked terminal of another slot.
            fds.append((fd, os.get_inheritable(fd)))
            self.assertIs(kwargs["stdin"], host.subprocess.PIPE)
            self.assertNotIn("openvt", argv)
            return SimpleNamespace(pid=42, stdin=io.BytesIO(), poll=lambda: None)

        with tempfile.TemporaryDirectory(dir="/tmp") as temp:
            run = self.launched_session(Path(temp).resolve(), prompt="hello", popen=Mock(side_effect=popen))
            session = run.session
            self.assertFalse(session.pool_mode)
            self.assertEqual([inheritable for _, inheritable in fds], [False])
            with self.assertRaises(OSError):
                os.fstat(fds[0][0])
            request = run.native_impl.NativeInvocation.call_args.args[0]
            self.assertEqual(request["prompt"], "hello")
            self.assertEqual(request["socket"], str(run.native_dir / "kernel.sock"))
            self.assertEqual(request["launcher_exit_dir"], str(session.directory / "rt"))
            self.assertEqual(run.native_impl.NativeInvocation.call_args.kwargs["secrets"], ("secret-token",))
            self.assertIsNone(session.prompt)
            self.assertEqual(session.credentials, ())
            self.assertEqual(session._wrapper_kind(), "open_agy")

    def test_failed_launch_closes_listener_and_removes_runtime_files(self):
        seen = []

        def popen(argv, **kwargs):
            seen.append(kwargs["pass_fds"][0])
            raise OSError("no such tool")

        with tempfile.TemporaryDirectory(dir="/tmp") as temp:
            root = Path(temp).resolve()
            with self.assertRaises(host.Failure) as caught:
                self.launched_session(root, popen=Mock(side_effect=popen))
            self.assertEqual(caught.exception.code, "gemini_native_worker_unavailable")
            with self.assertRaises(OSError):
                os.fstat(seen[0])
            self.assertFalse((root / "n").exists())
            self.assertEqual(list((root / "s" / self.ENV_ID).glob("terminal-*")), [])

    def test_close_preserve_leaves_no_runtime_or_token_files(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as temp:
            run = self.launched_session(Path(temp).resolve(), owns=False)
            session = run.session
            (session.directory / "rt" / "launcher-exit").write_text("kin-agy-kernel 2 invalid_config\n")
            session.native_tui = SimpleNamespace(poll=lambda: 2)
            session._stop_process_group = lambda process: None
            session.pid = None
            stderr = io.StringIO()
            with patch.object(host.sys, "stderr", stderr):
                session.close(preserve=True)
            self.assertIn("child=kin-agy-kernel exit_code=2 reason=invalid_config", stderr.getvalue())
            self.assertTrue(session.directory.is_dir())
            for name in ("rt", "work", "open-agy-machine-id"):
                self.assertFalse((session.directory / name).exists(), name)
            self.assertFalse(run.native_dir.exists(), "kernel.json holds internal_token")

    def test_one_shot_worker_reads_launcher_exit_from_its_own_directory(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as temp:
            root = Path(temp).resolve()
            (root / "rt").mkdir()
            (root / "rt" / "launcher-exit").write_text("kin-agy-kernel 2 invalid_config\n")
            request = {
                "socket": str(root / "kernel.sock"), "token": "a" * 64, "model": "gemini-4-neon",
                "request_id": "b" * 32, "prompt": "hi", "startup_timeout": 1, "launcher_uid": os.getuid(),
            }
            with self.assertRaises(native.NativeFailure) as caught:
                native.run_request({**request, "launcher_exit_dir": str(root / "rt")})
            self.assertEqual(caught.exception.code, "gemini_native_config_invalid")
            for ignored in ({}, {"launcher_exit_dir": "relative"}, {"launcher_exit_dir": 7}):
                with self.assertRaises(native.NativeFailure) as caught:
                    native.run_request({**request, **ignored})
                self.assertEqual(caught.exception.code, "gemini_native_bridge_timeout")

    def test_launcher_hands_config_stdin_through_without_reading_it(self):
        worker = SimpleNamespace(stdin=None, stderr=io.BytesIO(), wait=lambda timeout=None: 0)
        with tempfile.TemporaryDirectory() as temp, patch.object(
            native.subprocess, "Popen", return_value=worker
        ) as popen, patch.object(native.sys, "stdin", Mock(side_effect=AssertionError("must not read"))) as stdin:
            fd = os.open(os.devnull, os.O_RDONLY)
            self.assertEqual(
                native._launch_native([], directory=temp, backend="open_agy", config_stdin=True, listen_fd=fd), 0
            )
        self.assertIsNone(popen.call_args.kwargs["stdin"])
        self.assertEqual(popen.call_args.kwargs["pass_fds"], (fd,))
        stdin.buffer.read.assert_not_called()

    def test_local_kernel_errors_are_not_reported_as_upstream_outages(self):
        for code, expected in (
            ("kernel_busy", "gemini_operation_busy"),
            ("gemini_native_worker_unavailable", "gemini_native_worker_unavailable"),
        ):
            mapped = native._map_worker_error(503, {"error": {"code": code, "message": "x", "retryable": False}})
            self.assertEqual((mapped.code, mapped.status), (expected, 503))

    def test_installation_id_files_agree(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            home = root / "profile" / "home"
            (home / ".gemini/antigravity-cli").mkdir(parents=True)
            wanted = "11111111-1111-4111-8111-111111111111"
            (home / ".gemini/antigravity-cli/jetski_state.pbtxt").write_text(
                'installation_uuid: "22222222-2222-4222-8222-222222222222"\n'
            )
            instance = host.Host.__new__(host.Host)
            instance.directory = root
            instance._open_agy_fingerprints = {}
            seed_dir = root / self.ENV_ID
            seed_dir.mkdir()
            (seed_dir / "slot.seed").write_text("ab" * 32 + "\n")
            (seed_dir / "slot.seed").chmod(0o600)
            real_fstat = os.fstat

            def fstat(fd):
                fields = list(real_fstat(fd))
                fields[4] = 0
                return os.stat_result(fields)

            with patch.object(host, "check_root_owned"), patch.object(
                host.os, "fstat", side_effect=fstat
            ), patch.object(host, "derive_open_agy_fingerprint", return_value={"installation_id": wanted}):
                instance.open_agy_fingerprint({"id": self.ENV_ID}, home, os.getuid())
            base = home / ".gemini/antigravity-cli"
            self.assertEqual((base / "installation_id").read_text(), wanted)
            self.assertIn(wanted, (base / "jetski_state.pbtxt").read_text())

    def test_usage_probe_version_selection_and_unknown_command_fallback(self):
        old_args = ("-p", "/usage", "--output-format", "json")
        host_stub = SimpleNamespace(kernel_backend="open_agy", agy_bin=Path("/opt/agy"), uid_base=1000, egress_uid=1256, directory=Path("/tmp"), runtime_policy={})
        environment = {"id": "gemini-aaaaaaaaaaaaaaaaaaaaaaaa", "slot": 0}
        with patch.object(host, "agy_build", return_value=("1.5.22", None)), patch.object(
            host, "invocation_module", return_value=SimpleNamespace(USAGE_ARGS=old_args)
        ), patch.object(host.Agy, "start", return_value=None):
            probe = host.UsageProbeHeadless(host_stub, environment, "socks5h://proxy.example:1080", ((), b""))
        self.assertEqual(probe.args, ("usage", "--json"))
        self.assertTrue(probe._usage_json_command)

        with patch.object(host, "agy_build", return_value=("1.5.21", None)), patch.object(
            host, "invocation_module", return_value=SimpleNamespace(USAGE_ARGS=old_args)
        ), patch.object(host.Agy, "start", return_value=None):
            old_probe = host.UsageProbeHeadless(host_stub, environment, "socks5h://proxy.example:1080", ((), b""))
        self.assertEqual(old_probe.args, old_args)
        self.assertFalse(old_probe._usage_json_command)

    def test_usage_json_parser_normalizes_quotas(self):
        parsed = host._parse_open_agy_usage_json(json.dumps({
            "status": "SUCCESS",
            "command": {"data": {"groups": [{"name": "Gemini", "buckets": [
                {"id": "daily", "name": "Daily", "window": "day", "remaining_fraction": 0.4, "reset_time": "2026-12-29T00:00:00Z"},
                {"id": "bad", "remaining_fraction": "unknown"},
            ]}]}}
        }), "")
        self.assertTrue(parsed["ok"])
        self.assertEqual(len(parsed["quota_groups"]), 1)
        self.assertEqual(parsed["quota_groups"][0]["window"], "daily")
        self.assertEqual(parsed["quota_groups"][0]["remaining_fraction"], 0.4)
        unknown_window = host._parse_open_agy_usage_json(json.dumps({
            "status": "SUCCESS",
            "command": {"data": {"groups": [{"name": "Gemini", "buckets": [
                {"id": "weird", "window": "lunar_century", "remaining_fraction": 0.5}
            ]}]}}
        }), "")
        self.assertFalse(unknown_window["ok"])
        empty = host._parse_open_agy_usage_json(json.dumps({
            "status": "SUCCESS",
            "command": {"data": {"groups": []}}
        }), "")
        self.assertFalse(empty["ok"])
        self.assertEqual(
            native._classify_worker_stderr(b"kin-agy-kernel: invalid kernel config (gemini_invalid_request)\n"),
            "invalid_config",
        )
        self.assertEqual(
            native._classify_worker_stderr(b"kin-agy-kernel: refusing to replace an existing kernel socket\n"),
            "bind_failed",
        )
        self.assertEqual(
            native._classify_worker_stderr(b"kin-agy-kernel: timeout_ms is outside supported bounds\n"),
            "invalid_config",
        )

    def test_open_agy_launcher_waits_for_socket_and_filters_environment(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            socket_path = root / "kernel.sock"
            calls = []

            class Worker:
                pid = 101
                returncode = 0
                stdout = None
                stderr = io.BytesIO()

                def poll(self):
                    return None

                def wait(self, timeout=None):
                    return 0

                def terminate(self):
                    raise AssertionError("ready worker should stay running")

            def spawn(argv, **kwargs):
                calls.append((argv, kwargs))
                import socket
                probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                probe.bind(str(socket_path))
                probe.close()
                return Worker()

            env = {
                "KEEP": "yes", "SSH_CONNECTION": "wrong", "DBUS_SESSION_BUS_ADDRESS": "secret",
                "GEMINI_API_KEY": "secret", "GOOGLE_API_KEY": "secret", "GOOGLE_GEMINI_BASE_URL": "secret",
                "AGY_LLM_GATEWAY_URL": "secret", "AGY_ADC_AUTH": "secret", "GOOGLE_GENAI_USE_VERTEXAI": "1",
                "HTTP_PROXY": "secret", "HTTPS_PROXY": "secret", "ALL_PROXY": "secret",
                "ANTHROPIC_KEY": "secret", "OPENAI_TOKEN": "secret", "CLAUDE_KEY": "secret",
            }
            with patch.object(native.os, "environ", env), patch.object(
                native.subprocess, "Popen", side_effect=spawn
            ), patch.object(native, "_record_launcher_exit"
            ) as record:
                result = native._launch_native(
                    [], worker_bin="/opt/kin-agy-kernel", directory=str(root), backend="open_agy"
                )
            self.assertEqual(result, 0)
            argv, kwargs = calls[0]
            self.assertEqual(argv, ["/opt/kin-agy-kernel", "--gateway-worker", "--config", str(root / "kernel.json")])
            self.assertTrue(kwargs["start_new_session"])
            self.assertEqual(kwargs["env"]["SSH_CONNECTION"], "127.0.0.1 1 127.0.0.1 22")
            self.assertEqual(kwargs["env"]["AGY_CLI_DISABLE_AUTO_UPDATE"], "1")
            self.assertEqual(kwargs["env"]["KEEP"], "yes")
            for key in (
                "DBUS_SESSION_BUS_ADDRESS", "GEMINI_API_KEY", "GOOGLE_API_KEY",
                "GOOGLE_GEMINI_BASE_URL", "AGY_LLM_GATEWAY_URL", "AGY_ADC_AUTH",
                "GOOGLE_GENAI_USE_VERTEXAI", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                "ANTHROPIC_KEY", "OPENAI_TOKEN", "CLAUDE_KEY",
            ):
                self.assertNotIn(key, kwargs["env"])
            self.assertTrue(record.called)

    def test_open_agy_launcher_records_early_exit(self):
        with tempfile.TemporaryDirectory() as temp:
            worker = SimpleNamespace(pid=9, returncode=7, stderr=io.BytesIO(), poll=lambda: 7)
            with patch.object(native.os, "environ", {}), patch.object(
                native.subprocess, "Popen", return_value=worker
            ), patch.object(native, "_record_launcher_exit"
            ) as record:
                self.assertEqual(native._launch_native([], directory=temp, backend="open_agy"), 7)
            self.assertEqual(record.call_args.args[:3], (temp, "kin-agy-kernel", 7))

    def test_usage_probe_retries_legacy_command_when_usage_is_unknown(self):
        probe = host.UsageProbeHeadless.__new__(host.UsageProbeHeadless)
        probe._usage_json_command = True
        probe._usage_fallback_used = False
        probe._group_stopped = True
        probe.args = ("usage", "--json")
        probe._stdout_buf = bytearray()
        probe._stderr_buf = bytearray()
        probe._stderr_line_buf = bytearray()
        probe._snapshot = None
        probe._sandbox_argv = ["bwrap", "--clearenv"]
        probe._proc = SimpleNamespace(
            poll=lambda: 2,
            stdout=None,
            stderr=None,
        )
        probe.egress = SimpleNamespace(poll=lambda: None)
        probe._drain_stream = lambda *_args, **_kwargs: False
        probe._kill_proc = Mock()
        legacy_args = ("-p", "/usage", "--output-format", "json")
        started = SimpleNamespace(pid=12, stdout=None, stderr=None)
        calls = []

        def launch(argv, size):
            calls.append((argv, size, probe.args))
            probe._proc = started

        probe.launch_cli = launch
        with patch.object(host, "invocation_module", return_value=SimpleNamespace(USAGE_ARGS=legacy_args)):
            probe._stdout_buf.extend(b"")
            probe._stderr_buf.extend(b"unknown command usage")
            result = probe.poll()
        self.assertEqual(result["state"], "running")
        self.assertEqual(calls, [(["bwrap", "--clearenv"], (180, 40), legacy_args)])
        self.assertTrue(probe._usage_fallback_used)
        self.assertFalse(probe._usage_json_command)
        self.assertFalse(probe._group_stopped)


class OAuthReadbackTests(unittest.TestCase):
    def create_profile(self, root, token):
        profile = root / "profile"
        token_dir = profile / "home/.gemini/antigravity-cli"
        token_dir.mkdir(parents=True, mode=0o700)
        token_dir.chmod(0o700)
        token_path = token_dir / account.TOKEN_NAME
        token_path.write_text(json.dumps(token))
        token_path.chmod(0o600)
        return profile, token_path

    def test_refresh_write_readback_accepts_matching_token(self):
        with tempfile.TemporaryDirectory() as temp:
            old = {"token": {"access_token": "old-token"}, "email": "a@example.test"}
            new = {"token": {"access_token": "new-token"}, "email": "a@example.test"}
            profile, path = self.create_profile(Path(temp), old)
            self.assertTrue(account._write_token(profile, new, name=account.TOKEN_NAME))
            self.assertEqual(json.loads(path.read_text()), new)

    def test_refresh_write_readback_corruption_restores_backup(self):
        with tempfile.TemporaryDirectory() as temp:
            old = {"token": {"access_token": "old-token"}, "email": "a@example.test"}
            new = {"token": {"access_token": "new-token"}, "email": "a@example.test"}
            profile, path = self.create_profile(Path(temp), old)
            real_replace = account.os.replace
            replaced_once = False

            def corrupt_after_replace(src, dst, **kwargs):
                nonlocal replaced_once
                real_replace(src, dst, **kwargs)
                if not replaced_once:
                    replaced_once = True
                    fd = account.os.open(dst, account.os.O_WRONLY | account.os.O_TRUNC, dir_fd=kwargs["dst_dir_fd"])
                    with account.os.fdopen(fd, "wb") as stream:
                        stream.write(b'{"token":{"access_token":"corrupt"}}')

            with patch.object(account.os, "replace", side_effect=corrupt_after_replace):
                self.assertFalse(account._write_token(profile, new, name=account.TOKEN_NAME))
            self.assertEqual(json.loads(path.read_text()), old)

    def test_verified_open_agy_binary_caches_by_stat_and_invalidates_on_tamper(self):
        with tempfile.TemporaryDirectory() as temp:
            binary = Path(temp) / "agy"
            binary.write_bytes(b"#!/bin/sh\necho 1.6.0\n")
            binary.chmod(0o755)

            host._OPEN_AGY_BINARY_CACHE.clear()
            first = host._verified_open_agy_binary(binary)
            self.assertIsNotNone(first)

            # Second call on unchanged file must hit stat cache without re-reading the file.
            with patch.object(host.os, "fdopen", side_effect=AssertionError("should hit stat cache")):
                second = host._verified_open_agy_binary(binary)
            self.assertEqual(second, first)

            # Loose permissions immediately fail closed even though inode/size match.
            binary.chmod(0o775)
            self.assertIsNone(host._verified_open_agy_binary(binary))

            # Replacing with a symlink immediately fails closed.
            binary.unlink()
            other = Path(temp) / "real"
            other.write_bytes(b"#!/bin/sh\necho 1.6.0\n")
            other.chmod(0o755)
            binary.symlink_to(other)
            self.assertIsNone(host._verified_open_agy_binary(binary))

    def test_open_agy_aligns_computer_profile_to_linux_without_seed_drift(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as temp:
            root = Path(temp).resolve()
            state = root / "state"
            env_id = OpenAgyHostTests.ENV_ID
            env_dir = state / env_id
            env_dir.mkdir(parents=True, mode=0o711)
            seed_hex = "a" * 64
            (env_dir / "slot.seed").write_text(seed_hex + "\n", encoding="ascii")
            (env_dir / "slot.seed").chmod(0o600)
            expected = host.derive_open_agy_fingerprint(bytes.fromhex(seed_hex), env_id)

            instance = host.Host.__new__(host.Host)
            instance.kernel_backend = "open_agy"
            instance.directory = state
            instance._open_agy_fingerprints = {}
            env = {
                "id": env_id,
                "computer_profile": {
                    "schema_version": 1,
                    "platform": "windows",
                    "egress": {"bound_ip": "198.51.100.10", "geo": {"timezone": "Asia/Tokyo", "locale": "ja-JP"}},
                    "device": {
                        "hostname": "proart-b650-creator-696550",
                        "machine_id": "6" * 32,
                        "installation_id": "c43297b1-7c9d-4ced-92fe-d812d6e309a7",
                        "os_name": "Microsoft Windows 11 Pro",
                        "os_version": "23H2",
                        "os_build": "22631",
                    },
                },
            }
            real_open = os.open
            real_fstat = os.fstat
            seed_fds = set()

            def tracked_open(path, flags, *args, **kwargs):
                fd = real_open(path, flags, *args, **kwargs)
                if os.fspath(path).endswith("slot.seed") and (flags & os.O_RDONLY) == os.O_RDONLY:
                    seed_fds.add(fd)
                return fd

            def root_owned_fstat(fd):
                info = real_fstat(fd)
                if fd not in seed_fds:
                    return info
                seed_fds.remove(fd)
                return os.stat_result((
                    info.st_mode, info.st_ino, info.st_dev, info.st_nlink, 0,
                    info.st_gid, info.st_size, info.st_atime, info.st_mtime, info.st_ctime,
                ))

            with patch.object(host, "check_root_owned"), patch.object(host.os, "open", side_effect=tracked_open), patch.object(
                host.os, "fstat", side_effect=root_owned_fstat
            ), patch.object(host, "_set_fd_owner_mode"):
                changed = instance._align_open_agy_computer_profile(env, persist=True)
                self.assertTrue(changed)
                self.assertFalse(instance._align_open_agy_computer_profile(env, persist=True))

                cp = env["computer_profile"]
                self.assertEqual(cp["platform"], "linux")
                self.assertEqual(cp["device"]["hostname"], expected["hostname"])
                self.assertEqual(cp["device"]["machine_id"], expected["machine_id"])
                self.assertEqual(cp["device"]["installation_id"], expected["installation_id"])
                self.assertEqual(cp["device"]["clearcut_device_id"], expected["installation_id"])
                self.assertEqual(cp["device"]["platform"], "linux")
                self.assertNotIn("Windows", cp["device"]["os_name"])
                self.assertNotIn("os_build", cp["device"])
                self.assertEqual(cp["egress"]["bound_ip"], "198.51.100.10")

                # Persisted /etc/kin-computer files match canonical Linux identity.
                etc_dir = env_dir / "computer" / "system" / "etc"
                self.assertEqual((etc_dir / "hostname").read_text().strip(), expected["hostname"])
                self.assertEqual((etc_dir / "machine-id").read_text().strip(), expected["machine_id"])
                self.assertNotIn("Windows", (etc_dir / "os-release").read_text())

                # Rotating seed produces a genuinely new unified identity.
                rotated = instance.ensure_open_agy_identity(env, rotate_seed=True)
                self.assertNotEqual(rotated["installation_id"], expected["installation_id"])
                self.assertTrue(instance._align_open_agy_computer_profile(env, persist=True))
                self.assertEqual(env["computer_profile"]["device"]["installation_id"], rotated["installation_id"])

    def test_open_agy_bwrap_has_no_crag_brand_env_no_duplicates_and_scales_sessions_with_tier(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as temp:
            root = Path(temp).resolve()
            # Run with Pro account tier (max_concurrency=3, sticky_overflow=1 -> kernel_concurrency=4)
            state = root / "s"
            env_dir = state / OpenAgyHostTests.ENV_ID
            profile = "p" * 32
            (env_dir / profile / "home/.gemini/antigravity-cli").mkdir(parents=True, mode=0o700)
            kernel = OpenAgyHostTests.executable(root / "kernel")
            agy = OpenAgyHostTests.executable(root / "agy")
            native_dir = root / "n"
            egress = SimpleNamespace(poll=lambda: None)

            def allocate(uid, fallback, short):
                native_dir.mkdir(mode=0o700)
                return native_dir, True

            stub = SimpleNamespace(
                kernel_backend="open_agy", directory=state, payload_mode="open_agy",
                payload=root / "commercial-payload", open_agy_bin=kernel, agy_bin=agy,
                open_agy_agy_sha256=host._verified_open_agy_binary(agy), runtime_policy=None,
                crag_host_dir=None, spawn=lambda callback: callback(), gateway_gid=4242,
                uid_base=os.getuid(), egress_uid=os.getuid(),
                installed_agy_sha256=lambda: host._verified_open_agy_binary(agy),
                open_agy_fingerprint=lambda env, home, uid: dict(OpenAgyHostTests.IDENTITY),
                acquire_slot_network=lambda *a, **k: {"lock": None, "egress": egress},
                release_slot_network=lambda *a: None,
                _allocate_native_dir=allocate,
            )
            environment = {
                "id": OpenAgyHostTests.ENV_ID, "slot": 0, "profile": profile, "proxy_id": "px",
                "account": {"email": "pro@example.test", "plan_id": "g1-pro-tier", "plan": "Google AI Pro"},
            }
            native_impl = SimpleNamespace(
                ELIGIBILITY_LOG_FILE="x", read_launcher_exit_detail=native.read_launcher_exit_detail,
                NativeFailure=native.NativeFailure, NativeInvocation=Mock(),
                query_free_vt=Mock(side_effect=AssertionError("open_agy must never use openvt")),
            )
            popen = Mock(return_value=SimpleNamespace(pid=42, stdin=io.BytesIO(), poll=lambda: None))
            with patch.object(host, "native_module", return_value=native_impl), patch.object(
                host.os, "chown"
            ), patch.object(host, "_set_fd_owner_mode"), patch.object(
                host, "resolve_bwrap_argv0", return_value="/usr/local/lib/vm2api-gemini/exec/bwrap"
            ), patch.object(host, "_sandbox_tmpfs_args", return_value=["--tmpfs", "/tmp"]), patch.object(
                host.subprocess, "Popen", popen
            ):
                session = host.NativeAgy(
                    stub, environment, "socks5h://192.0.2.1:1080", (("secret-token",), b""),
                    "gemini-4-neon", None,
                )
            argv = popen.call_args.args[0]
            self.assertNotIn("CRAGGEMINI_BWRAP_BIN", argv)
            self.assertEqual(argv.count("SSH_CONNECTION"), 1)
            self.assertEqual(argv.count("DBUS_SESSION_BUS_ADDRESS"), 1)
            cfg = json.loads((native_dir / "kernel.json").read_text())
            self.assertEqual(cfg["accounts"][0]["max_concurrency"], 4)
            self.assertGreaterEqual(cfg["max_live_acp_sessions_per_account"], 4)
            self.assertIsNotNone(session)

    def test_host_oauth_menu_matches_agy_1_6_0_continue_with_google(self):
        self.assertIn("> 1. Continue with Google", host.OAUTH_MENUS)
        self.assertIn("> 1. Google OAuth", host.OAUTH_MENUS)
        term = host.Terminal.__new__(host.Terminal)
        term.login = True
        term._oauth_menu_selected = False
        term._plain_tail = ""
        term.input = b""
        term.flush_input = Mock()
        term._maybe_select_oauth_menu(b"\x1b[32m> 1. Continue with Google\x1b[0m\r\n")
        self.assertTrue(term._oauth_menu_selected)
        self.assertEqual(term.input, b"\r")


if __name__ == "__main__":
    unittest.main()

