import base64
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import stat
import sys
import termios
import time
import tty


OPEN_AGY_CLI_SETTINGS = {
    "toolPermission": "strict",
    "useG1Credits": False,
    "verbosity": "high",
    "permissions": {
        "deny": ["read_file(*)", "write_file(*)", "command(*)", "read_url(*)", "execute_url(*)"],
    },
}
TOKEN = "antigravity-oauth-token"
UNIFIED = TOKEN + "-unified"
KEYRING_PREFIXES = ("go-keyring-base64:", "go-keyring-encoded:")
ANSI_CONTROL = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|\x9c)|\x1b[@-Z\\-_]"
)
OAUTH_MENU_PATTERNS = (
    re.compile(r">\s*1\.\s*(?:Continue\s+with\s+Google|Google\s+OAuth)", re.I),
    re.compile(r"1\.\s*(?:Continue\s+with\s+Google|Google\s+OAuth)", re.I),
)


def decode_credential(raw):
    text = raw.decode("utf-8").strip()
    for prefix in KEYRING_PREFIXES:
        if text.startswith(prefix):
            encoded = text[len(prefix):].strip()
            padded = encoded + ("=" * ((4 - len(encoded) % 4) % 4))
            decoded = None
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    decoded = decoder(padded.encode("ascii"))
                    break
                except (ValueError, UnicodeEncodeError):
                    continue
            if decoded is None:
                raise ValueError("invalid keyring base64 credential")
            return json.loads(decoded.decode("utf-8"))
    return json.loads(text)


def credentials(app):
    if os.path.lexists(app / (UNIFIED + "-session")) or not os.path.lexists(app / TOKEN):
        path = app / UNIFIED
    else:
        path = app / TOKEN
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                return None
            raw = stream.read(65537)
        if len(raw) > 65536:
            return None
        doc = decode_credential(raw)
        # agy nests the OAuth token: {"token": {"access_token": ...}, "auth_method": ...}.
        token = doc.get("token", doc) if isinstance(doc, dict) else None
        if not isinstance(token, dict) or not any(
            isinstance(token.get(key), str) and token[key].strip()
            for key in ("access_token", "refresh_token")
        ):
            return None
        return {"provider": "gemini", "unified": path.name == UNIFIED, "token_json": doc}, (
            path.name, info.st_ino, info.st_mtime_ns, raw
        )
    except (OSError, ValueError):
        return None


def write_private(path, content):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(content)


def write_all(fd, data):
    while data:
        data = data[os.write(fd, data):]


def stop_child(pid):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pid, sig)
        except (ProcessLookupError, PermissionError):
            # Some PTY implementations restrict signals to the child's session group.
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            try:
                if os.waitpid(pid, os.WNOHANG)[0]:
                    return
            except ChildProcessError:
                return
            time.sleep(0.025)
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass


def menu_prompt_visible(plain_tail):
    return any(pattern.search(plain_tail) for pattern in OAUTH_MENU_PATTERNS)


def login(home, app, installation_id, agy):
    os.umask(0o077)
    home.mkdir(mode=0o700)
    app.mkdir(mode=0o700, parents=True)
    for name in (".config", ".cache"):
        (home / name).mkdir(mode=0o700)
    write_private(app / "settings.json", json.dumps(OPEN_AGY_CLI_SETTINGS))
    if installation_id:
        write_private(app / "installation_id", installation_id)

    settings = None
    try:
        if os.isatty(0):
            settings = termios.tcgetattr(0)
    except (OSError, termios.error):
        settings = None

    pid, master = pty.fork()
    if pid == 0:
        env = os.environ.copy()
        env.pop("DBUS_SESSION_BUS_ADDRESS", None)
        env.update({
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "XDG_CACHE_HOME": str(home / ".cache"),
            "SSH_TTY": "/dev/tty",
            "SSH_CONNECTION": "127.0.0.1 1 127.0.0.1 22",
            "AGY_CLI_DISABLE_AUTO_UPDATE": "true",
            "TERM": "xterm-256color",
        })
        try:
            os.chdir(home)
            os.execve(agy, [agy, "--mode", "plan"], env)
        except OSError as error:
            os.write(2, (str(error) + "\r\n").encode())
            os._exit(127)

    def resize(*_):
        try:
            size = fcntl.ioctl(0, termios.TIOCGWINSZ, bytes(8))
            fcntl.ioctl(master, termios.TIOCSWINSZ, size)
        except (OSError, termios.error):
            pass

    plain_tail = ""
    selected = False
    last = None
    settled_at = None
    watched = [0, master]
    input_ended = False
    child_ended_at = None
    try:
        if settings is not None:
            try:
                tty.setraw(0)
            except (OSError, termios.error):
                pass
        signal.signal(signal.SIGWINCH, resize)
        resize()
        while True:
            for fd in select.select(watched, [], [], 0.1)[0]:
                try:
                    data = os.read(fd, 16384)
                except OSError as error:
                    if fd != master or error.errno != errno.EIO:
                        raise
                    data = b""
                if not data:
                    watched.remove(fd)
                    if fd == 0:
                        input_ended = True
                    else:
                        child_ended_at = time.monotonic()
                elif fd == 0:
                    if master in watched:
                        write_all(master, data)
                else:
                    write_all(1, data)
                    if not selected:
                        text = ANSI_CONTROL.sub("", data.decode("utf-8", errors="ignore"))
                        plain_tail = (plain_tail + text)[-2048:]
                        if menu_prompt_visible(plain_tail):
                            write_all(master, b"\r")
                            selected = True
            now = time.monotonic()
            found = credentials(app)
            current = found[1] if found else None
            if current != last:
                last = current
                settled_at = now + 1.5
            if found and (now >= settled_at or (app / "cache/default_project_id.txt").is_file()):
                return 0
            if input_ended or (child_ended_at is not None and now - child_ended_at >= 2.0):
                return 1
    except (OSError, termios.error):
        return 1
    finally:
        try:
            if settings is not None:
                try:
                    termios.tcsetattr(0, termios.TCSANOW, settings)
                except (OSError, termios.error):
                    pass
        finally:
            try:
                os.close(master)
            except OSError:
                pass
            stop_child(pid)


home = Path(sys.argv[2])
app = home / ".gemini/antigravity-cli"
if sys.argv[1] == "read":
    found = credentials(app)
    if not found:
        sys.exit(1)
    print(json.dumps(found[0]))
else:
    sys.exit(login(home, app, sys.argv[3], sys.argv[4]))
