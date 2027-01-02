"""Observe the native TUI in a disposable Linux tmux server. No terminal input."""
from base64 import b64encode
from contextlib import contextmanager, ExitStack
from http.client import HTTPConnection
from io import BytesIO
import json
import re
import secrets
import subprocess
import sys
import time
from urllib.error import HTTPError

PROMPT = "Read the sample."
LABELS = ("Permission required", "Allow once", "Reject", "Always allow")


def indicators(screen):
    # Only the current pane, never scrollback or the raw terminal stream.
    return {"prompt": PROMPT in screen, "sample": "sample.txt" in screen,
            **{label: len(re.findall(r"\b" + label + r"\b", screen)) for label in LABELS}}


def matches(frame, panel):
    if not frame["prompt"]:
        return False
    if not panel:
        return not any(frame[label] for label in LABELS)
    return frame["sample"] and all(frame[key] == 1 for key in LABELS)


def replay_reject(api, permissions, previous, expected):
    """Only on the isolated fixture. A missing request must not consume its successor."""
    if any(item["id"] == previous for item in expected) or api(permissions)["data"] != expected:
        raise AssertionError("not a stale request")
    try:
        api(f"{permissions}/{previous}/reply", {"decision": "reject"})
    except HTTPError as exc:
        with exc:
            status = exc.code
            payload = exc.read(8193)
    else:
        raise AssertionError("stale reply returned success")
    if status != 404 or api(permissions)["data"] != expected:
        raise AssertionError(f"unexpected stale reply or changed pending set (HTTP {status})")
    if len(payload) > 8192:
        raise AssertionError("unexpected error size")
    error = json.loads(payload)
    if error.get("_tag") != "PermissionNotFoundError" or error.get("requestID") != previous:
        raise AssertionError("wrong missing permission")
    print(json.dumps({"stale_http": status, "pending_unchanged": len(expected)}), flush=True)


@contextmanager
def pane(binary, project, env, base, session):
    socket = project.parent / "ui.sock"
    if socket.exists() or socket.is_symlink():
        raise RuntimeError("expected a fresh terminal socket")

    def tmux(*args):
        return subprocess.run(
            ["tmux", "-S", str(socket), "-f", "/dev/null", *args],
            cwd=project, env={**env, "TERM": "xterm-256color"},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            check=True, timeout=5,
        ).stdout.decode("utf-8", errors="replace")

    clients = ("first", "second")

    def identities():
        rows = [tmux("display-message", "-p", "-t", name + ":0.0",
                     "#{pane_pid} #{pane_tty}").split() for name in clients]
        if (any(len(row) != 2 or not row[0].isdigit() or not row[1].startswith("/dev/pts/") for row in rows)
                or rows[0][0] == rows[1][0] or rows[0][1] == rows[1][1]):
            raise AssertionError("two different terminal processes required")
        return rows

    def observe(phase, *, panel):
        deadline = time.monotonic() + (8 if phase == "barrier" else 20)
        frames = {}
        while time.monotonic() < deadline:
            frames = {name: indicators(tmux("capture-pane", "-p", "-t", name + ":0.0"))
                      for name in clients}
            if all(matches(frame, panel) for frame in frames.values()):
                if identities() != original:
                    raise AssertionError("terminal process changed")
                print(json.dumps({"screen": phase, "clients": frames}), flush=True)
                return
            if phase == "barrier" and any(frame[label] for frame in frames.values() for label in LABELS):
                break
            time.sleep(0.1)
        raise AssertionError(f"unexpected screen at {phase}: {frames}")

    try:
        for name in clients:
            tmux("new-session", "-d", "-x", "160", "-y", "48", "-s", name,
                 str(binary), "--server", base, "--session", session)
        original = identities()
        yield observe
    finally:
        # Even a client timeout during startup may leave the private server alive.
        failure = sys.exception()
        try:
            if socket.exists():
                tmux("kill-server")
        except (OSError, subprocess.SubprocessError):
            if failure is None:
                raise
            failure.add_note("Private tmux cleanup failed")


@contextmanager
def terminal_server(binary, project, env):
    """The API-only downstream fixture does not export its endpoint or TUI credentials."""
    password = secrets.token_urlsafe(32)
    private = {**env, "OPENCODE_PASSWORD": password}
    authorization = "Basic " + b64encode(("opencode:" + password).encode()).decode()
    startup = project.parent / "startup"
    with startup.open("xb") as output:
        server = subprocess.Popen(
            [binary, "serve", "--stdio", "--hostname", "127.0.0.1", "--port", "0"],
            cwd=project, env=private, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 90
            while server.poll() is None and time.monotonic() < deadline:
                with startup.open("rb") as reader:
                    address = re.search(rb'"url"\s*:\s*"(http://127\.0\.0\.1:([0-9]+))"', reader.read(65536))
                if address:
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("private server did not start")

            def api(path, body=None):
                connection = HTTPConnection("127.0.0.1", int(address[2]), timeout=30)
                try:
                    connection.request("GET" if body is None else "POST", path,
                                       None if body is None else json.dumps(body),
                                       {"Authorization": authorization, "Content-Type": "application/json"})
                    response = connection.getresponse()
                    if not 200 <= response.status < 300:
                        raise HTTPError(path, response.status, "fixture status", None, BytesIO(response.read(8193)))
                    payload = response.read()
                    return json.loads(payload) if payload else None
                finally:
                    connection.close()

            with ExitStack() as stack:
                def attach(session):
                    return stack.enter_context(pane(binary, project, private, address[1].decode(), session))

                yield api, attach
        finally:
            server.stdin.close()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
