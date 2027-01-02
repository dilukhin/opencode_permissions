"""Observe the native TUI in a disposable Linux tmux server. No terminal input."""
from base64 import b64encode
from contextlib import contextmanager, ExitStack
from http.client import HTTPConnection
import json
import re
import secrets
import subprocess
import sys
import time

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

    def observe(phase, *, panel):
        deadline = time.monotonic() + (8 if phase == "barrier" else 20)
        frame = None
        while time.monotonic() < deadline:
            frame = indicators(tmux("capture-pane", "-p", "-t", "probe:0.0"))
            if matches(frame, panel):
                print(json.dumps({"screen": phase, **frame}), flush=True)
                return
            if phase == "barrier" and any(frame[label] for label in LABELS):
                break
            time.sleep(0.1)
        raise AssertionError(f"unexpected screen at {phase}: {frame}")

    try:
        tmux("new-session", "-d", "-x", "160", "-y", "48", "-s", "probe",
             str(binary), "--server", base, "--session", session)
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
                        raise RuntimeError(f"unexpected fixture status: {response.status}")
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
