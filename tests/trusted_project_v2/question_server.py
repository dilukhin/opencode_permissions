"""Private question fixture transport, including the native DELETE form route."""

import base64
from contextlib import contextmanager
import json
import re
import secrets
import subprocess
import time
from urllib.request import build_opener, ProxyHandler, Request


@contextmanager
def form_server(binary, cwd, env):
    """Use the downstream fixture's loopback/stdio convention for form cancellation."""
    password = secrets.token_urlsafe(32)
    auth = base64.b64encode(("opencode:" + password).encode()).decode()
    opener = build_opener(ProxyHandler({}))
    startup = cwd.parent / "form-server-startup.log"
    with startup.open("wb") as output:
        proc = subprocess.Popen(
            [str(binary), "serve", "--stdio", "--hostname", "127.0.0.1", "--port", "0"],
            cwd=cwd, env={**env, "OPENCODE_PASSWORD": password}, stdin=subprocess.PIPE,
            stdout=output, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f"OpenCode exited during startup ({proc.returncode})")
                with startup.open("rb") as reader:
                    match = re.search(rb'"url"\s*:\s*"(http://127\.0\.0\.1:[0-9]+)"', reader.read(65536))
                if match:
                    break
                time.sleep(0.1)
            else:
                raise TimeoutError("OpenCode did not publish its local address")
            base = match.group(1).decode()

            def api(path, body=None, *, method=None):
                request = Request(base + path, method=method,
                                  data=None if body is None else json.dumps(body).encode(),
                                  headers={"Authorization": "Basic " + auth, "Content-Type": "application/json"})
                with opener.open(request, timeout=30) as reply:
                    data = reply.read()
                return json.loads(data) if data else None

            yield api
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
