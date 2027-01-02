"""Observe the evaluation boundary in a disposable private server, no user terminal."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "downstream" / "tests"))
import opencode_v2_fixture_task as fixture
from run_opencode_v2_permissions import isolated_env, private_server, wait_for_agent
sys.path.insert(0, str(HERE))
from terminal_fixture import PROMPT, replay_reject, terminal_server


def check(value, reason):
    if not value:
        raise AssertionError(reason)


def until(fn):
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(0.05)
    raise TimeoutError("fixture did not reach expected state")


def exercise(api, root, project, attach=None):
    wait_for_agent(api, project, "legacy")
    saved = "/api/permission/saved?" + urlencode({"location[directory]": str(project)})

    def trace():
        path = root / "trace"
        return path.read_text().splitlines() if path.exists() else []

    until(lambda: trace() == ["ready"])
    session = api("/api/session", {"agent": "build", "model": {"providerID": "fixture", "id": "fixture"},
                                   "location": {"directory": str(project)}, "title": "UI fixture"})["data"]["id"]
    route = f"/api/session/{session}"
    permissions = route + "/permission"

    def pending():
        return api(permissions)["data"]

    def reject(item):
        check(item["sessionID"] == session and item["action"] == "read"
              and item["resources"] == ["sample.txt"] and item["id"], "wrong pending request")
        api(f"{permissions}/{item['id']}/reply", {"decision": "reject"})
        check(pending() == [], "still pending")

    def messages():
        return api(route + "/message?order=asc")["data"]

    baseline = ["ready", "probe-ask", "probe-ask"]
    try:
        check(not pending() and not api(saved)["data"], "initial state")
        # No model or tool runs for these three requests.
        denied = api(permissions, {"agent": "build", "action": "read", "resources": ["protected.env"]})["data"]
        check(denied["effect"] == "deny" and not pending() and trace() == ["ready"], "deny ordering")
        seen = set()
        for _ in range(2):
            row = api(permissions, {"agent": "build", "action": "read", "resources": ["sample.txt"]})["data"]
            item, = pending()
            check(row["effect"] == "ask" and row["id"] == item["id"] and item["id"] not in seen,
                  "missing or repeated synthetic ask")
            seen.add(item["id"])
            reject(item)
        previous = item["id"]
        check(trace() == baseline and not any(p["type"] == "tool" for m in messages()
                                                if m["type"] == "assistant" for p in m["content"]),
              "evaluation count or premature execution")

        # A controlled model requests one read. Keep the evaluation hook open while
        # a second API request checks the actual list of pending permissions.
        observe = attach(session) if attach else None
        api(route + "/prompt", {"text": PROMPT})
        until(lambda: "evaluating" in trace())
        inside = baseline + ["read-call", "evaluating"]
        check(trace() == inside and pending() == [] and trace() == inside, "already pending")
        if observe:
            observe("barrier", panel=False)
            check(not pending() and trace() == inside, "barrier lost during snapshot")
        (root / "release").touch(exist_ok=False)
        item, = until(pending)
        check(trace() == inside + ["returned-ask"] and item["id"] not in seen, "missing barrier exit")
        (mid, part), = [(m["id"], p) for m in messages() if m["type"] == "assistant"
                        for p in m["content"] if p["type"] == "tool"]
        check(part["name"] == "read" and part["state"]["input"] == {"path": "sample.txt"} and
              item["source"] == {"type": "tool", "messageID": mid, "id": part["id"]}, "wrong source")
        if observe:
            observe("pending", panel=True)
            check(pending() == [item], "request changed during snapshot")
        # A late reply to the previous standalone check of this same resource.
        replay_reject(api, permissions, previous, [item])
        if observe:
            observe("after-stale", panel=True)
        check(pending() == [item], "request changed after stale reply")
        reject(item)
        until(lambda: any(m["type"] == "idle" for m in messages()))
        parts = [p for m in messages() if m["type"] == "assistant" for p in m["content"] if p["type"] == "tool"]
        check(len(parts) == 1 and parts[0]["id"] == part["id"] and
              parts[0]["state"]["status"] == "error", "missing tool error after reject")
        error = parts[0]["state"]["error"]
        check(error["type"] == "aborted" and error["message"] == "The user declined this tool call",
              "unexpected error instead of the native rejection")
        if observe:
            observe("rejected", panel=False)
        replay_reject(api, permissions, item["id"], [])
        check([p for m in messages() if m["type"] == "assistant"
               for p in m["content"] if p["type"] == "tool"] == parts, "replay changed tool result")
        check(trace() == inside + ["returned-ask"], "extra tool or check after rejection")
        check(not api(saved)["data"] and not pending() and not api(route + "/form")["data"], "residual state")
    finally:
        print(json.dumps({"events": trace()}), flush=True)


def run(version, binary, *, terminal=False):
    check(version in ("2.4.6", "2.7.0"), "unexpected version")
    with tempfile.TemporaryDirectory() as temp, patch.object(fixture, "CALLS", [("read", {"path": "sample.txt"})]), \
            fixture.local_model() as provider:
        root = Path(temp).resolve()
        project, plugin = root / "project", root / "plugin"
        project.mkdir()
        plugin.mkdir()
        sample = project / "sample.txt"
        sample.write_bytes(b"fixture")
        env = isolated_env(root / "home")
        actual = subprocess.check_output([binary, "--version"], env=env, cwd=project, text=True, timeout=20)
        check(actual.strip().removeprefix("opencode ").removeprefix("v") == version, "binary version")
        shutil.copyfile(HERE / "probe.mjs", plugin / "probe.mjs")
        manifest = {"name": "curator-ui-fixture", "private": True, "type": "module",
                    "exports": {".": "./probe.mjs", "./server": "./probe.mjs"}}
        (plugin / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
        env["OPENCODE_CONFIG_CONTENT"] = json.dumps({"plugins": [{"package": str(plugin),
            "options": {"directory": str(root), "version": version}}]})
        config = Path(env["XDG_CONFIG_HOME"]) / "opencode" / "opencode.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        rules = {"*": "ask", "read": {"*": "ask", "protected.env": "deny"},
                 "bash": {"git reset --hard*": "deny"}}
        original = json.dumps({"provider": provider, "permission": rules})
        config.write_text(original, encoding="utf-8")
        if terminal:
            with terminal_server(binary, project, env) as (api, attach):
                exercise(api, root, project, attach)
        else:
            with private_server(binary, project, env) as api:
                exercise(api, root, project)
        check(sample.read_bytes() == b"fixture" and config.read_text(encoding="utf-8") == original, "fixture changed")
    print(json.dumps({"version": version, "api_checks": 2, "hard_deny": 1, "pending_at_barrier": 0,
                      "pending_after": 1, "rejects": 3, "grants": 0, "auto_reply": False,
                      "stale_rejects": 2, "clients": 2 if terminal else 0, "pty_snapshots": 8 if terminal else 0}))


if __name__ == "__main__":
    check(sys.argv[3:] in ([], ["--terminal"]), "unknown fixture arguments")
    run(sys.argv[1], Path(sys.argv[2]).resolve(strict=True), terminal=bool(sys.argv[3:]))
