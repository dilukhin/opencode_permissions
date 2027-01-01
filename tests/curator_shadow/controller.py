"""OP95-WIN-01. Only this fixture owns the API. No observer runs with a live server."""
import secrets
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "downstream" / "tests"))
from run_opencode_v2_permissions import isolated_env, private_server, wait_for_agent

QUESTIONS = [{"header": h, "question": h + "?", "options": [
    {"label": value, "description": value} for value in options
]} for h, options in (("Report", ("Brief", "Full")), ("System", ("Windows", "Linux")),
                      ("Priority", ("Forms", "Rules")))]
ANSWERS = {"q0": "Brief", "q1": "Linux", "q2": "Rules"}
ARGS = {"read": {"path": "sample.txt"}, "question": {"questions": QUESTIONS}}
RULES = {"*": "ask", "question": "ask", "read": {"sample.txt": "allow", "*.env": "deny"},
         "bash": {"git reset --hard*": "deny"}}


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


@contextmanager
def model(tool):
    calls, references = [], []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            if self.path != "/v1/chat/completions":
                self.send_error(404)
                return
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            results = [m for m in body["messages"] if m["role"] == "tool"]
            i = len(calls)
            if (tool not in ARGS or i >= 4 or len(results) != i % 2
                    or (results and results[0]["tool_call_id"] != f"call_{i-1}")):
                calls.append("invalid")
                self.send_error(400)
                return
            if results:
                content = json.dumps(results[0].get("content", ""))
                wanted = [references[i//2]] if tool == "read" else list(ANSWERS.values())
                if not all(word in content for word in wanted):
                    calls.append("wrong_result")
                    self.send_error(400)
                    return
                delta, reason = {"content": "Fixture complete."}, "stop"
            else:
                delta = {"tool_calls": [{"index": 0, "id": f"call_{i}", "type": "function",
                                         "function": {"name": tool, "arguments": json.dumps(ARGS[tool])}}]}
                reason = "tool_calls"
            calls.append(reason)
            chunks = ({"id": f"fixture-{i}", "object": "chat.completion.chunk", "created": 1,
                       "model": "fixture", "choices": [{"index": 0, "delta": part, "finish_reason": finish}]}
                      for part, finish in [({"role": "assistant"}, None), (delta, None), ({}, reason)])
            data = ("".join(f"data: {json.dumps(chunk)}\n\n" for chunk in chunks) + "data: [DONE]\n\n").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield {"fixture": {
                "npm": "@ai-sdk/openai-compatible", "name": "OP95",
                "options": {"baseURL": f"http://127.0.0.1:{server.server_port}/v1", "apiKey": "fixture"},
                "models": {"fixture": {"name": "Fixture", "limit": {"context": 32000, "output": 2000}}},
            }}, calls, references
        finally:
            server.shutdown()
            thread.join()


def check_form(form, session, source):
    require(form["sessionID"] == session and form["title"] == "Questions"
            and form["metadata"] == {"kind": "question", "tool": source}, "form binding")
    actual = [(f["key"], f["type"], f["title"], f["description"], [o["value"] for o in f["options"]])
              for f in form["fields"]]
    require(actual == [(f"q{i}", "string", q["header"], q["question"], [o["label"] for o in q["options"]])
                       for i, q in enumerate(QUESTIONS)], "form contents")


def session_task(api, project, tool, marker, seen, record):
    session = api("/api/session", {"agent": "build", "model": {"providerID": "fixture", "id": "fixture"},
                                   "location": {"directory": str(project)}, "title": "OP95"})["data"]["id"]
    require(session and session not in seen, "duplicate session")
    seen.add(session)
    route = f"/api/session/{session}"
    saved = "/api/permission/saved?" + urlencode({"location[directory]": str(project)})

    def empty():
        for path in (saved, route + "/permission", route + "/form"):
            require(api(path)["data"] == [], "pending or saved state")

    empty()
    if tool == "deny":
        row = api(route + "/permission", {"action": "read", "agent": "build",
                                          "resources": ["protected.env"]})["data"]
        require(row["effect"] == "deny", "decision only")
        empty()
        record("deny", None, session, {})
        return ("deny", None, 0, 0)

    api(route + "/prompt", {"text": "Run the fixture task."})
    start = time.monotonic()
    asked = answered = None
    while time.monotonic() - start < 45:
        pending = api(route + "/permission")["data"]
        forms = api(route + "/form")["data"]
        messages = api(route + "/message?order=asc")["data"]
        parts = [(m["id"], p) for m in messages if m["type"] == "assistant" for p in m["content"]]
        tools = [(mid, p) for mid, p in parts if p["type"] == "tool"]
        idle = [m for m in messages if m["type"] == "idle"]
        require(len(tools) <= 1 and len(idle) <= 1, "extra tool or execution")
        if pending or forms or idle:
            require(len(tools) == 1, "no unique tool")
            mid, part = tools[0]
            source = {"messageID": mid, "id": part["id"]}
            state = part["state"]
            require(mid and part["id"] and part["name"] == tool and state["input"] == ARGS[tool],
                    "wrong tool or input")
        if pending or forms:
            require(tool == "question" and not idle and len(pending) + len(forms) == 1, "unexpected interaction")
            item = (pending or forms)[0]
            kind = "permission" if pending else "form"
            key = (kind, item["id"])
            require(item["id"] and key not in seen, "duplicate request")
            seen.add(key)
            if pending:
                require(asked is None and item["sessionID"] == session and item["action"] == "question"
                        and item["resources"] == ["*"] and not item.get("save")
                        and item["source"] == {"type": "tool", **source}, "permission binding")
                asked = source
                body = {"decision": "once"}
            else:
                require(source == asked and answered is None, "form out of order")
                check_form(item, session, source)
                answered = source
                body = {"answer": ANSWERS}
            record("open", key, session, source)
            api(f"{route}/{kind}/{item['id']}/reply", body)
            require(not any(row["id"] == item["id"] for row in api(f"{route}/{kind}")["data"]),
                    "request still pending after reply")
            record("closed", key, session, source)
        if idle:
            require(idle[0]["outcome"] == "succeeded" and state["status"] == "completed", "task failed")
            require(any(m != mid and p["type"] == "text" and p["text"] == "Fixture complete."
                        for m, p in parts), "missing continuation")
            if tool == "read":
                require(any(marker in p.get("text", "") for p in state["content"]), "wrong read")
            else:
                require(source == answered == asked and state["metadata"]["answers"] ==
                        [[value] for value in ANSWERS.values()], "wrong form answers")
            empty()
            record("done", None, session, source)
            return ("verified", 1, int(asked is not None), int(answered is not None))
        time.sleep(0.1)
    raise TimeoutError("no terminal evidence")


def run(version, binary, attempt):
    controls, recordings = {}, []
    aliases, expected, markers = {}, [], {}
    for index, variant in enumerate("ABBA"):
        for tool in ("read", "question", "deny"):
            with tempfile.TemporaryDirectory(prefix="op95-") as tmp, model(tool) as (provider, calls, references):
                root = Path(tmp).resolve()
                project = root / "project"
                project.mkdir()
                env = isolated_env(root / "home")
                env["OPENCODE_DISABLE_AUTOUPDATE"] = "1"
                conf = Path(env["XDG_CONFIG_HOME"]) / "opencode" / "opencode.json"
                conf.parent.mkdir(parents=True, exist_ok=True)
                config = json.dumps({"permission": RULES, "provider": provider})
                conf.write_text(config, encoding="utf-8")
                cli = subprocess.check_output([binary, "--version"], env=env, cwd=project, text=True, timeout=20)
                require(cli.strip().removeprefix("opencode ").removeprefix("v") == version, "binary version")
                sample = project / "sample.txt"
                seen = set()
                print(f"OP95 start {version} {index} {variant} {tool}", flush=True)
                with private_server(binary, project, env) as api:
                    wait_for_agent(api, project, "legacy")
                    for phase in ("first", "repeat"):
                        pair = (index // 2, tool, phase)
                        marker = markers.setdefault(pair, secrets.token_hex(12))
                        references.append(marker)
                        sample.write_bytes(marker.encode())
                        rows = []

                        def record(event, key, session, source):
                            if variant == "B":
                                kind = key[0] if key else "task"
                                def alias(group, value):
                                    return aliases.setdefault((index, tool, group, value), len(aliases) + 1)
                                rows.append((len(rows)+1, event, kind, alias(kind, key), alias("session", session),
                                             alias("message", source.get("messageID")) if source else 0,
                                             alias("part", source.get("id")) if source else 0))

                        start = time.monotonic()
                        result = session_task(api, project, tool, marker, seen, record)
                        require(calls == ([] if tool == "deny" else
                                          ["tool_calls", "stop"] * (1 if phase == "first" else 2)), "model rounds")
                        require(controls.setdefault(pair, result) == result, "different outcomes")
                        if variant == "B":
                            recordings.append((pair, tuple(rows)))
                            expected.append(1 + 2 * (result[2] + result[3]))
                        require(sample.read_bytes() == marker.encode(), "sample changed")
                        print(json.dumps(dict(operation_id="OP95-WIN-01", attempt_id=attempt,
                                              case_id=f"{version}/{index}/{tool}/{phase}",
                                              version=version, run=index, variant=variant, case=tool, phase=phase,
                                              expected="deny" if tool == "deny" else "verified",
                                              verdict="PASS", observer_replies=0,
                                              outcome=result[0], completed_calls=result[1], once=result[2],
                                              forms=result[3], ms=round(1000*(time.monotonic()-start)),
                                              ui=None, saved=0)), flush=True)
                require(conf.read_text(encoding="utf-8") == config and sample.read_bytes() == marker.encode(),
                        "fixture changed")
    require(len(controls) == len(recordings) == 12, "incomplete comparison")
    return recordings, expected


if __name__ == "__main__":
    require(__debug__ and sys.argv[1] in ("2.4.6", "2.7.0"), "unsupported configuration")
    attempt = sys.argv[3]
    require(len(attempt.split(".")) == 2 and all(x.isdecimal() for x in attempt.split(".")), "run identity")
    traces, expected = run(sys.argv[1], Path(sys.argv[2]).resolve(strict=True), attempt)
    sys.path.insert(0, str(HERE))
    from verify import synthetic, verify_live
    print(json.dumps({"operation": "OP95-WIN-01", "attempt_id": attempt, "version": sys.argv[1], "results": 24, "pairs": 12,
                      "settled": verify_live(traces, expected), "synthetic": synthetic(), "ui": None,
                      "cost_live_model": None, "verdict": "PASS"}))
