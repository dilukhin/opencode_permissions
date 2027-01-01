"""Observe real question calls and their permissions in disposable OpenCode profiles."""

import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlencode

if not __debug__:
    raise RuntimeError("The question fixture requires assertions")

from runtime import LEGACY, isolated_env, private_server
from run_opencode_v2_permissions import wait_for_agent

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.permission_observation import TrialKey, TrialObservation, compare_trials


VERSION = "2.4.6"
DONE = "Fixture verified three answers."
UNAVAILABLE = "Question tool unavailable."
QUESTIONS = [
    {"header": header, "question": prompt, "options": [
        {"label": label, "description": label} for label in labels
    ]}
    for header, prompt, labels in [
        ("Вид отчёта", "Какой вид отчёта?", ("Краткий", "Подробный")),
        ("Платформа", "Какая платформа?", ("Windows", "Linux")),
        ("Приоритет", "Какой приоритет?", ("Разрешения", "Вопросы")),
    ]
]
ANSWERS = {"q0": "Краткий", "q1": "Linux", "q2": "Вопросы"}
SELECTIONS = (0, 1, 1)


def question_source(call):
    message_id, part = call
    return {"messageID": message_id, "id": part["id"]}


def tool_calls(messages):
    return [
        (message["id"], part)
        for message in messages if message["type"] == "assistant"
        for part in message["content"] if part["type"] == "tool"
    ]


def terminal(messages):
    idle = [message for message in messages if message["type"] == "idle"]
    assert len(idle) <= 1, "Unexpected extra execution"
    return idle[0] if idle else None


@contextmanager
def question_model(batches, answers, *, cancellation_message=None, allow_hidden=False):
    """Same streaming Chat Completions protocol as the downstream fixture."""
    rounds = []
    expected = [
        ", ".join(f'"{question["question"]}"="{answer.get(f"q{i}", "Unanswered")}"'
                  for i, question in enumerate(batch))
        for batch, answer in zip(batches, answers, strict=True)
    ]
    if cancellation_message is not None:
        assert len(batches) == 1
        expected = [cancellation_message]

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            if self.path != "/v1/chat/completions":
                self.send_error(404)
                return
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            results = [message for message in request["messages"] if message["role"] == "tool"]
            names = {tool["function"]["name"] for tool in request.get("tools", [])}
            index = len(rounds)
            if (index > len(batches) or len(results) != index
                    or any(result.get("tool_call_id") != f"call_question_{i}"
                           or expected[i] not in result.get("content", "")
                           for i, result in enumerate(results))):
                rounds.append("unexpected")
                self.send_error(400, "Unexpected model request or tool result")
                return
            if allow_hidden and not index and "question" not in names:
                delta, finish = {"content": UNAVAILABLE}, "stop"
            elif index < len(batches) and "question" in names:
                delta = {"tool_calls": [{"index": 0, "id": f"call_question_{index}", "type": "function",
                                         "function": {"name": "question",
                                                      "arguments": json.dumps({"questions": batches[index]})}}]}
                finish = "tool_calls"
            elif index == len(batches):
                delta, finish = {"content": DONE}, "stop"
            else:
                rounds.append("unexpected")
                self.send_error(400, "Unexpected model request or tool result")
                return
            rounds.append("hidden" if delta.get("content") == UNAVAILABLE else finish)
            chunks = (
                {"id": f"completion-{len(rounds)}", "object": "chat.completion.chunk", "created": 1,
                 "model": "fixture", "choices": [{"index": 0, "delta": part, "finish_reason": reason}]}
                for part, reason in [({"role": "assistant"}, None), (delta, None), ({}, finish)]
            )
            data = ("".join(f"data: {json.dumps(chunk)}\n\n" for chunk in chunks) + "data: [DONE]\n\n").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield {"fixture": {
                "npm": "@ai-sdk/openai-compatible", "name": "Question fixture",
                "options": {"baseURL": f"http://127.0.0.1:{server.server_port}/v1", "apiKey": "fixture"},
                "models": {"fixture": {"name": "Fixture", "limit": {"context": 32000, "output": 2000}}},
            }}, rounds
        finally:
            server.shutdown()
            thread.join()


def create_session(api, project, agent="build"):
    session = api("/api/session", {
        "agent": agent, "model": {"providerID": "fixture", "id": "fixture"},
        "location": {"directory": str(project)}, "title": "Question fixture",
    })["data"]["id"]
    return session, f"/api/session/{session}"


def form_matches(form, session, source, batch):
    return (
        form["sessionID"] == session and form["title"] == "Questions"
        and form["metadata"] == {"kind": "question", "tool": source}
        and [(field["key"], field["type"], field["title"], field["description"],
              [option["value"] for option in field["options"]]) for field in form["fields"]] == [
            (f"q{i}", "string", question["header"], question["question"],
             [option["label"] for option in question["options"]]) for i, question in enumerate(batch)
        ]
    )


def selected_answers(form, selections):
    fields = form["fields"]
    assert len(fields) == len(selections), "Wrong number of selections"
    answer = {}
    for field, selected in zip(fields, selections, strict=True):
        if selected is not None:
            answer[field["key"]] = field["options"][selected]["value"] if isinstance(selected, int) else selected
    return answer


def check_empty(api, route, saved):
    approvals = api(saved)["data"]
    permissions = api(route + "/permission")["data"]
    forms = api(route + "/form")["data"]
    if approvals or permissions or forms:
        raise AssertionError("Unexpected saved approval or pending interaction")


def observe(api, project, asks_per_call, batches, answers, selections, *, timeout=45, counter=None, agent="build"):
    session, route = create_session(api, project, agent)
    saved = "/api/permission/saved?" + urlencode({"location[directory]": str(project)})
    check_empty(api, route, saved)
    api(route + "/prompt", {"text": "Ask the fixture questions."})
    asks = 0
    forms = 0
    permission_source = None
    form_sources = []
    request_ids = set()
    form_ids = set()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        pending = api(route + "/permission")["data"]
        open_forms = api(route + "/form")["data"]
        messages = api(route + "/message?order=asc")["data"]
        calls = tool_calls(messages)
        if pending or open_forms:
            assert forms < len(batches) and len(calls) == forms + 1, "Unexpected tool call or duplicate interaction"
            call = calls[-1]
            part = call[1]
            batch = batches[forms]
            assert part["name"] == "question" and part["state"]["input"] == {"questions": batch}
            source = question_source(call)
            assert source not in form_sources, "Duplicate question interaction"
        if pending:
            assert len(pending) == 1 and not open_forms, "Form appeared before permission"
            assert permission_source is None and asks_per_call == 1, "Unexpected question permission request"
            request = pending[0]
            assert request["sessionID"] == session and request["action"] == "question"
            assert request["resources"] == ["*"] and not request.get("save")
            assert request["source"] == {"type": "tool", **source}, "Wrong permission source"
            assert request["id"] and request["id"] not in request_ids, "Repeated permission ID"
            request_ids.add(request["id"])
            if counter is not None:
                counter.event("asked", asks, time.monotonic_ns() // 1_000_000)
            api(f"{route}/permission/{request['id']}/reply", {"decision": "once"})
            if counter is not None:
                counter.event("replied", asks, time.monotonic_ns() // 1_000_000)
            asks += 1
            permission_source = source
        if open_forms:
            assert len(open_forms) == 1, "Duplicate or unexpected pending form"
            assert asks == (forms + 1) * asks_per_call, "Form arrived before its expected permission"
            form = open_forms[0]
            assert form_matches(form, session, source, batch), "Wrong form owner, source or fields"
            assert permission_source is None or permission_source == source
            assert form["id"] and form["id"] not in form_ids, "Repeated form ID"
            form_ids.add(form["id"])
            if counter is not None:
                counter.form(forms, len(form["fields"]), time.monotonic_ns() // 1_000_000)
            candidate = selected_answers(form, selections[forms])
            assert candidate == answers[forms], "Answer does not match the scenario reference"
            api(f"{route}/form/{form['id']}/reply", {"answer": candidate})
            forms += 1
            form_sources.append(source)
            permission_source = None
        idle = terminal(messages)
        if idle:
            assert idle["outcome"] == "succeeded", "OpenCode did not finish successfully"
            assert asks == asks_per_call * len(batches) and forms == len(calls) == len(batches)
            assert form_sources == [question_source(call) for call in calls]
            for (_, part), batch, answer in zip(calls, batches, answers, strict=True):
                assert part["state"]["status"] == "completed"
                assert part["state"]["metadata"]["answers"] == [
                    [answer[f"q{i}"]] if f"q{i}" in answer else [] for i in range(len(batch))
                ]
            assert any(
                message["id"] != calls[-1][0] for message in messages if message["type"] == "assistant"
                if any(part["type"] == "text" and part["text"] == DONE for part in message["content"])
            ), "Missing continuation after the tool call"
            check_empty(api, route, saved)
            return asks, forms, route
        time.sleep(0.1)
    raise TimeoutError(f"Question did not settle (technical={asks}, forms={forms})")


def write_config(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as file:
        json.dump(data, file)


@contextmanager
def prepared_fixture(binary, baseline, provider, project_config=None):
    with tempfile.TemporaryDirectory(prefix="opencode-question-") as temp:
        root = Path(temp).resolve()
        project = root / "project"
        project.mkdir()
        env = isolated_env(root / "home")
        version = subprocess.check_output([binary, "--version"], env=env, cwd=project, text=True, timeout=15).strip()
        assert version.removeprefix("opencode ").removeprefix("v") == VERSION
        write_config(Path(env["XDG_CONFIG_HOME"]) / "opencode" / "opencode.json", {**baseline, "provider": provider})
        if project_config:
            write_config(project / "opencode.json", project_config)
        yield project, env


@contextmanager
def fixture(binary, baseline, provider, stage, project_config=None):
    with prepared_fixture(binary, baseline, provider, project_config) as (project, env):
        with private_server(binary, project, env) as api:
            wait_for_agent(api, project, stage)
            plugins = api("/api/plugin")["data"]
            assert not any(plugin.get("id") == "agent-toolchain.trusted-project-v2" for plugin in plugins)
            yield api, project, env


ALLOW_QUESTION = {"agents": {"build": {"permissions": [
    {"action": "question", "resource": "*", "effect": "allow"},
]}}}


def main(binary):
    legacy = json.loads(LEGACY.read_bytes())
    stages = [
        ("N0", {}, 0, None),
        ("N1", {"permission": {"*": "ask"}}, 1, None),
        ("N2", legacy, 1, None),
        ("N3", legacy, 0, ALLOW_QUESTION),
    ]
    workloads = [
        ("grouped", [QUESTIONS], [ANSWERS], [SELECTIONS]),
        ("single", [[question] for question in QUESTIONS], [{"q0": answer} for answer in ANSWERS.values()],
         [(selected,) for selected in SELECTIONS]),
    ]
    pairs = {}
    for stage, baseline, asks_per_call, project_config in stages:
        for workload, batches, answers, selections in workloads:
            with question_model(batches, answers) as (provider, rounds), fixture(
                binary, baseline, provider, "legacy" if stage in ("N2", "N3") else "clean", project_config
            ) as (api, project, _):
                for phase in ("first", "repeat"):
                    key = TrialKey("question-v1", workload, phase,
                                   (VERSION, sys.platform, "private-server", "build", "fixture", "no-saved"),
                                   tuple(map(len, batches)))
                    counter = TrialObservation(key)
                    try:
                        asks, forms, _ = observe(api, project, asks_per_call, batches, answers, selections,
                                                 counter=counter)
                        assert rounds == ["tool_calls"] * len(batches) + ["stop"]
                    except (AssertionError, TimeoutError) as error:
                        print(json.dumps({"case": stage, "workload": workload, "phase": phase,
                                          "verdict": "FAIL" if isinstance(error, AssertionError) else "INCONCLUSIVE",
                                          **counter.result()}), flush=True)
                        raise
                    rounds.clear()
                    counter.finish(complete=True, verified=True, answers_verified=sum(map(len, answers)),
                                   requests_seen=asks)
                    result = counter.result()
                    assert result["complete"] and result["verified"] and result["forms"] == forms
                    print(json.dumps({"case": stage, "workload": workload, "phase": phase, "version": VERSION,
                                      **result, "technical_asks": asks,
                                      "continued": True, "saved_approvals": 0, "visible_ui_prompts": None}), flush=True)
                    if stage in ("N2", "N3"):
                        pair = pairs.setdefault((workload, phase), {})
                        if stage in pair:
                            raise ValueError("Duplicate question trial")
                        pair[stage] = counter

    for workload, *_ in workloads:
        for phase in ("first", "repeat"):
            pair = pairs.get((workload, phase), {})
            comparison = compare_trials(pair.get("N2"), pair.get("N3"))
            print(json.dumps({"comparison": "N2->N3", "suite": "question-v1", "workload": workload,
                              "phase": phase, "version": VERSION, "platform": sys.platform,
                              **comparison, **{stage: trial.result() for stage, trial in pair.items()}}), flush=True)
            if comparison["verdict"] != "PASS":
                raise AssertionError("Incomplete or invalid question pair")
            left, right = pair["N2"].result(), pair["N3"].result()
            print(f"N2->N3 {VERSION}/{sys.platform} {workload}/{phase}: PASS "
                  f"API {left['asked']}->{right['asked']}, forms/items {right['forms']}/{right['items']}, "
                  f"verified {right['answers_verified']}, UI/human/wait unknown", file=sys.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    if args.controls:
        from question_controls import main as controls

        controls(binary)
    else:
        main(binary)
