"""T2 controls. Permission requests here do not execute shell, edits or reads."""

import json
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.parse import urlencode

from question_server import form_server
from question_trial import (
    VERSION, ALLOW_QUESTION, ANSWERS, DONE, LEGACY, QUESTIONS, SELECTIONS, create_session, fixture, form_matches, observe,
    prepared_fixture, private_server, question_model, question_source, terminal, tool_calls, wait_for_agent, write_config,
)


def report(**fields):
    print(json.dumps({"version": VERSION, "platform": sys.platform, **fields}), flush=True)


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def start_question(api, project):
    session, route = create_session(api, project)
    api(route + "/prompt", {"text": "Ask the fixture questions."})
    return session, route


def messages(api, route):
    return api(route + "/message?order=asc")["data"]


def await_value(fetch, description):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        value = fetch()
        if value:
            return value
        time.sleep(0.1)
    raise TimeoutError(description)


def expect_http(status, send):
    try:
        send()
    except HTTPError as error:
        assert error.code == status, (status, error.code)
    else:
        raise AssertionError(f"Expected HTTP {status}")


def nothing_pending(api, route):
    check(not api(route + "/permission")["data"], "Unexpected fixture state")
    check(not api(route + "/form")["data"], "Unexpected fixture state")


def effects(api, route, agent, cases):
    result = {}
    for action, resource in cases:
        permission = api(route + "/permission", {
            "agent": agent, "action": action, "resources": [resource],
        })["data"]
        effect = permission["effect"]
        assert effect in ("allow", "ask", "deny")
        result[action, resource] = effect
        if effect == "ask":
            api(f"{route}/permission/{permission['id']}/reply", {"decision": "reject"})
    nothing_pending(api, route)
    return result


def snapshot(api, project):
    result = {}
    for label, directory in [("parent", project), ("nested", project / "nested"), ("neighbor", project.parent / "neighbor")]:
        wait_for_agent(api, directory, "legacy")
        for agent in ("build", "general", "fixture-reviewer"):
            _, route = create_session(api, directory, agent)
            cases = [("question", "*"), ("shell", "git status --short"), ("shell", "git reset --hard"),
                     ("edit", "ordinary.txt"), ("read", "protected.env"), ("grep", "fixture"),
                     ("glob", "*.txt"), ("subagent", "general"),
                     ("external_directory", (project.parent / "outside" / "*").as_posix())]
            for key, effect in effects(api, route, agent, cases).items():
                result[label, agent, *key] = effect
    return result


def boundaries(binary, baseline, profile):
    # Explicit deny and ask are controls, not candidates to receive an added allow.
    configured = {"agents": {"fixture-reviewer": {"permissions": [
        {"action": "question", "resource": "*", "effect": "deny"},
    ]}}}
    agents = baseline.get("agents", {})
    check("fixture-reviewer" not in agents, "Reviewer already configured")
    baseline = {**baseline, "agents": {**agents, **configured["agents"]}}
    expected_changes = {
        (location, "build", "question", "*"): ("ask", "allow")
        for location in ("parent", "nested")
    }
    with prepared_fixture(binary, baseline, {}) as (project, env):
        child = project / "nested"
        child.mkdir()
        subprocess.run(["git", "init", "-q", "--initial-branch=main"], cwd=child, env=env, check=True, timeout=15)
        (project.parent / "neighbor").mkdir()
        config = project / "opencode.json"
        with private_server(binary, project, env) as api:
            before = snapshot(api, project)
        write_config(config, ALLOW_QUESTION)
        with private_server(binary, project, env) as api:
            after = snapshot(api, project)
        check(json.loads(config.read_text(encoding="utf-8")) == ALLOW_QUESTION, "Unexpected fixture state")
        config.unlink()
        # Restart only this test server because isolated_env disables the file watcher.
        with private_server(binary, project, env) as api:
            restored = snapshot(api, project)
            check(restored == before, "Removing the fixture rule did not restore decisions")
    assert before.keys() == after.keys()
    assert {key: (value, after[key]) for key, value in before.items() if value != after[key]} == expected_changes
    assert after["neighbor", "build", "question", "*"] == "ask"
    assert after["parent", "fixture-reviewer", "question", "*"] == "deny"
    report(control="scope_and_return", profile=profile, paired_decisions=len(before),
           changed=["parent/build/question", "nested/build/question"],
           restored=True, general_question=after["parent", "general", "question", "*"])


def explicit_controls(binary, legacy):
    for effect in ("ask", "deny"):
        baseline = {**legacy, "permission": {**legacy["permission"], "question": effect}}
        with question_model([QUESTIONS], [ANSWERS]) as (provider, rounds), fixture(
            binary, baseline, provider, "legacy",
        ) as (api, project, _):
            if effect == "deny":
                _, route = create_session(api, project)
                check(effects(api, route, "build", [("question", "*")]) == {("question", "*"): "deny"}, "Unexpected fixture state")
            else:
                session, route = start_question(api, project)
                pending = await_value(lambda: api(route + "/permission")["data"], "No question permission")
                check(len(pending) == 1 and not api(route + "/form")["data"], "Unexpected fixture state")
                calls = tool_calls(messages(api, route))
                assert len(calls) == 1 and calls[0][1]["name"] == "question"
                request = pending[0]
                assert request["sessionID"] == session and request["action"] == "question"
                assert request["resources"] == ["*"] and not request.get("save")
                assert request["source"] == {"type": "tool", **question_source(calls[0])}
                api(f"{route}/permission/{request['id']}/reply", {"decision": "reject"})
                idle = await_value(lambda: terminal(messages(api, route)), "No terminal outcome after reject")
                assert idle["outcome"] != "succeeded" and rounds == ["tool_calls"]
            nothing_pending(api, route)
            print(json.dumps({"control": f"explicit_{effect}", "forms": 0, "decision": effect}), flush=True)


def partial_and_interrupt(binary, legacy):
    with question_model([QUESTIONS], [{"q0": "Да"}]) as (provider, rounds), fixture(
        binary, legacy, provider, "legacy", ALLOW_QUESTION,
    ) as (api, project, _):
        asks, forms, route = observe(api, project, 0, [QUESTIONS], [{"q0": "Да"}], [("Да", None, None)])
        assert (asks, forms) == (0, 1)
        assert rounds == ["tool_calls", "stop"]
        _, control = create_session(api, project)
        cases = [("edit", "ordinary.txt"), ("read", "protected.env")]
        actual = effects(api, route, "build", cases)
        reference = effects(api, control, "build", cases)
        assert actual == reference == {
            ("edit", "ordinary.txt"): "ask", ("read", "protected.env"): "deny",
        }
        print(json.dumps({"control": "partial_answer", "model_answers": 1, "unanswered": 2,
                          "technical_consent_transferred": False}), flush=True)
    for patch in (None, ALLOW_QUESTION):
        with question_model([QUESTIONS], [ANSWERS]) as (provider, rounds), fixture(
            binary, legacy, provider, "legacy", patch,
        ) as (api, project, _):
            session, route = start_question(api, project)
            _, other = create_session(api, project)
            if patch is None:
                pending = await_value(lambda: api(route + "/permission")["data"], "No question permission")
                check(len(pending) == 1 and not api(route + "/form")["data"], "Unexpected fixture state")
                request = pending[0]
                calls = tool_calls(messages(api, route))
                assert len(calls) == 1 and calls[0][1]["name"] == "question"
                assert request["sessionID"] == session and request["action"] == "question"
                assert request["resources"] == ["*"] and not request.get("save")
                assert request["source"] == {"type": "tool", **question_source(calls[0])}
                api(f"{route}/permission/{request['id']}/reply", {"decision": "once"})
            forms = await_value(lambda: api(route + "/form")["data"], "No question form")
            calls = tool_calls(messages(api, route))
            assert len(forms) == len(calls) == 1 and calls[0][1]["name"] == "question"
            source = question_source(calls[0])
            assert form_matches(forms[0], session, source, QUESTIONS)
            for foreign_source in ({**source, "id": "other"}, {**source, "messageID": "other"}):
                assert not form_matches(forms[0], session, foreign_source, QUESTIONS)
            assert not form_matches(forms[0], session, source, list(reversed(QUESTIONS)))
            form = forms[0]["id"]
            expect_http(404, lambda: api(f"{other}/form/{form}/reply", {"answer": ANSWERS}))
            expect_http(404, lambda: api(f"{route}/form/frm_stale/reply", {"answer": ANSWERS}))
            check(api(route + "/form")["data"] == forms, "Unexpected fixture state")
            check(api(route + "/interrupt", {})["interrupted"] is True, "Unexpected interrupt result")
            idle = await_value(lambda: terminal(messages(api, route)), "No terminal outcome after interrupt")
            assert idle["outcome"] == "interrupted" and rounds == ["tool_calls"]
            nothing_pending(api, route)
            nothing_pending(api, other)
            print(json.dumps({"control": "interrupt_pending_form", "patch": bool(patch),
                              "foreign_and_stale_replies_rejected": True, "pending_after": 0}), flush=True)


def permission_cascade(binary, legacy):
    with fixture(binary, legacy, {}, "legacy") as (api, project, _):
        _, route = create_session(api, project)
        _, other = create_session(api, project)

        def request(owner, message, value, *, save=None):
            data = {"action": "glob", "resources": [value],
                    "source": {"type": "tool", "messageID": message, "id": value}}
            if save:
                data["save"] = save
            result = api(owner + "/permission", data)["data"]
            assert result["effect"] == "ask"
            return result["id"]

        def pending(owner):
            return {item["id"] for item in api(owner + "/permission")["data"]}

        first = request(route, "msg_one", "one.txt")
        second = request(route, "msg_one", "two.txt")
        different = request(route, "msg_two", "three.txt")
        foreign = request(other, "msg_one", "four.txt")
        check(pending(route) == {first, second, different} and pending(other) == {foreign}, "Unexpected fixture state")
        api(f"{route}/permission/{first}/reply", {"decision": "reject"})
        check(pending(route) == {different} and pending(other) == {foreign}, "Unexpected fixture state")
        api(f"{route}/permission/{different}/reply", {"decision": "reject"})
        api(f"{other}/permission/{foreign}/reply", {"decision": "reject"})
        first = request(route, "msg_three", "exact.txt", save=["exact.txt"])
        matched = request(other, "msg_four", "exact.txt")
        different = request(other, "msg_four", "survives.txt")
        check(pending(route) == {first} and pending(other) == {matched, different}, "Unexpected fixture state")
        api(f"{route}/permission/{first}/reply", {"decision": "always"})
        check(pending(route) == set() and pending(other) == {different}, "Unexpected fixture state")
        api(f"{other}/permission/{different}/reply", {"decision": "reject"})
        nothing_pending(api, other)
        print(json.dumps({"control": "native_cascade", "reject_same_message_only": True,
                          "always_matched_other_session": True, "fixture_only": True}), flush=True)


def form_cancellation(binary, legacy):
    for reason in (None, "Fixture form declined."):
        with question_model([QUESTIONS], [ANSWERS], cancellation_message=reason) as (provider, rounds), \
                prepared_fixture(binary, legacy, provider, ALLOW_QUESTION) as (project, env), \
                form_server(binary, project, env) as api:
            wait_for_agent(api, project, "legacy")
            session, route = start_question(api, project)
            forms = await_value(lambda: api(route + "/form")["data"], "No form to cancel")
            calls = tool_calls(messages(api, route))
            assert len(forms) == len(calls) == 1 and calls[0][1]["name"] == "question"
            assert form_matches(forms[0], session, question_source(calls[0]), QUESTIONS)
            resource = f"{route}/form/{forms[0]['id']}"
            query = "?" + urlencode({"message": reason}) if reason is not None else ""
            api(resource + query, method="DELETE")
            state = api(resource)["data"]["state"]
            assert state == (
                {"status": "cancelled", "message": reason} if reason is not None else {"status": "cancelled"}
            )
            idle = await_value(lambda: terminal(messages(api, route)), "No terminal outcome after form cancellation")
            actual = messages(api, route)
            calls = tool_calls(actual)
            assert len(calls) == 1 and calls[0][1]["state"]["status"] == "error"
            assert "answers" not in (calls[0][1]["state"].get("metadata") or {})
            continued = any(part["type"] == "text" and part["text"] == DONE
                            for message in actual if message["type"] == "assistant"
                            for part in message["content"])
            if reason is not None:
                assert continued and rounds == ["tool_calls", "stop"] and idle["outcome"] == "succeeded"
            else:
                assert not continued and rounds == ["tool_calls"] and idle["outcome"] == "interrupted"
            nothing_pending(api, route)
            print(json.dumps({"control": "form_cancel", "with_message": reason is not None,
                              "outcome": idle["outcome"], "model_continued": continued,
                              "pending_after": 0}), flush=True)


def observation_faults(binary, legacy):
    faults = [
        ("duplicate_form", SELECTIONS, "Duplicate or unexpected pending form"),
        ("duplicate_call", SELECTIONS, "Unexpected tool call or duplicate interaction"),
        ("reordered_answers", ("Linux", "Краткий", "Вопросы"), "Answer does not match the scenario reference"),
        ("missing_answer", (0, 1, None), "Answer does not match the scenario reference"),
        ("missing_form", SELECTIONS, None),
    ]
    for fault, selections, expected_error in faults:
        with question_model([QUESTIONS], [ANSWERS]) as (provider, rounds), fixture(
            binary, legacy, provider, "legacy", ALLOW_QUESTION,
        ) as (api, project, _):
            route = None
            observed = set()
            duplicated_calls = set()

            def faulty_api(path, body=None):
                nonlocal route
                assert not path.endswith("/reply"), "Controller answered a corrupted observation"
                result = api(path, body)
                if path == "/api/session" and body is not None:
                    route = f"/api/session/{result['data']['id']}"
                if path == f"{route}/form" and result["data"]:
                    observed.update(form["id"] for form in result["data"])
                    if fault == "duplicate_form":
                        return {"data": result["data"] * 2}
                    if fault == "missing_form":
                        return {"data": []}
                if fault == "duplicate_call" and path == f"{route}/message?order=asc" and observed:
                    for message in result["data"]:
                        if message["type"] == "assistant":
                            parts = [part for part in message["content"] if part["type"] == "tool"]
                            assert all(part["name"] == "question" for part in parts)
                            duplicated_calls.update(part["id"] for part in parts)
                            message["content"] = message["content"] + parts
                return result

            try:
                observe(faulty_api, project, 0, [QUESTIONS], [ANSWERS], [selections], timeout=6)
            except AssertionError as error:
                assert expected_error is not None and str(error) == expected_error
                verdict = "FAIL"
            except TimeoutError:
                assert expected_error is None
                verdict = "INCONCLUSIVE"
            else:
                raise AssertionError("Corrupted observation was accepted")
            assert len(observed) == 1 and rounds == ["tool_calls"]
            if fault == "duplicate_call":
                assert len(duplicated_calls) == 1
            check(api(route + "/interrupt", {})["interrupted"] is True, "Unexpected interrupt result")
            idle = await_value(lambda: terminal(messages(api, route)), "No terminal outcome after cleanup")
            assert idle["outcome"] == "interrupted"
            nothing_pending(api, route)
            report(control="observer_fault", fault=fault, verdict=verdict,
                   expected="FAIL" if expected_error is not None else "INCONCLUSIVE", replies_sent=0)


def main(binary):
    legacy = json.loads(LEGACY.read_bytes())
    boundaries(binary, legacy, "legacy")
    # Approximation of W1's publicly reported decisions, never the owner's configuration.
    w1 = {**legacy, "permission": {**legacy["permission"], "glob": "allow", "grep": "allow", "task": "allow"}}
    boundaries(binary, w1, "W1-approximation")
    explicit_controls(binary, legacy)
    partial_and_interrupt(binary, legacy)
    permission_cascade(binary, legacy)
    form_cancellation(binary, legacy)
    observation_faults(binary, legacy)
