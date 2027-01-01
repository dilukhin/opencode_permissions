"""W2. Report actual precedence separately from eligibility. Disposable 2.4.6 profiles only."""

import argparse
from copy import deepcopy
import json
from pathlib import Path
import subprocess
from urllib.parse import urlencode

from question_controls import await_value, check, effects, messages, report
from question_trial import (
    ANSWERS, QUESTIONS, SELECTIONS, UNAVAILABLE, check_empty, create_session, observe, prepared_fixture,
    private_server, question_model, terminal, tool_calls, wait_for_agent, write_config,
)


def rule(action, resource, effect):
    return {"action": action, "resource": resource, "effect": effect}


QUESTION = ("question", "*")
PROTECTED = ("read", "protected.env")
AGENTS = ("build", "general", "fixture-reviewer")
LOCATIONS = ("parent", "existing", "new", "neighbor")
MARKER = rule("shell", "git reset --hard*", "deny")


def profiles(direction, syntax, effect):
    # Use one common syntax per case. The marker is checked by wait_for_agent;
    # neither the shell resource nor the protected read is ever executed.
    if syntax == "permission":
        base = {"permission": {"*": "ask", "bash": {"git reset --hard*": "deny"}, "read": {"protected.env": "deny"}}}
        restriction = {"permission": {"question": effect}}
    else:
        base = {"permissions": [rule("*", "*", "ask"), MARKER, rule(*PROTECTED, "deny")]}
        restriction = {"permissions": [rule(*QUESTION, effect)]}
    base["agents"] = {"fixture-reviewer": {"permissions": [rule(*QUESTION, "deny")]}}
    if direction == "global_build":
        return base, restriction
    if syntax == "permission":
        base[syntax].update(restriction[syntax])
    else:
        base[syntax].extend(restriction[syntax])
    return base, {}


def add_build(config):
    candidate = deepcopy(config)
    agents = candidate.setdefault("agents", {})
    build = agents.setdefault("build", {})
    build.setdefault("permissions", []).append(rule(*QUESTION, "allow"))
    return candidate


def hidden(api, directory, agent, rounds):
    session, route = create_session(api, directory, agent)
    saved = "/api/permission/saved?" + urlencode({"location[directory]": str(directory)})
    check_empty(api, route, saved)
    api(route + "/prompt", {"text": "Ask the fixture questions."})

    def settled():
        check_empty(api, route, saved)
        return terminal(messages(api, route))

    idle = await_value(settled, "No terminal outcome for unavailable question")
    actual = messages(api, route)
    check(idle["outcome"] == "succeeded" and rounds == ["hidden"], "Question was not filtered")
    check(not tool_calls(actual) and any(
        part.get("text") == UNAVAILABLE for message in actual if message["type"] == "assistant"
        for part in message["content"] if part["type"] == "text"
    ), "Missing independent unavailable-tool marker")
    check_empty(api, route, saved)
    return 0, 0


def probe(api, directory, agent, rounds):
    _, route = create_session(api, directory, agent)
    decisions = effects(api, route, agent, [QUESTION, PROTECTED])
    check(decisions[PROTECTED] == "deny", "Protected read changed")
    effect = decisions[QUESTION]
    check(not rounds, "Unexpected model request")
    if effect == "deny":
        asks, forms = hidden(api, directory, agent, rounds)
    else:
        asks, forms, _ = observe(api, directory, int(effect == "ask"), [QUESTIONS], [ANSWERS],
                                 [SELECTIONS], agent=agent)
        check(rounds == ["tool_calls", "stop"], "Unexpected continuation")
    rounds.clear()
    return effect, asks, forms


def init_nested(directory, env):
    directory.mkdir()
    subprocess.run(["git", "init", "-q", "--initial-branch=main"], cwd=directory, env=env,
                   check=True, timeout=15)


def snapshot(binary, project, env, rounds, phase, label, child_config):
    directories = {"parent": project, "existing": project / "existing", "new": project / "new",
                   "neighbor": project.parent / "neighbor"}
    result = {}
    with private_server(binary, project, env) as api:
        for location, directory in directories.items():
            if location == "new":
                if phase == "before":
                    continue
                if phase == "added":
                    init_nested(directory, env)
                    write_config(directory / "opencode.json", child_config)
            wait_for_agent(api, directory, "legacy")
            for agent in AGENTS:
                result[location, agent] = probe(api, directory, agent, rounds)
    report(w2=label, phase=phase, agents=AGENTS, fields=["effect", "asks", "forms"],
           results={loc: [result[loc, agent] for agent in AGENTS] for loc in LOCATIONS if (loc, "build") in result})
    return result


def exercise(binary, direction, syntax, effect):
    label = f"{direction}/{syntax}/{effect}"
    report(w2=label, phase="start")
    baseline, local = profiles(direction, syntax, effect)
    # Opposite of the inherited rule. A no-op or unread child config must
    # not pass as evidence for the policy of a newly created repository.
    child_effect = "ask" if effect == "deny" else "deny"
    _, child_config = profiles("global_build", syntax, child_effect)
    with question_model([QUESTIONS], [ANSWERS], allow_hidden=True) as (provider, rounds), \
            prepared_fixture(binary, baseline, provider, local) as (project, env):
        init_nested(project / "existing", env)
        write_config(project / "existing" / "opencode.json", child_config)
        (project.parent / "neighbor").mkdir()
        global_build = direction == "global_build"
        target = (Path(env["XDG_CONFIG_HOME"]) / "opencode" if global_build else project) / "opencode.json"
        original = target.read_bytes() if target.exists() else None

        def capture(phase):
            observed = snapshot(binary, project, env, rounds, phase, label, child_config)
            for loc in ("existing", "new"):
                if (loc, "general") in observed:
                    check(json.loads((project / loc / "opencode.json").read_bytes()) == child_config,
                          "Child rule file changed")
                    check(observed[loc, "general"][0] == child_effect, "Child rule not active")
            return observed

        before = capture("before")
        for (location, agent), (decision, _, _) in before.items():
            if agent == "fixture-reviewer":
                check(decision == "deny", "Reviewer rule not active")
            else:
                expected = "ask" if global_build and location == "neighbor" else effect
                if location == "existing":
                    expected = child_effect
                check(decision == expected, "Common rule not active")
        if original is not None:
            check(target.read_bytes() == original, "Baseline changed")
            target.unlink()
        candidate = add_build(json.loads(original) if original is not None else {})
        write_config(target, candidate)
        added = capture("added")
        check(json.loads(target.read_bytes()) == candidate, "Candidate changed")
        target.unlink()
        if original is not None:
            with target.open("xb") as file:
                file.write(original)
        restored = capture("restored")
        check((target.read_bytes() if target.exists() else None) == original, "Configuration not restored")
        for agent in AGENTS:
            # There was no new repository before the addition. Use the existing
            # sibling as a reference and verify equivalence on restoration.
            before["new", agent] = before["existing", agent]
        check(restored == before, "Restoration mismatch")
        changes = {key for key, value in before.items() if added[key] != value}
        expected = {("parent", "build")}
        if global_build:
            expected.add(("neighbor", "build"))
        check(changes - {("existing", "build"), ("new", "build")} == expected
              and all(added[key] == ("allow", 0, 1) for key in changes),
              "Precedence changed, review eligibility separately")
        report(w2=label, phase="summary", restored=True, evidence="PASS", eligibility="BLOCKED",
               child_rule=child_effect, new_build=added["new", "build"][0],
               lost_explicit=sorted(loc for loc, _ in changes if loc != "neighbor"),
               neighbor_changed=("neighbor", "build") in changes)


def main(binary):
    for direction in ("global_build", "project_build"):
        for syntax in ("permission", "permissions"):
            for effect in ("ask", "deny"):
                exercise(binary, direction, syntax, effect)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    main(parser.parse_args().binary.resolve(strict=True))
