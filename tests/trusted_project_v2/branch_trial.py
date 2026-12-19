"""Проверка точного git status с веткой только на искусственном проекте OpenCode 2.4.6."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from git_context import exercise_context
from opencode_v2_fixture_task import CALLS
from paired_task import paired
from run_opencode_v2_permissions import LEGACY, isolated_env, private_server, wait_for_agent

COMMAND = "git status --short --branch"


def temporary_profile(original, target):
    # Вариант только для испытания. Поставляемый модуль и его контрольные суммы не меняются.
    target.mkdir()
    shutil.copyfile(original / "package.json", target / "package.json")
    source = (original / "profile.js").read_text(encoding="utf-8")
    anchor = "        const raw = call?.input\n"
    if source.count(anchor) != 1:
        raise AssertionError("Изменился обработчик разрешений оболочки")
    guard = """        if (ctx.app.version === "2.4.6" && only === "git status --short" &&
            e.effect !== "allow") return
        if (ctx.app.version === "2.4.6" && e.effect === "allow" && call?.tool === "shell" &&
            only === "git status --short --branch" && raw?.command === only &&
            Object.keys(raw).length === 1 && !e.metadata?.reason) return
"""
    (target / "profile.js").write_text(source.replace(anchor, anchor + guard), encoding="utf-8")


def overlay(package, project, *, preview):
    return json.dumps({"plugins": [{"package": str(package), "options": {
        "root": str(project), "agent": "build", "preview": preview}}]})


def check(api, project, expected, *, controls, short=None):
    session = api("/api/session", {"agent": "build", "location": {"directory": str(project)}})["data"]["id"]
    route = f"/api/session/{session}/permission"
    raw = {"command": COMMAND}
    cases = [([COMMAND], raw, {}, expected)]
    if short:
        simple = "git status --short"
        cases.append(([simple], {"command": simple}, {}, short))
    if controls:
        # Только предложения. Ни один дополнительный вариант команды не выполняется.
        cases.extend([
            ([COMMAND], None, {}, "ask"),
            ([COMMAND], {**raw, "workdir": ".."}, {}, "ask"),
            ([COMMAND], {**raw, "background": True}, {}, "ask"),
            ([COMMAND], {**raw, "extra": True}, {}, "ask"),
            ([COMMAND], raw, {"reason": "review"}, "ask"),
            ([COMMAND, "echo fixture"], raw, {}, "ask"),
            ([COMMAND], {"command": COMMAND + " && echo fixture"}, {}, "ask"),
            ([COMMAND + " --ignored"], {"command": COMMAND + " --ignored"}, {}, "ask"),
            (["git reset --hard"], raw, {}, "deny"),
        ])
    for index, (resources, data, meta, effect) in enumerate(cases):
        if data:
            meta["previewCall"] = {"tool": "shell", "input": data}
        result = api(route, {"agent": "build", "action": "shell", "resources": resources,
                             "metadata": meta})["data"]
        if result["effect"] != effect:
            raise AssertionError(("Не совпало решение", index,
                                  effect, result["effect"]))
        if effect == "ask":
            api(f"{route}/{result['id']}/reply", {"decision": "reject"})
        if api(route)["data"]:
            raise AssertionError("Не закрыт проверочный запрос")
    return len(cases)


def check_sources(binary, project, candidate, provider, plain, config, ready):
    # Отдельный временный HOME. Все запросы относятся только к оценке разрешений.
    env = dict(plain, OPENCODE_CONFIG_CONTENT=overlay(candidate, project, preview=True))
    base = json.loads(LEGACY.read_bytes())
    rules = base["permission"]["bash"]
    rules["git status*"] = "ask"
    rules[COMMAND] = "allow"
    config.write_text(json.dumps({**base, "provider": provider}), encoding="utf-8")
    with private_server(binary, project, env) as api:
        ready(api)
        wait_for_agent(api, project, "legacy")
        check(api, project, "allow", controls=False, short="ask")

    del rules[COMMAND]
    config.write_text(json.dumps({**base, "provider": provider}), encoding="utf-8")
    with private_server(binary, project, plain) as api:
        wait_for_agent(api, project, "legacy")
        session = api("/api/session", {"agent": "build", "location": {"directory": str(project)}})["data"]["id"]
        route = f"/api/session/{session}/permission"
        row = api(route, {"agent": "build", "action": "shell", "resources": [COMMAND],
                          "save": ["git status*"]})["data"]
        pending = api(route)["data"]
        if (row["effect"] != "ask" or len(pending) != 1 or pending[0]["id"] != row["id"]
                or pending[0].get("save") != ["git status*"] or pending[0]["resources"] != [COMMAND]):
            raise AssertionError("Не подтверждён тестовый запрос на сохранение")
        api(f"{route}/{row['id']}/reply", {"decision": "always"})
    for options in (plain, env):
        with private_server(binary, project, options) as api:
            if options is env:
                ready(api)
            wait_for_agent(api, project, "legacy")
            check(api, project, "allow", controls=False, short="allow")
    print(json.dumps({"branch_allow": ["exact", "wildcard", "saved_wildcard"],
                      "original_short_ask": "allow", "candidate_short_ask": "ask",
                      "deployment_authorized": False}), flush=True)


def exercise_branch(binary, original, provider, ready, seed):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        project = root / "project"
        project.mkdir()
        candidate = root / "candidate"
        temporary_profile(original, candidate)
        plain = isolated_env(root / "home")
        git = shutil.which("git", path=plain["PATH"])
        if not git or not Path(git).is_absolute() or Path(git).resolve().is_relative_to(root):
            raise AssertionError("Не определён Git испытательной машины")
        # Пустой репозиторий с заданным именем ветки, без чтения пользовательских настроек.
        subprocess.run([git, "init", "-q", "--initial-branch=sample-branch"], cwd=project, env=plain, check=True)
        subprocess.run([git, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                        "commit", "-q", "--allow-empty", "-m", "fixture"], cwd=project, env=plain, check=True)
        exercise_context(project, git, plain)
        config = Path(plain["XDG_CONFIG_HOME"]) / "opencode" / "opencode.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        checks = 0
        for package, before, expected in ((None, "allow", "allow"), (original, "allow", "ask"),
                                           (None, "ask", "ask"), (original, "ask", "ask"),
                                           (original, "deny", "deny"),
                                           (candidate, "allow", "allow"), (candidate, "ask", "ask"),
                                           (candidate, "deny", "deny")):
            base = json.loads(LEGACY.read_bytes())
            base["permission"]["bash"]["git status*"] = before
            config.write_text(json.dumps({**base, "provider": provider}), encoding="utf-8")
            env = dict(plain)
            if package:
                env["OPENCODE_CONFIG_CONTENT"] = overlay(package, project, preview=True)
            with private_server(binary, project, env) as api:
                if package:
                    ready(api)
                wait_for_agent(api, project, "legacy")
                short = "allow" if package == original and before == "ask" else before
                checks += check(api, project, expected, short=short,
                                controls=package == candidate and before == "allow")
        check_sources(binary, project, candidate, provider, plain, config, ready)
        # Проверяем настоящий вызов отдельно от предварительного просмотра. Восстанавливаем сценарий.
        previous = CALLS[2]
        try:
            CALLS[2] = ("shell", {"command": COMMAND})
            paired(binary, project, provider, overlay(candidate, project, preview=False), ready, seed,
                   branch=True)
        finally:
            CALLS[2] = previous
        print(json.dumps({"branch_trial": True, "control_checks": checks, "deployment_authorized": False}))
