"""№88. Реальные запросы OpenCode в одноразовой среде. Текст команд синтетический."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from opencode_v2_fixture_task import CALLS
from run_opencode_v2_permissions import LEGACY, isolated_env, private_server, wait_for_agent

PREFIX = "git --no-optional-locks *"


def commands(oid, repository="repo"):
    directory = (".\\" if sys.platform == "win32" else "./") + repository
    return [
        f"git --no-optional-locks --no-lazy-fetch -C {directory} rev-parse --verify '{oid}^{{commit}}'",
        f"git --no-optional-locks -C {directory} rev-parse HEAD origin/main",
    ]


def matches_once(name, args, once):
    """Разовый ответ только инструменту, в том числе при точной передаче из shell."""
    if once not in (("git_revision", ["verify"]), ("git_revision", ["refs"])):
        return False
    mode, = once[1]
    if name == "git_revision":
        return args.get("mode") == mode
    if name != "shell" or set(args) != {"command"}:
        return False
    import re
    command = args["command"]
    if mode == "refs":
        return command == commands("0" * 40, "sample")[1]
    oid = re.search(r"'([a-f0-9]{40})\^\{commit\}'$", command)
    return bool(oid and command == commands(oid[1], "sample")[0])


def invoke(api, project, name, args, *, reject=None, capture_only=False, once=None):
    """Ровно один вызов. Разовое согласие допускается только для проверки второго отказа."""
    if capture_only and once is not None:
        raise ValueError("Нельзя совмещать наблюдение запроса и разовое согласие")
    previous = CALLS[:]
    CALLS[:] = [(name, args)]
    try:
        session = api("/api/session", {
            "agent": "build", "model": {"providerID": "fixture", "id": "fixture"},
            "location": {"directory": str(project)}})["data"]["id"]
        route = f"/api/session/{session}"
        api(route + "/prompt", {"text": "Check the local revisions."})
        pending = []
        once_replies = 0
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            questions = api(route + "/permission")["data"]
            for row in questions:
                # В 2.4.6 при запрете сохранения поле save пропущено в JSON.
                pending.append((row["action"], row["resources"], row.get("save", [])))
                approve = (len(questions) == len(pending) == 1 and once == pending[0][:2]
                           and matches_once(name, args, once) and pending[0][2] == [])
                api(route + "/permission/" + row["id"] + "/reply",
                    {"decision": "once" if approve else "reject"})
                if approve:
                    once_replies += 1
            if capture_only and pending:
                # На 2.4.2 после reject может не быть idle. Для замера предложения
                # достаточно самого запроса. Сервер завершается сразу после проверки.
                if [(a, r) for a, r, _ in pending] != [reject] or api(route + "/permission")["data"]:
                    raise AssertionError(("Не совпало предложение оболочки", pending))
                return None, pending
            messages = api(route + "/message?order=asc")["data"]
            if any(m["type"] == "idle" for m in messages):
                break
            time.sleep(0.1)
        else:
            raise AssertionError("Нет завершения проверочного задания")
        tools = [p for m in messages if m["type"] == "assistant"
                 for p in m["content"] if p["type"] == "tool"]
        if len(tools) != 1 or tools[0]["name"] != name:
            raise AssertionError(("Не подтверждён одиночный вызов", name, len(tools)))
        if once is not None and once_replies != 1:
            raise AssertionError("Не подтверждено разовое согласие")
        if ([(a, r) for a, r, _ in pending] != [x for x in (once, reject) if x is not None]):
            raise AssertionError(("Не совпали ресурсы запроса", name, pending))
        return tools[0]["state"], pending
    finally:
        CALLS[:] = previous


def check_once_reply():
    """В паре ask/deny ранний отказ тоже даёт error, но не проверяет второй шаг."""
    from unittest.mock import Mock

    verify, refs = commands("a" * 40, "sample")
    omitted = object()
    for name, args, save, expected in (
        ("git_revision", {"mode": "refs"}, [], "once"),
        ("git_revision", {"mode": "refs"}, omitted, "once"),
        ("git_revision", {"mode": "refs"}, ["unexpected"], "reject"),
        ("shell", {"command": refs}, [], "once"),
        ("shell", {"command": refs}, omitted, "once"),
        ("shell", {"command": refs}, None, "reject"),
        ("shell", {"command": refs}, ["unexpected"], "reject"),
        ("shell", {"command": refs, "workdir": "."}, [], "reject"),
        ("shell", {"command": refs + " "}, [], "reject"),
        ("shell", {"command": verify}, [], "reject"),
    ):
        question = {"id": "question", "action": "git_revision", "resources": ["refs"]}
        if save is not omitted:
            question["save"] = save
        api = Mock(side_effect=[
            {"data": {"id": "test"}}, None,
            {"data": [question]},
            None, {"data": [{"type": "assistant", "content": [
                {"type": "tool", "name": name, "state": {"status": "error"}}]}, {"type": "idle"}]},
        ])
        try:
            invoke(api, Path.cwd(), name, args, once=("git_revision", ["refs"]))
        except AssertionError as error:
            if expected != "reject" or str(error) != "Не подтверждено разовое согласие":
                raise
        else:
            if expected == "reject":
                raise AssertionError("Отказ засчитан как разовое согласие")
        replies = [c.args for c in api.call_args_list if c.args[0].endswith("/reply")]
        if replies != [("/api/session/test/permission/question/reply", {"decision": expected})]:
            raise AssertionError("Не совпал ответ на запрос инструмента")


def decision(api, route, command, expected, *, save=False):
    row = api(route, {"agent": "build", "action": "shell", "resources": [command],
                      "save": [PREFIX] if save else []})["data"]
    if row["effect"] != expected:
        raise AssertionError(("Неожиданное решение", expected, row["effect"]))
    if expected == "ask":
        pending = api(route)["data"]
        if len(pending) != 1 or pending[0]["id"] != row["id"] or (
                save and pending[0].get("save") != [PREFIX]):
            raise AssertionError("Не подтверждён ожидающий запрос")
        api(f"{route}/{row['id']}/reply", {"decision": "always" if save else "reject"})
    if api(route)["data"]:
        raise AssertionError("Остался вопрос")


def baseline(binary, version, plugin, provider, ready):
    check_once_reply()
    # Проверяем исходные предложения сохранить маску. Реальных одобрений команд нет.
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp).resolve()
        project = base / "project"
        project.mkdir()
        plain = isolated_env(base / "home")
        subprocess.run(["git", "init", "-q"], cwd=project, env=plain, check=True)
        subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                        "commit", "-q", "--allow-empty", "-m", "root"], cwd=project, env=plain, check=True)
        (project / "repo").mkdir()
        config = Path(plain["XDG_CONFIG_HOME"]) / "opencode" / "opencode.json"
        config.parent.mkdir(parents=True)
        # Реальный пакет установки закреплён отдельно от профиля в этом репозитории.
        downstream = Path(__file__).resolve().parents[2] / "downstream"
        sys.path.insert(0, str(downstream))
        try:
            from project_profile_launch import configured_env
        finally:
            sys.path.pop(0)
        shipped = configured_env(plain, project, downstream / "templates/trusted-project-v2", version)
        active = dict(plain, OPENCODE_CONFIG_CONTENT=json.dumps({"plugins": [
            {"package": str(plugin), "options": {"root": str(project), "agent": "build"}}]}))
        profiles = [("none", plain), ("shipped", shipped), ("source", active)]
        pair = commands("a" * 40)
        # Сохранённое согласие создаём только после всех вызовов оболочки, через API решения.
        for source in ("ask", "allow", "deny", "seed", "saved"):
            settings = json.loads(LEGACY.read_bytes())
            if source in ("allow", "deny"):
                settings["permission"]["bash"].update(dict.fromkeys(pair, source))
            config.write_text(json.dumps({**settings, "provider": provider}), encoding="utf-8")
            for label, env in profiles[:1] if source == "seed" else profiles:
                if source == "ask":
                    for i, command in enumerate(pair):
                        with private_server(binary, project, env) as api:
                            if env is not plain:
                                ready(api)
                            wait_for_agent(api, project, "legacy")
                            _, rows = invoke(api, project, "shell", {"command": command},
                                             reject=("shell", [command]), capture_only=True)
                            if rows[0][2] != [PREFIX]:
                                raise AssertionError(("Область сохранения", i, rows[0][2]))
                with private_server(binary, project, env) as api:
                    if env is not plain:
                        ready(api)
                    wait_for_agent(api, project, "legacy")
                    session = api("/api/session", {"agent": "build",
                                  "location": {"directory": str(project)}})["data"]["id"]
                    route = f"/api/session/{session}/permission"
                    expected = {"deny": "deny", "ask": "ask", "seed": "ask"}.get(
                        source, "allow" if env is plain else "ask")
                    for command in pair[:1] if source == "seed" else pair:
                        decision(api, route, command, expected, save=source == "seed")
                    print(json.dumps({"revision_source": source, "profile": label,
                                      "version": version, "effect": expected,
                                      "shell_rejections": 2 if source == "ask" else 0,
                                      "ui_prompts": None}), flush=True)


def shipped_preview(binary, provider, ready):
    """Фактический комплект поставки. Только решения, без выполнения и без сохранения."""
    from project_profile_launch import configured_env
    downstream = Path(__file__).resolve().parents[2] / "downstream"
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp).resolve()
        project = base / "project"
        project.mkdir()
        plain = isolated_env(base / "home")
        subprocess.run(["git", "init", "-q"], cwd=project, env=plain, check=True, timeout=15)
        shipped = configured_env(plain, project, downstream / "templates/trusted-project-v2",
                                 "2.4.6", preview=True)
        config = Path(plain["XDG_CONFIG_HOME"]) / "opencode" / "opencode.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        probes = commands("a" * 40) + ["git status --short", "git status --short --branch"]
        for initial in ("allow", "ask", "deny"):
            rules = json.loads(LEGACY.read_bytes())
            rules["permission"]["bash"].update(dict.fromkeys(probes, initial))
            config.write_text(json.dumps({**rules, "provider": provider}), encoding="utf-8")
            matrix = []
            for env in (plain, shipped):
                with private_server(binary, project, env) as api:
                    if env is shipped:
                        ready(api)
                    wait_for_agent(api, project, "legacy")
                    saved = api("/api/permission/saved")["data"]
                    session = api("/api/session", {"agent": "build",
                                  "location": {"directory": str(project)}})["data"]["id"]
                    route = f"/api/session/{session}/permission"
                    decisions = []
                    for cmd in probes:
                        row = api(route, {"agent": "build", "action": "shell", "resources": [cmd],
                                         "save": [], "metadata": {"previewCall": {
                                             "tool": "shell", "input": {"command": cmd}}}})["data"]
                        decisions.append(row["effect"])
                        if row["effect"] == "ask":
                            pending, = api(route)["data"]
                            if pending["id"] != row["id"] or pending["resources"] != [cmd]:
                                raise AssertionError("Чужой запрос прогноза")
                            api(route + "/" + row["id"] + "/reply", {"decision": "reject"})
                        if api(route)["data"] or api("/api/permission/saved")["data"] != saved:
                            raise AssertionError("Прогноз оставил запрос или изменил согласия")
                    matrix.append(decisions)
            expected = ["deny"] * 4 if initial == "deny" else ["ask", "ask", "allow", "ask"]
            if matrix != [[initial] * 4, expected]:
                raise AssertionError(("Изменилась поставка, требуется разбор решений", matrix))
            print(json.dumps({"initial": initial, "shipped_preview": dict(zip(
                ("verify", "refs", "short", "branch"), matrix[1])), "executed": False,
                "deployment_authorized": False, "ui_prompts": None}), flush=True)
