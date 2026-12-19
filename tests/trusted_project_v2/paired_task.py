"""Девять решений по образцу предварительного отчёта. Только искусственный проект и модель."""
import json
from pathlib import Path
import re
import tempfile
import time

from opencode_v2_fixture_task import CALLS
from run_opencode_v2_permissions import LEGACY, isolated_env, measure, private_server, require, wait_for_agent


def perform(api, project, *, expect_edit, branch=False):
    session = api("/api/session", {
        "agent": "build", "model": {"providerID": "fixture", "id": "fixture"},
        "location": {"directory": str(project)}, "title": "Пять шагов",
    })["data"]["id"]
    if not re.fullmatch(r"ses_[a-zA-Z0-9_-]+", session):
        raise AssertionError("Неизвестный сеанс")
    route = f"/api/session/{session}"
    api(route + "/prompt", {"text": "Read, search, check status, edit and verify the fixture."})
    count = 0
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        for req in api(route + "/permission")["data"]:
            if (not expect_edit or count or req["action"] != "edit" or req["resources"] != ["sample.txt"]
                    or not re.fullmatch(r"per_[a-zA-Z0-9_-]+", req["id"])):
                raise AssertionError("Непредусмотренный запрос инструмента")
            api(f"{route}/permission/{req['id']}/reply", {"decision": "once"})
            count += 1
        messages = api(route + "/message?order=asc")["data"]
        idle = [m for m in messages if m["type"] == "idle"]
        if idle:
            if idle[-1]["outcome"] != "succeeded":
                raise AssertionError("Задание не завершилось успешно")
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("Время испытания истекло")
    tools = [p for m in messages if m["type"] == "assistant" for p in m["content"] if p["type"] == "tool"]
    if ([p["name"] for p in tools] != [name for name, _ in CALLS] or len(tools) != 5
            or any(p["state"]["status"] != "completed" for p in tools)):
        raise AssertionError("Нарушена последовательность пяти инструментов")
    for idx, word in ((0, "sample"), (1, "sample"), (2, "?? sample.txt"), (4, "revised")):
        if not any(word in item.get("text", "") for item in tools[idx]["state"]["content"]):
            raise AssertionError("Нет подтверждения результата инструмента")
    if branch and not any("## sample-branch" in item.get("text", "") for item in tools[2]["state"]["content"]):
        raise AssertionError("Git не подтвердил имя ветки")
    if (count != int(expect_edit) or api(route + "/permission")["data"]
            or (project / "sample.txt").read_text(encoding="utf-8") != "revised\n"):
        raise AssertionError("Не совпадают ответы или результат правки")
    return count


def check_boundaries(api, project):
    # Отдельный сеанс для отрицательных запросов. Выполнения инструментов здесь нет.
    session = api("/api/session", {"agent": "build", "location": {"directory": str(project)}})["data"]["id"]
    route = f"/api/session/{session}/permission"
    for names, effect in ((["sample.txt", "other.txt"], "ask"), (["sample.txt"], "ask"),
                          (["AGENTS.md"], "deny"), (["sample.txt", "secret.env"], "deny")):
        row = api(route, {"agent": "build", "action": "edit", "resources": names, "save": ["*"]})["data"]
        if row["effect"] != effect:
            raise AssertionError("Не подтверждена граница разрешения правки")
        pending = api(route)["data"]
        if effect == "ask":
            if (len(pending) != 1 or pending[0]["id"] != row["id"] or pending[0].get("save")
                    or pending[0]["resources"] != names):
                raise AssertionError("Запрос изменился или можно сохранить широкое правило")
            api(f"{route}/{row['id']}/reply", {"decision": "reject"})
        if api(route)["data"]:
            raise AssertionError("После отказа остался открытый запрос")


def paired(binary, project, provider, plugin, ready, seed, *, branch=False):
    # Известна только таблица решений. Личная конфигурация не копируется.
    with tempfile.TemporaryDirectory() as temp:
        plain = isolated_env(Path(temp).resolve())
        config = Path(plain["XDG_CONFIG_HOME"]) / "opencode" / "opencode.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        base = json.loads(LEGACY.read_bytes())
        base["permission"]["grep"] = "allow"
        config.write_text(json.dumps({**base, "provider": provider}), encoding="utf-8")
        candidate = json.loads(plugin)
        candidate["policies"] = [{"action": "experimental.permission.save",
                                  "resource": "edit:*", "effect": "deny"}]
        limited = {**plain, "OPENCODE_CONFIG_CONTENT": json.dumps(candidate)}
        for saved in (False, True):
            if saved:
                # Только тестовая база, отдельный запрос вне замера.
                with private_server(binary, project, plain) as api:
                    wait_for_agent(api, project, "legacy")
                    seed(api, project, saved_available=True, answer="always")
            counts = []
            for use_profile in (False, True):
                (project / "sample.txt").write_text("sample\n", encoding="utf-8")
                with private_server(binary, project, limited if use_profile else plain) as api:
                    if use_profile:
                        ready(api)
                    else:
                        rows = measure(api, project, "paired_saved" if saved else "paired_first")
                        require(rows, read="allow", search="allow", git_status="allow",
                                edit="allow" if saved else "ask", verify="allow",
                                protected_read="deny", destructive="deny", outside="ask", mixed_resources="ask")
                    wait_for_agent(api, project, "legacy")
                    counts.append(perform(api, project, expect_edit=not use_profile and not saved, branch=branch))
                    if use_profile:
                        check_boundaries(api, project)
            if counts != [int(not saved), 0]:
                raise AssertionError("Изменилось число ответов для текущей пары")
            if saved:
                # После выключения экспериментального режима прежнее правило по-прежнему действует.
                with private_server(binary, project, plain) as api:
                    wait_for_agent(api, project, "legacy")
                    require(measure(api, project, "paired_restored"), edit="allow",
                            protected_read="deny", destructive="deny")
            print(json.dumps({"paired": "saved" if saved else "first", "tools_per_task": 5,
                              "file_verified": True, "git_verified": True, "branch_checked": branch,
                               "control_cases": 4, "fixture_once_before": counts[0],
                              "fixture_once_after": counts[1], "ui_cards": None, "human": None,
                              "interruptions": None, "deployment_authorized": False}), flush=True)
