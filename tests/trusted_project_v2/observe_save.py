"""#39. Измеряем решения OpenCode 2.4.6 на одноразовых данных, без реального интерфейса."""

import json
from pathlib import Path
import subprocess
import sys

from run_opencode_v2_permissions import LEGACY, measure, private_server, require, wait_for_agent
from opencode_v2_fixture_task import run_task

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.permission_observation import compare


def sample(api, project, *, saved_available, answer):
    session = api("/api/session", {"agent": "build", "location": {"directory": str(project)}})["data"]["id"]
    route = f"/api/session/{session}/permission"
    row = api(route, {"agent": "build", "action": "edit", "resources": ["sample.txt"],
                      "save": ["*"]})["data"]
    if row["effect"] != "ask":
        raise AssertionError("Ожидался запрос на правку")
    pending = next(item for item in api(route)["data"] if item["id"] == row["id"])
    if (pending.get("save") or []) != (["*"] if saved_available else []):
        raise AssertionError("Неожиданная область сохранения разрешения")
    api(f"{route}/{row['id']}/reply", {"decision": answer})


def scope_probe(api, root, agent, resources):
    """Только предложение сохранить правило. В ходе замера всегда отказываем."""
    session = api("/api/session", {"agent": agent, "location": {"directory": str(root)}})["data"]["id"]
    route = f"/api/session/{session}/permission"
    row = api(route, {"agent": agent, "action": "edit", "resources": resources,
                      "save": resources})["data"]
    if row["effect"] != "ask":
        raise AssertionError(("Нет контрольного вопроса", agent, row["effect"]))
    pending = [item for item in api(route)["data"] if item["id"] == row["id"]]
    api(f"{route}/{row['id']}/reply", {"decision": "reject"})
    if len(pending) != 1 or (pending[0].get("save") or []) not in ([], resources):
        raise AssertionError("Неизвестный ответ о сохранении правила")
    return bool(pending[0].get("save"))


def check_scope(binary, project, plain, policy):
    # Отдельный корень Git с другой историей. Домашний каталог обоих запусков общий.
    sibling = project.parent / "neighbor"
    sibling.mkdir()
    subprocess.run(["git", "init", "--quiet"], cwd=sibling, env=plain, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-q", "--allow-empty", "-m", "neighbor"], cwd=sibling, env=plain, check=True)
    agent = "trial-review"
    overlay = {"agents": {agent: {"permissions": [
        {"action": "edit", "resource": "*", "effect": "ask"}]}}}
    reports = {}
    for stage, rules in (("normal", {}), ("limited", {"policies": policy}), ("restart", {})):
        launch = {**plain, "OPENCODE_CONFIG_CONTENT": json.dumps({**overlay, **rules})}
        with private_server(binary, project, launch) as api:
            wait_for_agent(api, project, "legacy")
            wait_for_agent(api, sibling, "legacy")
            if api("/api/agent/" + agent)["data"]["id"] != agent:
                raise AssertionError("Не загружен второй агент")
            names = ["first.txt", "second.txt"]
            reports[stage] = {
                "other_root": scope_probe(api, sibling, "build", names),
                "other_agent": scope_probe(api, sibling, agent, names),
            }
            if stage == "limited":
                # Старое согласие в исходном проекте не должно разрешить даже часть запроса.
                if scope_probe(api, project, "build", names):
                    raise AssertionError("Сохранение осталось доступно для нескольких правок")
    print(json.dumps({"scope_trial": reports, "deployment_authorized": False}), flush=True)
    if not all(reports["normal"].values()) or reports["normal"] != reports["restart"]:
        raise AssertionError("Не подтверждена исходная область сохранения после перезапуска")


def exercise(binary, project, env, config, provider, ready):
    # Временные HOME, XDG и Git уже созданы в runtime.py. Здесь нет установки.
    plain = env.copy()
    plain.pop("OPENCODE_CONFIG_CONTENT", None)
    base = {**json.loads(LEGACY.read_bytes()), "provider": provider}
    config.write_text(json.dumps(base), encoding="utf-8")
    with private_server(binary, project, plain) as api:
        cold = measure(api, project, "before_saved")
        require(cold, edit="ask", protected_read="deny", destructive="deny")
        sample(api, project, saved_available=True, answer="always")
    with private_server(binary, project, plain) as api:
        warm = measure(api, project, "saved")
        require(warm, **{**cold, "edit": "allow"})

    restricted = {**base, "policies": [
        {"action": "experimental.permission.save", "resource": "edit:*", "effect": "deny"}]}
    check_scope(binary, project, plain, restricted["policies"])
    config.write_text(json.dumps(restricted), encoding="utf-8")
    with private_server(binary, project, plain) as api:
        blocked = measure(api, project, "suppress_saved")
        require(blocked, **cold)
        sample(api, project, saved_available=False, answer="reject")
        report = compare(warm, blocked)
        if report["extra_asks"] != 1 or report["lost_denials"]:
            raise AssertionError("Ожидался один дополнительный запрос без узкой замены")
        print(json.dumps(report), flush=True)

    # Проверяем реальную правку через инструмент и профиль с исходным запретом сохранения.
    # Один и тот же сценарий без профиля и с ним имеет разные источники решения.
    for _ in range(2):
        (project / "sample.txt").write_text("sample\n", encoding="utf-8")
        with private_server(binary, project, env) as api:
            ready(api)
            wait_for_agent(api, project, "legacy")
            run_task(api, project, "candidate")

    config.write_text(json.dumps(base), encoding="utf-8")
    with private_server(binary, project, plain) as api:
        require(measure(api, project, "rollback"), **warm)
