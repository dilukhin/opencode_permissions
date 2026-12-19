"""Испытание отдельного инструмента без установки на компьютере пользователя."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

from opencode_v2_fixture_task import CALLS
from paired_task import perform
from run_opencode_v2_permissions import LEGACY, isolated_env, private_server, wait_for_agent

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "downstream"))
import project_git_status as reader
from setup_manifest import empty_manifest
from setup_workspace_trust import _change
from toolchain_state import canonical_state_dir


def stage(project, plugin, package, env):
    package.mkdir()
    with patch.dict(os.environ, {k: env[k] for k in ("LOCALAPPDATA", "XDG_STATE_HOME")}):
        state = canonical_state_dir()
        if not state.resolve().is_relative_to(project.parent / "home"):
            raise AssertionError("Проверка вне временного каталога")
        state.mkdir(parents=True)
        (state / "manifest.json").write_text(json.dumps(empty_manifest()))
        _change(state, "add", str(project), ["git_read"])
        spec = reader.prepare(project)
    if spec["digest"] != "1bda355050ac59eb947a3895b992f2dfdd2782252a684c8b50f961a16ff168a7":
        raise AssertionError("Не совпадают байты исполнителя")
    spec["pythonDigest"] = hashlib.sha256(Path(spec["python"]).read_bytes()).hexdigest()
    (package / "binding.js").write_text("export default " + json.dumps(spec) + "\n", encoding="utf-8")
    shutil.copyfile(plugin / "profile.js", package / "profile.js")
    shutil.copyfile(ROOT / "runtime/git_status/entry.js", package / "entry.js")
    manifest = json.loads((plugin / "package.json").read_bytes())
    manifest["exports"] = {".": "./entry.js", "./server": "./entry.js"}
    (package / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    return state


def blocked(api, project, mode, *, ask=False):
    CALLS[:] = [("git_status", {"mode": mode})]
    command = "git status --short --branch" if mode == "branch" else "git status --short"
    session = api("/api/session", {
        "agent": "build", "model": {"providerID": "fixture", "id": "fixture"},
        "location": {"directory": str(project)}})["data"]["id"]
    route = f"/api/session/{session}"
    api(route + "/prompt", {"text": "Check the local status."})
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        waiting = api(route + "/permission")["data"]
        if waiting:
            if (not ask or len(waiting) != 1 or waiting[0]["action"] != "shell"
                    or waiting[0]["resources"] != [command] or waiting[0].get("save")):
                raise AssertionError("Неожиданный запрос инструмента")
            api(route + "/permission/" + waiting[0]["id"] + "/reply", {"decision": "reject"})
            ask = False
            continue
        messages = api(route + "/message?order=asc")["data"]
        if any(m["type"] == "idle" for m in messages):
            tools = [p for m in messages if m["type"] == "assistant" for p in m["content"] if p["type"] == "tool"]
            if (not ask and len(tools) == 1 and tools[0]["name"] == "git_status"
                    and tools[0]["state"]["status"] == "error"
                    and all(s not in json.dumps(tools) for s in ("sample.txt", "sample-branch"))):
                return
            raise AssertionError(("Нет подтверждения отказа", [t["state"]["status"] for t in tools]))
        time.sleep(0.1)
    raise AssertionError("Нет решения после отзыва")


def check_registry(api, project, state):
    # Только запрос решения. Ни одна из проверяемых команд не выполняется.
    path = state / "workspace-trust.json"
    original = path.read_bytes()
    session = api("/api/session", {"agent": "build", "location": {"directory": str(project)}})["data"]["id"]
    route = f"/api/session/{session}/permission"
    cases = [
        ("edit", [str(path)], "deny"), ("edit", ["sample.txt", path.name], "deny"),
        ("write", [path.name.upper()], "deny"), ("apply_patch", [path.name], "deny"),
        ("shell", ["echo fixture > workspace-trust.json"], "deny"),
    ]
    for verb in ("add", "update", "remove"):
        cases.append(("shell", [f"toolchainctl workspace-trust {verb} fixture"], "ask"))
    for action, resources, expected in cases:
        row = api(route, {"agent": "build", "action": action, "resources": resources, "save": []})["data"]
        if row["effect"] != expected:
            raise AssertionError(("Нет ограничения для реестра", action, row["effect"]))
        if expected == "ask":
            api(f"{route}/{row['id']}/reply", {"decision": "reject"})
    if api(route)["data"] or path.read_bytes() != original:
        raise AssertionError("Проверка оставила вопрос или изменила запись доверия")
    print(json.dumps({"registry_decisions": len(cases), "registry_unchanged": True}), flush=True)


def exercise_status(binary, plugin, provider, ready):
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp).resolve()
        project, package = base / "project", base / "package"
        project.mkdir()
        env = isolated_env(base / "home")
        git = str(reader.executable())
        subprocess.run([git, "init", "-q", "--initial-branch=sample-branch"], cwd=project, env=env, check=True)
        subprocess.run([git, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                        "commit", "-q", "--allow-empty", "-m", "fixture"], cwd=project, env=env, check=True)
        state = stage(project, plugin, package, env)
        config = Path(env["XDG_CONFIG_HOME"]) / "opencode" / "opencode.json"
        config.parent.mkdir(parents=True)
        settings = json.loads(LEGACY.read_bytes())
        settings["permission"]["git_status"] = "allow"
        settings["permission"]["bash"]["toolchainctl workspace-trust *"] = "allow"
        config.write_text(json.dumps({**settings, "provider": provider}), encoding="utf-8")
        env["OPENCODE_CONFIG_CONTENT"] = json.dumps({
            "plugins": [{"package": str(package), "options": {"root": str(project), "agent": "build"}}],
            "policies": [{"action": "experimental.permission.save", "resource": name, "effect": "deny"}
                         for name in ("git_status:*", "shell:git status*", "edit:*")]})
        saved = list(CALLS)
        try:
            with private_server(binary, project, env) as api:
                ready(api)
                wait_for_agent(api, project, "legacy")
                check_registry(api, project, state)
                for mode in ("short", "branch"):
                    (project / "sample.txt").write_text("sample\n")
                    CALLS[2] = ("git_status", {"mode": mode})
                    perform(api, project, expect_edit=False, branch=mode == "branch")
                    print(json.dumps({"structured_git": mode, "tools": 5, "answers": 0}), flush=True)
                _change(state, "remove", str(project))
                for mode in ("short", "branch"):
                    blocked(api, project, mode)
                    print(json.dumps({"live_revocation": mode, "deployment_authorized": False}), flush=True)
            # Проверяем исходный запрет и запрос с действующим git_read на том же каталоге.
            _change(state, "add", str(project), ["git_read"])
            for effect in ("deny", "ask"):
                settings["permission"]["bash"]["git status*"] = effect
                config.write_text(json.dumps({**settings, "provider": provider}), encoding="utf-8")
                with private_server(binary, project, env) as api:
                    ready(api)
                    wait_for_agent(api, project, "legacy")
                    for mode in ("short", "branch"):
                        blocked(api, project, mode, ask=effect == "ask")
                        print(json.dumps({"preserved_status_decision": effect, "mode": mode}), flush=True)
        finally:
            CALLS[:] = saved
