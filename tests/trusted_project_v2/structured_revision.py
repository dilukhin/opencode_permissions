"""Два запроса на чтение в доверенном дочернем репозитории. Только на стенде."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

from revision_trial import commands, invoke, decision
from run_opencode_v2_permissions import LEGACY, isolated_env, private_server, wait_for_agent
from revision_reader import observe, read, reader, require
from setup_manifest import empty_manifest
from setup_workspace_trust import _change
from toolchain_state import canonical_state_dir

HERE = Path(__file__).resolve().parent


def fixture(parent, env, *, plain=False):
    parent.mkdir()
    target = parent / "repo"
    target.mkdir()

    def git(directory, *args):
        return subprocess.check_output([str(reader.executable()), *args], cwd=directory, env=env,
                                       stdin=subprocess.DEVNULL, timeout=15).strip().decode("ascii")

    def commit(directory, name):
        git(directory, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-q", "--allow-empty", "-m", name)
        return git(directory, "rev-parse", "HEAD")

    for directory in ((target,) if plain else (parent, target)):
        git(directory, "init", "-q", "--initial-branch=main")
    if not plain:
        commit(parent, "parent")
    old = commit(target, "previous")
    head = commit(target, "current")
    require(old != head)
    state = canonical_state_dir()
    require(state.resolve().is_relative_to(parent.parent / "home"))
    state.mkdir(parents=True)
    (state / "manifest.json").write_text(json.dumps(empty_manifest()))
    _change(state, "add", str(parent), ["git_read"])
    try:
        observe(parent)
    except ValueError:
        pass
    else:
        raise AssertionError("Доверие родителю перешло на вложенную копию")
    if plain:
        _change(state, "remove", str(parent))
    _change(state, "add", str(target), ["git_read"])
    missing = observe(parent)
    # refs отсутствует. Git может успеть напечатать HEAD до ошибки второй ссылки.
    try:
        read(parent, missing, {"mode": "refs"})
    except ValueError:
        pass
    else:
        raise AssertionError("Выдан неполный результат")
    git(target, "update-ref", "refs/remotes/origin/main", old)
    return state, head, old


def reader_checks(parent, state, head, old):
    binding = observe(parent)
    target = parent / "repo"
    refs = {"mode": "refs"}
    verify = {"mode": "verify", "oid": old}

    def blocked(request, *, expected=binding):
        with patch.object(subprocess, "run") as launch:
            try:
                read(parent, expected, request)
            except (ValueError, OSError):
                launch.assert_not_called()
                return
        raise AssertionError("Нет отказа до запуска Git")

    for bad in ({}, {"mode": "refs", "oid": old}, {"mode": "verify"}, {"mode": "status"},
                {**refs, "path": ".."}, {**refs, "background": True}, {**refs, "args": []},
                {**refs, "workdir": "."}, {**verify, "oid": old + "\n"}, {**verify, "oid": "HEAD"},
                {**verify, "oid": old + "; echo fixture"}, {**verify, "oid": old[:-1]}):
        blocked(bad)
    blocked(refs, expected={**binding, "parent": "changed"})
    if binding["parent_git"] is None:
        (parent / ".git").mkdir()
        try:
            blocked(refs)
        finally:
            (parent / ".git").rmdir()
    blocked(refs, expected={**binding, "target": {**binding["target"], "git": "changed"}})
    config = target / ".git/config"
    original = config.read_bytes()
    try:
        config.write_bytes(original + b"\n[core]\n fsmonitor = false\n")
        blocked(refs)
    finally:
        config.write_bytes(original)
    alternate = target / ".git/objects/info/alternates"
    alternate.touch(exist_ok=False)
    try:
        blocked(verify)
    finally:
        alternate.unlink()
    _change(state, "update", str(target), ["test"])
    blocked(refs)
    _change(state, "update", str(target), ["git_read"])
    # Даже полная копия тех же файлов по тому же пути не наследует доверие.
    original_dir = parent / "saved"
    target.rename(original_dir)
    try:
        shutil.copytree(original_dir, target)
        blocked(refs)
    finally:
        if target.exists():
            target.rename(parent / "untrusted")
        original_dir.rename(target)

    observed = 0

    def revoke_before_launch(directory):
        nonlocal observed
        observed += 1
        baseline = observe(directory)
        _change(state, "remove", str(target))
        return baseline

    # Одна проверка пройдена. Между ней и запуском владелец отзывает доверие.
    with patch("revision_reader.observe", side_effect=revoke_before_launch):
        blocked(verify)
    require(observed == 2)
    _change(state, "add", str(target), ["git_read"])
    with patch.dict(os.environ, {"GIT_DIR": str(parent / ".git"), "PATH": str(parent),
                                 "GIT_CONFIG_COUNT": "1", "GIT_TRACE2_EVENT": "0"}):
        require(read(parent, binding, refs) == [head, old])
        require(read(parent, binding, verify) == [old])
        require(read(parent, binding, {"mode": "verify", "oid": "a" * 40})
                == {"status": "unconfirmed", "git_exit": 1})
    # Отзыв после запуска. Результат успешного чтения остаётся у исполнителя.
    real_run = subprocess.run

    def revoke(*args, **kwargs):
        result = real_run(*args, **kwargs)
        _change(state, "remove", str(target))
        return result

    with patch.object(subprocess, "run", side_effect=revoke) as launched:
        try:
            read(parent, binding, refs)
        except ValueError:
            require(launched.call_count == 1)
        else:
            raise AssertionError("Результат выдан после отзыва")
    blocked(verify)
    _change(state, "add", str(target), ["git_read"])
    require(observe(parent) == binding)
    return binding


def package_trial(package, plugin, parent, binding):
    package.mkdir()
    # Меняем только одноразовую копию модуля, не профиль установки.
    code = (plugin / "profile.js").read_text(encoding="utf-8")
    before = 'e.tool === "git_status" || writeActions.has(e.tool)'
    anchor = '          const active = e.source && call?.tool === "git_status"'
    require(code.count(before) == code.count(anchor) == 1)
    code = code.replace(before, 'e.tool === "git_revision" || ' + before)
    # У каталога без Git нет собственного проекта Git. Привязка только
    # к точной папке сеанса и выбранной дочерней копии. Никаких льгот на файлы.
    project = "path.relative(root, ctx.location.project.directory)"
    files = '      if (e.action !== "edit" && e.action !== "grep") return'
    require(code.count(project) == code.count(files) == 1)
    code = 'import spec from "./binding.js"\n' + code.replace(
        project, f'(spec.binding.parent_git !== null && {project})').replace(
        files, '      if (spec.binding.parent_git === null) return\n' + files)
    code = code.replace(anchor, """          if (e.source && call?.tool === "git_revision" && !e.metadata?.reason &&
              only && only === resource(call.input)) return
""" + anchor)
    (package / "profile.js").write_text('import {resource} from "./revision_resource.js"\n' + code,
                                        encoding="utf-8")
    shutil.copyfile(HERE / "revision_entry.js", package / "entry.js")
    shutil.copyfile(HERE / "revision_resource.js", package / "revision_resource.js")
    manifest = json.loads((plugin / "package.json").read_bytes())
    manifest["exports"] = {".": "./entry.js", "./server": "./entry.js"}
    (package / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    python = Path(sys.executable).resolve(strict=True)
    source = HERE / "revision_reader.py"
    spec = {"root": str(parent), "python": str(python), "reader": str(source), "binding": binding,
            "pythonDigest": hashlib.sha256(python.read_bytes()).hexdigest(),
            "digest": hashlib.sha256(source.read_bytes()).hexdigest()}
    (package / "binding.js").write_text("export default " + json.dumps(spec) + "\n", encoding="utf-8")


def exercise_revisions(binary, plugin, provider, ready, *, plain=False):
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp).resolve()
        parent, package = base / "parent", base / "package"
        env = isolated_env(base / "home")
        with patch.dict(os.environ, {k: env[k] for k in ("LOCALAPPDATA", "XDG_STATE_HOME")}):
            state, head, old = fixture(parent, env, plain=plain)
            if plain:
                (parent / "outside.txt").write_text("sample\n", encoding="utf-8")
            binding = reader_checks(parent, state, head, old)
            package_trial(package, plugin, parent, binding)
        shutil.copyfile(HERE / "revision_policy.mjs", package / "revision_policy.mjs")
        subprocess.run(["node", "revision_policy.mjs"], cwd=package, env=env, check=True, timeout=30)
        config = Path(env["XDG_CONFIG_HOME"]) / "opencode" / "opencode.json"
        config.parent.mkdir(parents=True)
        pair = commands(old)
        requests = [{"mode": "verify", "oid": old}, {"mode": "refs"}]
        unknown = "a" * 40
        env["OPENCODE_CONFIG_CONTENT"] = json.dumps({
            "plugins": [{"package": str(package), "options": {"root": str(parent), "agent": "build"}}],
            "policies": [{"action": "experimental.permission.save", "resource": name, "effect": "deny"}
                         for name in ("git_revision:*", "shell:git --no-optional-locks *")]})

        def check(request, values=None, reject=None):
            result, pending = invoke(api, parent, "git_revision", request, reject=reject)
            if values is None:
                if result["status"] != "error" or any(s in json.dumps(result) for s in (head, old)
                                                       if s != request.get("oid")):
                    raise AssertionError(("Нет подтверждения отказа", request["mode"], result["status"]))
            else:
                if result["status"] != "completed" or pending:
                    raise AssertionError(("Нет результата", request["mode"], result["status"]))
                output = "".join(p.get("text", "") for p in result["content"])
                require(output.strip().splitlines() == values)

        for tool, shell in [("allow", "allow"), ("ask", "allow"), ("allow", "ask"),
                            ("deny", "allow"), ("allow", "deny")]:
            settings = json.loads(LEGACY.read_bytes())
            settings["permission"]["git_revision"] = dict.fromkeys(("refs", "verify"), tool)
            settings["permission"]["bash"].update(dict.fromkeys(pair + commands(unknown), shell))
            config.write_text(json.dumps({**settings, "provider": provider}), encoding="utf-8")
            with private_server(binary, parent, env) as api:
                ready(api)
                wait_for_agent(api, parent, "legacy")
                if tool == shell == "allow":
                    session = api("/api/session", {"agent": "build",
                                  "location": {"directory": str(parent)}})["data"]["id"]
                    for cmd in pair:
                        decision(api, f"/api/session/{session}/permission", cmd, "ask")
                        failed, rows = invoke(api, parent, "shell", {"command": cmd},
                                              reject=("shell", [cmd]))
                        require(failed["status"] == "error" and not rows[0][2])
                    for _ in range(2):
                        check(requests[0], [old])
                        check(requests[1], [head, old])
                    check({"mode": "verify", "oid": unknown},
                          ["Коммит не подтверждён локально (код Git 1). Причина не установлена."])
                    print(json.dumps({"parent_git": not plain, "unconfirmed": 1,
                                      "direct_shell_asks": 2, "verified_revision_results": 4,
                                      "revision_asks": 0, "ui_prompts": None}), flush=True)
                    _change(state, "remove", str(parent / "repo"))
                    for request in requests:
                        check(request)
                    check({"mode": "verify", "oid": unknown})
                    _change(state, "add", str(parent / "repo"), ["git_read"])
                else:
                    for command, request in zip(pair, requests):
                        reject = None
                        if tool == "ask":
                            reject = ("git_revision", [request["mode"]])
                        elif shell == "ask":
                            reject = ("shell", [command])
                        check(request, reject=reject)
                print(json.dumps({"revision_modes": 2, "tool": tool, "shell": shell,
                                  "ui_prompts": None, "deployment_authorized": False}), flush=True)
