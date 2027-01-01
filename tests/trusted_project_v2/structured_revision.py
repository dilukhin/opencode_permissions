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


def fixture(parent, env, *, plain=False, repository="repo"):
    require(repository in ("repo", "sample"))
    parent.mkdir()
    target = parent / repository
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
        observe(parent, repository)
    except ValueError:
        pass
    else:
        raise AssertionError("Доверие родителю перешло на вложенную копию")
    if plain:
        _change(state, "remove", str(parent))
    _change(state, "add", str(target), ["git_read"])
    missing = observe(parent, repository)
    # refs отсутствует. Git может успеть напечатать HEAD до ошибки второй ссылки.
    try:
        read(parent, missing, {"mode": "refs"})
    except ValueError:
        pass
    else:
        raise AssertionError("Выдан неполный результат")
    git(target, "update-ref", "refs/remotes/origin/main", old)
    # Независимый положительный контроль в той же учебной копии. Без сети и оболочки.
    control = dict(env, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0")
    for args, values in ((["--verify", old + "^{commit}"], [old]), (["HEAD", "origin/main"], [head, old])):
        output = subprocess.check_output(
            [str(reader.executable()), "--no-optional-locks", "-C", repository, "rev-parse", *args],
            cwd=parent, env=control, stdin=subprocess.DEVNULL, timeout=15)
        require(output.decode("ascii").splitlines() == values)
    return state, head, old


def scan_checks(parent, state, binding, head, old):
    from revision_reader import fixture_metadata
    repository = binding["repository"]
    target = parent / repository
    refs = {"mode": "refs"}
    verify = {"mode": "verify", "oid": old}

    def response(code, output, reverse=False):
        events = [{"event": "start"}, {"event": "cmd_name", "name": "rev-parse"},
                  {"event": "exit", "code": code}]
        if reverse:
            events.reverse()
        return subprocess.CompletedProcess([], code, output, "\n".join(map(json.dumps, events)).encode())

    good = response(0, f"{head}\n{old}\n".encode())
    for request, reply in ((refs, good), (verify, response(0, (old + "\n").encode())),
                           (verify, response(1, b""))):
        for when in (2, 3):
            scans = 0

            def revoke(meta):
                nonlocal scans
                scans += 1
                if scans == when:
                    require(_change(state, "remove", str(target)))
                return fixture_metadata(meta)

            with patch("revision_reader.fixture_metadata", side_effect=revoke), \
                    patch.object(subprocess, "run", return_value=reply) as launch:
                try:
                    read(parent, binding, request)
                except ValueError:
                    require(scans == when and launch.call_count == when - 2)
                else:
                    raise AssertionError("Результат выдан после отзыва при обходе")
            require(_change(state, "add", str(target), ["git_read"]))
            require(observe(parent, repository) == binding)

    for request, reply in ((refs, response(0, f"{head}\v{old}\n".encode())),
                           (verify, response(1, b"", reverse=True))):
        with patch.object(subprocess, "run", return_value=reply) as launch:
            try:
                read(parent, binding, request)
            except ValueError:
                require(launch.call_count == 1)
            else:
                raise AssertionError("Принят повреждённый ответ Git")


def reader_checks(parent, state, head, old, repository="repo"):
    binding = observe(parent, repository)
    target = parent / repository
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
    blocked(refs, expected={**binding, "repository": "../other"})
    blocked({**refs, "repository": repository})
    if binding["parent_git"] is None:
        (parent / ".git").mkdir()
        try:
            blocked(refs)
        finally:
            (parent / ".git").rmdir()
        ancestor = parent.parent / ".git"
        for directory in (True, False):
            if directory:
                ancestor.mkdir()
            else:
                ancestor.touch(exist_ok=False)
            try:
                blocked(refs)
            finally:
                ancestor.rmdir() if directory else ancestor.unlink()
    scan_checks(parent, state, binding, head, old)
    # Подменяем байты по тому же пути, подставной файл никогда не запускаем.
    candidate = parent.parent / "test-git"
    candidate.write_bytes(b"fixture-a")
    with patch.object(reader, "executable", return_value=candidate):
        recorded = observe(parent, repository)
        candidate.write_bytes(b"fixture-b")
        blocked(refs, expected=recorded)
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

    def revoke_before_launch(directory, name):
        nonlocal observed
        observed += 1
        baseline = observe(directory, name)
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
    require(observe(parent, repository) == binding)
    return binding


def package_trial(package, plugin, parent, binding, *, route=False):
    package.mkdir()
    # Общие защитные функции экспортируются только из одноразовой копии.
    code = (plugin / "profile.js").read_text(encoding="utf-8")
    (package / "profile.js").write_text(
        code + "\nexport {guardTrust, key, protectedName, writeActions}\n", encoding="utf-8")
    shutil.copyfile(HERE / "revision_entry.js", package / "entry.js")
    shutil.copyfile(HERE / "revision_resource.js", package / "revision_resource.js")
    manifest = json.loads((plugin / "package.json").read_bytes())
    manifest["exports"] = {".": "./entry.js", "./server": "./entry.js"}
    (package / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    python = Path(sys.executable).resolve(strict=True)
    source = HERE / "revision_reader.py"
    dependency = Path(reader.__file__).resolve(strict=True)
    spec = {"route": route, "blockLog": str(package / "blocks"), "launchLog": str(package / "launches"),
            "dependency": str(dependency), "dependencyDigest": hashlib.sha256(dependency.read_bytes()).hexdigest(),
            "root": str(parent), "python": str(python), "reader": str(source), "binding": binding,
            "pythonDigest": hashlib.sha256(python.read_bytes()).hexdigest(),
            "digest": hashlib.sha256(source.read_bytes()).hexdigest()}
    (package / "binding.js").write_text("export default " + json.dumps(spec) + "\n", encoding="utf-8")


def exercise_revisions(binary, plugin, provider, ready, *, plain=False, route=False):
    repository = "sample" if route else "repo"
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp).resolve()
        parent, package = base / "parent", base / "package"
        env = isolated_env(base / "home")
        with patch.dict(os.environ, {k: env[k] for k in ("LOCALAPPDATA", "XDG_STATE_HOME")}):
            state, head, old = fixture(parent, env, plain=plain, repository=repository)

            (parent / "sample.txt").write_text("sample\n", encoding="utf-8")
            binding = reader_checks(parent, state, head, old, repository)
            package_trial(package, plugin, parent, binding, route=route)
        shutil.copyfile(HERE / "revision_policy.mjs", package / "revision_policy.mjs")
        subprocess.run(["node", "revision_policy.mjs"], cwd=package, env=env, check=True, timeout=30)
        blocks = package / "blocks"
        blocks.write_bytes(b"")
        launches = package / "launches"
        launches.write_bytes(b"")  # Не учитываем имитацию запусков в revision_policy.
        config = Path(env["XDG_CONFIG_HOME"]) / "opencode" / "opencode.json"
        config.parent.mkdir(parents=True)
        pair = commands(old, repository)
        requests = [{"mode": "verify", "oid": old}, {"mode": "refs"}]
        unknown = "a" * 40
        env["OPENCODE_CONFIG_CONTENT"] = json.dumps({
            "plugins": [{"package": str(package), "options": {"root": str(parent), "agent": "build"}}],
            "policies": [{"action": "experimental.permission.save", "resource": name, "effect": "deny"}
                         for name in ("git_revision:*", "shell:git --no-optional-locks *")]})

        def layers(server):
            agents = server("/api/agent")["data"]
            rules, = [a["permissions"] for a in agents if a["id"] == "build"]
            return rules, server("/api/permission/saved")["data"]

        def control():
            # Та же копия, те же команды и правила. Отличается только режим стенда.
            original = base / "control"
            package_trial(original, plugin, parent, binding, route=False)
            options = json.loads(env["OPENCODE_CONFIG_CONTENT"])
            options["plugins"][0]["package"] = str(original)
            baseline = dict(env, OPENCODE_CONFIG_CONTENT=json.dumps(options))
            questions = 0
            with private_server(binary, parent, baseline) as server:
                ready(server)
                wait_for_agent(server, parent, "legacy")
                stamp = layers(server)
                for _ in range(2):
                    for command in pair:
                        failed, rows = invoke(server, parent, "shell", {"command": command},
                                              reject=("shell", [command]))
                        require(failed["status"] == "error" and not rows[0][2])
                        questions += len(rows)
                require(layers(server) == stamp and questions == 4)
            return stamp, questions

        def check(request, values=None, reject=None, *, once=None):
            previous = blocks.read_bytes()
            if route:
                command = commands(request.get("oid", old), repository)[request["mode"] == "refs"]
                result, pending = invoke(api, parent, "shell", {"command": command}, reject=reject, once=once)
            else:
                result, pending = invoke(api, parent, "git_revision", request, reject=reject, once=once)
            blocked = shell == "deny" and (tool == "allow" or once is not None)
            marker = (request["mode"] + "\n").encode() if blocked else b""
            require(blocks.read_bytes() == previous + marker)
            if once is not None:
                require(all(save == [] for _, _, save in pending))
            if values is None:
                if result["status"] != "error" or any(s in json.dumps(result) for s in (head, old)
                                                       if s != request.get("oid")):
                    raise AssertionError(("Нет подтверждения отказа", request["mode"], result["status"]))
            else:
                if result["status"] != "completed" or pending:
                    raise AssertionError(("Нет результата", request["mode"], result["status"]))
                output = "".join(p.get("text", "") for p in result["content"])
                require(output.strip().splitlines() == (["git_revision"] if route else []) + values)

        from itertools import product
        for tool, shell in product(("allow", "ask", "deny"), repeat=2):
            settings = json.loads(LEGACY.read_bytes())
            settings["permission"]["git_revision"] = dict.fromkeys(("refs", "verify"), tool)
            settings["permission"]["bash"].update(dict.fromkeys(pair + commands(unknown, repository), shell))
            config.write_text(json.dumps({**settings, "provider": provider}), encoding="utf-8")
            if route and tool == shell == "allow":
                stamp, control_asks = control()
            with private_server(binary, parent, env) as api:
                ready(api)
                wait_for_agent(api, parent, "legacy")
                if tool == shell == "allow":
                    if route:
                        require(layers(api) == stamp)
                    session = api("/api/session", {"agent": "build",
                                  "location": {"directory": str(parent)}})["data"]["id"]
                    for cmd in pair:
                        decision(api, f"/api/session/{session}/permission", cmd, "ask")
                        if route:
                            # Без живого вызова инструмент не должен менять решение для строки.
                            continue
                        failed, rows = invoke(api, parent, "shell", {"command": cmd},
                                              reject=("shell", [cmd]))
                        require(failed["status"] == "error" and not rows[0][2])
                    before = launches.stat().st_size
                    for _ in range(2):
                        check(requests[0], [old])
                        check(requests[1], [head, old])
                    require(launches.stat().st_size == before + 4)
                    if route:
                        require(layers(api) == stamp)
                        print(json.dumps({"same_rules": True, "control_asks": control_asks,
                                          "control_rejections": 4, "routed_asks": 0, "routed_verified": 4,
                                          "ui_prompts": None}), flush=True)
                    check({"mode": "verify", "oid": unknown},
                          ["Коммит не подтверждён локально (код Git 1). Причина не установлена."])
                    print(json.dumps({"parent_git": not plain, "unconfirmed": 1,
                                      "routed": route, "direct_shell_asks": 0 if route else 2, "verified_revision_results": 4,
                                      "revision_asks": 0, "ui_prompts": None}), flush=True)
                    _change(state, "remove", str(parent / repository))
                    for request in requests:
                        check(request)
                    check({"mode": "verify", "oid": unknown})
                    _change(state, "add", str(parent / repository), ["git_read"])
                else:
                    marker_start = blocks.stat().st_size
                    before = launches.stat().st_size
                    stamp = layers(api)
                    once_count = 0
                    for command, request in zip(pair, requests):
                        reject = None
                        if tool == "ask":
                            reject = ("git_revision", [request["mode"]])
                        elif tool == "allow" and shell == "ask":
                            reject = ("shell", [command])
                        check(request, reject=reject)
                        if tool == "ask" and shell in ("ask", "deny"):
                            # Продолжение только после точного вопроса инструмента.
                            # Второй вопрос отклоняем, до Git дело не доходит.
                            check(request, once=reject, reject=("shell", [command]) if shell == "ask" else None)
                            once_count += 1
                    require(launches.stat().st_size == before and layers(api) == stamp)
                    if once_count:
                        print(json.dumps({"routed": route, "shell": shell, "revision_once": once_count,
                                          "shell_rejections": once_count if shell == "ask" else 0,
                                          "shell_blocks": len(blocks.read_bytes()[marker_start:].splitlines()),
                                          "reader_launches": 0, "saved_unchanged": True}), flush=True)
                print(json.dumps({"revision_modes": 2, "routed": route, "tool": tool, "shell": shell,
                                  "ui_prompts": None, "deployment_authorized": False}), flush=True)
