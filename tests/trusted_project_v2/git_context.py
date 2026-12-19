"""Опыт на только что созданном репозитории. Не принимает путь или команду от агента."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "downstream"))
sys.path.insert(0, str(ROOT))
from setup_manifest import empty_manifest
from setup_workspace_trust import (_change, canonical_state_dir, observe_workspace,
                                   REGISTRY_NAME, WorkspaceTrustProvider)
from tools.workspace_trust import match_workspace_trust_fact


def permitted(project):
    try:
        observed = observe_workspace(str(project))
        fact = WorkspaceTrustProvider().lookup(observed)
        result = match_workspace_trust_fact(fact, observed)
        return result["matched"] and "git_read" in result["scopes"]
    except (OSError, ValueError, RuntimeError):
        return False


def identity(path, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if (not kind(info.st_mode) or not info.st_ino or path.resolve(strict=True) != path
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("Необычный объект в проверочном проекте")
    digest = None if directory else hashlib.sha256(path.read_bytes()).digest()
    return info.st_dev, info.st_ino, digest


def snapshot(project, executable):
    meta = project / ".git"
    if (not executable.is_absolute() or executable.is_relative_to(project.parent)
            or executable.name.lower() not in {"git", "git.exe"}):
        raise ValueError("Неизвестный исполняемый файл")
    return (identity(project, True), identity(meta, True), identity(meta / "config"),
            identity(executable))


def check_events(data):
    # Поток Trace2 остаётся в памяти. Не включаем строки событий в диагностику.
    try:
        events = [json.loads(line) for line in data.splitlines()]
        names = [e["event"] for e in events]
        commands = [e["name"] for e in events if e["event"] == "cmd_name"]
        exits = [e["code"] for e in events if e["event"] == "exit"]
    except (ValueError, KeyError, TypeError):
        raise AssertionError("Не удалось проверить события Git") from None
    if (names.count("start") != 1 or commands != ["status"] or exits != [0]
            or set(names) & {"child_start", "child_exit", "exec", "error", "alias"}):
        raise AssertionError("Не подтверждён одиночный status без внешних вызовов")


def status(project, executable, reference, env, *, decision, operation):
    options = {"short": (), "branch": ("--branch",)}
    if decision != "allow" or operation not in options:
        return None
    try:
        if snapshot(project, executable) != reference:
            return None
        if any(os.path.lexists(project / name) for name in (
                ".git/config.worktree", ".git/commondir", ".git/objects/info/alternates",
                ".gitmodules", ".gitattributes", "git", "git.exe", "git.bat", "git.cmd")):
            return None
    except (OSError, ValueError):
        return None
    # Только переменные одноразовой среды. PATH, настройки Git и параметры агента не наследуем.
    clean = {k: env[k] for k in ("SYSTEMROOT", "WINDIR", "HOME", "USERPROFILE", "TEMP", "TMP",
                                 "TMPDIR", "XDG_CONFIG_HOME") if k in env}
    clean.update(PATH=str(executable.parent), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                 GIT_ATTR_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0", GIT_DIR=str(project / ".git"),
                 GIT_WORK_TREE=str(project), LC_ALL="C", GIT_TRACE2_EVENT="2")
    # Не используем сохранённый результат lookup. Отзыв до повторного чтения должен сработать.
    if not permitted(project):
        return None
    result = subprocess.run(
        [str(executable), "--no-pager", "--no-optional-locks", "status", "--short", *options[operation]],
        cwd=project, env=clean, shell=False, stdin=subprocess.DEVNULL, capture_output=True,
        timeout=15, check=True)
    check_events(result.stderr)
    return result.stdout.splitlines()


def exercise_context(project, git, plain):
    probe = b'{"event":"start"}\n{"event":"cmd_name","name":"status"}\n{"event":"exit","code":0}\n'
    check_events(probe)
    for invalid in (b"", b"?", probe + b'{"event":"child_start"}', probe + b'{"event":"exec"}'):
        try:
            check_events(invalid)
        except AssertionError:
            continue
        raise AssertionError("Не отклонён неполный или посторонний вызов")
    # Только в испытании подставляем системные каталоги новой пустой установки.
    with patch.dict(os.environ, {k: plain[k] for k in ("XDG_STATE_HOME", "LOCALAPPDATA")}):
        state = canonical_state_dir()
        if not state.resolve().is_relative_to(project.parent / "home"):
            raise AssertionError("Состояние за пределами одноразового каталога")
        state.mkdir(parents=True, exist_ok=False)
        (state / "manifest.json").write_text(json.dumps(empty_manifest()), encoding="utf-8")
        exercise_registry(project, git, plain, state)


def exercise_registry(project, git, plain, state):
    # Эталон получен сразу после создания пустого проекта на чистом исполнителе CI.
    executable = Path(git).resolve(strict=True)
    reference = snapshot(project, executable)
    meta = project / ".git"
    config = meta / "config"
    original = config.read_bytes()
    sample = project / "sample.txt"
    sample.write_text("fixture\n", encoding="utf-8")
    index = meta / "index"
    before = identity(index)
    dirty = dict(plain, PATH=str(project), GIT_DIR=str(project / "absent"),
                 GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="status.showUntrackedFiles",
                 GIT_CONFIG_VALUE_0="no")
    blocked = 0

    def reject(decision="allow", operation="branch", expected=reference):
        nonlocal blocked
        with patch.object(subprocess, "run") as launch:
            value = status(project, executable, expected, plain, decision=decision, operation=operation)
            launch.assert_not_called()
        if value is not None:
            raise AssertionError("Ожидался отказ до запуска")
        blocked += 1

    reject()
    _change(state, "add", str(project), ["test"])
    reject()
    _change(state, "update", str(project), ["git_read"])
    if not permitted(project):
        raise AssertionError("Нет ожидаемого разрешения на чтение Git")
    for operation, prefix in (("short", []), ("branch", [b"## sample-branch"])):
        rows = status(project, executable, reference, dirty, decision="allow", operation=operation)
        if rows != prefix + [b"?? sample.txt"] or identity(index) != before:
            raise AssertionError("Не совпали данные Git или изменился индекс")
    sample.unlink()

    for effect in ("ask", "deny", None):
        reject(decision=effect)
    reject(operation="branch --ignored")
    for i in range(len(reference)):
        reject(expected=reference[:i] + (None,) + reference[i + 1:])
    for name in (".git/config.worktree", ".git/commondir", ".git/objects/info/alternates",
                 ".gitmodules", ".gitattributes", "git", "git.exe", "git.bat", "git.cmd"):
        path = project / name
        path.touch(exist_ok=False)
        try:
            reject()
        finally:
            path.unlink()
    # Никакие помощники не создаются. При изменённом файле запуск подменён заглушкой.
    for extra in (b"[core]\n fsmonitor = false", b"[include]\n path = absent",
                  b'[filter "fixture"]\n required = true', b"[core]\n hooksPath = absent"):
        try:
            config.write_bytes(original + b"\n" + extra + b"\n")
            reject()
        finally:
            config.write_bytes(original)
    if snapshot(project, executable) != reference or identity(index) != before:
        raise AssertionError("Исходное состояние не восстановлено")
    # Новый каталог по старому адресу не должен получить право прежнего проекта.
    old = project.with_name("previous")
    project.rename(old)
    try:
        project.mkdir()
        if permitted(project):
            raise AssertionError("Доверие перешло на другой каталог")
        project.rmdir()
    finally:
        old.rename(project)
    if not permitted(project):
        raise AssertionError("Исходный каталог не распознан")
    registry = state / REGISTRY_NAME
    valid = registry.read_bytes()
    try:
        registry.write_bytes(b"{")
        reject()
    finally:
        registry.write_bytes(valid)
    if not permitted(project):
        raise AssertionError("Не восстановлено исходное доверие")
    _change(state, "remove", str(project))
    reject()
    if permitted(project):
        raise AssertionError("Доверие сохранилось после отзыва")
    print(json.dumps({"fixed_git_calls": 2, "revocation_checked": True, "replacement_blocked": True,
                      "blocked_before_launch": blocked,
                      "trace2_child_starts": 0, "index_unchanged": True, "deployment_authorized": False}), flush=True)
