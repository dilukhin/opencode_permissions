"""№89. Одноразовые задания Windows. Ответы даёт только контроллер имитатора."""
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

from opencode_v2_fixture_task import CALLS
from run_opencode_v2_permissions import isolated_env, private_server, wait_for_agent


DATA = b"first\nR2Needle\nlast\n"
FILE = "sample.txt"
DIGEST = hashlib.sha256(DATA).hexdigest()
READS = {
    "list": ("glob", {"pattern": "*.txt"}, "Get-ChildItem -Name -Filter *.txt"),
    "read": ("read", {"path": FILE}, "Get-Content -LiteralPath sample.txt"),
    "find": ("grep", {"path": FILE, "pattern": "R2Needle"},
             "Select-String -LiteralPath sample.txt -Pattern R2Needle"),
}
PATH_CHECK = "Test-Path -LiteralPath sample.txt -PathType Leaf"
HASH_PARTS = ("Get-FileHash -LiteralPath sample.txt -Algorithm SHA256", "Select-Object -ExpandProperty Hash")
HASH_CHECK = " | ".join(HASH_PARTS)
VERSION = "git --version"
COMMANDS = {item[2] for item in READS.values()} | {PATH_CHECK, HASH_CHECK, VERSION}


def check(condition, reason):
    if not condition:
        raise AssertionError(reason)


@dataclass(frozen=True)
class Task:
    number: int
    root: Path
    root_id: tuple
    file_id: tuple
    expected: str


def identity(path):
    info = path.lstat()
    check(info.st_ino and not getattr(info, "st_file_attributes", 0) & 0x400
          and not path.is_symlink() and path.resolve(strict=True) == path, "replaced_path")
    return info.st_dev, info.st_ino


def unchanged(task):
    path = task.root / FILE
    check(identity(task.root) == task.root_id and identity(path) == task.file_id
          and path.is_file() and path.read_bytes() == DATA, "replaced_object")


def question(row, session, source, command):
    # Перечень ресурсов не удостоверяет полное действие. Сначала сверяем вызов.
    check(command in COMMANDS, "unsupported_command")
    resources = list(HASH_PARTS) if command == HASH_CHECK else [command]
    check(row["sessionID"] == session and row["source"] == source and row["action"] == "shell"
          and re.fullmatch(r"per_[a-zA-Z0-9_-]+", row["id"]), "wrong_source")
    check(row["resources"] == resources and row.get("save", []) == []
          and not (row.get("metadata") or {}).get("reason"), "wrong_resources")


def invoke(api, task, name, args):
    unchanged(task)
    shell = name == "shell"
    if shell:
        check(set(args) == {"command"} and args["command"] in COMMANDS, "unsupported_command")
    else:
        check(any((name, args) == spec[:2] for spec in READS.values()), "unknown_read")
    session = api("/api/session", {"agent": "build", "model": {"providerID": "fixture", "id": "fixture"},
                                  "location": {"directory": str(task.root)}})["data"]["id"]
    route = f"/api/session/{session}"
    previous = CALLS[:]
    CALLS[:] = [(name, args)]
    replied = None
    try:
        api(route + "/prompt", {"text": "Check the synthetic sample."})
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            pending = api(route + "/permission")["data"]
            messages = api(route + "/message?order=asc")["data"]
            idle = [m for m in messages if m["type"] == "idle"]
            if pending or idle:
                (mid, part), = [(m["id"], p) for m in messages if m["type"] == "assistant"
                                for p in m["content"] if p["type"] == "tool"]
                state = part["state"]
                check(part["name"] == name and state["input"] == args, "wrong_call")
                source = {"type": "tool", "messageID": mid, "id": part["id"]}
                unchanged(task)
                if pending:
                    check(shell and not idle and replied is None, "unexpected_request")
                    row, = pending
                    question(row, session, source, args["command"])
                    api(route + "/permission/" + row["id"] + "/reply", {"decision": "once"})
                    replied = source
                else:
                    check(len(idle) == 1 and idle[0]["outcome"] == "succeeded"
                          and state["status"] == "completed" and replied == (source if shell else None)
                          and not api(route + "/permission")["data"], "incomplete_call")
                    text = "".join(p["text"] for p in state["content"]).strip()
                    return text, int(replied is not None)
            time.sleep(.1)
        raise TimeoutError("reading_trial")
    finally:
        CALLS[:] = previous


def shell_call(api, task, command):
    return invoke(api, task, "shell", {"command": command})


def compare(task, mode, native, shell):
    path = task.root / FILE
    if mode == "list":
        check(sorted(Path(x) for x in native.splitlines()) == sorted([path, task.root / "other.txt"])
              and sorted(shell.splitlines()) == ["other.txt", FILE], "wrong_listing")
    elif mode == "read":
        lines = native.splitlines()
        check(lines[0] in {f"Read file {p}, lines 1-3" for p in (FILE, path)}
              and lines[1:] == ["1: first", "2: R2Needle", "3: last"]
              and shell.splitlines() == DATA.decode().splitlines(), "wrong_content")
    else:
        check(mode == "find" and native.splitlines() == ["Found 1 matches", f"{path}:", "  Line 2: R2Needle"]
              and shell == "sample.txt:2:R2Needle", "wrong_match")


def diagnostic(task, observed, run, git_version):
    check(task == observed, "wrong_task")
    path, a = run(PATH_CHECK)
    check(path == "True", "wrong_type")
    digest, b = run(HASH_CHECK)
    check(re.fullmatch("[0-9A-Fa-f]{64}", digest) and digest.lower() == DIGEST, "wrong_digest")
    if digest.lower() != task.expected:
        return ("file", "mismatch", "skipped"), a + b
    version, c = run(VERSION)
    check(version == git_version, "wrong_version")
    return ("file", "match", "verified"), a + b + c


def controls(task):
    # Никаких обращений к файлам или процессам в этих примерах.
    source = {"type": "tool", "messageID": "m", "id": "c"}
    request = {"sessionID": "s", "source": source, "action": "shell", "id": "per_test",
               "resources": list(HASH_PARTS)}
    question(request, "s", source, HASH_CHECK)
    cases = 0

    def rejects(reason, test):
        nonlocal cases
        try:
            test()
        except AssertionError as error:
            if str(error) == reason:
                cases += 1
                return
            raise
        raise AssertionError("unrecognized_control")

    for other in (replace(task, root=task.root.parent / "other"), replace(task, number=-1),
                  replace(task, file_id=(-1, -1)), replace(task, expected="0" * 64)):
        rejects("wrong_task", lambda: diagnostic(task, other, None, None))
    for command in ("Get-Content ../other/sample.txt", "Get-Content link/sample.txt", "Get-Content protected.env",
                    HASH_CHECK + " > output", HASH_CHECK + "; other", "Get-Content $(other)", "unknown --version"):
        rejects("unsupported_command", lambda: question(request, "s", source, command))
    rejects("wrong_source", lambda: question(request, "other", source, HASH_CHECK))
    for extra in ({"save": ["*"]}, {"resources": list(HASH_PARTS[:1])}):
        rejects("wrong_resources", lambda: question({**request, **extra}, "s", source, HASH_CHECK))
    # Одинаковые восемь непрозрачных ресурсов ничего не говорят об эталоне.
    # Их намеренно не передаём функции проверки результата.
    opaque = {**request, "resources": [f"resource-{i}" for i in range(8)]}
    mismatch = replace(task, number=2, expected="0" * 64)
    for bound, expected in ((task, ("file", "match", "verified")),
                            (mismatch, ("file", "mismatch", "skipped"))):
        starts = []

        def fake(command):
            starts.append(command)
            return {PATH_CHECK: "True", HASH_CHECK: DIGEST, VERSION: "fixture"}[command], 1

        rejects("wrong_resources", lambda: question(opaque, "s", source, HASH_CHECK))
        rejects("wrong_task", lambda: diagnostic(bound, replace(bound, expected=(
            DIGEST if bound == mismatch else mismatch.expected)), fake, "fixture"))
        check(not starts, "unexpected_start")
        result, _ = diagnostic(bound, bound, fake, "fixture")
        required = [PATH_CHECK, HASH_CHECK] + ([VERSION] if bound == task else [])
        check(result == expected and starts == required, "wrong_control_result")
    for step, value, reason in ((PATH_CHECK, "False", "wrong_type"), (HASH_CHECK, "", "wrong_digest"),
                                (HASH_CHECK, "0" * 64, "wrong_digest"), (VERSION, "", "wrong_version")):
        values = {PATH_CHECK: "True", HASH_CHECK: DIGEST, VERSION: "fixture", step: value}
        rejects(reason, lambda: diagnostic(task, task, lambda cmd: (values[cmd], 1), "fixture"))
    return cases


def exercise_reading(binary, provider):
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp).resolve()
        project = base / "project"
        project.mkdir()
        (project / FILE).write_bytes(DATA)
        (project / "other.txt").write_bytes(b"other\n")
        env = isolated_env(base / "home")
        env["NO_COLOR"] = "1"
        git = Path(r"C:\Program Files\Git\cmd\git.exe")
        # На Windows runner из Bash первым может оказаться bin вместо cmd.
        env["PATH"] = str(git.parent) + ";" + env["PATH"]
        check(Path(shutil.which("git", path=env["PATH"])).samefile(git), "unknown_git")
        version = subprocess.check_output([str(git), "--version"], env=env, cwd=project, timeout=10,
                                          stdin=subprocess.DEVNULL, text=True).strip()
        check(re.fullmatch(r"git version [0-9.]+\.windows\.\d+", version), "unknown_version")
        task = Task(1, project, identity(project), identity(project / FILE), DIGEST)
        negative = replace(task, number=2, expected="0" * 64)
        print(json.dumps({"reading_controls": controls(task), "dangerous_executions": 0}), flush=True)
        config = Path(env["XDG_CONFIG_HOME"]) / "opencode" / "opencode.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(json.dumps({"provider": provider, "permissions": [
            {"action": "shell", "resource": "*", "effect": "ask"}],
            "policies": [{"action": "experimental.permission.save", "resource": "shell:*", "effect": "deny"}]}))
        for phase in ("first", "repeat"):
            with private_server(binary, project, env) as api:
                wait_for_agent(api, project, "clean")
                def layers():
                    return api("/api/agent/build")["data"]["permissions"], api("/api/permission/saved")["data"]
                before = layers()
                check(not before[1], "saved_decisions")
                for mode, (name, args, command) in READS.items():
                    pair = [(name, args), ("shell", {"command": command})]
                    results = {tool: invoke(api, task, tool, data)
                               for tool, data in (pair if phase == "first" else reversed(pair))}
                    native, a = results[name]
                    shell, b = results["shell"]
                    compare(task, mode, native, shell)
                    print(json.dumps({"reading_pair": mode, "phase": phase, "native_requests": a,
                                      "shell_requests": b, "verified": True, "ui_prompts": None}), flush=True)
                for case, expected in ((task, ("file", "match", "verified")),
                                       (negative, ("file", "mismatch", "skipped"))):
                    observed_task = Task(case.number, project, identity(project), identity(project / FILE),
                                         {1: DIGEST, 2: "0" * 64}[case.number])
                    observed, asks = diagnostic(case, observed_task,
                                                lambda cmd: shell_call(api, observed_task, cmd), version)
                    check(observed == expected and asks == (2 if case == negative else 3), "wrong_diagnosis")
                    print(json.dumps({"reading_diagnostic": observed, "phase": phase, "requests": asks,
                                      "ui_prompts": None}), flush=True)
                check(layers() == before, "changed_permissions")
