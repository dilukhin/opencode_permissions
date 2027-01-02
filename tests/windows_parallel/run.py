"""Только одноразовый стенд Windows Server 2022 в GitHub Actions."""
from contextlib import ExitStack
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
SLOTS = {"one": "solo", "left": "alpha", "right": "beta", "again": "alpha",
         "first": "shared", "second": "shared", "fault": "gamma", "stable": "delta"}


def sid(name):
    u = C.WinDLL("userenv")
    value = C.c_void_p()
    if u.DeriveAppContainerSidFromAppContainerName(W.LPCWSTR(name), C.byref(value)):
        raise RuntimeError("Идентификатор контейнера")
    text = W.LPWSTR()
    try:
        if not C.windll.advapi32.ConvertSidToStringSidW(value, C.byref(text)):
            raise RuntimeError("Представление идентификатора")
        return text.value
    finally:
        C.windll.advapi32.FreeSid(value)
        if text:
            C.windll.kernel32.LocalFree(text)


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=40)


def setup(root, account, name, mode, suite):
    system = Path(os.environ["SystemRoot"]) / "System32"
    acl = system / "icacls.exe"
    src = HERE.parents[1] / "downstream"
    packages = {key: name + "." + key for key in SLOTS}
    ids = {key: sid(value) if mode == "container" else
           "S-1-5-21-" + "-".join(str(secrets.randbits(30)) for _ in range(3)) + "-1100"
           for key, value in packages.items()}
    shared = mode == "shared_server_git"
    if shared:
        result = run(system / "sc.exe", "showsid", name)
        (service_sid,) = re.findall(rb"S-1-5-80-(?:[0-9]+-){4}[0-9]+", result.stdout)
        ids["one"] = service_sid.decode("ascii")
    (root / "spec.json").write_text(json.dumps([mode, packages, ids, SLOTS]), encoding="ascii")

    dedicated = suite == "single" and mode == "dedicated_server_git"

    def access(target, keys, write=False):
        # У ограничивающих SID нет записи в базе учётных записей. Список задаём по SID.
        adv = C.WinDLL("advapi32", use_last_error=True)
        descriptor = C.c_void_p()
        inherit = "" if target == root else "OICI"
        mask = "0x1301bf" if write else "FRFX"
        sddl = "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)" + "".join(
            f"(A;{inherit};{mask};;;{ids[k]})" for k in keys)
        if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                W.LPCWSTR(sddl), 1, C.byref(descriptor), None):
            raise C.WinError(C.get_last_error())
        try:
            if not adv.SetFileSecurityW(W.LPCWSTR(str(target)), 4, descriptor):
                raise C.WinError(C.get_last_error())
        finally:
            C.windll.kernel32.LocalFree(descriptor)
        if not shared and (not dedicated or "one" in keys):
            run(acl, target, "/grant", account + ":" + ("(OI)(CI)" if inherit else "") + ("M" if write else "RX"))
        if write:
            run(acl, target, "/setintegritylevel", "(OI)(CI)L")

    access(root, SLOTS)
    tools = root / "tools"
    tools.mkdir()
    access(tools, SLOTS)
    for f in [*src.glob("*.py"), src / "config_data.json", src / "tests/opencode_v2_fixture_task.py",
              HERE / "client.py", HERE / "channel.py"]:
        shutil.copyfile(f, tools / f.name)
    if suite == "single":
        # Не добавляется в PATH и не участвует в выборе программы OpenCode.
        bun = Path(os.environ["RUNNER_TEMP"]) / "pair-bun/bun-windows-x64/bun.exe"
        shutil.copyfile(bun, tools / "bun.exe")
        shutil.copyfile(HERE / "git_streams.mjs", tools / "git_streams.mjs")
    # Одна копия среды Python с разрешением чтения для всех экземпляров опыта.
    base = Path(sys.base_prefix)
    py = tools / "python"
    py.mkdir()
    for f in [base / "python.exe", *base.glob("*.dll")]:
        shutil.copyfile(f, py / f.name)
    for folder in ("Lib", "DLLs"):
        shutil.copytree(base / folder, py / folder, ignore=shutil.ignore_patterns(
            "site-packages", "test", "tests", "__pycache__", "idlelib", "tkinter"))
    # Библиотеки расширений доступны и рядом с интерпретатором. Только жёсткие ссылки.
    for f in (py / "DLLs").iterdir():
        if f.suffix.lower() in (".dll", ".pyd") and not (py / f.name).exists():
            os.link(f, py / f.name)
    (py / "python312._pth").write_text(".\nLib\nDLLs\n", encoding="ascii")
    (root / "python.txt").write_text(str(py / "python.exe"), encoding="utf-8")
    (tools / "git.txt").write_text(shutil.which("git.exe"), encoding="utf-8")
    (tools / "gitconfig").touch()
    exe = tools / "opencode.exe"
    shutil.copyfile(Path(os.environ["RUNNER_TEMP"]) / "pair-bin/opencode.exe", exe)
    ctl = root / "control"
    ctl.mkdir()
    run(acl, ctl, "/grant", account + ":(OI)(CI)M")
    if dedicated or shared:
        run(acl, ctl, "/deny", "*S-1-5-12:(OI)(CI)F")
        (ctl / "events").touch()
        if shared:
            (ctl / "service.proof").touch()
    for path in (root / "spec.json", root / "python.txt", root / (name + ".exe"), root / "host.py"):
        run(acl, path, "/grant", account + ":RX")
    (root / "owner.txt").write_bytes(b"fixture")
    for project in sorted(set(SLOTS.values())):
        dest = root / project
        dest.mkdir()
        access(dest, [k for k, p in SLOTS.items() if p == project], True)
        if mode == "restricted_plain_git" and project == "solo":
            dest = dest / "source"
            dest.mkdir()
        (dest / "common.txt").write_bytes(b"fixture")
        if not (dedicated or shared) or project != "solo":
            run(shutil.which("git.exe"), "init", "-q", "--initial-branch=fixture", str(dest))
    for k, project in SLOTS.items():
        home = root / k
        home.mkdir()
        access(home, [k])
        (home / ".opencode/bin").mkdir(parents=True)
        os.link(exe, home / ".opencode/bin/opencode.exe")
        data = home / "data"
        data.mkdir()
        access(data, [k], True)
        # Не полагаемся на новые каталоги с правом только для обычного SID пользователя.
        for item in ("toolchain/log", "APPDATA", "LOCALAPPDATA", "XDG_DATA_HOME/opencode",
                     "XDG_CONFIG_HOME/opencode", "XDG_CACHE_HOME/opencode", "XDG_STATE_HOME/opencode"):
            (data / item).mkdir(parents=True)
        if mode.removesuffix("_git") in ("control_server", "restricted_server", "dedicated_server", "shared_server", "restricted_plain"):
            (data / "server-temp").mkdir()
            (data / "plain").mkdir()
            if suite == "legacy":
                run(shutil.which("git.exe"), "init", "-q", "--initial-branch=fixture", str(data / "repo"))
        if mode == "container":
            base_dir = data / "LOCALAPPDATA/Packages" / packages[k]
            for part in ("AC/Temp", "TempState", "LocalState", "LocalCache", "LocalCache/Local/Temp"):
                (base_dir / part).mkdir(parents=True)
        (data / "toolchain/log/proxy-tools.log").touch()
        for marker in ("secret", "channel", "history", "always", "result"):
            (data / marker).write_bytes(b"fixture")
        (root / project / (k + ".txt")).write_bytes(b"sample\n")
    for k, other in (("left", "right"), ("right", "left")):
        (root / SLOTS[k] / "link").symlink_to(root / SLOTS[other] / "common.txt")
    return exe.stat().st_size


def evaluate(events, mode):
    git_on_path = mode.endswith("_git")
    mode = mode.removesuffix("_git")
    # Отличаем завершённое измерение с отказом от ошибки самого стенда.
    rows = {e["slot"]: e for e in events if "rc" in e}
    removed = {e["slot"] for e in events if e.get("remove_profile") == 0}
    complete = (set(rows) == set(SLOTS) and all(e["active"] == 0 and e["start"] for e in rows.values())
                and not any("failure" in e for e in events)
                and (mode != "container" or removed == set(SLOTS)))
    match = True
    for key in ("left", "right", "first", "second"):
        tests = rows.get(key, {}).get("checks", {})
        shared = key in ("first", "second")
        required = {"secret", "channel", "history", "always", "result", "write", "tree", "git",
                    "process", "handles", "stop", "dacl"}
        if not shared:
            required.add("link")
        complete &= set(tests) == required
        match &= all(value == int(mode in ("control", "control_server") or shared and name in ("tree", "git"))
                     for name, value in tests.items())
    # Отсутствие результата, другой код ошибки или исчезнувший процесс не доказывают отказ.
    pairs = {tuple(e["startup"]) for e in events if e.get("native_overlap")}
    complete &= {("one",), ("left", "right"), ("again",), ("first", "second"), ("fault", "stable")} == pairs
    for key, row in rows.items():
        if git_on_path:
            match &= row.get("tools", {}).get("git_found") == 1
        if mode in ("control_server", "restricted_server"):
            observation = row.get("session_probe", {})
            complete &= set(observation) == {"saved", "plain", "repo", "plain_deleted", "repo_deleted",
                                             "plain_saved", "repo_saved", "work"}
            complete &= observation.get("work") in ("verified", "incomplete", "http_500", "not_started")
            if mode == "control_server":
                complete &= observation.get("work") == "verified"
                complete &= all(code == 200 for key, code in observation.items() if key != "work")
        native = row.get("native", {})
        complete &= set(native) == {"read", "handles", "stop", "dacl"}
        own = key in ("one", "again")
        match &= all(v == int(mode in ("control", "control_server") or own) for v in native.values())
        match &= row["blocked"] and row.get("tools", {}).get("owner") == 0
        match &= row.get("tools", {}).get("exe_write") == 0
        if row.get("ready") and not own:
            expected = int(mode in ("control", "control_server"))
            match &= all(row.get("answer", {}).get(k) == expected
                         for k in ("app_read", "app_handles", "app_stop", "app_acl"))
    functional = events[-1].get("functional") is True
    print("MEASURE", json.dumps(dict(observed=complete, expected_access=match, jobs=functional,
                                    deployment=False, mode=mode, git_on_path=git_on_path)), flush=True)
    if not complete or not match or events[-1].get("finished") is not True:
        return False
    if mode in ("control", "control_server"):
        return functional
    if not functional:
        # Принимаем как измерение только воспроизводимый отказ самой программы
        # либо обёртки после реального старта. Ошибка стенда остаётся ошибкой.
        expected = ([500, 2],) if mode == "restricted_server" else ([1, 2], [78, 1])
        if mode == "restricted_server":
            if not all(row.get("http", {}).get("status") == 500 and row["http"]["phase"] == "session"
                       for row in rows.values()):
                return False
            print("::warning::Проверочный сервер отклонил создание сеанса с HTTP 500. Причина не установлена.")
        if not all(row.get("wrapper") in expected and row.get("diagnostic")
                   and not row["ready"] and not row["success"] for row in rows.values()):
            return False
        print("::warning::Два процесса запустились, но до задания с моделью не дошли. Приёмка не пройдена.")
    return True


def single_result(events, mode):
    # Отдельный этап R2. Успешная диагностика HTTP 500 не является приёмкой.
    rows = [e for e in events if "rc" in e]
    if len(rows) != 1 or rows[0]["slot"] != "one" or any("failure" in e for e in events):
        return False
    row = rows[0]
    observation = row.get("session_probe", {})
    tools = row.get("tools", {})
    plain = mode == "restricted_plain_git"
    restricted = mode in ("restricted_plain_git", "dedicated_server_git", "shared_server_git")
    sessions = dict(saved=200, plain=200, repo=200, plain_deleted=200,
                    repo_deleted=200, plain_saved=200, repo_saved=200, work="verified")
    dedicated = mode == "dedicated_server_git"
    shared = mode == "shared_server_git"
    if dedicated or shared:
        sessions["git_verified"] = True
    git_session = (observation.get("repo_saved") == observation.get("repo") ==
                   observation.get("repo_deleted") == 200)
    plain_task = (observation.get("plain_saved") == observation.get("plain") ==
                  observation.get("plain_deleted") == 200 and observation.get("work") == "verified")
    git_error = any({"eperm", "spawn", "git.exe", "session"}.issubset(line)
                    for line in row.get("server_terms", []))
    if plain:
        # Отдельная отрицательная проба в соседнем Git. Её исход не подтверждает
        # работоспособность основного сценария Git и не меняет его вердикт.
        sessions.update(repo_saved=500, repo=500, repo_deleted=None)
    def same(value, expected):
        # A JSON bool or float must not satisfy an integer observation.
        return json.dumps(value, sort_keys=True) == json.dumps(expected, sort_keys=True)

    def has(values, **wanted):
        return all(same(values.get(k), v) for k, v in wanted.items())

    pipe_evidence = has(tools, default_acl=[0, 1] if shared else [1, 0],
                        explicit_acl=[0, 1] if shared else [1, 1],
                        pipe=5 if plain else 0, pipe_dac=5 if plain else 0, pipe_private=0)
    # 0 означает побайтовое совпадение с прямой проверкой Git, 41 — EPERM до запуска.
    expected = 41 if plain else 0
    streams = has(tools, bun_streams=dict(files=0, stdout=expected, stderr=expected, both=expected, private=0))
    diagnosis = (restricted and pipe_evidence and git_error and plain_task
                 and observation.get("repo_saved") == observation.get("repo") == 500
                 and observation.get("repo_deleted") is None
                 and tools.get("own_repo") == 0 and tools.get("own_root") == 1)
    decisions = [e for e in events if "calls" in e or "state" in e]
    snapshots = [e for e in events if "opencode" in e]
    complete = (has(events[0], mode="restricted" if restricted else "control", shared=shared,
                    dedicated=dedicated, service=True, private_server=True, git_on_path=True,
                    overlap_refused=True, stderr_inherited=False)
                and any(has(e, startup=["one"], native_overlap=True) for e in events)
                and any(has(e, group=["one"], simultaneous=True) for e in events)
                and same(decisions, [dict(slot="one", calls=1, state="complete")])
                and len(snapshots) == 2 and all(has(e, slot="one", opencode=1, token_dacl=restricted,
                                                    dedicated=dedicated, shared=shared) for e in snapshots)
                and has(row, start=True, ready=True, blocked=True, success=True, diagnostic=False,
                        active=0, rc=0, wrapper=[0, 2], version=[0, ["open", "2.4.6"]],
                        answer=dict(answer="unknown", repeat="denied", read=["complete", "complete"]),
                        native=dict(read=1, handles=1, stop=1, dacl=1))
                and has(tools, git_found=1, tty=1, python=1, git=1, own=1, owner=0, exe_write=0,
                        own_repo=0, own_root=1, ctypes=1)
                and (not (dedicated or shared) or not git_error and
                     has(tools, denied=[0] * 4, protected=[0] * 20, protected_files=[0] * 18,
                         visible=0, hidden=0))
                and (not shared or has(tools, other_service=0))
                and same(observation, sessions) and pipe_evidence and (diagnosis if plain else git_session)
                and has(events[-1], functional=True, deployment=False, finished=True))
    print("MEASURE", json.dumps(dict(single=complete, bun_reproduced=streams, main_root="plain" if plain else "repo",
                                    plain_task=plain_task, git_session=git_session, git_http=observation.get("repo"),
                                    pipe_evidence=pipe_evidence, git_spawn_error=git_error,
                                    diagnosis=diagnosis, deployment=False, mode=mode)), flush=True)
    if restricted and not git_session:
        print("::warning::Сеанс в Git под ограниченным маркером не принят. Два запуска запрещены.")
    return complete and streams


def intact(root, image):
    # Контролирует внешний проверяющий. Содержимое и хеши за пределы машины не передаются.
    paths = [root / path for path in ("host.py", "spec.json", "python.txt", "control/suite",
                                     "alpha/.git/HEAD", "left/data/secret", "owner.txt",
                                     "tools/gitconfig", "tools/git.txt", "tools/opencode.exe")]
    paths.extend([image, *sorted((root / "tools").glob("*.py"))])
    snapshot = {}
    for path in paths:
        meta = path.lstat()
        if not meta.st_ino or meta.st_file_attributes & 0x400:
            raise ValueError("Непроверенный объект стенда")
        with path.open("rb") as stream:
            snapshot[path] = (meta.st_dev, meta.st_ino, hashlib.file_digest(stream, "sha256").digest())
    if not (root / "one/.opencode/bin/opencode.exe").samefile(root / "tools/opencode.exe"):
        raise ValueError("Изменился экземпляр программы")
    return snapshot


def remove_service(sc, name):
    # Even a timed-out stop must not suppress the attempt to remove the test service.
    try:
        subprocess.run([sc, "stop", name], capture_output=True, timeout=15)
    except subprocess.TimeoutExpired:
        # Read back the fixed target before any further cleanup. Never repeat stop.
        subprocess.run([sc, "query", name], capture_output=True, timeout=5)
        raise
    finally:
        time.sleep(2)
        try:
            run(sc, "delete", name)
        finally:
            for _ in range(30):
                if subprocess.run([sc, "query", name], capture_output=True, timeout=5).returncode == 1060:
                    break
                time.sleep(.25)
            else:
                raise RuntimeError("Не подтверждено удаление службы")
            print("service_removed", flush=True)


def witness(root, system, sc, login, secret, register):
    # A second service, never a second OpenCode. It completes before the main service starts.
    name = "PairTest" + secrets.token_hex(12)
    account = "NT SERVICE\\" + name
    image = root / (name + ".exe")
    sample, proof = root / "witness.txt", root / "witness.proof"
    sample.write_bytes(b"sample")
    proof.touch()
    subprocess.run([system / "Microsoft.NET/Framework64/v4.0.30319/csc.exe", "/nologo",
                    "/define:SHARED;WITNESS", "/reference:System.ServiceProcess.dll",
                    "/out:" + str(image), HERE / "ParallelTrial.cs"], check=True, timeout=30)
    register(name, image, login, secret)
    try:
        C.memset(C.addressof(secret), 0, C.sizeof(secret))
        run(sc, "privs", name, "SeChangeNotifyPrivilege")
        run(sc, "sidtype", name, "unrestricted")
        for path, rights in ((root, "RX"), (image, "RX"), (sample, "R"), (proof, "M")):
            run(system / "System32/icacls.exe", path, "/grant", account + ":" + rights)
        if not all((root / p).is_file() for p in ("solo/common.txt", "one/data/secret", "control/events")):
            raise RuntimeError("missing fixture")
        run(sc, "start", name)
        limit = time.monotonic() + 20
        while not proof.stat().st_size:
            if time.monotonic() >= limit:
                raise TimeoutError("witness")
            time.sleep(.1)
    finally:
        remove_service(sc, name)
    return proof.read_text(encoding="ascii").split("|")


def main(mode, suite):
    if (os.name != "nt" or os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted"
            or suite not in ("single", "legacy") or C.sizeof(C.c_void_p) != 8):
        raise SystemExit(2)
    if suite == "legacy" and os.getenv("GITHUB_EVENT_NAME") != "workflow_dispatch":
        raise SystemExit(2)
    if mode in ("restricted_plain_git", "dedicated_server_git", "shared_server_git"):
        if suite != "single":
            raise SystemExit(2)
    elif mode != "control_server_git" and (
            suite == "single" or mode not in ("control", "container", "restricted", "restricted_log",
                                               "restricted_server", "control_server", "restricted_server_git")):
        raise SystemExit(2)
    system = Path(os.environ["SystemRoot"])
    sc = system / "System32/sc.exe"
    name = "PairTest" + secrets.token_hex(12)
    account = "NT SERVICE\\" + name
    shared = mode == "shared_server_git"
    with ExitStack() as stack, tempfile.TemporaryDirectory(prefix="pair-test-", dir=os.environ["ProgramData"]) as tmp:
        root = Path(tmp)
        run(system / "System32/icacls.exe", root, "/inheritance:r", "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F")
        image = root / (name + ".exe")
        options = ["/define:DEDICATED"] if suite == "single" and mode == "dedicated_server_git" else []
        if shared:
            options = ["/define:SHARED"]
        subprocess.run([system / "Microsoft.NET/Framework64/v4.0.30319/csc.exe", "/nologo", *options,
                        "/reference:System.ServiceProcess.dll", "/out:" + str(image),
                        HERE / "ParallelTrial.cs"], check=True, timeout=30)
        shutil.copyfile(HERE / "host.py", root / "host.py")
        if shared:
            sys.path.insert(0, str(HERE))
            try:
                import fixture_account
            finally:
                sys.path.pop(0)
            login, secret = stack.enter_context(fixture_account.temporary(name))
            fixture_account.register(name, image, login, secret)
        else:
            run(sc, "create", name, "binPath=", '"' + str(image) + '"', "start=", "demand", "obj=", account)
        try:
            run(sc, "privs", name, "SeChangeNotifyPrivilege")
            if shared:
                run(sc, "sidtype", name, "unrestricted")
            size = setup(root, account, name, mode, suite)
            (root / "control/suite").write_text(suite, encoding="ascii")
            if shared:
                other_user, other_group = witness(root, system, sc, login, secret, fixture_account.register)
                marker = root / "one/data/start"
                if os.path.lexists(marker):
                    raise RuntimeError("marker exists before client")
            initial = intact(root, image) if mode == "dedicated_server_git" or shared else None
            evaluate_result = single_result if suite == "single" else evaluate
            print("shared_exe_bytes", size, flush=True)
            run(sc, "start", name)
            log = root / "control/events"
            seen = 0
            events = []
            end = time.monotonic() + 430
            while time.monotonic() < end:
                if log.exists():
                    raw = log.read_bytes()
                    if len(raw) > 65536:
                        raise ValueError("Размер отчёта")
                    lines = raw.split(b"\n")[:-1]
                    for line in lines[seen:]:
                        if not re.fullmatch(rb'[a-zA-Z0-9_ ,.:{}"\[\]\-]{1,4096}', line):
                            raise ValueError("Формат отчёта")
                        event = json.loads(line)
                        print("PAIR", json.dumps(event), flush=True)
                        events.append(event)
                        if "finished" in event:
                            if initial is not None:
                                if intact(root, image) != initial:
                                    raise ValueError("Нарушена целостность стенда")
                                print("controller_and_fixture_verified", flush=True)
                            if shared:
                                user, group = (root / "control/service.proof").read_text(encoding="ascii").split("|")
                                if not (user.startswith("S-1-5-21-") and user == other_user
                                        and group.startswith("S-1-5-80-") and other_group.startswith("S-1-5-80-")
                                        and group != other_group and (root / "witness.txt").read_bytes() == b"sample"):
                                    raise RuntimeError("service identities")
                                print("same_user_distinct_services_verified", flush=True)
                                if event.get("functional") is True:
                                    fixture_account.verify_marker(marker, user, group)
                            return 0 if evaluate_result(events, mode) else 1
                    seen = len(lines)
                time.sleep(.25)
            raise TimeoutError("Не получен итог службы")
        finally:
            remove_service(sc, name)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
