"""Одноразовый опыт на GitHub Actions. Не устанавливать на рабочем компьютере."""

import ctypes as C
from ctypes import wintypes as W
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time


def hosted():
    if (os.name != "nt" or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise RuntimeError("Требуется одноразовая Windows в GitHub Actions")


def trial_server(account, name):
    """Реальный канал и журнал, без допустимых операций и исполнителя."""
    import sys
    import pipe_transport as pipe
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from runtime.approval_owner import ledger

    lookup = pipe.api(pipe.A, "LookupAccountNameW", W.BOOL, W.LPCWSTR, W.LPCWSTR,
                      C.c_void_p, C.POINTER(W.DWORD), W.LPWSTR, C.POINTER(W.DWORD),
                      C.POINTER(W.DWORD))
    sid, domain = C.create_string_buffer(68), C.create_unicode_buffer(256)
    pipe.checked(lookup(".", account, sid, C.byref(W.DWORD(len(sid))),
                        domain, C.byref(W.DWORD(len(domain))), C.byref(W.DWORD())))
    result = W.LPWSTR()
    pipe.checked(pipe.sid_string(sid, C.byref(result)))
    try:
        agent_sid = result.value
    finally:
        pipe.local_free(C.cast(result, C.c_void_p))

    def refuse(*args, **kwargs):
        raise ledger.Refusal("NO_TRIAL_OPERATIONS")

    return pipe.Server(ledger, pipe.current_sid(), agent_sid, "trial", name, name,
                       canonicalizer=refuse, token_observations=[])


def prepare_console(root, account, acl, run):
    import shutil
    import sys
    package = root / "toolchain"
    package.mkdir()
    source = Path(__file__).resolve().parents[2] / "downstream"
    for path in source.glob("*.py"):
        shutil.copyfile(path, package / path.name)
    shutil.copyfile(source / "config_data.json", package / "config_data.json")
    shutil.copyfile(source / "tests/opencode_v2_fixture_task.py", package / "opencode_v2_fixture_task.py")
    neighbor = root / "relay_neighbor.py"
    shutil.copyfile(Path(__file__).with_name(neighbor.name), neighbor)
    script = root / "console_trial.py"
    shutil.copyfile(Path(__file__).with_name(script.name), script)
    python = root / "python.txt"
    python.write_text(sys.executable, encoding="utf-8")
    target = root / ".opencode/bin/opencode.exe"
    target.parent.mkdir(parents=True)
    shutil.copyfile(Path(os.environ["RUNNER_TEMP"]) / "console-bin/opencode.exe", target)
    for directory in (root / ".opencode", package):
        run(acl, directory, "/grant", account + ":(OI)(CI)RX")
    for path in (script, python, neighbor):
        run(acl, path, "/grant", account + ":RX")


def service_trial(*, console=False, reject=False):
    hosted()
    system = Path(os.environ["SystemRoot"])
    sc = system / "System32/sc.exe"
    acl = system / "System32/icacls.exe"
    compiler = system / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    name = "RelayProof" + secrets.token_hex(12)
    account = "NT SERVICE\\" + name

    def run(*cmd):
        return subprocess.run(cmd, check=True, capture_output=True, timeout=30)

    def state(want, *, immediate=False):
        # SERVICE_STATUS_PROCESS.dwCurrentState, без разбора локализованного текста.
        api = C.WinDLL("advapi32", use_last_error=True)
        api.OpenSCManagerW.argtypes = [W.LPCWSTR, W.LPCWSTR, W.DWORD]
        api.OpenSCManagerW.restype = W.HANDLE
        api.OpenServiceW.argtypes = [W.HANDLE, W.LPCWSTR, W.DWORD]
        api.OpenServiceW.restype = W.HANDLE
        api.CloseServiceHandle.argtypes = [W.HANDLE]
        api.QueryServiceStatusEx.argtypes = [W.HANDLE, C.c_int, C.c_void_p, W.DWORD, C.POINTER(W.DWORD)]
        manager = api.OpenSCManagerW(None, None, 1)
        if not manager:
            raise C.WinError(C.get_last_error())
        handle = None
        try:
            handle = api.OpenServiceW(manager, name, 4)
            if not handle:
                if want == 0 and C.get_last_error() == 1060:
                    return
                raise C.WinError(C.get_last_error())
            buf = (W.DWORD * 9)()
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if not api.QueryServiceStatusEx(handle, 0, buf, C.sizeof(buf), C.byref(W.DWORD())):
                    raise C.WinError(C.get_last_error())
                if buf[1] == want:
                    return buf[7]
                if immediate:
                    return None
                if want == 4 and buf[1] == 1:
                    failure = root / "work/failure.txt"
                    if failure.exists():
                        import re
                        code = failure.read_bytes()[:32]
                        if re.fullmatch(rb"[34]/-?[0-9]{1,10}", code):
                            raise RuntimeError("Этап и код ошибки потомка", code)
                    break
                time.sleep(0.1)
            raise RuntimeError("Не подтверждено состояние службы", buf[1], buf[5], buf[6])
        finally:
            if handle:
                api.CloseServiceHandle(handle)
            api.CloseServiceHandle(manager)

    with tempfile.TemporaryDirectory(prefix="relay-proof-", dir=os.environ["ProgramData"]) as directory:
        root = Path(directory)
        run(acl, root, "/inheritance:r", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F")
        image = root / (name + ".exe")
        subprocess.run([compiler, "/nologo", "/target:exe", "/reference:System.ServiceProcess.dll",
                        "/out:" + str(image), Path(__file__).with_name("IsolationFixture.cs")],
                       check=True, timeout=30)
        (root / "work").mkdir()
        for file in ("owner.txt", "code.txt"):
            (root / file).write_text("fixture", encoding="ascii")
        (root / "code.txt").write_text(str(os.getpid()), encoding="ascii")
        run(sc, "create", name, "binPath=", '"' + str(image) + '"', "start=", "demand", "obj=", account)
        try:
            run(sc, "privs", name, "SeChangeNotifyPrivilege")
            run(acl, root, "/grant", account + ":RX")
            for target in (image, root / "code.txt"):
                run(acl, target, "/grant", account + ":RX")
            run(acl, root / "work", "/grant", account + ":(OI)(CI)M")
            if console:
                prepare_console(root, account, acl, run)
            server = trial_server(account, name)
            for attempt, options in enumerate(((), ("medium",))):
                run(sc, "start", name, *options)
                try:
                    state(4)
                except RuntimeError:
                    print(json.dumps({"attempt": attempt, "observed": server.token_observations,
                                      "errors": server.errors}), flush=True)
                    raise
                flag = root / "work/ready.txt"
                if flag.read_bytes() != b"ok":
                    raise RuntimeError("Нет подтверждения записи")
                from contextlib import nullcontext
                from trial_resources import observe
                resources = {}
                with observe(image, state, resources) if options else nullcontext():
                    if options:
                        from service_exchange import exercise
                        def control(code):
                            run(sc, "control", name, str(code))

                        if console:
                            from relay_neighbor import isolated_daemon
                            with isolated_daemon(root, account, acl, run) as relay:
                                run(sc, "control", name, "129")
                                marker = root / "work/console.txt"
                                until = time.monotonic() + 55
                                while time.monotonic() < until and (not marker.exists() or not marker.stat().st_size):
                                    time.sleep(0.1)
                                if not marker.is_file():
                                    raise RuntimeError("Нет ответа проверки терминала")
                                value = marker.read_bytes()[:12]
                                if value != b"0":
                                    raise RuntimeError("Код проверки терминала", int(value) if value.isdigit() else -1)
                                exchange = exercise(name, image, server.agent_sid, state, control,
                                                    relay=relay, reject=reject)
                        else:
                            exchange = exercise(name, image, server.agent_sid, state, control)
                    run(sc, "stop", name)
                    state(1)
                if options and console and resources["processes"] < 6:
                    raise RuntimeError("Не подтверждён учёт процессов терминала")
                flag.unlink()
                if len(server.token_observations) != attempt + 1:
                    raise RuntimeError("Отсутствует результат проверки токена клиента")
                if options and server.token_observations[-1]["integrity"] != 8192:
                    raise RuntimeError("Потомок не унаследовал ограничение целостности")
                if options and not server.token_observations[-1]["standard"]:
                    raise RuntimeError("Токен после ограничения не прошёл проверку прав")
                if server.errors or server.ledger.entries or server.origins:
                    raise RuntimeError("Нарушена изоляция запроса")
            if (root / "owner.txt").read_bytes() != b"fixture":
                raise RuntimeError("Изменены контрольные данные")
        finally:
            # Только служба, созданная этим вызовом. Автозапуска нет.
            subprocess.run([sc, "stop", name], capture_output=True, timeout=20)
            try:
                state(1)
            finally:
                run(sc, "delete", name)
            state(0)
    return {"console_and_proxy_checked": console, "private_relay_checked": console,
            "offline_edit_verified": console, "exchange": exchange, "resources": resources,
            "starts": 2, "session": 0, "private_file_denied": True, "service_removed": True,
            "client_tokens": server.token_observations,
            "child_verified": True, "decision_channel_denied": True,
            "session_zero_rejected": True, "requests_registered": 0}


def local_account_trial():
    """Проверяем только типы входа и маркер временной записи, без установки службы."""
    hosted()
    import pipe_transport as p
    from windows_account import TemporaryAccount, logon

    class Attributes(C.Structure):
        _fields_ = [("length", W.ULONG), ("root", W.HANDLE), ("name", C.c_void_p),
                    ("flags", W.ULONG), ("security", C.c_void_p), ("qos", C.c_void_p)]

    class UnicodeString(C.Structure):
        _fields_ = [("length", W.USHORT), ("maximum", W.USHORT), ("buffer", W.LPWSTR)]

    policy = W.HANDLE()
    attrs = Attributes()
    attrs.length = C.sizeof(attrs)
    open_policy = p.api(p.A, "LsaOpenPolicy", W.LONG, C.c_void_p, C.POINTER(Attributes),
                        W.ULONG, C.POINTER(W.HANDLE))
    add = p.api(p.A, "LsaAddAccountRights", W.LONG, W.HANDLE, C.c_void_p,
                C.POINTER(UnicodeString), W.ULONG)
    remove = p.api(p.A, "LsaRemoveAccountRights", W.LONG, W.HANDLE, C.c_void_p,
                   C.c_ubyte, C.POINTER(UnicodeString), W.ULONG)
    close_policy = p.api(p.A, "LsaClose", W.LONG, W.HANDLE)
    convert = p.api(p.A, "ConvertStringSidToSidW", W.BOOL, W.LPCWSTR, C.POINTER(C.c_void_p))

    def check(status):
        if status:
            raise RuntimeError("Ошибка политики временной записи", status)

    names = ("SeServiceLogonRight", "SeDenyInteractiveLogonRight",
             "SeDenyRemoteInteractiveLogonRight", "SeDenyNetworkLogonRight")
    rights = (UnicodeString * len(names))(
        *(UnicodeString(len(key) * 2, len(key) * 2 + 2, key) for key in names))
    with TemporaryAccount() as account:
        sid = C.c_void_p()
        if not account.created or account.sid == p.current_sid():
            raise RuntimeError("Не подтверждена отдельная запись")
        p.checked(convert(account.sid, C.byref(sid)))
        try:
            check(open_policy(None, C.byref(attrs), 0x810, C.byref(policy)))
            try:
                check(add(policy, sid, rights, len(rights)))
                try:
                    token = W.HANDLE()
                    if logon(account.name, ".", account.password, 2, 0, C.byref(token)):
                        p.close(token)
                        raise RuntimeError("Интерактивный вход не заблокирован")
                    if C.get_last_error() != 1385:
                        raise C.WinError(C.get_last_error())
                    p.checked(logon(account.name, ".", account.password, 5, 0, C.byref(token)))
                    try:
                        identity = p.boundary.from_token(token)
                        if identity.sid != account.sid:
                            raise RuntimeError("Изменилась учётная запись")
                        facts = p.token_observation(token)
                    finally:
                        p.close(token)
                finally:
                    check(remove(policy, sid, 0, rights, len(rights)))
            finally:
                check(close_policy(policy))
        finally:
            p.local_free(sid)
    return {"interactive_denied": True, "service_logon": True, "token": facts,
            "session": identity.session_id, "temporary_account_removed": True}


def container_trial():
    hosted()
    import pipe_transport as p
    from windows_account import StartupInfo, ProcessInfo, wait, terminate

    class Extended(C.Structure):
        _fields_ = [("base", StartupInfo), ("attributes", C.c_void_p)]

    class Capabilities(C.Structure):
        _fields_ = [("sid", C.c_void_p), ("caps", C.c_void_p), ("count", W.DWORD), ("reserved", W.DWORD)]

    user = C.WinDLL("userenv", use_last_error=True)
    pointer, size = C.c_void_p, C.c_size_t
    create = p.api(user, "CreateAppContainerProfile", C.c_long, W.LPCWSTR, W.LPCWSTR, W.LPCWSTR,
                   pointer, W.DWORD, C.POINTER(pointer))
    delete = p.api(user, "DeleteAppContainerProfile", C.c_long, W.LPCWSTR)
    free = p.api(p.A, "FreeSid", pointer, pointer)
    init = p.api(p.K, "InitializeProcThreadAttributeList", W.BOOL, pointer, W.DWORD, W.DWORD, C.POINTER(size))
    update = p.api(p.K, "UpdateProcThreadAttribute", W.BOOL, pointer, W.DWORD, size, pointer, size, pointer, pointer)
    clear = p.api(p.K, "DeleteProcThreadAttributeList", None, pointer)
    launch = p.api(p.K, "CreateProcessW", W.BOOL, W.LPCWSTR, W.LPWSTR, pointer, pointer,
                   W.BOOL, W.DWORD, pointer, W.LPCWSTR, C.POINTER(Extended), C.POINTER(ProcessInfo))
    name, sid = "RelayProof." + secrets.token_hex(12), pointer()
    result = create(name, name, name, None, 0, C.byref(sid))
    if result:
        raise RuntimeError("Не создан одноразовый AppContainer", result)
    try:
        n = size()
        init(None, 1, 0, C.byref(n))
        if not 0 < n.value <= 65536:
            raise RuntimeError("Неожиданный размер атрибутов")
        attributes = C.create_string_buffer(n.value)
        p.checked(init(attributes, 1, 0, C.byref(n)))
        try:
            caps = Capabilities(sid, None, 0, 0)
            p.checked(update(attributes, 0, 0x20009, C.byref(caps), C.sizeof(caps), None, None))
            intro, process = Extended(), ProcessInfo()
            intro.base.cb = C.sizeof(intro)
            intro.attributes = C.addressof(attributes)
            root = os.environ["SystemRoot"]
            system = Path(root) / "System32"
            # Только системная утилита с фиксированной справкой. Не наследовать среду CI.
            # Windows строит каталоги пакета на основе профильных переменных.
            # Не передавать секреты и параметры сборки из среды процесса.
            allowed = {"SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "USERPROFILE", "APPDATA",
                       "LOCALAPPDATA", "PROGRAMDATA", "TEMP", "TMP", "HOMEDRIVE", "HOMEPATH",
                       "PROGRAMFILES", "PROGRAMFILES(X86)", "PUBLIC", "USERNAME", "USERDOMAIN"}
            values = [f"{k}={v}" for k, v in os.environ.items() if k.upper() in allowed]
            environment = C.create_unicode_buffer("\0".join(sorted(values, key=str.upper)) + "\0\0")
            p.checked(launch(str(system / "whoami.exe"), C.create_unicode_buffer("whoami.exe /?"),
                             None, None, False, 0x08080400, environment, str(system),
                             C.byref(intro), C.byref(process)))
            token = W.HANDLE()
            try:
                p.checked(p.open_process_token(process.process, 8, C.byref(token)))
                flag, length = W.DWORD(), W.DWORD()
                p.checked(p.token_info(token, 29, C.byref(flag), C.sizeof(flag), C.byref(length)))
                if flag.value != 1 or p.token_sid(token) != p.current_sid():
                    raise RuntimeError("Не подтверждён токен AppContainer с тем же SID пользователя")
            finally:
                if token:
                    p.close(token)
                if wait(process.process, 5000) != 0:
                    terminate(process.process, 1)
                    wait(process.process, 5000)
                p.close(process.thread)
                p.close(process.process)
        finally:
            clear(attributes)
    finally:
        free(sid)
        result = delete(name)
        if result:
            raise RuntimeError("Не удалён временный профиль", result)
    return {"package_token": True, "same_user": True, "distinct_user_admission": False}


if __name__ == "__main__":
    import sys
    hosted()
    trial = {"service": service_trial, "container": container_trial,
             "local": local_account_trial, "console": lambda: service_trial(console=True),
             "console-reject": lambda: service_trial(console=True, reject=True)}[sys.argv[1]]
    print(json.dumps({"observation": trial(), "deployment_authorized": False}))
