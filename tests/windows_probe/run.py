"""Локальное измерение службы. Штатный запуск без повышения прав, один запрос UAC."""
import argparse
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import types

ROOT = Path(__file__).resolve().parent
PINS = {
    "RelayMeasure.cs": "f39a027722818e8696c54133f0bfe7dbd21682f67adc77ec8b1933418e2555c5",
    "controller.ps1": "b586e71e680bbb0d3c85bdfcff894ffbc258380b5462c2cfe68e6e6d1f7bbc07",
    "owner_preflight.py": "bb454b8c88abc55df1bbdc025d9b828a9771270749d1b41cf5f9324f6ba3060e",
}


def require(ok):
    if not ok:
        raise ValueError("Не подтверждены условия проверки")


def verified(name):
    path = ROOT / name
    if name == "owner_preflight.py" and not path.exists():
        path = ROOT.parent / "yc59_windows" / name
    data = path.read_bytes()
    if name == "owner_preflight.py":
        data = data.replace(b"\r\n", b"\n")
    require(hashlib.sha256(data).hexdigest() == PINS[name])
    return data


def prepare():
    for name in PINS:
        verified(name)
    require(os.name == "nt" and c.sizeof(c.c_void_p) == 8 and sys.flags.isolated)
    require(re.fullmatch(r"[A-Za-z]:\\[A-Za-z0-9А-Яа-яЁё _.()\\-]+", str(ROOT)))
    module = types.ModuleType("probe_owner")
    sys.modules[module.__name__] = module
    exec(compile(verified("owner_preflight.py"), "owner_preflight.py", "exec"), module.__dict__)
    return module


def command(tag, mode):
    # Содержимое помощника сверяется в повышенном процессе до использования.
    require(re.fullmatch("[0-9a-f]{24}", tag) and mode in ("measure", "short", "fault"))
    ps = (
        "$ErrorActionPreference='Stop';$PSModuleAutoLoadingPreference='None';"
        f"$b=[IO.File]::ReadAllBytes('{ROOT / 'controller.ps1'}');"
        "$h=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-','');"
        f"if($h -ne '{PINS['controller.ps1']}'){{exit 20}};"
        "& ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString($b))) "
        f"'{ROOT / 'RelayMeasure.cs'}' '{PINS['RelayMeasure.cs']}' '{tag}' '{mode}';"
        "exit $LASTEXITCODE"
    )
    return subprocess.list2cmdline(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", ps])


class Launch(c.Structure):
    _fields_ = [("size", w.DWORD), ("mask", w.ULONG), ("window", w.HWND),
                ("verb", w.LPCWSTR), ("file", w.LPCWSTR), ("args", w.LPCWSTR), ("cwd", w.LPCWSTR),
                ("show", c.c_int), ("instance", w.HANDLE), ("item", c.c_void_p), ("class_name", w.LPCWSTR),
                ("key", w.HKEY), ("hotkey", w.DWORD), ("icon", w.HANDLE), ("process", w.HANDLE)]


def launch(mode, tag):
    k = c.WinDLL("kernel32", use_last_error=True)
    shell = c.WinDLL("shell32", use_last_error=True)

    def bind(name, result, *args):
        f = getattr(k, name)
        f.restype, f.argtypes = result, args
        return f

    system = c.create_unicode_buffer(32768)
    require(0 < k.GetSystemDirectoryW(system, len(system)) < len(system))
    exe = Path(system.value) / "WindowsPowerShell/v1.0/powershell.exe"
    compiler = Path(system.value).parent / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    require(exe.is_file() and compiler.is_file())
    handle, word, ptr = w.HANDLE, w.DWORD, c.c_void_p
    create = bind("CreateNamedPipeW", handle, w.LPCWSTR, word, word, word, word, word, word, ptr)
    connect = bind("ConnectNamedPipe", w.BOOL, handle, ptr)
    sender = bind("GetNamedPipeClientProcessId", w.BOOL, handle, c.POINTER(w.ULONG))
    read = bind("ReadFile", w.BOOL, handle, ptr, word, c.POINTER(word), ptr)
    wait = bind("WaitForSingleObject", word, handle, word)
    close = bind("CloseHandle", w.BOOL, handle)
    pid = bind("GetProcessId", word, handle)
    exit_code = bind("GetExitCodeProcess", w.BOOL, handle, c.POINTER(word))
    pipe = create(r"\\.\pipe\RelayMeasure" + tag, 0x80001, 8, 1, 0, 8192, 0, None)
    require(pipe not in (None, c.c_void_p(-1).value))
    reply = []

    def receive():
        if not connect(pipe, None) and c.get_last_error() != 535:
            return
        actual = w.ULONG()
        if not sender(pipe, c.byref(actual)):
            return
        data, n = c.create_string_buffer(8192), word()
        if read(pipe, data, len(data), c.byref(n), None) and 0 < n.value < len(data):
            reply.append((actual.value, data.raw[:n.value]))

    listener = threading.Thread(target=receive, daemon=True)
    listener.start()
    info = Launch(c.sizeof(Launch), 0x140, None, "runas", str(exe), command(tag, mode), system.value, 1)
    shell.ShellExecuteExW.argtypes = [c.POINTER(Launch)]
    try:
        if not shell.ShellExecuteExW(c.byref(info)):
            raise c.WinError(c.get_last_error())
        require(info.process)
        expected = pid(info.process)
        require(expected and wait(info.process, 1200000) == 0)
        code = word()
        require(exit_code(info.process, c.byref(code)))
        listener.join(3)
        require(reply and reply[0][0] == expected)
        return code.value, reply[0][1].decode("ascii")
    finally:
        if info.process:
            close(info.process)
        close(pipe)


def interpret(mode, code, message):
    fixed = {"created", "stopped", "removed", "clean", "helper_step", "cycles", "total_ms",
             "idle_ms", "idle_cpu_100ns", "resident_bytes", "commit_bytes", "peak_working_set_bytes",
             "profile_bytes_1", "profile_bytes_10", "profile_bytes_after", "payload_bytes",
             "profile_storage_1", "profile_storage_10", "profile_storage_after", "profile_clear"}
    fixed.update(f"{phase}_ms_{i}" for i in range(1, 11) for phase in ("start", "stop"))
    optional = {"unload_wait_ms", "profile_unloaded", "profile_matched", "profile_api_success"}
    errors = {"profile_exception", "stage", "error", "helper_error", "helper_line", "compiler_error", "profile_error"}
    data = {}
    for line in message.splitlines():
        require(re.fullmatch(r"[a-z0-9_]{1,32}=-?[0-9]{1,18}", line))
        k, v = line.split("=")
        require(k not in data and k in fixed | errors | optional)
        data[k] = int(v)
    clean = all(data.get(k) == 1 for k in ("created", "stopped", "removed", "clean"))
    clean = clean and data.get("profile_clear") == 1 and data.get("profile_bytes_after") == 0
    clean = clean and data.get("profile_storage_after") == 0
    ok = clean and code == 0 and data.keys() - optional == fixed and data["cycles"] == 10 and data["helper_step"] == 5
    ok = ok and all(data.get(f"{phase}_ms_{i}", -1) >= 0 for i in range(1, 11) for phase in ("start", "stop"))
    ok = ok and data.get("idle_ms", 0) >= (600000 if mode == "measure" else 3000)
    ok = ok and data.get("idle_cpu_100ns", -1) >= 0 and data.get("commit_bytes", 0) > 0
    ok = ok and data["total_ms"] >= data["idle_ms"] and data["payload_bytes"] > 0
    if mode == "fault":
        ok = clean and code == 15 and data.get("stage") == 90
    return {"result": "completed" if ok else "unverified", "controller_code": code,
            "mode": mode, "measurements": data, "deployment_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--run", action="store_true", help="выполнить один опыт с временной службой")
    group.add_argument("--ci", choices=("short", "fault"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    tag = secrets.token_hex(12)
    phase = "preflight"
    try:
        owner = prepare()
        if args.ci:
            require(os.getenv("GITHUB_ACTIONS") == "true" and os.getenv("RUNNER_ENVIRONMENT") == "github-hosted")
            require(owner.snapshot().elevated)
        else:
            report = owner.facts()
            if not args.run or report["result"] != "preflight_only":
                print(json.dumps(report))
                return 0 if report["result"] == "preflight_only" else 2
            initial = owner.snapshot()
            require(initial.refusal() is None)
        mode = args.ci or "measure"
        phase = "controller"
        sys.stderr.reconfigure(errors="replace")
        print("Локальная метка для восстановления (не отправлять): RelayMeasure" + tag,
              file=sys.stderr, flush=True)
        code, message = launch(mode, tag)
        phase = "report"
        outcome = interpret(mode, code, message)
        if not args.ci:
            try:
                outcome["owner_stable_at_end"] = owner.snapshot() == initial
            except (OSError, ValueError):
                outcome["owner_stable_at_end"] = False
        print(json.dumps(outcome))
        return 0 if outcome["result"] == "completed" else 2
    except (ValueError, OSError, AttributeError) as error:
        print(json.dumps({"result": "unverified", "phase": phase, "winerror": getattr(error, "winerror", None)}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
