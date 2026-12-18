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
    "check_residue.py": "9a68cd893cf50aa88da7829cdb985dbf5d6ebca8e1e85fd081e2e423178d84fb",
    "RelayMeasure.cs": "d0f2c38e6b516f5ccd5723597e5f8f3e47b86820c7037cd7efb79f386573abf3",
    "controller.ps1": "3f8ba28210e347dbb7073ec5f05b36c9d8853847455d09ec4b0e0356d2933c7c",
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
    fixed = {"template_bytes", "created", "stopped", "removed", "clean", "helper_step", "cycles", "total_ms",
             "idle_ms", "idle_cpu_100ns", "resident_bytes", "commit_bytes", "peak_working_set_bytes",
             "profile_bytes_1", "profile_bytes_10", "profile_bytes_after", "payload_bytes",
             "profile_storage_1", "profile_storage_10", "profile_storage_after", "profile_clear"}
    fixed.update(f"{phase}_ms_{i}" for i in range(1, 11) for phase in ("start", "stop"))
    optional = {"template_step", "template_error", "record_state", "unload_wait_ms", "profile_unloaded", "profile_matched", "profile_api_success"}
    errors = {"profile_exception", "stage", "error", "helper_error", "helper_line", "compiler_error", "profile_error"}
    data = {}
    for line in message.splitlines():
        require(re.fullmatch(r"[a-z0-9_]{1,32}=-?[0-9]{1,18}", line))
        k, v = line.split("=")
        require(k not in data and k in fixed | errors | optional)
        data[k] = int(v)
    if mode == "measure" and code == 16 and data.keys() - {"template_step", "template_error"} == {"template_bytes", "helper_step", "clean"}:
        require(data["clean"] == 1 and data["helper_step"] == 5 and not 0 <= data["template_bytes"] <= 100 * 1024**2)
        return {"result": "not_installed", "mode": mode, "measurements": data,
                "controller_code": code, "deployment_authorized": False}
    service_clean = all(data.get(k) == 1 for k in ("created", "stopped", "removed", "clean"))
    # Повторный осмотр в другом процессе должен согласоваться с результатом контроллера.
    # Исходный журнал и сведения из него не являются разрешением на удаление.
    success_pair = (data.get("profile_matched"), data.get("profile_api_success"))
    clean = (data.get("profile_clear") == 1 and data.get("record_state") == 0
             and data.get("profile_unloaded") == 1 and success_pair in ((None, None), (1, 1))
             and not ({"profile_error", "profile_exception"} & data.keys())
             and data.get("profile_bytes_after") == 0
             and data.get("profile_storage_after") == 0)
    # Отдельный неприёмочный результат. Его нельзя считать успешной очисткой.
    held = (data.get("record_state") == 1 and data.get("profile_unloaded") == 0 and data.get("profile_clear") == 0
            and data.get("profile_bytes_after", -1) > 0 and data.get("profile_storage_after", -1) >= 0
            and not ({"profile_error", "profile_exception", "profile_matched", "profile_api_success"} & data.keys()))
    ok = mode in ("measure", "short") and code == 0 and data.keys() - optional == fixed and data["cycles"] == 10
    ok = ok and all(data[f"{phase}_ms_{i}"] >= 0 for i in range(1, 11) for phase in ("start", "stop"))
    ok = ok and data["idle_ms"] >= (600000 if mode == "measure" else 3000)
    ok = ok and data["idle_cpu_100ns"] >= 0 and data["commit_bytes"] > 0
    ok = ok and data["total_ms"] >= data["idle_ms"] and data["payload_bytes"] > 0
    if mode == "measure":
        ok = ok and 0 <= data["template_bytes"] <= 100 * 1024**2
    if mode == "fault":
        expected = {"created", "template_bytes", "payload_bytes", "stopped", "removed", "clean",
                    "stage", "error", "helper_step", "profile_bytes_after", "profile_storage_after", "profile_clear"}
        ok = (code == 15 and data.keys() - optional == expected and data["stage"] == 90
              and data["error"] == -2146233079 and data["payload_bytes"] > 0)
    ok = ok and data.get("template_bytes", -1) >= 0 and not {"template_error", "template_step"} & data.keys()
    ok = ok and data.get("unload_wait_ms", -1) >= 0
    state = "unverified"
    if service_clean and data.get("helper_step") == 5 and ok:
        state = "completed" if clean else "profile_retained" if held else "unverified"
    return {"result": state, "controller_code": code,
            "mode": mode, "measurements": data, "deployment_authorized": False}


def owner_result(owner, initial):
    try:
        current = owner.snapshot()
    except (OSError, ValueError, AttributeError):
        return {"owner_stable_at_end": False, "owner_check": "unavailable"}
    # Только категории изменений. Ни номера сеансов, ни идентификаторы не выводятся.
    groups = {"identity": ("sid_hash", "authentication"), "session": ("session",),
              "console": ("console", "protocol"), "activity": ("state", "flags"),
              "elevation": ("elevated",)}
    changed = [key for key, fields in groups.items()
               if any(getattr(initial, field) != getattr(current, field) for field in fields)]
    return {"owner_stable_at_end": not changed, "owner_check": "changed" if changed else "same",
            "owner_changes": changed, "owner_end_refusal": current.refusal()}


def finish(outcome, code, directory):
    # Ошибка записи не стирает исходный результат, в частности код оставшегося профиля.
    report = dict(outcome, exit_code=code, uac_prompts=None)
    try:
        helper = types.ModuleType("probe_report")
        exec(compile(verified("check_residue.py"), "check_residue.py", "exec"), helper.__dict__)
        filename = helper.save_report(directory, "relay_measure", report)
    except (OSError, ValueError):
        filename = "report_write_failed"
    print(json.dumps(report, ensure_ascii=True), flush=True)
    print(filename, file=sys.stderr)
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--run", action="store_true", help="выполнить один опыт с временной службой")
    group.add_argument("--ci", choices=("short", "fault"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    directory = Path(os.environ["RUNNER_TEMP"]) if args.ci and os.getenv("RUNNER_TEMP") else ROOT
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
                return finish(report, 0 if report["result"] == "preflight_only" else 2, directory)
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
            outcome.update(owner_result(owner, initial))
        status = {"profile_retained": 3, "completed": 0}.get(outcome["result"], 2)
    except (ValueError, OSError, AttributeError) as error:
        outcome = {"result": "unverified", "phase": phase, "winerror": getattr(error, "winerror", None)}
        status = 2
    return finish(outcome, status, directory)


if __name__ == "__main__":
    sys.exit(main())
