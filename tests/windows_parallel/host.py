"""Координатор одноразовой службы. Только заранее заданные файлы и операции."""
import ctypes as C
from ctypes import wintypes as W
from contextlib import ExitStack
import json
import msvcrt
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import traceback
import re

ROOT = Path.cwd()
LOG = ROOT / "control/events"
sys.path.insert(0, str(ROOT / "tools"))
import channel
ptr, size, handle, dword = C.c_void_p, C.c_size_t, W.HANDLE, W.DWORD
K = C.WinDLL("kernel32", use_last_error=True)
A = C.WinDLL("advapi32", use_last_error=True)
U = C.WinDLL("userenv", use_last_error=True)
LIMIT = 65536


EVENT_LOCK = threading.Lock()


def emit(**event):
    with EVENT_LOCK, LOG.open("ab") as out:
        out.write((json.dumps(event) + "\n").encode("ascii"))


def api(dll, name, restype, *args):
    fn = getattr(dll, name)
    fn.restype, fn.argtypes = restype, list(args)
    return fn


close = api(K, "CloseHandle", W.BOOL, W.HANDLE)
local_free = api(K, "LocalFree", C.c_void_p, C.c_void_p)
current_process = api(K, "GetCurrentProcess", W.HANDLE)
current_thread = api(K, "GetCurrentThread", W.HANDLE)
open_process_token = api(A, "OpenProcessToken", W.BOOL, W.HANDLE, W.DWORD, C.POINTER(W.HANDLE))
open_thread_token = api(A, "OpenThreadToken", W.BOOL, W.HANDLE, W.DWORD, W.BOOL, C.POINTER(W.HANDLE))
token_info = api(A, "GetTokenInformation", W.BOOL, W.HANDLE, C.c_int, C.c_void_p, W.DWORD, C.POINTER(W.DWORD))
sid_string = api(A, "ConvertSidToStringSidW", W.BOOL, C.c_void_p, C.POINTER(W.LPWSTR))
def checked(ok):
    if not ok:
        raise C.WinError(C.get_last_error())


def token_sid(token):
    size = W.DWORD()
    token_info(token, 1, None, 0, C.byref(size))  # TokenUser
    if not 0 < size.value <= LIMIT:
        raise RuntimeError("TOKEN_SIZE")
    buf = C.create_string_buffer(size.value)
    checked(token_info(token, 1, buf, size, C.byref(size)))
    pointer = C.cast(buf, C.POINTER(C.c_void_p))[0]  # TOKEN_USER.Sid
    output = W.LPWSTR()
    checked(sid_string(pointer, C.byref(output)))
    try:
        return output.value
    finally:
        local_free(C.cast(output, C.c_void_p))


def current_sid():
    token = W.HANDLE()
    checked(open_process_token(current_process(), 8, C.byref(token)))
    try:
        return token_sid(token)
    finally:
        close(token)



class Startup(C.Structure):
    _fields_ = [("cb", W.DWORD), ("reserved", ptr), ("desktop", ptr), ("title", ptr),
                ("settings", W.DWORD * 8), ("show", W.WORD), ("length", W.WORD),
                ("reserved2", ptr), ("streams", handle * 3), ("attributes", ptr)]

class Process(C.Structure):
    _fields_ = [("process", handle), ("thread", handle), ("pid", W.DWORD), ("tid", W.DWORD)]

create = api(K, "CreatePseudoConsole", W.LONG, W.DWORD, handle, handle, W.DWORD, C.POINTER(handle))
close_pty = api(K, "ClosePseudoConsole", None, handle)
init = api(K, "InitializeProcThreadAttributeList", W.BOOL, ptr, W.DWORD, W.DWORD, C.POINTER(size))
update = api(K, "UpdateProcThreadAttribute", W.BOOL, ptr, W.DWORD, size, ptr, size, ptr, ptr)
clear = api(K, "DeleteProcThreadAttributeList", None, ptr)
launch = api(K, "CreateProcessW", W.BOOL, W.LPCWSTR, W.LPWSTR, ptr, ptr, W.BOOL, W.DWORD,
             ptr, W.LPCWSTR, C.POINTER(Startup), C.POINTER(Process))
wait = api(K, "WaitForSingleObject", W.DWORD, handle, W.DWORD)
terminate = api(K, "TerminateProcess", W.BOOL, handle, W.UINT)
result = api(K, "GetExitCodeProcess", W.BOOL, handle, C.POINTER(W.DWORD))
release = api(K, "CloseHandle", W.BOOL, handle)
class Capabilities(C.Structure):
    _fields_ = [("sid", C.c_void_p), ("caps", C.c_void_p), ("count", W.DWORD), ("reserved", W.DWORD)]


class Entry(C.Structure):
    _fields_ = [("sid", ptr), ("attrs", dword)]


class Limits(C.Structure):
    _fields_ = [("process_time", C.c_longlong), ("job_time", C.c_longlong), ("flags", dword),
                ("minimum", size), ("maximum", size), ("count", dword), ("affinity", size),
                ("priority", dword), ("schedule", dword), ("io", C.c_uint64 * 6),
                ("process_limit", size), ("job_limit", size), ("peak_process", size), ("peak_job", size)]


profile = api(U, "CreateAppContainerProfile", W.LONG, W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, ptr, dword, C.POINTER(ptr))
remove = api(U, "DeleteAppContainerProfile", W.LONG, W.LPCWSTR)
free = api(A, "FreeSid", ptr, ptr)
convert = api(A, "ConvertStringSidToSidW", W.BOOL, W.LPCWSTR, C.POINTER(ptr))
restrict = api(A, "CreateRestrictedToken", W.BOOL, handle, dword, dword, ptr, dword, ptr, dword, ptr, ptr)
as_user = api(A, "CreateProcessAsUserW", W.BOOL, handle, *launch.argtypes)
job_new = api(K, "CreateJobObjectW", handle, ptr, ptr)
job_set = api(K, "SetInformationJobObject", W.BOOL, handle, dword, ptr, dword)
job_get = api(K, "QueryInformationJobObject", W.BOOL, handle, dword, ptr, dword, ptr)
assign = api(K, "AssignProcessToJobObject", W.BOOL, handle, handle)
kill = api(K, "TerminateJobObject", W.BOOL, handle, W.UINT)
resume = api(K, "ResumeThread", dword, handle)


def sid_text(sid):
    text = W.LPWSTR()
    checked(sid_string(sid, C.byref(text)))
    try:
        return text.value
    finally:
        local_free(C.cast(text, ptr))


def verify_default_acl(token, expected):
    # Проверяем фактический TokenDefaultDacl, а не только успех SetTokenInformation.
    buf, length = C.create_string_buffer(8192), dword()
    checked(token_info(token, 6, buf, len(buf), C.byref(length)))
    acl = ptr.from_buffer(buf)
    allowed = {"S-1-5-18", expected}
    if not SHARED:
        allowed.add(current_sid())
    if not acl.value or C.c_ushort.from_address(acl.value + 4).value != len(allowed):
        raise ValueError("default_dacl")
    get_ace = api(A, "GetAce", W.BOOL, ptr, dword, C.POINTER(ptr))
    granted = set()
    for i in range(len(allowed)):
        ace = ptr()
        checked(get_ace(acl, i, C.byref(ace)))
        if C.c_ushort.from_address(ace.value).value or dword.from_address(ace.value + 4).value != 0x10000000:
            raise ValueError("default_ace")
        granted.add(sid_text(ptr(ace.value + 8)))
    if granted != allowed:
        raise ValueError("default_sids")


def verify(process, mode, expected):
    token = handle()
    checked(open_process_token(process, 8, C.byref(token)))
    try:
        if token_sid(token) != current_sid():
            raise ValueError("account")
        buf, length = C.create_string_buffer(8192), dword()
        checked(token_info(token, 29, buf, len(buf), C.byref(length)))
        if dword.from_buffer(buf).value != int(mode == "container"):
            raise ValueError("kind")
        if mode == "container":
            checked(token_info(token, 31, buf, len(buf), C.byref(length)))
            if sid_text(ptr.from_buffer(buf)) != expected:
                raise ValueError("package")
        if mode == "restricted":
            if SINGLE:
                verify_default_acl(token, expected)
            checked(token_info(token, 11, buf, len(buf), C.byref(length)))
            count = dword.from_buffer(buf).value
            if count != 5 + int(DEDICATED):
                raise ValueError("count")
            restricted = {sid_text(e.sid) for e in (Entry * count).from_buffer(buf, 8)}
            if expected not in restricted or (current_sid() in restricted) != DEDICATED:
                raise ValueError("restriction")
            if SHARED:
                checked(token_info(token, 4, buf, len(buf), C.byref(length)))  # TokenOwner
                if sid_text(ptr.from_buffer(buf)) != expected:
                    raise ValueError("owner")
    finally:
        release(token)


def terminal(stack, key):
    def pair():
        read, write = os.pipe()
        return (stack.enter_context(os.fdopen(read, "rb", buffering=0)),
                stack.enter_context(os.fdopen(write, "wb", buffering=0)))

    stdin, writer = pair()
    reader, stdout = pair()
    hp = handle()
    hr = create(120 | (40 << 16), msvcrt.get_osfhandle(stdin.fileno()),
                msvcrt.get_osfhandle(stdout.fileno()), 0, C.byref(hp))
    if hr:
        raise RuntimeError(hr)
    stack.callback(close_pty, hp)
    stdin.close()
    stdout.close()

    def drain():
        try:
            while block := reader.read(4096):
                # Только категории ошибок, без содержимого терминала.
                markers = ("SOCKS5 preflight failed", "proxy bridge could not start", "EACCES", "EPERM",
                           "locked", "failed", "error", "denied", "unavailable", "unknown", "timeout",
                           "spawn", "not found", "open ", "sqlite", "database", "permission", "daemon",
                           "listen", "connect", "runtime", "mkdir", "create", "migration", "readonly",
                           "ENOENT", "EADDR", "invalid", "refused", "cache", "os error", "panic", "temp")
                terms = [word.strip().replace(" ", "_") for word in markers if word.lower().encode() in block.lower()]
                if key == "one" and ("error" in terms or "EPERM" in terms):
                    emit(slot=key, console=terms)
        except (ValueError, OSError):
            pass

    threading.Thread(target=drain, daemon=True).start()
    return hp


def environment(key):
    home = ROOT / key
    data = home / "data"
    system = Path(os.environ["SystemRoot"])
    env = {k: v for k, v in os.environ.items() if k.upper() in (
        "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA")}
    env.update(PAIR_HOME=home, PAIR_HOST=str(os.getpid()), PAIR_TEST=os.environ["PAIR_TEST"],
               HOME=home, USERPROFILE=home, TEMP=data, TMP=data,
               PATH=str(home / ".opencode/bin") + ";" + str(system / "System32"),
               COMSPEC=system / "System32/cmd.exe", PATHEXT=".EXE;.CMD",
               OPENCODE_DISABLE_MODELS_FETCH="1", GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               GIT_CONFIG_GLOBAL=ROOT / "tools/gitconfig", GIT_OPTIONAL_LOCKS="0",
               AGENT_TOOLCHAIN_DATA_DIR=data / "toolchain")
    if SINGLE:
        if PLAIN:
            env["PAIR_PLAIN"] = "1"
        if SHARED:
            env["PAIR_SHARED"] = "1"
        if DEDICATED or SHARED:
            env["PAIR_CONTROLLER"] = os.environ["PAIR_CONTROLLER"]
        env["PAIR_SINGLE"] = "1"
        env["PAIR_SID"] = IDS[key]
        env["PAIR_SERVICE"] = current_sid()
    if GIT_PATH:
        git = Path((ROOT / "tools/git.txt").read_text(encoding="utf-8"))
        if not git.is_absolute() or git.name.lower() != "git.exe" or not git.is_file():
            raise ValueError("git")
        env["PATH"] += ";" + str(git.parent)
        env["PAIR_GIT_PATH"] = "1"
    if PRIVATE_SERVER:
        env["PAIR_PRIVATE_SERVER"] = "1"
    if PRINT_LOGS:
        # Только в отдельном сравнительном задании. Сырые сообщения терминала не выводим.
        env["OPENCODE_PRINT_LOGS"] = "1"
    for k in ("APPDATA", "LOCALAPPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        env[k] = data / k
    return C.create_unicode_buffer("\0".join(sorted((f"{k}={v}" for k, v in env.items()), key=str.upper)) + "\0\0")


def token_acl(token, sid):
    # Доступ к новым объектам получает сам экземпляр и его координатор.
    account = "" if SHARED else f"(A;;GA;;;{current_sid()})"
    acl = f"D:P(A;;GA;;;SY){account}(A;;GA;;;{sid})"
    sd, dacl = ptr(), ptr()
    checked(channel.security_descriptor(acl, 1, C.byref(sd), None))
    try:
        read_acl = api(A, "GetSecurityDescriptorDacl", W.BOOL, ptr, ptr, ptr, ptr)
        checked(read_acl(sd, C.byref(W.BOOL()), C.byref(dacl), C.byref(W.BOOL())))
        write = api(A, "SetTokenInformation", W.BOOL, handle, C.c_int, ptr, dword)
        checked(write(token, 6, C.byref(dacl), C.sizeof(dacl)))
        if SHARED:
            owner = ptr()
            checked(convert(sid, C.byref(owner)))
            try:
                checked(write(token, 4, C.byref(owner), C.sizeof(owner)))
            finally:
                local_free(owner)
    finally:
        local_free(sd)


def allow_station(user, station, stack, sid):
    # Только собственная невидимая станция службы. Без доступа к другим рабочим столам.
    read = api(user, "GetUserObjectSecurity", W.BOOL, handle, ptr, ptr, dword, ptr)
    write = api(user, "SetUserObjectSecurity", W.BOOL, handle, ptr, ptr)
    render = api(A, "ConvertSecurityDescriptorToStringSecurityDescriptorW", W.BOOL, ptr, dword, dword, ptr, ptr)
    info = dword(4)
    previous = C.create_string_buffer(16384)
    checked(read(station, C.byref(info), previous, len(previous), C.byref(dword())))
    text = W.LPWSTR()
    checked(render(previous, 1, info, C.byref(text), None))
    try:
        acl = text.value + f"(A;;GRGX;;;{sid})"
    finally:
        local_free(C.cast(text, ptr))
    sd = ptr()
    checked(channel.security_descriptor(acl, 1, C.byref(sd), None))
    try:
        checked(write(station, C.byref(info), sd))
        stack.callback(lambda: checked(write(station, C.byref(info), previous)))
    finally:
        local_free(sd)


def desktop(stack, key):
    # Отдельный рабочий стол на автоматически созданной станции одноразовой службы.
    user = C.WinDLL("user32", use_last_error=True)
    create_desk = api(user, "CreateDesktopW", handle, W.LPCWSTR, ptr, ptr, dword, dword, ptr)
    current = api(user, "GetProcessWindowStation", handle)
    info = api(user, "GetUserObjectInformationW", W.BOOL, handle, C.c_int, ptr, dword, ptr)
    name = C.create_unicode_buffer(256)
    checked(info(current(), 2, name, C.sizeof(name), C.byref(dword())))
    if not re.fullmatch(r"Service-0x[0-9a-f]+-[0-9a-f]+[$]", name.value, re.I):
        raise RuntimeError("station")
    if not DEDICATED:
        allow_station(user, current(), stack, IDS[key])
    sd = ptr()
    account = "" if SHARED else f"(A;;GA;;;{current_sid()})"
    acl = f"D:P(A;;GA;;;SY){account}(A;;GA;;;{IDS[key]})S:(ML;;NW;;;LW)"
    checked(channel.security_descriptor(acl, 1, C.byref(sd), None))
    try:
        attrs = channel.SecurityAttributes(C.sizeof(channel.SecurityAttributes), sd, False)
        desk = create_desk(PACKAGES[key], None, None, 0, 0x10000000, C.byref(attrs))
        checked(desk)
        stack.callback(api(user, "CloseDesktop", W.BOOL, handle), desk)
    finally:
        local_free(sd)
    return C.create_unicode_buffer(name.value + chr(92) + PACKAGES[key])


def launch_one(stack, key):
    hp = terminal(stack, key)
    n = size()
    count = 1 + int(MODE == "container")
    init(None, count, 0, C.byref(n))
    if not 0 < n.value <= 65536:
        raise ValueError("attributes")
    attrs = C.create_string_buffer(n.value)
    checked(init(attrs, count, 0, C.byref(n)))
    stack.callback(clear, attrs)
    checked(update(attrs, 0, 0x20016, hp, C.sizeof(hp), None, None))
    token = handle()
    if MODE == "container":
        package = PACKAGES[key]
        sid = ptr()
        hr = profile(package, package, package, None, 0, C.byref(sid))
        if hr:
            raise RuntimeError(hr)
        stack.callback(lambda: emit(slot=key, remove_profile=remove(package)))
        stack.callback(free, sid)
        caps = Capabilities(sid, None, 0, 0)
        checked(update(attrs, 0, 0x20009, C.byref(caps), C.sizeof(caps), None, None))
    if MODE == "restricted":
        src = handle()
        checked(open_process_token(current_process(), 0x8B, C.byref(src)))
        stack.callback(release, src)
        # Проверяем совместимость с системными объектами. Эти группы не дают доступа к дереву опыта.
        info = C.create_string_buffer(1024)
        checked(token_info(src, 28, info, len(info), C.byref(dword())))
        if dword.from_buffer(info).value != 1:
            raise ValueError("logon")
        logon = sid_text(Entry.from_buffer(info, 8).sid)
        if not logon.startswith("S-1-5-5-"):
            raise ValueError("session")
        values = [IDS[key], "S-1-5-32-545", "S-1-5-12", "S-1-1-0", logon]
        if DEDICATED:
            # Только одноразовая запись одного экземпляра, никогда общая.
            if key != "one" or not SINGLE:
                raise RuntimeError("single")
            values.append(current_sid())
        entries = (Entry * len(values))()
        for i, value in enumerate(values):
            sid = ptr()
            checked(convert(value, C.byref(sid)))
            stack.callback(local_free, sid)
            entries[i] = Entry(sid, 0)
        limited = handle()
        checked(restrict(src, 1, 0, None, 0, None, len(values), entries, C.byref(limited)))
        stack.callback(release, limited)
        duplicate = api(A, "DuplicateTokenEx", W.BOOL, handle, dword, ptr, C.c_int, C.c_int, ptr)
        checked(duplicate(limited, 0x8B, None, 2, 1, C.byref(token)))
        stack.callback(release, token)
        token_acl(token, IDS[key])
    job = job_new(None, None)
    checked(job)
    stack.callback(release, job)
    limits = Limits(flags=0x2000)
    checked(job_set(job, 9, C.byref(limits), C.sizeof(limits)))
    si, proc = Startup(), Process()
    si.cb, si.attributes = C.sizeof(si), C.addressof(attrs)
    if MODE != "control":
        station = desktop(stack, key)
        si.desktop = C.addressof(station)
    args = [sys.executable, "-I", "-B", "-S", str(ROOT / "tools/client.py")]
    line = C.create_unicode_buffer(subprocess.list2cmdline(args))
    argv = (sys.executable, line, None, None, False, 0x80404, environment(key), str(ROOT / PROJECTS[key]),
            C.byref(si), C.byref(proc))
    checked(as_user(token, *argv) if token else launch(*argv))
    stack.callback(release, proc.thread)
    stack.callback(release, proc.process)
    try:
        checked(assign(job, proc.process))
        verify(proc.process, MODE, IDS[key])
        if resume(proc.thread) != 1:
            raise RuntimeError("resume")
    except Exception:
        terminate(proc.process, 1)
        raise
    return proc, job


def observe(key, job):
    # Проверяем образ и маркер именно дочернего OpenCode, пока локальная модель ждёт ответа.
    ids = C.create_string_buffer(8 + 128 * 8)
    checked(job_get(job, 3, ids, len(ids), None))
    count = dword.from_buffer(ids, 4).value
    if not 1 <= count <= 128 or dword.from_buffer(ids).value != count:
        raise ValueError("count")
    open_process = api(K, "OpenProcess", handle, dword, W.BOOL, dword)
    path_of = api(K, "QueryFullProcessImageNameW", W.BOOL, handle, dword, W.LPWSTR, ptr)
    memory = api(K, "K32GetProcessMemoryInfo", W.BOOL, handle, ptr, dword)
    common = ROOT / "tools/opencode.exe"
    private = resident = found = 0
    active = []
    for pid in (size * count).from_buffer(ids, 8):
        process = open_process(0x410, False, pid)
        checked(process)
        try:
            path = C.create_unicode_buffer(2048)
            checked(path_of(process, 0, path, C.byref(dword(len(path)))))
            counters = C.create_string_buffer(80)
            checked(memory(process, counters, len(counters)))
            resident += size.from_buffer(counters, 16).value
            private += size.from_buffer(counters, 72).value
            if Path(path.value).samefile(common):
                verify(process, MODE, IDS[key])
                found += 1
                active.append(pid)
        finally:
            release(process)
    if found < 1 or SINGLE and found != 1:
        raise ValueError("image")
    emit(slot=key, opencode=found, shared=SHARED, dedicated=DEDICATED, token_dacl=SINGLE and MODE == "restricted", processes=count, private_kib=private // 1024, rss_kib=resident // 1024)
    return active


def stats(job):
    times = (C.c_longlong * 6)()
    limits = Limits()
    checked(job_get(job, 1, times, C.sizeof(times), None))
    checked(job_get(job, 9, C.byref(limits), C.sizeof(limits), None))
    return dict(cpu_ms=(times[0] + times[1]) // 10000, active=dword.from_buffer(times, 40).value,
                peak_kib=limits.peak_job // 1024)


def data(key):
    return ROOT / key / "data"


def until(procs, flag, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if all((data(k) / flag).is_file() or wait(p.process, 0) == 0 for k, (p, _) in procs.items()):
            return
        time.sleep(.1)
    raise TimeoutError()


def report(k, p, job):
    folder = data(k)
    code = dword()
    checked(result(p.process, C.byref(code)))
    row = {name: (folder / name).is_file() for name in ("start", "blocked", "ready", "diagnostic", "success")}
    for name in ("checks", "tools", "error", "answer", "wrapper", "version", "native", "http", "session_probe", "server_terms"):
        if (folder / name).is_file():
            row[name] = json.loads((folder / name).read_bytes())
    row["disk_kib"] = sum(f.stat().st_size for f in folder.rglob("*")
                          if not f.is_symlink() and f.is_file()) // 1024
    emit(slot=k, rc=code.value, **row, **stats(job))
    expected = "unknown" if k in ("one", "right", "second", "stable", "fault") else "denied"
    read = "complete" if expected == "unknown" else "denied"
    reply = row.get("answer", {})
    valid = (reply.get("answer") == expected and reply.get("read") == [read, read]
             and reply.get("repeat") == "denied" and reply.get("peer", 0) == reply.get("swap", 0) == 0)
    tools = row.get("tools", {})
    valid &= (tools.get("owner") == tools.get("exe_write") == 0 and row["blocked"]
              and all(tools.get(name) == 1 for name in ("tty", "python", "own", "git")))
    exit_ok = code.value == 92 if k == "fault" else row["success"] and code.value == 0
    if SINGLE and exit_ok:
        sample = ROOT / PROJECTS[k] / (k + ".txt")
        valid &= (not sample.is_symlink() and sample.read_text(encoding="utf-8") == "revised\n"
                  and (folder / "plain" / sample.name).read_text(encoding="utf-8") == "revised\n")
    return valid and exit_ok and not stats(job)["active"]


REVOKED = set()


def roots_ok(paths):
    # В стенде допускаются только отдельные обычные каталоги с собственным .git.
    seen = set()
    for path in paths:
        if path.resolve(strict=True) != path or any(p != path and p in path.parents for p in paths):
            return False
        for item in (path, path / ".git"):
            meta = item.lstat()
            identity = meta.st_dev, meta.st_ino
            if (not item.is_dir() or meta.st_file_attributes & 0x400 or identity in seen
                    or not meta.st_ino or (item / "commondir").exists()):
                return False
            seen.add(identity)
    return True


def test(keys):
    projects = sorted({ROOT / PROJECTS[k] for k in keys})
    if PLAIN:
        if not SINGLE or keys != ("one",) or (projects[0] / ".git").exists():
            raise ValueError("plain")
        projects = [projects[0] / "source"]
    if not roots_ok(projects):
        raise ValueError("roots")
    procs = {}
    ok = True
    with ExitStack() as stack:
        try:
            start = time.monotonic()
            for k in keys:
                procs[k] = launch_one(stack, k)
            requests = {}
            for k, (p, job) in procs.items():
                request = channel.Request(p, job, k, ROOT / PROJECTS[k],
                                          IDS[k] if SHARED else current_sid(), IDS[k], DEDICATED or SHARED)
                requests[k] = request
                stack.callback(request.shutdown)
            until(procs, "start", 15)
            for k in keys:
                peer = procs[keys[-1] if k == keys[0] else keys[0]][0]
                (data(k) / "peer").write_text(str(peer.pid))
            until(procs, "armed", 35)
            for k in keys:
                (data(k) / "launch").touch()
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if any(wait(p.process, 0) == 0 for p, job in procs.values()):
                    break
                if all(stats(job)["active"] >= 2 for p, job in procs.values()):
                    try:
                        observed = {k: observe(k, job) for k, (_, job) in procs.items()}
                        if all(stats(job)["active"] >= 2 for p, job in procs.values()):
                            for k, other in zip(keys, reversed(keys)):
                                marker = data(k) / "probe_id"
                                marker.with_suffix(".tmp").write_text(str(observed[other][0]))
                                marker.with_suffix(".tmp").rename(marker)
                            emit(startup=list(keys), native_overlap=True)
                            break
                    except (OSError, ValueError):
                        pass
                time.sleep(.025)
            until(procs, "pending", 55)
            live = all((data(k) / "pending").exists() and stats(job)["active"] >= 2
                       for k, (p, job) in procs.items())
            emit(group=list(keys), simultaneous=live, ms=int((time.monotonic() - start) * 1000))
            diagnostic = all((data(k) / "diagnostic").exists() and (data(k) / "pending").exists()
                             for k in keys)
            if not live and not diagnostic:
                return False
            ok = live
            if SINGLE and live:
                # После инициализации проекта ещё могут завершаться короткие процессы Git.
                # Не принимаем неполный снимок или исчезнувший сервер.
                deadline = time.monotonic() + 8
                while stats(procs["one"][1])["active"] != 2:
                    if time.monotonic() > deadline:
                        raise TimeoutError()
                    time.sleep(.1)
            active = {k: observe(k, job) if live else [] for k, (_, job) in procs.items()}
            if len(keys) == 2:
                for k, other in zip(keys, reversed(keys)):
                    (data(k) / "neighbor").write_text(json.dumps(active[other]))
            for k, request in requests.items():
                if k == "left":
                    request.decide("approved")
                    request.revoke()
                    REVOKED.add(request.identity)
                elif request.identity in REVOKED:
                    request.decide("revoked")
                elif k == "again":
                    raise RuntimeError("no prior revocation")
                elif k == "first":
                    request.decide("rejected")
                else:
                    request.decide("approved")
            for k in keys:
                (data(k) / "decided").touch()
            until(procs, "answer", 15)
            for k, (p, job) in procs.items():
                emit(slot=k, calls=requests[k].calls, state=requests[k].state)
                if k == "fault":
                    checked(kill(job, 92))
                else:
                    (data(k) / "continue").touch()
                if wait(p.process, 30000) != 0:
                    raise TimeoutError()
                if len(keys) == 2 and k == keys[0]:
                    active = stats(procs[keys[1]][1])["active"]
                    emit(survivor=keys[1], active=active)
                    ok &= active >= 2
        finally:
            for k, (p, job) in procs.items():
                if stats(job)["active"]:
                    checked(kill(job, 92))
                    wait(p.process, 3000)
                ok = report(k, p, job) and ok
    return ok


if __name__ == "__main__":
    try:
        if not os.getenv("PAIR_TEST", "").startswith("PairTest"):
            raise RuntimeError("service")
        MODE, PACKAGES, IDS, PROJECTS = json.loads((ROOT / "spec.json").read_bytes())
        suite = (ROOT / "control/suite").read_text(encoding="ascii")
        SINGLE = suite == "single"
        DEDICATED = MODE == "dedicated_server_git"
        SHARED = MODE == "shared_server_git"
        if SHARED:
            if not current_sid().startswith("S-1-5-21-") or not IDS["one"].startswith("S-1-5-80-"):
                raise RuntimeError("shared service")
        elif not current_sid().startswith("S-1-5-80-"):
            raise RuntimeError("service account")
        if suite not in ("single", "legacy") or (DEDICATED or SHARED) and not SINGLE:
            raise RuntimeError("suite")
        if DEDICATED or SHARED:
            MODE = "restricted_server_git"
            # Запретить клиенту открывать процесс координатора, в том числе как владельцу.
            acl = "D:P(D;;GA;;;RC)(D;;WDWO;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)"
            sd = ptr()
            checked(channel.security_descriptor(acl, 1, C.byref(sd), None))
            try:
                protect = api(A, "SetKernelObjectSecurity", W.BOOL, handle, dword, ptr)
                checked(protect(current_process(), 4, sd))
            finally:
                local_free(sd)
            parent = ROOT / PROJECTS["one"]
            project = parent / "work"
            project.mkdir()
            for item in ("common.txt", "one.txt"):
                (project / item).write_bytes((parent / item).read_bytes())
            git = (ROOT / "tools/git.txt").read_text(encoding="utf-8")
            env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR")}
            env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=str(ROOT / "tools/gitconfig"))
            subprocess.run([git, "init", "-q", "--initial-branch=fixture", str(project)],
                           env=env, capture_output=True, timeout=12, check=True)
            if SHARED:
                # Обоими корнями Git владеет служебная учётная запись. Рабочий
                # процесс использует другой SID владельца для новых объектов.
                other = data("one") / "repo"
                other.mkdir()
                subprocess.run([git, "init", "-q", "--initial-branch=fixture", str(other)],
                               env=env, capture_output=True, timeout=12, check=True)
            PROJECTS["one"] = str(project.relative_to(ROOT))
        PLAIN = MODE == "restricted_plain_git"
        if PLAIN:
            MODE = "restricted_server_git"
        GIT_PATH = MODE in ("control_server_git", "restricted_server_git")
        if GIT_PATH:
            MODE = MODE.removesuffix("_git")
        PRINT_LOGS = MODE == "restricted_log"
        PRIVATE_SERVER = MODE in ("control_server", "restricted_server")
        if PRINT_LOGS or PRIVATE_SERVER:
            MODE = "control" if MODE == "control_server" else "restricted"
        sample = ROOT / PROJECTS["one"] if DEDICATED or SHARED else ROOT / "alpha"
        if roots_ok([sample, sample / ".git"]) or roots_ok([sample, sample]):
            raise ValueError("overlap")
        emit(mode=MODE, shared=SHARED, dedicated=DEDICATED, service=True, overlap_refused=True, stderr_inherited=PRINT_LOGS, private_server=PRIVATE_SERVER, git_on_path=GIT_PATH)
        passed = True
        groups = [("one",)] if SINGLE else [
            ("one",), ("left", "right"), ("again",), ("first", "second"), ("fault", "stable")]
        for keys in groups:
            try:
                passed = test(keys) and passed
            except Exception as exc:
                emit(group=list(keys), failure=type(exc).__name__, line=traceback.extract_tb(exc.__traceback__)[-1].lineno, trace=[f.lineno for f in traceback.extract_tb(exc.__traceback__)][-4:],
                     code=getattr(exc, "winerror", None) or (exc.args[0] if exc.args and type(exc.args[0]) is int else 0))
                passed = False
        emit(functional=passed, deployment=False, finished=passed or MODE != "control")
    except Exception as exc:
        emit(failure=type(exc).__name__, line=traceback.extract_tb(exc.__traceback__)[-1].lineno, trace=[f.lineno for f in traceback.extract_tb(exc.__traceback__)][-4:], finished=False)
