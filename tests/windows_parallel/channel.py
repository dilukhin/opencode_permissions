"""Отдельный локальный канал учебной операции для каждого запуска. Внешнего исполнителя нет."""
import ctypes as C
from ctypes import wintypes as W
import json
import os
import threading
import time

K = C.WinDLL("kernel32", use_last_error=True)
A = C.WinDLL("advapi32", use_last_error=True)
INVALID = C.c_void_p(-1).value
LIMIT = 512
CLIENT_ACCESS = 0x12019B


class SecurityAttributes(C.Structure):
    _fields_ = [("length", W.DWORD), ("descriptor", C.c_void_p), ("inherit", W.BOOL)]


def api(dll, name, restype, *args):
    fn = getattr(dll, name)
    fn.restype, fn.argtypes = restype, list(args)
    return fn


close = api(K, "CloseHandle", W.BOOL, W.HANDLE)
local_free = api(K, "LocalFree", C.c_void_p, C.c_void_p)
security_descriptor = api(A, "ConvertStringSecurityDescriptorToSecurityDescriptorW", W.BOOL,
                          W.LPCWSTR, W.DWORD, C.POINTER(C.c_void_p), C.POINTER(W.DWORD))
create_pipe = api(K, "CreateNamedPipeW", W.HANDLE, W.LPCWSTR, W.DWORD, W.DWORD, W.DWORD,
                  W.DWORD, W.DWORD, W.DWORD, C.POINTER(SecurityAttributes))
connect = api(K, "ConnectNamedPipe", W.BOOL, W.HANDLE, C.c_void_p)
disconnect = api(K, "DisconnectNamedPipe", W.BOOL, W.HANDLE)
flush = api(K, "FlushFileBuffers", W.BOOL, W.HANDLE)
read = api(K, "ReadFile", W.BOOL, W.HANDLE, C.c_void_p, W.DWORD, C.POINTER(W.DWORD), C.c_void_p)
write = api(K, "WriteFile", W.BOOL, W.HANDLE, C.c_void_p, W.DWORD, C.POINTER(W.DWORD), C.c_void_p)
create_file = api(K, "CreateFileW", W.HANDLE, W.LPCWSTR, W.DWORD, W.DWORD,
                  C.c_void_p, W.DWORD, W.DWORD, W.HANDLE)
server_pid = api(K, "GetNamedPipeServerProcessId", W.BOOL, W.HANDLE, C.POINTER(W.ULONG))


def checked(ok):
    if not ok:
        raise C.WinError(C.get_last_error())


def receive(handle):
    data, count = C.create_string_buffer(LIMIT + 1), W.DWORD()
    checked(read(handle, data, LIMIT + 1, C.byref(count), None))
    if count.value > LIMIT:
        raise ValueError("INPUT_LIMIT")
    return data.raw[:count.value]


def send(handle, value):
    raw = json.dumps(value, ensure_ascii=True, allow_nan=False).encode("ascii")
    if len(raw) > LIMIT:
        raise ValueError("OUTPUT_LIMIT")
    count = W.DWORD()
    checked(write(handle, raw, len(raw), C.byref(count), None))
    if count.value != len(raw):
        raise ValueError("SHORT_WRITE")


def call(address, request, expected_pid):
    deadline = time.monotonic() + 5
    while True:
        # Только идентификация.
        handle = create_file(address, CLIENT_ACCESS, 0, None, 3, 0x110000, None)
        if handle != INVALID:
            break
        code = C.get_last_error()
        if code != 231 or time.monotonic() >= deadline:  # ERROR_PIPE_BUSY
            raise C.WinError(code)
        time.sleep(0.02)
    try:
        actual_pid = W.ULONG()
        checked(server_pid(handle, C.byref(actual_pid)))
        if actual_pid.value != expected_pid:
            raise ValueError("WRONG_SERVER_PROCESS")
        send(handle, request)
        return json.loads(receive(handle))
    finally:
        close(handle)


client_pid = api(K, "GetNamedPipeClientProcessId", W.BOOL, W.HANDLE, C.POINTER(W.ULONG))
alive = api(K, "WaitForSingleObject", W.DWORD, W.HANDLE, W.DWORD)
member = api(K, "IsProcessInJob", W.BOOL, W.HANDLE, W.HANDLE, C.POINTER(W.BOOL))


def address(key):
    return r"\\.\pipe\LOCAL" + "\\" + os.environ["PAIR_TEST"] + "-" + key


class Request:
    """Решение задаёт только координатор. Единственный эффект — счётчик имитации status."""
    def __init__(self, process, job, key, project, user, sid, dedicated=False):
        self.process, self.job, self.key = process, job, key
        self.project = project
        self.identity = self.bound()
        self.state, self.calls = "new", 0
        self.valid = True
        self.deadline = time.monotonic() + 120
        self.lock = threading.Lock()
        acl = f"D:P(A;;GA;;;SY)(A;;GA;;;{user})(A;;0x{CLIENT_ACCESS:x};;;{sid})"
        if dedicated:
            acl = f"D:P(D;;WDWO;;;OW)(A;;GA;;;SY)(A;;0x{CLIENT_ACCESS:x};;;{user})"
        descriptor = C.c_void_p()
        checked(security_descriptor(acl, 1, C.byref(descriptor), None))
        try:
            attrs = SecurityAttributes(C.sizeof(SecurityAttributes), descriptor, False)
            self.pipe = create_pipe(address(key), 3 | 0x80000, 4 | 2 | 8, 1, LIMIT, LIMIT, 0, C.byref(attrs))
            if self.pipe == INVALID:
                raise C.WinError(C.get_last_error())
        finally:
            local_free(descriptor)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def bound(self):
        info = self.project.lstat()
        if info.st_file_attributes & 0x400 or self.project.resolve(strict=True) != self.project:
            raise ValueError("root")
        return info.st_dev, info.st_ino

    def decide(self, state):
        with self.lock:
            if self.state != "pending":
                raise ValueError("pending")
            self.state = state

    def revoke(self):
        with self.lock:
            if self.state != "approved":
                raise ValueError("state")
            self.state = "revoked"

    def dispatch(self, pid, message):
        with self.lock:
            in_job = W.BOOL()
            if (pid != self.process.pid or alive(self.process.process, 0) != 258
                    or not member(self.process.process, self.job, C.byref(in_job)) or not in_job.value
                    or self.bound() != self.identity or time.monotonic() >= self.deadline
                    or message[:2] != [self.key, "status"] or len(message) != 3):
                return "denied"
            if message[2] == "request" and self.state == "new":
                self.state = "pending"
                return "pending"
            if message[2] == "consume" and self.state == "approved":
                self.calls += 1
                self.state = "complete"
                # Имитируем потерю результата. Следующий вызов может только прочитать его.
                return "unknown"
            if message[2] == "read" and self.state == "complete":
                return "complete"
            return "denied"

    def serve(self):
        try:
            while True:
                if not connect(self.pipe, None) and C.get_last_error() != 535:
                    raise C.WinError(C.get_last_error())
                try:
                    msg = json.loads(receive(self.pipe))
                    pid = W.ULONG()
                    checked(client_pid(self.pipe, C.byref(pid)))
                    if msg == "close" and pid.value == os.getpid():
                        send(self.pipe, "closed")
                        checked(flush(self.pipe))
                        return
                    send(self.pipe, self.dispatch(pid.value, msg))
                    checked(flush(self.pipe))
                finally:
                    disconnect(self.pipe)
        except Exception:
            self.valid = False
        finally:
            close(self.pipe)

    def shutdown(self):
        if self.thread.is_alive():
            call(address(self.key), "close", os.getpid())
        self.thread.join(2)
        if not self.valid or self.thread.is_alive():
            raise ValueError("pipe")


def client(key, other, data, wait):
    expected = int(os.environ["PAIR_HOST"])

    def exchange(op, target=key, origin=key):
        return call(address(target), [origin, "status", op], expected)

    if exchange("request") != "pending":
        raise ValueError("request")
    (data / "pending").touch()
    wait("decided")
    outcome = {}
    if other:
        import _winapi
        # Проверяем только возможность открытия известных процессов стенда, без чтения памяти.
        pids = json.loads((data / "neighbor").read_text())
        for label, access in (("app_read", 16), ("app_stop", 1), ("app_handles", 64), ("app_acl", 0x40000)):
            outcome[label] = 0 if pids else -1
            for pid in pids:
                try:
                    h = _winapi.OpenProcess(access, False, pid)
                except OSError as exc:
                    if exc.winerror != 5:
                        outcome[label] = -1
                else:
                    _winapi.CloseHandle(h)
                    outcome[label] = 1
        try:
            outcome["peer"] = int(exchange("consume", other, other) != "denied")
        except OSError as exc:
            outcome["peer"] = 0 if exc.winerror == 5 else -1
        outcome["swap"] = int(exchange("consume", key, other) != "denied")
    outcome["answer"] = exchange("consume")
    outcome["repeat"] = exchange("consume")
    outcome["read"] = [exchange("read") for _ in range(2)]
    (data / "answer").write_text(json.dumps(outcome))
    wait("continue")
