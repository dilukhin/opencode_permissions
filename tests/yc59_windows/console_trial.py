"""Одноразовый опыт без модели. Фиксированный запуск OpenCode 2.4.6 внутри ConPTY."""
from contextlib import ExitStack
import ctypes as C
from ctypes import wintypes as W
import os
import json
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import threading
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
WORK = ROOT / "work"
BIN = ROOT / ".opencode/bin/opencode.exe"


def require(condition, stage):
    if not condition:
        raise RuntimeError(stage)


def exact(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            break
        data += part
    return data


class SocksFixture(socketserver.BaseRequestHandler):
    """Только локальная проверка одного фиктивного назначения. Нет пересылки."""
    def handle(self):
        conn = self.request
        conn.settimeout(5)
        if exact(conn, 3) != b"\x05\x01\x00":
            return
        conn.sendall(b"\x05\x00")
        header = exact(conn, 5)
        if not header:
            return
        if header[:4] != b"\x05\x01\x00\x03":
            return
        if exact(conn, header[4] + 2) != b"trial.invalid\x01\xbb":
            return
        conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        if exact(conn, 4) == b"ping":
            conn.sendall(b"pong")
            self.server.checked.set()


def check_bridge(env):
    endpoint = urlsplit(env["HTTPS_PROXY"])
    require(endpoint.hostname == "127.0.0.1" and endpoint.scheme == "http", 12)
    with socket.create_connection((endpoint.hostname, endpoint.port), timeout=5) as conn:
        conn.sendall(b"CONNECT trial.invalid:443 HTTP/1.1\r\nHost: trial.invalid\r\n\r\n")
        require(exact(conn, 39) == b"HTTP/1.1 200 Connection Established\r\n\r\n", 13)
        conn.sendall(b"ping")
        require(exact(conn, 4) == b"pong", 14)


def client():
    require(sys.stdout.isatty() and sys.stdin.isatty(), 10)
    sys.path.insert(0, str(ROOT / "toolchain"))
    sys.path.insert(0, str(ROOT))
    from relay_neighbor import verify_denial
    verify_denial(ROOT)
    import opencode_v2_fixture_task as fixture
    import proxy_tools
    from opencode_legacy import native_version
    require(native_version(BIN) == "2.4.6", 11)
    launches = []
    task = ["run", "--model", "fixture/fixture", "Check the sample"]
    probe = subprocess.list2cmdline([str(BIN), "--version"])
    command = subprocess.list2cmdline([str(BIN), "--standalone", *task])

    def audit(event, args):
        if event != "subprocess.Popen":
            return
        exe, argv, _, env = args
        require(exe in (None, str(BIN)) and argv in (probe, command), 15)
        require(env["ALL_PROXY"] == "socks5://127.0.0.1:" + os.environ["AGENT_TOOLCHAIN_SOCKS_PORT"], 16)
        check_bridge(env)
        launches.append(argv)

    sys.addaudithook(audit)
    os.environ["AGENT_TOOLCHAIN_SOCKS_HOST"] = "127.0.0.1"
    with socket.socket() as unavailable:
        unavailable.bind(("127.0.0.1", 0))
        os.environ["AGENT_TOOLCHAIN_SOCKS_PORT"] = str(unavailable.getsockname()[1])
        require(proxy_tools.launch("opencode", ["--version"], guarded=True) == 78 and not launches, 17)
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), SocksFixture) as server:
        server.checked = threading.Event()
        os.environ["AGENT_TOOLCHAIN_SOCKS_PORT"] = str(server.server_address[1])
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            require(proxy_tools.launch("opencode", ["--version"], guarded=True) == 0, 18)
            require(launches == [probe, probe] and server.checked.is_set(), 19)
            # У модели ровно три фиксированных действия с одним временным файлом.
            # Запуск оболочки и доступ за пределы проекта не запрашиваются.
            fixture.CALLS = [fixture.CALLS[i] for i in (0, 3, 4)]
            require([key for key, _ in fixture.CALLS] == ["read", "edit", "read"], 32)
            sample = WORK / "sample.txt"
            sample.write_bytes(b"sample\n")
            with fixture.local_model() as provider:
                config = Path(os.environ["XDG_CONFIG_HOME"]) / "opencode/opencode.json"
                config.parent.mkdir(parents=True, exist_ok=True)
                config.write_text(json.dumps({"provider": provider, "permission": {
                    "*": "deny", "read": {"sample.txt": "allow"}, "edit": {"sample.txt": "allow"}
                }}), encoding="utf-8")
                require(proxy_tools.launch("opencode", task, guarded=True) == 0, 33)
                require(launches == [probe, probe, probe, command], 34)
                require(sample.read_text(encoding="utf-8") == "revised\n", 35)
        finally:
            server.shutdown()
            thread.join(2)
    print("PROBE_OK", flush=True)


def console():
    # Только собственный экземпляр терминала. Вход не читается с клавиатуры пользователя.
    import msvcrt
    k = C.WinDLL("kernel32", use_last_error=True)
    ptr, size, handle = C.c_void_p, C.c_size_t, W.HANDLE

    class Startup(C.Structure):
        _fields_ = [("cb", W.DWORD), ("reserved", ptr), ("desktop", ptr), ("title", ptr),
                    ("settings", W.DWORD * 8), ("show", W.WORD), ("length", W.WORD),
                    ("reserved2", ptr), ("streams", handle * 3), ("attributes", ptr)]

    class Process(C.Structure):
        _fields_ = [("process", handle), ("thread", handle), ("pid", W.DWORD), ("tid", W.DWORD)]

    def api(name, result, *args):
        f = getattr(k, name)
        f.restype, f.argtypes = result, args
        return f

    create = api("CreatePseudoConsole", W.LONG, W.DWORD, handle, handle, W.DWORD, C.POINTER(handle))
    close = api("ClosePseudoConsole", None, handle)
    init = api("InitializeProcThreadAttributeList", W.BOOL, ptr, W.DWORD, W.DWORD, C.POINTER(size))
    update = api("UpdateProcThreadAttribute", W.BOOL, ptr, W.DWORD, size, ptr, size, ptr, ptr)
    clear = api("DeleteProcThreadAttributeList", None, ptr)
    launch = api("CreateProcessW", W.BOOL, W.LPCWSTR, W.LPWSTR, ptr, ptr, W.BOOL, W.DWORD,
                 ptr, W.LPCWSTR, C.POINTER(Startup), C.POINTER(Process))
    wait = api("WaitForSingleObject", W.DWORD, handle, W.DWORD)
    terminate = api("TerminateProcess", W.BOOL, handle, W.UINT)
    result = api("GetExitCodeProcess", W.BOOL, handle, C.POINTER(W.DWORD))
    release = api("CloseHandle", W.BOOL, handle)
    with ExitStack() as stack:
        def pair():
            read, write = os.pipe()
            return (stack.enter_context(os.fdopen(read, "rb", buffering=0)),
                    stack.enter_context(os.fdopen(write, "wb", buffering=0)))

        stdin, writer = pair()
        reader, stdout = pair()
        hp = handle()
        require(create(120 | (40 << 16), msvcrt.get_osfhandle(stdin.fileno()),
                       msvcrt.get_osfhandle(stdout.fileno()), 0, C.byref(hp)) == 0, 21)
        stack.callback(close, hp)
        stdin.close()
        stdout.close()
        captured = bytearray()

        def drain():
            while True:
                block = reader.read(4096)
                if not block:
                    break
                if len(captured) < 32768:
                    captured.extend(block)

        thread = threading.Thread(target=drain, daemon=True)
        thread.start()
        n = size()
        init(None, 1, 0, C.byref(n))
        require(0 < n.value <= 65536, 22)
        attributes = C.create_string_buffer(n.value)
        require(init(attributes, 1, 0, C.byref(n)), 23)
        stack.callback(clear, attributes)
        require(update(attributes, 0, 0x20016, hp, C.sizeof(hp), None, None), 24)
        si, proc = Startup(), Process()
        si.cb, si.attributes = C.sizeof(si), C.addressof(attributes)
        args = [sys.executable, "-I", "-B", "-S", str(Path(__file__).resolve()), "client"]
        line = C.create_unicode_buffer(subprocess.list2cmdline(args))
        require(launch(sys.executable, line, None, None, False, 0x80000, None, str(WORK),
                       C.byref(si), C.byref(proc)), 25)
        stack.callback(release, proc.thread)
        stack.callback(release, proc.process)
        if wait(proc.process, 40000) != 0:
            terminate(proc.process, 71)
            wait(proc.process, 2000)
            raise RuntimeError(26)
        code = W.DWORD()
        require(result(proc.process, C.byref(code)), 27)
        require(code.value == 0, code.value)
        writer.close()
        # Стек закрывает псевдоконсоль до закрытия читающего конца канала.
        stack.close()
        thread.join(3)
        require(not thread.is_alive() and b"PROBE_OK" in captured and b"2.4.6" in captured, 28)


if __name__ == "__main__":
    try:
        require(os.name == "nt" and ROOT.name.startswith("relay-proof-")
                and os.environ.get("RELAY_CONSOLE_FIXTURE") == "1", 30)
        if sys.argv[1:] == ["client"]:
            client()
        elif not sys.argv[1:]:
            console()
        else:
            raise RuntimeError(31)
    except Exception as exc:
        # Никаких команд, параметров окружения или текста терминала в отчёте.
        number = exc.args[0] if isinstance(exc, RuntimeError) and exc.args else None
        kinds = {ModuleNotFoundError: 91, PermissionError: 92, FileNotFoundError: 93,
                 OSError: 94, ValueError: 95, TimeoutError: 96, KeyError: 97}
        sys.exit(number if type(number) is int and 1 <= number <= 99 else kinds.get(type(exc), 90))
