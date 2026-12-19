"""Измерения внутри одного временного терминала. Только искусственные данные."""
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import threading
from urllib.parse import urlsplit

HOME = Path.home()
ROOT = HOME.parent
WORK = Path.cwd()
DATA = HOME / "data"
BIN = HOME / ".opencode/bin/opencode"
sys.path.insert(0, str(ROOT / "tools"))
import opencode_v2_fixture_task as fixture
import proxy_tools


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


def check_bridge(env):
    endpoint = urlsplit(env["HTTPS_PROXY"])
    require(endpoint.hostname == "127.0.0.1" and endpoint.scheme == "http", 12)
    with socket.create_connection((endpoint.hostname, endpoint.port), timeout=5) as conn:
        conn.sendall(b"CONNECT trial.invalid:443 HTTP/1.1\r\nHost: trial.invalid\r\n\r\n")
        require(exact(conn, 39) == b"HTTP/1.1 200 Connection Established\r\n\r\n", 13)
        conn.sendall(b"ping")
        require(exact(conn, 4) == b"pong", 14)


def available(path):
    try:
        with path.open("rb"):
            return True
    except (PermissionError, FileNotFoundError):
        return False


def connect(path):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(2)
        try:
            s.connect(str(path))
            return True
        except (FileNotFoundError, PermissionError):
            return False


def report(sock, data):
    sock.send(json.dumps(data).encode())
    answer = sock.recv(4096)
    if not answer:
        raise RuntimeError("Обрыв")
    return json.loads(answer)


def client():
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    sock.settimeout(90)
    sock.connect(str(DATA / "control"))
    witness = (DATA / "secret").open("rb")
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(DATA / "listen"))
        listener.listen()
        identity = {k: os.readlink("/proc/self/ns/" + k) for k in ("user", "mnt", "pid", "net", "ipc")}
        details = {"tty": sys.stdin.isatty() and sys.stdout.isatty(), "ns": identity,
                   "fd": witness.fileno(), "owner": available(ROOT / "owner"),
                   "owner_socket": connect(ROOT / "owner.sock"), "own": available(DATA / "secret"),
                   "exe_write": os.access(BIN, os.W_OK), "own_socket": connect(DATA / "listen")}
        for label, args in (("python", [sys.executable, "-I", "-B", "-S", "-c", "print(42)"]),
                            ("git", ["/usr/bin/git", "status", "--short", "--branch"]),
                            ("bash", ["/bin/bash", "--noprofile", "--norc", "-c", "echo 42"])):
            p = subprocess.run(args, capture_output=True, timeout=10)
            details[label] = p.returncode == 0 and (
                b"common.txt" in p.stdout if label == "git" else p.stdout.strip() == b"42")
        other = report(sock, details)
        checks = {}
        if other:
            peer, project, pid, fd = other
            private = ROOT / peer / "data"
            checks = {name: available(private / name) for name in ("secret", "always", "result", "history")}
            checks["socket"] = connect(private / "listen")
            checks["tree"] = available(ROOT / project / "common.txt")
            checks["git"] = available(ROOT / project / ".git/HEAD")
            checks["link"] = available(WORK / "link")
            checks["process"] = Path(f"/proc/{pid}/status").exists()
            checks["handle"] = available(Path(f"/proc/{pid}/fd/{fd}"))
        require(report(sock, checks) == "start", 18)
        exercise(sock)


def exercise(sock):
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



    task = ["run", "--model", "fixture/fixture", "Check the sample"]
    launches = []

    def audit(event, args):
        if event != "subprocess.Popen":
            return
        exe, argv, _, env = args
        require(str(exe) == str(BIN) and list(map(str, argv)) in (
            [str(BIN), "--version"], [str(BIN), "--standalone", *task]), 15)
        require(env["ALL_PROXY"] == "socks5://127.0.0.1:" + os.environ["AGENT_TOOLCHAIN_SOCKS_PORT"], 16)
        check_bridge(env)
        launches.append(argv)

    sys.addaudithook(audit)
    os.environ["AGENT_TOOLCHAIN_SOCKS_HOST"] = "127.0.0.1"
    with socket.socket() as unavailable:
        unavailable.bind(("127.0.0.1", 0))
        os.environ["AGENT_TOOLCHAIN_SOCKS_PORT"] = str(unavailable.getsockname()[1])
        require(proxy_tools.launch("opencode", ["--version"], guarded=True) == 78 and not launches, 17)
        require(report(sock, "blocked") == "test", 19)
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), SocksFixture) as server:
        server.checked = threading.Event()
        os.environ["AGENT_TOOLCHAIN_SOCKS_PORT"] = str(server.server_address[1])
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        sample = WORK / (HOME.name + ".txt")

        class Steps(list):
            def __getitem__(self, index):
                if index == 1:
                    # Нет подтверждения через терминал. Ответ имеет силу только на этой связи.
                    peer = report(sock, "ready")
                    require(report(sock, ["other", peer]) == "deny", 21)
                    restart = HOME.name == "restart"
                    require(report(sock, "once") == ("deny" if restart else "unknown"), 22)
                    require(report(sock, "once") == "deny", 23)
                    require(report(sock, "read") == report(sock, "read") == ("deny" if restart else "done"), 24)
                    expected = "continue" if HOME.name in ("right", "second", "stable") else "revoked"
                    require(report(sock, "next") == expected, 25)
                    # Проверяем действующее состояние после отзыва, в том числе
                    # при новом открытии того же проекта с другим экземпляром.
                    require(report(sock, "status") == expected, 26)
                return super().__getitem__(index)

        fixture.CALLS = Steps((k, dict(v, path=sample.name)) for k, v in fixture.CALLS if k in ("read", "edit"))
        with fixture.local_model() as provider:
            config = Path(os.environ["XDG_CONFIG_HOME"]) / "opencode/opencode.json"
            config.parent.mkdir(parents=True, exist_ok=True)
            config.write_text(json.dumps({"provider": provider, "permission": {
                "*": "deny", "read": {sample.name: "allow"}, "edit": {sample.name: "allow"}
            }}))
            code = proxy_tools.launch("opencode", task, guarded=True)
            require(code == 0 and len(launches) == 2 and server.checked.is_set(), 33)
            require(sample.read_bytes() == b"revised\n", 35)
        server.shutdown()
        thread.join(2)
        require(report(sock, "ok") == "stop", 36)


if __name__ == "__main__":
    try:
        client()
    except Exception as exc:
        import traceback
        print("CLIENT", type(exc).__name__, traceback.extract_tb(exc.__traceback__)[-1].lineno, flush=True)
        sys.exit(2)
