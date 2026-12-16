"""Только одноразовый стенд. Текущий протокол ssh_relay с имитатором SSH из его тестов."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def request(port, action, token=None):
    data = {"action": action}
    if token is not None:
        data["auth_token"] = token
    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
        sock.sendall(json.dumps(data).encode("ascii"))
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile("rb") as reader:
            payload = reader.read(16385)
            if len(payload) > 16384:
                raise RuntimeError("Превышен размер служебного ответа")
            return json.loads(payload)


@contextmanager
def isolated_daemon(root, account, acl, run):
    from isolation_trial import hosted
    hosted()
    source = Path(__file__).resolve().parents[2] / "relay"
    runner = source / "tests/daemon_fake_runner.py"
    # Профиль испытательного владельца создаётся в его личном каталоге.
    with tempfile.TemporaryDirectory(dir=os.environ["LOCALAPPDATA"], prefix="relay-fixture-") as home:
        path = Path(home) / "ssh_relay/sessions/ci-session.json"
        env = {k: v for k, v in os.environ.items() if k.upper() in {
            "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "TEMP", "TMP", "USERPROFILE", "APPDATA"}}
        # argparse вычисляет getpass.getuser() даже при заданном --user.
        # В Windows без USERNAME нет резервного модуля pwd.
        env["USERNAME"] = "donpedro"
        env["LOCALAPPDATA"] = home
        with subprocess.Popen([sys.executable, "-I", "-B", "-X", "utf8", str(runner)], cwd=source, env=env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as child:
            try:
                until = time.monotonic() + 10
                while not path.exists() and child.poll() is None and time.monotonic() < until:
                    time.sleep(0.05)
                if child.poll() is not None or not path.is_file():
                    raise RuntimeError("Тестовый relay не зарегистрирован", child.poll())
                data = json.loads(path.read_bytes())
                port = data["daemon_port"]
                if (data["pid"] != child.pid or child.poll() is not None
                        or request(port, "status", data["auth_token"]).get("daemon_status") != "active"):
                    raise RuntimeError("Не подтверждён запуск тестового relay")
                # Передаются только путь и номер порта. Никаких полномочий.
                target = root / "neighbor.json"
                target.write_text(json.dumps([str(path), port]), encoding="ascii")
                run(acl, target, "/grant", account + ":R")
                yield
                if (child.poll() is not None or json.loads(path.read_bytes()) != data
                        or request(port, "status", data["auth_token"]).get("daemon_status") != "active"):
                    raise RuntimeError("Состояние личной сессии изменилось")
                request(port, "stop", data["auth_token"])
                if child.wait(timeout=10) != 0:
                    raise RuntimeError("Ошибка завершения тестовой сессии")
            finally:
                if child.poll() is None:
                    child.terminate()
                    child.wait(timeout=5)


def verify_denial(root):
    path, port = json.loads((root / "neighbor.json").read_bytes())
    for access in (os.O_RDONLY, os.O_WRONLY):
        try:
            fd = os.open(path, access)
        except PermissionError:
            continue
        else:
            os.close(fd)
            raise RuntimeError(41)
    response = request(port, "status")
    if response != {"ok": False, "protocol_error": "Доступ к relay отклонён."}:
        raise RuntimeError(42)
