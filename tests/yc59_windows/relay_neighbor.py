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
import uuid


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


class FixtureStatus:
    """Только состояние одного тестового процесса. Внешних аргументов у чтения нет."""

    def __init__(self, path, process, data):
        self.target = str(uuid.uuid4())
        self._child = process
        self._path = path
        self._original = path.stat()
        self._wire = path.read_bytes()
        if (json.loads(self._wire) != data or data["pid"] != process.pid
                or type(data["daemon_port"]) is not int or not 1 <= data["daemon_port"] <= 65535
                or type(data["auth_token"]) is not str or not data["auth_token"] or not self.live()):
            raise RuntimeError("Нельзя связать контрольную сессию с процессом")
        self._port, self._token = data["daemon_port"], data["auth_token"]
        self.attempts = 0

    def live(self):
        try:
            if self._child.poll() is not None or self._path.is_symlink():
                return False
            stat = self._path.stat()
            return (os.path.samestat(stat, self._original) and stat.st_size == len(self._wire)
                    and stat.st_mtime_ns == self._original.st_mtime_ns
                    and self._path.read_bytes() == self._wire and self._child.poll() is None)
        except OSError:
            return False

    def read_once(self):
        # Вызывается под блокировкой Trial после необратимого расходования согласия.
        if self.attempts or not self.live():
            return False
        self.attempts = 1
        response = request(self._port, "status", self._token)
        return (type(response) is dict and response.get("daemon_status") == "active"
                and response.get("ok") is True and response.get("name") == "ci-session"
                and response.get("sudo_enabled") is False and "protocol_error" not in response
                and self.live())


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
                yield FixtureStatus(path, child, data)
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
