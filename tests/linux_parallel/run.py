"""Сравнение на одноразовых машинах GitHub. Все файлы и решения учебные."""
import json
import os
from pathlib import Path
import pty
import pwd
import shutil
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
PY = ["/usr/bin/python3", "-I", "-B"]
NAMES = ("user", "mnt", "pid", "net", "ipc")


def terminal():
    mode, key, project = sys.argv[2:]
    root = HERE.parent
    work = root / project
    home = root / key
    data = home / "data"
    env = dict(PATH=str(home / ".opencode/bin") + ":/usr/bin:/bin", HOME=home,
               LANG="C.UTF-8", TERM="xterm", OPENCODE_DISABLE_MODELS_FETCH="1",
               AGENT_TOOLCHAIN_DATA_DIR=data / "tools", GIT_CONFIG_NOSYSTEM="1",
               GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    for item in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
        env[item] = data / item
    args = []
    if mode != "control":
        args = ["/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
                "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr", "--proc", "/proc",
                "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run"]
        for path in ("/bin", "/lib", "/lib64", "/sbin"):
            args += ["--symlink", os.readlink(path), path]
        for path in ("/etc/passwd", "/etc/group", "/etc/ld.so.cache", HERE, home):
            args += ["--ro-bind", path, path]
        for path in (data, work):
            args += ["--bind", path, path]
        args += ["--chdir", work, "--"]
    os.chdir(work)
    os.environ.clear()
    os.environ.update({k: str(v) for k, v in env.items()})
    child, master = pty.fork()
    if not child:
        os.execv(str((args or PY)[0]), list(map(str, [*args, *PY, HERE / "client.py"])))
    tail = b""
    while True:
        try:
            part = os.read(master, 4096)
        except OSError:
            break
        if not part:
            break
        tail = (tail + part)[-8192:]
    code = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
    if code:
        print("Причины", [word for word in ("bwrap", "namespace", "permission", "denied", "operation",
              "permitted", "file", "not found", "error", "proxy", "защита", "client", "module", "git")
              if word in tail.decode(errors="ignore").lower()])
        for line in tail.splitlines():
            if line.startswith(b"CLIENT ") and line.split()[-1].isdigit():
                print("Строка клиента", int(line.split()[-1]))
    return code


def check(value, step):
    if not value:
        raise RuntimeError(step)


def emit(**data):
    print("LINUX", json.dumps(data, ensure_ascii=False), flush=True)


def sudo(*command):
    return sp.check_output(["sudo", "-n", *command], timeout=20, text=True)


class Trial:
    def __init__(self, root, key, project, user, mode):
        self.home = root / key
        self.key = key
        self.project = project
        self.unit = "trial84-" + root.name + "-" + key + ".service"
        self.group = Path("/sys/fs/cgroup/system.slice") / self.unit
        data = self.home / "data"
        (self.home / ".opencode/bin").mkdir(parents=True)
        os.link(root / "tools/opencode", self.home / ".opencode/bin/opencode")
        data.mkdir()
        for name in ("secret", "always", "history", "result"):
            (data / name).touch()
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.server.bind(str(data / "control"))
        (data / "control").chmod(0o666)
        self.server.listen()
        self.server.settimeout(.3)
        if mode == "service":
            sudo("chown", "-R", user, data)
        data_mode = data.stat().st_uid
        self.uid = pwd.getpwnam(user).pw_uid
        check(self.uid == data_mode and self.uid != 0, "учётная запись")
        self.start = time.monotonic()
        self.job = sp.Popen(["sudo", "-n", "systemd-run", "--quiet", "--wait", "--pipe", "--collect",
            "--unit=" + self.unit, "--uid=" + user, "-p", "KillMode=control-group",
            "-p", "NoNewPrivileges=yes", "-p", "RuntimeMaxSec=200", "-p", "TimeoutStopSec=5",
            *PY, root / "tools/run.py", "terminal", mode, key, project], stdin=sp.DEVNULL)

    def recv(self, expected=None):
        data = json.loads(self.sock.recv(8192))
        if expected is not None:
            check(data == expected, str(expected))
        return data

    def send(self, value):
        self.sock.send(json.dumps(value).encode())

    def accept(self):
        while self.job.poll() is None and time.monotonic() - self.start < 30:
            try:
                self.sock, _ = self.server.accept()
                break
            except socket.timeout:
                continue
        else:
            raise RuntimeError("нет соединения")
        self.sock.settimeout(70)
        self.pid, uid, _ = struct.unpack("3i", self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        check(uid == self.uid and str(self.pid) in self.pids(), "источник")
        self.details = self.recv()
        self.fd = self.details.pop("fd")
        emit(key=self.key, tools=self.details)

    def pids(self):
        return (self.group / "cgroup.procs").read_text().split()

    def cpu(self):
        return int((self.group / "cpu.stat").read_text().split()[1]) // 1000

    def measure(self):
        count = sum(Path("/proc", pid, "comm").read_text().strip() == "opencode" for pid in self.pids())
        check(count > 0, "процесс OpenCode")
        self.cpu_start = self.cpu()
        # OpenCode удаляет временные индексы во время обхода. Повторяем только измерение.
        for _ in range(5):
            volume = sp.run(["sudo", "-n", "-u", pwd.getpwuid(self.uid).pw_name, "du", "-sk", self.home / "data"],
                            capture_output=True, timeout=10)
            if volume.returncode == 0:
                break
            time.sleep(.2)
        check(volume.returncode == 0, "измерение диска")
        self.disk = int(volume.stdout.split()[0])
        emit(key=self.key, native=count, ready_ms=int(1000 * (time.monotonic() - self.start)),
             cpu_ms=self.cpu_start, disk_kib=self.disk,
             group_kib=int((self.group / "memory.current").read_text()) // 1024)

    def end(self, crash=False):
        start = time.monotonic()
        if crash:
            sudo("systemctl", "kill", "--signal=KILL", self.unit)
        else:
            self.recv("ok")
            self.send("stop")
        code = self.job.wait(timeout=20)
        check((code != 0) == crash, "завершение")
        for _ in range(50):
            if not self.group.exists() or not self.pids():
                emit(key=self.key, stopped_ms=int(1000 * (time.monotonic() - start)), crash=crash)
                return
            time.sleep(.1)
        raise RuntimeError("остались процессы")


def compare(root, mode, user, pair, revoked, crash=False):
    for key, project in pair:
        work = root / project
        if not work.exists():
            work.mkdir()
            sp.run(["/usr/bin/git", "init", "-q", "-b", "fixture", work], check=True)
            (work / "common.txt").touch()
            (work / "link").symlink_to(root / ("beta" if project == "alpha" else "alpha") / "common.txt")
        if key == "left":
            (work / "restart.txt").write_bytes(b"sample\n")
        if key != "restart":
            (work / (key + ".txt")).write_bytes(b"sample\n")
        else:
            info = work.stat()
            check((info.st_dev, info.st_ino) in revoked, "подмена корня при перезапуске")
    if mode == "service":
        for project in set(p for _, p in pair):
            sudo("chown", "-R", user, root / project)
    trials = []
    try:
        for key, project in pair:
            trials.append(Trial(root, key, project, user, mode))
        for t in trials:
            t.accept()
        isolated = mode != "control"
        for t in trials:
            peer = next((p for p in trials if p != t), None)
            t.send([peer.key, peer.project, peer.pid, peer.fd] if peer else None)
            observations = t.recv()
            emit(key=t.key, access=observations)
            for name in NAMES:
                ns = t.details["ns"][name]
                check((ns != os.readlink("/proc/self/ns/" + name)) == isolated, "пространства")
                if peer:
                    check((ns != peer.details["ns"][name]) == isolated, "пространства пары")
            check(all(t.details[k] for k in ("own", "own_socket", "git", "bash", "python", "tty")), "инструменты")
            check(not t.details["exe_write"] and t.details["owner"] != isolated
                  and t.details["owner_socket"] != isolated, "владелец")
            for k, seen in observations.items():
                if k == "handle" and not isolated:
                    continue
                expected = not isolated or (k in ("tree", "git") and t.project == peer.project)
                check(seen == expected, "доступ " + k)
        for t in trials:
            t.send("start")
            t.recv("blocked")
            t.send("test")
        for t in trials:
            t.recv("ready")
        for t in trials:
            t.measure()
        time.sleep(2)
        for t in trials:
            emit(key=t.key, idle_2s_cpu_ms=t.cpu() - t.cpu_start)
        # Решение хранится вне терминала и привязано к проверенной связи.
        owners = {t.key: t for t in trials}
        done = set()
        for t in trials:
            other = next((k for k in owners if k != t.key), "expired")
            t.send(other)
            _, target = t.recv(["other", other])
            check(owners.get(target) is not t, "чужой запрос")
            t.send("deny")
            info = (root / t.project).stat()
            denied = (info.st_dev, info.st_ino) in revoked
            for _ in range(2):
                t.recv("once")
                if denied or t in done:
                    t.send("deny")
                else:
                    done.add(t)
                    t.send("unknown")
            for _ in range(2):
                t.recv("read")
                t.send("done" if t in done else "deny")
            t.recv("next")
        check(len(done) == len(trials) - int(trials[0].key == "restart"), "число операций")
        for i, t in enumerate(trials):
            info = (root / t.project).stat()
            project_id = (info.st_dev, info.st_ino)
            if t.key == "left":
                revoked.add(project_id)
            if project_id in revoked or (i == 0 and t.key != "restart"):
                del owners[t.key]
            if not (crash and i == 0):
                for attempt in range(2):
                    if attempt:
                        t.recv("status")
                    t.send("continue" if owners.get(t.key) is t else "revoked")
            t.end(crash and i == 0)
        emit(pair=pair, completed=True, simulated_once=len(done), admitted=False)
    finally:
        for t in trials:
            if t.job.poll() is None:
                sudo("systemctl", "stop", t.unit)
                t.job.wait(timeout=15)


def main(mode):
    check(os.getenv("RUNNER_ENVIRONMENT") == "github-hosted" and os.getenv("GITHUB_ACTIONS") == "true"
          and os.getuid() and mode in ("owner", "control", "service"), "только одноразовый стенд")
    aa = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    emit(mode=mode, userns_policy=aa.read_text().strip() if aa.exists() else None,
         apparmor=Path("/sys/module/apparmor").exists(), admitted=False)
    user = pwd.getpwuid(os.getuid()).pw_name
    if mode == "service":
        user = "trial84svc"
        sudo("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", user)
    root = Path(tempfile.mkdtemp(prefix="oc84", dir="/tmp"))
    root.chmod(0o755)
    try:
        (root / "owner").touch(mode=0o600)
        owner = socket.socket(socket.AF_UNIX)
        owner.bind(str(root / "owner.sock"))
        owner.listen()
        tools = root / "tools"
        tools.mkdir()
        source = Path("downstream")
        for file in [*source.glob("*.py"), source / "config_data.json",
                     source / "tests/opencode_v2_fixture_task.py", HERE / "client.py", HERE / "run.py"]:
            shutil.copyfile(file, tools / file.name)
        shutil.copyfile(Path(os.environ["RUNNER_TEMP"]) / "fixture84/opencode", tools / "opencode")
        (tools / "opencode").chmod(0o555)
        if mode != "control":
            probe = sp.run(["sudo", "-n", "systemd-run", "--quiet", "--wait", "--pipe", "--collect",
                            "--uid=" + user, "-p", "NoNewPrivileges=yes", "/usr/bin/bwrap", "--unshare-all",
                            "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
                            "--symlink", "usr/lib64", "/lib64", "/usr/bin/true"],
                           capture_output=True, timeout=15)
            if probe.returncode:
                error = probe.stderr.lower()
                denied = b"bwrap:" in error and (b"operation not permitted" in error or b"permission denied" in error)
                emit(bwrap=False, permission_denied=denied, uid_map=b"uid map" in error,
                     namespace=b"namespace" in error, jobs=None, admitted=False)
                check(denied, "не установлен вид отказа Bubblewrap")
                print("::warning::ОС отклонила подготовку Bubblewrap. Испытания приложения недоступны.")
                return
        revoked = set()
        compare(root, mode, user, [("solo", "one")], revoked)
        compare(root, mode, user, [("left", "alpha"), ("right", "beta")], revoked)
        compare(root, mode, user, [("first", "shared"), ("second", "shared")], revoked)
        compare(root, mode, user, [("fault", "a"), ("stable", "b")], revoked, True)
        compare(root, mode, user, [("restart", "alpha")], revoked)
    finally:
        if mode == "service":
            sudo("userdel", user)
        # Только каталог, созданный текущим испытанием на одноразовом runner.
        if mode == "service":
            sudo("chown", "-Rh", str(os.getuid()), root)
        shutil.rmtree(root)


if __name__ == "__main__":
    if sys.argv[1] == "terminal":
        sys.exit(terminal())
    main(sys.argv[1])
