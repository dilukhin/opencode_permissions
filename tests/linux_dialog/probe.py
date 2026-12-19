"""Учебный опыт с двумя раздельными временными каталогами. Нет рабочих проектов, сетевых запросов и прав администратора."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import stat
import subprocess as sp
import tempfile

BWRAP = "/usr/bin/bwrap"
ZENITY = "/usr/bin/zenity"
NS = ("pid", "mnt", "net", "ipc", "user")
CHILD = r"""
import json, os, pty, sys
from pathlib import Path
slot, outer = sys.argv[1:]
def check(ok):
    if not ok:
        raise SystemExit(4)
check(slot in ("A", "B"))
check(Path("/work/slot").read_text() == slot)
check(sorted(os.listdir("/work")) == ["slot"])
check(not Path(outer).exists() and not Path("/home").exists())
check(not os.listdir("/run") and not os.listdir("/tmp"))
check(not any(k in os.environ for k in ("DISPLAY", "WAYLAND_DISPLAY", "SSH_AUTH_SOCK",
          "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY")))
a, b = pty.openpty()
try:
    check(os.isatty(b))
    os.write(a, b"pty\n")
    check(os.read(b, 4) == b"pty\n")
finally:
    os.close(a)
    os.close(b)
print(json.dumps([slot, [os.stat("/proc/self/ns/" + n).st_ino for n in ("pid","mnt","net","ipc","user")]]), flush=True)
command = sys.stdin.buffer.read(8)
if slot == "A" and command == b"A:once":
    with open("/work/answer", "xb") as out:
        out.write(b"ok\n")
else:
    check(command == (slot + ":no").encode())
print("done", flush=True)
"""


def check(value):
    if not value:
        raise ValueError()


def trusted(file):
    path = Path(file)
    info = path.lstat()
    return (path.resolve() == path and stat.S_ISREG(info.st_mode) and info.st_uid == 0
            and not info.st_mode & 0o6022 and os.access(path, os.X_OK)
            and all(p.stat().st_uid == 0 and not p.stat().st_mode & 0o022 for p in path.parents))


def question():
    args = [ZENITY, "--question", "--default-cancel", "--timeout=60",
            "--title=Учебная проверка №84 на aragorn",
            "--text=Проект A, экземпляр 1. Разрешить один раз записать строку ok в новый файл /work/answer?\n"
                   "Файл временный и будет удалён. Проект B ничего не получит. Реальные права не изменятся.",
            "--ok-label=Да", "--cancel-label=Нет"]
    env = {k: os.environ[k] for k in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS", "HOME") if k in os.environ}
    env.update(PATH="/usr/bin", LANG="C.UTF-8")
    rc = sp.run(args, cwd="/", env=env, stdin=sp.DEVNULL, stdout=sp.DEVNULL,
                stderr=sp.DEVNULL, timeout=70).returncode
    return {0: "yes", 1: "no_or_closed", 5: "timeout"}.get(rc, "unavailable")


def start(folder):
    args = [BWRAP, "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
            "--ro-bind", "/usr", "/usr", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--tmpfs", "/run", "--bind", str(folder), "/work", "--chdir", "/work"]
    for path in ("/lib", "/lib64", "/bin", "/sbin"):
        if Path(path).is_symlink() and os.readlink(path) == "usr" + path:
            args += ["--symlink", "usr" + path, path]
    args += ["--", "/usr/bin/python3", "-I", "-B", "-S", "-c", CHILD, folder.name, str(folder.parent)]
    return sp.Popen(args, cwd="/", env={"PATH": "/usr/bin", "LANG": "C.UTF-8", "HOME": "/tmp"},
                    stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL, close_fds=True)


def close(p):
    if p.poll() is None:
        p.kill()
    p.wait(timeout=5)
    p.stdin.close()
    p.stdout.close()


def compare(report, ask):
    with tempfile.TemporaryDirectory(prefix="mate84-", dir="/tmp") as tmp, ExitStack() as stack:
        root = Path(tmp)
        (root / "owner").touch(mode=0o600)
        slots = {}
        spaces = [[os.stat("/proc/self/ns/" + n).st_ino for n in NS]]
        for name in "AB":
            folder = root / name
            folder.mkdir(mode=0o700)
            (folder / "slot").write_text(name)
            proc = start(folder)
            stack.callback(close, proc)
            slots[name] = proc
        for name, proc in slots.items():
            check(select.select([proc.stdout], [], [], 12)[0])
            data = os.read(proc.stdout.fileno(), 512)
            check(data.endswith(b"\n"))
            label, ns = json.loads(data)
            check(label == name and len(ns) == len(NS) and all(type(n) is int for n in ns))
            spaces.append(ns)
        check(all(len(set(row)) == 3 for row in zip(*spaces)))
        check(all(p.poll() is None for p in slots.values()))
        report.update(namespaces=True, pty=True, temporary_roots=True, stage="window")
        answer = ask()
        report.update(dialog=answer, stage="decision")
        for name, proc in slots.items():
            grant = name == "A" and answer == "yes"
            out, _ = proc.communicate(b"A:once" if grant else (name + ":no").encode(), timeout=8)
            check(proc.returncode == 0 and out == b"done\n")
            check((root / name / "slot").read_text() == name)
            path = root / name / "answer"
            check(path.read_bytes() == b"ok\n" if grant else not os.path.lexists(path))
        report.update(a_written=answer == "yes", b_written=False, finished=True)
    report["cleaned"] = not os.path.lexists(root)
    check(report["cleaned"] and answer in ("yes", "no_or_closed"))
    report["stage"] = "done"
