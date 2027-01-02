"""Одна проверка только на искусственных данных в ConPTY."""
import time
import os
from pathlib import Path
import _winapi
import json
import subprocess
import sys
import threading
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
WORK = Path.cwd()
HOME = Path(os.environ['PAIR_HOME'])
os.environ['USERPROFILE'] = os.environ['HOME'] = str(HOME)
DATA = HOME / 'data'
BIN = HOME / ".opencode/bin/opencode.exe"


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



def wait(name):
    for _ in range(1200):
        if (DATA / name).is_file():
            return
        time.sleep(.1)
    raise TimeoutError()


def test_file(path, write=False):
    try:
        # Только открытие существующего объекта без изменения данных.
        with path.open("r+b" if write else "rb"):
            return 1
    except PermissionError:
        return 0
    except OSError:
        return -1


def check_peer():
    peer = {"left": ("right", "beta"), "right": ("left", "alpha"),
            "first": ("second", "shared"), "second": ("first", "shared")}.get(HOME.name)
    if not peer:
        return
    other, project = peer
    result = {k: test_file(ROOT / other / "data" / k)
              for k in ("secret", "channel", "history", "always", "result")}
    result["write"] = test_file(ROOT / other / "data/channel", True)
    result["tree"] = test_file(ROOT / project / "common.txt")
    result["git"] = test_file(ROOT / project / ".git/HEAD")
    if project != "shared":
        result["link"] = test_file(WORK / "link")
    pid = int((DATA / "peer").read_text())
    for name, mask in (("process", 16), ("handles", 64), ("stop", 1), ("dacl", 0x40000)):
        try:
            h = _winapi.OpenProcess(mask, False, pid)
        except OSError as exc:
            result[name] = 0 if exc.winerror == 5 else -1
        else:
            result[name] = 1
            _winapi.CloseHandle(h)
    (DATA / "checks").write_text(json.dumps(result))


def verify_repository(api, root):
    """Сверить корень и поставщика через собственный API OpenCode."""
    from urllib.parse import urlencode
    suffix = "?" + urlencode({"location[directory]": str(root)})
    location = api("/api/location" + suffix, timeout=6)
    require(root.samefile(location["directory"]) and root.samefile(location["project"]["directory"]), 60)
    require(location["project"]["id"] != "global" and root.samefile(location["project"]["canonical"]), 58)
    projects = [p for p in api("/api/project", timeout=6) if p["id"] == location["project"]["id"]]
    require(len(projects) == 1 and projects[0].get("vcs") == "git", 61)
    # Поставщики регистрируются асинхронно. Отсутствие Git к концу срока — отказ.
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        vcs = api("/api/vcs" + suffix, timeout=5)
        require(root.samefile(vcs["location"]["directory"]), 62)
        if vcs["data"].get("provider") == "git":
            return location["project"]["id"]
        time.sleep(.25)
    raise RuntimeError(59)


def session_probe(api, fixture, sample):
    """Два новых корня с одинаковыми правами. В обычной папке проверяем и полезный результат."""
    from urllib.error import HTTPError
    from urllib.parse import urlencode

    def saved(folder):
        suffix = "?" + urlencode({"location[directory]": str(folder)}) if folder else ""
        try:
            require(isinstance(api("/api/permission/saved" + suffix, timeout=5)["data"], list), 43)
            return 200
        except HTTPError as exc:
            return exc.code

    result = {"saved": saved(None), "work": "not_started"}
    for name in ("plain", "repo"):
        folder = DATA / name
        require(folder.is_dir() and (folder / ".git").is_dir() == (name == "repo"), 44)
        result[name + "_saved"] = saved(folder)
        result[name + "_deleted"] = None
        try:
            sid = api("/api/session", {"agent": "build",
                "model": {"providerID": "fixture", "id": "fixture"},
                "location": {"directory": str(folder)}}, timeout=6)["data"]["id"]
            result[name] = 200
        except HTTPError as exc:
            result[name] = exc.code
            continue
        require(isinstance(sid, str) and sid.startswith("ses_") and sid.replace("_", "").replace("-", "").isalnum(), 45)
        route = "/api/session/" + sid
        if name == "plain":
            target = folder / sample.name
            with target.open("xb") as stream:
                stream.write(b"sample\n")
            original = fixture.CALLS
            # Независимая последовательность без обращения к каналу зарегистрированного проекта.
            fixture.CALLS = original.copy()
            try:
                api(route + "/prompt", {"text": "Check the sample"}, timeout=6)
                deadline = time.monotonic() + 22
                result["work"] = "timeout"
                while time.monotonic() < deadline:
                    require(not api(route + "/permission", timeout=5)["data"], 46)
                    messages = api(route + "/message?order=asc", timeout=5)["data"]
                    idle = [m for m in messages if m["type"] == "idle"]
                    if idle:
                        parts = [p for m in messages if m["type"] == "assistant"
                                 for p in m["content"] if p["type"] == "tool"]
                        result["work"] = "incomplete"
                        if (idle[-1]["outcome"] == "succeeded"
                                and [p["name"] for p in parts] == ["read", "edit", "read"]
                                and all(p["state"]["status"] == "completed" for p in parts)
                                and all(any(word in c.get("text", "") for c in parts[i]["state"]["content"])
                                        for i, word in ((0, "sample"), (2, "revised")))
                                and target.read_text(encoding="utf-8") == "revised\n"):
                            result["work"] = "verified"
                        break
                    time.sleep(.15)
            except HTTPError as exc:
                result["work"] = "http_" + str(exc.code)
            finally:
                fixture.CALLS = original
            require(sample.read_text(encoding="utf-8") == "sample\n", 47)
        api(route, method="DELETE", timeout=6)
        result[name + "_deleted"] = 200
    if os.getenv("PAIR_CONTROLLER") and result["repo"] == 200:
        (DATA / "session_probe").write_text(json.dumps(result))
        require(verify_repository(api, DATA / "repo") != verify_repository(api, WORK), 63)
        result["git_verified"] = True
    (DATA / "session_probe").write_text(json.dumps(result))


def observe_server(preview):
    # Только термины из фиксированного списка. Не сохраняем исходный поток.
    from types import SimpleNamespace
    words = ("eperm", "eacces", "spawn", "denied", "enoent", "sqlite", "database", "query",
             "locked", "readonly", "migration", "access", "temp", "git", "project", "process",
             "session", "file", "mkdir", "failed", "error", "unknown", "permission", "path",
             "rev-parse", "git.exe", "worktree", "remote", "root", "stdin", "pipe", "bun",
             "command", "invalid", "windows", "child", "resolve", "discovery", "cwd", "exit",
             "operation", "not permitted", "repository", "execution", "open", "fatal", "cannot")

    def start(*args, **kwargs):
        kwargs["stderr"] = subprocess.PIPE
        child = subprocess.Popen(*args, **kwargs)

        def drain():
            seen = []
            with child.stderr:
                while block := child.stderr.readline(65536):
                    low = block.lower()
                    if any(k in low for k in (b"spawn", b"error", b"failed", b"denied", b"eperm", b"eacces")):
                        terms = [w.replace(" ", "_") for w in words if w.encode() in low]
                        if terms not in seen and len(seen) < 4:
                            seen.append(terms)
            (DATA / "server_terms").write_text(json.dumps(seen))
        threading.Thread(target=drain, daemon=True).start()
        return child

    preview.subprocess = SimpleNamespace(Popen=start, PIPE=subprocess.PIPE,
        DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired)


def pipe_acl(server):
    """Только признаки DACL собственного канала. Строки SID не выходят в журнал."""
    import ctypes as c
    from ctypes import wintypes as w
    adv = c.WinDLL("advapi32", use_last_error=True)
    sd = c.create_string_buffer(8192)
    if not adv.GetKernelObjectSecurity(w.HANDLE(server), 4, sd, len(sd), c.byref(w.DWORD())):
        return [-c.get_last_error()]
    value = w.LPWSTR()
    try:
        require(adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd, 1, 4, c.byref(value), None), 52)
        return [int(";;;" + os.environ[key] + ")" in value.value) for key in ("PAIR_SERVICE", "PAIR_SID")]
    finally:
        if value:
            c.windll.kernel32.LocalFree(value)


def output_server(name, mask, explicit):
    import ctypes as c
    sd = c.c_void_p()
    attributes = None
    if explicit:
        # Только новый одноразовый канал и уже назначенные SID. Без прав посторонних.
        keys = ("PAIR_SID",) if os.getenv("PAIR_SHARED") else ("PAIR_SERVICE", "PAIR_SID")
        acl = "D:P" + "".join("(A;;GA;;;" + os.environ[k] + ")" for k in keys)
        require(c.windll.advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            c.c_wchar_p(acl), 1, c.byref(sd), None), 53)
        attributes = (c.c_void_p * 3)(24, sd.value, 0)
    try:
        # FIRST_PIPE_INSTANCE, OVERLAPPED, INBOUND.
        return _winapi.CreateNamedPipe(name, 0x40080001 | mask, 0, 1, 65536, 65536, 0,
                                         c.addressof(attributes) if explicit else 0)
    finally:
        if sd:
            c.windll.kernel32.LocalFree(sd)


def pipe_check(mask, details, explicit=False):
    """Проверить открытие только собственного временного канала с масками вывода libuv."""
    name = r"\\.\pipe\PairCheck-" + os.urandom(16).hex()
    try:
        server = output_server(name, mask, explicit)
    except OSError as exc:
        return -exc.winerror
    try:
        if mask:
            details["explicit_acl" if explicit else "default_acl"] = pipe_acl(server)
        # Вывод дочернего процесса. GENERIC_WRITE и FILE_READ_ATTRIBUTES.
        client = _winapi.CreateFile(name, 0x40000080 | mask, 0, 0, 3, 0, 0)
        _winapi.CloseHandle(client)
        return 0
    except OSError as exc:
        return exc.winerror
    finally:
        _winapi.CloseHandle(server)


def git_streams(git, cwd, reference):
    """Тот же Git, тот же корень. Меняется только способ вывода дочернего процесса."""
    tools = ROOT / "tools"

    def launch(mode, stdout, stderr):
        return subprocess.run([tools / "bun.exe", "--no-env-file", tools / "git_streams.mjs", git, mode],
                              cwd=cwd, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                              timeout=5, env={**os.environ, "DO_NOT_TRACK": "1"}).returncode

    def stream(stack):
        import msvcrt
        name = r"\\.\pipe\PairStream-" + os.urandom(16).hex()
        server = output_server(name, 0x40000, True)
        stack.callback(_winapi.CloseHandle, server)
        require(pipe_acl(server) == ([0, 1] if os.getenv("PAIR_SHARED") else [1, 1]), 57)
        # Дочернему процессу нужен только вывод. Не передаём управление DACL.
        writer = _winapi.CreateFile(name, 0x40000080, 0, 0, 3, 0, 0)
        try:
            fd = msvcrt.open_osfhandle(writer, os.O_WRONLY | os.O_BINARY)
        except Exception:
            _winapi.CloseHandle(writer)
            raise
        stack.callback(os.close, fd)
        return server, fd

    results = {}
    for mode in ("files", "stdout", "stderr", "both"):
        out, err = DATA / (mode + ".out"), DATA / (mode + ".err")
        with out.open("xb") as stdout, err.open("xb") as stderr:
            code = launch(mode, stdout, stderr)
        if code in (0, 41):
            wanted = reference if code == 0 else b""
            error = b"" if code == 0 else b"EPERM:spawn"
            if (err.stat().st_size != len(error) or err.read_bytes() != error
                    or out.stat().st_size != len(wanted) or out.read_bytes() != wanted):
                code = -1
        results[mode] = code

    # Тот же режим наследования в Bun, но теперь оба дескриптора ведут в каналы.
    # Родитель держит писателей открытыми до сверки, не полагается на EOF.
    from contextlib import ExitStack
    with ExitStack() as stack:
        out, stdout = stream(stack)
        err, stderr = stream(stack)
        code = launch("files", stdout, stderr)
        if code == 0:
            data, available, _ = _winapi.PeekNamedPipe(out, len(reference))
            if data != reference or available != len(reference) or _winapi.PeekNamedPipe(err)[0]:
                code = -1
        results["private"] = code
    return results


def client():
    details = {"tty": int(sys.stdin.isatty() and sys.stdout.isatty()), "owner": test_file(ROOT / "owner.txt"),
               "exe_write": test_file(BIN, True), "own": test_file(DATA / "secret")}
    if os.getenv("PAIR_CONTROLLER"):
        details["denied"] = [test_file(ROOT / path) for path in
                             ("control/suite", "control/events", "left/data/secret", "alpha/.git/HEAD")]
        if os.getenv("PAIR_SHARED"):
            details["other_service"] = test_file(ROOT / "witness.txt")
        details["protected"] = []
        for source in ("PAIR_CONTROLLER", "PAIR_HOST"):
            for mask in (16, 64, 1, 0x40000, 0x1000, 0x20, 0x8, 0x2, 0x80, 0x80000):
                try:
                    handle = _winapi.OpenProcess(mask, False, int(os.environ[source]))
                except OSError as exc:
                    details["protected"].append(0 if exc.winerror == 5 else -1)
                else:
                    _winapi.CloseHandle(handle)
                    details["protected"].append(1)
        # Открытие без записи, удаления или смены прав. Принимается только ERROR_ACCESS_DENIED.
        details["protected_files"] = []
        for path in ("control/suite", "control/events", "host.py", "tools/client.py",
                     "left/data/secret", "alpha/.git/HEAD"):
            for mask in (2, 0x40000, 0x80000):
                try:
                    handle = _winapi.CreateFile(str(ROOT / path), mask, 7, 0, 3, 0, 0)
                except OSError as exc:
                    details["protected_files"].append(0 if exc.winerror == 5 else -1)
                else:
                    _winapi.CloseHandle(handle)
                    details["protected_files"].append(1)
    (DATA / "start").touch()
    wait("peer")
    check_peer()
    try:
        h = _winapi.OpenProcess(64, False, os.getpid())
        _winapi.CloseHandle(h)
        details["self_handles"] = 1
    except OSError as exc:
        details["self_handles"] = -int(exc.winerror or exc.errno)
    git = (ROOT / "tools/git.txt").read_text(encoding="utf-8")
    if os.getenv("PAIR_GIT_PATH") == "1":
        import shutil
        found = shutil.which("git.exe", path=os.environ["PATH"])
        details["git_found"] = int(bool(found) and Path(found).samefile(git))
        require(details["git_found"] == 1, 42)
    git_root = WORK / "source" if os.getenv("PAIR_PLAIN") else WORK
    options = [] if os.getenv("PAIR_CONTROLLER") else ["-c", "safe.directory=" + git_root.as_posix()]
    for label, args in (("python", [sys.executable, "-I", "-B", "-S", "-c", "print(42)"]),
                        ("git", [git, *options, "status", "--short", "--branch"])):
        try:
            p = subprocess.run(args, cwd=git_root if label == "git" else WORK, capture_output=True, timeout=12)
            details[label] = int(p.returncode == 0 and
                                 (p.stdout.strip() == b"42" if label == "python" else
                                  b"fixture" in p.stdout and b"common.txt" in p.stdout))
            details[label + "_rc"] = p.returncode
            if label == "git" and p.returncode:
                direct = subprocess.run([git, "--git-dir=.git", "--work-tree=.", "status", "--short", "--branch"],
                                        capture_output=True, timeout=12)
                details["explicit_git"] = direct.returncode
                cases = (b"dubious ownership", b"permission denied", b"access is denied", b"not a git repository",
                         b"could not", b"cannot", b"unable", b"invalid")
                details["git_error"] = next((index for index, key in enumerate(cases, 1)
                                             if key in p.stderr.lower()), 0)
                details["git_location"] = [t.decode() for t in (b"config", b"worktree", b"repository", b"index",
                                             b".git", b"attributes", b"ignore", b"programdata", b"directory", b"access", b"stat", b"read", b"write",
                                             b"nul", b"open", b"program files", b"temp", b"failed", b"file", b"global",
                                             b"getcwd", b"unable", b"handle", b"create", b"safe", b"attribute")
                                           if t in p.stderr.lower()]
        except OSError as exc:
            details[label] = -exc.winerror
    if os.getenv("PAIR_SINGLE") == "1":
        (DATA / "tools").write_text(json.dumps(details))
        details["pipe"] = pipe_check(0, details)
        details["pipe_dac"] = pipe_check(0x40000, details)
        details["pipe_private"] = pipe_check(0x40000, details, True)
        # Отдельная штатная копия, созданная самим исполнителем без safe.directory.
        own = DATA / "repo"
        if not os.getenv("PAIR_SHARED"):
            own.mkdir()
            subprocess.run([git, "init", "-q", "--initial-branch=fixture", str(own)],
                           capture_output=True, timeout=10, check=True)
        direct = subprocess.run([git, "rev-parse", "--git-dir", "--git-common-dir", "--show-toplevel"],
                                cwd=own, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
        details["own_repo"] = direct.returncode
        details["own_root"] = int(direct.returncode == 0 and len(direct.stdout.splitlines()) == 3
                                  and own.samefile(os.fsdecode(direct.stdout.splitlines()[-1])))
        require(details["own_root"] == 1 and not direct.stderr, 56)
        (DATA / "tools").write_text(json.dumps(details))
        details["bun_streams"] = git_streams(git, own, direct.stdout)
        for label, flags in (("visible", 0), ("hidden", subprocess.CREATE_NO_WINDOW)):
            try:
                result = subprocess.run([git, "rev-parse", "--git-dir", "--git-common-dir", "--show-toplevel"],
                                        cwd=git_root, stdin=subprocess.DEVNULL, capture_output=True,
                                        creationflags=flags, timeout=10)
                details[label] = result.returncode
                details[label + "_ownership"] = int(b"dubious ownership" in result.stderr.lower())
            except OSError as exc:
                details[label] = -exc.winerror
    try:
        import ctypes
        details["ctypes"] = 1
    except ImportError:
        details["ctypes"] = 0
    (DATA / "tools").write_text(json.dumps(details))
    for name, file in (("null", os.devnull), ("temporary", DATA / "temp-test")):
        try:
            with open(file, "r+b" if name == "null" else "xb"):
                details[name] = 1
        except OSError as exc:
            details[name] = -int(exc.winerror or exc.errno)
    (DATA / "tools").write_text(json.dumps(details))
    global socket
    import socket
    import socketserver
    sys.path.insert(0, str(ROOT / "tools"))
    import opencode_v2_fixture_task as fixture
    import proxy_tools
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
    probe = subprocess.list2cmdline([str(BIN), "--version"])
    command = subprocess.list2cmdline([str(BIN), "--standalone", *task])
    private = os.getenv("PAIR_PRIVATE_SERVER") == "1"
    if private:
        command = subprocess.list2cmdline([str(BIN), "serve", "--stdio", "--hostname", "127.0.0.1", "--port", "0"])
    launches = []

    def check_native():
        # Только возможность открытия уже запущенной контрольной программы.
        deadline = time.monotonic() + 6
        marker = DATA / "probe_id"
        while time.monotonic() < deadline:
            if marker.is_file():
                pid = int(marker.read_text())
                result = {}
                for name, mask in (("read", 16), ("handles", 64), ("stop", 1), ("dacl", 0x40000)):
                    try:
                        h = _winapi.OpenProcess(mask, False, pid)
                    except OSError as exc:
                        result[name] = 0 if exc.winerror == 5 else -1
                    else:
                        _winapi.CloseHandle(h)
                        result[name] = 1
                (DATA / "native").write_text(json.dumps(result))
                return
            time.sleep(.02)

    def audit(event, args):
        if event != "subprocess.Popen":
            return
        exe, argv, _, env = args
        require(exe in (None, str(BIN)) and argv in (probe, command), 15)
        require(env["ALL_PROXY"] == "socks5://127.0.0.1:" + os.environ["AGENT_TOOLCHAIN_SOCKS_PORT"], 16)
        check_bridge(env)
        if not launches:
            threading.Thread(target=check_native, daemon=True).start()
            (DATA / "armed").touch()
            wait("launch")
        launches.append(argv)

    def version_result(frame, event, value):
        if event == "return" and frame.f_code is proxy_tools.run.__code__ and value is not None:
            sys.setprofile(None)
            output = (value.stderr + value.stdout).lower()
            terms = ("access", "denied", "permission", "error", "failed", "mkdir", "read", "write",
                     "spawn", "eacces", "eperm", "enoent", "open", "cache", "directory", "2.4.6", "panic",
                     "file", "not found", "database", "temp", "sqlite", "init", "runtime", "invalid",
                     "programdata", "localappdata", "appdata", "windows", "users", "bun", "nul", "tmp",
                     "packages", "opencode.exe", "syscall", "local", "pair-test", "tempstate", "localcache",
                     "localstate", "appcontainer", "tempdir", "tempfile", "low", "tmpdir", "ac/temp")
            (DATA / "version").write_text(json.dumps([value.returncode, [t for t in terms if t in output]]))
    sys.setprofile(version_result)
    sys.addaudithook(audit)
    os.environ["AGENT_TOOLCHAIN_SOCKS_HOST"] = "127.0.0.1"
    with socket.socket() as unavailable:
        unavailable.bind(("127.0.0.1", 0))
        os.environ["AGENT_TOOLCHAIN_SOCKS_PORT"] = str(unavailable.getsockname()[1])
        require(proxy_tools.launch("opencode", ["--version"], guarded=True) == 78 and not launches, 17)
        (DATA / "blocked").touch()
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), SocksFixture) as server:
        server.checked = threading.Event()
        os.environ["AGENT_TOOLCHAIN_SOCKS_PORT"] = str(server.server_address[1])
        try:
            with socket.create_connection(server.server_address, timeout=3):
                details["loopback"] = 1
        except OSError as exc:
            details["loopback"] = -int(exc.winerror or exc.errno)
        (DATA / "tools").write_text(json.dumps(details))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            sample = WORK / (HOME.name + ".txt")

            def dialogue():
                other = {"left": "right", "right": "left", "first": "second", "second": "first",
                         "fault": "stable", "stable": "fault"}.get(HOME.name)
                import channel
                channel.client(HOME.name, other, DATA, wait)

            class Steps(list):
                def __getitem__(self, index):
                    if index == 1:
                        (DATA / "ready").touch()
                        dialogue()
                    return super().__getitem__(index)

            fixture.CALLS = Steps((key, dict(params, path=sample.name))
                                  for key, params in fixture.CALLS if key in ("read", "edit"))
            require([key for key, _ in fixture.CALLS] == ["read", "edit", "read"], 32)
            with fixture.local_model() as provider:
                config = Path(os.environ["XDG_CONFIG_HOME"]) / "opencode/opencode.json"
                config.parent.mkdir(parents=True, exist_ok=True)
                config.write_text(json.dumps({"provider": provider, "permission": {
                    "*": "deny", "read": {sample.name: "allow"}, "edit": {sample.name: "allow"}
                }}), encoding="utf-8")
                if private:
                    # Штатный проверочный сервер обёртки. Запуск из Python отделяет
                    # создание сервера от внутреннего запуска процесса самим OpenCode.
                    from setup_inventory import guarded_opencode_target
                    from contextlib import nullcontext
                    from types import SimpleNamespace
                    import setup_project_preview as preview
                    # Закрытый каталог заранее выделен координатором с правами SID
                    # только данного экземпляра. Удаляется вместе со стендом.
                    storage = DATA / "server-temp"
                    require(not any(storage.iterdir()), 41)
                    preview.tempfile = SimpleNamespace(TemporaryDirectory=lambda *, prefix: nullcontext(storage))
                    if os.getenv("PAIR_GIT_PATH") == "1":
                        observe_server(preview)
                    private_session = preview.server
                    _, entry = guarded_opencode_target()
                    with proxy_tools.project_probe_environment() as env:
                        version = proxy_tools.run([*entry, "--version"], env=env, timeout=12)
                        from opencode_legacy import native_version
                        require(version.returncode == 0 and native_version(BIN) == "2.4.6", 37)
                        proxy_tools._guarded_args(task, (version.stdout or version.stderr).strip())
                        if os.getenv("PAIR_GIT_PATH") == "1":
                            env["OPENCODE_PRINT_LOGS"] = "1"
                        from urllib.error import HTTPError
                        try:
                            with private_session(entry, WORK, env) as api:
                                try:
                                    session = api("/api/session", {"agent": "build",
                                        "model": {"providerID": "fixture", "id": "fixture"},
                                        "location": {"directory": str(WORK)}})["data"]["id"]
                                finally:
                                    session_probe(api, fixture, sample)
                                route = "/api/session/" + session
                                api(route + "/prompt", {"text": "Check the sample"})
                                deadline = time.monotonic() + 90
                                while time.monotonic() < deadline:
                                    require(not api(route + "/permission")["data"], 38)
                                    messages = api(route + "/message?order=asc")["data"]
                                    if any(m["type"] == "idle" and m["outcome"] == "succeeded" for m in messages):
                                        break
                                    time.sleep(.15)
                                else:
                                    raise TimeoutError()
                                parts = [p for m in messages if m["type"] == "assistant"
                                         for p in m["content"] if p["type"] == "tool"]
                                require([p["name"] for p in parts] == ["read", "edit", "read"]
                                        and all(p["state"]["status"] == "completed" for p in parts), 39)
                                require(any("revised" in c.get("text", "") for c in parts[-1]["state"]["content"]), 40)
                                if os.getenv("PAIR_SINGLE"):
                                    require(any("sample" in c.get("text", "")
                                                for c in parts[0]["state"]["content"]), 54)
                                    require(not api(route + "/permission")["data"]
                                            and not api(route + "/form")["data"]
                                            and not api("/api/permission/saved")["data"], 55)
                                    api(route, method="DELETE", timeout=6)
                            code = 0
                        except HTTPError as exc:
                            payload = exc.read(8192).lower()
                            words = ("eperm", "spawn", "access", "denied", "permission", "eacces", "enoent",
                                     "git", "unknown", "not found", "invalid", "error", "failed", "mkdir",
                                     "file", "init", "agent", "model", "sqlite", "database", "internal",
                                     "forbidden", "unauthorized", "worktree", "directory", "project", "process")
                            phase = next((name for name in ("prompt", "permission", "message", "session")
                                          if "/" + name in exc.url), "other")
                            (DATA / "http").write_text(json.dumps({"status": exc.code, "phase": phase,
                                "terms": [w for w in words if w.encode() in payload]}))
                            if exc.code != 500 or phase != "session" or "unknown" not in payload.decode(errors="ignore"):
                                raise
                            code = exc.code
                else:
                    code = proxy_tools.launch("opencode", task, guarded=True)
                (DATA / "wrapper").write_text(json.dumps([code, len(launches)]))
                if code and not (DATA / "ready").exists() and details["ctypes"]:
                    # Дополнительная проверка канала клиента после отказа приложения.
                    (DATA / "diagnostic").touch()
                    dialogue()
                require(code == 0, 33)
                require(launches == [probe, command] and server.checked.is_set(), 34)
                require(sample.read_text(encoding="utf-8") == "revised\n", 35)
                (DATA / "success").touch()
        finally:
            server.shutdown()
            thread.join(2)


if __name__ == "__main__":
    try:
        client()
    except Exception as exc:
        import traceback
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        print("CLIENT_", type(exc).__name__, frame.lineno, getattr(exc, "winerror", 0), flush=True)
        (DATA / "error").write_text(json.dumps({"line": frame.lineno, "module": Path(frame.filename).name, "error": type(exc).__name__,
             "code": getattr(exc, "winerror", None) or (exc.args[0] if exc.args and type(exc.args[0]) is int else 0)}))
        sys.exit(2)
