"""№88. Только для созданной испытанием пары репозиториев, без доступа к оболочке."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "downstream"))
import project_git_status as reader
from project_git_status import require

OID = re.compile(r"[0-9a-f]{40}")


def arguments(request):
    if type(request) is dict:
        if request == {"mode": "refs"}:
            return ["HEAD", "origin/main"]
        if (set(request) == {"mode", "oid"} and request["mode"] == "verify"
                and isinstance(request["oid"], str) and OID.fullmatch(request["oid"])):
            return ["--verify", "--quiet", "--end-of-options", request["oid"] + "^{commit}"]
    raise ValueError("Неизвестный запрос проверки ревизий")


def fixture_metadata(meta):
    # Эталон снимает сам стенд сразу после git init и двух локальных коммитов.
    # Не использовать обход .git для произвольных или рабочих репозиториев.
    result = {}
    def visit(directory):
        for path in directory.iterdir():
            key = path.relative_to(meta).as_posix()
            require(len(result) < 256 and len(path.relative_to(meta).parts) <= 8)
            require(key not in {"commondir", "config.worktree", "objects/info/alternates",
                                "objects/info/http-alternates", "shallow", "modules", "refs/replace"})
            if path.is_dir():
                result[key] = reader.identity(path, directory=True)
                visit(path)
            else:
                result[key] = hashlib.sha256(reader.regular(path)).hexdigest()
    visit(meta)
    return result


def live_binding(parent, repository):
    # Имя из привязки стенда, не из запроса инструмента.
    require(isinstance(repository, str) and re.fullmatch("[a-z]{4,24}", repository))
    require(parent.is_absolute() and parent.resolve(strict=True) == parent)
    parent_git = None
    for folder in (parent, *parent.parents):
        try:
            (folder / ".git").lstat()
        except FileNotFoundError:
            continue
        require(folder == parent)
        parent_git = reader.identity(parent / ".git", directory=True)
        break
    return {"parent": reader.identity(parent, directory=True), "parent_git": parent_git,
            "repository": repository, "target": reader.binding(parent / repository)}


def observe(parent, repository="repo"):
    before = live_binding(parent, repository)
    metadata = fixture_metadata(parent / repository / ".git")
    # Обход может занять время. Последнее действие binding — чтение реестра.
    require(live_binding(parent, repository) == before)
    return {**before, "metadata": metadata}


def read(parent, binding, request):
    args = arguments(request)
    repository = binding["repository"]
    require(observe(parent, repository) == binding)
    target = parent / repository
    git = reader.executable()
    with tempfile.TemporaryDirectory() as temp:
        private = Path(temp).resolve()
        require(not private.is_relative_to(parent))
        env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ}
        env.update(PATH=str(git.parent), HOME=temp, USERPROFILE=temp, TMPDIR=temp, TEMP=temp, TMP=temp,
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="",
                   GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0", GIT_TRACE2_EVENT="2", LC_ALL="C",
                   GIT_DIR=str(target / ".git"), GIT_WORK_TREE=str(target))
        argv = [str(git), "--no-pager", "--no-optional-locks", "--no-replace-objects",
                "rev-parse", *args]
        require(observe(parent, repository) == binding)
        result = subprocess.run(argv, cwd=private, shell=False, env=env, stdin=subprocess.DEVNULL,
                                timeout=10, capture_output=True)
        require(len(result.stdout) <= 84 and len(result.stderr) <= 65536)
        events = [json.loads(line) for line in result.stderr.splitlines()]
        names = [e["event"] for e in events]
        require([name for name in names if name in ("start", "cmd_name", "exit")]
                == ["start", "cmd_name", "exit"] and
                not set(names) & {"child_start", "child_exit", "exec", "error", "alias"} and
                [e["name"] for e in events if e["event"] == "cmd_name"] == ["rev-parse"] and
                [e["code"] for e in events if e["event"] == "exit"] == [result.returncode])
        if request["mode"] == "verify" and result.returncode == 1 and not result.stdout:
            # --quiet: не удалось подтвердить коммит. Не утверждаем, что объекта нет.
            require(observe(parent, repository) == binding)
            return {"status": "unconfirmed", "git_exit": 1}
        require(result.returncode == 0)
        output = result.stdout.decode("ascii")
        require(re.fullmatch(r"(?:[a-f0-9]{40}\r?\n){1,2}", output))
        values = output.splitlines()
        require(all(OID.fullmatch(x) for x in values))
        require(values == [request["oid"]] if request["mode"] == "verify" else len(values) == 2)
        require(observe(parent, repository) == binding)
        return values


def main():
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
        raw = sys.stdin.buffer.read(65537)
        require(len(raw) <= 65536)
        row = json.loads(raw)
        require(set(row) == {"binding", "request"})
        print(json.dumps(read(Path.cwd(), row["binding"], row["request"])))
        return 0
    except Exception:
        # Не возвращаем неполный stdout, локальные пути и текст ошибок.
        return 2


if __name__ == "__main__":
    sys.exit(main())
