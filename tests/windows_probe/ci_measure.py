"""Один опыт на одноразовой Windows. Остаток профиля не даёт права на его удаление."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
probe = runpy.run_path(str(ROOT / "run.py"))
require = probe["require"]


def unique(pairs):
    require(len(pairs) == len(dict(pairs)))
    return dict(pairs)


def assess(mode, code, stdout, saved, residue):
    require(mode in ("fault", "short") and type(code) is int and code in (0, 3))
    require(len(saved) <= 8192 and len(stdout) <= 8192)
    data = json.loads(saved, object_pairs_hook=unique)
    require(isinstance(data, dict) and isinstance(data.get("measurements"), dict))
    fields = data["measurements"]
    require(all(type(v) is int for v in fields.values()) and type(data.get("controller_code")) is int)
    result = probe["interpret"](mode, data["controller_code"], "".join(f"{k}={v}\n" for k, v in fields.items()))
    expected = dict(result, exit_code=code, uac_prompts=None)
    require(json.dumps(expected, sort_keys=True) == json.dumps(data, sort_keys=True))
    require(stdout.strip() == json.dumps(data).encode("ascii"))
    if code == 0:
        require(result["result"] == "completed" and residue == {"result": "no_match"})
        return "complete"
    require(result["result"] == "profile_retained")
    require(residue.get("result") in ("still_loaded", "unloaded_on_disk"))
    require(residue.get("service_present") is False and residue.get("directory") is True
            and residue.get("registered") is True
            and residue.get("hive_visible") is (residue["result"] == "still_loaded"))
    return "retained_without_journal"


def main():
    require(os.name == "nt" and sys.flags.isolated and os.getenv("GITHUB_ACTIONS") == "true"
            and os.getenv("RUNNER_ENVIRONMENT") == "github-hosted")
    require(len(sys.argv) == 2 and sys.argv[1] in ("fault", "short"))
    mode = sys.argv[1]
    root = Path(os.environ["RUNNER_TEMP"])
    inspect = runpy.run_path(str(ROOT / "check_residue.py"))["inspect"]
    require(inspect() == {"result": "no_match"})
    old = set(root.glob("relay_measure_*.json"))
    # Не выводим локальную метку из stderr даже при ошибке.
    process = subprocess.run([sys.executable, "-I", "-B", "-S", str(ROOT / "run.py"), "--ci", mode],
                             cwd=root, capture_output=True, timeout=360)
    fresh = set(root.glob("relay_measure_*.json")) - old
    require(len(fresh) == 1)
    path = fresh.pop()
    require(path.is_file() and path.stat().st_size <= 8192)
    residue = inspect()
    state = assess(mode, process.returncode, process.stdout, path.read_bytes(), residue)
    print(process.stdout.decode("ascii").strip())
    print("residue_check=" + residue["result"], flush=True)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        print(f"Одноразовая Windows, {mode}. Служба удалена. Профиль — {state}.", file=summary)


if __name__ == "__main__":
    main()
