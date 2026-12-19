"""Автоматические проверки без графического сеанса и без обращений к владельцу."""
import os
from pathlib import Path
import runpy

probe = runpy.run_path(str(Path(__file__).with_name("probe.py")))
check = probe["check"]
check(os.getenv("RUNNER_ENVIRONMENT") == "github-hosted" and os.getuid() != 0)
check(probe["trusted"](probe["BWRAP"]))
for answer in ("yes", "no_or_closed", "timeout", "unavailable"):
    report = {}
    calls = []

    def ask():
        calls.append(True)
        return answer

    try:
        probe["compare"](report, ask)
    except ValueError:
        check(answer in ("timeout", "unavailable") and report.get("stage") == "decision")
    else:
        check(answer in ("yes", "no_or_closed") and report["stage"] == "done")
    check(calls == [True] and report["a_written"] == (answer == "yes") and not report["b_written"])
    check(all(report[key] for key in ("namespaces", "pty", "temporary_roots", "finished", "cleaned")))
    print("DIALOG84", answer, report, flush=True)
