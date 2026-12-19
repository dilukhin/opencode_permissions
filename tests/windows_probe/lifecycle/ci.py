"""Проверка канала и отказов на одноразовой Windows без перезагрузки и передачи параметров цели."""
import hashlib
import os
from pathlib import Path
import runpy
import secrets
import sys
import tempfile
import zipfile


def require(ok):
    if not ok:
        raise RuntimeError("Условие опыта не выполнено")


def test():
    require(os.getenv("GITHUB_ACTIONS") == "true" and os.getenv("RUNNER_ENVIRONMENT") == "github-hosted")
    require(os.name == "nt" and sys.flags.isolated)
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as folder:
        root = Path(folder)
        package = root / "kit.zip"
        runpy.run_path(str(Path(__file__).with_name("build.py")))["build"](package)
        with zipfile.ZipFile(package) as z:
            require(z.testzip() is None)
            z.extractall(root)
        lib = runpy.run_path(str(root / "cycle.py"))
        require(lib["prepare"]().snapshot().elevated)

        def run(phase):
            code, msg = lib["launch"](phase, secrets.token_hex(12))
            report = lib["parse_phase"](phase, code, msg)
            print(report, flush=True)
            require(report["measurements"].get("clean") == 1)
            return report

        # Сначала проверяем реальный код без журнала. Удаление недопустимо.
        require(run("finish")["measurements"].get("stage") == 61)
        first = run("begin")
        limit = 100 * 1024**2
        if first["measurements"].get("template_bytes", 0) > 100 * 1024**2:
            require(first["measurements"].get("stage") == 51 and "created" not in first["measurements"])
            # Отдельная временная сборка для сервера с системным шаблоном > 1 ГиБ.
            cs = root / "RelayMeasure.cs"
            value = cs.read_bytes()
            old = b"Check(bytes >= 0 && bytes <= 100L * 1024 * 1024);"
            require(value.count(old) == 1)
            value = value.replace(old, b"Check(bytes >= 0 && bytes <= 3L * 1024 * 1024 * 1024);")
            cs.write_bytes(value)
            lib["PINS"][cs.name] = hashlib.sha256(value).hexdigest()
            limit = 3 * 1024**3
            first = run("begin")
        # Применяем тот же разбор ко всем полям. Меняется только предел тестовой сборки.
        fields = first["measurements"]
        require(first["controller_code"] == 0 and 0 <= fields["template_bytes"] <= limit)
        if limit > 100 * 1024**2:
            require(fields["template_bytes"] > 100 * 1024**2 and first["result"] == "unverified")
            require(set(fields) == {"template_bytes", "created", "payload_bytes", "start_ms_1",
                                    "stop_ms_1", "profile_bytes_1", "profile_storage_1", "cycles",
                                    "total_ms", "stopped", "removed", "journal", "helper_step", "clean"})
            require(fields["helper_step"] == 5 and lib["valid_begin"](fields, limit))
        else:
            require(first["result"] == "ready_to_reboot")
        require(run("begin")["measurements"].get("stage") == 52)
        with zipfile.ZipFile(package) as z:
            payload = z.read("RelayMeasure.cs")
            (root / "RelayMeasure.cs").write_bytes(payload)
            lib["PINS"]["RelayMeasure.cs"] = hashlib.sha256(payload).hexdigest()
        require(run("finish")["measurements"].get("stage") == 62)
        print("no_record_refused=1 duplicate_refused=1 same_boot_refused=1")


if __name__ == "__main__":
    test()
