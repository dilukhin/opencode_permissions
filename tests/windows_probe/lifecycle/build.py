"""Сборка комплекта без установки. В архив попадают только рабочие части проверки."""
import ast
import hashlib
from pathlib import Path
import sys
import zipfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
KIT = "20261218-R2"


def subset(source, names):
    # Из ранее проверенной обёртки берём только перечисленные функции.
    result = []
    for node in ast.parse(source).body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in names:
            result.append(ast.get_source_segment(source, node))
    if len(result) != len(names):
        raise ValueError("Изменился состав обёртки")
    return "\n\n\n".join(result)


def assemble():
    source = (BASE / "run.py").read_text(encoding="utf-8")
    helpers = subset(source, {"require", "verified", "prepare", "command", "Launch", "launch", "owner_result"})
    helpers = helpers.replace('("measure", "short", "fault")', '("begin", "finish")')
    if '("begin", "finish")' not in helpers:
        raise ValueError("Неизвестный интерфейс канала")
    payload = "#define RELAY_CYCLE\n" + (BASE / "RelayMeasure.cs").read_text(encoding="utf-8")
    payload += "\n" + (HERE / "Cycle.cs").read_text(encoding="utf-8")
    parts = {
        "RelayMeasure.cs": payload.encode("utf-8"),
        "controller.ps1": (HERE / "controller.ps1").read_bytes(),
        "owner_preflight.py": (BASE.parent / "yc59_windows/owner_preflight.py").read_bytes().replace(b"\r\n", b"\n"),
    }
    pins = {k: hashlib.sha256(v).hexdigest() for k, v in parts.items()}
    header = source[source.index("import argparse"):source.index("PINS =")]
    script = header + f"KIT = {KIT!r}\nPINS = {pins!r}\n\n\n" + helpers + "\n\n\n"
    script += (HERE / "client.py").read_text(encoding="utf-8")
    compile(script, "cycle.py", "exec")
    parts["cycle.py"] = script.encode("utf-8")
    parts["TASK_RU.md"] = (HERE / "TASK_RU.md").read_bytes().replace(
        b"CYCLE_DIGEST", hashlib.sha256(parts["cycle.py"]).hexdigest().encode("ascii"))
    return parts


def build(archive):
    parts = assemble()
    with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED) as z:
        for name, data in parts.items():
            z.writestr(zipfile.ZipInfo(name, (2026, 12, 18, 0, 0, 0)), data, zipfile.ZIP_DEFLATED)
    with zipfile.ZipFile(archive) as z:
        if z.testzip() or list(parts) != z.namelist() or any(z.read(k) != v for k, v in parts.items()):
            raise ValueError("Содержимое архива не подтверждено")
    print(hashlib.sha256(archive.read_bytes()).hexdigest())


if __name__ == "__main__":
    build(Path(sys.argv[1]))
