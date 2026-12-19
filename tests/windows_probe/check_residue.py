"""Проверка следов опыта RelayMeasure без установки и повышения прав. Python x64."""
import ctypes as c
from ctypes import wintypes as w
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys


def save_report(directory, topic, report):
    # Имя не связано с идентификатором службы. Новая запись никогда не заменяет файл.
    payload = (json.dumps(report, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode("ascii")
    path = directory / (topic + "_" + secrets.token_hex(8) + ".json")
    with path.open("xb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    if path.read_bytes() != payload:
        raise OSError("Не подтверждена запись отчёта")
    return path.name


def is_service(name):
    kernel = c.WinDLL("advapi32", use_last_error=True)
    manager = kernel.OpenSCManagerW
    manager.argtypes = [w.LPCWSTR, w.LPCWSTR, w.DWORD]
    manager.restype = w.HANDLE
    service = kernel.OpenServiceW
    service.argtypes = [w.HANDLE, w.LPCWSTR, w.DWORD]
    service.restype = w.HANDLE
    close = kernel.CloseServiceHandle
    close.argtypes = [w.HANDLE]
    close.restype = w.BOOL
    db = manager(None, None, 1)  # SC_MANAGER_CONNECT
    if not db:
        return None
    try:
        handle = service(db, name, 4)  # SERVICE_QUERY_STATUS
        if handle:
            close(handle)
            return True
        return False if c.get_last_error() == 1060 else None
    finally:
        close(db)


def subkeys(reg, key):
    count = reg.QueryInfoKey(key)[0]
    if count > 10000:
        raise ValueError
    return {reg.EnumKey(key, i).casefold() for i in range(count)}


def collect(base, reg, probe):
    # Читаем имена на одном уровне. Не заходим в каталоги профилей.
    if base.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError
    names = set()
    with os.scandir(base) as items:
        for item in items:
            if re.fullmatch("RelayMeasure[a-f0-9]{24}", item.name, re.I | re.ASCII):
                attrs = item.stat(follow_symlinks=False).st_file_attributes
                if attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT or not attrs & stat.FILE_ATTRIBUTE_DIRECTORY:
                    raise ValueError
                names.add(item.name.casefold())
    records = {}
    key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
    with reg.OpenKey(reg.HKEY_LOCAL_MACHINE, key) as profiles:
        for sid in subkeys(reg, profiles):
            if not re.fullmatch(r"s-1-5-80(?:-[0-9]{1,10}){5}", sid):
                continue
            with reg.OpenKey(profiles, sid) as profile:
                try:
                    value, kind = reg.QueryValueEx(profile, "ProfileImagePath")
                except FileNotFoundError:
                    continue
                if kind not in (reg.REG_SZ, reg.REG_EXPAND_SZ):
                    continue
                if value.lower().startswith("%systemroot%\\"):
                    value = str(base.parent) + value[len("%systemroot%"):]
                target = Path(value)
                if (target.parent == base and re.fullmatch("RelayMeasure[a-f0-9]{24}", target.name,
                                                           re.I | re.ASCII)):
                    name = target.name.casefold()
                    if name in records:
                        raise ValueError
                    records[name] = sid
    # Сравниваем и локальные идентификаторы. В отчёт они не входят.
    return names, records, classify(names, records, subkeys(reg, reg.HKEY_USERS), probe)


def classify(names, records, users, probe):
    candidates = names | records.keys()
    if not candidates:
        return {"result": "no_match"}
    if len(candidates) != 1:
        return {"result": "ambiguous"}
    name = next(iter(candidates))
    sid = records.get(name)
    loaded = None if sid is None else bool({sid, sid + "_classes"} & users)
    service = probe(name)
    state = "unknown"
    if service is False and sid and name in names:
        state = "still_loaded" if loaded else "unloaded_on_disk"
    return {"result": state, "directory": name in names, "registered": bool(sid),
            "hive_visible": loaded, "service_present": service}


def inspect():
    if os.name != "nt" or c.sizeof(c.c_void_p) != 8 or not sys.flags.isolated:
        raise ValueError
    import winreg
    kernel = c.WinDLL("kernel32", use_last_error=True)
    path = c.create_unicode_buffer(32768)
    if not 0 < kernel.GetSystemWindowsDirectoryW(path, len(path)) < len(path):
        raise ValueError
    base = Path(path.value) / "ServiceProfiles"
    first = collect(base, winreg, is_service)
    second = collect(base, winreg, is_service)
    return first[2] if first == second else {"result": "changed"}


def main():
    if len(sys.argv) != 1:
        return 2
    try:
        report = inspect()
    except (ValueError, OSError, AttributeError):
        report = {"result": "unknown"}
    report.update(schema=1, mode="residue", cleanup_authorized=False)
    print(json.dumps(report, ensure_ascii=True))
    try:
        name = save_report(Path.cwd(), "relay_residue", report)
        print(name, file=sys.stderr)
    except OSError:
        print("report_write_failed", file=sys.stderr)
        return 2
    return 0 if report["result"] in ("still_loaded", "unloaded_on_disk", "no_match") else 2


if __name__ == "__main__":
    sys.exit(main())
