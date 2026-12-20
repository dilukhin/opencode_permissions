"""Предварительная проверка Windows для ssh_relay #52 и #58. Без установки и запуска программ.

Проверка консоли из tests/ci/windows_gui_console.py проекта dilukhin/ssh_relay,
ревизия 8cfbb852ebf6d003ea2f294afceaa5509833a4d3. Данные учётной записи остаются в памяти.
"""

from __future__ import annotations

import ctypes as c
from dataclasses import dataclass
import hashlib
import json
import os
import sys


@dataclass(frozen=True)
class Console:
    session: int
    sid_hash: str
    authentication: int
    console: int
    protocol: int
    state: int
    flags: int
    elevated: bool

    def refusal(self):
        if self.session == 0:
            return "session_zero"
        if self.elevated:
            return "elevated"
        if self.console in (0, 0xFFFFFFFF) or self.session != self.console or self.protocol != 0:
            return "not_console"
        if self.state != 0 or self.flags != 1 or not self.authentication:
            return "locked_or_inactive"
        return None


class SessionInfo(c.Structure):
    # Начало WTSINFOEXW для 64-разрядной Windows. Объединение выровнено на 8 байт.
    _fields_ = [("level", c.c_uint32), ("padding", c.c_uint32), ("session", c.c_uint32),
                ("state", c.c_int32), ("flags", c.c_int32)]


def query(session, kind, structure):
    wts = c.WinDLL("wtsapi32", use_last_error=True)
    pointer, size = c.c_void_p(), c.c_uint32()
    if not wts.WTSQuerySessionInformationW(None, session, kind, c.byref(pointer), c.byref(size)):
        raise c.WinError(c.get_last_error())
    try:
        if not pointer.value or size.value < c.sizeof(structure):
            raise ValueError
        return structure.from_buffer_copy(c.string_at(pointer, c.sizeof(structure)))
    finally:
        wts.WTSFreeMemory(pointer)


def process_session():
    if os.name != "nt":
        raise ValueError
    kernel = c.WinDLL("kernel32", use_last_error=True)
    session = c.c_uint32()
    if not kernel.ProcessIdToSessionId(os.getpid(), c.byref(session)):
        raise c.WinError(c.get_last_error())
    return session.value


def snapshot():
    if os.name != "nt" or sys.getwindowsversion().major < 10 or c.sizeof(c.c_void_p) != 8:
        raise ValueError
    kernel = c.WinDLL("kernel32", use_last_error=True)
    security = c.WinDLL("advapi32", use_last_error=True)
    kernel.WTSGetActiveConsoleSessionId.restype = c.c_uint32
    handle = c.c_void_p()
    if not security.OpenProcessToken(c.c_void_p(-1), 8, c.byref(handle)):
        raise c.WinError(c.get_last_error())

    def token(kind, minimum):
        size = c.c_uint32()
        # TokenElevation требует точного размера TOKEN_ELEVATION (один DWORD).
        # Для SID и статистики сначала спрашиваем Windows о необходимом объёме.
        if kind in (12, 20):
            size.value = 4
        else:
            security.GetTokenInformation(handle, kind, None, 0, c.byref(size))
            if c.get_last_error() != 122 or not minimum <= size.value <= 65536:
                raise ValueError("Размер данных маркера не подтверждён.")
        buf = c.create_string_buffer(size.value)
        if not security.GetTokenInformation(handle, kind, buf, len(buf), c.byref(size)):
            raise c.WinError(c.get_last_error())
        if not minimum <= size.value <= len(buf):
            raise ValueError
        return buf

    try:
        user = token(1, 16)
        sid = c.c_void_p.from_buffer_copy(user)
        if not sid.value or not security.IsValidSid(sid):
            raise ValueError
        sid_hash = hashlib.sha256(c.string_at(sid, security.GetLengthSid(sid))).hexdigest()
        auth = c.c_uint64.from_buffer_copy(token(10, 16), 8).value
        session = c.c_uint32.from_buffer_copy(token(12, 4)).value
        elevated = bool(c.c_uint32.from_buffer_copy(token(20, 4)).value)
    finally:
        kernel.CloseHandle(handle)

    if session != process_session():
        raise ValueError("Сеансы процесса и маркера доступа различаются.")
    console = kernel.WTSGetActiveConsoleSessionId()
    protocol = state = flags = -1
    if session and session == console:
        protocol = query(session, 16, c.c_uint16).value
        info = query(session, 25, SessionInfo)
        if info.level != 1 or info.session != session:
            raise ValueError
        state, flags = info.state, info.flags
    return Console(session, sid_hash, auth, console, protocol, state, flags, elevated)


def facts():
    if os.name != "nt":
        return {"result": "windows_required"}
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
        edition = winreg.QueryValueEx(key, "EditionID")[0]
    kernel = c.WinDLL("kernel32", use_last_error=True)
    scm = c.WinDLL("advapi32", use_last_error=True)
    initial = snapshot()
    terminal = all(hasattr(kernel, name) for name in (
        "CreatePseudoConsole", "ClosePseudoConsole", "ResizePseudoConsole"))
    services = all(hasattr(scm, name) for name in ("QueryServiceStatusEx", "OpenSCManagerW"))
    stable = initial == snapshot()
    reason = initial.refusal() if stable else "context_changed"
    return {
        "result": "preflight_only" if terminal and services and not reason else "check_required",
        "edition": edition if edition in ("Core", "CoreSingleLanguage", "Professional", "Enterprise") else "other",
        "build": sys.getwindowsversion().build,
        "console": reason or "eligible",
        "stable": stable, "conpty_exports": terminal, "service_api_exports": services,
        "python": list(sys.version_info[:3]), "process_bits": c.sizeof(c.c_void_p) * 8,
        "installation_authorized": False,
    }


if __name__ == "__main__":
    try:
        report = facts()
    except (OSError, ValueError, AttributeError):
        report = {"result": "unverified"}
    print(json.dumps(report, ensure_ascii=True))
    sys.exit(0 if report["result"] == "preflight_only" else 2)
