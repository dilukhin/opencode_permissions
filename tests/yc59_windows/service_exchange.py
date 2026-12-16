"""Изолированное испытание двух каналов. Только фиктивная операция без исполнителя."""
import ctypes as C
from ctypes import wintypes as W
import json
import os
from pathlib import Path
import sys
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT))
import windows_owner_boundary as boundary
import windows_owner_pipe as pipes
from runtime.approval_owner import ledger


class Trial:
    """Доверенные факты передаёт сервер. Из канала агента принимаются только две строки."""
    def __init__(self, owner, agent, service_pid, owner_pid, live, *, clock=time.monotonic):
        boundary.validate(owner)
        boundary.validate(agent)
        if (owner.sid == agent.sid or owner.session_id == 0 or agent.session_id != 0
                or service_pid == owner_pid or not all(type(v) is int and v > 0
                                                       for v in (service_pid, owner_pid))):
            raise ValueError("Неверные участники опыта")
        self.owner, self.agent, self.live = owner, agent, live
        self.service_pid, self.owner_pid = service_pid, owner_pid
        self.host = str(uuid.uuid4())
        self.book = ledger.Ledger(owner.sid, [agent.sid], "noop/v1", self.host, ttl=10,
                                  canonicalizer=self.canonical, consume_check=self.check, clock=clock)
        self.lock = threading.Lock()
        self.pending = threading.Event()
        self.bound = None
        self.consumed = 0

    def canonical(self, operation):
        if operation != "noop":
            raise ledger.Refusal("UNKNOWN_OPERATION")
        return json.dumps(dict(action="noop", policy_revision="noop/v1", execution_host_id=self.host,
                               service_pid=self.service_pid, owner_session=self.owner.session_id),
                          sort_keys=True).encode("ascii")

    def check(self, raw):
        if raw != self.canonical("noop") or not self.live():
            raise ledger.Refusal("CONTEXT_CHANGED")

    def exchange(self, channel, principal, pid, raw):
        with self.lock:
            if not self.live():
                self.book.close()
                return b"closed"
            try:
                if channel == "agent" and principal == self.agent and pid == self.service_pid:
                    if raw == b"propose" and self.bound is None:
                        entry = self.book.handle("agent", principal.sid,
                                                 dict(action="propose", operation="noop"))
                        self.bound = {k: entry[k] for k in ("request_id", "operation_sha256")}
                        self.pending.set()
                        return b"pending"
                    if raw == b"status" and self.bound:
                        state = self.book.handle("agent", principal.sid, dict(action="inspect", **self.bound))
                        return state["state"].encode("ascii")
                elif channel == "decision" and principal == self.owner and pid == self.owner_pid and self.bound:
                    request = ledger.strict_json(raw)
                    ledger.keys(request, ("request_id", "operation_sha256", "action", "decision"))
                    if request["action"] != "decide":
                        return b"refused"
                    entry = self.book.handle("decision", principal.sid, request)
                    if entry["state"] == "approved":
                        # Потребляет доверенная сторона. В этой проверке нет команды для исполнения.
                        entry = self.book.handle("agent", self.agent.sid, dict(action="consume", **self.bound))
                        self.consumed += 1
                    return entry["state"].encode("ascii")
            except ledger.Refusal:
                return b"refused"
            return b"refused"


def exercise(name, image, sid, state, control):
    """Проверка одноразовой службы, принадлежащей данному запуску CI."""
    from isolation_trial import hosted
    hosted()
    import pipe_transport as p
    from owner_preflight import snapshot
    pid = state(4)
    owner = boundary.current()
    initial = snapshot()
    agent = boundary.Principal(sid, 0)
    k = pipes.Kernel()
    query_pid = p.api(p.K, "GetNamedPipeClientProcessId", W.BOOL, W.HANDLE, C.POINTER(W.ULONG))
    image_name = p.api(p.K, "QueryFullProcessImageNameW", W.BOOL, W.HANDLE, W.DWORD,
                       W.LPWSTR, C.POINTER(W.DWORD))
    console = p.api(p.K, "WTSGetActiveConsoleSessionId", W.DWORD)
    process = k.open_process(0x101000, False, pid)  # SYNCHRONIZE и QUERY_LIMITED_INFORMATION
    p.checked(process)
    try:
        path, length = C.create_unicode_buffer(32768), W.DWORD(32768)
        p.checked(image_name(process, 0, path, C.byref(length)))
        if not image.samefile(path.value) or owner.session_id != console() or initial.session != owner.session_id:
            raise RuntimeError("Не совпадает исполняемый файл или сеанс консоли")
        token = W.HANDLE()
        p.checked(k.open_process_token(process, 8, C.byref(token)))
        try:
            if boundary.from_token(token) != agent:
                raise RuntimeError("Неверный владелец службы")
            boundary.require_standard_agent_token(token)
        finally:
            k.close(token)

        def live():
            return (k.wait(process, 0) == 258 and owner.session_id == console()
                    and state(4, immediate=True) == pid and snapshot() == initial)

        trial = Trial(owner, agent, pid, os.getpid(), live)
        def handle(channel, principal, raw):
            # Для каждого канала есть ровно один экземпляр. Клиент проверяется после чтения.
            client = W.ULONG()
            pipe = transport.handles[("agent", "decision").index(channel)]
            p.checked(query_pid(pipe, C.byref(client)))
            return trial.exchange(channel, principal, client.value, raw)

        with pipes.Transport(name + "-test", sid, handle) as transport:
            control(128)
            if not trial.pending.wait(12):
                raise RuntimeError("Нет предложения", transport.last_refusal, transport.failed.is_set())
            view = trial.book.handle("decision", owner.sid, dict(action="inspect", **trial.bound))
            if view["operation"] != json.loads(trial.canonical("noop")):
                raise RuntimeError("Подменена операция")
            request = json.dumps(dict(action="decide", decision="approve", **trial.bound)).encode("ascii")
            for expected in (b"consumed", b"refused"):
                answer = pipes.call(transport.addresses["decision"], request, expected_owner=owner,
                                    expected_pid=os.getpid())
                if answer != expected:
                    raise RuntimeError("Неверный результат подтверждения")
            deadline = time.monotonic() + 10
            done = image.parent / "work/exchanged.txt"
            while not done.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            if (not done.is_file() or done.read_bytes() != b"ok" or trial.consumed != 1
                    or transport.failed.is_set() or not live()):
                raise RuntimeError("Не подтверждена однократность", transport.last_refusal)
        trial.book.close()
        return dict(automatic_fixture=True, owner_console=True, same_sid_child_refused=True,
                    human_confirmation=False, desktop_refusal=initial.refusal(),
                    consumed=trial.consumed, real_execution=False)
    finally:
        k.close(process)
