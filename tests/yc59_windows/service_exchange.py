"""Изолированное испытание двух каналов. Только noop и status одноразового имитатора relay."""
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
import owner_choice
import windows_owner_boundary as boundary
import windows_owner_pipe as pipes
from runtime.approval_owner import ledger


class Trial:
    """Доверенные факты передаёт сервер. Из канала агента принимаются только фиксированные сообщения."""
    def __init__(self, owner, agent, service_pid, owner_pid, live, *, clock=time.monotonic, relay=None):
        boundary.validate(owner)
        boundary.validate(agent)
        if (owner.sid == agent.sid or owner.session_id == 0 or agent.session_id != 0
                or service_pid == owner_pid or not all(type(v) is int and v > 0
                                                       for v in (service_pid, owner_pid))):
            raise ValueError("Неверные участники опыта")
        self.owner, self.agent, self.live = owner, agent, live
        self.service_pid, self.owner_pid = service_pid, owner_pid
        self.host = str(uuid.uuid4())
        self.relay = relay
        self.target = None if relay is None else relay.target
        self.policy = "noop/v1" if relay is None else "fixture-status/v1"
        self.operation = "noop" if relay is None else "fixture_status"
        self.delivered = threading.Event()
        self.result = None
        self.result_reads = 0
        self.book = ledger.Ledger(owner.sid, [agent.sid], self.policy, self.host, ttl=60 if relay is not None else 10,
                                  canonicalizer=self.canonical, consume_check=self.check, clock=clock)
        self.lock = threading.Lock()
        self.pending = threading.Event()
        self.bound = None
        self.consumed = 0
        self.review_started = False
        self.reviewed = None
        self.expires = None

    def canonical(self, operation):
        if operation != self.operation:
            raise ledger.Refusal("UNKNOWN_OPERATION")
        return json.dumps(dict(action=self.operation, policy_revision=self.policy, execution_host_id=self.host,
                               target=self.target,
                               service_pid=self.service_pid, owner_session=self.owner.session_id),
                          sort_keys=True).encode("ascii")

    def check(self, raw):
        if (raw != self.canonical(self.operation) or not self.live()
                or (self.relay is not None and (self.relay.target != self.target or not self.relay.live()))):
            raise ledger.Refusal("CONTEXT_CHANGED")

    def exchange(self, channel, principal, pid, raw):
        with self.lock:
            if not self.live():
                self.book.close()
                return b"closed"
            try:
                if channel == "agent" and principal == self.agent and pid == self.service_pid:
                    if raw == b"propose" and self.bound is None:
                        self.expires = self.book.clock() + self.book.ttl
                        entry = self.book.handle("agent", principal.sid,
                                                 dict(action="propose", operation=self.operation))
                        self.bound = {k: entry[k] for k in ("request_id", "operation_sha256")}
                        self.pending.set()
                        return b"pending"
                    if raw == b"status" and self.bound:
                        state = self.book.handle("agent", principal.sid, dict(action="inspect", **self.bound))
                        if state["state"] in ("consumed", "rejected"):
                            self.result_reads += 1
                        if state["state"] == "consumed":
                            return self.result or b"unknown"
                        return state["state"].encode("ascii")
                    if (self.result is not None and self.result_reads >= 3 and raw == b"seen-" + self.result
                            and not self.delivered.is_set()):
                        self.delivered.set()
                        return b"noted"
                elif channel == "decision" and principal == self.owner and pid == self.owner_pid and self.bound:
                    request = ledger.strict_json(raw)
                    ledger.keys(request, ("request_id", "operation_sha256", "action", "decision"))
                    if request["action"] != "decide":
                        return b"refused"
                    if self.relay is not None:
                        if request != self.reviewed or self.book.clock() >= self.expires:
                            return b"refused"
                        self.reviewed = None
                    entry = self.book.handle("decision", principal.sid, request)
                    if entry["state"] == "approved":
                        entry = self.book.handle("agent", self.agent.sid, dict(action="consume", **self.bound))
                        self.consumed += 1
                        self.result = b"consumed" if self.relay is None else b"unknown"
                        if self.relay is not None:
                            # Потеря ответа не восстанавливает право. Наружу передаётся только итог.
                            try:
                                if self.relay.read_once() is True and self.live():
                                    self.result = b"active"
                            except Exception:
                                self.result = b"unknown"
                    elif entry["state"] == "rejected":
                        self.result = b"rejected"
                    return entry["state"].encode("ascii")
            except ledger.Refusal:
                return b"refused"
            return b"refused"


def exercise(name, image, sid, state, control, *, relay=None, reject=False):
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

        trial = Trial(owner, agent, pid, os.getpid(), live, relay=relay)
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
            if view["operation"] != json.loads(trial.canonical(trial.operation)):
                raise RuntimeError("Подменена операция")
            expected_result = b"rejected" if reject else (b"active" if relay is not None else b"consumed")
            choice = "reject" if reject else "approve"
            if relay is not None:
                # Только CI. Настоящее окно здесь не открывается. Проверка реального
                # маркера сервера остаётся в live(), модель консоли нужна только для диалога.
                from dataclasses import replace
                from unittest.mock import patch
                simulated = replace(initial, elevated=False, flags=1, protocol=0, state=0)
                attempt = json.dumps(dict(trial.bound, action="decide", decision="approve")).encode("ascii")
                if pipes.call(transport.addresses["decision"], attempt, expected_owner=owner,
                              expected_pid=os.getpid()) != b"refused" or relay.attempts:
                    raise RuntimeError("Решение принято до показа карточки")
                with patch.object(owner_choice, "prompt", return_value=7 if reject else 6) as box, \
                        patch.object(owner_choice, "snapshot", return_value=simulated):
                    reviewed = owner_choice.review(trial)
                if box.call_count != 1 or reviewed != dict(trial.bound, action="decide", decision=choice):
                    raise RuntimeError("Не подтверждена привязка тестового решения")
            response = b"rejected" if reject else b"consumed"
            for decision, expected in ((choice, response), ("approve", b"refused")):
                request = json.dumps(dict(action="decide", decision=decision, **trial.bound)).encode("ascii")
                answer = pipes.call(transport.addresses["decision"], request, expected_owner=owner,
                                    expected_pid=os.getpid())
                if answer != expected:
                    raise RuntimeError("Неверный результат подтверждения")
            if (not trial.delivered.wait(10) or trial.result != expected_result
                    or trial.consumed != int(not reject) or transport.failed.is_set() or not live()
                    or (relay is not None and (relay.attempts != int(not reject) or not relay.live()))):
                raise RuntimeError("Не подтверждён результат однократного обращения", transport.last_refusal)
            # Только синхронизация завершения записи в канал, не источник полномочий.
            marker = image.parent / "work/exchange_done.txt"
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and (not marker.exists() or marker.stat().st_size == 0):
                time.sleep(0.05)
            if not marker.is_file() or marker.stat().st_size != 2 or not live():
                raise RuntimeError("Обмен не завершён")
        trial.book.close()
        return dict(automatic_fixture=True, owner_console=True, same_sid_child_refused=True,
                    human_confirmation=False, simulated_cards=int(relay is not None),
                    desktop_refusal=initial.refusal(), consumed=trial.consumed,
                    fixture_result=trial.result.decode("ascii"), result_seen=True, result_reads=trial.result_reads,
                    authorized_status_calls=relay.attempts if relay is not None else 0,
                    real_execution=False)
    finally:
        k.close(process)
