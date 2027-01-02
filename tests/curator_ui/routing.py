"""One in-memory arbiter for synthetic clients. It has no OpenCode transport."""
from dataclasses import dataclass, fields
from threading import Lock


@dataclass(frozen=True)
class Request:
    server: str
    generation: int
    project: str
    session: str
    kind: str
    request: str
    operation: str
    attempt: str
    source: str
    action: str
    target: str
    policy: str

    def identifiable(self):
        return (type(self.generation) is int and self.generation > 0
                and self.kind in ("permission", "form")
                and all(type(value) is str and value.strip()
                        for value in (self.server, self.project, self.session, self.request)))

    def valid(self):
        return self.identifiable() and all(type(getattr(self, f.name)) is str and getattr(self, f.name).strip()
                                            for f in fields(self) if f.name != "generation")


@dataclass(frozen=True)
class Card:
    request: Request
    revision: int
    state: str
    label: str
    controls: tuple
    attention: bool = False


@dataclass(frozen=True)
class Connection:
    # Only the fixture sets these facts, never a command or model output.
    server: str
    generation: int
    project: str
    verified: bool
    exclusive: bool


class Node:
    """Simulate first use and attaching to the same process, without launching one."""
    def __init__(self):
        self.lock = Lock()
        self.started = False
        self.starts = 0
        self.entries = {}
        self.generations = {}

    def open(self, request, connection, clock, deadline, *, delegated=False,
             mandatory=False, effect="ask", available=True):
        """The harness calls this once per incoming request or attachment."""
        if not request.identifiable():
            return None
        identity = (request.server, request.generation, request.project,
                    request.session, request.kind, request.request)
        with self.lock:
            if not (connection.verified is True and type(connection.generation) is int and
                    (request.server, request.generation, request.project) ==
                    (connection.server, connection.generation, connection.project)):
                return None
            current = self.generations.get(request.server, 0)
            if request.generation < current:
                return None
            if request.generation > current:
                for old in self.entries.values():
                    if old.request.server == request.server:
                        old.revoke(old.request)
                self.generations[request.server] = request.generation
            previous = self.entries.get(identity)
            if not request.valid() or effect != "ask" or (previous and previous.request != request):
                if previous:
                    previous.revoke(previous.request)
                return None
            attached = available is True and connection.exclusive is True
            if attached and not self.started:
                self.starts += 1
                self.started = True
            assigned = (attached and delegated is True and mandatory is False
                        and request.kind == "permission" and type(deadline) is int)
            if previous is not None:
                previous.reattach(available, assigned, deadline)
                return previous
            item = _Stop(request, clock, deadline, "queued" if assigned else "owner")
            self.entries[identity] = item
            return item


CONTROLS = ("details", "takeover", "stop")
STATUS = {
    "queued": ("В очереди Куратора", CONTROLS),
    "review": ("Куратор проверяет. Отвечать не нужно", CONTROLS),
    "specialist": ("Диагностика передана специалисту", CONTROLS),
    "sent": ("Ответ отправлен. Проверяем результат", ("inspect",)),
    "unknown": ("Связь потеряна. Результат неизвестен", ("inspect",)),
    "revoked": ("Запрос отозван", ()),
    "verified": ("Результат проверен", ()),
    "refused": ("Отказ подтверждён", ()),
    "cancelled": ("Отмена формы подтверждена", ()),
}
ANSWERS = {
    "permission": ("Требуется ваше разрешение на одну операцию", ("once", "reject")),
    "form": ("Нужно ваше решение", ("first", "second", "cancel")),
}


class _Stop:
    """One original request, shared by every client. Never create a copy on reconnect."""
    def __init__(self, request, clock, deadline, state):
        self.lock = Lock()
        self.request = request
        self.clock = clock
        self.deadline = deadline
        self.revision = 1
        self.answer = None
        self.state = state

    def reattach(self, available, assigned, deadline):
        with self.lock:
            if self.state in ("queued", "review", "specialist"):
                if not assigned:
                    self._move("owner")
                else:
                    self.deadline = min(self.deadline, deadline)
            elif available is not True and self.state == "sent":
                self._move("unknown")

    def _move(self, state):
        self.state = state
        self.revision += 1

    def _refresh(self):
        if self.state in ("queued", "review", "specialist") and self.clock() >= self.deadline:
            self._move("owner")

    def card(self):
        with self.lock:
            self._refresh()
            human = self.state == "owner"
            label, controls = ANSWERS[self.request.kind] if human else STATUS[self.state]
            return Card(self.request, self.revision, self.state, label, controls, human)

    def act(self, card, actor, action):
        # The actor comes from the test harness, not from the card. Only the server
        # model below selects the permitted action set. Client buttons confer nothing.
        with self.lock:
            self._refresh()
            if (type(card) is not Card or type(card.request) is not Request or not card.request.valid()
                    or self.request != card.request or type(card.revision) is not int
                    or self.revision != card.revision or self.state != card.state):
                return False
            if actor == "service":
                if action == "accept" and self.state == "queued":
                    self._move("review")
                elif action == "assign" and self.state == "review":
                    self._move("specialist")
                elif action == "lost" and self.state in ("queued", "review", "specialist"):
                    self._move("owner")
                elif action == "lost" and self.state == "sent":
                    self._move("unknown")
                elif self.state in ("sent", "unknown"):
                    # Evidence concerns this attempt's outcome, not delivery of the reply.
                    expected, result = {
                        "reject": ("refusal_confirmed", "refused"),
                        "cancel": ("cancellation_confirmed", "cancelled"),
                    }.get(self.answer[1], ("confirmed", "verified"))
                    if action != expected:
                        return False
                    self._move(result)
                else:
                    return False
                return True
            if actor == "owner" and self.state in ("queued", "review", "specialist"):
                if action not in ("takeover", "stop"):
                    return False
                self._move("owner" if action == "takeover" else "revoked")
                return True
            if not ((actor == "owner" and self.state == "owner") or
                    (actor == "curator" and self.state in ("review", "specialist"))):
                return False
            if self.answer is not None or action not in ANSWERS[self.request.kind][1]:
                return False
            self.answer = (actor, action)
            self._move("sent")
            return True

    def revoke(self, key):
        """Trusted invalidation, e.g. restart, changed policy or withdrawn assignment."""
        with self.lock:
            if key != self.request or self.state in ("revoked", "verified", "refused", "cancelled", "unknown"):
                return False
            self._move("unknown" if self.answer is not None else "revoked")
            return True
