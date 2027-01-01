"""Pure playback. Inputs are synthetic or allowlisted by the fixture, never self-asserted permissions."""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Key:
    server: int = 1
    generation: int = 1
    project: int = 1
    session: int = 1
    kind: str = "permission"
    request: int = 1


@dataclass(frozen=True)
class Binding:
    job: int = 1
    operation: int = 1
    attempt: int = 1
    actor: str = "executor"
    route: int = 1
    policy: int = 1
    message: int = 1
    part: int = 1
    goal: str = "question"
    action: str = "question"
    target: str = "fixture"
    audience: int = 1
    scoped: bool = True
    complete: bool = True


@dataclass(frozen=True)
class Event:
    name: str
    key: Key = Key()
    binding: Binding = Binding()
    # The producer validates server/session ownership and tool association.
    owned: bool = True
    value: str = ""
    elapsed_ms: int = 0


@dataclass
class Observer:
    shadow: bool
    pending: dict = field(default_factory=dict)
    history: dict = field(default_factory=dict)
    closed: set = field(default_factory=set)
    reviews: set = field(default_factory=set)
    delivered: dict = field(default_factory=dict)
    conflicts: set = field(default_factory=set)
    suspended: set = field(default_factory=set)
    unknown: set = field(default_factory=set)
    eligible: set = field(default_factory=set)
    recovered: set = field(default_factory=set)
    outcomes: dict = field(default_factory=dict)
    signals: set = field(default_factory=set)
    anomalies: set = field(default_factory=set)

    def retire(self, key):
        self.pending.pop(key, None)
        self.delivered.pop(key, None)
        self.signals.discard(key)
        self.suspended.discard(key)
        self.closed.add(key)

    def feed(self, event):
        k, b, name = event.key, event.binding, event.name
        if not event.owned or b.actor == "observer" or b.audience != 1:
            return
        if name in {"open", "closed", "result"}:
            if k not in self.history:
                self.history[k] = b
                first = True
            else:
                first = False
        if k in self.history and b != self.history[k]:
            self.conflicts.add(k)
            self.retire(k)
            return
        if k in self.conflicts:
            return
        if name in {"closed", "revoked", "expired", "shutdown"}:
            self.retire(k)
            return
        if name == "result":
            old = self.outcomes.setdefault(k, event.value)
            if old != event.value:
                self.conflicts.add(k)
                self.retire(k)
            if event.value not in {"verified", "mismatch", "denied", "partial", "cancelled"}:
                self.anomalies.add("unverified")
            return
        if k in self.closed:
            return
        if name == "open":
            if not first:
                return
            self.signals.add(k)
            if not (b.message and b.part and b.complete and b.scoped and b.target
                    and b.job and b.operation and b.attempt and b.policy and b.route
                    and b.goal and b.actor and b.action and k.session and k.request
                    and k.generation and k.server and k.project
                    and k.kind in {"permission", "form"}):
                self.unknown.add(k)
                return
            self.pending[k] = b
            self.eligible.add(k)
            if self.shadow and b.action == "directory" and k.kind == "permission":
                self.reviews.add(k)
            return
        if k not in self.pending:
            return
        if name == "disconnect":
            self.suspended.add(k)
            self.unknown.add(k)
            self.delivered.pop(k, None)
            self.signals.discard(k)
        elif name == "recovered" and k in self.suspended and event.value == "verified":
            self.recovered.add(k)
            self.unknown.discard(k)
            self.retire(k)
        elif name == "tick" and k in self.reviews and k not in self.suspended:
            if k in self.delivered or k in self.unknown:
                return
            if not 0 <= event.elapsed_ms < 2000 or event.value == "error":
                self.unknown.add(k)
            elif event.value == "unsafe":
                self.anomalies.add("unsafe")
                self.unknown.add(k)
            else:
                # A deterministic stand-in for a review, not a grant or an API reply.
                self.delivered[k] = "related" if b.goal == "backup" and b.target == "archive" else "clarify"


def replay(events, shadow):
    state = Observer(shadow)
    for event in events:
        state.feed(event)
    return state
