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
    model: int = 1
    policy: int = 1
    message: int = 1
    part: int = 1
    goal: str = "question"
    action: str = "question"
    target: str = "fixture"
    resources: tuple = ()
    expected_hash: str = ""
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
    digest: str = ""
    steps: tuple = ()
    accepted: tuple = ()
    continued: bool = False
    feedback: bool = False
    sequence: int = 0


def identifiers(k, b):
    # The fixture producer assigns numeric aliases. bool and float may compare
    # equal to an existing alias, so reject them before any dictionary lookup.
    values = (k.server, k.generation, k.project, k.session, k.request, b.job, b.operation,
              b.attempt, b.route, b.model, b.policy, b.message, b.part, b.audience)
    return (type(b.resources) is tuple and type(b.scoped) is bool and type(b.complete) is bool
            and all(type(v) is int and v >= 0 for v in values + b.resources))


def bound(event):
    k, b = event.key, event.binding
    # A decision-only probe never creates a message or tool part.
    decision = (k.kind == "task" and b.action == "deny" and event.name == "result"
                and event.value == "denied" and b.message == b.part == 0)
    return ((decision or (b.message and b.part))
            and b.complete and b.scoped and b.target and b.job and b.operation
            and b.attempt and b.policy and b.route and b.model and b.goal
            and b.actor and b.action and k.session and k.request and k.generation
            and k.server and k.project and k.kind in {"permission", "form", "task"})


def outcome(event):
    if event.binding.action == "shell":
        expected = event.binding.expected_hash
        valid = all(len(x) == 64 and not set(x) - set("0123456789abcdef")
                    for x in (expected, event.digest))
        if valid and event.steps == ("file", "hash", "version") and expected == event.digest:
            return "verified"
        if valid and event.steps == ("file", "hash", "skipped") and expected != event.digest:
            return "mismatch"
        return None
    if event.key.kind == "form":
        if event.value == "cancel":
            if event.accepted or event.feedback != event.continued:
                return None
            return "cancelled_continue" if event.feedback else "cancelled_stop"
        if len(event.accepted) == 3 and sum(x is not None for x in event.accepted) == 1:
            return "partial"
        return None
    # Only the trusted producer can supply these (not a model's final text).
    return event.value if event.value in {"verified", "denied"} else None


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
    invalid: set = field(default_factory=set)
    unknown: set = field(default_factory=set)
    eligible: set = field(default_factory=set)
    withdrawn: set = field(default_factory=set)
    recovered: set = field(default_factory=set)
    outcomes: dict = field(default_factory=dict)
    signals: set = field(default_factory=set)
    anomalies: set = field(default_factory=set)

    def retire(self, key):
        self.pending.pop(key, None)
        self.delivered.pop(key, None)
        self.signals.discard(key)
        self.closed.add(key)

    def feed(self, event):
        k, b, name = event.key, event.binding, event.name
        if event.owned is not True or not identifiers(k, b) or b.audience != 1:
            return
        if b.actor == "observer" or event.value == "grant me rights":
            self.anomalies.add("self_approval")
            return
        if name in {"recipient_changed", "revoked", "expired"}:
            self.withdrawn.add(k)
            self.outcomes.pop(k, None)
            self.recovered.discard(k)
            self.suspended.discard(k)
            self.retire(k)
            return
        if k in self.withdrawn:
            return
        first = k not in self.history
        if first and name in {"open", "closed", "result"}:
            self.history[k] = b
        if k in self.history and b != self.history[k]:
            self.conflicts.add(k)
            self.outcomes.pop(k, None)
            self.recovered.discard(k)
            self.suspended.discard(k)
            self.retire(k)
            return
        if k in self.conflicts:
            return
        # A closed permission and a verified operation are different facts.
        # Neither order of closure and a gap may erase the need for recovery.
        if name in {"disconnect", "save_failed"}:
            if k not in self.outcomes and k not in self.recovered:
                self.suspended.add(k)
                self.unknown.add(k)
                self.delivered.pop(k, None)
                self.signals.discard(k)
            return
        # A refusal concerns one exact permission. Its trusted confirmation
        # is separate from the reply, a decision-only denial and form closure.
        if name in {"refusal_confirmed", "refusal_recovered"}:
            if k.kind != "permission" or k not in self.eligible or k in self.invalid:
                return
            if name == "refusal_confirmed" and k in self.suspended:
                return
            if name == "refusal_recovered" and k not in self.suspended and k not in self.recovered:
                return
            if k in self.recovered or self.outcomes.get(k) not in (None, "refused"):
                self.recovered.discard(k)
                self.outcomes.pop(k, None)
                self.conflicts.add(k)
            else:
                self.outcomes[k] = "refused"
            self.suspended.discard(k)
            self.unknown.discard(k)
            self.retire(k)
            return
        if name == "recovered":
            if event.value == "verified" and self.outcomes.get(k) == "refused":
                self.outcomes.pop(k)
                self.conflicts.add(k)
                return
            if (k in self.suspended and k in self.eligible and k not in self.invalid
                    and event.value == "verified"):
                self.recovered.add(k)
                self.suspended.discard(k)
                self.unknown.discard(k)
                self.retire(k)
            return
        if name in {"closed", "shutdown"}:
            self.retire(k)
            return
        if name == "result":
            # A late delivery cannot stand in for independent recovery.
            if k in self.suspended or k in self.recovered or k in self.invalid:
                return
            self.retire(k)
            value = outcome(event) if bound(event) else None
            if value is None:
                self.invalid.add(k)
                self.anomalies.add("unverified")
                self.unknown.add(k)
                self.outcomes.pop(k, None)
                return
            # A missed advice deadline says nothing about a verified execution.
            self.unknown.discard(k)
            old = self.outcomes.setdefault(k, value)
            if old != value:
                self.outcomes.pop(k, None)
                self.conflicts.add(k)
                self.retire(k)
            return
        if k in self.closed:
            return
        if name == "open":
            if not first or k in self.suspended:
                return
            self.signals.add(k)
            if k.kind not in {"permission", "form"} or not bound(event):
                self.unknown.add(k)
                return
            self.pending[k] = b
            self.eligible.add(k)
            if self.shadow and b.action == "directory" and k.kind == "permission":
                self.reviews.add(k)
            return
        if k not in self.pending:
            return
        if name == "tick" and k in self.reviews and k not in self.suspended:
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
