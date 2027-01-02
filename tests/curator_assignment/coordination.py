"""Measure messages for a fixed offline assignment, with no external sender."""
from dataclasses import dataclass
import json

from .equivalent import EXPECTED, ROWS, measure
from .trial import MODES, TEAM


def encode(data):
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


@dataclass(frozen=True)
class Traffic:
    mode: str
    status: str
    cost: int
    work_bytes: int
    reply_bytes: int
    lead_bytes: int
    accepted: int
    duplicates: int
    answer: tuple | None


def analyze(mode, *, compact=True, fault=None, budget=4000):
    """Count UTF-8 bytes of two alternative views of exactly the same work."""
    if type(compact) is not bool or fault not in (None, "omit", "lost", "duplicate", "stale", "foreign", "alter", "first_alter"):
        raise ValueError("unknown fixture")
    # Replay the verified assignment experiment. Its charges are the trusted
    # manifest, not claims about spending made by a recipient.
    run = measure(mode, fault=fault if fault in ("omit", "lost") else None, budget=budget)
    spent = sent = returned = lead = accepted = duplicates = 0
    history = {}
    collected = []
    width = 6 if mode == "worker_only" else len(ROWS)
    per_pass = len(ROWS) // width

    def report(status, answer=None):
        return Traffic(mode, status, spent, sent, returned, lead, accepted, duplicates, answer)

    for index, charge in enumerate(run.charges):
        start = (index % per_pass) * width
        rows = ROWS[start:start + width]
        member = next(m for m in TEAM if m.actor == charge.actor)
        # The lead may see a reference. The worker always sees the full input.
        ref = dict(project="demo", source="fixture-v1", operation=f"regressions-{start}-{width}",
                   attempt=charge.attempt,
                   actor=member.actor, model=member.model, start=start, count=width)
        request = encode(dict(ref, rows=rows))
        spent += charge.cost
        sent += len(request)
        own = member.actor == "lead"
        lead += len(encode(ref)) if compact and not own else len(request)
        if run.status == "reconcile":
            return report("reconcile")
        regressions = tuple(name for name, old, new in rows if (old, new) == ("pass", "fail"))
        if fault == "omit" and not charge.retry:
            regressions = tuple(name for name in regressions if name != "windows")
        expected = encode(dict(ref, regressions=regressions))
        # The trusted fixture records the result before delivery.
        deliveries = [expected]
        if fault == "duplicate":
            deliveries.append(expected)
        elif fault in ("stale", "foreign", "alter", "first_alter"):
            change = {"stale": {"attempt": "old"}, "foreign": {"project": "another"},
                      "alter": {"regressions": ["extra"]}}[fault.removeprefix("first_")]
            changed = encode({**ref, "regressions": regressions, **change})
            if fault == "first_alter":
                deliveries = [changed]
            else:
                deliveries.append(changed)
        for raw in deliveries:
            returned += len(raw)
            if raw != expected:
                return report("conflict")
            if charge.attempt in history:
                duplicates += 1
                continue
            history[charge.attempt] = raw
            accepted += 1
            if compact and not own:
                lead += len(encode(dict(attempt=charge.attempt, regressions=regressions)))
            else:
                lead += len(raw)
            if start == 0:
                collected.clear()
            collected.extend(regressions)
    if run.status != "verified":
        return report(run.status)
    answer = tuple(sorted(collected))
    if answer != EXPECTED or answer != run.answer or accepted % per_pass:
        return report("mismatch")
    return report("verified", answer)


def comparison():
    for mode in MODES:
        for fault in (None, "duplicate", "omit", "lost"):
            full = analyze(mode, compact=False, fault=fault)
            small = analyze(mode, fault=fault)
            yield (mode, fault or "normal", small.status, small.cost, small.work_bytes,
                   small.reply_bytes, full.lead_bytes, small.lead_bytes)
