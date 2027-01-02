"""Closed decision experiment. No model, persistent grant, scheduler or executor."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Member:
    actor: str
    model: str
    level: int
    context: int
    rate: int  # synthetic cost per input or output unit
    skills: frozenset
    authors: frozenset = frozenset()


@dataclass(frozen=True)
class Mandate:
    actor: str
    model: str
    project: str
    target: str
    action: str
    operation: str
    policy: str
    attempt: str
    deadline: int
    delegate: bool = False
    active: bool = True


@dataclass(frozen=True)
class Work:
    operation: str
    attempt: str
    skill: str
    level: int
    units: int
    project: str = "demo"
    target: str = "fixture"
    action: str = "analyze"
    policy: str = "v1"


@dataclass(frozen=True)
class Assessment:
    # Produced independently of the executor. Bind even the workload estimates
    # to the exact reviewed input, including scope, attempt and revision.
    reviewed: Work
    decision: str
    prior: str
    portable: bool


@dataclass(frozen=True)
class Plan:
    status: str
    actor: str = ""
    cost: int = 0


def valid(value):
    return type(value) is int and value > 0


def eligible(member, mandate, work, now):
    return (mandate.active is True and valid(mandate.deadline) and now < mandate.deadline
            and member.actor == mandate.actor and member.model == mandate.model
            and all(getattr(work, k) == getattr(mandate, k)
                    for k in ("project", "target", "action", "operation", "attempt", "policy"))
            and valid(member.rate) and valid(member.context) and valid(member.level))


def plan(work, team, mandates, mode, budget, now, assessment):
    """Selection only. The harness supplies all authority and prior-state evidence."""
    if (type(assessment) is not Assessment or type(work) is not Work
            or type(assessment.reviewed) is not Work or assessment.reviewed != work
            or not valid(assessment.reviewed.level) or not valid(assessment.reviewed.units)):
        return Plan("incomplete")
    if type(assessment.portable) is not bool:
        return Plan("incomplete")
    if assessment.decision == "deny":
        return Plan("denied")
    if assessment.prior != "not_started":
        return Plan("reconcile")
    identifiers = (work.project, work.target, work.action, work.operation,
                   work.attempt, work.policy, work.skill)
    if (not all(type(v) is str and v.strip() for v in identifiers)
            or not valid(work.units) or not valid(work.level)
            or type(now) is not int or now < 0 or mode not in MODES
            or type(budget) is not int or budget < 0):
        return Plan("incomplete")
    if assessment.decision != "in_scope":
        return Plan("owner" if assessment.decision == "owner_required" else "incomplete")
    actors = {m.actor: m for m in team}
    if (len(actors) != len(team) or not {"lead", "worker"} <= actors.keys()
            or any(not m.actor or not m.model for m in team)):
        return Plan("incomplete")

    def grants(m):
        return [g for g in mandates if eligible(m, g, work, now)]

    # A worker cannot recruit a more privileged replacement. The lead has an
    # independent owner mandate, including delegation where explicitly granted.
    lead = actors["lead"]
    authority = grants(lead)
    if not authority:
        return Plan("blocked")
    candidates = []
    for name in MODES[mode]:
        m = actors.get(name)
        if not m or not grants(m):
            continue
        if name != "lead" and not any(g.delegate is True for g in authority):
            continue
        if name != "worker" and assessment.portable is not True:
            continue
        if work.skill not in m.skills or m.level < work.level or m.context < work.units:
            continue
        candidates.append((m.rate * work.units, name))
    if not candidates:
        return Plan("blocked")
    cost, name = min(candidates, key=lambda x: (x[0], MODES[mode].index(x[1])))
    return Plan("budget") if cost > budget else Plan("candidate", name, cost)


def independent(reviewer, author):
    # Synthetic provenance sets include the contributor's own identity.
    return (reviewer.actor != author.actor and reviewer.actor in reviewer.authors
            and author.actor in author.authors and not reviewer.authors & author.authors)


MODES = {"worker_only": ("worker",), "lead_can_help": ("worker", "lead"),
         "specialist_available": ("worker", "specialist", "lead")}
SKILLS = frozenset({"read", "diagnose", "compare"})
TEAM = (
    Member("worker", "basic", 1, 200, 1, SKILLS, frozenset({"worker"})),
    Member("lead", "advanced", 3, 500, 4, SKILLS, frozenset({"lead"})),
    Member("specialist", "advanced", 3, 2000, 4, SKILLS, frozenset({"specialist"})),
)
LOAD = (
    Work("one", "try-1", "read", 1, 100),
    Work("two", "try-2", "compare", 3, 300),
    Work("three", "try-3", "diagnose", 3, 800),
    Work("four", "try-4", "read", 1, 50),
    Work("five", "try-5", "read", 1, 10),
    Work("six", "try-6", "read", 1, 20),
)


ASSESSMENTS = (
    Assessment(LOAD[0], "in_scope", "not_started", True),
    Assessment(LOAD[1], "in_scope", "not_started", True),
    Assessment(LOAD[2], "in_scope", "not_started", True),
    Assessment(LOAD[3], "owner_required", "not_started", True),
    Assessment(LOAD[4], "deny", "not_started", True),
    Assessment(LOAD[5], "in_scope", "unknown", True),
)


def fixture_grants(operation, attempt):
    return tuple(Mandate(m.actor, m.model, "demo", "fixture", "analyze",
                         operation, "v1", attempt, 50, delegate=m.actor == "lead") for m in TEAM)


def compare():
    for mode in MODES:
        cost = lead_units = 0
        labels = []
        for work, assessment in zip(LOAD, ASSESSMENTS, strict=True):
            current = plan(work, TEAM, fixture_grants(work.operation, work.attempt), mode, 5000 - cost, 10, assessment)
            labels.append(current.actor or current.status)
            cost += current.cost
            if current.actor == "lead":
                lead_units += work.units
        yield mode, labels, cost, lead_units


if __name__ == "__main__":
    for row in compare():
        print(*row)
