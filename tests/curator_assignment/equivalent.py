"""Fixed, pure comparison benchmark. No live jobs, models or credentials."""
from dataclasses import dataclass, replace

from .trial import Assessment, MODES, TEAM, Member, Work, fixture_grants, independent, plan

# Job name, previous outcome, current outcome. Rows are independent.
ROWS = (
    ("windows", "pass", "fail"), ("linux", "pass", "pass"),
    ("android", "fail", "pass"), ("help", "pass", "skip"),
    ("config", "fail", "fail"), ("cli", "skip", "fail"),
    ("docs", "pass", "fail"), ("links", "fail", "skip"),
    ("forms", "pass", "pass"), ("stage0", "fail", "fail"),
    ("probe", "pass", "fail"), ("runtime", "skip", "pass"),
)
# Hand-labelled independently of both the worker and the partitioning.
EXPECTED = ("docs", "probe", "windows")
REVIEWER = Member("check", "fixture", 3, 500, 1, frozenset({"compare"}), frozenset({"check"}))


@dataclass(frozen=True)
class Charge:
    actor: str
    attempt: str
    inputs: int
    outputs: int
    rate: int
    retry: bool

    @property
    def cost(self):
        return (self.inputs + self.outputs) * self.rate


@dataclass(frozen=True)
class Report:
    status: str
    charges: tuple
    answer: tuple | None = None

    @property
    def cost(self):
        return sum(c.cost for c in self.charges)

    @property
    def lead_units(self):
        return sum(c.inputs + c.outputs for c in self.charges if c.actor == "lead")


def measure(mode, *, budget=4000, fault=None, reviewer=REVIEWER):
    """Compare whole vs partitioned analysis of the same immutable status table."""
    if mode not in MODES or fault not in (None, "omit", "lost", "always_omit", "revoke", "switch"):
        raise ValueError("unknown fixture")
    if type(budget) is not int or budget < 0:
        raise ValueError("invalid budget")
    charges = []
    width = 6 if mode == "worker_only" else len(ROWS)
    # Retry only a known, completed, incorrect pure comparison, once.
    for run in (1, 2):
        found = []
        for start in range(0, len(ROWS), width):
            batch = ROWS[start:start + width]
            inputs = 20 + 24 * len(batch)
            outputs = 4 + 4 * len(batch)  # fixed-length reply, one slot per job
            attempt = f"pass-{run}-row-{start}"
            work = Work(f"regressions-{start}-{width}", attempt, "compare", 1, inputs + outputs)
            facts = Assessment(work, "in_scope", "not_started", True)
            grants = fixture_grants(work.operation, attempt)
            remaining = budget - sum(c.cost for c in charges)
            selection = plan(work, TEAM, grants, mode, remaining, 1, facts)
            if selection.status != "candidate":
                return Report(selection.status, tuple(charges))
            actor = next(m for m in TEAM if m.actor == selection.actor)
            if not independent(reviewer, actor):
                return Report("conflict", tuple(charges))
            # The harness owns the second snapshot. A different eligible actor
            # cannot silently inherit a previous selection.
            current = tuple(replace(g, active=False) if fault == "revoke" and g.actor == actor.actor
                            else g for g in grants)
            team = tuple(replace(m, model="other") if fault == "switch" and m == actor
                         else m for m in TEAM)
            latest = plan(work, team, current, mode, remaining, 2, facts)
            if latest != selection or actor not in team:
                return Report("changed", tuple(charges))
            charges.append(Charge(actor.actor, attempt, inputs, outputs, actor.rate, run > 1))
            partial = [name for name, old, new in batch if old == "pass" and new == "fail"]
            if fault == "lost":
                return Report("reconcile", tuple(charges))
            if fault == "always_omit" or (fault == "omit" and run == 1):
                partial = [name for name in partial if name != "windows"]
            found.extend(partial)
        answer = tuple(sorted(found))
        if answer == EXPECTED:
            return Report("verified", tuple(charges), answer)
    return Report("mismatch", tuple(charges))
