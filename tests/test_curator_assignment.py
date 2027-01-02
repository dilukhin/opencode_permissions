import sys
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
try:
    from curator_assignment.trial import ASSESSMENTS, LOAD, TEAM, Plan, compare, fixture_grants, independent, plan
finally:
    sys.path.pop(0)


class Assignment(unittest.TestCase):
    def setUp(self):
        self.work = LOAD[0]
        self.grants = fixture_grants("one", "try-1")

    def decide(self, **overrides):
        args = dict(work=self.work, team=TEAM, mandates=self.grants,
                    mode="specialist_available", budget=5000, now=10)
        args.update(overrides)
        args.setdefault("assessment", replace(ASSESSMENTS[0], reviewed=args["work"]))
        return plan(**args)

    def test_fixed_comparison(self):
        tail = ["owner", "denied", "reconcile"]
        self.assertEqual(list(compare()), [
            ("worker_only", ["worker", "blocked", "blocked"] + tail, 100, 0),
            ("lead_can_help", ["worker", "lead", "blocked"] + tail, 1300, 300),
            ("specialist_available", ["worker", "specialist", "specialist"] + tail, 4500, 0),
        ])

    def test_lead_can_take_work_but_not_loan_credentials(self):
        grant = replace(self.grants[1], delegate=False)
        self.assertEqual(self.decide(mandates=(grant,)), Plan("candidate", "lead", 400))
        self.assertEqual(self.decide(mandates=(grant,), mode="worker_only"), Plan("blocked"))
        self.assertEqual(self.decide(mandates=(grant, self.grants[2])), Plan("candidate", "lead", 400))
        self.assertEqual(self.decide(mandates=(grant,), assessment=replace(ASSESSMENTS[0], portable=False)), Plan("blocked"))

    def test_recheck_at_time_of_use(self):
        self.assertEqual(self.decide(now=49).actor, "worker")
        self.assertEqual(self.decide(now=50), Plan("blocked"))
        for field in ("policy", "project", "target", "action", "operation", "attempt"):
            with self.subTest(field=field):
                self.assertEqual(self.decide(work=replace(self.work, **{field: "other"})), Plan("blocked"))
        grants = list(self.grants)
        grants[1] = replace(grants[1], active=False)
        self.assertEqual(self.decide(mandates=grants), Plan("blocked"))

    def test_equal_models_do_not_share_rights(self):
        grants = (self.grants[0], self.grants[1])
        hard = replace(self.work, level=3)
        self.assertEqual(self.decide(work=hard, mandates=grants).actor, "lead")
        self.assertEqual(self.decide(work=hard, mandates=(self.grants[2],)), Plan("blocked"))
        self.assertEqual(self.decide(work=hard, team=(TEAM[0], replace(TEAM[1], model="fallback"),
                                                     TEAM[2])), Plan("blocked"))
        self.assertEqual(self.decide(work=hard, team=(*TEAM, TEAM[0])), Plan("incomplete"))

    def test_first_filter_then_cost(self):
        work = replace(self.work, level=3)
        self.assertEqual(self.decide(work=work, budget=399), Plan("budget"))
        self.assertEqual(self.decide(work=work, budget=400), Plan("candidate", "specialist", 400))
        team = (TEAM[0], TEAM[1], replace(TEAM[2], rate=6))
        self.assertEqual(self.decide(work=work, team=team), Plan("candidate", "lead", 400))
        self.assertEqual(self.decide(work=replace(work, units=2001)), Plan("blocked"))

    def test_no_candidates_after_uncertainty_or_prohibition(self):
        for prior in ("running", "lost", "unknown", "succeeded", "stopped_unverified"):
            self.assertEqual(self.decide(assessment=replace(ASSESSMENTS[0], prior=prior)), Plan("reconcile"))
        self.assertEqual(self.decide(assessment=replace(ASSESSMENTS[0], decision="deny", prior="lost")), Plan("denied"))
        for decision in ("owner_required", "unknown", "allow_always"):
            self.assertFalse(self.decide(assessment=replace(ASSESSMENTS[0], decision=decision)).actor)
        for units in (-1, 0, True):
            self.assertEqual(self.decide(work=replace(self.work, units=units)), Plan("incomplete"))

    def test_independence_uses_provenance(self):
        self.assertTrue(independent(TEAM[2], TEAM[1]))
        self.assertFalse(independent(TEAM[1], TEAM[1]))
        for history in (frozenset(), frozenset({"lead", "specialist"})):
            self.assertFalse(independent(replace(TEAM[2], authors=history), TEAM[1]))

    def test_assessment_is_required_and_bound_to_work(self):
        for other in (None, ASSESSMENTS[1], replace(ASSESSMENTS[0], portable=1)):
            self.assertEqual(self.decide(assessment=other), Plan("incomplete"))
        for key in ("operation", "attempt", "target", "skill", "policy", "level", "units"):
            altered = replace(self.work, **{key: 2 if key in ("level", "units") else "other"})
            self.assertEqual(self.decide(work=altered, assessment=ASSESSMENTS[0]), Plan("incomplete"))
        with self.assertRaises(TypeError):
            replace(self.work, decision="in_scope")
