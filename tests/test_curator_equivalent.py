import sys
import unittest
from unittest.mock import patch
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
try:
    from curator_assignment.equivalent import MODES, REVIEWER, fixture_grants, measure
finally:
    sys.path.pop(0)


class SameResult(unittest.TestCase):
    def test_equal_output_separate_costs(self):
        for mode, actor, inputs, outputs, cost, lead in (
            ("worker_only", "worker", 328, 56, 384, 0),
            ("lead_can_help", "lead", 308, 52, 1440, 360),
            ("specialist_available", "specialist", 308, 52, 1440, 0),
        ):
            with self.subTest(mode=mode):
                r = measure(mode)
                self.assertEqual((r.status, r.answer), ("verified", ("docs", "probe", "windows")))
                self.assertEqual({c.actor for c in r.charges}, {actor})
                self.assertEqual(sum(c.inputs for c in r.charges), inputs)
                self.assertEqual(sum(c.outputs for c in r.charges), outputs)
                self.assertEqual((r.cost, r.lead_units), (cost, lead))
                self.assertEqual(measure(mode, budget=cost), r)
                self.assertTrue(all(not c.retry for c in r.charges))
                other = measure(mode, fault="omit")
                self.assertEqual(other.answer, r.answer)
                self.assertEqual(other.cost, cost * 2)
                self.assertEqual(sum(c.cost for c in other.charges if c.retry), cost)
                self.assertEqual(len({c.attempt for c in other.charges}), len(other.charges))

    def test_budget_is_cumulative_even_after_wrong_result(self):
        for mode in MODES:
            cost = measure(mode).cost
            for limit, fault in ((cost - 1, None), (cost * 2 - 1, "omit")):
                r = measure(mode, budget=limit, fault=fault)
                self.assertEqual(r.status, "budget")
                self.assertIsNone(r.answer)
                self.assertLessEqual(r.cost, limit)
        self.assertEqual(measure("worker_only", budget=383).cost, 192)
        for limit in (True, 1.0, -1):
            with self.assertRaises(ValueError):
                measure("lead_can_help", budget=limit)

    def test_no_blind_retry_and_no_unverified_result(self):
        for mode in MODES:
            r = measure(mode, fault="lost")
            self.assertEqual((r.status, r.answer, len(r.charges)), ("reconcile", None, 1))
            self.assertEqual(r.cost, measure(mode).charges[0].cost)
            failed = measure(mode, fault="always_omit")
            self.assertEqual((failed.status, failed.answer), ("mismatch", None))
            self.assertEqual(failed.cost, 2 * measure(mode).cost)

    def test_recheck_before_comparison(self):
        for mode in MODES:
            for fault in ("revoke", "switch"):
                r = measure(mode, fault=fault)
                self.assertEqual((r.status, r.answer, r.charges), ("changed", None, ()))
            for authors in (frozenset(), frozenset({"check", "worker", "lead", "specialist"})):
                r = measure(mode, reviewer=replace(REVIEWER, authors=authors))
                self.assertEqual((r.status, r.answer, r.charges), ("conflict", None, ()))

    def test_assignment_does_not_transfer_to_another_authorized_model(self):
        def both(operation, attempt):
            grants = fixture_grants(operation, attempt)
            return grants + tuple(replace(g, model="other") for g in grants)

        with patch("curator_assignment.equivalent.fixture_grants", both):
            for mode in MODES:
                self.assertEqual(measure(mode).status, "verified")
                r = measure(mode, fault="switch")
                self.assertEqual((r.status, r.answer, r.charges), ("changed", None, ()))
