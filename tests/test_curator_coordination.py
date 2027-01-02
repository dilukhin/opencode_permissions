import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
try:
    from curator_assignment.coordination import MODES, analyze, comparison
finally:
    sys.path.pop(0)


class Coordination(unittest.TestCase):
    def test_equal_answers_and_exact_cost_of_messages(self):
        normal = [row for row in comparison() if row[1] == "normal"]
        self.assertEqual(normal, [
            ("worker_only", "normal", "verified", 384, 606, 353, 959, 405),
            ("lead_can_help", "normal", "verified", 1440, 452, 192, 644, 644),
            ("specialist_available", "normal", "verified", 1440, 458, 198, 656, 224),
        ])
        for mode in MODES:
            for compact in (True, False):
                r = analyze(mode, compact=compact)
                self.assertEqual(r.answer, ("docs", "probe", "windows"))
                self.assertEqual(r.accepted, 2 if mode == "worker_only" else 1)
                self.assertEqual(r.duplicates, 0)
                if not compact or mode == "lead_can_help":
                    self.assertEqual(r.lead_bytes, r.work_bytes + r.reply_bytes)
                else:
                    self.assertLess(r.lead_bytes, r.work_bytes)

    def test_repeated_delivery_is_not_a_retry(self):
        for mode in MODES:
            for compact in (True, False):
                run = analyze(mode, compact=compact)
                dup = analyze(mode, compact=compact, fault="duplicate")
                self.assertEqual(dup.duplicates, run.accepted)
                self.assertEqual(dup.reply_bytes, 2 * run.reply_bytes)
                self.assertEqual((dup.answer, dup.cost, dup.work_bytes, dup.lead_bytes),
                                 (run.answer, run.cost, run.work_bytes, run.lead_bytes))
                retry = analyze(mode, compact=compact, fault="omit")
                self.assertEqual(retry.answer, run.answer)
                self.assertEqual((retry.cost, retry.work_bytes), (2 * run.cost, 2 * run.work_bytes))
                self.assertGreater(retry.lead_bytes, run.lead_bytes)

    def test_partial_runs_never_publish_the_full_answer(self):
        for mode in MODES:
            total = analyze(mode).cost
            first = 192 if mode == "worker_only" else 1440
            lost = analyze(mode, fault="lost")
            self.assertEqual((lost.status, lost.cost, lost.reply_bytes, lost.answer), ("reconcile", first, 0, None))
            for fault in ("stale", "foreign", "alter"):
                bad = analyze(mode, fault=fault)
                self.assertEqual((bad.status, bad.cost, bad.answer), ("conflict", first, None))
                self.assertEqual(bad.duplicates, 0)
            for limit in (0, total - 1):
                partial = analyze(mode, budget=limit)
                self.assertEqual((partial.status, partial.answer), ("budget", None))
                self.assertLessEqual(partial.cost, limit)
            short = analyze(mode, fault="omit", budget=2 * total - 1)
            self.assertEqual((short.status, short.answer), ("budget", None))
            self.assertLess(short.cost, 2 * total)

    def test_conflict_cannot_unsend_a_previous_summary(self):
        for mode in MODES:
            first = analyze(mode, fault="first_alter")
            late = analyze(mode, fault="alter")
            self.assertEqual((first.status, late.status), ("conflict", "conflict"))
            self.assertEqual((first.answer, late.answer), (None, None))
            self.assertEqual((first.accepted, late.accepted), (0, 1))
            self.assertEqual(first.cost, late.cost)
            self.assertLess(first.lead_bytes, late.lead_bytes)
            self.assertLess(first.reply_bytes, late.reply_bytes)
        self.assertEqual(analyze("specialist_available", fault="first_alter").lead_bytes, 157)
        self.assertEqual(analyze("specialist_available", fault="alter").lead_bytes, 224)
