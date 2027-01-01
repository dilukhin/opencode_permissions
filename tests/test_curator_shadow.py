"""OP95 offline checks. The disposable server is exercised only by its Windows workflow."""
import ast
from dataclasses import replace
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent / "curator_shadow"
sys.path.insert(0, str(ROOT))
try:
    from observer import Binding, Event, Key, replay
    from verify import audit, synthetic, verify_live
finally:
    sys.path.pop(0)


class ShadowTest(unittest.TestCase):
    def test_closed_corpus(self):
        result = synthetic()
        self.assertEqual(result["groups"], 20)
        self.assertEqual(result["injected"], 2)
        self.assertEqual(result["extra_escalations"] + result["missed_escalations"], 0)

    def test_observer_has_no_transport_or_oracle(self):
        tree = ast.parse((ROOT / "observer.py").read_text(encoding="utf-8"))
        self.assertEqual([node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)],
                         ["dataclasses"])
        self.assertFalse(any(isinstance(node, ast.Import) for node in ast.walk(tree)))

    def test_missing_and_false_success(self):
        with self.assertRaises(AssertionError):
            audit((Event("open"),), 2, {}, 12)
        with self.assertRaises(AssertionError):
            audit((Event("result", value="model_claim"),), 1,
                  {"outcomes": {Key(): "verified"}}, 18)

    def test_no_inheritance_after_rebinding(self):
        start = Event("open", binding=Binding(action="directory", goal="backup", target="archive"))
        for attr in ("job", "operation", "attempt", "route", "actor", "policy", "part", "message"):
            new = replace(start.binding, **{attr: "another" if attr == "actor" else 9})
            state = replay((start, replace(start, name="tick"), replace(start, binding=new),
                            replace(start, name="tick")), True)
            self.assertEqual(state.conflicts, {start.key})
            self.assertFalse(state.delivered or state.signals or state.pending)

    def test_minimum_fields(self):
        for item in ("part", "message", "operation", "attempt", "job", "policy", "route", "target"):
            e = Event("open", binding=Binding(action="directory", **{item: 0}))
            state = replay([e], True)
            self.assertEqual(state.unknown, {e.key})
            self.assertFalse(state.reviews)

    def test_split_identity(self):
        a = Event("open")
        for field in ("project", "server", "generation", "session", "kind", "request"):
            b = replace(a, key=replace(a.key, **{field: "form" if field == "kind" else 2}))
            state = replay([a, b, replace(a, name="closed")], True)
            self.assertEqual(set(state.pending), {b.key})

    def test_live_oracle_does_not_accept_missing_or_swapped_input(self):
        q = [("open", "permission", 0), ("closed", "permission", 0),
             ("open", "form", 1), ("closed", "form", 1), ("done", "task", 2)]
        traces = ([("read", [("done", "task", 0)])] * 2 + [("question", q)] * 2
                  + [("deny", [("deny", "task", 0)])] * 2) * 2
        traces = [(tool, [row + (i+1, 0, 0) if tool == "deny" else row + (i+1, 5, 6)
                          for row in rows]) for i, (tool, rows) in enumerate(traces)]
        counts = [len(rows) for _, rows in traces]
        self.assertEqual(verify_live(traces, counts), 8)
        q = traces[2][1]
        for faulty in [q[:-1], list(reversed(q)), q[:1] + [("closed", "permission", 1, 3, 5, 6)] + q[2:], q[:1]+[q[1][:-1]+(99,)]+q[2:]]:
            with self.assertRaises(AssertionError):
                verify_live(traces[:2] + [("question", faulty)] + traces[3:], counts)
