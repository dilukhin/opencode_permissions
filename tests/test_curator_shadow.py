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
        self.assertEqual(result["injected"], 8)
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
            audit((Event("result", value="model_claim", sequence=1),), 1,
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
        traces = [((i//6, tool, ("first", "repeat")[i % 2]),
                   [(seq, *row, i+1, 0, 0) if tool == "deny" else (seq, *row, i+1, 5, 6)
                    for seq, row in enumerate(rows, 1)]) for i, (tool, rows) in enumerate(traces)]
        counts = [len(rows) for _, rows in traces]
        self.assertEqual(verify_live(traces, counts), 8)
        pair, q = traces[2]
        for index in (0, 3, 4, 5, 6):
            row = list(q[1])
            row[index] = float(row[index])
            with self.assertRaisesRegex(AssertionError, "invalid numeric alias"):
                verify_live(traces[:2] + [(pair, [q[0], tuple(row), *q[2:]])] + traces[3:], counts)
        for index in (1, 3):
            row = list(q[index])
            row[3] = bool(row[3])
            faulty = q[:index] + [tuple(row)] + q[index+1:]
            with self.assertRaisesRegex(AssertionError, "invalid numeric alias"):
                verify_live(traces[:2] + [(pair, faulty)] + traces[3:], counts)
        with self.assertRaisesRegex(AssertionError, "delivery sequence"):
            audit((Event("closed", sequence=True),), 1, {"closed": {Key()}}, 1)
        with self.assertRaisesRegex(AssertionError, "substituted session"):
            verify_live(traces[:2] + [traces[3], traces[2]] + traces[4:], counts)
        for faulty in [q[:-1], list(reversed(q)), q[:1]+[(2, "closed", "permission", 1, 3, 5, 6)]+q[2:],
                       q[:1]+[q[1][:-1]+(99,)]+q[2:], [(4, *q[0][1:])]+q[1:]]:
            with self.assertRaises(AssertionError):
                verify_live(traces[:2] + [(pair, faulty)] + traces[3:], counts)

    def test_disconnect_before_open_and_discard_late_advice(self):
        e = Event("open", binding=Binding(action="directory", goal="backup", target="archive"))
        for reason in ("verified", "model_claim"):
            state = replay([e, replace(e, name="result", value=reason), replace(e, name="tick")], True)
            self.assertFalse(state.signals or state.pending or state.delivered)
            self.assertEqual(bool(state.outcomes), reason == "verified")
        state = replay([replace(e, name="disconnect"), e, replace(e, name="tick")], True)
        self.assertFalse(state.signals or state.pending or state.delivered)

    def test_result_cannot_replace_missing_binding_or_recovery(self):
        for shadow in (False, True):
            start = Event("open")
            ok = replace(start, name="result", value="verified")
            lost = replace(start, name="disconnect")
            for bad in (Binding(message=0), Binding(part=0), Binding(scoped=False),
                        Binding(complete=False), Binding(job=0)):
                unbound = replace(ok, binding=bad)
                for events in ((unbound,), (replace(start, binding=bad), unbound)):
                    state = replay(events, shadow)
                    self.assertEqual(state.unknown, {start.key})
                    self.assertFalse(state.outcomes)
            for events in ((start, lost, ok), (start, lost, Event("closed"), ok),
                           (replace(ok, value="model_claim"), ok)):
                state = replay(events, shadow)
                self.assertEqual(state.unknown, {start.key})
                self.assertFalse(state.outcomes)
            recovered = replace(ok, name="recovered")
            state = replay((start, lost, ok, recovered, ok), shadow)
            self.assertEqual(state.recovered, {start.key})
            self.assertFalse(state.outcomes or state.unknown)

    def test_timeout_does_not_invalidate_independent_result(self):
        e = Event("open", binding=Binding(action="directory"))
        state = replay((e, replace(e, name="tick", elapsed_ms=2000),
                        replace(e, name="result", value="verified")), True)
        self.assertEqual(state.outcomes, {e.key: "verified"})
        self.assertFalse(state.unknown or state.delivered)

    def test_permission_closure_is_not_operation_completion(self):
        start = Event("open", binding=Binding(action="shell", expected_hash="a"*64))
        closed = replace(start, name="closed")
        result = replace(start, name="result", steps=("file", "hash", "version"), digest="a"*64)
        recovery = replace(start, name="recovered", value="verified")
        for shadow in (False, True):
            for reason in ("disconnect", "save_failed"):
                gap = replace(start, name=reason)
                for middle in ((gap, closed), (closed, gap)):
                    events = (start, *middle, result)
                    state = replay(events, shadow)
                    self.assertFalse(state.outcomes or state.signals or state.delivered)
                    self.assertEqual(state.unknown, {start.key})
                    state = replay((*events, recovery, result), shadow)
                    self.assertFalse(state.outcomes or state.unknown or state.suspended)
                    self.assertEqual(state.recovered, {start.key})
                state = replay((start, closed, result, gap, result), shadow)
                self.assertEqual(state.outcomes, {start.key: "verified"})
                self.assertFalse(state.unknown or state.suspended)

    def test_withdrawal_after_recovery(self):
        for reason in ("revoked", "expired", "recipient_changed"):
            events = (Event("open"), Event("disconnect"), Event("recovered", value="verified"),
                      Event(reason), Event("result", value="verified"))
            state = replay(events, True)
            self.assertFalse(state.outcomes or state.recovered or state.delivered)

    def test_refusal_is_specific_to_the_permission_and_recovery_path(self):
        start = Event("open")
        other = replace(start, key=Key(request=2), binding=Binding(part=2))
        refusal = Event("refusal_confirmed")
        prefix = (start, other, Event("closed"), Event("closed", key=other.key, binding=other.binding))
        for mode in (False, True):
            self.assertFalse(replay(prefix, mode).outcomes)
            for events in ((refusal, refusal), (Event("disconnect"), refusal, Event("refusal_recovered"))):
                state = replay((*prefix, *events), mode)
                self.assertEqual(state.outcomes, {start.key: "refused"})
                self.assertFalse(state.unknown or state.recovered or state.signals or state.delivered)
            for events in ((refusal,), (start, Event("refusal_recovered")), (start, Event("revoked"), refusal),
                           (start, Event("disconnect"), refusal), (start, refusal, Event("recipient_changed")),
                           (start, replace(refusal, binding=Binding(attempt=2))),
                           (Event("open", key=Key(kind="form")), replace(refusal, key=Key(kind="form")))):
                self.assertFalse(replay(events, mode).outcomes)

    def test_refusal_cannot_be_both_success_and_failure(self):
        success = Event("result", value="verified")
        refusal = Event("refusal_confirmed")
        for events in ((refusal, success), (success, refusal)):
            state = replay((Event("open"), *events, success), True)
            self.assertFalse(state.outcomes or state.recovered)
            self.assertEqual(state.conflicts, {Key()})

    def test_boolean_and_float_do_not_match_aliases(self):
        start = Event("open")
        for value in (True, 1.0):
            for forged in (Event("refusal_confirmed", key=Key(request=value)),
                           Event("refusal_confirmed", binding=Binding(attempt=value)),
                           Event("refusal_confirmed", binding=Binding(audience=value))):
                state = replay((start, forged), True)
                self.assertFalse(state.outcomes)
                self.assertEqual(state.signals, {start.key})

    def test_conflicting_recovery_records(self):
        success = Event("recovered", value="verified")
        refusal = Event("refusal_recovered")
        for events in ((success, refusal), (refusal, success)):
            state = replay((Event("open"), Event("disconnect"), *events), True)
            self.assertFalse(state.outcomes or state.recovered)
            self.assertEqual(state.conflicts, {Key()})

    def test_resource_aliases_are_also_typed(self):
        start = Event("open", binding=Binding(resources=(1,)))
        for resources in ((True,), (1.0,), [1], (-1,)):
            forged = Event("refusal_confirmed", binding=Binding(resources=resources))
            state = replay((start, forged), True)
            self.assertFalse(state.outcomes or state.conflicts)
            self.assertEqual(state.signals, {start.key})
