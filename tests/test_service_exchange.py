"""Автономные проверки без служб, команд и сети."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / "yc59_windows"))
from dataclasses import replace
from unittest.mock import patch
from service_exchange import Trial, boundary, owner_choice
from owner_preflight import Console


class ExchangeTests(unittest.TestCase):
    def setUp(self):
        self.owner = boundary.Principal("S-1-5-21-1", 2)
        self.agent = boundary.Principal("S-1-5-80-2", 0)
        self.t = 0
        self.alive = True
        self.x = Trial(self.owner, self.agent, 11, 12, lambda: self.alive, clock=lambda: self.t)

    def offer(self):
        self.assertEqual(self.x.exchange("agent", self.agent, 11, b"propose"), b"pending")
        return dict(self.x.bound, action="decide", decision="approve")

    def send(self, data):
        return self.x.exchange("decision", self.owner, 12, json.dumps(data).encode())

    def test_only_exact_actors(self):
        for who, pid in [(self.owner, 11), (self.agent, 10), (boundary.Principal(self.agent.sid, 1), 11)]:
            self.assertEqual(self.x.exchange("agent", who, pid, b"propose"), b"refused")
        self.assertFalse(self.x.book.entries)
        data = self.offer()
        for channel, who, pid in [("agent", self.agent, 11), ("decision", self.agent, 12),
                                  ("decision", self.owner, 10)]:
            self.assertEqual(self.x.exchange(channel, who, pid, json.dumps(data).encode()), b"refused")
        for extra in (dict(command="x"), dict(operation_sha256="changed"), dict(request_id="other")):
            self.assertEqual(self.send({**data, **extra}), b"refused")
        self.assertEqual(self.x.consumed, 0)

    def test_reply_loss_and_replay(self):
        data = self.offer()
        self.send(data)
        self.assertEqual(self.send(data), b"refused")
        self.assertEqual(self.x.exchange("agent", self.agent, 11, b"status"), b"consumed")
        self.assertEqual(self.x.exchange("agent", self.agent, 11, b"propose"), b"refused")
        self.assertEqual(self.x.consumed, 1)

    def test_expired(self):
        data = self.offer()
        self.t = 10
        self.assertEqual(self.send(data), b"refused")
        self.assertEqual(self.x.consumed, 0)

    def test_closed_on_service_change(self):
        data = self.offer()
        self.alive = False
        self.assertEqual(self.send(data), b"closed")
        self.alive = True
        self.assertEqual(self.send(data), b"refused")
        self.assertEqual(self.x.consumed, 0)

    def test_reject_is_final(self):
        data = self.offer()
        self.assertEqual(self.send({**data, "decision": "reject"}), b"rejected")
        self.assertEqual(self.send(data), b"refused")
        self.assertEqual(self.x.consumed, 0)


class StatusTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from unittest.mock import Mock, patch
        import relay_neighbor
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.owner = boundary.Principal("S-1-5-21-1", 2)
        self.agent = boundary.Principal("S-1-5-80-2", 0)
        self.child = Mock(pid=55)
        self.child.poll.return_value = None
        self.path = Path(tmp.name) / "fixture.json"
        data = {"pid": 55, "auth_token": "private-fixture", "daemon_port": 50123}
        self.path.write_text(json.dumps(data))
        self.relay = relay_neighbor.FixtureStatus(self.path, self.child, data)
        patcher = patch.object(relay_neighbor, "request", return_value={
            "ok": True, "name": "ci-session", "daemon_status": "active", "sudo_enabled": False,
            "private": "do-not-release"})
        self.call = patcher.start()
        self.addCleanup(patcher.stop)
        self.clock = 0
        self.trial = Trial(self.owner, self.agent, 11, 12, lambda: True, relay=self.relay, clock=lambda: self.clock)
        self.console = Console(2, "private-owner", 33, 2, 0, 0, 1, False)
        self.assertEqual(self.agent_call(b"propose"), b"pending")

    def agent_call(self, data):
        return self.trial.exchange("agent", self.agent, 11, data)

    def review(self, answer=6, snapshots=None, callback=None):
        with patch.object(owner_choice, "snapshot",
                          side_effect=snapshots or [self.console, self.console]), \
                patch.object(owner_choice, "prompt", return_value=answer, side_effect=callback) as box:
            result = owner_choice.review(self.trial)
        return result, box

    def decide(self, decision="approve", **updates):
        data = dict(self.trial.bound, action="decide", decision=decision)
        data.update(updates)
        return self.trial.exchange("decision", self.owner, 12, json.dumps(data).encode())

    def test_exact_status_once(self):
        self.assertIsNotNone(self.review()[0])
        op = self.trial.canonical("fixture_status")
        for value in (b"private-fixture", b"50123", b"fixture.json"):
            self.assertNotIn(value, op)
        for word in (b"approve", b"exec", b"consume", b"stop", b"status other", b"seen-active"):
            self.assertEqual(self.agent_call(word), b"refused")
        self.assertEqual(self.decide(port=50123), b"refused")
        self.assertEqual(self.agent_call(b"status"), b"pending")
        self.call.assert_not_called()
        self.assertEqual(self.decide(), b"consumed")
        self.assertEqual(self.decide(), b"refused")
        self.assertEqual(self.agent_call(b"seen-active"), b"refused")
        for _ in range(3):
            self.assertEqual(self.agent_call(b"status"), b"active")
        self.assertEqual(self.agent_call(b"seen-rejected"), b"refused")
        self.assertEqual(self.agent_call(b"seen-active"), b"noted")
        self.assertEqual(self.agent_call(b"seen-active"), b"refused")
        self.assertFalse(self.relay.read_once())
        self.call.assert_called_once_with(50123, "status", "private-fixture")

    def test_no_read_on_rejection(self):
        self.assertIsNotNone(self.review(7)[0])
        self.assertEqual(self.decide(), b"refused")
        self.assertEqual(self.decide("reject"), b"rejected")
        self.assertEqual(self.decide(), b"refused")
        self.assertEqual(self.agent_call(b"status"), b"rejected")
        self.call.assert_not_called()

    def test_target_changed(self):
        self.assertIsNotNone(self.review()[0])
        self.relay.target = "other"
        self.assertEqual(self.decide(), b"refused")
        self.call.assert_not_called()

    def test_session_replaced(self):
        self.assertIsNotNone(self.review()[0])
        temp = self.path.with_suffix(".tmp")
        temp.write_bytes(self.path.read_bytes())
        temp.replace(self.path)
        self.assertEqual(self.decide(), b"refused")
        self.call.assert_not_called()

    def test_process_exited(self):
        self.assertIsNotNone(self.review()[0])
        self.child.poll.return_value = 0
        self.assertEqual(self.decide(), b"refused")
        self.call.assert_not_called()

    def test_failure_after_consume_never_retries(self):
        self.assertIsNotNone(self.review()[0])
        self.call.side_effect = TimeoutError("do-not-release")
        self.assertEqual(self.decide(), b"consumed")
        self.assertEqual(self.agent_call(b"status"), b"unknown")
        self.assertEqual(self.decide(), b"refused")
        self.assertEqual(self.agent_call(b"propose"), b"refused")
        self.call.assert_called_once()

    def test_unexpected_reply(self):
        self.assertIsNotNone(self.review()[0])
        self.call.return_value["name"] = "other"
        self.assertEqual(self.decide(), b"consumed")
        self.assertEqual(self.agent_call(b"status"), b"unknown")

    def test_changed_during_call(self):
        self.assertIsNotNone(self.review()[0])
        def replace(*args):
            self.path.write_bytes(b"{}")
            return {"ok": True, "daemon_status": "active", "name": "ci-session", "sudo_enabled": False}
        self.call.side_effect = replace
        self.assertEqual(self.decide(), b"consumed")
        self.assertEqual(self.agent_call(b"status"), b"unknown")
        self.call.assert_called_once()

    def test_concurrent_answers(self):
        self.assertIsNotNone(self.review()[0])
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=4) as executor:
            outcomes = list(executor.map(lambda _: self.decide(), range(8)))
        self.assertEqual(outcomes.count(b"consumed"), 1)
        self.assertEqual(outcomes.count(b"refused"), 7)
        self.call.assert_called_once()

    def test_cannot_send_direct_approval_or_repeat_dialog(self):
        self.assertEqual(self.decide(), b"refused")
        request, box = self.review()
        self.assertEqual(request["decision"], "approve")
        box.assert_called_once()
        message = box.call_args.args[0]
        self.assertIn(self.relay.target, message)
        for word in ("private-fixture", "50123", "private-owner", "fixture.json"):
            self.assertNotIn(word, message)
        result, again = self.review()
        again.assert_not_called()
        self.assertIsNone(result)
        self.assertEqual(self.decide(), b"consumed")
        self.call.assert_called_once()

    def test_noninteractive_or_elevated(self):
        for changes in (dict(elevated=True), dict(flags=0), dict(protocol=2), dict(session=3, console=3)):
            self.trial = Trial(self.owner, self.agent, 11, 12, lambda: True, relay=self.relay)
            self.agent_call(b"propose")
            result, box = self.review(snapshots=[replace(self.console, **changes)])
            box.assert_not_called()
            self.assertIsNone(result)
            self.assertEqual(self.decide(), b"refused")
        self.call.assert_not_called()

    def test_session_change_invalidates_answer(self):
        result, _ = self.review(snapshots=[self.console, replace(self.console, authentication=35)])
        self.assertIsNone(result)
        self.assertEqual(self.decide(), b"refused")
        self.call.assert_not_called()

    def test_cancel_error_and_unknown_never_approve(self):
        for answer in (2, 0, True, 6.0, 9, OSError()):
            self.trial = Trial(self.owner, self.agent, 11, 12, lambda: True, relay=self.relay)
            self.agent_call(b"propose")
            result, _ = self.review(answer, callback=answer if isinstance(answer, OSError) else None)
            self.assertIsNone(result)
            self.assertEqual(self.decide(), b"refused")
            self.assertIsNone(self.review()[0])
        self.call.assert_not_called()

    def test_expired_in_dialog(self):
        def late(_):
            self.clock = 60
            return 6
        self.assertIsNone(self.review(callback=late)[0])
        self.assertEqual(self.decide(), b"refused")
        self.call.assert_not_called()

    def test_target_replaced_in_dialog(self):
        def replace_file(_):
            self.path.write_bytes(b"{}")
            return 6
        self.assertIsNone(self.review(callback=replace_file)[0])
        self.assertEqual(self.decide(), b"refused")
        self.call.assert_not_called()
