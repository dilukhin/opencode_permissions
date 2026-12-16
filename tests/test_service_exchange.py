"""Автономные проверки без служб, команд и сети."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / "yc59_windows"))
from service_exchange import Trial, boundary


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
