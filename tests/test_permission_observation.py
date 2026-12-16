"""Синтетические проверки, без профиля и журналов пользователя."""

import json
import unittest

from tools.permission_observation import Observation, compare


class ObservationTests(unittest.TestCase):
    def test_api_is_not_ui(self):
        counter = Observation()
        counter.event("asked", 0, 0)
        counter.event("replied", 0, 2)
        result = counter.summary(complete=True)
        for key in ("human", "interruptions", "wait_ms", "ui_cards"):
            self.assertIsNone(result[key])

    def test_one_click_and_automatic_reply(self):
        counter = Observation(ui=True)
        for i in range(2):
            counter.event("asked", i, 0)
        counter.event("blocked", 0, 10)
        counter.event("shown", 0, 12)
        counter.event("shown", 0, 13)
        counter.event("always", 0, 20)
        for i in range(2):
            counter.event("replied", i, 21)
        counter.event("resumed", 0, 22)
        self.assertEqual(counter.summary(complete=True), dict(
            asked=2, replied=2, ui_cards=1, interruptions=1, wait_ms=12,
            human={"once": 0, "always": 1, "reject": 0}))

    def test_three_cards_one_pause(self):
        counter = Observation(ui=True)
        counter.event("blocked", 0, 0)
        for i, decision in enumerate(("once", "always", "reject")):
            for kind in ("asked", "shown", decision, "replied"):
                counter.event(kind, i, 1)
        counter.event("resumed", 0, 25)
        result = counter.summary(complete=True)
        self.assertEqual((result["ui_cards"], result["interruptions"]), (3, 1))
        self.assertEqual(sum(result["human"].values()), 3)

    def test_incomplete(self):
        counter = Observation(ui=True)
        self.assertIsNone(counter.summary()["interruptions"])
        counter.event("asked", 1, 0)
        self.assertIsNone(counter.summary(complete=True)["human"])
        counter.event("blocked", 1, 0)
        counter.event("replied", 1, 1)
        self.assertIsNone(counter.summary(complete=True)["wait_ms"])

    def test_invalid_input(self):
        counter = Observation(ui=True)
        for args in [("asked", True, 0), ("unknown", 1, 3), ("resumed", 0, 5),
                     ("asked", "private", 0), ("always", 1, 1), ("asked", 1, -2)]:
            with self.assertRaises(ValueError):
                counter.event(*args)

    def test_no_offsetting_regression_or_payload(self):
        summary = compare({"private": "allow", 2: "deny", 3: "ask", 4: "allow"},
                          {"private": "ask", 2: "ask", 3: "allow", 4: "deny"})
        self.assertNotIn("private", json.dumps(summary))
        for key in ("extra_asks", "lost_denials", "review_new_allows", "new_denials"):
            self.assertEqual(summary[key], 1)
        for left, right in [({}, {}), ({1: "ask"}, {2: "ask"}), ({1: "?"}, {1: "ask"})]:
            with self.assertRaises(ValueError):
                compare(left, right)
