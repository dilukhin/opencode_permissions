"""Синтетические проверки, без профиля и журналов пользователя."""

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from dataclasses import replace

from tools.permission_observation import Observation, TrialKey, TrialObservation, compare, compare_trials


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


class TrialTests(unittest.TestCase):
    key = TrialKey("question-v1", "grouped", "first", ("2.4.6", "private"), (3,))

    def trial(self, count=0, *, key=None, ui=False, complete=True, verified=True, answers=3):
        trial = TrialObservation(key or self.key, ui=ui)
        if ui and count:
            trial.event("blocked", 0, 0)
        for i in range(count):
            trial.event("asked", i, 1)
            if ui:
                trial.event("shown", i, 1)
                trial.event("shown", i, 1)
            trial.event("replied", i, 1)
        if ui and count:
            trial.event("resumed", 0, 4)
        trial.form(0, 3, 5)
        trial.finish(complete=complete, verified=verified, answers_verified=answers, requests_seen=count)
        return trial

    def assert_no_gain(self, left, right, verdict="INCONCLUSIVE"):
        result = compare_trials(left, right)
        self.assertEqual(result["verdict"], verdict)
        for field in ("asked_delta", "ui_cards_delta", "ui_reduction_pct"):
            self.assertIsNone(result[field])

    def test_api_comparison_without_ui_or_identifiers(self):
        before, after = self.trial(1), self.trial()
        comparison = compare_trials(before, after)
        self.assertEqual(comparison["verdict"], "PASS")
        self.assertEqual(comparison["asked_delta"], 1)
        self.assertIsNone(comparison["ui_reduction_pct"])
        self.assertIsNone(comparison["ui_cards_delta"])
        for trial in (before, after):
            result = trial.result()
            self.assertEqual((result["forms"], result["items"], result["answers_verified"]), (1, 3, 3))
            for field in ("ui_cards", "human", "interruptions", "wait_ms"):
                self.assertIsNone(result[field])
            self.assertNotIn("private", json.dumps([result, comparison]))

    def test_unknown_pair_and_different_inputs(self):
        before = self.trial(1)
        self.assert_no_gain(before, None)
        self.assert_no_gain(None, before)
        self.assert_no_gain(before, before)
        for change in (dict(suite="v2"), dict(case="single"), dict(phase="repeat"),
                       dict(environment=("2.4.2", "private"))):
            with self.subTest(change=change):
                self.assert_no_gain(before, self.trial(key=replace(self.key, **change)))

    def test_zero_baseline_and_automatic_replies(self):
        zero, three = self.trial(ui=True), self.trial(3, ui=True)
        result = compare_trials(zero, three)
        self.assertEqual(result["ui_cards_delta"], -3)
        self.assertIsNone(result["ui_reduction_pct"])
        self.assertEqual(compare_trials(three, zero)["ui_reduction_pct"], 100)
        self.assertEqual(three.result()["interruptions"], 1)
        self.assertEqual(three.result()["wait_ms"], 4)
        self.assertEqual(sum(three.result()["human"].values()), 0)

    def test_ui_order_and_delivery(self):
        for sequence, cards, decisions in [
            ("asked shown once replied", 1, 1),
            ("asked shown shown once once replied", 1, 1),
            ("asked replied", 0, 0),
            ("asked shown replied", 1, 0),
            ("asked replied shown once", None, None),
            ("asked shown replied once", None, None),
            ("asked shown replied always", None, None),
            ("asked shown replied reject", None, None),
        ]:
            with self.subTest(sequence=sequence):
                trial = TrialObservation(self.key, ui=True)
                for ms, event in enumerate(sequence.split(), 1):
                    trial.event(event, 0, ms)
                trial.form(0, 3, 10)
                trial.finish(complete=True, verified=True, answers_verified=3, requests_seen=1)
                result = trial.result()
                pair = compare_trials(trial, self.trial(ui=True))
                self.assertEqual(pair["asked_delta"], 1)
                self.assertEqual(result["ui_cards"], cards)
                self.assertEqual(pair["ui_cards_delta"], cards)
                self.assertEqual(pair["ui_reduction_pct"], 100 if cards else None)
                if decisions is None:
                    for key in ("human", "interruptions", "wait_ms"):
                        self.assertIsNone(result[key])
                else:
                    self.assertEqual(sum(result["human"].values()), decisions)

    def test_optimization_stops_before_server_setup(self):
        entry = Path(__file__).parent / "trusted_project_v2" / "question_trial.py"
        for mode in ([], ["--controls"]):
            for flag in ([], ["-O"]):
                with self.subTest(mode=mode, flag=flag):
                    env = os.environ.copy()
                    env.pop("PYTHONOPTIMIZE", None)
                    if not flag:
                        env["PYTHONOPTIMIZE"] = "1"
                    result = subprocess.run([sys.executable, *flag, str(entry), *mode],
                                            env=env, capture_output=True, timeout=15)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b"The question fixture requires assertions", result.stderr)

    def test_incomplete_stream_and_unclosed_wait(self):
        self.assert_no_gain(self.trial(1), self.trial(complete=False))
        self.assert_no_gain(self.trial(1), TrialObservation(self.key))
        for event in ("blocked", "asked", "lost_request", "lost_form"):
            with self.subTest(event=event):
                trial = TrialObservation(self.key, ui=True)
                if event in ("blocked", "asked"):
                    trial.event(event, 0, 1)
                if event != "lost_form":
                    trial.form(0, 3, 2)
                trial.finish(complete=True, verified=True, answers_verified=3,
                             requests_seen=int(event in ("asked", "lost_request")))
                self.assert_no_gain(self.trial(1, ui=True), trial)

    def test_duplicate_event_or_gap_is_not_a_new_interaction(self):
        for kind in ("asked", "replied"):
            trial = TrialObservation(self.key)
            trial.event("asked", 0, 1)
            if kind == "replied":
                trial.event("replied", 0, 2)
            with self.assertRaises(ValueError):
                trial.event(kind, 0, 3)
        trial = TrialObservation(self.key)
        trial.form(0, 3, 1)
        for number in (0, 2):
            with self.assertRaises(ValueError):
                trial.form(number, 3, 2)

    def test_zero_requests_cannot_hide_a_wrong_result(self):
        self.assert_no_gain(self.trial(1), self.trial(verified=False), "FAIL")
        self.assert_no_gain(self.trial(1), self.trial(answers=2), "FAIL")
        self.assert_no_gain(self.trial(1, verified=False), self.trial(), "FAIL")
