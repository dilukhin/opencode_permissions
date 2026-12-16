"""Проверка условий сеанса владельца. Без установки и всплывающих окон."""
from dataclasses import replace
from pathlib import Path
import os
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / "yc59_windows"))
import owner_preflight as check


class OwnerPreflightTests(unittest.TestCase):
    def test_owner_session(self):
        ordinary = check.Console(1, "fixture", 123, 1, 0, 0, 1, False)
        self.assertIsNone(ordinary.refusal())
        for patch in (dict(session=0), dict(console=2), dict(elevated=True),
                      dict(state=4), dict(protocol=2), dict(flags=0), dict(authentication=0)):
            with self.subTest(patch=patch):
                self.assertIsNotNone(replace(ordinary, **patch).refusal())

    def test_no_private_fields_or_installation(self):
        report = check.facts()
        if os.name == "nt" and sys.maxsize > 2**32:
            self.assertEqual(set(report), {"result", "edition", "build", "console", "stable",
                                           "conpty_exports", "service_api_exports", "python",
                                           "process_bits", "installation_authorized"})
            self.assertFalse(report["installation_authorized"])
            self.assertTrue(report["conpty_exports"])
            self.assertTrue(report["service_api_exports"])
        elif os.name != "nt":
            self.assertEqual(report, {"result": "windows_required"})
