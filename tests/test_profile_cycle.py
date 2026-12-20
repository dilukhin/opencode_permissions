"""Проверка поставляемых файлов, кодов завершения и отказов без изменения Windows."""
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest

BUILD = Path(__file__).parent / "windows_probe/lifecycle/build.py"


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        parts = runpy.run_path(str(BUILD))["assemble"]()
        for name, value in parts.items():
            (self.root / name).write_bytes(value)
        self.lib = runpy.run_path(str(self.root / "cycle.py"))
        self.files = parts

    def parse(self, phase, data, code=0):
        message = "".join("%s=%d\r\n" % item for item in data.items())
        return self.lib["parse_phase"](phase, code, message)["result"]

    def test_hashes_and_contents(self):
        self.assertEqual(set(self.files), {"cycle.py", "RelayMeasure.cs", "controller.ps1",
                                           "owner_preflight.py", "TASK_RU.md"})
        self.assertIn(hashlib.sha256(self.files["cycle.py"]).hexdigest().encode(), self.files["TASK_RU.md"])
        self.assertNotIn(b"previous_boot_simulated", self.files["RelayMeasure.cs"])
        self.assertNotIn(b"PrepareFixture(", self.files["RelayMeasure.cs"])
        for name in self.lib["PINS"]:
            self.lib["verified"](name)
            (self.root / name).write_bytes(b"bad")
            with self.assertRaises(ValueError):
                self.lib["verified"](name)

    def begin_fields(self):
        return dict(template_bytes=1000, created=1, payload_bytes=1100, start_ms_1=300, stop_ms_1=70,
                     profile_bytes_1=1000, profile_storage_1=1000, cycles=1, total_ms=400,
                     stopped=1, removed=1, journal=1, helper_step=5, clean=1)

    def test_begin(self):
        first = self.begin_fields()
        self.assertEqual(self.parse("begin", first), "ready_to_reboot")
        for key in first:
            self.assertEqual(self.parse("begin", {k: v for k, v in first.items() if k != key}), "unverified")
        for k in ("created", "cycles", "stopped", "removed", "journal", "clean"):
            self.assertEqual(self.parse("begin", dict(first, **{k: 0})), "unverified")
        self.assertEqual(self.parse("begin", dict(first, template_bytes=104857601)), "unverified")

    def test_finish(self):
        final = dict(reboot=1, unloaded=1, matched=1, deleted=1, absent=1, verified=1, helper_step=5, clean=1)
        self.assertEqual(self.parse("finish", final), "profile_removed")
        self.assertEqual(self.parse("finish", final, 15), "unverified")
        for key in final:
            self.assertEqual(self.parse("finish", dict(final, **{key: 0})), "unverified")
        del final["matched"]
        self.assertEqual(self.parse("finish", final), "unverified")
        self.assertEqual(self.parse("finish", dict(final, deleted=0)), "already_absent")

    def test_missing_or_changed_begin(self):
        path = self.root / "cycle_begin.json"
        report = dict(phase="begin", kit=self.lib["KIT"], owner_check="same", owner_changes=[],
                      owner_end_refusal=None, owner_stable_at_end=True, deployment_authorized=False)
        fields = self.begin_fields()
        report.update(self.lib["parse_phase"]("begin", 0, "".join(f"{k}={v}\n" for k, v in fields.items())))
        self.lib["finalize"](report)
        self.assertEqual(report["cleanup"], "pending")
        path.write_text(json.dumps(report))
        self.assertTrue(self.lib["prior_ok"](self.root))
        for key in report:
            path.write_text(json.dumps({k: v for k, v in report.items() if k != key}))
            self.assertFalse(self.lib["prior_ok"](self.root))

        for change in (dict(exit_code=False), dict(controller_code=0.0), dict(cleanup="complete"),
                       dict(measurements=dict(fields, journal=True)), dict(measurements=dict(fields, journal=0))):
            path.write_text(json.dumps({**report, **change}))
            self.assertFalse(self.lib["prior_ok"](self.root))
        path.write_text('{"phase":"begin",' + json.dumps(report)[1:])
        with self.assertRaises(ValueError):
            self.lib["prior_ok"](self.root)

    def test_completion_requires_stable_owner(self):
        for result in ("profile_removed", "already_absent"):
            report = dict(phase="finish", result=result, owner_check="same", owner_changes=[],
                          owner_end_refusal=None, owner_stable_at_end=True)
            self.lib["finalize"](report)
            self.assertEqual((report["exit_code"], report["cleanup"]), (0, "complete"))
            for change in (dict(owner_check="changed"), dict(owner_stable_at_end=False),
                           dict(owner_end_refusal="locked"), dict(result="unverified"), dict(phase="begin")):
                bad = {**report, **change}
                self.lib["finalize"](bad)
                self.assertEqual((bad["exit_code"], bad["cleanup"]), (2, "unknown"))

    def test_no_extra_fields_or_commands(self):
        for value in ("path=private", "other=1", "stage=1\nstage=2"):
            with self.assertRaises(ValueError):
                self.lib["parse_phase"]("finish", 0, value)
        for value in ("measure", "short", "verify", "start"):
            with self.assertRaises(ValueError):
                self.lib["command"]("1" * 24, value)
