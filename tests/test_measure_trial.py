"""Проверка отчёта без создания служб и без повышения прав."""
import importlib.util
from pathlib import Path
import unittest

SOURCE = Path(__file__).parent / "windows_probe" / "run.py"
spec = importlib.util.spec_from_file_location("measure_trial", SOURCE)
trial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trial)


def data():
    report = dict(template_bytes=1000, created=1, stopped=1, clean=1, removed=1, cycles=10, idle_ms=600000,
                  idle_cpu_100ns=0, resident_bytes=-1, commit_bytes=8192, peak_working_set_bytes=8192,
                  profile_bytes_1=-1, profile_bytes_10=-1, profile_bytes_after=0, helper_step=5,
                  profile_clear=1, profile_storage_1=-1, profile_storage_10=-1, profile_storage_after=0,
                  total_ms=605000, payload_bytes=1024)
    for i in range(1, 11):
        report["start_ms_%d" % i] = 100
        report["stop_ms_%d" % i] = 50
    return report


def wire(report):
    return "".join("%s=%d\r\n" % pair for pair in report.items())


class ProbeTests(unittest.TestCase):
    def test_hashes(self):
        for name in trial.PINS:
            self.assertTrue(trial.verified(name))

    def test_clean_and_unknown(self):
        result = trial.interpret("measure", 0, wire(data()))
        self.assertEqual(result["result"], "completed")
        self.assertFalse(result["deployment_authorized"])
        self.assertEqual(result["measurements"]["resident_bytes"], -1)

    def test_incomplete(self):
        for k in data():
            fields = data()
            del fields[k]
            with self.subTest(field=k):
                self.assertEqual(trial.interpret("measure", 0, wire(fields))["result"], "unverified")
        for patch in [dict(clean=0), dict(removed=0), dict(profile_clear=0), dict(profile_bytes_after=1024), dict(stopped=0), dict(idle_ms=3000), dict(cycles=9)]:
            self.assertEqual(trial.interpret("measure", 0, wire({**data(), **patch}))["result"], "unverified")

    def test_fault_never_passes_for_local_measurement(self):
        msg = wire(dict(clean=1, stopped=1, created=1, removed=1, stage=90, helper_step=5,
                        profile_clear=1, profile_storage_after=0, profile_bytes_after=0))
        self.assertEqual(trial.interpret("fault", 15, msg)["result"], "completed")
        self.assertEqual(trial.interpret("measure", 15, msg)["result"], "unverified")

    def test_refuse_unexpected_output(self):
        for suffix in ("clean=0", "path=C:", "foo=1234", "test=1.5"):
            with self.assertRaises(ValueError):
                trial.interpret("measure", 0, wire(data()) + suffix)

    def test_retained_is_not_clean(self):
        fields = dict(data(), profile_unloaded=0, profile_clear=0, profile_bytes_after=1000,
                      profile_storage_after=1000)
        self.assertEqual(trial.interpret("measure", 0, wire(fields))["result"], "profile_retained")
        for patch in (dict(removed=0), dict(clean=0), dict(profile_error=5), dict(profile_unloaded=1)):
            self.assertEqual(trial.interpret("measure", 0, wire({**fields, **patch}))["result"], "unverified")

    def test_large_template_stops_before_install(self):
        for size in (-1, 100 * 1024**2 + 1):
            report = dict(template_bytes=size, helper_step=5, clean=1)
            self.assertEqual(trial.interpret("measure", 16, wire(report))["result"], "not_installed")
            self.assertEqual(trial.interpret("measure", 0, wire(dict(data(), template_bytes=size)))["result"],
                             "unverified")
