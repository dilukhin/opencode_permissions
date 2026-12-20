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
                  total_ms=605000, payload_bytes=1024, profile_unloaded=1, unload_wait_ms=200, record_state=0)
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
        msg = wire(dict(template_bytes=1000, payload_bytes=500, clean=1, stopped=1, created=1, removed=1, stage=90, helper_step=5, error=-2146233079,
                        profile_unloaded=1, record_state=0, unload_wait_ms=100,
                        profile_clear=1, profile_storage_after=0, profile_bytes_after=0))
        self.assertEqual(trial.interpret("fault", 15, msg)["result"], "completed")
        self.assertEqual(trial.interpret("measure", 15, msg)["result"], "unverified")

        for wrong in (msg.replace("-2146233079", "1"), msg.replace("payload_bytes=500", "payload_bytes=0"),
                      msg.replace("template_bytes=1000", "template_bytes=-1"), msg + "cycles=10"):
            self.assertEqual(trial.interpret("fault", 15, wrong)["result"], "unverified")

    def test_refuse_unexpected_output(self):
        for suffix in ("clean=0", "path=C:", "foo=1234", "test=1.5"):
            with self.assertRaises(ValueError):
                trial.interpret("measure", 0, wire(data()) + suffix)

    def test_retained_is_not_clean(self):
        fields = dict(data(), record_state=1, profile_unloaded=0, profile_clear=0, profile_bytes_after=1000,
                      profile_storage_after=1000)
        self.assertEqual(trial.interpret("measure", 0, wire(fields))["result"], "profile_retained")
        for patch in (dict(removed=0), dict(clean=0), dict(profile_error=5), dict(profile_unloaded=1)):
            self.assertEqual(trial.interpret("measure", 0, wire({**fields, **patch}))["result"], "unverified")

    def test_second_process_must_agree(self):
        for state in (-1, 1, 2, 3):
            fields = dict(data(), record_state=state)
            self.assertEqual(trial.interpret("measure", 0, wire(fields))["result"], "unverified")
        fields = dict(data(), profile_unloaded=0, profile_clear=0, profile_bytes_after=100,
                      profile_storage_after=100)
        for state in (-1, 0, 2, 3):
            self.assertEqual(trial.interpret("measure", 0, wire(dict(fields, record_state=state)))["result"],
                             "unverified")

    def test_contradictions_are_not_cleanup(self):
        for patch in (dict(profile_unloaded=0), dict(unload_wait_ms=-1), dict(profile_matched=1),
                      dict(profile_api_success=1), dict(profile_matched=0, profile_api_success=1)):
            self.assertEqual(trial.interpret("measure", 0, wire(dict(data(), **patch)))["result"], "unverified")
        fields = dict(data(), profile_matched=1, profile_api_success=1)
        self.assertEqual(trial.interpret("measure", 0, wire(fields))["result"], "completed")
        for patch in (dict(profile_exception=1), dict(profile_error=5), dict(helper_error=5)):
            fields = dict(data(), stage=90, error=-2146233079, **patch)
            self.assertEqual(trial.interpret("fault", 15, wire(fields))["result"], "unverified")

    def test_large_template_stops_before_install(self):
        for size in (-1, 100 * 1024**2 + 1):
            report = dict(template_bytes=size, helper_step=5, clean=1)
            self.assertEqual(trial.interpret("measure", 16, wire(report))["result"], "not_installed")
            self.assertEqual(trial.interpret("measure", 0, wire(dict(data(), template_bytes=size)))["result"],
                             "unverified")


class ReportingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import runpy
        cls.probe = runpy.run_path(str(SOURCE.with_name("check_residue.py")))

    def test_owner_categories(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        initial = SimpleNamespace(sid_hash="private1", authentication=23, session=2,
                                  console=2, protocol=0, flags=1, state=0, elevated=False,
                                  refusal=lambda: None)
        owner = Mock()
        owner.snapshot.return_value = initial
        self.assertEqual(trial.owner_result(owner, initial)["owner_check"], "same")
        owner.snapshot.return_value = SimpleNamespace(**{**vars(initial), "flags": 0,
                                                        "refusal": lambda: "locked_or_inactive"})
        self.assertEqual(trial.owner_result(owner, initial)["owner_changes"], ["activity"])
        owner.snapshot.return_value = SimpleNamespace(**{**vars(initial), "sid_hash": "private2"})
        status = trial.owner_result(owner, initial)
        self.assertEqual(status["owner_changes"], ["identity"])
        self.assertNotIn("private", str(status))
        owner.snapshot.side_effect = OSError("private")
        self.assertEqual(trial.owner_result(owner, initial), {"owner_stable_at_end": False,
                                                            "owner_check": "unavailable"})

    def test_residue(self):
        classify = self.probe["classify"]
        missing = lambda name: False
        self.assertEqual(classify(set(), {}, set(), missing)["result"], "no_match")
        self.assertEqual(classify({"one", "two"}, {}, set(), missing)["result"], "ambiguous")
        for users, state in ((set(), "unloaded_on_disk"), ({"identifier"}, "still_loaded"),
                             ({"identifier_classes"}, "still_loaded")):
            row = classify({"private"}, {"private": "identifier"}, users, missing)
            self.assertEqual(row["result"], state)
            self.assertNotIn("private", str(row))
            self.assertNotIn("identifier", str(row))
        for service in (None, True):
            self.assertEqual(classify({"one"}, {"one": "id"}, set(), lambda name: service)["result"], "unknown")
        self.assertEqual(classify({"one"}, {}, set(), missing)["result"], "unknown")

    def test_save_once_and_refuse_collision(self):
        import io
        import json
        import tempfile
        from contextlib import redirect_stdout, redirect_stderr
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temp, redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()) as out:
            directory = Path(temp)
            with patch("secrets.token_hex", return_value="sample"):
                self.assertEqual(trial.finish({"result": "profile_retained"}, 3, directory), 3)
                original = (directory / "relay_measure_sample.json").read_bytes()
                self.assertEqual(json.loads(original), json.loads(out.getvalue()))
                self.assertEqual(json.loads(original)["exit_code"], 3)
                self.assertIsNone(json.loads(original)["uac_prompts"])
                self.assertEqual(trial.finish({"result": "unverified"}, 2, directory), 2)
                self.assertIn("report_write_failed", err.getvalue())
                self.assertEqual(original, (directory / "relay_measure_sample.json").read_bytes())


class DisposableTests(unittest.TestCase):
    def test_exact_reports_and_independent_residue(self):
        import json
        import runpy
        assess = runpy.run_path(str(SOURCE.with_name("ci_measure.py")))["assess"]
        for code in (0, 3):
            values = data()
            residue = {"result": "no_match"}
            if code:
                values.update(profile_unloaded=0, record_state=1, profile_clear=0, profile_bytes_after=100,
                              profile_storage_after=100)
                residue = dict(result="still_loaded", directory=True, registered=True,
                               hive_visible=True, service_present=False)
            report = dict(trial.interpret("short", 0, wire(values)), exit_code=code, uac_prompts=None)
            raw = json.dumps(report).encode()
            self.assertEqual(assess("short", code, raw, raw, residue),
                             "retained_without_journal" if code else "complete")
            for bad in (dict(result="ambiguous"), dict(residue, service_present=True),
                        dict(result="no_match") if code else dict(result="still_loaded")):
                with self.assertRaises(ValueError):
                    assess("short", code, raw, raw, bad)
            for bad in (raw.replace(b'"created": 1', b'"created": true'), b'{"mode":"short",' + raw[1:],
                        raw.replace(b'"removed": 1', b'"removed": 0'), raw.replace(b"null", b"NaN")):
                with self.assertRaises(ValueError):
                    assess("short", code, bad, bad, residue)
            with self.assertRaises(ValueError):
                assess("short", code, raw + b'x', raw, residue)
            with self.assertRaises(ValueError):
                assess("fault", code, raw, raw, residue)
