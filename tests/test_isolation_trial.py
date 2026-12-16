"""Опыт должен завершаться до изменения системы вне специально выбранной машины."""
import importlib.util
import os
from pathlib import Path
import unittest
from unittest.mock import patch


class IsolationGuardTests(unittest.TestCase):
    def test_refuse_before_system_calls(self):
        path = Path(__file__).with_name("yc59_windows") / "isolation_trial.py"
        spec = importlib.util.spec_from_file_location("isolation_trial", path)
        trial = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(trial)
        for env in ({}, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "self-hosted"}):
            with patch.dict(os.environ, env, clear=True):
                for run in (trial.container_trial, trial.service_trial, trial.local_account_trial):
                    with self.assertRaisesRegex(RuntimeError, "GitHub Actions"):
                        run()
