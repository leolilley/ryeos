"""A workspace test shard that ran past 60 minutes shows a warning on the run, so a slow shard cannot
hide behind the 90-minute limit."""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import yaml

TOP = Path(__file__).resolve().parents[2]
JOB = yaml.safe_load((TOP / ".github/workflows/ci.yml").read_text())["jobs"]["test-shard"]


def step(name: str) -> dict:
    return next(s for s in JOB["steps"] if s.get("name") == name)


def warn(started_minutes_ago, shard="7/8") -> str:
    with tempfile.TemporaryDirectory() as tmp:
        env = {**os.environ, "SHARD": shard, "GITHUB_STEP_SUMMARY": str(Path(tmp, "summary"))}
        env.pop("SHARD_STARTED_AT", None)
        if started_minutes_ago is not None:
            env["SHARD_STARTED_AT"] = str(int(time.time()) - started_minutes_ago * 60 - 5)
        done = subprocess.run(["bash", "-c", step("Warn when the shard ran past 60 minutes")["run"]], env=env, capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        return done.stdout


class ShardWarning(unittest.TestCase):
    def test_a_shard_under_60_minutes_warns_of_nothing(self):
        self.assertNotIn("::warning", warn(59))

    def test_a_shard_over_60_minutes_warns_with_its_name_and_time(self):
        out = warn(61)
        self.assertIn("::warning title=Slow workspace shard::Workspace tests shard 7/8 ran 61 minutes", out)

    def test_a_missing_start_time_is_said_not_hidden(self):
        self.assertIn("::warning title=Shard time unknown", warn(None))

    def test_the_start_is_noted_before_anything_else_and_the_warning_always_runs(self):
        self.assertEqual(JOB["steps"][0]["name"], "Note when the shard started")
        self.assertEqual(step("Warn when the shard ran past 60 minutes")["if"], "${{ always() }}")

    def test_the_limit_the_warning_names_is_the_jobs(self):
        self.assertEqual(JOB["timeout-minutes"], 90)


if __name__ == "__main__":
    unittest.main()
