"""A dispatch with routed_probe runs one routed daemon e2e group (and optionally one of its tests)
on its own, and a probe that names nothing fails with the groups that exist."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

TOP = Path(__file__).resolve().parents[2]
CI = yaml.safe_load((TOP / ".github/workflows/ci.yml").read_text())
ALL = [
    {"bundle_set": "development", "isolation": "process_scope", "tests": ["a_e2e", "b_e2e"], "synthetic_bins": False},
    {"bundle_set": "release-authority", "isolation": "process_scope", "tests": ["c_e2e"]},
    {"bundle_set": "bundle-source", "isolation": "none", "tests": ["d_e2e"]},
]


def probe_step() -> dict:
    return next(s for s in CI["jobs"]["classify"]["steps"] if s.get("id") == "probe")


def run_probe(probe: str, test: str = "") -> tuple[int, str, str]:
    with tempfile.TemporaryDirectory() as tmp:
        out, summary = Path(tmp, "out"), Path(tmp, "summary")
        env = {**os.environ, "ROUTED_PROBE": probe, "ROUTED_TEST": test, "ROUTED_ALL": json.dumps(ALL), "GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary)}
        done = subprocess.run(["bash", "-c", probe_step()["run"]], env=env, capture_output=True, text=True)
        return done.returncode, out.read_text() if out.exists() else "", done.stdout + done.stderr


class RoutedProbe(unittest.TestCase):
    def test_the_inputs_exist_and_default_off(self):
        inputs = CI[True]["workflow_dispatch"]["inputs"]
        self.assertEqual(inputs["routed_probe"]["default"], "")
        self.assertEqual(inputs["routed_test"]["default"], "")

    def test_a_group_is_cut_by_bundle_set_and_isolation(self):
        code, out, _ = run_probe("development/process_scope")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.split("=", 1)[1]), [ALL[0]])

    def test_one_test_of_the_group_can_be_named(self):
        code, out, _ = run_probe("development/process_scope", "b_e2e")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.split("=", 1)[1])[0]["tests"], ["b_e2e"])

    def test_a_group_that_does_not_exist_fails_and_lists_the_groups(self):
        code, _, text = run_probe("development/none")
        self.assertNotEqual(code, 0)
        self.assertIn("development/process_scope [a_e2e b_e2e]", text)

    def test_a_test_the_group_does_not_hold_fails(self):
        code, _, text = run_probe("development/process_scope", "c_e2e")
        self.assertNotEqual(code, 0)
        self.assertIn("names no routed group or test", text)

    def test_every_job_that_a_process_scope_probe_skips_is_skipped_by_a_routed_probe_too(self):
        for name, job in CI["jobs"].items():
            condition = str(job.get("if", ""))
            if "inputs.process_scope_probe && " in condition or "inputs.process_scope_probe && !" in condition:
                self.fail(f"{name} still skips for process_scope_probe alone")
            if "!inputs.run_tests && !inputs.merge_gates" in condition and "process_scope_probe" in condition:
                self.assertIn("inputs.routed_probe != ''", condition, name)

    def test_the_routed_job_runs_for_a_probe_and_takes_the_probe_matrix(self):
        job = CI["jobs"]["e2e-routed"]
        self.assertIn("inputs.routed_probe != '' && !inputs.run_tests && !inputs.merge_gates", job["if"])
        self.assertIn("needs.classify.outputs.e2e_routed_probe", job["strategy"]["matrix"]["group"])

    def test_the_probe_step_runs_only_for_a_probe_dispatch(self):
        condition = probe_step()["if"]
        for part in ("workflow_dispatch", "inputs.routed_probe != ''", "!inputs.run_tests", "!inputs.merge_gates"):
            self.assertIn(part, condition)


if __name__ == "__main__":
    unittest.main()
