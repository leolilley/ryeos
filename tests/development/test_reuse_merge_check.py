"""The next-verdict job reuses a merge check's compile only when it proves the same tree and the
same cargo line, and compiles on any doubt (reuse-merge-check.py)."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

TOP = Path(__file__).resolve().parents[2]
SCRIPT = TOP / ".ryeos/tools/ryeos/development/repository-validation/lib/reuse-merge-check.py"
spec = importlib.util.spec_from_file_location("reuse_mod", SCRIPT)
reuse = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reuse)

ARGS = "--workspace --exclude ryeos-handler-bins --all-targets --locked\n"
LINE = reuse.expected_line(ARGS)
LOG = "job\tstep\t2026-12-22T01:02:03.4Z " + LINE + "\n"
SKIPPED = {"jobs": [{"steps": [{"name": n, "conclusion": "skipped"} for n in reuse.BUNDLE_STEPS]}]}


def run(id=1, head="m1", conclusion="success", event="workflow_dispatch", status="completed"):
    return {"id": id, "head_sha": head, "conclusion": conclusion, "event": event, "status": status}


class Reuse(unittest.TestCase):
    def go(self, runs, tree="T", trees=None, logs=None, jobs=None, line=LINE):
        trees = trees or {"m1": "T", "m2": "U"}
        logs = logs if logs is not None else {1: LOG, 2: LOG, 3: LOG}
        jobs = jobs if jobs is not None else {1: SKIPPED, 2: SKIPPED, 3: SKIPPED}
        return reuse.decide(tree, line, runs, lambda h: trees[h], lambda i: logs.get(i), lambda i: jobs.get(i))

    def test_equal_tree_and_line_is_reused_and_names_the_run(self):
        result = self.go([run()])
        self.assertTrue(result["reused"])
        self.assertEqual((result["run"], result["head"], result["tree"]), (1, "m1", "T"))
        self.assertIn("run 1", result["reason"])

    def test_the_tree_not_the_sha_decides(self):
        self.assertTrue(self.go([run(head="m1")], trees={"m1": "T"})["reused"])

    def test_unequal_tree_compiles(self):
        self.assertFalse(self.go([run(head="m2")])["reused"])

    def test_other_cargo_line_compiles(self):
        log = LOG.replace("--locked", "--locked --release")
        self.assertFalse(self.go([run()], logs={1: log})["reused"])

    def test_an_arguments_file_changed_since_the_run_compiles(self):
        changed = reuse.expected_line("--workspace --all-targets --locked")
        self.assertFalse(self.go([run()], line=changed)["reused"])

    def test_bundle_overlay_compiles(self):
        overlay = {"jobs": [{"steps": [{"name": reuse.BUNDLE_STEPS[0], "conclusion": "success"},
                                       {"name": reuse.BUNDLE_STEPS[1], "conclusion": "skipped"}]}]}
        self.assertFalse(self.go([run()], jobs={1: overlay})["reused"])

    def test_unreadable_steps_compile(self):
        self.assertFalse(self.go([run()], jobs={1: {}})["reused"])

    def test_unreadable_log_compiles(self):
        self.assertFalse(self.go([run()], logs={1: ""})["reused"])
        self.assertFalse(self.go([run()], logs={})["reused"])

    def test_a_failed_run_on_the_same_tree_and_line_compiles(self):
        self.assertFalse(self.go([run(id=1), run(id=3, conclusion="failure")])["reused"])

    def test_push_event_and_running_runs_are_not_candidates(self):
        self.assertFalse(self.go([run(event="push")])["reused"])
        self.assertFalse(self.go([run(status="in_progress", conclusion=None)])["reused"])

    def test_no_runs_compiles(self):
        self.assertFalse(self.go([])["reused"])


class WorkflowNames(unittest.TestCase):
    def test_the_bundle_steps_the_lookup_reads_still_exist_in_remote_cargo(self):
        text = (TOP / ".github/workflows/remote-cargo.yml").read_text()
        for name in reuse.BUNDLE_STEPS:
            self.assertIn(f"      - name: {name}\n", text, f"remote-cargo.yml lost the step {name!r}; a rename turns the reuse off")


if __name__ == "__main__":
    unittest.main()
