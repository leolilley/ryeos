"""The merge gate leaves out the browser renderer, browser asset registry and Dockerfile
apt-retry jobs only when a Rust-only change cannot reach them (select_always_jobs)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

TOP = Path(__file__).resolve().parents[2]
CLASSIFY = TOP / ".ryeos/tools/ryeos/development/repository-validation/lib/classify-merge-gate.py"
CI = TOP / ".github/workflows/ci.yml"

spec = importlib.util.spec_from_file_location("classify_mod", CLASSIFY)
classify_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(classify_mod)

JOBS = ("browser_policy", "ui_assets", "dockerfile_apt", "socket_authority")


def write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


class AlwaysJobs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        members = ["crates/clients/runtime", "crates/daemon/ui", "crates/lib/under", "crates/lib/apart", "crates/bin/app", "crates/daemon/ryeos-app", "crates/lib/sockdep"]
        write(self.root, "Cargo.toml", "[workspace]\nmembers = [%s]\n" % ", ".join(f'"{m}"' for m in members))
        deps = {
            "ryeos-client-runtime": '[dependencies]\nunder = { path = "../../lib/under" }\n',
            "ryeos-ui": '[dev-dependencies]\nunder = { path = "../../lib/under" }\n',
            "app": '[dependencies]\napart = { path = "../../lib/apart" }\n',
            "ryeos-app": '[dependencies]\nsockdep = { path = "../../lib/sockdep" }\n',
        }
        for member, name in zip(members, ("ryeos-client-runtime", "ryeos-ui", "under", "apart", "app", "ryeos-app", "sockdep")):
            write(self.root, f"{member}/Cargo.toml", f'[package]\nname = "{name}"\n' + deps.get(name, ""))
            write(self.root, f"{member}/src/lib.rs", "a")
        write(self.root, "crates/clients/rune/Cargo.toml", '[workspace]\n[package]\nname = "rune"\n')
        write(self.root, "crates/clients/rune/src/lib.rs", "a")

    def pick(self, *paths: str) -> dict[str, bool]:
        return {k: v[0] for k, v in classify_mod.select_always_jobs(str(self.root), list(paths)).items()}

    def test_a_rust_only_change_turns_all_three_off(self):
        self.assertEqual(self.pick("crates/bin/app/src/lib.rs"), dict.fromkeys(JOBS, False))

    def test_a_crate_a_job_is_built_from_turns_that_job_on(self):
        self.assertEqual(self.pick("crates/lib/under/src/lib.rs"), {"browser_policy": True, "ui_assets": True, "dockerfile_apt": False, "socket_authority": False})
        self.assertEqual(self.pick("crates/daemon/ui/src/lib.rs"), {"browser_policy": False, "ui_assets": True, "dockerfile_apt": False, "socket_authority": False})
        self.assertEqual(self.pick("crates/clients/runtime/src/lib.rs"), {"browser_policy": True, "ui_assets": False, "dockerfile_apt": False, "socket_authority": False})

    def test_a_socket_authority_crate_or_what_it_depends_on_turns_that_job_on(self):
        off = dict.fromkeys(JOBS, False)
        self.assertEqual(self.pick("crates/daemon/ryeos-app/src/lib.rs"), {**off, "socket_authority": True})
        self.assertEqual(self.pick("crates/lib/sockdep/src/lib.rs"), {**off, "socket_authority": True})
        self.assertFalse(self.pick("crates/lib/apart/src/lib.rs")["socket_authority"])

    def test_the_ignored_tests_table_the_guard_and_the_workflow_turn_the_socket_job_on(self):
        for path in ("tests/development/ignored-tests.tsv", "tests/development/ignored_tests.py", ".github/workflows/ci.yml"):
            with self.subTest(path):
                self.assertTrue(self.pick("crates/bin/app/src/lib.rs", path)["socket_authority"])

    def test_one_unplaced_or_shared_path_turns_all_three_on(self):
        on = dict.fromkeys(JOBS, True)
        for path in (
            ".github/workflows/ci.yml",
            ".github/merge-check-cargo-args",
            ".ryeos/tools/ryeos/development/repository-validation/lib/classify-merge-gate.py",
            "Cargo.lock",
            "Cargo.toml",
            ".cargo/config.toml",
            "Dockerfile.release",
            "crates/clients/rune/src/lib.rs",
            "docs/notes.md",
            "scripts/x.sh",
            "tests/development/x.py",
            "crates/orphan/src/lib.rs",
        ):
            with self.subTest(path):
                self.assertEqual(self.pick("crates/bin/app/src/lib.rs", path), on)

    def test_no_changed_path_is_doubt(self):
        self.assertEqual(self.pick(), dict.fromkeys(JOBS, True))

    def test_a_fault_reads_as_error_never_as_off(self):
        def broken(*_args, **_kwargs):
            raise RuntimeError("boom")

        original = classify_mod.workspace_edges
        classify_mod.workspace_edges = broken
        self.addCleanup(setattr, classify_mod, "workspace_edges", original)
        sel = classify_mod.selection(str(self.root), "origin/next", ["crates/bin/app/src/lib.rs"], "full", "wide", "r")
        self.assertEqual(sel["always_values"], dict.fromkeys(JOBS, "ERROR"))

    def test_an_unreadable_workspace_is_never_off(self):
        sel = classify_mod.selection(str(self.root / "missing"), "origin/next", ["crates/bin/app/src/lib.rs"], "full", "wide", "r")
        self.assertNotIn("false", sel["always_values"].values())


class Wiring(unittest.TestCase):
    def setUp(self):
        import yaml

        self.ci = yaml.safe_load(CI.read_text())["jobs"]

    def test_each_job_waits_for_the_classifier_and_skips_only_on_false(self):
        for job, out in (("browser-policy", "browser_policy"), ("ui-assets", "ui_assets"), ("dockerfile-apt-retry", "dockerfile_apt"), ("socket-authority-ignored", "socket_authority")):
            with self.subTest(job):
                self.assertIn("classify", self.ci[job]["needs"])
                self.assertIn(f"needs.classify.outputs.{out} != 'false'", self.ci[job]["if"])
                self.assertIn(out, self.ci["classify"]["outputs"])

    def test_the_merge_gate_accepts_a_skip_only_with_the_classifier_word_false(self):
        step = self.ci["merge-gate"]["steps"][0]
        self.assertEqual(step["env"]["CLASSIFIED"].split(), [
            "browser-policy=browser_policy", "ui-assets=ui_assets", "dockerfile-apt-retry=dockerfile_apt",
            "init-profiles=init", "socket-authority-ignored=socket_authority"])
        for job in ("browser-policy", "ui-assets"):
            self.assertNotIn(job, step["env"]["ALWAYS"].split())
        self.assertIn('[ "$result" = skipped ] && [ "$word" = false ]', step["run"])
        for job in ("browser-policy", "ui-assets", "dockerfile-apt-retry"):
            self.assertIn(job, self.ci["merge-gate"]["needs"])

    def test_the_gate_script_that_decides_a_skip_is_gate_wiring(self):
        self.assertTrue(classify_mod.is_gate_wiring(".github/workflows/ci.yml"))
        self.assertTrue(classify_mod.is_gate_wiring(".ryeos/tools/ryeos/development/repository-validation/lib/classify-merge-gate.py"))


if __name__ == "__main__":
    unittest.main()
