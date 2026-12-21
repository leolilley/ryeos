#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:22Z:7ac310b31818be5cc9aba63b66895a02edbaebb9c310f0eb3a48270462f74aaf:ed25519.Z8AaowXGlxhwnOFrAQZU4Ed4GsPQIHBqdf+H5YZDPNByGWgM7t6mB7+0aQFafpDVISv+EBzYtVEfmMgM5pRaAQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper test in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
"""Tests for bundle-bin-cache.py. Every fixture lives in its own temp directory."""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("bundle_bin_cache", HERE / "bundle-bin-cache.py")
bbc = importlib.util.module_from_spec(_spec)
sys.modules["bundle_bin_cache"] = bbc
_spec.loader.exec_module(bbc)

REPO = "owner/ryeos"


def run_git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", *args],
        check=True, capture_output=True,
    )


class Fixture:
    """A tiny repository, a built binary, and an entry recorded from it."""

    def __init__(self, tmp: Path):
        self.root = tmp / "repo"
        self.root.mkdir()
        files = {
            "Cargo.toml": "[workspace]\nmembers = [\"crates/a\"]\n",
            "Cargo.lock": "# lock\n",
            "crates/a/Cargo.toml": "[package]\nname = \"a\"\n",
            "crates/a/src/main.rs": "fn main() {}\n",
            "crates/a/build.rs": "fn main() {}\n",
            "bundles/core/data.yaml": "x: 1\n",
        }
        for rel, text in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        run_git(self.root, "init", "-q")
        run_git(self.root, "add", "-A")
        run_git(self.root, "commit", "-qm", "init")
        self.environ = {"RYEOS_FIXTURE_VAR": "one"}
        self.payload = bbc.Payload("core", "a-bin", "a", "release")
        self.context = {
            "schema": bbc.SCHEMA, "package": "a", "build_class": "release", "group": ["a"],
            "binaries": [["core", "a-bin"]], "rustc": "rustc 1.95.0", "profile": "test",
            "cc": "cc (Ubuntu 15.2.0-4ubuntu4) 15.2.0", "ld": "GNU ld (GNU Binutils for Ubuntu) 2.45",
            "link_packages": ["libcap-dev=1:2.75-4", "libssl-dev=3.5.3-1ubuntu1"],
        }
        self.binary = tmp / "a-bin"
        self.binary.write_bytes(b"\x7fELF built bytes")
        self.entry = tmp / "entry"
        self.write()

    def ids(self):
        return bbc.Identities(self.root)

    def write(self):
        dep_paths = [str(self.root / "crates/a/src/main.rs"), str(self.root / "bundles/core/data.yaml"), "/registry/dep.rs"]
        outputs = [bbc.BuildScriptOutput("a", changed=["build.rs"], env=["RYEOS_FIXTURE_VAR"])]
        inputs = bbc.recorded_inputs(self.ids(), self.environ, dep_paths, outputs, set(), {"a"}, {"a": "crates/a"})
        self.inputs = inputs
        return bbc.write_entry(self.entry, self.context, inputs, [(self.payload, self.binary)])

    def verify(self, environ=None, context=None):
        return bbc.verify_entry(
            self.entry, self.ids(),
            self.environ if environ is None else environ,
            self.context if context is None else context,
        )


class EntryVerification(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.fx = Fixture(Path(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def test_unchanged_entry_is_used(self):
        key = self.fx.verify()
        self.assertTrue(key.startswith(f"{bbc.SCHEMA}-a-"))

    def test_records_dep_info_build_script_and_env_inputs(self):
        lines = self.fx.inputs.splitlines()
        self.assertTrue(any(l.startswith("file\tcrates/a/src/main.rs\t") for l in lines))
        self.assertTrue(any(l.startswith("file\tbundles/core/data.yaml\t") for l in lines))
        self.assertTrue(any(l.startswith("file\tcrates/a/build.rs\t") for l in lines))
        self.assertTrue(any(l.startswith("env\tRYEOS_FIXTURE_VAR\t") for l in lines))
        self.assertFalse(any("/registry/" in l for l in lines))

    def test_older_input_blob_is_refused(self):
        (self.fx.root / "bundles/core/data.yaml").write_text("x: 2\n")
        run_git(self.fx.root, "commit", "-qam", "change an included file")
        with self.assertRaisesRegex(bbc.Refused, "input file bundles/core/data.yaml changed"):
            self.fx.verify()

    def test_altered_binary_bytes_are_refused(self):
        (self.fx.entry / "bin/core/a-bin").write_bytes(b"\x7fELF planted bytes")
        with self.assertRaisesRegex(bbc.Refused, "bytes differ from the recorded sha256"):
            self.fx.verify()

    def test_key_not_matching_its_input_list_is_refused(self):
        inputs = self.fx.entry / "inputs.tsv"
        lines = inputs.read_text().splitlines(keepends=True)
        inputs.write_text("".join(l for l in lines if "data.yaml" not in l))
        with self.assertRaisesRegex(bbc.Refused, "key is not the hash"):
            self.fx.verify()

    def test_other_toolchain_is_refused(self):
        other = dict(self.fx.context, rustc="rustc 1.96.0")
        with self.assertRaisesRegex(bbc.Refused, "build context differs: rustc"):
            self.fx.verify(context=other)

    def test_other_c_compiler_is_refused(self):
        other = dict(self.fx.context, cc="cc (Ubuntu 15.2.0-5ubuntu1) 15.2.0")
        with self.assertRaisesRegex(bbc.Refused, "build context differs: cc"):
            self.fx.verify(context=other)

    def test_other_system_library_version_is_refused(self):
        other = dict(self.fx.context, link_packages=["libcap-dev=1:2.75-4", "libssl-dev=3.5.3-1ubuntu2"])
        with self.assertRaisesRegex(bbc.Refused, "build context differs: link_packages"):
            self.fx.verify(context=other)

    def test_the_image_version_is_not_in_the_context(self):
        base = bbc.base_context("development", "test", "x86_64-unknown-linux-gnu", {"ImageVersion": "20261122.9.1", "CC": "gcc"})
        self.assertNotIn("image_version", base)
        self.assertEqual(base, bbc.base_context("development", "test", "x86_64-unknown-linux-gnu", {"ImageVersion": "20261129.15.1", "CC": "gcc"}))
        self.assertEqual(base["build_script_env"]["CC"], "gcc")
        self.assertNotEqual(base, bbc.base_context("development", "test", "x86_64-unknown-linux-gnu", {"CC": "clang"}))

    def test_link_packages_come_from_the_jobs_apt_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            environ = {"RUNNER_TEMP": tmp}
            self.assertEqual(bbc.installed_packages(environ), [])
            (Path(tmp) / bbc.APT_RECORD).write_text("libssl-dev\nlibcap-dev\nlibssl-dev\n")
            self.assertEqual(bbc.installed_packages(environ), ["libcap-dev", "libssl-dev"])
            before = bbc.base_context("development", "test", "x86_64-unknown-linux-gnu", environ)
            self.assertEqual([p.split("=")[0] for p in before["link_packages"]], ["libcap-dev", "libssl-dev"])
            with (Path(tmp) / bbc.APT_RECORD).open("a") as record:
                record.write("libfoo-dev\n")
            after = bbc.base_context("development", "test", "x86_64-unknown-linux-gnu", environ)
            self.assertNotEqual(before["link_packages"], after["link_packages"], "a package one job installs and another does not refuses")
            self.assertTrue((Path(tmp) / f"{bbc.APT_RECORD}.taken").exists(), "taking the context marks the record read")

    def test_an_install_after_the_context_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            record = Path(tmp) / bbc.APT_RECORD
            bbc.base_context("development", "test", "x86_64-unknown-linux-gnu", {"RUNNER_TEMP": tmp})
            env = dict(os.environ, APT_INSTALL_RECORD=str(record), APT_INSTALL_UPDATE="true", APT_INSTALL_APT_GET="true", APT_INSTALL_SUDO="")
            result = subprocess.run([str(HERE / "apt-install.sh"), "libfoo-dev"], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 3, result.stderr)
            self.assertIn("already read this job's package record", result.stderr)
            self.assertFalse(record.exists())

    def test_changed_build_time_environment_is_refused(self):
        with self.assertRaisesRegex(bbc.Refused, "input env RYEOS_FIXTURE_VAR changed"):
            self.fx.verify(environ={"RYEOS_FIXTURE_VAR": "two"})

    def test_unset_build_time_environment_is_refused(self):
        with self.assertRaisesRegex(bbc.Refused, "input env RYEOS_FIXTURE_VAR changed"):
            self.fx.verify(environ={})

    def test_binary_set_must_match_the_payloads(self):
        context = dict(self.fx.context, binaries=[["core", "a-bin"], ["core", "b-bin"]])
        with self.assertRaisesRegex(bbc.Refused, "build context differs: binaries"):
            self.fx.verify(context=context)

    def test_untracked_included_file_is_identified_by_its_bytes(self):
        extra = self.fx.root / "crates/a/src/generated.rs"
        extra.write_text("// one\n")
        ids = self.fx.ids()
        first = ids.file("crates/a/src/generated.rs")
        extra.write_text("// two\n")
        self.assertNotEqual(first, ids.file("crates/a/src/generated.rs"))
        self.assertEqual(ids.file("crates/a/src/absent.rs"), "absent")


class BuildScriptInputs(unittest.TestCase):
    def test_package_with_build_script_but_no_output_counts_whole_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            inputs = bbc.recorded_inputs(fx.ids(), {}, [], [], set(), {"a"}, {"a": "crates/a"})
            self.assertTrue(any(l.startswith("tree\tcrates/a\t") for l in inputs.splitlines()))

    def test_build_script_naming_no_file_counts_whole_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            outputs = [bbc.BuildScriptOutput("a")]
            inputs = bbc.recorded_inputs(fx.ids(), {}, [], outputs, set(), {"a"}, {"a": "crates/a"})
            self.assertTrue(any(l.startswith("tree\tcrates/a\t") for l in inputs.splitlines()))

    def test_build_script_outside_the_closure_adds_no_file_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            outputs = [bbc.BuildScriptOutput("other", changed=[str(fx.root / ".git/HEAD")])]
            inputs = bbc.recorded_inputs(fx.ids(), {}, [], outputs, set(), {"a"}, {"a": "crates/a", "other": "crates/other"})
            self.assertFalse(any(".git/HEAD" in l for l in inputs.splitlines()))

    def test_cargo_set_variables_are_not_inputs(self):
        outputs = [bbc.BuildScriptOutput("a", changed=["build.rs"], env=["TARGET", "CARGO_CFG_TARGET_OS", "PYO3_PYTHON"])]
        with tempfile.TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            inputs = bbc.recorded_inputs(fx.ids(), {}, [], outputs, set(), {"a"}, {"a": "crates/a"})
        names = {l.split("\t")[1] for l in inputs.splitlines() if l.startswith("env\t")}
        self.assertEqual(names, {"PYO3_PYTHON"})


class DepInfo(unittest.TestCase):
    def test_paths_escaped_spaces_and_env_deps(self):
        text = (
            "/t/release/a-bin: /r/crates/a/src/main.rs /r/dir\\ with\\ space/x.rs \\\n /r/bundles/core/data.yaml\n"
            "/r/crates/a/src/main.rs:\n"
            "# env-dep:RYEOS_BUILD_VERSION=1.2\n"
            "# env-dep:UNSET_ONE\n"
        )
        paths, env = bbc.parse_dep_info(text)
        self.assertIn("/r/dir with space/x.rs", paths)
        self.assertIn("/r/bundles/core/data.yaml", paths)
        self.assertEqual(env, {"RYEOS_BUILD_VERSION": "1.2", "UNSET_ONE": None})


def good_run(**overrides):
    run = {
        "path": ".github/workflows/ci.yml",
        "head_repository": {"full_name": REPO},
        "event": "push",
        "head_branch": "next",
        "head_sha": "abc123",
    }
    run.update(overrides)
    return run


ARTIFACT = {"name": "bundle-bins-abc123"}


class ArtifactFilters(unittest.TestCase):
    def refusal(self, run, mode="next", branch="next", on_next=True, artifact=ARTIFACT):
        return bbc.run_refusal(run, artifact, REPO, mode, branch, lambda sha: on_next)

    def test_next_push_run_is_accepted(self):
        self.assertIsNone(self.refusal(good_run()))
        self.assertIsNone(self.refusal(good_run(event="workflow_dispatch")))

    def test_other_workflow_is_refused(self):
        self.assertIn("is not .github/workflows/ci.yml", self.refusal(good_run(path=".github/workflows/remote-cargo.yml")))

    def test_fork_repository_is_refused(self):
        self.assertIn("head repository", self.refusal(good_run(head_repository={"full_name": "fork/ryeos"})))

    def test_pull_request_run_on_a_branch_named_next_is_refused(self):
        self.assertIn("not push or workflow_dispatch", self.refusal(good_run(event="pull_request")))

    def test_branch_run_is_refused_in_next_mode(self):
        self.assertIn("is not next", self.refusal(good_run(head_branch="work/x")))

    def test_commit_not_on_next_is_refused(self):
        self.assertIn("not on next", self.refusal(good_run(), on_next=False))

    def test_artifact_not_named_for_the_run_commit_is_refused(self):
        self.assertIn("not named for", self.refusal(good_run(), artifact={"name": "bundle-bins-other"}))

    def test_branch_mode_takes_only_the_dispatching_branch(self):
        run = good_run(head_branch="work/x", event="workflow_dispatch")
        self.assertIsNone(self.refusal(run, mode="branch", branch="work/x"))
        self.assertIn("not the dispatching branch", self.refusal(run, mode="branch", branch="work/y"))
        self.assertIn("not the dispatching branch", self.refusal(good_run(), mode="branch", branch="next"))

    def test_failed_refresh_job_is_refused(self):
        self.assertIsNone(bbc.job_refusal([{"name": bbc.REFRESH_JOB, "conclusion": "success"}]))
        self.assertIn("concluded 'failure'", bbc.job_refusal([{"name": bbc.REFRESH_JOB, "conclusion": "failure"}]))
        self.assertIn("concluded None", bbc.job_refusal([{"name": bbc.REFRESH_JOB, "conclusion": None}]))
        self.assertIn("has 0", bbc.job_refusal([{"name": "Workspace tests", "conclusion": "success"}]))


CI_OK = """name: CI
on: push
jobs:
  bundles:
    name: Bundle refresh for tests
    steps:
      - run: python3 -I .ryeos/tools/ryeos/development/runner-host/lib/bundle-bin-cache.py restore
      - uses: actions/upload-artifact@x
        with:
          name: bundle-bins-${{ github.sha }}
  test-shard:
    steps:
      - run: echo ok
"""


class Scope(unittest.TestCase):
    def tree(self, files: dict[str, str]) -> Path:
        tmp = Path(self._tmp.name)
        for rel, text in files.items():
            path = tmp / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return tmp

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self._tmp.cleanup()

    SCOPE = {
        "direct": {"workflow": "ci.yml", "job": "bundles"},
        "action": {"path": "restore-bundle-state/action.yml", "source": "next"},
        "callers": {"ci.yml": ["touched-tests"], "remote-cargo.yml": ["cargo"]},
    }
    ACTION_OK = (
        "runs:\n  steps:\n    - run: |\n        python3 lib/bundle-bin-cache.py --root . restore \\\n"
        "          --plan p --source next\n    - run: ./scripts/gate.sh --refresh-bundles\n"
    )

    def faults(self, files):
        root = self.tree(files)
        return bbc.scope_faults(root / ".github/workflows", root / ".github/actions", self.SCOPE)

    def test_bundles_job_alone_is_accepted(self):
        self.assertEqual(self.faults({".github/workflows/ci.yml": CI_OK}), [])

    def test_running_the_tests_and_scope_check_elsewhere_is_accepted(self):
        static = CI_OK.replace(
            "      - run: echo ok\n",
            "      - run: python3 lib/test-bundle-bin-cache.py\n      - run: python3 lib/bundle-bin-cache.py --root . check-scope\n",
        )
        self.assertEqual(self.faults({".github/workflows/ci.yml": static}), [])

    def test_another_ci_job_using_the_cache_is_refused(self):
        for line in ("gh run download 1 -n bundle-bins-abc", "python3 lib/bundle-bin-cache.py --root . restore"):
            planted = CI_OK.replace("      - run: echo ok\n", f"      - run: {line}\n")
            faults = self.faults({".github/workflows/ci.yml": planted})
            self.assertEqual(len(faults), 1, line)
            self.assertIn("outside ci.yml's bundles job", faults[0])

    def test_release_workflow_using_the_cache_is_refused(self):
        faults = self.faults({
            ".github/workflows/ci.yml": CI_OK,
            ".github/workflows/publish-ryeosd.yml": "jobs:\n  b:\n    steps:\n      - run: bundle-bin-cache.py restore\n",
        })
        self.assertTrue(any("publish-ryeosd.yml" in f for f in faults))

    def test_release_side_payloads_only_is_refused(self):
        for name in ("publish-ryeosd.yml", "remote-node-build.yml", "release-rehearsal.yml", "image-composition.yml"):
            faults = self.faults({
                ".github/workflows/ci.yml": CI_OK,
                f".github/workflows/{name}": "jobs:\n  b:\n    steps:\n      - run: ./scripts/populate-bundles.sh --payloads-only\n",
            })
            self.assertTrue(any("selects --payloads-only" in f for f in faults), name)

    def test_an_unlisted_composite_action_is_refused(self):
        faults = self.faults({
            ".github/workflows/ci.yml": CI_OK,
            ".github/actions/x/action.yml": "runs:\n  steps:\n    - run: bundle-bin-cache.py restore --source next\n",
        })
        self.assertTrue(any("an unlisted composite action" in f for f in faults))

    def test_the_listed_action_restoring_from_next_is_accepted(self):
        self.assertEqual(self.faults({
            ".github/workflows/ci.yml": CI_OK,
            ".github/actions/restore-bundle-state/action.yml": self.ACTION_OK,
        }), [])

    def test_the_listed_action_recording_uploading_or_reading_a_branch_is_refused(self):
        for planted, expect in (
            ("python3 lib/bundle-bin-cache.py --root . record --out o", "records or uploads"),
            ("name: bundle-bins-x", "records or uploads"),
            ("python3 lib/bundle-bin-cache.py --root . restore --source branch", "other than next"),
        ):
            action = self.ACTION_OK + f"    - run: {planted}\n"
            faults = self.faults({".github/workflows/ci.yml": CI_OK, ".github/actions/restore-bundle-state/action.yml": action})
            self.assertTrue(any(expect in f for f in faults), planted)

    def test_bin_cache_only_for_listed_callers(self):
        ci = CI_OK + "  touched-tests:\n    steps:\n      - uses: ./.github/actions/restore-bundle-state\n        with:\n          bin-cache: \"true\"\n"
        self.assertEqual(self.faults({".github/workflows/ci.yml": ci}), [])
        planted = CI_OK + "  release-rollover:\n    steps:\n      - uses: ./.github/actions/restore-bundle-state\n        with:\n          bin-cache: true\n"
        faults = self.faults({".github/workflows/ci.yml": planted})
        self.assertTrue(any("release-rollover is not a listed caller" in f for f in faults))

    def test_release_side_workflow_turning_on_the_cache_is_refused(self):
        faults = self.faults({
            ".github/workflows/ci.yml": CI_OK,
            ".github/workflows/remote-node-build.yml": "jobs:\n  build:\n    steps:\n      - uses: ./.github/actions/restore-bundle-state\n        with:\n          bin-cache: 'true'\n",
        })
        self.assertTrue(any("release-side workflow turns on" in f for f in faults))

    def test_the_real_scope_data_and_tree_pass(self):
        root = HERE.parents[5] if "HERE" in globals() else Path(bbc.__file__).resolve().parents[5]
        if (root / ".github/workflows/ci.yml").is_file():
            self.assertEqual(bbc.scope_faults(root / ".github/workflows", root / ".github/actions"), [])

if __name__ == "__main__":
    unittest.main(verbosity=1)
