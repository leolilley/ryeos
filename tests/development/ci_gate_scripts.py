#!/usr/bin/env python3
"""Self-test for the merge-gate classifier and the web package digest check.

Builds throwaway git repositories; needs only git and python3.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

TOP = Path(__file__).resolve().parents[2]
DIGEST = TOP / ".ryeos/tools/ryeos/development/browser-assets-production/lib/web-package-source-digest.py"
CLASSIFY = TOP / ".ryeos/tools/ryeos/development/repository-validation/lib/classify-merge-gate.py"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


digest_mod = load("digest_mod", DIGEST)
classify_mod = load("classify_mod", CLASSIFY)


def git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(root), *args],
        check=True,
        capture_output=True,
    )


WORKSPACE_GUARD = "fn r() { let _ = std::fs::read_dir(workspace_root()); }\nfn workspace_root() {}\n"


def write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


class Classifier(unittest.TestCase):
    def repo(self, changed: dict[str, str], base: dict[str, str] | None = None) -> str:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        git(root, "init", "-q", "-b", "next")
        write(root, "README.md", "x")
        write(root, "crates/clients/rune/src/views.rs", "a")
        write(root, "Cargo.toml", '[workspace]\nmembers = ["crates/reader"]\n')
        write(root, "crates/reader/Cargo.toml", '[package]\nname = "pkg-reader"\nversion = "0"\n')
        write(root, "crates/reader/src/lib.rs", "")
        for name, text in (base or {}).items():
            write(root, name, text)
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "base")
        git(root, "update-ref", "refs/remotes/origin/next", "HEAD")
        git(root, "checkout", "-q", "-b", "work")
        for name, text in changed.items():
            write(root, name, text)
        git(root, "add", "-A")
        git(root, "commit", "-q", "--allow-empty", "-m", "change")
        return str(root)

    def run_classify(self, root: str) -> tuple[str, bool]:
        mode, _, _, bundles, _ = classify_mod.classify(root, "origin/next")
        return mode, bundles

    def test_ui_only(self):
        root = self.repo(
            {
                "crates/clients/rune/src/views.rs": "b",
                "crates/daemon/ryeos-ui/src/lib.rs": "c",
                ".ryeos/knowledge/ryeos/development/ui-development.md": "d",
            }
        )
        self.assertEqual(self.run_classify(root), ("ui-only", False))

    def test_ui_bundle_marks_bundles_changed(self):
        root = self.repo({"bundles/ryeos-ui/x.yaml": "k"})
        self.assertEqual(self.run_classify(root), ("ui-only", True))

    def test_unknown_path_is_full(self):
        root = self.repo({"crates/clients/rune/src/views.rs": "b", "crates/engine/x.rs": "c"})
        self.assertEqual(self.run_classify(root)[0], "full")

    READS_UI_DATA = (
        "#[test]\nfn t() {\n    let _ = std::fs::read_to_string(\"bundles/ryeos-ui/.ryeos/config/x/thread.yaml\");\n}\n"
    )

    def test_a_ui_path_read_by_a_package_the_ui_gate_does_not_run_is_full(self):
        root = self.repo(
            {"bundles/ryeos-ui/.ryeos/config/x/thread.yaml": "k"},
            base={"crates/reader/tests/reads.rs": self.READS_UI_DATA, "bundles/ryeos-ui/.ryeos/config/x/thread.yaml": "j"},
        )
        mode, _, reason, _, _ = classify_mod.classify(root, "origin/next")
        self.assertEqual(mode, "full")
        self.assertIn("pkg-reader reads bundles/ryeos-ui/.ryeos/config/x/thread.yaml", reason)

    def test_a_ui_path_nobody_outside_the_ui_gate_reads_stays_ui_only(self):
        root = self.repo(
            {"bundles/ryeos-ui/.ryeos/config/x/other.yaml": "k"},
            base={"crates/reader/tests/reads.rs": self.READS_UI_DATA},
        )
        self.assertEqual(classify_mod.classify(root, "origin/next")[0], "ui-only")

    def test_a_reader_selected_only_for_its_guards_runs_whole(self):
        root = self.repo(
            {"bundles/ryeos-ui/.ryeos/config/x/thread.yaml": "k"},
            base={
                "crates/reader/tests/reads.rs": self.READS_UI_DATA,
                "crates/bin/daemon/tests/e2e-coverage.toml": "[readers]\nfixture_globs = []\n",
            },
        )
        guard_only = [{"package": "pkg-reader", "manifest": None, "args": ["--test", "some_guard"]}]
        widened = classify_mod.add_reader_packages(root, ["bundles/ryeos-ui/.ryeos/config/x/thread.yaml"], guard_only)
        self.assertEqual({p["package"]: p["args"] for p in widened}, {"pkg-reader": []})
        untouched = [{"package": "pkg-reader", "manifest": None, "args": ["--test", "some_guard"]}]
        kept = classify_mod.add_reader_packages(root, ["bundles/ryeos-ui/.ryeos/config/x/unread.yaml"], untouched)
        self.assertEqual(kept[0]["args"], ["--test", "some_guard"])

    def test_other_bundle_is_full(self):
        root = self.repo({"bundles/other/x.yaml": "k"})
        self.assertEqual(self.run_classify(root), ("full", True))

    def test_ci_files_are_full(self):
        root = self.repo({"scripts/ci/x.sh": "k"})
        self.assertEqual(self.run_classify(root)[0], "full")

    def test_empty_diff_is_full(self):
        self.assertEqual(self.run_classify(self.repo({}))[0], "full")

    def test_missing_base_ref_is_full(self):
        root = self.repo({"crates/clients/rune/src/views.rs": "b"})
        self.assertEqual(classify_mod.classify(root, "origin/missing")[0], "full")

    def test_not_a_repository_is_full_via_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            done = subprocess.run(
                ["python3", "-I", str(CLASSIFY), "--root", tmp],
                capture_output=True,
                text=True,
            )
        self.assertEqual(done.returncode, 0)
        self.assertIn("mode=full", done.stdout.splitlines())

    def test_rename_out_of_ui_set_is_full(self):
        root = self.repo({})
        git(Path(root), "mv", "crates/clients/rune/src/views.rs", "elsewhere.rs")
        git(Path(root), "commit", "-q", "-m", "mv")
        self.assertEqual(self.run_classify(root)[0], "full")


class TouchedPackages(unittest.TestCase):
    """Which cargo packages a merge gate must test for a branch."""

    BASE_FILES = {
        "Cargo.toml": '[workspace]\nmembers = ["crates/a", "crates/bin/daemon"]\nexclude = ["crates/clients/rune"]\n',
        "crates/a/Cargo.toml": '[package]\nname = "pkg-a"\nversion = "0"\n',
        "crates/a/src/lib.rs": "pub fn f() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n        assert!(true);\n    }\n}\n",
        "crates/a/src/other.rs": "pub fn g() -> u8 {\n    1\n}\n",
        "crates/bin/daemon/Cargo.toml": '[package]\nname = "ryeosd"\nversion = "0"\n',
        "crates/bin/daemon/src/main.rs": "fn main() {}\n",
        "crates/bin/daemon/tests/one_e2e.rs": "// e2e\n",
        "crates/clients/rune/Cargo.toml": '[workspace]\n\n[package]\nname = "rune-client"\nversion = "0"\n',
        "crates/clients/rune/src/lib.rs": "pub fn r() {}\n",
        "docs/readme.md": "x",
    }

    def packages(self, changed: dict[str, str], rule: str = "narrow") -> list[dict]:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        git(root, "init", "-q", "-b", "next")
        for name, text in self.BASE_FILES.items():
            write(root, name, text)
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "base")
        git(root, "update-ref", "refs/remotes/origin/next", "HEAD")
        git(root, "checkout", "-q", "-b", "work")
        for name, text in changed.items():
            write(root, name, text)
        git(root, "add", "-A")
        git(root, "commit", "-q", "--allow-empty", "-m", "change")
        base = classify_mod.git(str(root), "merge-base", "HEAD", "origin/next").decode().strip()
        paths = sorted(
            n for n in classify_mod.git(str(root), "diff", "--name-only", "-z", base, "HEAD").decode().split("\0") if n
        )
        return classify_mod.touched_packages(str(root), base, paths, rule)

    def names(self, found: list[dict]) -> list[str]:
        return [entry["package"] for entry in found]

    def test_tests_dir_file_maps_to_its_crate(self):
        found = self.packages({"crates/a/tests/new_replay.rs": "#[test] fn t() {}\n"})
        self.assertEqual(found, [{"package": "pkg-a", "manifest": None, "args": []}])

    def test_cfg_test_hunk_maps_to_its_crate(self):
        lib = self.BASE_FILES["crates/a/src/lib.rs"].replace("assert!(true);", "assert!(1 == 1);")
        self.assertEqual(self.names(self.packages({"crates/a/src/lib.rs": lib})), ["pkg-a"])

    def test_added_test_function_in_test_module_maps(self):
        lib = self.BASE_FILES["crates/a/src/lib.rs"].replace(
            "    }\n}\n", "    }\n\n    #[test]\n    fn u() {}\n}\n"
        )
        self.assertEqual(self.names(self.packages({"crates/a/src/lib.rs": lib})), ["pkg-a"])

    def test_non_test_src_change_maps_to_none_under_narrow_rule(self):
        lib = self.BASE_FILES["crates/a/src/lib.rs"].replace("pub fn f() {}", "pub fn f() { let _ = 1; }")
        self.assertEqual(self.packages({"crates/a/src/lib.rs": lib, "crates/a/src/other.rs": "pub fn g() -> u8 { 2 }\n"}), [])

    def test_non_test_src_change_maps_under_wide_rule(self):
        found = self.packages({"crates/a/src/other.rs": "pub fn g() -> u8 { 2 }\n"}, rule="wide")
        self.assertEqual(self.names(found), ["pkg-a"])

    def test_rune_workspace_file_carries_its_manifest(self):
        found = self.packages({"crates/clients/rune/tests/snap.rs": "#[test] fn t() {}\n"})
        self.assertEqual(
            found,
            [{"package": "rune-client", "manifest": "crates/clients/rune/Cargo.toml", "args": []}],
        )

    def test_docs_only_change_maps_to_none(self):
        changed = {"docs/readme.md": "y", "crates/a/NOTES.md": "z"}
        self.assertEqual(self.packages(changed, rule="narrow"), [])
        self.assertEqual(self.packages(changed, rule="wide"), [])

    def test_daemon_e2e_is_limited(self):
        narrow = self.packages({"crates/bin/daemon/tests/one_e2e.rs": "// changed\n"})
        self.assertEqual(
            narrow[0]["args"], ["--test", "one_e2e", "--lib", "--bins", "--no-tests=pass"]
        )
        wide = self.packages({"crates/bin/daemon/src/main.rs": "fn main() { }\n"}, rule="wide")
        self.assertEqual(wide[0]["args"], ["--lib", "--bins", "--no-tests=pass"])

    def test_daemon_shared_test_helper_runs_whole_package(self):
        found = self.packages({"crates/bin/daemon/tests/common/mod.rs": "// helper\n"})
        self.assertEqual(found[0]["args"], [])

    def test_cfg_test_text_in_a_string_is_not_test_code(self):
        other = 'pub fn g() -> &\'static str {\n    "#[cfg(test)] mod tests { x }"\n}\n'
        self.assertEqual(self.packages({"crates/a/src/other.rs": other}), [])

    def test_cli_fault_prints_error_not_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            done = subprocess.run(
                ["python3", "-I", str(CLASSIFY), "--root", tmp], capture_output=True, text=True
            )
        self.assertIn("test_packages=ERROR", done.stdout.splitlines())


class E2ESelection(unittest.TestCase):
    """Which daemon end-to-end binaries a merge gate runs, from the coverage map."""

    MAP = (
        '[tests.one_e2e]\n\n'
        '[tests.two_e2e]\npaths = ["crates/k/src/proc/**"]\n\n'
        '[full_ci.crash]\nreason = "crash cut points"\npaths = ["crates/a/src/lib.rs"]\n\n'
        '[full_ci.process_scope]\nreason = "isolation"\npaths = ["crates/k/src/proc/**", "crates/bin/daemon/tests/two_e2e.rs"]\n\n'
        '[full_ci.init]\nreason = "init"\nclosure_of = "pkg-c"\npaths = ["bundles/*/.ryeos/node/commands/**", "tests/e2e/init-profiles/check.sh"]\n'
        '\n[merge_gate]\nsharded_budget_seconds = 3600\nshard_target_seconds = 3000\nshard_count_min = 2\nshard_count_max = 8\n'
    )
    BASE_FILES = {
        "Cargo.toml": '[workspace]\nmembers = ["crates/a", "crates/b", "crates/c", "crates/k", "crates/bin/daemon"]\n',
        "crates/a/Cargo.toml": '[package]\nname = "pkg-a"\nversion = "0"\n',
        "crates/a/src/lib.rs": "pub fn f() {}\n",
        "crates/b/Cargo.toml": '[package]\nname = "pkg-b"\nversion = "0"\n',
        "crates/b/src/lib.rs": "pub fn f() {}\n",
        "crates/c/Cargo.toml": '[package]\nname = "pkg-c"\nversion = "0"\n\n[dependencies]\npkg-b = { path = "../b" }\n',
        "crates/c/src/lib.rs": "pub fn f() {}\n",
        "tests/e2e/init-profiles/check.sh": "# init\n",
        "bundles/core/.ryeos/node/commands/init.yaml": "tokens: [init]\n",
        "crates/k/Cargo.toml": '[package]\nname = "pkg-k"\nversion = "0"\n',
        "crates/k/src/lib.rs": "pub fn f() {}\n",
        "crates/k/src/proc/mod.rs": "pub fn p() {}\n",
        "crates/bin/daemon/Cargo.toml": '[package]\nname = "ryeosd"\nversion = "0"\n\n[dependencies]\npkg-a = { path = "../../a" }\n\n[[test]]\nname = "one_e2e"\npath = "tests/one_e2e.rs"\n\n[[test]]\nname = "two_e2e"\npath = "tests/two_e2e.rs"\n',
        "crates/bin/daemon/src/main.rs": "fn main() {}\n",
        "crates/bin/daemon/tests/one_e2e.rs": "// e2e\n",
        "crates/bin/daemon/tests/two_e2e.rs": "// e2e\n",
        "crates/bin/daemon/tests/common/mod.rs": "// helper\n",
        "bundles/bundle-release/.ryeos/config/bundle-release/payload-ownership.yaml": "payloads:\n  - cargo_package: pkg-a\n",
        "crates/bin/daemon/tests/e2e-coverage.toml": MAP,
    }

    def repo(self, changed: dict[str, str], removed: tuple[str, ...] = ()) -> tuple[str, list[str]]:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        git(root, "init", "-q", "-b", "next")
        for name, text in self.BASE_FILES.items():
            write(root, name, text)
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "base")
        git(root, "update-ref", "refs/remotes/origin/next", "HEAD")
        git(root, "checkout", "-q", "-b", "work")
        for name, text in changed.items():
            write(root, name, text)
        for name in removed:
            (root / name).unlink()
        git(root, "add", "-A")
        git(root, "commit", "-q", "--allow-empty", "-m", "change")
        paths = [n for n in classify_mod.git(str(root), "diff", "--name-only", "-z", "origin/next", "HEAD").decode().split("\0") if n]
        return str(root), sorted(paths)

    def select(self, changed: dict[str, str], removed: tuple[str, ...] = ()) -> tuple[list[str], list[str]]:
        root, paths = self.repo(changed, removed)
        selected, uncovered, _ = classify_mod.select_e2e_tests(root, paths)
        return selected, uncovered

    def test_a_package_in_the_daemon_closure_selects_every_binary(self):
        self.assertEqual(self.select({"crates/a/src/lib.rs": "pub fn f() { }\n"}), (["one_e2e", "two_e2e"], []))

    def test_a_tree_with_no_payload_ownership_file_is_an_error_not_an_empty_closure(self):
        root, paths = self.repo({})
        (Path(root) / "bundles/bundle-release/.ryeos/config/bundle-release/payload-ownership.yaml").unlink()
        with self.assertRaises(FileNotFoundError):
            classify_mod.select_e2e_tests(root, ["crates/a/src/lib.rs"])
        faults, _ = classify_mod.check_e2e_coverage(root)
        self.assertTrue(any("whole closure cannot be read" in f for f in faults), faults)

    def test_a_path_glob_over_files_the_whole_closure_already_selects_is_refused(self):
        bad = self.MAP.replace('[tests.one_e2e]\n', '[tests.one_e2e]\npaths = ["crates/a/src/**"]\n', 1)
        root, _ = self.repo({"crates/bin/daemon/tests/e2e-coverage.toml": bad})
        faults, _ = classify_mod.check_e2e_coverage(root)
        self.assertTrue(any("crates/a/src/**" in f and "delete it" in f for f in faults), faults)
        root, _ = self.repo({})
        self.assertFalse(any("delete it" in f for f in classify_mod.check_e2e_coverage(root)[0]))

    def test_a_binary_the_daemon_tests_name_puts_its_package_in_the_closure(self):
        # pkg-b is not a dependency of the daemon; one test runs its binary by name.
        files = {"crates/b/src/main.rs": "fn main() {}\n",
                 "crates/bin/daemon/tests/one_e2e.rs": 'fn t() { run("pkg-b"); }\n'}
        root, paths = self.repo({**files, "crates/b/src/lib.rs": "pub fn f() { }\n"})
        selected, uncovered, _ = classify_mod.select_e2e_tests(root, ["crates/b/src/lib.rs"])
        self.assertEqual((selected, uncovered), (["one_e2e", "two_e2e"], []))
        self.assertIn("pkg-b", classify_mod.support_binary_packages(Path(root)))

    def test_path_glob_selects_and_other_paths_of_that_crate_do_not(self):
        self.assertEqual(self.select({"crates/k/src/proc/mod.rs": "pub fn p() { }\n"}), (["two_e2e"], []))
        self.assertEqual(self.select({"crates/k/src/lib.rs": "pub fn f() { }\n"}), ([], ["pkg-k"]))

    def test_uncovered_package_is_reported(self):
        self.assertEqual(self.select({"crates/b/src/lib.rs": "pub fn f() { }\n"}), ([], ["pkg-b"]))

    def test_a_directive_definition_change_selects_the_local_worker_route_test_in_this_tree(self):
        # next went red when a change to the crate that parses provider records
        # (R-77c) merged without the test that plants one: the map did not name
        # the crate for that test. A diff touching only that crate must select
        # it, and it must land in the process-scope job.
        top = str(TOP)
        selected, _, _ = classify_mod.select_e2e_tests(
            top, ["crates/kinds/directive-definition/src/provider_review.rs"]
        )
        self.assertIn("local_worker_route_e2e", selected)
        groups = classify_mod.routed_groups(
            classify_mod.load_e2e_coverage(TOP), ["local_worker_route_e2e"]
        )
        self.assertEqual([g["isolation"] for g in groups], ["process_scope"])

    @staticmethod
    def unowned_path_module_faults(only_family: str | None = None) -> tuple[int, list[str]]:
        """Every `#[path]` module of a daemon test that no package owns, and the
        faults where a change to it does not select a test that uses it.

        A test file's own `#[path]` module must select that test. A family's
        main.rs declares support modules at its crate root; each must select every
        module of the family that uses it, by `crate::<module>` (alone or in a
        `crate::{...}` list) or by `use crate::*`, because the shards run only the
        selected modules. With only_family, only that family's main.rs is read."""
        top = str(TOP)
        layout = classify_mod.e2e_layout(TOP)
        names = set(layout)
        families = set(layout.values())
        seen, faults = 0, []
        for test in sorted((TOP / "crates/bin/daemon/tests").rglob("*.rs")):
            family_main = test.name == "main.rs" and test.parent.name in families
            if only_family is not None and not (family_main and test.parent.name == only_family):
                continue
            if not family_main and test.stem not in names:
                continue
            text = test.read_text()
            modules = {
                name: (test.parent / f"{name}.rs").read_text()
                for name, family in layout.items()
                if family_main and family == test.parent.name
            }
            for target, module in re.findall(r'^\s*#\[path = "([^"]+)"\]\s*(?:#\[[^\n]*\]\s*)*mod (\w+);', text, re.M):
                included = (test.parent / target).resolve()
                if not included.is_file():
                    continue
                rel = included.relative_to(TOP).as_posix()
                if classify_mod.owning_package(TOP, rel) is not None:
                    continue
                seen += 1
                if family_main:
                    uses = re.compile(r"\bcrate::(?:" + module + r"\b|\*|\{[^}]*\b" + module + r"\b)")
                    users = {name for name, source in modules.items() if uses.search(source)}
                    if not users:
                        faults.append(f"{rel} is declared in {test.relative_to(TOP)} but no module of the family uses it")
                        continue
                else:
                    users = {test.stem}
                selected, _, _ = classify_mod.select_e2e_tests(top, [rel])
                missing = sorted(users - set(selected))
                if missing:
                    faults.append(f"{rel} is used by {missing} ({test.relative_to(TOP)}) but a change to it selects them not")
        return seen, faults

    def test_a_file_outside_every_package_a_daemon_test_includes_selects_that_test_in_this_tree(self):
        # A merge gate dispatched on a branch whose only change was a file under
        # tests/e2e/external-execution/support/ selected 0 daemon test binaries:
        # those files are `#[path]` modules of daemon tests, belong to no package,
        # and no map entry named them. Every `#[path]` module of a daemon test
        # (top-level files, and the support modules a family's main.rs declares)
        # that no package owns must select each test that uses it.
        seen, faults = self.unowned_path_module_faults()
        self.assertEqual(faults, [])
        self.assertGreater(seen, 25)

    def test_a_family_support_module_missing_from_a_users_entry_is_a_fault(self):
        # Planted: the restart test's coverage entry loses its signed_bundle path.
        # The leased test still names it, so a change to it selects the family, but
        # the shards would not run the restart test: that must be a fault.
        real = classify_mod.load_e2e_coverage
        dropped = "tests/e2e/external-execution/support/signed_bundle.rs"

        def without_path(top):
            coverage = real(top)
            entry = coverage["external_adapter_restart_e2e"]
            self.assertIn(dropped, entry["paths"])
            entry["paths"] = [p for p in entry["paths"] if p != dropped]
            return coverage

        from unittest import mock

        with mock.patch.object(classify_mod, "load_e2e_coverage", without_path):
            _, faults = self.unowned_path_module_faults(only_family="external_adapter")
        self.assertEqual(len(faults), 1, faults)
        self.assertIn(dropped, faults[0])
        self.assertIn("external_adapter_restart_e2e", faults[0])

    def test_a_package_owned_file_selects_what_it_did_before_the_unowned_rule_in_this_tree(self):
        # Only a file no Cargo package owns may start reading the map's `paths`;
        # a package-owned file selects as it always did (here by the daemon's whole closure), and an unowned file no entry
        # names selects nothing and is not reported as an uncovered package.
        top = str(TOP)
        worker = "tests/e2e/external-execution/synthetic-lifecycle-adapter/src/bin/local_route_worker.rs"
        self.assertEqual(
            classify_mod.select_e2e_tests(top, [worker])[:2],
            (sorted(classify_mod.e2e_layout(TOP)), []),
        )
        unowned = sorted(p for p in (TOP / "tests/e2e/external-execution/fixtures").rglob("*") if p.is_file())[0]
        self.assertEqual(
            classify_mod.select_e2e_tests(top, [str(unowned.relative_to(TOP))])[:2], ([], [])
        )

    def test_changed_test_binary_selects_itself(self):
        self.assertEqual(self.select({"crates/bin/daemon/tests/two_e2e.rs": "// changed\n"}), (["two_e2e"], []))

    def test_removed_test_binary_selects_nothing(self):
        self.assertEqual(self.select({}, removed=("crates/bin/daemon/tests/two_e2e.rs",)), ([], []))

    def test_daemon_source_and_shared_helpers_select_everything(self):
        everything = (["one_e2e", "two_e2e"], [])
        self.assertEqual(self.select({"crates/bin/daemon/src/main.rs": "fn main() { }\n"}), everything)
        self.assertEqual(self.select({"crates/bin/daemon/tests/common/mod.rs": "// changed\n"}), everything)
        self.assertEqual(self.select({"crates/bin/daemon/Cargo.toml": '[package]\nname = "ryeosd"\nversion = "1"\n'}), everything)

    def test_docs_and_the_map_itself_select_nothing(self):
        self.assertEqual(self.select({"crates/a/README.md": "x"}), ([], []))
        self.assertEqual(self.select({"crates/bin/daemon/tests/e2e-coverage.toml": self.MAP + "\n"}), ([], []))

    def test_broken_map_is_an_error_not_none(self):
        root, paths = self.repo({"crates/bin/daemon/tests/e2e-coverage.toml": "[tests.one_e2e]\nwhat = 1\n",
                                 "crates/a/src/lib.rs": "pub fn f() { }\n"})
        with self.assertRaises(ValueError):
            classify_mod.select_e2e_tests(root, paths)
        done = subprocess.run(["python3", "-I", str(CLASSIFY), "--root", root], capture_output=True, text=True)
        self.assertIn("e2e_tests=ERROR", done.stdout.splitlines())

    def test_cli_prints_selection_and_shards(self):
        root, _ = self.repo({"crates/a/src/lib.rs": "pub fn f() { }\n", "crates/b/src/lib.rs": "pub fn f() { }\n"})
        out = subprocess.run(["python3", "-I", str(CLASSIFY), "--root", root], capture_output=True, text=True).stdout.splitlines()
        self.assertIn('e2e_tests=["one_e2e","two_e2e"]', out)
        self.assertIn("e2e_shards=[1]", out)
        self.assertIn('e2e_uncovered=["pkg-b"]', out)

    def suites(self, changed: dict[str, str], removed: tuple[str, ...] = ()) -> dict[str, bool]:
        root, paths = self.repo(changed, removed)
        return {n: on for n, (on, _) in classify_mod.select_full_ci_suites(root, paths).items()}

    def test_full_ci_suites_are_selected_only_by_their_declared_paths(self):
        self.assertEqual(self.suites({"crates/k/src/proc/mod.rs": "pub fn p() { }\n"}), {"process_scope": True, "crash": False, "init": False})
        self.assertEqual(self.suites({"crates/a/src/lib.rs": "pub fn f() { }\n"}), {"process_scope": False, "crash": True, "init": False})
        self.assertEqual(self.suites({"crates/k/src/lib.rs": "pub fn f() { }\n"}), {"process_scope": False, "crash": False, "init": False})
        self.assertEqual(self.suites({"crates/bin/daemon/tests/two_e2e.rs": "// changed\n"})["process_scope"], True)

    def test_the_shipped_map_selects_process_scope_for_a_node_policy_change_alone(self):
        # A node policy schema change can break a fixture the process-scope
        # native probe builds, so a diff of only that source selects the job.
        for path in (
            "crates/engine/ryeos-node-runtime/src/node_policy/sections/authority_log.rs",
            "crates/engine/ryeos-node-runtime/src/node_policy/mod.rs",
        ):
            selected = classify_mod.select_full_ci_suites(str(TOP), [path])
            self.assertTrue(selected["process_scope"][0], path)

    def test_the_shipped_map_selects_process_scope_for_the_guest_wire_probe_and_the_owner_start_it_runs(self):
        # The native job builds and runs the guest wire verifier's probe against the owner, launcher and supervisor
        # products and the engine's owner start: a change to any of them selects it (a plain gate once skipped it).
        for path in (
            "crates/tools/guest-wire-verifier/src/guest/mod.rs",
            "crates/tools/guest-wire-verifier/src/guest/owner.rs",
            "crates/tools/guest-wire-verifier/tests/native.rs",
            "crates/tools/external-guest-occurrence-owner/src/main.rs",
            "crates/tools/external-candidate-launcher/src/main.rs",
            "crates/tools/external-candidate-supervisor/src/lib.rs",
            "crates/engine/ryeos-external-execution/src/guest_owner_start.rs",
        ):
            selected = classify_mod.select_full_ci_suites(str(TOP), [path])
            self.assertTrue(selected["process_scope"][0], path)
        for path in (
            "crates/tools/web-tools/src/lib.rs",
            "crates/engine/ryeos-engine/src/lib.rs",
        ):
            self.assertFalse(classify_mod.select_full_ci_suites(str(TOP), [path])["process_scope"][0], path)

    def test_the_shipped_map_selects_process_scope_for_the_launch_failure_slot_the_root_test_runs(self):
        # The native job's root group runs the dropped-account test of the launch-failure slot: a change to the
        # slot, its tests or the launcher that uses it selects the job (a plain gate once skipped it).
        for path in (
            "crates/daemon/ryeos-node/src/launch_failure_slot.rs",
            "crates/daemon/ryeos-node/src/launch_failure_slot_tests.rs",
            "crates/daemon/ryeos-node/src/supervision.rs",
        ):
            selected = classify_mod.select_full_ci_suites(str(TOP), [path])
            self.assertTrue(selected["process_scope"][0], path)
        self.assertFalse(
            classify_mod.select_full_ci_suites(str(TOP), ["crates/daemon/ryeos-node/src/status.rs"])["process_scope"][0]
        )

    def test_the_shipped_map_selects_process_scope_for_a_file_naming_a_test_isolation_constructor(self):
        # The guest relay loopback test is no longer a listed path: it names
        # the constructor, and so does a fixture file nobody has listed.
        loopback = "crates/engine/ryeos-executor/src/execution/persistent_session/guest_relay_loopback_tests.rs"
        selected = classify_mod.select_full_ci_suites(str(TOP), [loopback])
        self.assertTrue(selected["process_scope"][0])
        self.assertIn("names load_test", selected["process_scope"][1])
        root, paths = self.repo({
            "crates/k/src/fixture_new.rs": "fn f() { load_test_execution_isolation(a, b, c, d); }\n",
        })
        coverage = Path(root) / "crates/bin/daemon/tests/e2e-coverage.toml"
        text = coverage.read_text().replace(
            '[full_ci.process_scope]\nreason = "isolation"\n',
            '[full_ci.process_scope]\nreason = "isolation"\ntokens = ["load_test_execution_isolation"]\n')
        coverage.write_text(text)
        chosen = classify_mod.select_full_ci_suites(root, paths)
        self.assertTrue(chosen["process_scope"][0])
        plain = classify_mod.select_full_ci_suites(str(TOP), ["crates/engine/ryeos-engine/src/lib.rs"])
        self.assertFalse(plain["process_scope"][0])

    def test_full_ci_suites_with_no_changed_path_are_selected(self):
        root, _ = self.repo({})
        result = classify_mod.select_full_ci_suites(root, [])
        self.assertTrue(all(on for on, _ in result.values()))

    def test_the_init_suite_is_selected_by_its_paths_its_glob_and_its_closure(self):
        # A path the suite lists, a command item the glob finds (a planted one needs no entry), a file
        # of the package the job builds and a file of a package that package depends on.
        for changed in (
            {"tests/e2e/init-profiles/check.sh": "# changed\n"},
            {"bundles/core/.ryeos/node/commands/init.yaml": "tokens: [init, changed]\n"},
            {"bundles/core/.ryeos/node/commands/planted-lifecycle.yaml": "tokens: [planted]\n"},
            {"crates/c/src/lib.rs": "pub fn f() { }\n"},
            {"crates/b/src/lib.rs": "pub fn f() { }\n"},
        ):
            self.assertTrue(self.suites(changed)["init"], list(changed))
        # Neither a package outside the closure nor a command item outside the glob selects it.
        for changed in (
            {"crates/k/src/lib.rs": "pub fn f() { }\n"},
            {"crates/a/src/lib.rs": "pub fn f() { }\n"},
            {"bundles/core/.ryeos/node/other/x.yaml": "x: 1\n"},
        ):
            self.assertFalse(self.suites(changed)["init"], list(changed))
        root, paths = self.repo({"crates/b/src/lib.rs": "pub fn f() { }\n"})
        reason = classify_mod.select_full_ci_suites(root, paths)["init"][1]
        self.assertIn("crates/b/src/lib.rs is in pkg-b", reason)
        self.assertIn("pkg-c", reason)

    def test_a_closure_of_that_is_not_a_package_is_an_error(self):
        bad = self.MAP.replace('closure_of = "pkg-c"', 'closure_of = "no-such-package"')
        root, paths = self.repo({"crates/bin/daemon/tests/e2e-coverage.toml": bad, "crates/b/src/lib.rs": "pub fn f() { }\n"})
        with self.assertRaises(ValueError):
            classify_mod.select_full_ci_suites(root, paths)
        out = subprocess.run(["python3", "-I", str(CLASSIFY), "--root", root], capture_output=True, text=True).stdout.splitlines()
        self.assertIn("init=ERROR", out)

    def test_the_shipped_map_selects_the_real_init_job_for_the_files_that_can_break_it(self):
        # The row's three examples, then a crate deeper in the CLI's closure (the engine), then a
        # file the job's own script and wiring read. A file of a crate the CLI is not built from
        # (the browser client) and a doc do not select it.
        for path in (
            "bundles/core/.ryeos/node/commands/init.yaml",
            "bundles/core/.ryeos/node/commands/node-host-setup.yaml",
            "crates/bin/cli/src/dispatcher.rs",
            "crates/engine/ryeos-engine/src/lib.rs",
            "tests/e2e/init-profiles/check.sh",
            "scripts/pkg/bundle-sets.sh",
            "bundles/.ryeos/node/init/profiles/standard.yaml",
        ):
            selected = classify_mod.select_full_ci_suites(str(TOP), [path])
            self.assertTrue(selected["init"][0], path)
        for path in ("README.md", "crates/clients/ryeos-client-runtime/src/lib.rs"):
            selected = classify_mod.select_full_ci_suites(str(TOP), [path])
            self.assertFalse(selected["init"][0], (path, selected["init"]))

    def test_the_init_suite_names_the_package_the_job_builds(self):
        # The package is data beside the job: the suite's `closure_of` must be exactly the package(s)
        # the `init-profiles` job compiles, so a job that starts building another binary fails here.
        import yaml

        jobs = yaml.safe_load((TOP / ".github/workflows/ci.yml").read_text())["jobs"]
        built = set()
        for step in jobs["init-profiles"]["steps"]:
            for line in str(step.get("run", "")).splitlines():
                if re.match(r"\s*cargo (build|test|run)\b", line):
                    built |= set(re.findall(r"(?:^|\s)-p\s+([\w-]+)", line))
        closure_of = classify_mod.load_full_ci(TOP)["init"]["closure_of"]
        self.assertEqual(built, {closure_of}, "the job builds a different package than [full_ci.init].closure_of names")

    def test_broken_full_ci_table_is_an_error_not_none(self):
        bad = self.MAP.split("[full_ci.process_scope]")[0] + '[full_ci.process_scope]\nreason = "x"\n'
        root, paths = self.repo({"crates/bin/daemon/tests/e2e-coverage.toml": bad, "crates/b/src/lib.rs": "pub fn f() { }\n"})
        with self.assertRaises(ValueError):
            classify_mod.select_full_ci_suites(root, paths)
        out = subprocess.run(["python3", "-I", str(CLASSIFY), "--root", root], capture_output=True, text=True).stdout.splitlines()
        self.assertIn("process_scope=ERROR", out)
        self.assertIn("crash=ERROR", out)

    def test_cli_prints_the_full_ci_suites(self):
        root, _ = self.repo({"crates/k/src/proc/mod.rs": "pub fn p() { }\n"})
        out = subprocess.run(["python3", "-I", str(CLASSIFY), "--root", root], capture_output=True, text=True).stdout.splitlines()
        self.assertIn("process_scope=true", out)
        self.assertIn("crash=false", out)

    def test_every_test_binary_gated_on_the_crash_feature_is_run_by_the_crash_chain(self):
        # A cfg naming the feature, on a whole file or on one item, in a top-level test file or
        # anywhere under a test directory (its binary is the directory), empties those tests in
        # the ordinary archive; only a crash phase builds them with the feature. tests/common/
        # is shared support and is not a binary.
        tests = TOP / "crates/bin/daemon/tests"
        cfg = re.compile(r'cfg\([^\n]*crash-qualification-test-support')
        gated = set()
        for f in tests.rglob("*.rs"):
            relative = f.relative_to(tests)
            if relative.parts[0] == "common":
                continue
            if cfg.search(f.read_text()):
                gated.add(relative.parts[0] if len(relative.parts) > 1 else f.stem)
        chain = classify_mod.crash_chain_binaries(TOP)
        self.assertIn("live_root_resume_e2e", gated)
        self.assertIn("handoff_crash_recovery_e2e", gated)
        self.assertEqual(sorted(n for n in gated if n not in chain), [],
                         "a test binary that compiles empty without the crash feature runs nowhere unless a crash phase names it")

    def test_a_change_to_the_event_type_registry_selects_the_timeline_coverage_test(self):
        packages = classify_mod.add_reader_packages(str(TOP), ["crates/state/ryeos-state/src/event_types.rs"], [])
        self.assertIn("ryeos-timeline", {p["package"] for p in packages})

    def classify_crash(self, chain_binaries: str) -> list[str]:
        gate = f'#!/usr/bin/env bash\nif [[ "$1" == "--list-crash-binaries" ]]; then printf "%s\\n" {chain_binaries}; fi\n'
        root, _ = self.repo({"crates/bin/daemon/tests/common/mod.rs": "// changed\n", "scripts/gate.sh": gate})
        return subprocess.run(["python3", "-I", str(CLASSIFY), "--root", root], capture_output=True, text=True).stdout.splitlines()

    def test_a_selection_naming_a_crash_chain_binary_turns_the_chain_on(self):
        out = self.classify_crash("one_e2e")
        self.assertIn("crash=true", out)
        self.assertIn("e2e_binaries=" + json.dumps(["one_e2e", "two_e2e"], separators=(",", ":")), out)

    def test_a_selection_naming_no_crash_chain_binary_leaves_the_chain_off(self):
        self.assertIn("crash=false", self.classify_crash("not_selected_e2e"))

    def test_shard_count_steps(self):
        self.assertEqual([classify_mod.e2e_shard_count(n) for n in (1, 8, 9, 30, 31, 200)], [1, 1, 2, 2, 4, 4])

    def test_glob(self):
        g = classify_mod.glob_regex
        self.assertTrue(g("a/**/c.rs").match("a/c.rs"))
        self.assertTrue(g("a/**/c.rs").match("a/b/x/c.rs"))
        self.assertTrue(g("a/**").match("a/b/c"))
        self.assertFalse(g("a/*.rs").match("a/b/c.rs"))
        self.assertFalse(g("a/b").match("a/bc"))

    def test_selection_marks_a_shared_build_input_whole_repository_and_an_ordinary_change_not(self):
        seconds = {str(classify_mod.TEST_SECONDS): "seconds:\n  pkg-a: 100.0\n  pkg-b: 200.0\n"}
        whole, _ = self.repo({**seconds, "Cargo.lock": "# lock\n"})
        sel = classify_mod.selection(whole, "origin/next", ["Cargo.lock"], "full", "narrow", "x")
        self.assertEqual((sel["test_whole"], sel["test_shard_total"]), ("true", 8))
        # The shared input has no owning package, so nothing is selected; the gate still runs the sharded jobs.
        self.assertEqual((sel["test_packages"], sel["test_sharded"]), ("[]", "true"))
        ordinary, _ = self.repo({**seconds, "crates/a/src/lib.rs": "pub fn f() { /* edit */ }\n"})
        sel = classify_mod.selection(ordinary, "origin/next", ["crates/a/src/lib.rs"], "full", "wide", "x")
        self.assertEqual(sel["test_whole"], "false", sel["whole_reason"])
        self.assertEqual(sel["test_shard_total"], 2)  # 100 s selected, the floor

    def test_a_run_marked_whole_by_a_fault_is_sharded_even_for_a_small_change(self):
        lacking = "".join(line + "\n" for line in self.MAP.splitlines() if not line.startswith("shard_count_max"))
        seconds = {str(classify_mod.TEST_SECONDS): "seconds:\n  pkg-a: 100.0\n  pkg-b: 200.0\n"}
        root, _ = self.repo({**seconds, "crates/bin/daemon/tests/e2e-coverage.toml": lacking,
                             "crates/a/src/lib.rs": "pub fn f() { /* edit */ }\n"})
        sel = classify_mod.selection(root, "origin/next", ["crates/a/src/lib.rs"], "full", "wide", "x")
        self.assertEqual((sel["test_whole"], sel["test_sharded"]), ("true", "true"), sel["whole_reason"])
        self.assertIn("failed", sel["whole_reason"])

    def test_the_static_check_fails_a_coverage_map_missing_a_shard_setting(self):
        for key in ("shard_target_seconds", "shard_count_min", "shard_count_max", "sharded_budget_seconds"):
            lacking = "".join(line + "\n" for line in self.MAP.splitlines() if not line.startswith(key))
            root, _ = self.repo({"crates/bin/daemon/tests/e2e-coverage.toml": lacking})
            faults = classify_mod.check_e2e_coverage(root)[0]
            self.assertTrue(any(key in f for f in faults), (key, faults))
        root, _ = self.repo({})
        self.assertEqual(classify_mod.check_e2e_coverage(root)[0], [])

    def test_lint(self):
        root, _ = self.repo({})
        self.assertEqual(classify_mod.check_e2e_coverage(root), ([], ["pkg-b", "pkg-c"]))
        bad = (
            '[tests.one_e2e]\n\n'
            '[tests.gone_e2e]\npaths = ["crates/zz/**"]\n'
        )
        root, _ = self.repo({"crates/bin/daemon/tests/e2e-coverage.toml": bad})
        faults, _ = classify_mod.check_e2e_coverage(root)
        joined = "\n".join(faults)
        for needle in ("tests/two_e2e.rs has no", "[tests.gone_e2e] names no test file", "matches no tracked file", "needs exactly [full_ci."):
            self.assertIn(needle, joined)
        done = subprocess.run(["python3", "-I", str(CLASSIFY), "--root", root, "--check-e2e-coverage"], capture_output=True, text=True)
        self.assertEqual(done.returncode, 1)


class E2ECoversGone(unittest.TestCase):
    """The map keeps no per-test package list: `covers` is refused."""

    def test_a_covers_list_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, classify_mod.E2E_COVERAGE, '[tests.x]\ncovers = ["pkg-a"]\n')
            with self.assertRaises(ValueError) as caught:
                classify_mod.load_e2e_coverage(root)
            self.assertIn("`covers` is gone", str(caught.exception))


class E2EFamilySelection(unittest.TestCase):
    """Daemon tests that are modules of a family binary (tests/<family>/main.rs)."""

    repo = E2ESelection.repo
    select = E2ESelection.select

    MAP = E2ESelection.MAP + (
        '\n[tests.three_e2e]\n\n'
        '[tests.four_e2e]\npaths = ["crates/k/src/lib.rs"]\n'
    )
    BASE_FILES = {
        **E2ESelection.BASE_FILES,
        "crates/bin/daemon/tests/fam/main.rs": "mod four_e2e;\nmod three_e2e;\n",
        "crates/bin/daemon/tests/fam/three_e2e.rs": "// module\n",
        "crates/bin/daemon/tests/fam/four_e2e.rs": "// module\n",
        "crates/bin/daemon/tests/e2e-coverage.toml": MAP,
    }

    def binaries_and_filter(self, selected):
        root, _ = self.repo({})
        return classify_mod.e2e_binaries_and_filter(classify_mod.e2e_layout(Path(root)), selected)

    def test_layout_reads_family_membership_from_main_rs(self):
        root, _ = self.repo({})
        self.assertEqual(classify_mod.e2e_layout(Path(root)),
                         {"one_e2e": None, "two_e2e": None, "three_e2e": "fam", "four_e2e": "fam"})

    def test_a_changed_module_selects_only_that_module(self):
        self.assertEqual(self.select({"crates/bin/daemon/tests/fam/three_e2e.rs": "// changed\n"}), (["three_e2e"], []))

    def test_a_package_in_the_daemon_closure_selects_the_module_too(self):
        self.assertEqual(self.select({"crates/a/src/lib.rs": "pub fn f() { }\n"}),
                         (["four_e2e", "one_e2e", "three_e2e", "two_e2e"], []))

    def test_a_changed_family_main_selects_the_whole_family(self):
        self.assertEqual(self.select({"crates/bin/daemon/tests/fam/main.rs": "mod four_e2e;\nmod three_e2e;\n// x\n"}),
                         (["four_e2e", "three_e2e"], []))

    def test_a_helper_in_a_family_directory_selects_everything(self):
        selected, _ = self.select({"crates/bin/daemon/tests/fam/helper.rs": "// helper\n"})
        self.assertEqual(selected, ["four_e2e", "one_e2e", "three_e2e", "two_e2e"])

    def test_binaries_and_filter_run_only_the_selected_modules(self):
        self.assertEqual(self.binaries_and_filter(["three_e2e", "one_e2e"]),
                         (["fam", "one_e2e"], "binary(one_e2e) | (binary(fam) & test(/^(three_e2e)::/))"))
        self.assertEqual(self.binaries_and_filter(["four_e2e", "three_e2e"]),
                         (["fam"], "(binary(fam) & test(/^(four_e2e|three_e2e)::/))"))

    def test_narrow_rule_runs_the_family_binary_for_a_changed_module(self):
        root, paths = self.repo({"crates/bin/daemon/tests/fam/three_e2e.rs": "// changed\n"})
        found = classify_mod.touched_packages(root, "origin/next", paths, "narrow")
        args = next(e["args"] for e in found if e["package"] == "ryeosd")
        self.assertEqual(args[:2], ["--test", "fam"])

    def test_lint(self):
        root, _ = self.repo({})
        self.assertEqual(classify_mod.check_e2e_coverage(root)[0], [])

    def test_a_standalone_test_without_its_cargo_entry_is_refused(self):
        manifest = '[package]\nname = "ryeosd"\nversion = "0"\n\n[[test]]\nname = "one_e2e"\npath = "tests/one_e2e.rs"\n'
        root, _ = self.repo({"crates/bin/daemon/Cargo.toml": manifest})
        self.assertIn("tests/two_e2e.rs is its own test binary but has no [[test]] entry",
                      "\n".join(classify_mod.check_e2e_coverage(root)[0]))

    def test_a_module_file_missing_from_its_family_is_refused(self):
        root, _ = self.repo({"crates/bin/daemon/tests/fam/main.rs": "mod four_e2e;\n"})
        faults = "\n".join(classify_mod.check_e2e_coverage(root)[0])
        self.assertIn("tests/fam/three_e2e.rs is not declared `mod three_e2e;`", faults)
        self.assertIn("[tests.three_e2e] names no test file", faults)

    def test_a_path_helper_in_main_rs_is_not_a_test_module(self):
        main = '// helpers\nuse ryeosd::test_support as common;\n#[path = "../common/mod.rs"]\nmod rig;\n\nmod four_e2e;\nmod three_e2e;\n'
        root, _ = self.repo({"crates/bin/daemon/tests/fam/main.rs": main})
        self.assertEqual(classify_mod.e2e_layout(Path(root)),
                         {"one_e2e": None, "two_e2e": None, "three_e2e": "fam", "four_e2e": "fam"})
        self.assertEqual(classify_mod.check_e2e_coverage(root)[0], [])

    def test_a_declared_module_without_its_file_is_refused(self):
        root, _ = self.repo({}, removed=("crates/bin/daemon/tests/fam/four_e2e.rs",))
        self.assertIn("declares `mod four_e2e;` but tests/fam/four_e2e.rs does not exist",
                      "\n".join(classify_mod.check_e2e_coverage(root)[0]))


class TestSharding(unittest.TestCase):
    """A merge gate shards the changed crates' tests when their measured seconds exceed the budget."""

    SECONDS = ("seconds:\n  pkg-a: 100.0\n  pkg-a::one: 900.0\n  pkg-a::bin/tool: 10.0\n"
               "  pkg-b: 3000.0\n  pkg-c: 50.0\n")

    def root(self, seconds=SECONDS, merge_gate="[merge_gate]\nsharded_budget_seconds = 3600\n"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / classify_mod.TEST_SECONDS).parent.mkdir(parents=True)
        (root / classify_mod.TEST_SECONDS).write_text(seconds)
        (root / classify_mod.E2E_COVERAGE).parent.mkdir(parents=True)
        (root / classify_mod.E2E_COVERAGE).write_text('[tests.x]\n\n' + merge_gate)
        return root

    @staticmethod
    def entry(package, *args):
        return {"package": package, "manifest": None, "args": list(args)}

    def test_a_whole_package_counts_all_its_binaries(self):
        _, reason = classify_mod.test_sharding(self.root(), [self.entry("pkg-a")])
        self.assertIn("1010 s of measured tests selected", reason)

    def test_named_test_binaries_count_only_themselves(self):
        _, reason = classify_mod.test_sharding(self.root(), [self.entry("pkg-a", "--test", "one")])
        self.assertIn("900 s of measured tests selected", reason)

    def test_lib_and_bins_count_the_unit_tests_only(self):
        _, reason = classify_mod.test_sharding(self.root(), [self.entry("pkg-a", "--lib", "--bins", "--no-tests=pass")])
        self.assertIn("110 s of measured tests selected", reason)

    def test_an_argument_it_cannot_narrow_by_counts_the_whole_package(self):
        _, reason = classify_mod.test_sharding(self.root(), [self.entry("pkg-a", "--features", "x")])
        self.assertIn("1010 s of measured tests selected", reason)

    def test_a_selection_under_the_budget_keeps_the_changed_crates_job(self):
        sharded, reason = classify_mod.test_sharding(self.root(), [self.entry("pkg-a"), self.entry("pkg-c")])
        self.assertFalse(sharded)
        self.assertIn("1060 s of measured tests selected, budget 3600 s", reason)

    def test_a_selection_over_the_budget_shards(self):
        sharded, reason = classify_mod.test_sharding(self.root(), [self.entry("pkg-a"), self.entry("pkg-b")])
        self.assertTrue(sharded)
        self.assertIn("4010 s of measured tests selected, budget 3600 s, 99% of the workspace's 4060 s", reason)

    def test_an_unmeasured_package_counts_as_the_mean(self):
        # the mean measured package is 4060 / 3 s
        sharded, reason = classify_mod.test_sharding(self.root(), [self.entry("pkg-b"), self.entry("pkg-new")])
        self.assertTrue(sharded)
        self.assertIn("4353 s of measured tests selected", reason)

    def test_a_missing_or_bad_budget_is_a_fault(self):
        for table in ("", "[merge_gate]\nsharded_budget_seconds = 0\n", "[merge_gate]\nsharded_budget_seconds = 1\nextra = 2\n"):
            with self.assertRaises(ValueError):
                classify_mod.test_sharding(self.root(merge_gate=table), [self.entry("pkg-a")])

    def test_empty_seconds_data_is_a_fault(self):
        with self.assertRaises(ValueError):
            classify_mod.test_sharding(self.root(seconds="seconds:\n"), [self.entry("pkg-a")])

    def test_the_shipped_budget_reads(self):
        self.assertEqual(classify_mod.sharded_budget(TOP), 3600.0)

    def test_a_shared_build_input_is_a_whole_repository_change(self):
        for path in ("Cargo.lock", "Cargo.toml", "rust-toolchain.toml", ".cargo/config.toml"):
            self.assertIn(path, classify_mod.whole_repository(["crates/a/src/lib.rs", path]))

    def test_the_size_of_a_selection_never_makes_a_change_whole_repository(self):
        self.assertIsNone(classify_mod.whole_repository(["crates/a/src/lib.rs", "crates/b/Cargo.toml", "docs/x.md"]))
        self.assertIsNone(classify_mod.whole_repository([]))

    POLICY = (3000.0, 2, 8)

    def test_the_shard_count_follows_the_selected_seconds(self):
        count = classify_mod.test_shard_count
        self.assertEqual(count(3700.0, self.POLICY), 2)  # at least the floor
        self.assertEqual(count(9000.0, self.POLICY), 3)
        self.assertEqual(count(9001.0, self.POLICY), 4)
        self.assertEqual(count(99999.0, self.POLICY), 8)  # never more than the ceiling
        self.assertEqual(count(0.0, self.POLICY), 8)  # nothing measured: the ceiling
        self.assertEqual(count(9000.0, (3000.0, 3, 5)), 3)
        self.assertEqual(count(50000.0, (3000.0, 3, 5)), 5)

    def test_the_shard_policy_reads_and_each_key_is_required(self):
        full = "[merge_gate]\nsharded_budget_seconds = 3600\nshard_target_seconds = 2500\nshard_count_min = 2\nshard_count_max = 6\n"
        self.assertEqual(classify_mod.shard_policy(self.root(merge_gate=full)), (2500.0, 2, 6))
        for key in ("shard_target_seconds", "shard_count_min", "shard_count_max"):
            lacking = "".join(line + "\n" for line in full.splitlines() if not line.startswith(key))
            with self.assertRaises(ValueError) as caught:
                classify_mod.shard_policy(self.root(merge_gate=lacking))
            self.assertIn(key, str(caught.exception))
        for bad in ("shard_target_seconds = 0", "shard_target_seconds = true", "shard_count_min = 0",
                    "shard_count_max = 2.5", "shard_count_min = 7"):
            key = bad.split(" ")[0]
            changed = "".join((bad if line.startswith(key) else line) + "\n" for line in full.splitlines())
            with self.assertRaises(ValueError):
                classify_mod.shard_policy(self.root(merge_gate=changed))

    def test_the_budget_still_reads_without_the_shard_policy(self):
        self.assertEqual(classify_mod.sharded_budget(self.root()), 3600.0)
        with self.assertRaises(ValueError):
            classify_mod.shard_policy(self.root())

    def test_the_shipped_shard_policy_reads(self):
        self.assertEqual(classify_mod.shard_policy(TOP), (3000.0, 2, 8))


class E2ERouting(unittest.TestCase):
    """Tests that need another bundle set or the process-scope job leave the ordinary shards."""

    repo = E2ESelection.repo
    select = E2ESelection.select
    MAP = E2ESelection.MAP + (
        '\n[tests.ra_e2e]\nbundle_set = "release-authority"\nisolation = "process_scope"\n\n'
        '[tests.bs_e2e]\nbundle_set = "bundle-source"\nsynthetic_bins = true\ncli_bin = true\n\n'
        '[tests.three_e2e]\n'
    )
    BASE_FILES = {
        **E2ESelection.BASE_FILES,
        "crates/bin/daemon/tests/ra_e2e.rs": "// routed\n",
        "crates/bin/daemon/tests/bs_e2e.rs": "// routed\n",
        "crates/bin/daemon/tests/fam/main.rs": "mod three_e2e;\n",
        "crates/bin/daemon/tests/fam/three_e2e.rs": "// module\n",
        "scripts/pkg/bundle-sets.sh": "ryeos_bundle_set_ids() {\n  printf '%s\\n' development release-authority bundle-source core\n}\n",
        "crates/bin/daemon/Cargo.toml": '[package]\nname = "ryeosd"\nversion = "0"\n\n[dependencies]\npkg-a = { path = "../../a" }\n' + "".join(
            f'\n[[test]]\nname = "{n}"\npath = "tests/{n}.rs"\n' for n in ("one_e2e", "two_e2e", "ra_e2e", "bs_e2e")),
        "crates/bin/daemon/tests/e2e-coverage.toml": MAP,
    }

    def outputs(self, changed):
        root, _ = self.repo(changed)
        done = subprocess.run(["python3", "-I", str(CLASSIFY), "--root", root, "--base-ref", "origin/next"],
                              capture_output=True, text=True)
        return dict(l.split("=", 1) for l in done.stdout.splitlines() if "=" in l)

    def test_routed_tests_leave_the_ordinary_selection_and_are_grouped(self):
        out = self.outputs({"crates/a/src/lib.rs": "pub fn f() { }\n"})
        self.assertEqual(json.loads(out["e2e_tests"]), ["one_e2e", "three_e2e", "two_e2e"])
        self.assertEqual(json.loads(out["e2e_routed"]), [
            {"bundle_set": "bundle-source", "isolation": "none", "tests": ["bs_e2e"], "synthetic_bins": True, "cli_bin": True},
            {"bundle_set": "release-authority", "isolation": "process_scope", "tests": ["ra_e2e"]},
        ])
        self.assertEqual(out["e2e_exclude"], "binary(bs_e2e) | binary(ra_e2e)")
        self.assertEqual(len(json.loads(out["e2e_routed_all"])), 2)

    def test_a_routed_test_that_runs_the_cli_needs_the_flag_the_job_builds_it_for(self):
        loads = '#[path = "support/cli.rs"]\nmod cli;\n'
        support = "pub fn run() { let _ = common::ryeos_binary(); }\n"
        files = {
            "crates/bin/daemon/tests/ra_e2e.rs": loads,
            "crates/bin/daemon/tests/support/cli.rs": support,
        }
        root, _ = self.repo(files)
        faults = "\n".join(classify_mod.check_e2e_coverage(root)[0])
        self.assertIn("[tests.ra_e2e] runs the prepared ryeos CLI but its entry lacks `cli_bin = true`", faults)
        self.assertNotIn("[tests.bs_e2e] runs", faults)
        flagged = self.MAP.replace('isolation = "process_scope"\n', 'isolation = "process_scope"\ncli_bin = true\n', 1)
        root, _ = self.repo({**files, "crates/bin/daemon/tests/e2e-coverage.toml": flagged})
        self.assertEqual(classify_mod.check_e2e_coverage(root)[0], [])
        bad = self.MAP.replace("cli_bin = true", "cli_bin = false")
        root, _ = self.repo({"crates/bin/daemon/tests/e2e-coverage.toml": bad})
        self.assertIn("cli_bin must be true when present", "\n".join(classify_mod.check_e2e_coverage(root)[0]))

    def test_the_routed_job_builds_the_cli_only_for_a_group_that_carries_the_flag(self):
        workflow = (TOP / ".github/workflows/ci.yml").read_text()
        self.assertIn("CLI_BIN: ${{ matrix.group.cli_bin || 'false' }}", workflow)
        guarded = workflow.index('if [[ "$CLI_BIN" == true ]]; then')
        build = workflow.index("cargo build --locked -p ryeos-cli --bin ryeos", guarded)
        close = workflow.index("\n          fi\n", guarded)
        self.assertTrue(guarded < build < close)
        self.assertIn('export RYEOS_TEST_CLI_BINARY="$PWD/target/debug/ryeos"', workflow[guarded:close])
        self.assertIn('${RYEOS_TEST_CLI_BINARY:+"RYEOS_TEST_CLI_BINARY=$RYEOS_TEST_CLI_BINARY"}', workflow)

    def test_an_unrouted_change_routes_nothing_but_the_full_list_stays(self):
        out = self.outputs({"crates/k/src/proc/mod.rs": "pub fn p() { }\n"})
        self.assertEqual(json.loads(out["e2e_tests"]), ["two_e2e"])
        self.assertEqual(json.loads(out["e2e_routed"]), [])
        self.assertEqual(len(json.loads(out["e2e_routed_all"])), 2)

    def test_lint_passes_and_refuses_bad_routing(self):
        root, _ = self.repo({})
        self.assertEqual(classify_mod.check_e2e_coverage(root)[0], [])
        bad = self.MAP.replace('bundle_set = "bundle-source"', 'bundle_set = "nope-set"') + 'bundle_set = "core"\n'
        root, _ = self.repo({"crates/bin/daemon/tests/e2e-coverage.toml": bad})
        faults = "\n".join(classify_mod.check_e2e_coverage(root)[0])
        self.assertIn("[tests.bs_e2e].bundle_set 'nope-set' is not a set", faults)
        self.assertIn("[tests.three_e2e] names bundle_set or isolation but is a module of family fam", faults)

    def test_an_unknown_isolation_is_an_error(self):
        root, _ = self.repo({"crates/bin/daemon/tests/e2e-coverage.toml": self.MAP.replace('isolation = "process_scope"', 'isolation = "vm"')})
        with self.assertRaises(ValueError):
            classify_mod.load_e2e_coverage(Path(root))


class WorkflowWiring(unittest.TestCase):
    """The jobs that only a full CI runs read the classifier's suite outputs."""

    def job_if(self, name: str) -> str:
        text = (TOP / ".github/workflows/ci.yml").read_text()
        start = text.index(f"\n  {name}:\n")
        end = text.find("\n  ", start + 5)
        while end != -1 and text[end + 3] == " ":
            end = text.find("\n  ", end + 1)
        block = text[start:end if end != -1 else len(text)]
        return next(line for line in block.splitlines() if line.startswith("    if:"))

    def test_gate_selects_the_full_ci_jobs_by_suite(self):
        for job, output in (("process-scope-native", "process_scope"), ("process-scope-e2e", "process_scope"),
                            ("crash-archive", "crash"), ("bundles", "process_scope")):
            condition = self.job_if(job)
            self.assertIn(f"needs.classify.outputs.{output} != 'false'", condition, job)
            self.assertIn("inputs.merge_gates", condition, job)
        self.assertIn("needs.classify.outputs.crash != 'false'", self.job_if("bundles"))

    def test_the_real_init_job_is_selected_and_counted_by_the_gate(self):
        init = self.job_if("init-profiles")
        self.assertIn("inputs.merge_gates && needs.classify.outputs.init != 'false'", init)
        self.assertIn("(inputs.run_tests && !inputs.merge_gates)", init)
        # `bundles` is a need of the init job, so it runs on the same word; neither term carries the
        # ui-only clause that would let a selected suite be skipped.
        bundles = self.job_if("bundles")
        self.assertIn("inputs.merge_gates && needs.classify.outputs.init != 'false'", bundles)
        self.assertNotIn("ui-only", init)
        clause = next(c for c in bundles.split("||") if "outputs.init" in c)
        self.assertNotIn("ui-only", clause)
        text = (TOP / ".github/workflows/ci.yml").read_text()
        block = text[text.index("\n  init-profiles:\n"):]
        self.assertRegex(block, r"(?m)^    needs: \[reuse, classify, bundles\]")
        self.assertIn("init: ${{ steps.classify.outputs.init || 'ERROR' }}", text)
        self.assertIn("init-profiles=init", text)

    def run_merge_gate_script(self, results: dict[str, str], word: str, socket_word: str = "true") -> subprocess.CompletedProcess:
        import yaml

        jobs = yaml.safe_load((TOP / ".github/workflows/ci.yml").read_text())["jobs"]
        step = jobs["merge-gate"]["steps"][0]
        needs = {job: {"result": "success"} for job in jobs["merge-gate"]["needs"]}
        for job, result in results.items():
            needs[job] = {"result": result}
        outputs = {"browser_policy": "true", "ui_assets": "true", "dockerfile_apt": "true", "socket_authority": socket_word, "init": word}
        env = {**os.environ, "NEEDS": json.dumps(needs), "CLASSIFY_OUTPUTS": json.dumps(outputs), **{k: v for k, v in step["env"].items() if k in ("ALWAYS", "CLASSIFIED")}}
        return subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True)

    def test_the_merge_gate_fails_a_selected_init_job_that_did_not_succeed(self):
        for result in ("failure", "cancelled"):
            done = self.run_merge_gate_script({"init-profiles": result}, "true")
            self.assertNotEqual(done.returncode, 0, result)
        # A skip is a pass only when the classifier said false; `ERROR` and `true` are not that word.
        for word in ("true", "ERROR"):
            done = self.run_merge_gate_script({"init-profiles": "skipped"}, word)
            self.assertNotEqual(done.returncode, 0, word)
            self.assertIn("init-profiles", done.stdout + done.stderr)
        self.assertEqual(self.run_merge_gate_script({"init-profiles": "skipped"}, "false").returncode, 0)
        self.assertEqual(self.run_merge_gate_script({"init-profiles": "success"}, "true").returncode, 0)

    def test_the_merge_gate_fails_a_selected_socket_authority_job_that_did_not_succeed_and_accepts_its_skip_only_on_false(self):
        job = "socket-authority-ignored"
        self.assertIn(job, self.ci_jobs()["merge-gate"]["needs"])
        for result in ("failure", "cancelled"):
            done = self.run_merge_gate_script({job: result}, "true", "true")
            self.assertNotEqual(done.returncode, 0, result)
        for word in ("true", "ERROR"):
            done = self.run_merge_gate_script({job: "skipped"}, "true", word)
            self.assertNotEqual(done.returncode, 0, word)
            self.assertIn(job, done.stdout + done.stderr)
        self.assertEqual(self.run_merge_gate_script({job: "skipped"}, "true", "false").returncode, 0)
        self.assertEqual(self.run_merge_gate_script({job: "success"}, "true", "true").returncode, 0)

    def ci_jobs(self):
        import yaml

        return yaml.safe_load((TOP / ".github/workflows/ci.yml").read_text())["jobs"]

    def test_a_gate_runs_the_full_process_scope_matrix_only_when_classify_selects_it(self):
        text = (TOP / ".github/workflows/ci.yml").read_text()
        start = text.index("\n  process-scope-e2e:\n")
        job = text[start:text.index("\n  process-scope-", start + 10) if "\n  process-scope-" in text[start + 10:] else len(text)]
        self.assertIn("PS_FULL: ${{ !inputs.merge_gates || needs.classify.outputs.process_scope != 'false' }}", job)
        # Every step that chose between the smoke tests and the full matrix now reads PS_FULL.
        self.assertNotIn("if: ${{ inputs.merge_gates }}", job)
        self.assertNotIn("!inputs.merge_gates && (!inputs.process_scope_suite", job)
        self.assertIn("SUITES: ${{ env.PS_FULL != 'true' && join(", job)

    def test_a_routed_classification_fault_fails_a_job(self):
        import yaml

        jobs = yaml.safe_load((TOP / ".github/workflows/ci.yml").read_text())["jobs"]
        job = jobs["e2e-routed-classification"]
        self.assertIn("needs.classify.outputs.e2e_routed_all == 'ERROR'", job["if"])
        self.assertIn("inputs.merge_gates && needs.classify.outputs.e2e_routed == 'ERROR'", job["if"])
        self.assertIn("exit 1", job["steps"][-1]["run"])

    def test_the_test_shards_wait_for_the_cheap_policy_jobs(self):
        # The shards run an hour; the policy jobs take minutes and fail in most red
        # runs. A shard that does not wait for them keeps running a doomed run.
        import yaml

        jobs = yaml.safe_load((TOP / ".github/workflows/ci.yml").read_text())["jobs"]
        for name in ("test-shard", "e2e-shard"):
            job = jobs[name]
            for need in ("static-policy", "rust-policy"):
                self.assertIn(need, job["needs"], name)
                self.assertIn(f"needs.{need}.result != 'failure'", job["if"], name)
            # A status function drops the implicit "every need succeeded", so every
            # original need is named, or a failed archive would no longer skip the shard.
            self.assertIn("!cancelled()", job["if"], name)
            for need in job["needs"]:
                if need not in ("static-policy", "rust-policy"):
                    self.assertIn(f"needs.{need}.result == 'success'", job["if"], f"{name} {need}")

    def test_a_full_run_classifies_the_routed_groups(self):
        # A full run (next's push, a run_tests dispatch) skips the gate classification but
        # must still set e2e_routed_all and e2e_exclude, or the routed tests would run in
        # the workspace shards and never in their own job.
        import yaml

        jobs = yaml.safe_load((TOP / ".github/workflows/ci.yml").read_text())["jobs"]
        script = next(s["run"] for s in jobs["classify"]["steps"] if s.get("id") == "classify")
        full = script.split('if [[ "$EVENT" != workflow_dispatch || "$MERGE_GATES" != true ]]; then', 1)[1]
        # yaml.safe_load strips the run block's indentation, so the full-run branch ends
        # at the first unindented `fi`; the slice must stop there.
        full = full.split("\nfi\n", 1)[0]
        self.assertNotIn("Gate: full (classifier failed)", full, "the slice reached the merge-gate branch")
        self.assertIn("classify-merge-gate.py --base-ref origin/next --rule wide", full)
        want = 'grep -E \'^(e2e_routed_all|e2e_exclude)=\' "$RUNNER_TEMP/classification" >> "$GITHUB_OUTPUT"'
        self.assertIn(want, full)

    def test_routed_tests_have_their_own_job_and_leave_the_workspace_shards(self):
        text = (TOP / ".github/workflows/ci.yml").read_text()
        self.assertIn("  e2e-routed:\n", text)
        self.assertIn("needs.classify.outputs.e2e_routed || needs.classify.outputs.e2e_routed_all", text)
        self.assertIn('selected=(-E "($run_filter) & not ($E2E_EXCLUDE)" --no-tests=pass)', text)
        self.assertIn("bundle-set: ${{ matrix.group.bundle_set }}", text)
        self.assertIn('"RYEOS_TEST_REQUIRE_PROCESS_SCOPES=1"', text)

    def test_the_release_path_never_brings_a_node_up_in_hosted_mode(self):
        # node-up.sh's hosted mode (an enclosure, the node as root) is for runner
        # proofs only; the release rollover check keeps the local host service.
        text = (TOP / ".ryeos/tools/ryeos/development/release-rollover/lib/rollover-check.sh").read_text()
        classes = re.findall(r"--host-class\s+(\S+)", text)
        self.assertTrue(classes, "rollover-check.sh no longer names its host class")
        self.assertTrue(all(c in ("local", "local_unconfined") for c in classes), classes)
        self.assertNotIn("NODE_UP_PLANT_NO_ENCLOSURE", text)

    def test_every_artifact_download_has_a_time_limit(self):
        # A stalled download otherwise holds its job until the job's own limit
        # (a daemon e2e shard sat 120 minutes in one); each attempt is bounded and
        # a failed one is retried by a second step.
        import yaml

        doc = yaml.safe_load((TOP / ".github/workflows/ci.yml").read_text())
        unbounded = [
            f"{job} / {step.get('name')}"
            for job, spec in doc["jobs"].items()
            for step in spec.get("steps", [])
            if "actions/download-artifact@" in str(step.get("uses", "")) and "timeout-minutes" not in step
        ]
        self.assertEqual(unbounded, [])

    def test_the_non_matrix_handoff_tests_split_across_shards_one_and_seven(self):
        import yaml

        jobs = yaml.safe_load((TOP / ".github/workflows/ci.yml").read_text())["jobs"]
        job = jobs["process-scope-e2e"]
        self.assertIn("[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]", job["strategy"]["matrix"]["shard"])
        steps = {step.get("name"): step for step in job["steps"]}
        matrix = steps["Handoff acceptance matrix cases of this shard (real isolation)"]
        self.assertIn("matrix.shard != 1 && matrix.shard != 7", matrix["if"])
        self.assertIn('plan --shards "$((SHARDS - 2))"', matrix["run"])
        half = steps["Handoff crash recovery, this shard's half of the non-matrix tests (real isolation)"]
        self.assertIn("(matrix.shard == 1 || matrix.shard == 7)", half["if"])
        self.assertIn("tests-plan --listing", half["run"])
        self.assertIn('run-suite" handoff_crash_recovery_e2e "@$dir/plan"', half["run"])
        report = {step.get("name"): step for step in jobs["process-scope-e2e-report"]["steps"]}
        self.assertIn("tests-merge", report["Every non-matrix handoff test ran exactly once"]["run"])

    def test_a_sharded_merge_gate_runs_the_archive_and_shards_instead_of_the_changed_crates_job(self):
        import yaml

        jobs = yaml.safe_load((TOP / ".github/workflows/ci.yml").read_text())["jobs"]
        self.assertIn("steps.classify.outputs.test_sharded || 'true'", str(jobs["classify"]["outputs"]["test_sharded"]))
        self.assertIn("needs.classify.outputs.test_sharded != 'true'", jobs["touched-tests"]["if"])
        self.assertIn("inputs.merge_gates && needs.classify.outputs.test_sharded == 'true'", jobs["workspace-archive"]["if"])
        self.assertIn("needs.classify.outputs.test_sharded == 'true'", jobs["bundles"]["if"])
        self.assertIn("workspace-archive", jobs["test-shard"]["needs"])

    def test_classify_publishes_both_outputs(self):
        text = (TOP / ".github/workflows/ci.yml").read_text()
        self.assertIn("process_scope: ${{ steps.classify.outputs.process_scope || 'ERROR' }}", text)
        self.assertIn("crash: ${{ steps.classify.outputs.crash || 'ERROR' }}", text)
        self.assertIn("e2e_shards|e2e_binaries|e2e_filter|e2e_routed|e2e_routed_all|e2e_exclude|process_scope_suites|process_scope|crash|init|browser_policy|ui_assets|dockerfile_apt|socket_authority)=", text)
        self.assertIn("e2e_binaries: ${{ steps.classify.outputs.e2e_binaries || 'ERROR' }}", text)
        self.assertIn("e2e_filter: ${{ steps.classify.outputs.e2e_filter || 'ERROR' }}", text)


class AuthoritySelection(unittest.TestCase):
    """A change to operator authority or the trust store selects the extra gate tests."""

    MAP = (
        '[authority]\n'
        'paths = ["crates/k/src/authority/**", "crates/a/src/operator_authority.rs"]\n'
        'tokens = ["speaks_for", "remote_principal"]\n'
        'packages = ["pkg-k"]\n\n'
        '[authority.smoke]\nsuite = "one_e2e"\ntest = "smoke_one"\n\n'
        '[tests.one_e2e]\nauthority = true\n\n'
        '[tests.two_e2e]\npaths = ["crates/k/src/proc/**"]\n\n'
        '[full_ci.process_scope]\nreason = "r"\npaths = ["crates/k/src/proc/**"]\n\n'
        '[full_ci.crash]\nreason = "r"\npaths = ["crates/k/src/lib.rs"]\n'
        '\n[full_ci.init]\nreason = "init"\npaths = ["tests/e2e/init-profiles/check.sh"]\n'
        '\n[merge_gate]\nsharded_budget_seconds = 3600\nshard_target_seconds = 3000\nshard_count_min = 2\nshard_count_max = 8\n'
    )
    BASE_FILES = {
        "bundles/bundle-release/.ryeos/config/bundle-release/payload-ownership.yaml": "payloads:\n  - cargo_package: pkg-a\n",
        "tests/e2e/init-profiles/check.sh": "# init\n",
        "Cargo.toml": '[workspace]\nmembers = ["crates/a", "crates/b", "crates/k", "crates/bin/daemon"]\n',
        "crates/a/Cargo.toml": '[package]\nname = "pkg-a"\nversion = "0"\n',
        "crates/a/src/lib.rs": "pub fn f() {}\n// a context line\npub fn g() {}\n",
        "crates/a/src/operator_authority.rs": "pub fn h() {}\n",
        "crates/a/README.md": "docs\n",
        "crates/b/Cargo.toml": '[package]\nname = "pkg-b"\nversion = "0"\n',
        "crates/b/src/lib.rs": "pub fn f() {}\n// speaks_for is named here already\npub fn g() {}\n",
        "crates/k/Cargo.toml": '[package]\nname = "pkg-k"\nversion = "0"\n',
        "crates/k/src/lib.rs": "pub fn f() {}\n",
        "crates/k/src/authority/trust.rs": "pub fn t() {}\n",
        "crates/k/src/proc/mod.rs": "pub fn p() {}\n",
        "crates/bin/daemon/Cargo.toml": '[package]\nname = "ryeosd"\nversion = "0"\n\n[dependencies]\npkg-a = { path = "../../a" }\n\n[[test]]\nname = "one_e2e"\npath = "tests/one_e2e.rs"\n\n[[test]]\nname = "two_e2e"\npath = "tests/two_e2e.rs"\n',
        "crates/bin/daemon/src/main.rs": "fn main() {}\n",
        "crates/bin/daemon/tests/one_e2e.rs": "#[test]\nfn smoke_one() {}\n",
        "crates/bin/daemon/tests/two_e2e.rs": "// e2e\n",
        "crates/bin/daemon/tests/e2e-coverage.toml": MAP,
    }

    def repo(self, changed: dict[str, str], files: dict[str, str] | None = None) -> tuple[str, list[str]]:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        git(root, "init", "-q", "-b", "next")
        for name, text in (files or self.BASE_FILES).items():
            write(root, name, text)
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "base")
        git(root, "update-ref", "refs/remotes/origin/next", "HEAD")
        git(root, "checkout", "-q", "-b", "work")
        for name, text in changed.items():
            write(root, name, text)
        git(root, "add", "-A")
        git(root, "commit", "-q", "--allow-empty", "-m", "change")
        paths = [n for n in classify_mod.git(str(root), "diff", "--name-only", "-z", "origin/next", "HEAD").decode().split("\0") if n]
        return str(root), sorted(paths)

    def select(self, changed: dict[str, str]) -> dict:
        root, paths = self.repo(changed)
        base = classify_mod.git(root, "merge-base", "HEAD", "origin/next").decode().strip()
        return classify_mod.select_authority(root, base, paths)

    def test_a_named_path_selects_without_a_token(self):
        got = self.select({"crates/k/src/authority/trust.rs": "pub fn t() { }\n"})
        self.assertTrue(got["selected"])
        self.assertEqual(got["tests"], ["one_e2e"])
        self.assertEqual(got["packages"], ["pkg-k"])
        self.assertEqual(got["suites"], [{"suite": "one_e2e", "test": "smoke_one"}])
        self.assertIn("crates/k/src/authority/trust.rs", got["reason"])

    def test_a_token_alone_selects_even_in_a_comment(self):
        got = self.select({"crates/a/src/lib.rs": "pub fn f() {}\n// a context line\n// uses speaks_for\npub fn g() {}\n"})
        self.assertTrue(got["selected"])
        self.assertIn("speaks_for", got["reason"])

    def test_a_removed_token_line_selects(self):
        got = self.select({"crates/b/src/lib.rs": "pub fn f() {}\npub fn g() {}\n"})
        self.assertTrue(got["selected"])

    def test_a_token_on_an_unchanged_line_does_not_select(self):
        got = self.select({"crates/b/src/lib.rs": "pub fn f() { }\n// speaks_for is named here already\npub fn g() {}\n"})
        self.assertFalse(got["selected"])
        self.assertEqual((got["tests"], got["packages"], got["suites"]), ([], [], []))

    def test_a_docs_only_diff_selects_nothing_even_naming_a_token(self):
        got = self.select({"crates/a/README.md": "speaks_for and remote_principal\n"})
        self.assertFalse(got["selected"])
        self.assertEqual(got["suites"], [])

    def test_an_unrelated_change_selects_nothing(self):
        got = self.select({"crates/k/src/proc/mod.rs": "pub fn p() { }\n"})
        self.assertFalse(got["selected"])

    def test_a_map_with_no_authority_table_selects_nothing(self):
        files = dict(self.BASE_FILES)
        files["crates/bin/daemon/tests/e2e-coverage.toml"] = '[tests.one_e2e]\n'
        root, paths = self.repo({"crates/a/src/operator_authority.rs": "pub fn h() { }\n"}, files)
        base = classify_mod.git(root, "merge-base", "HEAD", "origin/next").decode().strip()
        self.assertFalse(classify_mod.select_authority(root, base, paths)["selected"])

    def test_a_broken_authority_table_is_an_error_not_none(self):
        bad = self.MAP.replace('tokens = ["speaks_for", "remote_principal"]', "tokens = 3")
        files = dict(self.BASE_FILES)
        files["crates/bin/daemon/tests/e2e-coverage.toml"] = bad
        root, paths = self.repo({"crates/a/src/operator_authority.rs": "pub fn h() { }\n"}, files)
        base = classify_mod.git(root, "merge-base", "HEAD", "origin/next").decode().strip()
        with self.assertRaises(ValueError):
            classify_mod.select_authority(root, base, paths)
        done = subprocess.run(["python3", "-I", str(CLASSIFY), "--root", root], capture_output=True, text=True)
        self.assertIn("process_scope_suites=ERROR", done.stdout.splitlines())

    def test_the_cli_adds_the_tagged_binaries_the_package_and_the_suite(self):
        root, _ = self.repo({"crates/a/src/operator_authority.rs": "pub fn h() { }\n"})
        out = subprocess.run(["python3", "-I", str(CLASSIFY), "--root", root], capture_output=True, text=True).stdout.splitlines()
        self.assertIn('process_scope_suites=[{"suite":"one_e2e","test":"smoke_one"}]', out)
        self.assertIn('e2e_tests=["one_e2e","two_e2e"]', out)
        root, paths = self.repo({"crates/a/src/operator_authority.rs": "pub fn h() { }\n"})
        base = classify_mod.git(root, "merge-base", "HEAD", "origin/next").decode().strip()
        added = classify_mod.add_authority_packages(root, base, paths, [])
        self.assertEqual([p["package"] for p in added], ["pkg-k"])
        self.assertEqual(classify_mod.add_authority_packages(root, base, ["crates/a/README.md"], []), [])

    def test_the_cli_prints_an_empty_suite_list_for_docs(self):
        root, _ = self.repo({"crates/a/README.md": "speaks_for\n"})
        out = subprocess.run(["python3", "-I", str(CLASSIFY), "--root", root], capture_output=True, text=True).stdout.splitlines()
        self.assertIn("process_scope_suites=[]", out)

    def test_lint(self):
        def check_faults(root: str) -> list[str]:
            return classify_mod.check_e2e_coverage(root)[0]

        root, _ = self.repo({})
        self.assertEqual(check_faults(root), [])
        bad = (
            '[authority]\npaths = ["crates/zz/**"]\ntokens = ["speaks_for"]\npackages = ["nope"]\n\n'
            '[authority.smoke]\nsuite = "one_e2e"\ntest = "missing_test"\n\n'
            '[tests.one_e2e]\n\n[tests.two_e2e]\n'
        )
        files = dict(self.BASE_FILES)
        files["crates/bin/daemon/tests/e2e-coverage.toml"] = bad
        root, _ = self.repo({}, files)
        faults, _ = classify_mod.check_e2e_coverage(root)
        joined = "\n".join(faults)
        for needle in ("matches no tracked file", "unknown package 'nope'", "smoke test 'missing_test'"):
            self.assertIn(needle, joined)
        files["crates/bin/daemon/tests/e2e-coverage.toml"] = self.MAP.replace("authority = true", 'authority = "yes"')
        root, _ = self.repo({}, files)
        self.assertIn("authority must be true", "\n".join(check_faults(root)))
        no_tag = self.MAP.replace("authority = true\n", "")
        files["crates/bin/daemon/tests/e2e-coverage.toml"] = no_tag
        root, _ = self.repo({}, files)
        faults, _ = classify_mod.check_e2e_coverage(root)
        self.assertIn("smoke suite 'one_e2e' is not tagged authority", "\n".join(faults))


class DeltaSince(unittest.TestCase):
    """Whether a branch that re-merged next needs a fresh gate."""

    MAP = (
        '[tests.one_e2e]\npaths = ["crates/a/src/**"]\n\n'
        '[full_ci.crash]\nreason = "crash cut points"\npaths = ["crates/k/src/proc/**"]\n\n'
        '[full_ci.process_scope]\nreason = "isolation"\npaths = ["crates/k/src/proc/**"]\n'
        '\n[full_ci.init]\nreason = "init"\npaths = ["tests/e2e/init-profiles/check.sh"]\n'
        '\n[merge_gate]\nsharded_budget_seconds = 3600\nshard_target_seconds = 3000\nshard_count_min = 2\nshard_count_max = 8\n'
    )
    BASE_FILES = {
        "tests/e2e/init-profiles/check.sh": "# init\n",
        "Cargo.toml": '[workspace]\nmembers = ["crates/a", "crates/b", "crates/k", "crates/bin/daemon"]\n',
        "Cargo.lock": "# lock\n",
        ".github/workflows/ci.yml": (
            "name: ci\njobs:\n  static:\n    runs-on: ubuntu\n    steps:\n"
            "      - run: python3 bundles/codex/test_contract.py\n"
        ),
        "bundles/codex/test_contract.py": "# contract\n",
        "bundles/other/x.yaml": "x: 1\n",
        "crates/a/Cargo.toml": '[package]\nname = "pkg-a"\nversion = "0"\n',
        "crates/a/src/lib.rs": "pub fn f() {}\n",
        "crates/b/Cargo.toml": '[package]\nname = "pkg-b"\nversion = "0"\n',
        "crates/b/src/lib.rs": "pub fn f() {}\n",
        "crates/k/Cargo.toml": '[package]\nname = "pkg-k"\nversion = "0"\n',
        "crates/k/src/lib.rs": "pub fn f() {}\n",
        "crates/k/src/proc/mod.rs": "pub fn p() {}\n",
        "crates/bin/daemon/Cargo.toml": '[package]\nname = "ryeosd"\nversion = "0"\n\n[[test]]\nname = "one_e2e"\npath = "tests/one_e2e.rs"\n',
        "crates/bin/daemon/src/main.rs": "fn main() {}\n",
        "crates/bin/daemon/tests/one_e2e.rs": "// e2e\n",
        "crates/bin/daemon/tests/e2e-coverage.toml": MAP,
        "crates/state/ryeos-state/Cargo.toml": '[package]\nname = "ryeos-state"\nversion = "0"\n',
        "bundles/bundle-release/.ryeos/config/bundle-release/payload-ownership.yaml": "payloads:\n  - cargo_package: pkg-k\n",
        "crates/state/ryeos-state/tests/principal_owner_guard.rs": WORKSPACE_GUARD,
    }
    BASE_FILES["Cargo.toml"] = (
        '[workspace]\nmembers = ["crates/a", "crates/b", "crates/k", "crates/bin/daemon", "crates/state/ryeos-state"]\n'
    )

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        git(self.root, "init", "-q", "-b", "next")
        for name, text in self.BASE_FILES.items():
            write(self.root, name, text)
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "base")
        git(self.root, "checkout", "-q", "-b", "work")

    def commit(self, files: dict[str, str], message: str = "c") -> None:
        for name, text in files.items():
            write(self.root, name, text)
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "--allow-empty", "-m", message)

    def on_next(self, files: dict[str, str]) -> None:
        git(self.root, "checkout", "-q", "next")
        self.commit(files, "next change")
        git(self.root, "update-ref", "refs/remotes/origin/next", "HEAD")
        git(self.root, "checkout", "-q", "work")

    def head(self) -> str:
        return classify_mod.git(str(self.root), "rev-parse", "HEAD").decode().strip()

    def merge_next(self) -> None:
        git(self.root, "merge", "-q", "--no-edit", "next")

    def scenario(self, branch: dict[str, str], upstream: dict[str, str]) -> str:
        """Branch commit, OLD tip, then next's commit merged in; returns OLD."""
        git(self.root, "update-ref", "refs/remotes/origin/next", "next")
        self.commit(branch, "branch")
        old = self.head()
        self.on_next(upstream)
        self.merge_next()
        return old

    def run_mode(self, old: str) -> tuple[list[str], int]:
        done = subprocess.run(
            ["python3", "-B", str(CLASSIFY), "--root", str(self.root), f"--delta-since={old}"],
            capture_output=True,
            text=True,
        )
        return done.stdout.splitlines(), done.returncode

    def test_same_package_regates_and_names_it(self):
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"crates/a/src/other.rs": "pub fn g() {}\n"})
        lines, code = self.run_mode(old)
        self.assertEqual(code, 0)
        self.assertEqual(lines[0], "regate=true")
        self.assertTrue(any("packages in both selections: pkg-a" in line for line in lines), lines)
        self.assertTrue(lines[-1].startswith("# delta-since: case: re-gate: "), lines)

    def test_unrelated_crate_does_not_regate(self):
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"crates/b/src/lib.rs": "pub fn f() { }\n"})
        lines, code = self.run_mode(old)
        self.assertEqual(code, 0)
        self.assertEqual(lines[0], "regate=false", lines)
        self.assertIn("# delta-since: case: no re-gate: next's commits since", lines[-1])
        self.assertTrue(any(line.startswith("# delta-since: selection sizes:") for line in lines))

    def test_shared_e2e_test_regates(self):
        # pkg-a is covered by one_e2e; the branch touches pkg-a's tests via the map entry, next touches pkg-a too.
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"crates/a/src/other.rs": "pub fn h() {}\n"})
        lines, _ = self.run_mode(old)
        self.assertEqual(lines[0], "regate=true")
        self.assertTrue(any("e2e tests in both selections: one_e2e" in line for line in lines), lines)

    def test_shared_full_ci_suite_regates(self):
        old = self.scenario({"crates/k/src/proc/mod.rs": "pub fn p() { }\n"}, {"crates/k/src/proc/extra.rs": "pub fn q() {}\n"})
        lines, _ = self.run_mode(old)
        self.assertEqual(lines[0], "regate=true")
        self.assertTrue(any("full-CI suites on in both" in line for line in lines), lines)

    def test_both_refreshing_bundles_regates(self):
        old = self.scenario({"crates/k/src/lib.rs": "pub fn f() { }\n"}, {"crates/k/src/proc/extra.rs": "pub fn q() {}\n"})
        lines, _ = self.run_mode(old)
        self.assertEqual(lines[0], "regate=true")
        self.assertIn("# delta-since: both refresh bundles", lines)

    def test_branch_commit_after_old_tip_regates(self):
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"crates/b/src/lib.rs": "pub fn f() { }\n"})
        self.commit({"crates/a/src/other.rs": "pub fn g() {}\n"}, "after")
        lines, code = self.run_mode(old)
        self.assertEqual(code, 0)
        self.assertEqual(lines[0], "regate=true")
        self.assertTrue(any("branch commits since the old tip:" in line for line in lines), lines)

    def test_hand_edited_merge_regates(self):
        git(self.root, "update-ref", "refs/remotes/origin/next", "next")
        self.commit({"crates/a/src/lib.rs": "pub fn f() { }\n"}, "branch")
        old = self.head()
        self.on_next({"crates/b/src/lib.rs": "pub fn f() { }\n"})
        git(self.root, "merge", "-q", "--no-commit", "--no-ff", "next")
        write(self.root, "crates/a/src/sneaky.rs", "pub fn s() {}\n")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "merge with an edit")
        lines, code = self.run_mode(old)
        self.assertEqual(code, 0)
        self.assertEqual(lines[0], "regate=true")
        self.assertTrue(any("differs from the automatic merge" in line for line in lines), lines)

    def test_lock_or_workflow_change_regates(self):
        for path in ("Cargo.lock", ".github/workflows/ci.yml", "Cargo.toml"):
            with self.subTest(path=path):
                self.setUp()
                old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {path: self.BASE_FILES[path] + "# more\n"})
                lines, _ = self.run_mode(old)
                self.assertEqual(lines[0], "regate=true")
                self.assertTrue(any("gate's own wiring or the dependency set: " + path in line for line in lines), lines)

    def test_old_not_an_ancestor_or_bogus_regates(self):
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"crates/b/src/lib.rs": "pub fn f() { }\n"})
        git(self.root, "checkout", "-q", "-b", "elsewhere", "next~1")
        self.commit({"elsewhere.txt": "x"}, "elsewhere")
        stranger = self.head()
        git(self.root, "checkout", "-q", "work")
        for bogus in (stranger, "0123456789abcdef0123456789abcdef01234567", "not-a-ref", "--help"):
            with self.subTest(old=bogus):
                lines, code = self.run_mode(bogus)
                self.assertEqual(code, 0)
                self.assertEqual(lines[0], "regate=true")
        lines, _ = self.run_mode(stranger)
        self.assertTrue(any("old tip is not an ancestor" in line for line in lines), lines)
        self.assertNotEqual(old, stranger)

    def test_empty_delta_does_not_regate(self):
        git(self.root, "update-ref", "refs/remotes/origin/next", "next")
        self.commit({"crates/a/src/lib.rs": "pub fn f() { }\n"}, "branch")
        lines, code = self.run_mode(self.head())
        self.assertEqual(code, 0)
        self.assertEqual(lines[0], "regate=false")
        self.assertIn("no paths changed since", lines[-1])

    def new_base(self, files: dict[str, str]) -> None:
        """Change next's base state before the branch forks from it."""
        git(self.root, "checkout", "-q", "next")
        self.commit(files, "base change")
        git(self.root, "checkout", "-q", "-B", "work")

    def regate(self, old: str) -> tuple[bool, list[str]]:
        regate, found, _ = classify_mod.delta_since(str(self.root), old, "origin/next")
        return regate, found

    FULL_MAP = (
        '[tests.one_e2e]\n\n'
        '[full_ci.crash]\nreason = "crash cut points"\npaths = ["crates/k/src/proc/**", "tools/proc/**"]\n\n'
        '[full_ci.process_scope]\nreason = "isolation"\npaths = ["crates/k/src/proc/**"]\n'
        '\n[full_ci.init]\nreason = "init"\npaths = ["tests/e2e/init-profiles/check.sh"]\n'
        '\n[merge_gate]\nsharded_budget_seconds = 3600\nshard_target_seconds = 3000\nshard_count_min = 2\nshard_count_max = 8\n'
    )

    def test_dependency_edge_regates_in_either_direction(self):
        a_on_b = '[package]\nname = "pkg-a"\nversion = "0"\n\n[dependencies]\npkg-b = { path = "../b" }\n'
        for label, branch_file, next_file, needle in (
            ("branch depends on next", "crates/a/src/lib.rs", "crates/b/src/lib.rs", "pkg-a (branch) depends on pkg-b (next)"),
            ("next depends on branch", "crates/b/src/lib.rs", "crates/a/src/lib.rs", "pkg-a (next) depends on pkg-b (branch)"),
        ):
            with self.subTest(label):
                self.setUp()
                self.new_base({"crates/a/Cargo.toml": a_on_b})
                old = self.scenario({branch_file: "pub fn f() { }\n"}, {next_file: "pub fn f() { }\n"})
                regate, found = self.regate(old)
                self.assertTrue(regate, found)
                self.assertIn(needle, found)

    def test_dev_dependency_edge_regates(self):
        self.new_base({"crates/a/Cargo.toml": '[package]\nname = "pkg-a"\nversion = "0"\n\n[dev-dependencies]\npkg-b = { path = "../b" }\n'})
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"crates/b/src/lib.rs": "pub fn f() { }\n"})
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertIn("pkg-a (branch) depends on pkg-b (next)", found)

    def test_guard_test_change_regates_a_rust_branch(self):
        guard = f"crates/state/ryeos-state/tests/principal_owner_guard.rs"
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {guard: WORKSPACE_GUARD + "// guard changed\n"})
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertTrue(any("source guard test" in line for line in found), found)

    def test_guard_input_file_change_regates_a_rust_branch(self):
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {classify_mod.GUARD_INPUT_FILES[0]: "// seat\n"})
        regate, found = self.regate(old)
        self.assertTrue(regate, found)

    def test_guard_test_change_on_the_branch_regates_when_next_changes_rust(self):
        guard = f"crates/state/ryeos-state/tests/principal_owner_guard.rs"
        old = self.scenario({guard: WORKSPACE_GUARD + "// guard changed\n"}, {"crates/b/src/lib.rs": "pub fn f() { }\n"})
        regate, found = self.regate(old)
        self.assertTrue(regate, found)

    def test_unrelated_rust_on_both_sides_still_carries(self):
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"crates/b/src/lib.rs": "pub fn f() { }\n"})
        self.assertFalse(self.regate(old)[0])

    def test_wiring_paths_regate(self):
        for path in (
            "clippy.toml", "deny.toml", ".gitleaks.toml", "Cargo.lock.freeze", ".github/actions/x/action.yml",
            "scripts/ci/check.sh", "scripts/pkg/x.sh", "scripts/release/x.py", "deploy/install/x.sh",
            "tests/development/policy.py", "Dockerfile", "deploy/images/Dockerfile.release",
            ".ryeos/tools/ryeos/development/dev-host/x.yaml", ".ryeos/tools/ryeos/development/release-rollover/x.yaml",
        ):
            with self.subTest(path=path):
                self.setUp()
                old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {path: "changed\n"})
                regate, found = self.regate(old)
                self.assertTrue(regate, found)
                self.assertTrue(any("gate's own wiring" in line for line in found), found)

    def test_every_path_ci_names_is_gate_wiring_or_selected_elsewhere(self):
        text = (TOP / ".github/workflows/ci.yml").read_text()
        tracked = subprocess.run(["git", "-C", str(TOP), "ls-files"], capture_output=True, text=True, check=True).stdout.split("\n")
        named = classify_mod.ci_named_paths(text, tracked)
        self.assertGreater(len(named), 30, "the extraction found too few paths to be honest")
        for known in ("integrations/mcp/ryeosd/", ".github/actions/", "scripts/ci/prepare-runner.sh"):
            self.assertTrue(any(n.startswith(known) for n in named), known)
        self.assertEqual(
            classify_mod.unlisted_ci_paths(text, tracked), [],
            "ci.yml names paths that are neither gate wiring nor selected by another rule",
        )

    def test_unlisted_ci_paths_positive_control(self):
        tracked = ["newroot/tool.py", "newroot/sub/x.sh", "newroot/x", "scripts/ci/a.sh", "crates/a/src/lib.rs", "README.md"]
        for label, text, expected in (
            ("run token", "- run: python3 newroot/tool.py --flag\n", ["newroot/tool.py"]),
            ("working directory", "working-directory: ./newroot\n", ["newroot/"]),
            ("bare working directory", "working-directory: newroot\n", ["newroot/"]),
            ("cd then run", "- run: cd newroot && ./x\n", ["newroot/"]),
            ("quoted", "- run: 'bash \"newroot/sub/x.sh\"'\n", ["newroot/sub/x.sh"]),
            ("glob", "paths: [newroot/**/*.py]\n", ["newroot/"]),
            ("with value", "- uses: ./.github/actions/y\n  with:\n    path: newroot/tool.py\n", ["newroot/tool.py"]),
            ("hashFiles", "key: ${{ hashFiles('newroot/tool.py') }}\n", ["newroot/tool.py"]),
            ("matrix value", "strategy:\n  matrix:\n    tool: [newroot/tool.py]\nsteps:\n  - run: python3 ${{ matrix.tool }}\n", ["newroot/tool.py"]),
            ("if expression", "- if: hashFiles('newroot/sub/x.sh') != ''\n  run: true\n", ["newroot/sub/x.sh"]),
            ("job output", "outputs:\n  script: newroot/x\n", ["newroot/x"]),
            ("step name", "- name: newroot things\n  run: true\n", []),
            # Variable prefixes are dropped before the token is tested.
            ("workspace expression", "- run: bash ${{ github.workspace }}/newroot/sub/x.sh\n", ["newroot/sub/x.sh"]),
            ("workspace variable", "- run: bash $GITHUB_WORKSPACE/newroot/x\n", ["newroot/x"]),
            ("braced quoted variable", "- run: bash \"${GITHUB_WORKSPACE}/newroot/x\"\n", ["newroot/x"]),
            ("pwd prefix", "- run: bash $PWD/newroot/tool.py\n", ["newroot/tool.py"]),
            ("stacked prefix", "- run: bash $A/${B}/newroot/x\n", ["newroot/x"]),
            # A token naming nothing tracked resolves to its nearest tracked directory.
            ("cut glob stem", "- run: for t in a; do bash newroot/prefix-$t.sh; done\n", ["newroot/"]),
            ("glob in a name", "- run: python3 newroot/to*.py\n", ["newroot/"]),
            ("generated file", "- run: bash newroot/build/out.sh\n", ["newroot/"]),
            ("deep generated file", "- run: bash newroot/sub/gen/out.sh\n", ["newroot/sub/"]),
            ("python module", "- run: python3 -m newroot.tool\n", ["newroot/tool.py"]),
            ("python module package", "- run: python3 -m newroot.sub.missing\n", ["newroot/sub/"]),
            ("backslash continuation", "- run: python3 newroot/tool.py\\\n    --flag\n", ["newroot/tool.py"]),
            # `name:` is a label only on a job or a step.
            ("matrix include name", "matrix:\n  include:\n    - name: newroot/tool.py\n      os: x\n", ["newroot/tool.py"]),
            ("with name", "- uses: ./.github/actions/y\n  with:\n    name: newroot/x\n", ["newroot/x"]),
            ("env name", "env:\n  name: newroot/x\n", ["newroot/x"]),
            ("job name", "build:\n  name: newroot things\n  runs-on: x\n", []),
            # The same forms under a wiring prefix or an exempt root are not reported.
            ("wiring workspace expression", "- run: bash ${{ github.workspace }}/scripts/ci/a.sh\n", []),
            ("wiring generated file", "- run: bash scripts/ci/gen/out.sh\n", []),
            ("wiring module", "- run: python3 -m scripts.ci.a\n", []),
            ("wiring continuation", "- run: bash scripts/ci/a.sh\\\n    x\n", []),
            ("exempt cut glob", "- run: bash crates/a/gen-$t.sh\n", []),
            ("bare word names nothing", "- run: echo hello\n", []),
            ("matrix include name wiring", "matrix:\n  include:\n    - name: scripts/ci/a.sh\n", []),
            ("wiring prefix", "- run: bash scripts/ci/a.sh\n", []),
            ("selected elsewhere", "- run: cargo test --manifest-path crates/a/src/lib.rs\n", []),
        ):
            with self.subTest(label):
                self.assertEqual(classify_mod.unlisted_ci_paths(text, tracked), expected)

    def test_next_change_to_a_bundle_test_the_gate_runs_regates(self):
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"bundles/codex/test_contract.py": "# changed\n"})
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertTrue(any("next changed a path the gate runs or reads: bundles/codex/test_contract.py" in line for line in found), found)

    def test_branch_change_to_a_bundle_test_the_gate_runs_regates(self):
        old = self.scenario({"bundles/codex/test_contract.py": "# changed\n"}, {"crates/a/src/lib.rs": "pub fn f() { }\n"})
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertTrue(any("the branch changes a path the gate runs or reads: bundles/codex/test_contract.py" in line for line in found), found)

    def test_next_change_to_an_unnamed_bundle_file_follows_the_normal_rules(self):
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"bundles/other/x.yaml": "x: 2\n"})
        regate, found = self.regate(old)
        self.assertFalse(any("runs or reads" in line for line in found), found)
        # No package or e2e selection is shared, so the normal rules let it through.
        self.assertFalse(regate, found)

    def test_integrations_change_regates_with_a_crate_change(self):
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"integrations/mcp/ryeosd/x.py": "x\n", "crates/b/src/lib.rs": "pub fn f() { }\n"})
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertTrue(any("gate's own wiring" in line for line in found), found)

    def test_edge_added_by_the_branch_regates(self):
        a_on_b = '[package]\nname = "pkg-a"\nversion = "0"\n\n[dependencies]\npkg-b = { path = "../b" }\n'
        self.commit({"crates/a/Cargo.toml": a_on_b}, "branch adds the edge")
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"crates/b/src/lib.rs": "pub fn f() { }\n"})
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertIn("pkg-a (branch) depends on pkg-b (next)", found)

    def test_edge_added_by_next_regates(self):
        b_on_a = '[package]\nname = "pkg-b"\nversion = "0"\n\n[dependencies]\npkg-a = { path = "../a" }\n'
        old = self.scenario(
            {"crates/a/src/lib.rs": "pub fn f() { }\n"},
            {"crates/b/Cargo.toml": b_on_a, "crates/b/src/lib.rs": "pub fn f() { }\n"},
        )
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertIn("pkg-b (next) depends on pkg-a (branch)", found)

    def test_branch_with_no_selection_regates(self):
        old = self.scenario({"assets/x.json": "{}\n"}, {"crates/b/src/lib.rs": "pub fn f() { }\n"})
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertTrue(any("selection of the branch is empty" in line for line in found), found)

    def test_next_with_no_selection_regates(self):
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"assets/y.json": "{}\n"})
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertTrue(any("selection of next since" in line for line in found), found)

    def test_branch_with_no_changed_paths_regates(self):
        # The base ref already contains the branch: nothing of it is left to compare.
        git(self.root, "checkout", "-q", "next")
        self.commit({"crates/a/src/lib.rs": "pub fn f() { }\n"}, "landed")
        git(self.root, "update-ref", "refs/remotes/origin/next", "HEAD")
        old = self.head()
        self.on_next({"crates/b/src/lib.rs": "pub fn f() { }\n"})
        git(self.root, "merge", "-q", "--no-edit", "next")
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertTrue(any("no changed paths" in line for line in found), found)

    def test_documentation_only_next_delta_carries(self):
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"README.md": "# hi\n"})
        regate, found = self.regate(old)
        self.assertFalse(regate, found)
        _, _, case = classify_mod.delta_since(str(self.root), old, "origin/next")
        self.assertIn("documentation only", case)

    def test_documentation_under_crates_does_not_carry(self):
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"crates/a/README.md": "# hi\n"})
        self.assertTrue(self.regate(old)[0])

    def test_first_parent_must_be_on_the_old_line(self):
        git(self.root, "update-ref", "refs/remotes/origin/next", "next")
        self.commit({"crates/a/src/lib.rs": "pub fn f() { }\n"}, "branch")
        old = self.head()
        self.on_next({"crates/b/src/lib.rs": "pub fn f() { }\n"})
        git(self.root, "checkout", "-q", "-b", "inverted", "next")
        git(self.root, "merge", "-q", "--no-edit", "--no-ff", "work")
        git(self.root, "checkout", "-q", "-B", "work", "inverted")
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertTrue(any("first-parent line" in line for line in found), found)

    def test_octopus_merge_regates(self):
        git(self.root, "update-ref", "refs/remotes/origin/next", "next")
        self.commit({"crates/a/src/lib.rs": "pub fn f() { }\n"}, "branch")
        old = self.head()
        self.on_next({"crates/b/src/lib.rs": "pub fn f() { }\n"})
        git(self.root, "checkout", "-q", "-b", "side", "next~1")
        self.commit({"side.txt": "s\n"}, "side")
        git(self.root, "checkout", "-q", "-b", "integration", "next")
        git(self.root, "merge", "-q", "--no-edit", "side")
        git(self.root, "update-ref", "refs/remotes/origin/next", "HEAD")
        git(self.root, "checkout", "-q", "work")
        git(self.root, "merge", "-q", "--no-edit", "next", "side")
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertTrue(any("more than two parents" in line for line in found), found)

    def test_conflict_resolved_by_hand_regates(self):
        git(self.root, "update-ref", "refs/remotes/origin/next", "next")
        self.commit({"crates/a/src/lib.rs": "pub fn f() { 1 }\n"}, "branch")
        old = self.head()
        self.on_next({"crates/a/src/lib.rs": "pub fn f() { 2 }\n"})
        # The merge must stop on a real conflict (exit 1, MERGE_HEAD present); it carries the same
        # identity as git() so a runner with no global git identity builds the same fixture.
        merged = subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(self.root), "merge", "-q", "--no-edit", "next"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(merged.returncode, 1, merged.stdout + merged.stderr)
        self.assertTrue((self.root / ".git" / "MERGE_HEAD").exists(), "the fixture merge did not stop on a conflict")
        write(self.root, "crates/a/src/lib.rs", "pub fn f() { 3 }\n")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "resolve")
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertTrue(any("differs from the automatic merge" in line for line in found), found)

    def test_old_tip_must_be_a_full_commit_id(self):
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"crates/b/src/lib.rs": "pub fn f() { }\n"})
        self.assertFalse(self.regate(old)[0])
        for form in ("HEAD", "HEAD~1", old[:12], "work", old.upper()):
            with self.subTest(old=form):
                lines, code = self.run_mode(form)
                self.assertEqual(code, 0)
                self.assertEqual(lines[0], "regate=true")
                self.assertTrue(any("full commit id" in line for line in lines), lines)

    def test_a_failed_selection_on_either_side_regates(self):
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"crates/b/src/lib.rs": "pub fn f() { }\n"})
        real = classify_mod.selection
        damage = (
            ("packages", None),
            ("e2e_names", None),
            ("suite_values", {"crash": "ERROR", "process_scope": "false"}),
        )
        for side in (0, 1):
            for key, value in damage:
                with self.subTest(side=side, key=key):
                    calls = []

                    def broken(*args, **kwargs):
                        result = real(*args, **kwargs)
                        calls.append(1)
                        if len(calls) == side + 1:
                            result = {**result, key: value}
                        return result

                    classify_mod.selection = broken
                    try:
                        regate, found = self.regate(old)
                    finally:
                        classify_mod.selection = real
                    self.assertTrue(regate, found)
                    self.assertTrue(any("failed on one side" in line for line in found), found)

    def test_only_a_shared_e2e_test_regates(self):
        # next edits the e2e test file; the branch edits a file only that test's `paths` name.
        # No shared package, dependency edge or wiring path.
        branch = {"crates/a/src/lib.rs": "pub fn f() { }\n"}
        old = self.scenario(branch, {"crates/bin/daemon/tests/one_e2e.rs": "// e2e changed\n"})
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertTrue(any("e2e tests in both selections: one_e2e" in line for line in found), found)
        self.assertFalse(any("packages in both" in line or "depends on" in line for line in found), found)

    def test_a_different_e2e_test_does_not_regate(self):
        self.setUp()
        self.new_base({"crates/bin/daemon/tests/two_e2e.rs": "// e2e\n"})
        self.new_base({"crates/bin/daemon/Cargo.toml": self.BASE_FILES["crates/bin/daemon/Cargo.toml"] + '\n[[test]]\nname = "two_e2e"\npath = "tests/two_e2e.rs"\n',
                       classify_mod.E2E_COVERAGE: self.MAP + '\n[tests.two_e2e]\n'})
        old = self.scenario({"crates/a/src/lib.rs": "pub fn f() { }\n"}, {"crates/b/src/lib.rs": "pub fn f() { }\n"})
        regate, found = self.regate(old)
        self.assertFalse(regate, found)

    def test_only_a_shared_full_ci_suite_regates(self):
        self.new_base({classify_mod.E2E_COVERAGE: self.FULL_MAP})
        old = self.scenario({"tools/proc/a.json": "{}\n"}, {"tools/proc/b.json": "{}\n"})
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertTrue(any("full-CI suites on in both" in line for line in found), found)
        self.assertFalse(any("packages in both" in line or "e2e tests in both" in line or "both refresh" in line for line in found), found)

    def test_a_full_ci_suite_on_one_side_only_does_not_regate(self):
        self.new_base({classify_mod.E2E_COVERAGE: self.FULL_MAP})
        old = self.scenario({"tools/proc/a.json": "{}\n"}, {"crates/b/src/lib.rs": "pub fn f() { }\n"})
        regate, found = self.regate(old)
        self.assertFalse(regate, found)

    def test_only_both_refreshing_bundles_regates(self):
        old = self.scenario({"bundles/x/one.yaml": "a: 1\n"}, {"bundles/y/two.yaml": "b: 2\n"})
        regate, found = self.regate(old)
        self.assertTrue(regate, found)
        self.assertIn("both refresh bundles", found)
        self.assertFalse(any("packages in both" in line or "e2e tests in both" in line or "full-CI" in line for line in found), found)

    def test_a_bundle_refresh_on_one_side_only_does_not_regate(self):
        old = self.scenario({"bundles/x/one.yaml": "a: 1\n"}, {"crates/b/src/lib.rs": "pub fn f() { }\n"})
        regate, found = self.regate(old)
        self.assertFalse(regate, found)

    def test_default_mode_prints_no_regate_line(self):
        git(self.root, "update-ref", "refs/remotes/origin/next", "next")
        self.commit({"crates/a/src/lib.rs": "pub fn f() { }\n"}, "branch")
        done = subprocess.run(
            ["python3", "-B", str(CLASSIFY), "--root", str(self.root)], capture_output=True, text=True
        )
        self.assertFalse(any(line.startswith("regate=") for line in done.stdout.splitlines()))
        self.assertIn("mode=full", done.stdout.splitlines())


class BundleBins(unittest.TestCase):
    """A change that reaches a bundle bin needs the branch's own refresh."""

    OWNERSHIP = "bundles/bundle-release/.ryeos/config/bundle-release/payload-ownership.yaml"

    def decide(self, changed: dict[str, str], ownership: str | None = "cargo_package: bin-a") -> tuple[bool, str]:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        git(root, "init", "-q", "-b", "next")
        names = ("bin-a", "shared", "leaf", "built", "targeted", "devonly", "apart")
        members = ", ".join(f'"crates/{n}"' for n in names)
        write(
            root,
            "Cargo.toml",
            f'[workspace]\nmembers = [{members}]\n[workspace.dependencies]\nalias = {{ path = "crates/shared", package = "shared" }}\n',
        )
        tables = {
            "bin-a": '[dependencies]\nserde = "1"\nalias = { workspace = true }\n'
            '[build-dependencies]\nbuilt = { path = "../built" }\n'
            '[target."cfg(unix)".dependencies]\ntargeted = { path = "../targeted" }\n'
            '[dev-dependencies]\ndevonly = { path = "../devonly" }\n',
            "shared": '[dependencies]\nleaf = { path = "../leaf" }\n',
        }
        for name in names:
            write(root, f"crates/{name}/Cargo.toml", f'[package]\nname = "{name}"\n' + tables.get(name, ""))
            write(root, f"crates/{name}/src/lib.rs", "a")
        write(root, "Cargo.lock", "a")
        if ownership is not None:
            write(root, self.OWNERSHIP, f"payloads:\n  - {ownership}\n")
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "base")
        git(root, "update-ref", "refs/remotes/origin/next", "HEAD")
        git(root, "checkout", "-q", "-b", "work")
        for name, text in changed.items():
            write(root, name, text)
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "change")
        _, _, _, changed_flag, why = classify_mod.classify(str(root), "origin/next")
        return changed_flag, why

    def test_crates_a_bin_is_built_from_refresh(self):
        for name in ("bin-a", "shared", "leaf", "built", "targeted"):
            with self.subTest(name):
                flag, why = self.decide({f"crates/{name}/src/lib.rs": "b"})
                self.assertTrue(flag)
                self.assertIn(f"is in {name}, which bundle bin package bin-a is built from", why)

    def test_other_crates_restore(self):
        for name in ("devonly", "apart"):
            with self.subTest(name):
                self.assertFalse(self.decide({f"crates/{name}/src/lib.rs": "b"})[0])

    def test_shared_build_inputs_refresh(self):
        for path in ("Cargo.lock", ".cargo/config.toml", "rust-toolchain.toml"):
            with self.subTest(path):
                flag, why = self.decide({path: "b"})
                self.assertTrue(flag)
                self.assertIn(f"{path} is a build input", why)

    def test_non_crate_path_restores(self):
        self.assertFalse(self.decide({"docs/x.md": "b"})[0])

    def test_faults_refresh(self):
        for ownership in (None, "nothing: here", "cargo_package: missing"):
            with self.subTest(ownership):
                flag, why = self.decide({"crates/apart/src/lib.rs": "b"}, ownership)
                self.assertTrue(flag)
                self.assertIn("could not decide", why)


class TestLegs(unittest.TestCase):
    """The changed-crates job is cut into legs so the guard binaries run beside the rest."""

    def test_plain_packages_share_a_leg_and_each_narrowed_package_has_its_own(self):
        packages = [
            {"package": "a", "manifest": None, "args": []},
            {"package": "b", "manifest": None, "args": ["--test", "x_guard"]},
            {"package": "c", "manifest": "rune/Cargo.toml", "args": []},
            {"package": "d", "manifest": None, "args": ["--lib"]},
        ]
        legs = json.loads(classify_mod.test_legs(packages))
        self.assertEqual([leg["name"] for leg in legs], ["crates", "b", "d"])
        self.assertEqual([p["package"] for p in legs[0]["packages"]], ["a", "c"])
        self.assertEqual(sum((leg["packages"] for leg in legs), []), [packages[0], packages[2], packages[1], packages[3]])

    def test_nothing_selected_is_one_empty_leg_and_a_fault_is_one_error_leg(self):
        self.assertEqual(json.loads(classify_mod.test_legs([])), [{"name": "none", "packages": []}])
        self.assertEqual(json.loads(classify_mod.test_legs(None)), [{"name": "ERROR", "packages": "ERROR"}])


class Readers(unittest.TestCase):
    """A merge gate selects the readers of a changed shared fixture or shipped data."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        write(self.root, "Cargo.toml", '[workspace]\nmembers = ["crates/api", "crates/ui", "crates/node", "crates/far", "crates/bin/daemon"]\n')
        write(self.root, "crates/api/Cargo.toml", '[package]\nname = "api"\n')
        write(self.root, "crates/api/src/test_support.rs", "pub fn fixture() {}")
        write(self.root, "crates/ui/Cargo.toml", '[package]\nname = "ui"\n[dev-dependencies]\napi = { path = "../api" }\n')
        write(self.root, "crates/node/Cargo.toml", '[package]\nname = "node"\n')
        write(self.root, "crates/node/tests/matrix.rs", 'const P: &str = "bundles/.ryeos/node/init/profiles/standard.yaml";')
        write(self.root, "crates/far/Cargo.toml", '[package]\nname = "far"\n')
        write(self.root, "crates/far/src/lib.rs", "fn f() {}")
        write(self.root, "crates/bin/daemon/Cargo.toml", '[package]\nname = "ryeosd"\n[dependencies]\napi = { path = "../../api" }\n')
        write(self.root, "bundles/.ryeos/node/init/profiles/standard.yaml", "a: 1")
        self.map('[readers]\nfixture_globs = ["crates/**/src/test_support.rs"]\n')

    def map(self, readers: str):
        write(self.root, classify_mod.E2E_COVERAGE, "[tests]\n" + readers)

    def names(self, paths):
        return [(p["package"], p["args"]) for p in classify_mod.add_reader_packages(str(self.root), paths, [])]

    def test_a_changed_test_support_selects_its_dependents_dev_included(self):
        self.assertEqual(self.names(["crates/api/src/test_support.rs"]),
                         [("ryeosd", list(classify_mod.LIB_AND_BIN_ARGS)), ("ui", [])])

    def test_a_changed_profile_selects_every_package_that_reads_it(self):
        self.assertEqual(self.names(["bundles/.ryeos/node/init/profiles/standard.yaml"]), [("node", [])])

    def test_a_test_naming_a_bundle_path_in_a_join_chain_is_found(self):
        write(self.root, "crates/far/tests/chain.rs", 'fn t() { r.join("bundles").join("core").join(".ryeos"); }')
        write(self.root, "bundles/core/.ryeos/manifest.yaml", "a: 1")
        self.assertEqual(self.names(["bundles/core/.ryeos/manifest.yaml"]), [("far", [])])

    def test_a_unit_test_naming_a_bundle_path_is_found_with_no_map_edit(self):
        write(self.root, "crates/far/src/lib.rs", '#[cfg(test)]\nmod t { fn r() { "../../../bundles/core/.ryeos"; } }')
        self.assertEqual(self.names(["bundles/core/.ryeos/manifest.yaml"]), [("far", [])])

    def test_a_bundle_relative_path_matches_that_path_in_any_bundle(self):
        write(self.root, "crates/far/tests/rel.rs", 'const P: &str = ".ryeos/manifest.yaml";')
        self.assertEqual(self.names(["bundles/other/.ryeos/manifest.yaml"]), [("far", [])])
        self.assertEqual(self.names(["bundles/other/.ryeos/tools/x.py"]), [])

    def test_a_non_test_source_file_naming_a_path_is_not_a_reader(self):
        write(self.root, "crates/far/src/lib.rs", 'const P: &str = "bundles/core/.ryeos/manifest.yaml";')
        self.assertEqual(self.names(["bundles/core/.ryeos/manifest.yaml"]), [])

    def test_an_unrelated_change_selects_nothing(self):
        self.assertEqual(self.names(["crates/far/src/lib.rs"]), [])

    def test_an_already_selected_package_keeps_its_entry(self):
        packages = [{"package": "ui", "manifest": None, "args": ["--lib"]}]
        out = classify_mod.add_reader_packages(str(self.root), ["crates/api/src/test_support.rs"], packages)
        self.assertIn({"package": "ui", "manifest": None, "args": ["--lib"]}, out)

    def test_a_broken_readers_table_is_an_error(self):
        self.map('[readers]\nfixture_globs = "not a list"\n')
        with self.assertRaises(ValueError):
            classify_mod.add_reader_packages(str(self.root), ["crates/api/src/test_support.rs"], [])
        self.map('[[readers.data]]\npaths = ["x"]\nmarkers = ["y"]\n')
        with self.assertRaises(ValueError):
            classify_mod.load_readers(self.root)


class SourceGuards(unittest.TestCase):
    """Workspace source guards are found from their source and run on any Rust change under crates/."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        write(self.root, "Cargo.toml", '[workspace]\nmembers = ["crates/state/ryeos-state", "crates/other"]\n')
        write(self.root, "crates/state/ryeos-state/Cargo.toml", '[package]\nname = "ryeos-state"\n')
        write(self.root, "crates/other/Cargo.toml", '[package]\nname = "other"\n')
        write(self.root, "crates/state/ryeos-state/tests/principal_owner_guard.rs", WORKSPACE_GUARD)

    def guards(self, *names) -> list[str]:
        return [a for n in names for a in ("--test", n)]

    def add(self, paths, packages=None):
        return classify_mod.add_source_guards(str(self.root), paths, [] if packages is None else packages)

    def test_another_crates_rust_change_adds_the_guards(self):
        packages = [{"package": "other", "manifest": None, "args": []}]
        out = self.add(["crates/other/src/lib.rs"], packages)
        self.assertEqual(out, [packages[0], {"package": "ryeos-state", "manifest": None, "args": self.guards("principal_owner_guard")}])

    def test_a_whole_package_run_already_covers_them(self):
        packages = [{"package": "ryeos-state", "manifest": None, "args": []}]
        self.assertEqual(self.add(["crates/state/ryeos-state/src/lib.rs"], packages), [{"package": "ryeos-state", "manifest": None, "args": []}])

    def test_non_rust_changes_add_nothing(self):
        self.assertEqual(self.add(["crates/other/Cargo.toml", "docs/a.rs"]), [])

    def test_a_planted_guard_that_walks_the_workspace_is_found_with_no_list_edit(self):
        write(self.root, "crates/other/tests/planted_guard.rs", WORKSPACE_GUARD)
        out = self.add(["crates/state/ryeos-state/src/lib.rs"])
        self.assertIn({"package": "other", "manifest": None, "args": self.guards("planted_guard")}, out)

    def test_a_guard_that_steps_out_of_its_package_by_one_dotdot_is_a_workspace_guard(self):
        for name, text in (
            ("join", 'fn r() { let d = Path::new(env!("CARGO_MANIFEST_DIR")).join(".."); std::fs::read_dir(d); }\n'),
            ("literal", 'fn r() { std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../sibling/src/lib.rs")); }\n'),
            ("parent", 'fn r() { let d = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap(); std::fs::read_dir(d); }\n'),
        ):
            with self.subTest(name):
                write(self.root, f"crates/other/tests/{name}_guard.rs", text)
                out = self.add(["crates/state/ryeos-state/src/lib.rs"])
                self.assertIn({"package": "other", "manifest": None, "args": self.guards(f"{name}_guard")}, out)
                (self.root / f"crates/other/tests/{name}_guard.rs").unlink()

    def test_an_include_is_own_only_while_its_path_stays_inside_the_package(self):
        write(self.root, "crates/other/src/lib.rs", "pub fn f() {}\n")
        write(self.root, "crates/other/tests/inside_guard.rs", 'fn r() { include_str!("../src/lib.rs"); }\n')
        write(self.root, "crates/other/tests/outside_guard.rs", 'fn r() { include_str!("../../state/ryeos-state/src/lib.rs"); }\n')
        out = self.add(["crates/state/ryeos-state/src/lib.rs"])
        self.assertIn({"package": "other", "manifest": None, "args": self.guards("outside_guard")}, out)
        self.assertNotIn("inside_guard", str(out))

    def test_a_guard_in_a_family_runs_as_the_family_binary(self):
        write(self.root, "crates/other/tests/guards/main.rs", "mod a_guard;\n")
        write(self.root, "crates/other/tests/guards/a_guard.rs", WORKSPACE_GUARD)
        out = self.add(["crates/state/ryeos-state/src/lib.rs"])
        self.assertIn({"package": "other", "manifest": None, "args": self.guards("guards")}, out)

    def test_a_guard_in_a_directory_without_main_is_an_error(self):
        write(self.root, "crates/other/tests/guards/a_guard.rs", WORKSPACE_GUARD)
        with self.assertRaises(classify_mod.GuardReachError) as caught:
            self.add(["crates/other/src/lib.rs"])
        self.assertIn("crates/other/tests/guards/a_guard.rs", str(caught.exception))

    def test_a_guard_that_reads_only_its_own_package_or_nothing_adds_nothing(self):
        write(self.root, "crates/other/tests/own_guard.rs", 'fn r() { include_str!("../src/lib.rs"); }\n')
        write(self.root, "crates/other/tests/behaviour_guard.rs", "#[test]\nfn t() {}\n")
        out = self.add(["crates/state/ryeos-state/src/lib.rs"])
        self.assertEqual([p["package"] for p in out], ["ryeos-state"])

    def test_a_guard_whose_reach_cannot_be_read_fails_naming_the_file(self):
        write(self.root, "crates/other/tests/odd_guard.rs", "fn r() { std::fs::read_to_string(some_path()); }\n")
        with self.assertRaises(classify_mod.GuardReachError) as caught:
            self.add(["crates/other/src/lib.rs"])
        self.assertIn("crates/other/tests/odd_guard.rs", str(caught.exception))

    def test_the_guards_of_this_repository_are_all_placed(self):
        repo = Path(__file__).resolve().parents[2]
        found = classify_mod.discover_guards(repo)
        self.assertTrue(any(reach == "workspace" for *_, reach in found))
        classify_mod.add_source_guards(str(repo), ["crates/x/src/lib.rs"], [])

    def test_a_new_signing_domain_selects_lillux_source_guards_as_next_needed(self):
        repo = Path(__file__).resolve().parents[2]
        out = classify_mod.add_source_guards(str(repo), ["crates/engine/ryeos-engine/src/authority/trust/principal_inception.rs"], [])
        lillux = [p for p in out if p["package"] == "lillux"]
        self.assertEqual(lillux, [{"package": "lillux", "manifest": None, "args": ["--test", "source_guards"]}])

    def test_a_changed_core_manifest_selects_the_bundle_crate_that_asserts_its_rows(self):
        repo = Path(__file__).resolve().parents[2]
        out = classify_mod.add_reader_packages(str(repo), ["bundles/core/.ryeos/manifest.yaml"], [])
        self.assertIn("ryeos-bundle", [p["package"] for p in out])


class Digest(unittest.TestCase):
    def repo(self) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        git(root, "init", "-q", "-b", "next")
        for entry in digest_mod.INPUTS:
            name = entry + "f.txt" if entry.endswith("/") else entry
            write(root, name, entry)
        write(root, "crates/clients/base/tests/t.rs", "t")
        write(root, "other/file", "o")
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "base")
        return root

    def check(self, root: Path, recorded) -> int:
        manifest = {"schema_version": "v"}
        if recorded is not None:
            manifest["source_digest"] = recorded
        write(root, digest_mod.MANIFEST, json.dumps(manifest))
        return subprocess.run(
            ["python3", "-I", str(DIGEST), "--root", str(root), "--check"],
            capture_output=True,
        ).returncode

    def test_fresh_and_stale(self):
        root = self.repo()
        good = digest_mod.digest(root)
        self.assertEqual(self.check(root, good), 0)
        self.assertEqual(self.check(root, None), 1)
        self.assertEqual(self.check(root, "0" * 64), 1)
        write(root, "crates/clients/base/f.txt", "changed")
        self.assertNotEqual(digest_mod.digest(root), good)
        self.assertEqual(self.check(root, good), 1)

    def test_unrelated_and_test_paths_do_not_move_it(self):
        root = self.repo()
        good = digest_mod.digest(root)
        write(root, "other/file", "changed")
        write(root, "crates/clients/base/tests/t.rs", "changed")
        write(root, "crates/clients/rune/pkg/x.js", "changed")
        git(root, "add", "-A")
        self.assertEqual(digest_mod.digest(root), good)

    def test_untracked_files_do_not_count(self):
        root = self.repo()
        good = digest_mod.digest(root)
        write(root, "crates/clients/base/new.rs", "n")
        self.assertEqual(digest_mod.digest(root), good)

    LOCK = "crates/clients/rune/Cargo.lock"

    def lock_text(self, path_version: str, registry_version: str = "1.0.0", edge: str = "serde") -> str:
        return (
            f'[[package]]\nname = "lillux"\nversion = "{path_version}"\ndependencies = [\n "{edge}",\n]\n\n'
            f'[[package]]\nname = "serde"\nversion = "{registry_version}"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "abc"\n'
        )

    def test_path_crate_lock_version_is_masked_but_the_rest_of_the_lock_counts(self):
        root = self.repo()
        write(root, self.LOCK, self.lock_text("0.5.102"))
        git(root, "add", "-A")
        good = digest_mod.digest(root)
        write(root, self.LOCK, self.lock_text("0.6.0-ple.3"))
        self.assertEqual(digest_mod.digest(root), good)
        write(root, self.LOCK, self.lock_text("0.5.102", registry_version="1.0.1"))
        self.assertNotEqual(digest_mod.digest(root), good)
        write(root, self.LOCK, self.lock_text("0.5.102", edge="other"))
        self.assertNotEqual(digest_mod.digest(root), good)

    def test_a_path_crate_manifest_version_still_counts(self):
        root = self.repo()
        good = digest_mod.digest(root)
        write(root, "crates/clients/runtime/f.txt", 'version = "0.1.1"')
        self.assertNotEqual(digest_mod.digest(root), good)

    def stamp(self, root: Path, built_from: str) -> None:
        write(root, "crates/clients/rune/pkg/a.js", "package")
        pkg = Path(root) / "crates/clients/rune/pkg"
        digest_mod.write_stamp(Path(root), pkg, built_from)

    def test_stamp_from_the_current_sources_is_accepted(self):
        root = self.repo()
        self.stamp(root, digest_mod.digest(root))
        self.assertEqual(digest_mod.stamped_digest(root), digest_mod.digest(root))

    def test_missing_stamp_is_refused(self):
        root = self.repo()
        write(root, "crates/clients/rune/pkg/a.js", "package")
        with self.assertRaises(SystemExit):
            digest_mod.stamped_digest(root)

    def test_stamp_from_different_sources_is_refused(self):
        root = self.repo()
        self.stamp(root, digest_mod.digest(root))
        write(root, "crates/clients/base/f.txt", "changed after the build")
        with self.assertRaises(SystemExit):
            digest_mod.stamped_digest(root)
        self.stamp(root, "0" * 64)
        with self.assertRaises(SystemExit):
            digest_mod.stamped_digest(root)

    def test_package_changed_after_the_build_is_refused(self):
        root = self.repo()
        self.stamp(root, digest_mod.digest(root))
        write(root, "crates/clients/rune/pkg/a.js", "replaced by hand")
        with self.assertRaises(SystemExit):
            digest_mod.stamped_digest(root)

    def test_input_matching_nothing_fails(self):
        root = self.repo()
        git(root, "rm", "-q", "rust-toolchain.toml")
        with self.assertRaises(SystemExit):
            digest_mod.digest(root)


class ReuseOfADispatchedRun(unittest.TestCase):
    """Decision 53: a push to next or main skips its jobs when a successful
    workflow_dispatch full-suite run exists on the same head sha. One early job
    decides and every other job depends on it."""

    CI = TOP / ".github/workflows/ci.yml"

    def jobs(self) -> dict[str, list[str]]:
        lines = self.CI.read_text().split("\n")
        start = lines.index("jobs:")
        headers = [i for i in range(start + 1, len(lines)) if re.match(r"^  [a-z0-9-]+:\s*$", lines[i])]
        headers.append(len(lines))
        return {lines[a].strip().rstrip(":"): lines[a:b] for a, b in zip(headers, headers[1:])}

    def field(self, block: list[str], name: str) -> str | None:
        for line in block:
            if line.startswith(f"    {name}:"):
                return line.split(":", 1)[1].strip()
        return None

    def test_every_other_job_depends_on_the_decision_and_is_skipped_by_it(self):
        jobs = self.jobs()
        self.assertIn("reuse", jobs)
        self.assertGreaterEqual(len(jobs), 20)
        for name, block in jobs.items():
            if name == "reuse":
                continue
            needs = self.field(block, "needs") or ""
            self.assertRegex(needs, r"\breuse\b", f"{name} must need the reuse job")
            condition = self.field(block, "if") or ""
            self.assertIn("needs.reuse.outputs.skip != 'true'", condition, f"{name} must skip when a run is reused")
            if "always()" in condition:
                self.assertTrue(condition.startswith("${{ always() &&"), f"{name}: always() must stay first")

    def test_the_decision_job_reads_nothing_it_may_not(self):
        block = self.jobs()["reuse"]
        self.assertIsNone(self.field(block, "needs"))
        self.assertIsNone(self.field(block, "if"), "the decision job always runs")
        self.assertIn("      actions: read", block)

    def decide(self, event: str, runs: dict[str, dict], listed: str | None = None) -> str:
        """Run the decision step's script with a fake gh over canned runs."""
        text = "\n".join(self.jobs()["reuse"])
        match = re.search(r"        run: \|\n((?:          .*\n|\n)+)", text + "\n")
        self.assertIsNotNone(match, "the decision step has a run script")
        script = "\n".join(line[10:] for line in match.group(1).split("\n"))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "runs.json").write_text(json.dumps(runs))
            gh = tmp_path / "gh"
            gh.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                f"runs = json.load(open({str(tmp_path / 'runs.json')!r}))\n"
                "a = sys.argv[1:]\n"
                "if a[:2] == ['run', 'list']:\n"
                "    if runs.get('__fail__'): sys.exit(1)\n"
                "    print('\\n'.join(k for k in runs if not k.startswith('__')))\n"
                "elif a[:2] == ['run', 'view']:\n"
                "    print(json.dumps({'jobs': runs[a[2]]['jobs']}))\n"
            )
            gh.chmod(gh.stat().st_mode | stat.S_IEXEC)
            out = tmp_path / "out"
            summary = tmp_path / "summary"
            env = {
                "PATH": f"{tmp}:{os.environ['PATH']}",
                "GITHUB_EVENT_NAME": event,
                "GITHUB_REPOSITORY": "o/r",
                "GITHUB_SHA": "abc",
                "GITHUB_RUN_ID": "1",
                "GITHUB_OUTPUT": str(out),
                "GITHUB_STEP_SUMMARY": str(summary),
                "GH_TOKEN": "x",
            }
            subprocess.run(["bash", "-c", script], env=env, check=True, capture_output=True)
            return out.read_text().strip()

    @staticmethod
    def jobs_of(*results: tuple[str, str]) -> dict:
        return {"jobs": [{"name": name, "conclusion": result} for name, result in results]}

    def test_a_full_suite_run_on_the_same_sha_is_reused_on_a_push(self):
        full = self.jobs_of(("Workspace tests", "success"), ("Crash recovery qualification", "success"), ("Lint", "success"), ("Browser", "skipped"))
        self.assertEqual(self.decide("push", {"100": full}), "skip=true")

    def test_every_doubt_runs_everything(self):
        good = [("Workspace tests", "success"), ("Crash recovery qualification", "success")]
        self.assertEqual(self.decide("pull_request", {"100": self.jobs_of(*good)}), "skip=false")
        self.assertEqual(self.decide("push", {}), "skip=false")
        self.assertEqual(self.decide("push", {"__fail__": True}), "skip=false")
        # a merge-gate run has no aggregate test job
        self.assertEqual(self.decide("push", {"100": self.jobs_of(("Lint", "success"))}), "skip=false")
        # a failed or cancelled job in the run
        for bad in ("failure", "cancelled"):
            self.assertEqual(self.decide("push", {"100": self.jobs_of(*good, ("Other", bad))}), "skip=false")
        # one half of the suite only
        self.assertEqual(self.decide("push", {"100": self.jobs_of(("Workspace tests", "success"))}), "skip=false")

    def test_a_later_good_run_is_found_after_a_bad_one(self):
        good = self.jobs_of(("Workspace tests", "success"), ("Crash recovery qualification", "success"))
        bad = self.jobs_of(("Workspace tests", "success"), ("Other", "failure"))
        self.assertEqual(self.decide("push", {"100": bad, "101": good}), "skip=true")


class RuneBuildPaths(unittest.TestCase):
    """The package bytes must not depend on whether rust-src is installed."""

    def test_sysroot_source_path_is_mapped_to_the_rustc_commit_after_the_home_map(self):
        script = (
            Path(__file__).resolve().parents[2]
            / ".ryeos/tools/ryeos/development/browser-assets-production/lib/build-rune-web.sh"
        ).read_text()
        home = script.index("--remap-path-prefix=$HOME=/home")
        sysroot = script.index(
            "--remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$rustc_commit"
        )
        self.assertLess(home, sysroot, "later remaps win, so the sysroot one comes last")
        self.assertIn("commit-hash", script)


class RustCacheSteps(unittest.TestCase):
    """A restored workspace crate can be older than the checkout and still be
    taken as fresh, so a rust-cache step may cache workspace crates only under
    a key that carries a source hash (X-41; candidate 8's process-scope e2e
    restored a lillux without the X-35 items)."""

    @staticmethod
    def workflow_files() -> list[Path]:
        """Every YAML file under .github (workflows and composite actions)."""
        github = TOP / ".github"
        return sorted([*github.rglob("*.yml"), *github.rglob("*.yaml")])

    @staticmethod
    def covers_the_sources(key: str) -> bool:
        """A key carries a source hash only when a hashFiles( argument names the
        workspace sources: a Cargo.lock-only hash would not stop a stale restore."""
        return re.search(r"hashFiles\([^)]*crates/\*\*", key) is not None

    def violations(self, name: str, text: str) -> list[str]:
        out = []
        for step in self.steps(text):
            if step.get("cache-workspace-crates", "false") != "true":
                continue
            if not self.covers_the_sources(step.get("key", "")):
                out.append(
                    f"{name}:{step['line']} caches workspace crates under a key whose hash does not cover crates/**"
                )
        return out

    def steps(self, text: str) -> list[dict[str, str]]:
        lines = text.split("\n")
        steps = []
        for i, line in enumerate(lines):
            if "uses: Swatinem/rust-cache@" not in line:
                continue
            indent = len(line) - len(line.lstrip())
            options: dict[str, str] = {"line": str(i + 1)}
            in_with = False
            for follow in lines[i + 1 :]:
                stripped = follow.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                depth = len(follow) - len(follow.lstrip())
                if depth < indent:
                    break
                if depth == indent and stripped.startswith("- "):
                    break
                if stripped == "with:":
                    in_with = True
                    continue
                if in_with and depth > indent and ":" in stripped:
                    name, _, value = stripped.partition(":")
                    options[name.strip()] = value.strip()
            steps.append(options)
        return steps

    def test_workspace_crates_are_cached_only_under_a_source_hashed_key(self):
        files = self.workflow_files()
        self.assertGreaterEqual(len(files), 2, "the scan must find the workflow files")
        found = 0
        problems: list[str] = []
        for file in files:
            text = file.read_text()
            found += len(self.steps(text))
            problems += self.violations(str(file.relative_to(TOP)), text)
        self.assertGreaterEqual(found, 15, "the scan must find the rust-cache steps")
        self.assertEqual(problems, [])

    def step_text(self, key: str, workspace_crates: str = "true") -> str:
        return "\n".join(
            [
                "      - uses: Swatinem/rust-cache@abc # v2",
                "        with:",
                f"          key: {key}",
                f"          cache-workspace-crates: {workspace_crates}",
            ]
        )

    def test_the_scan_flags_a_fixed_key_and_a_lock_only_hash(self):
        self.assertEqual(len(self.violations("w", self.step_text("fixed-v1"))), 1)
        lock_only = "x-${{ hashFiles('Cargo.lock') }}"
        self.assertEqual(len(self.violations("w", self.step_text(lock_only))), 1)

    def test_the_scan_accepts_a_key_hashing_the_crates_or_not_caching_them(self):
        hashed = "x-${{ hashFiles('Cargo.lock', 'crates/**/*.rs') }}"
        self.assertEqual(self.violations("w", self.step_text(hashed)), [])
        self.assertEqual(self.violations("w", self.step_text("fixed-v1", "false")), [])

    def test_the_scan_covers_composite_actions_too(self):
        names = {file.name for file in self.workflow_files()}
        self.assertIn("ci.yml", names)
        self.assertIn("remote-cargo.yml", names)
        self.assertTrue(any(file.parent.name != "workflows" for file in self.workflow_files()))


class ReleaseBodyIsNeverGenerated(unittest.TestCase):
    """The release page body comes from the tagged tree's release notes. GitHub's
    generated notes (`gh release create --generate-notes`, or the
    `generate_release_notes` input of a release action, or the REST endpoint
    `releases/generate-notes`) are refused in every workflow and composite
    action."""

    FORBIDDEN = ("--generate-notes", "generate_release_notes", "releases/generate-notes")

    def violations(self, name: str, text: str) -> list[str]:
        out = []
        for number, line in enumerate(text.split("\n"), 1):
            if line.lstrip().startswith("#"):
                continue
            for token in self.FORBIDDEN:
                if token in line:
                    out.append(f"{name}:{number} uses {token}")
        return out

    def test_no_workflow_or_action_generates_release_notes(self):
        github = TOP / ".github"
        files = sorted([*github.rglob("*.yml"), *github.rglob("*.yaml")])
        self.assertGreaterEqual(len(files), 2, "the scan must find the workflow files")
        problems: list[str] = []
        for file in files:
            problems += self.violations(str(file.relative_to(TOP)), file.read_text())
        self.assertEqual(problems, [])

    def test_the_scan_refuses_generated_notes_in_either_form(self):
        self.assertEqual(len(self.violations("w", "        run: gh release create v1 --generate-notes\n")), 1)
        self.assertEqual(len(self.violations("w", "        with:\n          generate_release_notes: true\n")), 1)

    def test_the_scan_refuses_the_rest_endpoint(self):
        self.assertEqual(len(self.violations("w", "        run: gh api repos/o/r/releases/generate-notes -f tag_name=v1\n")), 1)

    def test_the_scan_accepts_a_notes_file_and_comments(self):
        self.assertEqual(self.violations("w", "        run: gh release create v1 --notes-file body.md\n"), [])
        self.assertEqual(self.violations("w", "      # never --generate-notes\n"), [])


class AcknowledgedAdvisoryNeedsStableToolchain(unittest.TestCase):
    """RUSTSEC-2026-0620 (curve25519-dalek 4.1.3, AVX-512 backend) is ignored in
    deny.toml because that backend compiles only under a nightly rustc and every
    build here uses a pinned stable toolchain (X-50). The ignore holds only
    while that stays true: it fails when a toolchain pin names a non-numeric
    channel or a workflow sets RUSTC_BOOTSTRAP."""

    ADVISORY = "RUSTSEC-2026-0620"

    def violations(self, deny_text: str, toolchain_text: str, workflows: dict[str, str]) -> list[str]:
        if not any(self.ADVISORY in line and not line.lstrip().startswith("#") for line in deny_text.split("\n")):
            return []
        out = []
        numeric = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
        for line in toolchain_text.split("\n"):
            match = re.match(r"\s*channel\s*=\s*\"([^\"]*)\"", line)
            if match and not numeric.match(match.group(1)):
                out.append(f"rust-toolchain.toml names the channel `{match.group(1)}`")
        for name, text in workflows.items():
            for number, line in enumerate(text.split("\n"), 1):
                if line.lstrip().startswith("#"):
                    continue
                if "RUSTC_BOOTSTRAP" in line:
                    out.append(f"{name}:{number} sets RUSTC_BOOTSTRAP")
                match = re.match(r"\s*-?\s*toolchain:\s*['\"]?([^'\"\s#]+)", line)
                if match and not numeric.match(match.group(1)):
                    out.append(f"{name}:{number} names the toolchain `{match.group(1)}`")
        return out

    def test_the_tree_keeps_the_ignore_true(self):
        deny = (TOP / "deny.toml").read_text()
        toolchain = (TOP / "rust-toolchain.toml").read_text()
        github = TOP / ".github"
        workflows = {
            str(file.relative_to(TOP)): file.read_text()
            for file in sorted([*github.rglob("*.yml"), *github.rglob("*.yaml")])
        }
        self.assertGreaterEqual(len(workflows), 2, "the scan must find the workflow files")
        self.assertIn(self.ADVISORY, deny, "the guard is tied to the ignore entry")
        self.assertEqual(self.violations(deny, toolchain, workflows), [])

    def test_the_scan_flags_a_nightly_pin_and_a_bootstrap_override(self):
        deny = '    "RUSTSEC-2026-0620",\n'
        self.assertEqual(self.violations(deny, 'channel = "1.95.0"\n', {"w": "toolchain: 1.95.0\n"}), [])
        self.assertEqual(len(self.violations(deny, 'channel = "nightly"\n', {})), 1)
        self.assertEqual(len(self.violations(deny, 'channel = "1.95.0"\n', {"w": "      toolchain: nightly-2026-11-01\n"})), 1)
        self.assertEqual(len(self.violations(deny, 'channel = "1.95.0"\n', {"w": "        RUSTC_BOOTSTRAP: 1\n"})), 1)
        self.assertEqual(len(self.violations(deny, 'channel = "stable"\n', {})), 1)

    def test_the_scan_is_silent_once_the_ignore_is_gone(self):
        self.assertEqual(self.violations("# RUSTSEC-2026-0620 removed\n", 'channel = "nightly"\n', {"w": "RUSTC_BOOTSTRAP: 1\n"}), [])


class UnsignedItems(unittest.TestCase):
    """Every item under the item root (.ryeos/, ITEM_ROOT below) or a bundle's item root carries a signature header
    (X-42: two committed-unsigned configs broke a release step). What counts as
    an item is read from the signed kind schemas, by the engine's own rule: a
    file under a kind's location directory, with an extension that kind
    declares, and no path component that is hidden or one of the kind's
    excluded directories. Each bundle's manifest.yaml is checked by name. The
    exceptions are pinned here, each naming its owner and the row that signs or
    deletes it; a pin whose file is now signed or gone fails, so the list only
    shrinks."""

    # The item directory's name, read from this one place.
    ITEM_ROOT = ".ryeos"
    # A bundle's signed manifest sits at the item root, outside every kind's
    # directory, so the kind rule does not reach it; it is checked by name.
    BUNDLE_MANIFEST = "manifest.yaml"

    # Tracked YAML under an item root that the kind rule leaves out on purpose,
    # each with why no signature check is lost. The earlier rule checked every
    # such YAML; a test holds that rule's set minus this one's to exactly these.
    OUTSIDE_ITEM_SPACE = {
        ITEM_ROOT + "/tools/ryeos/development/runner-host/lib/sccache-scope.yaml":
            "data under the tool kind's excluded lib/; its only reader, sccache-scope.py beside it, "
            "loads it with yaml.safe_load and verifies no signature",
        ITEM_ROOT + "/tools/ryeos/development/runner-host/lib/bundle-bin-cache-scope.yaml":
            "data under the tool kind's excluded lib/; its only reader, bundle-bin-cache.py beside it, "
            "loads it with yaml.safe_load and verifies no signature",
        ITEM_ROOT + "/tools/ryeos/development/runner-host/lib/workspace-archive-groups.yaml":
            "data under the tool kind's excluded lib/; its only reader, test-archive-shards.py beside it, "
            "loads it with yaml.safe_load and verifies no signature",
        ITEM_ROOT + "/tools/ryeos/development/runner-host/lib/workspace-test-binary-seconds.yaml":
            "data under the tool kind's excluded lib/; its only reader, test-archive-shards.py beside it, "
            "loads it with yaml.safe_load and verifies no signature",
        ITEM_ROOT + "/tools/ryeos/development/runner-host/lib/daemon-e2e-test-seconds.yaml":
            "data under the tool kind's excluded lib/; its only reader, e2e-shard-plan.py beside it, "
            "loads it with yaml.safe_load and verifies no signature",
        ITEM_ROOT + "/tools/ryeos/development/runner-host/lib/workspace-test-seconds.yaml":
            "data under the tool kind's excluded lib/; its only reader, test-archive-shards.py beside it, "
            "loads it with yaml.safe_load and verifies no signature",
        ITEM_ROOT + "/tools/ryeos/development/runner-host/lib/handoff-matrix-case-seconds.yaml":
            "data under the tool kind's excluded lib/; its only reader, handoff-matrix-shards.py beside it, "
            "reads its case lines without a YAML library and verifies no signature",
        ITEM_ROOT + "/tools/ryeos/development/repository-validation/lib/pre-review.yaml":
            "data under the tool kind's excluded lib/; its only reader, pre-review.py beside it, "
            "loads it with yaml.safe_load and verifies no signature",
        ITEM_ROOT + "/tools/ryeos/development/repository-validation/lib/skip-sites.yaml":
            "data under the tool kind's excluded lib/; its only reader, skip-sites-check.py beside it, "
            "loads it with yaml.safe_load and verifies no signature",
        ITEM_ROOT + "/tools/ryeos/development/runner-host/lib/handoff-test-seconds.yaml":
            "data under the tool kind's excluded lib/; its only reader, handoff-matrix-shards.py beside it, "
            "reads its test lines without a YAML library and verifies no signature",
    }

    # path -> owner (and the row that decides it).
    PINNED = {
        ITEM_ROOT + "/knowledge/ryeos/future/effective-non-executable-items.md": "Cross-cutting (X-18)",
        ITEM_ROOT + "/knowledge/ryeos/future/enduring-working-environment.md": "Cross-cutting (X-18)",
        ITEM_ROOT + "/knowledge/ryeos/future/execution-spans-within-a-thread.md": "Cross-cutting (X-18)",
        ITEM_ROOT + "/knowledge/ryeos/future/experience-to-reusable-knowledge.md": "Cross-cutting (X-18)",
        ITEM_ROOT + "/knowledge/ryeos/future/nested-execution-ownership-and-evidence.md": "Cross-cutting (X-18)",
        ITEM_ROOT + "/knowledge/ryeos/future/per-row-affordance-gating.md": "Cross-cutting (X-18)",
        ITEM_ROOT + "/knowledge/ryeos/future/route-composition-reload-context.md": "Cross-cutting (X-18)",
        ITEM_ROOT + "/knowledge/ryeos/future/signed-envelope-v2-authenticated-metadata.md": "Cross-cutting (X-18)",
        ITEM_ROOT + "/knowledge/ryeos/future/signing-json-config-jsonc.md": "Cross-cutting (X-18)",
        ITEM_ROOT + "/knowledge/ryeos/future/source-vs-composed-contracts.md": "Cross-cutting (X-18)",
        ITEM_ROOT + "/knowledge/ryeos/papers/README.md": "Cross-cutting (X-4)",
        ITEM_ROOT + "/knowledge/ryeos/papers/execution-is-an-object.md": "Cross-cutting (X-4)",
        ITEM_ROOT + "/knowledge/ryeos/papers/measurement-not-benchmarking.md": "Cross-cutting (X-4)",
        ITEM_ROOT + "/knowledge/ryeos/papers/portable-execution-white-paper-thesis.md": "Cross-cutting (X-4)",
        ITEM_ROOT + "/knowledge/ryeos/papers/semantics-of-forgetting.md": "Cross-cutting (X-4)",
        ITEM_ROOT + "/knowledge/ryeos/papers/series-map.md": "Cross-cutting (X-4)",
        ITEM_ROOT + "/knowledge/ryeos/papers/sincerity-under-open-frames.md": "Cross-cutting (X-4)",
        ITEM_ROOT + "/knowledge/ryeos/papers/testimony-not-determinism.md": "Cross-cutting (X-4)",
        ITEM_ROOT + "/knowledge/ryeos/papers/the-corporate-agent.md": "Cross-cutting (X-4)",
        ITEM_ROOT + "/knowledge/ryeos/papers/white-paper-relation.md": "Cross-cutting (X-4)",
    }

    @classmethod
    def root_and_rest(cls, path: str) -> tuple[str, str] | None:
        """Split a tracked path into its item root and the path below it."""
        root = re.escape(cls.ITEM_ROOT)
        match = re.match(rf"^((?:bundles/[^/]+/)?{root})/(.+)$", path)
        return (match.group(1), match.group(2)) if match else None

    @classmethod
    def kind_schema_paths(cls, tracked: list[str]) -> list[str]:
        root = re.escape(cls.ITEM_ROOT)
        pattern = re.compile(rf"^bundles/[^/]+/{root}/node/engine/kinds/([^/]+)/\1\.kind-schema\.yaml$")
        return sorted(path for path in tracked if pattern.match(path))

    @staticmethod
    def parse_kind_schema(text: str, name: str) -> tuple[str, list[str], list[str]]:
        """(directory, excluded directories, extensions) of one kind schema."""
        location = re.search(r"^location:\n((?:[ \t]+.*\n?)+)", text, re.M)
        if location is None:
            raise AssertionError(f"{name}: no location block")
        directory = re.search(r"^\s+directory:\s*['\"]?([^'\"\s#]+)", location.group(1), re.M)
        if directory is None:
            raise AssertionError(f"{name}: no location.directory")
        excluded = re.search(r"^\s+excluded_directories:\s*\[([^\]]*)\]", location.group(1), re.M)
        excluded_names = [] if excluded is None else [
            value.strip().strip("'\"") for value in excluded.group(1).split(",") if value.strip()
        ]
        extensions = sorted(
            {value for listed in re.findall(r"extensions:\s*\[([^\]]*)\]", text)
             for value in re.findall(r"['\"]([^'\"]+)['\"]", listed)}
        )
        if not extensions:
            raise AssertionError(f"{name}: declares no extensions")
        return directory.group(1).strip("/"), excluded_names, extensions

    def kinds(self, root: Path, tracked: list[str]) -> list[tuple[str, list[str], list[str]]]:
        return [
            self.parse_kind_schema((root / path).read_text(), path)
            for path in self.kind_schema_paths(tracked)
        ]

    @staticmethod
    def is_item(rest: str, kinds: list[tuple[str, list[str], list[str]]]) -> bool:
        for directory, excluded, extensions in kinds:
            if not rest.startswith(directory + "/"):
                continue
            components = rest[len(directory) + 1:].split("/")
            # As the engine: any component, the file name included, that is
            # hidden or names an excluded directory leaves the file out.
            if any(part.startswith(".") or part in excluded for part in components):
                continue
            if any(components[-1].endswith(extension) for extension in extensions):
                return True
        return False

    @staticmethod
    def is_signed(first_two_lines: bytes) -> bool:
        return b"ryeos:signed:" in first_two_lines

    def checked(self, root: Path, tracked: list[str]) -> list[str]:
        kinds = self.kinds(root, tracked)
        out = []
        for path in tracked:
            split = self.root_and_rest(path)
            if split is None:
                continue
            _, rest = split
            if rest == self.BUNDLE_MANIFEST or self.is_item(rest, kinds):
                out.append(path)
        return sorted(out)

    def unsigned(self, root: Path, tracked: list[str]) -> list[str]:
        out = []
        for path in self.checked(root, tracked):
            full = root / path
            if full.is_symlink() or not full.is_file():
                continue
            head = b"\n".join(full.read_bytes().split(b"\n")[:2])
            if not self.is_signed(head):
                out.append(path)
        return sorted(out)

    def problems(self, root: Path, tracked: list[str]) -> list[str]:
        unsigned = self.unsigned(root, tracked)
        found = []
        for path in unsigned:
            if path not in self.PINNED:
                found.append(f"{path} is an unsigned item: sign it (sign-dev.sh) or name its owner in PINNED")
        for path, owner in self.PINNED.items():
            if path not in unsigned:
                found.append(f"{path} is pinned as unsigned ({owner}) but is signed or gone: remove the pin")
        return found

    def tracked_files(self) -> list[str]:
        tracked = subprocess.run(
            ["git", "ls-files", "-z"], cwd=TOP, check=True, capture_output=True
        ).stdout.decode().split("\0")
        return [path for path in tracked if path]

    def test_the_repository_has_no_unsigned_item_beyond_the_pins(self):
        tracked = self.tracked_files()
        self.assertGreater(len(tracked), 1000, "the scan must see the tracked files")
        self.assertEqual(self.problems(TOP, tracked), [])

    def earlier_rule(self, tracked: list[str]) -> list[str]:
        """What the guard checked before the kind rule: every YAML under an item
        root except a bundle's source manifest."""
        out = []
        for path in tracked:
            split = self.root_and_rest(path)
            if split is not None and path.endswith(".yaml") and not path.endswith("/manifest.source.yaml"):
                out.append(path)
        return sorted(out)

    def drift(self, root: Path, tracked: list[str]) -> tuple[list[str], list[str]]:
        """(YAML the earlier rule checked that is no longer checked and not
        listed in OUTSIDE_ITEM_SPACE, listed paths that are checked again or gone)."""
        dropped = set(self.earlier_rule(tracked)) - set(self.checked(root, tracked))
        return sorted(dropped - set(self.OUTSIDE_ITEM_SPACE)), sorted(set(self.OUTSIDE_ITEM_SPACE) - dropped)

    def test_every_yaml_the_earlier_rule_checked_is_still_checked_or_listed(self):
        unlisted, stale = self.drift(TOP, self.tracked_files())
        self.assertEqual(
            unlisted, [],
            "a YAML the earlier rule checked is no longer checked: list it in OUTSIDE_ITEM_SPACE "
            "with why no reader trusts it as a signed item",
        )
        self.assertEqual(stale, [], "a path in OUTSIDE_ITEM_SPACE is checked again or gone: remove it")

    def test_a_dropped_yaml_not_listed_is_refused(self):
        tmp, tracked = self.plant({"bundles/x/@/tools/x/lib/data.yaml": "a: 1\n"})
        self.addCleanup(tmp.cleanup)
        unlisted, stale = self.drift(Path(tmp.name), tracked)
        self.assertIn(self.at("bundles/x/@/tools/x/lib/data.yaml"), unlisted)
        self.assertEqual(stale, sorted(self.OUTSIDE_ITEM_SPACE), "a listed path absent from the tree is stale")

    def test_the_kind_schemas_are_read(self):
        tracked = self.tracked_files()
        by_directory = {directory: (excluded, extensions) for directory, excluded, extensions in self.kinds(TOP, tracked)}
        self.assertIn("lib", by_directory["tools"][0], "the tool kind excludes lib/")
        self.assertIn(".py", by_directory["tools"][1])
        self.assertIn(".md", by_directory["knowledge"][1])
        self.assertGreater(len(self.checked(TOP, tracked)), 1000, "the scan must see the items")

    def at(self, path: str) -> str:
        """A fixture path written with `@` for the item root."""
        return path.replace("@", self.ITEM_ROOT)

    def plant(self, files: dict[str, str]) -> tuple[tempfile.TemporaryDirectory, list[str]]:
        tmp = tempfile.TemporaryDirectory()
        schemas = {
            "bundles/core/@/node/engine/kinds/tool/tool.kind-schema.yaml":
                "location:\n  directory: tools\n  excluded_directories: [lib]\nformats:\n  - extensions: [\".py\"]\n  - extensions: [\".yaml\", \".yml\"]\n",
            "bundles/knowledge/@/node/engine/kinds/knowledge/knowledge.kind-schema.yaml":
                "location:\n  directory: knowledge\nformats:\n  - extensions: [\".md\"]\n",
            "bundles/core/@/node/engine/kinds/config/config.kind-schema.yaml":
                "location:\n  directory: config\nformats:\n  - extensions: [\".yaml\", \".yml\"]\n",
        }
        schemas = {name: "# ryeos:signed:2026:abc:sig:key\n" + text for name, text in schemas.items()}
        everything = {self.at(name): text for name, text in {**schemas, **files}.items()}
        for name, text in everything.items():
            write(Path(tmp.name), name, text)
        return tmp, list(everything)

    def unsigned_lines(self, files: dict[str, str]) -> list[str]:
        tmp, tracked = self.plant(files)
        self.addCleanup(tmp.cleanup)
        return [line for line in self.problems(Path(tmp.name), tracked) if "is an unsigned item" in line]

    def test_a_planted_unsigned_yaml_md_or_py_item_is_refused(self):
        found = self.unsigned_lines(
            {
                "bundles/x/@/config/a.yaml": "name: a\n",
                "@/knowledge/x/note.md": "# A note\n",
                "bundles/x/@/tools/x/run.py": "print(1)\n",
            }
        )
        for path in ["bundles/x/@/config/a.yaml", "@/knowledge/x/note.md", "bundles/x/@/tools/x/run.py"]:
            self.assertTrue(any(line.startswith(f"{self.at(path)} is an unsigned item") for line in found), (path, found))

    def test_an_unsigned_bundle_manifest_is_refused(self):
        found = self.unsigned_lines({"bundles/x/@/manifest.yaml": "name: x\n"})
        self.assertTrue(any(line.startswith(self.at("bundles/x/@/manifest.yaml") + " is an unsigned item") for line in found), found)

    def test_a_source_manifest_inside_a_kind_directory_is_refused(self):
        found = self.unsigned_lines({"@/config/manifest.source.yaml": "name: x\n"})
        self.assertTrue(any(line.startswith(self.at("@/config/manifest.source.yaml") + " is an unsigned item") for line in found), found)

    def test_signed_items_and_files_outside_the_item_space_pass(self):
        found = self.unsigned_lines(
            {
                "@/config/a.yaml": "# ryeos:signed:2026:abc:sig:key\nname: a\n",
                "@/knowledge/x/note.md": "<!-- ryeos:signed:2026:abc:sig:key -->\n# A note\n",
                "bundles/x/@/manifest.source.yaml": "name: x\n",
                "bundles/x/@/tools/x/lib/helper.py": "print(1)\n",
                "bundles/x/@/tools/x/.hidden/run.py": "print(1)\n",
                "bundles/x/@/tools/x/notes.md": "not a tool format\n",
                "bundles/x/@/pictures/blobs/b.webp": "bin",
                "docs/a.yaml": "name: a\n",
            }
        )
        self.assertEqual(found, [])

    def test_a_stale_pin_is_refused(self):
        tmp, tracked = self.plant({"@/knowledge/ryeos/future/effective-non-executable-items.md": "<!-- ryeos:signed:2026:abc:sig:key -->\n# a\n"})
        self.addCleanup(tmp.cleanup)
        found = self.problems(Path(tmp.name), tracked)
        self.assertTrue(any("effective-non-executable-items.md is pinned as unsigned (Cross-cutting (X-18))" in line for line in found), found)


class FullCiSubjects(unittest.TestCase):
    """The merge gate's full-CI selection covers what those suites test.

    Each `[full_ci.<suite>]` path list in the e2e coverage map is hand-kept, so
    a file the suite depends on can be missed (X-76: reconcile.rs and
    recovery_tests.rs were). This derives each suite's subjects and fails when
    one is outside the selection: the suite's own test files, read from the
    scripts that run them (the crash phases in scripts/gate.sh, the
    process-scope suites in ci.yml), and every Rust file that names the suite's
    test-only feature (SUBJECTS_FILE). A file that only wires such code in is
    not selected; each of its feature sites is pinned by content in
    SUBJECTS_FILE with its reason. A pinned site is one line (a mod, a use, a
    call, a field), or a whole cfg-gated statement inside a function through
    its closing brace, so an edit to its body changes the pin. A gated item
    with a body (a mod, fn, impl or struct block) is never pinned: it lives in
    its own selected file. SUBJECTS_FILE itself is selected by both suites, so
    changing a pin selects them."""

    COVERAGE = "crates/bin/daemon/tests/e2e-coverage.toml"
    SUBJECTS_FILE = "crates/bin/daemon/tests/full-ci-subjects.toml"
    ITEM_KEYWORDS = (
        "mod ", "pub mod ", "pub(crate) mod ", "fn ", "pub fn ", "pub(crate) fn ", "pub(super) fn ",
        "async fn ", "pub async fn ", "pub(crate) async fn ", "impl ", "impl<", "unsafe impl ",
        "struct ", "pub struct ", "pub(crate) struct ", "enum ", "pub enum ", "trait ", "pub trait ",
    )

    @staticmethod
    def normalise(text: str) -> str:
        return " ".join(text.split())

    @staticmethod
    def item_end(lines: list[str], start: int) -> tuple[int, bool]:
        """(last line of the item starting at `start`, whether it opens a block)."""
        head = lines[start].strip()
        if head.startswith(("use ", "pub use ", "pub(crate) use ")):
            k = start
            while not lines[k].rstrip().endswith(";"):
                k += 1
            return k, False
        depth, block = 0, False
        for k in range(start, len(lines)):
            text = lines[k]
            code = "" if text.lstrip().startswith("//") else text.split(" //")[0]
            for ch in code:
                if ch in "([":
                    depth += 1
                elif ch in ")]":
                    depth -= 1
                elif ch == "{":
                    block = block or depth == 0
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if block and depth == 0:
                        return k, True
                elif ch in ";," and depth == 0 and not block:
                    return k, False
        raise AssertionError(f"unterminated item at line {start + 1}")

    @classmethod
    def sites(cls, text: str, feature: str) -> list[tuple[str, str]]:
        """Each site naming `feature`: (normalised text, kind), kind in line, statement, item."""
        lines = text.split("\n")
        out, k = [], 0
        while k < len(lines):
            stripped = lines[k].strip()
            if feature not in lines[k] or stripped.startswith("//"):
                k += 1
                continue
            if not stripped.startswith("#["):
                out.append((cls.normalise(lines[k]), "line"))
                k += 1
                continue
            j = k + 1
            while lines[j].strip().startswith("#["):
                j += 1
            end, block = cls.item_end(lines, j)
            kind = "line"
            if block:
                kind = "item" if lines[j].strip().startswith(cls.ITEM_KEYWORDS) else "statement"
            out.append((cls.normalise("\n".join(lines[k:end + 1])), kind))
            k = end + 1
        return out

    @staticmethod
    def crash_phase_tests(gate_sh: str) -> list[str]:
        body = re.search(r"^crash_phase_test\(\) \{\n(.*?)^\}", gate_sh, re.S | re.M)
        if body is None:
            raise AssertionError("scripts/gate.sh has no crash_phase_test()")
        tests = [
            name
            for names in re.findall(r"\)\s+echo\s+([a-z0-9_ ]+?)\s*;;", body.group(1))
            for name in names.split()
        ]
        if not tests:
            raise AssertionError("crash_phase_test() names no test")
        return tests

    @staticmethod
    def process_scope_tests(ci: str) -> list[str]:
        suites = re.search(r"SUITES: [^\n]*\|\| '([a-z0-9_ ]+)'", ci)
        native = re.search(r"\n  process-scope-native:\n(.*?)\n  [a-z0-9-]+:\n", ci, re.S)
        if suites is None or native is None:
            raise AssertionError("ci.yml: the process-scope suites or the native job are not found")
        return sorted(set(suites.group(1).split()) | set(re.findall(r"--test ([a-z0-9_]+)", native.group(1))))

    @staticmethod
    def files_of_test(tracked: list[str], name: str) -> list[str]:
        found = [p for p in tracked if re.search(rf"/tests/{re.escape(name)}(\.rs|/main\.rs)$", p)]
        if not found:
            raise AssertionError(f"no test file for `{name}`")
        return found

    def read(self, root: Path, tracked: list[str]):
        import tomllib

        data = tomllib.loads((root / self.SUBJECTS_FILE).read_text())
        loaded = classify_mod.load_full_ci(root)
        features = {name: entry["feature"] for name, entry in data["suite"].items()}
        # A suite of test subjects has a feature; a job suite (it names the package its
        # job builds, `closure_of`) has no subject files to pin.
        coverage = {name: entry for name, entry in loaded.items() if entry["closure_of"] is None}
        self.assertEqual(set(features), set(coverage), "a feature for each full-CI suite of test subjects")
        tests = {
            "crash": self.crash_phase_tests((root / "scripts/gate.sh").read_text()),
            "process_scope": self.process_scope_tests((root / ".github/workflows/ci.yml").read_text()),
        }
        pins: dict[tuple[str, str], dict[str, str]] = {}
        for pin in data.get("pin", []):
            pins.setdefault((pin["suite"], pin["file"]), {})[self.normalise(pin["site"])] = pin["reason"]
        return coverage, features, tests, pins

    def subjects(self, root: Path, tracked: list[str], suite: str, feature: str, tests: list[str]) -> dict[str, str]:
        """{path: why} for one suite."""
        out = {}
        for name in tests:
            for path in self.files_of_test(tracked, name):
                out[path] = f"runs as {name}"
        for path in tracked:
            if not (path.startswith("crates/") and path.endswith(".rs")):
                continue
            support = path.startswith("crates/bin/daemon/tests/common/")
            if "/tests/" in path and not support:
                continue
            if feature in (root / path).read_text():
                out.setdefault(path, f"names {feature}")
        return out

    def problems(self, root: Path, tracked: list[str]) -> list[str]:
        coverage, features, tests, pins = self.read(root, tracked)
        found = []
        for suite in sorted(coverage):
            globs = [classify_mod.glob_regex(g) for g in coverage[suite]["paths"]]
            if not any(g.match(self.SUBJECTS_FILE) for g in globs):
                found.append(f"[full_ci.{suite}] does not select {self.SUBJECTS_FILE}")
            for path, why in sorted(self.subjects(root, tracked, suite, features[suite], tests[suite]).items()):
                if any(g.match(path) for g in globs):
                    continue
                pinned = pins.get((suite, path))
                if pinned is None:
                    found.append(f"{path} ({why}) is not selected by [full_ci.{suite}]: add it, or pin its sites")
                    continue
                seen = set()
                for site, kind in self.sites((root / path).read_text(), features[suite]):
                    if kind == "item":
                        found.append(f"{path}: a gated item with a body is never pinned; move it to its own selected file: {site}")
                    elif site not in pinned:
                        found.append(f"{path}: unpinned {kind} site for [full_ci.{suite}]: {site}")
                    seen.add(site)
                for site in pinned:
                    if site not in seen:
                        found.append(f"{path}: pinned site is gone (stale pin): {site}")
        for (suite, path) in pins:
            if suite not in coverage:
                found.append(f"{self.SUBJECTS_FILE}: pin for unknown suite {suite}")
        return found

    def tracked_files(self) -> list[str]:
        out = subprocess.run(["git", "ls-files", "-z"], cwd=TOP, check=True, capture_output=True).stdout
        return [p for p in out.decode().split("\0") if p]

    def test_the_selection_covers_every_subject(self):
        self.assertEqual(self.problems(TOP, self.tracked_files()), [])

    def test_the_crash_and_process_scope_tests_are_read_from_their_scripts(self):
        _, _, tests, _ = self.read(TOP, self.tracked_files())
        self.assertIn("handoff_crash_recovery_e2e", tests["crash"])
        self.assertIn("root_overlay_native", tests["process_scope"])

    def test_reconcile_and_recovery_tests_stay_selected_by_listing(self):
        tracked = self.tracked_files()
        coverage, features, tests, _ = self.read(TOP, tracked)
        for suite in ("crash", "process_scope"):
            derived = self.subjects(TOP, tracked, suite, features[suite], tests[suite])
            globs = [classify_mod.glob_regex(g) for g in coverage[suite]["paths"]]
            for path in ("crates/bin/daemon/src/reconcile.rs", "crates/bin/daemon/src/recovery_tests.rs"):
                self.assertTrue(any(g.match(path) for g in globs), f"{path} left [full_ci.{suite}]")
                self.assertNotIn(path, derived, f"{path} is now derived for {suite}: say so in the map")

    def test_without_the_six_process_scope_additions_the_check_fails(self):
        six = [
            "crates/bin/daemon/src/uds/server/scoped_child.rs",
            "crates/daemon/ryeos-api/src/handlers/dedicated_sessions.rs",
            "crates/daemon/ryeos-api/src/handlers/worker_placements.rs",
            "crates/engine/ryeos-external-execution/tests/guest_occurrence_owner_native.rs",
            "crates/kernel/lillux/tests/private_source_owner.rs",
            "crates/kernel/lillux/tests/root_overlay_native.rs",
        ]
        root = self.copy_tree(self.tracked_files())
        text = (root / self.COVERAGE).read_text()
        for path in six:
            self.assertIn(f'    "{path}",\n', text)
            text = text.replace(f'    "{path}",\n', "", 1)
        (root / self.COVERAGE).write_text(text)
        found = self.problems(root, self.tracked_files())
        for path in six:
            self.assertTrue(any(line.startswith(path) for line in found), (path, found))

    def copy_tree(self, tracked: list[str]) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for path in tracked:
            if path.endswith(".rs") or path in (self.COVERAGE, self.SUBJECTS_FILE, "scripts/gate.sh", ".github/workflows/ci.yml"):
                source = TOP / path
                if source.is_file() and not source.is_symlink():
                    target = root / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(source.read_bytes())
        return root

    def planted(self, path: str, edit) -> list[str]:
        tracked = self.tracked_files()
        root = self.copy_tree(tracked)
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(edit(target.read_text() if target.exists() else ""))
        return self.problems(root, sorted(set(tracked) | {path}))

    def test_a_planted_subject_outside_the_selection_fails(self):
        path = "crates/daemon/ryeos-app/src/planted_cut.rs"
        found = self.planted(path, lambda _: '#[cfg(feature = "crash-qualification-test-support")]\npub fn cut() {}\n')
        self.assertTrue(any(line.startswith(path) and "not selected" in line for line in found), found)

    def test_an_unpinned_site_in_a_pinned_file_fails(self):
        path = "crates/bin/daemon/src/bootstrap.rs"
        found = self.planted(path, lambda t: t + '\n#[cfg(feature = "crash-qualification-test-support")]\nconst PLANTED: u8 = 0;\n')
        self.assertTrue(any("unpinned line site" in line and "PLANTED" in line for line in found), found)

    def test_a_same_count_swap_of_a_pinned_site_fails(self):
        path = "crates/bin/daemon/src/test_support/mod.rs"
        found = self.planted(path, lambda t: t.replace("pub mod runtime_phase_cut;", "pub mod planted_cut;", 1))
        self.assertTrue(any("unpinned line site" in line and "planted_cut" in line for line in found), found)
        self.assertTrue(any("stale pin" in line and "runtime_phase_cut" in line for line in found), found)

    def test_an_inline_module_in_a_pinned_file_is_refused(self):
        path = "crates/bin/daemon/src/main.rs"
        found = self.planted(path, lambda t: t + '\n#[cfg(feature = "crash-qualification-test-support")]\nmod planted {\n    pub fn cut() {}\n}\n')
        self.assertTrue(any("never pinned" in line and "mod planted" in line for line in found), found)

    def test_an_edit_inside_a_pinned_statement_fails(self):
        path = "crates/bin/daemon/src/uds/server.rs"
        found = self.planted(path, lambda t: t.replace('if method == "runtime.test_phase_cut" {\n        return true;', 'if method == "runtime.test_phase_cut" {\n        let _planted = 1;\n        return true;', 1))
        self.assertTrue(any("unpinned statement site" in line and "_planted" in line for line in found), found)
        self.assertTrue(any("stale pin" in line for line in found), found)

    def test_a_removed_pinned_site_fails_as_stale(self):
        path = "crates/bin/daemon/src/config.rs"
        found = self.planted(path, lambda t: t.replace("pub scoped_reserved_attempt_gate: bool,", "", 1))
        self.assertTrue(any(line.startswith(path) and "stale pin" in line for line in found), found)

    def test_a_fifth_crash_phase_must_be_selected(self):
        tracked = self.tracked_files()
        root = self.copy_tree(tracked)
        gate = (root / "scripts/gate.sh").read_text()
        gate = gate.replace("        *) return 1 ;;", "        planted) echo planted_crash_e2e ;;\n        *) return 1 ;;", 1)
        (root / "scripts/gate.sh").write_text(gate)
        planted = "crates/bin/daemon/tests/planted_crash_e2e.rs"
        write(root, planted, "// planted\n")
        found = self.problems(root, sorted(set(tracked) | {planted}))
        self.assertTrue(any(line.startswith(planted) and "runs as planted_crash_e2e" in line for line in found), found)


class NodeHelpers(unittest.TestCase):
    """The roadmap node helpers' offline test runs here, so CI runs it: the
    node table reader, rm-node-down's table refusals, and every helper's
    refusal of a missing or unusable node root, node table or fetch override.
    It needs no node: each helper case is refused before anything is read or
    touched."""

    SCRIPT = TOP / ".ryeos/tools/ryeos/development/dev-host/lib/test-rm-node-table.sh"

    def test_node_helpers_offline_checks_pass(self) -> None:
        result = subprocess.run(["bash", str(self.SCRIPT)], capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("test-rm-node-table: ok", result.stdout)


class NodeStartOverrides(unittest.TestCase):
    """node-start.sh's two start inputs, NODE_START_DAEMON and
    NODE_START_EXTRA_ENV, are for a hosted node only and shaped: each case is
    refused before anything is started, so no node or privilege is needed."""

    SCRIPT = TOP / ".ryeos/tools/ryeos/development/node-proof/lib/node-start.sh"

    def run_start(self, mode: str, **env: str) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as work:
            Path(work, "node-up.state").write_text(f"mode={mode}\nname=node-1\n")
            return subprocess.run(
                ["bash", str(self.SCRIPT), "--work", work, "--no-wait"],
                capture_output=True,
                text=True,
                timeout=60,
                env={"PATH": "/usr/bin:/bin", **env},
            )

    def test_a_local_node_refuses_both_inputs(self) -> None:
        for env in ({"NODE_START_DAEMON": "/bin/true"}, {"NODE_START_EXTRA_ENV": "A_B=c"}):
            result = self.run_start("local", **env)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("are for a hosted node", result.stderr)

    def test_a_hosted_node_refuses_a_daemon_that_is_not_an_absolute_executable(self) -> None:
        for path in ("relative/ryeosd", "/nonexistent/ryeosd"):
            result = self.run_start("hosted", NODE_START_DAEMON=path)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("NODE_START_DAEMON must be the absolute path", result.stderr)

    def test_a_hosted_node_refuses_an_extra_env_that_sets_what_the_start_sets(self) -> None:
        for name in ("PATH", "HOME", "RYEOS_APP_ROOT"):
            result = self.run_start("hosted", NODE_START_EXTRA_ENV=f"{name}=/tmp/x")
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn(f"may not set {name}", result.stderr)

    def test_a_hosted_node_refuses_an_extra_env_that_is_not_one_name_value_pair(self) -> None:
        for pair in ("lower=x", "A=b c", "A=b;rm", "NOEQUALS", "A=1 B=2"):
            result = self.run_start("hosted", NODE_START_EXTRA_ENV=pair)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("NODE_START_EXTRA_ENV must be one NAME=VALUE pair", result.stderr)


class MockModelProvider(unittest.TestCase):
    """The mock model provider helper's offline test runs here, so CI runs it:
    its bundle and state file in --bundle-only mode, and its refusals of a
    node that is not a throwaway, an unknown track, port 8000 and a bad id.
    It needs no node and starts no process."""

    SCRIPT = TOP / ".ryeos/tools/ryeos/development/dev-host/lib/test-mock-model-provider.sh"

    def test_mock_model_provider_offline_checks_pass(self) -> None:
        result = subprocess.run(["bash", str(self.SCRIPT)], capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("test-mock-model-provider: ok", result.stdout)


class DaemonStderrInFailedJobs(unittest.TestCase):
    """A failed e2e job's log carries the daemon's own error line: every job
    that runs daemon e2e tests prints each daemon's stderr digest when it
    fails, with the backtrace frames dropped so the error line is not lost."""

    JOBS = ("e2e-shard", "e2e-routed", "long-e2e", "crash-phase", "process-scope-e2e")
    SCRIPT = TOP / "scripts/ci/show-daemon-stderr.py"

    def _digest(self, text: str, lines: int = 30) -> str:
        spec = importlib.util.spec_from_file_location("show_daemon_stderr", self.SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.digest(text, lines)

    def test_every_daemon_e2e_job_shows_the_daemon_stderr_when_it_fails(self):
        import yaml

        jobs = yaml.safe_load((TOP / ".github/workflows/ci.yml").read_text())["jobs"]
        for name in self.JOBS:
            steps = jobs[name]["steps"]
            shown = [
                step for step in steps
                if "show-daemon-stderr.py" in step.get("run", "")
                and "failure()" in str(step.get("if", ""))
            ]
            self.assertEqual(len(shown), 1, f"{name}: no failure-time stderr digest step")
            self.assertIn("$RYEOSD_TEST_STDERR_DIR", shown[0]["run"])
            self.assertIn(
                "RYEOSD_TEST_STDERR_DIR",
                json.dumps(jobs[name]),
                f"{name}: the daemons are never told where to write their stderr",
            )

    def test_the_error_line_survives_and_the_backtrace_frames_do_not(self):
        log = "\n".join([
            "\x1b[31mINFO\x1b[0m starting",
            "cache metric hits=3",
            "Error: the node refused to start",
            "Stack backtrace:",
            "   0: ryeosd::main",
            "             at /src/main.rs:10",
            "   1: std::rt::lang_start",
            "Caused by:",
            "    0: the lower cause",
        ])
        out = self._digest(log)
        self.assertIn("Error: the node refused to start", out)
        self.assertIn("    0: the lower cause", out)
        self.assertNotIn("ryeosd::main", out)
        self.assertNotIn("at /src/main.rs", out)
        self.assertNotIn("cache metric", out)
        self.assertNotIn("\x1b[", out)


class ProductionSpawns(unittest.TestCase):
    """Every process this repository's production code starts outside Lillux
    is known. Lillux's spawns go through its fork barrier, so a child holds
    none of the process's fork-sensitive descriptors between fork and exec.
    Outside Lillux, a `std::process::Command` or `tokio::process::Command`
    constructor, or a `fork`, `vfork` or `posix_spawn` call, in production code
    fails this check unless it is pinned below by its file and exact line text,
    with the reason it is safe outside the barrier (or why it never forks).
    Test code is left out by path (`tests/`, `build.rs`, benches, examples,
    `test_support/`, `tests.rs`, `*_tests.rs`, `test_host.rs`) and by
    `#[cfg(test)]` items, which are found by reading the code structurally
    (comments, strings, raw strings and character literals are skipped
    before braces are counted)."""

    SKIPPED_PATH = re.compile(
        r"(^|/)(tests|benches|examples|test_support)/|(^|/)build\.rs$|(^|/)tests\.rs$|_tests\.rs$|(^|/)test_host\.rs$"
    )
    QUALIFIED = re.compile(r"\b(?:std|tokio)::process::Command::new\(")
    BARE = re.compile(r"(?<![\w:])(?:process::)?Command::new\(")
    FORKS = re.compile(r"\blibc::(?:fork|vfork|posix_spawn|posix_spawnp)\(|\bunistd::fork\(")
    IMPORTS_PROCESS_COMMAND = re.compile(
        r"\b(?:std|tokio)::process::(?:\{[^}]*\bCommand\b[^}]*\}|Command\b)|use (?:std|tokio)::process;"
    )
    CFG_TEST = re.compile(r"^\s*#\[cfg\((?:test|all\((?:[^()]*,\s*)?test(?:\s*,[^()]*)?\))\)\]\s*$")

    # (file, exact line text) -> why it is safe outside the fork barrier.
    PINNED = {
        ("crates/bin/cli/src/offline_dispatch.rs", "let mut command = std::process::Command::new(captured.handle.path());"):
            "replace_current_process: exec in place, no fork",
        ("crates/bin/cli/src/offline_dispatch.rs", "let output = std::process::Command::new(&ryeosd)"):
            "run_standalone_service: its StateLock is taken and dropped before the spawn; nothing is held during it",
        ("crates/daemon/ryeos-node/src/start.rs", "let child = Command::new(&ryeosd)"):
            "the ryeosd launch: the start lock is held across the spawn and never re-taken in the gap; its descriptor is O_CLOEXEC (the start lock and the barrier: X-93)",
        ("crates/clients/web/src/bin/web.rs", "Command::new(\"xdg-open\").arg(url).spawn()"):
            "the web client opens the operator's browser; the crate takes no fork-sensitive lock",
        ("crates/clients/web/src/bin/web.rs", "Command::new(\"open\").arg(url).spawn()"):
            "the web client opens the operator's browser; the crate takes no fork-sensitive lock",
        ("crates/host-adapters/lillux-oci-hook/src/docker_runtime.rs", "let mut command = std::process::Command::new(held.path());"):
            "replaces this process with the digest-checked runtime from its held descriptor through Lillux's inheritance and process replacement, no fork",
        ("crates/host-adapters/modal-guest-launcher/src/main.rs", 'let mut child = std::process::Command::new(format!("/proc/self/fd/{descriptor}"))'):
            "the guest launcher runs its sealed owner as a child with inherited output; the crate takes no fork-sensitive lock",
        ("crates/tools/browser-tools/src/browser.rs", "let mut command = Command::new(held.path());"):
            "the node runner, started from the descriptor of the file whose digest was just checked: the action's session flock is held across the spawn and never re-taken in the gap; its descriptor is O_CLOEXEC (std OpenOptions)",
        ("crates/tools/session-exec/src/main.rs", "let error = std::process::Command::new(&target).args(arguments).exec();"):
            "exec in place, no fork",
    }

    @staticmethod
    def cfg_test_spans(text: str) -> list[tuple[int, int]]:
        """(start, end) of each item a `#[cfg(test)]` (or a cfg with `test` as
        a direct `all` conjunct) attribute governs, by counting braces in code
        only."""
        n = len(text)
        code = [True] * n
        i = 0
        while i < n:
            c = text[i]
            if text.startswith("//", i):
                j = text.find("\n", i)
                j = n if j < 0 else j
                code[i:j] = [False] * (j - i)
                i = j
                continue
            if text.startswith("/*", i):
                depth, j = 1, i + 2
                while j < n and depth:
                    if text.startswith("/*", j):
                        depth, j = depth + 1, j + 2
                    elif text.startswith("*/", j):
                        depth, j = depth - 1, j + 2
                    else:
                        j += 1
                code[i:j] = [False] * (j - i)
                i = j
                continue
            raw = re.match(r'b?r(#*)"', text[i:i + 300])
            if raw and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
                close = '"' + raw.group(1)
                j = text.find(close, i + raw.end())
                j = n if j < 0 else j + len(close)
                code[i:j] = [False] * (j - i)
                i = j
                continue
            if c == '"':
                j = i + 1
                while j < n and text[j] != '"':
                    j += 2 if text[j] == "\\" else 1
                j = min(n, j + 1)
                code[i:j] = [False] * (j - i)
                i = j
                continue
            if c == "'":
                literal = re.match(r"'(?:\\u\{[0-9a-fA-F]+\}|\\.|[^\\'\n])'", text[i:i + 12])
                if literal:
                    j = i + literal.end()
                    code[i:j] = [False] * (j - i)
                    i = j
                    continue
            i += 1
        starts = [0]
        for line in text.split("\n"):
            starts.append(starts[-1] + len(line) + 1)
        spans = []
        for number, line in enumerate(text.split("\n")):
            if not ProductionSpawns.CFG_TEST.match(line):
                continue
            depth, opened, j = 0, False, starts[number + 1]
            while j < n:
                if code[j]:
                    ch = text[j]
                    if ch in "{([":
                        depth += 1
                        opened = opened or ch == "{"
                    elif ch in "})]":
                        depth -= 1
                        if opened and depth == 0 and ch == "}":
                            break
                    elif ch == ";" and depth == 0:
                        break
                j += 1
            spans.append((starts[number], j))
        return spans

    @classmethod
    def found(cls, root: Path, tracked: list[str]) -> list[tuple[str, int, str]]:
        out = []
        for path in tracked:
            if not path.startswith("crates/") or not path.endswith(".rs"):
                continue
            if path.startswith("crates/kernel/lillux/") or cls.SKIPPED_PATH.search(path):
                continue
            text = (root / path).read_text(errors="replace")
            if not (cls.QUALIFIED.search(text) or cls.BARE.search(text) or cls.FORKS.search(text)):
                continue
            imports = cls.IMPORTS_PROCESS_COMMAND.search(text) is not None
            spans = cls.cfg_test_spans(text)
            lines = text.split("\n")
            hits = list(cls.QUALIFIED.finditer(text)) + list(cls.FORKS.finditer(text))
            if imports:
                hits += [m for m in cls.BARE.finditer(text)
                         if not text[max(0, m.start() - 17):m.start()].endswith(("std::process::", "tokio::process::"))]
            seen = set()
            for match in hits:
                if any(start <= match.start() < end for start, end in spans):
                    continue
                number = text.count("\n", 0, match.start()) + 1
                if number in seen:
                    continue
                seen.add(number)
                out.append((path, number, lines[number - 1].strip()))
        return sorted(out)

    @classmethod
    def problems(cls, root: Path, tracked: list[str]) -> list[str]:
        found = cls.found(root, tracked)
        keys = {(path, text) for path, _, text in found}
        problems = [
            f"{path}:{number}: a process is started outside Lillux's fork barrier: `{text}`; "
            "start it through a Lillux spawn, or pin it here with why it is safe"
            for path, number, text in found
            if (path, text) not in cls.PINNED
        ]
        problems += [
            f"{path}: pinned spawn `{text}` is gone or changed: remove or update the pin"
            for path, text in cls.PINNED
            if (path, text) not in keys
        ]
        # A pin names one line. If its text occurs more than once in the
        # file, a second spawn could hide behind it, so the text must be
        # unique there.
        for path, text in cls.PINNED:
            full = root / path
            if not full.is_file():
                continue
            count = sum(1 for line in full.read_text(errors="replace").split("\n") if line.strip() == text)
            if count > 1:
                problems.append(
                    f"{path}: pinned spawn `{text}` occurs {count} times in the file; a pin must name exactly one line"
                )
        return problems

    def tracked_files(self) -> list[str]:
        tracked = subprocess.run(
            ["git", "ls-files", "-z", "crates"], cwd=TOP, check=True, capture_output=True
        ).stdout.decode().split("\0")
        return [path for path in tracked if path]

    def test_the_repository_starts_no_unpinned_process_outside_the_barrier(self):
        tracked = self.tracked_files()
        self.assertGreater(len(tracked), 500, "the scan must see the tracked crates")
        self.assertEqual(self.problems(TOP, tracked), [])

    def planted(self, files: dict[str, str]) -> list[str]:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for name, text in files.items():
            write(Path(tmp.name), name, text)
        pinned = {key: reason for key, reason in self.PINNED.items()}
        self.addCleanup(setattr, ProductionSpawns, "PINNED", self.PINNED)
        ProductionSpawns.PINNED = {}
        try:
            return self.problems(Path(tmp.name), list(files))
        finally:
            ProductionSpawns.PINNED = pinned

    def test_a_planted_production_spawn_is_refused(self):
        found = self.planted({
            "crates/x/src/lib.rs": "use std::process::Command;\npub fn f() { Command::new(\"true\").status().unwrap(); }\n",
            "crates/y/src/lib.rs": "pub fn g() { let _ = tokio::process::Command::new(\"true\").spawn(); }\n",
            "crates/z/src/lib.rs": "pub fn h() { unsafe { libc::fork(); } }\n",
        })
        for path in ["crates/x/src/lib.rs", "crates/y/src/lib.rs", "crates/z/src/lib.rs"]:
            self.assertTrue(any(line.startswith(path + ":") for line in found), (path, found))

    def test_test_code_and_lillux_are_left_out(self):
        found = self.planted({
            "crates/x/src/lib.rs": (
                "pub fn f() -> char { '\"' }\n"
                "pub const S: &str = r#\"} {\"#;\n"
                "#[cfg(test)]\nmod tests {\n    fn t() { let _ = std::process::Command::new(\"true\").status(); }\n}\n"
            ),
            "crates/x/tests/e2e.rs": "fn t() { let _ = std::process::Command::new(\"true\").status(); }\n",
            "crates/x/build.rs": "fn main() { let _ = std::process::Command::new(\"true\").status(); }\n",
            "crates/kernel/lillux/src/exec.rs": "fn s() { let _ = std::process::Command::new(\"true\").spawn(); }\n",
        })
        self.assertEqual(found, [])

    def test_a_production_spawn_after_a_test_item_is_still_found(self):
        found = self.planted({
            "crates/x/src/lib.rs": (
                "#[cfg(test)]\nfn helper() -> char { '{' }\n"
                "pub fn f() { let _ = std::process::Command::new(\"true\").status(); }\n"
            ),
        })
        self.assertTrue(any(line.startswith("crates/x/src/lib.rs:3:") for line in found), found)

    def test_a_pinned_line_that_occurs_twice_is_refused(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path, text = next(iter(self.PINNED))
        write(Path(tmp.name), path, f"fn a() {{\n    {text}\n}}\nfn b() {{\n    {text}\n}}\n")
        problems = self.problems(Path(tmp.name), [path])
        self.assertTrue(any("occurs 2 times" in line for line in problems), problems)

    def test_a_stale_pin_is_refused(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        write(Path(tmp.name), "crates/x/src/lib.rs", "pub fn f() {}\n")
        problems = self.problems(Path(tmp.name), ["crates/x/src/lib.rs"])
        self.assertTrue(any("pinned spawn" in line and "is gone or changed" in line for line in problems), problems)

SKIP_LIVE_BUNDLES_ENV = "RYEOS_TEST_SKIP_LIVE_BUNDLES"

# The only tracked files that may name the variable: (reason, exact number of
# lines naming it). A new mention or a removed one fails the guard.
SKIP_ENV_ALLOWED = {
    "crates/engine/ryeos-engine/src/test_support.rs": ("defines and reads the variable", 2),
    ".ryeos/knowledge/ryeos/development/build-and-test.md": ("documents the bundle-less invocation", 1),
    ".github/workflows/remote-cargo.yml": ("refuses it in dispatch args and prebuild", 2),
    "scripts/gate.sh": ("refuses it in forwarded gate args", 2),
    "tests/development/ci_gate_scripts.py": ("this guard", 1),
}

# Files allowed to spell the CI-override patterns below: the guard (its
# patterns and plants).
CI_OVERRIDE_ALLOWED = {
    "tests/development/ci_gate_scripts.py": "this guard's patterns and plants",
}

CI_OVERRIDE_PATTERNS = [
    re.compile(r"env\.(CI|GITHUB_ACTIONS)\b"),
    re.compile(r"\benv\.\"(CI|GITHUB_ACTIONS)\""),
]
CI_YAML_ENTRY = re.compile(r"^\s*(CI|GITHUB_ACTIONS)\s*:|env:\s*\{[^}]*\b(CI|GITHUB_ACTIONS)\s*:", re.M)
def toml_env(text: str) -> dict | None:
    """The decoded `env` value of a TOML document: header, dotted and inline forms all decode
    to the same key. None when there is no `env` key; raises ValueError when the text is not TOML."""
    import tomllib

    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ValueError(str(error)) from error
    env = doc.get("env")
    if env is None:
        return None
    return env if isinstance(env, dict) else {"": env}


def read_text(root: Path, relative: str):
    path = root / relative
    if not path.is_file() or path.is_symlink():
        return None
    try:
        return path.read_text(errors="replace")
    except OSError:
        return None


def skip_env_problems(root: Path, files: list[str], allowed: dict) -> list[str]:
    """Unlisted files naming the variable, and listed files whose count of
    naming lines is not the pinned one."""
    counts = {}
    for relative in files:
        text = read_text(root, relative)
        if text is None:
            continue
        n = sum(1 for line in text.splitlines() if SKIP_LIVE_BUNDLES_ENV in line)
        if n:
            counts[relative] = n
    problems = [
        f"{name}: names {SKIP_LIVE_BUNDLES_ENV} but is not allowed to"
        for name in sorted(set(counts) - set(allowed))
    ]
    for name, (_reason, pinned) in sorted(allowed.items()):
        got = counts.get(name, 0)
        if got != pinned:
            problems.append(f"{name}: pinned to {pinned} mentioning lines, found {got}")
    return problems


def env_path_problems(root: Path, files: list[str], allowed: dict) -> list[str]:
    """Cargo [env] tables, and CI / GITHUB_ACTIONS overrides, outside the allowlist."""
    problems = []
    for relative in files:
        text = read_text(root, relative)
        if text is None:
            continue
        base = relative.rsplit("/", 1)[-1]
        parent = relative.rsplit("/", 2)[-2] if relative.count("/") >= 1 else ""
        if parent == ".cargo" and base in ("config", "config.toml"):
            try:
                if toml_env(text) is not None:
                    problems.append(f"{relative}: a cargo config env table is not allowed")
            except ValueError as error:
                problems.append(f"{relative}: a cargo config that is not TOML is refused ({error})")
        if relative in allowed:
            continue
        hit = any(p.search(text) for p in CI_OVERRIDE_PATTERNS)
        if relative.endswith(".toml"):
            try:
                env = toml_env(text) or {}
            except ValueError:
                env = {}
            if any(key in ("CI", "GITHUB_ACTIONS") for key in env):
                hit = True
        if relative.endswith((".yml", ".yaml")) and CI_YAML_ENTRY.search(text):
            hit = True
        if hit:
            problems.append(f"{relative}: sets or forces CI or GITHUB_ACTIONS")
    return problems


class CargoConfigOverridesAreRefusedOnCI(unittest.TestCase):
    """remote-cargo.yml and scripts/gate.sh refuse cargo --config and -Z in what they forward.

    Cargo reads `--config KEY=VALUE` as TOML, so a quoted or escaped key can set
    any env var (or blank CI and GITHUB_ACTIONS) without naming it literally;
    the inputs refuse the option itself, whatever the spelling.
    """

    PLANTS = (
        ("escaped key", ["-p", "ryeos-engine", "--lib", "--config", 'env."RYEOS_TEST_SKIP_LIVE\\u005fBUNDLES"="1"']),
        ("forced CI", ["--config=env.CI={value=\"\",force=true}"]),
        ("plain config", ["--config", "build.jobs=1"]),
        ("unstable -Z", ["-Zunstable-options"]),
        ("-Z config", ["-Z", "config-include"]),
    )

    def remote_cargo_refusal(self) -> str:
        import yaml

        doc = yaml.safe_load((TOP / ".github/workflows/remote-cargo.yml").read_text())
        for job in doc["jobs"].values():
            for step in job.get("steps", []):
                run = step.get("run", "")
                if "cargo --config and -Z overrides are not accepted" in run:
                    return run.split('echo "rustc wrapper', 1)[0]
        self.fail("remote-cargo.yml has no step refusing cargo --config")

    def run_remote_cargo(self, args: str) -> subprocess.CompletedProcess:
        env = {"PATH": os.environ["PATH"], "CARGO_ARGS": args, "CARGO_PREBUILD": "", "CARGO_PREBUILD_STATIC": ""}
        return subprocess.run(["bash", "-c", self.remote_cargo_refusal()], env=env, capture_output=True, text=True)

    def test_remote_cargo_refuses_each_plant(self):
        for label, words in self.PLANTS:
            with self.subTest(label):
                result = self.run_remote_cargo(" ".join(words))
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("not accepted on CI runners", result.stdout)

    def test_remote_cargo_passes_ordinary_args(self):
        result = self.run_remote_cargo("-p ryeos-engine --lib --all-features")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_gate_refuses_each_plant(self):
        for label, words in self.PLANTS:
            with self.subTest(label):
                result = subprocess.run(["bash", str(TOP / "scripts/gate.sh"), *words], capture_output=True, text=True, cwd=TOP)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("not accepted on CI runners", result.stderr)


class SkipLiveBundlesNeverInCI(unittest.TestCase):
    """The bundle-less unit-run skip is for local containers, never CI."""

    def tracked(self) -> list[str]:
        out = subprocess.run(
            ["git", "-C", str(TOP), "ls-files", "-z"], check=True, capture_output=True
        ).stdout.decode()
        return [name for name in out.split("\0") if name]

    def test_only_the_allowlisted_tracked_files_name_the_skip_variable(self):
        self.assertEqual(skip_env_problems(TOP, self.tracked(), SKIP_ENV_ALLOWED), [])

    def test_no_cargo_env_table_and_no_ci_override_is_tracked(self):
        self.assertEqual(env_path_problems(TOP, self.tracked(), CI_OVERRIDE_ALLOWED), [])

    def plant(self, files: dict[str, str]):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for name, text in files.items():
            write(Path(tmp.name), name, text)
        names = list(files)
        return skip_env_problems(Path(tmp.name), names, {}), env_path_problems(Path(tmp.name), names, {})

    def test_planted_controls_are_each_refused(self):
        v = SKIP_LIVE_BUNDLES_ENV
        plants = {
            ".github/workflows/ci.yml": f"jobs:\n  t:\n    env:\n      {v}: \"1\"\n",
            ".github/workflows/x.yml": f"steps:\n  - uses: a/b@v1\n    with:\n      {v}: \"1\"\n",
            ".cargo/config.toml": f"[env]\n{v} = \"1\"\n",
            "Dockerfile": f"FROM scratch\nENV {v}=1\n",
            "tests/development/run.py": f"import os\nos.environ[\"{v}\"] = \"1\"\n",
            "crates/x/build.rs": f"fn main() {{ println!(\"cargo:rustc-env={v}=1\"); }}\n",
        }
        for name, text in plants.items():
            with self.subTest(name):
                skip, _ = self.plant({name: text})
                self.assertEqual(len(skip), 1)

    def test_planted_env_path_controls_are_each_refused(self):
        plants = {
            "sub/.cargo/config.toml": "[env]\n\"RYEOS_TEST_SKIP_\\u004cIVE_BUNDLES\" = \"1\"\n",
            "dotted/.cargo/config.toml": "env.\"RYEOS_TEST_SKIP_\\u004cIVE_BUNDLES\" = \"1\"\n",
            "inline/.cargo/config": "env = { \"RYEOS_TEST_SKIP_\\u004cIVE_BUNDLES\" = \"1\" }\n",
            "broken/.cargo/config.toml": "env = [unclosed\n",
            "dotted/ci.toml": "env.CI = { value = \"\", force = true }\n",
            "tests/x.sh": "cargo test --config 'env.CI={value=\"\",force=true}'\n",
            ".github/workflows/y.yml": "env: { GITHUB_ACTIONS: \"\" }\n",
            ".github/workflows/z.yml": "jobs:\n  t:\n    env:\n      CI: \"\"\n",
            "other/cfg.toml": "[env]\nCI = { value = \"\", force = true }\n",
        }
        for name, text in plants.items():
            with self.subTest(name):
                _, env = self.plant({name: text})
                self.assertTrue(env, name)

    def test_an_extra_mention_or_a_missing_one_breaks_the_pin(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        v = SKIP_LIVE_BUNDLES_ENV
        write(Path(tmp.name), "w.yml", f"# {v}\nenv:\n  {v}: 1\n")
        allowed = {"w.yml": ("claimed", 1)}
        problems = skip_env_problems(Path(tmp.name), ["w.yml"], allowed)
        self.assertTrue(any("found 2" in p for p in problems), problems)
        write(Path(tmp.name), "w.yml", "nothing\n")
        problems = skip_env_problems(Path(tmp.name), ["w.yml"], allowed)
        self.assertTrue(any("found 0" in p for p in problems), problems)


class MergeGateJob(unittest.TestCase):
    """ci.yml's `Merge gate` job aggregates every other job, so a job added later cannot leave the gate."""

    CI = TOP / ".github/workflows/ci.yml"

    # Jobs that only cancel the run after a red policy job. They are not in the gate's needs on purpose:
    # the gate already fails on the red job they react to, and a cancelled stopper must not add a second
    # reason. `ci_permissions_check.py` holds what they may do.
    STOPPERS = {"stop-after-static-policy", "stop-after-rust-policy"}

    @classmethod
    def job_ids(cls, text: str) -> list[str]:
        return [j for j in re.findall(r"^  ([a-z0-9_-]+):\n", text[text.index("\njobs:"):], re.M) if j not in cls.STOPPERS]

    @staticmethod
    def gate_needs(text: str) -> set[str]:
        block = text[text.index("\n  merge-gate:\n"):]
        match = re.search(r"^    needs: \[([^\]]*)\]", block, re.M)
        return {n.strip() for n in match.group(1).split(",")} if match else set()

    def test_every_job_is_in_the_gates_needs(self):
        text = self.CI.read_text()
        missing = [j for j in self.job_ids(text) if j != "merge-gate" and j not in self.gate_needs(text)]
        self.assertEqual(missing, [], f"jobs missing from the Merge gate job's needs: {missing}")

    def test_a_job_added_without_the_gate_is_refused(self):
        text = self.CI.read_text()
        text = text.replace("\n  merge-gate:\n", "\n  planted-job:\n    runs-on: ubuntu-latest\n\n  merge-gate:\n", 1)
        missing = [j for j in self.job_ids(text) if j != "merge-gate" and j not in self.gate_needs(text)]
        self.assertEqual(missing, ["planted-job"])

    def test_the_aggregators_do_not_outlive_a_cancel(self):
        """A cancelled run must not wait for a runner to start an aggregating job (a cancelled queued gate
        stayed `queued` for 45 minutes behind `always()`); a failure still runs them."""
        text = self.CI.read_text()
        for job in ("merge-gate", "test", "crash-qualification", "process-scope-e2e"):
            block = text[text.index(f"\n  {job}:\n"):]
            condition = re.search(r"^    if: (.*)$", block, re.M).group(1)
            self.assertTrue(condition.startswith("${{ !cancelled() &&"), f"{job}: {condition[:60]}")
            self.assertNotIn("always()", condition, job)

    def test_a_skipped_merge_gate_is_never_read_as_passed(self):
        """merge-one.sh land and promote need the run's conclusion `success`; a cancelled run (the only
        way the Merge gate job is skipped under its `if`) concludes `cancelled`. The job's own `if` can
        skip it for no other reason than not being a merge_gates dispatch or a reuse skip."""
        text = self.CI.read_text()
        block = text[text.index("\n  merge-gate:\n"):]
        condition = re.search(r"^    if: (.*)$", block, re.M).group(1)
        self.assertEqual(
            condition,
            "${{ !cancelled() && needs.reuse.outputs.skip != 'true' && github.event_name == 'workflow_dispatch' && inputs.merge_gates }}",
        )

    def test_the_gate_fails_on_failed_cancelled_or_unrun_required_jobs(self):
        text = self.CI.read_text()
        block = text[text.index("\n  merge-gate:\n"):]
        self.assertIn('.result != "failure" and .result != "cancelled"', block)
        self.assertIn('.[$j].result == "success"', block)
        self.assertIn("inputs.merge_gates", block)
        self.assertIn("name: Merge gate", block)


if __name__ == "__main__":
    unittest.main()
