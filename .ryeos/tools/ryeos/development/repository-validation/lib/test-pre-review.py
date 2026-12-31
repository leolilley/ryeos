#!/usr/bin/env python3
# ryeos:signed:2026-12-28T06:17:48Z:08c7a38daa3b7e1a0a7612dbecb2ac5b7a774f26157a45d061fa759b99996493:ed25519.ofmwOU/tAtFaLHlLD+Psq0YsDV+mDd/yiEMJoq2ZGfVg3WZA4PR7nC4AK0IvXZE1qexuLlbaK5JvT9icm6OiBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
"""Unit tests of pre-review.py's parsing and selection (no git, no network)."""
import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("pre_review", HERE / "pre-review.py")
pr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pr)
DATA = pr.load_data()
RX = pr.citation_regex(DATA)
SHA = "0123456789abcdef0123456789abcdef01234567"


class Refusals(unittest.TestCase):
    def test_tip_not_the_named_sha_is_refused(self):
        why = pr.refusal("work/x", SHA[:9], "fedcba9876543210fedcba9876543210fedcba98", True)
        self.assertIn("push first", why)

    def test_sha_without_next_is_refused(self):
        why = pr.refusal("work/x", SHA[:9], SHA, False)
        self.assertIn("merge origin/next", why)

    def test_not_a_sha_is_refused(self):
        self.assertIn("not a commit sha", pr.refusal("work/x", "HEAD", SHA, True))

    def test_exact_tip_with_next_runs(self):
        self.assertIsNone(pr.refusal("work/x", SHA[:9], SHA, True))


class Citations(unittest.TestCase):
    def scan(self, path, *lines):
        return pr.scan_added(path, list(lines), DATA, RX)

    def test_a_row_id_in_a_rust_comment_is_found(self):
        self.assertTrue(self.scan("crates/a/src/lib.rs", "let x = 1; // see X-78 for why"))

    def test_a_row_id_in_rust_code_is_not_a_comment(self):
        self.assertFalse(self.scan("crates/a/src/lib.rs", 'let name = "X-78";'))

    def test_decision_ruling_and_tmp_paths_in_comments(self):
        self.assertTrue(self.scan("a.py", "x = 1  # per decision 73"))
        self.assertTrue(self.scan("a.sh", "# ruling 1.155 says so"))
        self.assertTrue(self.scan("a.toml", "# design in .tmp/foo/design.md"))
        self.assertTrue(self.scan("crates/a/src/lib.rs", "/* IH-14 member profile */"))

    def test_docs_and_bundle_markdown_are_scanned_whole(self):
        self.assertTrue(self.scan("docs/guide.md", "This closes W-48."))
        self.assertTrue(self.scan("bundles/core/.ryeos/knowledge/x.md", "See R-5."))
        self.assertFalse(self.scan("README.md", "See R-5."))

    def test_words_that_are_not_row_ids_pass(self):
        self.assertFalse(self.scan("a.py", "# sha256 over UTF-8, P-256 keys, ed25519"))
        self.assertFalse(self.scan("crates/a/src/lib.rs", "// X-Request-Id header"))

    def test_plan_folder_and_exempt_files_are_skipped(self):
        self.assertFalse(self.scan(".tmp/notes.py", "# X-1"))
        self.assertFalse(self.scan(DATA["exempt"][0], "# X-1"))

    def test_unscanned_suffix_is_skipped(self):
        self.assertFalse(self.scan("crates/a/data.json", '"X-1"'))


class Diffs(unittest.TestCase):
    def test_added_lines_per_file(self):
        diff = "\n".join([
            "diff --git a/a.rs b/a.rs", "--- a/a.rs", "+++ b/a.rs", "@@ -1 +1,2 @@", "-old", "+new // X-9", "+more",
            "diff --git a/gone.rs b/gone.rs", "--- a/gone.rs", "+++ /dev/null", "@@ -1 +0,0 @@", "-x",
        ])
        self.assertEqual(pr.parse_added(diff), {"a.rs": ["new // X-9", "more"]})


class SignedHashes(unittest.TestCase):
    def signed(self, body: str, shebang: bool = False) -> bytes:
        digest = hashlib.sha256(((("#!/bin/sh\n") if shebang else "") + body).encode()).hexdigest()
        head = f"# ryeos:signed:2026-01-01T00:00:00Z:{digest}:sig:fp\n"
        return ((("#!/bin/sh\n") if shebang else "") + head + body).encode()

    def test_fresh_file_passes_and_an_edit_is_stale(self):
        good = self.signed("a: 1\n")
        self.assertIsNone(pr.signed_hash_fault(good))
        self.assertIsNotNone(pr.signed_hash_fault(good + b"b: 2\n"))

    def test_header_under_a_shebang(self):
        good = self.signed("echo hi\n", shebang=True)
        self.assertIsNone(pr.signed_hash_fault(good))
        self.assertIsNotNone(pr.signed_hash_fault(good.replace(b"hi", b"ho")))

    def test_unsigned_file_passes(self):
        self.assertIsNone(pr.signed_hash_fault(b"plain\n"))


class Selection(unittest.TestCase):
    def make(self, root, crate, name, tests):
        (root / "crates" / crate / "tests").mkdir(parents=True, exist_ok=True)
        (root / "crates" / crate / "Cargo.toml").write_text(f'[package]\nname = "{name}"\n\n[dependencies]\nname = "no"\n')
        for t in tests:
            (root / "crates" / crate / "tests" / f"{t}.rs").write_text("")

    def data_with(self, root, extras=()):
        data = dict(DATA)
        data["guard_extras"] = list(extras)
        return data

    def test_guards_by_path_named_extras_and_reported_exclusions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make(root, "a", "pkg-a", ["x_guard", "loop_guards_e2e", "other", "new_guard_e2e"])
            self.make(root, "b", "pkg-b", ["z_guards", "disclosure_inventory"])
            guards, excluded = pr.guard_binaries(root, self.data_with(root, ["crates/b/tests/disclosure_inventory.rs"]))
            self.assertEqual(sorted(guards), [("pkg-a", "x_guard"), ("pkg-b", "disclosure_inventory"), ("pkg-b", "z_guards")])
            self.assertTrue(any(e.startswith("excluded guard loop_guards_e2e: runs in the merge gate") for e in excluded))
            self.assertTrue(any(e.startswith("excluded guard new_guard_e2e: runs in") for e in excluded), "a new *guard*_e2e is reported, not silently skipped")
            self.assertEqual(pr.guard_args([("pkg-a", "x_guard"), ("pkg-b", "y")]), "-p pkg-a -p pkg-b --test x_guard --test y")
            self.assertEqual(
                pr.guard_args([("pkg-a", "x_guard"), ("pkg-b", "y")], {"pkg-b": "f1,f2", "pkg-c": "f3"}),
                "-p pkg-a -p pkg-b --test x_guard --test y --features pkg-b/f1,pkg-b/f2",
            )

    def test_a_guards_family_is_one_binary_named_after_its_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make(root, "a", "pkg-a", ["x_guard"])
            family = root / "crates" / "a" / "tests" / "guards"
            family.mkdir()
            (family / "main.rs").write_text("mod y_guard;\n")
            (family / "y_guard.rs").write_text("")
            other = root / "crates" / "a" / "tests" / "seat"
            other.mkdir()
            (other / "main.rs").write_text("")
            guards, _ = pr.guard_binaries(root, self.data_with(root))
            self.assertEqual(sorted(guards), [("pkg-a", "guards"), ("pkg-a", "x_guard")])

    def test_a_missing_named_extra_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make(root, "a", "pkg-a", ["x_guard"])
            with self.assertRaisesRegex(RuntimeError, "does not exist"):
                pr.guard_binaries(root, self.data_with(root, ["crates/a/tests/gone.rs"]))

    def test_the_real_workspace_has_guards_and_the_disclosure_inventory(self):
        root = HERE.parents[5]
        if (root / "crates").is_dir():
            guards, excluded = pr.guard_binaries(root, DATA)
            self.assertGreater(len(guards), 5)
            self.assertIn(("ryeos-api", "guards"), guards)
            # loop_guards_e2e is a module of the directive_context family binary,
            # so it is neither a guard binary nor an exclusion.
            self.assertFalse(any(b == "loop_guards_e2e" for _, b in guards))
            self.assertFalse(any("loop_guards_e2e" in e for e in excluded))

    def test_the_daemon_guard_features_match_ci(self):
        # Every job in ci.yml that sets E2E_FEATURES (the features daemon tests are
        # built with) must match the guards' features; a missing ci.yml fails.
        import yaml as _yaml
        workflow = HERE.parents[5] / ".github/workflows/ci.yml"
        self.assertTrue(workflow.is_file(), f"{workflow} is missing")
        jobs = _yaml.safe_load(workflow.read_text())["jobs"]
        copies = {name: job["env"]["E2E_FEATURES"] for name, job in jobs.items() if "E2E_FEATURES" in (job.get("env") or {})}
        self.assertGreaterEqual(len(copies), 2, copies)
        for name, value in copies.items():
            self.assertEqual(DATA["guard_features"]["ryeosd"], value, name)

    def test_bundle_items_and_their_keys(self):
        paths = ["crates/a/src/lib.rs", "bundles/core/.ryeos/kinds/tool.yaml", ".ryeos/config/x.yaml", "docs/a.md"]
        self.assertEqual(pr.bundle_items(paths), ["bundles/core/.ryeos/kinds/tool.yaml", ".ryeos/config/x.yaml"])
        self.assertEqual(pr.item_key("bundles/core/.ryeos/kinds/tool.yaml"), "kinds/tool")
        self.assertIsNone(pr.item_key("bundles/core/README.md"))

    def test_throwaway_ref_is_its_own_branch(self):
        self.assertEqual(pr.throwaway_ref("work/x78-bundle-bin-cache"), "work/pre-review-x78-bundle-bin-cache")
        self.assertNotEqual(pr.throwaway_ref("work/a"), "work/a")


if __name__ == "__main__":
    unittest.main()
