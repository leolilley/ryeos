#!/usr/bin/env python3
# ryeos:signed:2026-12-01T03:39:37Z:4938922fb8cf5ec6047106e412c42428136777d81e6513cd57e9879dd45bff82:i95z3dzw+vVAlciIS9Y+EYI86yVsqurMvDdCMIZ+0pv7Q4+fG3c9uRbHtUP5fNiE2UfjNuASvZJYAJxAHAbXAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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
    def test_guards_are_found_by_path_and_e2e_is_left_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for crate, name, tests in (("a", "pkg-a", ["x_guard", "loop_guards_e2e", "other"]), ("b", "pkg-b", ["member_class_guards"])):
                (root / "crates" / crate / "tests").mkdir(parents=True)
                (root / "crates" / crate / "Cargo.toml").write_text(f'[package]\nname = "{name}"\n\n[dependencies]\nname = "no"\n')
                for t in tests:
                    (root / "crates" / crate / "tests" / f"{t}.rs").write_text("")
            guards = pr.guard_binaries(root, DATA)
            self.assertEqual(guards, [("pkg-a", "x_guard"), ("pkg-b", "member_class_guards")])
            self.assertEqual(pr.guard_args(guards), "-p pkg-a -p pkg-b --test x_guard --test member_class_guards")

    def test_the_real_workspace_has_guards(self):
        root = HERE.parents[5]
        if (root / "crates").is_dir():
            self.assertGreater(len(pr.guard_binaries(root, DATA)), 5)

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
