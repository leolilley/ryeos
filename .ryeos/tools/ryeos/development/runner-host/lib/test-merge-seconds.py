#!/usr/bin/env python3
# ryeos:signed:2026-12-12T01:15:11Z:7d8d86f4809f8920cb5987befb7776ec996d463088fa52c76f9dbaaca08ac9de:A3d+giUIYRqRkEuXL08P20K8V+hJmWpG3InZxbBhJyTML6xaMVe/1JDxtVRHSo5A2BfWIn6fV+3Fpky+WSAJBQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
"""Unit tests for merge-seconds.py (stdlib only; run in static policy)."""
from __future__ import annotations

import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("merge_seconds", HERE / "merge-seconds.py")
ms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ms)


def body(**entries: str) -> str:
    return "# ryeos:signed:x:y\n# Measured seconds.\nseconds:\n" + "".join(f"  {k}: {v}\n" for k, v in entries.items())


class MergeEntries(unittest.TestCase):
    def merged(self, base, ours, theirs):
        _, entries, _ = ms.parse(ms.merge_texts(body(**base), body(**ours), body(**theirs)))
        return entries

    def test_each_side_adds_a_binary_and_both_change_a_shared_one(self):
        out = self.merged({"a": "1.0"}, {"a": "3.0", "b": "2.0"}, {"a": "2.5", "c": "4.0"})
        self.assertEqual(out, {"a": "3.0", "b": "2.0", "c": "4.0"})

    def test_one_side_changing_a_value_wins_even_when_lower(self):
        self.assertEqual(self.merged({"a": "5.0"}, {"a": "2.0"}, {"a": "5.0"}), {"a": "2.0"})
        self.assertEqual(self.merged({"a": "5.0"}, {"a": "5.0"}, {"a": "2.0"}), {"a": "2.0"})

    def test_a_binary_removed_by_either_side_is_dropped_even_if_the_other_remeasured_it(self):
        self.assertEqual(self.merged({"a": "1.0", "b": "1.0"}, {"b": "1.0"}, {"a": "9.0", "b": "1.0"}), {"b": "1.0"})
        self.assertEqual(self.merged({"a": "1.0", "b": "1.0"}, {"a": "9.0", "b": "1.0"}, {"b": "1.0"}), {"b": "1.0"})

    def test_comments_come_from_the_side_merged_into_and_the_signature_line_is_gone(self):
        out = ms.merge_texts(body(a="1"), body(a="1"), "# ryeos:signed:z\n# Theirs.\nseconds:\n  a: 1\n")
        self.assertEqual(out, "# Theirs.\nseconds:\n  a: 1\n")

    def test_the_source_note_follows_the_side_that_changed_it(self):
        def with_source(text, note):
            return text + f"source: {note}\n"
        merged = ms.merge_texts(with_source(body(a="1"), "old"), with_source(body(a="1"), "mine"), with_source(body(a="1"), "old"))
        self.assertTrue(merged.endswith("source: mine\n"))
        both = ms.merge_texts(with_source(body(a="1"), "old"), with_source(body(a="1"), "mine"), with_source(body(a="1"), "theirs"))
        self.assertTrue(both.endswith("source: theirs\n"))

    def test_conflict_markers_and_junk_are_refused(self):
        with self.assertRaises(ValueError):
            ms.parse("<<<<<<< x\nseconds:\n")
        with self.assertRaises(ValueError):
            ms.parse("seconds:\n  a: notanumber\n")


class Resolve(unittest.TestCase):
    def run_git(self, root, *args):
        return subprocess.run(["git", "-C", root, *args], check=True, capture_output=True, text=True,
                              env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@e"})

    def repo(self, other_conflict: bool):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        self.run_git(root, "init", "-q", "-b", "main")
        path = Path(root) / ms.SECONDS_FILE
        path.parent.mkdir(parents=True)
        path.write_text(body(a="1.0"))
        (Path(root) / "other.txt").write_text("base\n")
        self.run_git(root, "add", "-A")
        self.run_git(root, "commit", "-qm", "base")
        self.run_git(root, "checkout", "-qb", "side")
        path.write_text(body(a="2.0", b="1.0"))
        if other_conflict:
            (Path(root) / "other.txt").write_text("side\n")
        self.run_git(root, "commit", "-qam", "side")
        self.run_git(root, "checkout", "-q", "main")
        path.write_text(body(a="3.0", c="1.0"))
        if other_conflict:
            (Path(root) / "other.txt").write_text("main\n")
        self.run_git(root, "commit", "-qam", "main")
        merge = subprocess.run(["git", "-C", root, "merge", "side"], capture_output=True, text=True)
        self.assertNotEqual(merge.returncode, 0)
        return root, path

    def test_a_conflict_in_this_file_alone_is_resolved_and_staged(self):
        root, path = self.repo(False)
        cwd = os.getcwd()
        os.chdir(root)
        try:
            self.assertEqual(ms.resolve(), 0)
        finally:
            os.chdir(cwd)
        _, entries, _ = ms.parse(path.read_text())
        self.assertEqual(entries, {"a": "3.0", "b": "1.0", "c": "1.0"})
        self.assertEqual(self.run_git(root, "ls-files", "-u").stdout, "")

    def test_any_other_conflict_still_refuses_and_changes_nothing(self):
        root, path = self.repo(True)
        before = path.read_text()
        cwd = os.getcwd()
        os.chdir(root)
        try:
            self.assertEqual(ms.resolve(), 1)
        finally:
            os.chdir(cwd)
        self.assertEqual(path.read_text(), before)


if __name__ == "__main__":
    unittest.main()
