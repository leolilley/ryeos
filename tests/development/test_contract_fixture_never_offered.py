#!/usr/bin/env python3
"""A contract fixture provider is never offered to people, and every file that names it says what it is.

Acceptance 4 of row E-2a (ruling 1.184). The fixture ids are read from the tree, not listed: every provider record
(`.../model-providers/<id>.yaml`) whose first comment starts `# Contract fixture only:` is a fixture and its file stem is
its provider id. Two checks follow.

1. No shipped content names a fixture id. Shipped content is every tracked file under `bundles/` except
   `bundles/local-inference/` (the fixture's own home) and test files, so demo content added later is covered without
   an edit here.
2. Every other tracked text file that names a fixture id carries the ruling's sentence, so a doc or a test that names
   the fixture says what it is. The fixture's own provider records carry their own marker and are exempt.

The routes this row's tests plant at run time (`test_support::local_worker_route`) are not files in the tree; a unit
test in that module checks the shipped profiles and command items against its own provider id constants.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOP = Path(__file__).resolve().parents[2]
MARKER = "# Contract fixture only:"
# The wording of ruling 1.184 (08-execution-and-inference.md); a file that names the fixture carries it.
SENTENCE = "contract fixture (Qwen3-0.6B on CPU): proves the local-inference route contract; not a usable model"
HOME = "bundles/local-inference/"


def tracked(root: Path) -> list[str]:
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout
    return sorted(p for p in out.decode().split("\0") if p)


def read(root: Path, rel: str) -> str | None:
    try:
        return (root / rel).read_text()
    except (OSError, UnicodeDecodeError):
        return None


def fixture_ids(root: Path, files: list[str]) -> dict[str, str]:
    """{provider id: record path} for every provider record whose leading comments carry the marker."""
    found = {}
    for rel in files:
        parts = rel.split("/")
        if len(parts) < 2 or parts[-2] != "model-providers" or not rel.endswith(".yaml"):
            continue
        text = read(root, rel)
        if text is None:
            continue
        leading = []
        for line in text.splitlines():
            if line.startswith("#"):
                leading.append(line)
            elif line.strip():
                break
        if any(line.startswith(MARKER) for line in leading):
            found[Path(rel).stem] = rel
    return found


def is_test_file(rel: str) -> bool:
    name = Path(rel).name
    return "tests" in rel.split("/") or name.startswith("test_") or name.endswith(("_test.py", "_tests.py", "_tests.rs"))


def problems(root: Path) -> list[str]:
    files = tracked(root)
    ids = fixture_ids(root, files)
    if not ids:
        return ["no provider record carries the contract-fixture marker, so nothing is checked"]
    records = set(ids.values())
    out = []
    for rel in files:
        if rel in records:
            continue
        text = read(root, rel)
        if text is None:
            continue
        named = sorted(i for i in ids if i in text)
        if not named:
            continue
        shipped = rel.startswith("bundles/") and not rel.startswith(HOME) and not is_test_file(rel)
        if shipped:
            out.append(f"{rel} names the contract fixture {named[0]} but is shipped content")
        elif SENTENCE not in text:
            out.append(f"{rel} names the contract fixture {named[0]} without the sentence: {SENTENCE}")
    return out


class ContractFixtureNeverOffered(unittest.TestCase):
    def test_the_tree_offers_no_fixture_and_every_naming_file_says_what_it_is(self):
        self.assertEqual(problems(TOP), [])

    def make(self, files: dict[str, str]) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
        for rel, text in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
        return root

    RECORD = "bundles/local-inference/.ryeos/config/ryeos-runtime/model-providers/tiny-fixture.yaml"
    FIXTURE = {RECORD: f"# ryeos:signed:x\n{MARKER} a route.\ncategory: x\n"}

    def test_a_profile_or_command_item_naming_the_fixture_fails(self):
        for rel in ("bundles/.ryeos/node/init/profiles/standard.yaml", "bundles/core/.ryeos/node/commands/init.yaml",
                    "bundles/ryeos-public/demo/start.md"):
            root = self.make({**self.FIXTURE, rel: f"default_model: tiny-fixture\n# {SENTENCE}\n"})
            found = problems(root)
            self.assertEqual(len(found), 1, rel)
            self.assertIn("shipped content", found[0])

    def test_a_doc_or_test_naming_the_fixture_needs_the_sentence(self):
        root = self.make({**self.FIXTURE, "docs/note.md": "run tiny-fixture\n", "crates/x/tests/t.rs": f"// {SENTENCE}\nfn t() {{ \"tiny-fixture\"; }}\n"})
        found = problems(root)
        self.assertEqual(len(found), 1)
        self.assertIn("docs/note.md", found[0])
        self.assertIn("without the sentence", found[0])

    def test_a_record_without_the_marker_is_not_a_fixture(self):
        root = self.make({**self.FIXTURE, "bundles/directive/.ryeos/config/ryeos-runtime/model-providers/real.yaml": "category: x\n",
                          "bundles/core/.ryeos/node/commands/init.yaml": "model: real\n"})
        self.assertEqual(problems(root), [])

    def test_a_tree_with_no_fixture_marker_fails_rather_than_passing_empty(self):
        root = self.make({"bundles/core/x.yaml": "a: 1\n"})
        self.assertEqual(len(problems(root)), 1)


if __name__ == "__main__":
    sys.exit(unittest.main())
