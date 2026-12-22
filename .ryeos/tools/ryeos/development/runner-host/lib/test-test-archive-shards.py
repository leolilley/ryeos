#!/usr/bin/env python3
# ryeos:signed:2026-12-21T09:52:12Z:752fa26d3540b8081afc4fbd2e1e61d62a1fadf1e99dc6d89f9debe86b83781e:ed25519.l5plufrDBMxdBrzkXg36jnQ41Oq49B05l4UDi2AZufdK44rP2mGuL4SBuKFw1eVDigJixmsaGct8ooG536eWBQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
"""Unit tests for test-archive-shards.py (stdlib and PyYAML; run in static policy)."""
from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("shards", HERE / "test-archive-shards.py")
shards = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shards)


def listing(ids, paths=None):
    paths = paths or {}
    return {"rust-binaries": {b: {"binary-id": b, "binary-path": paths.get(b)} for b in ids}}


def group_listing(matches):
    return {
        "rust-suites": {
            b: {"testcases": {"t": {"filter-match": {"status": "matches" if hit else "mismatch"}}}}
            for b, hit in matches.items()
        }
    }


class PlanTests(unittest.TestCase):
    def test_every_binary_runs_exactly_once(self):
        weights = {f"crate::t{i}": float(i + 1) for i in range(40)}
        assigned, _ = shards.plan(weights, {}, 8)
        flat = [b for group in assigned for b in group]
        self.assertEqual(sorted(flat), sorted(weights))
        self.assertEqual(len(flat), len(set(flat)))

    def test_balances_by_weight(self):
        weights = {f"b{i}": w for i, w in enumerate([10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 1, 1])}
        assigned, _ = shards.plan(weights, {}, 3)
        loads = sorted(sum(weights[b] for b in g) for g in assigned)
        self.assertLessEqual(loads[-1] - loads[0], 2)

    def test_group_stays_on_one_shard(self):
        weights = {f"ui::t{i}": 1.0 for i in range(10)} | {f"x{i}": 5.0 for i in range(10)}
        members = {f"ui::t{i}" for i in range(10)}
        assigned, where = shards.plan(weights, {"ui": members}, 4)
        holder = assigned[where["ui"] - 1]
        self.assertTrue(members <= set(holder))

    def test_overlapping_groups_share_a_shard(self):
        weights = {"a": 1.0, "b": 1.0, "c": 1.0, "d": 1.0}
        _, where = shards.plan(weights, {"g1": {"a", "b"}, "g2": {"b", "c"}}, 2)
        self.assertEqual(where["g1"], where["g2"])

    def test_empty_group_is_refused(self):
        with self.assertRaises(shards.Fault):
            shards.plan({"a": 1.0, "b": 1.0}, {"g": set()}, 2)

    def test_group_naming_an_unlisted_binary_is_refused(self):
        with self.assertRaises(shards.Fault):
            shards.plan({"a": 1.0, "b": 1.0}, {"g": {"zz"}}, 2)

    def test_one_shard_is_refused(self):
        with self.assertRaises(shards.Fault):
            shards.plan({"a": 1.0}, {}, 1)


class WritePlanTests(unittest.TestCase):
    def test_last_shard_is_the_complement(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            ids = ["a", "b", "c", "d", "e"]
            assigned, where = shards.plan({b: 1.0 for b in ids}, {}, 3)
            shards.write_plan(out, assigned, where, ids)
            last = (out / "shard-3.filterset").read_text().strip()
            self.assertTrue(last.startswith("not ("))
            for b in assigned[0] + assigned[1]:
                self.assertIn(f"binary_id(={b})", last)
            for b in assigned[2]:
                self.assertNotIn(f"binary_id(={b})", last)
            first = (out / "shard-1.filterset").read_text().strip()
            self.assertEqual(first, " | ".join(f"binary_id(={b})" for b in assigned[0]))

    def test_a_binary_named_twice_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(shards.Fault):
                shards.write_plan(Path(tmp), [["a"], ["a"], ["b"]], {}, ["a", "b"])

    def test_an_unsafe_binary_id_is_refused(self):
        with self.assertRaises(shards.Fault):
            shards.binary_filterset(["a) | all("])


class ListingTests(unittest.TestCase):
    def test_matching_binaries_reads_filter_match(self):
        found = shards.matching_binaries(group_listing({"a": True, "b": False}))
        self.assertEqual(found, {"a"})

    def test_weights_charge_size_and_default_to_mean(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / "big"
            big.write_bytes(b"\0" * (4 * 2**20))
            w = shards.weights({"m": None, "big": big, "new": None}, {"m": 10.0, "big": 20.0})
            self.assertAlmostEqual(w["big"], 20.0 + 4 * shards.SECONDS_PER_MIB)
            self.assertAlmostEqual(w["new"], 15.0)

    def test_listing_without_binaries_is_refused(self):
        with self.assertRaises(shards.Fault):
            shards.test_binaries({"rust-binaries": {}})


class SecondsTests(unittest.TestCase):
    def test_sums_per_binary_and_skips_slow_lines(self):
        text = "\n".join(
            [
                "2026-11-30T20:54:46Z         PASS [   1.500s] (   1/9) ryeosd::a_e2e one",
                "2026-11-30T20:54:46Z         SLOW [> 60.000s] (   2/9) ryeosd::a_e2e two",
                "2026-11-30T20:54:47Z         PASS [  60.500s] (   2/9) ryeosd::a_e2e two",
                "        \x1b[32mFAIL\x1b[0m [   2.000s] lillux x::y",
            ]
        )
        self.assertEqual(shards.parse_seconds([text]), {"ryeosd::a_e2e": 62.0, "lillux": 2.0})


class DataFileTests(unittest.TestCase):
    def test_shipped_groups_file_is_valid(self):
        groups = shards.load_groups()
        self.assertIn("ui-ignored", groups)
        self.assertEqual(groups["ui-ignored"]["run_ignored"], "only")

    def test_bad_run_ignored_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "g.json"
            path.write_text(json.dumps({"groups": {"x": {"filterset": "all()", "run_ignored": "sometimes"}}}))
            with self.assertRaises(shards.Fault):
                shards.load_groups(path)

    def test_shipped_seconds_file_parses(self):
        self.assertTrue(shards.load_seconds())


class Verify(unittest.TestCase):
    def test_a_missing_planned_binary_is_refused(self):
        faults = shards.verify_ids(["a", "b"], {"a"}, rest=False)
        self.assertEqual(faults, ["planned binary b is missing from the archive"])
        self.assertTrue(shards.verify_ids(["a", "b"], {"a", "c"}, rest=True))

    def test_an_extra_binary_passes_only_on_the_last_shard(self):
        self.assertEqual(shards.verify_ids(["a"], {"a", "x"}, rest=True), [])
        self.assertEqual(shards.verify_ids(["a"], {"a", "x"}, rest=False),
                         ["binary x is in the archive but not in this shard's plan"])

    def test_the_union_must_be_exactly_the_workspace(self):
        self.assertEqual(shards.union_faults({"a", "b", "c"}, {"s1": {"a"}, "s2": {"b", "c"}}), [])
        self.assertIn("binary c is in no shard archive", shards.union_faults({"a", "b", "c"}, {"s1": {"a"}, "s2": {"b"}}))
        self.assertIn("binary z is in a shard archive but not in the workspace listing",
                      shards.union_faults({"a"}, {"s1": {"a", "z"}}))
        self.assertTrue(any("in two shard archives" in f for f in shards.union_faults({"a"}, {"s1": {"a"}, "s2": {"a"}})))

    def test_the_listing_is_read_out_of_a_zstd_archive(self):
        import shutil
        import subprocess
        if not shutil.which("zstd"):
            self.skipTest("zstd not installed")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = root / "target" / "nextest"
            meta.mkdir(parents=True)
            listing = {"rust-binaries": {"p::t": {"binary-id": "p::t", "binary-path": "/x/t"}}}
            (meta / "binaries-metadata.json").write_text(json.dumps(listing))
            (root / "target" / "debug").mkdir()
            (root / "target" / "debug" / "t").write_bytes(b"\0" * 64)
            archive = root / "a.tar.zst"
            subprocess.run(["tar", "--zstd", "-cf", str(archive), "-C", str(root), "target"], check=True)
            self.assertEqual(shards.archive_ids(shards.archive_listing(archive)), {"p::t"})
            self.assertEqual(shards.archive_ids({"rust-binaries": {}}), set())
            empty = root / "e.tar.zst"
            subprocess.run(["tar", "--zstd", "-cf", str(empty), "-C", str(root), "target/debug"], check=True)
            with self.assertRaisesRegex(shards.Fault, "no binaries-metadata.json"):
                shards.archive_listing(empty)


class SelectedPlanTests(unittest.TestCase):
    IDS = ["a", "a::it1", "a::it2", "a::bin/tool", "b", "b::it", "c", "ui::x", "ui::y"]

    def test_selection_follows_each_narrowing_argument(self):
        pick = lambda entries: shards.selected_ids(self.IDS, entries)  # noqa: E731
        self.assertEqual(pick([{"package": "a", "args": ["--lib"]}]), {"a"})
        self.assertEqual(pick([{"package": "a", "args": ["--test", "it2"]}]), {"a::it2"})
        self.assertEqual(pick([{"package": "a", "args": ["--bins", "--no-tests=pass"]}]), {"a::bin/tool"})
        self.assertEqual(pick([{"package": "b"}]), {"b", "b::it"})
        self.assertEqual(pick([{"package": "b", "args": ["--features", "x"]}]), {"b", "b::it"})

    def test_selection_matches_the_classifiers_selected_keys(self):
        spec = importlib.util.spec_from_file_location(
            "classify", HERE.parent.parent / "repository-validation" / "lib" / "classify-merge-gate.py"
        )
        classify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(classify)
        for entry in (
            {"package": "a", "args": ["--lib"]},
            {"package": "a", "args": ["--test", "it1", "--test", "it2"]},
            {"package": "a", "args": ["--bins"]},
            {"package": "a", "args": ["--lib", "--odd"]},
            {"package": "b"},
        ):
            keys = classify.selected_keys(entry, self.IDS)
            expected = set(self.IDS) & ({k for k in keys} if keys is not None else {i for i in self.IDS if i.split("::")[0] == entry["package"]})
            self.assertEqual(shards.selected_ids(self.IDS, [entry]), expected, entry)

    def test_an_unselected_binary_is_in_no_shard(self):
        chosen = shards.selected_ids(self.IDS, [{"package": "a", "args": ["--lib"]}, {"package": "b"}])
        weights = {b: 1.0 for b in self.IDS if b in chosen}
        assigned, _ = shards.plan(weights, {}, 2, allow_empty=True)
        with tempfile.TemporaryDirectory() as tmp:
            shards.write_plan(Path(tmp), assigned, {}, sorted(chosen), selected=True)
            named = []
            for k in (1, 2):
                text = (Path(tmp) / f"shard-{k}.filterset").read_text()
                self.assertNotIn("not (", text)
                named += (Path(tmp) / f"shard-{k}.binaries").read_text().split()
        self.assertEqual(sorted(named), sorted(chosen))
        for left_out in set(self.IDS) - chosen:
            self.assertNotIn(left_out, named)

    def test_a_shard_the_selection_leaves_empty_has_an_empty_filterset(self):
        assigned, _ = shards.plan({"a": 1.0}, {}, 3, allow_empty=True)
        with tempfile.TemporaryDirectory() as tmp:
            shards.write_plan(Path(tmp), assigned, {}, ["a"], selected=True)
            texts = [(Path(tmp) / f"shard-{k}.filterset").read_text() for k in (1, 2, 3)]
        self.assertEqual(sorted(texts), ["", "", "binary_id(=a)\n"])

    def test_a_selection_of_nothing_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "sel.json"
            file.write_text(json.dumps([{"package": "gone"}]))
            with self.assertRaisesRegex(shards.Fault, "selects no test binary"):
                shards.selection(set(self.IDS), str(file))

    def test_a_group_with_no_selected_member_is_dropped_by_the_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ids = ["a", "ui::x"]
            (root / "bins.json").write_text(json.dumps(listing(ids)))
            (root / "sel.json").write_text(json.dumps([{"package": "a"}]))
            names = sorted(shards.load_groups())
            for name in names:
                (root / f"{name}.json").write_text(json.dumps(group_listing({"ui::x": True, "a": False})))
            argv = ["plan", "--binaries", str(root / "bins.json"), "--select", str(root / "sel.json"),
                    "--shards", "2", "--out-dir", str(root / "out")]
            for name in names:
                argv += ["--group-listing", f"{name}={root / (name + '.json')}"]
            self.assertEqual(shards.main(argv), 0)
            self.assertEqual(json.loads((root / "out" / "groups.json").read_text()), {})
            named = (root / "out" / "shard-1.binaries").read_text() + (root / "out" / "shard-2.binaries").read_text()
            self.assertEqual(named.split(), ["a"])


if __name__ == "__main__":
    unittest.main()
