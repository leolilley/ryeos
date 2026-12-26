#!/usr/bin/env python3
# ryeos:signed:2026-12-26T10:17:13Z:b52c1c8e9155b6bbfee695b47badcebdf3f0d53af08a599e3c10862126760162:ed25519.VsT8PfEM8F5a6thgKpb+P33z+9D7pG7g4q4++kvgeNxn7VFhBG0OaKoJ7I32O265hbNKr01BcC+7MAA8uYS+Dw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
"""Unit tests for shard_plan.py (stdlib only; run in static policy)."""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("shard_plan", HERE / "shard_plan.py")
sp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sp)


class PlaceTests(unittest.TestCase):
    def test_heaviest_first_onto_the_least_loaded_ties_to_the_lower(self):
        placed = sp.place({"a": 5, "b": 4, "c": 3, "d": 3}, 2)
        self.assertEqual(placed, [["a", "d"], ["b", "c"]])

    def test_every_unit_is_placed_once(self):
        weight = {f"u{i}": float(i % 7 + 1) for i in range(50)}
        flat = [u for shard in sp.place(weight, 8) for u in shard]
        self.assertEqual(sorted(flat), sorted(weight))

    def test_an_unknown_unit_takes_the_median_and_is_named(self):
        weight, missing = sp.weigh(["a", "b", "new"], {"a": 1.0, "b": 9.0, "old": 5.0})
        self.assertEqual(weight["new"], 5.0)
        self.assertEqual(missing, ["new"])

    def test_an_empty_table_is_refused(self):
        with self.assertRaises(sp.Fault):
            sp.weigh(["a"], {})


class CutTests(unittest.TestCase):
    def _cases(self):
        names = [f"init::tests::t{i}" for i in range(6)] + [f"init::g::t{i}" for i in range(3)]
        names += [f"off::t{i}" for i in range(4)] + ["solo"]
        seconds = {n: 10.0 for n in names if n.startswith("init::tests")}
        seconds |= {n: 5.0 for n in names if n.startswith("init::g")}
        seconds |= {n: 2.0 for n in names if n.startswith("off")}
        seconds["solo"] = 1.0
        return names, seconds

    def test_each_test_is_in_exactly_one_part(self):
        names, seconds = self._cases()
        for parts in (1, 2, 3, 5):
            cut, _ = sp.cut_parts(names, seconds, parts)
            self.assertEqual(len(cut), parts)
            for name in names:
                self.assertEqual(sum(sp.part_selects(p, name) for p in cut), 1, (parts, name))

    def test_parts_are_near_equal(self):
        names, seconds = self._cases()
        cut, _ = sp.cut_parts(names, seconds, 2)
        loads = [sum(seconds[n] for n in names if sp.part_selects(p, n)) for p in cut]
        self.assertLessEqual(abs(loads[0] - loads[1]), 10.0)

    def test_a_heavy_module_is_opened_into_its_children(self):
        names, seconds = self._cases()
        cut, _ = sp.cut_parts(names, seconds, 3)
        kinds = {kind for part in cut for kind, _ in part}
        self.assertIn("module", kinds)
        # `init` alone is heavier than a third of the binary, so no part names it whole.
        self.assertNotIn(("module", "init"), [u for part in cut for u in part])

    def test_a_test_the_table_lacks_lands_in_exactly_one_part_and_is_named(self):
        names, seconds = self._cases()
        names = names + ["init::tests::brand_new", "fresh_module::case"]
        cut, missing = sp.cut_parts(names, seconds, 3)
        self.assertEqual(missing, ["fresh_module::case", "init::tests::brand_new"])
        for name in ("init::tests::brand_new", "fresh_module::case"):
            self.assertEqual(sum(sp.part_selects(p, name) for p in cut), 1)

    def test_a_module_and_a_test_of_the_same_name_still_land_once(self):
        names = ["a", "a::b", "a::c"]
        cut, _ = sp.cut_parts(names, {"a": 1.0, "a::b": 1.0, "a::c": 1.0}, 2)
        for name in names:
            self.assertEqual(sum(sp.part_selects(p, name) for p in cut), 1, name)

    def test_the_filter_names_modules_by_prefix_and_tests_exactly(self):
        text = sp.part_filter([("module", "init::g"), ("test", "solo")])
        self.assertEqual(text, "test(/^(init::g)::/) | test(=solo)")
        self.assertEqual(sp.part_filter([]), "none()")

    def test_a_name_a_filterset_cannot_carry_is_refused(self):
        with self.assertRaises(sp.Fault):
            sp.cut_parts(["a) | all("], {"a) | all(": 1.0}, 2)

    def test_a_binary_with_no_table_entry_is_refused(self):
        with self.assertRaises(sp.Fault):
            sp.cut_parts(["a::b"], {"other": 1.0}, 2)


if __name__ == "__main__":
    unittest.main()
