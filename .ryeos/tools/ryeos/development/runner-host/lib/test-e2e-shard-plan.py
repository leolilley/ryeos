#!/usr/bin/env python3
# ryeos:signed:2026-12-26T14:36:30Z:53aa53a7070c05a9e13b467586aa84ae26a6c3f1f52aa9a3c65453584f9a5a05:ed25519.7cUGzD8E+BgcvQzWjfKmnvPD/6srhY+L1UH6p07HYZXp2IinwH9SqPztQVJaK+xiIEgGAQ3Xj9wYOeVWUsJCBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
"""Unit tests for e2e-shard-plan.py (stdlib and PyYAML; run in static policy)."""
from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("e2e_plan", HERE / "e2e-shard-plan.py")
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)


def listing(cases):
    """cases: {binary id: {test name: matches?}}"""
    return {
        "rust-suites": {
            binary: {"testcases": {t: {"filter-match": {"status": "matches" if hit else "mismatch"}} for t, hit in tests.items()}}
            for binary, tests in cases.items()
        }
    }


FAMILY = listing(
    {
        "ryeosd::a": {"big::one": True, "big::two": True, "mid::one": True, "small::x": True, "off::x": False},
        "ryeosd::b": {"bare_test": True, "other_bare": True, "m::y": True},
    }
)
SECONDS = {"ryeosd::a big": 100.0, "ryeosd::a mid": 60.0, "ryeosd::a small": 5.0, "ryeosd::b m": 40.0, "ryeosd::b bare_test": 30.0}


class UnitTests(unittest.TestCase):
    def test_a_unit_is_the_binary_and_the_first_path_segment(self):
        self.assertEqual(e2e.unit_of("ryeosd::a", "big::one::deep"), "ryeosd::a big")
        self.assertEqual(e2e.unit_of("ryeosd::b", "bare_test"), "ryeosd::b bare_test")

    def test_only_selected_tests_are_units(self):
        units = e2e.selected_tests(FAMILY)
        self.assertEqual(units["ryeosd::a big"], ["big::one", "big::two"])
        self.assertNotIn("ryeosd::a off", units)

    def test_an_empty_selection_is_refused(self):
        with self.assertRaises(e2e.Fault):
            e2e.selected_tests(listing({"ryeosd::a": {"t": False}}))


class PlanTests(unittest.TestCase):
    def test_every_selected_unit_is_on_exactly_one_shard(self):
        for shards in (1, 2, 3, 4, 7):
            units, placed, _, _ = e2e.plan_all(FAMILY, SECONDS, shards)
            flat = [u for shard in placed for u in shard]
            self.assertEqual(sorted(flat), sorted(units))
            self.assertEqual(len(flat), len(set(flat)))

    def test_every_selected_test_is_run_by_exactly_one_shard_filterset(self):
        units, placed, _, _ = e2e.plan_all(FAMILY, SECONDS, 3)
        seen = []
        for shard in placed:
            expr = e2e.filterset(units, shard)
            for unit in shard:
                seen.extend(units[unit])
            self.assertIn("binary_id(=", expr) if shard else self.assertEqual(expr, "none()")
        self.assertEqual(sorted(seen), sorted(t for tests in units.values() for t in tests))

    def test_heaviest_first_onto_the_least_loaded_shard(self):
        placed = e2e.shard_plan.place({"a": 10.0, "b": 9.0, "c": 5.0, "d": 4.0, "e": 4.0}, 2)
        loads = sorted(sum({"a": 10, "b": 9, "c": 5, "d": 4, "e": 4}[u] for u in shard) for shard in placed)
        self.assertEqual(loads, [14, 18])

    def test_the_plan_is_the_same_on_every_run(self):
        first = e2e.plan_all(FAMILY, SECONDS, 4)[1]
        again = e2e.plan_all(json.loads(json.dumps(FAMILY)), dict(reversed(list(SECONDS.items()))), 4)[1]
        self.assertEqual(first, again)

    def test_a_unit_the_table_lacks_is_placed_at_the_median_and_named(self):
        units = e2e.selected_tests(FAMILY)
        weight, missing = e2e.shard_plan.weigh(sorted(units), SECONDS)
        self.assertEqual(missing, ["ryeosd::b other_bare"])
        self.assertEqual(weight["ryeosd::b other_bare"], 40.0)
        placed = e2e.plan_all(FAMILY, SECONDS, 2)[1]
        self.assertIn("ryeosd::b other_bare", [u for shard in placed for u in shard])

    def test_an_empty_table_is_refused(self):
        with self.assertRaises(e2e.Fault):
            e2e.shard_plan.weigh(["x"], {})


class FiltersetTests(unittest.TestCase):
    def test_a_module_is_a_prefix_and_a_bare_test_is_exact(self):
        units = e2e.selected_tests(FAMILY)
        expr = e2e.filterset(units, ["ryeosd::a big", "ryeosd::b bare_test"])
        self.assertIn("(binary_id(=ryeosd::a) & (test(/^(big)::/)))", expr)
        self.assertIn("(binary_id(=ryeosd::b) & (test(=bare_test)))", expr)

    def test_an_unsafe_name_is_refused(self):
        units = {"ryeosd::a bad)": ["bad)::t"]}
        with self.assertRaises(e2e.Fault):
            e2e.filterset(units, ["ryeosd::a bad)"])


class SecondsTests(unittest.TestCase):
    def test_a_table_is_summed_per_unit_over_several_logs(self):
        lines = [
            "        PASS [  1.500s] (  1/2) ryeosd::a big::one",
            "        PASS [  2.500s] (  2/2) ryeosd::a big::two",
            "        FAIL [  3.000s] (  1/1) ryeosd::b bare_test",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            one, two = Path(tmp, "1.log"), Path(tmp, "2.log")
            one.write_text("\n".join(lines[:2]) + "\n")
            two.write_text(lines[2] + "\n")
            import contextlib, io

            out = io.StringIO()
            args = type("A", (), {"logs": [str(one), str(two)]})
            with contextlib.redirect_stdout(out):
                e2e.command_seconds(args)
        table = __import__("yaml").safe_load(out.getvalue())["seconds"]
        self.assertEqual(table, {"ryeosd::a big": 4.0, "ryeosd::b bare_test": 3.0})

    def test_the_shipped_table_loads_and_names_units(self):
        table = e2e.load_seconds()
        self.assertTrue(table)
        self.assertTrue(all(" " in key and value >= 0 for key, value in table.items()))


if __name__ == "__main__":
    unittest.main()
