#!/usr/bin/env python3
# ryeos:signed:2027-01-01T04:56:40Z:2d34f9ce22db51eb56016ae5c3d1cf7ae9b863506a795ad7d908f3816da33dbe:ed25519.WkT1KdF1aWL5DhedYXiEBhUUkpgZPL6U3HvCmU13Suld613FRsCQ+ROXqgHogmV/ZdX3x0xd+3NdHL+RQMgaCA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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


def named(cases, names, claimed=()):
    return e2e.empty_binaries(cases, list(names), list(claimed))


class NamedBinaryTests(unittest.TestCase):
    EMPTY = {"rust-suites": {"ryeosd::crashy": {"testcases": {}}}}

    def test_an_empty_binary_another_job_claims_passes_and_is_named(self):
        self.assertEqual(named(self.EMPTY, ["crashy"], ["crashy"]), ["ryeosd::crashy"])

    def test_an_empty_binary_no_job_claims_is_refused(self):
        with self.assertRaises(e2e.Fault):
            named(self.EMPTY, ["crashy"], ["other"])
        with self.assertRaises(e2e.Fault):
            named(self.EMPTY, ["crashy"])

    def test_a_binary_the_archive_lacks_is_refused(self):
        with self.assertRaises(e2e.Fault):
            named(FAMILY, ["missing"], ["missing"])

    def test_a_binary_with_tests_none_of_which_match_is_refused(self):
        with self.assertRaises(e2e.Fault):
            named(listing({"ryeosd::a": {"t": False}}), ["a"])

    def test_a_mix_of_an_empty_claimed_binary_and_a_real_one_is_not_a_shard_of_nothing(self):
        mixed = {"rust-suites": {**self.EMPTY["rust-suites"], **FAMILY["rust-suites"]}}
        self.assertEqual(named(mixed, ["crashy", "a"], ["crashy"]), ["ryeosd::crashy"])

    def run_shard(self, cases, names, claimed=()):
        import contextlib, io

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "list.json")
            path.write_text(json.dumps(cases))
            args = type("A", (), dict(list=str(path), seconds=None, shard=1, shards=2, binaries=json.dumps(names), claimed=json.dumps(list(claimed))))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = e2e.command_shard(args)
        return code, out.getvalue().strip(), err.getvalue()

    def test_a_shard_whose_every_binary_is_empty_and_claimed_prints_none_and_says_so(self):
        code, out, err = self.run_shard(self.EMPTY, ["crashy"], ["crashy"])
        self.assertEqual((code, out), (0, "none()"))
        self.assertIn("run by another job", err)

    def test_a_shard_with_an_empty_unclaimed_binary_still_faults(self):
        with self.assertRaises(e2e.Fault):
            self.run_shard(self.EMPTY, ["crashy"])

    def test_a_mixed_selection_places_the_real_tests_and_notes_the_empty_binary(self):
        mixed = {"rust-suites": {**self.EMPTY["rust-suites"], **FAMILY["rust-suites"]}}
        code, out, err = self.run_shard(mixed, ["crashy", "a", "b"], ["crashy"])
        self.assertEqual(code, 0)
        self.assertIn("binary_id(=", out)
        self.assertIn("ryeosd::crashy", err)

    IGNORED = {"rust-suites": {"ryeosd::probes": {"testcases": {
        "a_measurement": {"ignored": True, "filter-match": {"status": "mismatch", "reason": "ignored"}},
        "another": {"ignored": True, "filter-match": {"status": "mismatch", "reason": "ignored"}},
    }}}}

    def test_a_binary_whose_every_test_is_ignored_has_nothing_to_run_and_passes(self):
        self.assertEqual(named(self.IGNORED, ["probes"]), [])
        self.assertEqual(e2e.ignored_only_binaries(self.IGNORED, ["probes"]), ["ryeosd::probes"])

    def test_a_test_left_out_by_the_filter_is_not_an_ignored_one(self):
        mixed = {"rust-suites": {"ryeosd::probes": {"testcases": {
            "a_measurement": {"filter-match": {"status": "mismatch", "reason": "ignored"}},
            "off": {"filter-match": {"status": "mismatch", "reason": "expression"}},
        }}}}
        with self.assertRaises(e2e.Fault):
            named(mixed, ["probes"])

    def test_a_shard_of_only_ignored_binaries_prints_none_and_says_so(self):
        code, out, err = self.run_shard(self.IGNORED, ["probes"])
        self.assertEqual((code, out), (0, "none()"))
        self.assertIn("#[ignore]d", err)

    def test_an_ignored_only_binary_beside_real_tests_is_noted_and_the_real_ones_are_placed(self):
        mixed = {"rust-suites": {**self.IGNORED["rust-suites"], **FAMILY["rust-suites"]}}
        code, out, err = self.run_shard(mixed, ["probes", "a", "b"])
        self.assertEqual(code, 0)
        self.assertIn("binary_id(=", out)
        self.assertIn("ryeosd::probes", err)

    def test_the_gate_script_lists_the_crash_binaries_one_a_line(self):
        import subprocess

        gate = HERE.parents[5] / "scripts" / "gate.sh"
        out = subprocess.run([str(gate), "--list-crash-binaries"], capture_output=True, text=True, check=True).stdout
        names = out.split("\n")[:-1]
        self.assertIn("directive_crash_recovery_e2e", names)
        self.assertIn("supervision", names)
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(all(e2e.SAFE.fullmatch(n) for n in names))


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
