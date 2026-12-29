#!/usr/bin/env python3
# ryeos:signed:2026-12-29T03:41:00Z:1bfda6e30a1f152cfc8550b69e3781ac01ff420400127fdcb9d194f834a47dc6:ed25519.AiwiboeOLc3c4y+M/ZtgfI5EgOdJMOmzIkSN5A9uGZkIZJU25fVBvCsmXGt8n5+5Lu3aMt4Jo4ykm+0mDhrjBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper test in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
"""Tests for handoff-matrix-shards.py. Fixtures live in temp directories."""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("handoff_matrix_shards", HERE / "handoff-matrix-shards.py")
hms = importlib.util.module_from_spec(_spec)
sys.modules["handoff_matrix_shards"] = hms
_spec.loader.exec_module(hms)

SOURCE = '''
    pub const HANDOFF_ACCEPTANCE_MATRIX: &[HandoffAcceptanceCase] = &[
        acceptance_case!(
            "alpha",
            X,
        ),
        acceptance_case!(
            "beta",
            Y,
        ),
        acceptance_case!("gamma", Z),
    ];
'''


def report_line(case: str, host=None) -> str:
    report = {
        "schema": hms.REPORT_SCHEMA,
        "host": host or {"kind": "qualified"},
        "records": [{"case_id": case, "schema": "r"}],
    }
    return hms.REPORT_LINE + json.dumps(report)


class Cases(unittest.TestCase):
    def test_reads_ids_in_matrix_order(self):
        self.assertEqual(hms.matrix_cases(SOURCE), ["alpha", "beta", "gamma"])

    def test_an_entry_without_a_quoted_id_is_a_fault(self):
        bad = SOURCE.replace('acceptance_case!("gamma", Z)', "acceptance_case!(GAMMA, Z)")
        with self.assertRaisesRegex(hms.Fault, "does not start with a quoted case id"):
            hms.matrix_cases(bad)

    def test_a_repeated_id_is_a_fault(self):
        with self.assertRaisesRegex(hms.Fault, "repeats"):
            hms.matrix_cases(SOURCE.replace('"gamma"', '"beta"'))

    def test_a_missing_matrix_is_a_fault(self):
        with self.assertRaisesRegex(hms.Fault, "defines no"):
            hms.matrix_cases("nothing here")

    def test_the_real_matrix_parses(self):
        root = HERE.parents[5]
        source = root / hms.MATRIX_SOURCE
        if source.is_file():
            cases = hms.matrix_cases(source.read_text())
            self.assertGreater(len(cases), 0)


class Plan(unittest.TestCase):
    def test_every_case_lands_in_exactly_one_shard_in_matrix_order(self):
        cases = [f"c{i}" for i in range(10)]
        groups = hms.plan(cases, {}, 3)
        flat = [c for g in groups for c in g]
        self.assertEqual(sorted(flat), sorted(cases))
        for group in groups:
            self.assertEqual(group, sorted(group, key=cases.index))

    def test_balances_by_measured_seconds(self):
        cases = ["long", "a", "b", "c", "d"]
        seconds = {"long": 400, "a": 100, "b": 100, "c": 100, "d": 100}
        groups = hms.plan(cases, seconds, 2)
        loads = sorted(sum(seconds[c] for c in g) for g in groups)
        self.assertEqual(loads, [400, 400])

    def test_unmeasured_case_counts_as_the_mean(self):
        groups = hms.plan(["x", "y", "new"], {"x": 10, "y": 30}, 2)
        self.assertEqual(sorted(len(g) for g in groups), [1, 2])

    def test_is_deterministic(self):
        cases = [f"c{i}" for i in range(37)]
        seconds = {c: (i * 7) % 11 + 1 for i, c in enumerate(cases)}
        self.assertEqual(hms.plan(cases, seconds, 3), hms.plan(cases, seconds, 3))


    def test_the_measured_seconds_name_exactly_the_matrix_cases(self):
        source = HERE.parents[5] / hms.MATRIX_SOURCE
        if not source.is_file():
            self.skipTest("not in a checkout")
        cases = hms.matrix_cases(source.read_text())
        seconds = hms.load_seconds(hms.SECONDS_FILE)
        self.assertEqual(sorted(seconds), sorted(cases), "refresh handoff-matrix-case-seconds.yaml from a report job")
        self.assertTrue(all(v > 0 for v in seconds.values()))

    def test_seconds_file_lines_are_read_and_comments_skipped(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.yaml"
            path.write_text("# ryeos:signed:x\n# a comment: 5\nseconds:\n  a: 12\n  b: 3.5\n")
            self.assertEqual(hms.load_seconds(path), {"a": 12.0, "b": 3.5})
            path.write_text("seconds:\n  m::a: 7\n  b: 1\n")
            self.assertEqual(hms.load_seconds(path), {"m::a": 7.0, "b": 1.0})


class Merge(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def logs(self, *contents: str) -> list[Path]:
        paths = []
        for i, text in enumerate(contents):
            path = self.dir / f"{i}.log"
            path.write_text("test output\n" + text + "\ntest result: ok.\n")
            paths.append(path)
        return paths

    def test_complete_reports_merge_in_matrix_order(self):
        cases = ["alpha", "beta", "gamma"]
        found = hms.read_reports(self.logs(report_line("gamma"), report_line("alpha"), report_line("beta")))
        merged = hms.merge(cases, found)
        self.assertEqual([r["case_id"] for r in merged["records"]], cases)
        self.assertEqual(merged["host"], {"kind": "qualified"})

    def test_a_case_no_shard_ran_is_refused(self):
        found = hms.read_reports(self.logs(report_line("alpha"), report_line("gamma")))
        with self.assertRaisesRegex(hms.Fault, "case beta has no report"):
            hms.merge(["alpha", "beta", "gamma"], found)

    def test_a_case_two_shards_ran_is_refused(self):
        found = hms.read_reports(self.logs(report_line("alpha"), report_line("alpha"), report_line("beta"), report_line("gamma")))
        with self.assertRaisesRegex(hms.Fault, "case alpha has 2 reports"):
            hms.merge(["alpha", "beta", "gamma"], found)

    def test_an_unknown_case_is_refused(self):
        found = hms.read_reports(self.logs(report_line("alpha"), report_line("beta"), report_line("gamma"), report_line("delta")))
        with self.assertRaisesRegex(hms.Fault, "unknown case 'delta'"):
            hms.merge(["alpha", "beta", "gamma"], found)

    def test_an_unqualified_host_report_is_refused(self):
        with self.assertRaisesRegex(hms.Fault, "unqualified host"):
            hms.read_reports(self.logs(report_line("alpha", host={"kind": "unqualified", "refusal": "no scopes"})))

    def test_a_multi_record_report_is_refused(self):
        line = hms.REPORT_LINE + json.dumps({"schema": hms.REPORT_SCHEMA, "host": {"kind": "qualified"}, "records": [{"case_id": "a"}, {"case_id": "b"}]})
        with self.assertRaisesRegex(hms.Fault, "names 2 cases"):
            hms.read_reports(self.logs(line))

    def test_a_case_run_under_three_workloads_is_one_report_with_three_records(self):
        records = [{"case_id": "a", "workload_profile_id": w} for w in ("x", "y", "z")]
        line = hms.REPORT_LINE + json.dumps({"schema": hms.REPORT_SCHEMA, "host": {"kind": "qualified"}, "records": records})
        found = hms.read_reports(self.logs(line))
        self.assertEqual(len(found["a"]), 1)
        merged = hms.merge(["a"], found)
        self.assertEqual([r["workload_profile_id"] for r in merged["records"]], ["x", "y", "z"])

    def test_a_case_missing_a_workload_the_others_ran_is_a_fault(self):
        def report(case, workloads):
            records = [{"case_id": case, "workload_profile_id": w} for w in workloads]
            return hms.REPORT_LINE + json.dumps({"schema": hms.REPORT_SCHEMA, "host": {"kind": "qualified"}, "records": records})
        found = hms.read_reports(self.logs(report("a", ["x", "y", "z"]) + "\n", report("b", ["x", "y"]) + "\n"))
        with self.assertRaisesRegex(hms.Fault, "case b lacks workload profile.*z"):
            hms.merge(["a", "b"], found)

    def test_records_of_one_case_must_name_distinct_workloads(self):
        records = [{"case_id": "a", "workload_profile_id": "x"}, {"case_id": "a", "workload_profile_id": "x"}]
        line = hms.REPORT_LINE + json.dumps({"schema": hms.REPORT_SCHEMA, "host": {"kind": "qualified"}, "records": records})
        with self.assertRaisesRegex(hms.Fault, "distinct workload"):
            hms.read_reports(self.logs(line))


LISTING = """alpha_test: test
beta_test: test
explicit_handoff_acceptance_matrix_emits_retained_report: test
gamma_test: test
delta_test: test

5 tests, 0 benchmarks
"""


class TestsPlan(unittest.TestCase):
    SECONDS = {"alpha_test": 10.0, "beta_test": 9.0, "gamma_test": 2.0, "delta_test": 1.0}

    def test_lists_every_test_but_the_matrix_test(self):
        self.assertEqual(hms.listed_tests(LISTING), ["alpha_test", "beta_test", "gamma_test", "delta_test"])

    def test_two_halves_hold_every_test_once_balanced(self):
        tests = hms.listed_tests(LISTING)
        a, b = hms.tests_plan(tests, self.SECONDS, 2)
        self.assertEqual(sorted(a + b), sorted(tests))
        self.assertEqual(len(set(a) & set(b)), 0)
        load = lambda half: sum(self.SECONDS[t] for t in half)
        self.assertLessEqual(abs(load(a) - load(b)), 2.0)

    def test_a_listed_test_with_no_seconds_fails_the_plan(self):
        seconds = dict(self.SECONDS)
        del seconds["gamma_test"]
        with self.assertRaisesRegex(hms.Fault, "no measured seconds for gamma_test"):
            hms.tests_plan(hms.listed_tests(LISTING), seconds, 2)

    def test_a_measured_test_the_binary_lost_fails_the_plan(self):
        seconds = dict(self.SECONDS, gone_test=5.0)
        with self.assertRaisesRegex(hms.Fault, "names tests the binary does not have: gone_test"):
            hms.tests_plan(hms.listed_tests(LISTING), seconds, 2)

    def test_the_shipped_seconds_name_exactly_the_suite_tests(self):
        import re
        root = HERE.parents[5]
        src = (root / "crates/bin/daemon/tests/handoff_crash_recovery_e2e.rs").read_text()
        names = set(re.findall(r"#\[(?:tokio::)?test[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*(?:async\s+)?fn\s+(\w+)", src))
        names.discard(hms.MATRIX_TEST)
        for module in (root / "crates/bin/daemon/tests/handoff_crash_recovery").glob("*.rs"):
            text = module.read_text()
            names |= {
                f"{module.stem}::{name}"
                for name in re.findall(r"#\[(?:tokio::)?test[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*(?:async\s+)?fn\s+(\w+)", text)
            }
        self.assertEqual(set(hms.load_seconds(hms.TESTS_SECONDS_FILE)), names)


class TestsMerge(unittest.TestCase):
    def ran(self, **shards):
        tmp = Path(tempfile.mkdtemp())
        paths = []
        for shard, lines in shards.items():
            d = tmp / f"handoff-tests-{shard[1:]}"
            d.mkdir()
            (d / "ran").write_text("".join(f"RUN-SUITE-TEST handoff_crash_recovery_e2e {n} {s}\n" for n, s in lines))
            paths.append(d / "ran")
        return hms.read_ran(paths)

    def test_every_test_once_lists_its_shard(self):
        lines = hms.tests_merge(hms.listed_tests(LISTING), self.ran(s1=[("alpha_test", 10), ("delta_test", 1)], s7=[("beta_test", 9), ("gamma_test", 2)]))
        self.assertIn("shard 1: alpha_test (10 s)", lines)
        self.assertIn("shard 7: gamma_test (2 s)", lines)

    def test_a_test_no_shard_ran_is_refused(self):
        with self.assertRaisesRegex(hms.Fault, "test delta_test was run by no shard"):
            hms.tests_merge(hms.listed_tests(LISTING), self.ran(s1=[("alpha_test", 10)], s7=[("beta_test", 9), ("gamma_test", 2)]))

    def test_a_test_run_twice_is_refused(self):
        with self.assertRaisesRegex(hms.Fault, "test alpha_test was run 2 times"):
            hms.tests_merge(hms.listed_tests(LISTING), self.ran(s1=[("alpha_test", 10), ("delta_test", 1)], s7=[("alpha_test", 9), ("beta_test", 9), ("gamma_test", 2)]))

    def test_an_unknown_name_is_refused(self):
        with self.assertRaisesRegex(hms.Fault, "which the binary does not list"):
            hms.tests_merge(hms.listed_tests(LISTING), self.ran(s1=[("alpha_test", 10), ("delta_test", 1), ("planted_test", 0)], s7=[("beta_test", 9), ("gamma_test", 2)]))


if __name__ == "__main__":
    unittest.main(verbosity=1)
