#!/usr/bin/env python3
# ryeos:signed:2026-12-01T01:24:41Z:b6718b96a31e0b8092bfcb608ac0f3e7e82f5cfa631471c42f3fc1a131ccada8:xMdbSPP53O/LN1SCxCQ7FdQg38qv4YJ6KRzer6vx6z+qBG39SBpY6apL2CoJA2OB2UnGiko4jzzhL2waYzsMAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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
        with self.assertRaisesRegex(hms.Fault, "has 2 records"):
            hms.read_reports(self.logs(line))


if __name__ == "__main__":
    unittest.main(verbosity=1)
