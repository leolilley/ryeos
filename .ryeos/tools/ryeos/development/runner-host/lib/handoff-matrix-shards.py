#!/usr/bin/env python3
# ryeos:signed:2026-12-29T03:41:00Z:12e3779baeee8eb8ccafd73c8df570251615a05b8c0b3b1acc17cc5e95a0f585:ed25519.xuouvEgycdObLVqVkJxR4mCraEX7fjLeYZUUI0Hld6HdSchTFXngonD4btUzLQc5Nc4cCODEX6LNsrG2uIbWCA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
"""Split the explicit-handoff acceptance matrix across real-isolation shards.

The matrix test walks every case of HANDOFF_ACCEPTANCE_MATRIX in order on one
runner; it is most of the real-isolation job's time. The test runs a single
case when RYEOS_HANDOFF_QUALIFICATION_CASE names it and prints that case's
report as one `RYEOS_HANDOFF_QUALIFICATION_REPORT_JSON=` line. This helper:

  cases   prints the matrix's case ids in matrix order, read from the source
          that defines the matrix
  plan    prints the case ids one shard runs: cases are balanced across the
          shards by measured seconds (longest first onto the least-loaded
          shard; a case with no measurement counts as the mean), and each
          shard runs its cases in matrix order
  merge   reads every shard's per-case report lines, refuses a missing,
          duplicated, unknown or mismatched case, and writes the one report
          the unsharded test would have printed, records in matrix order

The measured seconds live in handoff-matrix-case-seconds.yaml beside this file;
`merge` prints a fresh table from the run's own timings.

The suite's other tests (every test but the matrix test) run on two shards of
their own, balanced the same way by handoff-test-seconds.yaml:

  tests-plan   reads the binary's `--list` output and prints one half's test
               names; a listed test with no measured seconds, or a measured
               test the binary no longer has, fails the plan, so no test is
               ever silently unplanned
  tests-merge  reads each shard's `RUN-SUITE-TEST <suite> <name> <seconds>`
               lines (one file per shard, in a directory ending in the shard
               number), refuses a test no shard ran, a test run twice and a
               name the binary does not have, and prints which shard ran
               which test and a fresh seconds table
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MATRIX_SOURCE = "crates/daemon/ryeos-app/src/worker_handoff.rs"
SECONDS_FILE = HERE / "handoff-matrix-case-seconds.yaml"
REPORT_LINE = "RYEOS_HANDOFF_QUALIFICATION_REPORT_JSON="
REPORT_SCHEMA = "ryeos.worker_handoff_qualification_report.v1"
TESTS_SECONDS_FILE = HERE / "handoff-test-seconds.yaml"
MATRIX_TEST = "explicit_handoff_acceptance_matrix_emits_retained_report"
RAN_LINE = re.compile(r"RUN-SUITE-TEST (\S+) (\S+) ([0-9]+)")


class Fault(Exception):
    pass


def matrix_cases(source_text: str) -> list[str]:
    """Case ids of HANDOFF_ACCEPTANCE_MATRIX, in matrix order."""
    start = source_text.find("HANDOFF_ACCEPTANCE_MATRIX: &[HandoffAcceptanceCase] = &[")
    if start < 0:
        raise Fault(f"{MATRIX_SOURCE} defines no HANDOFF_ACCEPTANCE_MATRIX")
    end = source_text.find("\n    ];", start)
    if end < 0:
        raise Fault("the acceptance matrix has no end")
    body = source_text[start:end]
    ids = re.findall(r'acceptance_case!\(\s*"([A-Za-z0-9_]+)"', body)
    if len(ids) != body.count("acceptance_case!("):
        raise Fault("an acceptance_case! entry does not start with a quoted case id")
    if not ids:
        raise Fault("the acceptance matrix has no case")
    if len(set(ids)) != len(ids):
        raise Fault("the acceptance matrix repeats a case id")
    return ids


def load_seconds(path: Path) -> dict[str, float]:
    if not path.is_file():
        return {}
    # One `  <case>: <seconds>` line per case under `seconds:` (a test in a
    # module is named by its path, `module::name`); comments and
    # the signature line are skipped. Read without a YAML library, so the
    # process-scope job needs none.
    seconds: dict[str, float] = {}
    for line in path.read_text().splitlines():
        m = re.fullmatch(r"\s+([A-Za-z0-9_]+(?:::[A-Za-z0-9_]+)*):\s*([0-9]+(?:\.[0-9]+)?)\s*", line)
        if m:
            seconds[m.group(1)] = float(m.group(2))
    return seconds


def plan(cases: list[str], seconds: dict[str, float], shards: int) -> list[list[str]]:
    if shards < 1:
        raise Fault("at least one shard is needed")
    known = [seconds[c] for c in cases if c in seconds]
    mean = sum(known) / len(known) if known else 1.0
    weight = {c: seconds.get(c, mean) for c in cases}
    order = {c: i for i, c in enumerate(cases)}
    loads = [0.0] * shards
    assigned: list[list[str]] = [[] for _ in range(shards)]
    for case in sorted(cases, key=lambda c: (-weight[c], order[c])):
        index = min(range(shards), key=lambda i: (loads[i], i))
        assigned[index].append(case)
        loads[index] += weight[case]
    return [sorted(group, key=order.__getitem__) for group in assigned]


def read_reports(paths: list[Path]) -> dict[str, list[dict]]:
    """Per case id, every report found (one per case run)."""
    found: dict[str, list[dict]] = {}
    for path in paths:
        for line in path.read_text(errors="replace").splitlines():
            if not line.startswith(REPORT_LINE):
                continue
            report = json.loads(line[len(REPORT_LINE):])
            if report.get("schema") != REPORT_SCHEMA:
                raise Fault(f"{path}: unknown report schema {report.get('schema')!r}")
            if report.get("host") != {"kind": "qualified"}:
                raise Fault(f"{path}: a case report from an unqualified host: {report.get('host')!r}")
            records = report.get("records", [])
            if not records:
                raise Fault(f"{path}: a single-case report has no records")
            # One record per workload profile the case ran under, all of one case.
            case_ids = {record.get("case_id", "") for record in records}
            if len(case_ids) != 1:
                raise Fault(f"{path}: a single-case report names {len(case_ids)} cases")
            workloads = [record.get("workload_profile_id") for record in records]
            if len(records) > 1 and (None in workloads or len(set(workloads)) != len(workloads)):
                raise Fault(f"{path}: a case's records are not one per distinct workload profile")
            found.setdefault(case_ids.pop(), []).append(report)
    return found


def merge(cases: list[str], found: dict[str, list[dict]]) -> dict:
    faults = []
    for case in cases:
        count = len(found.get(case, []))
        if count == 0:
            faults.append(f"case {case} has no report: no shard ran it")
        elif count > 1:
            faults.append(f"case {case} has {count} reports: more than one shard ran it")
    for case in sorted(set(found) - set(cases)):
        faults.append(f"report for unknown case {case!r}")
    if not faults:
        # Every case ran under the same workload profiles: a case that lacks
        # one another case has is a fault, so a dropped workload cannot pass.
        ran = {c: {r.get("workload_profile_id") for r in found[c][0]["records"]} for c in cases}
        every = set().union(*ran.values())
        for case in cases:
            if ran[case] != every:
                missing = sorted(str(w) for w in every - ran[case])
                faults.append(f"case {case} lacks workload profile(s) {missing}")
    if faults:
        raise Fault("; ".join(faults))
    first = found[cases[0]][0]
    return {"schema": first["schema"], "host": first["host"], "records": [record for c in cases for record in found[c][0]["records"]]}


def listed_tests(listing: str) -> list[str]:
    """The binary's tests from its `--list` output, in listed order, without the matrix test."""
    names = [m.group(1) for m in re.finditer(r"^(\S+): test$", listing, re.M)]
    tests = [n for n in names if n != MATRIX_TEST]
    if not tests:
        raise Fault("the test listing names no test besides the matrix test")
    if len(set(tests)) != len(tests):
        raise Fault("the test listing repeats a name")
    return tests


def tests_plan(tests: list[str], seconds: dict[str, float], shards: int) -> list[list[str]]:
    missing = [t for t in tests if t not in seconds]
    stale = sorted(set(seconds) - set(tests))
    faults = []
    if missing:
        faults.append(f"no measured seconds for {', '.join(missing)} (add them to {TESTS_SECONDS_FILE.name})")
    if stale:
        faults.append(f"{TESTS_SECONDS_FILE.name} names tests the binary does not have: {', '.join(stale)}")
    if faults:
        raise Fault("; ".join(faults))
    return plan(tests, seconds, shards)


def tests_merge(tests: list[str], ran: dict[str, list[tuple[str, int]]]) -> list[str]:
    """Lines naming which shard ran which test; refuses any gap, repeat or unknown name."""
    by_test: dict[str, list[tuple[str, int]]] = {}
    for shard, entries in ran.items():
        for name, secs in entries:
            by_test.setdefault(name, []).append((shard, secs))
    faults = []
    for test in tests:
        count = len(by_test.get(test, []))
        if count == 0:
            faults.append(f"test {test} was run by no shard")
        elif count > 1:
            faults.append(f"test {test} was run {count} times ({', '.join(s for s, _ in by_test[test])})")
    for name in sorted(set(by_test) - set(tests)):
        faults.append(f"a shard ran {name!r}, which the binary does not list")
    if faults:
        raise Fault("; ".join(faults))
    return [f"shard {by_test[t][0][0]}: {t} ({by_test[t][0][1]} s)" for t in tests]


def read_ran(paths: list[Path]) -> dict[str, list[tuple[str, int]]]:
    ran: dict[str, list[tuple[str, int]]] = {}
    for path in paths:
        shard = re.search(r"([0-9]+)$", path.parent.name)
        if not shard:
            raise Fault(f"{path}: its directory name does not end in a shard number")
        for line in path.read_text(errors="replace").splitlines():
            m = RAN_LINE.fullmatch(line.strip())
            if m:
                ran.setdefault(shard.group(1), []).append((m.group(2), int(m.group(3))))
    return ran


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=".")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("cases")
    p = sub.add_parser("plan")
    p.add_argument("--shards", type=int, required=True)
    p.add_argument("--index", type=int, required=True, help="1-based shard index")
    m = sub.add_parser("merge")
    m.add_argument("--out", required=True)
    m.add_argument("--timings", help="file of '<case> <seconds>' lines from the shards")
    m.add_argument("logs", nargs="+")
    tp = sub.add_parser("tests-plan")
    tp.add_argument("--listing", required=True, help="the binary's --list output")
    tp.add_argument("--shards", type=int, required=True)
    tp.add_argument("--index", type=int, required=True, help="1-based shard index")
    tm = sub.add_parser("tests-merge")
    tm.add_argument("--listing", required=True, help="the binary's --list output")
    tm.add_argument("ran", nargs="+", help="each shard's RUN-SUITE-TEST lines, in a directory ending in its shard number")
    args = parser.parse_args(argv)
    try:
        if args.command == "tests-plan":
            tests = listed_tests(Path(args.listing).read_text())
            groups = tests_plan(tests, load_seconds(TESTS_SECONDS_FILE), args.shards)
            if not 1 <= args.index <= args.shards:
                raise Fault(f"shard index {args.index} is outside 1..{args.shards}")
            print("\n".join(groups[args.index - 1]))
            return 0
        if args.command == "tests-merge":
            tests = listed_tests(Path(args.listing).read_text())
            ran = read_ran([Path(p) for p in args.ran])
            lines = tests_merge(tests, ran)
            print(f"all {len(tests)} non-matrix tests ran exactly once:")
            print("\n".join(lines))
            print(f"measured seconds (refresh {TESTS_SECONDS_FILE.name} from this):")
            print("seconds:")
            for shard_entries in ran.values():
                for name, secs in shard_entries:
                    print(f"  {name}: {secs}")
            return 0
        cases = matrix_cases((Path(args.root) / MATRIX_SOURCE).read_text())
        if args.command == "cases":
            print("\n".join(cases))
            return 0
        if args.command == "plan":
            groups = plan(cases, load_seconds(SECONDS_FILE), args.shards)
            if not 1 <= args.index <= args.shards:
                raise Fault(f"shard index {args.index} is outside 1..{args.shards}")
            print("\n".join(groups[args.index - 1]))
            return 0
        report = merge(cases, read_reports([Path(p) for p in args.logs]))
        Path(args.out).write_text(json.dumps(report, sort_keys=True) + "\n")
        print(f"merged {len(report['records'])} case reports in matrix order into {args.out}")
        if args.timings and Path(args.timings).is_file():
            table = {}
            for line in Path(args.timings).read_text().splitlines():
                case, _, value = line.partition(" ")
                if case:
                    table[case] = round(float(value))
            print("measured case seconds (refresh handoff-matrix-case-seconds.yaml from this):")
            print("seconds:")
            for c in cases:
                if c in table:
                    print(f"  {c}: {table[c]}")
        return 0
    except Fault as fault:
        print(f"FAIL: {fault}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
