#!/usr/bin/env python3
# ryeos:signed:2026-12-01T01:24:41Z:395e11313e5b61bfda4dc7f77ab5823ba8f60107919f3a0e5ba056fe55be6259:R5ja1bMAFwOzO2l4KdbsJpDjDTO01Q2n9ETotcimTq2Mj0ySTXCoOpePhWNxfhoBLEM+rRph2umvgaxf2IxJCA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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
    # One `  <case>: <seconds>` line per case under `seconds:`; comments and
    # the signature line are skipped. Read without a YAML library, so the
    # process-scope job needs none.
    seconds: dict[str, float] = {}
    for line in path.read_text().splitlines():
        m = re.fullmatch(r"\s+([A-Za-z0-9_]+):\s*([0-9]+(?:\.[0-9]+)?)\s*", line)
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
            if len(records) != 1:
                raise Fault(f"{path}: a single-case report has {len(records)} records")
            found.setdefault(records[0].get("case_id", ""), []).append(report)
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
    if faults:
        raise Fault("; ".join(faults))
    first = found[cases[0]][0]
    return {"schema": first["schema"], "host": first["host"], "records": [found[c][0]["records"][0] for c in cases]}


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
    args = parser.parse_args(argv)
    try:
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
