#!/usr/bin/env python3
"""The table of every ignored test, and the guard that keeps it exact (X-8).

`ignored-tests.tsv` has one row per file and reason: file, count, reason, group, disposition.
`python3 -B tests/development/ignored_tests.py --write` regenerates the counts and reasons and keeps the
group and disposition columns a person set; a new file or reason gets group `unclassified` and disposition
`unaccounted`. `python3 -B tests/development/ignored_tests.py` checks the table against the tree and fails on:
a row whose count differs from the attributes in its file, an attribute no row covers, an `#[ignore` with no
reason string, and any row whose disposition is `unaccounted`.
A disposition is `job:<ci job name>:<expected count>` (a CI step asserts exactly that count) or
`needs:<named input>` (shown but not run: the test needs an input no CI job has, one of INPUTS, and its
row has a non-empty reason; decision 291 (3)). A deleted test is gone from the tree, so its row is gone too.
"""
import re, subprocess, sys
from collections import OrderedDict
from pathlib import Path

TOP = Path(__file__).resolve().parents[2]
TABLE = Path(__file__).with_name("ignored-tests.tsv")
HEADER = "file\tcount\treason\tgroup\tdisposition"
ATTR = re.compile(r'(?m)^[ \t]*#\[(?:cfg_attr\([^\]]*?,\s*)?ignore(?:\s*=\s*"((?:[^"\\]|\\.)*)")?[^\]]*\]')
SCOPES = ("crates", "tests")
WORKFLOW = Path(".github/workflows/ci.yml")
INPUTS = ("pinned-binary", "paid-service", "operator-measurement", "signed-artifacts", "native-authority")


def tracked_rust_files():
    out = subprocess.run(["git", "-C", str(TOP), "ls-files", "--", *[f"{s}/**/*.rs" for s in SCOPES], *[f"{s}/*.rs" for s in SCOPES]],
                         capture_output=True, text=True, check=True).stdout.split()
    return sorted(set(f for f in out if not f.startswith("vendor/")))


def scan():
    found = OrderedDict()
    for f in tracked_rust_files():
        text = (TOP / f).read_text(errors="replace")
        for m in ATTR.finditer(text):  # an attribute line only: a doc comment that mentions #[ignore] is not one
            reason = m.group(1) if m.group(1) is not None else ""
            found[(f, reason)] = found.get((f, reason), 0) + 1
    return found


def job_blocks(text):
    """A workflow's top-level jobs as {name: its text}: a job key is a line `  name:` at two spaces."""
    blocks, name, buf = {}, None, []
    for line in text.splitlines():
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            if name:
                blocks[name] = "\n".join(buf)
            name, buf = m.group(1), []
        elif name:
            buf.append(line)
    if name:
        blocks[name] = "\n".join(buf)
    return blocks


def asserted_counts(text, table=None):
    """The ignored-test count each counting CI job asserts, read from the workflow itself (never from the table)."""
    jobs = job_blocks(text)
    counts = {}
    ui = [int(n) for n in re.findall(r'EXPECTED:\s*"(\d+)"', jobs.get("test-shard", ""))]
    touched = [int(n) for n in re.findall(r'EXPECTED:\s*"(\d+)"', jobs.get("touched-ui-ignored", ""))]
    if ui:
        counts["test-shard"] = sum(ui)
    if touched:
        counts["touched-ui-ignored"] = sum(touched)
    native = [int(n) for n in re.findall(r'/run-ignored"\s+(\d+)', jobs.get("process-scope-native", ""))]
    if native:
        counts["process-scope-native"] = sum(native)
    long_e2e = [int(n) for n in re.findall(r"test result: ok\\\. (\d+) passed", jobs.get("long-e2e", ""))]
    if long_e2e:
        counts["long-e2e"] = sum(long_e2e)
    sockets = [int(n) for n in re.findall(r"^\s*expect_ignored\s+(\d+)\s", jobs.get("socket-authority-ignored", ""), re.M)]
    if sockets:
        counts["socket-authority-ignored"] = sum(sockets)
    # A job that reads its counts from the table: each `ledger_count <file>` it calls asserts the table's own sum of
    # that file's rows for the job, so the job must call it for every file the table gives it (a file left out sums short).
    for name, block in jobs.items():
        files = re.findall(r'expect_ignored\s+"\$\(ledger_count\s+(\S+?)\)"', block)
        if files and table is not None:
            counts[name] = sum(
                n for (f, _), (n, _, d) in table.items() if f in files and d.startswith(f"job:{name}:")
            )
    return counts


def read_table():
    rows = OrderedDict()
    if not TABLE.exists():
        return rows
    for line in TABLE.read_text().splitlines()[1:]:
        f, count, reason, group, disp = line.split("\t")
        rows[(f, reason)] = (int(count), group, disp)
    return rows


def write():
    old = read_table(); new = scan()
    lines = [HEADER]
    for (f, reason), n in sorted(new.items()):
        _, group, disp = old.get((f, reason), (0, "unclassified", "unaccounted"))
        lines.append(f"{f}\t{n}\t{reason}\t{group}\t{disp}")
    TABLE.write_text("\n".join(lines) + "\n")
    print(f"wrote {len(new)} rows, {sum(new.values())} ignored tests")


def check_job_counts(table, asserted):
    """Each `job:<name>:<count>` row's job must exist and assert exactly the sum of its rows' counts."""
    problems, rows = [], {}
    for (f, _), (n, _, disp) in table.items():
        if disp.startswith("job:") and disp.count(":") == 2 and disp.rsplit(":", 1)[1].isdigit():
            _, job, stated = disp.split(":")
            if int(stated) != n:
                problems.append(f"{f}: disposition says {stated} but the row counts {n}")
            rows[job] = rows.get(job, 0) + n
    for job, total in sorted(rows.items()):
        if job not in asserted:
            problems.append(f"job {job!r} is named by table rows but ci.yml has no count assertion for it")
        elif asserted[job] != total:
            problems.append(f"job {job!r} asserts {asserted[job]} in ci.yml but its table rows sum to {total}")
    return problems


def check_ui_jobs_agree(asserted):
    """The branch gate's UI ignored-test job (touched-ui-ignored) runs the same tests as the full job
    (a step of test-shard), so the two must assert one count: a count moved in only one is a test one run skips."""
    full, touched = asserted.get("test-shard"), asserted.get("touched-ui-ignored")
    if full is not None and touched is not None and full != touched:
        return [f"ci.yml asserts {full} ignored UI tests in test-shard but {touched} in touched-ui-ignored"]
    return []


def check(workflow_text=None):
    table = read_table(); tree = scan(); problems = []
    for key, n in tree.items():
        if key not in table:
            problems.append(f"{key[0]}: {n} ignored test(s) with reason {key[1]!r} are in no row")
        elif table[key][0] != n:
            problems.append(f"{key[0]}: the row says {table[key][0]}, the file has {n} (reason {key[1]!r})")
    for key in table:
        if key not in tree:
            problems.append(f"{key[0]}: a row for reason {key[1]!r} has no matching attribute")
    for (f, reason), n in tree.items():
        if reason == "":
            problems.append(f"{f}: {n} #[ignore with no reason string")
    for key, (_, group, disp) in table.items():
        if disp == "unaccounted":
            problems.append(f"{key[0]}: {table[key][0]} ignored test(s) are unaccounted (no CI job counts them, none deleted)")
        elif disp.startswith("needs:"):
            if disp[len("needs:"):] not in INPUTS:
                problems.append(f"{key[0]}: {disp!r} names no known input (one of {', '.join(INPUTS)})")
            elif not key[1].strip():
                problems.append(f"{key[0]}: a needs: row has an empty reason")
        elif not (disp.startswith("job:") and disp.count(":") == 2 and disp.rsplit(":", 1)[1].isdigit()):
            problems.append(f"{key[0]}: disposition {disp!r} is not job:<name>:<count> or needs:<input>")
    asserted = asserted_counts(workflow_text if workflow_text is not None else (TOP / WORKFLOW).read_text(), table)
    problems += check_job_counts(table, asserted)
    problems += check_ui_jobs_agree(asserted)
    return problems


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        write()
    else:
        p = check()
        if not p:
            shown = sum(n for n, _, d in read_table().values() if d.startswith("needs:"))
            print(f"ignored-tests table is exact ({shown} shown, not run)")
        else:
            print("\n".join(p))
        sys.exit(1 if p else 0)
