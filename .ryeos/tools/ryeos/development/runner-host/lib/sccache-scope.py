#!/usr/bin/env python3
# ryeos:signed:2026-12-01T00:59:34Z:daf1a455f92eb2e57250b188246d6cde2a1e457021c3e7d562468bfd67a0bc16:P0u8A2t/tBQtR2irdut7OjRSRL6N+aDKmKakcW4fYHTKroJEQ2W40iWLJWzHpt5A8mmrubBKeC0xEFUeo6tIDg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Keeps the shared compile cache out of release and publish builds. Reads
# sccache-scope.yaml beside this file:
#   - a workflow not listed there names no sccache, RUSTC_WRAPPER or SCCACHE_;
#   - a listed workflow's plain_rustc_jobs name none of them either;
#   - an R2 setting (SCCACHE_R2_*) appears only as one of the four inputs of a
#     sccache-or-plain step, so no environment carries the credentials.
# And decides, for one run, whether it may use the cache and under which key
# prefix: only refs matching the workflow's cache_refs and none of its
# plain_refs, each under a prefix named from its own ref.
#
# Usage (from a checkout of this repository):
#   sccache-scope.py check       check .github/workflows
#   sccache-scope.py select      for this run (GITHUB_WORKFLOW_REF, GITHUB_REF):
#                                prints `cache ref/<branch>/` or `plain <why>`
#   sccache-scope.py self-test   check refuses planted faults and accepts the
#                                tree; select's decisions on planted refs
import fnmatch
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
DATA = HERE / "sccache-scope.yaml"
NAMES = re.compile(r"sccache|RUSTC_WRAPPER|SCCACHE_", re.IGNORECASE)
R2 = re.compile(r"SCCACHE_R2_")
R2_INPUT = re.compile(
    r"^\s+r2-(access-key-id|secret-access-key|endpoint|bucket): "
    r"\$\{\{ (secrets|vars)\.SCCACHE_R2_[A-Z_]+ \}\}\s*$"
)
JOB = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")


def job_of_lines(lines: list[str]) -> list[str | None]:
    """The job id each line sits in (None outside `jobs:`)."""
    out: list[str | None] = []
    in_jobs = False
    job = None
    for line in lines:
        if re.match(r"^\S", line):
            in_jobs = line.rstrip() == "jobs:"
            job = None
        elif in_jobs:
            m = JOB.match(line)
            if m:
                job = m.group(1)
        out.append(job)
    return out


def faults(workflows: Path, data: dict) -> list[str]:
    allowed = data.get("workflows") or {}
    found = []
    for path in sorted(workflows.glob("*.y*ml")):
        lines = path.read_text().splitlines()
        jobs = job_of_lines(lines)
        entry = allowed.get(path.name)
        plain = set((entry or {}).get("plain_rustc_jobs") or [])
        for number, (line, job) in enumerate(zip(lines, jobs), start=1):
            where = f"{path.name}:{number}"
            if not NAMES.search(line):
                continue
            if entry is None:
                found.append(f"{where}: this workflow may not use the compile cache: {line.strip()}")
                continue
            if job in plain:
                found.append(f"{where}: job {job} builds with plain rustc only: {line.strip()}")
                continue
            if R2.search(line) and not R2_INPUT.match(line):
                found.append(f"{where}: an R2 setting outside a sccache-or-plain input: {line.strip()}")
    return found


def select(data: dict, workflow_ref: str, ref: str) -> tuple[str, str]:
    """('cache', prefix) or ('plain', why) for one run."""
    workflow = workflow_ref.split("@", 1)[0].rsplit("/", 1)[-1]
    entry = (data.get("workflows") or {}).get(workflow)
    if entry is None:
        return "plain", f"workflow {workflow or '(unknown)'} may not use the compile cache"
    for pattern in entry.get("plain_refs") or []:
        if fnmatch.fnmatchcase(ref, pattern):
            return "plain", f"{ref} builds with plain rustc in {workflow}"
    if not any(fnmatch.fnmatchcase(ref, p) for p in entry.get("cache_refs") or []):
        return "plain", f"{ref} is not a ref that may use the compile cache in {workflow}"
    branch = ref.removeprefix("refs/heads/")
    if branch == ref or not re.fullmatch(r"[A-Za-z0-9._/-]+", branch) or ".." in branch:
        return "plain", f"{ref} does not name a branch the cache can key on"
    return "cache", f"ref/{branch}/"


def check(root: Path) -> int:
    data = yaml.safe_load(DATA.read_text()) or {}
    found = faults(root / ".github" / "workflows", data)
    for line in found:
        print(f"::error::{line}")
    if found:
        return 1
    print(f"compile cache scope: {len(data.get('workflows') or {})} workflows allowed, no fault")
    return 0


def self_test(root: Path) -> int:
    data = yaml.safe_load(DATA.read_text()) or {}
    source = root / ".github" / "workflows"
    assert not faults(source, data), "self-test: the tree itself has faults"
    step = (
        "      - name: Set up sccache\n"
        "        uses: ./.github/actions/sccache-or-plain\n"
        "        with:\n"
        "          r2-bucket: ${{ vars.SCCACHE_R2_BUCKET }}\n"
    )
    plants = {
        "a publish workflow calls the action": (
            "publish-planted.yml",
            "name: p\non: workflow_dispatch\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n" + step,
            "may not use the compile cache",
        ),
        "a plain-rustc job calls the action": (
            "ci.yml",
            None,
            "builds with plain rustc only",
        ),
        "an R2 secret in a job environment": (
            "remote-cargo.yml",
            "env-secret",
            "outside a sccache-or-plain input",
        ),
    }
    for label, (name, body, expect) in plants.items():
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for path in source.glob("*.y*ml"):
                shutil.copyfile(path, work / path.name)
            target = work / name
            if body is None:
                text = target.read_text()
                marker = "\n  release-rollover:\n"
                head, sep, rest = text.partition(marker)
                assert sep, "self-test: ci.yml has no release-rollover job"
                text = head + sep + rest.replace("    steps:\n", "    steps:\n" + step, 1)
                target.write_text(text)
            elif body == "env-secret":
                text = target.read_text()
                text = text.replace("\nenv:\n", "\nenv:\n  AWS_SECRET_ACCESS_KEY: ${{ secrets.SCCACHE_R2_SECRET_ACCESS_KEY }}\n", 1)
                target.write_text(text)
            else:
                target.write_text(body)
            got = faults(work, data)
            assert any(expect in f for f in got), f"self-test: {label}: not refused ({got})"
            print(f"refused as expected: {label}")
    owner = "o/r/.github/workflows/"
    cases = [
        (owner + "ci.yml@refs/heads/work/a", "refs/heads/work/a", ("cache", "ref/work/a/")),
        (owner + "ci.yml@refs/heads/work/b", "refs/heads/work/b", ("cache", "ref/work/b/")),
        (owner + "ci.yml@refs/heads/next", "refs/heads/next", ("cache", "ref/next/")),
        (owner + "remote-node-build.yml@refs/heads/next", "refs/heads/next", ("plain", None)),
        (owner + "remote-node-build.yml@refs/heads/work/combined-146", "refs/heads/work/combined-146", ("plain", None)),
        (owner + "remote-node-build.yml@refs/heads/work/hosting-cut", "refs/heads/work/hosting-cut", ("plain", None)),
        (owner + "remote-node-build.yml@refs/heads/work/candidate-8", "refs/heads/work/candidate-8", ("plain", None)),
        (owner + "remote-node-build.yml@refs/heads/work/x80", "refs/heads/work/x80", ("cache", "ref/work/x80/")),
        (owner + "ci.yml@refs/heads/main", "refs/heads/main", ("plain", None)),
        (owner + "ci.yml@refs/pull/7/merge", "refs/pull/7/merge", ("plain", None)),
        (owner + "ci.yml@refs/tags/v1", "refs/tags/v1", ("plain", None)),
        (owner + "publish-ryeosd.yml@refs/heads/work/a", "refs/heads/work/a", ("plain", None)),
    ]
    for workflow_ref, ref, (want, prefix) in cases:
        got, detail = select(data, workflow_ref, ref)
        assert got == want, f"self-test: select {workflow_ref}: {got} {detail}, wanted {want}"
        if prefix is not None:
            assert detail == prefix, f"self-test: select {workflow_ref}: prefix {detail}, wanted {prefix}"
        print(f"select as expected: {workflow_ref.removeprefix(owner)} -> {got} {detail}")
    a = select(data, owner + "ci.yml@refs/heads/work/a", "refs/heads/work/a")[1]
    b = select(data, owner + "ci.yml@refs/heads/work/b", "refs/heads/work/b")[1]
    assert not b.startswith(a) and not a.startswith(b), "self-test: one branch's prefix contains another's"
    print("compile cache scope self-test passed")
    return 0


def main(argv: list[str]) -> int:
    root = Path.cwd()
    if argv[1:] == ["check"]:
        return check(root)
    if argv[1:] == ["select"]:
        data = yaml.safe_load(DATA.read_text()) or {}
        decision, detail = select(data, os.environ.get("GITHUB_WORKFLOW_REF", ""), os.environ.get("GITHUB_REF", ""))
        print(f"{decision} {detail}")
        return 0
    if argv[1:] == ["self-test"]:
        return self_test(root)
    print(__doc__ or "usage: sccache-scope.py check|self-test", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
