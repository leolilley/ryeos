#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:22Z:f1d841a2a562606b007a7ef19ed2167bf6d87b529949cd037f4c9f6b9f0a14af:ed25519.9EXrTaFPWLVDWpvUbXXf7GndUpNlBVAJlJHStwrsFcZqOgRxkGBQY0PO3X5t5+iX30ZzjmyOmKF2ZhcyAss4Bw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Keeps the shared compile cache out of release and publish builds, and keeps
# its write keys on next. Reads sccache-scope.yaml beside this file:
#   - a workflow not listed there names no sccache, RUSTC_WRAPPER or SCCACHE_;
#   - a listed workflow's plain_rustc_jobs name none of them either;
#   - an R2 setting (SCCACHE_R2_*) appears only as an r2-* input of a
#     sccache-or-plain step, so no environment and no other action gets it;
#   - a write key (SCCACHE_R2_WRITE_*) appears only in a job that carries the
#     scope's environment line, so only runs on next can resolve it.
# And decides, for one run, whether it writes, reads or builds plain.
#
# Usage (from a checkout of this repository):
#   sccache-scope.py check       check .github/workflows
#   sccache-scope.py select      for this run (GITHUB_WORKFLOW_REF, GITHUB_REF):
#                                prints `write <prefix>`, `read <prefix>` or
#                                `plain <why>`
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
ACTION = "./.github/actions/sccache-or-plain"
NAMES = re.compile(r"sccache|RUSTC_WRAPPER|SCCACHE_", re.IGNORECASE)
R2 = re.compile(r"SCCACHE_R2_")
R2_KEY = re.compile(r"r2-(read|write)-(access-key-id|secret-access-key)|r2-endpoint|r2-bucket")
R2_VALUE = re.compile(r"\$\{\{ (secrets|vars)\.SCCACHE_R2_[A-Z_]+ \}\}")
WRITE = re.compile(r"SCCACHE_R2_WRITE_")
JOB = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")


def load() -> dict:
    return yaml.safe_load(DATA.read_text()) or {}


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


def walk(node, path):
    """Every string in a parsed workflow, with its path of keys and indexes."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield from walk(value, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from walk(value, path + (index,))
    elif isinstance(node, str):
        yield path, node


def r2_faults(name: str, doc: dict, env_expr: str) -> list[str]:
    """R2 settings only as r2-* inputs of a sccache-or-plain step; write keys
    only in a job whose environment is the next-only expression."""
    found = []
    jobs = doc.get("jobs") or {}
    for path, value in walk(doc, ()):
        if not R2.search(value):
            continue
        where = f"{name}: {'.'.join(str(p) for p in path)}"
        ok = (
            len(path) == 6
            and path[0] == "jobs"
            and path[2] == "steps"
            and path[4] == "with"
            and isinstance(path[5], str)
            and R2_KEY.fullmatch(path[5])
            and R2_VALUE.fullmatch(value.strip())
        )
        step = None
        if ok:
            step = jobs[path[1]]["steps"][path[3]]
            ok = isinstance(step, dict) and step.get("uses") == ACTION
        if not ok:
            found.append(f"{where}: an R2 setting outside a sccache-or-plain input")
            continue
        if WRITE.search(value) and (jobs[path[1]] or {}).get("environment") != env_expr:
            found.append(f"{where}: a write key in job {path[1]}, which lacks the next-only environment line")
    return found


def faults(workflows: Path, data: dict) -> list[str]:
    allowed = data.get("workflows") or {}
    env_expr = data["environment_line"].split(": ", 1)[1]
    found = []
    for path in sorted(workflows.glob("*.y*ml")):
        text = path.read_text()
        lines = text.splitlines()
        jobs = job_of_lines(lines)
        entry = allowed.get(path.name)
        plain = set((entry or {}).get("plain_rustc_jobs") or [])
        for number, (line, job) in enumerate(zip(lines, jobs), start=1):
            where = f"{path.name}:{number}"
            if not NAMES.search(line):
                continue
            if entry is None:
                found.append(f"{where}: this workflow may not use the compile cache: {line.strip()}")
            elif job in plain:
                found.append(f"{where}: job {job} builds with plain rustc only: {line.strip()}")
        if entry is not None:
            try:
                doc = yaml.safe_load(text) or {}
            except yaml.YAMLError as error:
                found.append(f"{path.name}: not parseable: {error}")
                continue
            found += r2_faults(path.name, doc, env_expr)
    return found


def select(data: dict, workflow_ref: str, ref: str) -> tuple[str, str]:
    """('write'|'read', prefix) or ('plain', why) for one run."""
    workflow = workflow_ref.split("@", 1)[0].rsplit("/", 1)[-1]
    entry = (data.get("workflows") or {}).get(workflow)
    if entry is None:
        return "plain", f"workflow {workflow or '(unknown)'} may not use the compile cache"
    for pattern in entry.get("plain_refs") or []:
        if fnmatch.fnmatchcase(ref, pattern):
            return "plain", f"{ref} builds with plain rustc in {workflow}"
    if any(fnmatch.fnmatchcase(ref, p) for p in entry.get("write_refs") or []):
        return "write", data["prefix"]
    if any(fnmatch.fnmatchcase(ref, p) for p in entry.get("read_refs") or []):
        return "read", data["prefix"]
    return "plain", f"{ref} is not a ref that may use the compile cache in {workflow}"


def check(root: Path) -> int:
    data = load()
    found = faults(root / ".github" / "workflows", data)
    for line in found:
        print(f"::error::{line}")
    if found:
        return 1
    print(f"compile cache scope: {len(data.get('workflows') or {})} workflows allowed, no fault")
    return 0


def self_test(root: Path) -> int:
    data = load()
    source = root / ".github" / "workflows"
    assert not faults(source, data), f"self-test: the tree itself has faults: {faults(source, data)}"
    step = (
        "      - name: Set up sccache\n"
        f"        uses: {ACTION}\n"
        "        with:\n"
        "          r2-bucket: ${{ vars.SCCACHE_R2_BUCKET }}\n"
    )

    def plant_publish(text: str) -> str:
        return "name: p\non: workflow_dispatch\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n" + step

    def plant_plain_job(text: str) -> str:
        head, sep, rest = text.partition("\n  release-rollover:\n")
        assert sep, "self-test: ci.yml has no release-rollover job"
        return head + sep + rest.replace("    steps:\n", "    steps:\n" + step, 1)

    def plant_env_secret(text: str) -> str:
        return text.replace("\nenv:\n", "\nenv:\n  AWS_SECRET_ACCESS_KEY: ${{ secrets.SCCACHE_R2_READ_SECRET_ACCESS_KEY }}\n", 1)

    def plant_other_action(text: str) -> str:
        line = "          r2-read-secret-access-key: ${{ secrets.SCCACHE_R2_READ_SECRET_ACCESS_KEY }}\n"
        other = "      - name: Third party\n        uses: some/action@0000000000000000000000000000000000000000\n        with:\n" + line
        return text.replace("    steps:\n", "    steps:\n" + other, 1)

    def plant_write_without_env(text: str) -> str:
        env_line = "    " + data["environment_line"] + "\n"
        assert env_line in text, "self-test: remote-cargo.yml has no environment line"
        return text.replace(env_line, "", 1)

    def plant_block_scalar(text: str) -> str:
        other = (
            "      - name: Third party\n        uses: some/action@0000000000000000000000000000000000000000\n"
            "        with:\n          x: |\n            - uses: ./.github/actions/sccache-or-plain\n"
            "              r2-read-secret-access-key: ${{ secrets.SCCACHE_R2_READ_SECRET_ACCESS_KEY }}\n"
        )
        return text.replace("    steps:\n", "    steps:\n" + other, 1)

    plants = [
        ("a publish workflow calls the action", "publish-planted.yml", plant_publish, "may not use the compile cache"),
        ("a plain-rustc job calls the action", "ci.yml", plant_plain_job, "builds with plain rustc only"),
        ("an R2 secret in a workflow environment", "remote-cargo.yml", plant_env_secret, "outside a sccache-or-plain input"),
        ("an R2 secret handed to another action", "remote-cargo.yml", plant_other_action, "outside a sccache-or-plain input"),
        ("an R2 secret inside another action's block scalar", "remote-cargo.yml", plant_block_scalar, "outside a sccache-or-plain input"),
        ("a write key in a job without the next-only environment", "remote-cargo.yml", plant_write_without_env, "lacks the next-only environment line"),
    ]
    for label, name, plant, expect in plants:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for path in source.glob("*.y*ml"):
                shutil.copyfile(path, work / path.name)
            target = work / name
            target.write_text(plant(target.read_text() if target.exists() else ""))
            got = faults(work, data)
            assert any(expect in f for f in got), f"self-test: {label}: not refused ({got})"
            print(f"refused as expected: {label}")
    owner = "o/r/.github/workflows/"
    prefix = data["prefix"]
    cases = [
        ("ci.yml", "refs/heads/next", ("write", prefix)),
        ("ci.yml", "refs/heads/work/a", ("read", prefix)),
        ("remote-cargo.yml", "refs/heads/next", ("write", prefix)),
        ("remote-cargo.yml", "refs/heads/work/a", ("read", prefix)),
        ("remote-node-build.yml", "refs/heads/work/x80", ("read", prefix)),
        ("remote-node-build.yml", "refs/heads/next", ("plain", None)),
        ("remote-node-build.yml", "refs/heads/work/combined-146", ("plain", None)),
        ("remote-node-build.yml", "refs/heads/work/hosting-cut", ("plain", None)),
        ("remote-node-build.yml", "refs/heads/work/candidate-8", ("plain", None)),
        ("ci.yml", "refs/heads/main", ("plain", None)),
        ("ci.yml", "refs/pull/7/merge", ("plain", None)),
        ("ci.yml", "refs/tags/v1", ("plain", None)),
        ("publish-ryeosd.yml", "refs/heads/work/a", ("plain", None)),
    ]
    for workflow, ref, (want, want_prefix) in cases:
        got, detail = select(data, f"{owner}{workflow}@{ref}", ref)
        assert got == want, f"self-test: select {workflow}@{ref}: {got} {detail}, wanted {want}"
        if want_prefix is not None:
            assert detail == want_prefix, f"self-test: select {workflow}@{ref}: prefix {detail}"
        print(f"select as expected: {workflow}@{ref} -> {got} {detail}")
    print("compile cache scope self-test passed")
    return 0


def main(argv: list[str]) -> int:
    root = Path.cwd()
    if argv[1:] == ["check"]:
        return check(root)
    if argv[1:] == ["select"]:
        decision, detail = select(load(), os.environ.get("GITHUB_WORKFLOW_REF", ""), os.environ.get("GITHUB_REF", ""))
        print(f"{decision} {detail}")
        return 0
    if argv[1:] == ["self-test"]:
        return self_test(root)
    print("usage: sccache-scope.py check|select|self-test", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
