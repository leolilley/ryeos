#!/usr/bin/env python3
# ryeos:signed:2026-12-02T03:12:37Z:bd9b13c28cbed137369a1a7e32a79995564a92786f7e47d24011ff0b2185ee2a:M46raiftvcB9TjqqNGYcKlYZMSLb0tQUexlaRsCwMfNUoJ/plPT8QDUk85TqkOyXVAdj5LPiJKWdfZKhBqcfBw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""Every publishing job of a publish-* workflow waits for the release environment.

A job counts as publishing when it holds a write permission (contents,
packages, id-token, attestations) or reads a secret other than GITHUB_TOKEN.
Each such job must name `environment: release` (whose required reviewer
approves a real publish) and run only when not a dry run (its `if:` names
`!inputs.dry_run`), so a dry-run dispatch never reaches it and never waits.
A job that runs on a dry run must not name the release environment.

  release-environment-check.py check       check .github/workflows/publish-*.yml
  release-environment-check.py self-test   planted faults refused, the tree passes
"""
from __future__ import annotations

import re
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

ENVIRONMENT = "release"
WRITE = {"contents", "packages", "id-token", "attestations"}
SECRET = re.compile(r"secrets\.([A-Za-z0-9_]+)")


def publishing(job: dict) -> list[str]:
    """Why a job counts as publishing (empty when it does not)."""
    reasons = []
    perms = job.get("permissions") or {}
    if isinstance(perms, dict):
        reasons += [f"{k}: write" for k, v in perms.items() if k in WRITE and v == "write"]
    elif perms == "write-all":
        reasons.append("write-all")
    names = set(SECRET.findall(yaml.safe_dump(job)))
    reasons += [f"secrets.{n}" for n in sorted(names - {"GITHUB_TOKEN"})]
    return reasons


def faults(workflows: Path) -> list[str]:
    found = []
    for path in sorted(workflows.glob("publish-*.y*ml")):
        doc = yaml.safe_load(path.read_text()) or {}
        for name, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            env = job.get("environment")
            env_name = env.get("name") if isinstance(env, dict) else env
            guarded = "!inputs.dry_run" in str(job.get("if", "")).replace(" ", "")
            why = publishing(job)
            where = f"{path.name} job {name}"
            if why:
                if env_name != ENVIRONMENT:
                    found.append(f"{where} publishes ({', '.join(why)}) but does not name environment: {ENVIRONMENT}")
                if not guarded:
                    found.append(f"{where} publishes but its if: does not exclude a dry run (!inputs.dry_run)")
            elif env_name == ENVIRONMENT and not guarded:
                found.append(f"{where} names the release environment but runs on a dry run")
    return found


def check(root: Path) -> int:
    found = faults(root / ".github" / "workflows")
    for f in found:
        print(f"::error::{f}")
    if found:
        return 1
    print("release environment: every publishing job of the publish-* workflows waits for it; no dry-run job does")
    return 0


def self_test(root: Path) -> int:
    source = root / ".github" / "workflows"
    assert not faults(source), f"self-test: the tree has faults: {faults(source)}"
    job = (
        "name: p\non: workflow_dispatch\njobs:\n  publish:\n    if: ${{ !inputs.dry_run }}\n{env}"
        "    permissions:\n      contents: write\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n"
    )
    plants = {
        "a publishing job without the environment": (job.format(env=""), "does not name environment"),
        "a publishing job a dry run reaches": (job.replace("if: ${{ !inputs.dry_run }}", "if: ${{ always() }}").format(env="    environment: release\n"), "does not exclude a dry run"),
        "a secret-reading job without the environment": (
            "name: p\non: workflow_dispatch\njobs:\n  sign:\n    if: ${{ !inputs.dry_run }}\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - env:\n          K: ${{ secrets.RYEOS_PUBLISHER_KEY }}\n        run: echo\n", "does not name environment"),
        "a dry-run job naming the environment": (
            "name: p\non: workflow_dispatch\njobs:\n  rehearse:\n    if: ${{ inputs.dry_run }}\n    environment: release\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n", "runs on a dry run"),
    }
    for label, (text, expect) in plants.items():
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for p in source.glob("*.y*ml"):
                shutil.copyfile(p, work / p.name)
            (work / "publish-planted.yml").write_text(text)
            got = faults(work)
            assert any(expect in f for f in got), f"self-test: {label}: not refused ({got})"
            print(f"refused as expected: {label}")
    print("release environment self-test passed")
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if args == ["check"]:
        sys.exit(check(Path.cwd()))
    if args == ["self-test"]:
        sys.exit(self_test(Path.cwd()))
    print(__doc__, file=sys.stderr)
    sys.exit(2)
