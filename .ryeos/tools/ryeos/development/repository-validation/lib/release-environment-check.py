#!/usr/bin/env python3
# ryeos:signed:2026-12-02T05:34:55Z:05a25f34ce6380cd80e9d748f5b955bf7a2611a9832b248e82b35abe336197fa:NVMcS55IyBZSCr4RUiag64MWaecNfdFwDqHO30e7Z4Wk9zUFv6nqd0MUK+0ZXTfwJxOC3+2HXBsuVZ86nPZPAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""Every publishing job of every workflow waits for the release environment.

A job counts as publishing when it holds a write permission (contents,
packages, id-token, attestations; write-all; its own `permissions:` or, when it
declares none, the workflow's) or reads a secret other than GITHUB_TOKEN. Each
such job must name `environment: release` (whose required reviewer approves a
real publish) and run only when not a dry run: its `if:` is a conjunction
(terms joined by &&, no ||) with `!inputs.dry_run` among the terms. A job that
runs on a dry run must not name the release environment. A publishing job that
is meant to run without the reviewer is listed in EXEMPT below with a one-line
reason, printed on every run.

  release-environment-check.py check       check .github/workflows/*.yml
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
# (workflow file, job) -> why it publishes without the release environment.
EXEMPT: dict[tuple[str, str], str] = {
    ("qualify-composition-images.yml", "build"): "pending Leo's decision (decision 89): composition images signed with the publisher key; recommended to take the environment",
    ("qualify-contained-workflow-image.yml", "build"): "pending Leo's decision (decision 89): contained-workflow image signed with the publisher key; recommended to take the environment",
    ("build-controller-from-release.yml", "build"): "no publisher key; builds only from a release that already passed the release approval (the Coordinator, 2 Dec)",
}
WRITE = {"contents", "packages", "id-token", "attestations"}
# Secret name prefixes that confer no publishing authority, with why. A job
# reading only these (and GITHUB_TOKEN) is not publishing on that account.
NON_PUBLISHING_SECRETS = {
    "SCCACHE_R2_": "compile-cache credentials; where they may be read is held by runner-host/lib/sccache-scope.py",
}
SECRET = re.compile(r"secrets\.([A-Za-z0-9_]+)")
# A compile cache can be poisoned by any of its writers, so nothing released is
# built through it: a gated or exempt job must not read its credentials, use its
# action or set its wrapper.
COMPILE_CACHE = re.compile(r"secrets\.SCCACHE_|sccache-or-plain|RUSTC_WRAPPER:\s*[\"']?sccache", re.IGNORECASE)


def guarded(condition) -> bool:
    """True when the job's `if:` is a pure && conjunction with !inputs.dry_run as a term."""
    text = str(condition or "").strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    if "||" in text:
        return False
    terms = [t.strip().strip("()").replace(" ", "") for t in text.split("&&")]
    return "!inputs.dry_run" in terms


def publishing(job: dict, workflow_perms) -> list[str]:
    """Why a job counts as publishing (empty when it does not)."""
    reasons = []
    perms = job["permissions"] if "permissions" in job else (workflow_perms or {})
    if isinstance(perms, dict):
        reasons += [f"{k}: write" for k, v in perms.items() if k in WRITE and v == "write"]
    elif perms == "write-all":
        reasons.append("write-all")
    names = set(SECRET.findall(yaml.safe_dump(job, sort_keys=False)))
    reasons += [
        f"secrets.{n}" for n in sorted(names - {"GITHUB_TOKEN"})
        if not any(n.startswith(prefix) for prefix in NON_PUBLISHING_SECRETS)
    ]
    return reasons


def faults(workflows: Path) -> tuple[list[str], list[str]]:
    """(faults, exemption notes) over every workflow file."""
    found, notes = [], []
    seen_exempt = set()
    for path in sorted(workflows.glob("*.y*ml")):
        doc = yaml.safe_load(path.read_text()) or {}
        workflow_perms = doc.get("permissions")
        for name, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            env = job.get("environment")
            env_name = env.get("name") if isinstance(env, dict) else env
            is_guarded = guarded(job.get("if"))
            why = publishing(job, workflow_perms)
            where = f"{path.name} job {name}"
            key = (path.name, name)
            uses_cache = bool(COMPILE_CACHE.search(yaml.safe_dump(job, sort_keys=False)))
            if uses_cache and (env_name == ENVIRONMENT or key in EXEMPT):
                found.append(f"{where} is a release job (gated or exempt) but uses the compile cache")
            if why and key in EXEMPT:
                seen_exempt.add(key)
                notes.append(f"{where} publishes ({', '.join(why)}) without the environment: {EXEMPT[key]}")
                continue
            if why:
                if env_name != ENVIRONMENT:
                    found.append(f"{where} publishes ({', '.join(why)}) but does not name environment: {ENVIRONMENT}")
                if not is_guarded:
                    found.append(f"{where} publishes but its if: is not a conjunction with !inputs.dry_run")
            elif env_name == ENVIRONMENT and not is_guarded:
                found.append(f"{where} names the release environment but runs on a dry run")
    for key in sorted(set(EXEMPT) - seen_exempt):
        found.append(f"{key[0]} job {key[1]} is listed as exempt but does not publish (or is gone): remove it from EXEMPT")
    return found, notes


def check(root: Path) -> int:
    found, notes = faults(root / ".github" / "workflows")
    for prefix, why in NON_PUBLISHING_SECRETS.items():
        print(f"not publishing: secrets.{prefix}*: {why}")
    for note in notes:
        print(f"exempt: {note}")
    for f in found:
        print(f"::error::{f}")
    if found:
        return 1
    print("release environment: every publishing job waits for it or is listed above; no dry-run job names it")
    return 0


def self_test(root: Path) -> int:
    source = root / ".github" / "workflows"
    assert not faults(source)[0], f"self-test: the tree has faults: {faults(source)[0]}"
    job = (
        "name: p\non: workflow_dispatch\njobs:\n  publish:\n    if: ${{ !inputs.dry_run }}\n{env}"
        "    permissions:\n      contents: write\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n"
    )
    plants = {
        "a publishing job without the environment": (job.format(env=""), "does not name environment"),
        "a publishing job a dry run reaches": (job.replace("if: ${{ !inputs.dry_run }}", "if: ${{ always() }}").format(env="    environment: release\n"), "not a conjunction"),
        "a secret-reading job without the environment": (
            "name: p\non: workflow_dispatch\njobs:\n  sign:\n    if: ${{ !inputs.dry_run }}\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - env:\n          K: ${{ secrets.RYEOS_PUBLISHER_KEY }}\n        run: echo\n", "does not name environment"),
        "an inherited workflow-level write without a secret": (
            "name: p\non: workflow_dispatch\npermissions:\n  packages: write\njobs:\n  push:\n    if: ${{ !inputs.dry_run }}\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n", "does not name environment"),
        "a publishing job outside publish-* names": (
            job.format(env="").replace("name: p", "name: q"), "does not name environment"),
        "a guard widened with || always()": (
            job.replace("if: ${{ !inputs.dry_run }}", "if: ${{ !inputs.dry_run || always() }}").format(env="    environment: release\n"), "not a conjunction"),
        "a release job using the compile cache": (
            job.format(env="    environment: release\n").replace(
                "      - run: echo\n",
                "      - uses: ./.github/actions/sccache-or-plain\n        with:\n          r2-bucket: ${{ vars.SCCACHE_R2_BUCKET }}\n      - run: echo\n"),
            "uses the compile cache"),
        "a dry-run job naming the environment": (
            "name: p\non: workflow_dispatch\njobs:\n  rehearse:\n    if: ${{ inputs.dry_run }}\n    environment: release\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n", "runs on a dry run"),
    }
    for label, (text, expect) in plants.items():
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for p in source.glob("*.y*ml"):
                shutil.copyfile(p, work / p.name)
            target = "qualify-planted.yml" if label == "a publishing job outside publish-* names" else "publish-planted.yml"
            (work / target).write_text(text)
            got = faults(work)[0]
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
