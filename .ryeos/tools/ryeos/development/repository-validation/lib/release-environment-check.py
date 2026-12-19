#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:21Z:60f6788277d9b71e8d736f6f27bdebe14a17b2470eda63aeb76b8a7855a103a3:ed25519.PLsf3ikRHMAEYcQ/pGK1Pc0SFQbM56zxKpZMZuxFkokndPwVOyB+cNaI6sGnWbrH8MPaflt3ZKMEH06DZHFLDg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""Every publishing job of every workflow names the release environment.

A job counts as publishing when it holds a write permission (contents,
packages, id-token, attestations; write-all; its own `permissions:` or, when it
declares none, the workflow's) or reads a secret other than GITHUB_TOKEN. Each
such job must name `environment: release` (the environment that holds the
publishing secrets) and, in a workflow with a dry-run mode, run only when not a dry
run: its `if:` is a conjunction (terms joined by &&, no ||) with
`!inputs.dry_run` among the terms. A workflow has a dry-run mode when it
declares a `dry_run` input or any of it reads `inputs.dry_run`; one without it
has no dry run to keep out, so every run uses the environment (printed).
A job that runs on a dry run must not name the release environment. A publishing job that
is meant to run without the environment is listed in EXEMPT below with a one-line
reason, printed on every run.

The check also refuses any read of a release secret (RELEASE_SECRETS, today
RYEOS_PUBLISHER_KEY) outside `environment: release`: in a job's step env,
`with:`, `run:`, job env or container, in an EXEMPT job (exemption never covers
the key), in a workflow-level `env:` (inherited by every job), and by a job that
calls a reusable workflow with `secrets: inherit` or maps a release secret (a
called workflow cannot be put behind the environment by its caller). It cannot
see GitHub's secret store: that the key lives only in the release environment is
confirmed read-only by the Coordinator, not by this check.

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
    ("build-controller-from-release.yml", "build"): "no publisher key; builds only from a release that already published (the Coordinator, 2 Dec)",
    ("qualify-composition-images.yml", "build"): "dev key only, no release secret; outputs are dev-signed candidates, never promotable to an official release (ruling 1.185)",
}
# Secrets that live only in the release environment: no job may read one
# without naming that environment, and none may sit in a workflow-level env.
RELEASE_SECRETS = {"RYEOS_PUBLISHER_KEY"}
WRITE = {"contents", "packages", "id-token", "attestations"}
# Secret name prefixes that confer no publishing authority, with why. A job
# reading only these (and GITHUB_TOKEN) is not publishing on that account.
NON_PUBLISHING_SECRETS = {
    "SCCACHE_R2_": "compile-cache credentials; where they may be read is held by runner-host/lib/sccache-scope.py",
}
# GitHub reads context and secret names case-insensitively, so names are
# matched without case and compared upper-cased.
# Whitespace may sit between `secrets` and the `.` or `[` that names one.
SECRET = re.compile(r"\bsecrets\s*\.\s*([A-Za-z0-9_]+)|\bsecrets\s*\[\s*['\"]([A-Za-z0-9_]+)['\"]\s*\]", re.IGNORECASE)
# The secrets context read whole (toJSON(secrets)) or by a computed name
# (secrets[format(...)]): every secret the job can see, none of them named.
WHOLE_SECRETS = re.compile(r"\bsecrets\b(?!\s*\.\s*[A-Za-z0-9_]|\s*\[\s*['\"][A-Za-z0-9_]+['\"]\s*\])", re.IGNORECASE)


def expressions(text: str) -> list[str]:
    """The bodies of `${{ ... }}` in text. A `}}` inside a single-quoted literal
    (quotes doubled to escape) does not end the expression; an unclosed one runs
    to the end of the text."""
    found, i = [], 0
    while (start := text.find("${{", i)) != -1:
        j, quoted = start + 3, False
        while j < len(text):
            if quoted:
                if text[j] == "'":
                    if text[j + 1 : j + 2] == "'":
                        j += 1
                    else:
                        quoted = False
            elif text[j] == "'":
                quoted = True
            elif text.startswith("}}", j):
                break
            j += 1
        found.append(text[start + 3 : j])
        i = j + 2
    return found


def strings(node) -> list[str]:
    """Every string in a parsed YAML node, keys and values, as written (no re-quoting)."""
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in strings(k) + strings(v)]
    if isinstance(node, list):
        return [s for item in node for s in strings(item)]
    return []


def text_of(node) -> str:
    return "\n".join(strings(node))


def secret_names(node) -> set[str]:
    return {(a or b).upper() for a, b in SECRET.findall(text_of(node))}


def whole_secrets(node) -> bool:
    """True when an expression (`${{ }}` or an `if:` value) reads the secrets context whole or by a computed name."""
    exprs = [e for s in strings(node) for e in expressions(s)]
    if isinstance(node, dict) and isinstance(node.get("if"), str):
        exprs.append(node["if"])
    return any(WHOLE_SECRETS.search(e) for e in exprs)

# A compile cache can be poisoned by any of its writers, so nothing released is
# built through it: a gated or exempt job must not read its credentials, use its
# action or set its wrapper.
COMPILE_CACHE_TEXT = re.compile(r"sccache-or-plain|RUSTC_WRAPPER\s*[:=]\s*[\"']?sccache", re.IGNORECASE)


def env_sets_sccache(node) -> bool:
    """True when any mapping under node sets RUSTC_WRAPPER to sccache."""
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str) and k.upper() == "RUSTC_WRAPPER" and "sccache" in str(v).lower():
                return True
            if env_sets_sccache(v):
                return True
    if isinstance(node, list):
        return any(env_sets_sccache(item) for item in node)
    return False


def uses_compile_cache(job) -> bool:
    """The job reads the cache's credentials, uses its action or sets its wrapper."""
    if any(n.startswith("SCCACHE_") for n in secret_names(job)):
        return True
    return bool(COMPILE_CACHE_TEXT.search(text_of(job))) or env_sets_sccache(job)


def guarded(condition) -> bool:
    """True when the job's `if:` is a pure && conjunction with !inputs.dry_run as a term."""
    text = str(condition or "").strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    if "||" in text:
        return False
    terms = [t.strip().strip("()").replace(" ", "") for t in text.split("&&")]
    return "!inputs.dry_run" in terms


def has_dry_run(doc: dict, text: str) -> bool:
    """True when the workflow declares a dry_run input or reads inputs.dry_run anywhere."""
    triggers = doc.get("on", doc.get(True)) or {}
    if isinstance(triggers, dict):
        for trigger in triggers.values():
            if isinstance(trigger, dict) and "dry_run" in (trigger.get("inputs") or {}):
                return True
    return "inputs.dry_run" in text


def publishing(job: dict, workflow_perms) -> list[str]:
    """Why a job counts as publishing (empty when it does not)."""
    reasons = []
    perms = job["permissions"] if "permissions" in job else (workflow_perms or {})
    if isinstance(perms, dict):
        reasons += [f"{k}: write" for k, v in perms.items() if k in WRITE and v == "write"]
    elif perms == "write-all":
        reasons.append("write-all")
    names = secret_names(job)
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
        text = path.read_text()
        doc = yaml.safe_load(text) or {}
        workflow_perms = doc.get("permissions")
        dry_run_mode = has_dry_run(doc, text)
        if whole_secrets(doc.get("env") or {}):
            found.append(f"{path.name} reads the secrets context whole or by a computed name in a workflow-level env:")
        for n in sorted(secret_names(doc.get("env") or {}) & RELEASE_SECRETS):
            found.append(f"{path.name} reads secrets.{n} in a workflow-level env: (inherited by every job, outside environment: {ENVIRONMENT})")
        for name, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            env = job.get("environment")
            env_name = env.get("name") if isinstance(env, dict) else env
            is_guarded = guarded(job.get("if")) or not dry_run_mode
            why = publishing(job, workflow_perms)
            where = f"{path.name} job {name}"
            key = (path.name, name)
            if whole_secrets(job) or any(whole_secrets(step) for step in job.get("steps") or [] if isinstance(step, dict)):
                found.append(f"{where} reads the secrets context whole or by a computed name (toJSON(secrets), secrets[<expression>]): name each secret it needs")
            for n in sorted(secret_names(job) & RELEASE_SECRETS):
                if env_name != ENVIRONMENT:
                    found.append(f"{where} reads secrets.{n} without environment: {ENVIRONMENT}")
            if "uses" in job:
                passed = job.get("secrets")
                if passed == "inherit":
                    found.append(f"{where} calls a reusable workflow with secrets: inherit (a called workflow cannot be put behind environment: {ENVIRONMENT})")
                elif isinstance(passed, dict) and secret_names(passed) & RELEASE_SECRETS:
                    found.append(f"{where} maps a release secret in secrets: to a reusable workflow (a called workflow cannot be put behind environment: {ENVIRONMENT})")
            uses_cache = uses_compile_cache(job) or env_sets_sccache(doc.get("env") or {})
            if uses_cache and (env_name == ENVIRONMENT or key in EXEMPT):
                found.append(f"{where} is a release job (gated or exempt) but uses the compile cache")
            if why and key in EXEMPT:
                seen_exempt.add(key)
                notes.append(f"exempt: {where} publishes ({', '.join(why)}) without the environment: {EXEMPT[key]}")
                continue
            if why:
                if env_name != ENVIRONMENT:
                    found.append(f"{where} publishes ({', '.join(why)}) but does not name environment: {ENVIRONMENT}")
                if not is_guarded:
                    found.append(f"{where} publishes but its if: is not a conjunction with !inputs.dry_run")
                elif env_name == ENVIRONMENT and not dry_run_mode:
                    notes.append(f"gated, no dry-run mode: {where} publishes ({', '.join(why)}); every run uses the release environment")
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
        print(note)
    for f in found:
        print(f"::error::{f}")
    if found:
        return 1
    print("release environment: every publishing job names it or is listed above; no dry-run job names it")
    return 0


def self_test(root: Path) -> int:
    source = root / ".github" / "workflows"
    assert not faults(source)[0], f"self-test: the tree has faults: {faults(source)[0]}"
    job = (
        "name: p\non:\n  workflow_dispatch:\n    inputs:\n      dry_run:\n        type: boolean\njobs:\n  publish:\n    if: ${{ !inputs.dry_run }}\n{env}"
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
        "a publishing job without the environment in a workflow with no dry-run mode": (
            "name: p\non: workflow_dispatch\njobs:\n  build:\n    permissions:\n      packages: write\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n", "does not name environment"),
        "a dry-run job naming the environment": (
            "name: p\non: workflow_dispatch\njobs:\n  rehearse:\n    if: ${{ inputs.dry_run }}\n    environment: release\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n", "runs on a dry run"),
    }
    leak = "name: p\non: workflow_dispatch\n{top}jobs:\n  sign:\n{job}"
    steps = "    runs-on: ubuntu-latest\n    steps:\n      - {step}\n"
    key = "${{ secrets.RYEOS_PUBLISHER_KEY }}"
    reads = "reads secrets.RYEOS_PUBLISHER_KEY without environment: release"
    plants.update({
        "a release secret in a step env": (leak.format(top="", job=steps.format(step=f"env:\n          K: {key}\n        run: echo")), reads),
        "a release secret in a with: input": (leak.format(top="", job=steps.format(step=f"uses: ./.github/actions/x\n        with:\n          k: {key}")), reads),
        "a release secret in a run: line": (leak.format(top="", job=steps.format(step=f"run: echo {key}")), reads),
        "a release secret in a job-level env": (leak.format(top="", job=f"    env:\n      K: {key}\n" + steps.format(step="run: echo")), reads),
        "a release secret in a workflow-level env (inherited)": (leak.format(top=f"env:\n  K: {key}\n", job=steps.format(step="run: echo")), "in a workflow-level env:"),
        "secrets: inherit to a reusable workflow": (leak.format(top="", job="    uses: ./.github/workflows/x.yml\n    secrets: inherit\n"), "secrets: inherit"),
        "a release secret mapped into a reusable workflow": (leak.format(top="", job=f"    uses: ./.github/workflows/x.yml\n    secrets:\n      k: {key}\n"), "maps a release secret in secrets:"),
        "an exempt-listed job reading a release secret": (leak.replace("  sign:", "  build:").format(top="", job=steps.format(step=f"env:\n          K: {key}\n        run: echo")), reads),
        "a release secret by index inside a multiline run: block": (leak.format(top="", job=steps.format(
            step="run: |\n          echo \"${{ secrets['RYEOS_PUBLISHER_KEY'] }}\" > k\n          echo done")), reads),
        "a release secret named in lower case": (leak.format(top="", job=steps.format(step="run: echo ${{ secrets.ryeos_publisher_key }}")), reads),
        "a release secret in mixed case by index, in an exempt-listed job": (leak.replace("  sign:", "  build:").format(top="", job=steps.format(
            step="run: |\n          echo \"${{ Secrets['Ryeos_Publisher_Key'] }}\"\n          echo done")), reads),
        "the secrets context whole in a step env": (leak.format(top="", job=steps.format(step="env:\n          ALL: ${{ toJSON(secrets) }}\n        run: echo")), "whole or by a computed name"),
        "a secret by a computed name": (leak.format(top="", job=steps.format(step="run: echo ${{ secrets[format('{0}_KEY', 'RYEOS_PUBLISHER')] }}")), "whole or by a computed name"),
        "the secrets context whole in a step if:": (leak.format(top="", job=steps.format(step="if: contains(toJSON(secrets), 'x')\n        run: echo")), "whole or by a computed name"),
        "a release secret with whitespace before the dot": (leak.format(top="", job=steps.format(step="run: echo ${{ secrets .RYEOS_PUBLISHER_KEY }}")), reads),
        "a release secret with whitespace before the index, in an exempt-listed job": (leak.replace("  sign:", "  build:").format(top="", job=steps.format(
            step="run: echo ${{ secrets  [ 'RYEOS_PUBLISHER_KEY' ] }}")), reads),
        "the secrets context whole after a quoted }} in the same expression": (leak.format(top="", job=steps.format(
            step="run: echo ${{ format('{0}}}', 'x') && toJSON(secrets) }}")), "whole or by a computed name"),
        "a release job reading a compile-cache secret by index in a multiline run:": (
            job.format(env="    environment: release\n").replace(
                "      - run: echo\n",
                "      - run: |\n          echo \"${{ secrets['SCCACHE_R2_KEY'] }}\"\n          echo done\n"),
            "uses the compile cache"),
        "a release job with RUSTC_WRAPPER=sccache in its env": (
            job.format(env="    environment: release\n    env:\n      rustc_wrapper: sccache\n"), "uses the compile cache"),
        "a release job under a workflow-level RUSTC_WRAPPER=sccache": (
            job.format(env="    environment: release\n").replace("jobs:\n", "env:\n  RUSTC_WRAPPER: sccache\njobs:\n", 1), "uses the compile cache"),
        "the secrets context whole in a workflow-level env": (leak.format(top="env:\n  ALL: ${{ toJSON(secrets) }}\n", job=steps.format(step="run: echo")), "whole or by a computed name in a workflow-level env"),
    })
    for label, (text, expect) in plants.items():
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for p in source.glob("*.y*ml"):
                shutil.copyfile(p, work / p.name)
            target = "qualify-planted.yml" if label == "a publishing job outside publish-* names" else "publish-planted.yml"
            if label.startswith("an exempt-listed") or "exempt-listed job" in label:
                target = "build-controller-from-release.yml"
            (work / target).write_text(text)
            got = faults(work)[0]
            assert any(expect in f for f in got), f"self-test: {label}: not refused ({got})"
            print(f"refused as expected: {label}")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for p in source.glob("*.y*ml"):
            shutil.copyfile(p, work / p.name)
        (work / "qualify-planted.yml").write_text(
            "name: q\non: workflow_dispatch\njobs:\n  build:\n    runs-on: ubuntu-latest\n    environment: release\n"
            "    permissions:\n      packages: write\n    steps:\n      - run: echo\n")
        got, notes = faults(work)
        assert not got, f"self-test: a gated job in a workflow with no dry-run mode was refused ({got})"
        assert any("qualify-planted.yml job build" in n and "every run uses the release environment" in n for n in notes), notes
        print("accepted as expected: a gated job in a workflow with no dry-run mode (every run uses the environment, printed)")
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
