#!/usr/bin/env python3
# ryeos:signed:2026-12-22T18:12:05Z:34c7b7090a6fb7b0891e3d13a2248bb317f4cd78e4ffc8ba4f043e395eeba875:ed25519.onS6T5HP/w5kKRIbT+QDA6Zmrz5cucFelf7Su0rCMCnjU4j5GB1lCgMDaHP2erVR4hxACjYa7hXrexHGIkATBQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""reuse-merge-check.py --repo OWNER/NAME --sha SHA [--args-file PATH]

Decides whether the next-verdict job may take a green merge check as its compile. Prints
`reused=true` or `reused=false` and `reason=...` (plus `run`, `head`, `tree` when true) as
GITHUB_OUTPUT lines, and always exits 0: any doubt is `reused=false`, and the job then compiles.

A Remote cargo run is taken only when ALL hold:
  - it is a completed `workflow_dispatch` run of remote-cargo.yml with conclusion success;
  - its head commit's tree equals the pushed commit's tree (the tree, not the sha alone);
  - its log's cargo line is exactly `cargo check ` plus the content of the arguments file at the
    pushed tree (one source for the arguments: .github/merge-check-cargo-args);
  - its steps "Restore next's bundle state" and "Refresh the bundles from this branch" were
    skipped (bundles=none), read from the run's jobs; a run whose steps cannot be read is refused;
  - no other completed run on that same tree and line failed.
The compile is the only thing taken: the secret scan and the policy checks stay in the job.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

BUNDLE_STEPS = ("Restore next's bundle state", "Refresh the bundles from this branch")
WORKFLOW = "remote-cargo.yml"
CANDIDATES = 60


def expected_line(args_text: str) -> str:
    return "cargo check " + " ".join(args_text.split())


def log_cargo_line(log: str) -> str | None:
    """The first `cargo check ...` line a run logged, as remote-cargo.yml prints it."""
    for raw in log.splitlines():
        found = re.search(r"Z (cargo check(?: .*)?)$", raw.rstrip())
        if found:
            return " ".join(found.group(1).split())
    return None


def bundles_skipped(jobs: dict) -> bool:
    seen = set()
    for job in jobs.get("jobs", []):
        for step in job.get("steps", []):
            if step.get("name") in BUNDLE_STEPS:
                if step.get("conclusion") != "skipped":
                    return False
                seen.add(step["name"])
    return seen == set(BUNDLE_STEPS)


def decide(sha_tree: str, expected: str, runs: list[dict], tree_of, log_of, jobs_of) -> dict:
    """Pure decision. `runs` are remote-cargo workflow_dispatch runs (API objects), any state."""
    proved = None
    for run in runs:
        if run.get("event") != "workflow_dispatch" or run.get("status") != "completed":
            continue
        if run.get("conclusion") not in ("success", "failure"):
            continue
        tree = tree_of(run["head_sha"])
        if tree != sha_tree:
            continue
        line = log_cargo_line(log_of(run["id"]) or "")
        if line is None:
            if run["conclusion"] == "success":
                return {"reused": False, "reason": f"run {run['id']} has an unreadable log"}
            continue
        if line != expected:
            continue
        if run["conclusion"] == "failure":
            return {"reused": False, "reason": f"run {run['id']} on this tree and line failed"}
        if proved is None:
            if not bundles_skipped(jobs_of(run["id"]) or {}):
                return {"reused": False, "reason": f"run {run['id']} used a bundle overlay or its steps are unreadable"}
            proved = run
    if proved is None:
        return {"reused": False, "reason": "no green merge check on this tree with this cargo line"}
    return {"reused": True, "run": proved["id"], "head": proved["head_sha"], "tree": sha_tree,
            "reason": f"compile proved by merge check run {proved['id']}"}


def gh_json(path: str):
    out = subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--args-file", default=".github/merge-check-cargo-args")
    options = parser.parse_args()
    try:
        expected = expected_line(open(options.args_file).read())
        sha_tree = subprocess.run(["git", "rev-parse", f"{options.sha}^{{tree}}"], check=True,
                                  capture_output=True, text=True).stdout.strip()
        runs = gh_json(f"repos/{options.repo}/actions/workflows/{WORKFLOW}/runs"
                       f"?event=workflow_dispatch&status=completed&per_page={CANDIDATES}")["workflow_runs"]
        trees: dict[str, str] = {}

        def tree_of(head: str) -> str:
            if head not in trees:
                trees[head] = gh_json(f"repos/{options.repo}/git/commits/{head}")["tree"]["sha"]
            return trees[head]

        def log_of(run_id: int) -> str:
            return subprocess.run(["gh", "run", "view", str(run_id), "--repo", options.repo, "--log"],
                                  check=True, capture_output=True, text=True).stdout

        def jobs_of(run_id: int) -> dict:
            return gh_json(f"repos/{options.repo}/actions/runs/{run_id}/jobs?per_page=100")

        result = decide(sha_tree, expected, runs, tree_of, log_of, jobs_of)
    except Exception as error:  # any doubt compiles
        result = {"reused": False, "reason": f"lookup failed: {type(error).__name__}"}
    lines = [f"{key}={value}" for key, value in result.items()]
    for line in lines:
        print(line)
    target = os.environ.get("GITHUB_OUTPUT")
    if target:
        with open(target, "a") as handle:
            handle.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
