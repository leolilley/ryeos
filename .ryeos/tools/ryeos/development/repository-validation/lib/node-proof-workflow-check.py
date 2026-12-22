#!/usr/bin/env python3
# ryeos:signed:2026-12-22T12:22:37Z:ede144f212e08ab9a67c0caf31d978e1126ce04af5839f1de93b1c6d9706f8a6:ed25519./mQNAJUT8f0yoeUa2/IR3k33uZJ/E3ZOdNoXFgiAt3Xlb6OHXEhQXTEVWNwvo2smYEERzojTWXrp0FJQWo5uBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI validation helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Static check of .github/workflows/node-proof.yml, the workflow that runs a
# checked-in proof script against throwaway nodes. It must stay a
# dispatch-only, read-only, secret-free, publish-free workflow whose one
# artifact is its logs directory. The file is parsed with yaml.safe_load and
# refused when:
#   - it has any trigger but workflow_dispatch (pull_request_target is named);
#   - its text contains `secrets.` or `secrets: inherit`, or names `id-token`;
#   - the workflow holds any permission but `contents: read`, or a job holds
#     any but `contents: read`, except that the job `node-proof`, which
#     downloads the CI build a dispatch names, may also hold `actions: read`;
#   - a job calls a reusable workflow (`uses:` at job level);
#   - a run step contains `git push`, `gh release`, `gh workflow run` or
#     `publish-`;
#   - an upload-artifact path is anything but the logs directory or a path
#     below it, or names an app root, `.ryeos` or `keys`.
#
# Usage (from a checkout of this repository):
#   node-proof-workflow-check.py check       check the real workflow
#   node-proof-workflow-check.py self-test   check refuses planted faults and
#                                            accepts the real workflow
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[6]
WORKFLOW = ROOT / ".github" / "workflows" / "node-proof.yml"
LOGS_DIR = "${{ runner.temp }}/node-proof-logs"
FORBIDDEN_RUN = [
    (re.compile(r"git\s+push"), "git push"),
    (re.compile(r"gh\s+release"), "gh release"),
    (re.compile(r"gh\s+workflow\s+run"), "gh workflow run"),
    (re.compile(r"publish-"), "publish-"),
]
FORBIDDEN_SEGMENTS = {".ryeos", "keys", "app", ".."}


def triggers(doc):
    # YAML 1.1 reads the key `on` as the boolean True.
    value = doc.get("on", doc.get(True))
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value]
    if isinstance(value, dict):
        return [str(key) for key in value]
    return []


# The one job that reads another run's artifact, so the one job that may hold
# `actions: read`.
DOWNLOADING_JOB = "node-proof"


def permission_faults(where, permissions, allowed=({"contents": "read"},)):
    if permissions in allowed:
        return []
    return [f"{where}: permissions must be exactly `contents: read`, found {permissions!r}"]


def upload_path_faults(where, path):
    found = []
    for line in str(path).splitlines():
        line = line.strip()
        if not line:
            continue
        if line != LOGS_DIR and not line.startswith(LOGS_DIR + "/"):
            found.append(f"{where}: upload path {line!r} is outside the logs directory {LOGS_DIR}")
            continue
        segments = set(line[len(LOGS_DIR):].split("/"))
        bad = segments & FORBIDDEN_SEGMENTS
        if bad or re.search(r"app[-_]?root", line):
            found.append(f"{where}: upload path {line!r} names an app root, .ryeos or keys")
    return found


def faults(text):
    found = []
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as error:
        return [f"the workflow does not parse: {error}"]
    if not isinstance(doc, dict):
        return ["the workflow is not a mapping"]

    for trigger in triggers(doc):
        if trigger == "pull_request_target":
            found.append("trigger pull_request_target is refused: only workflow_dispatch is allowed")
        elif trigger != "workflow_dispatch":
            found.append(f"trigger {trigger} is refused: only workflow_dispatch is allowed")
    if "workflow_dispatch" not in triggers(doc):
        found.append("the workflow is not triggered by workflow_dispatch")

    if re.search(r"secrets\.", text):
        found.append("the text references `secrets.`")
    if re.search(r"secrets\s*:\s*inherit", text):
        found.append("the text passes `secrets: inherit`")
    if re.search(r"id-token", text):
        found.append("the text names id-token")

    found += permission_faults("workflow", doc.get("permissions"))
    for job_name, job in (doc.get("jobs") or {}).items():
        where = f"job {job_name}"
        if "permissions" in job:
            found += permission_faults(
                where,
                job["permissions"],
                allowed=(
                    ({"contents": "read"}, {"contents": "read", "actions": "read"})
                    if job_name == DOWNLOADING_JOB
                    else ({"contents": "read"},)
                ),
            )
        if "uses" in job:
            found.append(f"{where}: calls a reusable workflow (job-level uses)")
        for number, step in enumerate(job.get("steps") or [], 1):
            at = f"{where} step {number}"
            run = step.get("run")
            if isinstance(run, str):
                for pattern, label in FORBIDDEN_RUN:
                    if pattern.search(run):
                        found.append(f"{at}: a run step contains `{label}`")
            if str(step.get("uses", "")).startswith("actions/upload-artifact@"):
                found += upload_path_faults(at, (step.get("with") or {}).get("path", ""))
    return found


def check():
    found = faults(WORKFLOW.read_text())
    for line in found:
        print(f"node-proof-workflow-check: {line}", file=sys.stderr)
    if found:
        return 1
    print("node-proof workflow: dispatch-only, read-only, no secrets, logs-only artifact")
    return 0


def self_test():
    real = WORKFLOW.read_text()
    if faults(real):
        print(f"self-test: the real workflow is refused: {faults(real)}", file=sys.stderr)
        return 1
    plants = [
        ("pull_request_target", real.replace("  workflow_dispatch:", "  pull_request_target:\n  workflow_dispatch:", 1), "pull_request_target"),
        ("a secret", real + "# ${{ secrets.TOKEN }}\n", "secrets."),
        ("write permission", real.replace("contents: read", "contents: write", 1), "permissions"),
        ("an artifact of the app root", real.replace("${{ runner.temp }}/node-proof-logs\n          if-no", "${{ env.TMPDIR }}/node-proof/1/app\n          if-no"), "outside the logs directory"),
        ("a git push", real.replace("echo \"NODE_PROOF_NODES", "git push origin x\n          echo \"NODE_PROOF_NODES", 1), "git push"),
    ]
    for label, text, expected in plants:
        if text == real:
            print(f"self-test: the plant `{label}` changed nothing", file=sys.stderr)
            return 1
        if not any(expected in line for line in faults(text)):
            print(f"self-test: the plant `{label}` was not refused", file=sys.stderr)
            return 1
    print(f"node-proof workflow check self-test: the real workflow passes, {len(plants)} planted faults refused")
    return 0


def main(argv):
    if argv == ["check"]:
        return check()
    if argv == ["self-test"]:
        return self_test()
    print("usage: node-proof-workflow-check.py check|self-test", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
