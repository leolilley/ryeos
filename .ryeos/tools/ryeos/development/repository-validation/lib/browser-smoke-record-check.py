#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:21Z:3368e59c0cc723ef3db0971de33f09f34d85df3ba3b665deec390fcdc258681d:ed25519.yaIvwHxPUCDjObdCzIEzUVx1Mb0cV52zGTzVh1sgOQ+vh0LHHgxOVeFC3dhBzb9UaJNGVNf9WPkZ6ypgAEvyBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI validation helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Static check of the browser-smoke job in .github/workflows/ci.yml. The job
# skips its smoke on a push to next when no UI path changed since the last
# commit the smoke passed on, so that record must be written by a pass alone:
#   - the steps that write or save the record run only on success() of a push
#     that ran the smoke, and come after the step that runs it;
#   - no other step saves a cache under the record's key;
#   - the range is judged from the record, checked to be an ancestor, never
#     from the push event's earlier commit.
#
# Usage (from a checkout of this repository):
#   browser-smoke-record-check.py check
import sys
from pathlib import Path

import yaml

WORKFLOW = Path(__file__).resolve().parents[6] / ".github/workflows/ci.yml"
JOB = "browser-smoke"
SMOKE = "Exercise the browser client"
RECORD = "browser-smoke-passed"
REQUIRED = ("success()", "github.event_name == 'push'", "steps.ui.outputs.run != 'false'")
FORBIDDEN = ("always()", "failure()", "cancelled()", "||")


def faults(text):
    steps = yaml.safe_load(text).get("jobs", {}).get(JOB, {}).get("steps")
    if not steps:
        return [f"no {JOB} job with steps"]
    found = []
    names = [step.get("name") for step in steps]
    if SMOKE not in names:
        return [f"no step named {SMOKE!r}"]
    smoke_at = names.index(SMOKE)
    if steps[smoke_at].get("continue-on-error"):
        found.append("the smoke step may not continue on error")
    writers = []
    for index, step in enumerate(steps):
        writes = "> \"$RECORD\"" in step.get("run", "")
        saves = str(step.get("uses", "")).startswith(("actions/cache/save@", "actions/cache@")) and RECORD in str(
            step.get("with", {})
        )
        if not (writes or saves):
            continue
        writers.append("write" if writes else "save")
        condition = str(step.get("if", ""))
        label = step.get("name", f"step {index}")
        if index < smoke_at:
            found.append(f"{label}: records before the smoke runs")
        for part in REQUIRED:
            if part not in condition:
                found.append(f"{label}: its condition lacks {part}")
        for part in FORBIDDEN:
            if part in condition:
                found.append(f"{label}: its condition holds {part}")
    if sorted(writers) != ["save", "write"]:
        found.append(f"expected one step writing and one saving the record, found {writers}")
    judge = next((step.get("run", "") for step in steps if step.get("id") == "ui"), "")
    if "git merge-base --is-ancestor" not in judge:
        found.append("the range is not checked to start at an ancestor")
    if "github.event.before" in str(steps):
        found.append("the range is judged from github.event.before")
    return found


def main(argv):
    if argv[1:] != ["check"]:
        print("usage: browser-smoke-record-check.py check", file=sys.stderr)
        return 2
    found = faults(WORKFLOW.read_text())
    for line in found:
        print(line, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
