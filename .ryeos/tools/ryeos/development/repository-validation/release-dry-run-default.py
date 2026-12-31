#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:22Z:3d8430098dfc455658d5ed8df232ed13873ed5394dfa2f0efd274cd1efc0845a:ed25519.debQ9HyWnQk2tyRD70hmvzDjU5cX9P1DP7M2zGIWZtaZlKSllQ7kZhVNAifMwEGHwIDBtOpr0pa6PXN7GP1jCQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# ryeos-tool:
#   category: ryeos/development/repository-validation
#   version: "1.0.0"
#   description: Check that every publish-* workflow rehearses by default, refuses a real dispatch, gates every publishing step, and keeps the rehearsal packaging in keyless rehearsal jobs
#   executor_id: tool:ryeos/core/runtimes/python/script
#   execution_protocol: protocol:ryeos/core/opaque
#   effects: live
#   host_authority: required
#   config_schema:
#     type: object
#     properties: {}
#     additionalProperties: false

"""A dispatch of a publish-* workflow never publishes.

Every .github/workflows/publish-*.yml publishes with the official key or to a
registry. A real release comes only from a pushed tag, which carries no
inputs. For each such file this check holds:

1. `on.push` names tags only.
2. If the file has `workflow_dispatch`, it has a boolean input `dry_run` whose
   default is `true`.
3. The first step of the first job refuses a dispatch with `dry_run` false
   (`if:` names `github.event_name == 'workflow_dispatch'` and
   `!inputs.dry_run`, and the step runs `exit 1`), before any step or job
   header reads a secret. Every other job needs another job.
4. Every step that writes outside the runner, found by the closed marker list
   below, carries `!inputs.dry_run` in its own `if:` or its job's `if:`. A
   bake is allowed ungated only under `inputs.dry_run`, and only if every
   target it names either sets `<target>.output=type=cacheonly` in the step or
   is declared in docker-bake.release.hcl with a `type=local` output only. Even
   then a rehearsal bake is refused if its action input `push` is not plainly
   false, or any `set:` entry (anywhere in the list: the last override wins in
   bake) sets an `output` to a registry or push, sets `push` on, or cannot be
   parsed. A new kind of publishing step must be added to
   MARKERS; until then the check cannot see it.
5. No line reads `github.event.inputs.dry_run` (a string, where "false" is
   truthy).
6. A rehearsal never touches the official publisher key (Leo, decision 42).
   `secrets.RYEOS_PUBLISHER_KEY` appears only in a job whose job-level `if:`
   contains `!inputs.dry_run`; a job whose `if:` is `inputs.dry_run` names no
   secrets context. publish-ryeosd.yml in particular has exactly two jobs
   that bake: `publish` (`if: ${{ !inputs.dry_run }}`, the real release) and
   `rehearse` (`if: ${{ inputs.dry_run }}`, `permissions: contents: read`
   only, outputs `cacheonly`, signed with `.dev-keys/PUBLISHER_DEV.pem` from
   the `development-publication` stage), one bake action each and none
   elsewhere. A job that is not scheduled is never sent to a runner, so a dry
   run cannot be handed the secret; a step-level condition or a short-circuit
   expression inside a scheduled job is not relied on.

The files are read as text by indentation, with the standard library only.
Anything not found is a failure, never a pass.

--check       check every publish-*.yml under --project-path; exit 1 on failure
--self-test   run the check over altered copies and require each alteration
              to fail with its own message and the unaltered text to pass

Usage: release-dry-run-default.py (--check | --self-test) [--project-path DIR]
"""

import argparse
import re
import sys
from pathlib import Path

WORKFLOW_DIR = ".github/workflows"

OFFICIAL_KEY = "secrets.RYEOS_PUBLISHER_KEY"
# Operations that write outside the runner. Closed: extend it with a new kind
# of publishing step, with a fixture in self_test.
MARKERS = {
    "gh release write": re.compile(r"\bgh\s+release\s+(create|upload|edit|delete)\b"),
    "gh api write": re.compile(r"\bgh\s+api\b[^\n]*(--method|-X)\s+(POST|PUT|PATCH|DELETE)\b"),
    "registry login": re.compile(r"docker/login-action@"),
    "cosign sign": re.compile(r"\bcosign\s+(sign|attest)\b"),
    "attestation action": re.compile(r"actions/attest[-\w]*@"),
    "image push": re.compile(r"--push\b|\bdocker\s+push\b|\bimagetools\s+create\b|docker/build-push-action@"),
    "bake": re.compile(r"docker/bake-action@"),
}


def _live(lines):
    return [l for l in lines if l.strip() and not l.lstrip().startswith("#")]


def _block(lines, start, indent):
    """Lines after lines[start] that are blank or indented deeper than indent."""
    end = start + 1
    while end < len(lines) and (
        not lines[end].strip() or len(lines[end]) - len(lines[end].lstrip(" ")) > indent
    ):
        end += 1
    return lines[start + 1 : end]


def _key_line(lines, indent, key):
    pat = re.compile(r"^ {%d}%s:(\s|$)" % (indent, re.escape(key)))
    for i, l in enumerate(lines):
        if pat.match(l):
            return i
    return None


def _scalar(block, indent, key):
    pat = re.compile(r"^ {%d}%s:\s*(.*?)\s*$" % (indent, re.escape(key)))
    for l in block:
        m = pat.match(l)
        if m:
            return m.group(1).split(" #", 1)[0].strip().strip("\"'")
    return None


def _jobs(lines):
    """[(name, header_lines, steps)] where steps are lists of raw lines."""
    i = _key_line(lines, 0, "jobs")
    if i is None:
        return None
    body = _block(lines, i, 0)
    jobs = []
    starts = [k for k, l in enumerate(body) if re.match(r"^  [\w-]+:\s*$", l)]
    for n, k in enumerate(starts):
        end = starts[n + 1] if n + 1 < len(starts) else len(body)
        job = body[k:end]
        name = job[0].strip()[:-1]
        si = _key_line(job, 4, "steps")
        if si is None:
            jobs.append((name, job, []))
            continue
        header, rest = job[: si + 1], job[si + 1 :]
        steps, cur = [], None
        for l in rest:
            if re.match(r"^ {6}- ", l):
                cur = [l]
                steps.append(cur)
            elif cur is not None:
                cur.append(l)
        jobs.append((name, header, steps))
    return jobs


def _step_if(step):
    for n, l in enumerate(step):
        m = re.match(r"^ {6}- if:\s*(.*)$", l) if n == 0 else re.match(r"^ {8}if:\s*(.*)$", l)
        if m:
            return m.group(1)
    return ""


BAKE_FILE = "docker-bake.release.hcl"


def bake_target_outputs(project):
    """target -> its declared `output = [...]` text, from the release bake file."""
    path = project / BAKE_FILE
    if not path.is_file():
        return {}
    outputs = {}
    current = None
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r'^target "([\w-]+)" \{', line)
        if m:
            current = m.group(1)
            continue
        m = re.match(r"^\s+output\s*=\s*(\[.*\])\s*$", line)
        if current and m:
            outputs[current] = m.group(1)
        if line.startswith("}"):
            current = None
    return outputs


_FALSE_FORMS = {"false", "0", "no", "off", "null", "~"}


def _bake_push_problem(body):
    """Why a rehearsal bake step could push, or None if it provably cannot.

    A bake pushes if the action input `push` is truthy, or if any `set:` entry
    overrides a target's output to a registry or turns push on. Bake applies
    overrides in order and the last one for a key wins, so every entry is
    judged wherever it sits in the list, never only the first or the last.
    Anything about `push:` or `set:` that cannot be read as plain text fails
    closed.

    Only the `output` and `push` leaves are judged: a `*.cache-to=type=registry`
    override would also write to a registry, which is harmless while the
    rehearsal job holds no registry write credential.
    """
    lines = body.splitlines()
    for l in lines:
        m = re.match(r"^\s+push:\s*(.*?)\s*$", l)
        if m:
            value = m.group(1).split(" #", 1)[0].strip().strip("\"'").strip().lower()
            if value not in _FALSE_FORMS:
                return f"sets the action input `push: {m.group(1)}`, which is not plainly false"
    for n, l in enumerate(lines):
        m = re.match(r"^(\s+)set:\s*(.*?)\s*$", l)
        if not m:
            continue
        indent = len(m.group(1))
        head = m.group(2).split(" #", 1)[0].strip()
        if re.fullmatch(r"[|>][+-]?", head):
            entries = []
            for e in lines[n + 1 :]:
                if e.strip() and len(e) - len(e.lstrip(" ")) <= indent:
                    break
                entries.append(e)
        elif head:
            entries = [head.strip("\"'")]
        else:
            return "has a `set:` that is not a block scalar, so its overrides cannot be read"
        for e in entries:
            e = e.strip()
            if not e or e.startswith("#"):
                continue
            key, eq, value = e.partition("=")
            if not eq or not key or re.search(r"\s", key):
                return f"has a `set:` entry that cannot be parsed: {e!r}"
            leaf = key.rsplit(".", 1)[-1]
            value = value.strip().strip("\"'")
            if leaf == "output":
                if re.search(r"registry|push\s*=\s*(true|1)\b", value, re.I) or "${{" in value:
                    return f"overrides an output so it can push: `{e}`"
            elif leaf == "push":
                if value.lower() not in _FALSE_FORMS:
                    return f"turns push on in `set:`: `{e}`"
    return None


def _rehearsal_bake_stays_local(body, bake_outputs):
    """Every target the bake names is overridden to cacheonly or writes local files only."""
    m = re.search(r"^\s*targets:\s*(\S+)\s*$", body, re.M)
    if not m:
        return False
    targets = [t for t in m.group(1).split(",") if t]
    for target in targets:
        if f"{target}.output=type=cacheonly" in body:
            continue
        declared = (bake_outputs or {}).get(target, "")
        kinds = re.findall(r"type=(\w+)", declared)
        if not kinds or any(kind != "local" for kind in kinds):
            return False
    return bool(targets)


def check_text(name, text, bake_outputs=None):
    """Failures for one workflow file; empty means it passes."""
    lines = text.splitlines()
    live = _live(lines)
    failures = []
    for l in live:
        if "github.event.inputs.dry_run" in l:
            failures.append("reads `github.event.inputs.dry_run` (a string: \"false\" is truthy); use `inputs.dry_run`")
            break

    oi = _key_line(live, 0, "on")
    if oi is None:
        oi = _key_line(live, 0, '"on"')
    if oi is None:
        return failures + ["no top-level `on:` block"]
    trigger = _block(live, oi, 0)
    pi = _key_line(trigger, 2, "push")
    if pi is not None:
        keys = [re.match(r"^ {4}([\w-]+):", l).group(1) for l in _block(trigger, pi, 2) if re.match(r"^ {4}[\w-]+:", l)]
        if keys != ["tags"]:
            failures.append(f"`on.push` must name tags only, found keys {keys or 'none'}")
    di = _key_line(trigger, 2, "workflow_dispatch")
    if di is not None:
        inputs = _key_line(_block(trigger, di, 2), 4, "inputs")
        dry = None
        if inputs is not None:
            block = _block(_block(trigger, di, 2), inputs, 4)
            k = _key_line(block, 6, "dry_run")
            dry = _block(block, k, 6) if k is not None else None
        if dry is None:
            failures.append("workflow_dispatch has no `dry_run` input")
        else:
            if _scalar(dry, 8, "type") != "boolean":
                failures.append("`dry_run` must be `type: boolean`")
            default = _scalar(dry, 8, "default")
            if default != "true":
                failures.append(f"`dry_run` must default to `true`, found {default!r}: a dispatch that omits it would publish")

    jobs = _jobs(live)
    if not jobs:
        return failures + ["no jobs found"]
    if di is not None:
        header, steps = jobs[0][1], jobs[0][2]
        first = steps[0] if steps else []
        text0 = "\n".join(first)
        cond = _step_if(first)
        if not (
            "github.event_name == 'workflow_dispatch'" in cond
            and "!inputs.dry_run" in cond
            and re.search(r"\bexit 1\b", text0)
            and "secrets." not in text0
        ):
            failures.append(
                "the first step of the first job must refuse a dispatch with dry_run false "
                "(`if:` with github.event_name == 'workflow_dispatch' and !inputs.dry_run, running `exit 1`), "
                "before any secret is read"
            )
        if any("secrets." in l for l in header):
            failures.append("the first job's header reads a secret before the refusal step")
        for jname, jheader, _ in jobs[1:]:
            if any(re.match(r"^ {4}if:\s*\$\{\{ inputs\.dry_run \}\}\s*$", l) for l in jheader):
                continue  # a rehearsal job cannot run on a real dispatch
            if _key_line(jheader, 4, "needs") is None:
                failures.append(f"job `{jname}` has no `needs`, so it could run without the first job's refusal")

    pre_jobs = live[: next((i for i, l in enumerate(live) if l.startswith("jobs:")), len(live))]
    if any(OFFICIAL_KEY in l for l in pre_jobs):
        failures.append(f"a workflow-level line names {OFFICIAL_KEY}, so every job could read it in a rehearsal")
    if any(re.search(r"docker/bake-action@", l) for l in live) and not (
        ".dev-keys/PUBLISHER_DEV.pem" in text and "development-publication" in text
    ):
        failures.append(
            "a workflow that bakes images must rehearse with `.dev-keys/PUBLISHER_DEV.pem` "
            "and the `development-publication` stage"
        )

    by_name = {n: (h, st) for n, h, st in jobs}
    job_ifs = {n: next((m.group(1).strip() for l in h if (m := re.match(r"^ {4}if:\s*(.*)$", l))), "") for n, (h, _) in by_name.items()}
    for n, (h, st) in by_name.items():
        job_text = "\n".join(h) + "\n" + "\n".join("\n".join(x) for x in st)
        if job_ifs[n] == "${{ inputs.dry_run }}" and "secrets." in job_text:
            failures.append(f"job `{n}` runs in a rehearsal and names a secrets context")
        # The development publisher is accepted only in a rehearsal: a job that
        # packages, builds or verifies under --rehearsal runs only on a dry run
        # and holds no secret.
        if re.search(r"--rehearsal\b|\brehearsal-bundle-artifact\b", job_text) and (
            job_ifs[n] != "${{ inputs.dry_run }}" or "secrets." in job_text
        ):
            failures.append(
                f"job `{n}` names the rehearsal packaging but is not a rehearsal-only job "
                "without secrets: the development publisher is accepted only there"
            )
    if name == "publish-ryeos-substrate.yml":
        # Its tag is its own: exactly `substrate-v*`, never a release tag.
        m = re.search(r"\n  push:\n    tags:\n((?:      - [^\n]*\n)+)", text)
        tags = [t.strip()[2:].strip() for t in m.group(1).splitlines()] if m else []
        if tags != ['"substrate-v*"']:
            failures.append(f"the substrate workflow's push trigger must be exactly tags: [\"substrate-v*\"], found {tags}")
        # The tagged commit must be on main before any step reads the key.
        if "publish" in by_name:
            st = by_name["publish"][1]
            ancestor = next((i for i, x in enumerate(st) if "merge-base --is-ancestor" in "\n".join(x) and "origin/main" in "\n".join(x)), None)
            keyed = next((i for i, x in enumerate(st) if OFFICIAL_KEY in "\n".join(x)), None)
            if ancestor is None or keyed is None or ancestor > keyed:
                failures.append("the substrate `publish` job must check that the tagged commit is on main (merge-base --is-ancestor origin/main) before the step that reads the key")
        # The rehearsal makes the same check, so a dry run exercises it.
        if not any("merge-base --is-ancestor" in "\n".join(x) and "origin/main" in "\n".join(x) for x in by_name.get("rehearse", ((), []))[1]):
            failures.append("the substrate `rehearse` job must make the same is-on-main check as `publish`")
    elif any(re.search(r'^\s+- "?substrate-v', l) for l in live):
        failures.append("only the substrate workflow may take a substrate-v* tag")
    if name == "publish-ryeosd.yml":
        if job_ifs.get("publish") != "${{ !inputs.dry_run }}":
            failures.append("job `publish` must have the job-level `if: ${{ !inputs.dry_run }}`")
        if job_ifs.get("rehearse") != "${{ inputs.dry_run }}":
            failures.append("job `rehearse` must have the job-level `if: ${{ inputs.dry_run }}`")
        bakes = {n: sum(1 for x in st for l in x if "uses: docker/bake-action@" in l) for n, (h, st) in by_name.items()}
        if {n: c for n, c in bakes.items() if c} != {"publish": 1, "rehearse": 1}:
            failures.append(f"exactly one bake action in `publish` and one in `rehearse` and none elsewhere, found {{ {', '.join(f'{n}: {c}' for n, c in bakes.items() if c)} }}")
        if "rehearse" in by_name:
            rh = [l.rstrip() for l in by_name["rehearse"][0]]
            perms = _block(rh, next((i for i, l in enumerate(rh) if re.match(r"^ {4}permissions:", l)), len(rh) - 1), 4) if any(re.match(r"^ {4}permissions:", l) for l in rh) else None
            if perms is None or [l.strip() for l in perms if l.strip()] != ["contents: read"]:
                failures.append("job `rehearse` must have `permissions:` of exactly `contents: read`")
    for jname, header, steps in jobs:
        job_if = next((m.group(1) for l in header if (m := re.match(r"^ {4}if:\s*(.*)$", l))), "")
        for step in steps:
            body = "\n".join(step)
            gated = "!inputs.dry_run" in _step_if(step) or "!inputs.dry_run" in job_if
            if OFFICIAL_KEY in body and "!inputs.dry_run" not in job_if:
                title = next((l.strip() for l in step if "name:" in l or "uses:" in l), step[0].strip())
                failures.append(
                    f"job `{jname}`: ungated read of {OFFICIAL_KEY}: {title}; a rehearsal never "
                    "touches the official key, so only a job whose own `if:` contains `!inputs.dry_run` may name it"
                )
            for label, pat in MARKERS.items():
                if not pat.search(body):
                    continue
                if label == "bake" and job_if.strip() == "${{ inputs.dry_run }}":
                    problem = _bake_push_problem(body)
                    if problem:
                        title = next((l.strip() for l in step if "name:" in l or "uses:" in l), step[0].strip())
                        failures.append(
                            f"job `{jname}`: ungated publishing step ({label}): {title}; "
                            f"a rehearsal bake must stay local but it {problem}"
                        )
                        break
                    if _rehearsal_bake_stays_local(body, bake_outputs):
                        continue
                if not gated:
                    title = next((l.strip() for l in step if "name:" in l or "uses:" in l), step[0].strip())
                    failures.append(
                        f"job `{jname}`: ungated publishing step ({label}): {title}; "
                        "it needs `!inputs.dry_run` in its own or its job's `if:`"
                    )
                    break
    return failures


def _files(project):
    return sorted((project / WORKFLOW_DIR).glob("publish-*.yml"))


def check(project):
    files = _files(project)
    if not files:
        print(f"release-dry-run-default: no publish-*.yml under {WORKFLOW_DIR}", file=sys.stderr)
        return 1
    bad = 0
    bake_outputs = bake_target_outputs(project)
    for path in files:
        failures = check_text(path.name, path.read_text(encoding="utf-8"), bake_outputs)
        for failure in failures:
            print(f"release-dry-run-default: {path.name}: {failure}", file=sys.stderr)
        if failures:
            bad += 1
        else:
            print(f"release-dry-run-default: {path.name}: rehearses by default, refuses a real dispatch, gates every publishing step")
    return 1 if bad else 0


def _extra_job(text, step):
    """The workflow plus one ungated job (needing the first job) running `step`."""
    first = re.search(r"^jobs:\n  ([\w-]+):", text, re.M)
    if not first:
        return text
    return (
        text.rstrip("\n")
        + f"\n\n  fixture:\n    needs: {first.group(1)}\n    runs-on: ubuntu-latest\n    steps:\n{step}"
    )


# Rehearsal bake overrides that would push: the inserted text and the
# placement. `set` lines go after the last existing override (and so after the
# cacheonly lines, where a later line wins); `with` lines go before `set:`.
_SET_AT = "            *.args.PUBLISHER_OWNER=RyeOS Development\n"
_WITH_AT = "          set: |\n"
_PUSH_PLANTS = {
    "rehearsal bake push true": (_WITH_AT, "          push: true\n", True),
    "rehearsal bake push quoted true": (_WITH_AT, "          push: \"true\"\n", True),
    "rehearsal bake push True": (_WITH_AT, "          push: True\n", True),
    "rehearsal bake push expression": (_WITH_AT, "          push: ${{ true }}\n", True),
    "rehearsal bake wildcard registry output": (_SET_AT, "            *.output=type=registry,ref=x/y\n", False),
    "rehearsal bake target registry output": (_SET_AT, "            standard.output=type=registry\n", False),
    "rehearsal bake wildcard push": (_SET_AT, "            *.push=true\n", False),
    "rehearsal bake target push": (_SET_AT, "            central-host.push=true\n", False),
    "rehearsal bake image output pushes": (_SET_AT, "            hosted-workflow.output=type=image,name=x/y,push=true\n", False),
    "rehearsal bake unparsable set entry": (_SET_AT, "            standard output type registry\n", False),
}
# Plants a rehearsal must still pass: a false push input and a later cacheonly
# override.
_PUSH_TWINS = {
    "rehearsal bake push false": (_WITH_AT, "          push: false\n"),
    "rehearsal bake later cacheonly": (_SET_AT, "            *.output=type=cacheonly\n"),
    "rehearsal bake push off in set": (_SET_AT, "            *.push=false\n"),
}


def _plant(text, at, new, before):
    if text.count(at) != 1:
        return text
    return text.replace(at, new + at, 1) if before else text.replace(at, at + new, 1)


RYEOSD_ONLY = set(_PUSH_PLANTS) | {"secret in the rehearsal job", "rehearsal job permissions widened", "publish job if changed",
               "rehearse job if changed"}


def _alterations(text):
    """name -> (altered text, a substring its failure message must contain)."""
    out = {}
    refuse_if = "if: ${{ github.event_name == 'workflow_dispatch' && !inputs.dry_run }}"
    first_steps = "    steps:\n"
    out["default false"] = (re.sub(r"(dry_run:[^\n]*\n(?:        [^\n]*\n)*?        default: )true", r"\1false", text, count=1), "must default to `true`")
    out["default removed"] = (re.sub(r"(dry_run:[^\n]*\n(?:        [^\n]*\n)*?)        default: true\n", r"\1", text, count=1), "must default to `true`")
    out["type string"] = (re.sub(r"(dry_run:[^\n]*\n(?:        [^\n]*\n)*?        type: )boolean", r"\1string", text, count=1), "type: boolean")
    out["input removed"] = (text.replace("      dry_run:\n", "      dry_run_renamed:\n", 1), "no `dry_run` input")
    out["refusal disabled"] = (text.replace(refuse_if, "if: ${{ false }}", 1), "must refuse a dispatch")
    out["secret read before the refusal"] = (
        text.replace(first_steps, first_steps + "      - name: Early\n        env:\n          K: ${{ secrets.RYEOS_PUBLISHER_KEY }}\n        run: true\n\n", 1),
        "must refuse a dispatch",
    )
    out["event.inputs string"] = (_extra_job(text, "      - name: Late\n        if: ${{ github.event.inputs.dry_run }}\n        run: true\n"), "github.event.inputs.dry_run")
    out["branch push"] = (text.replace("  push:\n    tags:\n", "  push:\n    branches:\n      - main\n    tags:\n", 1), "tags only")
    out["ungated gh release upload"] = (_extra_job(text, "      - name: Upload\n        run: gh release upload v1 file\n"), "ungated publishing step (gh release write)")
    out["ungated gh api write"] = (_extra_job(text, "      - name: Patch\n        run: gh api --method PATCH repos/x/y\n"), "ungated publishing step (gh api write)")
    out["ungated cosign sign"] = (_extra_job(text, "      - name: Sign\n        run: cosign sign --yes img\n"), "ungated publishing step (cosign sign)")
    out["ungated image push"] = (_extra_job(text, "      - name: Push\n        run: docker buildx imagetools create -t a b\n"), "ungated publishing step (image push)")
    out["ungated registry login"] = (_extra_job(text, "      - uses: docker/login-action@abc # v3\n"), "ungated publishing step (registry login)")
    out["bake not cacheonly"] = (text.replace("cacheonly", "registry"), "ungated publishing step (bake)")
    out["rehearsal bake names a pushing target"] = (
        text.replace("          targets: standard,", "          targets: contained-workflow-qualification,standard,", 1),
        "ungated publishing step (bake)",
    )
    out["ungated official key read"] = (_extra_job(text, "      - name: Key\n        env:\n          K: ${{ secrets.RYEOS_PUBLISHER_KEY }}\n        run: true\n"), "ungated read of secrets.RYEOS_PUBLISHER_KEY")
    out["secret in the rehearsal job"] = (text.replace("RYEOS_PUBLISHER_KEY: ${{ steps.rehearsal.outputs.pem }}", "RYEOS_PUBLISHER_KEY: ${{ secrets.RYEOS_PUBLISHER_KEY }}"), "names a secrets context")
    out["rehearsal job permissions widened"] = (re.sub(r"(\n  rehearse:\n(?:.*\n)*?    permissions:\n      contents: read\n)", r"\1      packages: write\n", text, count=1), "exactly `contents: read`")
    out["publish job if changed"] = (text.replace("    needs: qualify\n    if: ${{ !inputs.dry_run }}\n    runs-on", "    needs: qualify\n    if: ${{ true }}\n    runs-on", 1), "job `publish` must have the job-level")
    out["rehearse job if changed"] = (text.replace("    needs: qualify\n    if: ${{ inputs.dry_run }}\n", "    needs: qualify\n    if: ${{ true }}\n", 1), "job `rehearse` must have the job-level")
    out["third bake"] = (_extra_job(text, "      - uses: docker/bake-action@abc # v7\n"), "ungated publishing step (bake)")
    out["official key in workflow env"] = (text.replace("\njobs:\n", "\nenv:\n  K: ${{ secrets.RYEOS_PUBLISHER_KEY }}\n\njobs:\n", 1), "a workflow-level line names")
    out["rehearsal without the development key"] = (text.replace(".dev-keys/PUBLISHER_DEV.pem", ".dev-keys/other.pem"), "must rehearse with")
    out["rehearsal packaging in a real job"] = (
        _extra_job(text, "      - name: Pack\n        run: ./scripts/release/package-bundle-artifact.sh --rehearsal\n"),
        "names the rehearsal packaging",
    )
    out["rehearsal packaging beside a secret"] = (
        _extra_job(text, "      - name: Pack\n        env:\n          T: ${{ secrets.GITHUB_TOKEN }}\n        run: docker buildx bake rehearsal-bundle-artifact\n"),
        "names the rehearsal packaging",
    )
    out["substrate tag widened"] = (text.replace('      - "substrate-v*"\n', '      - "v*"\n', 1), "push trigger must be exactly")
    out["substrate main ancestry removed"] = (text.replace("merge-base --is-ancestor", "merge-base", 1), "is on main")
    out["substrate rehearsal ancestry removed"] = (
        text[: text.find("\n  rehearse:")] + text[text.find("\n  rehearse:"):].replace("merge-base --is-ancestor", "merge-base", 1)
        if "\n  rehearse:" in text and "merge-base --is-ancestor" in text else text,
        "same is-on-main check",
    )
    for plant, (at, new, before) in _PUSH_PLANTS.items():
        out[plant] = (_plant(text, at, new, before), "a rehearsal bake must stay local")
    out["job without needs"] = (text.rstrip("\n") + "\n  extra:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n", "has no `needs`")
    return out


def self_test(project):
    files = _files(project)
    if not files:
        print("release-dry-run-default self-test: no publish-*.yml", file=sys.stderr)
        return 1
    bad = 0
    applied = set()
    bake_outputs = bake_target_outputs(project)
    for path in files:
        text = path.read_text(encoding="utf-8")
        if check_text(path.name, text, bake_outputs):
            print(f"release-dry-run-default self-test: {path.name} itself fails", file=sys.stderr)
            bad += 1
            continue
        for name, (altered, expect) in _alterations(text).items():
            if name in RYEOSD_ONLY and path.name != "publish-ryeosd.yml":
                continue
            if altered == text:
                continue  # this file has nothing of that shape
            applied.add(name)
            failures = check_text(path.name, altered, bake_outputs)
            if not any(expect in f for f in failures):
                print(f"release-dry-run-default self-test: {path.name}: {name}: expected a failure containing {expect!r}, got {failures}", file=sys.stderr)
                bad += 1
            else:
                print(f"release-dry-run-default self-test: {path.name}: {name}: fails as it must")
    for path in files:
        if path.name != "publish-ryeosd.yml":
            continue
        text = path.read_text(encoding="utf-8")
        for name, (at, new) in _PUSH_TWINS.items():
            twin = _plant(text, at, new, at == _WITH_AT)
            if twin == text:
                print(f"release-dry-run-default self-test: {path.name}: {name}: twin did not apply", file=sys.stderr)
                bad += 1
            elif check_text(path.name, twin, bake_outputs):
                print(f"release-dry-run-default self-test: {path.name}: {name}: a harmless twin was refused", file=sys.stderr)
                bad += 1
            else:
                print(f"release-dry-run-default self-test: {path.name}: {name}: still passes")
    # every kind of alteration must have been exercised on at least one file
    for n in _alterations("x"):
        if n not in applied:
            print(f"release-dry-run-default self-test: alteration {n!r} applied to no file", file=sys.stderr)
            bad += 1
    return 1 if bad else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--self-test", action="store_true")
    parser.add_argument("--project-path", default=".")
    args = parser.parse_args()
    project = Path(args.project_path)
    return self_test(project) if args.self_test else check(project)


if __name__ == "__main__":
    sys.exit(main())
