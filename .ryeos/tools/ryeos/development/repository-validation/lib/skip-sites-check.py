#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:21Z:0b8aa69e57226b1d416259c1f3fc652ee4cbc0ebe850cce7a4ff22a5f1d24650:ed25519.j6zQGSD90qw5OTguQpBrEtQCghni7j0l/pivCdgUxcMyTnYOgsAHJfVwO1Q+fhCPKnwV3wMUUT/1gbMr8/lsBQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI validation helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Static guard for skip-as-pass sites: a test or fixture line that prints a
# skip and returns, which the test harness reports as a pass. skip-sites.yaml
# holds the rule that recognises a site and one entry per file that has any,
# each classified:
#   required     some CI step sets the named variable to 1 (and, where the entry says
#                `same_step_has`, that same step holds the text that fails on a printed
#                skip, as `run-probe` does), so the site cannot pass as a proof where
#                the proof is required;
#   never_proof  a pass through this site proves nothing, and `why` says so.
# The guard fails on: a site in a file no entry names; an entry whose count is
# not what the file holds; an entry with no site left in its file; a `required`
# entry whose variable no workflow sets, or whose workflow does not fail on a
# printed skip; a `never_proof` entry with no reason.
#
# Usage (from a checkout of this repository):
#   skip-sites-check.py check [--root DIR]   check the tree
#   skip-sites-check.py self-test            planted trees are refused, the real one passes
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[5]
DATA = HERE / "skip-sites.yaml"
CLASSES = {"required", "never_proof"}


def load(data_path):
    doc = yaml.safe_load(data_path.read_text())
    return re.compile(doc["rule"]["pattern"]), list(doc["rule"]["roots"]), doc["sites"]


def found_sites(root, pattern, roots):
    found = {}
    for top in roots:
        for path in sorted((root / top).rglob("*.rs")) if (root / top).exists() else []:
            rel = path.relative_to(root).as_posix()
            if rel.startswith("vendor/") or "/target/" in rel:
                continue
            n = len(pattern.findall(path.read_text(errors="replace")))  # whole text: the string may start on a later line than the macro
            if n:
                found[rel] = n
    return found


def check(root, data_path=DATA):
    pattern, roots, sites = load(data_path)
    found = found_sites(root, pattern, roots)
    workflows = "\n".join(p.read_text() for p in sorted((root / ".github" / "workflows").glob("*.yml")))
    listed = {}
    problems = []
    for site in sites:
        f = site["file"]
        if f in listed:
            problems.append(f"{f}: listed twice")
        listed[f] = site
        if site.get("class") not in CLASSES:
            problems.append(f"{f}: class {site.get('class')!r} is neither required nor never_proof")
            continue
        if f not in found:
            problems.append(f"{f}: listed, but the file holds no skip site any more; delete the entry")
        elif found[f] != site["count"]:
            problems.append(f"{f}: the entry says {site['count']} site(s), the file holds {found[f]}")
        if site["class"] == "never_proof" and not str(site.get("why", "")).strip():
            problems.append(f"{f}: a never_proof site must say why")
        if site["class"] == "required":
            var = str(site.get("variable", "")).strip()
            if not var:
                problems.append(f"{f}: a required site names the variable a CI job sets")
            else:
                blocks = [b for b in re.split(r"\n(?=\s*- name:)", workflows) if re.search(rf"\b{re.escape(var)}\b\s*[:=]\s*[\"']?1\b", b)]
                if not blocks:
                    problems.append(f"{f}: required, but no workflow sets {var} to 1")
                needle = str(site.get("same_step_has", "")).strip()
                if blocks and needle and not any(needle in b for b in blocks):
                    problems.append(f"{f}: the step that sets {var} does not contain {needle!r}, so a printed skip could pass")
    if not re.search(r"grep -qi 'skipped'|reported skip|skipped.*fail|fail.*skipped", workflows, re.I):
        problems.append("no workflow step fails on a printed skip line")
    for f, n in found.items():
        if f not in listed:
            problems.append(f"{f}: {n} skip site(s) in no entry; classify the file in skip-sites.yaml")
    return problems


def self_test():
    ok = True
    pattern, roots, sites = load(DATA)
    real = check(ROOT)
    if real:
        print("FAIL: the real tree is refused:\n  " + "\n  ".join(real)); ok = False
    base_flow = "env:\n  PROBE_VAR: \"1\"\nrun: grep -qi 'skipped' log\n"

    def tree(files, entries, flow=base_flow):
        td = tempfile.TemporaryDirectory()
        r = Path(td.name)
        for rel, text in files.items():
            (r / rel).parent.mkdir(parents=True, exist_ok=True); (r / rel).write_text(text)
        (r / ".github/workflows").mkdir(parents=True); (r / ".github/workflows/ci.yml").write_text(flow)
        d = r / "skip-sites.yaml"
        d.write_text(yaml.safe_dump({"rule": {"pattern": pattern.pattern, "roots": ["crates"]}, "sites": entries}))
        return td, r, d

    skip = 'fn t() {\n    eprintln!("probe skipped: not here");\n    return;\n}\n'
    multi = 'fn t() {\n    eprintln!(\n        "skipping t: not here"\n    );\n    return;\n}\n'
    good = [{"file": "crates/a/tests/t.rs", "count": 1, "class": "required", "variable": "PROBE_VAR"}]
    cases = [
        ("a classified tree passes", {"crates/a/tests/t.rs": skip}, good, base_flow, False, ""),
        ("a new unclassified skip is refused", {"crates/a/tests/t.rs": skip, "crates/b/tests/u.rs": skip}, good, base_flow, True, "in no entry"),
        ("a skip printed over several lines is found", {"crates/a/tests/t.rs": skip, "crates/b/tests/u.rs": multi}, good, base_flow, True, "crates/b/tests/u.rs: 1 skip site"),
        ("a second site in a listed file is refused", {"crates/a/tests/t.rs": skip + skip}, good, base_flow, True, "holds 2"),
        ("an entry with no site left is refused", {"crates/a/tests/t.rs": "fn t() {}\n"}, good, base_flow, True, "delete the entry"),
        ("a required site whose variable no job sets is refused", {"crates/a/tests/t.rs": skip}, good, "run: grep -qi 'skipped' log\n", True, "no workflow sets PROBE_VAR"),
        ("no step that fails on a skip is refused", {"crates/a/tests/t.rs": skip}, good, "env:\n  PROBE_VAR: \"1\"\n", True, "fails on a printed skip"),
        ("a variable set in one step and the skip check in another is refused", {"crates/a/tests/t.rs": skip}, [{"file": "crates/a/tests/t.rs", "count": 1, "class": "required", "variable": "PROBE_VAR", "same_step_has": "run-probe"}], "- name: a\n  env:\n    PROBE_VAR: \"1\"\n- name: b\n  run: run-probe x; grep -qi 'skipped' log\n", True, "does not contain"),
        ("the same step holding both passes", {"crates/a/tests/t.rs": skip}, [{"file": "crates/a/tests/t.rs", "count": 1, "class": "required", "variable": "PROBE_VAR", "same_step_has": "run-probe"}], "- name: a\n  env:\n    PROBE_VAR: \"1\"\n  run: run-probe x; grep -qi 'skipped' log\n", False, ""),
        ("a never_proof site without a reason is refused", {"crates/a/tests/t.rs": skip}, [{"file": "crates/a/tests/t.rs", "count": 1, "class": "never_proof"}], base_flow, True, "must say why"),
        ("a never_proof site with a reason passes", {"crates/a/tests/t.rs": skip}, [{"file": "crates/a/tests/t.rs", "count": 1, "class": "never_proof", "why": "a Linux-only fixture"}], base_flow, False, ""),
    ]
    for name, files, entries, flow, expect_fail, needle in cases:
        td, r, d = tree(files, entries, flow)
        with td:
            problems = check(r, d)
        passed = bool(problems) == expect_fail and (not needle or any(needle in p for p in problems))
        print(("ok   " if passed else "FAIL ") + name)
        ok &= passed
    return ok


if __name__ == "__main__":
    args = sys.argv[1:]
    if args == ["self-test"]:
        sys.exit(0 if self_test() else 1)
    if args[:1] == ["check"]:
        root = Path(args[args.index("--root") + 1]) if "--root" in args else ROOT
        problems = check(root)
        print("\n".join(problems) if problems else "every skip-as-pass site is classified")
        sys.exit(1 if problems else 0)
    print(__doc__ if __doc__ else "usage: skip-sites-check.py check|self-test"); sys.exit(2)
