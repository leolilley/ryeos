#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:22Z:7fa3e6875ea58515ab1cb0b0a18c54ed0ce239d73f9129a6d322c56a95c60e32:ed25519.Lw0cvI/e/Dr+qrAtMGlZd6e3y6mLghhU7OrtI5bR7v89wATeLG0//vcKx/DbuT1cxrFe8v7zVEb7hiwm1FvtAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# The container half of apt-update.sh's retry rule. Every `apt-get update` in
# a repository-root Dockerfile* must sit at the start of a RUN instruction in
# one retry form (four attempts, 10/20/30 s back-off, exit 1 before any
# install on the fourth failure). Images are never built and nothing is
# pushed: the run modes execute each site's own RUN body with `docker run` in
# the base image its stage resolves to, pinned by digest.
#
# Usage (from a checkout of this repository):
#   dockerfile-apt-retry.py check       every apt-get update is in the retry form
#   dockerfile-apt-retry.py self-test   check refuses a planted bare site and a
#                                       changed loop, and accepts the form
#   dockerfile-apt-retry.py list        print each site, its base and shell
#   dockerfile-apt-retry.py run-failing every site, with a stub apt-get that
#                                       always exits 100 and a stub sleep first
#                                       in PATH: exit 1, exactly four updates,
#                                       no install
#   dockerfile-apt-retry.py run-real    one site per distinct base digest, run
#                                       as written: exit 0
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[6]

RETRY_PREFIX = (
    'set -e; for attempt in 1 2 3 4; do if apt-get update; then break; fi; '
    'if [ "$attempt" -eq 4 ]; then exit 1; fi; '
    'echo "apt-get update failed (attempt $attempt of 4); retrying" >&2; '
    "sleep $((attempt * 10)); done; apt-get install "
)
UPDATE = re.compile(r"apt-get\s+update")
DEFAULT_SHELL = ["/bin/sh", "-c"]
STUB_PATH = "/x54-stub:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def collapse(text):
    return " ".join(text.split())


def instructions(text):
    """(line number, keyword, argument text) per instruction; continuations
    joined, heredoc bodies kept in the argument text."""
    lines = text.split("\n")
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        start = i + 1
        parts = []
        while True:
            current = lines[i]
            if current.rstrip().endswith("\\"):
                parts.append(current.rstrip()[:-1])
                i += 1
                while i < len(lines) and lines[i].strip().startswith("#"):
                    i += 1
                if i >= len(lines):
                    break
                continue
            parts.append(current)
            i += 1
            break
        joined = " ".join(parts)
        for marker in re.findall(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", joined):
            body = []
            while i < len(lines) and lines[i].strip() != marker:
                body.append(lines[i])
                i += 1
            i += 1
            joined += "\n" + "\n".join(body)
        keyword, _, argument = joined.strip().partition(" ")
        out.append((start, keyword.upper(), argument.strip()))
    return out


def dockerfiles(root):
    return sorted(p for p in root.glob("Dockerfile*") if p.is_file())


def parse(path):
    """Sites and violations of one Dockerfile."""
    global_args = {}
    stages = {}
    stage = None
    sites = []
    violations = []
    for number, keyword, argument in instructions(path.read_text()):
        where = f"{path.name}:{number}"
        if keyword == "ARG" and stage is None:
            name, _, value = argument.partition("=")
            global_args[name.strip()] = value.strip()
        elif keyword == "FROM":
            words = [w for w in argument.split() if not w.startswith("--")]
            ref = re.sub(
                r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?",
                lambda m: global_args.get(m.group(1), m.group(0)),
                words[0],
            )
            alias = words[2].lower() if len(words) >= 3 and words[1].upper() == "AS" else None
            parent = stages.get(ref.lower())
            if parent is not None:
                stage = dict(parent)
            else:
                stage = {"base": ref, "shell": DEFAULT_SHELL}
            if alias:
                stages[alias] = stage
        elif keyword == "SHELL" and stage is not None:
            # In place: the stage's alias names this same dict, and a later
            # FROM of the alias copies the shell with the base.
            stage["shell"] = [s.strip().strip('"') for s in argument.strip("[] ").split(",")]
        elif keyword == "RUN" and UPDATE.search(argument):
            body = argument
            if not collapse(body).startswith(RETRY_PREFIX):
                violations.append(f"{where}: apt-get update not in the retry form")
                continue
            base = (stage or {}).get("base", "")
            if "@sha256:" not in base:
                violations.append(f"{where}: base image {base!r} is not pinned by digest")
                continue
            sites.append(
                {"where": where, "base": base, "shell": stage["shell"], "body": body}
            )
        elif UPDATE.search(argument):
            violations.append(f"{where}: apt-get update outside a RUN instruction")
    return sites, violations


def scan(root):
    sites, violations = [], []
    for path in dockerfiles(root):
        s, v = parse(path)
        sites += s
        violations += v
    return sites, violations


def check(root=ROOT):
    sites, violations = scan(root)
    if violations:
        print("dockerfile-apt-retry: FAIL:", file=sys.stderr)
        for v in violations:
            print("  " + v, file=sys.stderr)
        return 1
    if not sites:
        print("dockerfile-apt-retry: FAIL: no apt-get update site found", file=sys.stderr)
        return 1
    print(f"dockerfile-apt-retry: {len(sites)} apt-get update sites, all in the retry form")
    return 0


def self_test():
    good = (
        "FROM debian:trixie-slim@sha256:" + "0" * 64 + " AS base\n"
        "RUN set -e; \\\n"
        "    for attempt in 1 2 3 4; do \\\n"
        "        if apt-get update; then break; fi; \\\n"
        '        if [ "$attempt" -eq 4 ]; then exit 1; fi; \\\n'
        '        echo "apt-get update failed (attempt $attempt of 4); retrying" >&2; \\\n'
        "        sleep $((attempt * 10)); \\\n"
        "    done; \\\n"
        "    apt-get install -y --no-install-recommends ca-certificates\n"
        "FROM base AS child\n"
        "RUN echo ok\n"
    )
    cases = [
        ("the retry form", good, 0),
        ("a bare site", good + "RUN apt-get update && apt-get install -y curl\n", 1),
        ("three attempts", good.replace("1 2 3 4", "1 2 3"), 1),
        ("an unpinned base", good.replace("@sha256:" + "0" * 64, ""), 1),
        ("a site in a heredoc", good + "RUN <<EOF\napt-get update\nEOF\n", 1),
    ]
    failed = 0
    for name, text, expected in cases:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "Dockerfile").write_text(text)
            with open(os.devnull, "w") as quiet:
                saved = sys.stdout, sys.stderr
                sys.stdout = sys.stderr = quiet
                try:
                    got = check(Path(tmp))
                finally:
                    sys.stdout, sys.stderr = saved
        status = "ok" if got == expected else "FAIL"
        failed += got != expected
        print(f"dockerfile-apt-retry self-test: {name}: exit {got} (want {expected}) {status}")
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "Dockerfile").write_text(good)
        sites, _ = scan(Path(tmp))
        if len(sites) != 1 or sites[0]["shell"] != DEFAULT_SHELL:
            print("dockerfile-apt-retry self-test: site/shell resolution FAIL")
            failed += 1
    return 1 if failed else 0


def docker_run(site, extra, env_path=None):
    command = ["docker", "run", "--rm", "--entrypoint", ""]
    command += extra
    if env_path:
        command += ["-e", f"PATH={env_path}"]
    command += [site["base"]] + site["shell"] + [site["body"]]
    return subprocess.run(command).returncode


def run_failing():
    sites, violations = scan(ROOT)
    if violations or not sites:
        return check()
    failed = 0
    for site in sites:
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp, "stub")
            calls = Path(tmp, "calls")
            stub.mkdir(mode=0o755)
            calls.mkdir(mode=0o777)
            os.chmod(calls, 0o777)
            apt = stub / "apt-get"
            apt.write_text(
                "#!/bin/sh\n"
                'echo "$1" >> /x54-calls/log\n'
                '[ "$1" = update ] && exit 100\n'
                "exit 0\n"
            )
            sleep = stub / "sleep"
            sleep.write_text("#!/bin/sh\nexit 0\n")
            apt.chmod(0o755)
            sleep.chmod(0o755)
            code = docker_run(
                site,
                ["-v", f"{stub}:/x54-stub:ro", "-v", f"{calls}:/x54-calls"],
                STUB_PATH,
            )
            log = (calls / "log").read_text().split() if (calls / "log").exists() else []
            shutil.rmtree(calls, ignore_errors=True)
        ok = code == 1 and log == ["update"] * 4
        failed += not ok
        print(
            f"dockerfile-apt-retry run-failing: {site['where']}: exit {code}, "
            f"calls {log} {'ok' if ok else 'FAIL'}"
        )
    return 1 if failed else 0


def run_real():
    sites, violations = scan(ROOT)
    if violations or not sites:
        return check()
    seen = set()
    failed = 0
    for site in sites:
        digest = site["base"].split("@", 1)[1]
        if digest in seen:
            continue
        seen.add(digest)
        code = docker_run(site, [])
        failed += code != 0
        print(
            f"dockerfile-apt-retry run-real: {site['where']} on {site['base']}: "
            f"exit {code} {'ok' if code == 0 else 'FAIL'}"
        )
    return 1 if failed else 0


def list_sites():
    sites, violations = scan(ROOT)
    for site in sites:
        print(f"{site['where']}\t{site['base']}\t{' '.join(site['shell'])}")
    for v in violations:
        print("VIOLATION " + v)
    return 0


def main(argv):
    modes = {
        "check": check,
        "self-test": self_test,
        "list": list_sites,
        "run-failing": run_failing,
        "run-real": run_real,
    }
    if len(argv) != 2 or argv[1] not in modes:
        print(__doc__ or "usage: dockerfile-apt-retry.py " + "|".join(modes), file=sys.stderr)
        return 2
    return modes[argv[1]]()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
