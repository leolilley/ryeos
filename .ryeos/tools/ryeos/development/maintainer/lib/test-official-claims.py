#!/usr/bin/env python3
# ryeos:signed:2026-12-05T03:35:46Z:d50f5900ba4cb598a2b53f6dab0989f111ff8812ec4149fa94f5c8e359cf25bb:7f/ZbYNQFkar4ndvTidbDA4IIM4O6VnYpccnjgTbQxS8XNTiO7vr6HaypN6Ek5wQpZRfYG8lbzgF+UWdONWACg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Self-test for official-claims.py against planted fixture trees in a
# temporary directory. Run: python3 -I -B test-official-claims.py
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "official-claims.py")
FP = "ab" * 32


def run(*args):
    return subprocess.run(
        [sys.executable, "-I", "-B", TOOL, *args], capture_output=True, text=True
    )


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def bundle(root, name, extra=""):
    write(
        os.path.join(root, "bundles", name, ".ryeos", "manifest.source.yaml"),
        f'name: {name}\nversion: "0.1.0"\n{extra}',
    )


def commit(root):
    git = ["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "fixture"], check=True)


def tree(root, trust, vault=False):
    bundle(root, "alpha")
    bundle(root, "beta", "runtime_authority:\n  state_home:\n    namespaces:\n      kind: launch_param\n"
           + ("  operator_vault: true\n" if vault else ""))
    bundle(root, "gamma", "runtime_authority:\n  project_snapshots: [status, log]\n  bundle_events: []\n")
    write(os.path.join(root, "bundles", ".ryeos", "PUBLISHER_TRUST.toml"), trust)
    commit(root)


MATCH = (
    'namespaces = ["alpha", "beta", "gamma"]\n'
    '[runtime_authority]\n"beta" = ["state_home"]\n"gamma" = ["project_snapshots"]\n'
)
EXPECTED = (
    f"fingerprint: {FP}\nnamespaces:\n- alpha\n- beta\n- gamma\n"
    "runtime_authority:\n  beta:\n  - state_home\n  gamma:\n  - project_snapshots\n"
)


def expect(condition, message):
    if not condition:
        print(f"FAIL: {message}")
        sys.exit(1)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = os.path.join(tmp, "tree")
        tree(root, MATCH)
        out1, out2 = os.path.join(tmp, "one.yaml"), os.path.join(tmp, "two.yaml")
        result = run("generate", "--root", root, "--out", out1, "--fingerprint", FP)
        expect(result.returncode == 0, f"generate failed: {result.stderr}")
        expect(open(out1, newline="").read() == EXPECTED, "generated document differs from expected")
        expect(b"operator_vault" not in open(out1, "rb").read(), "operator_vault emitted undeclared")
        run("generate", "--root", root, "--out", out2, "--fingerprint", FP)
        expect(open(out1, "rb").read() == open(out2, "rb").read(), "output differs across runs")
        expect(b"\r" not in open(out1, "rb").read(), "output holds CR")

        result = run("check", "--root", root, "--fingerprint", FP)
        expect(result.returncode == 0, f"check failed on a match: {result.stdout}{result.stderr}")

        # Test: untracked_bundle_is_refused. An untracked bundle directory is
        # refused by name and claimed for nothing; removing it lets generate run.
        stray = os.path.join(root, "bundles", "stray")
        bundle(root, "stray")
        before = open(out1, "rb").read()
        os.remove(out2)
        result = run("generate", "--root", root, "--out", out2, "--fingerprint", FP)
        expect(result.returncode == 3 and "bundles/stray" in result.stderr, f"stray not refused: {result.returncode} {result.stderr}")
        expect(not os.path.exists(out2), "output written despite a stray bundle")
        result = run("check", "--root", root, "--fingerprint", FP)
        expect(result.returncode == 3, "check accepted a stray bundle")
        import shutil
        shutil.rmtree(stray)
        result = run("generate", "--root", root, "--out", out2, "--fingerprint", FP)
        expect(result.returncode == 0 and open(out2, "rb").read() == before, "generate failed after removing the stray")

        # The fingerprint is read from init.rs when not given.
        write(os.path.join(root, "crates/daemon/ryeos-node/src/init.rs"),
              f'pub const OFFICIAL_PUBLISHER_FP: &str =\n    "{FP}";\n')
        run("generate", "--root", root, "--out", out2)
        expect(open(out1, "rb").read() == open(out2, "rb").read(), "init.rs fingerprint not read")

        # operator_vault only when a manifest declares it.
        vroot = os.path.join(tmp, "vault")
        tree(vroot, MATCH, vault=True)
        run("generate", "--root", vroot, "--out", out2, "--fingerprint", FP)
        text = open(out2).read()
        expect("  beta:\n  - state_home\n  - operator_vault\n" in text, f"operator_vault missing: {text}")
        expect(text.count("operator_vault") == 1, "operator_vault on another namespace")

        # Planted mismatches: extra namespace, missing namespace, kind drift.
        mroot = os.path.join(tmp, "mismatch")
        tree(mroot, 'namespaces = ["alpha", "beta", "delta"]\n[runtime_authority]\n'
             '"beta" = ["state_home", "item_authoring"]\n')
        result = run("check", "--root", mroot, "--fingerprint", FP)
        expect(result.returncode == 1, f"check passed a mismatch: {result.stdout}")
        for line in (
            "namespace gamma: bundle present",
            "namespace delta: in bundles/.ryeos/PUBLISHER_TRUST.toml, no bundle",
            "runtime_authority beta: bundles/.ryeos/PUBLISHER_TRUST.toml lists item_authoring",
            "runtime_authority gamma: manifest declares project_snapshots",
        ):
            expect(line in result.stdout, f"check did not name {line!r}: {result.stdout}")

        # Writing inside the tree's claims directory is refused.
        inside = os.path.join(root, ".ryeos/node/init/publisher-claims/official.yaml")
        os.makedirs(os.path.dirname(inside))
        result = run("generate", "--root", root, "--out", inside, "--fingerprint", FP)
        expect(result.returncode != 0 and not os.path.exists(inside), "wrote into the tree")
    print("official-claims self-test: ok")


main()
