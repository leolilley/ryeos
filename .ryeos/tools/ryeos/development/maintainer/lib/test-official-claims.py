#!/usr/bin/env python3
# ryeos:signed:2026-12-05T03:34:02Z:10c38e803fba18a570d3efc92e1a17cf30170a08c9d92e10e40740b062593d45:Yhnyr7DnGpVINZ+PIaApBBkWFdfBFyY6/iqzaD4zdXoBinKW/HyD6hEMLoISyJ20HJtEnOQuF+O57wVtOxBYCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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


def tree(root, trust, vault=False):
    bundle(root, "alpha")
    bundle(root, "beta", "runtime_authority:\n  state_home:\n    namespaces:\n      kind: launch_param\n"
           + ("  operator_vault: true\n" if vault else ""))
    bundle(root, "gamma", "runtime_authority:\n  project_snapshots: [status, log]\n  bundle_events: []\n")
    write(os.path.join(root, "bundles", ".ryeos", "PUBLISHER_TRUST.toml"), trust)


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
