#!/usr/bin/env python3
"""Check canonical gate scope using a fake Cargo; never build or sign bundles.

gate.sh runs from a shadow root: its own script and the helpers it sources are
the real ones, but the custody token scan and the Core reporter unit tests it
runs before Cargo are stubbed. Both are checked elsewhere in CI (the scan in its
own step, the reporter tests in every real gate run), and the scan reads the
whole tree, which alone outlasted this test's per-invocation timeout. What this
test checks is only the Cargo argument selection.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def shadow_gate(shadow):
    """Lay out the real gate.sh and its sourced helpers under `shadow`, with
    the pre-Cargo checks it runs replaced by no-ops. Returns the gate path."""
    scripts = shadow / "scripts"
    (scripts / "ci").mkdir(parents=True)
    (scripts / "gate.sh").symlink_to(ROOT / "scripts/gate.sh")
    for helper in ("lib", "pkg"):
        (scripts / helper).symlink_to(ROOT / "scripts" / helper)
    (shadow / ".ryeos").symlink_to(ROOT / ".ryeos")
    custody = scripts / "ci/check-custody-tokens.sh"
    custody.write_text("#!/bin/sh\nexit 0\n")
    custody.chmod(0o700)
    reporter = shadow / "bundles/core/tests/reporter/test_reporter.py"
    reporter.parent.mkdir(parents=True)
    reporter.write_text("")
    return scripts / "gate.sh"


class GatePackageSelection(unittest.TestCase):
    def invoke(self, *args):
        return self.invocations(*args)[-1]

    def invocations(self, *args, env=None):
        """Every Cargo argument list the gate ran, in order."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gate = shadow_gate(root / "repo")
            log = root / "argv.json"
            cargo = root / "cargo"
            cargo.write_text(
                "#!/usr/bin/env python3\n"
                "import json,os,sys\n"
                "with open(os.environ['GATE_ARGV_LOG'],'a') as out:\n"
                " out.write(json.dumps(sys.argv[1:])+'\\n')\n"
                "a=sys.argv[1:]\n"
                "ids=['lillux','ryeos-api','ryeos-app','ryeos-ui::seat','ryeosd::a_e2e']\n"
                "if a[:2]==['nextest','list'] and 'binaries-only' in a:\n"
                " print(json.dumps({'rust-binaries':{b:{'binary-id':b} for b in ids}}))\n"
                "elif a[:2]==['nextest','list']:\n"
                " hit='ryeos-ui::seat' if 'package(ryeos-ui)' in a[a.index('-E')+1] else 'lillux'\n"
                " print(json.dumps({'rust-suites':{b:{'testcases':{'t':{'filter-match':{'status':'matches' if b==hit else 'mismatch'}}}} for b in ids}}))\n"
                # An archive holds the binaries its filterset selects, with the
                # binaries-metadata.json nextest writes; GATE_FAKE_DROP leaves
                # that binary out, as a broken archive would.
                "elif a[:2]==['nextest','archive'] and '-E' in a:\n"
                " import re,subprocess,tempfile,pathlib\n"
                " e=a[a.index('-E')+1]; named=re.findall(r'binary_id\\(=([^)]*)\\)',e)\n"
                " held=[b for b in ids if (b not in named if e.startswith('not (') else b in named)]\n"
                " held=[b for b in held if b!=os.environ.get('GATE_FAKE_DROP')]\n"
                " out=a[a.index('--archive-file')+1]\n"
                " with tempfile.TemporaryDirectory() as t:\n"
                "  m=pathlib.Path(t,'target','nextest'); m.mkdir(parents=True)\n"
                "  (m/'binaries-metadata.json').write_text(json.dumps({'rust-binaries':{b:{'binary-id':b} for b in held}}))\n"
                "  subprocess.run(['tar','--zstd','-cf',out,'-C',t,'target'],check=True)\n"
            )
            cargo.chmod(0o700)
            target = root / "target"
            (target / "debug").mkdir(parents=True)
            environment = dict(os.environ, CARGO=str(cargo), GATE_ARGV_LOG=str(log),
                               GATE_BUILD_JOBS="1", GATE_TEST_THREADS="1",
                               CARGO_TARGET_DIR=str(target), **(env or {}))
            result = subprocess.run(
                ["bash", str(gate), *(a.replace("{tmp}", directory) for a in args)],
                env=environment, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            return [json.loads(line) for line in log.read_text().splitlines()]

    def test_default_keeps_complete_workspace(self):
        args = self.invoke()
        self.assertIn("--workspace", args)
        self.assertIn("ryeos-handler-bins/graph-handlers", args[args.index("--features") + 1])

    def test_native_package_never_widens_to_workspace_or_product_features(self):
        for selection in [("-p", "lillux-sqlite"), ("--package=lillux-sqlite",),
                          ("-plillux-sqlite",)]:
            with self.subTest(selection=selection):
                args = self.invoke(*selection, "--locked", "--offline")
                self.assertNotIn("--workspace", args)
                self.assertNotIn("--features", args)
                self.assertIn("--locked", args)
                self.assertIn("--offline", args)

    def test_selected_scheduler_consumer_gets_only_its_composition_feature(self):
        for package in ["ryeosd", "ryeos-cli", "ryeos-api"]:
            with self.subTest(package=package):
                args = self.invoke("--bundle-set", "core-scheduling", "-p", package)
                self.assertNotIn("--workspace", args)
                self.assertEqual(args[args.index("--features") + 1], f"{package}/scheduling")

    def test_standard_selects_provider_setup_for_api_and_cli_consumers(self):
        for package in ["ryeosd", "ryeos-api", "ryeos-cli"]:
            with self.subTest(package=package):
                args = self.invoke("--bundle-set", "standard", "-p", package)
                features = f"{package}/model-provider-setup"
                features += f",{package}/scheduling"
                self.assertEqual(args[args.index("--features") + 1], features)
                self.assertNotIn("--workspace", args)

    def test_reduced_daemon_keeps_scheduler_absent(self):
        args = self.invoke("--bundle-set", "core", "-p", "ryeosd")
        self.assertNotIn("--workspace", args)
        self.assertNotIn("--features", args)

    def test_version_and_glob_preserve_cargo_selection_and_scoped_features(self):
        for selection in ["ryeos-api@0.1.0", "ryeos-api*"]:
            with self.subTest(selection=selection):
                args = self.invoke("--bundle-set", "core-scheduling", "-p", selection)
                self.assertNotIn("--workspace", args)
                self.assertIn(selection, args)
                self.assertEqual(args[args.index("--features") + 1], "ryeos-api/scheduling")

    def test_explicit_workspace_remains_explicit(self):
        args = self.invoke("--workspace", "-p", "lillux-sqlite")
        self.assertEqual(args.count("--workspace"), 1)
        self.assertIn("--features", args)

    def test_archive_with_workspace_bins_builds_every_binary_first(self):
        archive = "{tmp}/e2e.tar.zst"
        build, archived = self.invocations(
            "--nextest-archive", archive, "--with-workspace-bins", "-p", "ryeosd", "--test", "one_e2e")
        self.assertEqual(build[:3], ["build", "--workspace", "--bins"])
        features = build[build.index("--features") + 1]
        for feature in ("ryeosd/scheduling", "ryeos-cli/scheduling", "ryeos-handler-bins/graph-handlers"):
            self.assertIn(feature, features)
        self.assertEqual(archived[0], "nextest")
        self.assertNotIn("--workspace", archived)
        self.assertEqual(archived[archived.index("--features") + 1],
                         "ryeosd/model-provider-setup,ryeosd/scheduling")
        self.assertIn("one_e2e", archived)

    def test_archive_shards_archive_each_shard_by_binary(self):
        calls = self.invocations("--nextest-archive-shards", "{tmp}/shards", "--archive-shards", "3")
        lists = [c for c in calls if c[:2] == ["nextest", "list"]]
        self.assertIn("binaries-only", lists[0])
        self.assertEqual(len(lists), 4)  # the binaries, one per consumer group, then the binaries that may be split
        ignored = [c for c in lists[1:] if "package(ryeos-ui)" in c[c.index("-E") + 1]]
        self.assertEqual(ignored[0][ignored[0].index("--run-ignored") + 1], "only")
        archives = [c for c in calls if c[:2] == ["nextest", "archive"]]
        self.assertEqual(len(archives), 3)
        exprs = [c[c.index("-E") + 1] for c in archives]
        self.assertTrue(exprs[-1].startswith("not ("))
        named = [b for e in exprs[:-1] for b in e.split(" | ")]
        self.assertEqual(len(named), len(set(named)))
        for c in archives:
            self.assertIn("--workspace", c)
            self.assertTrue(c[c.index("--archive-file") + 1].endswith("/workspace.tar.zst"))

    def test_a_shard_archive_missing_a_planned_binary_fails_the_build(self):
        with self.assertRaises(AssertionError) as caught:
            self.invocations("--nextest-archive-shards", "{tmp}/shards", "--archive-shards", "3",
                             env={"GATE_FAKE_DROP": "ryeos-app"})
        self.assertIn("planned binary ryeos-app is missing", str(caught.exception))

    def test_archive_shards_take_no_package_and_need_a_count(self):
        for args in (("--nextest-archive-shards", "{tmp}/s"),
                     ("--nextest-archive-shards", "{tmp}/s", "--archive-shards", "0"),
                     ("--archive-shards", "2"),
                     ("--nextest-archive-shards", "{tmp}/s", "--archive-shards", "2", "-p", "lillux")):
            with self.subTest(args=args):
                with self.assertRaises(AssertionError):
                    self.invoke(*args)

    def test_workspace_bins_needs_an_archive(self):
        with self.assertRaises(AssertionError):
            self.invoke("--with-workspace-bins", "-p", "ryeosd")


if __name__ == "__main__":
    unittest.main()
