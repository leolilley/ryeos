#!/usr/bin/env python3
# ryeos:signed:2026-12-27T08:40:18Z:06105531c4c7dcac459e3a543a095c070dd61e597fadb77d3fd01c951fe87281:ed25519.Ai4uwkpVTaezmhjHohgJWx5aHvVuP6ysXe5t5oFkHcryMAx9nIrm94gRJVyksDgzS3zpBpv/Ysm1OiLxvxJLCQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""Planted-repository tests for release-cuts.py. Run: python3 -I -B test-release-cuts.py"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HELPER = Path(__file__).resolve().parent / "release-cuts.py"
EPOCH_FILE = "crates/daemon/ryeos-app/src/runtime_db.rs"
EPOCH_ID = f"version {EPOCH_FILE}::RUNTIME_OPERATOR_SCHEMA_EPOCH"


def runtime_db(epoch: int) -> str:
    return (
        f"const RUNTIME_OPERATOR_SCHEMA_EPOCH: u32 = {epoch};\n"
        "pub const RETRY_LIMIT: u32 = 3;\n"
        "#[cfg(test)]\nmod tests {\n    const PLANTED_SCHEMA_VERSION: u32 = 1;\n    fn f() { if true { } }\n}\n"
    )


def signed(content_hash: str, body: str) -> str:
    return f"# ryeos:signed:2026-12-04T00:00:00Z:{content_hash}:c2ln:{'f' * 64}\n{body}"


class Repo:
    def __init__(self, path: Path):
        self.path = path
        self.git("init", "-q", "-b", "next")
        for key, value in (("user.name", "test"), ("user.email", "test@example.invalid"), ("commit.gpgsign", "false"),
                           ("tag.gpgsign", "false")):
            self.git("config", key, value)
        self.write(EPOCH_FILE, runtime_db(152))
        self.commit("base")

    def git(self, *args: str) -> str:
        result = subprocess.run(["git", *args], cwd=self.path, capture_output=True, text=True)
        if result.returncode != 0:
            raise AssertionError(f"git {args}: {result.stderr}")
        return result.stdout

    def write(self, rel: str, text: str):
        path = self.path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self, message: str, tag: str | None = None):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)
        if tag:
            self.git("tag", tag)

    def run(self, command: str, version: str | None):
        args = [sys.executable, "-I", "-B", str(HELPER), command, "--to", "HEAD"]
        if version:
            args += ["--version", version]
        return subprocess.run(args, cwd=self.path, capture_output=True, text=True)


def entry(cut: str, steps: str = "Detector: D6\nOperator steps:\n- run `node reset execution-history --schema-cut-from 152 --schema-cut-to 153`\n") -> str:
    return f"## Cuts\n\n### {cut}\n{steps}\n"


class ReleaseCuts(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.repo = Repo(self.tmp)
        self.repo.git("tag", "v0.5.0")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def bump_epoch(self):
        self.repo.write(EPOCH_FILE, runtime_db(153))

    def assert_refused(self, result, *needles):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("REFUSE:", result.stdout)
        for needle in needles:
            self.assertIn(needle, result.stdout)

    def assert_passes(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("NO ENTRY", result.stdout)

    def test_epoch_bump_without_entry_is_refused(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.bump_epoch()
        self.repo.commit("epoch")
        self.assert_refused(self.repo.run("check", "0.6.0-rc.2"), f"{EPOCH_ID}: NO ENTRY")

    def test_epoch_bump_with_entry_passes(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.bump_epoch()
        self.repo.write("release-notes/pending/000-planted.md", "# Pending\n\n" + entry(EPOCH_ID))
        self.repo.commit("epoch")
        result = self.repo.run("check", "0.6.0-rc.2")
        self.assert_passes(result)
        self.assertIn(f"{EPOCH_ID}: entry", result.stdout)

    def test_entry_without_operator_steps_is_refused(self):
        self.bump_epoch()
        self.repo.write("release-notes/pending/000-planted.md", f"## Cuts\n\n### {EPOCH_ID}\nThe epoch moved.\nDetector: D6\nOperator steps:\n\n")
        self.repo.commit("epoch")
        self.assert_refused(self.repo.run("check", "0.6.0-rc.1"), "entry has no operator steps")

    def planted_epoch_entry(self, detector_lines: str):
        self.bump_epoch()
        self.repo.write("release-notes/pending/000-planted.md",
                        f"## Cuts\n\n### {EPOCH_ID}\n{detector_lines}Operator steps:\n- reset\n")
        self.repo.commit("epoch")
        return self.repo.run("check", "0.6.0-rc.1")

    def test_entry_without_a_detector_is_refused(self):
        result = self.planted_epoch_entry("")
        self.assert_refused(result, "no `Detector:` line", EPOCH_ID, "fresh-install-only", "D3b")

    def test_unknown_detector_token_is_refused(self):
        result = self.planted_epoch_entry("Detector: D6, D9\n")
        self.assert_refused(result, "unknown detector `D9`", EPOCH_ID)

    def test_empty_detector_and_empty_none_reason_are_refused(self):
        self.assert_refused(self.planted_epoch_entry("Detector:\n"), "the `Detector:` line is empty")
        self.repo.write("release-notes/pending/000-planted.md",
                        f"## Cuts\n\n### {EPOCH_ID}\nDetector: none:   \nOperator steps:\n- reset\n")
        self.repo.commit("empty none")
        self.assert_refused(self.repo.run("check", "0.6.0-rc.1"), "`Detector: none:` needs a reason")

    def test_a_multi_token_detector_line_is_accepted(self):
        self.assert_passes(self.planted_epoch_entry("Detector: D3, D3b\n"))

    def test_the_stored_record_detector_is_accepted(self):
        self.assert_passes(self.planted_epoch_entry("Detector: D8\n"))

    def test_clean_cut_without_a_detector_is_refused(self):
        self.bump_epoch()
        self.repo.commit("epoch", tag="v0.6.0-rc.1")
        self.repo.write("release-notes/pending/000-planted.md",
                        "## Cuts\n\n### clean-cut\nOperator steps:\n- reinstall\n")
        self.repo.commit("clean cut")
        self.assert_refused(self.repo.run("check", "0.6.0"), "`### clean-cut` entry: no `Detector:` line")

    def test_none_with_a_reason_is_a_step(self):
        self.bump_epoch()
        self.repo.write("release-notes/pending/000-planted.md", entry(EPOCH_ID, "Detector: none: no node was issued on 152.\nOperator steps: None: no node was issued on 152.\n"))
        self.repo.commit("epoch")
        self.assert_passes(self.repo.run("check", "0.6.0-rc.1"))

    def test_stable_range_starts_at_previous_stable_and_reads_rc_notes(self):
        # 0.5.0 -> (epoch) -> rc.1 -> (schema) -> 0.6.0: the stable release covers both cuts.
        self.bump_epoch()
        self.repo.write("release-notes/v0.6.0-rc.1.md", entry(EPOCH_ID))
        self.repo.commit("epoch", tag="v0.6.0-rc.1")
        self.repo.write("crates/clients/base/src/presentation.rs", "pub const SHARED_PRESENTATION_SCHEMA: u32 = 3;\n")
        self.repo.commit("schema")
        schema_id = "version crates/clients/base/src/presentation.rs::SHARED_PRESENTATION_SCHEMA"
        refused = self.repo.run("check", "0.6.0")
        self.assert_refused(refused, f"cuts from v0.5.0", f"{schema_id}: NO ENTRY", f"{EPOCH_ID}: entry")
        self.repo.write("release-notes/pending/000-planted.md", entry(schema_id, "Detector: none: a client-side format.\nOperator steps:\n- None: a client-side format.\n"))
        self.repo.commit("notes")
        self.assert_passes(self.repo.run("check", "0.6.0"))
        # Without the rc's notes file, the rc-era cut is refused again.
        self.repo.git("rm", "-q", "release-notes/v0.6.0-rc.1.md")
        self.repo.commit("drop rc notes")
        self.assert_refused(self.repo.run("check", "0.6.0"), f"{EPOCH_ID}: NO ENTRY")

    def test_an_rc_starts_at_the_previous_rc(self):
        self.bump_epoch()
        self.repo.commit("epoch", tag="v0.6.0-rc.1")
        result = self.repo.run("check", "0.6.0-rc.2")
        self.assert_passes(result)
        self.assertIn("cuts from v0.6.0-rc.1", result.stdout)

    def test_entry_in_the_released_notes_file_passes(self):
        self.bump_epoch()
        self.repo.write("release-notes/v0.6.0-rc.1.md", entry(EPOCH_ID))
        self.repo.commit("epoch")
        self.assert_passes(self.repo.run("check", "0.6.0-rc.1"))

    def test_other_tag_suffixes_are_not_releases(self):
        self.repo.commit("ple", tag="v0.6.0-ple.11")
        self.bump_epoch()
        self.repo.commit("epoch")
        self.assert_refused(self.repo.run("check", "0.6.0-rc.1"), "cuts from v0.5.0", EPOCH_ID)

    def test_integer_schema_and_string_id_bumps_are_cuts(self):
        self.repo.write("crates/clients/base/src/ui/layout.rs",
                        'pub const VIEW_SET_COMPOSITION_SCHEMA: u32 = 2;\nconst SCHEMA: &str = "ryeos.ui.layout-preferences.v6";\n'
                        'const SPEC_SCHEMA: &str =\n    "ryeos/onboarding/v2";\nconst LABEL_SCHEMA: &str = "plain";\n')
        self.repo.commit("consts", tag="v0.6.0-rc.1")
        self.repo.write("crates/clients/base/src/ui/layout.rs",
                        'pub const VIEW_SET_COMPOSITION_SCHEMA: u32 = 3;\nconst SCHEMA: &str = "ryeos.ui.layout-preferences.v7";\n'
                        'const SPEC_SCHEMA: &str =\n    "ryeos/onboarding/v3";\nconst LABEL_SCHEMA: &str = "other";\n')
        self.repo.commit("bump")
        result = self.repo.run("report", None)
        base = "version crates/clients/base/src/ui/layout.rs::"
        self.assertIn(f"{base}VIEW_SET_COMPOSITION_SCHEMA: NO ENTRY (2->3)", result.stdout)
        self.assertIn(f"{base}SCHEMA: NO ENTRY (ryeos.ui.layout-preferences.v6->ryeos.ui.layout-preferences.v7)", result.stdout)
        self.assertIn(f"{base}SPEC_SCHEMA: NO ENTRY (ryeos/onboarding/v2->ryeos/onboarding/v3)", result.stdout)
        self.assertNotIn("LABEL_SCHEMA", result.stdout)
        self.assertEqual(result.returncode, 0)

    def test_test_code_constants_are_ignored(self):
        self.repo.write("crates/demo/tests/planted.rs", "const PLANTED_SCHEMA_VERSION: u32 = 1;\n")
        self.repo.write(EPOCH_FILE, runtime_db(152).replace("PLANTED_SCHEMA_VERSION: u32 = 1", "PLANTED_SCHEMA_VERSION: u32 = 2"))
        self.repo.write("crates/demo/src/thing.rs", "pub const RETRY_LIMIT: u32 = 9;\n")
        self.repo.commit("tests only")
        result = self.repo.run("check", "0.6.0-rc.1")
        self.assert_passes(result)
        self.assertIn("  none", result.stdout)

    def test_kind_schema_profile_section_and_bundle_resign_are_cuts(self):
        self.repo.write("bundles/core/.ryeos/node/engine/kinds/tool/tool.kind-schema.yaml", signed("a" * 64, "x: 1\n"))
        self.repo.write("bundles/.ryeos/node/init/profiles/standard.yaml", "a: 1\n")
        self.repo.write("crates/engine/ryeos-node-runtime/src/node_policy/sections/membership.rs", "fn a() {}\n")
        self.repo.write("bundles/codex/.ryeos/tools/codex/run.py", signed("b" * 64, "print(1)\n"))
        self.repo.write("bundles/codex/README.md", "unsigned\n")
        self.repo.commit("files", tag="v0.6.0-rc.1")
        self.repo.write("bundles/core/.ryeos/node/engine/kinds/tool/tool.kind-schema.yaml", signed("c" * 64, "x: 2\n"))
        self.repo.write("bundles/.ryeos/node/init/profiles/standard.yaml", "a: 2\n")
        self.repo.write("crates/engine/ryeos-node-runtime/src/node_policy/sections/membership.rs", "fn b() {}\n")
        self.repo.write("bundles/codex/.ryeos/tools/codex/run.py", signed("d" * 64, "print(2)\n"))
        self.repo.write("bundles/web/README.md", "unsigned change\n")
        self.repo.commit("change")
        result = self.repo.run("check", "0.6.0-rc.2")
        self.assert_refused(result, "kind-schema core/tool: NO ENTRY", "node-policy profile standard.yaml: NO ENTRY",
                            "node-policy section membership.rs: NO ENTRY", "bundle-resign core: NO ENTRY",
                            "bundle-resign codex: NO ENTRY")
        self.assertNotIn("bundle-resign web", result.stdout)

    def test_a_runtime_epoch_fragment_or_freeze_marker_is_a_cut(self):
        base = "crates/daemon/ryeos-app/runtime-epoch"
        self.repo.write(f"{base}/fragments/old.md", "---\nrow: T-1\nsummary: x\n---\n")
        self.repo.write(f"{base}/frozen/10.txt", "old\n")
        self.repo.commit("files", tag="v0.6.0-rc.1")
        # An edit to a file already there is not a cut.
        self.repo.write(f"{base}/fragments/old.md", "---\nrow: T-1\nsummary: y\n---\n")
        self.repo.commit("edit")
        self.assert_passes(self.repo.run("check", "0.6.0-rc.2"))
        # A planted fragment and a new freeze marker each are one.
        self.repo.write(f"{base}/fragments/planted-change.md", "---\nrow: T-2\nsummary: z\n---\n")
        self.repo.write(f"{base}/frozen/11.txt", "planted-change\n")
        self.repo.write(f"{base}/README.md", "not a cut\n")
        self.repo.commit("planted")
        result = self.repo.run("check", "0.6.0-rc.2")
        self.assert_refused(result, "runtime-epoch fragment planted-change: NO ENTRY",
                            "runtime-epoch freeze 11: NO ENTRY")
        self.assertNotIn("runtime-epoch fragment old", result.stdout)
        self.assertNotIn("README", result.stdout)
        notes = ("# Pending\n\n## Cuts\n\n### runtime-epoch fragment planted-change\nDetector: D6\nOperator steps:\n- None: test\n\n"
                 "### runtime-epoch freeze 11\nDetector: D6\nOperator steps:\n- None: test\n")
        self.repo.write("release-notes/pending/000-planted.md", notes)
        self.repo.commit("entries")
        self.assert_passes(self.repo.run("check", "0.6.0-rc.2"))

    CLEAN = "## Cuts\n\n### clean-cut\nDetector: fresh-install-only\nOperator steps:\n- retire the node and install 0.6.0 fresh (ryeos init)\n"

    def test_clean_cut_covers_a_stable_minor_crossing(self):
        self.bump_epoch()
        self.repo.commit("epoch", tag="v0.6.0-rc.1")
        self.repo.write("crates/clients/base/src/presentation.rs", "pub const SHARED_PRESENTATION_SCHEMA: u32 = 3;\n")
        self.repo.write("release-notes/pending/000-planted.md", self.CLEAN)
        self.repo.commit("schema + clean cut")
        result = self.repo.run("check", "0.6.0")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("clean-cut: entry covers every cut below", result.stdout)
        self.assertIn(f"{EPOCH_ID}: covered by clean-cut", result.stdout)

    def test_clean_cut_is_ignored_for_an_rc_with_its_per_cut_entries(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.bump_epoch()
        self.repo.write("release-notes/pending/000-planted.md", self.CLEAN + "\n" + entry(EPOCH_ID).replace("## Cuts\n\n", ""))
        self.repo.commit("epoch + clean cut + per-cut entry")
        result = self.repo.run("check", "0.6.0-rc.2")
        self.assert_passes(result)
        self.assertIn("clean-cut: not applicable to this range (v0.6.0-rc.1 to 0.6.0-rc.2)", result.stdout)
        self.assertIn(f"{EPOCH_ID}: entry", result.stdout)
        self.assertNotIn("covered by clean-cut", result.stdout)

    def test_clean_cut_does_not_cover_a_missing_per_cut_entry_for_an_rc(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.bump_epoch()
        schema = "crates/clients/base/src/presentation.rs"
        self.repo.write(schema, "pub const SHARED_PRESENTATION_SCHEMA: u32 = 3;\n")
        self.repo.write("release-notes/pending/000-planted.md", self.CLEAN + "\n" + entry(EPOCH_ID).replace("## Cuts\n\n", ""))
        self.repo.commit("epoch + schema, one entry")
        result = self.repo.run("check", "0.6.0-rc.2")
        self.assert_refused(result, f"version {schema}::SHARED_PRESENTATION_SCHEMA: NO ENTRY (added 3)", "1 cut(s)")
        self.assertIn(f"{EPOCH_ID}: entry", result.stdout)

    def test_next_rc_names_the_rc_after_the_newest_reachable_one(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.repo.commit("rc2", tag="v0.6.0-rc.2")
        self.assertEqual(self.repo.run("next-rc", "0.6.0").stdout.strip(), "0.6.0-rc.3")

    def test_next_rc_is_empty_with_no_rc_tag_or_for_an_rc_version(self):
        self.repo.commit("work")
        self.assertEqual(self.repo.run("next-rc", "0.6.0").stdout.strip(), "")
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.assertEqual(self.repo.run("next-rc", "0.6.0-rc.2").stdout.strip(), "")
        self.assertEqual(self.repo.run("next-rc", "0.7.0").stdout.strip(), "")

    def test_the_stable_check_passes_on_a_clean_cut_while_the_next_rc_check_finds_the_missing_entry(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.bump_epoch()
        self.repo.write("release-notes/pending/000-planted.md", self.CLEAN)
        self.repo.commit("epoch, clean cut only")
        self.assertEqual(self.repo.run("check", "0.6.0").returncode, 0)
        rc = self.repo.run("next-rc", "0.6.0").stdout.strip()
        self.assertEqual(rc, "0.6.0-rc.2")
        self.assert_refused(self.repo.run("check", rc), f"{EPOCH_ID}: NO ENTRY")
        report = self.repo.run("report", rc)
        self.assertEqual(report.returncode, 0, report.stdout + report.stderr)
        self.assertIn(f"would refuse: 1 cut(s)", report.stdout)

    def test_clean_cut_is_not_applicable_to_a_patch_range(self):
        self.repo.commit("0.6.0", tag="v0.6.0")
        self.bump_epoch()
        self.repo.write("release-notes/pending/000-planted.md", self.CLEAN)
        self.repo.commit("epoch + clean cut")
        result = self.repo.run("check", "0.6.1")
        self.assert_refused(result, f"{EPOCH_ID}: NO ENTRY")
        self.assertIn("clean-cut: not applicable to this range (v0.6.0 to 0.6.1)", result.stdout)
        self.assertNotIn("covers only", result.stdout)
        self.repo.write("release-notes/pending/000-planted.md", self.CLEAN + "\n" + entry(EPOCH_ID).replace("## Cuts\n\n", ""))
        self.repo.commit("per-cut entry")
        self.assert_passes(self.repo.run("check", "0.6.1"))


    def test_headings_outside_the_cuts_section_are_not_entries(self):
        self.bump_epoch()
        self.repo.write("release-notes/pending/000-planted.md",
                        f"# Pending release notes\n\n## Known issues\n\n### {EPOCH_ID}\nOperator steps:\n- not an entry here\n\n"
                        "### rc.1 known issue\nText.\n")
        self.repo.commit("epoch")
        result = self.repo.run("check", "0.6.0-rc.1")
        self.assert_refused(result, f"{EPOCH_ID}: NO ENTRY")
        self.assertNotIn("stale entry", result.stdout)

    def plant_shipped_notes(self):
        """Each shipped pending file, as its own file: joined into one text, a file that is only a
        note would land after the previous file's `## Cuts` section and be read as part of it."""
        for source in sorted((Path(__file__).resolve().parents[6] / "release-notes/pending").glob("*.md")):
            self.repo.write(f"release-notes/pending/{source.name}", source.read_text())

    def test_the_shipped_pending_file_parses_and_passes_its_stable_release(self):
        # The shipped notes may carry entries (the 0.6.0 clean-cut entry), so
        # they are checked against the stable minor crossing they are written
        # for, which a clean-cut entry is allowed to cover.
        # Per-id entries for real cuts are expected beside it: in this small
        # planted repository none of those cuts exist, so they are reported
        # stale here (a report, never a refusal) and must not fail the test.
        self.plant_shipped_notes()
        self.repo.commit("shipped notes")
        result = self.repo.run("check", "0.6.0")
        self.assert_passes(result)
        self.assertIn("clean-cut: entry covers every cut below", result.stdout)
        self.assertNotIn("REFUSE", result.stdout)

    def test_a_per_id_entry_beside_the_clean_cut_never_fails_the_shipped_file(self):
        self.plant_shipped_notes()
        planted = "version crates/elsewhere/src/lib.rs::REAL_CUT_SCHEMA 3->4"
        self.repo.write("release-notes/pending/zzz-planted.md", entry(planted))
        self.repo.commit("shipped notes + a per-id entry for a cut this fixture lacks")
        result = self.repo.run("check", "0.6.0")
        self.assert_passes(result)
        self.assertIn(f"stale entry (no such cut in this range): {planted}", result.stdout)

    def test_one_entry_covers_every_bump_of_a_constant_in_the_range(self):
        # Two merges bump the epoch (152->153, 153->154); the release range shows one
        # cut, and the entry written for the first merge still matches it.
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.bump_epoch()
        self.repo.write("release-notes/pending/000-planted.md", entry(EPOCH_ID))
        self.repo.commit("epoch 153 with its entry")
        self.repo.write(EPOCH_FILE, runtime_db(154))
        self.repo.commit("epoch 154")
        result = self.repo.run("check", "0.6.0-rc.2")
        self.assert_passes(result)
        self.assertIn(f"{EPOCH_ID}: entry (152->154)", result.stdout)

    def test_an_entry_matches_whatever_the_range_starts_from(self):
        # The same change reads "added" from an older start and "old->new" from a newer one.
        self.repo.write("crates/demo/src/v.rs", "pub const DEMO_SCHEMA_VERSION: u32 = 4;\n")
        self.repo.commit("v4", tag="v0.6.0-rc.1")
        self.repo.write("crates/demo/src/v.rs", "pub const DEMO_SCHEMA_VERSION: u32 = 5;\n")
        self.repo.write("release-notes/pending/000-planted.md", entry("version crates/demo/src/v.rs::DEMO_SCHEMA_VERSION"))
        self.repo.commit("v5 with its entry")
        from_rc = self.repo.run("check", "0.6.0-rc.2")
        self.assert_passes(from_rc)
        self.assertIn("DEMO_SCHEMA_VERSION: entry (4->5)", from_rc.stdout)
        from_stable = self.repo.run("report", "0.6.0")
        self.assertIn("DEMO_SCHEMA_VERSION: entry (added 5)", from_stable.stdout)
    SCOPED = "crates/demo/src/scoped.rs"

    def scoped_id(self, key: str) -> str:
        return f"version {self.SCOPED}::{key}"

    def test_same_name_consts_in_different_impls_get_distinct_stable_ids(self):
        self.repo.write(self.SCOPED, "impl Alpha { const FORMAT_VERSION: u32 = 1; }\n"
                        "impl<T> Beta<T> { const FORMAT_VERSION: u32 = 1; }\n"
                        "impl Codec for Gamma { const FORMAT_VERSION: u32 = 1; }\n"
                        "mod outer { impl Inner { const FORMAT_VERSION: u32 = 1; } }\n")
        self.repo.commit("consts", tag="v0.6.0-rc.1")
        self.repo.write(self.SCOPED, "impl Alpha { const FORMAT_VERSION: u32 = 2; }\n"
                        "impl<T> Beta<T> { const FORMAT_VERSION: u32 = 2; }\n"
                        "impl Codec for Gamma { const FORMAT_VERSION: u32 = 2; }\n"
                        "mod outer { impl Inner { const FORMAT_VERSION: u32 = 2; } }\n")
        self.repo.commit("bump")
        out = self.repo.run("report", None).stdout
        for key in ("Alpha::FORMAT_VERSION", "Beta::FORMAT_VERSION", "Gamma::FORMAT_VERSION", "outer::Inner::FORMAT_VERSION"):
            self.assertIn(f"{self.scoped_id(key)}: NO ENTRY (1->2)", out)

    def test_a_same_name_const_inserted_above_does_not_rename_the_existing_id(self):
        self.repo.write(self.SCOPED, "impl Old { const FORMAT_VERSION: u32 = 1; }\n")
        self.repo.commit("old", tag="v0.6.0-rc.1")
        self.repo.write(self.SCOPED, "impl New { const FORMAT_VERSION: u32 = 7; }\n"
                        "impl Old { const FORMAT_VERSION: u32 = 2; }\n")
        self.repo.write("release-notes/pending/000-planted.md", entry(self.scoped_id("Old::FORMAT_VERSION")))
        self.repo.commit("insert New above Old, bump Old")
        result = self.repo.run("report", "0.6.0-rc.2")
        self.assertIn(f"{self.scoped_id('Old::FORMAT_VERSION')}: entry (1->2)", result.stdout)
        self.assertIn(f"{self.scoped_id('New::FORMAT_VERSION')}: NO ENTRY (added 7)", result.stdout)
        self.assertNotIn("stale entry", result.stdout)

    def test_a_top_level_const_keeps_its_plain_id_beside_scoped_ones(self):
        self.repo.write(self.SCOPED, "pub const FORMAT_VERSION: u32 = 1;\nimpl A { const FORMAT_VERSION: u32 = 1; }\n"
                        "fn f() { const LOCAL_EPOCH: u32 = 1; }\n")
        self.repo.commit("consts", tag="v0.6.0-rc.1")
        self.repo.write(self.SCOPED, "pub const FORMAT_VERSION: u32 = 2;\nimpl A { const FORMAT_VERSION: u32 = 1; }\n"
                        "fn f() { const LOCAL_EPOCH: u32 = 2; }\n")
        self.repo.commit("bump")
        out = self.repo.run("report", None).stdout
        self.assertIn(f"{self.scoped_id('FORMAT_VERSION')}: NO ENTRY (1->2)", out)
        self.assertIn(f"{self.scoped_id('f::LOCAL_EPOCH')}: NO ENTRY (1->2)", out)
        self.assertNotIn("A::FORMAT_VERSION", out)

    def test_two_same_name_consts_in_one_scope_are_a_fault(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.repo.write(self.SCOPED, "impl A { const FORMAT_VERSION: u32 = 1; }\nimpl A { const FORMAT_VERSION: u32 = 2; }\n")
        self.repo.commit("duplicate")
        for command in ("report", "check"):
            result = self.repo.run(command, "0.6.0-rc.2")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(self.SCOPED, result.stderr)
            self.assertIn("A::FORMAT_VERSION", result.stderr)
            self.assertIn("no stable id", result.stderr)

    def test_braces_in_strings_and_comments_do_not_break_the_scope(self):
        self.repo.write(self.SCOPED, 'const OPEN: &str = "{";\n// impl Fake {\n/* impl Fake2 { */\n'
                        "const RAW: &str = r#\"} impl Fake3 {\"#;\nconst BRACE: char = '{';\nconst QUOTE: char = '\"';\n"
                        "fn lifetimes<'a>(x: &'a str) -> &'a str { x }\n"
                        "impl Real { const FORMAT_VERSION: u32 = 1; }\npub const TOP_EPOCH: u32 = 1;\n")
        self.repo.commit("consts", tag="v0.6.0-rc.1")
        self.repo.write(self.SCOPED, self.repo.path.joinpath(self.SCOPED).read_text().replace("= 1;", "= 2;"))
        self.repo.commit("bump")
        out = self.repo.run("report", None).stdout
        self.assertIn(f"{self.scoped_id('Real::FORMAT_VERSION')}: NO ENTRY (1->2)", out)
        self.assertIn(f"{self.scoped_id('TOP_EPOCH')}: NO ENTRY (1->2)", out)
        self.assertNotIn("Fake", out)

    def test_cfg_predicates_requiring_test_are_stripped_and_others_kept(self):
        def module(cfg: str, name: str) -> str:
            return f"#[cfg({cfg})]\nmod {name} {{ const {name.upper()}_SCHEMA_VERSION: u32 = 1; }}\n"
        body = (module("test", "plain") + module('all(test, target_os = "linux")', "first")
                + module('all(target_os = "linux", test)', "last")
                + module("any(test, feature = \"x\")", "either") + module("not(test)", "outside"))
        self.repo.write(self.SCOPED, body)
        self.repo.commit("mods", tag="v0.6.0-rc.1")
        self.repo.write(self.SCOPED, body.replace("= 1;", "= 2;"))
        self.repo.commit("bump")
        out = self.repo.run("report", None).stdout
        self.assertIn(f"{self.scoped_id('either::EITHER_SCHEMA_VERSION')}: NO ENTRY (1->2)", out)
        self.assertIn(f"{self.scoped_id('outside::OUTSIDE_SCHEMA_VERSION')}: NO ENTRY (1->2)", out)
        for name in ("PLAIN", "FIRST", "LAST"):
            self.assertNotIn(name, out)


    def test_stale_entry_is_reported_not_refused(self):
        self.repo.write("release-notes/pending/000-planted.md", entry("version crates/x.rs::GONE_SCHEMA 1->2"))
        self.repo.commit("notes")
        result = self.repo.run("check", "0.6.0-rc.1")
        self.assert_passes(result)
        self.assertIn("stale entry (no such cut in this range): version crates/x.rs::GONE_SCHEMA 1->2", result.stdout)

    def test_a_note_heading_written_in_two_files_is_refused(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.repo.write("release-notes/pending/000-carried-over.md", "# Pending\n\n## Known issues\n\nOne.\n")
        self.repo.write("release-notes/pending/X-1.md", "## Known issues\n\nTwo.\n")
        self.repo.commit("two copies")
        self.assert_refused(self.repo.run("check", "0.6.0-rc.2"), "note heading `## Known issues` is in "
                            "release-notes/pending/000-carried-over.md and release-notes/pending/X-1.md")

    def test_a_cut_entry_written_in_two_files_is_refused(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.bump_epoch()
        self.repo.write("release-notes/pending/000-carried-over.md", entry(EPOCH_ID))
        self.repo.write("release-notes/pending/X-1.md", entry(EPOCH_ID))
        self.repo.commit("two copies")
        self.assert_refused(self.repo.run("check", "0.6.0-rc.2"), f"cut entry `### {EPOCH_ID}` is in "
                            "release-notes/pending/000-carried-over.md and release-notes/pending/X-1.md")

    def test_entries_in_separate_files_count_and_notes_body_prints_each_once_in_file_order(self):
        self.repo.write("release-notes/pending/000-carried-over.md", "# Pending\n\n## Alpha\n\na\n\n## Cuts\n\n### one\nDetector: D6\nOperator steps:\n- x\n")
        self.repo.write("release-notes/pending/B-2.md", "## Beta\n\nb\n\n## Cuts\n\n### three\nDetector: D6\nOperator steps:\n- x\n")
        self.repo.write("release-notes/pending/A-1.md", "## Gamma\n\ng\n\n## Cuts\n\n### two\nDetector: D6\nOperator steps:\n- x\n")
        self.repo.commit("notes")
        out = self.repo.run("notes-body", "0.6.0-rc.1").stdout
        # every note in file order (000-carried-over first, A-1 before B-2), then one `## Cuts` last holding the
        # cut entries of every file in file order
        self.assertEqual(out, "# ryeos 0.6.0-rc.1\n\n## Alpha\n\na\n\n## Gamma\n\ng\n\n## Beta\n\nb\n\n"
                              "## Cuts\n\n"
                              "### one\nDetector: D6\nOperator steps:\n- x\n\n"
                              "### two\nDetector: D6\nOperator steps:\n- x\n\n"
                              "### three\nDetector: D6\nOperator steps:\n- x\n")

    def test_a_note_heading_repeated_inside_one_file_is_refused(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.repo.write("release-notes/pending/X-1.md", "## Known issues\n\nOne.\n\n## Known issues\n\nTwo.\n")
        self.repo.commit("repeat")
        self.assert_refused(self.repo.run("check", "0.6.0-rc.2"), "note heading `## Known issues` is in "
                            "release-notes/pending/X-1.md and release-notes/pending/X-1.md")

    def test_a_cut_entry_repeated_inside_one_file_is_refused(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.bump_epoch()
        self.repo.write("release-notes/pending/X-1.md", entry(EPOCH_ID) + entry(EPOCH_ID).replace("## Cuts\n\n", ""))
        self.repo.commit("repeat")
        self.assert_refused(self.repo.run("check", "0.6.0-rc.2"), f"cut entry `### {EPOCH_ID}` is in "
                            "release-notes/pending/X-1.md and release-notes/pending/X-1.md")

    def test_an_entry_with_two_detector_lines_is_refused(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.bump_epoch()
        two = f"## Cuts\n\n### {EPOCH_ID}\nDetector: D6\nOperator steps:\n- reset\n\nA second note, no heading.\n\nDetector: none: x\nOperator steps:\n- None.\n"
        self.repo.write("release-notes/pending/X-1.md", two)
        self.repo.commit("two detectors")
        self.assert_refused(self.repo.run("check", "0.6.0-rc.2"), "the entry has 2 `Detector:` lines")

    def test_an_entry_with_two_detector_lines_is_refused_even_for_a_cut_that_is_not_in_the_range(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        two = "## Cuts\n\n### elsewhere\nDetector: D6\nOperator steps:\n- x\n\nDetector: D3\nOperator steps:\n- y\n"
        self.repo.write("release-notes/pending/X-1.md", two)
        self.repo.commit("two detectors, no such cut")
        self.assert_refused(self.repo.run("check", "0.6.0-rc.2"), "the entry for `elsewhere`: the entry has 2 `Detector:` lines")

    def test_an_entry_with_one_detector_line_each_is_not_refused_for_it(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        self.repo.write("release-notes/pending/X-1.md", "## Cuts\n\n### a\nDetector: D6\nOperator steps:\n- x\n\n### b\nDetector: D3\nOperator steps:\n- y\n")
        self.repo.commit("two entries")
        self.assert_passes(self.repo.run("check", "0.6.0-rc.2"))

    def test_a_clean_cut_entry_with_two_detector_lines_is_refused(self):
        self.repo.commit("rc1", tag="v0.6.0-rc.1")
        two = "## Cuts\n\n### clean-cut\nDetector: fresh-install-only\nOperator steps:\n- reinstall\n\nDetector: D3\nOperator steps:\n- y\n"
        self.repo.write("release-notes/pending/X-1.md", two)
        self.repo.commit("two detectors in the clean-cut entry")
        self.assert_refused(self.repo.run("check", "0.6.0-rc.2"), "the entry for `clean-cut`: the entry has 2 `Detector:` lines")

    def merge_tree(self, first: str, second: str) -> int:
        """`git merge-tree --write-tree`, as merge-one.sh runs it; 1 on a conflict."""
        return subprocess.run(["git", "merge-tree", "--write-tree", first, second], cwd=self.repo.path,
                              capture_output=True, text=True).returncode

    def two_branches(self, files: dict[str, str], note_path):
        """A base with `files`, then two branches from it that each add one note at `note_path(name)`."""
        for path, text in files.items():
            self.repo.write(path, text)
        self.repo.commit("base")
        main = self.repo.git("rev-parse", "--abbrev-ref", "HEAD").strip()
        for name in ("one", "two"):
            self.repo.git("checkout", "-q", "-b", name, main)
            path, text = note_path(name)
            self.repo.write(path, files.get(path, "") + text)
            self.repo.commit(name)
        return self.merge_tree("one", "two")

    def test_two_branches_that_each_add_a_note_to_one_pending_file_conflict(self):
        base = "# Pending\n\n## Alpha\n\na\n"
        status = self.two_branches({"release-notes/pending.md": base},
                                   lambda n: ("release-notes/pending.md", f"\n## Note {n}\n\n{n}\n"))
        self.assertEqual(status, 1)

    def test_two_branches_that_each_add_a_note_file_merge_without_a_conflict(self):
        base = "# Pending\n\n## Alpha\n\na\n"
        status = self.two_branches({"release-notes/pending/000-carried-over.md": base},
                                   lambda n: (f"release-notes/pending/X-{n}.md", f"## Note {n}\n\n{n}\n"))
        self.assertEqual(status, 0)


class NotesBody(unittest.TestCase):
    HEADER = "# Pending release notes\n\nNotes for the next release.\n\nMore header text.\n\n"
    SECTIONS = "## Cuts\n\n### clean-cut\nOperator steps:\n- reinstall\n\n## Known issues\n\nNone.\n"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.repo = Repo(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def body(self, version: str = "0.6.0-rc.1"):
        return self.repo.run("notes-body", version)

    def test_the_versions_own_file_is_the_body(self):
        self.repo.write("release-notes/v0.6.0-rc.1.md", "# v0.6.0-rc.1 notes\n\nintro\n\n## Cuts\n\nown\n")
        self.repo.commit("notes")
        result = self.body()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "# ryeos 0.6.0-rc.1\n\n## Cuts\n\nown\n")

    def test_pending_is_used_with_its_header_dropped_and_a_title_added(self):
        self.repo.write("release-notes/pending/000-planted.md", self.HEADER + self.SECTIONS)
        self.repo.commit("notes")
        result = self.body()
        self.assertEqual(result.returncode, 0, result.stderr)
        # notes first, then the one `## Cuts` last
        self.assertEqual(result.stdout, "# ryeos 0.6.0-rc.1\n\n## Known issues\n\nNone.\n\n"
                                        "## Cuts\n\n### clean-cut\nOperator steps:\n- reinstall\n")
        self.assertNotIn("Pending release notes", result.stdout)

    def test_pending_without_a_section_is_refused(self):
        self.repo.write("release-notes/pending/000-planted.md", self.HEADER)
        self.repo.commit("notes")
        result = self.body()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("no `## ` section", result.stderr)

    def test_no_notes_file_is_refused(self):
        result = self.body()
        self.assertEqual(result.returncode, 1)
        self.assertIn("no release body", result.stderr)

    def test_a_stable_body_folds_in_each_rc_then_the_pending_entries(self):
        self.repo.write("release-notes/v0.6.0-rc.2.md", "# t\n\n## Cuts\n\n### second\nrc2 entry\n")
        self.repo.write("release-notes/v0.6.0-rc.1.md", "# t\n\n## Cuts\n\n### first\nrc1 entry\n")
        self.repo.write("release-notes/pending/000-planted.md", self.HEADER + "## Cuts\n\n### late\npost-rc entry\n")
        self.repo.commit("notes")
        result = self.body("0.6.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            "# ryeos 0.6.0\n\n"
            "## 0.6.0-rc.1\n\n### Cuts\n\n#### first\nrc1 entry\n\n"
            "## 0.6.0-rc.2\n\n### Cuts\n\n#### second\nrc2 entry\n\n"
            "## Since 0.6.0-rc.2\n\n### Cuts\n\n#### late\npost-rc entry\n",
        )

    def test_a_stable_body_without_post_rc_entries_is_the_rc_notes(self):
        self.repo.write("release-notes/v0.6.0-rc.1.md", "# t\n\n## Cuts\n\nrc1 entry\n")
        self.repo.write("release-notes/pending/000-planted.md", self.HEADER)
        self.repo.commit("notes")
        result = self.body("0.6.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "# ryeos 0.6.0\n\n## 0.6.0-rc.1\n\n### Cuts\n\nrc1 entry\n")

    def test_a_stable_body_refuses_an_empty_rc_notes_file(self):
        self.repo.write("release-notes/v0.6.0-rc.1.md", "# t\n\nno sections\n")
        self.repo.commit("notes")
        result = self.body("0.6.0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("rc's notes cannot be empty", result.stderr)

    def test_an_rc_body_never_folds_in_other_rcs(self):
        self.repo.write("release-notes/v0.6.0-rc.1.md", "# t\n\n## Cuts\n\nrc1 entry\n")
        self.repo.write("release-notes/pending/000-planted.md", self.HEADER + "## Cuts\n\nrc2 pending\n")
        self.repo.commit("notes")
        result = self.body("0.6.0-rc.2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "# ryeos 0.6.0-rc.2\n\n## Cuts\n\nrc2 pending\n")

    def test_the_versions_own_file_wins_over_pending(self):
        self.repo.write("release-notes/pending/000-planted.md", self.HEADER + "## Cuts\n\npending entry\n")
        self.repo.write("release-notes/v0.6.0-rc.1.md", "# t\n\n## Cuts\n\nreleased entry\n")
        self.repo.commit("notes")
        result = self.body()
        self.assertIn("released entry", result.stdout)
        self.assertNotIn("pending entry", result.stdout)

    def test_a_version_is_required(self):
        result = subprocess.run([sys.executable, "-I", "-B", str(HELPER), "notes-body", "--to", "HEAD"],
                                cwd=self.tmp, capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
