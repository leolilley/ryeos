#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:21Z:8defc4a21485c175614907c8f0cb09de60553b8bc1a88e9da1d69914472ecf82:ed25519.BcMimka+zuqoiR45MYHo5CPSdmphj067xadvIdy9qC2rPn1sbj4bjdjee6mVGubXkXyRUM4D2T0uSsWzkPEIAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI validation test in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Unit tests for node-proof-workflow-check.py: the real workflow passes and
# each refusal has a planted case.
import importlib.util
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("node_proof_workflow_check", HERE / "node-proof-workflow-check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

REAL = check.WORKFLOW.read_text()


def plant(old, new):
    assert REAL.count(old) >= 1, old
    return REAL.replace(old, new, 1)


class NodeProofWorkflowCheck(unittest.TestCase):
    def refused(self, text, expected):
        found = check.faults(text)
        self.assertTrue(any(expected in line for line in found), f"{expected!r} not in {found}")

    def test_the_real_workflow_passes(self):
        self.assertEqual(check.faults(REAL), [])

    def test_pull_request_target_is_refused_by_name(self):
        self.refused(plant("  workflow_dispatch:", "  pull_request_target:\n  workflow_dispatch:"), "pull_request_target")

    def test_another_trigger_is_refused(self):
        self.refused(plant("  workflow_dispatch:", "  push:\n  workflow_dispatch:"), "trigger push")

    def test_a_secret_reference_is_refused(self):
        self.refused(REAL + "# ${{ secrets.X }}\n", "secrets.")

    def test_secrets_inherit_is_refused(self):
        self.refused(REAL + "# secrets: inherit\n", "secrets: inherit")

    def test_a_write_permission_at_workflow_level_is_refused(self):
        self.refused(plant("permissions:\n  contents: read", "permissions:\n  contents: write"), "workflow: permissions")

    def test_a_job_level_permission_is_refused(self):
        self.refused(plant("    runs-on: ubuntu-24.04\n", "    runs-on: ubuntu-24.04\n    permissions:\n      contents: write\n"), "job node-proof: permissions")

    def test_id_token_is_refused(self):
        self.refused(REAL + "# id-token: write\n", "id-token")

    def test_a_job_level_uses_is_refused(self):
        self.refused(plant("    runs-on: ubuntu-24.04\n", "    uses: ./.github/workflows/x.yml\n    runs-on: ubuntu-24.04\n"), "job-level uses")

    def test_forbidden_run_commands_are_refused(self):
        for command in ("git push origin x", "gh release create v1", "gh workflow run ci.yml", "./publish-bundles.sh"):
            with self.subTest(command=command):
                self.refused(plant('echo "NODE_PROOF_NODES=$NODES"', command + '\n          echo "NODE_PROOF_NODES=$NODES"'), "a run step contains")

    def test_upload_paths_outside_the_logs_directory_are_refused(self):
        logs = "${{ runner.temp }}/node-proof-logs\n          if-no"
        for path in ("${{ runner.temp }}", "${{ env.TMPDIR }}/node-proof/1/app", "${{ runner.temp }}/node-proof-logs/../x",
                     "${{ runner.temp }}/node-proof-logs/.ryeos", "${{ runner.temp }}/node-proof-logs/keys",
                     "${{ runner.temp }}/node-proof-logs/app", ".ryeos"):
            with self.subTest(path=path):
                self.refused(plant(logs, path + "\n          if-no"), "upload path")

    def test_a_second_upload_line_is_checked(self):
        logs = "${{ runner.temp }}/node-proof-logs\n          if-no"
        self.refused(plant(logs, "${{ runner.temp }}/node-proof-logs\n            .ryeos\n          if-no"), "upload path")

    def test_a_logs_subdirectory_is_allowed(self):
        logs = "${{ runner.temp }}/node-proof-logs\n          if-no"
        self.assertEqual(check.faults(plant(logs, "${{ runner.temp }}/node-proof-logs/node-1\n          if-no")), [])


if __name__ == "__main__":
    unittest.main()
