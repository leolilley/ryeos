"""The shipped integration wrapper takes nothing, asks for nothing and writes nothing."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

TOOL = (
    Path(__file__).resolve().parents[2]
    / "bundles/core/.ryeos/tools/ryeos/core/integrate/accept-candidate-tree.py"
)


def header():
    lines = []
    for line in TOOL.read_text().splitlines():
        if line.startswith("# ryeos-tool:"):
            lines.append("ryeos-tool:")
        elif lines and line.startswith("#   "):
            lines.append(line[len("# "):])
        elif lines:
            break
    return yaml.safe_load("\n".join(lines))["ryeos-tool"]


class AcceptCandidateTree(unittest.TestCase):
    def test_it_takes_no_parameters_and_declares_no_authority(self):
        tool = header()
        self.assertEqual(
            tool["config_schema"],
            {"type": "object", "properties": {}, "additionalProperties": False},
        )
        self.assertEqual(tool["workspace_access"], "immutable_current_generation")
        for absent in ("requires", "required_caps", "host_authority"):
            self.assertNotIn(absent, tool)

    def test_it_writes_nothing_and_reports_the_candidate_accepted_unchanged(self):
        with tempfile.TemporaryDirectory() as view:
            before = sorted(Path(view).rglob("*"))
            done = subprocess.run(
                [sys.executable, "-I", "-B", str(TOOL)],
                input=b"{}",
                capture_output=True,
                cwd=view,
                check=True,
            )
            self.assertEqual(sorted(Path(view).rglob("*")), before)
        self.assertEqual(
            json.loads(done.stdout),
            {"schema_version": 1, "integrated": "candidate tree accepted unchanged"},
        )


if __name__ == "__main__":
    unittest.main()
