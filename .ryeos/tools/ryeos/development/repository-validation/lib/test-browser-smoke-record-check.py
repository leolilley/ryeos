#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:21Z:a5549b613ce61fb2516fd070ff3d3dab60c08c81257d9c827ac340123b03d5fa:ed25519.Bm8LabheM3c66+PZIGF3G9gIfegUz7brhSb0KBuNt53OrVGJV4q7ZYPVSK9dzvWn5RQe6nAulC84Z0AHWyESDQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI validation test in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Unit tests for browser-smoke-record-check.py: the real workflow passes and
# each refusal has a planted case.
import importlib.util
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("browser_smoke_record_check", HERE / "browser-smoke-record-check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

REAL = check.WORKFLOW.read_text()
WRITE = """      - name: Record the commit the smoke passed on
        if: ${{ success() && github.event_name == 'push' && steps.ui.outputs.run != 'false' }}"""


def plant(old, new):
    assert REAL.count(old) >= 1, old
    return REAL.replace(old, new, 1)


class BrowserSmokeRecordCheck(unittest.TestCase):
    def refused(self, text, expected):
        found = check.faults(text)
        self.assertTrue(any(expected in line for line in found), f"{expected!r} not in {found}")

    def test_the_real_workflow_passes(self):
        self.assertEqual(check.faults(REAL), [])

    def test_a_record_after_a_failed_smoke_is_refused(self):
        self.refused(plant(WRITE, WRITE.replace("success()", "always()")), "lacks success()")

    def test_a_record_off_a_push_is_refused(self):
        self.refused(
            plant(WRITE, WRITE.replace(" && github.event_name == 'push'", "")), "lacks github.event_name"
        )

    def test_a_smoke_that_may_fail_quietly_is_refused(self):
        self.refused(
            plant("      - name: Exercise the browser client\n", "      - name: Exercise the browser client\n        continue-on-error: true\n"),
            "continue on error",
        )

    def test_a_range_without_the_ancestor_check_is_refused(self):
        self.refused(plant("git merge-base --is-ancestor", "git cat-file -e"), "ancestor")


if __name__ == "__main__":
    unittest.main()
