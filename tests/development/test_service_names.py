"""The service-names check fails on a planted stale name and passes on every other case (X-165)."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("service_names", HERE / "service_names.py")
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)

ITEMS = {"external-content/import-retained-product", "project/owner"}


def run(source):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "tests").mkdir()
        (root / "tests" / "t.rs").write_text(source)
        real = check.TOP
        check.TOP = root
        try:
            return check.findings(files=["tests/t.rs"], items=ITEMS)
        finally:
            check.TOP = real


class ServiceNames(unittest.TestCase):
    def test_the_tree_names_only_shipped_services(self):
        self.assertEqual(check.findings(), [])

    def test_a_planted_stale_name_fails_with_its_file_and_line(self):
        found = run('fn t() {\n    call("service:external-content/import");\n}\n')
        self.assertEqual(found, ["tests/t.rs:2: service:external-content/import"])

    def test_a_shipped_name_passes(self):
        self.assertEqual(run('call("service:project/owner");\n'), [])

    def test_a_marker_on_the_line_or_the_line_above_allows_a_name_on_purpose(self):
        self.assertEqual(run('call("service:nope"); // service-name-not-an-item: refused on purpose\n'), [])
        self.assertEqual(run('// service-name-not-an-item: refused on purpose\ncall("service:nope");\n'), [])

    def test_a_marker_with_no_reason_does_not_allow_it(self):
        self.assertEqual(len(run('call("service:nope"); // service-name-not-an-item:\n')), 1)
        self.assertEqual(len(run('// service-name-not-an-item:   \ncall("service:nope");\n')), 1)

    def test_a_marker_two_lines_up_does_not_allow_it(self):
        self.assertEqual(len(run('// service-name-not-an-item: x\n\ncall("service:nope");\n')), 1)

    def test_every_literal_on_a_line_is_checked(self):
        found = run('f("service:project/owner", "service:gone/a", "service:gone/b");\n')
        self.assertEqual(len(found), 2)


if __name__ == "__main__":
    unittest.main()
