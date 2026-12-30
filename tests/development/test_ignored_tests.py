"""The ignored-tests guard fails on each way a test can go unaccounted (X-8)."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("ignored_tests", HERE / "ignored_tests.py")
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)


def run(files, table, workflow=None):
    """Check a throwaway tree: `files` is {path: text}, `table` is the tsv body under its header."""
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text)
        (root / "t.tsv").write_text(guard.HEADER + "\n" + table)
        guard.TABLE = root / "t.tsv"
        guard.tracked_rust_files = lambda: sorted(files)
        guard.TOP = root
        return guard.check(workflow if workflow is not None else "")


class IgnoredTestsGuard(unittest.TestCase):
    def test_the_tree_is_accounted(self):
        # restore the real paths (run() repoints them) and check the committed table
        spec = importlib.util.spec_from_file_location("ignored_tests_real", HERE / "ignored_tests.py")
        real = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(real)
        self.assertEqual(real.check(), [])

    def test_a_row_that_names_a_known_input_passes(self):
        files = {"crates/a.rs": '#[test]\n#[ignore = "needs the pinned binary"]\nfn t() {}\n'}
        row = "crates/a.rs\t1\tneeds the pinned binary\tg\tneeds:pinned-binary\n"
        self.assertEqual(run(files, row), [])

    def test_an_unaccounted_attribute_fails(self):
        files = {"crates/a.rs": '#[ignore = "x"]\nfn t() {}\n'}
        self.assertTrue(run(files, "crates/a.rs\t1\tx\tg\tunaccounted\n"))

    def test_an_attribute_no_row_covers_fails(self):
        files = {"crates/a.rs": '#[ignore = "x"]\nfn t() {}\n'}
        self.assertTrue(run(files, ""))

    def test_a_count_that_differs_fails(self):
        files = {"crates/a.rs": '#[ignore = "x"]\nfn t() {}\n#[ignore = "x"]\nfn u() {}\n'}
        self.assertTrue(run(files, "crates/a.rs\t1\tx\tg\tneeds:native-authority\n"))

    def test_an_ignore_without_a_reason_fails(self):
        files = {"crates/a.rs": "#[ignore]\nfn t() {}\n"}
        self.assertTrue(run(files, "crates/a.rs\t1\t\tg\tneeds:native-authority\n"))

    def test_a_cfg_attr_ignore_is_seen(self):
        files = {"crates/a.rs": '#[cfg_attr(unix, ignore = "x")]\nfn t() {}\n'}
        self.assertTrue(run(files, ""))

    def test_a_job_row_sum_that_differs_from_the_jobs_assert_fails(self):
        files = {"crates/a.rs": '#[ignore = "x"]\nfn t() {}\n'}
        row = "crates/a.rs\t1\tx\tg\tjob:test-shard:1\n"
        flow = "jobs:\n  test-shard:\n    env:\n      EXPECTED: \"2\"\n"
        problems = run(files, row, flow)
        self.assertTrue(any("asserts 2" in p for p in problems), problems)
        self.assertEqual(run(files, row, flow.replace('"2"', '"1"')), [])

    def test_a_job_row_naming_a_job_with_no_assertion_fails(self):
        files = {"crates/a.rs": '#[ignore = "x"]\nfn t() {}\n'}
        problems = run(files, "crates/a.rs\t1\tx\tg\tjob:no-such-job:1\n", "jobs:\n  other:\n    x: 1\n")
        self.assertTrue(any("no count assertion" in p for p in problems), problems)

    def test_the_socket_authority_job_must_assert_the_rows_sum(self):
        files = {"crates/a.rs": '#[ignore = "x"]\nfn t() {}\n#[ignore = "x"]\nfn u() {}\n'}
        row = "crates/a.rs\t2\tx\tg\tjob:socket-authority-ignored:2\n"
        def flow(*counts):
            steps = "".join(f"          expect_ignored {n} cargo test -p a\n" for n in counts)
            return "jobs:\n  socket-authority-ignored:\n    steps:\n      - run: |\n" + steps
        self.assertEqual(run(files, row, flow(1, 1)), [])
        self.assertTrue(any("asserts 3" in p for p in run(files, row, flow(1, 2))))
        self.assertTrue(any("no count assertion" in p for p in run(files, row, "jobs:\n  other:\n    x: 1\n")))

    def test_a_job_that_reads_its_count_from_the_table_must_call_every_file_the_table_gives_it(self):
        files = {"crates/a.rs": '#[ignore = "x"]\nfn t() {}\n', "crates/b.rs": '#[ignore = "x"]\nfn u() {}\n'}
        rows = "crates/a.rs\t1\tx\tg\tjob:pj:1\ncrates/b.rs\t1\tx\tg\tjob:pj:1\n"
        def flow(*names):
            steps = "".join(f'          expect_ignored "$(ledger_count {n})" cargo test\n' for n in names)
            return "jobs:\n  pj:\n    steps:\n      - run: |\n" + steps
        self.assertEqual(run(files, rows, flow("crates/a.rs", "crates/b.rs")), [])
        self.assertTrue(any("asserts 1" in p for p in run(files, rows, flow("crates/a.rs"))))

    def test_the_two_ui_jobs_must_assert_one_count(self):
        def flow(touched):
            return (
                "jobs:\n  test-shard:\n    env:\n      EXPECTED: \"3\"\n"
                f"  touched-ui-ignored:\n    env:\n      EXPECTED: \"{touched}\"\n"
            )

        self.assertEqual(run({}, "", flow(3)), [])
        problems = run({}, "", flow(4))
        self.assertTrue(any("touched-ui-ignored" in p for p in problems), problems)

    def test_a_needs_row_naming_no_known_input_fails(self):
        files = {"crates/a.rs": '#[ignore = "x"]\nfn t() {}\n'}
        self.assertTrue(run(files, "crates/a.rs\t1\tx\tg\tneeds:something-else\n"))

    def test_a_src_test_module_is_scanned_like_tests(self):
        files = {"crates/k/src/lib.rs": '#[cfg(test)]\nmod tests {\n    #[test]\n    #[ignore = "x"]\n    fn t() {}\n}\n'}
        self.assertTrue(run(files, ""))


if __name__ == "__main__":
    unittest.main()
