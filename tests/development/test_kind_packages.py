"""A daemon test that plants an item of some kind reaches every package that kind runs through
(kind_packages.py), derived from the shipped kind schemas, parsers, handlers, runtimes and the
payload ownership, never from a hand list."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

TOP = Path(__file__).resolve().parents[2]
LIB = TOP / ".ryeos/tools/ryeos/development/repository-validation/lib"
spec = importlib.util.spec_from_file_location("classify_mod", LIB / "classify-merge-gate.py")
classify_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(classify_mod)
kp = classify_mod.kind_packages

DIRECTIVE_CRATE = "crates/kinds/directive-definition/src/lib.rs"


def write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


class Shipped(unittest.TestCase):
    """The repository's own kinds."""

    @classmethod
    def setUpClass(cls):
        cls.members = classify_mod.workspace_packages(TOP)
        cls.edges = classify_mod.workspace_edges(TOP)

    def packages(self, kind: str) -> set[str]:
        return kp.kind_packages(TOP, kind, classify_mod.PAYLOAD_OWNERSHIP, self.members, self.edges, classify_mod.package_closure)

    def test_every_shipped_kind_resolves(self):
        self.assertTrue(kp.read_kinds(TOP))
        for kind in kp.read_kinds(TOP):
            with self.subTest(kind=kind):
                self.packages(kind)

    def test_a_directive_runs_through_the_directive_definition_crate(self):
        # R-77c: the changed crate is a library the launch preparer is built from.
        self.assertIn("ryeos-directive-definition", self.packages("directive"))
        self.assertIn("ryeos-directive-runtime", self.packages("directive"))

    def test_a_graph_runs_through_the_graph_definition_crate(self):
        self.assertIn("ryeos-graph-definition", self.packages("graph"))
        self.assertIn("ryeos-graph-runtime", self.packages("graph"))

    def test_a_knowledge_item_runs_through_the_knowledge_runtime(self):
        self.assertIn("ryeos-knowledge-runtime", self.packages("knowledge"))

    def test_a_tool_does_not_reach_the_directive_definition_crate(self):
        self.assertNotIn("ryeos-directive-definition", self.packages("tool"))

    def test_the_reach_follows_the_features_a_binary_is_built_with(self):
        # handler-bins carries the directive preparer only with `directive-handlers`.
        self.assertNotIn("ryeos-directive-definition", self.packages("tool"))
        self.assertIn("ryeos-directive-definition", self.packages("directive"))

    def test_a_test_that_plants_a_directive_is_selected_by_a_directive_definition_change(self):
        reach, planted = classify_mod.derived_reach(TOP)
        planting = sorted(n for n, kinds in planted.items() if "directive" in kinds)
        self.assertTrue(planting)
        for name in planting:
            self.assertIn("ryeos-directive-definition", reach[name], name)
        selected, _, _ = classify_mod.select_e2e_tests(str(TOP), [DIRECTIVE_CRATE])
        self.assertTrue(set(planting) <= set(selected), sorted(set(planting) - set(selected)))

    def test_the_shipped_map_has_no_unresolved_kind_and_no_hidden_plant(self):
        self.assertEqual(classify_mod.check_e2e_coverage(str(TOP))[0], [])


class Planting(unittest.TestCase):
    def test_only_a_signing_function_plants_an_item(self):
        dirs = {"directives", "graphs"}
        planted = 'fn plant(p: &Path, signer: &Key) { let d = p.join(".ryeos/directives"); sign_content(b, signer); }'
        read = 'fn look(p: &Path) { let d = p.join(".ryeos/graphs"); }'
        self.assertEqual(kp.planted_directories(planted + "\n" + read, dirs), {"directives"})

    def test_a_join_chain_names_the_directory(self):
        text = 'fn plant(s: &Key) { let d = root.join(".ryeos").join("graphs"); sign_content(b, s); }'
        self.assertEqual(kp.planted_directories(text, {"graphs"}), {"graphs"})

    def test_a_planted_bypass_is_found(self):
        text = 'fn plant(s: &Key, dir: &str) { let d = root.join(format!(".ryeos/{dir}")); sign_content(b, s); }'
        self.assertEqual(len(kp.hidden_plants(text)), 1)

    def test_a_dynamic_path_outside_a_signing_function_is_not_a_plant(self):
        text = 'fn look(dir: &str) { let d = root.join(format!(".ryeos/{dir}")); }'
        self.assertEqual(kp.hidden_plants(text), [])

    def test_a_hidden_plant_fails_the_coverage_lint(self):
        real = classify_mod.test_sources
        classify_mod.test_sources = lambda root: {"x_e2e": 'fn plant(s: &Key, d: &str) { p.join(format!(".ryeos/{d}")); sign_content(b, s); }'}
        try:
            faults = classify_mod.check_e2e_coverage(str(TOP))[0]
        finally:
            classify_mod.test_sources = real
        self.assertTrue(any("built at run time" in f and "x_e2e" in f for f in faults), faults)


class Helpers(unittest.TestCase):
    """What a test plants through helpers it calls."""

    def tree(self, helper_dir: str = "common") -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        tests = "crates/bin/daemon/tests"
        write(root, f"{tests}/a_e2e.rs", 'mod h;\n#[test]\nfn t() { plant_x(&k); }\n')
        write(root, f"{tests}/b_e2e.rs", '#[path = "support/s.rs"]\nmod s;\n#[test]\nfn t() { plant_y(&k); }\n')
        write(root, f"{tests}/c_e2e.rs", '#[test]\nfn t() { start(&k); }\n')
        write(root, f"{tests}/common/h.rs", 'pub fn plant_x(s: &Key) { let d = root.join(".ryeos/directives"); sign_content(b, s); }\n')
        write(root, f"{tests}/support/s.rs", 'pub fn plant_y(s: &Key) { let d = root.join(".ryeos/graphs"); sign_content(b, s); }\n')
        write(root, f"{tests}/common/boot.rs", 'pub fn start(s: &Key) { let d = root.join(".ryeos/config"); write(d); }\n')
        return root

    def planted(self, name: str) -> set[str]:
        sources = classify_mod.test_sources(self.tree())
        return kp.planted_directories(sources[name], {"directives", "graphs", "config"})

    def test_a_directive_planted_only_through_a_common_helper_is_seen(self):
        self.assertEqual(self.planted("a_e2e"), {"directives"})

    def test_a_graph_planted_through_a_path_attribute_file_is_seen(self):
        self.assertEqual(self.planted("b_e2e"), {"graphs"})

    def test_what_the_harness_writes_at_start_without_signing_is_not_a_plant(self):
        self.assertEqual(self.planted("c_e2e"), set())

    def test_a_join_chain_to_a_variable_directory_is_a_hidden_plant(self):
        for text in (
            'fn p(s: &Key, d: &str) { root.join(".ryeos").join(d); sign_content(b, s); }',
            'fn p(s: &Key, d: &str) { Path::new(".ryeos").join(&d); sign_content(b, s); }',
            'fn p(s: &Key, d: &str) { root.join(".ryeos/".to_string() + d); sign_content(b, s); }',
        ):
            with self.subTest(text=text):
                self.assertEqual(len(kp.hidden_plants(text)), 1)

    def test_a_dynamic_file_name_under_a_literal_directory_is_not_hidden(self):
        text = 'fn p(s: &Key, n: &str) { root.join(format!(".ryeos/directives/{n}.md")); sign_content(b, s); }'
        self.assertEqual(kp.hidden_plants(text), [])


class Resolution(unittest.TestCase):
    def tree(self, handler_ref: str = "handler:t/h") -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        write(root, "bundles/b/.ryeos/node/engine/kinds/k/k.kind-schema.yaml",
              f"location:\n  directory: ks\nparser: parser:t/p\ncomposer: {handler_ref}\n")
        write(root, "bundles/b/.ryeos/parsers/t/p.yaml", "handler: handler:t/h\n")
        write(root, "bundles/b/.ryeos/handlers/t/h.yaml", "binary_ref: bin/x86_64-unknown-linux-gnu/h-bin\n")
        return root

    def test_a_kind_resolves_to_the_binaries_its_items_run_through(self):
        self.assertEqual(kp.kind_binaries(self.tree(), "k"), {"h-bin"})

    def test_a_handler_no_item_defines_fails(self):
        with self.assertRaises(kp.KindError):
            kp.kind_binaries(self.tree("handler:t/missing"), "k")

    def test_an_unknown_kind_fails(self):
        with self.assertRaises(kp.KindError):
            kp.kind_binaries(self.tree(), "other")

    def test_a_binary_the_payload_ownership_does_not_list_fails(self):
        root = self.tree()
        write(root, "own.yaml", "payloads:\n  - binary: other\n    cargo_package: p\n    build_class: release\n    cargo_features: []\n")
        with self.assertRaises(kp.KindError):
            kp.kind_packages(root, "k", "own.yaml", {"p": "p"}, {}, classify_mod.package_closure)

    def test_a_kind_schema_without_a_directory_fails(self):
        root = self.tree()
        write(root, "bundles/b/.ryeos/node/engine/kinds/k/k.kind-schema.yaml", "parser: parser:t/p\n")
        with self.assertRaises(kp.KindError):
            kp.read_kinds(root)


if __name__ == "__main__":
    unittest.main()
