//! An ordinary inline child (a tool or a service) declares no capability of
//! its own: its kind schema carries no `effective_caps` policy fact, so it has
//! nothing the calling thread's grant could fail to cover, and its only
//! parent-held rule is the execute capability. A graph or directive runs inline
//! only as an awaited product root and is judged by root admission against the
//! callback's own capabilities. A tool or service kind schema that gains the
//! fact makes an inline capability refusal reachable for it, and the tests that
//! assume it cannot be reached must then be written; this guard fails first.

use std::path::{Path, PathBuf};

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository root")
}

fn kind_schemas(root: &Path, kind: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for bundle in std::fs::read_dir(root.join("bundles")).expect("bundles directory") {
        let kinds = bundle
            .expect("bundle entry")
            .path()
            .join(".ryeos/node/engine/kinds")
            .join(kind);
        if let Ok(entries) = std::fs::read_dir(&kinds) {
            found.extend(
                entries
                    .map(|entry| entry.expect("kind entry").path())
                    .filter(|path| path.to_string_lossy().ends_with(".kind-schema.yaml")),
            );
        }
    }
    found
}

#[test]
fn no_tool_or_service_kind_declares_effective_caps() {
    let root = repository_root();
    for kind in ["tool", "service"] {
        let schemas = kind_schemas(&root, kind);
        assert!(!schemas.is_empty(), "no kind schema found for `{kind}`");
        for schema in schemas {
            let text = std::fs::read_to_string(&schema).expect("read kind schema");
            assert!(
                !text.contains("effective_caps"),
                "{} declares `effective_caps`: an inline child can now declare a capability \
                 its parent may lack, so the inline refusal for it needs its own test",
                schema.display()
            );
        }
    }
}
