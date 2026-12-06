// Operator standing is one narrow judgement: the configured operator key or an
// active Operator-role signer (`is_operator_key`). A key linked into the
// operator's owner carries ownership, not authority. The two broad relations
// that once judged "speaks for the operator's owner" as operator standing are
// gone; this guard fails if either name comes back into production source.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// Function names of the removed broad relations.
const BROAD_RELATIONS: &[&str] = &[
    "is_admitted_operator_key",
    "require_speaks_for_operator_owner",
];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                continue;
            }
            sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// `label:line` of every code line of `source`'s production text that names a
/// broad relation. Comment lines are not code and are skipped.
fn broad_relation_uses(label: &str, source: &str) -> Vec<String> {
    let production = rust_source_text::production_text(label, source);
    production
        .lines()
        .enumerate()
        .filter(|(_, line)| {
            let trimmed = line.trim_start();
            !trimmed.starts_with("//") && BROAD_RELATIONS.iter().any(|name| line.contains(name))
        })
        .map(|(index, line)| format!("{label}:{}: {}", index + 1, line.trim()))
        .collect()
}

#[test]
fn no_production_source_uses_a_broad_operator_relation() {
    let root = ryeos_engine::test_support::workspace_root();
    let mut files = Vec::new();
    sources(&root.join("crates"), &mut files);
    assert!(files.len() > 500, "the sweep found {} files", files.len());
    let mut found = Vec::new();
    for path in &files {
        let label = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let text = std::fs::read_to_string(path).unwrap();
        found.extend(broad_relation_uses(&label, &text));
    }
    assert!(
        found.is_empty(),
        "a broad operator relation is back in production source; judge operator standing \
         with is_operator_key and ownership with owner_for / speaks_for:\n{}",
        found.join("\n")
    );
}

#[test]
fn the_guard_turns_red_on_a_planted_broad_relation() {
    let planted = "pub fn judge(state: &AppState, key: &str) -> bool {\n    \
                   ryeos_app::operator_authority::is_admitted_operator_key(root, store, key, 0)\n}\n\
                   fn gate(state: &AppState, key: &str) {\n    \
                   require_speaks_for_operator_owner(state, key).unwrap();\n}\n";
    let hits = broad_relation_uses("planted.rs", planted);
    assert_eq!(hits.len(), 2, "{hits:#?}");

    let in_test_module =
        "#[cfg(test)]\nmod tests {\n    fn t() { is_admitted_operator_key(); }\n}\n";
    assert!(
        broad_relation_uses("test_only.rs", in_test_module).is_empty(),
        "test code is not production source"
    );
    let in_comment = "// once judged by is_admitted_operator_key\nfn narrow() {}\n";
    assert!(broad_relation_uses("comment.rs", in_comment).is_empty());
}
