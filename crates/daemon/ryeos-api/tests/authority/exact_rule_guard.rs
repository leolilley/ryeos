//! Every place that judges a capability by the exact rule (only an entry that
//! names it meets it, never a wildcard) takes the capability from a shipped
//! service item that declares it must be named. A new call of the rule in a
//! file that is not listed here fails, naming the file, so a capability cannot
//! be judged by the exact rule while no signed item says so.

use std::path::{Path, PathBuf};

#[path = "../../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// The calls that ask for the exact rule.
const CALLS: &[&str] = &[
    "require_all_exact(",
    "require_all_marking(",
    "holds_named_capability(",
];

/// A file allowed to contain such a call, and what ties it to an item: the
/// text it must also contain. The authorizer and `identity.rs` define the
/// rule; the gate reads each item's own `exact_grant` and `capability_by_value`
/// declarations; the two handlers read the submit item's declaration. The
/// bundle install's role judge asks for a stopped-node operation's offline
/// scope, which only an entry naming it ever meets (the offline signer's
/// judge reads no role or wildcard), so it is tied to that prefix.
const ALLOWED: &[(&str, &str)] = &[
    (
        "crates/engine/ryeos-runtime/src/authorizer.rs",
        "fn require_all_exact",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/identity.rs",
        "fn holds_named_capability",
    ),
    (
        "crates/daemon/ryeos-app/src/service_gate.rs",
        "require_all_marking(&needed, &named)",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/offline_operations.rs",
        "stop_requirement(",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/remote_offline_operations.rs",
        "stop_requirement(",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/bundle_admission/roles.rs",
        "OFFLINE_OPERATION_SCOPE_PREFIX",
    ),
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn production_sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "tests" && name != "target" {
                production_sources(&path, out);
            }
        } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") && name != "tests.rs" {
            let label = path
                .strip_prefix(root().canonicalize().unwrap())
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            let source = std::fs::read_to_string(&path).unwrap();
            out.push((label, rust_source_text::production_text(&name, &source)));
        }
    }
}

/// The files among `sources` that call the exact rule without being listed, or
/// are listed but lack the text that ties them to an item.
fn unjudged(sources: &[(String, String)]) -> Vec<String> {
    let mut found = Vec::new();
    for (label, text) in sources {
        if !CALLS.iter().any(|call| text.contains(call)) {
            continue;
        }
        match ALLOWED.iter().find(|(file, _)| label.ends_with(file)) {
            None => found.push(format!(
                "{label} asks for the exact rule and no shipped item declares its capability \
                 must be named"
            )),
            Some((file, ties)) if !text.contains(ties) => {
                found.push(format!(
                    "{file} no longer reads its capability from an item"
                ));
            }
            Some(_) => {}
        }
    }
    found
}

#[test]
fn every_call_of_the_exact_rule_is_tied_to_a_declaration() {
    let crates = root().canonicalize().unwrap().join("crates");
    let mut sources = Vec::new();
    production_sources(&crates, &mut sources);
    assert!(
        sources.len() > 100,
        "the walk found {} files",
        sources.len()
    );
    assert_eq!(unjudged(&sources), Vec::<String>::new());
}

#[test]
fn a_planted_call_of_the_exact_rule_fails_naming_its_file() {
    let planted = vec![(
        "crates/daemon/ryeos-api/src/handlers/planted.rs".to_owned(),
        "fn f() { Authorizer::new().check(&g, &AuthorizationPolicy::require_all_exact(&[c])); }"
            .to_owned(),
    )];
    let failures = unjudged(&planted);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].contains("planted.rs"), "{failures:?}");
}

#[test]
fn the_shipped_submit_item_declares_the_stop_must_be_named_with_its_refusal_code() {
    let path = root().join("bundles/core/.ryeos/services/offline-operations/submit.yaml");
    let item: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let fields: std::collections::HashMap<String, serde_json::Value> =
        serde_json::from_value(serde_json::to_value(&item).unwrap()).unwrap();
    let clauses =
        ryeos_app::service_capability_clause::extract_capability_by_value(&fields).unwrap();
    assert_eq!(clauses.len(), 1, "{clauses:?}");
    let clause = &clauses[0];
    assert_eq!(clause.request_field, "stop");
    let named = clause.named();
    assert_eq!(named.len(), 1, "{named:?}");
    assert_eq!(
        named[0].capability,
        ryeos_node_runtime::identity::OFFLINE_STOP_SCOPE
    );
    assert_eq!(
        named[0].refusal_code.as_deref(),
        Some("offline_stop_scope_required")
    );
}

#[test]
fn every_shipped_service_item_with_a_capability_clause_parses_it() {
    let mut checked = 0;
    let mut stack = vec![root().join("bundles")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "yaml")
                && path.to_string_lossy().contains("/.ryeos/services/")
            {
                let text = std::fs::read_to_string(&path).unwrap();
                if !text.contains("\ncapability_by_value:") {
                    continue;
                }
                let item: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
                let fields: std::collections::HashMap<String, serde_json::Value> =
                    serde_json::from_value(serde_json::to_value(&item).unwrap()).unwrap();
                ryeos_app::service_capability_clause::extract_capability_by_value(&fields)
                    .unwrap_or_else(|refusal| panic!("{}: {refusal}", path.display()));
                checked += 1;
            }
        }
    }
    assert!(
        checked >= 6,
        "only {checked} shipped items declare the clause"
    );
}
