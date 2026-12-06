//! The signed view kind schema closes `widget` to the widgets the clients
//! draw. Every value the schema lists is accepted, any other word or value
//! type is refused with the schema's typed enum refusal, and the listed set
//! is exactly the set the shipped views use, so a widget added to the schema
//! arrives with a view that draws it.

use std::collections::BTreeSet;
use std::path::Path;

use ryeos_engine::contracts::InstanceViolationCode;
use ryeos_engine::kind_registry::KindRegistry;
use ryeos_engine::test_support::{
    core_bundle_root, live_trust_store, workflow_bundle_roots, workspace_root,
};
use serde_json::{Value, json};

fn registry() -> KindRegistry {
    let mut roots = vec![core_bundle_root().join(".ryeos/node/engine/kinds")];
    roots.extend(
        workflow_bundle_roots()
            .iter()
            .map(|root| root.join(".ryeos/node/engine/kinds")),
    );
    roots.push(workspace_root().join("bundles/ryeos-ui/.ryeos/node/engine/kinds"));
    KindRegistry::load_base(&roots, &live_trust_store()).expect("signed kind schemas load")
}

fn ui_root() -> std::path::PathBuf {
    workspace_root().join("bundles/ryeos-ui/.ryeos")
}

fn read_yaml(path: &Path) -> Value {
    serde_yaml::from_str(&std::fs::read_to_string(path).unwrap())
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The `widget` enum as the signed schema file lists it.
fn schema_widgets() -> Vec<String> {
    let schema = read_yaml(&ui_root().join("node/engine/kinds/view/view.kind-schema.yaml"));
    let listed = schema["composed_value_contract"]["required"]["widget"]["enum"]
        .as_array()
        .expect("the view kind schema lists a widget enum")
        .iter()
        .map(|widget| widget.as_str().expect("a widget is a word").to_owned())
        .collect::<Vec<_>>();
    assert!(!listed.is_empty(), "the widget enum is not empty");
    listed
}

fn shipped_view_files() -> Vec<std::path::PathBuf> {
    fn visit(path: &Path, out: &mut Vec<std::path::PathBuf>) {
        let mut entries: Vec<_> = std::fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for entry in entries {
            if entry.is_dir() {
                visit(&entry, out);
            } else if entry.extension().is_some_and(|ext| ext == "yaml") {
                out.push(entry);
            }
        }
    }
    let mut files = Vec::new();
    visit(&ui_root().join("views"), &mut files);
    assert!(!files.is_empty(), "the UI bundle ships views");
    files
}

fn widget_violations(
    registry: &KindRegistry,
    item: &Value,
) -> Vec<(InstanceViolationCode, String)> {
    registry
        .get("view")
        .expect("view kind is registered")
        .composed_value_contract
        .validate_instance(item)
        .errors
        .into_iter()
        .map(|violation| (violation.code, violation.path.to_string()))
        .collect()
}

#[test]
fn every_listed_widget_is_accepted_and_any_other_is_refused_by_the_schema() {
    let registry = registry();
    let base = read_yaml(&ui_root().join("views/ryeos/node/bundles.yaml"));
    assert!(
        widget_violations(&registry, &base).is_empty(),
        "the shipped base view is valid"
    );
    let with = |widget: Value| {
        let mut item = base.clone();
        item["widget"] = widget;
        item
    };
    for widget in schema_widgets() {
        assert!(
            widget_violations(&registry, &with(json!(widget))).is_empty(),
            "`{widget}` is accepted"
        );
    }
    for refused in [
        json!("carousel"),
        json!("list"),
        json!("Rows"),
        json!(""),
        json!(7),
    ] {
        let violations = widget_violations(&registry, &with(refused.clone()));
        assert!(
            violations
                .iter()
                .any(|(code, path)| *code == InstanceViolationCode::EnumMismatch
                    && path.ends_with("widget")),
            "{refused} is refused with the enum refusal: {violations:?}"
        );
    }
}

#[test]
fn the_listed_widgets_are_exactly_the_widgets_the_shipped_views_use() {
    let listed: BTreeSet<String> = schema_widgets().into_iter().collect();
    let used: BTreeSet<String> = shipped_view_files()
        .iter()
        .map(|path| {
            read_yaml(path)["widget"]
                .as_str()
                .unwrap_or_else(|| panic!("{} names a widget", path.display()))
                .to_owned()
        })
        .collect();
    assert_eq!(
        listed, used,
        "the schema lists exactly the widgets the shipped views draw"
    );
}
