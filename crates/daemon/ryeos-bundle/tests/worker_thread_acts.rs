//! Every shipped worker execution item declares how its threads take an
//! interrupt, a follow-up and a decline, and the kind's contract refuses an
//! item that does not. The contract is the one check a bundle's items pass at
//! admission; these cases run it over the real kind schema and the real items.

use std::path::{Path, PathBuf};

use ryeos_engine::contracts::ValueShape;
use serde_json::{Value, json};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn contract() -> ValueShape {
    let path = workspace().join(
        "bundles/core/.ryeos/node/engine/kinds/worker_execution/worker_execution.kind-schema.yaml",
    );
    let schema: Value = serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    serde_json::from_value(schema["composed_value_contract"].clone()).unwrap()
}

fn shipped_items() -> Vec<(PathBuf, Value)> {
    let mut items = Vec::new();
    for bundle in std::fs::read_dir(workspace().join("bundles")).unwrap() {
        let root = bundle.unwrap().path().join(".ryeos/worker-executions");
        let Ok(namespaces) = std::fs::read_dir(&root) else {
            continue;
        };
        for namespace in namespaces {
            for item in std::fs::read_dir(namespace.unwrap().path()).unwrap() {
                let path = item.unwrap().path();
                if path.extension().is_some_and(|e| e == "yaml") {
                    let value =
                        serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
                    items.push((path, value));
                }
            }
        }
    }
    items
}

fn refusal_paths(contract: &ValueShape, item: &Value) -> Vec<String> {
    contract
        .validate_instance(item)
        .errors
        .iter()
        .map(|violation| violation.path.clone())
        .collect()
}

#[test]
fn every_shipped_item_declares_its_acts() {
    let contract = contract();
    let items = shipped_items();
    assert_eq!(
        items.len(),
        12,
        "the shipped worker execution items changed"
    );
    for (path, item) in &items {
        assert_eq!(
            refusal_paths(&contract, item),
            Vec::<String>::new(),
            "{} is refused",
            path.display()
        );
        let acts = &item["config"]["thread_acts"];
        for key in ["interrupt", "followup"] {
            assert!(
                acts[key]["mode"].is_string(),
                "{} has no {key} mode",
                path.display()
            );
        }
        assert!(
            acts["decline"]["reason"].is_string(),
            "{} has no decline reason",
            path.display()
        );
    }
}

#[test]
fn an_item_without_acts_or_with_an_unknown_mode_is_refused() {
    let contract = contract();
    let (_, shipped) = shipped_items().into_iter().next().unwrap();

    let mut missing = shipped.clone();
    missing["config"]
        .as_object_mut()
        .unwrap()
        .remove("thread_acts");
    assert!(
        !refusal_paths(&contract, &missing).is_empty(),
        "an item with no thread_acts passed"
    );

    for (act, field) in [
        ("interrupt", "mode"),
        ("followup", "mode"),
        ("decline", "reason"),
    ] {
        let mut unknown = shipped.clone();
        unknown["config"]["thread_acts"][act] = json!({ field: "whenever" });
        assert!(
            !refusal_paths(&contract, &unknown).is_empty(),
            "an unknown {act} {field} passed"
        );
        let mut absent = shipped.clone();
        absent["config"]["thread_acts"]
            .as_object_mut()
            .unwrap()
            .remove(act);
        assert!(
            !refusal_paths(&contract, &absent).is_empty(),
            "an item with no {act} passed"
        );
    }
}

fn with_decline(decline: Value) -> Value {
    let (_, mut item) = shipped_items().into_iter().next().unwrap();
    item["config"]["thread_acts"]["decline"] = decline;
    item
}

#[test]
fn a_decline_that_takes_a_reason_states_its_limit_and_one_that_takes_none_states_none() {
    let contract = contract();
    // Missing on both modes that take a reason.
    for mode in ["next_prompt", "in_reply"] {
        let item = with_decline(json!({"reason": mode}));
        assert!(
            !refusal_paths(&contract, &item).is_empty(),
            "a {mode} decline with no limit passed"
        );
    }
    // Present on `none`.
    let item = with_decline(json!({"reason": "none", "max_chars": 100}));
    assert!(
        !refusal_paths(&contract, &item).is_empty(),
        "a limit on a decline that takes no reason passed"
    );
    // Present and valid on a mode that takes a reason; and `none` bare.
    for item in [
        with_decline(json!({"reason": "next_prompt", "max_chars": 280})),
        with_decline(json!({"reason": "in_reply", "max_chars": 1})),
        with_decline(json!({"reason": "in_reply", "max_chars": 100000})),
        with_decline(json!({"reason": "none"})),
    ] {
        assert_eq!(refusal_paths(&contract, &item), Vec::<String>::new());
    }
    // The limit is at least one character.
    for limit in [0, -3] {
        let item = with_decline(json!({"reason": "next_prompt", "max_chars": limit}));
        assert!(
            !refusal_paths(&contract, &item).is_empty(),
            "{limit} passed"
        );
    }
}
