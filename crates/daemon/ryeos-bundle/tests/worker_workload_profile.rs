//! Every shipped worker item declares the workload profile it runs, from the
//! list the worker kind admits, and the kind's contract refuses an item that
//! does not. The contract is the one check a bundle's items pass at admission;
//! these cases run it over the real kind schema and the real items.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ryeos_engine::contracts::ValueShape;
use serde_json::{Value, json};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn kind_schema() -> Value {
    let path =
        workspace().join("bundles/core/.ryeos/node/engine/kinds/worker/worker.kind-schema.yaml");
    serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn contract() -> ValueShape {
    serde_json::from_value(kind_schema()["composed_value_contract"].clone()).unwrap()
}

/// The ids the worker kind admits, as the signed kind schema lists them.
fn admitted_ids() -> BTreeSet<String> {
    kind_schema()["composed_value_contract"]["required"]["workload_profile"]["enum"]
        .as_array()
        .expect("the worker kind lists its admitted workload profiles")
        .iter()
        .map(|id| id.as_str().unwrap().to_owned())
        .collect()
}

fn shipped_items() -> Vec<(PathBuf, Value)> {
    let mut items = Vec::new();
    for bundle in std::fs::read_dir(workspace().join("bundles")).unwrap() {
        let root = bundle.unwrap().path().join(".ryeos/workers");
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

/// The worker kind's one other requirement set, so a shipped item that fails
/// only for another reason does not hide a missing profile.
fn without_profile_refusals(contract: &ValueShape, item: &Value) -> Vec<String> {
    let mut stripped = item.clone();
    stripped.as_object_mut().unwrap().remove("workload_profile");
    refusal_paths(contract, &stripped)
}

#[test]
fn every_shipped_worker_declares_an_admitted_profile() {
    let contract = contract();
    let items = shipped_items();
    assert_eq!(items.len(), 10, "the shipped worker items changed");
    let admitted = admitted_ids();
    let mut declared = BTreeSet::new();
    for (path, item) in &items {
        assert_eq!(
            refusal_paths(&contract, item),
            Vec::<String>::new(),
            "{} is refused",
            path.display()
        );
        let id = item["workload_profile"].as_str().unwrap();
        assert!(admitted.contains(id), "{} names {id}", path.display());
        declared.insert(id.to_owned());
    }
    assert_eq!(
        declared, admitted,
        "every admitted profile is declared by a shipped worker"
    );
}

#[test]
fn a_worker_without_a_profile_or_with_an_unlisted_one_is_refused_naming_the_key() {
    let contract = contract();
    let (_, shipped) = shipped_items().into_iter().next().unwrap();

    let missing = without_profile_refusals(&contract, &shipped);
    assert!(
        missing.iter().any(|path| path.contains("workload_profile")),
        "a worker with no profile was not refused naming the key: {missing:?}"
    );

    let mut unlisted = shipped.clone();
    unlisted["workload_profile"] = json!("worker:somewhere/else");
    assert!(
        refusal_paths(&contract, &unlisted)
            .iter()
            .any(|path| path.contains("workload_profile")),
        "a profile the kind does not admit passed"
    );
}

#[test]
fn no_profile_id_is_written_in_rust_outside_tests() {
    fn walk(dir: &Path, found: &mut Vec<String>, ids: &BTreeSet<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                if !matches!(name.as_str(), "target" | "tests" | "test_support") {
                    walk(&path, found, ids);
                }
            } else if name.ends_with(".rs")
                && !name.ends_with("_tests.rs")
                && name != "tests.rs"
                && !name.contains("test_support")
            {
                let text = std::fs::read_to_string(&path).unwrap();
                let shipped = text.split("#[cfg(test)]").next().unwrap();
                for id in ids {
                    if shipped.contains(id.as_str()) {
                        found.push(format!("{} names {id}", path.display()));
                    }
                }
            }
        }
    }
    let mut found = Vec::new();
    walk(&workspace().join("crates"), &mut found, &admitted_ids());
    assert!(found.is_empty(), "profile ids are data: {found:#?}");
}

/// The fault profile qualifies exactly the admitted workloads that can be
/// handed off: every listed id is one the kind admits, and the local-inference
/// workload, which seals no structured-session profile, is not listed.
#[test]
fn the_fault_profile_lists_only_admitted_handoffable_workloads() {
    let path = workspace()
        .join("crates/daemon/ryeos-app/src/worker_handoff/test_support/fault-profile.yaml");
    let profile: Value = serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let listed: BTreeSet<String> = profile["workload_profiles"]
        .as_array()
        .expect("the fault profile lists workload profiles")
        .iter()
        .map(|id| id.as_str().unwrap().to_owned())
        .collect();
    let admitted = admitted_ids();
    assert!(!listed.is_empty());
    for id in &listed {
        assert!(admitted.contains(id), "`{id}` is not an admitted workload");
    }
    assert!(
        !listed.contains("worker:local-inference/persistent"),
        "a workload with no structured-session profile cannot be handed off"
    );
}
