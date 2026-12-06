//! The model choices `models.options` lists and the model a launch resolves
//! must never differ. Every shipped model binding is resolved against the
//! shipped routing by the options resolver and by the launch's own resolver,
//! and the two must agree on the provider, model and context window, and on
//! the category of refusal when the tier is missing.

use std::path::{Path, PathBuf};

use ryeos_api::handlers::models_options::{Reason, Routing, resolve_block};
use ryeos_directive_definition::{ModelSpec, resolve_model_target};
use serde_json::Value;

fn bundle_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles/directive/.ryeos")
}

/// The text of a signed file without its signature line.
fn unsigned(text: &str) -> String {
    text.lines()
        .filter(|line| !line.contains("ryeos:signed:"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn shipped_routing() -> Value {
    let path = bundle_root().join("config/ryeos-runtime/model_routing.yaml");
    let text = std::fs::read_to_string(&path).unwrap();
    serde_yaml::from_str(&unsigned(&text)).unwrap()
}

/// The `model` block of a binding directive: its front matter.
fn model_block(path: &Path) -> Value {
    let text = unsigned(&std::fs::read_to_string(path).unwrap());
    let mut parts = text.splitn(3, "---");
    assert_eq!(parts.next().unwrap().trim(), "", "{path:?}");
    let front: Value = serde_yaml::from_str(parts.next().unwrap()).unwrap();
    front
        .get("model")
        .cloned()
        .unwrap_or_else(|| panic!("{path:?} has no model block"))
}

fn shipped_bindings() -> Vec<(String, Value)> {
    let dir = bundle_root().join("directives/ryeos/models");
    let mut bindings = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        bindings.push((name, model_block(&path)));
    }
    bindings.sort_by(|a, b| a.0.cmp(&b.0));
    bindings
}

/// The category of a launch refusal, in the vocabulary of the options reasons.
fn category_of_launch_error(code: &str) -> Reason {
    match code {
        "model_tier_not_found" => Reason::ModelTierNotFound,
        "model_target_mixed" | "model_target_missing" | "model_target_partial" => {
            Reason::BindingUnresolvable
        }
        other => panic!("launch refusal {other} has no counterpart in the options reasons"),
    }
}

fn compare(name: &str, block: &Value, routing_value: &Value, routing: &Routing) {
    let spec: ModelSpec = serde_json::from_value(block.clone())
        .unwrap_or_else(|error| panic!("binding {name}: {error}"));
    let launch = resolve_model_target(&spec, Some(routing_value));
    let options = resolve_block(block, routing);
    match (launch, options) {
        (Ok(launch), Ok(options)) => {
            assert_eq!(launch.provider_id, options.provider, "binding {name}");
            assert_eq!(launch.model_name, options.model, "binding {name}");
            assert_eq!(
                launch.context_window, options.context_window,
                "binding {name}"
            );
        }
        (Err(launch), Err(options)) => {
            assert_eq!(
                category_of_launch_error(launch.code),
                options,
                "binding {name}"
            );
        }
        (launch, options) => {
            panic!("binding {name}: the launch gives {launch:?} but the options give {options:?}")
        }
    }
}

#[test]
fn every_shipped_binding_resolves_the_same_through_options_and_launch() {
    let routing_value = shipped_routing();
    let routing: Routing = serde_json::from_value(routing_value.clone()).unwrap();
    let bindings = shipped_bindings();
    assert!(
        bindings.len() >= 11,
        "found only {} shipped bindings",
        bindings.len()
    );
    for (name, block) in &bindings {
        compare(name, block, &routing_value, &routing);
        // A shipped binding resolves: it is a choice the node can offer.
        assert!(
            resolve_block(block, &routing).is_ok(),
            "shipped binding {name} does not resolve against the shipped routing"
        );
    }
}

#[test]
fn a_binding_naming_an_absent_tier_is_refused_the_same_way_by_both() {
    let routing_value = shipped_routing();
    let routing: Routing = serde_json::from_value(routing_value.clone()).unwrap();
    let planted = serde_json::json!({"tier": "no_such_tier_planted"});
    compare("planted", &planted, &routing_value, &routing);
    let spec: ModelSpec = serde_json::from_value(planted.clone()).unwrap();
    assert_eq!(
        resolve_model_target(&spec, Some(&routing_value))
            .unwrap_err()
            .code,
        "model_tier_not_found"
    );
    assert_eq!(
        resolve_block(&planted, &routing),
        Err(Reason::ModelTierNotFound)
    );
}

#[test]
fn a_mixed_or_partial_binding_is_refused_the_same_way_by_both() {
    let routing_value = shipped_routing();
    let routing: Routing = serde_json::from_value(routing_value.clone()).unwrap();
    for block in [
        serde_json::json!({"tier": "code", "name": "m"}),
        serde_json::json!({"provider": "p", "name": "m"}),
        serde_json::json!({}),
    ] {
        compare("planted", &block, &routing_value, &routing);
    }
}
