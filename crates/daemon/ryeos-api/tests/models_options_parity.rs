//! The model choices `models.options` lists and the model a launch resolves
//! must never differ. Every shipped model binding is resolved against the
//! shipped routing by the options resolver and by the launch's own resolver,
//! and the two must agree on every field (tier, provider, model, context
//! window and reasoning), and on the category of refusal when the tier is
//! missing.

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
        "model_target_invalid" => Reason::Invalid("model_target_invalid"),
        "model_context_window_invalid" => Reason::Invalid("model_context_window_invalid"),
        other => panic!("launch refusal {other} has no counterpart in the options reasons"),
    }
}

/// The launch's reasoning as the options side normalises it: only the mode
/// and the effort, each a string or null; null when the block has none.
fn project_reasoning(reasoning: &Option<ryeos_directive_definition::ReasoningConfig>) -> Value {
    let Some(reasoning) = reasoning else {
        return Value::Null;
    };
    let value = serde_json::to_value(reasoning).unwrap();
    let field = |key: &str| match value.get(key) {
        Some(v) if v.is_string() => v.clone(),
        _ => Value::Null,
    };
    serde_json::json!({"mode": field("mode"), "effort": field("effort")})
}

/// What the launch does with a `model` block: its resolved target, or the
/// code it refuses with. A block the model spec cannot parse (an unknown
/// field, a malformed value) is refused `model_target_invalid`, as
/// `prepare_directive_launch` refuses it before resolving.
fn launch_outcome(
    block: &Value,
    routing_value: &Value,
) -> Result<ryeos_directive_definition::ModelTarget, &'static str> {
    match serde_json::from_value::<ModelSpec>(block.clone()) {
        Ok(spec) => resolve_model_target(&spec, Some(routing_value)).map_err(|error| error.code),
        Err(_) => Err("model_target_invalid"),
    }
}

/// Assert the launch and the options read both refuse `block`, with `code`.
fn assert_both_refuse(block: &Value, routing_value: &Value, routing: &Routing, code: &'static str) {
    assert_eq!(launch_outcome(block, routing_value).unwrap_err(), code);
    assert_eq!(
        resolve_block(block, routing),
        Err(Reason::Invalid(code)),
        "options read of {block}"
    );
    compare("planted", block, routing_value, routing);
}

fn compare(name: &str, block: &Value, routing_value: &Value, routing: &Routing) {
    let launch = launch_outcome(block, routing_value);
    let options = resolve_block(block, routing);
    match (launch, options) {
        (Ok(launch), Ok(options)) => {
            assert_eq!(
                launch.provider_id, options.provider,
                "binding {name}: provider"
            );
            assert_eq!(launch.model_name, options.model, "binding {name}: model");
            assert_eq!(
                launch.context_window, options.context_window,
                "binding {name}: context_window"
            );
            assert_eq!(
                project_reasoning(&launch.reasoning),
                options.reasoning,
                "binding {name}: reasoning"
            );
            assert_eq!(launch.tier, options.tier, "binding {name}: tier (launch)");
            let block_tier = block.get("tier").and_then(Value::as_str).map(str::to_owned);
            assert_eq!(block_tier, options.tier, "binding {name}: tier (block)");
        }
        (Err(launch), Err(options)) => {
            assert_eq!(category_of_launch_error(launch), options, "binding {name}");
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

#[test]
fn reasoning_is_compared_normalised_for_explicit_and_tier_blocks() {
    let routing_value = shipped_routing();
    let routing: Routing = serde_json::from_value(routing_value.clone()).unwrap();
    let tier = routing.tiers.keys().next().unwrap().clone();

    // Explicit block carrying reasoning.
    let explicit = serde_json::json!({
        "provider": "p", "name": "m", "context_window": 1000,
        "reasoning": {"mode": "enabled", "effort": "high"}
    });
    compare(
        "planted-explicit-reasoning",
        &explicit,
        &routing_value,
        &routing,
    );
    let spec: ModelSpec = serde_json::from_value(explicit.clone()).unwrap();
    let launch = resolve_model_target(&spec, Some(&routing_value)).unwrap();
    let options = resolve_block(&explicit, &routing).unwrap();
    let expected = serde_json::json!({"mode": "enabled", "effort": "high"});
    assert_eq!(options.reasoning, expected);
    assert_eq!(project_reasoning(&launch.reasoning), expected);
    assert_eq!(launch.tier, None);
    assert_eq!(options.tier, None);

    // Tier block carrying reasoning.
    let block = serde_json::json!({
        "tier": tier,
        "reasoning": {"mode": "enabled", "effort": "high"}
    });
    compare("planted-tier-reasoning", &block, &routing_value, &routing);
    let spec: ModelSpec = serde_json::from_value(block.clone()).unwrap();
    let launch = resolve_model_target(&spec, Some(&routing_value)).unwrap();
    let options = resolve_block(&block, &routing).unwrap();
    assert_eq!(project_reasoning(&launch.reasoning), expected);
    assert_eq!(options.reasoning, expected);
    assert_eq!(launch.tier.as_deref(), Some(tier.as_str()));
    assert_eq!(options.tier.as_deref(), Some(tier.as_str()));

    // The comparison bites: a different reasoning does not project equal.
    let other = serde_json::json!({"tier": tier, "reasoning": {"mode": "disabled"}});
    let spec: ModelSpec = serde_json::from_value(other).unwrap();
    let launch = resolve_model_target(&spec, Some(&routing_value)).unwrap();
    assert_ne!(project_reasoning(&launch.reasoning), expected);
}

#[test]
fn reasoning_with_an_unknown_key_is_refused_the_same_way_by_both() {
    let routing_value = shipped_routing();
    let routing: Routing = serde_json::from_value(routing_value.clone()).unwrap();
    let tier = routing.tiers.keys().next().unwrap().clone();
    for block in [
        serde_json::json!({
            "provider": "p", "name": "m", "context_window": 1000,
            "reasoning": {"mode": "enabled", "effort": "high", "extra": "refused"}
        }),
        serde_json::json!({
            "tier": tier,
            "reasoning": {"mode": "enabled", "effort": "high", "extra": "refused"}
        }),
    ] {
        assert_both_refuse(&block, &routing_value, &routing, "model_target_invalid");
    }
}

#[test]
fn a_malformed_routed_tier_is_refused_the_same_way_by_both() {
    let routing_value = serde_json::json!({
        "tiers": {
            "blank_model": {"provider": "p", "model": "", "context_window": 1000},
            "blank_provider": {"provider": " ", "model": "m", "context_window": 1000},
            "zero_window": {"provider": "p", "model": "m", "context_window": 0},
            "control_name": {"provider": "p", "model": "a\u{7}b", "context_window": 1000},
        }
    });
    let routing: Routing = serde_json::from_value(routing_value.clone()).unwrap();
    for (tier, code) in [
        ("blank_model", "model_target_invalid"),
        ("blank_provider", "model_target_invalid"),
        ("zero_window", "model_context_window_invalid"),
        ("control_name", "model_target_invalid"),
    ] {
        let block = serde_json::json!({ "tier": tier });
        assert_both_refuse(&block, &routing_value, &routing, code);
    }
}

#[test]
fn a_block_that_fails_model_spec_deserialization_is_refused_model_target_invalid_by_both() {
    let routing_value = shipped_routing();
    let routing: Routing = serde_json::from_value(routing_value.clone()).unwrap();
    for block in [
        serde_json::json!("text"),
        serde_json::json!(7),
        serde_json::json!({"tier": 5}),
        serde_json::json!({"provider": 3, "name": "m", "context_window": 1000}),
        serde_json::json!({"provider": "p", "name": "m", "context_window": "big"}),
    ] {
        assert_both_refuse(&block, &routing_value, &routing, "model_target_invalid");
    }
}

#[test]
fn a_malformed_explicit_target_is_refused_the_same_way_by_both() {
    let routing_value = shipped_routing();
    let routing: Routing = serde_json::from_value(routing_value.clone()).unwrap();
    let long_name = "n".repeat(257);
    for (block, code) in [
        (
            serde_json::json!({"provider": "p", "name": "", "context_window": 1000}),
            "model_target_invalid",
        ),
        (
            serde_json::json!({"provider": "p", "name": "   ", "context_window": 1000}),
            "model_target_invalid",
        ),
        (
            serde_json::json!({"provider": "p", "name": long_name, "context_window": 1000}),
            "model_target_invalid",
        ),
        (
            serde_json::json!({"provider": "p", "name": "a\u{7}b", "context_window": 1000}),
            "model_target_invalid",
        ),
        (
            serde_json::json!({"provider": " ", "name": "m", "context_window": 1000}),
            "model_target_invalid",
        ),
        (
            serde_json::json!({"provider": "p", "name": "m", "context_window": 0}),
            "model_context_window_invalid",
        ),
    ] {
        assert_both_refuse(&block, &routing_value, &routing, code);
    }
}

#[test]
fn a_max_effort_ceiling_is_read_the_same_way_by_both() {
    let routing_value = shipped_routing();
    let routing: Routing = serde_json::from_value(routing_value.clone()).unwrap();
    // A well-formed ceiling parses on both sides, and neither side's
    // `{mode, effort}` form carries it: the ceiling is judged against the
    // provider's order at launch and never sealed.
    let block = serde_json::json!({
        "provider": "p", "name": "m", "context_window": 1000,
        "reasoning": {"mode": "enabled", "effort": "high", "max_effort": "high"}
    });
    compare("ceiling", &block, &routing_value, &routing);
    let options = resolve_block(&block, &routing).unwrap();
    assert_eq!(
        options.reasoning,
        serde_json::json!({"mode": "enabled", "effort": "high"})
    );
    // A malformed ceiling is refused by both.
    let block = serde_json::json!({
        "provider": "p", "name": "m", "context_window": 1000,
        "reasoning": {"mode": "enabled", "max_effort": 3}
    });
    assert_both_refuse(&block, &routing_value, &routing, "model_target_invalid");
}

/// The options read cannot yet judge a ceiling (it has no provider config
/// source), so the shared judgement is compared directly with the launch's
/// own refusal vocabulary: the same function the launch calls.
#[test]
fn the_shared_ceiling_judgement_uses_the_launchs_codes() {
    use ryeos_runtime::model_target::judge_effort_ceiling;
    let order: Vec<String> = ["high", "max"].iter().map(|s| s.to_string()).collect();
    assert_eq!(
        judge_effort_ceiling("p", Some("max"), Some("high"), Some(order.as_slice()))
            .unwrap_err()
            .code,
        "effort_above_ceiling"
    );
    assert_eq!(
        judge_effort_ceiling("p", Some("max"), Some("high"), None)
            .unwrap_err()
            .code,
        "effort_order_absent"
    );
    assert!(judge_effort_ceiling("p", Some("max"), None, None).is_ok());
}
