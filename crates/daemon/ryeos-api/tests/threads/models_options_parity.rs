//! The model choices `models.options` lists and the model a launch resolves
//! must never differ. Every shipped model binding is resolved against the
//! shipped routing by the options resolver and by the launch's own resolver,
//! and the two must agree on every field (tier, provider, model, context
//! window and reasoning), and on the category of refusal when the tier is
//! missing.

use std::path::{Path, PathBuf};

use ryeos_api::handlers::models_options::{
    BindingScope, OptionsSource, Reason, RebindRule, Routing, Sealed, effort_reason,
    effort_refusal_json, judge_target_effort, resolve_block,
};
use ryeos_app::handler_error::HandlerError;
use ryeos_directive_definition::{ModelSpec, resolve_model_target};
use ryeos_runtime::model_target::{EffortSchemaFacts, ProviderEffortInputs};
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
        "provider_id_invalid" => Reason::Invalid("provider_id_invalid"),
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
fn a_block_with_an_unknown_key_or_bad_sampling_is_refused_model_target_invalid_by_both() {
    let routing_value = shipped_routing();
    let routing: Routing = serde_json::from_value(routing_value.clone()).unwrap();
    let tier = routing.tiers.keys().next().unwrap().clone();
    for block in [
        serde_json::json!({"tier": tier, "extra": 1}),
        serde_json::json!({"tier": tier, "sampling": {"temp": 1}}),
        serde_json::json!({"tier": tier, "sampling": {"temperature": "hot"}}),
        serde_json::json!({"provider": "p", "name": "m", "context_window": 1000, "extra": 1}),
        serde_json::json!({
            "provider": "p", "name": "m", "context_window": 1000, "sampling": {"temp": 1}
        }),
    ] {
        assert_both_refuse(&block, &routing_value, &routing, "model_target_invalid");
    }
    let valid = serde_json::json!({"tier": tier, "sampling": {"temperature": 0.2, "seed": 3}});
    assert!(launch_outcome(&valid, &routing_value).is_ok());
    assert!(resolve_block(&valid, &routing).is_ok());
    compare("valid_sampling", &valid, &routing_value, &routing);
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
fn an_invalid_provider_id_is_refused_the_same_way_by_both() {
    let routing_value = shipped_routing();
    let routing: Routing = serde_json::from_value(routing_value.clone()).unwrap();
    let long_id = "p".repeat(129);
    for provider in [
        "a b",
        "a/b",
        "a:b",
        ".p",
        "_p",
        "-p",
        "p\u{e9}",
        long_id.as_str(),
    ] {
        let block = serde_json::json!({"provider": provider, "name": "m", "context_window": 1000});
        assert_both_refuse(&block, &routing_value, &routing, "provider_id_invalid");
    }
    // Valid ids still resolve on both sides.
    for provider in ["p", "p.q_r-s", "P9"] {
        let block = serde_json::json!({"provider": provider, "name": "m", "context_window": 1000});
        compare("planted-valid-provider", &block, &routing_value, &routing);
        assert!(resolve_block(&block, &routing).is_ok());
    }
    // A routed tier whose provider id is invalid.
    let routing_value = serde_json::json!({"tiers": {
        "bad": {"provider": "a b", "model": "m", "context_window": 1000}
    }});
    let routing: Routing = serde_json::from_value(routing_value.clone()).unwrap();
    let block = serde_json::json!({"tier": "bad"});
    assert_both_refuse(&block, &routing_value, &routing, "provider_id_invalid");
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

/// The shared judgement itself, in the launch's own refusal vocabulary: the
/// function both the launch and the options read call.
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

/// A provider config with the effort keys under test.
fn effort_provider_json(effort_keys: Value) -> Value {
    let mut effort = serde_json::json!({
        "path": "reasoning_effort",
        "values": {"high": "high", "max": "max"}
    });
    for (key, value) in effort_keys.as_object().unwrap() {
        effort[key] = value.clone();
    }
    serde_json::json!({
        "family": "chat_completions",
        "capabilities": {"seed": true, "temperature": true}, "reviewed": "unreviewed",
        "transport": {"kind": "remote_http", "base_url": "https://example.invalid"},
        "schemas": {
            "streaming": {"mode": "delta_merge"},
            "output_limit": {
                "path": "max_tokens",
                "semantics": "provider_native_output_tokens"
            },
            "reasoning": {
                "mode": {
                    "path": "thinking.type",
                    "values": {"enabled": "on", "disabled": "off"}
                },
                "effort": effort
            }
        },
        "pricing": {"explicitly_free": true},
        "body_template": {"model": "{model}", "messages": "{messages}", "stream": "{stream}"}
    })
}

/// An options source that serves one provider's effort schema, resolved from
/// the provider config's JSON the way the daemon's source resolves it.
struct EffortSource {
    provider_id: String,
    inputs: ProviderEffortInputs,
}

impl OptionsSource for EffortSource {
    fn routing(&self) -> Result<Routing, HandlerError> {
        Ok(serde_json::from_value(serde_json::json!({"tiers": {}})).unwrap())
    }
    fn binding_refs(&self) -> Result<Vec<String>, HandlerError> {
        Ok(Vec::new())
    }
    fn model_block(&self, _item_ref: &str) -> Result<Option<Value>, HandlerError> {
        Ok(None)
    }
    fn is_trusted(&self, _item_ref: &str, _scope: BindingScope<'_>) -> Result<bool, HandlerError> {
        Ok(true)
    }
    fn runtime_rule(&self, _kind: &str) -> Result<RebindRule, HandlerError> {
        Ok(RebindRule::default())
    }
    fn sealed(&self, _thread_id: &str) -> Result<Option<Sealed>, HandlerError> {
        Ok(None)
    }
    fn effort_schema(
        &self,
        provider_id: &str,
        model: &str,
    ) -> Result<Option<EffortSchemaFacts>, HandlerError> {
        // Keyed by the provider id, as the daemon's source is.
        if provider_id != self.provider_id {
            return Ok(None);
        }
        Ok(self.inputs.effective_effort_schema(model))
    }
}

/// Run the launch's preparation over a provider config and a binding block.
fn launch_effort(
    provider_json: &Value,
    block: &Value,
) -> Result<(), ryeos_directive_definition::DirectivePreparationError> {
    launch_effort_as("fixture", provider_json, block)
}

/// `launch_effort` with the provider config filed under `provider_id`.
fn launch_effort_as(
    provider_id: &str,
    provider_json: &Value,
    block: &Value,
) -> Result<(), ryeos_directive_definition::DirectivePreparationError> {
    use ryeos_directive_definition::{
        DirectiveLaunchPreparationInput, ProviderConfigSource, SnapshotItemSpace,
        SnapshotTrustClass, VerifiedConfigItem, prepare_directive_launch,
    };
    let composed = serde_json::json!({ "model": block });
    let config_id = format!("ryeos-runtime/model-providers/{provider_id}");
    let catalog = std::collections::BTreeMap::from([(
        config_id.clone(),
        VerifiedConfigItem {
            value: provider_json.clone(),
            value_digest: "0".repeat(64),
            contributors: vec![ProviderConfigSource {
                space: SnapshotItemSpace::Bundle,
                root_label: "bundle:fixture".to_string(),
                canonical_id: config_id,
                content_digest: "1".repeat(64),
                trust_class: SnapshotTrustClass::TrustedBundle,
            }],
        },
    )]);
    prepare_directive_launch(DirectiveLaunchPreparationInput {
        primary_ref: "directive:test/model",
        primary_composed: &composed,
        model_ref: "directive:test/model",
        model_composed: &composed,
        model_routing: None,
        provider_catalog: &catalog,
        execution: None,
    })
    .map(|_| ())
}

/// The options read's judgement of the same block over the same provider
/// config: `None` when the row stays enabled, else its reason code and facts.
fn options_effort(provider_json: &Value, block: &Value) -> Option<(&'static str, Value)> {
    options_effort_as("fixture", provider_json, block)
}

/// `options_effort` with the provider inputs keyed by `provider_id`.
fn options_effort_as(
    provider_id: &str,
    provider_json: &Value,
    block: &Value,
) -> Option<(&'static str, Value)> {
    let routing: Routing = serde_json::from_value(shipped_routing()).unwrap();
    let target = resolve_block(block, &routing).expect("the block resolves");
    let source = EffortSource {
        provider_id: provider_id.to_string(),
        inputs: serde_json::from_value(provider_json.clone()).unwrap(),
    };
    judge_target_effort(&source, &target)
        .unwrap()
        .map(|refusal| {
            (
                effort_reason(&refusal).code(),
                effort_refusal_json(&refusal),
            )
        })
}

fn effort_block(reasoning: Value) -> Value {
    serde_json::json!({
        "provider": "fixture", "name": "fixture-model", "context_window": 16384,
        "reasoning": reasoning
    })
}

/// The launch and the options read refuse with the same code and the same
/// facts; returns the code.
fn assert_effort_refused_the_same(provider_json: &Value, reasoning: Value) -> String {
    use ryeos_directive_definition::DirectiveDiagnosticScalar;
    let block = effort_block(reasoning);
    let launch = launch_effort(provider_json, &block).expect_err("the launch refuses");
    let (code, detail) = options_effort(provider_json, &block).expect("the options read refuses");
    assert_eq!(launch.code, code, "the same code");
    let launch_detail = |key: &str| match launch.details.get(key) {
        Some(DirectiveDiagnosticScalar::String(value)) => value.clone(),
        other => panic!("launch detail {key}: {other:?}"),
    };
    assert_eq!(
        launch_detail("provider_id"),
        detail["provider_id"].as_str().unwrap()
    );
    assert_eq!(
        launch_detail("ceiling"),
        detail["ceiling"].as_str().unwrap()
    );
    match detail["requested"].as_str() {
        Some(requested) => assert_eq!(launch_detail("requested"), requested),
        None => assert!(!launch.details.contains_key("requested")),
    }
    let order: Vec<&str> = detail["order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    assert_eq!(launch_detail("order"), order.join(","));
    code.to_string()
}

#[test]
fn a_provider_default_above_the_ceiling_is_refused_the_same_way_by_both() {
    let provider =
        effort_provider_json(serde_json::json!({"order": ["high", "max"], "default": "max"}));
    // No effort on the binding: the provider's default is the effective one.
    let code = assert_effort_refused_the_same(
        &provider,
        serde_json::json!({"mode": "enabled", "max_effort": "high"}),
    );
    assert_eq!(code, "effort_above_ceiling");
    let (_, detail) = options_effort(
        &provider,
        &effort_block(serde_json::json!({"mode": "enabled", "max_effort": "high"})),
    )
    .unwrap();
    assert_eq!(
        detail,
        serde_json::json!({
            "provider_id": "fixture", "requested": "max", "ceiling": "high",
            "order": ["high", "max"]
        })
    );
    // An explicit effort above the ceiling is refused alike.
    let code = assert_effort_refused_the_same(
        &provider,
        serde_json::json!({"mode": "enabled", "effort": "max", "max_effort": "high"}),
    );
    assert_eq!(code, "effort_above_ceiling");
}

#[test]
fn a_ceiling_against_a_provider_without_an_order_is_refused_the_same_way_by_both() {
    let provider = effort_provider_json(serde_json::json!({"default": "high"}));
    let code = assert_effort_refused_the_same(
        &provider,
        serde_json::json!({"mode": "enabled", "effort": "high", "max_effort": "high"}),
    );
    assert_eq!(code, "effort_order_absent");
    let (reason, detail) = options_effort(
        &provider,
        &effort_block(serde_json::json!({"mode": "enabled", "max_effort": "high"})),
    )
    .unwrap();
    assert_eq!(reason, "effort_order_absent");
    assert_eq!(detail["provider_id"], "fixture");
    assert_eq!(detail["order"], serde_json::json!([]));
}

#[test]
fn a_provider_id_with_a_dot_is_admitted_the_same_way_by_both() {
    // `acme.eu` is a valid config identity segment, so the launch admits it;
    // the options read must not list it disabled on a hand-copied alphabet.
    let provider =
        effort_provider_json(serde_json::json!({"order": ["high", "max"], "default": "high"}));
    let mut block = effort_block(serde_json::json!({"mode": "enabled", "max_effort": "max"}));
    block["provider"] = serde_json::json!("acme.eu");
    launch_effort_as("acme.eu", &provider, &block).expect("the launch admits");
    assert_eq!(options_effort_as("acme.eu", &provider, &block), None);

    // An id outside the shared rule is refused by both before any effort.
    let mut bad = block.clone();
    bad["provider"] = serde_json::json!("a b");
    let launch = launch_effort_as("a b", &provider, &bad).expect_err("the launch refuses");
    assert_eq!(launch.code, "provider_id_invalid");
    let routing: Routing = serde_json::from_value(shipped_routing()).unwrap();
    assert!(resolve_block(&bad, &routing).is_err());
}

#[test]
fn an_effort_within_the_ceiling_is_admitted_by_both() {
    let provider =
        effort_provider_json(serde_json::json!({"order": ["high", "max"], "default": "high"}));
    for reasoning in [
        serde_json::json!({"mode": "enabled", "max_effort": "high"}),
        serde_json::json!({"mode": "enabled", "effort": "high", "max_effort": "max"}),
        // Disabled reasoning sends no effort, so a default above the ceiling is not in play.
        serde_json::json!({"mode": "disabled", "max_effort": "high"}),
        serde_json::json!({"mode": "enabled"}),
    ] {
        let block = effort_block(reasoning);
        launch_effort(&provider, &block).expect("the launch admits");
        assert_eq!(options_effort(&provider, &block), None);
    }
}

#[test]
fn a_profile_override_of_the_effort_schema_is_resolved_the_same_way_by_both() {
    // The profile's `schemas` replaces the config's whole: for `fixture-model`
    // it declares an order and a default of its own.
    let mut provider = effort_provider_json(serde_json::json!({}));
    provider["profiles"] = serde_json::json!([{
        "name": "fixture-profile",
        "match": ["fixture-*"],
        "schemas": effort_provider_json(
            serde_json::json!({"order": ["high", "max"], "default": "max"})
        )["schemas"].clone()
    }]);
    let code = assert_effort_refused_the_same(
        &provider,
        serde_json::json!({"mode": "enabled", "max_effort": "high"}),
    );
    assert_eq!(code, "effort_above_ceiling");
    // The shared resolution is one function over the same config.
    let config: ryeos_directive_definition::ProviderConfig =
        serde_json::from_value(provider.clone()).unwrap();
    let launch_facts = config
        .effort_inputs()
        .unwrap()
        .effective_effort_schema("fixture-model");
    let options_facts = serde_json::from_value::<ProviderEffortInputs>(provider)
        .unwrap()
        .effective_effort_schema("fixture-model");
    assert_eq!(launch_facts, options_facts);
    assert_eq!(options_facts.unwrap().default.as_deref(), Some("max"));
}
