use serde_json::{Value, json};

use crate::{ProtocolFamily, ProviderConfig, registered_codecs};

fn shipped(name: &str) -> Value {
    let path = format!(
        "{}/../../../bundles/directive/.ryeos/config/ryeos-runtime/model-providers/{name}.yaml",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_yaml::from_str(&std::fs::read_to_string(path).expect("shipped record"))
        .expect("shipped record YAML")
}

fn load(value: Value) -> Result<ProviderConfig, serde_json::Error> {
    serde_json::from_value(value)
}

#[test]
fn a_record_naming_an_unregistered_family_is_refused_at_load_typed() {
    for name in ["anthropic", "google", "openai"] {
        let mut value = shipped(name);
        value["family"] = json!("anthropic_messages");
        let error = load(value).unwrap_err().to_string();
        assert!(
            error.contains("provider_family_unregistered"),
            "{name}: {error}"
        );
        assert!(error.contains("`anthropic_messages`"), "{error}");
        assert!(error.contains("content_blocks"), "{error}");
    }
}

#[test]
fn every_codec_is_named_for_its_wire_shape_and_round_trips() {
    for codec in registered_codecs() {
        let family = codec.family();
        assert_eq!(ProtocolFamily::parse(family.as_str()), Some(family));
        assert_eq!(
            serde_json::to_value(family).unwrap(),
            json!(family.as_str())
        );
        for product in ["anthropic", "openai", "google", "claude", "gemini"] {
            assert!(!family.as_str().contains(product), "{}", family.as_str());
        }
    }
    assert_eq!(registered_codecs().len(), 3);
}

#[test]
fn a_record_must_declare_its_capabilities() {
    let mut value = shipped("openai");
    value.as_object_mut().unwrap().remove("capabilities");
    let error = load(value).unwrap_err().to_string();
    assert!(error.contains("capabilities"), "{error}");
}

#[test]
fn a_record_claiming_more_than_its_codec_can_encode_is_refused_typed() {
    for (name, family) in [
        ("anthropic", "content_blocks"),
        ("google", "generate_content"),
    ] {
        let mut value = shipped(name);
        value["capabilities"] = json!({"seed": true, "temperature": true});
        let provider = load(value).expect("the record decodes");
        assert_eq!(provider.family.as_str(), family);
        let error = provider.validate("").unwrap_err().to_string();
        assert!(error.contains("provider_capability_unencodable"), "{error}");
        assert!(error.contains("seed"), "{error}");
    }
}

#[test]
fn every_shipped_record_loads_with_the_capabilities_its_family_had() {
    for (name, family, seed) in [
        ("openai", ProtocolFamily::ChatCompletions, true),
        ("deepseek", ProtocolFamily::ChatCompletions, true),
        ("anthropic", ProtocolFamily::ContentBlocks, false),
        ("google", ProtocolFamily::GenerateContent, false),
    ] {
        let provider = load(shipped(name)).expect("shipped record");
        assert_eq!(provider.family, family, "{name}");
        assert_eq!(provider.capabilities.seed, seed, "{name}");
        assert!(provider.capabilities.temperature, "{name}");
        provider
            .validate("")
            .unwrap_or_else(|error| panic!("{name}: {error:#}"));
    }
}

#[test]
fn a_family_whose_streaming_mode_differs_from_its_codecs_is_refused() {
    let mut value = shipped("openai");
    value["schemas"]["streaming"]["mode"] = json!("event_typed");
    let error = load(value).unwrap().validate("").unwrap_err().to_string();
    assert!(
        error.contains("chat_completions reads streaming mode delta_merge"),
        "{error}"
    );
}

fn sealed(provider: Value) -> Value {
    json!({
        "provider_id": "p",
        "model_name": "m",
        "context_window": 1000,
        "sampling": null,
        "reasoning": null,
        "matched_profile": null,
        "config_value_digest": "d",
        "config_sources": [],
        "config_hash": "h",
        "provider": provider,
    })
}

#[test]
fn a_snapshot_sealed_under_a_retired_family_is_refused_typed_at_resume() {
    let mut provider = shipped("anthropic");
    provider["family"] = json!("anthropic_messages");
    let error = crate::ResolvedProviderSnapshot::from_sealed_value(sealed(provider))
        .unwrap_err()
        .to_string();
    assert!(error.contains("provider_family_unregistered"), "{error}");
    assert!(error.contains("`anthropic_messages`"), "{error}");
}

#[test]
fn a_snapshot_sealed_without_capabilities_is_refused_at_resume() {
    let mut provider = shipped("anthropic");
    provider.as_object_mut().unwrap().remove("capabilities");
    let error = crate::ResolvedProviderSnapshot::from_sealed_value(sealed(provider))
        .unwrap_err()
        .to_string();
    assert!(error.contains("capabilities"), "{error}");
}

#[test]
fn a_profile_declaring_a_capability_its_family_cannot_encode_is_refused() {
    let mut value = shipped("anthropic");
    value["profiles"] = json!([{"name": "over", "match": ["*"], "capabilities": {"seed": true, "temperature": true}}]);
    let error = load(value).unwrap().validate("").unwrap_err().to_string();
    assert!(error.contains("provider_capability_unencodable"), "{error}");
    assert!(error.contains("profile over"), "{error}");
}
