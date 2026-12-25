//! One exact-match case per source of secrets a child run can hold, through
//! the floor the collect path applies: the node's enumeration of what it
//! holds (`node_held_secret_values`) and the byte-for-byte match over a
//! child's output. A source the enumeration does not reach is pinned as
//! unmatched, so a later change to what the floor covers fails a test.

use super::*;
use ryeos_runtime::workload_client::value_contains_secret;
use serde_json::json;

/// What a child might print: its recorded result carrying `value`.
fn output_carrying(value: &str) -> serde_json::Value {
    json!({"outcome_code": "ok", "result": {"printed": format!("token={value}")}, "error": null})
}

fn provider_keys(values: &[(&str, &str)]) -> ProviderEnvironment {
    let declared: Vec<&str> = values.iter().map(|(name, _)| *name).collect();
    ProviderEnvironment::captured(
        provider_env::test_declaration(&declared, &["op"]),
        values
            .iter()
            .map(|(name, value)| {
                (
                    (*name).to_owned(),
                    zeroize::Zeroizing::new((*value).to_owned()),
                )
            })
            .collect(),
    )
    .unwrap()
}

fn floor(vault: &FixedVault, environment: &ProviderEnvironment) -> Vec<zeroize::Zeroizing<String>> {
    static OPERATOR_ONLY: std::sync::LazyLock<VaultCeilings> =
        std::sync::LazyLock::new(|| VaultCeilings::operator_only("op"));
    node_held_secret_values(&SecretSources {
        vault,
        provider_env: environment,
        ceilings: &OPERATOR_ONLY,
        node_recipients: &TestNodeSecretRecipients::Every,
    })
    .unwrap()
}

#[test]
fn a_secret_delivered_to_the_child_is_withheld_from_its_output() {
    let vault = fixed_vault(&[("CHILD_TOKEN", "tok-delivered-0123456789")]);
    let delivered = authorize_secret_delivery(
        &vault_only_sources(&vault),
        OP,
        &names(&["CHILD_TOKEN"]),
        &operator_authority(),
    )
    .unwrap();
    assert!(!delivered.is_empty());
    let values = floor(&vault, &ProviderEnvironment::none());
    assert!(value_contains_secret(
        &output_carrying("tok-delivered-0123456789"),
        &values
    ));
}

#[test]
fn a_vault_value_the_child_was_not_given_is_withheld_from_its_output() {
    let vault = fixed_vault(&[
        ("CHILD_TOKEN", "tok-delivered-0123456789"),
        ("OTHER_VAULT_KEY", "vault-other-9876543210"),
    ]);
    let values = floor(&vault, &ProviderEnvironment::none());
    assert!(value_contains_secret(
        &output_carrying("vault-other-9876543210"),
        &values
    ));
}

#[test]
fn an_entry_the_node_keeps_under_its_internal_prefix_is_withheld_from_its_output() {
    let name = format!("{INTERNAL_RUNTIME_VAULT_PREFIX}abc_oauth_key");
    let vault = fixed_vault(&[(name.as_str(), "oauth-refresh-0123456789")]);
    let values = floor(&vault, &ProviderEnvironment::none());
    assert!(value_contains_secret(
        &output_carrying("oauth-refresh-0123456789"),
        &values
    ));
}

#[test]
fn a_provider_key_captured_at_startup_is_withheld_from_its_output() {
    let vault = fixed_vault(&[]);
    let environment = provider_keys(&[("OPENAI_API_KEY", "sk-provider-0123456789")]);
    let values = floor(&vault, &environment);
    assert!(value_contains_secret(
        &output_carrying("sk-provider-0123456789"),
        &values
    ));
}

#[test]
fn a_value_the_node_does_not_hold_is_not_withheld() {
    // A project's own `.env` overlay value, or a value the child fetched at
    // run time, is in no store the floor reads: the floor does not see it.
    let vault = fixed_vault(&[("CHILD_TOKEN", "tok-delivered-0123456789")]);
    let environment = provider_keys(&[("OPENAI_API_KEY", "sk-provider-0123456789")]);
    let values = floor(&vault, &environment);
    assert!(!value_contains_secret(
        &output_carrying("project-dotenv-0123456789"),
        &values
    ));
}

#[test]
fn a_held_value_shorter_than_the_floor_minimum_is_not_matched() {
    let vault = fixed_vault(&[("SHORT", "abc123")]);
    let values = floor(&vault, &ProviderEnvironment::none());
    assert!(values.iter().any(|value| value.as_str() == "abc123"));
    assert!(!value_contains_secret(&output_carrying("abc123"), &values));
}
