use super::*;
use crate::command_settings::item_settings;

fn item(settings: &str) -> ryeos_runtime::CommandDef {
    let text = format!(
        "tokens: [remote, delegate]\ndescription: Demo\ndispatch:\n  kind: local_handler\n  handler: remote_delegate\n  resolve: node\n{settings}"
    );
    let mut command: ryeos_runtime::CommandDef = serde_yaml::from_str(&text).unwrap();
    command.name = "remote-delegate".to_owned();
    command
}

fn lifetime(command: &ryeos_runtime::CommandDef, parameters: Value) -> (u64, &'static str) {
    let settings: DelegateSettings = item_settings(command, &["default_lifetime_secs"]).unwrap();
    delegation_lifetime(&settings, &parameters).unwrap()
}

#[test]
fn an_items_own_default_is_the_lifetime_when_no_flag_is_given() {
    let short = item("  settings:\n    default_lifetime_secs: 600\n");
    let long = item("  settings:\n    default_lifetime_secs: 7200\n");
    assert_eq!(lifetime(&short, json!({})), (600, "command_item"));
    assert_eq!(lifetime(&long, json!({})), (7200, "command_item"));
}

#[test]
fn the_flag_overrides_the_items_default_and_says_so() {
    let command = item("  settings:\n    default_lifetime_secs: 600\n");
    assert_eq!(
        lifetime(&command, json!({"lifetime_secs": 3600})),
        (3600, "flag")
    );
    assert_eq!(
        lifetime(&command, json!({"lifetime_secs": "90"})),
        (90, "flag")
    );
}

#[test]
fn an_item_without_the_default_is_refused_by_name_and_a_zero_lifetime_is_refused() {
    let error =
        item_settings::<DelegateSettings>(&item(""), &["default_lifetime_secs"]).unwrap_err();
    assert_eq!(error.code(), "command_item_setting_missing");
    assert!(
        error.to_string().contains("default_lifetime_secs"),
        "{error}"
    );
    let extra = item("  settings:\n    default_lifetime_secs: 600\n    other: 1\n");
    let error = item_settings::<DelegateSettings>(&extra, &["default_lifetime_secs"]).unwrap_err();
    assert_eq!(error.code(), "command_item_setting_invalid");
    let zero = DelegateSettings {
        default_lifetime_secs: 0,
    };
    assert!(delegation_lifetime(&zero, &json!({})).is_err());
}

fn signed_span(command: &ryeos_runtime::CommandDef, parameters: Value) -> u64 {
    let settings: DelegateSettings = item_settings(command, &["default_lifetime_secs"]).unwrap();
    let (lifetime_secs, _) = delegation_lifetime(&settings, &parameters).unwrap();
    let now = 1_700_000_000;
    let body = delegation_body(
        "fp:delegator",
        ryeos_node_runtime::remote_delegation::DelegationParties {
            delegate_site: "site:a",
            delegate_node: "fp:node-a",
            audience_site: "site:b",
            audience_node: "fp:node-b",
        },
        &["ryeos.execute.service.remote/run".to_owned()],
        lifetime_secs,
        now,
    );
    body.not_after - now
}

#[test]
fn the_delegation_is_signed_for_the_items_value_or_the_flags() {
    let short = item("  settings:\n    default_lifetime_secs: 600\n");
    let long = item("  settings:\n    default_lifetime_secs: 7200\n");
    assert_eq!(signed_span(&short, json!({})), 600);
    assert_eq!(signed_span(&long, json!({})), 7200);
    assert_eq!(signed_span(&short, json!({"lifetime_secs": 3600})), 3600);
}

#[test]
fn an_item_that_is_not_a_local_handler_is_refused_by_name_and_not_by_panic() {
    let mut command = item("");
    command.dispatch = ryeos_runtime::CommandDispatch::Group;
    let error = item_settings::<DelegateSettings>(&command, &[]).unwrap_err();
    assert_eq!(error.code(), "command_item_setting_invalid");
    assert!(error.to_string().contains("remote-delegate"), "{error}");
}
