use super::*;

fn provision_item(settings: serde_json::Value) -> CommandDef {
    let mut item: CommandDef = serde_json::from_value(serde_json::json!({
        "tokens": ["node", "external-execution", "provision-credential"],
        "description": "Provision",
        "dispatch": {
            "kind": "local_handler",
            "handler": "lifecycle_node_external_execution_provision_credential",
            "resolve": "package",
            "availability": "any",
            "settings": settings,
        },
    }))
    .unwrap();
    item.name = "node-external-execution-provision-credential".to_owned();
    item
}

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|word| (*word).to_owned()).collect()
}

#[test]
fn the_section_a_credential_goes_under_follows_the_item_unless_the_command_names_one() {
    let tail = words(&["--binding", "b"]);
    for section in ["external_execution", "runtime_snapshot_production"] {
        let settings = provision_credential_settings(&provision_item(
            serde_json::json!({ "section": section }),
        ))
        .unwrap();
        let argv = provision_credential_argv(&tail, &settings);
        assert_eq!(argv[..2], words(&["--section", section]));
        assert_eq!(
            super::super::package_items::parsed_value(
                <crate::lifecycle_external_credential::ExternalProvisionCredentialArgs as clap::CommandFactory>::command(),
                &argv,
                "section",
            ),
            section,
        );
    }
    let settings = provision_credential_settings(&provision_item(
        serde_json::json!({ "section": "external_execution" }),
    ))
    .unwrap();
    let named = words(&["--binding", "b", "--section", "runtime_snapshot_production"]);
    assert_eq!(provision_credential_argv(&named, &settings), named);
    assert_eq!(
        super::super::package_items::parsed_value(
            <crate::lifecycle_external_credential::ExternalProvisionCredentialArgs as clap::CommandFactory>::command(),
            &provision_credential_argv(&named, &settings),
            "section",
        ),
        "runtime_snapshot_production",
    );
}

#[test]
fn a_provision_item_missing_its_section_or_naming_an_unknown_one_is_refused() {
    let missing =
        provision_credential_settings(&provision_item(serde_json::json!({}))).unwrap_err();
    assert_eq!(missing.code(), "command_item_setting_missing");
    assert!(missing.to_string().contains("section"), "{missing}");
    let unknown = provision_credential_settings(&provision_item(serde_json::json!({
        "section": "elsewhere"
    })))
    .unwrap_err();
    assert_eq!(unknown.code(), "command_item_setting_invalid");
}

#[test]
fn the_shipped_provision_item_carries_the_section_the_command_had() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap()
        .join(
            "bundles/core/.ryeos/node/commands/node-external-execution-provision-credential.yaml",
        );
    let mut item: CommandDef =
        serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    item.name = "node-external-execution-provision-credential".to_owned();
    assert_eq!(
        provision_credential_settings(&item).unwrap().section,
        "external_execution"
    );
}
