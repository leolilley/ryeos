use super::*;

fn grant_item(settings: serde_json::Value) -> CommandDef {
    let mut item: CommandDef = serde_json::from_value(serde_json::json!({
        "tokens": ["node", "host-access", "grant"],
        "description": "Grant",
        "dispatch": {
            "kind": "local_handler",
            "handler": "lifecycle_node_host_access_grant",
            "resolve": "package",
            "availability": "any",
            "settings": settings,
        },
    }))
    .unwrap();
    item.name = "node-host-access-grant".to_owned();
    item
}

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|word| (*word).to_owned()).collect()
}

#[test]
fn the_containment_a_grant_takes_follows_the_item_unless_the_command_names_one() {
    let tail = words(&["tool:x/y", "--project", "/tmp/p"]);
    for containment in ["scope_required", "group_allowed"] {
        let settings = host_access_grant_settings(&grant_item(
            serde_json::json!({ "containment": containment }),
        ))
        .unwrap();
        let argv = host_access_grant_argv(&tail, &settings);
        assert_eq!(argv[..2], words(&["--containment", containment]));
        assert_eq!(
            super::super::package_items::parsed_value(
                <crate::lifecycle_host_access::HostAccessGrantArgs as clap::CommandFactory>::command(),
                &argv,
                "containment",
            ),
            containment,
        );
    }
    // A containment the command names wins.
    let settings = host_access_grant_settings(&grant_item(
        serde_json::json!({ "containment": "scope_required" }),
    ))
    .unwrap();
    let named = words(&[
        "tool:x/y",
        "--project",
        "/tmp/p",
        "--containment",
        "group_allowed",
    ]);
    assert_eq!(host_access_grant_argv(&named, &settings), named);
    assert_eq!(
        super::super::package_items::parsed_value(
            <crate::lifecycle_host_access::HostAccessGrantArgs as clap::CommandFactory>::command(),
            &host_access_grant_argv(&named, &settings),
            "containment",
        ),
        "group_allowed",
    );
}

#[test]
fn a_grant_item_missing_its_containment_or_naming_an_unknown_one_is_refused() {
    let missing = host_access_grant_settings(&grant_item(serde_json::json!({}))).unwrap_err();
    assert_eq!(missing.code(), "command_item_setting_missing");
    assert!(missing.to_string().contains("containment"), "{missing}");
    let unknown = host_access_grant_settings(&grant_item(serde_json::json!({
        "containment": "anywhere"
    })))
    .unwrap_err();
    assert_eq!(unknown.code(), "command_item_setting_invalid");
}

#[test]
fn the_shipped_grant_item_carries_the_containment_the_command_had() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap()
        .join("bundles/core/.ryeos/node/commands/node-host-access-grant.yaml");
    let mut item: CommandDef =
        serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    item.name = "node-host-access-grant".to_owned();
    assert_eq!(
        host_access_grant_settings(&item).unwrap().containment,
        "scope_required"
    );
}
