use super::*;

fn seal_item(settings: serde_json::Value) -> CommandDef {
    let mut item: CommandDef = serde_json::from_value(serde_json::json!({
        "tokens": ["bundle", "seal"],
        "description": "Seal",
        "dispatch": {
            "kind": "local_handler",
            "handler": "lifecycle_bundle_seal",
            "resolve": "package",
            "availability": "any",
            "settings": settings,
        },
    }))
    .unwrap();
    item.name = "bundle-seal".to_owned();
    item
}

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|word| (*word).to_owned()).collect()
}

#[test]
fn the_owner_a_seal_writes_follows_the_item_unless_the_command_names_one() {
    let tail = words(&[
        "--source",
        "/tmp/s",
        "--profile",
        "/tmp/p.yaml",
        "--trust-out",
        "/tmp/t.toml",
    ]);
    for owner in ["sealed-seed", "lab-seed"] {
        let settings =
            bundle_seal_settings(&seal_item(serde_json::json!({ "owner": owner }))).unwrap();
        let argv = bundle_seal_argv(&tail, &settings);
        assert_eq!(argv[..2], words(&["--owner", owner]));
        assert_eq!(
            super::super::package_items::parsed_value(
                <crate::lifecycle_bundle_seal::SealArgs as clap::CommandFactory>::command(),
                &argv,
                "owner",
            ),
            owner,
        );
    }
    let settings =
        bundle_seal_settings(&seal_item(serde_json::json!({ "owner": "sealed-seed" }))).unwrap();
    let mut named = tail.clone();
    named.extend(words(&["--owner=mine"]));
    assert_eq!(bundle_seal_argv(&named, &settings), named);
    assert_eq!(
        super::super::package_items::parsed_value(
            <crate::lifecycle_bundle_seal::SealArgs as clap::CommandFactory>::command(),
            &bundle_seal_argv(&named, &settings),
            "owner",
        ),
        "mine",
    );
    // With no owner and no item, the parser itself takes none.
    assert!(
        <crate::lifecycle_bundle_seal::SealArgs as clap::Parser>::try_parse_from(&tail).is_err()
    );
}

#[test]
fn a_seal_item_missing_its_owner_or_naming_a_blank_one_is_refused() {
    let missing = bundle_seal_settings(&seal_item(serde_json::json!({}))).unwrap_err();
    assert_eq!(missing.code(), "command_item_setting_missing");
    assert!(missing.to_string().contains("owner"), "{missing}");
    let blank = bundle_seal_settings(&seal_item(serde_json::json!({ "owner": " " }))).unwrap_err();
    assert_eq!(blank.code(), "command_item_setting_invalid");
}

#[test]
fn the_shipped_seal_item_carries_the_owner_the_command_had() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap()
        .join("bundles/core/.ryeos/node/commands/bundle-seal.yaml");
    let mut item: CommandDef =
        serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    item.name = "bundle-seal".to_owned();
    assert_eq!(bundle_seal_settings(&item).unwrap().owner, "sealed-seed");
}
