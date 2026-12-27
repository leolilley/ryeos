use super::*;

fn publish_item(settings: serde_json::Value) -> CommandDef {
    let mut item: CommandDef = serde_json::from_value(serde_json::json!({
        "tokens": ["external-content", "product", "publish"],
        "description": "Publish",
        "dispatch": {
            "kind": "local_handler",
            "handler": "lifecycle_external_content_product_publish",
            "resolve": "package",
            "availability": "node",
            "settings": settings,
        },
    }))
    .unwrap();
    item.name = "external-content-product-publish".to_owned();
    item
}

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|word| (*word).to_owned()).collect()
}

#[test]
fn the_wait_a_publish_takes_follows_the_item_unless_the_command_names_one() {
    let tail = words(&["graph:acme/producer", "runtime"]);
    for wait in [3600_u64, 60] {
        let settings =
            product_publish_settings(&publish_item(serde_json::json!({ "timeout_secs": wait })))
                .unwrap();
        let argv = product_publish_argv(&tail, &settings);
        assert_eq!(argv[..2], words(&["--timeout-secs", &wait.to_string()]));
        assert_eq!(
            super::super::package_items::parsed_value(
                <crate::product_publish::Args as clap::CommandFactory>::command(),
                &argv,
                "timeout_secs",
            ),
            wait.to_string(),
        );
    }
    let settings =
        product_publish_settings(&publish_item(serde_json::json!({ "timeout_secs": 3600 })))
            .unwrap();
    let mut named = tail.clone();
    named.extend(words(&["--timeout-secs", "5"]));
    assert_eq!(product_publish_argv(&named, &settings), named);
    assert_eq!(
        super::super::package_items::parsed_value(
            <crate::product_publish::Args as clap::CommandFactory>::command(),
            &product_publish_argv(&named, &settings),
            "timeout_secs",
        ),
        "5",
    );
    // The parser itself takes no default.
    assert!(<crate::product_publish::Args as clap::Parser>::try_parse_from(&tail).is_err());
}

#[test]
fn a_publish_item_missing_its_wait_or_naming_zero_is_refused() {
    let missing = product_publish_settings(&publish_item(serde_json::json!({}))).unwrap_err();
    assert_eq!(missing.code(), "command_item_setting_missing");
    assert!(missing.to_string().contains("timeout_secs"), "{missing}");
    let zero = product_publish_settings(&publish_item(serde_json::json!({ "timeout_secs": 0 })))
        .unwrap_err();
    assert_eq!(zero.code(), "command_item_setting_invalid");
}

#[test]
fn the_shipped_publish_item_carries_the_wait_the_command_had() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap()
        .join("bundles/core/.ryeos/node/commands/external-content-product-publish.yaml");
    let mut item: CommandDef =
        serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    item.name = "external-content-product-publish".to_owned();
    assert_eq!(product_publish_settings(&item).unwrap().timeout_secs, 3600);
}
