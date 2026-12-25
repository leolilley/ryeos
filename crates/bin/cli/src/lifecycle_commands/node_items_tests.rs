use super::*;

#[test]
fn a_source_over_the_bound_is_refused_naming_the_field_and_one_at_it_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("policy.yaml");
    std::fs::write(&source, vec![b'a'; 16]).unwrap();
    refuse_policy_source_over_bound(&source, 16).unwrap();
    let error = refuse_policy_source_over_bound(&source, 15).unwrap_err();
    let refusal = error
        .downcast_ref::<crate::error::CodedRefusal>()
        .expect("a coded refusal");
    assert_eq!(refusal.code(), POLICY_SOURCE_OVER_BOUND);
    assert_eq!(
        refusal.details(),
        Some(&serde_json::json!({"field": "source_max_bytes", "limit": 15, "size": 16}))
    );
    // A source that is not there is left to the read, which names it.
    refuse_policy_source_over_bound(&dir.path().join("absent.yaml"), 1).unwrap();
}

#[test]
fn the_shipped_policy_apply_item_carries_the_bound_the_command_had() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap()
        .join("bundles/core/.ryeos/node/commands/node-policy-apply.yaml");
    let mut item: CommandDef =
        serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    item.name = "node-policy-apply".to_owned();
    assert_eq!(
        policy_apply_settings(&item).unwrap().source_max_bytes,
        256 * 1024
    );
}
