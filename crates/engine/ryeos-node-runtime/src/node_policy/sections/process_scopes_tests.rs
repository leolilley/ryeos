use super::*;

fn context() -> NodePolicyContext {
    NodePolicyContext {
        section: SECTION_NAME.to_owned(),
        source_file: "/node/.ryeos/node/policies/process_scopes.yaml".into(),
        signer_fingerprint: "ab".repeat(32),
    }
}

fn shipped() -> Value {
    serde_json::json!({
        "schema": 1,
        "oom_group_kill": false,
        "swap_bytes": 0,
        "capacity_wait_seconds": 0,
        "capacity_waiters_max": 8
    })
}

fn parsed(body: &Value) -> anyhow::Result<ProcessScopesPolicy> {
    let policy = ProcessScopesPolicySection.parse(&context(), body)?;
    Ok(policy
        .as_any()
        .downcast_ref::<ProcessScopesPolicy>()
        .unwrap()
        .clone())
}

#[test]
fn the_shipped_values_load() {
    let policy = parsed(&shipped()).unwrap();
    assert!(!policy.oom_group_kill);
    assert_eq!(policy.swap_bytes, 0);
    assert_eq!(policy.capacity_wait_seconds, Some(0));
    assert_eq!(policy.capacity_waiters_max, 8);
}

#[test]
fn a_waiters_bound_below_one_refuses_to_load() {
    let mut body = shipped();
    body["capacity_waiters_max"] = 0.into();
    assert!(parsed(&body).is_err());
}

#[test]
fn an_explicit_null_wait_is_a_wait_without_end() {
    let mut body = shipped();
    body["capacity_wait_seconds"] = Value::Null;
    assert_eq!(parsed(&body).unwrap().capacity_wait_seconds, None);
}

#[test]
fn a_policy_missing_any_field_refuses_to_load() {
    for field in [
        "schema",
        "oom_group_kill",
        "swap_bytes",
        "capacity_wait_seconds",
        "capacity_waiters_max",
    ] {
        let mut body = shipped();
        body.as_object_mut().unwrap().remove(field);
        assert!(parsed(&body).is_err(), "{field} was defaulted");
    }
}

#[test]
fn an_unknown_field_or_another_schema_refuses_to_load() {
    let mut unknown = shipped();
    unknown["unexpected"] = Value::Bool(true);
    assert!(parsed(&unknown).is_err());
    let mut other = shipped();
    other["schema"] = 2.into();
    assert!(parsed(&other).is_err());
}

#[test]
fn the_section_is_registered_and_so_mandatory() {
    let table = crate::node_policy::NodePolicyTable::new();
    assert!(
        table
            .sections()
            .any(|section| section.name() == SECTION_NAME)
    );
    assert!(ProcessScopesPolicySection.when_absent().is_none());
}
