use super::*;
use serde_json::json;

fn context() -> NodePolicyContext {
    NodePolicyContext {
        section: SECTION_NAME.to_owned(),
        source_file: "/node/policies/host_resources.yaml".into(),
        signer_fingerprint: "ab".repeat(32),
    }
}

fn parse(body: Value) -> anyhow::Result<HostResourcesPolicy> {
    let parsed = HostResourcesPolicySection.parse(&context(), &body)?;
    Ok(parsed
        .as_any()
        .downcast_ref::<HostResourcesPolicy>()
        .unwrap()
        .clone())
}

fn derived() -> DerivedHostSetup {
    DerivedHostSetup {
        node_memory_bytes: (
            8 << 30,
            Derivation::Rule {
                field: "node_memory",
                measured: Some(16 << 30),
            },
        ),
        node_processes: (4096, Derivation::Flag),
        controller_reserve_bytes: (
            1 << 30,
            Derivation::OfNodeMemory {
                field: "controller_reserve",
                ceiling: 8 << 30,
            },
        ),
        controller_oom_score_adj: (
            -500,
            Derivation::Rule {
                field: "controller_oom_score_adj",
                measured: None,
            },
        ),
    }
}

#[test]
fn the_shipped_body_and_an_absent_member_record_nothing() {
    let shipped = parse(json!({"schema": 1, "recorded": null})).unwrap();
    assert_eq!(shipped.recorded, None);
    let absent = HostResourcesPolicySection
        .when_absent()
        .expect("the section states what its absence means");
    assert_eq!(
        absent.as_any().downcast_ref::<HostResourcesPolicy>(),
        Some(&shipped)
    );
}

#[test]
fn recorded_numbers_round_trip_with_where_each_came_from() {
    let policy = HostResourcesPolicy::recording(RecordedHostResources::from_derived(&derived()));
    let body = serde_json::to_value(&policy).unwrap();
    assert_eq!(
        body["recorded"]["node_memory_bytes"],
        json!({"value": 8u64 << 30, "derived_from": {"profile_rule": {"field": "node_memory", "measured": 16u64 << 30}}})
    );
    assert_eq!(
        body["recorded"]["node_processes"],
        json!({"value": 4096, "derived_from": "flag"})
    );
    assert_eq!(
        body["recorded"]["controller_reserve_bytes"]["derived_from"],
        json!({"profile_share_of_node_memory": {"field": "controller_reserve", "node_memory_bytes": 8u64 << 30}})
    );
    assert_eq!(
        body["recorded"]["controller_oom_score_adj"]["derived_from"],
        json!({"profile_rule": {"field": "controller_oom_score_adj"}})
    );
    assert_eq!(parse(body).unwrap(), policy);
    let resources = policy.recorded.unwrap().node_host_resources();
    assert_eq!(resources.maximum_memory_bytes, 8 << 30);
    assert_eq!(resources.maximum_processes, 4096);
    assert_eq!(resources.controller_reserve_bytes, 1 << 30);
    assert_eq!(resources.controller_oom_score_adj, -500);
}

#[test]
fn a_stale_unknown_or_unprovisionable_body_is_refused() {
    let good = serde_json::to_value(HostResourcesPolicy::recording(
        RecordedHostResources::from_derived(&derived()),
    ))
    .unwrap();
    let mut reserve_over_ceiling = good.clone();
    reserve_over_ceiling["recorded"]["controller_reserve_bytes"]["value"] = json!(16u64 << 30);
    let mut bad_field = good.clone();
    bad_field["recorded"]["node_processes"]["derived_from"] =
        json!({"profile_rule": {"field": "Node Processes"}});
    let mut extra = good.clone();
    extra["recorded"]["node_processes"]["unit"] = json!("tasks");
    for body in [
        json!({"schema": 2, "recorded": null}),
        json!({"recorded": null}),
        json!({"schema": 1, "recorded": null, "numbers": {}}),
        reserve_over_ceiling,
        bad_field,
        extra,
    ] {
        assert!(parse(body.clone()).is_err(), "{body}");
    }
}
