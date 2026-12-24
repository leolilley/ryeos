//! Host setup records its numbers as a policy-apply request the one check
//! judges, and provisions nothing when the request is refused.

use std::cell::Cell;

use ryeos_node_runtime::node_policy::host_setup_rules::{Derivation, DerivedHostSetup};
use ryeos_node_runtime::node_policy::sections::host_resources::{
    RecordedHostResources, SECTION_NAME,
};
use serde_json::{Value, json};

use super::host_resources::{HostResourcesRefusal, record_host_resources_then};
use super::policy_tests::initialized;

fn recorded() -> RecordedHostResources {
    RecordedHostResources::from_derived(&DerivedHostSetup {
        node_memory_bytes: (
            8 << 30,
            Derivation::Rule {
                field: "node_memory",
                measured: Some(16 << 30),
            },
        ),
        node_processes: (2048, Derivation::Flag),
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
    })
}

#[test]
fn a_fresh_node_records_nothing() {
    let node = initialized();
    assert_eq!(
        node.body(SECTION_NAME),
        json!({"schema": 1, "recorded": null})
    );
}

#[test]
fn the_operators_numbers_are_queued_before_provisioning_and_taken_at_start() {
    let node = initialized();
    let before = node.policy_changes();
    let provisioned = Cell::new(false);
    let (queued, ()) = record_host_resources_then(&node.root, &recorded(), &node.operator, |_| {
        provisioned.set(true);
        Ok(())
    })
    .unwrap();
    assert!(provisioned.get());
    assert_eq!(queued.section, SECTION_NAME);
    node.start().unwrap();
    assert_eq!(node.policy_changes(), before + 1);
    let body: Value = node.body(SECTION_NAME);
    assert_eq!(
        body["recorded"]["node_processes"],
        json!({"value": 2048, "derived_from": "flag"})
    );
    assert_eq!(
        body["recorded"]["node_memory_bytes"]["derived_from"],
        json!({"profile_rule": {"field": "node_memory", "measured": 16u64 << 30}})
    );
}

#[test]
fn a_key_without_the_scope_is_refused_at_accept_and_nothing_is_provisioned() {
    let node = initialized();
    let before = node.policy_changes();
    let other = node.local_holder("ryeos.offline.node.allow-restart");
    let before = before.max(node.policy_changes());
    let provisioned = Cell::new(false);
    let refused = record_host_resources_then(&node.root, &recorded(), &other, |_| {
        provisioned.set(true);
        Ok(())
    })
    .unwrap_err();
    assert!(
        format!("{refused:#}").contains("the node refused the request"),
        "{refused:#}"
    );
    assert!(!provisioned.get(), "a refused record provisions nothing");
    node.start().unwrap();
    assert_eq!(
        node.policy_changes(),
        before,
        "the refused request wrote nothing"
    );
    assert_eq!(
        node.body(SECTION_NAME),
        json!({"schema": 1, "recorded": null})
    );
}

#[test]
fn a_node_initialised_before_the_member_is_refused_typed_and_nothing_is_provisioned() {
    let node = initialized();
    let member = node
        .root
        .join(super::policy::NODE_POLICIES_DIR)
        .join(format!("{SECTION_NAME}.yaml"));
    std::fs::remove_file(&member).unwrap();
    let provisioned = Cell::new(false);
    let refused = record_host_resources_then(&node.root, &recorded(), &node.operator, |_| {
        provisioned.set(true);
        Ok(())
    })
    .unwrap_err();
    let refusal = refused
        .downcast_ref::<HostResourcesRefusal>()
        .unwrap_or_else(|| panic!("{refused:#}"));
    assert_eq!(refusal.code(), "host_resources_member_missing");
    assert!(
        format!("{refusal}").contains("ryeos node reset policy-generation"),
        "{refusal}"
    );
    assert!(!provisioned.get(), "nothing is provisioned");
    assert!(!member.exists(), "nothing is written");
}

#[test]
fn a_failed_provision_after_the_record_says_what_was_recorded() {
    let node = initialized();
    let refused = record_host_resources_then(&node.root, &recorded(), &node.operator, |_| {
        Err::<(), _>(anyhow::anyhow!("the administrator step failed"))
    })
    .unwrap_err();
    let refusal = refused
        .downcast_ref::<HostResourcesRefusal>()
        .unwrap_or_else(|| panic!("{refused:#}"));
    let HostResourcesRefusal::ProvisionFailed {
        request_digest,
        cause,
    } = refusal
    else {
        panic!("{refusal}");
    };
    assert_eq!(refusal.code(), "host_resources_provision_failed");
    assert!(cause.contains("the administrator step failed"), "{cause}");
    let text = format!("{refusal}");
    assert!(text.contains(request_digest.as_str()), "{text}");
    // The record stands: the node takes it at its next start.
    node.start().unwrap();
    assert_eq!(
        node.body(SECTION_NAME)["recorded"]["node_processes"],
        json!({"value": 2048, "derived_from": "flag"})
    );
}
