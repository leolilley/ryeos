#![recursion_limit = "512"]
#![allow(dead_code, unused_imports)]
//! A tool bound through a product slot, on a product the node captured and
//! qualified through its public services.
//!
//! The fixture is the guest-runtime flow with a second relationship that
//! names the product-slot tool as consumer; nothing about the captured
//! product, its witness or its qualification is written by hand.

use ryeosd::test_support as common;

mod host_backed_qualification;

#[cfg(all(unix, feature = "handoff-test-support"))]
#[path = "../../../../tests/e2e/external-execution/support/guest_runtime_flow.rs"]
mod guest_runtime_flow;
#[path = "../../../../tests/e2e/external-execution/support/guest_runtime_producer.rs"]
mod guest_runtime_producer;
#[path = "../../../../tests/e2e/external-execution/support/public_qualification.rs"]
mod public_qualification;

#[path = "../../../../tests/e2e/external-execution/support/candidate_authoring.rs"]
mod candidate_authoring;
#[path = "../../../../tests/e2e/external-execution/support/candidate_requirement.rs"]
mod candidate_requirement;
#[path = "../../../../tests/e2e/external-execution/support/qualification_fixture_node.rs"]
mod qualification_fixture_node;
#[path = "../../../../tests/e2e/external-execution/support/qualification_node.rs"]
mod qualification_node;
#[path = "../../../../tests/e2e/external-execution/support/runtime_qualification.rs"]
mod runtime_qualification;

#[allow(
    dead_code,
    reason = "shared by test binaries; not every binary uses every helper"
)]
#[path = "common/project_push.rs"]
mod project_push;
#[path = "external_product_slot_e2e/revisions.rs"]
mod revisions;

use anyhow::{Result, ensure};
use common::DaemonHarness;
#[cfg(all(unix, feature = "handoff-test-support"))]
use guest_runtime_flow::GuestFlow;
use serde_json::json;

/// A node that has captured and qualified the guest product for the
/// product-slot tool. Fails loudly when a prerequisite is missing.
#[cfg(all(unix, feature = "handoff-test-support"))]
async fn qualified_node() -> Result<(
    DaemonHarness,
    common::fast_fixture::FastFixture,
    GuestFlow,
    guest_runtime_flow::QualifiedGuest,
    String,
)> {
    let flow = GuestFlow::prepare()?.with_slot_consumer();
    flow.hand_over_staged()?;
    let (mut harness, fixture) = DaemonHarness::start_fast_standard_local_with(
        |state, _user, fixture| {
            common::fast_fixture::register_workflow_bundles(state, fixture)?;
            flow.author_before_start(state, fixture)
        },
        |_| {},
    )
    .await?;
    harness.retain_evidence_on_drop(true);
    let qualified = flow.qualify(&harness, &fixture).await?;
    let (slot_attestation, slot_evidence) = flow
        .qualify_for_slot_tool(
            &harness,
            &qualified,
            runtime_qualification::GUEST_RUNTIME_SLOT_RELATIONSHIP,
        )
        .await?;
    ensure!(
        slot_evidence.product_witness_hash == qualified.witness_hash,
        "the slot qualification names a different product witness than the capture"
    );
    Ok((harness, fixture, flow, qualified, slot_attestation))
}

/// `external-content/bind-selected` writes the binding of the product-slot
/// tool's own tree with the qualified guest product selected for its slot.
#[cfg(all(unix, feature = "handoff-test-support"))]
#[tokio::test(flavor = "multi_thread")]
async fn bind_selected_binds_the_qualified_product_to_the_slot_tool() -> Result<()> {
    let (harness, _fixture, _flow, qualified, slot_attestation) = qualified_node().await?;
    let staged = public_qualification::import_tree(
        &harness,
        "guest-inputs",
        "verifier",
        "content",
        64 * 1024 * 1024,
    )
    .await?;
    let bound = public_qualification::production_service(
        &harness,
        "service:external-content/bind-selected",
        json!({
            "staging_id": staged["staging_id"],
            "request_digest": staged["request_digest"],
            "manifest_hash": staged["manifest_hash"],
            "consumer_ref": runtime_qualification::GUEST_RUNTIME_SLOT_CONSUMER,
            "consumer_kind": "installed_bundle",
            "product_selections": [{
                "declaration_id": runtime_qualification::GUEST_RUNTIME_SLOT_ID,
                "witness_hash": qualified.witness_hash,
                "witness_source": { "kind": "local_capture" },
                "qualification_hash": slot_attestation,
                "remote_testimony": null,
            }],
            "product_owner_principal": qualified.owner_principal,
        }),
    )
    .await?;
    eprintln!("bind-selected answered {bound}");
    ensure!(
        bound["consumer_ref"] == runtime_qualification::GUEST_RUNTIME_SLOT_CONSUMER,
        "the binding names a different consumer: {bound}"
    );
    Ok(())
}
