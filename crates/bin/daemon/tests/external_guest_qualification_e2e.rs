#![recursion_limit = "512"]
#![allow(dead_code, unused_imports)]
//! A synthetic guest runtime qualified through the daemon's public services
//! and selected by a signed placement binding.
//!
//! The verifier runtime tree, the guest owner tree and the authored sources
//! are fixture setup before the daemon starts; every identity the binding
//! carries afterwards comes from the daemon's answers to the public services.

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

use anyhow::Result;
use common::DaemonHarness;
#[cfg(all(unix, feature = "handoff-test-support"))]
use guest_runtime_flow::GuestFlow;

#[cfg(all(unix, feature = "handoff-test-support"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_published_guest_qualification_is_selected_by_the_signed_binding() -> Result<()> {
    let flow = GuestFlow::prepare()?;
    // The node account reads these trees in the real-isolation mode.
    flow.hand_over_staged()?;
    let (mut harness, fixture) = DaemonHarness::start_fast_standard_local_with(
        |state, _user, fixture| {
            common::fast_fixture::register_workflow_bundles(state, fixture)?;
            flow.author_before_start(state, fixture)
        },
        |command| {
            command.env(
                "RUST_LOG",
                "info,ryeos_executor=debug,ryeos_app::thread_lifecycle=debug,ryeos_engine=debug",
            );
        },
    )
    .await?;
    harness.retain_evidence_on_drop(true);
    let qualified = flow.qualify(&harness, &fixture).await?;
    eprintln!(
        "guest qualification {} product {}",
        qualified.attestation_hash,
        runtime_qualification::GUEST_RUNTIME_PRODUCT
    );
    Ok(())
}
