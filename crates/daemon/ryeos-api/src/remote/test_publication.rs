//! The update's stage and prepare steps, judged by a test publisher instead of
//! the node's pinned catalog policy, so a test can drive a real node through
//! them on a set it signed itself. Only `test-support` builds this; the
//! daemon's own prepare passes the node's policy and release proof.

use std::{path::Path, sync::Arc};

use anyhow::Context as _;
use ryeos_app::bundle_publication::{
    ReleasePolicyBinding,
    consumer::{self, NodeSignedSelections, ResolvedSetCoordinate},
    test_publication::{AcceptingProof, TestPublisher, TestPublisherPolicy},
};
use ryeos_app::bundle_set_transaction::StoppedBundleSetApplyRequest;
use ryeos_node::bundle_set_update_stage::BundleSetUpdateStage;
use ryeos_node::offline_operation::bundle_set_update_op::BundleSetUpdateArguments;
use ryeos_node::offline_operation::host::BundleSetUpdatePrepare;
use ryeos_node_runtime::identity::NodeIdentity;

use super::bundle_set_stage::stage_from_resolution;
use super::bundle_set_update::{NodeFacts, Verification};
use super::bundle_set_update_start::{ThisRequest, prepare_with};

fn node_facts(
    app_root: &Path,
) -> anyhow::Result<(
    ryeos_node::InitCompletionReport,
    ryeos_node::SubstrateIdentity,
)> {
    let completion = ryeos_node::verify_init_completion(app_root)?
        .context("node has no verified initialization completion")?;
    let substrate = ryeos_node::load_verified_substrate_identity(app_root)?;
    Ok((completion, substrate))
}

fn operator_key(app_root: &Path, fingerprint: &str) -> anyhow::Result<lillux::crypto::PublicKey> {
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)?;
    Ok(trust
        .get(fingerprint)
        .context("the init-completion operator is not pinned")?
        .verifying_key
        .clone())
}

/// Verify the exact coordinate of a set the test publisher signed into the
/// node's stopped-bundle CAS, and write the stage record for `request_digest`.
pub fn stage_under_test_publisher(
    app_root: &Path,
    request_digest: &str,
    arguments: &BundleSetUpdateArguments,
    identity: &NodeIdentity,
    publisher: &TestPublisher,
    binding: ReleasePolicyBinding,
    coordinate: ResolvedSetCoordinate,
) -> anyhow::Result<BundleSetUpdateStage> {
    arguments.validate()?;
    let (completion, substrate) = node_facts(app_root)?;
    let cas = Arc::new(ryeos_node::bundle_set_update::open_stopped_bundle_cas(
        app_root,
    )?);
    let active = ryeos_node::bundle_set_update::load_active_published_set(app_root, cas.as_ref())?;
    let high_water = active
        .as_ref()
        .map(|(value, _, _)| value.catalog_high_water.clone())
        .unwrap_or_default();
    let policy = TestPublisherPolicy::trusting(publisher);
    let resolution = consumer::verify_exact_coordinate(
        &coordinate,
        &arguments.catalog_namespace,
        high_water.get(&arguments.catalog_namespace),
        arguments.allow_catalog_rollback,
        cas.as_ref(),
        &policy,
    )?;
    stage_from_resolution(
        app_root,
        request_digest,
        arguments,
        identity,
        &NodeFacts {
            completion: &completion,
            substrate: &substrate,
        },
        &Verification {
            policy: &policy,
            materialization: &AcceptingProof,
            evidence: &AcceptingProof,
            binding,
        },
        &cas,
        active,
        resolution,
    )
}

/// Prepare the staged update as the node's prepare does, judged by the test
/// publisher and the accepting proof. Deployment selections are judged by the
/// operator the init completion names and, for a node-signed one, the applied
/// request being prepared.
pub fn prepare_under_test_publisher(
    request: BundleSetUpdatePrepare<'_>,
    publisher: &TestPublisher,
    binding: ReleasePolicyBinding,
) -> anyhow::Result<StoppedBundleSetApplyRequest> {
    let app_root = request.app_root;
    let (completion, substrate) = node_facts(app_root)?;
    let policy = TestPublisherPolicy::trusting(publisher).judging_deployments(
        completion.operator_fingerprint.clone(),
        operator_key(app_root, &completion.operator_fingerprint)?,
        Some(NodeSignedSelections {
            fingerprint: request.node.fingerprint().to_owned(),
            key: request.node.signing_key().public_key(),
            lookup: Arc::new(ThisRequest {
                request_digest: request.request_digest.to_owned(),
                signer_fingerprint: request.request.body.signer_fingerprint.clone(),
            }),
        }),
    );
    let cas = Arc::new(ryeos_node::bundle_set_update::open_stopped_bundle_cas(
        app_root,
    )?);
    prepare_with(
        request,
        &NodeFacts {
            completion: &completion,
            substrate: &substrate,
        },
        &Verification {
            policy: &policy,
            materialization: &AcceptingProof,
            evidence: &AcceptingProof,
            binding,
        },
        cas,
    )
}
