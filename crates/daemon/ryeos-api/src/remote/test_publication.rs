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

/// The stopped-node update run to its end on a set the test publisher signed
/// into the node's CAS, as the key at `request.operator_signing_key` runs it:
/// the key is judged once for `node.bundle.replace`, signs the selection and
/// the new completion, and the update applies, with the deployment selection
/// judged against that key. No remote is read: the set is named by
/// `coordinate`.
pub async fn update_stopped_under_test_publisher(
    app_root: &Path,
    request: ryeos_node::bundle_set_update::StoppedBundleSetUpdateRequest,
    publisher: &TestPublisher,
    binding: ReleasePolicyBinding,
    coordinate: ResolvedSetCoordinate,
) -> anyhow::Result<ryeos_node::bundle_set_update::StoppedBundleSetUpdateReport> {
    let key = ryeos_node::bundle_set_update::load_offline_update_signing_key(
        &request.operator_signing_key,
    )?;
    let judged = ryeos_node::apply_authority::judge_key(
        app_root,
        &key,
        ryeos_node::init::BUNDLE_SET_COMPLETION_OPERATION,
    )?;
    let authority = TestOwnProcessAuthority {
        judged,
        publisher,
        binding,
        coordinate,
    };
    ryeos_node::bundle_set_update::update_stopped_bundle_set(app_root, request, &authority).await
}

struct TestOwnProcessAuthority<'a> {
    judged: ryeos_node::apply_authority::JudgedKey<'a>,
    publisher: &'a TestPublisher,
    binding: ReleasePolicyBinding,
    coordinate: ResolvedSetCoordinate,
}

impl ryeos_node::bundle_set_update::StoppedBundleSetUpdateAuthority
    for TestOwnProcessAuthority<'_>
{
    async fn prepare(
        &self,
        app_root: &Path,
        request: &ryeos_node::bundle_set_update::StoppedBundleSetUpdateRequest,
    ) -> anyhow::Result<ryeos_node::bundle_set_update::PreparedStoppedBundleSetUpdate> {
        let (completion, substrate) = node_facts(app_root)?;
        // The judge the production policy takes from the judged key.
        let policy = TestPublisherPolicy::trusting(self.publisher).judging_deployments_as(
            ryeos_app::bundle_publication::consumer::DeploymentJudge::from_key(
                self.judged.key().public_key(),
            ),
            None,
        );
        let cas = Arc::new(ryeos_node::bundle_set_update::open_stopped_bundle_cas(
            app_root,
        )?);
        let active =
            ryeos_node::bundle_set_update::load_active_published_set(app_root, cas.as_ref())?;
        let high_water = active
            .as_ref()
            .map(|(value, _, _)| value.catalog_high_water.clone())
            .unwrap_or_default();
        let resolution = consumer::verify_exact_coordinate(
            &self.coordinate,
            &request.catalog_namespace,
            high_water.get(&request.catalog_namespace),
            request.allow_catalog_rollback,
            cas.as_ref(),
            &policy,
        )?;
        super::bundle_set_update::prepare_from_cas(
            &NodeFacts {
                completion: &completion,
                substrate: &substrate,
            },
            &Verification {
                policy: &policy,
                materialization: &AcceptingProof,
                evidence: &AcceptingProof,
                binding: self.binding.clone(),
            },
            app_root,
            &super::bundle_set_update::CasPrepareInput {
                catalog_namespace: &request.catalog_namespace,
                signing: super::bundle_set_update_start::Signing::OwnProcess {
                    judged: &self.judged,
                },
            },
            cas,
            active,
            resolution,
        )
    }

    fn admit_journal(
        &self,
        prepared: &ryeos_node::bundle_set_update::PreparedStoppedBundleSetUpdate,
        journal: &ryeos_app::bundle_set_transaction::BundleSetJournal,
    ) -> anyhow::Result<()> {
        super::bundle_set_update::admit_journal_matches(prepared, journal)
    }
}
