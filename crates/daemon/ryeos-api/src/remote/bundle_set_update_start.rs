//! The daemon's half of `node.bundle-set.update`: build the exact transaction
//! input for a staged set a person asked for with a signed request.
//!
//! Nothing is fetched. The stage's coordinate is verified again from the
//! node's own object store, the selection and the successor completion are
//! signed by the node under the person's request, and the one comparison of
//! the built set against the request's expected set happens here, before any
//! receipt exists.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use ryeos_app::{
    bundle_publication::consumer,
    bundle_set_transaction::{PreparedBundleSetAction, StoppedBundleSetApplyRequest},
};
use ryeos_node::bundle_set_update::{OfflineDeploymentSelection, OfflineDeploymentSelectionInput};
use ryeos_node::init::update_proof::GrantPosition;
use ryeos_node::offline_operation::bundle_set_update_op::BUNDLE_SET_UPDATE_SET_MISMATCH;
use ryeos_node::offline_operation::contract::SignedRequest;
use ryeos_node::offline_operation::host::BundleSetUpdatePrepare;
use ryeos_node::offline_operation::table::HandlerRefusal;

use super::bundle_set_update::{
    CasPrepareInput, NodeFacts, RemoteAuthority, Verification, prepare_from_cas,
};

/// Who signs the selection and the successor completion of an update.
pub(super) enum Signing<'a> {
    /// The stopped-node command, run by a key's holder in their own process
    /// on the node's machine. Its request carries no signed set, so there is
    /// nothing to compare; the set it applied is printed.
    /// Its key's grant was judged for `node.bundle.replace` once, before the
    /// update fetched or signed anything; the selection and the successor
    /// completion are both signed by this one judged key.
    OwnProcess {
        judged: &'a ryeos_node::apply_authority::JudgedKey<'a>,
    },
    /// A request the person signed: the node signs under it.
    UnderRequest(UnderRequest<'a>),
}

pub(super) struct UnderRequest<'a> {
    pub node: &'a ryeos_node_runtime::identity::NodeIdentity,
    pub request: &'a SignedRequest,
    pub request_digest: &'a str,
    pub signer_fingerprint: &'a str,
    pub signer_public_key: &'a str,
    pub grant_position: GrantPosition,
    pub expected_bundle_set: &'a str,
}

impl Signing<'_> {
    pub(super) fn sign_selection(
        &self,
        coordinate: &consumer::ResolvedSetCoordinate,
        input: OfflineDeploymentSelectionInput,
    ) -> Result<OfflineDeploymentSelection> {
        match self {
            Self::OwnProcess { judged } => {
                ryeos_node::bundle_set_update::prepare_offline_deployment_selection(
                    judged, coordinate, input,
                )
            }
            Self::UnderRequest(under) => {
                ryeos_node::bundle_set_update::prepare_request_signed_deployment_selection(
                    under.node,
                    under.request_digest,
                    under.signer_fingerprint,
                    coordinate,
                    input,
                )
            }
        }
    }

    /// The built set is the one the person signed. This is the only place the
    /// comparison is made; a mismatch is a typed refusal before any receipt.
    pub(super) fn check_set(&self, built: &str, made_of: &str) -> Result<()> {
        let signed = match self {
            Self::OwnProcess { .. } => None,
            Self::UnderRequest(under) => Some(under.expected_bundle_set),
        };
        check_signed_set(signed, built, made_of)
    }

    pub(super) fn successor_completion(
        &self,
        app_root: &Path,
        completion: &ryeos_node::InitCompletionReport,
        actions: &[PreparedBundleSetAction],
        active_selection_digest: String,
    ) -> Result<ryeos_node::ProspectiveInitCompletion> {
        match self {
            Self::OwnProcess { judged } => ryeos_node::prepare_bundle_set_init_completion(
                app_root,
                judged,
                completion.node_fingerprint.clone(),
                completion.vault_fingerprint.clone(),
                completion.policy_generation_digest.clone(),
                actions,
                active_selection_digest,
            ),
            Self::UnderRequest(under) => {
                ryeos_node::init::update_completion::prepare_bundle_set_update_completion(
                    app_root,
                    ryeos_node::init::update_completion::UpdateSuccessorInput {
                        node: under.node.signing_key(),
                        request: under.request,
                        signer_public_key: under.signer_public_key.to_owned(),
                        grant_position: under.grant_position.clone(),
                        expected_bundle_set: under.expected_bundle_set.to_owned(),
                        actions,
                        active_selection_digest,
                    },
                )
            }
        }
    }
}

/// The set a request signed, compared with the one the staged set builds. A
/// stopped-node command's request signs no set (`None`), so nothing is
/// compared and the set it applied is printed.
pub(super) fn check_signed_set(signed: Option<&str>, built: &str, made_of: &str) -> Result<()> {
    match signed {
        None => Ok(()),
        Some(signed) if signed == built => Ok(()),
        Some(signed) => Err(HandlerRefusal::error(
            BUNDLE_SET_UPDATE_SET_MISMATCH,
            format!(
                "the staged set builds installed set {built} from {made_of}, not the {signed} the request signed"
            ),
        )),
    }
}

/// The one request whose update is being prepared right now: it stands as an
/// applied update for exactly this digest and signer, and for nothing else.
pub(super) struct ThisRequest {
    pub(super) request_digest: String,
    pub(super) signer_fingerprint: String,
}

impl consumer::AppliedUpdateLookup for ThisRequest {
    fn proves(&self, request_digest: &str, signer_fingerprint: &str) -> Result<()> {
        anyhow::ensure!(
            request_digest == self.request_digest && signer_fingerprint == self.signer_fingerprint,
            "this update is being prepared for another request"
        );
        Ok(())
    }
}

/// Build the transaction input for a staged update, or refuse with a
/// `HandlerRefusal`.
pub fn prepare_bundle_set_update(
    request: BundleSetUpdatePrepare<'_>,
) -> Result<StoppedBundleSetApplyRequest> {
    let app_root = request.app_root;
    let arguments = request.arguments;
    let completion = ryeos_node::verify_init_completion(app_root)?
        .context("node has no verified initialization completion")?;
    let config =
        ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
            app_root: Some(app_root.to_owned()),
            ..Default::default()
        })?;
    let identity = Arc::new(ryeos_node_runtime::identity::NodeIdentity::load(
        &config.node_signing_key_path,
    )?);
    let authority = RemoteAuthority::build(
        app_root,
        &arguments.catalog_remote,
        &arguments.catalog_namespace,
        identity,
        completion,
    )?;
    let policy = authority
        .policy
        .with_node_signed_selections(consumer::NodeSignedSelections {
            fingerprint: request.node.fingerprint().to_owned(),
            key: request.node.signing_key().public_key(),
            lookup: Arc::new(ThisRequest {
                request_digest: request.request_digest.to_owned(),
                signer_fingerprint: request.request.body.signer_fingerprint.clone(),
            }),
        });
    let cas = Arc::new(ryeos_node::bundle_set_update::open_stopped_bundle_cas(
        app_root,
    )?);
    // Each release input's ownership is resolved from the fetched CAS by the
    // hash the input commits to; no bundle-release install is needed.
    let proof = policy.fetched_cas_release_proof(cas.clone())?;
    prepare_with(
        request,
        &NodeFacts {
            completion: &authority.completion,
            substrate: &authority.substrate,
        },
        &Verification {
            policy: &policy,
            materialization: &proof,
            evidence: &proof,
            binding: ryeos_app::bundle_publication::ReleasePolicyBinding {
                catalog_namespace: arguments.catalog_namespace.clone(),
                bundle_publication_policy_section_digest: policy
                    .release_proof_policy()
                    .bundle_publication_policy_section_digest
                    .clone(),
                trust_epoch: policy.release_proof_policy().trust_epoch,
            },
        },
        cas,
    )
}

/// Prepare the update a stage record names, judged by `verification`: the
/// exact catalog coordinate is checked against the active selection's
/// high-water, the set is verified and planned, and the sources and the signed
/// successor completion are built.
pub(super) fn prepare_with(
    request: BundleSetUpdatePrepare<'_>,
    node: &NodeFacts<'_>,
    verification: &Verification<'_>,
    cas: Arc<lillux::CasStore>,
) -> Result<StoppedBundleSetApplyRequest> {
    let app_root = request.app_root;
    let stage = request.stage;
    let arguments = request.arguments;
    let active = ryeos_node::bundle_set_update::load_active_published_set(app_root, cas.as_ref())?;
    let high_water = active
        .as_ref()
        .map(|(value, _, _)| value.catalog_high_water.clone())
        .unwrap_or_default();
    let coordinate = consumer::ResolvedSetCoordinate {
        catalog_publication_attestation_hash: stage.catalog_publication_attestation_hash.clone(),
        catalog_publication_hash: stage.catalog_publication_hash.clone(),
        catalog_snapshot_hash: stage.catalog_snapshot_hash.clone(),
        set_attestation_hash: stage.set_attestation_hash.clone(),
        set_hash: stage.set_hash.clone(),
    };
    let resolution = consumer::verify_exact_coordinate(
        &coordinate,
        &arguments.catalog_namespace,
        high_water.get(&arguments.catalog_namespace),
        stage.allow_catalog_rollback,
        cas.as_ref(),
        verification.policy,
    )?;
    let prepared = prepare_from_cas(
        node,
        verification,
        app_root,
        &CasPrepareInput {
            catalog_namespace: &arguments.catalog_namespace,
            signing: Signing::UnderRequest(UnderRequest {
                node: request.node,
                request: request.request,
                request_digest: request.request_digest,
                signer_fingerprint: &request.request.body.signer_fingerprint,
                signer_public_key: request.signer_public_key,
                grant_position: request.grant_position,
                expected_bundle_set: &arguments.expected_bundle_set,
            }),
        },
        cas,
        active,
        resolution,
    )?;
    Ok(prepared.apply)
}

#[cfg(test)]
#[path = "bundle_set_update_start_tests.rs"]
mod tests;
