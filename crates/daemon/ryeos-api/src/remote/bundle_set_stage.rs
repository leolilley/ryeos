//! Submit-side work of `node.bundle-set.update`: fetch the named set from a
//! remote the node has pinned, verify it, and write the stage record the
//! start-time apply reads. Nothing is installed here and nothing about the set
//! is trusted later: the apply verifies it again from the node's own CAS.
//!
//! The remote is a name in the node's own pinned remotes; there is no URL
//! anywhere on this path. The node's own key is the client identity toward the
//! remote. Who may ask is decided before this runs, by the signing key's grant
//! for the operation's exact scope.

use std::{path::Path, sync::Arc};

use anyhow::{Context as _, bail};
use ryeos_app::bundle_publication::consumer;
use ryeos_node::bundle_set_update::{BundleSetUpdateSelection, bind_requested_coordinate};
use ryeos_node::bundle_set_update_stage::{self, BundleSetUpdateStage, STAGE_SCHEMA};
use ryeos_node::offline_operation::bundle_set_update_op::BundleSetUpdateArguments;
use ryeos_node_runtime::identity::NodeIdentity;

use ryeos_app::bundle_publication::ReleasePolicyBinding;

use super::bundle_set_update::{
    ActivePublishedSet, FetchRequest, NodeFacts, RemoteAuthority, Verification,
    admit_substrate_target, live_identities,
};

/// Fetch, verify and stage the set a request names; answer with the record
/// written. A failure queues nothing and leaves no record.
pub async fn stage_bundle_set_update(
    app_root: &Path,
    request_digest: &str,
    arguments: &BundleSetUpdateArguments,
    identity: Arc<NodeIdentity>,
) -> anyhow::Result<BundleSetUpdateStage> {
    arguments.validate()?;
    let completion = ryeos_node::verify_init_completion(app_root)?
        .context("node has no verified initialization completion")?;
    let authority = RemoteAuthority::build(
        app_root,
        &arguments.catalog_remote,
        &arguments.catalog_namespace,
        identity.clone(),
        completion,
    )?;
    let cas = Arc::new(ryeos_node::bundle_set_update::open_stopped_bundle_cas(
        app_root,
    )?);
    let active = ryeos_node::bundle_set_update::load_active_published_set(app_root, cas.as_ref())?;
    let old_catalog_high_water = active
        .as_ref()
        .map(|(value, _, _)| value.catalog_high_water.clone())
        .unwrap_or_default();
    let resolution = authority
        .fetch(
            &FetchRequest {
                catalog_namespace: &arguments.catalog_namespace,
                selection: &arguments.selection,
                allow_catalog_rollback: arguments.allow_catalog_rollback,
            },
            old_catalog_high_water.get(&arguments.catalog_namespace),
            &cas,
        )
        .await?;
    let proof = authority.policy.fetched_cas_release_proof(cas.clone())?;
    stage_from_resolution(
        app_root,
        request_digest,
        arguments,
        &identity,
        &NodeFacts {
            completion: &authority.completion,
            substrate: &authority.substrate,
        },
        &Verification {
            policy: &authority.policy,
            materialization: &proof,
            evidence: &proof,
            binding: ReleasePolicyBinding {
                catalog_namespace: arguments.catalog_namespace.clone(),
                bundle_publication_policy_section_digest: authority
                    .policy
                    .release_proof_policy()
                    .bundle_publication_policy_section_digest
                    .clone(),
                trust_epoch: authority.policy.release_proof_policy().trust_epoch,
            },
        },
        &cas,
        active,
        resolution,
    )
}

/// Everything after the fetch: judge the coordinate and the set with
/// `verification`, plan it against the live registrations, and write the stage
/// record signed by the node.
pub(super) fn stage_from_resolution(
    app_root: &Path,
    request_digest: &str,
    arguments: &BundleSetUpdateArguments,
    identity: &NodeIdentity,
    node: &NodeFacts<'_>,
    verification: &Verification<'_>,
    cas: &Arc<lillux::CasStore>,
    active: ActivePublishedSet,
    resolution: consumer::CatalogResolution,
) -> anyhow::Result<BundleSetUpdateStage> {
    let coordinate = resolution.coordinate;
    bind_requested_coordinate(&arguments.selection, &coordinate)?;
    if resolution.admission.rollback.is_some()
        && !(arguments.allow_catalog_rollback
            && matches!(arguments.selection, BundleSetUpdateSelection::Exact { .. }))
    {
        bail!(
            "the selected catalog publication is below this node's high-water and the request does not allow a rollback"
        );
    }
    let verified = consumer::verify_curated_set(
        &coordinate.set_attestation_hash,
        cas.as_ref(),
        verification.policy,
        verification.materialization,
        verification.evidence,
        &verification.binding,
    )?;
    admit_substrate_target(
        &verified.set().target,
        verified.set().substrate_protocol,
        node.substrate.protocol,
        env!("RYEOS_CONSUMER_TARGET"),
    )?;
    let live = live_identities(app_root)?;
    let installed = match active.as_ref() {
        Some((_, _, set)) => ryeos_node::bundle_set_update::installed_generation_map(Some(set)),
        None => live
            .keys()
            .map(|name| {
                let selected = verified
                    .set()
                    .entries
                    .iter()
                    .find(|entry| entry.bundle_name == *name);
                let generation = if name == "core" {
                    selected
                        .map(|entry| entry.generation_hash.clone())
                        .unwrap_or_else(|| "0".repeat(64))
                } else {
                    "0".repeat(64)
                };
                (name.clone(), generation)
            })
            .collect(),
    };
    let plan = consumer::plan_exact_set(&verified, &installed)?;
    if !plan.requires_stopped_node || plan.set_hash != coordinate.set_hash {
        bail!("the planned update does not bind the selected set");
    }
    let stage = BundleSetUpdateStage {
        schema: STAGE_SCHEMA.to_owned(),
        request_digest: request_digest.to_owned(),
        catalog_remote: arguments.catalog_remote.clone(),
        catalog_namespace: arguments.catalog_namespace.clone(),
        catalog_publication_attestation_hash: coordinate.catalog_publication_attestation_hash,
        catalog_publication_hash: coordinate.catalog_publication_hash,
        catalog_snapshot_hash: coordinate.catalog_snapshot_hash,
        set_attestation_hash: coordinate.set_attestation_hash,
        set_hash: coordinate.set_hash,
        catalog_publication_sequence: resolution.catalog_publication_sequence,
        expected_bundle_set: arguments.expected_bundle_set.clone(),
        allow_catalog_rollback: arguments.allow_catalog_rollback,
        staged_at: lillux::time::iso8601_now(),
    };
    bundle_set_update_stage::write(app_root, identity.signing_key(), &stage)?;
    Ok(stage)
}
