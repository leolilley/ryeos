//! `node.bundle-set.update`: apply a staged catalog set at the next start.
//!
//! Submit fetched and verified the set and staged it (the closure in the CAS
//! and one node-signed staged record). This handler never touches the network.
//! At start-up it re-verifies everything before any copy, in this order:
//! the rollback rule for the signer, the staged record (node signature, name,
//! and the digest the signed request names), the coordinate against the
//! request, the catalog high-water as of now and the CAS digests, the prepared
//! update with the node key signing under this request, the resulting bundle
//! set against `expected_bundle_set`, then the same transaction the stopped
//! verb runs. A refusal keeps the staged record and its objects.

use std::sync::Arc;

use anyhow::{Context, Result};
use ryeos_app::bundle_publication::consumer;
use ryeos_app::bundle_set_transaction::BundleSetActionKind;
use serde_json::{Value, json};

use super::bundle_apply::bundle_set_after_plan;
use super::bundle_set_stage::{StageRefusal, read_verified_stage, release_stage};
use super::bundle_set_update::{
    BundleSetUpdateArguments, CatalogRollback, EvidenceRefusal, ROLLBACK_NOT_DELEGABLE,
    SignerClass, receipt_result_for_hash,
};
use super::store::Store;
use super::table::HandlerContext;
use crate::bundle_set_update::{
    DeploymentSigner, NodeUnderRequest, PrepareFromCas, admit_prepared_journal,
    load_active_published_set, load_current_consumer_publication_policy, open_stopped_bundle_cas,
    prepare_from_cas,
};

/// The unstaged code, for a staged object that is gone from the CAS.
const UNSTAGED_CODE: &str = super::bundle_set_stage::UNSTAGED;

/// This host cannot apply a staged update (no consumer target).
const UNAVAILABLE: &str = "bundle_set_update_unavailable";
/// The staged record names another coordinate or remote than the request.
const STAGE_MISMATCH: &str = "bundle_set_update_stage_mismatch";
/// The catalog or set no longer verifies, or the high-water moved.
const VERIFICATION_REFUSED: &str = "bundle_set_update_verification_refused";
/// The prepared set is not the one the signed request expects.
const EXPECTED_SET_MISMATCH: &str = "bundle_set_update_expected_set_mismatch";

#[derive(Debug)]
struct UpdateRefusal {
    code: &'static str,
    detail: String,
}

impl std::fmt::Display for UpdateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for UpdateRefusal {}

fn refuse<T>(code: &'static str, detail: impl Into<String>) -> Result<T> {
    Err(UpdateRefusal {
        code,
        detail: detail.into(),
    }
    .into())
}

/// The code and detail of a typed refusal anywhere in `error`.
fn refusal_of(error: &anyhow::Error) -> Option<(&'static str, String)> {
    if let Some(refusal) = error.downcast_ref::<UpdateRefusal>() {
        return Some((refusal.code, refusal.detail.clone()));
    }
    if let Some(refusal) = error.downcast_ref::<StageRefusal>() {
        return Some((refusal.code, refusal.detail.clone()));
    }
    error
        .downcast_ref::<EvidenceRefusal>()
        .map(|refusal| (refusal.code, refusal.detail.clone()))
}

pub(super) fn bundle_set_update(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: BundleSetUpdateArguments = ctx.arguments()?;
    arguments.validate()?;
    match apply(ctx, &arguments) {
        Ok(result) => Ok(result),
        Err(error) => match refusal_of(&error) {
            Some((code, detail)) => Ok(json!({
                "outcome": "refused",
                "code": code,
                "detail": detail,
                "catalog_namespace": arguments.catalog_namespace,
                "set_hash": arguments.coordinate.set_hash,
                "note": "nothing was installed; the staged record and its objects are kept",
            })),
            None => Err(error),
        },
    }
}

fn apply(ctx: &HandlerContext<'_>, arguments: &BundleSetUpdateArguments) -> Result<Value> {
    let app_root = ctx.app_root;
    let operator = ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(app_root)?;
    let class = SignerClass::of(ctx.signed, operator.fingerprint())?;
    if arguments.catalog_rollback == CatalogRollback::Allowed && class != SignerClass::Operator {
        return Err(EvidenceRefusal {
            code: ROLLBACK_NOT_DELEGABLE,
            detail: "only the local operator may allow a catalog rollback".to_owned(),
        }
        .into());
    }
    let Some(consumer_target) = ctx.host.consumer_target() else {
        return refuse(
            UNAVAILABLE,
            "this host cannot apply a staged bundle-set update",
        );
    };

    let store = Store::for_app_root(app_root);
    let node_key = ctx.node.signing_key().verifying_key();
    let staged = read_verified_stage(&store, ctx.request_digest, &node_key)?;
    if staged.body.coordinate != arguments.coordinate
        || staged.body.catalog_remote != arguments.catalog_remote
        || staged.body.catalog_namespace != arguments.catalog_namespace
    {
        return refuse(
            STAGE_MISMATCH,
            "the staged record names another remote or coordinate than the request",
        );
    }

    // Every object and blob the record roots must still be in the CAS: a
    // collected or damaged closure is a refusal that keeps the record, never a
    // fault that stops the batch and is retried at every start.
    let cas = open_stopped_bundle_cas(app_root)?;
    for (kind, hash, present) in staged
        .body
        .object_hashes
        .iter()
        .map(|hash| ("object", hash, cas.has_object(hash)))
        .chain(
            staged
                .body
                .blob_hashes
                .iter()
                .map(|hash| ("blob", hash, cas.has_blob(hash))),
        )
    {
        if !present? {
            return Err(StageRefusal {
                code: UNSTAGED_CODE,
                detail: format!("staged {kind} {hash} is no longer in the CAS"),
            }
            .into());
        }
    }
    let cas = Arc::new(cas);

    let completion = crate::verify_init_completion(app_root)?
        .context("node has no verified initialization completion")?;
    let substrate = crate::load_verified_substrate_identity(app_root)?;
    let policy = load_current_consumer_publication_policy(app_root, &arguments.catalog_namespace)?;
    let active = load_active_published_set(app_root, cas.as_ref())?;
    let old_high_water = active
        .as_ref()
        .map(|(value, _, _)| value.catalog_high_water.clone())
        .unwrap_or_default();
    let coordinate = consumer::ResolvedSetCoordinate {
        catalog_publication_attestation_hash: arguments
            .coordinate
            .catalog_publication_attestation_hash
            .clone(),
        catalog_publication_hash: arguments.coordinate.catalog_publication_hash.clone(),
        catalog_snapshot_hash: arguments.coordinate.catalog_snapshot_hash.clone(),
        set_attestation_hash: arguments.coordinate.set_attestation_hash.clone(),
        set_hash: arguments.coordinate.set_hash.clone(),
    };
    // The high-water as of now, and every digest, from the CAS: no network.
    let resolution = match consumer::verify_exact_coordinate(
        &coordinate,
        &arguments.catalog_namespace,
        old_high_water.get(&arguments.catalog_namespace),
        arguments.catalog_rollback == CatalogRollback::Allowed,
        cas.as_ref(),
        &policy,
    ) {
        Ok(resolution) => resolution,
        Err(error) => return refuse(VERIFICATION_REFUSED, format!("{error:#}")),
    };

    let operator_fingerprint = operator.fingerprint().to_owned();
    let prepared = prepare_from_cas(PrepareFromCas {
        app_root,
        catalog_namespace: &arguments.catalog_namespace,
        signer: DeploymentSigner::NodeUnderRequest(NodeUnderRequest::new(
            ctx.node,
            &operator_fingerprint,
            ctx.signed,
        )),
        policy: &policy,
        completion: &completion,
        substrate: &substrate,
        consumer_target,
        cas,
        resolution,
    })?;

    // The set this apply would leave, compared before any copy.
    let installed = crate::installed_bundle_names(app_root)?;
    let changed: Vec<(&str, &str)> = prepared
        .apply
        .actions
        .iter()
        .filter(|action| {
            matches!(
                action.kind,
                BundleSetActionKind::Add | BundleSetActionKind::Replace
            )
        })
        .filter_map(|action| {
            action
                .new_tree_digest
                .as_deref()
                .map(|digest| (action.bundle_name.as_str(), digest))
        })
        .collect();
    let leaves = bundle_set_after_plan(&installed, &changed)?;
    if leaves != arguments.expected_bundle_set {
        return refuse(
            EXPECTED_SET_MISMATCH,
            format!(
                "the prepared set is {leaves}, the request expects {}",
                arguments.expected_bundle_set
            ),
        );
    }

    let selection_hash = prepared.apply.selection_hash.clone();
    let installed_set_digest = prepared.installed_set_digest.clone();
    let rolled_back = prepared.apply.catalog_rollback.is_some();
    crate::bundle_set_apply::apply_stopped_bundle_set_locked(
        app_root,
        ctx.state_lock,
        prepared.apply.clone(),
        |journal| admit_prepared_journal(&prepared, journal),
    )?;
    release_stage(&store, ctx.request_digest)?;

    let mut result = receipt_result_for_hash(&selection_hash, &class, arguments.catalog_rollback);
    result["outcome"] = json!("applied");
    result["installed_set_digest"] = json!(installed_set_digest);
    result["rolled_back"] = json!(rolled_back);
    Ok(result)
}
