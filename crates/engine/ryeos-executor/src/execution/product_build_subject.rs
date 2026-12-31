//! The identity a managed product build is recorded and looked up under.
//!
//! A build's subject names what it consumed: the producer's source content,
//! its parameters and partition, and the launch authority it ran under. A
//! pinned launch is given a fresh snapshot generation each time, and a
//! generation's own hash covers its creation time and parents, so the subject
//! reads each generation as the project tree and effective policy it stands
//! for. An unchanged project is then the same subject on every launch, while a
//! changed file or policy is a new one.

use anyhow::{Context, Result};
use serde_json::{Value, json};

use ryeos_state::external_content::products::ProductProducerAdmission;
use ryeos_state::objects::product_build_reuse_authority::{
    reuse_project_authority, snapshot_content_identity,
};

/// A snapshot generation a build's subject names could not be read. The build
/// then runs again; nothing else is hashed in the generation's place.
#[derive(Debug)]
pub(crate) struct ProductBuildSnapshotUnreadable {
    pub(crate) snapshot_hash: String,
    pub(crate) reason: String,
}

impl std::fmt::Display for ProductBuildSnapshotUnreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "product_build_snapshot_unreadable: snapshot {} cannot be read ({})",
            self.snapshot_hash, self.reason
        )
    }
}

impl std::error::Error for ProductBuildSnapshotUnreadable {}

/// The content one snapshot generation stands for.
pub(crate) fn snapshot_content(cas: &lillux::CasStore, snapshot_hash: &str) -> Result<Value> {
    let unreadable = |reason: String| {
        anyhow::Error::new(ProductBuildSnapshotUnreadable {
            snapshot_hash: snapshot_hash.to_string(),
            reason,
        })
    };
    let snapshot =
        ryeos_state::project_materialization::load_project_snapshot_bounded(cas, snapshot_hash)
            .map_err(|error| unreadable(format!("{error:#}")))?
            .ok_or_else(|| unreadable("it is not in the content store".to_string()))?;
    Ok(snapshot_content_identity(
        &snapshot.project_tree_hash,
        &snapshot.effective_policy_hash,
    ))
}

/// The subject digest of an accepted build over its admitted capsule.
pub(crate) fn product_build_subject_from_capsule(
    cas: &lillux::CasStore,
    capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
    partition_identity: &str,
    producer: &ProductProducerAdmission,
) -> Result<String> {
    let content = |hash: &str| snapshot_content(cas, hash);
    let project_authority = reuse_project_authority(&capsule.project_authority, &content)?;
    let replay_authority = capsule
        .launch_authority()
        .product_build_replay_digest(&project_authority)?;
    let producer_content = content(&producer.producer_project_snapshot_hash)?;
    product_build_subject_digest(
        producer,
        &producer_content,
        partition_identity,
        &replay_authority,
    )
}

pub(crate) fn product_build_subject_digest(
    producer: &ProductProducerAdmission,
    producer_content: &Value,
    partition_identity: &str,
    replay_authority_digest: &str,
) -> Result<String> {
    producer.validate()?;
    ryeos_effect_contract::require_hex64("producer partition identity", partition_identity)?;
    ryeos_effect_contract::require_hex64("producer replay authority", replay_authority_digest)?;
    ryeos_state::objects::canonical_value_digest(&json!({
        "schema": "ryeos.product_build_dispatch_subject.v3",
        "replay_authority_digest": replay_authority_digest,
        "producer_project_content": producer_content,
        "producer_effective_definition_digest": producer.effective_definition_digest,
        "producer_parameters_digest": producer.admitted_parameters_digest,
        "producer_partition_identity": partition_identity,
    }))
    .context("product build subject digest")
}

#[cfg(test)]
#[path = "product_build_subject_tests.rs"]
mod tests;
