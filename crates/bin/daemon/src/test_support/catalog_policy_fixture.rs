//! A `bundle_publication` catalog policy planted on a harness node before its
//! initialization is sealed, so the node admits release and catalog requests
//! for that namespace. This is only the planting half: it writes the policy
//! entry and pins the publisher; it builds and publishes no catalog.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use lillux::crypto::{SigningKey, VerifyingKey};
use serde_json::{Value, json};

use super::fast_fixture::{FAST_FIXTURE_TIME, FastFixture};

const GENERATION_CLAIM: &str = "ryeos.bundle-generation.release.v1";
const SET_CLAIM: &str = "ryeos.bundle-set.release.v1";
const CATALOG_CLAIM: &str = "ryeos.bundle-catalog-publication.v1";
const PUBLICATION_POLICY: &str = "ryeos.bundle-publication.v1";

pub struct CatalogAuthority<'a> {
    /// Catalog namespace, a lowercase identifier.
    pub namespace: &'a str,
    /// The only key whose attestations the node accepts for this namespace.
    /// On a node that publishes (see the module doc) this is the node's own
    /// identity key; on a consumer it is any key pinned as a publisher.
    pub publisher: &'a VerifyingKey,
    /// Raw 64-hex fingerprints of the principals allowed to upload and publish
    /// to the namespace: the operator key of a publishing node. Empty on a
    /// node that only consumes.
    pub authorized_uploaders: &'a [String],
}

fn digest(label: &str) -> String {
    lillux::sha256_hex(label.as_bytes())
}

fn object_hash(value: &Value) -> Result<String> {
    Ok(lillux::sha256_hex(
        lillux::canonical_json(value)?.as_bytes(),
    ))
}

fn qualification_source(
    policy_ref: &str,
    verifier_ref: &str,
    claim: &str,
    publisher_fingerprint: &str,
) -> Value {
    json!({
        "canonical_ref": policy_ref,
        "raw_content_digest": digest(policy_ref),
        "effective_definition_digest": digest(verifier_ref),
        "publisher_fingerprint": publisher_fingerprint,
        "policy": {
            "schema": "ryeos.product_qualification_policy.v5",
            "verifier_ref": verifier_ref,
            "subject_declaration_id": "subject",
            "allowed_claims": [claim],
            "minimum_verifier_process_settlement": "scope_empty",
            "verifier_parameters": {},
        },
    })
}

fn verifier_identity(label: &str) -> Value {
    json!({
        "driver": "managed_runtime",
        "runtime_ref": format!("runtime:fixture/{label}"),
        "runtime_content_hash": digest(&format!("{label} runtime")),
        "runtime_signer_fingerprint": digest(&format!("{label} runtime signer")),
        "protocol_ref": format!("protocol:fixture/{label}"),
        "protocol_content_hash": digest(&format!("{label} protocol")),
        "protocol_signer_fingerprint": digest(&format!("{label} protocol signer")),
        "executor_ref": format!("tool:fixture/{label}"),
        "executor_content_hash": digest(&format!("{label} executor")),
        "executor_bundle_manifest_hash": digest(&format!("{label} executor bundle")),
        "executor_bundle_signer_fingerprint": digest(&format!("{label} executor signer")),
    })
}

/// The calibration evidence a catalog entry retains: the closed map of which
/// environment product each release terminal consumes.
fn calibration_environment() -> Value {
    let product = json!({
        "selection": {
            "product_witness_hash": digest("environment witness"),
            "qualification_attestation_hash": digest("environment qualification"),
        },
        "owner_principal": format!("fp:{}", digest("environment owner")),
        "producer": {
            "canonical_ref": "graph:fixture/producer",
            "effective_definition_digest": digest("producer definition"),
            "exact_program_hash": digest("producer program"),
            "producer_project_snapshot_hash": digest("producer snapshot"),
            "launch_authority_digest": digest("producer launch"),
            "admitted_parameters_digest": digest("producer parameters"),
        },
        "recipe_ref": "config:fixture/products",
        "recipe_raw_content_digest": digest("environment recipe"),
        "qualification_policy_item_hash": digest("environment policy"),
        "verifier_artifact_hash": digest("environment verifier"),
        "qualification_probe_evidence": {"schema": "fixture.v1"},
    });
    let python = [
        ("portable_build", "python_to_portable_build"),
        ("portable_capture", "python_to_portable_signed_capture"),
        ("portable_qualification", "python_to_portable_qualify"),
        ("native_build", "python_to_native_build"),
        ("native_capture", "python_to_signed_capture"),
        ("native_qualification", "python_to_native_qualify"),
        ("core_seed_build", "python_to_core_seed_build"),
        ("core_seed_capture", "python_to_core_seed_capture"),
        ("core_seed_qualification", "python_to_core_seed_qualify"),
        ("substrate_build", "python_to_substrate_build"),
        ("substrate_qualification", "python_to_substrate_qualify"),
    ]
    .map(|(terminal, relationship)| (terminal, "python_runtime", relationship));
    let native = [
        ("native_build", "platform", "platform_to_native_build"),
        (
            "native_build",
            "cargo_vendor",
            "cargo_vendor_to_native_build",
        ),
        (
            "native_build",
            "static_link_inputs",
            "static_link_inputs_to_native_build",
        ),
        ("core_seed_build", "platform", "platform_to_core_seed_build"),
        (
            "core_seed_build",
            "cargo_vendor",
            "cargo_vendor_to_core_seed_build",
        ),
        (
            "core_seed_build",
            "static_link_inputs",
            "static_link_inputs_to_core_seed_build",
        ),
    ];
    let uses: Vec<Value> = python
        .into_iter()
        .chain(native)
        .map(|(terminal, environment, relationship)| {
            json!({
                "terminal": terminal,
                "environment": environment,
                "relationship_name": relationship,
                "relationship_config_item_hash": digest(relationship),
            })
        })
        .collect();
    json!({
        "node_policy_generation_hash": digest("calibration policy generation"),
        "python_runtime": product,
        "platform": product,
        "cargo_vendor": product,
        "static_link_inputs": product,
        "terminal_uses": uses,
    })
}

/// One `bundle_publication` policy catalog entry for `authority`, in the shape
/// the node's policy load accepts. The measured release identities inside it
/// (qualification policies, verifier identities, calibration evidence) are
/// fixed values: they are required by the entry's schema, and nothing here
/// executes a release.
pub fn catalog_policy_entry(authority: &CatalogAuthority<'_>) -> Value {
    let publisher_fingerprint = lillux::crypto::fingerprint(authority.publisher);
    let qualification_signer = SigningKey::from_bytes(&[0x71; 32]).verifying_key();
    let substrate_signer = SigningKey::from_bytes(&[0x72; 32]).verifying_key();
    let policy_publisher = digest("qualification policy publisher");
    json!({
        "namespace": authority.namespace,
        "publisher_fingerprint": publisher_fingerprint,
        "authorized_uploaders": authority.authorized_uploaders,
        "generation_claim": GENERATION_CLAIM,
        "set_claim": SET_CLAIM,
        "catalog_publication_claim": CATALOG_CLAIM,
        "policy": PUBLICATION_POLICY,
        "trust_epoch": 1,
        "frozen": false,
        "calibration_run_attestation_hash": digest("calibration run"),
        "calibration_execution_environment": calibration_environment(),
        "qualification_signer_public_key": qualification_signer.as_bytes().to_vec(),
        "qualification_signer_fingerprint": lillux::crypto::fingerprint(&qualification_signer),
        "portable_qualification_policy": qualification_source(
            "config:bundle-release/portable-qualification",
            "tool:ryeos/bundle-release/portable-qualify",
            "portable_bundle_release_checks_v1",
            &policy_publisher,
        ),
        "portable_qualification_verifier_effective_definition_digest": digest("portable verifier"),
        "portable_qualification_verifier_artifact_identity": verifier_identity("portable"),
        "required_portable_qualification_claims": ["portable_bundle_release_checks_v1"],
        "native_qualification_policy": qualification_source(
            "config:bundle-release/native-qualification",
            "tool:ryeos/bundle-release/native-qualify",
            "native_bundle_release_checks_v1",
            &policy_publisher,
        ),
        "native_qualification_verifier_effective_definition_digest": digest("native verifier"),
        "native_qualification_verifier_artifact_identity": verifier_identity("native"),
        "required_native_qualification_claims": ["native_bundle_release_checks_v1"],
        "core_seed_qualification_policy": qualification_source(
            "config:bundle-release/core-seed-qualification",
            "tool:ryeos/bundle-release/core-seed-qualify",
            "substrate_core_seed_checks_v1",
            &policy_publisher,
        ),
        "core_seed_qualification_verifier_effective_definition_digest": digest("core seed verifier"),
        "core_seed_qualification_verifier_artifact_identity": verifier_identity("core-seed"),
        "required_core_seed_qualification_claims": ["substrate_core_seed_checks_v1"],
        "substrate_qualification_policy": qualification_source(
            "config:bundle-release/substrate-qualification",
            "tool:ryeos/bundle-release/substrate-qualify",
            "substrate_release_checks_v1",
            &policy_publisher,
        ),
        "substrate_qualification_verifier_effective_definition_digest": digest("substrate verifier"),
        "substrate_qualification_verifier_artifact_identity": verifier_identity("substrate"),
        "required_substrate_qualification_claims": ["substrate_release_checks_v1"],
        "substrate_build_signer_public_key": substrate_signer.as_bytes().to_vec(),
        "substrate_build_signer_fingerprint": lillux::crypto::fingerprint(&substrate_signer),
        "publisher_tool_effective_definition_digest": digest("publisher tool definition"),
        "publisher_tool_artifact_identity_hash": digest("publisher tool artifact"),
    })
}

/// Give the node under construction its catalog authority. Call it from a
/// harness `plant` closure (after the profile's policy generation is written,
/// before initialization is sealed).
///
/// Replaces the node's signed `bundle_publication` policy member with one
/// entry per `catalogs` element, re-signed with the fixture's node key, after
/// checking that the typed policy accepts it. Each publisher key the node's
/// signer registry does not already hold is pinned with the publisher role.
pub fn plant_catalog_authority(
    state_path: &Path,
    fixture: &FastFixture,
    catalogs: &[CatalogAuthority<'_>],
) -> Result<()> {
    let mut ordered: Vec<&CatalogAuthority<'_>> = catalogs.iter().collect();
    ordered.sort_by_key(|authority| authority.namespace);
    let section = json!({
        "schema": 2,
        "catalogs": ordered
            .iter()
            .map(|authority| catalog_policy_entry(authority))
            .collect::<Vec<_>>(),
    });
    let typed: ryeos_node_runtime::node_policy::sections::bundle_publication::BundlePublicationPolicy =
        serde_json::from_value(section.clone())
            .context("the catalog authority does not parse as a bundle_publication policy")?;
    typed
        .validate()
        .context("the catalog authority is refused by the bundle_publication policy")?;

    let path = state_path.join(".ryeos/node/policies/bundle_publication.yaml");
    ensure!(
        path.is_file(),
        "the profile wrote no bundle_publication policy member at {}",
        path.display()
    );
    let signed = lillux::signature::sign_content_at(
        &serde_yaml::to_string(&section)?,
        &fixture.node,
        "#",
        None,
        FAST_FIXTURE_TIME,
    );
    lillux::atomic_write_with_mode(&path, signed.as_bytes(), 0o644)?;

    let registry = ryeos_engine::trust::TrustStore::load_node_registry(state_path)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let mut pinned = BTreeSet::new();
    for authority in catalogs {
        let fingerprint = lillux::crypto::fingerprint(authority.publisher);
        if registry.get(&fingerprint).is_none() && pinned.insert(fingerprint) {
            super::pin_signer(
                state_path,
                authority.publisher,
                ryeos_engine::trust::SignerRole::Publisher,
                ryeos_engine::trust::SignerScope::everywhere(),
            );
        }
    }
    Ok(())
}
