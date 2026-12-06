//! The publication lane at stage time and at apply time.
//!
//! A bundle pulled from a publication is staged as inert bytes and installed
//! only by a signed offline operation. The lane's rules run in both places and
//! by the same function ([`ryeos_bundle::lane`]), with the policy and the
//! kind registry passed in: at stage time on the verified tree (a cheap
//! refusal that stages nothing), and at apply on the install's own completed
//! copy, with the policy as it stands then. Staging confers nothing: what a
//! bundle is lifted to is read from the policy at apply, never from the stage.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use ryeos_node::bundle_staging::apply::{ApplyRefusal, ApplyRefusalCode};
use ryeos_node::bundle_staging::{self as staging, StagedBundle};
use serde_json::{Value, json};

use super::bundle_install::{InstallAuthority, LaneInstall};
use super::bundle_pull::{
    Pins, PublicKeyDoc, check_manifest_standing, check_publisher_pinned, export_response,
    lane_receipt, publisher_fingerprint, verify_publication_at,
};

/// The evidence files a publication stage carries. Apply reads only the bytes
/// the verified stage returned under these names.
pub(crate) const EVIDENCE_PUBLICATION: &str = "publication.json";
pub(crate) const EVIDENCE_MANIFEST: &str = "manifest.json";
pub(crate) const EVIDENCE_ORIGIN_KEY: &str = "origin-public-key.json";

/// Every code a lane audit refusal carries, as the audit states them.
const LANE_AUDIT_CODES: [&str; 8] = [
    "bundle_lane_kinds",
    "publication_lane_never_admitted",
    "publication_lane_facet_not_admitted",
    "publication_lane_kind_refused",
    "publication_lane_kind_undeclared",
    "publication_lane_stray_file",
    "publication_lane_executable_image",
    "bundle_lane_unreadable",
];

/// What this node's `publication_lane` policy admits for `bundle_name`, from a
/// policy snapshot. A snapshot without the section is an error: the lane is
/// off, never defaulted.
pub(crate) fn grants_from_snapshot(
    snapshot: &ryeos_node_runtime::node_policy::NodePolicySnapshot,
    bundle_name: &str,
) -> Result<ryeos_bundle::lane::LaneGrants> {
    use ryeos_node_runtime::node_policy::sections::publication_lane::PublicationLanePolicy;
    Ok(snapshot
        .require::<PublicationLanePolicy>()?
        .grants_for(bundle_name))
}

/// The lane audit of a verified tree, as a typed 422 refusal. This is the one
/// call stage and apply both make.
pub(crate) fn audit_tree(
    tree: &std::path::Path,
    bundle_name: &str,
    kinds: &ryeos_engine::kind_registry::KindRegistry,
    grants: &ryeos_bundle::lane::LaneGrants,
) -> Result<()> {
    ryeos_bundle::lane::audit_installed_lane_bundle(tree, bundle_name, kinds, grants).map_err(
        |refusal| {
            anyhow::Error::new(ryeos_app::handler_error::typed_refusal(
                refusal.code(),
                422,
                refusal.to_string(),
            ))
        },
    )
}

/// Whether an error is a lane audit's typed refusal.
pub(crate) fn is_lane_audit_refusal(error: &anyhow::Error) -> bool {
    matches!(
        ryeos_app::handler_error::extract_handler_error(error),
        Some(crate::handler_error::HandlerError::Structured { code, .. })
            if LANE_AUDIT_CODES.contains(&code.as_str())
    )
}

/// What a stage reports about what its bundle would be lifted to. A
/// prediction: the policy is read again at apply, and the stage record carries
/// none of it.
pub(crate) fn predicted_lifts(
    snapshot: &ryeos_node_runtime::node_policy::NodePolicySnapshot,
    bundle_name: &str,
) -> Value {
    const NOTE: &str = "prediction; policy is re-read at apply";
    match grants_from_snapshot(snapshot, bundle_name) {
        Ok(grants) => json!({
            "note": NOTE,
            "invoked": grants.invoked,
            "kinds": grants.kinds,
            "facets": grants.facets.iter().map(|facet| facet.name()).collect::<Vec<_>>(),
        }),
        Err(_) => json!({
            "note": NOTE,
            "lane": "off",
        }),
    }
}

fn refusal(code: ApplyRefusalCode, detail: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(ApplyRefusal::new(code, detail))
}

fn evidence_invalid(detail: impl Into<String>) -> anyhow::Error {
    refusal(ApplyRefusalCode::LaneEvidenceInvalid, detail)
}

fn standing_refused(detail: impl Into<String>) -> anyhow::Error {
    refusal(ApplyRefusalCode::PublisherStandingRefused, detail)
}

/// Whether the stage's publisher still stands on this node: pinned, neither
/// retired nor revoked, and with standing for the manifest's digest. Any
/// refusal is `publisher_standing_refused`, whose detail carries the check's
/// own stable code.
fn check_publisher_standing(
    trust: &ryeos_engine::trust::TrustStore,
    manifest: &ryeos_engine::trust::PublicationManifest,
    publisher_public: &str,
) -> Result<()> {
    check_publisher_pinned(trust, manifest, publisher_public).map_err(|error| {
        standing_refused(format!(
            "the publisher is not a signer this node trusts now: {error}"
        ))
    })?;
    check_manifest_standing(trust, manifest)
        .map_err(|error| standing_refused(format!("the publisher has no standing now: {error}")))
}

fn evidence<'a>(files: &'a BTreeMap<String, Vec<u8>>, name: &str) -> Result<&'a [u8]> {
    files
        .get(name)
        .map(Vec::as_slice)
        .ok_or_else(|| evidence_invalid(format!("the stage carries no `{name}` evidence")))
}

/// A publication is offered until its signed `not_after`. A stage applied at
/// or after that instant is refused: the request is consumed and the bundle is
/// pulled again.
fn refuse_expired_offer(
    name: &str,
    not_after: &str,
    not_after_secs: u64,
    now_secs: u64,
) -> Result<()> {
    if not_after_secs <= now_secs {
        return Err(refusal(
            ApplyRefusalCode::PublicationOfferExpired,
            format!(
                "the publication of `{name}` was offered until {not_after}, which has passed; pull it again"
            ),
        ));
    }
    Ok(())
}

fn parse_json(bytes: &[u8], what: &str) -> Result<Value> {
    serde_json::from_slice(bytes).map_err(|error| evidence_invalid(format!("{what}: {error}")))
}

/// What a laned apply needs, from the verified stage as it stands now.
///
/// `None` for a stage that is not in the lane. For a publication stage every
/// step re-derives from the evidence bytes the verified stage returned, in
/// this order, and refuses with a closed code at the first that fails: the
/// source is one this build knows; the name may be taken by a publication;
/// the publication's record, its countersignature and its manifest verify
/// again; the record's signed offer window is still open; the record's closure
/// equals the stage's
/// tree digest; the publisher is a signer this node trusts now; the lane
/// policy loads as it is now. The lane marker is built from those, never from
/// the stage record's say-so alone.
pub(crate) fn prepare_apply_lane(
    staged: &StagedBundle,
    files: &BTreeMap<String, Vec<u8>>,
    authority: &InstallAuthority<'_>,
) -> Result<Option<LaneInstall>> {
    let record = &staged.record;
    let name = record.bundle_name.as_str();
    match record.source.kind.as_str() {
        staging::SOURCE_REMOTE => return Ok(None),
        staging::SOURCE_PUBLICATION => {}
        other => {
            return Err(evidence_invalid(format!(
                "the stage's source `{other}` is not one this node knows; nothing is admitted from it"
            )));
        }
    }

    refuse_name_held(name, authority)?;

    let (Some(record_hash), Some(pinned_node), Some(manifest_hash)) = (
        record.source.publication_record_hash.as_deref(),
        record.source.pinned_node.as_deref(),
        record.source.manifest_hash.as_deref(),
    ) else {
        return Err(evidence_invalid(
            "a publication stage names no record hash, pinned node or manifest hash",
        ));
    };
    let pins = Pins {
        node: pinned_node.to_owned(),
        expect: record_hash.to_owned(),
    };

    let key_doc: PublicKeyDoc = serde_json::from_value(parse_json(
        evidence(files, EVIDENCE_ORIGIN_KEY)?,
        "the origin key document",
    )?)
    .map_err(|error| evidence_invalid(format!("the origin key document: {error}")))?;
    let node_key = crate::remote::config::decode_signing_key(&key_doc.signing_key)
        .map_err(|error| evidence_invalid(format!("the origin signing key: {error:#}")))?;
    if ryeos_engine::trust::compute_fingerprint(&node_key) != pins.node {
        return Err(evidence_invalid(
            "the origin signing key does not hash to the pinned node fingerprint",
        ));
    }

    let mut body = parse_json(
        evidence(files, EVIDENCE_PUBLICATION)?,
        "the publication record",
    )?;
    let manifest_value = parse_json(evidence(files, EVIDENCE_MANIFEST)?, "the manifest")?;
    body.as_object_mut()
        .ok_or_else(|| evidence_invalid("the publication record is not an object"))?
        .insert("manifest".to_owned(), manifest_value);
    let verified = verify_publication_at(&body, &node_key, &pins, None)
        .map_err(|error| evidence_invalid(format!("the publication evidence: {error}")))?;

    refuse_expired_offer(
        name,
        &verified.served.record.not_after,
        verified.served.record.not_after_secs(),
        lillux::time::unix_secs_now(),
    )?;

    let record_manifest_hash = verified
        .served
        .record
        .bundle_export_manifest_hash()
        .map_err(|error| evidence_invalid(format!("the publication evidence: {error}")))?;
    if record_manifest_hash != manifest_hash {
        return Err(evidence_invalid(
            "the record's manifest hash is not the one the stage's record names",
        ));
    }
    if verified.manifest.bundle_name != name {
        return Err(evidence_invalid(format!(
            "the publication is for `{}` and the stage holds `{name}`",
            verified.manifest.bundle_name
        )));
    }
    let files_listed: Vec<staging::TreeFile> = export_response(&verified.manifest)
        .entries
        .iter()
        .map(|entry| staging::TreeFile {
            path: entry.path.clone(),
            hash: entry.hash.clone(),
            size: entry.size,
            mode: entry.mode,
        })
        .collect();
    let closure = staging::tree_digest(name, &files_listed)
        .map_err(|error| evidence_invalid(format!("the publication's closure: {error}")))?;
    if closure != record.tree_digest {
        return Err(evidence_invalid(
            "the publication's file list does not hash to the stage's tree digest",
        ));
    }
    check_publisher_standing(
        authority.node_trust_store,
        &verified.manifest,
        &verified.served.record.publisher_public,
    )?;

    // The policy as it is now, through the loader that verifies it. A missing
    // or unreadable section turns the lane off for this apply.
    let table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
    let snapshot = ryeos_node_runtime::node_policy::load_snapshot(
        authority.app_root,
        authority.node_trust_store,
        &table,
    )
    .map_err(|error| {
        refusal(
            ApplyRefusalCode::LanePolicyUnavailable,
            format!("the node's policy generation does not load: {error:#}"),
        )
    })?;
    let grants = grants_from_snapshot(&snapshot, name).map_err(|error| {
        refusal(
            ApplyRefusalCode::LanePolicyUnavailable,
            format!("the node has no usable publication_lane policy: {error:#}"),
        )
    })?;

    let mut marker = ryeos_engine::trust::BundleLane::publication(
        publisher_fingerprint(&verified.manifest),
        pins.expect.clone(),
        pins.node.clone(),
        verified.manifest.bundle_version.clone(),
    );
    // Provenance only: the index is not kept as evidence, so its position is
    // the one this node signed into the stage record when it verified it.
    marker.index_sequence = record.source.index_sequence;
    marker
        .validate_shape()
        .map_err(|error| evidence_invalid(format!("the lane marker: {error}")))?;
    Ok(Some(LaneInstall { marker, grants }))
}

/// A publication never takes `core` or a name a native install holds. A name
/// held by a laned bundle is left to the install's own replacement guard.
fn refuse_name_held(name: &str, authority: &InstallAuthority<'_>) -> Result<()> {
    let name_refused = |detail: String| refusal(ApplyRefusalCode::LaneNameRefused, detail);
    if ryeos_app::admission_events::refuse_reserved_bundle_id(name).is_err() {
        return Err(refusal(
            ApplyRefusalCode::BundleIdReserved,
            format!("bundle id `{name}` is reserved for the node's own records"),
        ));
    }
    if name == "core" {
        return Err(name_refused(
            "the `core` bundle is never installed through a publication".to_owned(),
        ));
    }
    let records = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root: authority.app_root,
        trust_store: authority.node_trust_store,
    }
    .load_registrations()
    .context("load current bundle registrations to check the name")?;
    if records
        .iter()
        .any(|record| record.name == name && record.lane.is_none())
    {
        return Err(name_refused(format!(
            "bundle '{name}' is installed on this node by a native install; a publication never takes or replaces a natively installed name"
        )));
    }
    Ok(())
}

/// The lane's part of an apply report: what was admitted and lifted, from the
/// policy as it stood at this apply.
pub(crate) fn applied_lane_report(lane: &LaneInstall) -> Value {
    json!({
        "name": lane.marker.name,
        "publisher_fingerprint": lane.marker.publisher_fingerprint,
        "record_hash": lane.marker.record_hash,
        "node_fingerprint": lane.marker.node_fingerprint,
        "bundle_version": lane.marker.bundle_version,
        "lifted": {
            "invoked": lane.grants.invoked,
            "kinds": lane.grants.kinds,
            "facets": lane.grants.facets.iter().map(|facet| facet.name()).collect::<Vec<_>>(),
        },
        "receipt": lane_receipt(
            &lane.marker.publisher_fingerprint,
            &lane.marker.node_fingerprint,
            &lane.grants,
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use lillux::crypto::SigningKey;
    use lillux::signature::compute_fingerprint;
    use ryeos_engine::trust::{
        PUBLICATION_MANIFEST_KIND, PUBLICATION_MANIFEST_SCHEMA, PublicationManifest, SignerRecord,
        SignerRole, SignerScope, SignerStatus, TrustStore,
    };
    use ryeos_node_runtime::node_policy::NodePolicySnapshot;

    fn node_verifying_key() -> lillux::crypto::VerifyingKey {
        SigningKey::from_bytes(&[7; 32]).verifying_key()
    }

    fn publisher_key() -> lillux::crypto::VerifyingKey {
        SigningKey::from_bytes(&[11; 32]).verifying_key()
    }

    fn publisher_public() -> String {
        base64::engine::general_purpose::STANDARD.encode(publisher_key().as_bytes())
    }

    fn publisher_manifest() -> PublicationManifest {
        PublicationManifest {
            kind: PUBLICATION_MANIFEST_KIND.to_owned(),
            schema: PUBLICATION_MANIFEST_SCHEMA.to_owned(),
            bundle_name: "demo".to_owned(),
            bundle_version: "1.2.3".to_owned(),
            bundle_manifest_digest: "b".repeat(64),
            publisher_fingerprint: format!("fp:{}", compute_fingerprint(&publisher_key())),
            file_count: 0,
            total_bytes: 0,
            entries: vec![],
        }
    }

    fn trust_with(status: SignerStatus) -> TrustStore {
        let mut record = SignerRecord::new(
            &publisher_key(),
            "publisher",
            SignerRole::Publisher,
            SignerScope::publisher_default(),
            status,
        );
        record.event = "e".repeat(64);
        TrustStore::from_registry(node_verifying_key(), vec![record]).unwrap()
    }

    fn standing_refusal(trust: &TrustStore) -> ApplyRefusal {
        let error = check_publisher_standing(trust, &publisher_manifest(), &publisher_public())
            .unwrap_err();
        ApplyRefusal::find(&error)
            .expect("a typed apply refusal")
            .clone()
    }

    #[test]
    fn a_publisher_that_stands_passes_the_apply_standing_check() {
        check_publisher_standing(
            &trust_with(SignerStatus::Active),
            &publisher_manifest(),
            &publisher_public(),
        )
        .unwrap();
    }

    #[test]
    fn a_retired_revoked_or_unpinned_publisher_is_refused_under_the_standing_code() {
        for (trust, stable) in [
            (trust_with(SignerStatus::Retired), "trust_signer_retired"),
            (
                trust_with(SignerStatus::Revoked),
                "publication_publisher_revoked",
            ),
            (
                TrustStore::from_registry(node_verifying_key(), vec![]).unwrap(),
                "publication_publisher_unpinned",
            ),
        ] {
            let refusal = standing_refusal(&trust);
            assert_eq!(
                refusal.code(),
                ApplyRefusalCode::PublisherStandingRefused,
                "{stable}"
            );
            assert!(refusal.detail().contains(stable), "{}", refusal.detail());
            assert!(
                refusal
                    .detail()
                    .contains(&compute_fingerprint(&publisher_key())),
                "{}",
                refusal.detail()
            );
        }
    }

    #[test]
    fn a_snapshot_without_the_section_has_no_grants_and_predicts_the_lane_off() {
        let empty = NodePolicySnapshot::from_test_records(vec![]);
        assert!(grants_from_snapshot(&empty, "demo").is_err());
        let prediction = predicted_lifts(&empty, "demo");
        assert_eq!(prediction["lane"], "off");
        assert_eq!(prediction["note"], "prediction; policy is re-read at apply");
    }

    #[test]
    fn a_snapshot_with_the_shipped_section_admits_invoked_items_only() {
        let shipped = NodePolicySnapshot::from_test_records(vec![
            ryeos_node_runtime::node_policy::shipped_publication_lane_record(),
        ]);
        let grants = grants_from_snapshot(&shipped, "demo").unwrap();
        assert!(grants.invoked);
        assert!(grants.kinds.is_empty() && grants.facets.is_empty());
        let prediction = predicted_lifts(&shipped, "demo");
        assert_eq!(prediction["invoked"], true);
        assert_eq!(prediction["kinds"], json!([]));
    }

    #[test]
    fn only_the_audit_codes_are_lane_audit_refusals() {
        for code in LANE_AUDIT_CODES {
            let error = anyhow::Error::new(ryeos_app::handler_error::typed_refusal(code, 422, "x"));
            assert!(is_lane_audit_refusal(&error), "{code}");
        }
        let other = anyhow::Error::new(ryeos_app::handler_error::typed_refusal(
            "bundle_lane_not_replaceable",
            409,
            "x",
        ));
        assert!(!is_lane_audit_refusal(&other));
        assert!(!is_lane_audit_refusal(&anyhow::anyhow!("boom")));
    }

    #[test]
    fn every_apply_refusal_a_lane_can_make_is_a_closed_code() {
        for code in [
            ApplyRefusalCode::LaneRefused,
            ApplyRefusalCode::LaneEvidenceInvalid,
            ApplyRefusalCode::PublisherStandingRefused,
            ApplyRefusalCode::LanePolicyUnavailable,
            ApplyRefusalCode::LaneNameRefused,
            ApplyRefusalCode::BundleIdReserved,
            ApplyRefusalCode::PublicationOfferExpired,
        ] {
            assert_eq!(ApplyRefusalCode::parse(code.as_str()), Some(code));
        }
        // The 29th code, apply_mode_mismatch, is refused by apply itself and
        // is not one a lane makes, so it is not in the list above.
        assert_eq!(ApplyRefusalCode::ALL.len(), 29);
    }

    #[test]
    fn an_offer_whose_not_after_has_passed_is_refused_naming_the_bundle_and_the_instant() {
        let not_after = "2026-12-01T00:00:00Z";
        let secs = lillux::time::unix_secs_from_iso8601(not_after).unwrap();
        refuse_expired_offer("site", not_after, secs, secs - 1).unwrap();
        for now in [secs, secs + 1] {
            let error = refuse_expired_offer("site", not_after, secs, now).unwrap_err();
            let refused = ApplyRefusal::find(&error).expect("a typed refusal");
            assert_eq!(refused.code(), ApplyRefusalCode::PublicationOfferExpired);
            assert!(refused.detail().contains("`site`"), "{error:#}");
            assert!(refused.detail().contains(not_after), "{error:#}");
        }
    }
}
