use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use lillux::crypto::{Signer as _, SigningKey};
use ryeos_engine::trust::{
    ManifestEntry, PUBLICATION_MANIFEST_KIND, PUBLICATION_MANIFEST_SCHEMA, PublicationManifest,
    PublicationRecord, ServedPublication, operator_signature_digest,
};

use super::*;
use crate::handlers::remote_bundle_install::fetch_and_materialize_files;
use std::net::SocketAddr;

const NOW: u64 = 1_800_000_000;
const ID: &str = "11111111111111111111111111111111";
const BODY: &[u8] = b"hello, bundle\n";

fn node_key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn publisher_key() -> SigningKey {
    SigningKey::from_bytes(&[9; 32])
}

fn publisher_fp() -> String {
    compute_fingerprint(&publisher_key().verifying_key())
}

fn publisher_public() -> String {
    base64::engine::general_purpose::STANDARD.encode(publisher_key().verifying_key().as_bytes())
}

fn node_fp() -> String {
    compute_fingerprint(&node_key().verifying_key())
}

fn manifest_for(bundle: &str, body: &[u8]) -> PublicationManifest {
    PublicationManifest {
        kind: PUBLICATION_MANIFEST_KIND.to_owned(),
        schema: PUBLICATION_MANIFEST_SCHEMA.to_owned(),
        bundle_name: bundle.to_owned(),
        bundle_version: "1.2.3".to_owned(),
        bundle_manifest_digest: "b".repeat(64),
        publisher_fingerprint: publisher_fp(),
        file_count: 1,
        total_bytes: body.len() as u64,
        entries: vec![ManifestEntry {
            path: "file.txt".to_owned(),
            hash: lillux::sha256_hex(body),
            size: body.len() as u64,
            mode: 0o644,
        }],
    }
}

fn manifest_hash(manifest: &PublicationManifest) -> String {
    let canonical = lillux::canonical_json(&serde_json::to_value(manifest).unwrap()).unwrap();
    lillux::sha256_hex(canonical.as_bytes())
}

struct Published {
    body: Value,
    pins: Pins,
}

fn countersign(key: &SigningKey, record: &PublicationRecord, operator_signature: &str) -> String {
    let text = format!(
        "ryeos-publication-node-v1\n{}\n{}\n{}",
        record.node_fingerprint,
        record.body_hash().unwrap(),
        operator_signature_digest(operator_signature)
    );
    base64::engine::general_purpose::STANDARD.encode(key.sign(text.as_bytes()).to_bytes())
}

fn published_with(
    record_bundle: &str,
    manifest: &PublicationManifest,
    not_after: u64,
    countersigner: &SigningKey,
) -> Published {
    published_versioned(
        record_bundle,
        &manifest.bundle_version,
        manifest,
        not_after,
        countersigner,
    )
}

fn published_versioned(
    record_bundle: &str,
    record_version: &str,
    manifest: &PublicationManifest,
    not_after: u64,
    countersigner: &SigningKey,
) -> Published {
    let record = PublicationRecord::new(
        ID,
        "nonce",
        &node_fp(),
        &manifest_hash(manifest),
        record_bundle,
        &publisher_public(),
        record_version,
        &lillux::time::iso8601_from_unix_secs(not_after),
        &lillux::time::iso8601_from_unix_secs(NOW),
        1 << 20,
    );
    let operator_signature = "operator-signature";
    let served = ServedPublication {
        record_hash: record.body_hash().unwrap(),
        operator_signature_digest: operator_signature_digest(operator_signature),
        node_signature: countersign(countersigner, &record, operator_signature),
        record,
    };
    let mut body = serde_json::to_value(&served).unwrap();
    body["manifest"] = serde_json::to_value(manifest).unwrap();
    Published {
        pins: Pins {
            node: node_fp(),
            expect: served.record_hash,
        },
        body,
    }
}

fn published() -> Published {
    published_with("demo", &manifest_for("demo", BODY), NOW + 3600, &node_key())
}

fn verify(published: &Published, now: u64) -> Result<VerifiedPublication, PullRefusal> {
    verify_publication(
        &published.body,
        &node_key().verifying_key(),
        &published.pins,
        now,
    )
}

#[test]
fn an_honest_publication_verifies() {
    let published = published();
    let verified = verify(&published, NOW).expect("verifies");
    assert_eq!(verified.manifest.bundle_name, "demo");
}

#[test]
fn a_wrong_expect_is_a_hash_mismatch() {
    let mut published = published();
    published.pins.expect = "0".repeat(64);
    assert!(matches!(
        verify(&published, NOW),
        Err(PullRefusal::HashMismatch(_))
    ));
}

#[test]
fn a_tampered_record_is_a_hash_mismatch() {
    let mut published = published();
    published.body["record"]["bundle_name"] = json!("other");
    let refusal = verify(&published, NOW).unwrap_err();
    assert_eq!(refusal.code(), "publication_hash_mismatch");
}

#[test]
fn a_record_for_another_node_is_a_node_mismatch() {
    let mut published = published();
    published.pins.node = "d".repeat(64);
    assert_eq!(
        verify(&published, NOW).unwrap_err().code(),
        "publication_node_mismatch"
    );
}

#[test]
fn a_countersignature_from_another_key_is_invalid() {
    let impostor = SigningKey::from_bytes(&[9; 32]);
    let published = published_with("demo", &manifest_for("demo", BODY), NOW + 3600, &impostor);
    assert_eq!(
        verify(&published, NOW).unwrap_err(),
        PullRefusal::SignatureInvalid
    );
}

#[test]
fn a_publication_past_not_after_is_expired() {
    let published = published();
    assert_eq!(
        verify(&published, NOW + 7200).unwrap_err(),
        PullRefusal::Expired
    );
}

#[test]
fn a_manifest_that_does_not_hash_to_the_record_is_refused() {
    let mut published = published();
    published.body["manifest"]["entries"][0]["hash"] = json!("e".repeat(64));
    assert_eq!(
        verify(&published, NOW).unwrap_err().code(),
        "publication_manifest_mismatch"
    );
}

#[test]
fn a_manifest_for_another_bundle_than_the_record_is_refused() {
    let published = published_with(
        "demo",
        &manifest_for("elsewhere", BODY),
        NOW + 3600,
        &node_key(),
    );
    assert_eq!(
        verify(&published, NOW).unwrap_err().code(),
        "publication_manifest_mismatch"
    );
}

#[test]
fn a_manifest_for_another_bundle_version_than_the_record_is_refused() {
    let published = published_versioned(
        "demo",
        "9.9.9",
        &manifest_for("demo", BODY),
        NOW + 3600,
        &node_key(),
    );
    let refusal = verify(&published, NOW).unwrap_err();
    assert_eq!(refusal.code(), "publication_manifest_mismatch");
    assert!(refusal.to_string().contains("version"), "{refusal}");
}

fn key_doc(fingerprint: &str) -> PublicKeyDoc {
    PublicKeyDoc {
        fingerprint: fingerprint.to_owned(),
        signing_key: format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(node_key().verifying_key().as_bytes())
        ),
    }
}

#[test]
fn the_public_key_must_be_the_pinned_node() {
    let fp = node_fp();
    assert!(check_public_key(&key_doc(&fp), &fp).is_ok());
    assert!(check_public_key(&key_doc(&format!("fp:{fp}")), &fp).is_ok());
    assert_eq!(
        check_public_key(&key_doc(&fp), &"d".repeat(64))
            .unwrap_err()
            .code(),
        "publication_node_mismatch"
    );
    // A key that does not hash to the fingerprint it is offered under.
    let other = "d".repeat(64);
    assert_eq!(
        check_public_key(&key_doc(&other), &other)
            .unwrap_err()
            .code(),
        "publication_node_mismatch"
    );
}

#[test]
fn a_record_with_an_unknown_schema_is_refused_as_an_unsupported_format() {
    let mut published = published();
    published.body["record"]["schema"] = json!("ryeos.publication/v9");
    let refusal = verify(&published, NOW).unwrap_err();
    assert_eq!(refusal.code(), "publication_format_unsupported");
    let text = refusal.to_string();
    assert!(text.contains("the publication record"), "{text}");
    assert!(text.contains("ryeos.publication/v9"), "{text}");
    assert!(
        text.contains(ryeos_engine::trust::PUBLICATION_SCHEMA),
        "{text}"
    );
}

#[test]
fn a_manifest_with_an_unknown_kind_is_refused_as_an_unsupported_format() {
    // The record must name the tampered manifest's hash for the check to be
    // reached, so build the publication around the tampered manifest.
    let mut manifest = manifest_for("demo", BODY);
    manifest.kind = "ryeos.some-other-manifest".to_owned();
    let published = published_with("demo", &manifest, NOW + 3600, &node_key());
    let refusal = verify(&published, NOW).unwrap_err();
    assert_eq!(refusal.code(), "publication_format_unsupported");
    let text = refusal.to_string();
    assert!(text.contains("the publication manifest"), "{text}");
    assert!(text.contains("ryeos.some-other-manifest"), "{text}");
    assert!(
        text.contains(ryeos_engine::trust::PUBLICATION_MANIFEST_KIND),
        "{text}"
    );
}

#[test]
fn a_manifest_with_an_unknown_schema_is_refused_as_an_unsupported_format() {
    let mut manifest = manifest_for("demo", BODY);
    manifest.schema = "ryeos.publication.bundle-export-manifest/v9".to_owned();
    let published = published_with("demo", &manifest, NOW + 3600, &node_key());
    let refusal = verify(&published, NOW).unwrap_err();
    assert_eq!(refusal.code(), "publication_format_unsupported");
    let text = refusal.to_string();
    assert!(text.contains("the publication manifest"), "{text}");
    assert!(text.contains("bundle-export-manifest/v9"), "{text}");
    assert!(text.contains("bundle-export-manifest/v2"), "{text}");
}

#[test]
fn a_failed_countersignature_names_the_domain_it_was_checked_under() {
    let impostor = SigningKey::from_bytes(&[9; 32]);
    let published = published_with("demo", &manifest_for("demo", BODY), NOW + 3600, &impostor);
    let refusal = verify(&published, NOW).unwrap_err();
    assert_eq!(refusal.code(), "publication_signature_invalid");
    assert!(refusal.to_string().contains(NODE_DOMAIN), "{refusal}");
}

#[test]
fn an_https_ip_literal_in_an_internal_range_is_refused() {
    let path = format!("/published/{ID}");
    for host in [
        "10.1.2.3",
        "172.16.0.9",
        "192.168.1.1",
        "169.254.169.254",
        "0.0.0.0",
        "100.100.100.200",
        "100.64.0.1",
        "[fd00::1]",
        "[fe80::1]",
        "[::]",
        "[::ffff:10.0.0.1]",
    ] {
        let refused = parse_target(&format!("https://{host}{path}"), false).unwrap_err();
        assert_eq!(refused.code(), "publication_malformed", "{host}");
        assert!(refused.to_string().contains("allow_internal"), "{host}");
        parse_target(&format!("https://{host}{path}"), true).unwrap();
    }
    parse_target(&format!("https://93.184.216.34{path}"), false).unwrap();
}

#[test]
fn a_remote_error_code_is_carried_only_as_a_plain_token() {
    assert!(is_plain_code("publication_not_found"));
    assert!(!is_plain_code(""));
    assert!(!is_plain_code(&"a".repeat(65)));
    assert!(!is_plain_code("Run `rm -rf`"));
    assert!(!is_plain_code("a\nb"));
}

#[test]
fn only_https_or_a_loopback_address_is_pulled_from() {
    let path = format!("/published/{ID}");
    for url in [
        format!("http://example.com{path}"),
        format!("http://10.0.0.5{path}"),
        format!("ftp://example.com{path}"),
    ] {
        assert_eq!(
            parse_target(&url, false).unwrap_err().code(),
            "publication_insecure_url",
            "{url}"
        );
    }
    for url in [
        format!("https://example.com:8443{path}"),
        format!("http://127.0.0.1:9000{path}"),
        format!("http://localhost{path}/"),
        format!("http://[::1]:9000{path}"),
    ] {
        let target = parse_target(&url, false).unwrap_or_else(|error| panic!("{url}: {error}"));
        assert_eq!(target.id, ID);
    }
    assert_eq!(
        parse_target(
            "https://example.com:8443/published/11111111111111111111111111111111",
            false
        )
        .unwrap()
        .origin,
        "https://example.com:8443"
    );
    for url in [
        format!("https://user:pw@example.com{path}"),
        format!("https://example.com{path}?x=1"),
        "https://example.com/published/short".to_owned(),
        "https://example.com/other".to_owned(),
    ] {
        assert_eq!(
            parse_target(&url, false).unwrap_err().code(),
            "publication_malformed",
            "{url}"
        );
    }
}

#[test]
fn pins_are_checked_for_shape() {
    let fp = node_fp();
    assert!(Pins::parse(&format!("fp:{fp}"), &"a".repeat(64)).is_ok());
    assert!(Pins::parse("fp:abc", &"a".repeat(64)).is_err());
    assert!(Pins::parse(&fp, "nothex").is_err());
}

#[test]
fn an_untrusted_publisher_is_refused_with_the_pin_command() {
    let trust = TrustStore::from_registry(node_key().verifying_key(), vec![]).unwrap();
    let mut manifest = manifest_for("demo", BODY);
    let refusal = check_publisher_pinned(&trust, &manifest, &publisher_public()).unwrap_err();
    assert_eq!(refusal.code(), "publication_publisher_unpinned");
    let text = refusal.to_string();
    assert!(text.contains("ryeos trust pin"), "{text}");
    assert!(text.contains(&publisher_fp()), "{text}");
    assert!(text.contains(&publisher_public()), "{text}");
    assert!(
        text.contains("queued and applies at the next restart"),
        "{text}"
    );
    // The node key is trusted, but only for node state: a bundle it signed
    // would not verify at apply, so it is not admitted as a publisher.
    manifest.publisher_fingerprint = node_fp();
    let refusal = check_publisher_pinned(&trust, &manifest, &publisher_public()).unwrap_err();
    assert_eq!(refusal.code(), "publication_publisher_unpinned");
    // A publisher-role signer trusted for bundles is.
    let publisher = TrustStore::from_registry(
        node_key().verifying_key(),
        vec![publisher_record(ryeos_engine::trust::SignerStatus::Active)],
    )
    .unwrap();
    manifest.publisher_fingerprint = format!("fp:{}", publisher_fp());
    assert!(check_publisher_pinned(&publisher, &manifest, &publisher_public()).is_ok());
}

/// A store holding the publisher's key as an active record in `role`, with a
/// scope that admits bundle manifests and claims `demo`, so only the role
/// can refuse it.
fn trust_with_publisher_key_in_role(role: ryeos_engine::trust::SignerRole) -> TrustStore {
    let mut record = ryeos_engine::trust::SignerRecord::new(
        &publisher_key().verifying_key(),
        "not-a-publisher",
        role,
        ryeos_engine::trust::SignerScope::publisher_default().with_publisher_claims(&["demo"], &[]),
        ryeos_engine::trust::SignerStatus::Active,
    );
    record.event = "e".repeat(64);
    TrustStore::from_registry(node_key().verifying_key(), vec![record]).unwrap()
}

#[test]
fn an_operator_or_project_author_signer_is_refused_at_pull() {
    let manifest = publisher_manifest(&"b".repeat(64));
    let bundle_manifest = format!(
        "# ryeos:signed:2026-12-01T00:00:00Z:{}:signature:{}\nname: demo\n",
        "a".repeat(64),
        publisher_fp()
    );
    for role in [
        ryeos_engine::trust::SignerRole::Operator,
        ryeos_engine::trust::SignerRole::ProjectAuthor,
    ] {
        let trust = trust_with_publisher_key_in_role(role);
        assert!(!publisher_admitted(&trust, &publisher_fp()), "{role:?}");
        let refusal = check_publisher_pinned(&trust, &manifest, &publisher_public()).unwrap_err();
        assert_eq!(refusal.code(), "publication_publisher_unpinned", "{role:?}");
        let refusal = refuse_unadmitted_manifest_signer(&bundle_manifest, &trust).unwrap_err();
        assert_eq!(refusal.code(), "publication_publisher_unpinned", "{role:?}");
        let HandlerError::Structured { code, status, .. } = refusal.into_handler_error() else {
            panic!("a structured refusal");
        };
        assert_eq!(
            (code.as_str(), status),
            ("publication_publisher_unpinned", 422),
            "{role:?}"
        );
    }
    // The same key in the publisher role is admitted.
    let trust = trust_with_publisher_key_in_role(ryeos_engine::trust::SignerRole::Publisher);
    check_publisher_pinned(&trust, &manifest, &publisher_public()).unwrap();
    refuse_unadmitted_manifest_signer(&bundle_manifest, &trust).unwrap();
}

#[test]
fn a_retired_publisher_is_refused_before_any_blob_moves() {
    let publisher = SigningKey::from_bytes(&[11; 32]).verifying_key();
    let mut record = ryeos_engine::trust::SignerRecord::new(
        &publisher,
        "retired-publisher",
        ryeos_engine::trust::SignerRole::Publisher,
        ryeos_engine::trust::SignerScope::publisher_default(),
        ryeos_engine::trust::SignerStatus::Retired,
    );
    record.event = "e".repeat(64);
    let trust = TrustStore::from_registry(node_key().verifying_key(), vec![record]).unwrap();
    let mut manifest = manifest_for("demo", BODY);
    let publisher_fp = compute_fingerprint(&publisher);
    manifest.publisher_fingerprint = format!("fp:{publisher_fp}");
    let refusal = check_publisher_pinned(&trust, &manifest, &publisher_public()).unwrap_err();
    assert_eq!(refusal.code(), "trust_signer_retired");
    assert!(
        refusal.to_string().starts_with("trust_signer_retired:"),
        "{refusal}"
    );
    assert!(refusal.to_string().contains(&publisher_fp), "{refusal}");
}

// ── Signer standing ─────────────────────────────────────────────────

fn publisher_record(
    status: ryeos_engine::trust::SignerStatus,
) -> ryeos_engine::trust::SignerRecord {
    ryeos_engine::trust::SignerRecord::new(
        &publisher_key().verifying_key(),
        "demo-publisher",
        ryeos_engine::trust::SignerRole::Publisher,
        ryeos_engine::trust::SignerScope::publisher_default(),
        status,
    )
}

/// A store pinning the publisher with `status`, where the publisher's key is
/// revoked in a pinned principal record that vouches for `vouched`.
fn record_revoked_store(
    status: ryeos_engine::trust::SignerStatus,
    vouched: &[String],
) -> TrustStore {
    use ryeos_engine::trust::{
        PrincipalEventKind, PrincipalPinEntry, principal_record_vouching_for_tests,
    };
    let root = SigningKey::from_bytes(&[22; 32]);
    let key = publisher_key();
    let mut events = vec![
        (PrincipalEventKind::AddKey, &root, &key),
        (PrincipalEventKind::RevokeKey, &root, &key),
    ];
    if !vouched.is_empty() {
        events.push((PrincipalEventKind::Vouch, &root, &key));
    }
    let record = principal_record_vouching_for_tests(&root, &events, vouched)
        .verify()
        .unwrap();
    let pin = PrincipalPinEntry {
        principal: record.principal().clone(),
        pin_id: "pin".into(),
        record,
    };
    TrustStore::from_registry(node_key().verifying_key(), vec![publisher_record(status)])
        .unwrap()
        .with_succession_chain(&[])
        .with_principal_records(vec![pin])
}

fn publisher_manifest(digest: &str) -> PublicationManifest {
    let mut manifest = manifest_for("demo", BODY);
    manifest.publisher_fingerprint = format!("fp:{}", publisher_fp());
    manifest.bundle_manifest_digest = digest.to_owned();
    manifest
}

/// A tree whose `files` each state a signature by the publisher over the
/// given content hash.
fn signed_tree(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (path, hash) in files {
        let full = dir.path().join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(
            full,
            format!(
                "# ryeos:signed:2026-01-01T00:00:00Z:{hash}:c2ln:{}\nbody\n",
                publisher_fp()
            ),
        )
        .unwrap();
    }
    dir
}

#[test]
fn a_registry_revoked_publisher_is_refused_as_revoked_and_no_pin_command_is_named() {
    let trust = TrustStore::from_registry(
        node_key().verifying_key(),
        vec![publisher_record(ryeos_engine::trust::SignerStatus::Revoked)],
    )
    .unwrap();
    let refusal = check_publisher_pinned(
        &trust,
        &publisher_manifest(&"b".repeat(64)),
        &publisher_public(),
    )
    .unwrap_err();
    assert_eq!(refusal.code(), "publication_publisher_revoked");
    let text = refusal.to_string();
    assert!(text.contains(&publisher_fp()), "{text}");
    assert!(text.contains("revoked"), "{text}");
    assert!(!text.contains("trust pin"), "{text}");
    assert!(!text.contains("PUBLISHER_TRUST"), "{text}");
}

#[test]
fn a_record_revoked_manifest_is_refused_unless_its_digest_is_vouched() {
    let digest = "b".repeat(64);
    let active = ryeos_engine::trust::SignerStatus::Active;
    let manifest = publisher_manifest(&digest);

    let unvouched = record_revoked_store(active, &[]);
    check_publisher_pinned(&unvouched, &manifest, &publisher_public()).unwrap();
    let refusal = check_manifest_standing(&unvouched, &manifest).unwrap_err();
    assert_eq!(refusal.code(), "principal_key_revoked");

    let vouched = record_revoked_store(active, std::slice::from_ref(&digest));
    check_manifest_standing(&vouched, &manifest).unwrap();

    let elsewhere = record_revoked_store(active, &["d".repeat(64)]);
    assert_eq!(
        check_manifest_standing(&elsewhere, &manifest)
            .unwrap_err()
            .code(),
        "principal_key_revoked"
    );
}

#[test]
fn a_vouched_manifest_does_not_cover_an_item_that_is_not_vouched() {
    let manifest_digest = "b".repeat(64);
    let item_digest = "e".repeat(64);
    let active = ryeos_engine::trust::SignerStatus::Active;
    let store = record_revoked_store(active, std::slice::from_ref(&manifest_digest));
    check_manifest_standing(&store, &publisher_manifest(&manifest_digest)).unwrap();

    let tree = signed_tree(&[
        (".ryeos/manifest.yaml", &manifest_digest),
        (".ryeos/tools/item.py", &item_digest),
    ]);
    let refusal = check_tree_standing(tree.path(), &store).unwrap_err();
    assert_eq!(refusal.code(), "principal_key_revoked");
    let text = refusal.to_string();
    assert!(text.contains(".ryeos/tools/item.py"), "{text}");
    assert!(text.contains(&item_digest), "{text}");

    let mut vouched = vec![manifest_digest, item_digest];
    vouched.sort();
    let both = record_revoked_store(active, &vouched);
    check_tree_standing(tree.path(), &both).unwrap();
}

#[test]
fn a_publisher_revoked_after_the_stage_is_refused_at_apply() {
    let digest = "b".repeat(64);
    let manifest = publisher_manifest(&digest);
    let tree = signed_tree(&[(".ryeos/manifest.yaml", &digest)]);
    let pinned = |status| {
        TrustStore::from_registry(node_key().verifying_key(), vec![publisher_record(status)])
            .unwrap()
    };

    // At stage the publisher stands.
    let at_stage = pinned(ryeos_engine::trust::SignerStatus::Active);
    check_publisher_pinned(&at_stage, &manifest, &publisher_public()).unwrap();
    check_manifest_standing(&at_stage, &manifest).unwrap();
    check_tree_standing(tree.path(), &at_stage).unwrap();

    // After the revocation, the same checks apply refuses on.
    let at_apply = pinned(ryeos_engine::trust::SignerStatus::Revoked);
    assert_eq!(
        check_publisher_pinned(&at_apply, &manifest, &publisher_public())
            .unwrap_err()
            .code(),
        "publication_publisher_revoked"
    );
    assert_eq!(
        check_manifest_standing(&at_apply, &manifest)
            .unwrap_err()
            .code(),
        "signer_revoked"
    );
    assert_eq!(
        check_tree_standing(tree.path(), &at_apply)
            .unwrap_err()
            .code(),
        "signer_revoked"
    );
}

fn pinned_publisher_trust(namespaces: &[&str]) -> TrustStore {
    let record = ryeos_engine::trust::SignerRecord::new(
        &publisher_key().verifying_key(),
        "publisher",
        ryeos_engine::trust::SignerRole::Publisher,
        ryeos_engine::trust::SignerScope::publisher_default()
            .with_publisher_claims(namespaces, &[]),
        ryeos_engine::trust::SignerStatus::Active,
    );
    let mut record = record;
    record.event = "e".repeat(64);
    TrustStore::from_registry(node_key().verifying_key(), vec![record]).unwrap()
}

#[test]
fn a_bundle_outside_the_publishers_namespaces_is_refused_before_any_blob_moves() {
    let trust = pinned_publisher_trust(&["other"]);
    let manifest = manifest_for("demo", BODY);
    let refusal = check_publisher_namespace(&trust, &manifest).unwrap_err();
    assert_eq!(refusal.code(), "bundle_namespace_not_claimed");
    let text = refusal.to_string();
    assert!(
        text.contains("`demo`") && text.contains(&publisher_fp()),
        "{text}"
    );
    assert!(text.contains("--namespace <segment>"), "{text}");
    assert!(check_publisher_namespace(&pinned_publisher_trust(&["demo"]), &manifest).is_ok());
}

#[test]
fn the_pull_refusal_prints_the_claim_flags_as_placeholders_only() {
    let trust = TrustStore::from_registry(node_key().verifying_key(), vec![]).unwrap();
    let manifest = manifest_for("demo", BODY);
    let text = check_publisher_pinned(&trust, &manifest, &publisher_public())
        .unwrap_err()
        .to_string();
    assert!(text.contains("--namespace <segment>"), "{text}");
    assert!(
        text.contains("--runtime-authority <namespace>:<kind>"),
        "{text}"
    );
    // The bundle's own name is data the publication delivered; it never
    // fills a flag.
    assert!(!text.contains("--namespace demo"), "{text}");
}

/// The delivered fingerprint is data: the command the refusal prints carries
/// the key but only a placeholder for `--publisher`, so it does not run as
/// printed. The CLI's own parser refuses the placeholder as a fingerprint.
#[test]
fn the_printed_pin_command_does_not_run_as_printed() {
    let trust = TrustStore::from_registry(node_key().verifying_key(), vec![]).unwrap();
    let manifest = manifest_for("demo", BODY);
    let text = check_publisher_pinned(&trust, &manifest, &publisher_public())
        .unwrap_err()
        .to_string();
    let start = text.find("`ryeos trust pin").expect("the pin command") + 1;
    let command = &text[start..start + text[start..].find('`').expect("closing quote")];
    // The delivered fingerprint is never the --publisher value.
    assert!(
        !command.contains(&publisher_fp()),
        "the command carries the delivered fingerprint: {command}"
    );
    let publisher_value = command
        .split(" --publisher ")
        .nth(1)
        .expect("a --publisher value");
    assert!(publisher_value.starts_with('<'), "{command}");
    assert!(
        ryeos_engine::trust::parse_publisher_fingerprint(publisher_value).is_none(),
        "the placeholder parses as a fingerprint: {command}"
    );
}

#[test]
fn a_record_whose_publisher_key_is_not_the_manifests_publisher_is_refused_before_the_pin() {
    let mut published = published();
    let other = SigningKey::from_bytes(&[10; 32]);
    let mut record: PublicationRecord =
        serde_json::from_value(published.body["record"].clone()).unwrap();
    record.publisher_public =
        base64::engine::general_purpose::STANDARD.encode(other.verifying_key().as_bytes());
    let operator_signature = "operator-signature";
    let served = ServedPublication {
        record_hash: record.body_hash().unwrap(),
        operator_signature_digest: operator_signature_digest(operator_signature),
        node_signature: countersign(&node_key(), &record, operator_signature),
        record,
    };
    let manifest = published.body["manifest"].clone();
    published.pins.expect = served.record_hash.clone();
    published.body = serde_json::to_value(&served).unwrap();
    published.body["manifest"] = manifest;
    let refusal = verify(&published, NOW).unwrap_err();
    assert_eq!(refusal.code(), "publication_publisher_key_mismatch");
}

// ── The blob source seam ────────────────────────────────────────────

/// A blob source that returns fixed bytes for every hash.
struct FakeSource {
    bytes: Vec<u8>,
}

impl BlobSource for FakeSource {
    async fn fetch_batch(&self, hashes: &[String]) -> anyhow::Result<HashMap<String, Vec<u8>>> {
        Ok(hashes
            .iter()
            .map(|hash| (hash.clone(), self.bytes.clone()))
            .collect())
    }

    async fn stream_blob(&self, _hash: &str, _sink: &mut std::fs::File) -> anyhow::Result<u64> {
        unreachable!("the fixture blobs are small")
    }
}

#[tokio::test]
async fn blobs_from_a_source_are_hashed_and_materialised() {
    let response = export_response(&manifest_for("demo", BODY));
    let dir = tempfile::tempdir().unwrap();
    let (files, bytes) = fetch_and_materialize_files(
        &FakeSource {
            bytes: BODY.to_vec(),
        },
        &response.entries,
        dir.path(),
    )
    .await
    .expect("materialises");
    assert_eq!((files, bytes), (1, BODY.len() as u64));
    assert_eq!(std::fs::read(dir.path().join("file.txt")).unwrap(), BODY);
}

#[tokio::test]
async fn a_tampered_blob_is_a_blob_mismatch() {
    let response = export_response(&manifest_for("demo", BODY));
    let dir = tempfile::tempdir().unwrap();
    let error = fetch_and_materialize_files(
        &FakeSource {
            bytes: b"tampered, bundle\n".to_vec(),
        },
        &response.entries,
        dir.path(),
    )
    .await
    .unwrap_err();
    let refused = classify(error);
    assert!(
        matches!(&refused, HandlerError::Structured { code, .. } if code == "publication_blob_mismatch"),
        "{refused:?}"
    );
}

// ── The public fetch ────────────────────────────────────────────────

/// Serve one canned response on loopback and record the request head.
fn serve_once(response: &'static str) -> (String, Arc<Mutex<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(String::new()));
    let recorded = seen.clone();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut head = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).unwrap();
            if read == 0 {
                break;
            }
            head.extend_from_slice(&buffer[..read]);
        }
        *recorded.lock().unwrap() = String::from_utf8_lossy(&head).into_owned();
        stream.write_all(response.as_bytes()).unwrap();
    });
    (url, seen)
}

#[tokio::test]
async fn the_public_fetch_sends_no_identity() {
    let (url, seen) =
        serve_once("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    let body = PublicHttp::new(false)
        .unwrap()
        .get_bounded(&format!("{url}/public-key"), 1024)
        .await
        .unwrap();
    assert_eq!(body.as_deref(), Some(&b"ok"[..]));
    let head = seen.lock().unwrap().clone();
    let names: Vec<String> = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split(':').next())
        .filter(|name| !name.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    assert!(!names.is_empty(), "{head}");
    for name in &names {
        assert!(
            [
                "host",
                "accept",
                "accept-encoding",
                "user-agent",
                "connection"
            ]
            .contains(&name.as_str()),
            "unexpected request header `{name}` in:\n{head}"
        );
    }
    assert!(
        !head.to_ascii_lowercase().contains("cookie")
            && !head.to_ascii_lowercase().contains("authorization")
            && !head.to_ascii_lowercase().contains("x-ryeos"),
        "{head}"
    );
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let (url, seen) = serve_once(
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let refusal = PublicHttp::new(false)
        .unwrap()
        .get_bounded(&format!("{url}/published/{ID}"), 1024)
        .await
        .unwrap_err();
    assert_eq!(refusal.code(), "publication_fetch_failed");
    assert!(refusal.to_string().contains("302"), "{refusal}");
    assert!(!seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_response_longer_than_its_bound_is_cut_off() {
    let (url, _) =
        serve_once("HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world");
    let body = PublicHttp::new(false)
        .unwrap()
        .get_bounded(&format!("{url}/x"), 5)
        .await
        .unwrap();
    assert_eq!(body, None);
}

#[tokio::test]
async fn a_refusal_surfaces_the_nodes_typed_code() {
    let (url, _) = serve_once(
        "HTTP/1.1 410 Gone\r\nContent-Type: application/json\r\nContent-Length: 46\r\nConnection: close\r\n\r\n{\"error\":{\"code\":\"publication_expired\",\"x\":1}}",
    );
    let refusal = PublicHttp::new(false)
        .unwrap()
        .get_bounded(&format!("{url}/x"), 1024)
        .await
        .unwrap_err();
    assert!(refusal.to_string().contains("410"), "{refusal}");
    assert!(
        refusal.to_string().contains("publication_expired"),
        "{refusal}"
    );
}

// ── Hostnames that resolve to internal addresses ────────────────────

type LookupFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>;

/// A resolver that answers from a script, one entry per lookup (the last
/// repeats), and records every name it was asked.
fn scripted_lookup(script: Vec<Vec<SocketAddr>>) -> (Lookup, Arc<Mutex<Vec<String>>>) {
    let asked = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = asked.clone();
    let lookup: Lookup = Arc::new(move |host: String| -> LookupFuture {
        let index = {
            let mut asked = log.lock().unwrap();
            asked.push(host);
            asked.len() - 1
        };
        let answer = script[index.min(script.len() - 1)].clone();
        Box::pin(async move { Ok::<_, std::io::Error>(answer) })
    });
    (lookup, asked)
}

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse().unwrap(), port)
}

fn listener_port(url: &str) -> u16 {
    url.rsplit(':').next().unwrap().parse().unwrap()
}

#[test]
fn the_addresses_a_name_may_not_resolve_to() {
    for ip in [
        "127.0.0.1",
        "0.1.2.3",
        "10.0.0.5",
        "172.16.0.9",
        "192.168.1.1",
        "169.254.169.254",
        "100.100.100.200",
        "100.64.0.1",
        "::1",
        "fd00::1",
        "fe80::1",
        "::",
        "::ffff:10.0.0.1",
        "::ffff:127.0.0.1",
    ] {
        assert!(is_internal_ip(ip.parse().unwrap()), "{ip}");
    }
    for ip in [
        "93.184.216.34",
        "8.8.8.8",
        "2606:2800:220:1:248:1893:25c8:1946",
    ] {
        assert!(!is_internal_ip(ip.parse().unwrap()), "{ip}");
    }
}

#[tokio::test]
async fn a_name_resolving_to_a_private_address_is_refused_before_any_connect() {
    let (lookup, asked) = scripted_lookup(vec![vec![sock("10.0.0.5", 80)]]);
    let refusal = PublicHttp::with_lookup(false, lookup)
        .unwrap()
        .get_bounded("http://pull.example/public-key", 1024)
        .await
        .unwrap_err();
    assert_eq!(refusal.code(), "publication_host_internal");
    let text = refusal.to_string();
    assert!(
        text.contains("pull.example") && text.contains("10.0.0.5"),
        "{text}"
    );
    assert!(text.contains("Nothing was sent"), "{text}");
    assert_eq!(asked.lock().unwrap().as_slice(), ["pull.example"]);
}

#[tokio::test]
async fn a_name_with_one_internal_address_among_several_is_refused_whole() {
    for answer in [
        vec![sock("93.184.216.34", 80), sock("169.254.169.254", 80)],
        vec![sock("169.254.169.254", 80), sock("93.184.216.34", 80)],
        vec![sock("93.184.216.34", 80), sock("::1", 80)],
    ] {
        let (lookup, _) = scripted_lookup(vec![answer]);
        let refusal = PublicHttp::with_lookup(false, lookup)
            .unwrap()
            .get_bounded("http://mixed.example/x", 1024)
            .await
            .unwrap_err();
        assert_eq!(refusal.code(), "publication_host_internal", "{refusal}");
    }
}

#[tokio::test]
async fn an_operator_who_allowed_internal_hosts_reaches_one() {
    let (url, seen) =
        serve_once("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    let (lookup, _) = scripted_lookup(vec![vec![sock("127.0.0.1", listener_port(&url))]]);
    let body = PublicHttp::with_lookup(true, lookup)
        .unwrap()
        .get_bounded(
            &format!("http://inside.example:{}/x", listener_port(&url)),
            1024,
        )
        .await
        .unwrap();
    assert_eq!(body.as_deref(), Some(&b"ok"[..]));
    assert!(seen.lock().unwrap().contains("inside.example"));
}

#[tokio::test]
async fn a_name_that_resolves_to_nothing_is_a_fetch_failure() {
    let (lookup, _) = scripted_lookup(vec![vec![]]);
    let refusal = PublicHttp::with_lookup(false, lookup)
        .unwrap()
        .get_bounded("http://nowhere.example/x", 1024)
        .await
        .unwrap_err();
    assert_eq!(refusal.code(), "publication_fetch_failed");
}

#[tokio::test]
async fn a_redirect_to_a_private_name_is_never_followed_or_resolved() {
    let (url, _) = serve_once(
        "HTTP/1.1 302 Found\r\nLocation: http://metadata.internal.example/latest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let port = listener_port(&url);
    let (lookup, asked) = scripted_lookup(vec![vec![sock("127.0.0.1", port)]]);
    let refusal = PublicHttp::with_lookup(true, lookup)
        .unwrap()
        .get_bounded(&format!("http://first.example:{port}/published/{ID}"), 1024)
        .await
        .unwrap_err();
    assert_eq!(refusal.code(), "publication_fetch_failed");
    assert!(refusal.to_string().contains("302"), "{refusal}");
    assert_eq!(
        asked.lock().unwrap().as_slice(),
        ["first.example"],
        "the redirect target was resolved"
    );
}

#[tokio::test]
async fn the_connect_uses_the_address_that_was_checked() {
    // The name answers once with the listener's loopback address (allowed for
    // `localhost` only) and from then on with a metadata address. The first
    // request must connect to what was checked, with no second lookup; the
    // next connection resolves again and is checked afresh.
    let (url, seen) =
        serve_once("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    let port = listener_port(&url);
    let (lookup, asked) = scripted_lookup(vec![
        vec![sock("127.0.0.1", port)],
        vec![sock("169.254.169.254", port)],
    ]);
    let http = PublicHttp::with_lookup(false, lookup).unwrap();
    let body = http
        .get_bounded(&format!("http://localhost:{port}/x"), 1024)
        .await
        .unwrap();
    assert_eq!(body.as_deref(), Some(&b"ok"[..]));
    assert!(!seen.lock().unwrap().is_empty());
    assert_eq!(
        asked.lock().unwrap().len(),
        1,
        "a second lookup raced the connect"
    );
    let refusal = http
        .get_bounded(&format!("http://localhost:{port}/x"), 1024)
        .await
        .unwrap_err();
    assert_eq!(refusal.code(), "publication_host_internal", "{refusal}");
}

fn env_of(pairs: &'static [(&'static str, &'static str)]) -> EnvLookup {
    Arc::new(move |name: &str| {
        pairs
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| (*value).to_owned())
    })
}

#[tokio::test]
async fn a_host_a_proxy_would_carry_is_refused_as_unchecked() {
    let (lookup, asked) = scripted_lookup(vec![vec![sock("93.184.216.34", 443)]]);
    let http = PublicHttp::with_env(
        false,
        lookup,
        env_of(&[("HTTPS_PROXY", "http://proxy.corp:3128")]),
    )
    .unwrap();
    let refusal = http
        .get_bounded("https://pull.example/public-key", 1024)
        .await
        .unwrap_err();
    assert_eq!(refusal.code(), "publication_proxy_unchecked");
    let text = refusal.to_string();
    assert!(
        text.contains("proxy.corp:3128") && text.contains("pull.example"),
        "{text}"
    );
    assert!(
        text.contains("allow_internal=true") && text.contains("NO_PROXY"),
        "{text}"
    );
    assert!(
        asked.lock().unwrap().is_empty(),
        "nothing was resolved or sent"
    );
}

#[tokio::test]
async fn a_host_in_no_proxy_goes_direct_and_the_resolver_check_applies() {
    let (lookup, asked) = scripted_lookup(vec![vec![sock("10.0.0.5", 443)]]);
    let http = PublicHttp::with_env(
        false,
        lookup,
        env_of(&[
            ("HTTPS_PROXY", "http://proxy.corp:3128"),
            ("NO_PROXY", "pull.example"),
        ]),
    )
    .unwrap();
    let refusal = http
        .get_bounded("https://pull.example/public-key", 1024)
        .await
        .unwrap_err();
    assert_eq!(refusal.code(), "publication_host_internal", "{refusal}");
    assert_eq!(asked.lock().unwrap().as_slice(), ["pull.example"]);
}

#[tokio::test]
async fn allow_internal_accepts_a_proxied_position() {
    let (lookup, _) = scripted_lookup(vec![vec![sock("93.184.216.34", 443)]]);
    let http = PublicHttp::with_env(
        true,
        lookup,
        env_of(&[("HTTP_PROXY", "http://127.0.0.1:1")]),
    )
    .unwrap();
    // The request is attempted through the proxy (which refuses the connect):
    // the proxy check itself no longer stops it.
    let refusal = http
        .get_bounded("http://pull.example/x", 1024)
        .await
        .unwrap_err();
    assert_eq!(refusal.code(), "publication_fetch_failed", "{refusal}");
}

#[test]
fn a_refused_stage_keeps_its_typed_code_through_classify() {
    let refusal = ryeos_node::bundle_staging::StagingRefusal::NodeCount { limit: 64 };
    let error = anyhow::Error::new(super::super::remote_bundle_install::stage_refusal_error(
        &refusal,
    ));
    let HandlerError::Structured { code, status, .. } = classify(error) else {
        panic!("a structured refusal");
    };
    assert_eq!(code, "bundle_stage_node_count_cap");
    assert_eq!(status, 507);
}

/// The stage a pull makes judges the staged manifest under the publisher's
/// pin; runtime authority the pin does not grant is refused under its own
/// structured code, not as an install failure.
#[test]
fn a_pin_refusal_at_stage_keeps_its_structured_code_through_classify() {
    let trust = pinned_publisher_trust(&["demo"]);
    let manifest: ryeos_bundle::manifest::BundleManifest = serde_yaml::from_str(
        "name: demo\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\n\
         runtime_authority:\n  bundle_events:\n    - event_kind: demo.event\n      \
         operations: [append]\n",
    )
    .unwrap();
    let refusal =
        ryeos_bundle::manifest::admit_manifest_under_pin(&trust, &publisher_fp(), &manifest)
            .unwrap_err();
    let error = anyhow::Error::new(refusal).context("stage the pulled tree");
    let HandlerError::Structured { code, status, body } = classify(error) else {
        panic!("a structured refusal");
    };
    assert_eq!(code, "bundle_runtime_authority_not_admitted");
    assert_eq!(body["code"], "bundle_runtime_authority_not_admitted");
    assert_eq!(status, 422);
}

#[test]
fn a_manifest_in_the_old_format_is_refused_with_a_typed_code() {
    let mut manifest = manifest_for("demo", BODY);
    manifest.schema = ryeos_engine::trust::PUBLICATION_MANIFEST_SCHEMA_V1_REFUSED.to_owned();
    let published = published_with("demo", &manifest, NOW + 3600, &node_key());
    let refused = verify(&published, NOW).unwrap_err();
    assert_eq!(refused.code(), "publication_format_unsupported");
    let text = refused.to_string();
    assert!(text.contains("the publication manifest"), "{text}");
    assert!(text.contains("raw file modes"), "{text}");
}

#[test]
fn a_manifest_entry_with_another_mode_is_refused() {
    for mode in [0o600, 0o664, 0o4755] {
        let mut manifest = manifest_for("demo", BODY);
        manifest.entries[0].mode = mode;
        let published = published_with("demo", &manifest, NOW + 3600, &node_key());
        let refused = verify(&published, NOW).unwrap_err();
        assert_eq!(refused.code(), "publication_manifest_mismatch", "{mode:#o}");
    }
}

#[test]
fn core_is_never_pulled() {
    let refusal = refuse_core_name("core").unwrap_err();
    assert!(
        format!("{refusal:?}").contains("bundle_core_never_pulled"),
        "{refusal:?}"
    );
    refuse_core_name("core-extras").unwrap();
}

#[test]
fn the_reserved_node_bundle_id_is_never_pulled() {
    let refusal = refuse_core_name("ryeos-node").unwrap_err();
    assert!(
        format!("{refusal:?}").contains("bundle_id_reserved"),
        "{refusal:?}"
    );
}

#[test]
fn a_pull_of_a_natively_held_name_is_refused_before_any_blob_moves() {
    fn record(
        name: &str,
        lane: Option<ryeos_engine::trust::BundleLane>,
    ) -> ryeos_node_runtime::node_config_source::BundleRecord {
        ryeos_node_runtime::node_config_source::BundleRecord {
            name: name.to_owned(),
            lane,
            path: std::path::PathBuf::from(format!("/node/.ryeos/bundles/{name}")),
            source_file: std::path::PathBuf::from(format!("/node/.ryeos/node/bundles/{name}.yaml")),
        }
    }
    let laned = ryeos_engine::trust::BundleLane {
        name: ryeos_engine::trust::BUNDLE_LANE_PUBLICATION.to_owned(),
        publisher_fingerprint: "a".repeat(64),
        record_hash: "b".repeat(64),
        node_fingerprint: "c".repeat(64),
        bundle_version: "1.0.0".to_owned(),
        index_sequence: None,
    };
    let registered = vec![record("base", None), record("pulled", Some(laned))];

    let refusal = precheck_pull_name("base", &registered).unwrap_err();
    let shown = format!("{refusal:?}");
    assert!(shown.contains("bundle_name_held_by_native_lane"), "{shown}");
    assert!(shown.contains("'base'"), "{shown}");

    // A name held by a laned bundle is the install precheck's to judge, and a
    // free name passes.
    precheck_pull_name("pulled", &registered).unwrap();
    precheck_pull_name("free", &registered).unwrap();
}

#[test]
fn the_lane_receipt_says_only_what_the_node_enforces() {
    let default = lane_receipt(
        &"a".repeat(64),
        &"b".repeat(64),
        &ryeos_bundle::lane::LaneGrants::invoked_only(),
    );
    assert!(
        default.starts_with("From a publication, not a release. Publisher fp:"),
        "{default}"
    );
    assert!(default.contains(&format!("node fp:{} served them", "b".repeat(64))));
    assert!(default.contains("items that act only when invoked, under the caller's own grants"));
    assert!(!default.contains("kinds ["), "{default}");
    assert!(
        default.ends_with("and the bundle is pulled again."),
        "{default}"
    );

    let named = lane_receipt(
        &"a".repeat(64),
        &"b".repeat(64),
        &ryeos_bundle::lane::LaneGrants {
            invoked: true,
            kinds: vec!["service".to_string()],
            facets: vec![ryeos_bundle::lane::Facet::BundleEvents],
        },
    );
    assert!(
        named.contains("kinds [service], facets [bundle_events]"),
        "{named}"
    );
}

// ── The registry form ───────────────────────────────────────────────

fn indexed_entry(verified: &VerifiedPublication) -> IndexEntry {
    IndexEntry {
        lane: IndexLane::Publication,
        root_kind: PublicationRootKind::BundleExport,
        id: verified.served.record.id.clone(),
        record_hash: verified.served.record_hash.clone(),
        name: verified.manifest.bundle_name.clone(),
        version: verified.manifest.bundle_version.clone(),
        publisher: verified.manifest.publisher_fingerprint.clone(),
        requires: Vec::new(),
        not_after: verified.served.record.not_after.clone(),
    }
}

fn request(json: serde_json::Value) -> Request {
    serde_json::from_value(json).expect("a request")
}

#[test]
fn a_request_names_exactly_one_complete_form() {
    let link = json!({"source": "https://h/published/x", "node": "fp:a", "expect": "b"});
    assert!(matches!(request(link).form(), Ok(Form::Link { .. })));
    let named = json!({"source": "demo@1.2.3", "from": "r"});
    assert!(matches!(
        request(named).form(),
        Ok(Form::Registry {
            from: Some("r"),
            bundle: "demo",
            version: "1.2.3",
            update: None,
        })
    ));
    let sole = json!({"source": "demo@1.2.3"});
    assert!(matches!(
        request(sole).form(),
        Ok(Form::Registry { from: None, .. })
    ));
    for body in [
        // A link with a registry, or missing a pin.
        json!({"source": "https://h/published/x", "node": "n", "expect": "e", "from": "r"}),
        json!({"source": "https://h/published/x", "node": "n"}),
        // A name with a pin.
        json!({"source": "demo@1.0.0", "node": "n"}),
        json!({"source": "demo@1.0.0", "from": "r", "expect": "e"}),
        // A bare name: a version is required.
        json!({"source": "demo"}),
        json!({"source": "demo@"}),
        json!({"source": "@1.0.0"}),
    ] {
        let refusal = request(body.clone()).form().err().expect("refused");
        assert_eq!(refusal.code(), "publication_request_form_invalid", "{body}");
    }
    // No source, or an unknown field, is refused outright.
    assert!(serde_json::from_value::<Request>(json!({"from": "r"})).is_err());
    assert!(serde_json::from_value::<Request>(json!({"source": "d@1", "extra": 1})).is_err());
    assert!(serde_json::from_value::<Request>(json!({"source": "d@1", "registry": "r"})).is_err());
}

#[test]
fn a_link_source_that_names_a_local_file_is_refused_by_the_target_check() {
    // The form check reads only the shape: a scheme makes it a link. The
    // target check is what refuses a non-network scheme, typed, whatever
    // allow_internal says, before anything is read or fetched.
    let body = json!({
        "source": "file:///etc/passwd",
        "node": format!("fp:{}", "0".repeat(64)),
        "expect": "0".repeat(64),
    });
    let request = request(body);
    let Ok(Form::Link { url, .. }) = request.form() else {
        panic!("a source with a scheme is the link form");
    };
    for allow_internal in [false, true] {
        let refused = parse_target(url, allow_internal).unwrap_err();
        assert_eq!(refused.code(), "publication_insecure_url", "{refused}");
    }
}

#[test]
fn an_entry_that_differs_from_the_verified_record_or_manifest_is_refused() {
    let verified = verify(&published(), NOW).unwrap();
    let good = indexed_entry(&verified);
    check_entry_against_publication(&good, &verified).unwrap();
    for (field, edit) in [
        (
            "id",
            Box::new(|e: &mut IndexEntry| e.id = "22".repeat(16)) as Box<dyn Fn(&mut IndexEntry)>,
        ),
        ("publisher", Box::new(|e| e.publisher = "d".repeat(64))),
        (
            "not_after",
            Box::new(|e| e.not_after = "2031-01-01T00:00:00Z".to_owned()),
        ),
        ("name", Box::new(|e| e.name = "other".to_owned())),
        ("version", Box::new(|e| e.version = "9.9.9".to_owned())),
    ] {
        let mut entry = good.clone();
        edit(&mut entry);
        let refusal = check_entry_against_publication(&entry, &verified).unwrap_err();
        assert_eq!(
            refusal.code(),
            "index_entry_differs_from_manifest",
            "{field}"
        );
        assert!(refusal.to_string().contains(field), "{refusal}");
    }
}

#[test]
fn an_entry_that_differs_from_the_bundle_manifest_is_refused() {
    let manifest: ryeos_bundle::manifest::BundleManifest = serde_json::from_value(json!({
        "name": "demo",
        "version": "1.2.3",
        "provides_kinds": [],
        "requires_bundles": [{"name": "alpha", "version": "^1.2"}],
    }))
    .expect("a bundle manifest");
    let verified = verify(&published(), NOW).unwrap();
    let mut entry = indexed_entry(&verified);
    entry.requires = manifest.requires_bundles.clone();
    check_entry_against_bundle_manifest(&entry, &manifest).unwrap();

    let mut other = entry.clone();
    other.requires = Vec::new();
    let refusal = check_entry_against_bundle_manifest(&other, &manifest).unwrap_err();
    assert_eq!(refusal.code(), "index_entry_differs_from_manifest");
    let mut other = entry.clone();
    other.version = "1.2.4".to_owned();
    assert!(check_entry_against_bundle_manifest(&other, &manifest).is_err());
    let mut other = entry;
    other.name = "other".to_owned();
    assert!(check_entry_against_bundle_manifest(&other, &manifest).is_err());
}

#[test]
fn a_bad_entry_id_is_refused_before_a_url_is_formed() {
    let verified = verify(&published(), NOW).unwrap();
    let mut entry = indexed_entry(&verified);
    for bad in [
        "../../x",
        "11111111111111111111111111111111/blob/x",
        "",
        "ABABABABABABABABABABABABABABABAB",
    ] {
        entry.id = bad.to_owned();
        let error = entry_target("https://registry.example", &entry, false).unwrap_err();
        let HandlerError::Structured { code, .. } = error else {
            panic!("a typed refusal");
        };
        assert_eq!(code, "index_malformed", "{bad:?}");
    }
    entry.id = ID.to_owned();
    let target = entry_target("https://registry.example", &entry, false).unwrap();
    assert_eq!(target.id, ID);
    assert_eq!(target.origin, "https://registry.example");
}

#[test]
fn a_pointer_entry_set_name_never_reaches_a_bundle_name_guard() {
    let node = node_key();
    let fingerprint = node_fp();
    let entry = |root_kind: PublicationRootKind, name: &str, version: &str, byte: u8| IndexEntry {
        lane: IndexLane::for_root_kind(root_kind),
        root_kind,
        id: format!("{byte:02x}").repeat(16),
        record_hash: format!("{byte:02x}").repeat(32),
        name: name.to_owned(),
        version: version.to_owned(),
        publisher: "ab".repeat(32),
        requires: Vec::new(),
        not_after: lillux::time::iso8601_from_unix_secs(NOW + 86_400),
    };
    let index = |entries: Vec<IndexEntry>| {
        ServedIndex::sign(
            ryeos_engine::trust::PublicationIndexBody {
                schema: ryeos_engine::trust::PUBLICATION_INDEX_SCHEMA.to_owned(),
                node_fingerprint: fingerprint.clone(),
                sequence: 1,
                generated_at: lillux::time::iso8601_from_unix_secs(NOW),
                valid_until: lillux::time::iso8601_from_unix_secs(NOW + 3600),
                entries,
            },
            &node,
        )
        .unwrap()
    };

    // A pointer alone: its set name is not a bundle name the pull can
    // resolve, so nothing is handed to the name guards. `core` and a natively
    // held name are the names those guards exist for.
    for set_name in ["core", "official-set"] {
        let pointers = index(vec![entry(
            PublicationRootKind::CatalogChannelPointer,
            set_name,
            "stable",
            1,
        )]);
        pointers.verify(&node.verifying_key(), NOW + 10).unwrap();
        let refused = resolve_bundle_entry(&pointers, set_name, "stable").unwrap_err();
        let HandlerError::Structured { code, .. } = refused else {
            panic!("a typed refusal, not {refused:?}");
        };
        assert_eq!(code, "index_unknown_name", "{set_name}");
    }

    // A pointer and a bundle under one name and label: the bundle resolve
    // answers with the bundle only (the pull as a whole refuses such an index
    // as ambiguous; see `an_index_listing_a_bundle_and_a_pointer_for_one_name_is_refused`).
    let both = index(vec![
        entry(PublicationRootKind::BundleExport, "demo", "1.0.0", 2),
        entry(
            PublicationRootKind::CatalogChannelPointer,
            "demo",
            "1.0.0",
            3,
        ),
    ]);
    both.verify(&node.verifying_key(), NOW + 10).unwrap();
    let resolved = resolve_bundle_entry(&both, "demo", "1.0.0").unwrap();
    assert_eq!(resolved.root_kind, PublicationRootKind::BundleExport);
    assert_eq!(resolved.id, "02".repeat(16));

    // An entry that names the pointer's record is refused when it is compared
    // with the verified publication, before anything is staged.
    let verified = verify(&published(), NOW).unwrap();
    let mut pointer_entry = indexed_entry(&verified);
    pointer_entry.root_kind = PublicationRootKind::CatalogChannelPointer;
    pointer_entry.lane = IndexLane::Native;
    assert_eq!(
        check_entry_against_publication(&pointer_entry, &verified)
            .unwrap_err()
            .code(),
        "index_entry_differs_from_manifest"
    );
}

#[test]
fn a_pointer_record_is_refused_by_the_pull_typed() {
    let mut published = published();
    published.body["record"]["root"] = json!({
        "kind": "catalog_channel_pointer",
        "pointer_hash": "c".repeat(64),
    });
    let refusal = verify(&published, NOW).unwrap_err();
    assert_eq!(refusal.code(), "publication_root_kind_unsupported");
}

// ── The native lane: a catalog channel pointer ──────────────────────

mod native {
    use super::*;
    use ryeos_engine::trust::{
        CatalogChannelPointerBody, ChannelPointerCoordinate, PUBLICATION_INDEX_SCHEMA,
        PublicationIndexBody, SignedCatalogChannelPointer, SignerRecord, SignerRole, SignerScope,
        SignerStatus,
    };
    use std::collections::BTreeSet;
    use std::path::Path;

    use crate::handlers::bundle_pull::channel::{
        ChannelKey, NATIVE_STAGE_STATEMENT, ResolvedChannel, admit_pointer,
        advance_channel_high_water, check_pointer_current, read_channel_high_water, receipt,
        resolve_channel, validate_segment, verify_pointer_record,
    };

    const NAMESPACE: &str = "official";
    const SET: &str = "core-set";
    const CHANNEL: &str = "stable";
    const POINTER_ID: &str = "22222222222222222222222222222222";

    fn catalog_key() -> SigningKey {
        SigningKey::from_bytes(&[41; 32])
    }

    /// A publisher the node trusts that is not the catalog publisher.
    fn other_key() -> SigningKey {
        SigningKey::from_bytes(&[43; 32])
    }

    fn fp_of(key: &SigningKey) -> String {
        compute_fingerprint(&key.verifying_key())
    }

    fn public_of(key: &SigningKey) -> String {
        base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes())
    }

    fn iso(secs: u64) -> String {
        lillux::time::iso8601_from_unix_secs(secs)
    }

    fn trust_with(keys: &[&SigningKey]) -> TrustStore {
        trust_with_records(
            keys.iter()
                .map(|key| (*key, SignerRole::Publisher, SignerStatus::Active))
                .collect(),
        )
    }

    /// A trust store holding each key as a record in the given role and
    /// status, every one with a scope that admits bundle manifests.
    fn trust_with_records(keys: Vec<(&SigningKey, SignerRole, SignerStatus)>) -> TrustStore {
        let records = keys
            .into_iter()
            .map(|(key, role, status)| {
                let mut record = SignerRecord::new(
                    &key.verifying_key(),
                    "test",
                    role,
                    SignerScope::publisher_default(),
                    status,
                );
                record.event = "e".repeat(64);
                record
            })
            .collect();
        TrustStore::from_registry(node_key().verifying_key(), records)
            .expect("a test trust store")
            .with_succession_chain(&[])
    }

    fn coordinate() -> ChannelPointerCoordinate {
        ChannelPointerCoordinate {
            catalog_publication_attestation_hash: "1".repeat(64),
            catalog_publication_hash: "2".repeat(64),
            catalog_snapshot_hash: "3".repeat(64),
            set_attestation_hash: "4".repeat(64),
            set_hash: "5".repeat(64),
        }
    }

    fn signed_pointer(
        key: &SigningKey,
        set: &str,
        sequence: u64,
        not_after: u64,
    ) -> SignedCatalogChannelPointer {
        SignedCatalogChannelPointer::sign(
            CatalogChannelPointerBody::new(
                NAMESPACE,
                set,
                CHANNEL,
                coordinate(),
                sequence,
                &iso(not_after),
            ),
            key,
        )
        .unwrap()
    }

    fn pointer_record(
        pointer: &SignedCatalogChannelPointer,
        key: &SigningKey,
        set: &str,
        not_after: u64,
    ) -> PublicationRecord {
        PublicationRecord::new_channel_pointer(
            POINTER_ID,
            "nonce",
            &node_fp(),
            &pointer.content_hash().unwrap(),
            set,
            &public_of(key),
            CHANNEL,
            &iso(not_after),
            &iso(NOW),
            1 << 20,
        )
    }

    fn pointer_entry(
        record: &PublicationRecord,
        pointer: &SignedCatalogChannelPointer,
    ) -> IndexEntry {
        IndexEntry {
            lane: IndexLane::Native,
            root_kind: PublicationRootKind::CatalogChannelPointer,
            id: record.id.clone(),
            record_hash: record.body_hash().unwrap(),
            name: record.bundle_name.clone(),
            version: record.version.clone(),
            publisher: pointer.publisher.clone(),
            requires: Vec::new(),
            not_after: record.not_after.clone(),
        }
    }

    fn bundle_entry(name: &str, version: &str, byte: u8) -> IndexEntry {
        IndexEntry {
            lane: IndexLane::Publication,
            root_kind: PublicationRootKind::BundleExport,
            id: format!("{byte:02x}").repeat(16),
            record_hash: format!("{byte:02x}").repeat(32),
            name: name.to_owned(),
            version: version.to_owned(),
            publisher: "ab".repeat(32),
            requires: Vec::new(),
            not_after: iso(NOW + 86_400),
        }
    }

    fn signed_index(entries: Vec<IndexEntry>) -> ServedIndex {
        ServedIndex::sign(
            PublicationIndexBody {
                schema: PUBLICATION_INDEX_SCHEMA.to_owned(),
                node_fingerprint: node_fp(),
                sequence: 1,
                generated_at: iso(NOW),
                valid_until: iso(NOW + 3600),
                entries,
            },
            &node_key(),
        )
        .unwrap()
    }

    fn structured(error: HandlerError) -> (String, u16, String) {
        let HandlerError::Structured { code, status, body } = error else {
            panic!("a typed refusal, not {error:?}");
        };
        let text = body["error"].as_str().unwrap_or_default().to_owned();
        (code, status, text)
    }

    /// Serve fixed bodies by exact path on loopback until the process ends.
    fn serve_routes(routes: Vec<(String, Vec<u8>)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut head = Vec::new();
                let mut buffer = [0_u8; 1024];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => head.extend_from_slice(&buffer[..read]),
                    }
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let path = text
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_owned();
                let response = match routes.iter().find(|(route, _)| *route == path) {
                    Some((_, body)) => {
                        let mut response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        response.extend_from_slice(body);
                        response
                    }
                    None => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                };
                let _ = stream.write_all(&response);
            }
        });
        origin
    }

    /// A registry serving one pointer record and its pointer blob.
    struct Registry {
        target: PullTarget,
        pins: Pins,
        indexed: IndexedPull,
        key_doc: PublicKeyDoc,
    }

    fn registry(pointer: &SignedCatalogChannelPointer, record: &PublicationRecord) -> Registry {
        let operator_signature = "operator-signature";
        let served = ServedPublication {
            record_hash: record.body_hash().unwrap(),
            operator_signature_digest: operator_signature_digest(operator_signature),
            node_signature: countersign(&node_key(), record, operator_signature),
            record: record.clone(),
        };
        let mut describe = serde_json::to_value(&served).unwrap();
        describe["pointer"] = json!({});
        let pointer_hash = pointer.content_hash().unwrap();
        let origin = serve_routes(vec![
            (
                format!("/published/{POINTER_ID}"),
                serde_json::to_vec(&describe).unwrap(),
            ),
            (
                format!("/published/{POINTER_ID}/blob/{pointer_hash}"),
                pointer.canonical_bytes().unwrap(),
            ),
        ]);
        Registry {
            target: PullTarget {
                origin,
                id: POINTER_ID.to_owned(),
            },
            pins: Pins {
                node: node_fp(),
                expect: served.record_hash,
            },
            indexed: IndexedPull {
                registry: "official".to_owned(),
                sequence: 1,
                entry: pointer_entry(record, pointer),
            },
            key_doc: key_doc(&node_fp()),
        }
    }

    fn catalog_publisher(key: &SigningKey) -> impl Fn(&str) -> Option<String> {
        let fingerprint = fp_of(key);
        move |namespace| (namespace == NAMESPACE).then(|| fingerprint.clone())
    }

    fn app_root() -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(root.path().join(".ryeos/state")).unwrap();
        root
    }

    fn tree(root: &Path) -> BTreeSet<String> {
        fn walk(dir: &Path, root: &Path, found: &mut BTreeSet<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                found.insert(path.strip_prefix(root).unwrap().display().to_string());
                if path.is_dir() {
                    walk(&path, root, found);
                }
            }
        }
        let mut found = BTreeSet::new();
        walk(root, root, &mut found);
        found
    }

    async fn resolve(
        registry: &Registry,
        root: &Path,
        publisher: &(dyn Fn(&str) -> Option<String> + Sync),
        trust: &TrustStore,
    ) -> HandlerResult<ResolvedChannel> {
        resolve_channel(
            &PublicHttp::new(false).unwrap(),
            &registry.key_doc,
            &registry.pins,
            &registry.target,
            &registry.indexed,
            root,
            publisher,
            trust,
        )
        .await
    }

    #[test]
    fn unknown_and_unpublished_channel_answer_the_same_refusal() {
        let key = catalog_key();
        let pointer = signed_pointer(&key, SET, 3, NOW + 3600);
        let record = pointer_record(&pointer, &key, SET, NOW + 3600);
        let entry = pointer_entry(&record, &pointer);
        let index = signed_index(vec![entry.clone()]);
        assert_eq!(
            select_entry(&index, SET, CHANNEL).unwrap().root_kind,
            PublicationRootKind::CatalogChannelPointer
        );

        // A set the index lists with another channel, and a set it does not
        // list at all.
        let unpublished = structured(select_entry(&index, SET, "beta").unwrap_err());
        let unknown_set = structured(select_entry(&index, "nothing", "stable").unwrap_err());
        // A pointer this node refuses to rely on.
        let trust = trust_with(&[&key]);
        assert!(
            admit_pointer(
                &pointer.canonical_bytes().unwrap(),
                &record,
                &entry,
                &|_| None,
                &trust
            )
            .is_err()
        );
        let refused = structured(
            PullRefusal::ChannelUnknown {
                name: SET.to_owned(),
                version: CHANNEL.to_owned(),
            }
            .into_handler_error(),
        );

        for (code, status, _) in [&unpublished, &unknown_set, &refused] {
            assert_eq!(code, "catalog_channel_unknown");
            assert_eq!(*status, 422);
        }
        // The text differs only in the name the caller typed.
        let strip = |(_, _, text): &(String, u16, String), name: &str| {
            text.replace(&format!("{name}@"), "<name>@")
        };
        assert_eq!(
            strip(&unpublished, SET).replace("@beta", "@<label>"),
            strip(&unknown_set, "nothing").replace("@stable", "@<label>")
        );
        // A bundle listed under other versions keeps its own refusal.
        let with_bundle = signed_index(vec![bundle_entry("demo", "1.0.0", 1)]);
        let (code, _, _) = structured(select_entry(&with_bundle, "demo", "2.0.0").unwrap_err());
        assert_eq!(code, "index_unknown_version");
    }

    #[test]
    fn an_index_listing_a_bundle_and_a_pointer_for_one_name_is_refused() {
        let key = catalog_key();
        let pointer = signed_pointer(&key, "demo", 3, NOW + 3600);
        let record = pointer_record(&pointer, &key, "demo", NOW + 3600);
        let mut entry = pointer_entry(&record, &pointer);
        entry.version = "1.0.0".to_owned();
        let index = signed_index(vec![bundle_entry("demo", "1.0.0", 1), entry]);
        let (code, status, _) = structured(select_entry(&index, "demo", "1.0.0").unwrap_err());
        assert_eq!(code, "index_name_ambiguous");
        assert_eq!(status, 422);
    }

    #[test]
    fn a_qualified_product_entry_is_refused_by_its_kind() {
        let mut entry = bundle_entry(
            "python-runtime",
            "runtime_to_qualified_runtime+gnu-python",
            2,
        );
        entry.root_kind = PublicationRootKind::QualifiedProduct;
        entry.lane = ryeos_engine::trust::IndexLane::Native;
        let index = signed_index(vec![entry]);
        let (code, status, _) = structured(
            select_entry(
                &index,
                "python-runtime",
                "runtime_to_qualified_runtime+gnu-python",
            )
            .unwrap_err(),
        );
        assert_eq!(
            (code.as_str(), status),
            ("publication_root_kind_unsupported", 422)
        );
    }

    #[tokio::test]
    async fn pointer_signed_by_another_publisher_refused_as_unknown() {
        let catalog = catalog_key();
        let other = other_key();
        let trust = trust_with(&[&catalog, &other]);
        let policy = catalog_publisher(&catalog);

        // Signed by a publisher this node trusts, but not the one its policy
        // names for the namespace.
        let pointer = signed_pointer(&other, SET, 3, NOW + 3600);
        let record = pointer_record(&pointer, &other, SET, NOW + 3600);
        let entry = pointer_entry(&record, &pointer);
        let bytes = pointer.canonical_bytes().unwrap();
        assert_eq!(
            admit_pointer(&bytes, &record, &entry, &policy, &trust)
                .unwrap_err()
                .code(),
            "catalog_channel_unknown"
        );

        // The named publisher's pointer is admitted; the same pointer is not
        // when the key is missing from the trust store, when the policy names
        // another namespace, or when the record names another key.
        let pointer = signed_pointer(&catalog, SET, 3, NOW + 3600);
        let record = pointer_record(&pointer, &catalog, SET, NOW + 3600);
        let entry = pointer_entry(&record, &pointer);
        let bytes = pointer.canonical_bytes().unwrap();
        assert!(admit_pointer(&bytes, &record, &entry, &policy, &trust).is_ok());
        let unpinned = trust_with(&[&other]);
        assert_eq!(
            admit_pointer(&bytes, &record, &entry, &policy, &unpinned)
                .unwrap_err()
                .code(),
            "publication_publisher_unpinned"
        );
        let unknown = |result: Result<SignedCatalogChannelPointer, PullRefusal>| {
            result.map(|_| ()).unwrap_err().code()
        };
        assert_eq!(
            unknown(admit_pointer(&bytes, &record, &entry, &|_| None, &trust)),
            "catalog_channel_unknown"
        );
        let wrong_key_record = pointer_record(&pointer, &other, SET, NOW + 3600);
        assert_eq!(
            unknown(admit_pointer(
                &bytes,
                &wrong_key_record,
                &entry,
                &policy,
                &trust
            )),
            "catalog_channel_unknown"
        );
        let mut disagreeing = entry.clone();
        disagreeing.publisher = fp_of(&other);
        assert_eq!(
            unknown(admit_pointer(
                &bytes,
                &record,
                &disagreeing,
                &policy,
                &trust
            )),
            "catalog_channel_unknown"
        );

        // Through the whole resolve, the answer is the one channel refusal.
        let now = lillux::time::unix_secs_now();
        let forged = signed_pointer(&other, SET, 3, now + 3600);
        let forged_record = pointer_record(&forged, &other, SET, now + 3600);
        let served = registry(&forged, &forged_record);
        let root = app_root();
        let (code, status, _) = structured(
            resolve(&served, root.path(), &policy, &trust)
                .await
                .unwrap_err(),
        );
        assert_eq!((code.as_str(), status), ("catalog_channel_unknown", 422));
    }

    #[test]
    fn a_pointer_from_a_catalog_publisher_without_standing_is_refused_by_its_code() {
        let catalog = catalog_key();
        let policy = catalog_publisher(&catalog);
        let pointer = signed_pointer(&catalog, SET, 3, NOW + 3600);
        let record = pointer_record(&pointer, &catalog, SET, NOW + 3600);
        let entry = pointer_entry(&record, &pointer);
        let bytes = pointer.canonical_bytes().unwrap();
        for (role, status, code) in [
            (
                SignerRole::Publisher,
                SignerStatus::Retired,
                "trust_signer_retired",
            ),
            (
                SignerRole::Publisher,
                SignerStatus::Revoked,
                "publication_publisher_revoked",
            ),
            (
                SignerRole::Operator,
                SignerStatus::Active,
                "publication_publisher_unpinned",
            ),
            (
                SignerRole::ProjectAuthor,
                SignerStatus::Active,
                "publication_publisher_unpinned",
            ),
        ] {
            let trust = trust_with_records(vec![(&catalog, role, status)]);
            let refusal = admit_pointer(&bytes, &record, &entry, &policy, &trust).unwrap_err();
            assert_eq!(refusal.code(), code, "{role:?} {status:?}");
            let (structured_code, status_code, _) = structured(refusal.into_handler_error());
            assert_eq!(structured_code, code, "{role:?} {status:?}");
            assert_eq!(status_code, 422);
        }
        // The same key active in the publisher role admits the pointer.
        let trust = trust_with_records(vec![(
            &catalog,
            SignerRole::Publisher,
            SignerStatus::Active,
        )]);
        assert!(admit_pointer(&bytes, &record, &entry, &policy, &trust).is_ok());
    }

    #[tokio::test]
    async fn expired_pointer_refused() {
        let key = catalog_key();
        let trust = trust_with(&[&key]);
        let policy = catalog_publisher(&key);
        let now = lillux::time::unix_secs_now();
        // The record is live; the pointer it names is past not_after and the
        // index's clock skew.
        let pointer = signed_pointer(&key, SET, 3, now - 3000);
        let record = pointer_record(&pointer, &key, SET, now + 3600);
        let served = registry(&pointer, &record);
        let root = app_root();
        let (code, status, _) = structured(
            resolve(&served, root.path(), &policy, &trust)
                .await
                .unwrap_err(),
        );
        assert_eq!((code.as_str(), status), ("catalog_channel_expired", 422));

        // Inside the skew the pointer is still current.
        let recent = signed_pointer(&key, SET, 3, now - 100);
        let channel = ChannelKey::for_pointer(&node_fp(), &recent).unwrap();
        check_pointer_current(&recent, &channel, None, now).unwrap();
    }

    #[tokio::test]
    async fn lower_sequence_than_high_water_refused() {
        let key = catalog_key();
        let trust = trust_with(&[&key]);
        let policy = catalog_publisher(&key);
        let now = lillux::time::unix_secs_now();
        let root = app_root();
        let channel = ChannelKey::new(&node_fp(), NAMESPACE, SET, CHANNEL).unwrap();
        assert_eq!(
            read_channel_high_water(root.path(), &channel).unwrap(),
            None
        );
        // No channel admitted yet: the sweep has no channel roots.
        assert!(
            super::super::channel::staged_channel_roots(root.path())
                .unwrap()
                .is_empty()
        );
        advance_channel_high_water(root.path(), &channel, 5, &"a".repeat(64)).unwrap();

        let resolve_at = |sequence: u64| {
            let pointer = signed_pointer(&key, SET, sequence, now + 3600);
            let record = pointer_record(&pointer, &key, SET, now + 3600);
            registry(&pointer, &record)
        };
        let lower = resolve_at(4);
        let (code, status, text) = structured(
            resolve(&lower, root.path(), &policy, &trust)
                .await
                .unwrap_err(),
        );
        assert_eq!(
            (code.as_str(), status),
            ("catalog_channel_rollback_refused", 422)
        );
        assert!(
            text.contains("sequence 4") && text.contains("below the 5"),
            "{text}"
        );
        // Refusing writes nothing: the high-water is as it was.
        assert_eq!(
            read_channel_high_water(root.path(), &channel).unwrap(),
            Some(5)
        );

        // The same sequence and a higher one resolve.
        for sequence in [5, 6] {
            let served = resolve_at(sequence);
            let resolved = resolve(&served, root.path(), &policy, &trust)
                .await
                .unwrap();
            assert_eq!(resolved.sequence, sequence);
        }

        // The high-water never moves down, and its file and directories are
        // private.
        advance_channel_high_water(root.path(), &channel, 3, &"a".repeat(64)).unwrap();
        assert_eq!(
            read_channel_high_water(root.path(), &channel).unwrap(),
            Some(5)
        );
        advance_channel_high_water(root.path(), &channel, 7, &"a".repeat(64)).unwrap();
        assert_eq!(
            read_channel_high_water(root.path(), &channel).unwrap(),
            Some(7)
        );
        // One sequence names one coordinate: a second coordinate at the
        // stored sequence is refused, the same one is accepted again.
        advance_channel_high_water(root.path(), &channel, 7, &"a".repeat(64)).unwrap();
        let error =
            advance_channel_high_water(root.path(), &channel, 7, &"b".repeat(64)).unwrap_err();
        assert_eq!(error.code(), "catalog_channel_equivocation_refused");
        // The sweep keeps the admitted coordinate's closure.
        assert_eq!(
            super::super::channel::staged_channel_roots(root.path()).unwrap(),
            std::collections::BTreeSet::from(["a".repeat(64)])
        );
        let file = channel.path(root.path());
        assert_eq!(
            file,
            root.path().join(format!(
                ".ryeos/state/registry-channels/{}/{NAMESPACE}/{SET}/{CHANNEL}.json",
                node_fp()
            ))
        );
        assert_eq!(
            lillux::permission_mode_for_test(&file).unwrap() & 0o777,
            0o600
        );
        for directory in file.ancestors().skip(1).take(4) {
            assert_eq!(
                lillux::permission_mode_for_test(directory).unwrap() & 0o777,
                0o700,
                "{}",
                directory.display()
            );
        }

        // A high-water file that cannot be read is refused, never reset.
        std::fs::write(&file, b"not json").unwrap();
        let error = read_channel_high_water(root.path(), &channel).unwrap_err();
        assert_eq!(error.code(), "catalog_channel_high_water_unusable");
        let served = resolve_at(9);
        let (code, status, _) = structured(
            resolve(&served, root.path(), &policy, &trust)
                .await
                .unwrap_err(),
        );
        assert_eq!(
            (code.as_str(), status),
            ("catalog_channel_high_water_unusable", 500)
        );
    }

    #[tokio::test]
    async fn resolve_only_writes_nothing() {
        let key = catalog_key();
        let trust = trust_with(&[&key]);
        let policy = catalog_publisher(&key);
        let now = lillux::time::unix_secs_now();
        let pointer = signed_pointer(&key, SET, 3, now + 3600);
        let record = pointer_record(&pointer, &key, SET, now + 3600);
        let served = registry(&pointer, &record);
        let root = app_root();
        let before = tree(root.path());

        let resolved = resolve(&served, root.path(), &policy, &trust)
            .await
            .unwrap();
        assert_eq!(tree(root.path()), before, "resolving wrote to the app root");
        assert!(!root.path().join(".ryeos/state/registry-channels").exists());

        let answer = receipt(
            "native_channel_resolved",
            &resolved,
            &served.indexed,
            &served.target,
            &served.pins,
        );
        assert_eq!(answer["status"], "native_channel_resolved");
        assert_eq!(answer["set"], SET);
        assert_eq!(answer["channel"], CHANNEL);
        assert_eq!(answer["sequence"], 3);
        assert_eq!(answer["registry_node"], node_fp());
        let hashes = &answer["coordinate"];
        for (field, digit) in [
            ("catalog_publication_attestation_hash", "1"),
            ("catalog_publication_hash", "2"),
            ("catalog_snapshot_hash", "3"),
            ("set_attestation_hash", "4"),
            ("set_hash", "5"),
        ] {
            assert_eq!(hashes[field], digit.repeat(64), "{field}");
        }
        assert!(answer.get("statement").is_none(), "{answer}");

        // The staged receipt states the apply and the replay gap.
        let staged = receipt(
            "native_install_staged",
            &resolved,
            &served.indexed,
            &served.target,
            &served.pins,
        );
        assert_eq!(staged["status"], "native_install_staged");
        assert_eq!(staged["statement"], NATIVE_STAGE_STATEMENT);
        assert!(NATIVE_STAGE_STATEMENT.contains("node.bundle-set.update"));
        assert!(NATIVE_STAGE_STATEMENT.contains("accepted once"));

        // A request that resolves only is a request field; a link pull and a
        // bundle name refuse it.
        let flag = request(json!({"source": "core-set@stable", "resolve_only": true}));
        assert!(flag.resolve_only);
        assert!(!request(json!({"source": "core-set@stable"})).resolve_only);
    }

    #[tokio::test]
    async fn a_pointer_set_name_never_reaches_a_bundle_name_guard() {
        // The names the bundle guards exist for resolve natively as set names:
        // `core` is refused by the bundle guard and not by the pointer path.
        assert!(refuse_core_name("core").is_err());
        let key = catalog_key();
        let trust = trust_with(&[&key]);
        let policy = catalog_publisher(&key);
        let now = lillux::time::unix_secs_now();
        let pointer = signed_pointer(&key, "core", 3, now + 3600);
        let record = pointer_record(&pointer, &key, "core", now + 3600);
        let index = signed_index(vec![pointer_entry(&record, &pointer)]);
        let entry = select_entry(&index, "core", CHANNEL).unwrap();
        assert_eq!(entry.root_kind, PublicationRootKind::CatalogChannelPointer);
        let served = registry(&pointer, &record);
        let root = app_root();
        let resolved = resolve(&served, root.path(), &policy, &trust)
            .await
            .unwrap();
        assert_eq!(
            resolved.key,
            ChannelKey::new(&node_fp(), NAMESPACE, "core", CHANNEL).unwrap()
        );

        // And the pointer path names none of the bundle-name guards.
        let source = include_str!("channel.rs");
        for guard in [
            "refuse_core_name",
            "precheck_pull_name",
            "bundle_name_held_by_native_lane",
            "refuse_laned_replacement",
            "validate_name",
            "precheck_install",
        ] {
            assert!(!source.contains(guard), "channel.rs names {guard}");
        }
    }

    #[test]
    fn a_pointer_record_must_be_a_pointer_record() {
        // A bundle record has no pointer disclosure and is not read here.
        let published = published();
        assert_eq!(
            verify_pointer_record(
                &published.body,
                &node_key().verifying_key(),
                &published.pins,
                NOW
            )
            .unwrap_err()
            .code(),
            "publication_malformed"
        );
        let mut with_disclosure = published.body.clone();
        with_disclosure["pointer"] = json!({});
        with_disclosure.as_object_mut().unwrap().remove("manifest");
        assert_eq!(
            verify_pointer_record(
                &with_disclosure,
                &node_key().verifying_key(),
                &published.pins,
                NOW
            )
            .unwrap_err()
            .code(),
            "publication_root_kind_unsupported"
        );
    }

    #[test]
    fn high_water_path_segments_are_validated() {
        let long = "a".repeat(129);
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "/a",
            "a\\b",
            "a\0b",
            "x..y",
            "../etc",
            long.as_str(),
        ] {
            assert!(validate_segment("name", bad).is_err(), "{bad:?}");
            assert!(
                ChannelKey::new(&node_fp(), bad, SET, CHANNEL).is_err(),
                "namespace {bad:?}"
            );
            assert!(
                ChannelKey::new(&node_fp(), NAMESPACE, bad, CHANNEL).is_err(),
                "set {bad:?}"
            );
            assert!(
                ChannelKey::new(&node_fp(), NAMESPACE, SET, bad).is_err(),
                "channel {bad:?}"
            );
        }
        let longest = "a".repeat(128);
        for good in [
            "core-set",
            "stable",
            "1.0.0",
            "a_b",
            ".hidden",
            longest.as_str(),
        ] {
            validate_segment("name", good).unwrap();
        }
        // The registry node is a fingerprint, not a name.
        assert!(ChannelKey::new("registry", NAMESPACE, SET, CHANNEL).is_err());
        assert!(
            ChannelKey::new(&format!("../{}", "a".repeat(61)), NAMESPACE, SET, CHANNEL).is_err()
        );
        // A refused segment never forms a path under the root.
        let root = app_root();
        assert!(ChannelKey::new(&node_fp(), "..", SET, CHANNEL).is_err());
        assert_eq!(
            tree(root.path()),
            BTreeSet::from([".ryeos".to_owned(), ".ryeos/state".to_owned()])
        );
    }
}

// ── An update through the registry form ────────────────────────────

fn marker(version: &str, record: char, sequence: Option<u64>) -> ryeos_engine::trust::BundleLane {
    ryeos_engine::trust::BundleLane {
        name: ryeos_engine::trust::BUNDLE_LANE_PUBLICATION.to_owned(),
        publisher_fingerprint: "a".repeat(64),
        record_hash: record.to_string().repeat(64),
        node_fingerprint: "c".repeat(64),
        bundle_version: version.to_owned(),
        index_sequence: sequence,
    }
}

fn target(version: &str, record: char, sequence: Option<u64>) -> LaneCoordinate {
    lane_update::coordinate(&marker(version, record, sequence))
}

type Dependents = Vec<(
    String,
    Vec<ryeos_engine::bundle_requirement::BundleRequirement>,
)>;

const ORDINARY: Update = Update {
    allow_rollback: false,
};
const ROLLBACK: Update = Update {
    allow_rollback: true,
};

fn refused_code(result: HandlerResult<PullUpdate>) -> String {
    match result.expect_err("the update is refused") {
        HandlerError::Structured { code, status, .. } => {
            assert_eq!(status, 409);
            code
        }
        other => panic!("not a typed refusal: {other:?}"),
    }
}

#[test]
fn a_newer_version_from_the_same_publisher_and_node_is_staged_as_a_replacement() {
    let verdict = judge_update_held(
        Held::Laned(marker("1.0.0", 'd', Some(3))),
        "demo",
        &target("1.1.0", 'e', Some(4)),
        &Dependents::new(),
        ORDINARY,
    )
    .unwrap();
    assert_eq!(
        verdict,
        PullUpdate::Replace {
            installed_version: "1.0.0".to_owned()
        }
    );
}

#[test]
fn a_version_not_above_the_installed_one_is_refused_unless_rolled_back() {
    let held = || Held::Laned(marker("1.1.0", 'd', Some(3)));
    let older = target("1.0.0", 'e', Some(3));
    assert_eq!(
        refused_code(judge_update_held(
            held(),
            "demo",
            &older,
            &Dependents::new(),
            ORDINARY
        )),
        "update_rollback_refused"
    );
    assert_eq!(
        judge_update_held(held(), "demo", &older, &Dependents::new(), ROLLBACK).unwrap(),
        PullUpdate::Replace {
            installed_version: "1.1.0".to_owned()
        }
    );
}

#[test]
fn allow_rollback_lifts_only_the_version_order() {
    let held = || Held::Laned(marker("1.1.0", 'd', Some(3)));
    let judged = |target: LaneCoordinate| {
        refused_code(judge_update_held(
            held(),
            "demo",
            &target,
            &Dependents::new(),
            ROLLBACK,
        ))
    };
    let mut other_publisher = target("1.0.0", 'e', Some(3));
    other_publisher.publisher_fingerprint = "e".repeat(64);
    assert_eq!(judged(other_publisher), "publication_publisher_changed");
    let mut other_node = target("1.0.0", 'e', Some(3));
    other_node.node_fingerprint = "e".repeat(64);
    assert_eq!(judged(other_node), "publication_node_changed");
    assert_eq!(
        judged(target("1.0.0", 'e', Some(2))),
        "update_index_rollback_refused"
    );
    assert_eq!(
        judged(target("1.0.0", 'e', None)),
        "update_index_rollback_refused"
    );
    // The installed version again under another record is equivocation.
    assert_eq!(
        judged(target("1.1.0", 'f', Some(3))),
        "update_equivocation_refused"
    );
}

#[test]
fn an_update_changing_publisher_or_node_is_refused_without_a_rollback_too() {
    let held = || Held::Laned(marker("1.0.0", 'd', Some(3)));
    let mut other_publisher = target("1.1.0", 'e', Some(4));
    other_publisher.publisher_fingerprint = "e".repeat(64);
    assert_eq!(
        refused_code(judge_update_held(
            held(),
            "demo",
            &other_publisher,
            &Dependents::new(),
            ORDINARY
        )),
        "publication_publisher_changed"
    );
    let mut other_node = target("1.1.0", 'e', Some(4));
    other_node.node_fingerprint = "e".repeat(64);
    assert_eq!(
        refused_code(judge_update_held(
            held(),
            "demo",
            &other_node,
            &Dependents::new(),
            ORDINARY
        )),
        "publication_node_changed"
    );
}

#[test]
fn the_installed_record_again_answers_already_current() {
    let verdict = judge_update_held(
        Held::Laned(marker("1.0.0", 'd', Some(3))),
        "demo",
        &target("1.0.0", 'd', Some(5)),
        &Dependents::new(),
        ORDINARY,
    )
    .unwrap();
    assert_eq!(
        verdict,
        PullUpdate::AlreadyCurrent {
            version: "1.0.0".to_owned()
        }
    );
    let answer = already_current_answer("demo", "1.0.0", &"d".repeat(64));
    assert_eq!(answer["status"], "already_current");
    assert_eq!(answer["staged"], false);
}

#[test]
fn an_update_of_a_native_or_absent_name_is_refused() {
    let judged = |held: Held| match judge_update_held(
        held,
        "demo",
        &target("1.1.0", 'e', Some(4)),
        &Dependents::new(),
        ORDINARY,
    )
    .expect_err("refused")
    {
        HandlerError::Structured { code, .. } => code,
        other => panic!("not a typed refusal: {other:?}"),
    };
    assert_eq!(judged(Held::Native), "bundle_name_held_by_native_lane");
    assert_eq!(judged(Held::Absent), "bundle_not_installed");
}

#[test]
fn an_update_that_strands_a_dependent_is_refused_naming_it() {
    let requires = |name: &str, version: &str| {
        vec![ryeos_engine::bundle_requirement::BundleRequirement {
            name: name.to_owned(),
            version: version.to_owned(),
        }]
    };
    let dependents: Dependents = vec![
        ("site".to_owned(), requires("demo", "^1.0")),
        ("unrelated".to_owned(), requires("other", "^9.0")),
    ];
    let held = || Held::Laned(marker("1.0.0", 'd', Some(3)));
    let error = judge_update_held(
        held(),
        "demo",
        &target("2.0.0", 'e', Some(4)),
        &dependents,
        ORDINARY,
    )
    .expect_err("stranded");
    let HandlerError::Structured { code, body, .. } = error else {
        panic!("not a typed refusal");
    };
    assert_eq!(code, "update_strands_dependent");
    assert!(body["error"].as_str().unwrap().contains("`site`"), "{body}");
    // A version the dependent's requirement still admits is staged.
    assert!(
        judge_update_held(
            held(),
            "demo",
            &target("1.4.0", 'e', Some(4)),
            &dependents,
            ORDINARY
        )
        .is_ok()
    );
}

#[test]
fn replace_is_a_pull_by_name_and_allow_rollback_needs_it() {
    let form = |body: serde_json::Value| request(body).form().map(|_| ());
    let update = |body: serde_json::Value| match request(body).form() {
        Ok(Form::Registry { update, .. }) => update,
        _ => panic!("not the registry form"),
    };
    assert_eq!(update(json!({"source": "demo@1.1.0"})), None);
    assert_eq!(
        update(json!({"source": "demo@1.1.0", "replace": true})),
        Some(ORDINARY)
    );
    assert_eq!(
        update(json!({"source": "demo@1.0.0", "replace": true, "allow_rollback": true})),
        Some(ROLLBACK)
    );
    for body in [
        json!({"source": "demo@1.0.0", "allow_rollback": true}),
        json!({"source": "https://h/published/x", "node": "n", "expect": "e", "replace": true}),
    ] {
        let refusal = form(body.clone()).expect_err("refused");
        assert_eq!(refusal.code(), "publication_request_form_invalid", "{body}");
    }
}

fn manifest_text(requires_kinds: &str) -> String {
    format!("name: demo\nversion: 1.1.0\nprovides_kinds: []\nrequires_kinds: {requires_kinds}\n")
}

fn parsed_manifest(requires_kinds: &str) -> ryeos_bundle::manifest::BundleManifest {
    ryeos_bundle::manifest::parse_manifest_text(
        &manifest_text(requires_kinds),
        std::path::Path::new(".ryeos/manifest.yaml"),
        "demo",
    )
    .unwrap()
}

#[test]
fn an_update_needing_a_kind_this_node_cannot_meet_is_refused_before_any_blob() {
    use ryeos_bundle::requirements::NodeKind;
    // The installed bundle is itself on the node at its old version; the
    // target's required kinds are judged as for a first pull.
    let installed: std::collections::BTreeMap<_, _> = [(
        "demo".to_owned(),
        ryeos_bundle::requirements::Installed::Admitted {
            version: "1.0.0".to_owned(),
        },
    )]
    .into();
    let unknown = |_: &str| NodeKind::Unknown;
    let at = |version: &'static str| {
        move |_: &str| NodeKind::Known {
            version: Some(version.to_owned()),
        }
    };

    // A kind the node does not know.
    let by_name = parsed_manifest("[workflow]");
    let refusal = refuse_unmet_for_pull(&by_name, installed.clone(), &[], &unknown)
        .expect_err("the kind is unknown");
    assert_eq!(refusal.code(), ryeos_bundle::requirements::MISSING_KIND);

    // A kind version the node's schema does not admit.
    let versioned = parsed_manifest("[workflow@^2.0.0]");
    let refusal = refuse_unmet_for_pull(&versioned, installed.clone(), &[], &at("1.4.0"))
        .expect_err("the version is not admitted");
    assert_eq!(
        refusal.code(),
        ryeos_bundle::requirements::KIND_VERSION_UNSATISFIABLE
    );
    refuse_unmet_for_pull(&versioned, installed.clone(), &[], &at("2.1.0")).unwrap();

    // A bundle staged earlier that provides the kind meets the bare name, and
    // never a versioned requirement, since its schema's version is not known
    // until it is installed.
    let earlier = [Earlier {
        name: "kinds".to_owned(),
        version: "1.0.0".to_owned(),
        provides_kinds: vec!["workflow".to_owned()],
    }];
    refuse_unmet_for_pull(&by_name, installed.clone(), &earlier, &unknown).unwrap();
    let refusal = refuse_unmet_for_pull(&versioned, installed, &earlier, &unknown)
        .expect_err("an unknown version meets no versioned requirement");
    assert_eq!(
        refusal.code(),
        ryeos_bundle::requirements::KIND_VERSION_UNSATISFIABLE
    );
}

#[test]
fn an_update_requires_the_manifests_own_signer_to_be_admitted() {
    let fingerprint = publisher_fp();
    let text = format!(
        "# ryeos:signed:2026-12-01T00:00:00Z:{}:signature:{fingerprint}\n{}",
        "a".repeat(64),
        manifest_text("[]")
    );
    let none = TrustStore::from_signers(Vec::new());
    let refusal = refuse_unadmitted_manifest_signer(&text, &none).expect_err("not trusted");
    assert_eq!(refusal.code(), "publication_publisher_unpinned");
    let trusted = TrustStore::from_registry(
        node_key().verifying_key(),
        vec![publisher_record(ryeos_engine::trust::SignerStatus::Active)],
    )
    .unwrap();
    refuse_unadmitted_manifest_signer(&text, &trusted).unwrap();
    // A manifest with no signature line has no signer to admit.
    let unsigned =
        refuse_unadmitted_manifest_signer(&manifest_text("[]"), &trusted).expect_err("unsigned");
    assert_eq!(unsigned.code(), "publication_malformed");
}

#[test]
fn an_update_receipt_says_it_takes_effect_only_through_a_replace_stage() {
    let receipt = update_receipt("demo", "1.0.0", "1.1.0", false);
    assert!(receipt.contains("from 1.0.0 to 1.1.0"), "{receipt}");
    assert!(
        receipt.contains("signed apply-plan stage with replace"),
        "{receipt}"
    );
    assert!(!receipt.contains("allow_rollback"), "{receipt}");
    let rolled = update_receipt("demo", "1.1.0", "1.0.0", true);
    assert!(rolled.contains("replace and allow_rollback"), "{rolled}");
}

#[test]
fn an_uppercase_node_pin_is_refused_with_the_lowercased_fix_and_the_record_hash_check_stays() {
    let upper = "AB".repeat(32);
    let lower = upper.to_ascii_lowercase();
    for typed in [upper.clone(), format!("fp:{upper}")] {
        let error = Pins::parse(&typed, &"a".repeat(64)).err().unwrap();
        let text = format!("{error:?}");
        assert!(
            text.contains("--node must be fp:<64 lowercase hex digits>"),
            "{text}"
        );
        assert!(text.contains("64 lowercase hex characters"), "{text}");
        assert!(
            text.contains(&format!("did you mean `fp:{lower}`?")),
            "{text}"
        );
    }
    // The record hash is a digest and keeps its own check, which does not
    // judge letter case: an uppercase `--expect` is accepted as before.
    assert!(Pins::parse(&lower, &upper).is_ok());
    assert!(Pins::parse(&lower, "xyz").is_err());
}
