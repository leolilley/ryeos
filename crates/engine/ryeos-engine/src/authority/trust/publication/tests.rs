use lillux::crypto::SigningKey;

use super::*;
use crate::authority::trust::{SignerRecord, SignerScope, compute_fingerprint};

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn fp(key: &SigningKey) -> String {
    compute_fingerprint(&key.verifying_key())
}

/// The publisher key every fixture record carries.
fn publisher() -> SigningKey {
    key(9)
}

fn publisher_public(key: &SigningKey) -> String {
    base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        key.verifying_key().as_bytes(),
    )
}

fn signer(key: &SigningKey, role: SignerRole, status: SignerStatus) -> SignerRecord {
    let scope = match role {
        SignerRole::Operator => SignerScope::operator_default(),
        _ => SignerScope::authoring_default(),
    };
    let mut record = SignerRecord::new(&key.verifying_key(), "test", role, scope, status);
    record.event = "e".repeat(64);
    record
}

struct Node {
    root: tempfile::TempDir,
    node: SigningKey,
    operator: SigningKey,
}

impl Node {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
            node: key(1),
            operator: key(2),
        }
    }

    fn trust_with(&self, status: SignerStatus) -> TrustStore {
        TrustStore::from_registry(
            self.node.verifying_key(),
            vec![signer(&self.operator, SignerRole::Operator, status)],
        )
        .unwrap()
        .with_succession_chain(&[])
    }

    fn trust(&self) -> TrustStore {
        self.trust_with(SignerStatus::Active)
    }

    fn record(&self, id_digit: char, not_after_secs: u64) -> PublicationRecord {
        PublicationRecord::new(
            &id_digit.to_string().repeat(32),
            "nonce",
            &fp(&self.node),
            &"a".repeat(64),
            "fixture",
            &publisher_public(&publisher()),
            "1.2.3",
            &lillux::time::iso8601_from_unix_secs(not_after_secs),
            &lillux::time::iso8601_from_unix_secs(NOW),
            1 << 20,
        )
    }

    fn publish(&self, record: PublicationRecord) -> Result<StoredPublication, PublicationRefusal> {
        let signature = record.sign_operator(&self.operator).unwrap();
        publish_record(
            self.root.path(),
            &self.node,
            &self.trust(),
            &fp(&self.operator),
            record,
            signature,
            90,
            NOW,
        )
    }

    fn publish_signed(
        &self,
        record: PublicationRecord,
        signature: String,
    ) -> Result<StoredPublication, PublicationRefusal> {
        publish_record(
            self.root.path(),
            &self.node,
            &self.trust(),
            &fp(&self.operator),
            record,
            signature,
            90,
            NOW,
        )
    }

    fn state(&self, id: &str) -> PublicationState {
        load_publication(self.root.path(), &self.node.verifying_key(), id).unwrap()
    }
}

#[test]
fn a_record_signed_by_the_active_operator_is_countersigned_and_served_without_the_operator_signature()
 {
    let node = Node::new();
    let stored = node.publish(node.record('1', NOW + DAY)).unwrap();
    let served = stored.served().unwrap();
    served.verify(&node.node.verifying_key()).unwrap();
    let text = serde_json::to_string(&served).unwrap();
    assert!(!text.contains(&stored.operator_signature), "{text}");
    assert!(!text.contains(&fp(&node.operator)), "{text}");
    // The countersignature binds the operator signature digest.
    let mut swapped = served.clone();
    swapped.operator_signature_digest = operator_signature_digest("another");
    assert_eq!(
        swapped.verify(&node.node.verifying_key()),
        Err(PublicationRefusal::BadSignature)
    );
    // Another node key does not verify it.
    assert!(served.verify(&key(9).verifying_key()).is_err());
}

#[test]
fn a_record_signed_by_a_non_operator_or_with_a_bad_signature_is_refused() {
    let node = Node::new();
    let record = node.record('2', NOW + DAY);
    let other = key(7);
    let signature = record.sign_operator(&other).unwrap();
    let refused = publish_record(
        node.root.path(),
        &node.node,
        &node.trust(),
        &fp(&other),
        record.clone(),
        signature,
        90,
        NOW,
    );
    assert_eq!(refused, Err(PublicationRefusal::SignerNotOperator));
    // The operator's name on another key's signature.
    let forged = record.sign_operator(&other).unwrap();
    let refused = publish_record(
        node.root.path(),
        &node.node,
        &node.trust(),
        &fp(&node.operator),
        record.clone(),
        forged,
        90,
        NOW,
    );
    assert_eq!(refused, Err(PublicationRefusal::BadSignature));
    // A retired operator key is not active.
    let signature = record.sign_operator(&node.operator).unwrap();
    let refused = publish_record(
        node.root.path(),
        &node.node,
        &node.trust_with(SignerStatus::Retired),
        &fp(&node.operator),
        record,
        signature,
        90,
        NOW,
    );
    assert_eq!(refused, Err(PublicationRefusal::SignerNotOperator));
}

#[test]
fn an_operator_signature_in_another_base64_form_is_refused_so_one_signature_has_one_text() {
    use base64::Engine as _;
    let node = Node::new();
    let record = node.record('3', NOW + DAY);
    let standard = record.sign_operator(&node.operator).unwrap();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&standard)
        .unwrap();
    for other in [
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes),
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(&bytes),
    ] {
        assert_ne!(other, standard);
        let refused = publish_record(
            node.root.path(),
            &node.node,
            &node.trust(),
            &fp(&node.operator),
            record.clone(),
            other,
            90,
            NOW,
        );
        assert!(
            matches!(refused, Err(PublicationRefusal::Malformed(_))),
            "{refused:?}"
        );
    }
    publish_record(
        node.root.path(),
        &node.node,
        &node.trust(),
        &fp(&node.operator),
        record,
        standard,
        90,
        NOW,
    )
    .unwrap();
}

#[test]
fn not_after_must_be_future_and_within_the_node_and_code_maximum() {
    let node = Node::new();
    assert_eq!(
        node.publish(node.record('3', NOW - 1)),
        Err(PublicationRefusal::Expired)
    );
    assert_eq!(
        node.publish(node.record('3', NOW + 91 * DAY)),
        Err(PublicationRefusal::NotAfterTooFar { max_days: 90 })
    );
    // Node data above the code maximum is clamped.
    let record = node.record('4', NOW + 181 * DAY);
    let signature = record.sign_operator(&node.operator).unwrap();
    let refused = publish_record(
        node.root.path(),
        &node.node,
        &node.trust(),
        &fp(&node.operator),
        record,
        signature,
        10_000,
        NOW,
    );
    assert_eq!(
        refused,
        Err(PublicationRefusal::NotAfterTooFar {
            max_days: PUBLICATION_HARD_MAX_LIFETIME_DAYS
        })
    );
    assert!(node.publish(node.record('5', NOW + 90 * DAY)).is_ok());
}

#[test]
fn a_publication_expires_at_not_after() {
    let node = Node::new();
    let stored = node.publish(node.record('6', NOW + DAY)).unwrap();
    let state = node.state(&stored.record.id);
    assert!(state.live(NOW + DAY - 1).is_ok());
    assert_eq!(state.live(NOW + DAY), Err(PublicationRefusal::Expired));
}

#[test]
fn the_tombstone_survives_a_put_back_record() {
    let node = Node::new();
    let stored = node.publish(node.record('7', NOW + DAY)).unwrap();
    let id = stored.record.id.clone();
    let (tombstone, written) = retire_publication(
        node.root.path(),
        &node.node,
        &id,
        PublicationReason::Operator,
        NOW + 10,
    )
    .unwrap();
    assert!(written);
    // Retiring twice keeps the first.
    let (again, written) = retire_publication(
        node.root.path(),
        &node.node,
        &id,
        PublicationReason::Expired,
        NOW + 20,
    )
    .unwrap();
    assert!(!written);
    assert_eq!(again, tombstone);

    // Put the record file back byte for byte: the tombstone still wins.
    let path = publications_dir(node.root.path()).join(format!("{id}.json"));
    let bytes = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, bytes).unwrap();
    let state = node.state(&id);
    assert_eq!(
        state.live(NOW + 30),
        Err(PublicationRefusal::Retired {
            retired_at: tombstone.retired_at.clone(),
            reason: PublicationReason::Operator,
        })
    );
    // The same id cannot be published again.
    assert_eq!(
        node.publish(node.record('7', NOW + DAY)),
        Err(PublicationRefusal::AlreadyExists)
    );
    // The ledger agrees.
    let ledger = PublicationLedger::load(node.root.path(), &node.node.verifying_key()).unwrap();
    assert_eq!(ledger.tombstones.len(), 1);
    assert!(ledger.state_of(&id).live(NOW + 30).is_err());
}

#[test]
fn an_edited_or_foreign_signed_record_does_not_load() {
    let node = Node::new();
    let stored = node.publish(node.record('8', NOW + DAY)).unwrap();
    let id = stored.record.id.clone();
    let path = publications_dir(node.root.path()).join(format!("{id}.json"));
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("fixture", "swapped")).unwrap();
    assert!(load_publication(node.root.path(), &node.node.verifying_key(), &id).is_err());
    // Signed by another key.
    assert!(load_publication(node.root.path(), &key(9).verifying_key(), &id).is_err());
}

#[test]
fn the_read_time_check_follows_the_operator_key_status() {
    let node = Node::new();
    let stored = node.publish(node.record('9', NOW + DAY)).unwrap();
    stored.check_operator(&node.trust()).unwrap();
    assert_eq!(
        stored.check_operator(&node.trust_with(SignerStatus::Retired)),
        Err(PublicationRefusal::SignerNotOperator)
    );
    assert_eq!(
        stored.check_operator(&node.trust_with(SignerStatus::Revoked)),
        Err(PublicationRefusal::SignerNotOperator)
    );
}

#[test]
fn an_unknown_or_malformed_id_is_not_found() {
    let node = Node::new();
    assert_eq!(
        node.state(&"f".repeat(32)).live(NOW),
        Err(PublicationRefusal::NotFound)
    );
    assert_eq!(
        node.state("../etc").live(NOW),
        Err(PublicationRefusal::NotFound)
    );
}

fn manifest_bytes(entries: &[(&str, &[u8])]) -> (String, Vec<u8>) {
    let entries: Vec<ManifestEntry> = entries
        .iter()
        .map(|(path, data)| ManifestEntry {
            path: (*path).to_owned(),
            hash: lillux::sha256_hex(data),
            size: data.len() as u64,
            mode: 0o644,
        })
        .collect();
    let manifest = PublicationManifest {
        kind: PUBLICATION_MANIFEST_KIND.to_owned(),
        schema: PUBLICATION_MANIFEST_SCHEMA.to_owned(),
        bundle_name: "fixture".to_owned(),
        bundle_version: "1.2.3".to_owned(),
        bundle_manifest_digest: "b".repeat(64),
        publisher_fingerprint: "c".repeat(64),
        file_count: entries.len() as u64,
        total_bytes: entries.iter().map(|entry| entry.size).sum(),
        entries,
    };
    let canonical = lillux::canonical_json(&serde_json::to_value(&manifest).unwrap()).unwrap();
    (
        lillux::sha256_hex(canonical.as_bytes()),
        canonical.into_bytes(),
    )
}

#[test]
fn the_closure_is_the_manifest_hash_plus_every_entry_hash_and_nothing_else() {
    let (hash, bytes) = manifest_bytes(&[("a.txt", b"alpha"), ("dir/b.txt", b"beta")]);
    let (_, closure) = PublicationManifest::from_object_bytes(&hash, &bytes).unwrap();
    assert_eq!(closure.hash_count(), 3);
    assert!(closure.contains(&hash));
    assert!(closure.is_manifest(&hash));
    assert!(closure.contains(&lillux::sha256_hex(b"alpha")));
    assert_eq!(closure.blob_size(&lillux::sha256_hex(b"beta")), Some(4));
    assert!(!closure.contains(&lillux::sha256_hex(b"gamma")));
    assert!(!closure.contains("not a hash"));
    assert!(!closure.contains(""));
}

#[test]
fn a_record_and_a_manifest_need_an_identifier_version() {
    let node = Node::new();
    let mut record = node.record('1', NOW + 3600);
    record.validate_shape().unwrap();
    for good in ["1.2.3", "1.0.0-rc.1+build.5", "v_2", &"v".repeat(64)] {
        record.version = good.to_owned();
        record
            .validate_shape()
            .unwrap_or_else(|_| panic!("{good:?}"));
    }
    for bad in [
        "",
        "has space",
        "line\nbreak",
        "<b>",
        "a\"b",
        "a'b",
        "a/b",
        "é",
        &"v".repeat(65),
        "1.0",
        "1",
    ] {
        record.version = bad.to_owned();
        assert!(record.validate_shape().is_err(), "{bad:?}");
    }
    let (_, bytes) = manifest_bytes(&[("a.txt", b"alpha")]);
    let mut manifest: PublicationManifest = serde_json::from_slice(&bytes).unwrap();
    manifest.validate_shape().unwrap();
    for bad in ["", "<b>", "a b", "1.0"] {
        manifest.bundle_version = bad.to_owned();
        assert!(manifest.validate_shape().is_err(), "{bad:?}");
    }
    manifest.bundle_version = "1.0.0-rc.1+build.5".to_owned();
    manifest.validate_shape().unwrap();
}

#[test]
fn an_unknown_record_or_manifest_format_is_a_typed_refusal_naming_the_document_and_both() {
    let node = Node::new();
    let mut record = node.record('1', NOW + 3600);
    record.schema = "ryeos.publication/v9".to_owned();
    let refusal = record.validate_shape().unwrap_err();
    assert_eq!(refusal.code(), "publication_format_unsupported");
    let text = refusal.to_string();
    assert!(text.contains("the publication record"), "{text}");
    assert!(text.contains("ryeos.publication/v9"), "{text}");
    assert!(text.contains(PUBLICATION_SCHEMA), "{text}");

    let (_, bytes) = manifest_bytes(&[("a.txt", b"alpha")]);
    let mut manifest: PublicationManifest = serde_json::from_slice(&bytes).unwrap();
    manifest.kind = "other_kind".to_owned();
    manifest.schema = "ryeos.publication.bundle-export-manifest/v9".to_owned();
    let refusal = manifest.validate_shape().unwrap_err();
    assert_eq!(refusal.code(), "publication_format_unsupported");
    let text = refusal.to_string();
    assert!(text.contains("the publication manifest"), "{text}");
    assert!(text.contains("other_kind"), "{text}");
    assert!(text.contains("bundle-export-manifest/v9"), "{text}");
    assert!(text.contains(PUBLICATION_MANIFEST_KIND), "{text}");
    assert!(text.contains(PUBLICATION_MANIFEST_SCHEMA), "{text}");
}

#[test]
fn a_manifest_whose_bytes_do_not_match_its_hash_or_shape_is_refused() {
    let (hash, bytes) = manifest_bytes(&[("a.txt", b"alpha")]);
    let mut tampered = bytes.clone();
    tampered.push(b' ');
    assert!(PublicationManifest::from_object_bytes(&hash, &tampered).is_err());
    let (hash, bytes) = manifest_bytes(&[("../escape", b"alpha")]);
    assert!(PublicationManifest::from_object_bytes(&hash, &bytes).is_err());
    let (hash, bytes) = manifest_bytes(&[("a", b"x"), ("a", b"y")]);
    assert!(PublicationManifest::from_object_bytes(&hash, &bytes).is_err());
}

#[test]
fn only_live_publications_pin_their_manifest() {
    let node = Node::new();
    let with_manifest = |digit: char, not_after: u64, manifest: char| {
        let mut record = node.record(digit, not_after);
        record.root = PublicationRoot::BundleExport {
            manifest_hash: manifest.to_string().repeat(64),
        };
        node.publish(record).unwrap().record.id
    };
    let _live = with_manifest('a', NOW + DAY, '1');
    let retired = with_manifest('b', NOW + DAY, '2');
    let _soon = with_manifest('c', NOW + 10, '3');
    retire_publication(
        node.root.path(),
        &node.node,
        &retired,
        PublicationReason::Operator,
        NOW + 1,
    )
    .unwrap();
    let ledger = PublicationLedger::load(node.root.path(), &node.node.verifying_key()).unwrap();
    let roots = |now: u64| -> Vec<String> {
        ledger
            .live_publications(now)
            .map(|stored| stored.record.root.hashes()[0].1.to_owned())
            .collect()
    };
    assert_eq!(roots(NOW + 5), vec!["1".repeat(64), "3".repeat(64)]);
    // Once a publication passes not_after, its manifest is no longer pinned.
    assert_eq!(roots(NOW + 10), vec!["1".repeat(64)]);
}

fn manifest_with_mode(mode: u32) -> PublicationManifest {
    PublicationManifest {
        kind: PUBLICATION_MANIFEST_KIND.to_owned(),
        schema: PUBLICATION_MANIFEST_SCHEMA.to_owned(),
        bundle_name: "fixture".to_owned(),
        bundle_version: "1.2.3".to_owned(),
        bundle_manifest_digest: "b".repeat(64),
        publisher_fingerprint: "c".repeat(64),
        file_count: 1,
        total_bytes: 1,
        entries: vec![ManifestEntry {
            path: "a.txt".to_owned(),
            hash: lillux::sha256_hex(b"x"),
            size: 1,
            mode,
        }],
    }
}

#[test]
fn the_export_mode_is_the_executable_bit_and_nothing_else() {
    for source in [0o644, 0o664, 0o600, 0o444, 0o666, 0o4644] {
        assert_eq!(normalised_file_mode(source), 0o644, "{source:#o}");
    }
    for source in [0o755, 0o775, 0o700, 0o744, 0o100, 0o4755] {
        assert_eq!(normalised_file_mode(source), 0o755, "{source:#o}");
    }
}

#[test]
fn a_manifest_records_only_the_two_normalised_modes_in_format_version_2() {
    assert!(PUBLICATION_MANIFEST_SCHEMA.ends_with("/v2"));
    assert_ne!(
        PUBLICATION_MANIFEST_SCHEMA,
        PUBLICATION_MANIFEST_SCHEMA_V1_REFUSED
    );
    for mode in [0o644, 0o755] {
        manifest_with_mode(mode).validate_shape().unwrap();
    }
    for mode in [0o600, 0o664, 0o4755, 0o775, 0o444, 0o000] {
        assert!(
            manifest_with_mode(mode).validate_shape().is_err(),
            "{mode:#o}"
        );
    }
    let mut old = manifest_with_mode(0o644);
    old.schema = PUBLICATION_MANIFEST_SCHEMA_V1_REFUSED.to_owned();
    assert!(old.validate_shape().is_err());
}

#[test]
fn unknown_publication_root_kind_is_refused_at_parse() {
    let node = Node::new();
    let record = node.record('1', NOW + 3600);
    let mut value = serde_json::to_value(&record).unwrap();
    assert_eq!(value["root"]["kind"], "bundle_export");
    serde_json::from_value::<PublicationRecord>(value.clone()).unwrap();

    value["root"]["kind"] = serde_json::json!("git_tree");
    assert!(serde_json::from_value::<PublicationRecord>(value.clone()).is_err());

    // A known kind carrying another kind's hash field does not parse either.
    value["root"] = serde_json::json!({
        "kind": "catalog_channel_pointer",
        "manifest_hash": "a".repeat(64),
    });
    assert!(serde_json::from_value::<PublicationRecord>(value.clone()).is_err());
    value["root"] = serde_json::json!({
        "kind": "bundle_export",
        "manifest_hash": "a".repeat(64),
        "pointer_hash": "b".repeat(64),
    });
    assert!(serde_json::from_value::<PublicationRecord>(value).is_err());
}

#[test]
fn qualified_product_record_names_both_hashes_and_validates_each() {
    let node = Node::new();
    let record = |product: &str, testimony: &str, relationship: &str| {
        PublicationRecord::new_qualified_product(
            &"1".repeat(32),
            "nonce",
            &fp(&node.node),
            product,
            testimony,
            "python-runtime",
            &publisher_public(&publisher()),
            relationship,
            &lillux::time::iso8601_from_unix_secs(NOW + 3600),
            &lillux::time::iso8601_from_unix_secs(NOW),
            1 << 20,
        )
    };
    let good = record(
        &"d".repeat(64),
        &"e".repeat(64),
        "runtime_to_qualified_runtime+gnu-python",
    );
    good.validate_shape().unwrap();
    assert_eq!(good.root_kind(), PublicationRootKind::QualifiedProduct);
    assert_eq!(good.root_kind().as_str(), "qualified_product");
    assert_eq!(
        good.root.hashes(),
        vec![
            ("product_publication_hash", "d".repeat(64).as_str()),
            ("testimony_hash", "e".repeat(64).as_str()),
        ]
    );
    let value = serde_json::to_value(&good).unwrap();
    assert_eq!(value["root"]["kind"], "qualified_product");
    assert_eq!(value["root"]["product_publication_hash"], "d".repeat(64));
    assert_eq!(value["root"]["testimony_hash"], "e".repeat(64));
    assert_eq!(
        serde_json::from_value::<PublicationRecord>(value.clone()).unwrap(),
        good
    );
    // The index lists it in the native lane, as a name only the native
    // reader resolves.
    assert_eq!(
        crate::trust::IndexLane::for_root_kind(good.root_kind()),
        crate::trust::IndexLane::Native
    );
    // A reader that handles only bundle exports refuses it, typed.
    assert_eq!(
        good.bundle_export_manifest_hash().unwrap_err().code(),
        "publication_root_kind_unsupported"
    );

    // Each hash is checked, either one bad is refused, naming its field.
    for (product, testimony, field) in [
        ("not-a-hash", "e".repeat(64), "product_publication_hash"),
        (&*"d".repeat(64), "not-a-hash".to_owned(), "testimony_hash"),
    ] {
        let refusal = record(
            product,
            &testimony,
            "runtime_to_qualified_runtime+gnu-python",
        )
        .validate_shape()
        .unwrap_err();
        assert_eq!(refusal.code(), "publication_malformed");
        assert!(refusal.to_string().contains(field), "{refusal}");
    }
    // A field of another kind does not parse beside its own.
    let mut mixed = value;
    mixed["root"]["pointer_hash"] = serde_json::json!("c".repeat(64));
    assert!(serde_json::from_value::<PublicationRecord>(mixed).is_err());
}

#[test]
fn channel_pointer_record_validates_set_and_channel_labels() {
    let node = Node::new();
    let pointer = |set_name: &str, channel: &str| {
        PublicationRecord::new_channel_pointer(
            &"1".repeat(32),
            "nonce",
            &fp(&node.node),
            &"c".repeat(64),
            set_name,
            &publisher_public(&publisher()),
            channel,
            &lillux::time::iso8601_from_unix_secs(NOW + 3600),
            &lillux::time::iso8601_from_unix_secs(NOW),
            1 << 20,
        )
    };
    let good = pointer("official-core", "stable");
    good.validate_shape().unwrap();
    assert_eq!(good.root_kind(), PublicationRootKind::CatalogChannelPointer);
    assert_eq!(
        good.root.hashes(),
        vec![("pointer_hash", "c".repeat(64).as_str())]
    );
    let value = serde_json::to_value(&good).unwrap();
    assert_eq!(value["root"]["kind"], "catalog_channel_pointer");
    assert_eq!(value["root"]["pointer_hash"], "c".repeat(64));
    assert_eq!(
        serde_json::from_value::<PublicationRecord>(value).unwrap(),
        good
    );

    let long_name = "s".repeat(129);
    let long_channel = "c".repeat(65);
    let cases: [(&str, &str); 7] = [
        ("", "stable"),
        ("a/b", "stable"),
        (&long_name, "stable"),
        ("official-core", ""),
        ("official-core", "has space"),
        ("official-core", "1.0"),
        ("official-core", &long_channel),
    ];
    for (set_name, channel) in cases {
        let refusal = pointer(set_name, channel).validate_shape().unwrap_err();
        assert_eq!(
            refusal.code(),
            "publication_malformed",
            "{set_name:?} {channel:?}"
        );
    }

    let mut bad_hash = good.clone();
    bad_hash.root = PublicationRoot::CatalogChannelPointer {
        pointer_hash: "not-a-hash".to_owned(),
    };
    assert_eq!(
        bad_hash.validate_shape().unwrap_err().code(),
        "publication_malformed"
    );

    // A reader that handles only bundle exports refuses it, typed.
    let refusal = good.bundle_export_manifest_hash().unwrap_err();
    assert_eq!(refusal.code(), "publication_root_kind_unsupported");
    assert!(
        refusal.to_string().contains("catalog_channel_pointer"),
        "{refusal}"
    );
}

#[test]
fn v1_publication_record_is_refused() {
    assert!(PUBLICATION_SCHEMA.ends_with("/v2"));
    assert_ne!(PUBLICATION_SCHEMA, PUBLICATION_SCHEMA_V1_REFUSED);
    let node = Node::new();
    let mut value = serde_json::to_value(node.record('1', NOW + 3600)).unwrap();
    value["schema"] = serde_json::json!(PUBLICATION_SCHEMA_V1_REFUSED);
    let record: PublicationRecord = serde_json::from_value(value).unwrap();
    let refusal = record.validate_shape().unwrap_err();
    assert_eq!(refusal.code(), "publication_format_unsupported");
    assert!(
        refusal.to_string().contains(PUBLICATION_SCHEMA_V1_REFUSED),
        "{refusal}"
    );
    assert!(
        node.publish(record).unwrap_err().code() == "publication_format_unsupported",
        "publish refuses a v1 record"
    );
}

#[test]
fn publisher_public_must_decode_to_an_ed25519_key() {
    let node = Node::new();
    let good = node.record('1', NOW + 3600);
    good.validate_shape().unwrap();
    for bad in [
        String::new(),
        "not base64!".to_owned(),
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7u8; 31]),
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            publisher().verifying_key().as_bytes(),
        ),
    ] {
        let mut record = good.clone();
        record.publisher_public = bad.clone();
        assert_eq!(
            record.validate_shape().unwrap_err().code(),
            "publication_malformed",
            "{bad:?}"
        );
    }
}

#[test]
fn a_record_without_publisher_public_does_not_parse() {
    let node = Node::new();
    let mut value = serde_json::to_value(node.record('1', NOW + 3600)).unwrap();
    value.as_object_mut().unwrap().remove("publisher_public");
    assert!(serde_json::from_value::<PublicationRecord>(value).is_err());
}

#[test]
fn publisher_public_is_inside_the_operator_signed_body() {
    let node = Node::new();
    let record = node.record('1', NOW + 3600);
    let signature = record.sign_operator(&node.operator).unwrap();
    let mut changed = record.clone();
    changed.publisher_public = publisher_public(&key(10));
    assert_ne!(record.body_hash().unwrap(), changed.body_hash().unwrap());
    let refusal = node.publish_signed(changed, signature).unwrap_err();
    assert_eq!(refusal.code(), "publication_bad_signature");
}

#[test]
fn the_publisher_key_check_compares_fingerprints_for_both_root_kinds() {
    let node = Node::new();
    let export = node.record('1', NOW + 3600);
    let right = fp(&publisher());
    export.check_publisher_key(&right).unwrap();
    export.check_publisher_key(&format!("fp:{right}")).unwrap();
    let refusal = export.check_publisher_key(&fp(&key(10))).unwrap_err();
    assert_eq!(refusal.code(), "publication_publisher_key_mismatch");

    let pointer = PublicationRecord::new_channel_pointer(
        &"2".repeat(32),
        "nonce",
        &fp(&node.node),
        &"c".repeat(64),
        "official-core",
        &publisher_public(&publisher()),
        "stable",
        &lillux::time::iso8601_from_unix_secs(NOW + 3600),
        &lillux::time::iso8601_from_unix_secs(NOW),
        1 << 20,
    );
    pointer.check_publisher_key(&right).unwrap();
    let refusal = pointer.check_publisher_key(&fp(&key(10))).unwrap_err();
    assert_eq!(refusal.code(), "publication_publisher_key_mismatch");
    assert!(
        refusal.to_string().contains("pointer's signer"),
        "{refusal}"
    );
}

#[test]
fn a_replacement_a_crash_interrupted_is_recovered_at_load_and_a_stray_file_is_still_refused() {
    for committed in [false, true] {
        let node = Node::new();
        let stored = node.publish(node.record('7', NOW + DAY)).unwrap();
        let dir = publications_dir(node.root.path());
        let name = format!("{}.json", stored.record.id);
        let bytes = std::fs::read(dir.join(&name)).unwrap();
        lillux::PinnedDirectory::open(&dir)
            .unwrap()
            .unwrap()
            .plant_interrupted_conditional_replacement(
                std::ffi::OsStr::new(&name),
                &bytes,
                committed,
            )
            .unwrap();

        let ledger = PublicationLedger::load(node.root.path(), &node.node.verifying_key()).unwrap();
        assert_eq!(ledger.publications.len(), 1, "committed {committed}");
        let left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|entry| entry.starts_with('.'))
            .collect();
        assert!(left.is_empty(), "committed {committed}: {left:?}");

        std::fs::write(dir.join("stray.json"), b"not a publication").unwrap();
        assert!(PublicationLedger::load(node.root.path(), &node.node.verifying_key()).is_err());
    }
}
