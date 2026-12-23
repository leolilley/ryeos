use lillux::crypto::Ed25519SigningKey;

use super::*;
use crate::authority::trust::{SignerRecord, SignerRole, SignerScope, compute_fingerprint};

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

/// The node's publish limits in these tests.
fn limits(max_lifetime_days: u32) -> PublishLimits {
    PublishLimits {
        max_lifetime_days,
        max_stored: 256,
        clock_skew_secs: 300,
    }
}

fn key(seed: u8) -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[seed; 32])
}

fn fp(key: &Ed25519SigningKey) -> String {
    compute_fingerprint(&key.public_key())
}

fn signer(key: &Ed25519SigningKey, role: SignerRole, status: SignerStatus) -> SignerRecord {
    let scope = match role {
        SignerRole::Operator => SignerScope::operator_default(),
        _ => SignerScope::authoring_default(),
    };
    let mut record = SignerRecord::new(&key.public_key(), "test", role, scope, status);
    record.event = "e".repeat(64);
    record
}

struct FixedOwner(PrincipalId);

impl RootOwners for FixedOwner {
    fn owner_of(&self, _root: &PublicationRoot) -> Result<PrincipalId, PublicationRefusal> {
        Ok(self.0.clone())
    }
}

struct Node {
    root: tempfile::TempDir,
    node: Ed25519SigningKey,
    owner_key: Ed25519SigningKey,
}

impl Node {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
            node: key(1),
            owner_key: key(2),
        }
    }

    fn trust_with(&self, status: SignerStatus) -> TrustStore {
        TrustStore::from_registry(
            self.node.public_key(),
            vec![signer(&self.owner_key, SignerRole::Operator, status)],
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
            "1.2.3",
            &lillux::time::iso8601_from_unix_secs(not_after_secs),
            &lillux::time::iso8601_from_unix_secs(NOW),
            1 << 20,
        )
    }

    fn publish(&self, record: PublicationRecord) -> Result<StoredPublication, PublicationRefusal> {
        let signature = record.sign_as_owner(&self.owner_key).unwrap();
        publish_record(
            self.root.path(),
            &self.node,
            &self.trust(),
            &self.owners(),
            &fp(&self.owner_key),
            record,
            signature,
            limits(90),
            NOW,
        )
    }

    /// The owner of every root in these tests: the identity of the owner key.
    fn owners(&self) -> FixedOwner {
        FixedOwner(
            self.trust()
                .owner_for(&fp(&self.owner_key))
                .unwrap()
                .principal,
        )
    }

    fn state(&self, id: &str) -> PublicationState {
        load_publication(self.root.path(), &self.node.public_key(), id).unwrap()
    }
}

#[test]
fn a_record_signed_by_the_active_operator_is_countersigned_and_served_without_the_operator_signature()
 {
    let node = Node::new();
    let stored = node.publish(node.record('1', NOW + DAY)).unwrap();
    let served = stored.served().unwrap();
    served.verify(&node.node.public_key()).unwrap();
    let text = serde_json::to_string(&served).unwrap();
    assert!(!text.contains(&stored.owner_signature), "{text}");
    assert!(!text.contains(&fp(&node.owner_key)), "{text}");
    // The countersignature binds the operator signature digest.
    let mut swapped = served.clone();
    swapped.owner_signature_digest = owner_signature_digest("another");
    assert_eq!(
        swapped.verify(&node.node.public_key()),
        Err(PublicationRefusal::BadSignature)
    );
    // Another node key does not verify it.
    assert!(served.verify(&key(9).public_key()).is_err());
}

#[test]
fn a_record_signed_by_a_key_that_does_not_act_for_the_owner_or_with_a_bad_signature_is_refused() {
    let node = Node::new();
    let record = node.record('2', NOW + DAY);
    // A key holding the full operator role that acts for another identity.
    let other = key(7);
    let both = TrustStore::from_registry(
        node.node.public_key(),
        vec![
            signer(&node.owner_key, SignerRole::Operator, SignerStatus::Active),
            signer(&other, SignerRole::Operator, SignerStatus::Active),
        ],
    )
    .unwrap()
    .with_succession_chain(&[]);
    let signature = record.sign_as_owner(&other).unwrap();
    let refused = publish_record(
        node.root.path(),
        &node.node,
        &both,
        &node.owners(),
        &fp(&other),
        record.clone(),
        signature,
        limits(90),
        NOW,
    );
    assert_eq!(refused, Err(PublicationRefusal::SignerNotOwner));
    // The operator's name on another key's signature.
    let forged = record.sign_as_owner(&other).unwrap();
    let refused = publish_record(
        node.root.path(),
        &node.node,
        &node.trust(),
        &node.owners(),
        &fp(&node.owner_key),
        record.clone(),
        forged,
        limits(90),
        NOW,
    );
    assert_eq!(refused, Err(PublicationRefusal::BadSignature));
    // A retired key is not active.
    let signature = record.sign_as_owner(&node.owner_key).unwrap();
    let refused = publish_record(
        node.root.path(),
        &node.node,
        &node.trust_with(SignerStatus::Retired),
        &node.owners(),
        &fp(&node.owner_key),
        record,
        signature,
        limits(90),
        NOW,
    );
    assert_eq!(refused, Err(PublicationRefusal::SignerKeyNotActive));
}

#[test]
fn an_operator_signature_in_another_base64_form_is_refused_so_one_signature_has_one_text() {
    use base64::Engine as _;
    let node = Node::new();
    let record = node.record('3', NOW + DAY);
    let standard = record.sign_as_owner(&node.owner_key).unwrap();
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
            &node.owners(),
            &fp(&node.owner_key),
            record.clone(),
            other,
            limits(90),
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
        &node.owners(),
        &fp(&node.owner_key),
        record,
        standard,
        limits(90),
        NOW,
    )
    .unwrap();
}

#[test]
fn not_after_must_be_future_and_within_the_nodes_own_maximum() {
    let node = Node::new();
    assert_eq!(
        node.publish(node.record('3', NOW - 1)),
        Err(PublicationRefusal::Expired)
    );
    assert_eq!(
        node.publish(node.record('3', NOW + 91 * DAY)),
        Err(PublicationRefusal::NotAfterTooFar { max_days: 90 })
    );
    assert!(node.publish(node.record('5', NOW + 90 * DAY)).is_ok());
    // A node whose policy allows longer admits it: the limit is data.
    let publish_with = |digit: char, limits: PublishLimits, created: u64| {
        let mut record = node.record(digit, NOW + 200 * DAY);
        record.created_at = lillux::time::iso8601_from_unix_secs(created);
        let signature = record.sign_as_owner(&node.owner_key).unwrap();
        publish_record(
            node.root.path(),
            &node.node,
            &node.trust(),
            &node.owners(),
            &fp(&node.owner_key),
            record,
            signature,
            limits,
            NOW,
        )
    };
    let longer = PublishLimits {
        max_lifetime_days: 365,
        ..limits(90)
    };
    assert!(publish_with('4', longer, NOW).is_ok());
    // The node's clock allowance is data too.
    assert!(matches!(
        publish_with('6', longer, NOW - 301),
        Err(PublicationRefusal::Malformed(_))
    ));
    let lax = PublishLimits {
        clock_skew_secs: 600,
        ..longer
    };
    assert!(publish_with('6', lax, NOW - 301).is_ok());
    // So is the store's capacity: three are stored, so a limit of three refuses a fourth.
    let full = PublishLimits {
        max_stored: 3,
        ..longer
    };
    assert!(matches!(
        publish_with('7', full, NOW),
        Err(PublicationRefusal::Store(_))
    ));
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
        PublicationReason::Retired,
        &node.owners().0,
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
        &node.owners().0,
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
            reason: PublicationReason::Retired,
        })
    );
    // The same id cannot be published again.
    assert_eq!(
        node.publish(node.record('7', NOW + DAY)),
        Err(PublicationRefusal::AlreadyExists)
    );
    // The ledger agrees.
    let ledger = PublicationLedger::load(node.root.path(), &node.node.public_key()).unwrap();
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
    assert!(load_publication(node.root.path(), &node.node.public_key(), &id).is_err());
    // Signed by another key.
    assert!(load_publication(node.root.path(), &key(9).public_key(), &id).is_err());
}

#[test]
fn the_read_time_check_follows_the_signing_key_status() {
    let node = Node::new();
    let stored = node.publish(node.record('9', NOW + DAY)).unwrap();
    stored.check_signed(&node.trust(), &node.owners()).unwrap();
    assert_eq!(
        stored.check_signed(&node.trust_with(SignerStatus::Retired), &node.owners()),
        Err(PublicationRefusal::SignerKeyNotActive)
    );
    assert_eq!(
        stored.check_signed(&node.trust_with(SignerStatus::Revoked), &node.owners()),
        Err(PublicationRefusal::SignerKeyNotActive)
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
        PublicationReason::Retired,
        &node.owners().0,
        NOW + 1,
    )
    .unwrap();
    let ledger = PublicationLedger::load(node.root.path(), &node.node.public_key()).unwrap();
    assert_eq!(
        ledger.pinned_manifest_hashes(NOW + 5),
        vec!["1".repeat(64), "3".repeat(64)]
    );
    // Once a publication passes not_after, its manifest is no longer pinned.
    assert_eq!(
        ledger.pinned_manifest_hashes(NOW + 10),
        vec!["1".repeat(64)]
    );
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

        let ledger = PublicationLedger::load(node.root.path(), &node.node.public_key()).unwrap();
        assert_eq!(ledger.publications.len(), 1, "committed {committed}");
        let left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|entry| entry.starts_with('.'))
            .collect();
        assert!(left.is_empty(), "committed {committed}: {left:?}");

        std::fs::write(dir.join("stray.json"), b"not a publication").unwrap();
        assert!(PublicationLedger::load(node.root.path(), &node.node.public_key()).is_err());
    }
}

/// Two identities: A with two active keys and a third it later retired, and
/// B with one key. The registry knows every key, with the full operator role
/// on B's, so a role decides nothing.
struct Identities {
    a: Ed25519SigningKey,
    a_second: Ed25519SigningKey,
    a_retired: Ed25519SigningKey,
    b: Ed25519SigningKey,
    trust: TrustStore,
}

impl Identities {
    fn new(node: &Node) -> Self {
        let (a, a_second, a_retired, b) = (key(11), key(12), key(13), key(14));
        let registry = [&a, &a_second, &a_retired]
            .into_iter()
            .map(|k| signer(k, SignerRole::Authoring, SignerStatus::Active))
            .chain([signer(&b, SignerRole::Operator, SignerStatus::Active)])
            .collect();
        let trust = TrustStore::from_registry(node.node.public_key(), registry)
            .unwrap()
            .with_succession_chain(&[])
            .with_pinned_record_for_tests(
                crate::authority::trust::principal_record::principal_pin_with_events_for_tests(
                    &a,
                    &[&a_second, &a_retired],
                    &[(
                        crate::authority::trust::PrincipalEventKind::RetireKey,
                        &a_retired,
                    )],
                ),
            );
        Self {
            a,
            a_second,
            a_retired,
            b,
            trust,
        }
    }

    fn owner(&self, key: &Ed25519SigningKey) -> PrincipalId {
        self.trust.owner_for(&fp(key)).unwrap().principal
    }
}

#[test]
fn only_a_key_of_the_identity_that_owns_the_root_signs_its_publication() {
    let node = Node::new();
    let ids = Identities::new(&node);
    let owners = FixedOwner(ids.owner(&ids.a));
    let publish = |digit: char, signer_key: &Ed25519SigningKey| {
        let record = node.record(digit, NOW + DAY);
        let signature = record.sign_as_owner(signer_key).unwrap();
        publish_record(
            node.root.path(),
            &node.node,
            &ids.trust,
            &owners,
            &fp(signer_key),
            record,
            signature,
            limits(90),
            NOW,
        )
    };
    // Either active key of the owning identity publishes, and the stored
    // record seals the owner.
    for (digit, k) in [('1', &ids.a), ('2', &ids.a_second)] {
        let stored = publish(digit, k).unwrap();
        assert_eq!(stored.owner, owners.0.to_string());
        assert_eq!(stored.signer, fp(k));
        stored.check_signed(&ids.trust, &owners).unwrap();
    }
    // The other identity's key, whatever its registry role, is refused.
    assert_eq!(
        publish('3', &ids.b).map(|_| ()),
        Err(PublicationRefusal::SignerNotOwner)
    );
    // A key the owner has retired is refused.
    assert_eq!(
        publish('4', &ids.a_retired).map(|_| ()),
        Err(PublicationRefusal::SignerKeyNotActive)
    );
}

/// Run owners fixed by chain root id, as the node reads them from the run's
/// stored owner.
struct RunOwners(Vec<(&'static str, PrincipalId)>);

impl RootOwners for RunOwners {
    fn owner_of(&self, root: &PublicationRoot) -> Result<PrincipalId, PublicationRefusal> {
        let PublicationRoot::RecordedRun { chain_root_id, .. } = root else {
            return Err(PublicationRefusal::RootUnknown);
        };
        self.0
            .iter()
            .find(|(id, _)| id == chain_root_id)
            .map(|(_, owner)| owner.clone())
            .ok_or(PublicationRefusal::RootUnknown)
    }
}

#[test]
fn only_a_key_of_the_identity_that_owns_a_recorded_run_signs_its_publication() {
    let node = Node::new();
    let ids = Identities::new(&node);
    let owners = RunOwners(vec![
        ("T-run-of-a", ids.owner(&ids.a)),
        ("T-run-of-b", ids.owner(&ids.b)),
    ]);
    let run_record = |digit: char, run: &str| {
        let mut record = node.record(digit, NOW + DAY);
        record.root = PublicationRoot::RecordedRun {
            chain_root_id: run.to_owned(),
            head_digest: "e".repeat(64),
        };
        record
    };
    let publish = |digit: char, run: &str, signer_key: &Ed25519SigningKey| {
        let record = run_record(digit, run);
        let signature = record.sign_as_owner(signer_key).unwrap();
        publish_record(
            node.root.path(),
            &node.node,
            &ids.trust,
            &owners,
            &fp(signer_key),
            record,
            signature,
            limits(90),
            NOW,
        )
    };
    // Either active key of the run's owning identity publishes it, and the
    // stored record seals that owner.
    for (digit, k) in [('1', &ids.a), ('2', &ids.a_second)] {
        let stored = publish(digit, "T-run-of-a", k).unwrap();
        assert_eq!(stored.owner, ids.owner(&ids.a).to_string());
        stored.check_signed(&ids.trust, &owners).unwrap();
    }
    // The other identity's own run is its own.
    assert_eq!(
        publish('3', "T-run-of-b", &ids.b).unwrap().owner,
        ids.owner(&ids.b).to_string()
    );
    // Another identity's key, whatever its registry role, is refused, in
    // both directions.
    assert_eq!(
        publish('4', "T-run-of-a", &ids.b).map(|_| ()),
        Err(PublicationRefusal::SignerNotOwner)
    );
    assert_eq!(
        publish('5', "T-run-of-b", &ids.a).map(|_| ()),
        Err(PublicationRefusal::SignerNotOwner)
    );
    // A key the owner has retired is refused.
    assert_eq!(
        publish('6', "T-run-of-a", &ids.a_retired).map(|_| ()),
        Err(PublicationRefusal::SignerKeyNotActive)
    );
    // A run the node does not hold has no owner to publish for.
    assert_eq!(
        publish('7', "T-run-unheld", &ids.a).map(|_| ()),
        Err(PublicationRefusal::RootUnknown)
    );
    // The record shape names a chain root and the head digest it was read at.
    let mut bad = run_record('8', "T-run-of-a");
    bad.root = PublicationRoot::RecordedRun {
        chain_root_id: String::new(),
        head_digest: "e".repeat(64),
    };
    assert!(matches!(
        bad.validate_shape(),
        Err(PublicationRefusal::Malformed(_))
    ));
    let mut bad = run_record('9', "T-run-of-a");
    bad.root = PublicationRoot::RecordedRun {
        chain_root_id: "T-run-of-a".into(),
        head_digest: "not-a-digest".into(),
    };
    assert!(matches!(
        bad.validate_shape(),
        Err(PublicationRefusal::Malformed(_))
    ));
}

#[test]
fn a_root_with_no_owner_or_no_record_is_published_by_nobody() {
    struct Nobody(PublicationRefusal);
    impl RootOwners for Nobody {
        fn owner_of(&self, _: &PublicationRoot) -> Result<PrincipalId, PublicationRefusal> {
            Err(self.0.clone())
        }
    }
    let node = Node::new();
    for refusal in [
        PublicationRefusal::RootUnowned,
        PublicationRefusal::RootUnknown,
    ] {
        let record = node.record('5', NOW + DAY);
        let signature = record.sign_as_owner(&node.owner_key).unwrap();
        let refused = publish_record(
            node.root.path(),
            &node.node,
            &node.trust(),
            &Nobody(refusal.clone()),
            &fp(&node.owner_key),
            record,
            signature,
            limits(90),
            NOW,
        );
        assert_eq!(refused.map(|_| ()), Err(refusal));
    }
}

#[test]
fn the_first_freeze_owns_a_manifest_and_another_identity_cannot_take_it() {
    let node = Node::new();
    let ids = Identities::new(&node);
    let (a, b) = (ids.owner(&ids.a), ids.owner(&ids.b));
    let hash = "c".repeat(64);
    let first = record_freeze(node.root.path(), &node.node, &hash, &a, NOW).unwrap();
    assert_eq!(first.owner, a.to_string());
    // The same identity again changes nothing, even later.
    assert_eq!(
        record_freeze(node.root.path(), &node.node, &hash, &a, NOW + 5).unwrap(),
        first
    );
    assert_eq!(
        record_freeze(node.root.path(), &node.node, &hash, &b, NOW + 6),
        Err(PublicationRefusal::FrozenByAnother)
    );
    let owners = FrozenExportOwners {
        app_root: node.root.path(),
        node_key: node.node.public_key(),
    };
    let root = |hash: &str| PublicationRoot::BundleExport {
        manifest_hash: hash.to_owned(),
    };
    assert_eq!(owners.owner_of(&root(&hash)), Ok(a));
    assert_eq!(
        owners.owner_of(&root(&"d".repeat(64))),
        Err(PublicationRefusal::RootUnknown)
    );
}

#[test]
fn a_root_carrying_the_other_forms_field_is_refused_at_parse() {
    use serde_json::json;
    // The gate reads the root's fields from the request and the handler reads
    // the parsed root: a root of one form carrying a field of the other must
    // not parse, so the two never judge different roots.
    for root in [
        json!({"kind": "bundle_export", "manifest_hash": "a".repeat(64), "chain_root_id": "T-1"}),
        json!({"kind": "recorded_run", "chain_root_id": "T-1", "head_digest": "e".repeat(64),
               "manifest_hash": "a".repeat(64)}),
        json!({"kind": "bundle_export", "manifest_hash": "a".repeat(64), "head_digest": "e".repeat(64)}),
    ] {
        assert!(
            serde_json::from_value::<PublicationRoot>(root.clone()).is_err(),
            "{root}"
        );
    }
    for root in [
        json!({"kind": "bundle_export", "manifest_hash": "a".repeat(64)}),
        json!({"kind": "recorded_run", "chain_root_id": "T-1", "head_digest": "e".repeat(64)}),
    ] {
        serde_json::from_value::<PublicationRoot>(root).unwrap();
    }
    // The same holds inside a whole record.
    let node = Node::new();
    let mut value = serde_json::to_value(node.record('1', NOW + DAY)).unwrap();
    value["root"]["chain_root_id"] = json!("T-1");
    assert!(serde_json::from_value::<PublicationRecord>(value).is_err());
}
