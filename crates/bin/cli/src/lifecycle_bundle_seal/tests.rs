use std::path::{Path, PathBuf};

use base64::Engine as _;
use ryeos_engine::trust::{SignerScope, TrustStore, TrustedSignerEntry};

use super::*;
use crate::lifecycle_bundle_resign::tests::{
    fingerprint_of, publish_shaped_registry, snapshot, source_tree,
};

struct Fixture {
    work: tempfile::TempDir,
    source: PathBuf,
    profile: PathBuf,
    trust_out: PathBuf,
    registry: PathBuf,
    publisher: String,
    dev: Ed25519SigningKey,
}

impl Fixture {
    fn new() -> Self {
        let workspace = ryeos_engine::test_support::workspace_root();
        let dev = lillux::crypto::load_signing_key(&workspace.join(".dev-keys/PUBLISHER_DEV.pem"))
            .expect("development publisher key");
        let work = tempfile::tempdir().unwrap();
        let registry = publish_shaped_registry(work.path(), &dev);
        let source = source_tree(work.path());
        let profile = work.path().join("author-profile.yaml");
        std::fs::copy(
            workspace.join("bundles/.ryeos/node/init/profiles/standard.yaml"),
            &profile,
        )
        .unwrap();
        let trust_out = work.path().join("AUTHOR_TRUST.toml");
        let publisher = format!("fp:{}", fingerprint_of(&dev));
        Fixture {
            work,
            source,
            profile,
            trust_out,
            registry,
            publisher,
            dev,
        }
    }

    fn seal(&self, key: Ed25519SigningKey) -> Result<SealOutcome, SealError> {
        seal_with_key(
            key,
            &self.source,
            &self.profile,
            &self.trust_out,
            "author",
            vec![self.registry.clone()],
            std::slice::from_ref(&self.publisher),
        )
    }
}

/// Every encoding of `key` a leak could take: the 32-byte seed and the 64-byte
/// keypair, each raw, hex, standard and URL-safe base64, plus a PEM marker.
fn forbidden_needles(key: &Ed25519SigningKey) -> Vec<Vec<u8>> {
    let der = key.to_pkcs8_der().expect("encode key");
    assert_eq!(&der[14..16], &[0x04, 0x20], "PKCS#8 Ed25519 seed header");
    let seed: [u8; 32] = der[16..48].try_into().expect("32-byte seed");
    let mut keypair = seed.to_vec();
    keypair.extend_from_slice(key.public_key().raw_bytes());
    let mut needles: Vec<Vec<u8>> = Vec::new();
    for bytes in [seed.to_vec(), keypair] {
        needles.push(bytes.clone());
        needles.push(
            bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                .into_bytes(),
        );
        needles.push(
            base64::engine::general_purpose::STANDARD
                .encode(&bytes)
                .into_bytes(),
        );
        needles.push(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(&bytes)
                .into_bytes(),
        );
    }
    needles.push(b"PRIVATE KEY".to_vec());
    needles
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn trust_for(doc_path: &Path, dev: &Ed25519SigningKey) -> (TrustStore, String) {
    let text = std::fs::read_to_string(doc_path).unwrap();
    let doc = ryeos_engine::trust::PublisherTrustDoc::parse(&text).unwrap();
    let store = TrustStore::from_signer_entries(&[
        TrustedSignerEntry {
            fingerprint: doc.fingerprint.clone(),
            public_key: doc.public_key.clone(),
            label: doc.owner.clone(),
            scope: SignerScope::everywhere(),
            endorsements: None,
            retired: None,
        },
        crate::lifecycle_bundle_resign::tests::trusted_entry(dev, "dependency publisher"),
    ])
    .unwrap();
    (store, doc.fingerprint)
}

/// The signer fingerprint on every signed file of `root`.
fn signers(root: &Path) -> Vec<String> {
    let envelope = ryeos_engine::contracts::SignatureEnvelope {
        prefix: "#".to_owned(),
        suffix: None,
        after_shebang: false,
    };
    snapshot(root)
        .into_iter()
        .filter_map(|(_, bytes)| {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            ryeos_engine::item_resolution::parse_signature_header(&text, &envelope)
                .map(|header| header.signer_fingerprint)
        })
        .collect()
}

/// How many signed files of `root` verify under `trust`, and how many do not.
fn verify_tree(root: &Path, trust: &TrustStore) -> (usize, usize) {
    let envelope = ryeos_engine::contracts::SignatureEnvelope {
        prefix: "#".to_owned(),
        suffix: None,
        after_shebang: false,
    };
    let context = ryeos_engine::trust::SignerContext::bundle("node");
    let (mut good, mut bad) = (0, 0);
    for (_, bytes) in snapshot(root) {
        let text = String::from_utf8_lossy(&bytes);
        let Some(header) = ryeos_engine::item_resolution::parse_signature_header(&text, &envelope)
        else {
            continue;
        };
        match ryeos_engine::trust::verify_item_signature(&text, &header, &envelope, trust, &context)
        {
            Ok((ryeos_engine::contracts::TrustClass::Trusted, _)) => good += 1,
            Ok(_) | Err(_) => bad += 1,
        }
    }
    (good, bad)
}

#[test]
fn the_output_tree_and_the_output_hold_no_private_key_material() {
    ryeos_engine::skip_without_live_bundles!();
    let fixture = Fixture::new();
    let key = lillux::crypto::generate_signing_key();
    let needles = forbidden_needles(&key);
    let outcome = fixture.seal(key).unwrap();

    // What the step leaves: the signed tree, the signed profile and the trust
    // document. The dependency registry is an input, not output.
    let mut output = snapshot(&fixture.source);
    output.extend(
        snapshot(fixture.work.path())
            .into_iter()
            .filter(|(path, _)| path == &fixture.profile || path == &fixture.trust_out),
    );
    let mut scanned = 0;
    for (path, bytes) in output {
        scanned += 1;
        for needle in &needles {
            assert!(
                !contains(&bytes, needle),
                "{} holds key material",
                path.display()
            );
        }
        assert!(
            path.extension().is_none_or(|ext| ext != "pem"),
            "{} is a key file",
            path.display()
        );
    }
    assert!(scanned >= 4, "only {scanned} files scanned");
    // What the command prints, as text and as JSON.
    let printed = [
        outcome.to_json().to_string(),
        format!("{outcome:?}"),
        format!(
            "sealed {} item(s) under {}",
            outcome.signed, outcome.fingerprint
        ),
    ];
    for text in &printed {
        for needle in &needles {
            assert!(!contains(text.as_bytes(), needle), "{text}");
        }
    }
}

#[test]
fn sealed_bytes_verify_under_the_trust_document_the_step_wrote() {
    ryeos_engine::skip_without_live_bundles!();
    let fixture = Fixture::new();
    let outcome = fixture
        .seal(lillux::crypto::generate_signing_key())
        .unwrap();
    let (trust, fingerprint) = trust_for(&fixture.trust_out, &fixture.dev);
    assert_eq!(fingerprint, outcome.fingerprint);

    let (good, bad) = verify_tree(&fixture.source, &trust);
    assert_eq!(bad, 0);
    assert!(good >= 1, "only {good} signed files verified");
    assert!(
        signers(&fixture.source)
            .iter()
            .all(|signer| signer == &fingerprint),
        "every signed file names the sealing key: {:?}",
        signers(&fixture.source)
    );

    let profile = std::fs::read_to_string(&fixture.profile).unwrap();
    let header =
        lillux::signature::parse_signature_line(profile.lines().next().unwrap(), "#", None)
            .expect("the profile carries a signature line");
    assert_eq!(header.signer_fingerprint, fingerprint);
    let vk = ryeos_engine::trust::PublisherTrustDoc::parse(
        &std::fs::read_to_string(&fixture.trust_out).unwrap(),
    )
    .unwrap()
    .decode_verifying_key()
    .unwrap();
    assert!(lillux::signature::is_valid_signature_for(
        lillux::signature::envelope::LineDomain::Item,
        &header.timestamp,
        &header.content_hash,
        &header.signature_b64,
        &header.signer_fingerprint,
        &lillux::signature::strip_signature_lines(&profile),
        &vk,
        &fingerprint,
    ));
}

#[test]
fn with_the_key_gone_a_changed_byte_fails_and_no_other_key_vouches_for_the_seed() {
    ryeos_engine::skip_without_live_bundles!();
    let fixture = Fixture::new();
    fixture
        .seal(lillux::crypto::generate_signing_key())
        .unwrap();
    let (trust, _) = trust_for(&fixture.trust_out, &fixture.dev);

    let item = fixture
        .source
        .join(ryeos_engine::AI_DIR)
        .join("node/schedules/nightly.yaml");
    let original = std::fs::read(&item).unwrap();
    let mut changed = original.clone();
    let last = changed.len() - 1;
    changed[last.saturating_sub(1)] ^= 0x01;
    std::fs::write(&item, &changed).unwrap();
    let (_, bad) = verify_tree(&fixture.source, &trust);
    assert!(bad >= 1, "a changed byte must fail verification");
    std::fs::write(&item, &original).unwrap();
    assert_eq!(verify_tree(&fixture.source, &trust).1, 0);

    // A second seal generates a different key; its trust document does not
    // vouch for the first seed's bytes.
    let second = Fixture::new();
    second.seal(lillux::crypto::generate_signing_key()).unwrap();
    let (other_trust, other_fingerprint) = trust_for(&second.trust_out, &second.dev);
    let first_fingerprint = trust_for(&fixture.trust_out, &fixture.dev).1;
    assert_ne!(first_fingerprint, other_fingerprint);
    let held = signers(&fixture.source);
    assert!(
        held.iter().all(|signer| *signer == first_fingerprint),
        "every signed file names the first seal's key, never the second's: {held:?} vs {first_fingerprint}"
    );
    let (good, bad) = verify_tree(&fixture.source, &other_trust);
    assert!(bad >= 1, "good {good}, bad {bad}");
}

#[test]
fn an_existing_trust_document_or_a_bad_owner_is_refused_before_anything_is_signed() {
    let fixture = Fixture::new();
    std::fs::write(&fixture.trust_out, b"existing").unwrap();
    let before = snapshot(fixture.work.path());
    let error = fixture
        .seal(lillux::crypto::generate_signing_key())
        .unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("bundle_seal_trust_out_exists")
    );
    assert_eq!(snapshot(fixture.work.path()), before);

    std::fs::remove_file(&fixture.trust_out).unwrap();
    let error = seal_with_key(
        lillux::crypto::generate_signing_key(),
        &fixture.source,
        &fixture.profile,
        &fixture.trust_out,
        "bad\"owner",
        vec![fixture.registry.clone()],
        std::slice::from_ref(&fixture.publisher),
    )
    .unwrap_err();
    assert!(error.to_string().starts_with("bundle_seal_owner_invalid"));
    assert_eq!(
        snapshot(fixture.work.path()),
        before
            .into_iter()
            .filter(|(p, _)| p != &fixture.trust_out)
            .collect::<Vec<_>>()
    );
}
