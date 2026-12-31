use lillux::Sha256Digest;
use lillux::crypto::{Ed25519SigningKey, KeyAlgorithm, TaggedSignature};
use serde_json::{Value, json};

use super::*;

const ARCHIVE: &[u8] = b"the node archive bytes";

fn pinned(key: &Ed25519SigningKey, standing: SignerStanding) -> PinnedKey {
    PinnedKey {
        key: key.public_key(),
        standing,
    }
}

fn sign_text(key: &Ed25519SigningKey, message: &[u8]) -> String {
    TaggedSignature {
        algorithm: KeyAlgorithm::Ed25519,
        signature: key.sign(message),
    }
    .to_tagged_string()
}

fn manifest_value(publisher: &Ed25519SigningKey) -> Value {
    json!({
        "schema": MANIFEST_SCHEMA,
        "version": "0.6.0",
        "tag": "v0.6.0",
        "source_sha": "abc123",
        "source_date_epoch": 1_764_000_000u64,
        "build_run": "run-1",
        "publisher_fp": publisher.fingerprint().to_hex(),
        "archives": [
            {
                "name": "ryeos-node-0.6.0-x86_64.tar.gz",
                "bytes": ARCHIVE.len(),
                "sha256": Sha256Digest::of(ARCHIVE).to_string(),
            }
        ],
    })
}

fn expect() -> Expect<'static> {
    Expect {
        version: "0.6.0",
        tag: "v0.6.0",
        installed_version: None,
        allow_downgrade: None,
    }
}

fn fact() -> ArchiveFact<'static> {
    ArchiveFact {
        name: "ryeos-node-0.6.0-x86_64.tar.gz",
        bytes: ARCHIVE.len() as u64,
        sha256: Sha256Digest::of(ARCHIVE),
    }
}

/// A release signed correctly by `signer` over `manifest`.
fn signed(signer: &Ed25519SigningKey, manifest: &Value) -> (Vec<u8>, String) {
    let bytes = serde_json::to_vec(manifest).unwrap();
    let signature = sign_text(signer, &signed_bytes(&bytes));
    (bytes, signature)
}

fn refusal(
    manifest: &Value,
    signer: &Ed25519SigningKey,
    pinned: &[PinnedKey],
    expect: &Expect<'_>,
    archives: &[ArchiveFact<'_>],
) -> ReleaseRefusal {
    let (bytes, signature) = signed(signer, manifest);
    verify_release(Some(&bytes), Some(&signature), pinned, expect, archives)
        .expect_err("the release must be refused")
}

#[test]
fn a_good_release_installs() {
    let publisher = Ed25519SigningKey::generate();
    let (bytes, signature) = signed(&publisher, &manifest_value(&publisher));
    let verified = verify_release(
        Some(&bytes),
        Some(&signature),
        &[pinned(&publisher, SignerStanding::Active)],
        &expect(),
        &[fact()],
    )
    .expect("a good release verifies");
    assert_eq!(verified.signer, publisher.fingerprint());
    assert_eq!(verified.manifest.version, "0.6.0");
}

#[test]
fn a_tampered_archive_is_refused_whatever_its_own_checksum_file_says() {
    let publisher = Ed25519SigningKey::generate();
    // Only the signed manifest's digest counts; the archive's own digest file,
    // which an attacker can rewrite to match the tampered bytes, is never read.
    let tampered = ArchiveFact {
        sha256: Sha256Digest::of(b"tampered bytes of the same length!"),
        ..fact()
    };
    let error = refusal(
        &manifest_value(&publisher),
        &publisher,
        &[pinned(&publisher, SignerStanding::Active)],
        &expect(),
        &[tampered],
    );
    assert_eq!(error.code, "release_archive_digest_mismatch");
    assert_eq!(error.archive.as_deref(), Some(fact().name));
    assert_eq!(error.field, "sha256");
}

#[test]
fn a_manifest_signed_under_another_key_is_refused() {
    let publisher = Ed25519SigningKey::generate();
    let other = Ed25519SigningKey::generate();
    let error = refusal(
        &manifest_value(&other),
        &other,
        &[pinned(&publisher, SignerStanding::Active)],
        &expect(),
        &[fact()],
    );
    assert_eq!(error.code, "release_signature_invalid");
}

#[test]
fn a_dev_signed_manifest_is_refused_unless_the_dev_key_is_pinned() {
    let official = Ed25519SigningKey::generate();
    let dev = Ed25519SigningKey::generate();
    let manifest = manifest_value(&dev);
    let error = refusal(
        &manifest,
        &dev,
        &[pinned(&official, SignerStanding::Active)],
        &expect(),
        &[fact()],
    );
    assert_eq!(error.code, "release_signature_invalid");
    // The dev key admitted explicitly, as `--trust-file` pins it, verifies.
    let (bytes, signature) = signed(&dev, &manifest);
    verify_release(
        Some(&bytes),
        Some(&signature),
        &[
            pinned(&official, SignerStanding::Active),
            pinned(&dev, SignerStanding::Active),
        ],
        &expect(),
        &[fact()],
    )
    .expect("a pinned dev key verifies a dev-signed rehearsal");
}

#[test]
fn a_signature_over_the_manifest_without_the_context_prefix_is_refused() {
    let publisher = Ed25519SigningKey::generate();
    let bytes = serde_json::to_vec(&manifest_value(&publisher)).unwrap();
    let signature = sign_text(&publisher, &bytes);
    let error = verify_release(
        Some(&bytes),
        Some(&signature),
        &[pinned(&publisher, SignerStanding::Active)],
        &expect(),
        &[fact()],
    )
    .unwrap_err();
    assert_eq!(error.code, "release_signature_invalid");
}

#[test]
fn a_retired_or_revoked_signer_signs_no_new_install() {
    let publisher = Ed25519SigningKey::generate();
    let manifest = manifest_value(&publisher);
    let retired = refusal(
        &manifest,
        &publisher,
        &[pinned(&publisher, SignerStanding::Retired)],
        &expect(),
        &[fact()],
    );
    assert_eq!(retired.code, "release_signer_retired");
    let revoked = refusal(
        &manifest,
        &publisher,
        &[pinned(&publisher, SignerStanding::Revoked)],
        &expect(),
        &[fact()],
    );
    assert_eq!(revoked.code, "release_signer_revoked");
}

#[test]
fn a_downgrade_is_refused_unless_the_exact_target_is_named() {
    let publisher = Ed25519SigningKey::generate();
    let manifest = manifest_value(&publisher);
    let keys = [pinned(&publisher, SignerStanding::Active)];
    let installed = Expect {
        installed_version: Some("0.7.0"),
        ..expect()
    };
    let error = refusal(&manifest, &publisher, &keys, &installed, &[fact()]);
    assert_eq!(error.code, "release_downgrade_refused");
    assert_eq!(error.field, "version");
    let (bytes, signature) = signed(&publisher, &manifest);
    let allowed = Expect {
        allow_downgrade: Some("0.6.0"),
        ..installed
    };
    verify_release(Some(&bytes), Some(&signature), &keys, &allowed, &[fact()])
        .expect("the named target is allowed");
    let wrong_target = Expect {
        allow_downgrade: Some("0.5.0"),
        ..installed
    };
    assert_eq!(
        verify_release(
            Some(&bytes),
            Some(&signature),
            &keys,
            &wrong_target,
            &[fact()]
        )
        .unwrap_err()
        .code,
        "release_downgrade_refused"
    );
    // The same version, and a pre-release's final release, are not downgrades.
    let same = Expect {
        installed_version: Some("0.6.0"),
        ..expect()
    };
    verify_release(Some(&bytes), Some(&signature), &keys, &same, &[fact()]).expect("same version");
    let from_rc = Expect {
        installed_version: Some("0.6.0-rc.1"),
        ..expect()
    };
    verify_release(Some(&bytes), Some(&signature), &keys, &from_rc, &[fact()])
        .expect("an rc to its release");
}

#[test]
fn a_missing_or_unreadable_manifest_or_signature_is_refused() {
    let publisher = Ed25519SigningKey::generate();
    let (bytes, signature) = signed(&publisher, &manifest_value(&publisher));
    let keys = [pinned(&publisher, SignerStanding::Active)];
    let code = |manifest: Option<&[u8]>, signature: Option<&str>| {
        verify_release(manifest, signature, &keys, &expect(), &[fact()])
            .unwrap_err()
            .code
    };
    assert_eq!(code(None, Some(&signature)), "release_manifest_missing");
    assert_eq!(code(Some(&bytes), None), "release_signature_missing");
    assert_eq!(
        code(Some(&bytes), Some("not a signature")),
        "release_signature_malformed"
    );
    // A manifest that is not JSON, signed correctly, is malformed.
    let junk = b"not json".to_vec();
    let junk_signature = sign_text(&publisher, &signed_bytes(&junk));
    assert_eq!(
        code(Some(&junk), Some(&junk_signature)),
        "release_manifest_malformed"
    );
}

#[test]
fn the_manifest_must_name_the_signer_the_schema_the_version_and_the_tag_requested() {
    let publisher = Ed25519SigningKey::generate();
    let other = Ed25519SigningKey::generate();
    let keys = [pinned(&publisher, SignerStanding::Active)];
    let code = |manifest: Value, expect: Expect<'_>| {
        refusal(&manifest, &publisher, &keys, &expect, &[fact()]).code
    };
    assert_eq!(
        code(manifest_value(&other), expect()),
        "release_publisher_mismatch"
    );
    let mut schema = manifest_value(&publisher);
    schema["schema"] = json!("ryeos-release-manifest/2");
    assert_eq!(code(schema, expect()), "release_manifest_schema_unknown");
    let asked_version = Expect {
        version: "0.6.1",
        ..expect()
    };
    assert_eq!(
        code(manifest_value(&publisher), asked_version),
        "release_version_mismatch"
    );
    let asked_tag = Expect {
        tag: "v0.6.1",
        ..expect()
    };
    assert_eq!(
        code(manifest_value(&publisher), asked_tag),
        "release_tag_mismatch"
    );
}

#[test]
fn archive_faults_name_the_archive_and_the_field() {
    let publisher = Ed25519SigningKey::generate();
    let keys = [pinned(&publisher, SignerStanding::Active)];

    let mut twice = manifest_value(&publisher);
    let entry = twice["archives"][0].clone();
    twice["archives"].as_array_mut().unwrap().push(entry);
    let error = refusal(&twice, &publisher, &keys, &expect(), &[fact()]);
    assert_eq!(error.code, "release_archive_duplicate");
    assert_eq!(error.archive.as_deref(), Some(fact().name));

    let unnamed = ArchiveFact {
        name: "ryeos-other.tar.gz",
        ..fact()
    };
    let error = refusal(
        &manifest_value(&publisher),
        &publisher,
        &keys,
        &expect(),
        &[unnamed],
    );
    assert_eq!(error.code, "release_archive_unnamed");
    assert_eq!(error.archive.as_deref(), Some("ryeos-other.tar.gz"));

    let short = ArchiveFact { bytes: 1, ..fact() };
    let error = refusal(
        &manifest_value(&publisher),
        &publisher,
        &keys,
        &expect(),
        &[short],
    );
    assert_eq!(error.code, "release_archive_size_mismatch");
    assert_eq!(error.field, "bytes");

    let mut untagged = manifest_value(&publisher);
    untagged["archives"][0]["sha256"] = json!(Sha256Digest::of(ARCHIVE).to_bare_hex());
    let error = refusal(&untagged, &publisher, &keys, &expect(), &[fact()]);
    assert_eq!(error.code, "release_manifest_malformed");
    assert_eq!(error.archive.as_deref(), Some(fact().name));
    assert!(error.to_string().contains("digest_untagged"), "{error}");
}

#[test]
fn nothing_is_read_from_a_manifest_whose_signature_did_not_verify() {
    // A manifest of the wrong shape with a bad signature is refused for the
    // signature, never for its content.
    let publisher = Ed25519SigningKey::generate();
    let other = Ed25519SigningKey::generate();
    let junk = b"{\"schema\": 7}".to_vec();
    let signature = sign_text(&other, &signed_bytes(&junk));
    let error = verify_release(
        Some(&junk),
        Some(&signature),
        &[pinned(&publisher, SignerStanding::Active)],
        &expect(),
        &[],
    )
    .unwrap_err();
    assert_eq!(error.code, "release_signature_invalid");
}
