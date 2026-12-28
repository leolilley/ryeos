use std::path::Path;

use lillux::crypto::{Ed25519SigningKey, generate_signing_key};
use ryeos_engine::trust::{SignerScope, TrustStore, TrustedSignerEntry};

use super::*;

fn trusting(key: &Ed25519SigningKey) -> TrustStore {
    TrustStore::from_signer_entries(&[TrustedSignerEntry {
        fingerprint: lillux::signature::compute_fingerprint(&key.public_key()),
        public_key: format!(
            "ed25519:{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                key.public_key().raw_bytes()
            )
        ),
        label: "install publisher".to_owned(),
        scope: SignerScope::everywhere(),
        endorsements: None,
        retired: None,
    }])
    .unwrap()
}

fn digest_of(bytes: &[u8]) -> String {
    format!("{DIGEST_PREFIX}{}", lillux::sha256_hex(bytes))
}

/// An install prefix with `bin/ryeosd` holding `program` and the record
/// `record` (when given); returns `<prefix>/bin`.
fn install(prefix: &Path, program: Option<&[u8]>, record: Option<&str>) -> PathBuf {
    let bin = prefix.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    if let Some(program) = program {
        std::fs::write(bin.join(DAEMON_BINARY), program).unwrap();
    }
    if let Some(record) = record {
        let path = record_path(&bin);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, record).unwrap();
    }
    bin
}

fn refusal(result: Result<VerifiedRyeosd, RyeosdRefusal>) -> RyeosdRefusal {
    result.expect_err("the resolver must refuse")
}

#[test]
fn a_ryeosd_matching_its_signed_record_resolves_with_the_recorded_digest() {
    let key = generate_signing_key();
    let program = b"daemon build one";
    let temp = tempfile::tempdir().unwrap();
    let record = signed_record(&key, &digest_of(program));
    let bin = install(temp.path(), Some(program), Some(&record));
    let verified = resolve(&bin, &trusting(&key)).unwrap();
    assert_eq!(verified.digest, digest_of(program));
}

#[test]
fn a_ryeosd_that_differs_from_the_record_is_refused_with_both_digests() {
    let key = generate_signing_key();
    let temp = tempfile::tempdir().unwrap();
    let record = signed_record(&key, &digest_of(b"daemon build one"));
    let bin = install(temp.path(), Some(b"swapped daemon"), Some(&record));
    let error = refusal(resolve(&bin, &trusting(&key)));
    assert_eq!(error.code(), "ryeosd_digest_mismatch");
    let text = error.to_string();
    assert!(text.contains(&digest_of(b"swapped daemon")), "{text}");
    assert!(text.contains(&digest_of(b"daemon build one")), "{text}");
}

#[test]
fn no_ryeosd_beside_the_binary_is_refused_even_with_a_record() {
    let key = generate_signing_key();
    let temp = tempfile::tempdir().unwrap();
    let record = signed_record(&key, &digest_of(b"x"));
    let bin = install(temp.path(), None, Some(&record));
    assert_eq!(
        refusal(resolve(&bin, &trusting(&key))).code(),
        "ryeosd_missing"
    );
}

#[test]
fn an_install_with_no_record_is_refused() {
    let key = generate_signing_key();
    let temp = tempfile::tempdir().unwrap();
    let bin = install(temp.path(), Some(b"daemon"), None);
    assert_eq!(
        refusal(resolve(&bin, &trusting(&key))).code(),
        "ryeosd_record_missing"
    );
}

#[test]
fn a_record_signed_by_an_untrusted_key_is_refused() {
    let signer = generate_signing_key();
    let other = generate_signing_key();
    let temp = tempfile::tempdir().unwrap();
    let record = signed_record(&signer, &digest_of(b"daemon"));
    let bin = install(temp.path(), Some(b"daemon"), Some(&record));
    assert_eq!(
        refusal(resolve(&bin, &trusting(&other))).code(),
        "ryeosd_record_unverified"
    );
}

#[test]
fn an_unsigned_or_edited_record_is_refused() {
    let key = generate_signing_key();
    let temp = tempfile::tempdir().unwrap();
    let unsigned = format!("schema: 1\nryeosd: {}\n", digest_of(b"daemon"));
    let bin = install(temp.path(), Some(b"daemon"), Some(&unsigned));
    assert_eq!(
        refusal(resolve(&bin, &trusting(&key))).code(),
        "ryeosd_record_unverified"
    );
    // Editing the digest inside a signed record breaks its content hash.
    let signed = signed_record(&key, &digest_of(b"daemon"));
    let edited = signed.replace(&digest_of(b"daemon"), &digest_of(b"evil"));
    std::fs::write(record_path(&bin), edited).unwrap();
    assert_eq!(
        refusal(resolve(&bin, &trusting(&key))).code(),
        "ryeosd_record_unverified"
    );
}

#[test]
fn a_record_with_an_unknown_field_or_schema_or_digest_form_is_refused() {
    let key = generate_signing_key();
    let temp = tempfile::tempdir().unwrap();
    let bin = install(temp.path(), Some(b"daemon"), None);
    let sign = |body: &str| lillux::signature::sign_content(body, &key, "#", None);
    for body in [
        format!("schema: 1\nryeosd: {}\nextra: 1\n", digest_of(b"daemon")),
        format!("schema: 2\nryeosd: {}\n", digest_of(b"daemon")),
        "schema: 1\nryeosd: md5:00\n".to_owned(),
    ] {
        std::fs::create_dir_all(record_path(&bin).parent().unwrap()).unwrap();
        std::fs::write(record_path(&bin), sign(&body)).unwrap();
        assert_eq!(
            refusal(resolve(&bin, &trusting(&key))).code(),
            "ryeosd_record_unverified",
            "{body}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_symlinked_ryeosd_is_refused_and_never_followed() {
    let key = generate_signing_key();
    let temp = tempfile::tempdir().unwrap();
    let record = signed_record(&key, &digest_of(b"daemon"));
    let bin = install(temp.path(), None, Some(&record));
    let elsewhere = temp.path().join("elsewhere");
    std::fs::write(&elsewhere, b"daemon").unwrap();
    std::os::unix::fs::symlink(&elsewhere, bin.join(DAEMON_BINARY)).unwrap();
    assert!(resolve(&bin, &trusting(&key)).is_err());
}

#[test]
fn the_held_handle_is_what_was_hashed_even_if_the_path_is_replaced_after() {
    let key = generate_signing_key();
    let temp = tempfile::tempdir().unwrap();
    let record = signed_record(&key, &digest_of(b"daemon"));
    let bin = install(temp.path(), Some(b"daemon"), Some(&record));
    let verified = resolve(&bin, &trusting(&key)).unwrap();
    std::fs::remove_file(bin.join(DAEMON_BINARY)).unwrap();
    std::fs::write(bin.join(DAEMON_BINARY), b"replacement").unwrap();
    let held = verified.file.read_bounded(1024).unwrap();
    assert_eq!(held, b"daemon");
}
