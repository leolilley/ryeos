use ryeos_engine::trust::{SignerScope, TrustStore, TrustedSignerEntry};

use super::*;
use crate::lifecycle_binaries_record::record;
use crate::lifecycle_bundle_resign::tests::{fingerprint_of, throwaway_key};

fn trusting(key: &lillux::crypto::Ed25519SigningKey) -> TrustStore {
    TrustStore::from_signer_entries(&[TrustedSignerEntry {
        fingerprint: fingerprint_of(key),
        public_key: format!(
            "ed25519:{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                key.public_key().raw_bytes()
            )
        ),
        label: "release publisher".to_owned(),
        scope: SignerScope::everywhere(),
        endorsements: None,
        retired: None,
    }])
    .unwrap()
}

fn prefix_with_daemon(dir: &Path, bytes: &[u8]) -> PathBuf {
    let prefix = dir.join("released");
    std::fs::create_dir_all(prefix.join("bin")).unwrap();
    std::fs::write(prefix.join("bin/ryeosd"), bytes).unwrap();
    prefix
}

fn code_of(error: anyhow::Error) -> &'static str {
    error
        .downcast_ref::<ryeos_node::ryeosd_record::RyeosdRefusal>()
        .expect("a resolver refusal")
        .code()
}

#[test]
fn a_daemon_and_the_record_the_trusted_key_signed_verify() {
    let temp = tempfile::tempdir().unwrap();
    let (key_path, key) = throwaway_key(temp.path(), "release.key");
    let prefix = prefix_with_daemon(temp.path(), b"controller daemon");
    let recorded = record(&prefix, &key_path, &fingerprint_of(&key)).unwrap();
    let verified = verify(&prefix, &trusting(&key)).unwrap();
    assert_eq!(verified.digest, recorded.digest);
}

#[test]
fn a_tampered_daemon_and_a_missing_record_are_refused() {
    let temp = tempfile::tempdir().unwrap();
    let (key_path, key) = throwaway_key(temp.path(), "release.key");
    let prefix = prefix_with_daemon(temp.path(), b"controller daemon");
    record(&prefix, &key_path, &fingerprint_of(&key)).unwrap();

    std::fs::write(prefix.join("bin/ryeosd"), b"tampered daemon").unwrap();
    assert_eq!(
        code_of(verify(&prefix, &trusting(&key)).unwrap_err()),
        "ryeosd_digest_mismatch"
    );

    std::fs::remove_file(prefix.join("share/ryeos/binaries.yaml")).unwrap();
    assert_eq!(
        code_of(verify(&prefix, &trusting(&key)).unwrap_err()),
        "ryeosd_record_missing"
    );
}

#[test]
fn only_the_official_publisher_stands_behind_a_released_record() {
    let temp = tempfile::tempdir().unwrap();
    let (key_path, key) = throwaway_key(temp.path(), "release.key");
    let prefix = prefix_with_daemon(temp.path(), b"controller daemon");
    record(&prefix, &key_path, &fingerprint_of(&key)).unwrap();
    // A record signed by any other key, as a development key is, is refused
    // under the trust `ryeos binaries verify` holds.
    assert_eq!(
        code_of(verify(&prefix, &official_trust().unwrap()).unwrap_err()),
        "ryeosd_record_unverified"
    );
}
