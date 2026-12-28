use ryeos_engine::trust::{SignerScope, TrustStore, TrustedSignerEntry};
use ryeos_node::ryeosd_record::{record_path, resolve};

use super::*;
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
        label: "install publisher".to_owned(),
        scope: SignerScope::everywhere(),
        endorsements: None,
        retired: None,
    }])
    .unwrap()
}

fn prefix_with_daemon(dir: &Path, bytes: &[u8]) -> PathBuf {
    let prefix = dir.join("prefix");
    std::fs::create_dir_all(prefix.join("bin")).unwrap();
    std::fs::write(prefix.join("bin").join(DAEMON_BINARY), bytes).unwrap();
    prefix
}

#[test]
fn the_record_it_writes_is_what_the_resolver_accepts_and_a_changed_file_is_not() {
    let temp = tempfile::tempdir().unwrap();
    let (key_path, key) = throwaway_key(temp.path(), "install.key");
    let prefix = prefix_with_daemon(temp.path(), b"daemon build");
    let recorded = record(&prefix, &key_path, &fingerprint_of(&key)).unwrap();
    assert_eq!(recorded.record, record_path(&prefix.join("bin")));
    let verified = resolve(&prefix.join("bin"), &trusting(&key)).unwrap();
    assert_eq!(verified.digest, recorded.digest);

    std::fs::write(prefix.join("bin").join(DAEMON_BINARY), b"other build").unwrap();
    let error = resolve(&prefix.join("bin"), &trusting(&key)).unwrap_err();
    assert_eq!(error.code(), "ryeosd_digest_mismatch");

    // Recording again names the new file and replaces the record.
    let again = record(&prefix, &key_path, &fingerprint_of(&key)).unwrap();
    assert_ne!(again.digest, recorded.digest);
    resolve(&prefix.join("bin"), &trusting(&key)).unwrap();
}

#[test]
fn a_key_that_is_not_the_named_one_writes_nothing() {
    let temp = tempfile::tempdir().unwrap();
    let (key_path, _) = throwaway_key(temp.path(), "install.key");
    let (_, other) = throwaway_key(temp.path(), "other.key");
    let prefix = prefix_with_daemon(temp.path(), b"daemon build");
    let error = record(&prefix, &key_path, &fingerprint_of(&other)).unwrap_err();
    assert!(
        format!("{error:#}").contains("signing_key_fingerprint_mismatch"),
        "{error:#}"
    );
    assert!(!prefix.join(RECORD_RELATIVE).exists());
}

#[test]
fn an_install_with_no_ryeosd_writes_nothing() {
    let temp = tempfile::tempdir().unwrap();
    let (key_path, key) = throwaway_key(temp.path(), "install.key");
    let prefix = temp.path().join("prefix");
    std::fs::create_dir_all(prefix.join("bin")).unwrap();
    let error = record(&prefix, &key_path, &fingerprint_of(&key)).unwrap_err();
    assert!(
        format!("{error:#}").contains("binaries_record_ryeosd_unreadable"),
        "{error:#}"
    );
    assert!(!prefix.join(RECORD_RELATIVE).exists());
}
