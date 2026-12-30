//! A revoked key's holder is told `grant_revoked`, through the real request
//! path, once its signature proves it holds the key; anyone else gets the
//! plain refusal a key that was never admitted gets.

use super::*;
use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;

const VAULT: &str = "ryeos.execute.service.vault/list";

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn fingerprint_of(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

/// A request for `fp`'s key id signed by `signer`.
fn send(
    state: &AppState,
    signer: &Ed25519SigningKey,
    fp: &str,
    nonce: &str,
) -> Result<Principal, RequestAuthError> {
    let uri: axum::http::Uri = "/execute".parse().unwrap();
    let timestamp = unix_now().to_string();
    let content_hash = request_content_hash(
        "POST",
        &canonical_path(&uri),
        &lillux::cas::sha256_hex(b"{}"),
        &timestamp,
        nonce,
        &state.identity.principal_id(),
    );
    let signature = signer.sign(content_hash.as_bytes());
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("x-ryeos-key-id", format!("fp:{fp}").parse().unwrap());
    headers.insert("x-ryeos-timestamp", timestamp.parse().unwrap());
    headers.insert("x-ryeos-nonce", nonce.parse().unwrap());
    headers.insert(
        "x-ryeos-signature",
        base64::engine::general_purpose::STANDARD
            .encode(signature.as_bytes())
            .parse()
            .unwrap(),
    );
    verify_request_arriving(state, Arrival::Network, "POST", &uri, &headers, b"{}")
}

fn grant_path(state: &AppState, fp: &str) -> std::path::PathBuf {
    state.config.authorized_keys_dir.join(format!("{fp}.toml"))
}

fn revoke(state: &AppState, fp: &str) {
    ryeos_node_runtime::identity::revoke_authorized_key_cascade(
        &state.config.authorized_keys_dir,
        fp,
        "key compromised",
        "fp:operator",
        false,
        &[],
        &state.identity,
    )
    .unwrap();
}

fn assert_plain(answer: Result<Principal, RequestAuthError>, what: &str) {
    match answer {
        Err(RequestAuthError::Refused(_)) => {}
        other => panic!("{what}: expected the plain refusal, got {other:?}"),
    }
}

fn assert_revoked(answer: Result<Principal, RequestAuthError>, fp: &str) {
    match answer {
        Err(RequestAuthError::Grant(error)) => {
            assert_eq!(error.code(), "grant_revoked");
            let text = error.to_string();
            assert!(text.contains(fp), "{text}");
            assert!(text.contains("fresh grant"), "{text}");
            assert!(
                !text.contains("key compromised"),
                "the reason is the revoker's: {text}"
            );
            assert!(
                !text.contains("fp:operator"),
                "the revoker is not told: {text}"
            );
        }
        other => panic!("expected grant_revoked, got {other:?}"),
    }
}

#[test]
fn a_revoked_holder_is_told_grant_revoked_and_an_impostor_is_told_nothing() {
    let (_tmp, _owner, state) = crate::test_support::build_test_state();
    let holder = Ed25519SigningKey::from_seed(&[201u8; 32]);
    let fp = fingerprint_of(&holder);
    crate::test_support::grant_key(&state, &holder, &[VAULT]);
    send(&state, &holder, &fp, "nonce-before").expect("the grant authenticates");

    revoke(&state, &fp);
    assert!(!grant_path(&state, &fp).exists());
    assert_revoked(send(&state, &holder, &fp, "nonce-after"), &fp);

    // Someone naming the revoked fingerprint without its key gets what a
    // never-admitted key gets.
    let impostor = Ed25519SigningKey::from_seed(&[202u8; 32]);
    let impostor_answer = send(&state, &impostor, &fp, "nonce-impostor");
    let never = Ed25519SigningKey::from_seed(&[203u8; 32]);
    let never_answer = send(&state, &never, &fingerprint_of(&never), "nonce-never");
    match (&impostor_answer, &never_answer) {
        (Err(RequestAuthError::Refused(a)), Err(RequestAuthError::Refused(b))) => {
            assert_eq!(a, "unknown principal");
            assert_eq!(b, "unknown principal");
        }
        other => panic!("expected two plain refusals, got {other:?}"),
    }
}

#[test]
fn a_revoked_grant_put_back_is_typed_for_its_holder_only() {
    let (_tmp, _owner, state) = crate::test_support::build_test_state();
    let holder = Ed25519SigningKey::from_seed(&[204u8; 32]);
    let fp = fingerprint_of(&holder);
    crate::test_support::grant_key(&state, &holder, &[VAULT]);
    let saved = std::fs::read(grant_path(&state, &fp)).unwrap();
    revoke(&state, &fp);
    std::fs::write(grant_path(&state, &fp), saved).unwrap();

    assert_revoked(send(&state, &holder, &fp, "nonce-put-back"), &fp);
    let impostor = Ed25519SigningKey::from_seed(&[205u8; 32]);
    assert_plain(
        send(&state, &impostor, &fp, "nonce-put-back-impostor"),
        "an impostor naming a put-back revoked grant",
    );
}

#[test]
fn a_tombstone_that_records_no_key_still_refuses_plainly() {
    let (_tmp, _owner, state) = crate::test_support::build_test_state();
    let holder = Ed25519SigningKey::from_seed(&[206u8; 32]);
    let fp = fingerprint_of(&holder);
    crate::test_support::grant_key(&state, &holder, &[VAULT]);
    let path = grant_path(&state, &fp);
    let digest = lillux::cas::sha256_hex(&std::fs::read(&path).unwrap());
    let revocations =
        ryeos_node_runtime::grant_revocation::revocations_dir(&state.config.authorized_keys_dir);
    let tombstone = ryeos_node_runtime::grant_revocation::write_tombstone(
        &revocations,
        &fp,
        &digest,
        "fp:operator",
        "key compromised",
        None,
        &state.identity,
    )
    .unwrap();
    assert_eq!(tombstone.schema_version, 1);
    // The grant file still there is refused by its tombstone.
    assert_plain(
        send(&state, &holder, &fp, "nonce-keyless-file"),
        "a keyless tombstone's grant file",
    );
    std::fs::remove_file(&path).unwrap();
    assert_plain(
        send(&state, &holder, &fp, "nonce-keyless-gone"),
        "a keyless tombstone's removed grant",
    );
}

#[test]
fn an_index_entry_naming_a_missing_tombstone_changes_no_answer() {
    let (_tmp, _owner, state) = crate::test_support::build_test_state();
    let holder = Ed25519SigningKey::from_seed(&[207u8; 32]);
    let fp = fingerprint_of(&holder);
    crate::test_support::grant_key(&state, &holder, &[VAULT]);
    let digest = lillux::cas::sha256_hex(&std::fs::read(grant_path(&state, &fp)).unwrap());
    revoke(&state, &fp);
    let revocations =
        ryeos_node_runtime::grant_revocation::revocations_dir(&state.config.authorized_keys_dir);
    std::fs::remove_file(revocations.join(format!("{digest}.toml"))).unwrap();
    assert!(
        ryeos_node_runtime::grant_revocation::key_index_dir(&revocations)
            .join(format!("{fp}.toml"))
            .exists()
    );
    assert_plain(
        send(&state, &holder, &fp, "nonce-dangling"),
        "an index entry whose tombstone is gone",
    );
}

#[test]
fn a_planted_index_entry_never_admits_and_never_types_a_stranger() {
    let (_tmp, _owner, state) = crate::test_support::build_test_state();
    let stranger = Ed25519SigningKey::from_seed(&[208u8; 32]);
    let fp = fingerprint_of(&stranger);
    let revocations =
        ryeos_node_runtime::grant_revocation::revocations_dir(&state.config.authorized_keys_dir);
    let keys = ryeos_node_runtime::grant_revocation::key_index_dir(&revocations);
    std::fs::create_dir_all(&keys).unwrap();
    let body = format!(
        "schema_version = 1\nfingerprint = \"{fp}\"\ngrant_digest = \"{}\"\n",
        "a".repeat(64)
    );
    std::fs::write(keys.join(format!("{fp}.toml")), body).unwrap();
    assert_plain(
        send(&state, &stranger, &fp, "nonce-planted"),
        "an unsigned index entry",
    );
}

#[test]
fn a_key_granted_again_after_its_revocation_authenticates() {
    let (_tmp, _owner, state) = crate::test_support::build_test_state();
    let holder = Ed25519SigningKey::from_seed(&[209u8; 32]);
    let fp = fingerprint_of(&holder);
    crate::test_support::grant_key(&state, &holder, &[VAULT]);
    revoke(&state, &fp);
    assert_revoked(send(&state, &holder, &fp, "nonce-revoked"), &fp);
    // A fresh grant is a new generation: new bytes, so a new digest.
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fp,
        &base64::engine::general_purpose::STANDARD.encode(holder.public_key().raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests("again", &[VAULT.to_owned()]),
        "2026-01-02T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::Reject,
    )
    .unwrap();
    send(&state, &holder, &fp, "nonce-regranted").expect("a fresh grant authenticates");
}
