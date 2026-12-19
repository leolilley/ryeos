//! Test fixtures for keys holding a plain grant on a test node: what the
//! launch gate's tests judge. Fixtures, not policy.

use crate::state::AppState;

/// A key (from `seed`) holding a node-signed grant that gives `scopes`
/// directly at scope any. Returns its fingerprint.
pub fn register_granted_key(state: &AppState, seed: u8, scopes: &[String]) -> String {
    use base64::Engine as _;
    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]);
    let verifying_key = key.public_key();
    let fingerprint = lillux::signature::compute_fingerprint(&verifying_key);
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD.encode(verifying_key.raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests("test-key", scopes),
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .unwrap();
    fingerprint
}

/// Revoke the current grant of `fingerprint` with a node-signed tombstone
/// naming its digest.
pub fn revoke_grant(state: &AppState, fingerprint: &str) {
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .expect("a grant to revoke");
    ryeos_node_runtime::grant_revocation::write_tombstone(
        &ryeos_node_runtime::grant_revocation::revocations_dir(&state.config.authorized_keys_dir),
        fingerprint,
        &grant.source_file_hash,
        "fp:operator",
        "test",
        &state.identity,
    )
    .unwrap();
}
