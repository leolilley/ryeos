//! Test fixtures for keys holding a plain grant on a test node: what the
//! launch gate's tests judge. Fixtures, not policy.

use crate::state::AppState;

/// A key (from `seed`) holding a node-signed grant that gives `scopes`
/// directly at scope any. Returns its fingerprint.
pub fn register_granted_key(state: &AppState, seed: u8, scopes: &[String]) -> String {
    register_granted_key_with(
        state,
        seed,
        scopes,
        ryeos_node_runtime::identity::GrantTerms::for_tests(),
    )
}

fn register_granted_key_with(
    state: &AppState,
    seed: u8,
    scopes: &[String],
    terms: ryeos_node_runtime::identity::GrantTerms,
) -> String {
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
        &terms,
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .unwrap();
    fingerprint
}

/// [`register_granted_key`], and the grant's issue is also an entry in the
/// node's authority log, as it is on a node that issued it: the position a
/// queued act pins is found. Returns its fingerprint.
pub fn register_granted_key_in_log(state: &AppState, seed: u8, scopes: &[String]) -> String {
    register_granted_key_in_log_with(
        state,
        seed,
        scopes,
        ryeos_node_runtime::identity::GrantTerms::for_tests(),
    )
}

/// [`register_granted_key_in_log`] for a grant that lapses at the Unix second
/// `expires_at`.
pub fn register_expiring_granted_key_in_log(
    state: &AppState,
    seed: u8,
    scopes: &[String],
    expires_at: u64,
) -> String {
    let mut terms = ryeos_node_runtime::identity::GrantTerms::for_tests();
    terms.expires_at = ryeos_node_runtime::identity::GrantExpiry::At(expires_at);
    register_granted_key_in_log_with(state, seed, scopes, terms)
}

fn register_granted_key_in_log_with(
    state: &AppState,
    seed: u8,
    scopes: &[String],
    terms: ryeos_node_runtime::identity::GrantTerms,
) -> String {
    use ryeos_node_runtime::act_applier::{Act, Admission, Applier, FileWrite, GRANT_ISSUE_KIND};
    let fingerprint = register_granted_key_with(state, seed, scopes, terms);
    let path = state
        .config
        .authorized_keys_dir
        .join(format!("{fingerprint}.toml"));
    let bytes = std::fs::read(&path).expect("the grant file just written");
    let digest = lillux::cas::sha256_hex(&bytes);
    let relative = path
        .strip_prefix(&state.config.app_root)
        .expect("the grants live under the app root")
        .to_path_buf();
    const RETENTION: ryeos_node_runtime::authority_log::trim::Retention =
        ryeos_node_runtime::authority_log::trim::Retention {
            body_retention_secs: 31_536_000,
            envelope_retention_secs: 31_536_000,
            max_bytes: 1 << 30,
        };
    let actor = format!("pid:v1:{}", "01".repeat(32)).parse().unwrap();
    Applier {
        authorized_keys_dir: Some(&state.config.authorized_keys_dir),
        app_root: &state.config.app_root,
        held: state.controller_lifetime.as_ref(),
        node_key: state.identity.signing_key(),
        retention: Some(&RETENTION),
        now: lillux::time::unix_secs_now(),
    }
    .apply(
        Admission::Gated,
        Act {
            kind: GRANT_ISSUE_KIND.to_owned(),
            actor,
            subject: None,
            act: serde_json::json!({}),
            writes: vec![FileWrite::put(relative, bytes, Some(digest))],
        },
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
        Some(&grant.public_key),
        &state.identity,
    )
    .unwrap();
}

/// `context` carrying the gate's proof that its scopes hold `capability` at
/// scope any, as the service gate attaches it before a handler runs: for a
/// test that calls a handler directly.
pub fn judged_at_scope_any(
    context: crate::handler_context::HandlerContext,
    capability: &str,
) -> crate::handler_context::HandlerContext {
    let proof = ryeos_runtime::authorizer::Authorizer::new()
        .check(
            &ryeos_runtime::grant_check::CallerGrant::at_gate(
                context.caller_grant.as_ref(),
                &context.scopes,
            ),
            &ryeos_runtime::authorizer::AuthorizationPolicy::require(capability),
            &ryeos_runtime::grant_check::Target::undeclared(),
        )
        .expect("the context's scopes hold the capability at scope any");
    context.with_gate_proof(proof)
}

/// Reserve one runtime snapshot operation started by `owner_key` (a key
/// fingerprint with its `fp:` prefix) and return its operation id.
pub fn plant_runtime_snapshot_operation(state: &AppState, owner_key: &str) -> String {
    use ryeos_external_execution_contract::runtime_snapshot::{
        RUNTIME_SNAPSHOT_INTENT_SCHEMA, RuntimeSnapshotIntent, RuntimeSnapshotSource,
    };
    let mut intent = RuntimeSnapshotIntent {
        schema: RUNTIME_SNAPSHOT_INTENT_SCHEMA,
        operation_id: String::new(),
        owner_principal: owner_key.to_owned(),
        provider_id: "test-backend".into(),
        source_occurrence_id: "sbx-source".into(),
        source_bootstrap_operation_id: None,
        source_created_at: None,
        source_timeout_seconds: None,
        provider_group_id: "sbg-group".into(),
        production_profile_digest: "3".repeat(64),
        adapter_artifact_hash: "4".repeat(64),
        provider_spec_digest: "d".repeat(64),
        settings_digest: "5".repeat(64),
        source: RuntimeSnapshotSource::CapturedProduct {
            product_witness_hash: "6".repeat(64),
        },
        guest_runtime_manifest_hash: "7".repeat(64),
        owner_executable_sha256: "8".repeat(64),
        upload_sha256: lillux::sha256_hex(owner_key.as_bytes()),
        upload_bytes: 1024,
        attempt_deadline_ms: lillux::time::timestamp_millis() + 60_000,
    };
    intent.operation_id = intent.derived_operation_id().unwrap();
    state.state_store.reserve_runtime_snapshot(&intent).unwrap();
    intent.operation_id
}
