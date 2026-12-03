//! Test fixtures for membership: a node's membership classes, a key admitted
//! through a claimed admission token of one class, and revoking that key's
//! grant. Shared by every crate whose tests judge members.

use crate::state::AppState;
use std::sync::Arc;

/// Replace the state's membership policy with one that names each `(id,
/// scope ceiling, surfaces)` as a class. Every other field of a class is
/// stated, as the policy requires.
pub fn set_membership_classes_with_surfaces(
    state: &mut AppState,
    classes: &[(&str, &[&str], &[&str])],
) {
    set_membership_classes_allowing_record_self_extension(state, classes, &[]);
}

/// [`set_membership_classes_with_surfaces`] where the classes named in
/// `allowed` set `record_self_extension: allowed` and every other class
/// `not_allowed`.
pub fn set_membership_classes_allowing_record_self_extension(
    state: &mut AppState,
    classes: &[(&str, &[&str], &[&str])],
    allowed: &[&str],
) {
    let classes = classes
        .iter()
        .map(|(id, ceiling, surfaces)| {
            let self_extension = if allowed.contains(id) {
                "allowed"
            } else {
                "not_allowed"
            };
            (
                (*id).to_owned(),
                serde_json::json!({
                    "admitted_through": ["admission_token"],
                    "scope_ceiling": ceiling,
                    "surfaces": surfaces,
                    "execute_allowlist": [],
                    "runtime_cap_bundles_reviewed": [],
                    "interpreter_products": [],
                    "quotas": {
                        "sessions": 2,
                        "requests_per_minute": 60,
                        "max_request_bytes": 1_048_576,
                        "max_response_bytes": 1_048_576,
                        "enrolled_keys": 3,
                        "storage_bytes": null,
                        "live_threads": 0,
                        "schedules": 0,
                        "provider_contacts_per_day": 0
                    },
                    "lifetime": {
                        "session_sliding_days": 7,
                        "retention_days_after_last_renewal": 90,
                        "purge_after_retention": true
                    },
                    "directory_listed_by_default": false,
                    "self_enrolment": {"enabled": false},
                    "owner_head_statements": "not_required",
                    "record_self_extension": self_extension
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let policy: ryeos_node_runtime::node_policy::sections::membership::MembershipPolicy =
        serde_json::from_value(serde_json::json!({"schema": 2, "classes": classes}))
            .expect("test membership classes parse");
    policy.validate().expect("test membership classes validate");
    state.node_policy = Arc::new(
        (*state.node_policy)
            .clone()
            .with_test_record(Arc::new(policy)),
    );
}

/// [`set_membership_classes_with_surfaces`] with one member home Surface per
/// class.
pub fn set_membership_classes(state: &mut AppState, classes: &[(&str, &[&str])]) {
    let classes = classes
        .iter()
        .map(|(id, ceiling)| (*id, *ceiling, &["surface:ryeos/ui/member-home"][..]))
        .collect::<Vec<_>>();
    set_membership_classes_with_surfaces(state, &classes);
}

/// Write the claimed token record a claim retains, with `extra` lines after
/// the format version and hash. Returns the `granted_by` it names.
pub fn retain_claimed_token(
    state: &AppState,
    token: &str,
    version: u32,
    stored_hash: Option<&str>,
    extra: &str,
) -> String {
    let hash = lillux::cas::sha256_hex(token.as_bytes());
    let dir = ryeos_node_runtime::admission_token::admission_tokens_dir(&state.config.app_root);
    std::fs::create_dir_all(&dir).unwrap();
    let body = format!(
        "version = {version}\ntoken_hash = \"{}\"\nscopes = [\"ryeos.fetch.item.read\"]\nexpires_at_unix = 4102444800\nclass = \"local_client\"\n{extra}",
        stored_hash.unwrap_or(&hash)
    );
    std::fs::write(
        dir.join(format!("{hash}.claimed")),
        ryeos_node_runtime::identity::sign_node_toml(&body, &state.identity),
    )
    .unwrap();
    format!("admission:{}", &hash[..12])
}

/// A key whose grant file was issued by a claimed admission token of class
/// `class`, with `scopes`. Returns its fingerprint.
pub fn register_member_key(state: &AppState, seed: u8, class: &str, scopes: &[String]) -> String {
    use base64::Engine as _;
    let key = lillux::crypto::SigningKey::from_bytes(&[seed; 32]);
    let verifying_key = key.verifying_key();
    let fingerprint = lillux::signature::compute_fingerprint(&verifying_key);
    let granted_by = retain_claimed_token(
        state,
        &format!("token-{seed}"),
        ryeos_node_runtime::admission_token::ADMISSION_TOKEN_FORMAT_VERSION,
        None,
        &format!("membership_class = \"{class}\"\n"),
    );
    ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD.encode(verifying_key.as_bytes()),
        scopes,
        "test-member",
        &granted_by,
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        &state.identity,
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
        false,
        None,
        false,
    )
    .unwrap();
    fingerprint
}

/// Revoke the current grant of `fingerprint` with a node-signed tombstone
/// naming its digest.
pub fn revoke_member_grant(state: &AppState, fingerprint: &str) {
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
