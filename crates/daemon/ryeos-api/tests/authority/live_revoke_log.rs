//! A live revoke writes one `grant_withdraw` entry for each grant it
//! withdraws, read back through `authority-log/read`: the entry names the
//! caller as actor, the key's identity as subject, the digest of the signed
//! request, and (for a delegate) the key it cascaded from. A refused call
//! leaves the grant, its tombstone and the log as they were.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use lillux::crypto::Ed25519SigningKey;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::{
    AuthorizedBy, AuthorizedKeyPrincipalClass, GrantContent, GrantExpiry, GrantTerms, Issuance,
};
use serde_json::{Value, json};

const REVOKE_CAP: &str = "ryeos.execute.service.identity/revoke-key";
const HELD: &str = "ryeos.execute.service.health/status";

fn bare(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn operator(state: &AppState) -> Ed25519SigningKey {
    ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
        .unwrap()
        .signing_key()
        .clone()
}

/// The operator's own signed request `request`, as the gate leaves it.
fn operator_call(state: &AppState, request: &[u8]) -> HandlerContext {
    test_state::gated(
        state,
        test_state::signed_request_context(
            format!("fp:{}", bare(&operator(state))),
            vec!["*".to_owned()],
            AuthorizedKeyPrincipalClass::LocalClient,
            request,
        ),
        REVOKE_CAP,
    )
}

fn node() -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    Arc<AppState>,
) {
    let (tmp, owner, state) = test_state::build_test_state_with_bundles();
    test_state::operator_passes_on(&state);
    test_state::start_authority_log(&state);
    (tmp, owner, Arc::new(state))
}

/// A grant of `key`, as granted by the principal `granted_by`.
fn plant(state: &AppState, seed: u8, granted_by: &str) -> String {
    use base64::Engine as _;
    let key = Ed25519SigningKey::from_seed(&[seed; 32]);
    let fingerprint = bare(&key);
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
        &GrantContent::for_tests("grantee", &[HELD.to_owned()]),
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            expires_at: GrantExpiry::At(4_000_000_000),
            authorized_by: AuthorizedBy::principal_request(granted_by, None),
            issued: Issuance::for_tests(granted_by),
        },
        state.identity.signing_key(),
    )
    .unwrap();
    fingerprint
}

fn grant_exists(state: &AppState, fingerprint: &str) -> bool {
    state
        .config
        .authorized_keys_dir
        .join(format!("{fingerprint}.toml"))
        .exists()
}

/// The tombstones in the ledger: its files, not its key index directory.
/// Each revocation written with the grant's key also leaves one index entry,
/// so a count that differs from the index's is a torn write.
fn tombstones(state: &AppState) -> usize {
    let dir =
        ryeos_node_runtime::grant_revocation::revocations_dir(&state.config.authorized_keys_dir);
    let files = |dir: &std::path::Path| {
        std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
                    .count()
            })
            .unwrap_or(0)
    };
    let count = files(&dir);
    assert_eq!(
        files(&ryeos_node_runtime::grant_revocation::key_index_dir(&dir)),
        count,
        "one key index entry for each tombstone"
    );
    count
}

async fn read_log(state: &Arc<AppState>) -> Vec<Value> {
    test_state::call_endpoint(
        "authority-log.read",
        json!({}),
        operator_call(state, b"read the log"),
        state.clone(),
    )
    .await
    .unwrap()["entries"]
        .as_array()
        .unwrap()
        .clone()
}

async fn revoke(
    state: &Arc<AppState>,
    fingerprint: &str,
    call: HandlerContext,
) -> anyhow::Result<Value> {
    test_state::call_endpoint(
        "identity.revoke-key",
        json!({"fingerprint": fingerprint, "reason": "key compromised"}),
        call,
        state.clone(),
    )
    .await
}

fn identity_of(state: &AppState, key: &str) -> String {
    ryeos_node_runtime::identity::identity_of_key(&state.engine.trust_store, key)
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn a_revoke_with_no_dependents_writes_one_withdraw_entry_sealing_the_request() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    let operator_principal = format!("fp:{}", bare(&operator(&state)));
    let grantee = plant(&state, 71, &operator_principal);
    let before = read_log(&state).await.len();

    revoke(&state, &grantee, operator_call(&state, b"revoke"))
        .await
        .unwrap();

    let entries = read_log(&state).await;
    assert_eq!(entries.len(), before + 1, "one entry for one grant");
    let entry = entries.last().unwrap();
    assert_eq!(entry["envelope"]["kind"], "grant_withdraw", "{entry}");
    let body = &entry["body"]["body"];
    assert_eq!(body["actor"], identity_of(&state, &bare(&operator(&state))));
    assert_eq!(body["subject"], identity_of(&state, &grantee));
    assert_eq!(body["act"]["via"], "live");
    assert_eq!(body["act"]["request_digest"], lillux::sha256_hex(b"revoke"));
    assert!(body["act"]["cascaded_from"].is_null());
    assert!(!grant_exists(&state, &grantee));
    assert_eq!(tombstones(&state), 1);
}

#[tokio::test]
async fn a_revoke_with_a_dependent_writes_two_entries_and_names_what_it_cascaded_from() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    let operator_principal = format!("fp:{}", bare(&operator(&state)));
    let middle = plant(&state, 72, &operator_principal);
    let delegate = plant(&state, 73, &format!("fp:{middle}"));
    let before = read_log(&state).await.len();

    revoke(&state, &middle, operator_call(&state, b"cascade"))
        .await
        .unwrap();

    let entries = read_log(&state).await;
    assert_eq!(
        entries.len(),
        before + 2,
        "one entry for each withdrawn grant"
    );
    let acts: Vec<&Value> = entries[before..]
        .iter()
        .map(|entry| &entry["body"]["body"]["act"])
        .collect();
    assert_eq!(acts[0]["key"], format!("fp:{middle}"));
    assert!(acts[0]["cascaded_from"].is_null());
    assert_eq!(acts[1]["key"], format!("fp:{delegate}"));
    assert_eq!(acts[1]["cascaded_from"], format!("fp:{middle}"));
    for act in &acts {
        assert_eq!(act["via"], "live");
        assert_eq!(act["request_digest"], lillux::sha256_hex(b"cascade"));
    }
    assert!(!grant_exists(&state, &middle) && !grant_exists(&state, &delegate));
    assert_eq!(tombstones(&state), 2);
}

#[tokio::test]
async fn a_refused_revoke_leaves_the_grant_its_tombstones_and_the_log_as_they_were() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    let operator_principal = format!("fp:{}", bare(&operator(&state)));
    let grantee = plant(&state, 74, &operator_principal);
    let before = read_log(&state).await.len();

    // A run's callback: the same caller, but not a fresh act.
    let callback = operator_call(&state, b"callback").with_fresh_act(false);
    assert!(revoke(&state, &grantee, callback).await.is_err());

    // The caller's own grant gone between the gate and the apply.
    let call = operator_call(&state, b"raced");
    std::fs::remove_file(
        state
            .config
            .authorized_keys_dir
            .join(format!("{}.toml", bare(&operator(&state)))),
    )
    .unwrap();
    assert!(revoke(&state, &grantee, call).await.is_err());

    assert!(grant_exists(&state, &grantee));
    assert_eq!(tombstones(&state), 0);
    test_state::operator_passes_on(&state);
    assert_eq!(read_log(&state).await.len(), before);
}
