//! A live grant act writes one authority log entry, read back through
//! `authority-log/read`: issue by `authorize-key` and by `authorize-client`,
//! renew and end. Each entry names its kind, the caller as actor, the key's
//! identity as subject, the digest of the signed request that made it and
//! the grant file as it is on disk. A refused call leaves the log as it was.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use serde_json::{Value, json};

const HELD: &str = "ryeos.execute.service.health/status";

fn cap(service: &str) -> String {
    format!("ryeos.execute.service.identity/{service}")
}

fn receiver() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[61; 32])
}

fn bare(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn operator(state: &AppState) -> lillux::crypto::Ed25519SigningKey {
    ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
        .unwrap()
        .signing_key()
        .clone()
}

/// The operator's own signed request `request` to `service`, as the gate
/// leaves it.
fn operator_call(state: &AppState, service: &str, request: &[u8]) -> HandlerContext {
    test_state::gated(
        state,
        test_state::signed_request_context(
            format!("fp:{}", bare(&operator(state))),
            vec!["*".to_owned()],
            AuthorizedKeyPrincipalClass::LocalClient,
            request,
        ),
        &cap(service),
    )
}

fn node() -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    Arc<AppState>,
) {
    let (tmp, owner, state) = test_state::build_test_state_with_bundles();
    // The operator passes on only what it holds: its own grant, as a node's
    // initialization writes it.
    test_state::operator_issues_under_role(&state);
    test_state::start_authority_log(&state);
    (tmp, owner, Arc::new(state))
}

/// Every entry the operator reads through `authority-log/read`.
async fn read_log(state: &Arc<AppState>) -> Vec<Value> {
    let answer = test_state::call_endpoint(
        "authority-log.read",
        json!({}),
        operator_call(state, "authorize-key", b"read the log"),
        state.clone(),
    )
    .await
    .unwrap();
    answer["entries"].as_array().unwrap().clone()
}

fn identity_of(state: &AppState, key: &str) -> String {
    ryeos_node_runtime::identity::identity_of_key(&state.engine.trust_store, key)
        .unwrap()
        .to_string()
}

/// The last entry, checked against the request and the grant file on disk.
async fn last_entry(state: &Arc<AppState>, kind: &str, request: &[u8]) -> Value {
    let entries = read_log(state).await;
    let entry = entries.last().unwrap();
    assert_eq!(entry["envelope"]["kind"], kind, "{entry}");
    assert_eq!(entry["body"]["state"], "shown", "{entry}");
    let body = &entry["body"]["body"];
    assert_eq!(body["actor"], identity_of(state, &bare(&operator(state))));
    assert_eq!(body["subject"], identity_of(state, &bare(&receiver())));
    assert_eq!(body["act"]["via"], "live");
    assert_eq!(body["act"]["request_digest"], lillux::sha256_hex(request));
    let on_disk = std::fs::read(
        state
            .config
            .authorized_keys_dir
            .join(format!("{}.toml", bare(&receiver()))),
    )
    .unwrap();
    assert_eq!(
        body["act"]["files"][0]["after"],
        lillux::cas::sha256_hex(&on_disk)
    );
    body.clone()
}

async fn authorize_key(state: &Arc<AppState>, request: &[u8]) -> anyhow::Result<Value> {
    test_state::call_endpoint(
        "identity.authorize-key",
        json!({
            "public_key": format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(receiver().public_key().raw_bytes())
            ),
            "label": "receiver",
            "scopes": [HELD],
        }),
        operator_call(state, "authorize-key", request),
        state.clone(),
    )
    .await
}

#[tokio::test]
async fn issue_renew_and_end_each_write_one_entry_sealing_the_request() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    let before = read_log(&state).await.len();

    authorize_key(&state, b"issue").await.unwrap();
    let issued = last_entry(&state, "grant_issue", b"issue").await;
    assert_eq!(issued["act"]["scopes"], json!([HELD]));

    test_state::call_endpoint(
        "identity.renew-key",
        json!({"fingerprint": bare(&receiver())}),
        operator_call(&state, "renew-key", b"renew"),
        state.clone(),
    )
    .await
    .unwrap();
    let renewed = last_entry(&state, "grant_renew", b"renew").await;
    assert_eq!(
        renewed["act"]["previous_grant_digest"],
        issued["act"]["grant_digest"]
    );

    let ends_at = lillux::time::iso8601_from_unix_secs(lillux::time::unix_secs_now() + 30 * 86_400);
    test_state::call_endpoint(
        "identity.end-grant",
        json!({"fingerprint": bare(&receiver()), "ends_at": ends_at}),
        operator_call(&state, "end-grant", b"end"),
        state.clone(),
    )
    .await
    .unwrap();
    last_entry(&state, "grant_end", b"end").await;

    assert_eq!(
        read_log(&state).await.len(),
        before + 3,
        "one entry per act"
    );
}

#[tokio::test]
async fn authorize_client_logs_the_caller_as_actor_not_the_node() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    test_state::call_endpoint(
        "identity.authorize-client",
        json!({
            "public_key": base64::engine::general_purpose::STANDARD
                .encode(receiver().public_key().raw_bytes()),
            "scopes": HELD,
        }),
        operator_call(&state, "authorize-client", b"client"),
        state.clone(),
    )
    .await
    .unwrap();
    let body = last_entry(&state, "grant_issue", b"client").await;
    assert_ne!(
        body["actor"],
        identity_of(&state, state.identity.fingerprint()),
        "the node is not the actor"
    );
}

#[tokio::test]
async fn a_refused_issue_leaves_the_log_head_as_it_was() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    let before = read_log(&state).await.len();

    // A caller that does not hold the scope it would pass on.
    let stranger = Ed25519SigningKey::from_seed(&[62; 32]);
    let refused = test_state::call_endpoint(
        "identity.authorize-key",
        json!({
            "public_key": format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(receiver().public_key().raw_bytes())
            ),
            "label": "receiver",
            "scopes": [HELD],
        }),
        test_state::signed_request_context(
            format!("fp:{}", bare(&stranger)),
            vec![cap("authorize-key")],
            AuthorizedKeyPrincipalClass::LocalClient,
            b"stranger",
        ),
        state.clone(),
    )
    .await;
    assert!(refused.is_err());

    // A run's callback: the same caller, but not a fresh act.
    let callback = operator_call(&state, "authorize-key", b"callback").with_fresh_act(false);
    let refused = test_state::call_endpoint(
        "identity.authorize-key",
        json!({
            "public_key": format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(receiver().public_key().raw_bytes())
            ),
            "label": "receiver",
            "scopes": [HELD],
        }),
        callback,
        state.clone(),
    )
    .await;
    assert!(refused.is_err());

    assert_eq!(read_log(&state).await.len(), before);
    assert!(
        !state
            .config
            .authorized_keys_dir
            .join(format!("{}.toml", bare(&receiver())))
            .exists()
    );
}
