//! An admission token's claim is a logged act: the token is spent and the
//! grant is written in one entry, the token is judged before its minter, and
//! a token that was spent never admits again.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use ryeos_api::handler_error::HandlerError;
use ryeos_app::state::AppState;
use ryeos_node_runtime::act_applier::Applier;
use ryeos_node_runtime::authority_log::Entry;

use super::admission_minter_chain::{
    claim_planted, code_of, operator_fingerprint, operator_passes_nothing_on, plant_token,
    plant_token_until,
};

/// A node whose authority log is started and whose operator may pass
/// everything on; the operator's identity and key name a minter.
struct Node {
    state: Arc<AppState>,
    minted_by: String,
    minted_key: String,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn node() -> Node {
    let (tmp, owner, state) = test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    test_state::operator_passes_on(&state);
    let key = operator_fingerprint(&state);
    let minted_by = ryeos_node_runtime::identity::identity_of_key(&state.engine.trust_store, &key)
        .unwrap()
        .to_string();
    Node {
        state: Arc::new(state),
        minted_by,
        minted_key: format!("fp:{key}"),
        _owner: owner,
        _tmp: tmp,
    }
}

fn entries(state: &AppState) -> Vec<Entry> {
    Applier {
        authorized_keys_dir: Some(&state.config.authorized_keys_dir),
        app_root: &state.config.app_root,
        held: state.controller_lifetime.as_ref(),
        node_key: state.identity.signing_key(),
        retention: None,
        now: lillux::time::unix_secs_now(),
    }
    .entries()
    .expect("read the authority log")
}

fn claims(state: &AppState) -> Vec<Entry> {
    entries(state)
        .into_iter()
        .filter(|entry| entry.envelope.kind == "grant_issue")
        .collect()
}

fn token_file(state: &AppState, token: &str) -> std::path::PathBuf {
    ryeos_node_runtime::admission_token::admission_tokens_dir(&state.config.app_root).join(format!(
        "{}.toml",
        lillux::cas::sha256_hex(token.as_bytes())
    ))
}

fn grant_files(state: &AppState) -> usize {
    std::fs::read_dir(&state.config.authorized_keys_dir)
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|extension| extension == "toml")
        })
        .count()
}

fn invalid(result: &Result<serde_json::Value, HandlerError>) {
    match result {
        Err(HandlerError::Forbidden(message)) => {
            assert_eq!(message, "invalid or already-used admission token")
        }
        other => panic!("expected the one invalid-token refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn a_claim_spends_the_token_and_writes_the_grant_in_one_entry() {
    ryeos_engine::skip_without_live_bundles!();
    let node = node();
    let state = &node.state;
    plant_token(state, "one", &node.minted_by, Some(&node.minted_key));
    let before = grant_files(state);
    let bytes = std::fs::read(token_file(state, "one")).unwrap();
    claim_planted(state.clone(), "one")
        .await
        .expect("the key claims the token");
    assert!(!token_file(state, "one").exists(), "the token is spent");
    assert_eq!(grant_files(state), before + 1);
    let claims = claims(state);
    assert_eq!(claims.len(), 1);
    let act = &claims[0].body.as_ref().unwrap().act;
    assert_eq!(act["via"], "token");
    assert_eq!(act["token_digest"], lillux::cas::sha256_hex(&bytes));
    assert_eq!(act["claim"]["digest"].as_str().map(str::len), Some(64));
    assert!(
        act["claim"]["signature"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert_eq!(act["minter_grant"]["key"], node.minted_key);
    assert!(act["minter_grant"]["grant_digest"].is_string());
}

#[tokio::test]
async fn two_claims_of_one_token_write_one_entry_and_one_grant() {
    ryeos_engine::skip_without_live_bundles!();
    let node = node();
    let state = &node.state;
    plant_token(state, "race", &node.minted_by, Some(&node.minted_key));
    let before = grant_files(state);
    let (first, second) = tokio::join!(
        claim_planted(state.clone(), "race"),
        claim_planted(state.clone(), "race")
    );
    let (won, lost) = match (&first, &second) {
        (Ok(_), Err(_)) => (&first, &second),
        (Err(_), Ok(_)) => (&second, &first),
        other => panic!("exactly one claim wins, got {other:?}"),
    };
    assert!(won.is_ok());
    invalid(lost);
    assert_eq!(claims(state).len(), 1);
    assert_eq!(grant_files(state), before + 1);
}

#[tokio::test]
async fn a_minter_narrowed_since_the_mint_is_refused_and_the_token_stays() {
    ryeos_engine::skip_without_live_bundles!();
    let node = node();
    let state = &node.state;
    plant_token(state, "narrow", &node.minted_by, Some(&node.minted_key));
    operator_passes_nothing_on(state);
    let refused = claim_planted(state.clone(), "narrow").await;
    assert_eq!(code_of(&refused), "issuer_not_holding");
    assert!(token_file(state, "narrow").exists(), "nothing was spent");
    assert!(claims(state).is_empty());
    // The minter holds again: the same token claims.
    test_state::operator_passes_on(state);
    claim_planted(state.clone(), "narrow")
        .await
        .expect("the token claims once the minter holds again");
    assert_eq!(claims(state).len(), 1);
}

#[tokio::test]
async fn an_expired_token_says_nothing_of_its_narrowed_minter() {
    ryeos_engine::skip_without_live_bundles!();
    let node = node();
    let state = &node.state;
    plant_token_until(
        state,
        "late",
        &node.minted_by,
        Some(&node.minted_key),
        lillux::time::unix_secs_now() - 10,
    );
    operator_passes_nothing_on(state);
    let expired = claim_planted(state.clone(), "late").await;
    let unknown = claim_planted(state.clone(), "never-minted").await;
    invalid(&expired);
    invalid(&unknown);
    assert_eq!(format!("{expired:?}"), format!("{unknown:?}"));
}

#[tokio::test]
async fn a_spent_token_copied_back_claims_nothing() {
    ryeos_engine::skip_without_live_bundles!();
    let node = node();
    let state = &node.state;
    plant_token(state, "again", &node.minted_by, Some(&node.minted_key));
    let bytes = std::fs::read(token_file(state, "again")).unwrap();
    claim_planted(state.clone(), "again")
        .await
        .expect("the first claim");
    std::fs::write(token_file(state, "again"), &bytes).unwrap();
    let second = claim_planted(state.clone(), "again").await;
    invalid(&second);
    assert_eq!(claims(state).len(), 1);
    assert!(
        token_file(state, "again").exists(),
        "the copy is left where it was put"
    );
}

#[tokio::test]
async fn a_minter_grant_that_cannot_be_read_refuses_the_claim_and_the_token_stays() {
    ryeos_engine::skip_without_live_bundles!();
    let node = node();
    let state = &node.state;
    plant_token(state, "unreadable", &node.minted_by, Some(&node.minted_key));
    // A directory where the minter's grant file is: not absent, not readable.
    let path = state
        .config
        .authorized_keys_dir
        .join(format!("{}.toml", operator_fingerprint(state)));
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let refused = claim_planted(state.clone(), "unreadable").await;
    match &refused {
        Err(HandlerError::Structured { code, status, .. }) => {
            assert_eq!(code, "authority_unavailable");
            assert_eq!(*status, 503);
        }
        other => panic!("expected the typed 503, got {other:?}"),
    }
    assert!(
        token_file(state, "unreadable").exists(),
        "nothing was spent"
    );
    assert!(claims(state).is_empty());
}
