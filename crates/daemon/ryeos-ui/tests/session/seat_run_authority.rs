// A run launched from a seat keeps the seat's minted session grant through
// the narrowing every nested execution passes through. What that context may
// then do at the service gate is what these tests pin.

use ryeos_ui::test_support::{build_test_state, session_handler_context};
use std::sync::Arc;

const ISSUE: &str = "ryeos.execute.service.identity/authorize-key";
const READ: &str = "ryeos.read.project.live";

fn grant_files(state: &ryeos_app::state::AppState) -> Vec<String> {
    std::fs::read_dir(&state.config.authorized_keys_dir)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// A callback of a run launched from a seat: the seat's browser-session
/// context, narrowed as the run's context is, then the call a graph's action
/// node makes for `identity/authorize-key`.
#[tokio::test]
async fn a_run_launched_from_a_seat_cannot_issue_a_grant_at_the_service_gate() {
    let (_tmp, _owner, state) = build_test_state();
    let state = Arc::new(state);
    let seat = session_handler_context("seat-session-1", vec![ISSUE.to_owned(), READ.to_owned()]);
    let run = seat
        .narrowed_for_execution(
            vec![ISSUE.to_owned(), READ.to_owned()],
            "site:testhost",
            "site:testhost",
        )
        .expect("narrow the seat's context for the run");

    let victim = lillux::crypto::Ed25519SigningKey::from_seed(&[0x71; 32]);
    let before = grant_files(&state);
    let outcome = ryeos_api::test_support::call_endpoint(
        "identity.authorize-key",
        serde_json::json!({
            "public_key": format!(
                "ed25519:{}",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    victim.public_key().raw_bytes()
                )
            ),
            "label": "issued-by-a-run",
            "scopes": [READ],
        }),
        run,
        state.clone(),
    )
    .await;
    let after = grant_files(&state);

    let refusal = outcome.expect_err("a run launched from a seat issued a grant at the gate");
    assert!(
        format!("{refusal:#}").contains("fresh_request_required"),
        "refused for another reason: {refusal:#}"
    );
    assert_eq!(before, after, "the refused call wrote a grant");
}
