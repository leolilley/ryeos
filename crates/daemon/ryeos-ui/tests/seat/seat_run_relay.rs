// A run launched from a seat keeps the seat's minted session grant through the
// narrowing every nested execution passes through. A trusted author may sign a
// Surface whose ceiling names an authority act and a View whose affordance
// invokes it, so the dispatch is the one service a seat-shaped run can reach
// that takes an unverified session caller: what that run's call may then do is
// pinned here.

use std::sync::Arc;

use ryeos_ui::test_support::{
    self as test_state, build_test_state_with_live_bundles, live_presentation_with_surface,
};

const SURFACE: &str = "surface:test/seat-run-relay";
const VIEW: &str = "view:test/seat-run-relay";
const ISSUE: &str = "ryeos.execute.service.identity/authorize-key";
const READ: &str = "ryeos.read.project.live";

fn install_relay_fixture(state: &ryeos_app::state::AppState) {
    test_state::write_fixture_bundle_item(
        state,
        "views/test/seat-run-relay.yaml",
        "name: seat-run-relay\nversion: \"1.0.0\"\ndescription: Fixture view whose affordance invokes an authority act\n\nwidget: rows\nsources:\n  default:\n    ref: service:threads/list\n    collection: rows\nprojections:\n  primary: item_ref\naffordances:\n  - id: issue\n    label: Issue\n    invoke:\n      plane: rye\n      ref: service:identity/authorize-key\n      args:\n        public_key: \"{record.public_key}\"\n        label: \"{record.label}\"\n        scopes:\n          - ryeos.execute.service.identity/authorize-key\n",
    );
    test_state::write_fixture_bundle_item(
        state,
        "surfaces/test/seat-run-relay.yaml",
        "name: seat-run-relay\ntitle: Seat run relay\nversion: \"1.0.0\"\ndescription: Fixture Surface\n\ncapabilities:\n  sources:\n    - ryeos.execute.service.threads/list\n  affordances:\n    - ryeos.execute.service.identity/authorize-key\n\nsources: {}\naffordances: []\n\ntiling:\n  mode: master_stack\n  master: { side: left, arrange: vertical, ratio: 0.5, count: 1 }\n  stack: { arrange: vertical }\n  insert: end\n\ntiles: []\n\nstyle:\n  border: thin\n\nlibrary:\n  - group: Test\n    views:\n      - view:test/seat-run-relay\n",
    );
}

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

/// The run's callback: the seat's context, narrowed as a nested execution's
/// is, calling the dispatch for an affordance whose target is `authorize-key`.
#[tokio::test]
#[ignore = "requires populated handler binaries via scripts/populate-bundles.sh"]
async fn a_run_launched_from_a_seat_cannot_issue_a_grant_through_the_dispatch() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = build_test_state_with_live_bundles();
    install_relay_fixture(&state);
    let (_id, ctx, producer, coordinate) = live_presentation_with_surface(&state, SURFACE).await;
    let state = Arc::new(state);
    let run = ctx
        .narrowed_for_execution(
            vec![ISSUE.to_owned(), READ.to_owned()],
            "site:testhost",
            "site:testhost",
        )
        .expect("narrow the seat's context for the run");

    let victim = lillux::crypto::Ed25519SigningKey::from_seed(&[0x72; 32]);
    let before = grant_files(&state);
    let outcome = ryeos_app::state::test_support::call_service(
        &ryeos_ui::handlers::ui_invocations_dispatch::DESCRIPTOR,
        serde_json::json!({
            "producer": producer,
            "binding": {
                "binding_attachment_id": coordinate.binding_attachment_id,
                "binding_generation": coordinate.binding_generation,
                "binding_digest": coordinate.binding_digest,
                "coordinate": {
                    "kind": "affordance",
                    "view_ref": VIEW,
                    "affordance_id": "issue"
                },
                "payload": {
                    "kind": "selection",
                    "record": {
                        "public_key": format!(
                            "ed25519:{}",
                            base64::Engine::encode(
                                &base64::engine::general_purpose::STANDARD,
                                victim.public_key().raw_bytes()
                            )
                        ),
                        "label": "issued-through-the-dispatch"
                    }
                }
            }
        }),
        run,
        state.clone(),
    )
    .await;
    let after = grant_files(&state);

    eprintln!("the dispatch answered: {outcome:#?}");
    let refusal = outcome.expect_err("a run launched from a seat relayed an authority act");
    assert!(
        format!("{refusal:#}").contains("fresh_request_required"),
        "refused for another reason: {refusal:#}"
    );
    assert_eq!(before, after, "the refused call wrote a grant");
}
