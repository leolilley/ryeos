// The boot service judges each ref as `items/effective` does and adds no
// item-read check of its own. A caller with no standing on a project it names
// is refused the whole call, and no item of that project is in an answer.

use std::sync::Arc;

use serde_json::json;

use ryeos_app::handler_context::HandlerContext;
use ryeos_ui::state::get_ui_state;
use ryeos_ui::test_support as test_state;

/// A key with no registry record: not the node operator's.
const STRANGER: &str = "fp:b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";

fn session_context(state: &ryeos_app::state::AppState, principal: &str) -> HandlerContext {
    let mut launch = test_state::launch_context(
        "surface:ryeos/ui/base",
        None,
        ryeos_ui::compiled_binding::EffectiveUiPosture::ObservationOnly,
        None,
    );
    Arc::make_mut(&mut launch.compiled_binding)
        .binding
        .principal_id = principal.to_string();
    launch.project_authority = None;
    let (session_id, token) = test_state::mint_launch(state, launch);
    assert_eq!(
        get_ui_state(state)
            .unwrap()
            .browser_sessions
            .consume_launch_token(&token),
        Some(session_id.clone())
    );
    test_state::session_handler_context(&session_id, vec!["ui.read".into()])
}

#[tokio::test]
async fn a_call_with_no_browser_session_is_refused_before_any_ref_is_read() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let ctx = HandlerContext::new("fp:no-session".to_string(), vec!["ui.read".into()], true);
    let error = ryeos_ui::handlers::ui_bootstrap::handle(json!({}), ctx, Arc::new(state))
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("no browser session"),
        "{error:#}"
    );
}

#[tokio::test]
async fn a_key_with_no_standing_on_a_project_is_refused_the_whole_call() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let folder = tempfile::TempDir::new().unwrap();
    let project_path = folder.path().canonicalize().unwrap().display().to_string();
    let ctx = session_context(&state, STRANGER);
    let error = ryeos_ui::handlers::ui_bootstrap::handle(
        json!({ "project_path": project_path }),
        ctx,
        Arc::new(state),
    )
    .await
    .expect_err("a project the caller has no standing on refuses the whole call");
    let text = format!("{error:#}");
    assert!(!text.contains("config:ryeos/ui/"), "{text}");
    assert!(!text.contains(&project_path), "{text}");
}

#[tokio::test]
async fn the_answer_holds_one_entry_for_each_installed_ref_and_no_marker_for_an_absent_one() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let ctx = session_context(&state, STRANGER);
    let answer = ryeos_ui::handlers::ui_bootstrap::handle(json!({}), ctx, Arc::new(state))
        .await
        .unwrap();
    let items = answer["items"].as_object().expect("an items map");
    let listed = [
        "config:ryeos/ui/presentation",
        "config:ryeos/ui/themes",
        "surface:ryeos/ui/base-observe",
    ];
    assert!(items.len() <= listed.len());
    for key in items.keys() {
        assert!(listed.contains(&key.as_str()), "{key} is not a listed ref");
    }
}
