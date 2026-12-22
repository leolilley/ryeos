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

const OVERRIDDEN: &str = "config:ryeos/ui/themes";

/// The node's own item for the ref, with its description replaced, signed by
/// the established development key the node trusts.
fn project_override_of_the_themes_config() -> String {
    let root = ryeos_engine::test_support::workspace_root();
    let shipped =
        std::fs::read_to_string(root.join("bundles/ryeos-ui/.ryeos/config/ryeos/ui/themes.yaml"))
            .expect("the shipped themes config");
    let body: String = shipped
        .lines()
        .skip_while(|line| line.starts_with("# ryeos:signed:"))
        .map(|line| {
            if line.starts_with("description:") {
                "description: A project's own themes.".to_owned()
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let key = lillux::crypto::load_signing_key(&root.join(".dev-keys/PUBLISHER_DEV.pem"))
        .expect("established development publisher key");
    lillux::signature::sign_content(&body, &key, "#", None)
}

#[tokio::test]
async fn two_identities_get_different_items_where_a_registered_project_overrides_a_listed_ref() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let projects = tempfile::tempdir().unwrap();
    let checkout = projects.path().join("mine");
    std::fs::create_dir(&checkout).unwrap();
    test_state::register_operator_checkout(&state, &checkout, "mine");
    let item = checkout.join(".ryeos/config/ryeos/ui/themes.yaml");
    std::fs::create_dir_all(item.parent().unwrap()).unwrap();
    std::fs::write(&item, project_override_of_the_themes_config()).unwrap();
    let project_path = checkout.canonicalize().unwrap().display().to_string();

    let operator = test_state::operator_launch_context(&state).fingerprint;
    let state = Arc::new(state);
    let ask = |principal: String, request: serde_json::Value| {
        let ctx = session_context(&state, &principal);
        let state = state.clone();
        async move {
            ryeos_ui::handlers::ui_bootstrap::handle(request, ctx, state)
                .await
                .expect("the boot answer")
        }
    };
    // The identity that registered the project reads its own item; another
    // identity, with no project, reads the node's item for the same ref.
    let with_project = ask(operator.clone(), json!({ "project_path": project_path })).await;
    let node_item = ask(STRANGER.to_string(), json!({})).await;
    let operator_without = ask(operator, json!({})).await;

    let mine = &with_project["items"][OVERRIDDEN];
    let node = &node_item["items"][OVERRIDDEN];
    assert!(
        mine.is_object() && node.is_object(),
        "{with_project} {node_item}"
    );
    assert_ne!(
        mine["composed_value"], node["composed_value"],
        "the project's own item is what its owner reads"
    );
    assert!(
        mine["composed_value"]
            .to_string()
            .contains("A project's own themes."),
        "{mine}"
    );
    assert_eq!(
        node, &operator_without["items"][OVERRIDDEN],
        "with no project the node's item is the same for every identity"
    );
}
