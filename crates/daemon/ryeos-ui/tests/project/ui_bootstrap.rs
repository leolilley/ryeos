// The boot service reads each listed ref for the session's own seat: through
// the project the seat was sealed to, or the node's items when it was sealed
// to none. The request names no project, and a request that does is refused.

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
        .principal = ryeos_ui::binding_principal::Principal::Named(principal.to_string());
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

/// A browser session minted for the operator's key, sealed to `project` (or to
/// no project), and the handler context its cookie carries.
async fn operator_session(
    state: &ryeos_app::state::AppState,
    project: Option<&std::path::Path>,
) -> HandlerContext {
    let operator = test_state::operator_launch_context(state);
    let principal = operator.fingerprint.clone();
    let minted = ryeos_ui::handlers::ui_launch_mint::handle(
        ryeos_ui::handlers::ui_launch_mint::Request {
            ui_binding_contract_revision: ryeos_ui::UI_BINDING_CONTRACT_REVISION.into(),
            root_ref: "config:ryeos/ui/presentation".into(),
            project_path: project.map(|path| path.display().to_string()),
            user_principal_id: Some(principal),
            scopes: None,
        },
        operator,
        Arc::new(state.clone()),
    )
    .await
    .expect("mint the shell session");
    let session_id = minted["session_id"].as_str().expect("session id");
    assert_eq!(
        get_ui_state(state)
            .unwrap()
            .browser_sessions
            .consume_launch_token(minted["token"].as_str().expect("launch token")),
        Some(session_id.to_string())
    );
    test_state::session_handler_context(session_id, vec!["ui.read".into()])
}

#[tokio::test]
async fn a_session_reads_the_item_of_the_project_its_seat_was_sealed_to() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let projects = tempfile::tempdir().unwrap();
    let checkout = projects.path().join("mine");
    std::fs::create_dir(&checkout).unwrap();
    test_state::register_operator_checkout(&state, &checkout, "mine");
    let item = checkout.join(".ryeos/config/ryeos/ui/themes.yaml");
    std::fs::create_dir_all(item.parent().unwrap()).unwrap();
    std::fs::write(&item, project_override_of_the_themes_config()).unwrap();

    let state_arc = Arc::new(state.clone());
    let ask = |ctx: HandlerContext| {
        let state = state_arc.clone();
        async move {
            ryeos_ui::handlers::ui_bootstrap::handle(json!({}), ctx, state)
                .await
                .expect("the boot answer")
        }
    };
    // Identity A's session is sealed to its registered project, which
    // overrides a listed ref.
    let sealed = ask(operator_session(&state, Some(&checkout)).await).await;
    // Identity B has no project; a session of A's sealed to none is the same.
    let other_identity = ask(session_context(&state, STRANGER)).await;
    let sealed_to_none = ask(operator_session(&state, None).await).await;

    let mine = &sealed["items"][OVERRIDDEN];
    let node = &other_identity["items"][OVERRIDDEN];
    assert!(
        mine.is_object() && node.is_object(),
        "{sealed} {other_identity}"
    );
    assert!(
        mine["composed_value"]
            .to_string()
            .contains("A project's own themes."),
        "the project's own item is what its seat reads: {mine}"
    );
    assert!(
        !node["composed_value"]
            .to_string()
            .contains("A project's own themes."),
        "another identity reads the node's item: {node}"
    );
    assert_eq!(
        node, &sealed_to_none["items"][OVERRIDDEN],
        "a session sealed to no project reads the node's item"
    );
}

#[tokio::test]
async fn a_request_that_names_a_project_is_refused_not_ignored() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let ctx = session_context(&state, STRANGER);
    let error = ryeos_ui::handlers::ui_bootstrap::handle(
        json!({ "project_path": "/tmp/anywhere" }),
        ctx,
        Arc::new(state),
    )
    .await
    .expect_err("the request has no project field");
    assert!(
        format!("{error:#}").contains("invalid request"),
        "{error:#}"
    );
}

/// The answer a caller who is not the node's operator receives: the result
/// shaped by the shipped service item's own disclosure, as the executor does
/// for every service answer.
fn shaped_for_a_principal(answer: serde_json::Value) -> serde_json::Value {
    use ryeos_node_runtime::disclosure::{DisclosureClass, ServiceDisclosure, shape_result};
    let root = ryeos_engine::test_support::workspace_root();
    let text =
        std::fs::read_to_string(root.join("bundles/ryeos-ui/.ryeos/services/ui/bootstrap.yaml"))
            .expect("the shipped service item");
    let item: serde_json::Value = serde_yaml::from_str(&text).expect("the service item parses");
    let disclosure = ServiceDisclosure::parse(&item["disclosure"]).expect("its disclosure parses");
    shape_result(
        DisclosureClass::Principal,
        Some(&disclosure),
        answer,
        disclosure.bounds(),
    )
    .expect("the boot answer fits its declared bounds")
}

#[tokio::test]
async fn a_non_operator_seat_still_receives_the_item_bodies_it_boots_from() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let ctx = session_context(&state, STRANGER);
    let answer = ryeos_ui::handlers::ui_bootstrap::handle(json!({}), ctx, Arc::new(state))
        .await
        .unwrap();
    let held = answer["items"].as_object().expect("an items map");
    assert!(!held.is_empty(), "{answer}");
    let shaped = shaped_for_a_principal(answer.clone());
    let mut compared = 0;
    for (item_ref, item) in held {
        if item.get("unavailable").is_some() {
            continue;
        }
        compared += 1;
        let kept = &shaped["items"][item_ref];
        assert_eq!(
            kept["composed_value"], item["composed_value"],
            "{item_ref}: a principal receives the body it boots from"
        );
        assert_eq!(kept["canonical_ref"], item["canonical_ref"], "{item_ref}");
    }
    assert!(compared > 0, "no item body was compared: {answer}");
}
