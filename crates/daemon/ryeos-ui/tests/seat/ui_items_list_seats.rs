//! `service:items/list` read through a seat, on the Stated-seat rig.
//!
//! The daemon e2e for the service drives signed keys. These tests drive the
//! seat arm: a seat opened on a registered checkout lists that project's items
//! beside the bundle items, a seat naming any other project is refused with
//! the answer an unknown project gets, and the listing is the same whether
//! the caller is the seat's own key or another (the two admission arms).
//! A walk that reaches its ref bound is partial and says so.

use ryeos_ui::test_support as test_state;

use std::path::Path;
use std::sync::Arc;

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_state::project_identity::{LogicalProject, ProjectIdentity};
use ryeos_ui::browser_session::AdmittedBindingAttachment;
use ryeos_ui::state::get_ui_state;
use serde_json::{Value, json};

/// Plant an unsigned knowledge item at
/// `<root>/.ryeos/knowledge/seat/<leaf>.md`. An untrusted item is listed with
/// a derived name, so the rows need no signing.
fn plant_knowledge(root: &Path, leaf: &str) {
    let path = root.join(format!(".ryeos/knowledge/seat/{leaf}.md"));
    std::fs::create_dir_all(path.parent().expect("knowledge parent"))
        .expect("create the knowledge directory");
    std::fs::write(
        &path,
        format!("```yaml\nname: {leaf}\ncategory: \"seat\"\n```\n\nSeat fixture {leaf}.\n"),
    )
    .expect("write the knowledge item");
}

/// A seat of the node operator's key opened on `root`, which states
/// `identity`.
fn seat_on(
    state: &AppState,
    operator_key: &str,
    root: &Path,
    identity: &ProjectIdentity,
) -> Arc<AdmittedBindingAttachment> {
    let root = root.canonicalize().expect("canonical seat checkout");
    let mut launch = test_state::launch_context(
        "surface:ryeos/ui/base",
        Some(root.to_string_lossy().as_ref()),
        ryeos_ui::compiled_binding::EffectiveUiPosture::ObservationOnly,
        None,
    );
    {
        let binding = &mut Arc::make_mut(&mut launch.compiled_binding).binding;
        binding.principal =
            ryeos_ui::binding_principal::Principal::Named((operator_key.to_owned()).to_string());
        binding.signer_project = LogicalProject::Stated(identity.clone());
    }
    launch.project_authority = Some(Arc::new(
        lillux::PinnedDirectory::open(&root)
            .expect("open seat checkout")
            .expect("seat checkout exists"),
    ));
    let (session_id, token) = test_state::mint_launch(state, launch);
    let ui = get_ui_state(state).expect("UI state");
    assert_eq!(
        ui.browser_sessions.consume_launch_token(&token),
        Some(session_id.clone())
    );
    let session = ui
        .browser_sessions
        .get_session(&session_id)
        .expect("active session");
    session.attachments[&session.root_attachment_id].clone()
}

/// A context for a call whose key is `fingerprint`.
fn context_of(fingerprint: &str) -> HandlerContext {
    HandlerContext::new(fingerprint.to_owned(), vec!["ui.read".into()], true)
}

/// `service:items/list` for the seat, called as `ctx`.
async fn list_for_seat(
    state: &Arc<AppState>,
    attachment: &Arc<AdmittedBindingAttachment>,
    ctx: HandlerContext,
    params: Value,
) -> anyhow::Result<Value> {
    let reader = ryeos_ui::seat_auth::seat_thread_reader(attachment).expect("the seat's reader");
    ryeos_app::state::test_support::call_service(
        &ryeos_api::handlers::items_list::DESCRIPTOR,
        params,
        ctx.with_seat_reader(reader),
        state.clone(),
    )
    .await
}

fn refs_of(answer: &Value) -> Vec<(String, String)> {
    answer["rows"]
        .as_array()
        .unwrap_or_else(|| panic!("the answer has no rows: {answer}"))
        .iter()
        .map(|row| {
            (
                row["canonical_ref"]
                    .as_str()
                    .expect("canonical_ref")
                    .to_owned(),
                row["space"].as_str().expect("space").to_owned(),
            )
        })
        .collect()
}

/// Fields drop in declaration order: the state goes first, then the store
/// owner that hosts its database, then the directories.
struct World {
    alpha_seat: Arc<AdmittedBindingAttachment>,
    state: Arc<AppState>,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
    _checkouts: tempfile::TempDir,
    operator_key: String,
    beta_identity: ProjectIdentity,
    ghost_identity: ProjectIdentity,
}

fn world() -> World {
    let (tmp, owner, state) = test_state::build_test_state_with_live_bundles();
    let checkouts = tempfile::tempdir().expect("checkouts tempdir");
    let alpha = checkouts.path().join("alpha");
    let beta = checkouts.path().join("beta");
    std::fs::create_dir(&alpha).expect("create alpha");
    std::fs::create_dir(&beta).expect("create beta");
    plant_knowledge(&alpha, "alpha-note");
    plant_knowledge(&beta, "beta-note");
    let alpha_identity = test_state::register_operator_checkout(&state, &alpha, "alpha");
    let beta_identity = test_state::register_operator_checkout(&state, &beta, "beta");
    let ghost_identity = ProjectIdentity::new(
        beta_identity.owner().clone(),
        "ghost".parse().expect("project name"),
    );
    let operator_key = test_state::local_operator_context(&state, vec!["*".into()]).fingerprint;
    let alpha_seat = seat_on(&state, &operator_key, &alpha, &alpha_identity);
    World {
        _tmp: tmp,
        _owner: owner,
        _checkouts: checkouts,
        state: Arc::new(state),
        operator_key,
        alpha_seat,
        beta_identity,
        ghost_identity,
    }
}

/// (a) A Stated seat lists its sealed project's items in project space beside
/// the bundle items, and none of another project's.
#[tokio::test]
async fn a_stated_seat_lists_its_sealed_project_beside_the_bundle() {
    let w = world();
    let project = list_for_seat(
        &w.state,
        &w.alpha_seat,
        context_of("fp:compiled-source"),
        json!({ "kind": "knowledge", "limit": 200 }),
    )
    .await
    .expect("the seat lists its project");
    let refs = refs_of(&project);
    assert!(
        refs.contains(&("knowledge:seat/alpha-note".to_owned(), "project".to_owned())),
        "the sealed project's item is listed in project space: {refs:?}"
    );
    assert!(
        !refs
            .iter()
            .any(|(item, _)| item == "knowledge:seat/beta-note"),
        "another project's item is never listed: {refs:?}"
    );

    let bundle = list_for_seat(
        &w.state,
        &w.alpha_seat,
        context_of("fp:compiled-source"),
        json!({ "kind": "tool", "limit": 200 }),
    )
    .await
    .expect("the seat lists bundle items");
    assert!(
        refs_of(&bundle).iter().any(|(_, space)| space == "bundle"),
        "bundle items are listed beside the project's: {bundle}"
    );
}

/// (b) The same seat naming another registered project, or an unknown one,
/// is refused `no_project_bound`, and both refusals read the same, so the
/// answer says nothing about which project exists.
#[tokio::test]
async fn a_stated_seat_naming_another_project_is_refused_as_for_an_unknown_one() {
    let w = world();
    let mut texts = Vec::new();
    for identity in [&w.beta_identity, &w.ghost_identity] {
        let error = list_for_seat(
            &w.state,
            &w.alpha_seat,
            context_of("fp:compiled-source"),
            json!({ "kind": "knowledge", "project": identity.to_string() }),
        )
        .await
        .expect_err("a seat reads only the project it was opened on");
        let text = format!("{error:#}");
        assert!(text.contains("no_project_bound"), "{text}");
        assert!(!text.contains("beta-note"), "{text}");
        texts.push(text);
    }
    assert_eq!(
        texts[0], texts[1],
        "a registered project answers as an unknown one"
    );
}

/// (c) Both admission arms list the same rows: a call whose key is not the
/// seat's (the browser's compiled source) goes through the admission that
/// judges the reader's key, and a call by the seat's own key goes through the
/// handler admission.
#[tokio::test]
async fn both_admission_arms_list_the_seats_project_alike() {
    let w = world();
    let params = json!({ "kind": "knowledge", "space": "project", "limit": 200 });
    let by_other_key = list_for_seat(
        &w.state,
        &w.alpha_seat,
        context_of("fp:compiled-source"),
        params.clone(),
    )
    .await
    .expect("a call by another key lists the seat's project");
    let by_own_key = list_for_seat(&w.state, &w.alpha_seat, context_of(&w.operator_key), params)
        .await
        .expect("a call by the seat's own key lists its project");
    assert_eq!(refs_of(&by_other_key), refs_of(&by_own_key));
    assert_eq!(
        refs_of(&by_own_key),
        vec![("knowledge:seat/alpha-note".to_owned(), "project".to_owned())]
    );
}

/// (e) A walk that reaches its ref bound says so: the answer is `partial` with
/// `items_walk_bound` and the bound it hit, and it lists only as many rows as
/// refs it scanned, never more. The bound is a test-only
/// argument of `handle_bounded`; the service always passes its constant and no
/// request field names one.
#[tokio::test]
async fn a_walk_that_reaches_its_bound_is_partial_and_names_it() {
    let w = world();
    let reader = ryeos_ui::seat_auth::seat_thread_reader(&w.alpha_seat).expect("the seat's reader");
    let request: ryeos_api::handlers::items_list::Request =
        serde_json::from_value(json!({ "kind": "knowledge", "limit": 200 }))
            .expect("a list request");
    let answer = ryeos_api::handlers::items_list::handle_bounded(
        request,
        context_of("fp:compiled-source").with_seat_reader(reader),
        w.state.clone(),
        1,
    )
    .await
    .expect("a bounded walk still answers");
    assert_eq!(answer["coverage"]["state"], "partial", "{answer}");
    assert_eq!(answer["coverage"]["reason"], "items_walk_bound", "{answer}");
    assert_eq!(answer["coverage"]["refs_scanned_max"], 1, "{answer}");
    assert_eq!(
        answer["rows"].as_array().expect("rows").len(),
        1,
        "only the one ref scanned is listed: {answer}"
    );
}
