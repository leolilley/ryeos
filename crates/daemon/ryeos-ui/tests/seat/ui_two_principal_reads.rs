// Two principals on one checkout. A path is not authority over threads: a
// seat of principal B bound to A's checkout reads none of A's threads through
// a thread read route, whether A's thread states A's project identity or
// none, and B still reads the thread it launched there itself. The same holds
// for the tree, list and timeline reads: each answers a second principal's
// seat with nothing of the first principal's thread, while the first
// principal's own seat reads it.

use std::sync::Arc;

use serde_json::json;

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_app::state_store::{FinalizeThreadRecord, NewThreadRecord};
use ryeos_state::objects::{
    CapturedItemTrustClass, CapturedNodeHistoryPolicyProvenance, CapturedPolicyProvenance,
    CapturedThreadHistoryPolicy, EnvironmentAuthority, ExecutionProjectAuthority,
    LiveFilesystemConfinement, LiveProjectAccess, ThreadHistoryRetention,
};
use ryeos_state::project_identity::{LogicalProject, ProjectIdentity};
use ryeos_ui::state::get_ui_state;
use ryeos_ui::test_support as test_state;

/// Two keys with no registry record: each acts for its own solo principal.
const ALPHA: &str = "fp:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const BETA: &str = "fp:b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";

fn principal_of(key: &str) -> ryeos_state::principal_id::PrincipalId {
    ryeos_engine::trust::SuccessionGraph::default()
        .ownership_of(key.strip_prefix("fp:").unwrap())
        .unwrap()
        .principal
}

fn captured_policy() -> CapturedThreadHistoryPolicy {
    let hash = "a".repeat(64);
    CapturedThreadHistoryPolicy {
        retention: ThreadHistoryRetention::Durable,
        canonical_item_ref: "directive:test/two-principals".to_string(),
        item_content_hash: hash.clone(),
        item_signer_fingerprint: Some(hash.clone()),
        item_trust_class: CapturedItemTrustClass::Trusted,
        kind_schema_content_hash: hash,
        resolved_from: CapturedPolicyProvenance::NodeDefault {
            node_policy: CapturedNodeHistoryPolicyProvenance::test_policy(),
        },
    }
}

/// A live thread `requested_by` launched in `root`, sealing `signer_project`.
fn create_thread(
    state: &AppState,
    thread_id: &str,
    requested_by: &str,
    root: &std::path::Path,
    signer_project: LogicalProject,
) {
    create_thread_with_usage(state, thread_id, requested_by, root, signer_project, None);
}

/// [`create_thread`] with the usage subject a seat launch attributes to
/// `requested_by`, when `usage_subject` is given.
fn create_thread_with_usage(
    state: &AppState,
    thread_id: &str,
    requested_by: &str,
    root: &std::path::Path,
    signer_project: LogicalProject,
    usage_subject: Option<ryeos_state::UsageSubject>,
) {
    let root = root.canonicalize().expect("canonical fixture checkout");
    let mut project_authority = ExecutionProjectAuthority::live(
        root.clone(),
        format!("local:{}", root.display()),
        LiveProjectAccess::ReadOnly,
        LiveFilesystemConfinement::standard_fixed_parents(),
        EnvironmentAuthority::None,
        Vec::new(),
    )
    .expect("live fixture project authority");
    if let ExecutionProjectAuthority::LiveProject {
        signer_project: sealed,
        ..
    } = &mut project_authority
    {
        *sealed = signer_project;
    }
    state
        .state_store
        .create_thread_for_test(&NewThreadRecord {
            thread_id: thread_id.to_string(),
            chain_root_id: thread_id.to_string(),
            kind: "directive".to_string(),
            item_ref: "directive:test/two-principals".to_string(),
            executor_ref: "test/executor".to_string(),
            launch_mode: "wait".to_string(),
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            upstream_thread_id: None,
            requested_by: Some(requested_by.to_string()),
            owner: Some(principal_of(requested_by)),
            backend_kind: None,
            project_root: Some(root),
            project_authority,
            base_project_snapshot_hash: None,
            usage_subject_asserted_by: usage_subject.as_ref().map(|_| requested_by.to_string()),
            usage_subject,
            captured_history_policy: Some(captured_policy()),
        })
        .expect("create fixture thread");
    state
        .state_store
        .mark_thread_running(thread_id, None)
        .expect("mark fixture thread running");
}

/// A seat of `principal` bound to `root`. The binding seals no project
/// identity: `principal` registered nothing there.
pub(crate) fn seat_on(
    state: &AppState,
    principal: &str,
    root: &std::path::Path,
) -> Arc<ryeos_ui::browser_session::AdmittedBindingAttachment> {
    let root = root.canonicalize().expect("canonical seat checkout");
    let mut launch = test_state::launch_context(
        "surface:ryeos/ui/base",
        Some(root.to_string_lossy().as_ref()),
        ryeos_ui::compiled_binding::EffectiveUiPosture::ObservationOnly,
        None,
    );
    Arc::make_mut(&mut launch.compiled_binding)
        .binding
        .principal =
        ryeos_ui::binding_principal::Principal::Named((principal.to_string()).to_string());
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

async fn inspect(
    state: &Arc<AppState>,
    attachment: Arc<ryeos_ui::browser_session::AdmittedBindingAttachment>,
    thread_id: &str,
) -> anyhow::Result<serde_json::Value> {
    let ctx = HandlerContext::new(
        "fp:compiled-source".to_string(),
        vec!["ui.read".into()],
        true,
    );
    ryeos_ui::seat_auth::with_compiled_ui_attachment(
        attachment,
        ryeos_ui::test_support::call_seat_service(
            &ryeos_ui::handlers::ui_threads::INSPECT_DESCRIPTOR,
            json!({"thread_id": thread_id, "event_limit": 1}),
            ctx,
            state.clone(),
        ),
    )
    .await
}

fn is_not_found(result: &anyhow::Result<serde_json::Value>) -> bool {
    matches!(
        result
            .as_ref()
            .err()
            .and_then(|error| error.downcast_ref::<ryeos_app::handler_error::HandlerError>()),
        Some(ryeos_app::handler_error::HandlerError::NotFound)
    )
}

#[tokio::test]
async fn another_principals_seat_on_the_same_checkout_reads_none_of_its_threads() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let checkout = tempfile::TempDir::new().unwrap();
    let alpha_project = ProjectIdentity::new(principal_of(ALPHA), "alpha".parse().unwrap());
    create_thread(
        &state,
        "T-alpha-stated",
        ALPHA,
        checkout.path(),
        LogicalProject::Stated(alpha_project),
    );
    create_thread(
        &state,
        "T-alpha-unstated",
        ALPHA,
        checkout.path(),
        LogicalProject::Absent(ryeos_state::project_identity::LogicalProjectAbsence::NotRegistered),
    );
    create_thread(
        &state,
        "T-beta",
        BETA,
        checkout.path(),
        LogicalProject::Absent(ryeos_state::project_identity::LogicalProjectAbsence::NotRegistered),
    );
    let beta_seat = seat_on(&state, BETA, checkout.path());
    let alpha_seat = seat_on(&state, ALPHA, checkout.path());
    let state = Arc::new(state);

    for thread in ["T-alpha-stated", "T-alpha-unstated"] {
        let read = inspect(&state, beta_seat.clone(), thread).await;
        assert!(
            is_not_found(&read),
            "{thread} must be NotFound to B: {read:?}"
        );
        assert_foreign_answers_as_missing(
            &ryeos_ui::handlers::ui_threads::INSPECT_DESCRIPTOR,
            &state,
            beta_seat.clone(),
            &json!({"thread_id": thread, "event_limit": 1}),
            thread,
        )
        .await;
    }
    let own = inspect(&state, beta_seat, "T-beta").await;
    assert!(own.is_ok(), "B reads its own launch: {own:?}");

    // A's unstated launch is A's, from A's seat on the same checkout; B's is
    // not.
    let alpha_own = inspect(&state, alpha_seat.clone(), "T-alpha-unstated").await;
    assert!(alpha_own.is_ok(), "A reads its own launch: {alpha_own:?}");
    let read = inspect(&state, alpha_seat.clone(), "T-beta").await;
    assert!(
        is_not_found(&read),
        "T-beta must be NotFound to A: {read:?}"
    );
    assert_foreign_answers_as_missing(
        &ryeos_ui::handlers::ui_threads::INSPECT_DESCRIPTOR,
        &state,
        alpha_seat,
        &json!({"thread_id": "T-beta", "event_limit": 1}),
        "T-beta",
    )
    .await;
}

/// A read of `foreign_id`, a thread that exists for another principal,
/// answers exactly as the same read of a thread that exists for no one: the
/// same error with the same text and body once each id is masked, so a refusal
/// tells the caller nothing about whether the thread exists.
async fn assert_foreign_answers_as_missing(
    descriptor: &ryeos_api::registry::ServiceDescriptor,
    state: &Arc<AppState>,
    attachment: Arc<ryeos_ui::browser_session::AdmittedBindingAttachment>,
    params: &serde_json::Value,
    foreign_id: &str,
) {
    let missing_id = foreign_id.replacen("T-", "T-nobody-", 1);
    let missing_params: serde_json::Value =
        serde_json::from_str(&params.to_string().replace(foreign_id, &missing_id))
            .expect("params with the missing id");
    let foreign = call_service(descriptor, state, attachment.clone(), params.clone()).await;
    let missing = call_service(descriptor, state, attachment, missing_params).await;
    let shown = |result: &anyhow::Result<serde_json::Value>, id: &str| match result {
        Ok(value) => panic!("{id} was answered: {value}"),
        Err(error) => format!(
            "{error:#} | {:?}",
            error.downcast_ref::<ryeos_app::handler_error::HandlerError>()
        )
        .replace(id, "<id>"),
    };
    assert_eq!(
        shown(&foreign, foreign_id),
        shown(&missing, &missing_id),
        "a foreign thread answers as a missing one"
    );
}

/// Run one seat service `descriptor` for `attachment` with `params`.
pub(crate) async fn call_service(
    descriptor: &ryeos_api::registry::ServiceDescriptor,
    state: &Arc<AppState>,
    attachment: Arc<ryeos_ui::browser_session::AdmittedBindingAttachment>,
    params: serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    let ctx = HandlerContext::new(
        "fp:compiled-source".to_string(),
        vec!["ui.read".into()],
        true,
    );
    ryeos_ui::seat_auth::with_compiled_ui_attachment(
        attachment,
        ryeos_ui::test_support::call_seat_service(descriptor, params, ctx, state.clone()),
    )
    .await
}

/// Call a core thread read as the compiled dispatch calls it for `attachment`:
/// under the seat's principal, with the seat's own thread reader attached.
async fn call_core_read(
    descriptor: &ryeos_api::registry::ServiceDescriptor,
    state: &Arc<AppState>,
    attachment: Arc<ryeos_ui::browser_session::AdmittedBindingAttachment>,
    params: serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    let reader = ryeos_ui::seat_auth::seat_thread_reader(&attachment)?;
    let ctx = HandlerContext::new(
        attachment
            .compiled_binding
            .binding
            .named_principal()
            .unwrap()
            .to_owned(),
        vec!["ui.read".into()],
        true,
    )
    .with_seat_reader(reader);
    ryeos_ui::test_support::call_seat_service(descriptor, params, ctx, state.clone()).await
}

/// Call the core thread list as the compiled dispatch calls it for `attachment`.
async fn call_core_thread_list(
    state: &Arc<AppState>,
    attachment: Arc<ryeos_ui::browser_session::AdmittedBindingAttachment>,
    params: serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    call_core_read(
        &ryeos_api::handlers::threads_list::DESCRIPTOR,
        state,
        attachment,
        params,
    )
    .await
}

fn unstated() -> LogicalProject {
    LogicalProject::Absent(ryeos_state::project_identity::LogicalProjectAbsence::NotRegistered)
}

/// A durable facet event on `thread_id`, so its chain has an event past the
/// ones thread creation wrote.
fn append_event(state: &AppState, thread_id: &str) {
    state
        .state_store
        .append_events(
            thread_id,
            thread_id,
            &[ryeos_app::state_store::NewEventRecord::thread_facet_set(
                "note", "alpha",
            )],
        )
        .expect("append fixture event");
}

#[tokio::test]
async fn another_principals_seat_reads_none_of_its_thread_tree() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let checkout = tempfile::TempDir::new().unwrap();
    create_thread(&state, "T-alpha-tree", ALPHA, checkout.path(), unstated());
    let beta_seat = seat_on(&state, BETA, checkout.path());
    let alpha_seat = seat_on(&state, ALPHA, checkout.path());
    let state = Arc::new(state);
    let params = json!({"thread_id": "T-alpha-tree"});

    let tree = &ryeos_api::handlers::threads_tree::DESCRIPTOR;

    let read = call_core_read(tree, &state, beta_seat.clone(), params.clone()).await;
    assert!(
        is_not_found(&read),
        "A's tree must be NotFound to B: {read:?}"
    );
    let missing = call_core_read(
        tree,
        &state,
        beta_seat,
        json!({"thread_id": "T-nobody-alpha-tree"}),
    )
    .await;
    let shown = |result: &anyhow::Result<serde_json::Value>, id: &str| match result {
        Ok(value) => panic!("{id} was answered: {value}"),
        Err(error) => format!(
            "{error:#} | {:?}",
            error.downcast_ref::<ryeos_app::handler_error::HandlerError>()
        )
        .replace(id, "<id>"),
    };
    assert_eq!(
        shown(&read, "T-alpha-tree"),
        shown(&missing, "T-nobody-alpha-tree"),
        "a foreign tree answers as a missing one"
    );

    let own = call_core_read(tree, &state, alpha_seat, params)
        .await
        .expect("A reads its own tree");
    assert_eq!(own["coverage"]["root_thread_id"], "T-alpha-tree", "{own}");
    assert_eq!(own["rows"][0]["thread_id"], "T-alpha-tree", "{own}");
}

#[tokio::test]
async fn another_principals_seat_lists_none_of_its_threads() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let checkout = tempfile::TempDir::new().unwrap();
    create_thread(&state, "T-alpha-list", ALPHA, checkout.path(), unstated());
    create_thread(&state, "T-beta-list", BETA, checkout.path(), unstated());
    let beta_seat = seat_on(&state, BETA, checkout.path());
    let alpha_seat = seat_on(&state, ALPHA, checkout.path());
    let state = Arc::new(state);

    let listed = |result: anyhow::Result<serde_json::Value>| {
        result.expect("thread list")["rows"].to_string()
    };
    let beta_rows = listed(call_core_thread_list(&state, beta_seat, json!({})).await);
    assert!(
        !beta_rows.contains("T-alpha-list"),
        "B lists none of A's threads: {beta_rows}"
    );
    assert!(
        beta_rows.contains("T-beta-list"),
        "B lists its own: {beta_rows}"
    );

    let alpha_rows = listed(call_core_thread_list(&state, alpha_seat, json!({})).await);
    assert!(
        alpha_rows.contains("T-alpha-list"),
        "A lists its own: {alpha_rows}"
    );
    assert!(
        !alpha_rows.contains("T-beta-list"),
        "A lists none of B's threads: {alpha_rows}"
    );
}

#[tokio::test]
async fn another_principals_seat_reads_none_of_its_raw_timeline() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let checkout = tempfile::TempDir::new().unwrap();
    create_thread(&state, "T-alpha-raw", ALPHA, checkout.path(), unstated());
    append_event(&state, "T-alpha-raw");
    let beta_seat = seat_on(&state, BETA, checkout.path());
    let alpha_seat = seat_on(&state, ALPHA, checkout.path());
    let state = Arc::new(state);
    let params = json!({
        "chain_root_id": "T-alpha-raw",
        "from_chain_seq": 1,
        "to_chain_seq": 200,
    });

    let read = call_service(
        &ryeos_ui::handlers::ui_timeline_raw::DESCRIPTOR,
        &state,
        beta_seat.clone(),
        params.clone(),
    )
    .await;
    assert!(
        is_not_found(&read),
        "A's raw events must be NotFound to B: {read:?}"
    );
    assert_foreign_answers_as_missing(
        &ryeos_ui::handlers::ui_timeline_raw::DESCRIPTOR,
        &state,
        beta_seat,
        &params,
        "T-alpha-raw",
    )
    .await;

    let own = call_service(
        &ryeos_ui::handlers::ui_timeline_raw::DESCRIPTOR,
        &state,
        alpha_seat,
        params,
    )
    .await
    .expect("A reads its own raw events");
    assert!(
        own["events"]
            .as_array()
            .is_some_and(|events| !events.is_empty()),
        "A's raw read returns its events: {own}"
    );
}

#[tokio::test]
async fn another_principals_seat_reads_none_of_its_folded_timeline() {
    ryeos_engine::skip_without_live_bundles!();
    // The signed timeline definition is loaded from the live bundle engine.
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let checkout = tempfile::TempDir::new().unwrap();
    create_thread(&state, "T-alpha-fold", ALPHA, checkout.path(), unstated());
    append_event(&state, "T-alpha-fold");
    let beta_seat = seat_on(&state, BETA, checkout.path());
    let alpha_seat = seat_on(&state, ALPHA, checkout.path());
    let state = Arc::new(state);
    let params = json!({"chain_root_id": "T-alpha-fold", "limit": 50});

    let read = call_service(
        &ryeos_ui::handlers::ui_timeline::DESCRIPTOR,
        &state,
        beta_seat.clone(),
        params.clone(),
    )
    .await;
    assert!(
        is_not_found(&read),
        "A's timeline must be NotFound to B: {read:?}"
    );
    assert_foreign_answers_as_missing(
        &ryeos_ui::handlers::ui_timeline::DESCRIPTOR,
        &state,
        beta_seat,
        &params,
        "T-alpha-fold",
    )
    .await;

    let own = call_service(
        &ryeos_ui::handlers::ui_timeline::DESCRIPTOR,
        &state,
        alpha_seat,
        params,
    )
    .await
    .expect("A reads its own timeline");
    assert!(own["items"].is_array(), "A's timeline returns items: {own}");
}

/// End `thread_id` as failed, so it raises a failed-run attention item for
/// the principal that requested it.
fn fail_thread(state: &AppState, thread_id: &str) {
    state
        .state_store
        .finalize_thread(
            thread_id,
            &FinalizeThreadRecord {
                status: "failed".to_owned(),
                outcome_code: None,
                result_json: None,
                error_json: None,
                artifacts: Vec::new(),
                final_cost: None,
                managed_envelope: None,
                result_project_snapshot_hash: None,
                result_workspace_output_capture_hash: None,
            },
        )
        .expect("finalize fixture thread as failed");
}

#[tokio::test]
async fn another_principals_seat_lists_none_of_its_work() {
    ryeos_engine::skip_without_live_bundles!();
    // The attention config the list consults is loaded from the live bundles.
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let checkout = tempfile::TempDir::new().unwrap();
    create_thread(&state, "T-alpha-work", ALPHA, checkout.path(), unstated());
    create_thread(&state, "T-beta-work", BETA, checkout.path(), unstated());
    let beta_seat = seat_on(&state, BETA, checkout.path());
    let alpha_seat = seat_on(&state, ALPHA, checkout.path());
    let state = Arc::new(state);
    let descriptor = &ryeos_ui::handlers::ui_work::DESCRIPTOR;

    let beta_work = call_service(descriptor, &state, beta_seat, json!({}))
        .await
        .expect("B lists its work")["work"]
        .to_string();
    assert!(
        !beta_work.contains("T-alpha-work"),
        "B lists none of A's work: {beta_work}"
    );
    assert!(
        beta_work.contains("T-beta-work"),
        "B lists its own: {beta_work}"
    );

    let alpha_work = call_service(descriptor, &state, alpha_seat, json!({}))
        .await
        .expect("A lists its work")["work"]
        .to_string();
    assert!(
        alpha_work.contains("T-alpha-work"),
        "A lists its own: {alpha_work}"
    );
    assert!(
        !alpha_work.contains("T-beta-work"),
        "A lists none of B's work: {alpha_work}"
    );
}

#[tokio::test]
async fn another_principals_seat_reads_no_candidate_of_its_thread() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let checkout = tempfile::TempDir::new().unwrap();
    create_thread(&state, "T-alpha-cand", ALPHA, checkout.path(), unstated());
    let beta_seat = seat_on(&state, BETA, checkout.path());
    let alpha_seat = seat_on(&state, ALPHA, checkout.path());
    let state = Arc::new(state);
    let params = json!({"thread_id": "T-alpha-cand"});

    let read = call_service(
        &ryeos_ui::handlers::ui_work::CANDIDATE_DESCRIPTOR,
        &state,
        beta_seat.clone(),
        params.clone(),
    )
    .await;
    assert!(
        is_not_found(&read),
        "A's candidate read must be NotFound to B: {read:?}"
    );
    assert_foreign_answers_as_missing(
        &ryeos_ui::handlers::ui_work::CANDIDATE_DESCRIPTOR,
        &state,
        beta_seat,
        &params,
        "T-alpha-cand",
    )
    .await;

    // A is admitted for its own thread; the thread is no dedicated session,
    // so the answer is the unavailable one rather than a refusal.
    let own = call_service(
        &ryeos_ui::handlers::ui_work::CANDIDATE_DESCRIPTOR,
        &state,
        alpha_seat,
        params,
    )
    .await
    .expect("A reads its own thread's candidate answer");
    assert_eq!(
        own["availability"][0]["reason"], "not_dedicated_session",
        "{own}"
    );
}

#[tokio::test]
async fn another_principals_seat_sees_none_of_its_attention() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let checkout = tempfile::TempDir::new().unwrap();
    create_thread(&state, "T-alpha-attn", ALPHA, checkout.path(), unstated());
    fail_thread(&state, "T-alpha-attn");
    create_thread(&state, "T-beta-attn", BETA, checkout.path(), unstated());
    fail_thread(&state, "T-beta-attn");
    let beta_seat = seat_on(&state, BETA, checkout.path());
    let alpha_seat = seat_on(&state, ALPHA, checkout.path());
    let state = Arc::new(state);
    let descriptor = &ryeos_ui::handlers::ui_work::ATTENTION_DESCRIPTOR;

    let beta = call_service(descriptor, &state, beta_seat, json!({"limit": 50}))
        .await
        .expect("B reads its queue");
    let beta_queue = beta["attention"].to_string();
    assert!(
        !beta_queue.contains("T-alpha-attn"),
        "B's queue holds none of A's items: {beta_queue}"
    );
    assert!(
        beta_queue.contains("T-beta-attn"),
        "B sees its own: {beta_queue}"
    );

    let alpha = call_service(descriptor, &state, alpha_seat, json!({"limit": 50}))
        .await
        .expect("A reads its queue");
    let alpha_queue = alpha["attention"].to_string();
    assert!(
        alpha_queue.contains("T-alpha-attn"),
        "A sees its own: {alpha_queue}"
    );
    assert!(
        !alpha_queue.contains("T-beta-attn"),
        "A's queue holds none of B's items: {alpha_queue}"
    );
}

#[tokio::test]
async fn another_principals_seat_reads_none_of_its_approval_history() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let checkout = tempfile::TempDir::new().unwrap();
    let root = checkout.path().canonicalize().unwrap();
    state
        .state_store
        .install_dedicated_session_with_settled_approvals(
            "T-alpha-session",
            "W-alpha-session",
            "worker-alpha",
            ALPHA,
            &root,
            &[("approval-alpha", "fixture", json!({}))],
        )
        .expect("install A's dedicated session");
    state
        .state_store
        .install_dedicated_session_with_settled_approvals(
            "T-beta-session",
            "W-beta-session",
            "worker-beta",
            BETA,
            &root,
            &[("approval-beta", "fixture", json!({}))],
        )
        .expect("install B's dedicated session");
    let beta_seat = seat_on(&state, BETA, &root);
    let alpha_seat = seat_on(&state, ALPHA, &root);
    let state = Arc::new(state);
    let descriptor = &ryeos_ui::handlers::ui_work::APPROVAL_HISTORY_DESCRIPTOR;

    let beta = call_service(descriptor, &state, beta_seat, json!({}))
        .await
        .expect("B reads its approval history")["history"]
        .to_string();
    assert!(
        !beta.contains("approval-alpha"),
        "B's history holds none of A's approvals: {beta}"
    );
    assert!(beta.contains("approval-beta"), "B sees its own: {beta}");

    let alpha = call_service(descriptor, &state, alpha_seat, json!({}))
        .await
        .expect("A reads its approval history")["history"]
        .to_string();
    assert!(alpha.contains("approval-alpha"), "A sees its own: {alpha}");
    assert!(
        !alpha.contains("approval-beta"),
        "A's history holds none of B's approvals: {alpha}"
    );
}

#[tokio::test]
async fn a_dedicated_session_is_not_found_to_a_reader_of_another_identity() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let checkout = tempfile::TempDir::new().unwrap();
    let root = checkout.path().canonicalize().unwrap();
    state
        .state_store
        .install_dedicated_session_with_settled_approvals(
            "T-alpha-owned",
            "W-alpha-owned",
            "worker-alpha-owned",
            ALPHA,
            &root,
            &[],
        )
        .expect("install A's dedicated session");
    let alpha_seat = seat_on(&state, ALPHA, &root);
    let beta_seat = seat_on(&state, BETA, &root);
    let state = Arc::new(state);
    let descriptor = &ryeos_ui::handlers::ui_work::CANDIDATE_DESCRIPTOR;
    let params = json!({"thread_id": "T-alpha-owned"});

    // The session's owner reads its own session's candidate answer; B is
    // refused: the session is owned by its placement thread's stamp.
    let own = call_service(descriptor, &state, alpha_seat.clone(), params.clone())
        .await
        .expect("A reads its own session's candidate answer");
    assert_eq!(
        own["availability"][0]["reason"], "candidate_not_captured",
        "{own}"
    );
    let read = call_service(descriptor, &state, beta_seat.clone(), params.clone()).await;
    assert!(is_not_found(&read), "B must be refused: {read:?}");
    assert_foreign_answers_as_missing(descriptor, &state, beta_seat, &params, "T-alpha-owned")
        .await;
}

#[tokio::test]
async fn a_second_key_of_the_same_identity_reads_the_candidate_of_the_first_keys_session() {
    use lillux::crypto::Ed25519SigningKey;
    use ryeos_engine::trust::{SignerRecord, SignerRole, SignerScope, SignerSpace, SignerStatus};
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let signer = |key: &Ed25519SigningKey, status| {
        let mut record = SignerRecord::new(
            &key.public_key(),
            "identity-test-signer",
            SignerRole::Operator,
            SignerScope {
                spaces: vec![SignerSpace::Bundle],
                kinds: vec!["*".to_owned()],
                projects: Vec::new(),
            },
            status,
        );
        record.event = "e".repeat(64);
        record
    };
    let root = Ed25519SigningKey::from_seed(&[128u8; 32]);
    let successor = Ed25519SigningKey::from_seed(&[129u8; 32]);
    let fp_of = |key: &Ed25519SigningKey| {
        format!(
            "fp:{}",
            lillux::signature::compute_fingerprint(&key.public_key())
        )
    };
    let (root_fp, successor_fp) = (fp_of(&root), fp_of(&successor));
    let records: Vec<_> = state.engine.trust_store.records().cloned().collect();
    let succeeded = ryeos_engine::trust::TrustEvent {
        schema: "x".into(),
        seq: 1,
        previous: None,
        kind: ryeos_engine::trust::TrustEventKind::Succeeded,
        signer: successor_fp.trim_start_matches("fp:").to_owned(),
        record_digest: String::new(),
        request_digest: String::new(),
        operator: String::new(),
        predecessor: Some(root_fp.trim_start_matches("fp:").to_owned()),
    };
    let mut records = records;
    records.push(signer(&root, SignerStatus::Retired));
    records.push(signer(&successor, SignerStatus::Active));
    Arc::make_mut(&mut state.engine).trust_store = ryeos_engine::trust::TrustStore::from_registry(
        state.identity.verifying_key().clone(),
        records,
    )
    .unwrap()
    .with_succession_chain(&[succeeded]);

    let checkout = tempfile::TempDir::new().unwrap();
    let root_dir = checkout.path().canonicalize().unwrap();
    state
        .state_store
        .install_dedicated_session_with_settled_approvals(
            "T-root-key",
            "W-root-key",
            "worker-root-key",
            &root_fp,
            &root_dir,
            &[],
        )
        .expect("install the first key's dedicated session");
    let successor_seat = seat_on(&state, &successor_fp, &root_dir);
    let stranger_seat = seat_on(&state, BETA, &root_dir);
    let state = Arc::new(state);
    let descriptor = &ryeos_ui::handlers::ui_work::CANDIDATE_DESCRIPTOR;
    let params = json!({"thread_id": "T-root-key"});

    let read = call_service(descriptor, &state, successor_seat, params.clone())
        .await
        .expect("the same identity's second key reads the candidate answer");
    assert_eq!(
        read["availability"][0]["reason"], "candidate_not_captured",
        "{read}"
    );
    let refused = call_service(descriptor, &state, stranger_seat, params).await;
    assert!(is_not_found(&refused), "another identity: {refused:?}");
}

/// A graph step event on `thread_id`'s chain, which the execution field
/// reports as the occurrence `occurrence:<thread_id>:G-1:4:0:0`.
fn append_graph_step(state: &AppState, thread_id: &str) {
    state
        .state_store
        .append_events(
            thread_id,
            thread_id,
            &[ryeos_app::state_store::NewEventRecord {
                event_type: ryeos_state::event_types::GRAPH_STEP_STARTED.to_string(),
                storage_class: "indexed".to_string(),
                payload: json!({
                    "graph_run_id": "G-1",
                    "definition_ref": "graph:test/build",
                    "effective_definition_digest": "d".repeat(64),
                    "node": "build",
                    "step": 4,
                }),
            }],
        )
        .expect("append fixture graph step");
}

#[tokio::test]
async fn another_principals_seat_reads_none_of_its_execution_occurrence() {
    ryeos_engine::skip_without_live_bundles!();
    // The execution field reads its event policy from the live bundles.
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let checkout = tempfile::TempDir::new().unwrap();
    create_thread(&state, "T-alpha-occ", ALPHA, checkout.path(), unstated());
    append_graph_step(&state, "T-alpha-occ");
    let beta_seat = seat_on(&state, BETA, checkout.path());
    let alpha_seat = seat_on(&state, ALPHA, checkout.path());
    let state = Arc::new(state);
    let descriptor = &ryeos_ui::handlers::ui_field_execution::OCCURRENCE_DESCRIPTOR;
    let params = json!({
        "thread_id": "T-alpha-occ",
        "occurrence_id": "occurrence:T-alpha-occ:G-1:4:0:0",
    });

    let read = call_service(descriptor, &state, beta_seat.clone(), params.clone()).await;
    assert!(
        is_not_found(&read),
        "A's occurrence must be NotFound to B: {read:?}"
    );
    assert_foreign_answers_as_missing(descriptor, &state, beta_seat, &params, "T-alpha-occ").await;

    let own = call_service(descriptor, &state, alpha_seat, params)
        .await
        .expect("A reads its own occurrence");
    assert_eq!(
        own["occurrence"][0]["id"], "occurrence:T-alpha-occ:G-1:4:0:0",
        "{own}"
    );
}

#[tokio::test]
async fn another_principals_seat_reads_none_of_its_field_execution() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let checkout = tempfile::TempDir::new().unwrap();
    create_thread(&state, "T-alpha-field", ALPHA, checkout.path(), unstated());
    append_graph_step(&state, "T-alpha-field");
    let beta_seat = seat_on(&state, BETA, checkout.path());
    let alpha_seat = seat_on(&state, ALPHA, checkout.path());
    let state = Arc::new(state);
    let descriptor = &ryeos_ui::handlers::ui_field_execution::DESCRIPTOR;
    let params = json!({"thread_id": "T-alpha-field"});

    let read = call_service(descriptor, &state, beta_seat.clone(), params.clone()).await;
    assert!(
        is_not_found(&read),
        "A's field execution must be NotFound to B: {read:?}"
    );
    assert_foreign_answers_as_missing(descriptor, &state, beta_seat, &params, "T-alpha-field")
        .await;

    let own = call_service(descriptor, &state, alpha_seat, params)
        .await
        .expect("A reads its own field execution");
    assert_eq!(own["subject"]["id"], "T-alpha-field", "{own}");
    assert!(
        own.to_string()
            .contains("occurrence:T-alpha-field:G-1:4:0:0"),
        "A's field holds its occurrence: {own}"
    );
}

/// Settled usage on `thread_id`'s chain, inside the activity window.
fn append_usage(state: &AppState, thread_id: &str, input: u64, output: u64, nanos: u64) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let settled_at = lillux::time::iso8601_from_unix_secs(now);
    state
        .state_store
        .append_events(
            thread_id,
            thread_id,
            &[ryeos_app::state_store::NewEventRecord {
                event_type: "thread_usage".into(),
                storage_class: "indexed".into(),
                payload: json!({
                    "completed_turns": 2,
                    "input_tokens": input,
                    "output_tokens": output,
                    "spend_usd": ryeos_accounting::UsdNanos::from_nanos(i64::try_from(nanos).unwrap()).unwrap(),
                    "spawns_used": 0,
                    "started_at": settled_at,
                    "settled_at": settled_at,
                    "last_settled_turn_seq": 2,
                    "elapsed_ms": 10,
                }),
            }],
        )
        .expect("append fixture usage");
}

/// Two principals' attributed, running threads with settled usage on one
/// checkout: A's `T-alpha-<tag>` (100 in, 10 out, 1.5 USD) and B's
/// `T-beta-<tag>` (7 in, 3 out, 0.5 USD), and a seat for each. Fields drop in
/// declaration order, so the state goes before the store owner and the
/// directories it lives in.
struct UsageFixture {
    state: Arc<AppState>,
    beta_seat: Arc<ryeos_ui::browser_session::AdmittedBindingAttachment>,
    alpha_seat: Arc<ryeos_ui::browser_session::AdmittedBindingAttachment>,
    _store_owner: ryeos_app::test_support::TestStateStore,
    _state_dir: tempfile::TempDir,
    _checkout: tempfile::TempDir,
}

fn two_principals_with_usage(tag: &str) -> UsageFixture {
    let (state_dir, store_owner, state) = test_state::build_test_state();
    let checkout = tempfile::TempDir::new().unwrap();
    let beta_seat = seat_on(&state, BETA, checkout.path());
    let alpha_seat = seat_on(&state, ALPHA, checkout.path());
    // Work launched from a seat is attributed to the subject of the project
    // the seat acts on, the same subject the activity read summarises.
    let project = ryeos_ui::seat_auth::SeatCaller::Attachment(beta_seat.clone())
        .project_query_identity()
        .expect("seat project identity")
        .map(|path| path.to_string_lossy().into_owned());
    let attributed = ryeos_ui::handlers::ui_usage::ui_usage_subject(project.as_deref());
    for (principal, prefix, input, output, nanos) in [
        (ALPHA, "T-alpha", 100, 10, 1_500_000_000),
        (BETA, "T-beta", 7, 3, 500_000_000),
    ] {
        let thread_id = format!("{prefix}-{tag}");
        create_thread_with_usage(
            &state,
            &thread_id,
            principal,
            checkout.path(),
            unstated(),
            Some(attributed.clone()),
        );
        append_usage(&state, &thread_id, input, output, nanos);
    }
    UsageFixture {
        state: Arc::new(state),
        beta_seat,
        alpha_seat,
        _store_owner: store_owner,
        _state_dir: state_dir,
        _checkout: checkout,
    }
}

fn label_value(rows: &serde_json::Value, label: &str) -> String {
    rows.as_array()
        .and_then(|rows| rows.iter().find(|row| row["label"] == label))
        .and_then(|row| row["value"].as_str())
        .unwrap_or_else(|| panic!("no `{label}` row in {rows}"))
        .to_string()
}

#[tokio::test]
async fn another_principals_seat_sees_none_of_its_node_activity() {
    let fixture = two_principals_with_usage("act");
    let (state, beta_seat, alpha_seat) = (
        fixture.state.clone(),
        fixture.beta_seat.clone(),
        fixture.alpha_seat.clone(),
    );
    let descriptor = &ryeos_ui::handlers::ui_node::ACTIVITY_DESCRIPTOR;

    let beta = call_service(descriptor, &state, beta_seat, json!({}))
        .await
        .expect("B reads activity");
    assert!(
        !beta["events"].to_string().contains("T-alpha-act"),
        "B's events hold none of A's thread: {}",
        beta["events"]
    );
    assert!(beta["events"].to_string().contains("T-beta-act"), "{beta}");
    // One running thread each: a pulse that counted A's thread would read 2.
    assert_eq!(
        label_value(&beta["pulse"], "observed running"),
        "1",
        "{beta}"
    );
    assert_eq!(beta["pulse_coverage"]["observed_threads"], 1, "{beta}");
    assert_eq!(
        label_value(&beta["usage"], "observed input tokens · 1d"),
        "7",
        "{beta}"
    );
    assert_eq!(
        label_value(&beta["usage"], "observed spend (USD) · 1d"),
        "0.5000",
        "{beta}"
    );

    let alpha = call_service(descriptor, &state, alpha_seat, json!({}))
        .await
        .expect("A reads activity");
    assert!(
        alpha["events"].to_string().contains("T-alpha-act"),
        "{alpha}"
    );
    assert!(
        !alpha["events"].to_string().contains("T-beta-act"),
        "A's events hold none of B's thread: {}",
        alpha["events"]
    );
    assert_eq!(
        label_value(&alpha["pulse"], "observed running"),
        "1",
        "{alpha}"
    );
    assert_eq!(
        label_value(&alpha["usage"], "observed input tokens · 1d"),
        "100",
        "{alpha}"
    );
    assert_eq!(
        label_value(&alpha["usage"], "observed spend (USD) · 1d"),
        "1.5000",
        "{alpha}"
    );
}

#[tokio::test]
async fn another_principals_seat_sees_none_of_its_node_usage() {
    let fixture = two_principals_with_usage("use");
    let (state, beta_seat, alpha_seat) = (
        fixture.state.clone(),
        fixture.beta_seat.clone(),
        fixture.alpha_seat.clone(),
    );
    let descriptor = &ryeos_ui::handlers::ui_usage::USAGE_DESCRIPTOR;

    let beta = call_service(descriptor, &state, beta_seat, json!({}))
        .await
        .expect("B reads usage");
    assert!(
        !beta["chains"].to_string().contains("T-alpha-use"),
        "B's chains hold none of A's: {}",
        beta["chains"]
    );
    assert_eq!(beta["chains"].as_array().map(Vec::len), Some(1), "{beta}");
    assert_eq!(beta["chains"][0]["chain_root_id"], "T-beta-use", "{beta}");
    assert_eq!(label_value(&beta["totals"], "input tokens"), "7", "{beta}");
    assert_eq!(
        label_value(&beta["totals"], "spend (USD)"),
        "0.5000",
        "{beta}"
    );
    assert_eq!(beta["coverage"]["observed_threads"], 1, "{beta}");

    let alpha = call_service(descriptor, &state, alpha_seat, json!({}))
        .await
        .expect("A reads usage");
    assert_eq!(alpha["chains"].as_array().map(Vec::len), Some(1), "{alpha}");
    assert_eq!(
        alpha["chains"][0]["chain_root_id"], "T-alpha-use",
        "{alpha}"
    );
    assert_eq!(
        label_value(&alpha["totals"], "input tokens"),
        "100",
        "{alpha}"
    );
    assert_eq!(
        label_value(&alpha["totals"], "spend (USD)"),
        "1.5000",
        "{alpha}"
    );
}

#[tokio::test]
async fn approval_history_pages_by_thread_keyset_and_loses_or_repeats_no_row() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let checkout = tempfile::TempDir::new().unwrap();
    let root = checkout.path().canonicalize().unwrap();
    for (thread, workspace, worker, approvals) in [
        ("T-alpha-s1", "W-alpha-s1", "worker-alpha-s1", ["a1", "a2"]),
        ("T-alpha-s2", "W-alpha-s2", "worker-alpha-s2", ["b1", "b2"]),
    ] {
        state
            .state_store
            .install_dedicated_session_with_settled_approvals(
                thread,
                workspace,
                worker,
                ALPHA,
                &root,
                &[
                    (approvals[0], "fixture", json!({})),
                    (approvals[1], "fixture", json!({})),
                ],
            )
            .expect("install A's dedicated session");
    }
    state
        .state_store
        .install_dedicated_session_with_settled_approvals(
            "T-beta-s1",
            "W-beta-s1",
            "worker-beta-s1",
            BETA,
            &root,
            &[("beta-only", "fixture", json!({}))],
        )
        .expect("install B's dedicated session");
    let alpha_seat = seat_on(&state, ALPHA, &root);
    let state = Arc::new(state);
    let descriptor = &ryeos_ui::handlers::ui_work::APPROVAL_HISTORY_DESCRIPTOR;

    let mut seen = Vec::<String>::new();
    let mut params = json!({"limit": 1});
    let mut interleaved = false;
    for page in 0..16 {
        let answer = call_service(descriptor, &state, alpha_seat.clone(), params.clone())
            .await
            .expect("A reads a page of its history");
        for row in answer["history"].as_array().unwrap() {
            seen.push(row["approval_id"].as_str().unwrap().to_owned());
        }
        if page == 0 && !interleaved {
            // A session written between pages is newer than every thread read
            // so far and joins no later page.
            interleaved = true;
            state
                .state_store
                .install_dedicated_session_with_settled_approvals(
                    "T-alpha-s3",
                    "W-alpha-s3",
                    "worker-alpha-s3",
                    ALPHA,
                    &root,
                    &[("late", "fixture", json!({}))],
                )
                .expect("install a session between pages");
        }
        match answer["next_cursor"].as_str() {
            Some(cursor) => params = json!({"limit": 1, "cursor": cursor}),
            None => break,
        }
    }
    let mut sorted = seen.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), seen.len(), "no row repeats: {seen:?}");
    for id in ["a1", "a2", "b1", "b2"] {
        assert!(seen.iter().any(|seen| seen == id), "{id} is lost: {seen:?}");
    }
    assert!(!seen.iter().any(|id| id == "beta-only"), "{seen:?}");
}

#[tokio::test]
async fn another_identitys_many_live_threads_do_not_refuse_or_reach_the_callers_queue() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let checkout = tempfile::TempDir::new().unwrap();
    create_thread(&state, "T-alpha-q", ALPHA, checkout.path(), unstated());
    fail_thread(&state, "T-alpha-q");
    for index in 0..300 {
        create_thread(
            &state,
            &format!("T-beta-live-{index:04}"),
            BETA,
            checkout.path(),
            unstated(),
        );
    }
    let alpha_seat = seat_on(&state, ALPHA, checkout.path());
    let state = Arc::new(state);
    let descriptor = &ryeos_ui::handlers::ui_work::ATTENTION_DESCRIPTOR;
    let alpha = call_service(descriptor, &state, alpha_seat, json!({"limit": 50}))
        .await
        .expect("A's queue is answered while B holds hundreds of live threads");
    let queue = alpha["attention"].to_string();
    assert!(queue.contains("T-alpha-q"), "{queue}");
    assert!(!queue.contains("T-beta-live"), "{queue}");
    assert_eq!(alpha["truncated"], false);
}

#[tokio::test]
async fn a_history_cursor_naming_another_identitys_thread_is_refused_and_reads_nothing() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let checkout = tempfile::TempDir::new().unwrap();
    let root = checkout.path().canonicalize().unwrap();
    state
        .state_store
        .install_dedicated_session_with_settled_approvals(
            "T-beta-secret",
            "W-beta-secret",
            "worker-beta-secret",
            BETA,
            &root,
            &[("beta-secret-approval", "fixture", json!({}))],
        )
        .expect("install B's dedicated session");
    let alpha_seat = seat_on(&state, ALPHA, &root);
    let state = Arc::new(state);
    let descriptor = &ryeos_ui::handlers::ui_work::APPROVAL_HISTORY_DESCRIPTOR;

    for thread_id in ["T-beta-secret", "T-nobody"] {
        let crafted = json!({
            "after_thread": null,
            "resume": {
                "created_at": "9999-01-01T00:00:00Z",
                "thread_id": thread_id,
                "time_ms": i64::MAX,
                "approval_id": "~",
            },
        })
        .to_string();
        let read = call_service(
            descriptor,
            &state,
            alpha_seat.clone(),
            json!({"cursor": crafted}),
        )
        .await;
        let error = read.expect_err("a cursor outside the caller's scope is refused");
        assert!(
            matches!(
                error.downcast_ref::<ryeos_app::handler_error::HandlerError>(),
                Some(ryeos_app::handler_error::HandlerError::BadRequest(message))
                    if message == "cursor is not a history cursor"
            ),
            "{error:#}"
        );
        assert!(!format!("{error:#}").contains("beta-secret-approval"));
    }
}
