//! A handler's thread read checks its origin site in one place, ryeos-app's
//! `authorize_exact_thread_subjects`: the same reader reads a thread on a call
//! from this node and reads nothing on a call that arrived from another site.
//! The context-free path, used only by a browser session's own streams, takes
//! no origin site because a browser seat has none.

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::seat_authority::{ThreadReader, authorize_exact_thread_subjects};
use ryeos_app::state::AppState;
use ryeos_app::state_store::NewThreadRecord;
use ryeos_state::objects::{
    CapturedItemTrustClass, CapturedNodeHistoryPolicyProvenance, CapturedPolicyProvenance,
    CapturedThreadHistoryPolicy, ExecutionProjectAuthority, ThreadHistoryRetention,
};
use ryeos_ui::test_support as test_state;

const KEY: &str = "fp:d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4";

/// A running projectless thread whose launcher is `requested_by`.
fn create_thread(state: &AppState, thread_id: &str, requested_by: &str) {
    let hash = "a".repeat(64);
    state
        .state_store
        .create_thread_for_test(&NewThreadRecord {
            thread_id: thread_id.to_string(),
            chain_root_id: thread_id.to_string(),
            kind: "directive".to_string(),
            item_ref: "directive:test/origin".to_string(),
            executor_ref: "test/executor".to_string(),
            launch_mode: "wait".to_string(),
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            upstream_thread_id: None,
            requested_by: Some(requested_by.to_string()),
            project_root: None,
            project_authority: ExecutionProjectAuthority::PROJECTLESS,
            base_project_snapshot_hash: None,
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: Some(CapturedThreadHistoryPolicy {
                retention: ThreadHistoryRetention::Durable,
                canonical_item_ref: "directive:test/origin".to_string(),
                item_content_hash: hash.clone(),
                item_signer_fingerprint: Some(hash.clone()),
                item_trust_class: CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: hash,
                resolved_from: CapturedPolicyProvenance::NodeDefault {
                    node_policy: CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }),
            owner: state
                .engine
                .trust_store
                .owner_for(&requested_by)
                .ok()
                .map(|owner| owner.principal),
            backend_kind: None,
        })
        .expect("create fixture thread");
    state
        .state_store
        .mark_thread_running(thread_id, None)
        .expect("mark fixture thread running");
}

#[test]
fn a_call_from_another_site_reads_no_thread_the_same_reader_reads_here() {
    let (_dir, _owner, state) = test_state::build_test_state();
    create_thread(&state, "T-origin", KEY);
    let reader = ThreadReader::for_signed_key(KEY);

    let here = HandlerContext::new(KEY.to_owned(), vec![], true);
    let read = authorize_exact_thread_subjects(&here, &state, &reader, &["T-origin"])
        .expect("the launcher's key reads its own thread on a local call");
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].thread_id, "T-origin");

    let mut elsewhere = HandlerContext::new(KEY.to_owned(), vec![], true);
    elsewhere.authenticated_origin_site_id = Some("site:elsewhere".to_owned());
    assert!(matches!(
        authorize_exact_thread_subjects(&elsewhere, &state, &reader, &["T-origin"]),
        Err(HandlerError::NotFound)
    ));
}

/// The context-free path carries no origin site, so only callers that cannot
/// have one may use it: a browser session's own streams. A new caller of it
/// must be added here with the reason it has no origin site, or use the
/// checked function.
#[test]
fn only_browser_session_streams_read_threads_without_an_origin_check() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut callers = Vec::new();
    let mut stack = vec![src.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read src") {
            let path = entry.expect("src entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).expect("read source");
                if text.contains("authorize_exact_thread_subjects_for(")
                    && !path.ends_with("thread_authorization.rs")
                {
                    callers.push(
                        path.strip_prefix(&src)
                            .expect("under src")
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
        }
    }
    callers.sort();
    assert_eq!(
        callers,
        // The browser chain-tail stream: opened by a browser session on this
        // node, which has no origin site.
        vec!["invokers/browser_chain_tail_invocation.rs".to_owned()]
    );
}
