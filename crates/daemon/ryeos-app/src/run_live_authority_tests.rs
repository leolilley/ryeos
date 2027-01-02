//! A running thread's act, judged against its owner's live grant.

use super::*;
use ryeos_node_runtime::identity::{GrantContent, GrantTerms};

pub(crate) const ITEM: &str = "tool:test/running-job";
pub(crate) const EXECUTE: &str = "ryeos.execute.tool.test/running-job";

pub(crate) fn state() -> (
    tempfile::TempDir,
    crate::state_store::test_native::TestStateStore,
    AppState,
) {
    let root = tempfile::tempdir().unwrap();
    let (store, state) = crate::state::test_support::build(root.path()).unwrap();
    (root, store, state)
}

/// Write (or replace) a node-signed grant holding `capabilities` for the
/// key made from `seed`; returns its fingerprint.
pub(crate) fn grant(state: &AppState, seed: u8, capabilities: &[&str]) -> String {
    use base64::Engine as _;
    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]);
    let verifying_key = key.public_key();
    let fingerprint = lillux::signature::compute_fingerprint(&verifying_key);
    std::fs::create_dir_all(&state.config.authorized_keys_dir).unwrap();
    let path = grant_path(state, &fingerprint);
    if path.exists() {
        std::fs::remove_file(&path).unwrap();
    }
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD.encode(verifying_key.raw_bytes()),
        &GrantContent::for_tests(
            "runner",
            &capabilities
                .iter()
                .map(|capability| (*capability).to_owned())
                .collect::<Vec<_>>(),
        ),
        "2026-01-01T00:00:00Z",
        &GrantTerms::for_tests(),
        state.identity.signing_key(),
    )
    .unwrap();
    fingerprint
}

fn grant_path(state: &AppState, fingerprint: &str) -> std::path::PathBuf {
    state
        .config
        .authorized_keys_dir
        .join(format!("{fingerprint}.toml"))
}

fn running(state: &AppState, thread_id: &str, acting: &str) {
    running_in_chain(state, thread_id, thread_id, acting);
}

/// A thread of `chain_root_id` acting for `acting`, running the test item.
pub(crate) fn running_in_chain(
    state: &AppState,
    chain_root_id: &str,
    thread_id: &str,
    acting: &str,
) {
    running_item_in_chain(state, chain_root_id, thread_id, acting, ITEM);
}

/// [`running_in_chain`] for a run of the item `item`.
pub(crate) fn running_item_in_chain(
    state: &AppState,
    chain_root_id: &str,
    thread_id: &str,
    acting: &str,
    item: &str,
) {
    state
        .state_store
        .create_thread_for_test(&crate::state_store::NewThreadRecord {
            thread_id: thread_id.to_owned(),
            chain_root_id: chain_root_id.to_owned(),
            kind: "runtime".to_owned(),
            item_ref: item.to_owned(),
            executor_ref: "executor:test/running-job".to_owned(),
            launch_mode: "wait".to_owned(),
            current_site_id: "site:test".to_owned(),
            origin_site_id: "site:test".to_owned(),
            upstream_thread_id: (chain_root_id != thread_id).then(|| chain_root_id.to_owned()),
            requested_by: Some(format!("fp:{acting}")),
            backend_kind: None,
            project_root: None,
            project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
            base_project_snapshot_hash: None,
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy:
                (chain_root_id == thread_id).then(|| {
                    ryeos_state::objects::CapturedThreadHistoryPolicy {
                retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
                canonical_item_ref: item.to_owned(),
                item_content_hash: "a".repeat(64),
                item_signer_fingerprint: Some("b".repeat(64)),
                item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: "c".repeat(64),
                resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                    node_policy:
                        ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }
                }),
            owner: Some(ryeos_node_runtime::grant_body::test_identity()),
        })
        .unwrap();
}

fn code(result: Result<(), LaunchRefusal>) -> &'static str {
    match result {
        Err(refusal @ LaunchRefusal::Refused { .. }) => refusal.code(),
        Err(LaunchRefusal::Unavailable(cause)) => panic!("unavailable, not refused: {cause}"),
        Ok(()) => panic!("the act was admitted"),
    }
}

/// The owner's grant is read when the act is made, not when the run
/// launched: an act is admitted while the grant still lets the owner run
/// the thread's item, refused typed once the grant is narrowed below it,
/// and admitted again once the capability is restored.
#[test]
fn run_narrowing_an_act_is_judged_by_the_owners_grant_as_it_stands() {
    let (_root, _store, state) = state();
    let owner = grant(&state, 31, &[EXECUTE]);
    running(&state, "T-running-narrowed", &owner);
    judge_running_thread(&state, "T-running-narrowed", Some(ITEM), &[]).unwrap();

    grant(&state, 31, &["ryeos.execute.tool.test/other"]);
    assert_eq!(
        code(judge_running_thread(
            &state,
            "T-running-narrowed",
            Some(ITEM),
            &[]
        )),
        "capability_missing"
    );

    grant(&state, 31, &[EXECUTE]);
    judge_running_thread(&state, "T-running-narrowed", Some(ITEM), &[]).unwrap();
}

/// A grant withdrawn while the run is going refuses the run's next act,
/// even for a thread that runs no item (a method thread).
#[test]
fn run_narrowing_a_withdrawn_grant_refuses_the_next_act() {
    let (_root, _store, state) = state();
    let owner = grant(&state, 32, &[EXECUTE]);
    running(&state, "T-running-withdrawn", &owner);
    judge_running_thread(&state, "T-running-withdrawn", None, &[]).unwrap();

    std::fs::remove_file(grant_path(&state, &owner)).unwrap();
    assert_eq!(
        code(judge_running_thread(
            &state,
            "T-running-withdrawn",
            Some(ITEM),
            &[]
        )),
        "launch_grant_missing"
    );
    assert_eq!(
        code(judge_running_thread(
            &state,
            "T-running-withdrawn",
            None,
            &[]
        )),
        "launch_grant_missing"
    );
}

/// The methods judged here are the acting methods, never the bookkeeping a
/// refused run needs to record how it ended.
#[test]
fn run_narrowing_bookkeeping_methods_are_not_judged() {
    for method in [
        "runtime.append_event",
        "runtime.append_events",
        "runtime.finalize_thread",
        "runtime.mark_running",
        "runtime.request_continuation",
        "runtime.get_thread",
        "runtime.replay_events",
    ] {
        assert!(!is_owner_judged_runtime_method(method), "{method}");
    }
    assert!(is_owner_judged_runtime_method("runtime.dispatch_action"));
    assert!(is_owner_judged_runtime_method("runtime.vault_get"));
    let mut sorted = OWNER_JUDGED_RUNTIME_METHODS.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted, OWNER_JUDGED_RUNTIME_METHODS);
}

pub(crate) const STEP_TWO: &str = "ryeos.execute.tool.test/step-two";

/// Step 2's own capability is judged, not only the thread's item: a grant
/// that still lets the owner run the thread but no longer holds what step 2
/// calls refuses step 2, and restoring it admits step 2 again.
#[test]
fn run_narrowing_step_twos_own_capability_is_judged_live() {
    let (_root, _store, state) = state();
    let owner = grant(&state, 33, &[EXECUTE, STEP_TWO]);
    running(&state, "T-running-step-two", &owner);
    let step_two = [STEP_TWO.to_owned()];
    judge_running_thread(&state, "T-running-step-two", Some(ITEM), &step_two).unwrap();

    grant(&state, 33, &[EXECUTE]);
    judge_running_thread(&state, "T-running-step-two", Some(ITEM), &[]).unwrap();
    assert_eq!(
        code(judge_running_thread(
            &state,
            "T-running-step-two",
            Some(ITEM),
            &step_two
        )),
        "capability_missing"
    );

    grant(&state, 33, &[EXECUTE, STEP_TWO]);
    judge_running_thread(&state, "T-running-step-two", Some(ITEM), &step_two).unwrap();
}

pub(crate) fn with_narrowing_policy(
    state: &mut AppState,
    run_on_grant_narrowing: ryeos_node_runtime::node_policy::sections::authority_change::RunOnGrantNarrowing,
) {
    use ryeos_node_runtime::node_policy::sections::authority_change::AuthorityChangePolicy;
    state.node_policy = std::sync::Arc::new(
        ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
            std::sync::Arc::new(AuthorityChangePolicy {
                run_on_grant_narrowing,
                node_may_be_sealed: false,
                one_key_change_delay_secs: 0,
            }),
        ]),
    );
}

/// Under `next_step` a refused act answers that the run waits before the
/// step, naming the one check's code; under `at_once` it keeps that code, so
/// the step fails; a machine that cannot judge is never turned into a wait.
#[test]
fn run_narrowing_the_policy_field_decides_wait_or_fail() {
    use ryeos_node_runtime::node_policy::sections::authority_change::RunOnGrantNarrowing;
    let (_root, _store, mut state) = state();
    let refused = || LaunchRefusal::Refused {
        code: "capability_missing",
        message: "the launch needs `x`".to_owned(),
    };

    with_narrowing_policy(&mut state, RunOnGrantNarrowing::NextStep);
    let mut stopped = None;
    let waiting = stop_refusal(&state, refused(), |code, _| {
        stopped = Some(code.to_owned());
        Ok(())
    });
    assert_eq!(waiting.code(), RUN_WAITING_ON_CAPABILITY);
    assert!(waiting.to_string().contains("capability_missing"));
    assert_eq!(stopped.as_deref(), Some("capability_missing"));
    // A stop the machine cannot record fails the step closed.
    assert!(matches!(
        stop_refusal(&state, refused(), |_, _| Err(LaunchRefusal::Unavailable(
            "store down".to_owned()
        ))),
        LaunchRefusal::Unavailable(_)
    ));
    assert!(matches!(
        stop_refusal(
            &state,
            LaunchRefusal::Unavailable("down".to_owned()),
            |_, _| panic!("a machine that cannot judge stops nothing")
        ),
        LaunchRefusal::Unavailable(_)
    ));

    with_narrowing_policy(&mut state, RunOnGrantNarrowing::AtOnce);
    assert_eq!(
        stop_refusal(&state, refused(), |_, _| panic!("at_once parks nothing")).code(),
        "capability_missing"
    );
}

/// Under `next_step` the one check's refusal of a running step stops the run
/// through the one stop, which records it on the chain; under `at_once`
/// nothing is parked.
#[test]
fn run_narrowing_next_step_parks_through_the_one_stop_and_at_once_does_not() {
    use ryeos_node_runtime::node_policy::sections::authority_change::RunOnGrantNarrowing;
    let (_root, _store, mut state) = state();
    let owner = grant(&state, 45, &[EXECUTE]);
    running(&state, "T-running-parks", &owner);
    let step_two = [STEP_TWO.to_owned()];

    with_narrowing_policy(&mut state, RunOnGrantNarrowing::AtOnce);
    assert_eq!(
        code(judge_and_stop(
            &state,
            "T-running-parks",
            Some(ITEM),
            &step_two
        )),
        "capability_missing"
    );
    assert!(
        state
            .state_store
            .run_authority_wait("T-running-parks")
            .unwrap()
            .is_none()
    );

    with_narrowing_policy(&mut state, RunOnGrantNarrowing::NextStep);
    assert_eq!(
        code(judge_and_stop(
            &state,
            "T-running-parks",
            Some(ITEM),
            &step_two
        )),
        RUN_WAITING_ON_CAPABILITY
    );
    let wait = state
        .state_store
        .run_authority_wait("T-running-parks")
        .unwrap()
        .unwrap();
    assert_eq!(wait.step_capabilities, step_two);
    assert!(crate::run_stop::stop_recorded(&state, &wait).unwrap());
}
