//! The launch check: the acting key's live grant, judged by the one check.

use super::*;
use ryeos_node_runtime::condition::Condition;
use ryeos_node_runtime::identity::{GrantContent, GrantExpiry, GrantTerms};

const CAPABILITY: &str = "ryeos.execute.tool.test/job";

fn state() -> (tempfile::TempDir, AppState) {
    let root = tempfile::tempdir().unwrap();
    let (_store, state) = crate::state::test_support::build(root.path()).unwrap();
    (root, state)
}

/// Write a node-signed grant for the key made from `seed`; returns its
/// fingerprint.
fn grant(state: &AppState, seed: u8, content: &GrantContent, terms: &GrantTerms) -> String {
    use base64::Engine as _;
    let key = lillux::crypto::SigningKey::from_bytes(&[seed; 32]);
    let verifying_key = key.verifying_key();
    let fingerprint = lillux::signature::compute_fingerprint(&verifying_key);
    std::fs::create_dir_all(&state.config.authorized_keys_dir).unwrap();
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD.encode(verifying_key.as_bytes()),
        content,
        "2026-01-01T00:00:00Z",
        terms,
        state.identity.signing_key(),
    )
    .unwrap();
    fingerprint
}

fn direct(capabilities: &[&str]) -> GrantContent {
    GrantContent::for_tests(
        "launcher",
        &capabilities
            .iter()
            .map(|capability| (*capability).to_owned())
            .collect::<Vec<_>>(),
    )
}

fn inputs(acting: &str, capabilities: &[&str], facts: Option<RequestFacts>) -> LaunchInputs {
    LaunchInputs {
        acting_principal: format!("fp:{acting}"),
        capabilities: capabilities
            .iter()
            .map(|capability| (*capability).to_owned())
            .collect(),
        owner: Ok(Owner::Known(ryeos_node_runtime::grant_body::test_identity())),
        request_facts: facts,
    }
}

fn code(result: Result<(), LaunchRefusal>) -> &'static str {
    match result {
        Err(refusal @ LaunchRefusal::Refused { .. }) => refusal.code(),
        Err(LaunchRefusal::Unavailable(cause)) => panic!("unavailable, not refused: {cause}"),
        Ok(()) => panic!("the launch was admitted"),
    }
}

#[test]
fn a_key_holding_the_capability_is_admitted_and_one_without_it_is_refused() {
    let (_root, state) = state();
    let holder = grant(&state, 11, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    admit_launch(&state, &inputs(&holder, &[CAPABILITY], None)).unwrap();
    let other = grant(
        &state,
        12,
        &direct(&["ryeos.execute.tool.test/other"]),
        &GrantTerms::for_tests(),
    );
    assert_eq!(
        code(admit_launch(&state, &inputs(&other, &[CAPABILITY], None))),
        "capability_missing"
    );
}

#[test]
fn a_key_with_no_grant_is_refused() {
    let (_root, state) = state();
    let fingerprint = lillux::signature::compute_fingerprint(
        &lillux::crypto::SigningKey::from_bytes(&[13; 32]).verifying_key(),
    );
    assert_eq!(
        code(admit_launch(
            &state,
            &inputs(&fingerprint, &[CAPABILITY], None)
        )),
        "launch_grant_missing"
    );
}

#[test]
fn a_tombstoned_grant_is_refused() {
    let (_root, state) = state();
    let holder = grant(&state, 14, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    let stored = ryeos_node_runtime::identity::load_verified_authorized_key(
        &holder,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .unwrap();
    ryeos_node_runtime::grant_revocation::write_tombstone(
        &ryeos_node_runtime::grant_revocation::revocations_dir(&state.config.authorized_keys_dir),
        &holder,
        &stored.source_file_hash,
        "fp:operator",
        "test",
        &state.identity,
    )
    .unwrap();
    assert_eq!(
        code(admit_launch(&state, &inputs(&holder, &[CAPABILITY], None))),
        "grant_revoked"
    );
}

#[test]
fn an_expired_grant_is_refused() {
    let (_root, state) = state();
    let holder = grant(
        &state,
        15,
        &direct(&[CAPABILITY]),
        &GrantTerms {
            expires_at: GrantExpiry::At(1_000),
            ..GrantTerms::for_tests()
        },
    );
    assert_eq!(
        code(admit_launch(&state, &inputs(&holder, &[CAPABILITY], None))),
        "grant_expired"
    );
}

#[test]
fn a_removed_grant_is_refused_as_missing() {
    let (_root, state) = state();
    let holder = grant(&state, 16, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    std::fs::remove_file(
        state
            .config
            .authorized_keys_dir
            .join(format!("{holder}.toml")),
    )
    .unwrap();
    assert_eq!(
        code(admit_launch(&state, &inputs(&holder, &[CAPABILITY], None))),
        "launch_grant_missing"
    );
}

#[test]
fn a_route_invoker_is_judged_at_its_route_and_an_unknown_principal_is_refused() {
    let (_root, state) = state();
    let mut route = inputs("x", &[CAPABILITY], None);
    route.acting_principal = "route:test-route".to_owned();
    admit_launch(&state, &route).unwrap();
    let mut unknown = inputs("x", &[CAPABILITY], None);
    unknown.acting_principal = "someone".to_owned();
    assert_eq!(
        code(admit_launch(&state, &unknown)),
        "launch_principal_unrecognised"
    );
}

#[test]
fn an_unattended_launch_lacks_a_request_fact_and_says_so() {
    let (_root, state) = state();
    let mut content = direct(&[CAPABILITY]);
    content.conditions = vec![Condition::LocalSocket {}];
    let holder = grant(&state, 17, &content, &GrantTerms::for_tests());
    match admit_launch(&state, &inputs(&holder, &[CAPABILITY], None)) {
        Err(LaunchRefusal::Refused { code, message }) => {
            assert_eq!(code, "condition_unmet");
            assert!(
                message.contains("no live request reaches this launch"),
                "{message}"
            );
        }
        other => panic!("not refused for the absent fact: {other:?}"),
    }
    // The same grant, reached by a live request that arrived on the socket.
    let facts = RequestFacts {
        local_socket: true,
        ..RequestFacts::default()
    };
    admit_launch(&state, &inputs(&holder, &[CAPABILITY], Some(facts))).unwrap();
}

#[test]
fn a_launch_with_no_owner_it_may_run_as_is_refused_with_that_reason() {
    let (_root, state) = state();
    let holder = grant(&state, 18, &direct(&[CAPABILITY]), &GrantTerms::for_tests());
    let mut ownerless = inputs(&holder, &[CAPABILITY], None);
    ownerless.owner = Err(LaunchRefusal::Refused {
        code: "thread_owner_missing",
        message: "no stamp".to_owned(),
    });
    assert_eq!(
        code(admit_launch(&state, &ownerless)),
        "thread_owner_missing"
    );
}

#[test]
fn a_grant_of_scope_own_does_not_reach_another_identitys_work() {
    let (_root, state) = state();
    let mut content = direct(&[]);
    content
        .capabilities
        .push(ryeos_node_runtime::grant_body::GrantCapability {
            scope: ryeos_node_runtime::grant_body::GrantScope::Own,
            ..ryeos_node_runtime::grant_body::GrantCapability::any(CAPABILITY)
        });
    let holder = grant(&state, 19, &content, &GrantTerms::for_tests());
    // The key acts for no identity this node resolves, so it owns nothing.
    assert_ne!(
        code(admit_launch(&state, &inputs(&holder, &[CAPABILITY], None))),
        "launch_authority_unavailable"
    );
}
