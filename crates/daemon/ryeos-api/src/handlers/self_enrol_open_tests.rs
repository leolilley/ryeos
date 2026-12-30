use super::*;
use crate::handlers::self_enrol::tests::{
    Node, SCOPE, caller, code_of, fingerprint, grant_of, key, node, plant_role, request,
};
use crate::handlers::self_enrol::{NOT_ELIGIBLE, handle, handle_renew};
use ryeos_node_runtime::authority_log::{Entry, Envelope};
use std::sync::Arc;

fn entry(time: u64, kind: &str) -> Entry {
    Entry {
        envelope: Envelope {
            seq: time,
            prev: String::new(),
            entry_digest: String::new(),
            time,
            kind: kind.to_owned(),
        },
        body: None,
    }
}

#[test]
fn the_window_counts_only_open_grants_newer_than_its_start() {
    let entries = vec![
        entry(10, OPEN_GRANT_KIND),
        entry(50, OPEN_GRANT_KIND),
        entry(60, "grant_issue"),
        entry(70, OPEN_GRANT_KIND),
        entry(90, OPEN_GRANT_KIND),
    ];
    // The window (40, 100]: the entries at 50, 70 and 90 are open grants.
    assert_eq!(open_grants_in_window(&entries, 100, 60), 3);
    // (89, 100]: only the newest.
    assert_eq!(open_grants_in_window(&entries, 100, 11), 1);
    // Past every entry: none.
    assert_eq!(open_grants_in_window(&entries, 1_000, 60), 0);
    assert_eq!(open_grants_in_window(&[], 100, 60), 0);
}

const OPEN_ROLE: &str = "first-contact";
const PER_WINDOW: u64 = 2;
const OPEN_LIFETIME: u64 = 900;

/// The test node, with `unknown_key.open` naming a role that holds `SCOPE`
/// and allows two open grants an hour.
fn open_node() -> Node {
    let mut node = node();
    open_role_on(Arc::get_mut(&mut node.state).expect("the state is not shared yet"));
    node
}

/// The open role, and the authority log's retention a node's policy states,
/// which the log's first entry takes its window from.
fn open_role_on(state: &mut AppState) {
    state.node_policy = Arc::new((*state.node_policy).clone().with_test_record(Arc::new(
        ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy {
            schema: 1,
            body_retention_days: 30,
            envelope_retention_days: 365,
            max_bytes: 1 << 30,
        },
    )));
    plant_role(
        state,
        OPEN_ROLE,
        &[SCOPE],
        &format!(
            "limits:\n  open_grants_per_window: {PER_WINDOW}\n  open_grants_window_secs: 3600\nlifetime_secs: {OPEN_LIFETIME}\n"
        ),
    );
    let capabilities = vec![SCOPE.to_owned()];
    state.extensions.insert(Arc::new(AdmittedOpenRole::new(
        AdmittedRole::unchecked_for_tests("unknown_key.open", OPEN_ROLE, &capabilities),
        OpenGrantBound {
            per_window: PER_WINDOW,
            window_secs: 3600,
            lifetime_secs: OPEN_LIFETIME,
        },
    )));
}

fn log_entries(state: &AppState) -> Vec<Entry> {
    ryeos_node_runtime::act_applier::Applier {
        authorized_keys_dir: Some(&state.config.authorized_keys_dir),
        app_root: &state.config.app_root,
        held: state.controller_lifetime.as_ref(),
        node_key: state.identity.signing_key(),
        retention: None,
        now: lillux::time::unix_secs_now(),
    }
    .entries()
    .unwrap()
}

fn open_grants(state: &AppState) -> usize {
    log_entries(state)
        .iter()
        .filter(|entry| entry.envelope.kind == OPEN_GRANT_KIND)
        .count()
}

#[tokio::test]
async fn an_unlisted_key_gets_the_open_role_through_the_applier() {
    ryeos_engine::skip_without_live_bundles!();
    let node = open_node();
    let stranger = key(120);
    let before = lillux::time::unix_secs_now();
    let response = handle(request(&stranger), caller(&stranger), node.state.clone())
        .await
        .expect("an unlisted key gets the open role");
    assert_eq!(response["path"], "open");
    assert_eq!(response["role"], OPEN_ROLE);
    assert_eq!(response["scopes"], serde_json::json!([SCOPE]));

    let grant = grant_of(&node, &stranger).expect("the grant was written");
    assert_eq!(grant.content.roles, vec![OPEN_ROLE.to_owned()]);
    assert!(grant.gate_scopes().is_empty());
    // Held by the key's own solo identity: no record lists it.
    assert_eq!(
        grant.content.identity.to_string(),
        response["owner"].as_str().unwrap()
    );
    let GrantExpiry::At(expires) = grant.expires_at else {
        panic!("an open grant expires");
    };
    assert!(expires >= before + OPEN_LIFETIME && expires <= before + OPEN_LIFETIME + 60);

    // One log entry names the act, the role and the key.
    let entries = log_entries(&node.state);
    let open: Vec<&Entry> = entries
        .iter()
        .filter(|entry| entry.envelope.kind == OPEN_GRANT_KIND)
        .collect();
    assert_eq!(open.len(), 1);
    let body = open[0].body.as_ref().expect("the body is kept");
    assert_eq!(body.act["path"], "unknown_key.open");
    assert_eq!(body.act["role"], OPEN_ROLE);
    assert_eq!(
        body.act["key"],
        format!("fp:{}", fingerprint(&stranger)).as_str()
    );
    assert_eq!(body.subject.as_ref(), Some(&grant.content.identity));

    // A second ask by the same key is refused with the one code, and an open
    // grant never renews.
    let again = handle(request(&stranger), caller(&stranger), node.state.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(again), NOT_ELIGIBLE);
    let renew = handle_renew(request(&stranger), caller(&stranger), node.state.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(renew), NOT_ELIGIBLE);
    assert_eq!(open_grants(&node.state), 1);
}

#[tokio::test]
async fn past_the_bound_the_open_path_is_refused_and_writes_nothing() {
    ryeos_engine::skip_without_live_bundles!();
    let node = open_node();
    for seed in [121, 122] {
        let stranger = key(seed);
        handle(request(&stranger), caller(&stranger), node.state.clone())
            .await
            .expect("inside the bound");
    }
    let late = key(123);
    let refused = handle(request(&late), caller(&late), node.state.clone())
        .await
        .unwrap_err();
    match refused {
        HandlerError::Structured {
            code, status, body, ..
        } => {
            assert_eq!(code, OPEN_LIMIT_EXCEEDED);
            assert_eq!(status, 429);
            assert_eq!(body["open_grants_per_window"], PER_WINDOW);
        }
        other => panic!("expected a typed refusal, got {other:?}"),
    }
    assert!(grant_of(&node, &late).is_none());
    assert_eq!(open_grants(&node.state), 2);
}

#[tokio::test]
async fn the_open_count_is_read_from_the_log_so_a_restart_keeps_it() {
    ryeos_engine::skip_without_live_bundles!();
    let Node {
        state,
        _store,
        _tmp,
        ..
    } = open_node();
    for seed in [124, 125] {
        let stranger = key(seed);
        handle(request(&stranger), caller(&stranger), state.clone())
            .await
            .expect("inside the bound");
    }
    // Stop the node: drop its state and its store, then open the same app
    // root again with nothing carried over in memory, and admit the open
    // role as a start does.
    drop(state);
    drop(_store);
    let (_store, mut reopened) = crate::test_support::reopen_test_state(&_tmp);
    open_role_on(&mut reopened);
    let reopened = Arc::new(reopened);
    assert_eq!(open_grants(&reopened), 2);
    let late = key(126);
    let refused = handle(request(&late), caller(&late), reopened.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(refused), OPEN_LIMIT_EXCEEDED);
}

#[tokio::test]
async fn a_revoked_open_grant_is_typed_for_its_holder_and_plain_for_anyone_else() {
    ryeos_engine::skip_without_live_bundles!();
    let node = open_node();
    let stranger = key(127);
    let never = key(128);
    handle(request(&stranger), caller(&stranger), node.state.clone())
        .await
        .unwrap();
    let send = |signer: &lillux::crypto::Ed25519SigningKey| {
        let uri: axum::http::Uri = "/execute".parse().unwrap();
        let mut headers = axum::http::HeaderMap::new();
        for (name, value) in crate::test_support::signed_request_headers(
            signer,
            &node.state.identity.principal_id(),
            "POST",
            "/execute",
            b"{}",
        ) {
            headers.insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        crate::auth::verify_request(&node.state, "POST", &uri, &headers, b"{}")
    };
    // Before: the node reads the key's grant (its role is judged past that).
    assert!(!matches!(
        send(&stranger),
        Err(crate::auth::RequestAuthError::Refused(_))
    ));
    ryeos_node_runtime::identity::revoke_authorized_key(
        &node.state.config.authorized_keys_dir,
        &fingerprint(&stranger),
        "first contact withdrawn",
        &format!("fp:{}", node.operator.fingerprint()),
        &node.state.identity,
    )
    .unwrap();
    // Its holder is told the grant was revoked, as for any revoked grant.
    match send(&stranger) {
        Err(crate::auth::RequestAuthError::Grant(error)) => {
            assert_eq!(error.code(), "grant_revoked", "{error}")
        }
        other => panic!("a revoked open grant's holder is told grant_revoked, got {other:?}"),
    }
    // A key that never held a grant is refused plainly, and so is a caller
    // naming the revoked key without holding it: the two read the same.
    let grantless = match send(&never) {
        Err(crate::auth::RequestAuthError::Refused(reason)) => reason,
        other => panic!("a key with no grant is refused plainly, got {other:?}"),
    };
    let uri: axum::http::Uri = "/execute".parse().unwrap();
    let mut headers = axum::http::HeaderMap::new();
    for (name, value) in crate::test_support::signed_request_headers(
        &never,
        &node.state.identity.principal_id(),
        "POST",
        "/execute",
        b"{}",
    ) {
        let value = if name == "x-ryeos-key-id" {
            format!("fp:{}", fingerprint(&stranger))
        } else {
            value
        };
        headers.insert(
            axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    let impostor = match crate::auth::verify_request(&node.state, "POST", &uri, &headers, b"{}") {
        Err(crate::auth::RequestAuthError::Refused(reason)) => reason,
        other => panic!(
            "a caller naming a revoked key it does not hold is refused plainly, got {other:?}"
        ),
    };
    assert_eq!(
        impostor.replace(&fingerprint(&stranger), "<key>"),
        grantless.replace(&fingerprint(&never), "<key>")
    );
}
