//! The remote-worker workflow reads, judged by capability through the real
//! `/execute` route against workflows planted in the node's store. A
//! workflow belongs to the identity its starting key acts for now. Identity
//! A has two active keys and one it retires after starting a workflow with
//! it; B's key holds the read at scope own, and a further key at scope any.
//!
//! - A's second active key reaches the workflow A's first key started.
//! - B, at scope own, is answered as if that workflow did not exist.
//! - The workflow the retired key started belongs to no identity: A's
//!   active keys and B no longer reach it, and a scope-any holder does.

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_engine::trust::PrincipalEventKind;
use ryeos_node_runtime::identity::{GrantExpiry, GrantScope};
use serde_json::json;

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, request_body};
use shapes::{Planted, fingerprint, key, planted_node, scoped_grant_until};

/// The read the family judges.
const QUERY: &str = "remote-worker-workflows/query";

/// The capabilities the read asks for: the service's own, and the remote
/// administration its item requires.
const CAPS: [&str; 2] = [
    "ryeos.execute.service.remote-worker-workflows/query",
    "ryeos.execute.service.remote/admin",
];

/// Stack for the test's threads: a debug build's handler futures overflow
/// the default two megabytes.
const STACK_BYTES: usize = 64 << 20;

/// An expiring grant: the dispatch lane honours a grant without an end only
/// for the operator.
const UNTIL: GrantExpiry = GrantExpiry::At(4_102_444_800);

struct Family {
    api: ApiState,
    a_second: Ed25519SigningKey,
    a_retired: Ed25519SigningKey,
    b: Ed25519SigningKey,
    any: Ed25519SigningKey,
    started_by_a: String,
    started_by_retired: String,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn plant() -> Family {
    let Planted {
        _tmp,
        _owner,
        mut state,
        ..
    } = planted_node();
    let (a, a_second, a_retired, b, any) = (key(0xe1), key(0xe2), key(0xe3), key(0xe4), key(0xe5));
    // A's record adds its second key and the one it later retires. Grants
    // and workflows are written while every key is active, then the record
    // retires one.
    let base = state.engine.trust_store.clone().with_succession_chain(&[]);
    let set_trust = |state: &mut ryeos_app::state::AppState, trust| {
        let mut engine = (*state.engine).clone();
        engine.trust_store = trust;
        state.engine = std::sync::Arc::new(engine);
    };
    set_trust(
        &mut state,
        base.clone()
            .with_pinned_record_for_tests(ryeos_engine::trust::principal_pin_for_tests(
                &a,
                &[&a_second, &a_retired],
            )),
    );
    let caps = CAPS.map(str::to_owned);
    for signer in [&a_second, &a_retired, &b] {
        scoped_grant_until(&state, signer, &caps, GrantScope::Own, UNTIL);
    }
    scoped_grant_until(&state, &any, &caps, GrantScope::Any, UNTIL);
    let plant = ryeos_api::handlers::remote_worker_workflows::plant::plant_numbered_workflow;
    let started_by_a = plant(&state, &fingerprint(&a), 1);
    let started_by_retired = plant(&state, &fingerprint(&a_retired), 2);

    set_trust(
        &mut state,
        base.with_pinned_record_for_tests(
            ryeos_engine::trust::principal_pin_with_events_for_tests(
                &a,
                &[&a_second, &a_retired],
                &[(PrincipalEventKind::RetireKey, &a_retired)],
            ),
        ),
    );
    Family {
        api: api_state(state),
        a_second,
        a_retired,
        b,
        any,
        started_by_a,
        started_by_retired,
        _owner,
        _tmp,
    }
}

async fn cell(family: &Family, signer: &Ed25519SigningKey, workflow: &str) -> String {
    let body = request_body(QUERY, json!({ "source_work_id": workflow }), None);
    let (cell, detail) = call(&family.api, Some(signer), None, &body).await;
    println!(
        "{QUERY} {workflow} {}: {cell}: {detail}",
        fingerprint(signer)
    );
    cell
}

/// Whether the gate let the call through to its handler: not refused, and
/// not answered as a workflow that does not exist.
fn reached(cell: &str) -> bool {
    !cell.starts_with("refuse:") && cell != "stopped:not_found"
}

async fn check_the_family() {
    let family = plant();
    assert!(
        reached(&cell(&family, &family.a_second, &family.started_by_a).await),
        "a second active key of the starter's identity reaches the workflow",
    );
    assert_eq!(
        cell(&family, &family.b, &family.started_by_a).await,
        "stopped:not_found",
        "another identity at scope own is answered as if the workflow did not exist",
    );
    assert!(
        reached(&cell(&family, &family.any, &family.started_by_a).await),
        "a scope-any holder reaches the workflow",
    );
    for signer in [&family.a_second, &family.a_retired, &family.b] {
        assert!(
            !reached(&cell(&family, signer, &family.started_by_retired).await),
            "once its starting key is retired, a key at scope own no longer reaches it",
        );
    }
    assert!(
        reached(&cell(&family, &family.any, &family.started_by_retired).await),
        "once its starting key is retired, a scope-any holder still reaches it",
    );
}

#[test]
fn worker_workflow_reads_answer_by_the_starting_keys_identity() {
    ryeos_engine::skip_without_live_bundles!();
    on_a_large_stack(check_the_family);
}

/// Run `check` on a runtime whose threads have room for a debug build's
/// handler futures.
fn on_a_large_stack<F: std::future::Future<Output = ()> + 'static>(check: fn() -> F) {
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}
