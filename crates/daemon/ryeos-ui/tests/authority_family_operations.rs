//! The runtime snapshot operation services judged by capability through the
//! real `/execute` route. Identity A has two active keys and a retired one,
//! and the operations its first key and its retired key started; identity B
//! has one key and an operation. One key holds the services at scope any and
//! one holds a grant with no capability.
//!
//! - A caller with no capability is refused by the service gate.
//! - Both of A's active keys read the operation A's first key started; B's key
//!   gets the answer for an operation that does not exist.
//! - The operation the key A retired started is reached only at scope any.
//! - An id that is not a canonical digest, or names no operation, is answered
//!   as an operation that does not exist.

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
use shapes::{Planted, fingerprint, key, local_grant, planted_node, scoped_grant_until};

const READ: &str = "external-content/runtime-snapshot";
const OBSERVE: &str = "external-content/observe-runtime-snapshot-readiness";
const CONTINUE: &str = "external-content/continue-runtime-snapshot-create";
const SERVICES: [&str; 3] = [READ, OBSERVE, CONTINUE];

/// Stack for the test's threads: a debug build's handler futures overflow
/// the default two megabytes.
const STACK_BYTES: usize = 64 << 20;

/// An expiring grant: the dispatch lane honours a grant without an end only
/// for the operator.
const UNTIL: GrantExpiry = GrantExpiry::At(4_102_444_800);

fn caps() -> Vec<String> {
    SERVICES
        .into_iter()
        .map(|service| format!("ryeos.execute.service.{service}"))
        .collect()
}

struct Family {
    api: ApiState,
    a: Ed25519SigningKey,
    a_second: Ed25519SigningKey,
    a_retired: Ed25519SigningKey,
    b: Ed25519SigningKey,
    any: Ed25519SigningKey,
    none: Ed25519SigningKey,
    operation_of_a: String,
    operation_of_retired: String,
    operation_of_b: String,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn plant() -> Family {
    let caps = caps();
    let Planted {
        _tmp,
        _owner,
        mut state,
        ..
    } = planted_node();
    let (a, a_second, a_retired, b, any, none) = (
        key(0xe1),
        key(0xe2),
        key(0xe3),
        key(0xe4),
        key(0xe5),
        key(0xe6),
    );
    // A's record adds its second key and the one it later retires. Grants
    // are written while every key is active, then the record retires one.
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
    let plant_operation = |signer: &Ed25519SigningKey| {
        ryeos_app::test_support_grants::plant_runtime_snapshot_operation(
            &state,
            &format!("fp:{}", fingerprint(signer)),
        )
    };
    let operation_of_a = plant_operation(&a);
    let operation_of_retired = plant_operation(&a_retired);
    let operation_of_b = plant_operation(&b);
    for signer in [&a, &a_second, &a_retired, &b] {
        scoped_grant_until(&state, signer, &caps, GrantScope::Own, UNTIL);
    }
    scoped_grant_until(&state, &any, &caps, GrantScope::Any, UNTIL);
    local_grant(&state, &none, &[], UNTIL);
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
        a,
        a_second,
        a_retired,
        b,
        any,
        none,
        operation_of_a,
        operation_of_retired,
        operation_of_b,
        _owner,
        _tmp,
    }
}

async fn cell(
    family: &Family,
    signer: &Ed25519SigningKey,
    service: &str,
    operation_id: &str,
) -> (String, String) {
    let body = request_body(service, json!({ "operation_id": operation_id }), None);
    let (cell, detail) = call(&family.api, Some(signer), None, &body).await;
    println!("{service} {}: {cell}: {detail}", fingerprint(signer));
    (cell, detail)
}

/// Whether the gate let the call through to its handler: not refused, and
/// not answered as a record that does not exist.
fn reached(cell: &str) -> bool {
    !cell.starts_with("refuse:") && cell != "stopped:not_found"
}

async fn check_the_family() {
    let family = plant();
    for service in SERVICES {
        assert_eq!(
            cell(&family, &family.none, service, &family.operation_of_a)
                .await
                .0,
            "refuse:missing_required_capability",
            "{service}: a caller with no capability is refused by the gate",
        );
    }

    for service in SERVICES {
        for signer in [&family.a, &family.a_second] {
            assert!(
                reached(
                    &cell(&family, signer, service, &family.operation_of_a)
                        .await
                        .0
                ),
                "{service}: each of A's active keys reaches the operation A's key started",
            );
            assert_eq!(
                cell(&family, signer, service, &family.operation_of_b)
                    .await
                    .0,
                "stopped:not_found",
                "{service}: B's operation answers A as one that does not exist",
            );
        }
        // The gate admits A's second key and a scope-any holder as it admits
        // A's first key, and the handler answers all three alike: it looks
        // the operation's retained material up by the operation's owner,
        // never by the caller's key.
        let first = cell(&family, &family.a, service, &family.operation_of_a)
            .await
            .0;
        for signer in [&family.a_second, &family.any] {
            assert_eq!(
                cell(&family, signer, service, &family.operation_of_a)
                    .await
                    .0,
                first,
                "{service}: every caller the gate admits gets the owner's answer",
            );
        }
        assert_eq!(
            cell(&family, &family.b, service, &family.operation_of_a)
                .await
                .0,
            "stopped:not_found",
            "{service}: A's operation answers B as one that does not exist",
        );
        assert_eq!(
            cell(&family, &family.a, service, &family.operation_of_retired)
                .await
                .0,
            "stopped:not_found",
            "{service}: scope own does not reach what A's retired key started",
        );
        for operation in [
            &family.operation_of_a,
            &family.operation_of_retired,
            &family.operation_of_b,
        ] {
            assert!(
                reached(&cell(&family, &family.any, service, operation).await.0),
                "{service}: a scope-any holder reaches every operation",
            );
        }
        assert!(
            !reached(
                &cell(&family, &family.a_retired, service, &family.operation_of_a)
                    .await
                    .0
            ),
            "{service}: the retired key reaches nothing",
        );
        for named in ["not-a-digest".to_owned(), "0".repeat(64)] {
            assert_eq!(
                cell(&family, &family.a, service, &named).await.0,
                "stopped:not_found",
                "{service}: {named} names no operation",
            );
        }
    }
}

#[test]
fn runtime_snapshot_services_answer_by_capability_scope_and_the_starting_identity() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_the_family())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}
