//! The core product services judged by capability through the real `/execute`
//! route. Identity A has two active keys and a retired one and a thread
//! produced by its first key; identity B has one key and a thread. One key
//! holds the services at scope any and one holds a grant with no capability.
//!
//! - A caller with no capability is refused by the service gate.
//! - The read of a published product names the producing key. Both of A's
//!   active keys read the product A's first key produced; B's key naming A's
//!   key is answered as a product that does not exist.
//! - The key A retired produces products only a scope-any holder reaches,
//!   and the retired key itself reaches nothing.
//! - A malformed producing key names no record: a scope-own holder gets the
//!   answer for one that does not exist, a scope-any holder the typed
//!   refusal.
//! - A capture names its producer thread: both of A's active keys reach A's
//!   thread, B's key gets the answer for a thread that does not exist, and a
//!   scope-any holder reaches both.

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_engine::trust::PrincipalEventKind;
use ryeos_node_runtime::identity::{GrantExpiry, GrantScope};
use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, plant_thread, request_body};
use shapes::{Planted, fingerprint, key, local_grant, planted_node, scoped_grant_until};

const THREAD_OF_A: &str = "T-00000000-0000-4000-8000-0000000000e1";
const THREAD_OF_B: &str = "T-00000000-0000-4000-8000-0000000000e2";
const READ: &str = "external-content/product";
const CAPTURE: &str = "external-content/capture-product";

/// Stack for the test's threads: a debug build's handler futures overflow
/// the default two megabytes.
const STACK_BYTES: usize = 64 << 20;

/// An expiring grant: the dispatch lane honours a grant without an end only
/// for the operator.
const UNTIL: GrantExpiry = GrantExpiry::At(4_102_444_800);

fn caps() -> Vec<String> {
    [READ, CAPTURE]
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
    plant_thread(&state, THREAD_OF_A, &fingerprint(&a));
    plant_thread(&state, THREAD_OF_B, &fingerprint(&b));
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
        _owner,
        _tmp,
    }
}

fn read_params(producing_key: &str) -> Value {
    json!({
        "producing_key": producing_key,
        "chain_root_id": THREAD_OF_A,
        "thread_id": THREAD_OF_A,
        "recipe_binding": "product_recipe",
        "product_name": "runtime",
    })
}

fn capture_params(thread: &str) -> Value {
    json!({
        "chain_root_id": thread,
        "thread_id": thread,
        "recipe_binding": "product_recipe",
        "product_name": "runtime",
    })
}

async fn cell(
    family: &Family,
    signer: &Ed25519SigningKey,
    service: &str,
    params: Value,
) -> (String, String) {
    let body = request_body(service, params, None);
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
    let of_a = format!("fp:{}", fingerprint(&family.a));
    let of_retired = format!("fp:{}", fingerprint(&family.a_retired));

    for params in [read_params(&of_a), capture_params(THREAD_OF_A)] {
        let service = if params.get("producing_key").is_some() {
            READ
        } else {
            CAPTURE
        };
        assert_eq!(
            cell(&family, &family.none, service, params).await.0,
            "refuse:missing_required_capability",
            "{service}: a caller with no capability is refused by the gate",
        );
    }

    // The read names the producing key; the thread is not consulted.
    for signer in [&family.a, &family.a_second] {
        let (answer, detail) = cell(&family, signer, READ, read_params(&of_a)).await;
        assert_eq!(
            answer, "admit",
            "each of A's keys reads A's product: {detail}"
        );
        assert!(
            detail.contains("\"result\":null"),
            "no witness is published: {detail}"
        );
    }
    assert_eq!(
        cell(&family, &family.b, READ, read_params(&of_a)).await.0,
        "stopped:not_found",
        "B naming A's key is answered as a product that does not exist",
    );
    assert!(
        reached(&cell(&family, &family.any, READ, read_params(&of_a)).await.0),
        "a scope-any holder reads A's product",
    );

    // A key A retired acts for no identity: only scope any reaches what it produced.
    assert_eq!(
        cell(&family, &family.a, READ, read_params(&of_retired))
            .await
            .0,
        "stopped:not_found",
        "A's own active key at scope own cannot read what its retired key produced",
    );
    assert!(
        reached(
            &cell(&family, &family.any, READ, read_params(&of_retired))
                .await
                .0
        ),
        "a scope-any holder reads what the retired key produced",
    );
    assert!(
        !reached(
            &cell(&family, &family.a_retired, READ, read_params(&of_a))
                .await
                .0
        ),
        "the retired key reaches nothing",
    );

    // A malformed producing key names no record.
    let malformed = read_params("fp:not-a-key");
    assert_eq!(
        cell(&family, &family.a, READ, malformed.clone()).await.0,
        "stopped:not_found",
    );
    let (answer, detail) = cell(&family, &family.any, READ, malformed).await;
    assert_ne!(answer, "admit", "{detail}");
    assert!(detail.contains("product_producing_key_invalid"), "{detail}");

    // A capture is judged at the owner of the thread it names.
    for signer in [&family.a, &family.a_second] {
        assert!(
            reached(
                &cell(&family, signer, CAPTURE, capture_params(THREAD_OF_A))
                    .await
                    .0
            ),
            "each of A's keys reaches A's thread",
        );
        assert_eq!(
            cell(&family, signer, CAPTURE, capture_params(THREAD_OF_B))
                .await
                .0,
            "stopped:not_found",
            "B's thread answers A as one that does not exist",
        );
    }
    for thread in [THREAD_OF_A, THREAD_OF_B] {
        assert!(
            reached(
                &cell(&family, &family.any, CAPTURE, capture_params(thread))
                    .await
                    .0
            ),
            "a scope-any holder reaches {thread}",
        );
    }
    assert_eq!(
        cell(&family, &family.b, CAPTURE, capture_params(THREAD_OF_A))
            .await
            .0,
        "stopped:not_found",
    );
}

#[test]
fn product_services_answer_by_capability_scope_and_the_producing_identity() {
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
