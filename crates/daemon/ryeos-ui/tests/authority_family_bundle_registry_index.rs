//! The registry index read refuses before it fetches anything and answers a
//! registry that does not answer with its own typed code, judged through the
//! real `/execute` route. The pinned registry is a loopback listener that
//! counts every connection made to it.
//!
//! - A caller with no capability is refused by the service gate, and the
//!   registry is never contacted.
//! - A holder of the read without the pull's internal-address capability who
//!   sets `allow_internal: true` is refused naming that capability, and the
//!   registry is never contacted.
//! - A holder of both whose registry accepts the connection and answers
//!   nothing gets `registry_not_reached` naming the registry, never an empty
//!   list, and the registry saw the connection.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, request_body};
use shapes::{Planted, plant_grants, planted_node};

const SERVICE: &str = "bundle/registry-index";
const READ_CAP: &str = "ryeos.execute.service.bundle/registry-index";
const PULL_INTERNAL_CAP: &str = "ryeos.execute.service.bundle/pull.internal";
const REGISTRY: &str = "main";

/// Stack for the test's threads: a debug build's handler futures overflow
/// the default two megabytes.
const STACK_BYTES: usize = 64 << 20;

/// A loopback origin that accepts and closes every connection, counting them.
fn counting_origin() -> (String, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback origin");
    let addr = listener.local_addr().expect("the origin's address");
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            seen.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (format!("http://{addr}"), count)
}

fn read_params(allow_internal: bool) -> Value {
    let mut params = json!({ "registry": REGISTRY });
    if allow_internal {
        params["allow_internal"] = json!(true);
    }
    params
}

async fn check_the_read() {
    let Planted {
        _tmp,
        _owner,
        state,
        keys,
        ..
    } = planted_node();
    let (origin, contacted) = counting_origin();
    ryeos_api::registry_pin::write_registry_pin(
        &state.config.app_root,
        state.identity.signing_key(),
        REGISTRY,
        &origin,
        &"a".repeat(64),
    )
    .expect("pin the registry");
    plant_grants(
        &state,
        &keys,
        &[READ_CAP.to_owned(), PULL_INTERNAL_CAP.to_owned()],
        false,
    );
    let api = api_state(state);

    // No capability: the gate refuses, and nothing is fetched.
    let body = request_body(SERVICE, read_params(false), None);
    let (cell, detail) = call(&api, Some(&keys.none), None, &body).await;
    assert_eq!(cell, "refuse:missing_required_capability", "{detail}");
    assert_eq!(
        contacted.load(Ordering::SeqCst),
        0,
        "a gate refusal fetched"
    );

    // A registry that accepts the connection and answers nothing is the
    // typed not-reached answer, naming the registry.
    let body = request_body(SERVICE, read_params(true), None);
    let (cell, detail) = call(&api, Some(&keys.exact), None, &body).await;
    assert_eq!(cell, "stopped:registry_not_reached", "{detail}");
    assert!(detail.contains(REGISTRY), "{detail}");
    assert!(
        contacted.load(Ordering::SeqCst) > 0,
        "an admitted read never reached the registry: {cell}: {detail}"
    );
}

/// The same read by a holder without the internal-address capability: the
/// gate refuses naming it, and the registry is never contacted.
async fn check_the_internal_capability() {
    let Planted {
        _tmp,
        _owner,
        state,
        keys,
        ..
    } = planted_node();
    let (origin, contacted) = counting_origin();
    ryeos_api::registry_pin::write_registry_pin(
        &state.config.app_root,
        state.identity.signing_key(),
        REGISTRY,
        &origin,
        &"a".repeat(64),
    )
    .expect("pin the registry");
    plant_grants(&state, &keys, &[READ_CAP.to_owned()], false);
    let api = api_state(state);

    let body = request_body(SERVICE, read_params(true), None);
    let (cell, detail) = call(&api, Some(&keys.exact), None, &body).await;
    assert_eq!(cell, "refuse:service_cap_denied", "{detail}");
    assert!(detail.contains(PULL_INTERNAL_CAP), "{detail}");
    assert_eq!(
        contacted.load(Ordering::SeqCst),
        0,
        "an internal-address refusal fetched"
    );
}

fn on_big_stack<F: std::future::Future<Output = ()>>(make: impl FnOnce() -> F + Send + 'static) {
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(make())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}

#[test]
fn a_refused_read_never_contacts_the_registry_and_an_unanswering_one_is_not_reached() {
    ryeos_engine::skip_without_live_bundles!();
    on_big_stack(check_the_read);
}

#[test]
fn the_internal_address_capability_is_asked_for_exactly_as_the_pull_asks() {
    ryeos_engine::skip_without_live_bundles!();
    on_big_stack(check_the_internal_capability);
}
