//! The bundle pull service refuses before it fetches anything, judged through
//! the real `/execute` route. The link points at a loopback listener that
//! counts every connection made to it, so a refusal that came after a fetch
//! shows as a count above zero.
//!
//! - A caller with no pull capability is refused by the service gate, and
//!   the origin is never contacted.
//! - A holder of pull without the internal-address capability who sets
//!   `allow_internal: true` is refused naming that capability, and the origin
//!   is never contacted.
//! - A forwarded pull by a remote principal holding pull is refused
//!   `pull_forwarded_refused`, and the origin is never contacted.
//! - The same holder's own pull does contact the origin, so the counter sees a
//!   fetch when one happens.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, request_body};
use shapes::{ORIGIN_SITE, Planted, plant_grants, planted_node};

const SERVICE: &str = "bundle/pull";
const PULL_CAP: &str = "ryeos.execute.service.bundle/pull";
const PULL_INTERNAL_CAP: &str = "ryeos.execute.service.bundle/pull.internal";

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

fn link_params(origin: &str, allow_internal: bool) -> Value {
    let mut params = json!({
        "source": format!("{origin}/published/{}", "0".repeat(32)),
        "node": format!("fp:{}", "a".repeat(64)),
        "expect": "b".repeat(64),
    });
    if allow_internal {
        params["allow_internal"] = json!(true);
    }
    params
}

async fn check_the_pull() {
    let Planted {
        _tmp,
        _owner,
        state,
        keys,
        ..
    } = planted_node();
    plant_grants(&state, &keys, &[PULL_CAP.to_owned()], false);
    let api = api_state(state);
    let (origin, contacted) = counting_origin();

    // No capability: the gate refuses, and nothing is fetched.
    let body = request_body(SERVICE, link_params(&origin, false), None);
    let (cell, detail) = call(&api, Some(&keys.none), None, &body).await;
    assert_eq!(cell, "refuse:missing_required_capability", "{detail}");
    assert_eq!(
        contacted.load(Ordering::SeqCst),
        0,
        "a gate refusal fetched"
    );

    // Pull without the internal-address capability, asking for it: the gate
    // refuses naming it, and nothing is fetched.
    let body = request_body(SERVICE, link_params(&origin, true), None);
    let (cell, detail) = call(&api, Some(&keys.exact), None, &body).await;
    assert_eq!(cell, "refuse:service_cap_denied", "{detail}");
    assert!(detail.contains(PULL_INTERNAL_CAP), "{detail}");
    assert_eq!(
        contacted.load(Ordering::SeqCst),
        0,
        "an internal-address refusal fetched"
    );

    // A forwarded pull: the handler's first line refuses it, and nothing is
    // fetched.
    let body = request_body(SERVICE, link_params(&origin, false), Some(ORIGIN_SITE));
    let (cell, detail) = call(
        &api,
        Some(&keys.remote_principal),
        Some(&keys.forwarder),
        &body,
    )
    .await;
    assert_eq!(cell, "refuse:pull_forwarded_refused", "{detail}");
    assert_eq!(
        contacted.load(Ordering::SeqCst),
        0,
        "a forwarded refusal fetched"
    );

    // The holder's own pull reaches the origin: the counter sees a fetch.
    let body = request_body(SERVICE, link_params(&origin, false), None);
    let (cell, detail) = call(&api, Some(&keys.exact), None, &body).await;
    assert!(cell.starts_with("stopped:"), "{cell}: {detail}");
    assert!(
        contacted.load(Ordering::SeqCst) > 0,
        "an admitted pull never reached the origin: {cell}: {detail}"
    );
}

#[test]
fn a_refused_pull_never_contacts_the_origin() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_the_pull())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}
