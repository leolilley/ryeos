//! The core thread, event and command services, judged by capability through the real
//! `/execute` route. Two identities each hold the services' capabilities at
//! scope own and have a thread each; a third key holds them at scope any, a
//! fourth at scope named owners of the first identity (and not of its own),
//! and a fifth holds a grant with no capability.
//!
//! - A caller with no capability is refused by the service gate with its
//!   typed refusal before any handler runs, for every thread service.
//! - A scope-own holder reads its own thread and gets, for the other
//!   identity's thread, exactly the answer a thread that does not exist gets.
//! - A scope-any holder reads both identities' threads.
//! - A named-owners holder reads the named identity's thread and chain, gets
//!   the other identity's as a thread that does not exist, and lists the
//!   named identity's threads only.
//! - A scope-own holder lists its own threads only; a scope-any holder lists
//!   both.
//! - The thread event stream route opens for the owner, for scope any and
//!   for a named-owners holder of the owner; it answers another identity as
//!   a thread that does not exist, and refuses a caller with no capability.
//! - The node-wide failure reason is read at scope any only.
//! - A scope-own holder cannot cancel, tag or command the other identity's
//!   thread; a scope-any holder is admitted to cancel it.

use std::collections::BTreeSet;

use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_api::route_error::RouteDispatchError;
use ryeos_api::routes::invocation::{
    CompiledRouteInvocation, RouteInvocationContext, RouteInvocationResult,
};
use ryeos_api::routes::invokers::ryeos_signed_invocation::CompiledRyeosSignedVerifier;
use ryeos_api::routes::invokers::subscription_stream_invocation::CompiledSubscriptionStreamInvocation;
use ryeos_node_runtime::identity::{GrantExpiry, GrantScope};
use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, plant_thread, request_body, send};
use shapes::{
    ORIGIN_SITE, Planted, fingerprint, key, local_grant, planted_node, scoped_grant_until,
};

const THREAD_OF_A: &str = "T-00000000-0000-4000-8000-0000000000c1";
const THREAD_OF_B: &str = "T-00000000-0000-4000-8000-0000000000c2";
const THREAD_FAILED: &str = "T-00000000-0000-4000-8000-0000000000c3";
const NO_THREAD: &str = "T-00000000-0000-4000-8000-0000000000cf";

/// Reads named by one thread field, with that field. Each is judged at the
/// owner of the thread the field names.
const BY_THREAD: [(&str, &str); 13] = [
    ("events/chain_replay", "chain_root_id"),
    ("events/replay", "thread_id"),
    ("threads/attestation", "thread_id"),
    ("threads/chain", "thread_id"),
    ("threads/children", "thread_id"),
    ("threads/get", "thread_id"),
    ("threads/graph-state", "thread_id"),
    ("threads/receipts", "thread_id"),
    ("threads/result", "thread_id"),
    ("threads/run_chains", "thread_id"),
    ("threads/tail", "thread_id"),
    ("threads/timeline", "chain_root_id"),
    ("trace/inspect", "thread_id"),
];

/// Every service of the family: the reads above, the listings, the
/// node-wide read and the acts.
const ALSO: [&str; 10] = [
    "commands/get",
    "commands/list",
    "commands/submit",
    "commands/wait",
    "threads/list",
    "threads/tree",
    "threads/diagnostics",
    "threads/cancel",
    "threads/set_facet",
    "threads/input",
];

/// Stack for the test's threads: a debug build's handler futures overflow
/// the default two megabytes.
const STACK_BYTES: usize = 64 << 20;

/// An expiring grant: the dispatch lane honours a grant without an end only
/// for the operator.
const UNTIL: GrantExpiry = GrantExpiry::At(4_102_444_800);

/// The answer a read the gate admitted gets on a planted thread. The planted
/// node registers no stream route, so the tail descriptor stops there once
/// the gate has admitted the call; every other read answers.
fn admitted(service: &str) -> &'static str {
    if service == "threads/tail" {
        "stopped:service_failed"
    } else if service == "threads/graph-state" {
        // The planted thread is admitted and then holds no recorded graph state.
        "stopped:graph_state_not_recorded"
    } else {
        "admit"
    }
}

fn cap(service: &str) -> String {
    format!("ryeos.execute.service.{service}")
}

fn every_cap() -> Vec<String> {
    BY_THREAD
        .iter()
        .map(|(service, _)| *service)
        .chain(ALSO)
        .chain([OBJECTS_HAS])
        .map(cap)
        .collect()
}

/// The root-scoped object read the thread-result root is judged on.
const OBJECTS_HAS: &str = "objects/has";

/// An objects/has request under `thread`'s result, asking for one hash.
fn has_under(thread: &str) -> Value {
    json!({
        "root": {"kind": "thread_result", "thread_id": thread},
        "object_hashes": ["ab".repeat(32)],
        "blob_hashes": [],
    })
}

struct Family {
    api: ApiState,
    own_a: Ed25519SigningKey,
    own_b: Ed25519SigningKey,
    any: Ed25519SigningKey,
    named_a: Ed25519SigningKey,
    none: Ed25519SigningKey,
    forwarder: Ed25519SigningKey,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn plant() -> Family {
    let caps = every_cap();
    let Planted {
        _tmp,
        _owner,
        state,
        keys,
        ..
    } = planted_node();
    let (own_a, own_b, any, named_a, none) =
        (key(0xc1), key(0xc2), key(0xc3), key(0xc4), key(0xc5));
    scoped_grant_until(&state, &own_a, &caps, GrantScope::Own, UNTIL);
    scoped_grant_until(&state, &own_b, &caps, GrantScope::Own, UNTIL);
    scoped_grant_until(&state, &any, &caps, GrantScope::Any, UNTIL);
    let identity_a = state
        .engine
        .trust_store
        .owner_for(&fingerprint(&own_a))
        .expect("A's identity")
        .principal;
    scoped_grant_until(
        &state,
        &named_a,
        &caps,
        GrantScope::NamedOwners(vec![identity_a]),
        UNTIL,
    );
    local_grant(&state, &none, &[], UNTIL);
    plant_thread(&state, THREAD_OF_A, &fingerprint(&own_a));
    plant_thread(&state, THREAD_OF_B, &fingerprint(&own_b));
    Family {
        api: api_state(state),
        own_a,
        own_b,
        any,
        named_a,
        none,
        forwarder: keys.forwarder,
        _owner,
        _tmp,
    }
}

/// The cell of one call, with the answer printed when it is not admitted.
async fn cell(family: &Family, signer: &Ed25519SigningKey, service: &str, params: Value) -> String {
    let body = request_body(service, params, None);
    let (cell, detail) = call(&family.api, Some(signer), None, &body).await;
    if cell != "admit" {
        println!("{service} {}: {cell}: {detail}", fingerprint(signer));
    }
    cell
}

/// The status and body of one call, for comparing two answers whole.
async fn answer(
    family: &Family,
    signer: &Ed25519SigningKey,
    service: &str,
    params: Value,
) -> String {
    let body = request_body(service, params, None);
    let (status, body) = send(&family.api, Some(signer), None, &body)
        .await
        .expect("the call answers");
    format!("{status} {body}")
}

fn naming(field: &str, thread: &str) -> Value {
    json!({ field: thread })
}

/// Well-formed input for each service of [`ALSO`], naming `thread`.
fn params_of(service: &str, thread: &str) -> Value {
    match service {
        "threads/list" | "commands/list" => json!({}),
        "commands/get" | "commands/wait" => json!({"command_id": 1}),
        "commands/submit" => json!({"thread_id": thread, "command_type": "cancel"}),
        "threads/set_facet" => json!({"thread_id": thread, "key": "family", "value": "threads"}),
        "threads/input" => json!({
            "input": "family",
            "target": {"kind": "thread", "thread_id": thread},
        }),
        _ => naming("thread_id", thread),
    }
}

/// Every `thread_id` anywhere in a listing's answer, of the two planted
/// threads.
fn listed_threads(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(fields) => {
            for (name, field) in fields {
                match (name.as_str(), field) {
                    ("thread_id", Value::String(id)) if id == THREAD_OF_A || id == THREAD_OF_B => {
                        out.insert(id.clone());
                    }
                    _ => listed_threads(field, out),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| listed_threads(item, out)),
        _ => {}
    }
}

async fn listed(family: &Family, signer: &Ed25519SigningKey) -> BTreeSet<String> {
    let body = request_body("threads/list", json!({}), None);
    let (status, answer) = send(&family.api, Some(signer), None, &body)
        .await
        .expect("the thread list answers");
    assert!(status.is_success(), "threads/list: {status}: {answer}");
    let mut threads = BTreeSet::new();
    listed_threads(&answer, &mut threads);
    threads
}

/// The thread event stream route's answer to `signer` for `thread`:
/// `stream` when it opens, else its refusal. The key is admitted by the
/// node's signed-request verifier, as a request to the route is.
async fn tail(family: &Family, signer: &Ed25519SigningKey, thread: &str) -> String {
    let state = (*family.api.app).clone();
    let body = b"{}".to_vec();
    let mut headers = HeaderMap::new();
    for (name, value) in ryeos_api::test_support::signed_request_headers(
        signer,
        &state.identity.principal_id(),
        "POST",
        "/execute",
        &body,
    ) {
        headers.insert(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(&value).unwrap(),
        );
    }
    let context = |headers, body_raw, principal, input| RouteInvocationContext {
        route_id: "family-tail".into(),
        method: Method::POST,
        uri: Uri::from_static("/execute"),
        captures: Default::default(),
        headers,
        body_raw,
        input,
        principal,
        workspace_lifeline: None,
        launch_timings: None,
        state: state.clone(),
        publication: None,
        webhook_dedupe: std::sync::Arc::new(
            ryeos_api::routes::webhook_dedupe::WebhookDedupeStore::new(),
        ),
        arrival: Default::default(),
    };
    let Ok(RouteInvocationResult::Principal(principal)) = CompiledRyeosSignedVerifier
        .invoke(context(headers, body, None, Value::Null))
        .await
    else {
        panic!("the signed key is admitted");
    };
    let stream = CompiledSubscriptionStreamInvocation {
        keep_alive_secs: 15,
    }
    .invoke(context(
        HeaderMap::new(),
        Vec::new(),
        Some(principal),
        json!({ "thread_id": thread }),
    ))
    .await;
    match stream {
        Ok(RouteInvocationResult::Stream(_)) => "stream".to_owned(),
        Ok(_) => "not_a_stream".to_owned(),
        Err(RouteDispatchError::NotFound) => "not_found".to_owned(),
        Err(RouteDispatchError::Forbidden(_)) => "forbidden".to_owned(),
        Err(other) => format!("other:{other:?}"),
    }
}

async fn check_the_family() {
    let family = plant();

    // No capability: the gate refuses before any handler runs.
    for (service, field) in BY_THREAD {
        assert_eq!(
            cell(&family, &family.none, service, naming(field, THREAD_OF_A)).await,
            "refuse:missing_required_capability",
            "{service}: a caller with no capability is refused by the gate",
        );
    }
    for service in ALSO {
        assert_eq!(
            cell(
                &family,
                &family.none,
                service,
                params_of(service, THREAD_OF_A)
            )
            .await,
            "refuse:missing_required_capability",
            "{service}: a caller with no capability is refused by the gate",
        );
    }

    for (service, field) in BY_THREAD {
        assert_eq!(
            cell(&family, &family.own_a, service, naming(field, THREAD_OF_A)).await,
            admitted(service),
            "{service}: a scope-own holder reads its own thread",
        );
        assert_eq!(
            cell(&family, &family.own_b, service, naming(field, THREAD_OF_B)).await,
            admitted(service),
            "{service}: the second identity reads its own thread",
        );
        assert_eq!(
            cell(&family, &family.own_a, service, naming(field, THREAD_OF_B)).await,
            "stopped:not_found",
            "{service}: a scope-own holder gets not found for another identity's thread",
        );
        assert_eq!(
            answer(&family, &family.own_a, service, naming(field, THREAD_OF_B))
                .await
                .replace(THREAD_OF_B, NO_THREAD),
            answer(&family, &family.own_a, service, naming(field, NO_THREAD)).await,
            "{service}: another identity's thread answers as one that does not exist",
        );
        for thread in [THREAD_OF_A, THREAD_OF_B] {
            assert_eq!(
                cell(&family, &family.any, service, naming(field, thread)).await,
                admitted(service),
                "{service}: a scope-any holder reads {thread}",
            );
        }
        assert_eq!(
            cell(
                &family,
                &family.named_a,
                service,
                naming(field, THREAD_OF_A)
            )
            .await,
            admitted(service),
            "{service}: a named-owners holder reads the named identity's thread",
        );
        assert_eq!(
            cell(
                &family,
                &family.named_a,
                service,
                naming(field, THREAD_OF_B)
            )
            .await,
            "stopped:not_found",
            "{service}: a named-owners holder gets not found for an identity it does not name",
        );
    }

    let only = |thread: &str| BTreeSet::from([thread.to_owned()]);
    assert_eq!(listed(&family, &family.own_a).await, only(THREAD_OF_A));
    assert_eq!(listed(&family, &family.own_b).await, only(THREAD_OF_B));
    assert_eq!(listed(&family, &family.named_a).await, only(THREAD_OF_A));
    assert_eq!(
        listed(&family, &family.any).await,
        BTreeSet::from([THREAD_OF_A.to_owned(), THREAD_OF_B.to_owned()]),
    );

    // The thread event stream route judges the tail capability at the
    // thread's owner.
    assert_eq!(tail(&family, &family.own_a, THREAD_OF_A).await, "stream");
    assert_eq!(tail(&family, &family.own_a, THREAD_OF_B).await, "not_found");
    assert_eq!(tail(&family, &family.own_a, NO_THREAD).await, "not_found");
    assert_eq!(tail(&family, &family.any, THREAD_OF_B).await, "stream");
    assert_eq!(tail(&family, &family.named_a, THREAD_OF_A).await, "stream");
    assert_eq!(
        tail(&family, &family.named_a, THREAD_OF_B).await,
        "not_found"
    );
    assert_eq!(tail(&family, &family.none, THREAD_OF_A).await, "forbidden");

    // The failure reason is node-wide: the item declares no owner, so only a
    // scope-any holder reads it.
    let reason = naming("thread_id", THREAD_OF_A);
    assert!(
        cell(
            &family,
            &family.own_a,
            "threads/diagnostics",
            reason.clone()
        )
        .await
        .starts_with("refuse:"),
        "a scope-own holder is refused the node-wide failure reason",
    );
    assert_eq!(
        cell(&family, &family.any, "threads/diagnostics", reason).await,
        "admit",
        "a scope-any holder reads the failure reason",
    );

    // Acts: a scope-own holder cannot tag or cancel the other identity's
    // thread; a scope-any holder is admitted to.
    assert_eq!(
        cell(
            &family,
            &family.own_a,
            "threads/set_facet",
            params_of("threads/set_facet", THREAD_OF_B)
        )
        .await,
        "stopped:not_found",
        "a scope-own holder cannot tag another identity's thread",
    );
    assert_eq!(
        cell(
            &family,
            &family.own_a,
            "threads/cancel",
            naming("thread_id", THREAD_OF_B)
        )
        .await,
        "stopped:not_found",
        "a scope-own holder cannot cancel another identity's thread",
    );
    assert_eq!(
        cell(
            &family,
            &family.own_a,
            "commands/submit",
            params_of("commands/submit", THREAD_OF_B)
        )
        .await,
        "stopped:not_found",
        "a scope-own holder cannot command another identity's thread",
    );
    let cancelled = cell(
        &family,
        &family.any,
        "threads/cancel",
        naming("thread_id", THREAD_OF_B),
    )
    .await;
    assert!(
        cancelled != "stopped:not_found" && !cancelled.starts_with("refuse:"),
        "a scope-any holder is admitted to cancel another identity's thread: {cancelled}",
    );
}

#[test]
fn thread_services_answer_by_capability_and_scope() {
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

/// objects/has under a thread result is judged at the thread's owner: A's
/// own key and a scope-any key are answered, B's scope-own key gets
/// object_not_in_scope with a non-empty hash list, and that answer is the
/// one a thread that does not exist gets.
async fn check_objects_has() {
    let family = plant();
    assert_eq!(
        cell(&family, &family.own_a, OBJECTS_HAS, has_under(THREAD_OF_A)).await,
        "admit"
    );
    assert_eq!(
        cell(&family, &family.any, OBJECTS_HAS, has_under(THREAD_OF_A)).await,
        "admit"
    );
    assert_eq!(
        cell(
            &family,
            &family.named_a,
            OBJECTS_HAS,
            has_under(THREAD_OF_A)
        )
        .await,
        "admit"
    );
    let refused = cell(&family, &family.own_b, OBJECTS_HAS, has_under(THREAD_OF_A)).await;
    assert!(
        refused.ends_with(":object_not_in_scope"),
        "B's scope-own key under A's thread result: {refused}"
    );
    assert_eq!(
        refused,
        cell(&family, &family.own_b, OBJECTS_HAS, has_under(NO_THREAD)).await,
        "another identity's thread answers as one that does not exist"
    );
}

#[test]
fn objects_has_under_a_thread_result_is_judged_at_its_owner() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_objects_has())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}

/// `value` with the fields that vary per run (`*_at` strings) blanked.
fn blanked(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, inner)| {
                    let inner = if key.ends_with("_at") && inner.is_string() {
                        json!("<time>")
                    } else {
                        blanked(inner)
                    };
                    (key.clone(), inner)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(blanked).collect()),
        other => other.clone(),
    }
}

/// `threads/get` answers the thread's inspection only when asked for it with
/// `include: ["inspect"]`, to the callers the gate and the thread's owner
/// filter admit, and as a thread that does not exist to the rest.
async fn check_threads_get_inspect() {
    let family = plant();
    let get = |include: Value| {
        let mut params = naming("thread_id", THREAD_OF_A);
        if !include.is_null() {
            params["include"] = include;
        }
        params
    };

    // The plain answer is what it was: no `inspect`, and `include: []` is the
    // same answer byte for byte.
    let body = request_body("threads/get", get(Value::Null), None);
    let (status, plain) = send(&family.api, Some(&family.own_a), None, &body)
        .await
        .expect("answers");
    assert!(status.is_success(), "{status} {plain}");
    // The plain answer is exactly what `threads/get` answers on next for this
    // planted thread: `tests/fixtures/threads_get_plain.json` was captured from
    // next's own output, with the fields that vary per run (`*_at`) blanked.
    let fixture: Value = serde_json::from_str(include_str!("fixtures/threads_get_plain.json"))
        .expect("the fixture is JSON");
    assert_eq!(blanked(&plain["result"]), fixture, "the plain answer");
    let body = request_body("threads/get", get(json!([])), None);
    let (_, empty) = send(&family.api, Some(&family.own_a), None, &body)
        .await
        .expect("answers");
    assert_eq!(
        plain["result"], empty["result"],
        "include [] is the plain answer"
    );
    assert_eq!(
        blanked(&empty["result"]),
        fixture,
        "include [] against the fixture"
    );

    // The owner asks for the inspection and gets it: the thread checked
    // against its signed subject, the coverage rows, the launch facts row,
    // the execution rows and the thread's own `started_at`.
    let body = request_body("threads/get", get(json!(["inspect"])), None);
    let (status, inspected) = send(&family.api, Some(&family.own_a), None, &body)
        .await
        .expect("answers");
    assert!(status.is_success(), "{status} {inspected}");
    let inspect = &inspected["result"]["inspect"];
    assert_eq!(inspect["thread"]["thread_id"], THREAD_OF_A, "{inspected}");
    assert_eq!(
        inspect["thread"]["started_at"], plain["result"]["thread"]["started_at"],
        "started_at is the thread's own"
    );
    assert_eq!(inspect["launch_facts"].as_array().map(Vec::len), Some(1));
    assert!(
        inspect["outcome_coverage"]["state"].is_string(),
        "{inspect}"
    );
    assert!(inspect["evidence_coverage"].is_array(), "{inspect}");
    assert!(
        inspect["execution_meta"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["label"] == "runtime")),
        "{inspect}"
    );
    // The rest of the answer is the plain answer, unchanged.
    let mut without = inspected["result"].clone();
    without.as_object_mut().unwrap().remove("inspect");
    assert_eq!(without, plain["result"]);

    // A failed run of the owner: its own key, which is no operator, reads the
    // run's error text through the inspection (an interim entry carried over
    // from the UI's inspect item, so it reaches the principal).
    plant_thread(&family.api.app, THREAD_FAILED, &fingerprint(&family.own_a));
    family
        .api
        .app
        .state_store
        .finalize_thread(
            THREAD_FAILED,
            &ryeos_app::state_store::FinalizeThreadRecord {
                status: "failed".to_owned(),
                outcome_code: None,
                result_json: None,
                error_json: Some(
                    json!({"code": "planted_failure", "message": "planted failure text"}),
                ),
                artifacts: Vec::new(),
                final_cost: None,
                managed_envelope: None,
                result_project_snapshot_hash: None,
                result_workspace_output_capture_hash: None,
            },
        )
        .expect("finalize the planted failed run");
    let body = request_body(
        "threads/get",
        json!({"thread_id": THREAD_FAILED, "include": ["inspect"]}),
        None,
    );
    let (status, failed) = send(&family.api, Some(&family.own_a), None, &body)
        .await
        .expect("answers");
    assert!(status.is_success(), "{status} {failed}");
    assert!(
        failed["result"]["inspect"]["result"]["error"]
            .to_string()
            .contains("planted failure text"),
        "an owner who is not the operator reads the error of their own run: {failed}"
    );

    // A value `include` does not name, and an `event_limit` with no
    // inspection to bound, are refused.
    for params in [get(json!(["everything"])), {
        let mut params = get(Value::Null);
        params["event_limit"] = json!(5);
        params
    }] {
        let body = request_body("threads/get", params.clone(), None);
        let (status, refused) = send(&family.api, Some(&family.own_a), None, &body)
            .await
            .expect("answers");
        assert_eq!(status.as_u16(), 400, "{params}: {refused}");
    }

    // The other identity's scope-own key, asking for A's thread with the
    // inspection, gets the answer a thread that does not exist gets.
    let mut absent = get(json!(["inspect"]));
    absent["thread_id"] = json!(NO_THREAD);
    let owners = answer(
        &family,
        &family.own_b,
        "threads/get",
        get(json!(["inspect"])),
    )
    .await;
    let nobodys = answer(&family, &family.own_b, "threads/get", absent).await;
    assert_eq!(
        owners.replace(THREAD_OF_A, NO_THREAD),
        nobodys,
        "a thread another identity owns reads as one that does not exist"
    );
    assert!(!owners.contains("\"inspect\""), "{owners}");

    // A call that arrived from another site reads no inspection.
    let mut forwarded_body = serde_json::from_slice::<Value>(&request_body(
        "threads/get",
        get(json!(["inspect"])),
        Some(ORIGIN_SITE),
    ))
    .unwrap();
    forwarded_body["required_origin_site_id"] = json!(ORIGIN_SITE);
    let forwarded = serde_json::to_vec(&forwarded_body).unwrap();
    let sent = send(
        &family.api,
        Some(&family.any),
        Some(&family.forwarder),
        &forwarded,
    )
    .await
    .expect("answers");
    assert!(
        !(sent.0.is_success() && sent.1.to_string().contains("\"inspect\"")),
        "a forwarded call read an inspection: {} {}",
        sent.0,
        sent.1
    );
}

#[test]
fn threads_get_answers_the_inspection_only_when_asked_and_only_to_its_readers() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_threads_get_inspect())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}
