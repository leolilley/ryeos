//! The node's tier-to-model mapping through a real daemon: a holder of the
//! read capability reads it, a holder of the change capability changes it with
//! a file signed by their own key, and a change shows on the next read.
//!
//! - a change names the hash it was read at; another hash is refused and
//!   writes nothing;
//! - a tier the bundle declares and a body omits stays the bundle's, and a tier
//!   only the node copy declared is removed by omitting it;
//! - a key not trusted for node config, a file signed by another key, a file
//!   over the declared bound, and a caller without the capability are each
//!   refused typed;
//! - the change's audit thread carries one record naming the caller, the hash
//!   before and after, and the signer.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_workflow_bundles, write_authorized_key_with_capabilities,
};
use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::grant_body::GrantCapability;
use serde_json::{Value, json};

const ROUTING: &str = "models/routing";
const SET_ROUTING: &str = "models/set-routing";

fn untrusted_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x61_u8; 32])
}

fn read_only_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x62_u8; 32])
}

fn no_routing_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x63_u8; 32])
}

fn cap(service: &str) -> GrantCapability {
    GrantCapability::any(format!("ryeos.execute.service.{service}"))
}

async fn start_node() -> (DaemonHarness, FastFixture) {
    let untrusted = untrusted_key();
    let read_only = read_only_key();
    let no_routing = no_routing_key();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            write_authorized_key_with_capabilities(
                state_path,
                &untrusted,
                &fixture.node,
                &[cap(ROUTING), cap(SET_ROUTING)],
            )?;
            write_authorized_key_with_capabilities(
                state_path,
                &read_only,
                &fixture.node,
                &[cap(ROUTING)],
            )?;
            write_authorized_key_with_capabilities(
                state_path,
                &no_routing,
                &fixture.node,
                &[cap("models/options")],
            )
        };
    DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon with the workflow bundles")
}

async fn call_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    service: &str,
    parameters: Value,
) -> (reqwest::StatusCode, Value) {
    let path = "/execute";
    let body = json!({
        "item_ref": format!("service:{service}"),
        "ref_bindings": {},
        "parameters": parameters,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait
        ),
    });
    let bytes = serde_json::to_vec(&body).expect("encode request");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{path}", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in common::build_signed_headers_for_bytes(key, node_key, "POST", path, &bytes)
    {
        request = request.header(name, value);
    }
    let response = tokio::time::timeout(Duration::from_secs(60), request.send())
        .await
        .expect("request timed out")
        .expect("request failed to send");
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

async fn full(h: &DaemonHarness, service: &str, parameters: Value) -> (reqwest::StatusCode, Value) {
    h.post_execute(&format!("service:{service}"), ".", parameters)
        .await
        .unwrap_or_else(|error| panic!("{service}: {error:#}"))
}

async fn read(h: &DaemonHarness) -> Value {
    let (status, body) = full(h, ROUTING, json!({})).await;
    assert!(status.is_success(), "routing read: {status} {body:#}");
    body["result"].clone()
}

fn tier<'a>(read: &'a Value, name: &str) -> Option<&'a Value> {
    read["tiers"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["tier"] == name))
}

/// A routing file whose tiers are `entries` (tier, provider, model, window),
/// signed by `key`.
fn signed(key: &Ed25519SigningKey, entries: &[(&str, &str, &str, u64)]) -> String {
    let mut body = String::from("category: ryeos-runtime\ntiers:\n");
    for (tier, provider, model, window) in entries {
        body.push_str(&format!(
            "  {tier}:\n    provider: {provider}\n    model: {model}\n    context_window: {window}\n"
        ));
    }
    lillux::signature::sign_content(&body, key, "#", None)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_change_is_read_back_refused_when_stale_and_recorded() {
    let (h, fixture) = start_node().await;
    let first = read(&h).await;
    let general = tier(&first, "general").expect("the shipped mapping has a general tier");
    assert_eq!(general["source"], "bundle", "{first:#}");
    let provider = general["provider"].as_str().expect("provider").to_owned();
    let window = general["context_window"].as_u64().expect("window");
    let hash = first["content_hash"].as_str().expect("hash").to_owned();

    // The caller signs and sends; the change shows on the next read.
    let one = signed(
        &fixture.user,
        &[("general", &provider, "changed-model", window)],
    );
    let (status, answered) =
        full(&h, SET_ROUTING, json!({"body": one, "expected_hash": hash})).await;
    assert!(
        status.is_success(),
        "change: {status} {answered:#}\n{}",
        h.stderr_tail(40)
    );
    let second = read(&h).await;
    assert_eq!(
        tier(&second, "general").expect("general")["model"],
        "changed-model",
        "{second:#}"
    );
    assert_eq!(tier(&second, "general").expect("general")["source"], "node");
    assert_ne!(second["content_hash"], first["content_hash"], "{second:#}");

    // The next options read shows the changed tier.
    let (status, options) = full(
        &h,
        "models/options",
        json!({"item_ref": "directive:ryeos/models/general"}),
    )
    .await;
    assert!(status.is_success(), "options: {status} {options:#}");
    assert!(
        options.to_string().contains("changed-model"),
        "options read lacks the change: {options:#}"
    );

    // The audit thread records the caller, the hashes and the signer.
    let audit = answered["thread"]["thread_id"]
        .as_str()
        .expect("audit thread");
    let (status, thread) = full(&h, "threads/get", json!({"thread_id": audit})).await;
    assert!(status.is_success(), "audit read: {status} {thread:#}");
    let record = thread["result"]["facets"]["routing_change"]
        .as_str()
        .unwrap_or_else(|| panic!("no routing_change facet: {thread:#}"));
    let record: Value = serde_json::from_str(record).expect("the record is json");
    assert_eq!(record["before"], first["content_hash"], "{record:#}");
    assert_eq!(record["after"], second["content_hash"], "{record:#}");
    assert!(
        record["caller"].as_str().is_some_and(|c| !c.is_empty()),
        "{record:#}"
    );
    assert_eq!(record["caller"], record["signer"], "{record:#}");

    // A holder of the read capability alone reads the latest change; a key
    // without it is refused at the gate.
    let (status, seen) = call_as(&h, &read_only_key(), ROUTING, json!({})).await;
    assert!(status.is_success(), "holder read: {status} {seen:#}");
    let last = &seen["result"]["last_change"];
    assert_eq!(last["thread_id"], audit, "{seen:#}");
    assert_eq!(last["before"], record["before"], "{seen:#}");
    assert_eq!(last["after"], record["after"], "{seen:#}");
    assert_eq!(last["caller"], record["caller"], "{seen:#}");
    assert_eq!(last["signer"], record["signer"], "{seen:#}");
    let (status, refused) = call_as(&h, &no_routing_key(), ROUTING, json!({})).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{refused:#}");
    assert_eq!(
        refused["error_code"], "missing_required_capability",
        "{refused:#}"
    );

    // A change made against the old hash is refused and writes nothing.
    let stale = signed(
        &fixture.user,
        &[("general", &provider, "stale-model", window)],
    );
    let (status, refused) = full(
        &h,
        SET_ROUTING,
        json!({"body": stale, "expected_hash": hash}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{refused:#}");
    assert_eq!(refused["code"], "model_routing_changed", "{refused:#}");
    assert_eq!(read(&h).await["content_hash"], second["content_hash"]);

    // A tier added by the node copy is removed by omitting it; a bundle tier
    // omitted from a body stays the bundle's.
    let hash = read(&h).await["content_hash"].as_str().unwrap().to_owned();
    let with_extra = signed(
        &fixture.user,
        &[
            ("general", &provider, "changed-model", window),
            ("extra", &provider, "extra-model", window),
        ],
    );
    let (status, answered) = full(
        &h,
        SET_ROUTING,
        json!({"body": with_extra, "expected_hash": hash}),
    )
    .await;
    assert!(status.is_success(), "add a tier: {status} {answered:#}");
    let added = read(&h).await;
    assert!(tier(&added, "extra").is_some(), "{added:#}");
    let hash = added["content_hash"].as_str().unwrap().to_owned();
    let without = signed(
        &fixture.user,
        &[("general", &provider, "changed-model", window)],
    );
    let (status, answered) = full(
        &h,
        SET_ROUTING,
        json!({"body": without, "expected_hash": hash}),
    )
    .await;
    assert!(status.is_success(), "remove a tier: {status} {answered:#}");
    let removed = read(&h).await;
    assert!(tier(&removed, "extra").is_none(), "{removed:#}");
    for row in first["tiers"].as_array().expect("tiers") {
        if row["tier"] != "general" {
            assert!(
                tier(&removed, row["tier"].as_str().unwrap()).is_some(),
                "a bundle tier the body omitted went away: {removed:#}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_by_the_wrong_signer_or_caller_or_size_is_refused_typed() {
    let (h, fixture) = start_node().await;
    let current = read(&h).await;
    let general = tier(&current, "general").expect("general");
    let provider = general["provider"].as_str().expect("provider").to_owned();
    let window = general["context_window"].as_u64().expect("window");
    let hash = current["content_hash"].as_str().expect("hash").to_owned();

    // A holder of both capabilities whose key the node does not trust for its
    // own config, signing their own file.
    let untrusted = untrusted_key();
    let own = signed(&untrusted, &[("general", &provider, "mine", window)]);
    let (status, refused) = call_as(
        &h,
        &untrusted,
        SET_ROUTING,
        json!({"body": own, "expected_hash": hash}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{refused:#}");
    assert_eq!(
        refused["code"], "model_routing_signer_untrusted",
        "{refused:#}"
    );

    // A file signed by another key than the one that sends it.
    let other = signed(&fixture.user, &[("general", &provider, "theirs", window)]);
    let (status, refused) = call_as(
        &h,
        &untrusted,
        SET_ROUTING,
        json!({"body": other, "expected_hash": hash}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{refused:#}");
    assert_eq!(
        refused["code"], "model_routing_signer_not_caller",
        "{refused:#}"
    );

    // A caller without the change capability is refused naming it, at the gate.
    let (status, refused) = call_as(
        &h,
        &read_only_key(),
        SET_ROUTING,
        json!({"body": "x", "expected_hash": hash}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{refused:#}");
    assert_eq!(
        refused["error_code"], "missing_required_capability",
        "{refused:#}"
    );
    assert_eq!(
        refused["required_capability"],
        format!("ryeos.execute.service.{SET_ROUTING}"),
        "{refused:#}"
    );
    // The same caller reads the mapping.
    let (status, read_back) = call_as(&h, &read_only_key(), ROUTING, json!({})).await;
    assert!(status.is_success(), "holder read: {status} {read_back:#}");

    // A file over the declared bound.
    let big = format!("{}\n{}", "# pad", "x".repeat(70_000));
    let (status, refused) =
        full(&h, SET_ROUTING, json!({"body": big, "expected_hash": hash})).await;
    assert_eq!(
        status,
        reqwest::StatusCode::PAYLOAD_TOO_LARGE,
        "{refused:#}"
    );
    assert_eq!(refused["code"], "model_routing_too_large", "{refused:#}");
    assert_eq!(read(&h).await["content_hash"], current["content_hash"]);
}
