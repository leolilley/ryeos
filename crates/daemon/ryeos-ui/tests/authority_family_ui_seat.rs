//! The UI seat's data services, judged by capability through the real
//! `/execute` route: two identities each hold the services' capabilities at
//! scope own, a third holds them at scope any, and a fourth holds a grant
//! with no capability.
//!
//! - A caller with no capability is refused by the service gate with its
//!   typed refusal before any handler runs, for every UI service.
//! - A scope-own holder reads and lists its own threads and gets not found
//!   for the other identity's.
//! - A scope-any holder reaches both identities' threads.

use std::collections::BTreeSet;

use lillux::crypto::SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_node_runtime::identity::GrantScope;
use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, placeholder_params, plant_thread, request_body, send};
use shapes::{Planted, fingerprint, key, local_grant, planted_node, repo, scoped_grant};

const THREAD_OF_A: &str = "T-00000000-0000-4000-8000-0000000000b1";
const THREAD_OF_B: &str = "T-00000000-0000-4000-8000-0000000000b2";

/// Services named by one thread field, with that field.
const BY_THREAD: [(&str, &str); 3] = [
    ("ui/ryeos-ui/thread/inspect", "thread_id"),
    ("ui/ryeos-ui/timeline/thread", "chain_root_id"),
    ("ui/ryeos-ui/timeline/raw", "chain_root_id"),
];

/// Services over the caller's own records.
const OF_CALLER: [&str; 4] = [
    "ui/ryeos-ui/work/list",
    "ui/ryeos-ui/node/activity",
    "ui/ryeos-ui/projects/list",
    "ui/ryeos-ui/recent/list",
];

/// Stack for the test's threads: a debug build's handler futures overflow
/// the default two megabytes.
const STACK_BYTES: usize = 64 << 20;

fn cap(service: &str) -> String {
    format!("ryeos.execute.service.{service}")
}

fn every_cap() -> Vec<String> {
    BY_THREAD
        .iter()
        .map(|(service, _)| *service)
        .chain(OF_CALLER)
        .map(cap)
        .collect()
}

/// Every UI service item: its id and its schema.
fn ui_services() -> Vec<(String, Value)> {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "yaml") {
                out.push(path);
            }
        }
    }
    let root = repo().join("bundles/ryeos-ui/.ryeos/services");
    let mut files = Vec::new();
    walk(&root.join("ui"), &mut files);
    let mut services: Vec<(String, Value)> = files
        .into_iter()
        .map(|file| {
            let id = file
                .strip_prefix(&root)
                .unwrap()
                .with_extension("")
                .to_string_lossy()
                .into_owned();
            let body: Value = serde_yaml::from_str(&std::fs::read_to_string(&file).unwrap())
                .unwrap_or_else(|error| panic!("{}: {error}", file.display()));
            (id, body.get("schema").cloned().unwrap_or(Value::Null))
        })
        .collect();
    services.sort();
    services
}

struct Family {
    api: ApiState,
    own_a: SigningKey,
    own_b: SigningKey,
    any: SigningKey,
    none: SigningKey,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn plant() -> Family {
    let caps = every_cap();
    let cap_refs: Vec<&str> = caps.iter().map(String::as_str).collect();
    let Planted {
        _tmp,
        _owner,
        state,
        ..
    } = planted_node(&cap_refs);
    let (own_a, own_b, any, none) = (key(0xb1), key(0xb2), key(0xb3), key(0xb4));
    scoped_grant(&state, &own_a, &caps, GrantScope::Own);
    scoped_grant(&state, &own_b, &caps, GrantScope::Own);
    scoped_grant(&state, &any, &caps, GrantScope::Any);
    local_grant(
        &state,
        &none,
        &[],
        ryeos_node_runtime::identity::GrantExpiry::None,
    );
    plant_thread(&state, THREAD_OF_A, &fingerprint(&own_a));
    plant_thread(&state, THREAD_OF_B, &fingerprint(&own_b));
    Family {
        api: api_state(state),
        own_a,
        own_b,
        any,
        none,
        _owner,
        _tmp,
    }
}

async fn cell(family: &Family, signer: &SigningKey, service: &str, params: Value) -> String {
    let body = request_body(service, params, None);
    let (cell, detail) = call(&family.api, Some(signer), None, &body).await;
    if cell != "admit" {
        println!("{service} {}: {cell}: {detail}", fingerprint(signer));
    }
    cell
}

/// Every `chain_root_id` anywhere in a listing's answer.
fn chain_roots(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(fields) => {
            for (name, field) in fields {
                match (name.as_str(), field) {
                    ("chain_root_id", Value::String(id)) => {
                        out.insert(id.clone());
                    }
                    _ => chain_roots(field, out),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| chain_roots(item, out)),
        _ => {}
    }
}

async fn listed(family: &Family, signer: &SigningKey) -> BTreeSet<String> {
    let body = request_body("ui/ryeos-ui/work/list", json!({}), None);
    let (status, answer) = send(&family.api, Some(signer), None, &body)
        .await
        .expect("the work list answers");
    assert!(status.is_success(), "work/list: {status}: {answer}");
    let mut roots = BTreeSet::new();
    chain_roots(&answer, &mut roots);
    roots.retain(|root| root == THREAD_OF_A || root == THREAD_OF_B);
    roots
}

async fn check_the_family() {
    let family = plant();

    let services = ui_services();
    assert!(services.len() > 40, "the UI services are found");
    for (service, schema) in &services {
        assert_eq!(
            cell(&family, &family.none, service, placeholder_params(schema)).await,
            "refuse:missing_required_capability",
            "{service}: a caller with no capability is refused by the gate",
        );
    }
    let thread_params = |field: &str, thread: &str| {
        Value::Object(serde_json::Map::from_iter([(
            field.to_owned(),
            json!(thread),
        )]))
    };

    for (service, field) in BY_THREAD {
        assert_eq!(
            cell(
                &family,
                &family.none,
                service,
                thread_params(field, THREAD_OF_A)
            )
            .await,
            "refuse:missing_required_capability",
            "{service}: a caller with no capability is refused by the gate",
        );
        assert_eq!(
            cell(
                &family,
                &family.own_a,
                service,
                thread_params(field, THREAD_OF_A)
            )
            .await,
            "admit",
            "{service}: a scope-own holder reads its own thread",
        );
        assert_eq!(
            cell(
                &family,
                &family.own_a,
                service,
                thread_params(field, THREAD_OF_B)
            )
            .await,
            "stopped:not_found",
            "{service}: a scope-own holder gets not found for another identity's thread",
        );
        assert_eq!(
            cell(
                &family,
                &family.own_b,
                service,
                thread_params(field, THREAD_OF_B)
            )
            .await,
            "admit",
            "{service}: the second identity reads its own thread",
        );
        for thread in [THREAD_OF_A, THREAD_OF_B] {
            assert_eq!(
                cell(&family, &family.any, service, thread_params(field, thread)).await,
                "admit",
                "{service}: a scope-any holder reads {thread}",
            );
        }
    }

    for service in OF_CALLER {
        assert_eq!(
            cell(&family, &family.none, service, json!({})).await,
            "refuse:missing_required_capability",
            "{service}: a caller with no capability is refused by the gate",
        );
        for signer in [&family.own_a, &family.any] {
            assert_eq!(
                cell(&family, signer, service, json!({})).await,
                "admit",
                "{service}: a holder lists its records",
            );
        }
    }

    let only = |thread: &str| BTreeSet::from([thread.to_owned()]);
    assert_eq!(listed(&family, &family.own_a).await, only(THREAD_OF_A));
    assert_eq!(listed(&family, &family.own_b).await, only(THREAD_OF_B));
    assert_eq!(
        listed(&family, &family.any).await,
        BTreeSet::from([THREAD_OF_A.to_owned(), THREAD_OF_B.to_owned()]),
    );
}

#[test]
fn seat_services_answer_by_capability_and_scope() {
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
