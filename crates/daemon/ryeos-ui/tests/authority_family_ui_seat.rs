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
//! - A service over the caller's own records (`of: caller`) answers a key
//!   whose grant names only another identity as though it had none, in
//!   every family (ui/ryeos-ui, ui/seat, ui/projects).
//! - A project-reading service is judged by the owner of the project its
//!   request names: a scope-own holder reads its own registered project and
//!   gets not found for the other identity's, a scope-any holder reads both.

use std::collections::BTreeSet;

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_node_runtime::identity::GrantScope;
use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, placeholder_params, plant_thread, request_body, send};
use shapes::{Planted, fingerprint, key, local_grant, planted_node, repo, scoped_grant_until};

const THREAD_OF_A: &str = "T-00000000-0000-4000-8000-0000000000b1";
const THREAD_OF_B: &str = "T-00000000-0000-4000-8000-0000000000b2";

/// Services named by one thread field, with that field.
const BY_THREAD: [(&str, &str); 3] = [
    ("ui/ryeos-ui/thread/inspect", "thread_id"),
    ("ui/ryeos-ui/timeline/thread", "chain_root_id"),
    ("ui/ryeos-ui/timeline/raw", "chain_root_id"),
];

/// Services that read the registered project their request names.
const BY_PROJECT: [&str; 2] = ["ui/ryeos-ui/files/list", "ui/ryeos-ui/files/tree"];

/// Services over the caller's own records.
const OF_CALLER: [&str; 5] = [
    "ui/ryeos-ui/config/get",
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
        .chain(BY_PROJECT)
        .map(cap)
        .collect()
}

/// Every UI service item whose owner field is `of: caller` and that a grant
/// admits: it names the capabilities it requires.
fn of_caller_services() -> Vec<(String, Value)> {
    ui_services_with(|body| of_caller(body) && requires_capabilities(body))
}

/// Every `of: caller` UI service item that names no capability: the browser
/// session it is called in, not a grant, is what admits it.
fn of_caller_session_services() -> Vec<(String, Value)> {
    ui_services_with(|body| of_caller(body) && !requires_capabilities(body))
}

fn of_caller(body: &Value) -> bool {
    body.pointer("/owner/of").and_then(Value::as_str) == Some("caller")
}

fn requires_capabilities(body: &Value) -> bool {
    body.get("required_caps")
        .and_then(Value::as_array)
        .is_some_and(|caps| !caps.is_empty())
}

/// Every UI service item: its id and its schema.
fn ui_services() -> Vec<(String, Value)> {
    ui_services_with(|_| true)
}

/// The UI service items `keep` accepts: id and schema.
fn ui_services_with(keep: impl Fn(&Value) -> bool) -> Vec<(String, Value)> {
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
            (id, body)
        })
        .filter(|(_, body)| keep(body))
        .map(|(id, body)| (id, body.get("schema").cloned().unwrap_or(Value::Null)))
        .collect();
    services.sort_by(|left, right| left.0.cmp(&right.0));
    services
}

struct Family {
    api: ApiState,
    own_a: Ed25519SigningKey,
    own_b: Ed25519SigningKey,
    any: Ed25519SigningKey,
    named_a: Ed25519SigningKey,
    none: Ed25519SigningKey,
    project_of_a: tempfile::TempDir,
    project_of_b: tempfile::TempDir,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn plant() -> Family {
    let caps = every_cap();
    let Planted {
        _tmp,
        _owner,
        state,
        ..
    } = planted_node();
    let (own_a, own_b, any, named_a, none) =
        (key(0xb1), key(0xb2), key(0xb3), key(0xb5), key(0xb4));
    // Expiring grants: the dispatch lane honours a grant without an end
    // only for the operator.
    let until = ryeos_node_runtime::identity::GrantExpiry::At(4_102_444_800);
    scoped_grant_until(&state, &own_a, &caps, GrantScope::Own, until);
    scoped_grant_until(&state, &own_b, &caps, GrantScope::Own, until);
    scoped_grant_until(&state, &any, &caps, GrantScope::Any, until);
    let identity_a = state
        .engine
        .trust_store
        .owner_for(&fingerprint(&own_a))
        .expect("A's identity")
        .principal;
    let own_records: Vec<String> = of_caller_services().iter().map(|(id, _)| cap(id)).collect();
    scoped_grant_until(
        &state,
        &named_a,
        &own_records,
        GrantScope::NamedOwners(vec![identity_a]),
        until,
    );
    local_grant(
        &state,
        &none,
        &[],
        // An expiring grant: a grant without an end is refused before the
        // gate on a lane that honours one only for the operator.
        ryeos_node_runtime::identity::GrantExpiry::At(4_102_444_800),
    );
    plant_thread(&state, THREAD_OF_A, &fingerprint(&own_a));
    plant_thread(&state, THREAD_OF_B, &fingerprint(&own_b));
    let project_of_a = register_project(&state, &own_a, "family-a");
    let project_of_b = register_project(&state, &own_b, "family-b");
    Family {
        api: api_state(state),
        own_a,
        own_b,
        any,
        named_a,
        none,
        project_of_a,
        project_of_b,
        _owner,
        _tmp,
    }
}

/// A checkout registered on the node for the identity `key` acts for, as
/// `node.project.register` registers one.
fn register_project(
    state: &ryeos_app::state::AppState,
    key: &Ed25519SigningKey,
    name: &str,
) -> tempfile::TempDir {
    let checkout = tempfile::tempdir().expect("a checkout");
    let canonical = checkout.path().canonicalize().expect("canonical checkout");
    std::fs::create_dir_all(canonical.join(".ryeos")).expect("the checkout's .ryeos");
    std::fs::write(
        canonical.join(ryeos_state::project_identity::PROJECT_DECLARATION_PATH),
        format!("name: {name}\n"),
    )
    .expect("declare the project name");
    let owner = state
        .engine
        .trust_store
        .owner_for(&fingerprint(key))
        .expect("the key's identity")
        .principal;
    let identity =
        ryeos_state::project_identity::ProjectIdentity::new(owner, name.parse().expect("a name"));
    ryeos_node::project_registry::register(&ryeos_node::project_registry::RegistrationChange {
        app_root: &state.config.app_root,
        node: &state.identity,
        request_digest: &"0".repeat(64),
        path: &canonical,
        identity: &identity,
    })
    .expect("register the checkout");
    checkout
}

async fn cell(family: &Family, signer: &Ed25519SigningKey, service: &str, params: Value) -> String {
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

async fn listed(family: &Family, signer: &Ed25519SigningKey) -> BTreeSet<String> {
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
    // The raw timeline reads a range; its handler validates the range
    // before it judges the thread, so every call names one.
    let thread_params = |service: &str, field: &str, thread: &str| {
        let mut params = serde_json::Map::from_iter([(field.to_owned(), json!(thread))]);
        if service == "ui/ryeos-ui/timeline/raw" {
            params.insert("from_chain_seq".to_owned(), json!(1));
            params.insert("to_chain_seq".to_owned(), json!(1));
        }
        Value::Object(params)
    };

    for (service, field) in BY_THREAD {
        assert_eq!(
            cell(
                &family,
                &family.none,
                service,
                thread_params(service, field, THREAD_OF_A)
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
                thread_params(service, field, THREAD_OF_A)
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
                thread_params(service, field, THREAD_OF_B)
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
                thread_params(service, field, THREAD_OF_B)
            )
            .await,
            "admit",
            "{service}: the second identity reads its own thread",
        );
        for thread in [THREAD_OF_A, THREAD_OF_B] {
            assert_eq!(
                cell(
                    &family,
                    &family.any,
                    service,
                    thread_params(service, field, thread)
                )
                .await,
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

    let project_params = |project: &tempfile::TempDir| {
        json!({
            "root": "project",
            "project_path": project.path().to_str().unwrap(),
        })
    };
    for service in BY_PROJECT {
        assert_eq!(
            cell(
                &family,
                &family.none,
                service,
                project_params(&family.project_of_a)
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
                project_params(&family.project_of_a)
            )
            .await,
            "admit",
            "{service}: a scope-own holder reads its own project",
        );
        assert_eq!(
            cell(
                &family,
                &family.own_a,
                service,
                project_params(&family.project_of_b)
            )
            .await,
            "stopped:not_found",
            "{service}: a scope-own holder gets not found for another identity's project",
        );
        for project in [&family.project_of_a, &family.project_of_b] {
            assert_eq!(
                cell(&family, &family.any, service, project_params(project)).await,
                "admit",
                "{service}: a scope-any holder reads every registered project",
            );
        }
        let unregistered = tempfile::tempdir().expect("a folder");
        assert_eq!(
            cell(&family, &family.any, service, project_params(&unregistered)).await,
            "stopped:not_found",
            "{service}: a folder no registration lists is not found to any scope",
        );
        // A link to a registered checkout is not its canonical path: the gate
        // and the handler judge only the path itself, so no link can point
        // the handler at a checkout other than the one the gate judged.
        let links = tempfile::tempdir().expect("a folder");
        let link = links.path().join("project-a");
        std::os::unix::fs::symlink(family.project_of_a.path(), &link).unwrap();
        assert_eq!(
            cell(
                &family,
                &family.any,
                service,
                json!({"root": "project", "project_path": link.to_str().unwrap()}),
            )
            .await,
            "stopped:project_path_not_canonical",
            "{service}: a link to a registered checkout is refused, typed",
        );
    }

    // A key whose grant names only A reaches none of its own identity's
    // records, in every family.
    let own_records = of_caller_services();
    for family_prefix in ["ui/ryeos-ui/", "ui/projects/"] {
        assert!(
            own_records
                .iter()
                .any(|(id, _)| id.starts_with(family_prefix)),
            "{family_prefix} has services over the caller's own records",
        );
    }
    for (service, schema) in &own_records {
        assert_eq!(
            cell(
                &family,
                &family.named_a,
                service,
                placeholder_params(schema)
            )
            .await,
            "stopped:not_found",
            "{service}: a grant naming only another identity reaches none of the caller's records",
        );
    }
    // The capability-free ones are the seat services a browser session
    // admits; a key's call without one is never admitted.
    let session_records = of_caller_session_services();
    assert!(!session_records.is_empty());
    for (service, schema) in &session_records {
        assert!(
            service.starts_with("ui/seat/"),
            "{service}: names no capability and is not a seat service",
        );
        for key in [&family.named_a, &family.own_a, &family.any] {
            assert_ne!(
                cell(&family, key, service, placeholder_params(schema)).await,
                "admit",
                "{service}: a key with no browser session is not admitted, whatever its scope",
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
