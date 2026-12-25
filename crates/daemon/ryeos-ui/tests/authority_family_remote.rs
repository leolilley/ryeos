//! The remote, sync and federation services, judged by capability through
//! the real `/execute` route. Every service of the family but
//! federation/heads/list declares `owner: none`, so the gate admits it only
//! at scope any; the services that
//! have the node's key sign also ask for the node-signature capability.
//!
//! - A caller with no capability is refused by the service gate.
//! - A caller holding the family at scope own only is refused: a service
//!   with no owner reaches every owner, which scope own does not.
//! - A caller holding the family at scope any is past the gate of every
//!   service, and refused `node_signature_not_granted` by each service that
//!   has the node's key sign.
//! - The same caller holding the node-signature capability as well is past
//!   that check too.
//!
//! No call is refused for the kind of key the caller holds: every caller here
//! is an ordinary local key, and the node's operator is none of them.

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_node_runtime::identity::{GrantExpiry, GrantScope};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, placeholder_params, request_body};
use shapes::{Planted, fingerprint, key, local_grant, planted_node, repo, scoped_grant_until};

/// Service-name prefixes of the family.
const FAMILY: [&str; 4] = [
    "remote/",
    "sync/",
    "federation/",
    "remote-worker-workflows/",
];

/// The services whose calls the node's key signs.
const NODE_SIGNED: [&str; 5] = [
    "remote/descriptor",
    "remote/doctor",
    "remote/import-admitted-root-advanced",
    "remote/project-status",
    "remote/sync-project-ai",
];

/// The capability that lets a caller have the node's key sign.
const NODE_SIGNATURE: &str = "ryeos.sign.node.outbound";

/// Stack for the test's threads: a debug build's handler futures overflow
/// the default two megabytes.
const STACK_BYTES: usize = 64 << 20;

/// An expiring grant: the dispatch lane honours a grant without an end only
/// for the operator.
const UNTIL: GrantExpiry = GrantExpiry::At(4_102_444_800);

struct Service {
    id: String,
    /// Whether the item declares `owner: none`. Only federation/heads/list
    /// declares one (a chain's owner, node-wide when no chain is named), so
    /// its scope-own answers are the answer table's row for it.
    owner_none: bool,
    caps: Vec<String>,
    schema: Value,
}

/// The family's services that declare the owner of the record they name.
const OWNER_DECLARED: &[&str] = &[
    "federation/heads/list",
    "remote-worker-workflows/query",
    "remote-worker-workflows/resume",
    "sync/jobs/list",
];

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "yaml") {
            out.push(path);
        }
    }
}

/// Every shipped service of the family, sorted by id. Each must declare
/// `owner: none` and name its capabilities.
fn family() -> Vec<Service> {
    let mut found = Vec::new();
    for bundle in std::fs::read_dir(repo().join("bundles")).unwrap().flatten() {
        let root = bundle.path().join(".ryeos/services");
        let mut files = Vec::new();
        collect(&root, &mut files);
        for file in files {
            let id = file
                .strip_prefix(&root)
                .unwrap()
                .with_extension("")
                .to_string_lossy()
                .into_owned();
            if !FAMILY.iter().any(|prefix| id.starts_with(prefix)) {
                continue;
            }
            let body: Value = serde_yaml::from_str(&std::fs::read_to_string(&file).unwrap())
                .unwrap_or_else(|error| panic!("{}: {error}", file.display()));
            let caps: Vec<String> = body
                .get("required_caps")
                .and_then(Value::as_array)
                .unwrap_or_else(|| panic!("{id}: names its capabilities"))
                .iter()
                .map(|cap| cap.as_str().expect("a capability string").to_owned())
                .collect();
            if caps.is_empty() {
                // A capability-free read (the federation capability list)
                // answers every caller and is no part of this check.
                continue;
            }
            found.push(Service {
                owner_none: body.pointer("/owner/none").and_then(Value::as_bool) == Some(true),
                id,
                caps,
                schema: body.get("schema").cloned().unwrap_or(Value::Null),
            });
        }
    }
    found.sort_by(|a, b| a.id.cmp(&b.id));
    found
}

struct Keys {
    api: ApiState,
    none: Ed25519SigningKey,
    own: Ed25519SigningKey,
    any: Ed25519SigningKey,
    signer: Ed25519SigningKey,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn plant(services: &[Service]) -> Keys {
    let Planted {
        _tmp,
        _owner,
        state,
        ..
    } = planted_node();
    // The gate asks for each service's own execute capability, and the
    // handler for the item's `required_caps`.
    let mut caps: Vec<String> = services
        .iter()
        .flat_map(|service| {
            std::iter::once(format!("ryeos.execute.service.{}", service.id))
                .chain(service.caps.iter().cloned())
        })
        .collect();
    caps.sort();
    caps.dedup();
    let (none, own, any, signer) = (key(0xe1), key(0xe2), key(0xe3), key(0xe4));
    local_grant(&state, &none, &[], UNTIL);
    scoped_grant_until(&state, &own, &caps, GrantScope::Own, UNTIL);
    scoped_grant_until(&state, &any, &caps, GrantScope::Any, UNTIL);
    let mut with_signature = caps.clone();
    with_signature.push(NODE_SIGNATURE.to_owned());
    scoped_grant_until(&state, &signer, &with_signature, GrantScope::Any, UNTIL);
    Keys {
        api: api_state(state),
        none,
        own,
        any,
        signer,
        _owner,
        _tmp,
    }
}

async fn cell(keys: &Keys, signer: &Ed25519SigningKey, service: &Service) -> String {
    let body = request_body(&service.id, placeholder_params(&service.schema), None);
    let (cell, detail) = call(&keys.api, Some(signer), None, &body).await;
    println!("{} {}: {cell}: {detail}", service.id, fingerprint(signer));
    cell
}

/// Whether a cell is a refusal naming the operator or another kind of
/// caller, which no service of the family may answer.
fn names_a_kind_of_caller(cell: &str) -> bool {
    cell.contains("operator") || cell.contains("not_transitive")
}

async fn check_the_family() {
    let services = family();
    assert!(
        services.len() >= 20,
        "the family is read from the shipped items ({} found)",
        services.len()
    );
    for id in NODE_SIGNED {
        assert!(
            services.iter().any(|service| service.id == id),
            "{id} is a service of the family"
        );
    }
    let keys = plant(&services);
    for service in &services {
        let id = service.id.as_str();
        assert_eq!(
            cell(&keys, &keys.none, service).await,
            "refuse:missing_required_capability",
            "{id}: a caller with no capability is refused by the gate"
        );
        if service.owner_none {
            let own = cell(&keys, &keys.own, service).await;
            assert!(
                own.starts_with("refuse:"),
                "{id}: scope own does not reach a service with no owner: {own}"
            );
        } else {
            assert!(
                OWNER_DECLARED.contains(&id),
                "{id}: declares no owner, or is listed as one that does"
            );
        }
        let any = cell(&keys, &keys.any, service).await;
        let signer = cell(&keys, &keys.signer, service).await;
        for (label, answer) in [("scope any", &any), ("the signer", &signer)] {
            assert_ne!(
                answer, "refuse:missing_required_capability",
                "{id}: {label} is past the gate"
            );
            assert!(
                !names_a_kind_of_caller(answer),
                "{id}: {label} is refused for no kind of caller: {answer}"
            );
        }
        assert_ne!(
            signer, "refuse:node_signature_not_granted",
            "{id}: a holder of the node-signature capability is past that check"
        );
        if NODE_SIGNED.contains(&id) {
            assert_eq!(
                any, "refuse:node_signature_not_granted",
                "{id}: having the node's key sign needs the node-signature capability"
            );
        } else {
            assert_ne!(
                any, "refuse:node_signature_not_granted",
                "{id}: only a service the node's key signs for asks for the capability"
            );
        }
    }
}

#[test]
fn remote_services_answer_by_capability_at_scope_any() {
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
