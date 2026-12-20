//! The core project and revision services, judged by capability through the
//! real `/execute` route. Identity A registers two checkouts and identity B
//! one. A has two active keys and a retired one; B's key holds the services
//! at scope own, and also at A's identity narrowed to one of A's checkouts,
//! as A passing that one checkout on would; a further key holds them at
//! scope any, and one holds a grant with no capability.
//!
//! - A caller with no capability is refused by the service gate.
//! - Both of A's active keys reach A's checkouts.
//! - B's key reaches its own checkout and the one A's checkout it was given,
//!   and not A's other checkout.
//! - The retired key reaches nothing.
//! - A scope-any holder reaches every checkout.

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_engine::trust::PrincipalEventKind;
use ryeos_node_runtime::identity::{GrantExpiry, GrantScope};
use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, request_body};
use shapes::{Planted, fingerprint, key, local_grant, planted_node, scoped_grant_until};

/// Services that read the checkout their `project_path` names.
const BY_PROJECT: [&str; 2] = ["project/status", "project/snapshot-status"];

/// Stack for the test's threads: a debug build's handler futures overflow
/// the default two megabytes.
const STACK_BYTES: usize = 64 << 20;

/// An expiring grant: the dispatch lane honours a grant without an end only
/// for the operator.
const UNTIL: GrantExpiry = GrantExpiry::At(4_102_444_800);

fn cap(service: &str) -> String {
    format!("ryeos.execute.service.{service}")
}

fn every_cap() -> Vec<String> {
    BY_PROJECT.into_iter().map(cap).collect()
}

/// [`every_cap`] and live project reads, which a resumed live run's
/// readmission judges.
fn with_live_reads(caps: &[String]) -> Vec<String> {
    caps.iter()
        .cloned()
        .chain([ryeos_app::execution_policy::LIVE_PROJECT_READ_CAPABILITY.to_owned()])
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
    kept_of_a: String,
    shared_of_a: String,
    of_b: String,
    _checkouts: Vec<tempfile::TempDir>,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn plant() -> Family {
    let caps = every_cap();
    let Planted {
        _tmp,
        _owner,
        mut state,
        ..
    } = planted_node();
    let (a, a_second, a_retired, b, any, none) = (
        key(0xd1),
        key(0xd2),
        key(0xd3),
        key(0xd4),
        key(0xd5),
        key(0xd6),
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
    let identity_a = state
        .engine
        .trust_store
        .owner_for(&fingerprint(&a))
        .expect("A's identity")
        .principal;

    let mut checkouts = Vec::new();
    let mut register = |key: &Ed25519SigningKey, name: &str| {
        let (checkout, path) = register_project(&state, key, name);
        checkouts.push(checkout);
        path
    };
    let kept_of_a = register(&a, "family-kept");
    let shared_of_a = register(&a_second, "family-shared");
    let of_b = register(&b, "family-b");

    for signer in [&a, &a_second, &a_retired] {
        scoped_grant_until(
            &state,
            signer,
            &with_live_reads(&caps),
            GrantScope::Own,
            UNTIL,
        );
    }
    scoped_grant_until(
        &state,
        &any,
        &with_live_reads(&caps),
        GrantScope::Any,
        UNTIL,
    );
    local_grant(&state, &none, &[], UNTIL);
    shared_grant(&state, &b, &caps, &identity_a, &shared_of_a);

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
        kept_of_a,
        shared_of_a,
        of_b,
        _checkouts: checkouts,
        _owner,
        _tmp,
    }
}

/// A checkout registered on the node for the identity `key` acts for, as
/// `node.project.register` registers one, with its canonical path.
fn register_project(
    state: &ryeos_app::state::AppState,
    key: &Ed25519SigningKey,
    name: &str,
) -> (tempfile::TempDir, String) {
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
    let path = canonical.to_str().expect("a UTF-8 path").to_owned();
    (checkout, path)
}

/// B's grant: each capability at scope own, and again at A's identity
/// narrowed to the one checkout A shared.
fn shared_grant(
    state: &ryeos_app::state::AppState,
    key: &Ed25519SigningKey,
    caps: &[String],
    identity_a: &ryeos_node_runtime::grant_body::PrincipalId,
    shared: &str,
) {
    let entry = |name: &String, scope: GrantScope, resources: Option<Vec<String>>| {
        ryeos_node_runtime::identity::GrantCapability {
            name: name.clone(),
            scope,
            resources,
            pass_on: false,
            conditions: Vec::new(),
        }
    };
    let content = ryeos_node_runtime::identity::GrantContent {
        identity: state
            .engine
            .trust_store
            .owner_for(&fingerprint(key))
            .expect("B's identity")
            .principal,
        label: "family-test".to_owned(),
        roles: Vec::new(),
        capabilities: caps
            .iter()
            .flat_map(|name| {
                [
                    entry(name, GrantScope::Own, None),
                    entry(
                        name,
                        GrantScope::NamedOwners(vec![identity_a.clone()]),
                        Some(vec![shared.to_owned()]),
                    ),
                ]
            })
            .collect(),
        conditions: Vec::new(),
    };
    shapes::write_grant(state, key, &content, UNTIL);
}

fn params_of(service: &str, project: &str) -> Value {
    match service {
        "project/snapshot-status" => json!({"project_path": project, "time_budget_ms": 0}),
        _ => json!({ "project_path": project }),
    }
}

async fn cell(family: &Family, signer: &Ed25519SigningKey, service: &str, project: &str) -> String {
    let body = request_body(service, params_of(service, project), None);
    let (cell, detail) = call(&family.api, Some(signer), None, &body).await;
    if cell != "admit" {
        println!(
            "{service} {project} {}: {cell}: {detail}",
            fingerprint(signer)
        );
    }
    cell
}

/// Whether the gate let the call through to its handler: not refused, and
/// not answered as a checkout that does not exist.
fn reached(cell: &str) -> bool {
    !cell.starts_with("refuse:") && cell != "stopped:not_found"
}

async fn check_the_family() {
    let family = plant();
    let every = [&family.kept_of_a, &family.shared_of_a, &family.of_b];
    for service in BY_PROJECT {
        for project in every {
            assert_eq!(
                cell(&family, &family.none, service, project).await,
                "refuse:missing_required_capability",
                "{service}: a caller with no capability is refused by the gate",
            );
            assert!(
                reached(&cell(&family, &family.any, service, project).await),
                "{service}: a scope-any holder reaches {project}",
            );
            assert!(
                !reached(&cell(&family, &family.a_retired, service, project).await),
                "{service}: the retired key reaches nothing",
            );
        }
        for signer in [&family.a, &family.a_second] {
            for project in [&family.kept_of_a, &family.shared_of_a] {
                assert!(
                    reached(&cell(&family, signer, service, project).await),
                    "{service}: each of A's keys reaches A's checkout {project}",
                );
            }
            assert_eq!(
                cell(&family, signer, service, &family.of_b).await,
                "stopped:not_found",
                "{service}: B's checkout answers A as one that does not exist",
            );
        }
        for project in [&family.of_b, &family.shared_of_a] {
            assert!(
                reached(&cell(&family, &family.b, service, project).await),
                "{service}: B reaches its own checkout and the shared one {project}",
            );
        }
        assert!(
            !reached(&cell(&family, &family.b, service, &family.kept_of_a).await),
            "{service}: A's checkout it was not given is outside B's reach",
        );
    }
}

/// Readmit `root` for a resumed live run `key` requested.
fn readmitted(family: &Family, key: &Ed25519SigningKey, root: &std::path::Path) -> bool {
    let requested_by =
        ryeos_engine::contracts::EffectivePrincipal::Local(ryeos_engine::contracts::Principal {
            fingerprint: fingerprint(key),
            scopes: Vec::new(),
        });
    ryeos_executor::execution::runner::readmit_live_project(&family.api.app, &requested_by, root)
        .is_ok()
}

/// A resumed live run is readmitted by its key's stored grant: live project
/// reads at scope any name any directory the node allows; at scope own only
/// a checkout registered to the key's identity; no grant of them, nothing.
#[test]
fn a_resumed_live_run_is_readmitted_by_its_grant_scope() {
    ryeos_engine::skip_without_live_bundles!();
    on_a_large_stack(check_resume);
}

async fn check_resume() {
    let family = plant();
    let kept_of_a = std::path::PathBuf::from(&family.kept_of_a);
    let of_b = std::path::PathBuf::from(&family.of_b);
    let unregistered = tempfile::TempDir::new().unwrap();

    assert!(readmitted(&family, &family.any, unregistered.path()));
    assert!(readmitted(&family, &family.any, &kept_of_a));
    assert!(readmitted(&family, &family.a, &kept_of_a));
    assert!(readmitted(&family, &family.a_second, &kept_of_a));
    assert!(!readmitted(&family, &family.a, unregistered.path()));
    assert!(!readmitted(&family, &family.a, &of_b));
    assert!(!readmitted(&family, &family.a_retired, &kept_of_a));
    assert!(!readmitted(&family, &family.none, unregistered.path()));
    assert!(!readmitted(&family, &family.none, &kept_of_a));
}

#[test]
fn project_services_answer_by_capability_scope_and_sharing() {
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
