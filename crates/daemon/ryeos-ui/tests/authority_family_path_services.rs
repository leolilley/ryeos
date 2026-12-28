//! Every service that names a live project path is admitted by its handler
//! the same way, proved on a two-person node through the real `/execute`
//! route. Person B holds each service at scope own and has one registered
//! checkout; person A has another. For each service
//! `ryeos-api/tests/guards/service_path_fields_guard.rs` classifies as `Admitted`:
//!
//! - B naming B's own checkout is not given the path refusal;
//! - B naming A's checkout, a folder registered to nobody and a folder that
//!   does not exist is given one and the same refusal, so the answer tells
//!   B nothing about which of those three it named.
//!
//! The service list is read from the guard's classification, not copied, so a
//! service that is added to it and not to the table here fails this test.

use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::identity::{GrantExpiry, GrantScope};
use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, request_body, send};
use shapes::{Planted, key, planted_node, register_project, scoped_grant_until};

const STACK_BYTES: usize = 64 << 20;
const UNTIL: GrantExpiry = GrantExpiry::At(4_102_444_800);

/// The guard's classification, read as text.
const GUARD: &str = include_str!("../../ryeos-api/tests/guards/service_path_fields_guard.rs");

/// Parameters a service needs besides its path, named by service.
fn extras(service: &str) -> Value {
    match service {
        "project/snapshot-status" => json!({"time_budget_ms": 0}),
        "items/effective" => json!({"canonical_ref": "tool:probe/none"}),
        "revisions/list" => json!({"item_ref": "tool:probe/none"}),
        "revisions/get" => json!({"item_ref": "tool:probe/none", "seq": 1}),
        "project/apply-snapshot" => json!({
            "project_name": "path-b",
            "snapshot_hash": "a".repeat(64),
            "expected_deployed_hash": null,
        }),
        "scheduler/register" => json!({
            "schedule_id": "path-proof",
            "item_ref": "service:project/status",
            "ref_bindings": {},
            "schedule_type": "interval",
            "expression": "3600",
            "params": {},
            "timezone": "UTC",
            "misfire_policy": "skip",
            "overlap_policy": "skip",
            "lateness_grace_secs": 0,
            "enabled": false,
            "capabilities": [],
            "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
                ryeos_app::execution_policy::ExecutionResponse::Wait,
            ),
        }),
        _ => json!({}),
    }
}

/// Services whose own gate holds the capability at scope any only (the
/// service item declares no owner), so a person at scope own is refused one
/// answer for every path, their own checkout included, before the handler
/// reads the path. The handler's admission is proved for them by the guard's
/// `Admitted` entry and the unit tests of the admission, not here.
const GATED_AT_OWN: &[&str] = &[
    "bundle-release/bootstrap",
    "bundle-release/submit",
    "commands/dispatch",
    "items/revised",
    "remote/execute",
    "remote/push",
    "remote/run",
    "tool/env-check",
];

/// Services whose own answer to an existing checkout is the same `not found`
/// the refusal is, by design (a revision that does not exist and a checkout
/// that is not the caller's answer alike), so own and refused cannot be told
/// apart by this probe without planting a revision. `revisions/list`, in the
/// same handler file, shows the checkout admitted.
const OWN_ANSWER_IS_NOT_FOUND: &[&str] = &["revisions/get"];

/// Services this fixture node does not run, so every path is answered
/// `authority_unavailable` alike. The own-scope proof for the scheduler is
/// the daemon e2e `a_scope_own_key_registers_its_own_schedule_and_not_over_anothers`.
const NOT_RUN_BY_THE_FIXTURE: &[&str] = &["scheduler/register"];

/// Every `(service, field)` the guard classifies `Admitted`.
fn admitted_services() -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut rest = GUARD;
    while let Some(at) = rest.find("Class::Admitted,") {
        let before = &rest[..at];
        let strings: Vec<&str> = before
            .rsplit('\n')
            .take(6)
            .filter_map(|line| {
                let line = line.trim();
                line.strip_prefix('"')?.strip_suffix("\",")
            })
            .collect();
        // The two strings nearest above the class line are the field and the
        // service, in that order going up.
        if let [field, service, ..] = strings.as_slice() {
            found.push(((*service).to_owned(), (*field).to_owned()));
        }
        rest = &rest[at + "Class::Admitted,".len()..];
    }
    found
}

fn cap(service: &str) -> String {
    format!("ryeos.execute.service.{service}")
}

async fn answer(
    api: &ryeos_api::api_state::ApiState,
    signer: &Ed25519SigningKey,
    service: &str,
    field: &str,
    path: &str,
) -> (u16, String) {
    let mut params = extras(service);
    params[field] = json!(path);
    let body = request_body(service, params, None);
    let (status, value) = send(api, Some(signer), None, &body)
        .await
        .unwrap_or_else(|| panic!("{service}: no answer"));
    (status.as_u16(), value.to_string())
}

/// The answer with the path it was given taken out, so two answers about
/// two different paths compare by what they say.
fn without(path: &str, answer: &(u16, String)) -> (u16, String) {
    (answer.0, answer.1.replace(path, "<path>"))
}

async fn check() {
    let services = admitted_services();
    assert!(
        services.len() >= 16,
        "the guard's Admitted services were not read: {services:?}"
    );
    let Planted {
        _tmp,
        _owner,
        state,
        ..
    } = planted_node();
    let (a, b) = (key(0xe1), key(0xe2));
    let (_a_checkout, of_a) = register_project(&state, &a, "path-a");
    let (_b_checkout, of_b) = register_project(&state, &b, "path-b");
    let caps: Vec<String> = services
        .iter()
        .map(|(service, _)| cap(service))
        .chain([ryeos_app::execution_policy::LIVE_PROJECT_READ_CAPABILITY.to_owned()])
        .collect();
    scoped_grant_until(&state, &a, &caps, GrantScope::Own, UNTIL);
    scoped_grant_until(&state, &b, &caps, GrantScope::Own, UNTIL);
    let api = api_state(state);
    let unregistered = tempfile::tempdir().unwrap();
    let unregistered = unregistered.path().canonicalize().unwrap();
    let missing = unregistered.join("no-such-folder");
    let unregistered = unregistered.to_string_lossy().into_owned();
    let missing = missing.to_string_lossy().into_owned();

    let mut failures = Vec::new();
    for (service, field) in &services {
        // `items/list` names a project by identity, never by path: each
        // path is replaced by the identity the same checkout carries.
        let identity_of = |name: &str, owner: &Ed25519SigningKey| -> String {
            ryeos_state::project_identity::ProjectIdentity::new(
                api.app
                    .engine
                    .trust_store
                    .owner_for(&shapes::fingerprint(owner))
                    .expect("the key's identity")
                    .principal,
                name.parse().unwrap(),
            )
            .to_string()
        };
        let by_identity = service == "items/list";
        let (of_b, of_a, unregistered, missing) = if by_identity {
            (
                identity_of("path-b", &b),
                identity_of("path-a", &a),
                identity_of("never-registered", &b),
                identity_of("no-such-project", &b),
            )
        } else {
            (
                of_b.clone(),
                of_a.clone(),
                unregistered.clone(),
                missing.clone(),
            )
        };
        let own = answer(&api, &b, service, field, &of_b).await;
        let of_other = answer(&api, &b, service, field, &of_a).await;
        let nobody = answer(&api, &b, service, field, &unregistered).await;
        let nowhere = answer(&api, &b, service, field, &missing).await;
        println!(
            "TABLE {service} {field}\n  own {own:?}\n  other {of_other:?}\n  nobody {nobody:?}\n  nowhere {nowhere:?}"
        );
        let refusal = without(&unregistered, &nobody);
        let alike = refusal == without(&missing, &nowhere) && refusal == without(&of_a, &of_other);
        if !alike {
            failures.push(format!(
                "{service}: an unregistered folder, a missing one and another person's checkout are not refused alike"
            ));
        }
        let malformed = !GATED_AT_OWN.contains(&service.as_str())
            && (own.1.contains("method_invalid_arg")
                || own.1.contains("request_field_missing")
                || own.1.contains("not_identity"));
        if malformed {
            failures.push(format!(
                "{service}: the request this test sends is malformed: {own:?}"
            ));
        }
        let own_refused = without(&of_b, &own) == refusal;
        let exempt = OWN_ANSWER_IS_NOT_FOUND.contains(&service.as_str())
            || NOT_RUN_BY_THE_FIXTURE.contains(&service.as_str());
        if !exempt && own_refused != GATED_AT_OWN.contains(&service.as_str()) {
            failures.push(format!(
                "{service}: own checkout refused = {own_refused}, but it is {} in GATED_AT_OWN",
                if GATED_AT_OWN.contains(&service.as_str()) {
                    "listed"
                } else {
                    "not listed"
                }
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn every_admitted_path_naming_service_judges_a_person_at_their_own_checkout() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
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

#[test]
fn the_guards_admitted_services_are_read_whole() {
    let services = admitted_services();
    for expected in [
        ("project/status", "project_path"),
        ("items/list", "project"),
        ("scheduler/register", "project_root"),
        ("revisions/get", "project_path"),
        ("remote/push", "project"),
    ] {
        assert!(
            services.contains(&(expected.0.to_owned(), expected.1.to_owned())),
            "{expected:?} missing from {services:?}"
        );
    }
    assert_eq!(services.len(), 16, "{services:?}");
}
