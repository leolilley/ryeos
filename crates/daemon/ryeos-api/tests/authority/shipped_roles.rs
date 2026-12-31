//! The roles the core bundle ships, read through the live role reader.

use ryeos_api::test_support as test_state;
use ryeos_node_runtime::condition::{Condition, KeyCustody};
use ryeos_node_runtime::grant_body::GrantScope;
use ryeos_node_runtime::role::Role;

#[test]
fn the_shipped_full_role_holds_every_capability_for_a_key_outside_a_browser_store() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store_owner, state) = test_state::build_test_state_with_bundles();
    let role = Role::read_live(&state.engine, "full", state.identity.fingerprint())
        .expect("the shipped full role verifies under the core signer and loads");
    assert_eq!(
        role.capabilities.len(),
        2,
        "the wildcard entry and the stop name its wildcard never carries"
    );
    let wildcard = &role.capabilities[0];
    assert_eq!(wildcard.name, "*");
    assert_eq!(wildcard.scope, GrantScope::Any);
    assert_eq!(
        wildcard.conditions,
        vec![Condition::Custody {
            accepted: vec![
                KeyCustody::File,
                KeyCustody::HardwareStore,
                KeyCustody::NodeVolumeFile,
            ],
        }],
        "every custody but a browser's non-extractable store"
    );
    assert!(
        wildcard.pass_on,
        "a holder of the full role may pass on what it holds"
    );
    assert_eq!(wildcard.max_hops, None);
    // The stop holds under the same custody rule and is not passed on.
    let stop = &role.capabilities[1];
    assert_eq!(stop.name, ryeos_node_runtime::identity::OFFLINE_STOP_SCOPE);
    assert_eq!(stop.scope, GrantScope::Any);
    assert_eq!(stop.conditions, wildcard.conditions);
    assert!(!stop.pass_on, "a full-role holder cannot hand the stop on");
    assert!(!role.expiry_required);
    assert_eq!(
        role.limits,
        std::collections::BTreeMap::from([
            (
                ryeos_node_runtime::remote_delegation::DELEGATION_LIFETIME_LIMIT.to_owned(),
                2_592_000u64
            ),
            (
                ryeos_node_runtime::issued_grant_lifetime::ISSUED_GRANT_LIFETIME_LIMIT.to_owned(),
                31_536_000u64
            ),
            (
                ryeos_node_runtime::own_bundle_limits::OWN_BUNDLES_MAX_COUNT_LIMIT.to_owned(),
                8u64
            ),
            (
                ryeos_node_runtime::own_bundle_limits::OWN_BUNDLES_MAX_BYTES_LIMIT.to_owned(),
                67_108_864u64
            ),
        ]),
        "the longest delegation, the longest issued grant and the own-bundle limits of a full-role holder are the role's data"
    );
    assert_eq!(
        role.lifetime,
        Some(ryeos_node_runtime::role::RoleLifetime::Secs(31_536_000)),
        "a grant made through a token under the full role lasts a year"
    );
}

#[test]
fn the_shipped_node_own_role_holds_only_the_node_acts_on_itself() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store_owner, state) = test_state::build_test_state_with_bundles();
    let role = Role::read_live(&state.engine, "node-own", state.identity.fingerprint())
        .expect("the shipped node-own role verifies under the core signer and loads");
    let names: Vec<&str> = role
        .capabilities
        .iter()
        .map(|capability| capability.name.as_str())
        .collect();
    assert_eq!(
        names,
        ["ryeos.execute.service.maintenance/gc"],
        "the node's own maintenance fire, and no wildcard"
    );
    let gc = &role.capabilities[0];
    assert_eq!(gc.scope, GrantScope::Any);
    assert_eq!(
        gc.conditions,
        vec![Condition::Custody {
            accepted: vec![KeyCustody::NodeVolumeFile],
        }],
        "only a key held on the node's own volume"
    );
    assert!(!role.expiry_required);
    assert!(role.limits.is_empty());
}

/// The two model-routing capabilities are held by `full` through its wildcard,
/// which no role file names one by one, and by no other shipped role.
#[test]
fn the_routing_capabilities_belong_to_the_full_role_and_to_no_other_shipped_role() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store_owner, state) = test_state::build_test_state_with_bundles();
    let routing = [
        "ryeos.execute.service.models/routing",
        "ryeos.execute.service.models/set-routing",
    ];
    let full = Role::read_live(&state.engine, "full", state.identity.fingerprint())
        .expect("the shipped full role loads");
    assert!(
        full.capabilities
            .iter()
            .any(|capability| capability.name == "*" && capability.scope == GrantScope::Any),
        "full holds every capability through its wildcard"
    );
    for other in ["node-own", "mcp-server"] {
        let role = Role::read_live(&state.engine, other, state.identity.fingerprint())
            .unwrap_or_else(|error| panic!("the shipped {other} role loads: {error:#}"));
        for capability in &role.capabilities {
            assert!(
                capability.name != "*" && !routing.contains(&capability.name.as_str()),
                "{other} must not hold {}",
                capability.name
            );
        }
    }
}

#[test]
fn the_caller_roles_check_reads_each_named_role_and_refuses_one_the_node_lacks() {
    use ryeos_node_runtime::node_policy::sections::caller_roles;
    use ryeos_node_runtime::role_gate::{CALLER_ROLE_UNKNOWN, require_caller_roles_installed};

    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store_owner, state) = test_state::build_test_state_with_bundles();
    let node = state.identity.fingerprint();
    let policy = |no_key: &str, token: Option<&str>| {
        caller_roles::read(&serde_json::json!({
            "schema": 1,
            "no_key": no_key,
            "unknown_key": {"token": token, "listed": null, "open": null},
        }))
        .unwrap()
    };
    // The test state reads every bundle of the tree, the UI's among them.
    for shipped in ["no-key", "no-key-ui"] {
        require_caller_roles_installed(&state.engine, &policy(shipped, Some("full")), node)
            .unwrap_or_else(|error| panic!("{shipped}: {error:#}"));
    }
    for (policy, field, role) in [
        (policy("no-such-role", None), "`no_key`", "no-such-role"),
        (
            policy("no-key", Some("no-such-role")),
            "`unknown_key.token`",
            "no-such-role",
        ),
    ] {
        let refusal = format!(
            "{:#}",
            require_caller_roles_installed(&state.engine, &policy, node).unwrap_err()
        );
        assert!(
            refusal.starts_with(CALLER_ROLE_UNKNOWN)
                && refusal.contains(field)
                && refusal.contains(role),
            "{refusal}"
        );
    }
}

#[tokio::test]
async fn a_keyless_request_holds_exactly_the_no_key_role_and_no_identity() {
    use ryeos_api::routes::invocation::RouteInvocationResult;

    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store_owner, state) = test_state::build_test_state_with_bundles();
    let verifier = ryeos_api::routes::invokers::compile_auth_invoker("none", None, "health/status")
        .expect("the none verifier compiles");
    let principal = match verifier
        .invoke(ryeos_api::routes::invocation::RouteInvocationContext {
            route_id: "health/status".into(),
            method: axum::http::Method::GET,
            uri: "/health".parse().unwrap(),
            captures: Default::default(),
            headers: axum::http::HeaderMap::new(),
            body_raw: vec![],
            input: serde_json::Value::Null,
            principal: None,
            workspace_lifeline: None,
            launch_timings: None,
            state: state.clone(),
            publication: None,
            webhook_dedupe: std::sync::Arc::new(
                ryeos_api::routes::webhook_dedupe::WebhookDedupeStore::new(),
            ),
            arrival: Default::default(),
        })
        .await
        .expect("a keyless caller is the anonymous identity")
    {
        RouteInvocationResult::Principal(principal) => principal,
        _ => panic!("the none verifier answers with a principal"),
    };
    let role = Role::read_live(&state.engine, "no-key", state.identity.fingerprint()).unwrap();
    let mut held = principal.scopes.clone();
    held.sort();
    let mut names: Vec<String> = role.capabilities.iter().map(|c| c.name.clone()).collect();
    names.sort();
    assert_eq!(
        held, names,
        "a keyless caller's scopes are the no-key role's"
    );
    let context = principal.handler_context();
    assert!(!context.verified);
    let grant = context
        .caller_grant
        .expect("the no-key role's grant rides along");
    assert_eq!(
        grant.identity, None,
        "the anonymous identity owns no record"
    );
    assert_eq!(grant.entries.len(), names.len());
}

/// A person's role names the role they keep after a grant ends, and that role
/// names none of its own, so reading `full` reads the leaver role too.
#[test]
fn the_shipped_full_role_names_the_leaver_role_that_holds_only_the_log_read() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store_owner, state) = test_state::build_test_state_with_bundles();
    let fingerprint = state.identity.fingerprint();
    let full = Role::read_live(&state.engine, "full", fingerprint)
        .expect("full loads, and the leaver role it names loads");
    assert_eq!(
        full.leaver_role,
        ryeos_node_runtime::role::LeaverRole::Named("leaver".to_owned())
    );
    let leaver = Role::read_live(&state.engine, "leaver", fingerprint)
        .expect("the shipped leaver role loads");
    assert_eq!(
        leaver.leaver_role,
        ryeos_node_runtime::role::LeaverRole::None
    );
    let names: Vec<&str> = leaver
        .capabilities
        .iter()
        .map(|capability| capability.name.as_str())
        .collect();
    assert_eq!(names, ["ryeos.execute.service.authority-log/read"]);
    assert_eq!(leaver.capabilities[0].scope, GrantScope::Own);
    for name in ["node-own", "mcp-server"] {
        let role = Role::read_live(&state.engine, name, fingerprint).unwrap();
        assert_eq!(role.leaver_role, ryeos_node_runtime::role::LeaverRole::None);
    }
}

/// The internal-address pull capability is held by `full` through its
/// wildcard and by no other shipped role, by name or by a pattern. Every role
/// file the core bundle ships is read, so a new role is checked too.
#[test]
fn the_internal_address_pull_belongs_to_the_full_role_and_to_no_other_shipped_role() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store_owner, state) = test_state::build_test_state_with_bundles();
    let internal = "ryeos.execute.service.bundle/pull.internal";
    let roles_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/core/.ryeos/node/roles");
    let mut names: Vec<String> = std::fs::read_dir(&roles_dir)
        .expect("the shipped roles folder")
        .map(|entry| entry.expect("a role file").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
        .map(|path| path.file_stem().unwrap().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert!(names.contains(&"full".to_owned()), "{names:?}");
    for name in &names {
        let role = Role::read_live(&state.engine, name, state.identity.fingerprint())
            .unwrap_or_else(|error| panic!("the shipped {name} role loads: {error:#}"));
        for capability in &role.capabilities {
            if !ryeos_runtime::authorizer::cap_matches(&capability.name, internal) {
                continue;
            }
            assert!(
                name == "full" && capability.name == "*",
                "{name} grants {internal} through {}",
                capability.name
            );
        }
    }
}

/// The full role's `lifetime_secs` is read only when a token or a
/// self-enrolment issues a grant: a first holder's grant under the role still
/// has no end, and is not authenticated as lapsed at any later time.
#[test]
fn a_grant_under_the_full_role_states_no_end_and_the_roles_lifetime_does_not_give_it_one() {
    use ryeos_node_runtime::identity::{
        GrantContent, GrantExpiry, GrantTerms, Issuance, WildcardPolicy,
    };
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store_owner, state) = test_state::build_test_state_with_bundles();
    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[61; 32]);
    let fingerprint = lillux::signature::compute_fingerprint(&key.public_key());
    let identity = ryeos_node_runtime::grant_body::test_identity();
    let mut content = GrantContent::direct_any(identity.clone(), "first holder", &[]);
    content.roles = vec!["full".to_owned()];
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            key.public_key().raw_bytes(),
        ),
        &content,
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            expires_at: GrantExpiry::None,
            issued: Issuance::admission(identity, "genesis"),
            ..GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        WildcardPolicy::AllowBootstrap,
    )
    .unwrap();
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        &fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .unwrap();
    assert_eq!(grant.expires_at, GrantExpiry::None);
}
