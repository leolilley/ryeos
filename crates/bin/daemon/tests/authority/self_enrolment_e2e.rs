//! Self-enrolment e2e: what a key with no grant may get is a role the node's
//! `caller_roles` names, and the node refuses to start on one it cannot give.
//! A `self_enrolment` section that still states `scopes` is refused by name;
//! a listed role holding a service capability is refused, naming the field;
//! an open role that does not bound its grants is refused.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::FastFixture;

fn fingerprint(key: &lillux::crypto::Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

/// The operator's owner, as the node's registry resolves it before the daemon
/// loads it.
fn operator_owner(state_path: &Path, fixture: &FastFixture) -> anyhow::Result<String> {
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(state_path)?;
    Ok(trust
        .owner_for(&format!("fp:{}", fingerprint(&fixture.user)))
        .map_err(|error| anyhow::anyhow!("operator owner: {error}"))?
        .principal
        .to_string())
}

fn sign_section(
    state_path: &Path,
    fixture: &FastFixture,
    section: &str,
    body: &serde_json::Value,
) -> anyhow::Result<()> {
    let body = serde_yaml::to_string(body)?;
    let signed =
        lillux::signature::sign_content_at(&body, &fixture.node, "#", None, "2026-01-01T00:00:00Z");
    std::fs::write(
        state_path.join(format!(".ryeos/node/policies/{section}.yaml")),
        signed,
    )?;
    Ok(())
}

/// Sign the operator's `self_enrolment` section into the node's policy
/// generation, listing `owner`, with `extra` fields added.
fn plant_policy(
    state_path: &Path,
    fixture: &FastFixture,
    owner: &str,
    extra: serde_json::Value,
) -> anyhow::Result<()> {
    let mut body = serde_json::json!({
        "schema": 1,
        "principals": [owner],
    });
    if let (Some(body), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
        body.extend(extra.clone());
    }
    sign_section(state_path, fixture, "self_enrolment", &body)
}

/// Name `listed` and `open` under the node's `caller_roles.unknown_key`.
fn plant_caller_roles(
    state_path: &Path,
    fixture: &FastFixture,
    listed: Option<&str>,
    open: Option<&str>,
) -> anyhow::Result<()> {
    sign_section(
        state_path,
        fixture,
        "caller_roles",
        &serde_json::json!({
            "schema": 1,
            "no_key": "no-key",
            "unknown_key": {"token": null, "listed": listed, "open": open},
        }),
    )
}

async fn refused_start(plant: impl FnOnce(&Path, &FastFixture) -> anyhow::Result<()>) -> String {
    let started = DaemonHarness::start_fast_with(
        move |state_path, _user, fixture| plant(state_path, fixture),
        |_| {},
    )
    .await;
    let Err(error) = started else {
        panic!("the node must not start");
    };
    format!("{error:#}")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_self_enrolment_section_that_still_states_scopes_refuses_the_nodes_start() {
    let error = refused_start(|state_path, fixture| {
        let owner = operator_owner(state_path, fixture)?;
        plant_policy(
            state_path,
            fixture,
            &owner,
            serde_json::json!({"scopes": ["ryeos.offline.node.example"]}),
        )
    })
    .await;
    assert!(error.contains("self_enrolment_scopes_retired"), "{error}");
    assert!(error.contains("caller_roles.unknown_key.listed"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listed_role_holding_a_service_capability_refuses_the_nodes_start() {
    // `mcp-server` holds thread services: no role yet says what an enrolled
    // key may do through a service.
    let error = refused_start(|state_path, fixture| {
        let owner = operator_owner(state_path, fixture)?;
        plant_policy(state_path, fixture, &owner, serde_json::json!({}))?;
        plant_caller_roles(state_path, fixture, Some("mcp-server"), None)
    })
    .await;
    assert!(
        error.contains("self_enrolment_scope_not_enrollable"),
        "{error}"
    );
    assert!(error.contains("`unknown_key.listed`"), "{error}");
    assert!(error.contains("`mcp-server`"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_open_role_without_its_bound_refuses_the_nodes_start() {
    // `leaver` states no open-grant limits and no lifetime.
    let error = refused_start(|state_path, fixture| {
        plant_caller_roles(state_path, fixture, None, Some("leaver"))
    })
    .await;
    assert!(error.contains("caller_role_open_limit_missing"), "{error}");
    assert!(error.contains("leaver"), "{error}");
}

/// What a node's stored `authorization` section said before grant lifetimes
/// came from roles, with the owner's own `warn_before_secs`.
fn plant_old_authorization(state_path: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    sign_section(
        state_path,
        fixture,
        "authorization",
        &serde_json::json!({
            "schema": 3,
            "max_lifetime_secs": {
                "local_client": 31_536_000,
                "remote_node": 7_776_000,
                "remote_principal": 2_592_000,
            },
            "warn_before_secs": 777,
        }),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_holding_the_old_authorization_section_refuses_to_start() {
    let error = refused_start(plant_old_authorization).await;
    assert!(
        error.contains("node_policy_section_schema_stale"),
        "{error}"
    );
    assert!(
        error.contains("`authorization` section at schema 3"),
        "{error}"
    );
    assert!(error.contains("reset policy-generation"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_whose_authorization_section_is_at_the_new_schema_keeps_its_value_and_starts() {
    // The section at the new schema with the owner's `warn_before_secs`: the
    // node starts.
    let started = DaemonHarness::start_fast_with(
        |state_path, _user, fixture| {
            sign_section(
                state_path,
                fixture,
                "authorization",
                &serde_json::json!({"schema": 4, "warn_before_secs": 777}),
            )
        },
        |_| {},
    )
    .await;
    assert!(started.is_ok(), "{:#}", started.err().unwrap());
}
