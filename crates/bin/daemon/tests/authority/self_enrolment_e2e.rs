//! Self-enrolment e2e: a policy that names a service scope refuses the
//! node's start. Until a role says what an enrolled key may do through a
//! service, the node admits no self-enrolment scope at all.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::FastFixture;

const OPERATOR_ONLY_CAP: &str = "ryeos.execute.service.system/routes";
const LIFETIME_SECS: u64 = 3_600;
const RENEW_BEFORE_SECS: u64 = 600;

fn fingerprint(key: &lillux::crypto::Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.verifying_key())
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

/// Sign the operator's `self_enrolment` section into the node's policy
/// generation, listing `owner` and granting `scopes`.
fn plant_policy(
    state_path: &Path,
    fixture: &FastFixture,
    owner: &str,
    scopes: &[&str],
) -> anyhow::Result<()> {
    let body = serde_yaml::to_string(&serde_json::json!({
        "schema": 1,
        "principals": [owner],
        "scopes": scopes,
        "grant_lifetime_secs": LIFETIME_SECS,
        "renew_before_secs": RENEW_BEFORE_SECS,
    }))?;
    let signed =
        lillux::signature::sign_content_at(&body, &fixture.node, "#", None, "2026-01-01T00:00:00Z");
    std::fs::write(
        state_path.join(".ryeos/node/policies/self_enrolment.yaml"),
        signed,
    )?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn self_enrolment_policy_naming_a_service_scope_refuses_the_nodes_start() {
    let started = DaemonHarness::start_fast_with(
        |state_path, _user, fixture| {
            let owner = operator_owner(state_path, fixture)?;
            plant_policy(state_path, fixture, &owner, &[OPERATOR_ONLY_CAP])
        },
        |_| {},
    )
    .await;
    let Err(error) = started else {
        panic!("a node whose self_enrolment policy names a service scope must not start");
    };
    // Refused for that reason, not for some other start failure.
    assert!(
        format!("{error:#}").contains("self_enrolment_scope_not_enrollable"),
        "{error:#}"
    );
}
