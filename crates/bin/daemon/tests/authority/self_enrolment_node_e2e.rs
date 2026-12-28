//! Self-enrolment on a running node: a person whose record lists a second key
//! enrols it, the key is then a caller of the node but cannot issue, revoke or
//! enrol other keys (each refusal names the capability), and once the
//! operator revokes the grant the key's next request is refused.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::{FAST_FIXTURE_TIME, FastFixture, register_workflow_bundles};
use lillux::crypto::Ed25519SigningKey;

use crate::grant_lifecycle_e2e::{body_of, fingerprint, public_key_text, signed_post};

const ROLE: &str = "enrolled-device";
const ENROLLED_CAP: &str = "ryeos.offline.node.rename";

fn sign_section(
    state_path: &Path,
    fixture: &FastFixture,
    section: &str,
    body: &serde_json::Value,
) -> anyhow::Result<()> {
    let signed = lillux::signature::sign_content_at(
        &serde_yaml::to_string(body)?,
        &fixture.node,
        "#",
        None,
        FAST_FIXTURE_TIME,
    );
    std::fs::write(
        state_path.join(format!(".ryeos/node/policies/{section}.yaml")),
        signed,
    )?;
    Ok(())
}

/// The test policy of a node whose holder allows self-enrolment: the
/// operator's own record is listed, and the listed role is [`ROLE`].
fn plant(
    state_path: &Path,
    fixture: &FastFixture,
    phone: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    register_workflow_bundles(state_path, fixture)?;
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(state_path)?;
    let owner = trust
        .owner_for(&format!("fp:{}", fingerprint(&fixture.user)))
        .map_err(|error| anyhow::anyhow!("operator owner: {error}"))?
        .principal
        .to_string();
    let roles = state_path.join(".ryeos/node/roles");
    std::fs::create_dir_all(&roles)?;
    let body = format!(
        "capabilities:\n  - name: {ENROLLED_CAP}\n    scope: any\nlimits:\n  {}: 600\nlifetime_secs: 3600\nexpiry_required: true\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: true\nleaver_role: none\n",
        ryeos_node_runtime::node_policy::sections::self_enrolment::RENEW_BEFORE_LIMIT,
    );
    std::fs::write(
        roles.join(format!("{ROLE}.yaml")),
        lillux::signature::sign_content_at(&body, &fixture.node, "#", None, FAST_FIXTURE_TIME),
    )?;
    sign_section(
        state_path,
        fixture,
        "self_enrolment",
        &serde_json::json!({"schema": 1, "principals": [owner]}),
    )?;
    sign_section(
        state_path,
        fixture,
        "caller_roles",
        &serde_json::json!({
            "schema": 1,
            "no_key": "no-key",
            "unknown_key": {"token": null, "listed": ROLE, "open": null},
        }),
    )?;
    ryeos_engine::trust::pin_principal_record_for_tests(
        state_path,
        &fixture.node,
        &fixture.user,
        &[phone],
    )
    .map_err(|error| anyhow::anyhow!("pin the record that adds the phone: {error}"))?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_self_enrols_a_second_key_it_cannot_issue_with_and_the_revoke_ends_it() {
    let phone = Ed25519SigningKey::from_seed(&[91u8; 32]);
    let stranger = Ed25519SigningKey::from_seed(&[92u8; 32]);
    let (harness, fixture) = DaemonHarness::start_fast_with(
        |state_path, _user, fixture| plant(state_path, fixture, &phone),
        |_| {},
    )
    .await
    .expect("daemon starts on the self-enrolment test policy");

    // The phone has no grant yet; it enrols itself (a request it signs).
    let (status, json) = body_of(
        signed_post(
            &harness,
            &fixture.node,
            &phone,
            &phone,
            "/identity/self-enrol",
            serde_json::json!({ "public_key": public_key_text(&phone) }),
        )
        .send()
        .await
        .unwrap(),
    )
    .await;
    assert!(status.is_success(), "{status} {json}");
    assert_eq!(json["role"], ROLE, "{json}");
    assert_eq!(json["scopes"], serde_json::json!([ENROLLED_CAP]), "{json}");

    // The enrolled key is a caller now, and cannot issue, revoke or enrol:
    // each is refused naming what it lacks (a 403, not the 401 of a key with
    // no grant).
    for (path, body, capability) in [
        (
            "/authorize-key",
            serde_json::json!({
                "public_key": public_key_text(&stranger),
                "label": "x",
                "scopes": [ENROLLED_CAP],
            }),
            "ryeos.execute.service.identity/authorize-key",
        ),
        (
            "/revoke-key",
            serde_json::json!({"fingerprint": fingerprint(&phone), "reason": "x"}),
            "ryeos.execute.service.identity/revoke-key",
        ),
    ] {
        let (status, json) = body_of(
            signed_post(&harness, &fixture.node, &phone, &phone, path, body)
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{path}: {json}");
        assert!(json.to_string().contains(capability), "{path}: {json}");
    }
    // Enrolling another key is the one refusal every ineligible key gets.
    let (status, json) = body_of(
        signed_post(
            &harness,
            &fixture.node,
            &phone,
            &phone,
            "/identity/self-enrol",
            serde_json::json!({ "public_key": public_key_text(&stranger) }),
        )
        .send()
        .await
        .unwrap(),
    )
    .await;
    assert!(!status.is_success(), "{status} {json}");

    // The operator revokes the phone's grant; its next request is refused as
    // a key with no grant.
    let (status, json) = body_of(
        signed_post(
            &harness,
            &fixture.node,
            &fixture.user,
            &fixture.user,
            "/revoke-key",
            serde_json::json!({"fingerprint": fingerprint(&phone), "reason": "lost phone"}),
        )
        .send()
        .await
        .unwrap(),
    )
    .await;
    assert!(status.is_success(), "{status} {json}");
    let (status, json) = body_of(
        signed_post(
            &harness,
            &fixture.node,
            &phone,
            &phone,
            "/authorize-key",
            serde_json::json!({
                "public_key": public_key_text(&stranger),
                "label": "x",
                "scopes": [ENROLLED_CAP],
            }),
        )
        .send()
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED, "{json}");
}
