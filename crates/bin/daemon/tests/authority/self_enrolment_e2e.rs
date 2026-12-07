//! Self-enrolment e2e: a key that holds no grant, whose owner is a principal
//! the operator's signed `self_enrolment` policy lists, enrols itself and
//! receives an expiring grant with exactly the policy's scopes. A key of any
//! other owner is refused with the one code. Every other route still refuses a
//! key with no grant, an enrolled key cannot enrol or authorize another key,
//! and moving the key's owner ends its enrolled grant at once. A policy that
//! names a scope the operator alone may use refuses the node's start.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use common::DaemonHarness;
use common::fast_fixture::FastFixture;
use lillux::crypto::{Signer as _, SigningKey};
use ryeos_node_runtime::identity::GrantExpiry;

const LIST_CAP: &str = "ryeos.execute.service.vault/list";
const AUTHORIZE_KEY_CAP: &str = "ryeos.execute.service.identity/authorize-key";
const OPERATOR_ONLY_CAP: &str = "ryeos.execute.service.system/routes";
const NOT_ELIGIBLE: &str = "self_enrolment_not_eligible";
const LIFETIME_SECS: u64 = 3_600;
const RENEW_BEFORE_SECS: u64 = 600;

fn fingerprint(key: &SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.verifying_key())
}

fn public_key_text(key: &SigningKey) -> String {
    format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes())
    )
}

/// Sign one request as `signer`, naming `signer`'s own fingerprint.
fn signed_post(
    harness: &DaemonHarness,
    audience_key: &SigningKey,
    signer: &SigningKey,
    path: &str,
    body: serde_json::Value,
) -> reqwest::RequestBuilder {
    let body = serde_json::to_vec(&body).unwrap();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let nonce = format!("{:016x}", rand::random::<u64>());
    let audience = format!("fp:{}", fingerprint(audience_key));
    let string_to_sign = format!(
        "ryeos-request-v1\nPOST\n{}\n{}\n{}\n{}\n{}",
        path,
        lillux::cas::sha256_hex(&body),
        timestamp,
        nonce,
        audience,
    );
    let content_hash = lillux::cas::sha256_hex(string_to_sign.as_bytes());
    let signature: lillux::crypto::Signature = signer.sign(content_hash.as_bytes());
    reqwest::Client::new()
        .post(format!("http://{}{}", harness.bind, path))
        .header("content-type", "application/json")
        .header("x-ryeos-key-id", format!("fp:{}", fingerprint(signer)))
        .header("x-ryeos-timestamp", timestamp)
        .header("x-ryeos-nonce", nonce)
        .header(
            "x-ryeos-signature",
            base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        )
        .body(body)
}

async fn body_of(response: reqwest::Response) -> (reqwest::StatusCode, serde_json::Value) {
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    (
        status,
        serde_json::from_str(&text).unwrap_or(serde_json::json!({ "raw": text })),
    )
}

fn authorized_keys_dir(state_path: &Path) -> std::path::PathBuf {
    state_path.join(".ryeos/node/auth/authorized_keys")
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

/// Pin the operator's principal record with `added` joined to it by an
/// `add_key` event, and with that key retired when `retired`. Pinned again with
/// `retired` it is the operator's re-pin that moves the key's owner.
fn pin_record(
    state_path: &Path,
    fixture: &FastFixture,
    added: &SigningKey,
    retired: bool,
) -> anyhow::Result<()> {
    use ryeos_engine::trust::PrincipalEventKind;
    let mut events = vec![(PrincipalEventKind::AddKey, &fixture.user, added)];
    if retired {
        events.push((PrincipalEventKind::RetireKey, &fixture.user, added));
    }
    let record = ryeos_engine::trust::principal_record_for_tests(&fixture.user, &events);
    ryeos_engine::trust::write_principal_pin(
        state_path,
        &fixture.node,
        &record,
        &lillux::sha256_hex(b"self-enrolment-e2e-pin"),
    )
    .map_err(|error| anyhow::anyhow!("pin the principal record: {error}"))?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn self_enrolment_enrols_a_key_added_to_the_record_and_ends_its_grant_when_it_is_retired() {
    let laptop = SigningKey::from_bytes(&[101u8; 32]);
    let stranger = SigningKey::from_bytes(&[102u8; 32]);
    let (harness, fixture) = DaemonHarness::start_fast_with(
        |state_path, _user, fixture| {
            let owner = operator_owner(state_path, fixture)?;
            plant_policy(state_path, fixture, &owner, &[LIST_CAP])?;
            pin_record(state_path, fixture, &laptop, false)?;
            Ok(())
        },
        |_| {},
    )
    .await
    .expect("daemon starts with a self_enrolment policy it admits");
    let enrol = |key: &SigningKey, named: &SigningKey| {
        signed_post(
            &harness,
            &fixture.node,
            key,
            "/identity/self-enrol",
            serde_json::json!({ "public_key": public_key_text(named) }),
        )
    };

    // Before it enrols, the key holds no grant: every other route refuses it.
    let (status, json) = body_of(
        signed_post(
            &harness,
            &fixture.node,
            &laptop,
            "/authorize-key",
            serde_json::json!({
                "public_key": public_key_text(&stranger),
                "label": "x",
                "scopes": [LIST_CAP],
            }),
        )
        .send()
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED, "{json}");

    // A key of another owner gets the one code and no grant.
    let (status, json) = body_of(enrol(&stranger, &stranger).send().await.unwrap()).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{json}");
    assert_eq!(json["error_code"], NOT_ELIGIBLE, "{json}");
    assert!(
        !authorized_keys_dir(&harness.state_path)
            .join(format!("{}.toml", fingerprint(&stranger)))
            .exists()
    );

    // The key added to the record enrols: exactly the policy's scopes, expiring soon.
    let before = lillux::time::unix_secs_now();
    let (status, json) = body_of(enrol(&laptop, &laptop).send().await.unwrap()).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{json}");
    assert_eq!(json["scopes"], serde_json::json!([LIST_CAP]), "{json}");
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        &fingerprint(&laptop),
        &authorized_keys_dir(&harness.state_path),
        &ryeos_node_runtime::identity::NodeIdentity::load(
            &ryeos_engine::roots::RuntimeRoot::new(harness.state_path.clone())
                .node_signing_key_path(),
        )
        .unwrap(),
    )
    .unwrap()
    .expect("the grant was written");
    assert_eq!(grant.scopes, vec![LIST_CAP.to_owned()]);
    let GrantExpiry::At(expires) = grant.expires_at else {
        panic!("an enrolled grant expires");
    };
    assert!(expires >= before + LIFETIME_SECS && expires <= before + LIFETIME_SECS + 120);

    // The enrolled key cannot enrol another key: the entry admits only a
    // request whose named key is its own signer, so it is refused before
    // eligibility is judged, and no grant is written for the other key.
    let (status, json) = body_of(enrol(&laptop, &stranger).send().await.unwrap()).await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED, "{json}");
    assert!(
        !authorized_keys_dir(&harness.state_path)
            .join(format!("{}.toml", fingerprint(&stranger)))
            .exists()
    );
    // Nor can it authorize one.
    let (status, json) = body_of(
        signed_post(
            &harness,
            &fixture.node,
            &laptop,
            "/authorize-key",
            serde_json::json!({
                "public_key": public_key_text(&stranger),
                "label": "x",
                "scopes": [LIST_CAP],
            }),
        )
        .send()
        .await
        .unwrap(),
    )
    .await;
    assert!(!status.is_success(), "{json}");
    assert!(
        !authorized_keys_dir(&harness.state_path)
            .join(format!("{}.toml", fingerprint(&stranger)))
            .exists(),
        "an enrolled key authorizes nothing: it holds no {AUTHORIZE_KEY_CAP}"
    );

    // A fresh grant is not yet due for renewal.
    let (status, json) = body_of(
        signed_post(
            &harness,
            &fixture.node,
            &laptop,
            "/identity/self-enrol/renew",
            serde_json::json!({ "public_key": public_key_text(&laptop) }),
        )
        .send()
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{json}");
    assert_eq!(json["error_code"], NOT_ELIGIBLE, "{json}");

    // Re-pinning the record with the key retired moves its owner: the pin
    // ends the enrolled grant in the same operation, and the key's next
    // request is refused.
    let node = ryeos_node_runtime::identity::NodeIdentity::load(
        &ryeos_engine::roots::RuntimeRoot::new(harness.state_path.clone()).node_signing_key_path(),
    )
    .unwrap();
    let operator_fp = fingerprint(&fixture.user);
    pin_record(&harness.state_path, &fixture, &laptop, true).unwrap();
    let ended = ryeos_node::signer_grants::end_moved_enrolments(
        &harness.state_path,
        &authorized_keys_dir(&harness.state_path),
        &node,
        &operator_fp,
        &"e".repeat(64),
        lillux::time::unix_secs_now(),
    )
    .unwrap();
    assert_eq!(ended.revoked.len(), 1);
    let (status, json) = body_of(
        signed_post(
            &harness,
            &fixture.node,
            &laptop,
            "/identity/self-enrol/renew",
            serde_json::json!({ "public_key": public_key_text(&laptop) }),
        )
        .send()
        .await
        .unwrap(),
    )
    .await;
    assert!(!status.is_success(), "{json}");
    let (status, json) = body_of(
        signed_post(
            &harness,
            &fixture.node,
            &laptop,
            "/authorize-key",
            serde_json::json!({
                "public_key": public_key_text(&stranger),
                "label": "x",
                "scopes": [LIST_CAP],
            }),
        )
        .send()
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED, "{json}");
}

#[tokio::test(flavor = "multi_thread")]
async fn self_enrolment_policy_naming_an_operator_only_scope_refuses_the_nodes_start() {
    let started = DaemonHarness::start_fast_with(
        |state_path, _user, fixture| {
            let owner = operator_owner(state_path, fixture)?;
            plant_policy(state_path, fixture, &owner, &[OPERATOR_ONLY_CAP])
        },
        |_| {},
    )
    .await;
    let Err(error) = started else {
        panic!("a node whose self_enrolment policy names an operator-only scope must not start");
    };
    // Refused for that reason, not for some other start failure.
    assert!(
        format!("{error:#}").contains("self_enrolment_scope_not_enrollable"),
        "{error:#}"
    );
}
