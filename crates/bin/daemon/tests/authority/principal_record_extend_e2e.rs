//! A member extends their own pinned principal record over real HTTP, and the
//! node pins the extension under the operator's standing membership policy.
//!
//! The node starts with a membership class that allows record self-extension,
//! a pinned record of two keys, and a member grant for each key:
//!
//!   * a member key that is active in the pinned record has an extension
//!     pinned, with no operator act;
//!   * the pinned extension that revokes the other key ends that key's grant
//!     in the same step, so its next request is refused;
//!   * a fork, a record that does not verify, an unpinned principal and the
//!     operator's key are each refused with a typed code and change nothing.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use common::DaemonHarness;
use common::fast_fixture::FastFixture;
use lillux::crypto::{Signer as _, SigningKey};
use ryeos_engine::trust::{PrincipalEventKind, PrincipalRecord, principal_record_for_tests};
use ryeos_node_runtime::identity::{AuthorizedBy, GrantExpiry, GrantTerms};

const CAP: &str = "ryeos.execute.service.identity/principal-record/extend";
const HAS_CAP: &str = "ryeos.execute.service.objects/has";
const ADD: PrincipalEventKind = PrincipalEventKind::AddKey;
const REVOKE: PrincipalEventKind = PrincipalEventKind::RevokeKey;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn fingerprint(key: &SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.verifying_key())
}

/// The record of the principal rooted at `key(1)`.
fn record(events: &[(PrincipalEventKind, &SigningKey, &SigningKey)]) -> PrincipalRecord {
    principal_record_for_tests(&key(1), events)
}

/// A membership class that allows record self-extension and three enrolled
/// keys, authored as the operator's signed policy.
const CLASS: &str = r#"
    admitted_through: [admission_token]
    scope_ceiling: ["ryeos.execute.service.identity/principal-record/extend", "ryeos.execute.service.objects/has"]
    surfaces: ["surface:ryeos/ui/member-home"]
    execute_allowlist: []
    runtime_cap_bundles_reviewed: []
    interpreter_products: []
    quotas:
      sessions: 2
      requests_per_minute: 600
      max_request_bytes: 1048576
      max_response_bytes: 1048576
      enrolled_keys: 3
      storage_bytes: null
      live_threads: 0
      schedules: 0
      provider_contacts_per_day: 0
    lifetime:
      session_sliding_days: 7
      retention_days_after_last_renewal: 90
      purge_after_retention: true
    directory_listed_by_default: false
    self_enrolment:
      enabled: false
    owner_head_statements: not_required
    record_self_extension: allowed
"#;

/// Admit `member` through a claimed admission token of class `guest`.
fn plant_member(
    state_path: &Path,
    fixture: &FastFixture,
    member: &SigningKey,
    seed: u8,
    created_at: &str,
) {
    let hash = lillux::cas::sha256_hex(format!("token-{seed}").as_bytes());
    let tokens = ryeos_node_runtime::admission_token::admission_tokens_dir(state_path);
    std::fs::create_dir_all(&tokens).unwrap();
    let token = format!(
        "version = {}\ntoken_hash = \"{hash}\"\nscopes = [\"ryeos.fetch.item.read\"]\n\
         expires_at_unix = 4102444800\nclass = \"local_client\"\nmembership_class = \"guest\"\n",
        ryeos_node_runtime::admission_token::ADMISSION_TOKEN_FORMAT_VERSION
    );
    std::fs::write(
        tokens.join(format!("{hash}.claimed")),
        lillux::signature::sign_content(&token, &fixture.node, "#", None),
    )
    .unwrap();
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state_path.join(".ryeos/node/auth/authorized_keys"),
        &fingerprint(member),
        &base64::engine::general_purpose::STANDARD.encode(member.verifying_key().as_bytes()),
        &[CAP.to_owned(), HAS_CAP.to_owned()],
        "member",
        &format!("admission:{}", &hash[..12]),
        created_at,
        &GrantTerms {
            expires_at: GrantExpiry::At(4_102_444_800),
            offline_constraints: Vec::new(),
            authorized_by: AuthorizedBy::principal_request(&"9".repeat(64), None),
        },
        &fixture.node,
    )
    .unwrap();
}

/// The node before it starts: the class, two member keys, and the record of
/// those two keys pinned by the operator.
fn plant(
    state_path: &Path,
    fixture: &FastFixture,
    pinned: &PrincipalRecord,
    members: &[(&SigningKey, u8)],
) {
    let body = format!("schema: 2\nclasses:\n  guest:{CLASS}");
    std::fs::write(
        state_path.join(".ryeos/node/policies/membership.yaml"),
        lillux::signature::sign_content(&body, &fixture.node, "#", None),
    )
    .unwrap();
    for (member, seed) in members {
        plant_member(state_path, fixture, member, *seed, "2026-01-01T00:00:00Z");
    }
    ryeos_engine::trust::write_principal_pin(
        state_path,
        &fixture.node,
        pinned,
        &lillux::sha256_hex(b"operator pin"),
    )
    .unwrap();
}

/// POST `body` to `/principal-record/extend`, signed by `signer`.
async fn extend(
    harness: &DaemonHarness,
    fixture: &FastFixture,
    signer: &SigningKey,
    body: serde_json::Value,
) -> (reqwest::StatusCode, serde_json::Value) {
    post(harness, fixture, signer, "/principal-record/extend", body).await
}

/// POST `body` to `path`, signed by `signer`.
async fn post(
    harness: &DaemonHarness,
    fixture: &FastFixture,
    signer: &SigningKey,
    path: &str,
    body: serde_json::Value,
) -> (reqwest::StatusCode, serde_json::Value) {
    let body = serde_json::to_vec(&body).unwrap();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let nonce = format!("{:016x}", rand::random::<u64>());
    let audience = format!("fp:{}", fingerprint(&fixture.node));
    let string_to_sign = format!(
        "ryeos-request-v1\nPOST\n{path}\n{}\n{timestamp}\n{nonce}\n{audience}",
        lillux::cas::sha256_hex(&body),
    );
    let content_hash = lillux::cas::sha256_hex(string_to_sign.as_bytes());
    let signature: lillux::crypto::Signature = signer.sign(content_hash.as_bytes());
    let response = reqwest::Client::new()
        .post(format!("http://{}{path}", harness.bind))
        .header("content-type", "application/json")
        .header("x-ryeos-key-id", format!("fp:{}", fingerprint(signer)))
        .header("x-ryeos-timestamp", timestamp)
        .header("x-ryeos-nonce", nonce)
        .header(
            "x-ryeos-signature",
            base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        )
        .body(body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    (
        status,
        serde_json::from_str(&text).unwrap_or(serde_json::json!({ "raw": text })),
    )
}

fn request(record: &PrincipalRecord) -> serde_json::Value {
    serde_json::json!({ "principal": record.principal, "record": record })
}

/// The head digest the node pins for the test principal.
fn pinned_head(harness: &DaemonHarness, fixture: &FastFixture) -> String {
    ryeos_engine::trust::load_principal_pins(&harness.state_path, &fixture.node.verifying_key())
        .unwrap()
        .into_iter()
        .next()
        .expect("the principal is pinned")
        .record
        .head_digest()
        .to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_key_extends_the_record_and_a_revoked_key_loses_its_grant() {
    let (k2, k3) = (key(2), key(3));
    let pinned = record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3)]);
    let (harness, fixture) = DaemonHarness::start_fast_with(
        |state_path, _user, fixture| {
            plant(state_path, fixture, &pinned, &[(&k2, 2), (&k3, 3)]);
            Ok(())
        },
        |_| {},
    )
    .await
    .unwrap();

    // Both keys are admitted: a repeat of the pinned record is refused for
    // adding nothing, which a key that could not authenticate would not reach.
    for member in [&k2, &k3] {
        let (status, json) = extend(&harness, &fixture, member, request(&pinned)).await;
        assert_eq!(status, reqwest::StatusCode::CONFLICT, "{json}");
        assert_eq!(json["error_code"], "principal_extend_nothing_new", "{json}");
    }

    // The member's key k2 revokes k3. No operator acts; the node pins it.
    let extended = record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3), (REVOKE, &k2, &k3)]);
    let (status, json) = extend(&harness, &fixture, &k2, request(&extended)).await;
    assert!(status.is_success(), "{status} {json}");
    assert_eq!(json["head_seq"], 3, "{json}");
    assert_eq!(json["submitted_by"], format!("fp:{}", fingerprint(&k2)));
    assert_eq!(json["stopped_keys"][0]["stop"], "revoked", "{json}");
    assert_eq!(
        json["stopped_keys"][0]["fingerprint"],
        format!("fp:{}", fingerprint(&k3))
    );
    assert_eq!(
        json["grants_revoked"][0]["fingerprint"],
        fingerprint(&k3).as_str(),
        "{json}"
    );
    assert_eq!(
        pinned_head(&harness, &fixture),
        extended.verify().unwrap().head_digest()
    );

    // The revoked key's grant ended in the same step: it can no longer
    // authenticate, while the submitting key still does.
    let (status, _) = extend(&harness, &fixture, &k3, request(&extended)).await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);
    let (status, json) = extend(&harness, &fixture, &k2, request(&extended)).await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{json}");
}

#[tokio::test(flavor = "multi_thread")]
async fn refusals_are_typed_and_pin_nothing() {
    let (k2, k3, k4) = (key(2), key(3), key(4));
    let pinned = record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3)]);
    let (harness, fixture) = DaemonHarness::start_fast_with(
        |state_path, _user, fixture| {
            plant(state_path, fixture, &pinned, &[(&k2, 2), (&k3, 3)]);
            Ok(())
        },
        |_| {},
    )
    .await
    .unwrap();
    let head = pinned_head(&harness, &fixture);

    // A fork of the pinned chain.
    let forked = record(&[(ADD, &key(1), &k4), (ADD, &k4, &k2)]);
    let (status, json) = extend(&harness, &fixture, &k2, request(&forked)).await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error_code"], "principal_record_fork", "{json}");

    // A record that does not verify from the inception.
    let mut tampered = record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3), (ADD, &k2, &k4)]);
    tampered.events[2].signature = tampered.events[0].signature.clone();
    let (status, json) = extend(&harness, &fixture, &k2, request(&tampered)).await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(
        json["error_code"], "principal_record_bad_signature",
        "{json}"
    );

    // Over the class's three enrolled keys.
    let over = record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3), (ADD, &k2, &k4)]);
    let (status, json) = extend(&harness, &fixture, &k2, request(&over)).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{json}");
    assert_eq!(json["error_code"], "principal_extend_over_quota", "{json}");

    // The operator's key does not speak for a member's principal.
    let revoking = record(&[(ADD, &key(1), &k2), (ADD, &key(1), &k3), (REVOKE, &k2, &k3)]);
    let (status, json) = extend(
        &harness,
        &fixture,
        &common::fast_fixture::user_signing_key(),
        request(&revoking),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{json}");
    assert_eq!(
        json["error_code"], "principal_extend_not_speaking",
        "{json}"
    );

    // A principal the node does not pin.
    let other = principal_record_for_tests(&key(60), &[(ADD, &key(60), &k2)]);
    let (status, json) = extend(&harness, &fixture, &k2, request(&other)).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{json}");
    assert_eq!(
        json["error_code"], "principal_extend_not_speaking",
        "{json}"
    );

    assert_eq!(
        pinned_head(&harness, &fixture),
        head,
        "no refusal moved the pin"
    );
}

/// A read judged by the caller's owner: the caller's project head, with the
/// owner it expects. The node compares it with its own resolver.
async fn owner_read(
    harness: &DaemonHarness,
    fixture: &FastFixture,
    signer: &SigningKey,
    principal: &str,
) -> (reqwest::StatusCode, serde_json::Value) {
    post(
        harness,
        fixture,
        signer,
        "/objects/has",
        serde_json::json!({
            "root": {
                "kind": "project_head",
                "project": { "kind": "named", "name": "owner-read" },
                "expected_owner": principal,
            },
            "object_hashes": [],
            "blob_hashes": [],
        }),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_added_key_speaks_for_the_principal_at_once_and_a_revoked_key_stops_resolving() {
    let (k2, k4) = (key(2), key(4));
    let pinned = record(&[(ADD, &key(1), &k2)]);
    let (harness, fixture) = DaemonHarness::start_fast_with(
        |state_path, _user, fixture| {
            plant(state_path, fixture, &pinned, &[(&k2, 2), (&k4, 4)]);
            Ok(())
        },
        |_| {},
    )
    .await
    .unwrap();
    let principal = pinned.principal.clone();

    // k4 holds a grant but the pinned record does not name it: the node
    // resolves it to its own principal, not the member's.
    let (status, json) = owner_read(&harness, &fixture, &k4, &principal).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{json}");
    assert!(json.to_string().contains("remote_owner_changed"), "{json}");

    // The member's key adds k4. No operator acts and the node is not
    // restarted.
    let added = record(&[(ADD, &key(1), &k2), (ADD, &k2, &k4)]);
    let (status, json) = extend(&harness, &fixture, &k2, request(&added)).await;
    assert!(status.is_success(), "{status} {json}");

    // k4 now speaks for the principal on the owner-judged read, at once.
    let (status, json) = owner_read(&harness, &fixture, &k4, &principal).await;
    assert!(status.is_success(), "{status} {json}");

    // The member's key revokes k4. Its grant ended in the same step.
    let revoked = record(&[(ADD, &key(1), &k2), (ADD, &k2, &k4), (REVOKE, &k2, &k4)]);
    let (status, json) = extend(&harness, &fixture, &k2, request(&revoked)).await;
    assert!(status.is_success(), "{status} {json}");
    let (status, _) = owner_read(&harness, &fixture, &k4, &principal).await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);

    // A grant issued to the revoked key afterwards is a new generation the
    // node accepts, so only the owner judgement stands in the way: the key no
    // longer resolves to any principal, with its typed code, at once.
    plant_member(
        &harness.state_path,
        &fixture,
        &k4,
        4,
        "2026-02-02T00:00:00Z",
    );
    let (status, json) = owner_read(&harness, &fixture, &k4, &principal).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{json}");
    assert!(json.to_string().contains("owner_key_not_active"), "{json}");
}
