//! A client that holds its own key under a narrowed grant (the MCP server's
//! situation) is refused by the daemon, by capability, for every service its
//! grant does not name, and served for the ones it does. The refusal comes from
//! the key and its grant alone: nothing here looks at what is calling.

use ryeosd::test_support as common;

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use common::DaemonHarness;
use common::fast_fixture::{FastFixture, register_workflow_bundles};
use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::identity::{AuthorizedBy, GrantExpiry, GrantTerms};

const READ_CAP: &str = "ryeos.execute.service.threads/list";

fn fingerprint(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn public_key_text(key: &Ed25519SigningKey) -> String {
    format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
    )
}

/// One request signed the way every ryeos client signs it.
fn signed_post(
    harness: &DaemonHarness,
    audience_key: &Ed25519SigningKey,
    signer: &Ed25519SigningKey,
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
    let signature = signer.sign(content_hash.as_bytes());
    reqwest::Client::new()
        .post(format!("http://{}{}", harness.bind, path))
        .header("content-type", "application/json")
        .header("x-ryeos-key-id", format!("fp:{}", fingerprint(signer)))
        .header("x-ryeos-timestamp", timestamp)
        .header("x-ryeos-nonce", nonce)
        .header(
            "x-ryeos-signature",
            base64::engine::general_purpose::STANDARD.encode(signature.as_bytes()),
        )
        .body(body)
}

fn plant_grant(
    state_path: &std::path::Path,
    fixture: &FastFixture,
    subject: &Ed25519SigningKey,
    scopes: &[&str],
) -> anyhow::Result<()> {
    let granter = format!("fp:{}", fingerprint(&fixture.user));
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state_path.join(".ryeos/node/auth/authorized_keys"),
        &fingerprint(subject),
        &public_key_text(subject)["ed25519:".len()..],
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "mcp-key-fixture",
            &scopes.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        ),
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            expires_at: GrantExpiry::At(4_102_444_800),
            authorized_by: AuthorizedBy::principal_request(&granter, None),
            issued: ryeos_node_runtime::identity::Issuance::admission(
                ryeos_node_runtime::grant_body::test_identity(),
                "test-fixture",
            ),
        },
        &fixture.node,
    )?;
    Ok(())
}

/// Plant a grant that names only roles: no direct capability at all.
fn plant_role_grant(
    state_path: &std::path::Path,
    fixture: &FastFixture,
    subject: &Ed25519SigningKey,
    roles: &[&str],
) -> anyhow::Result<()> {
    let granter = format!("fp:{}", fingerprint(&fixture.user));
    let mut content =
        ryeos_node_runtime::identity::GrantContent::for_tests("mcp-role-fixture", &[]);
    content.capabilities.clear();
    content.roles = roles.iter().map(|role| (*role).to_owned()).collect();
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state_path.join(".ryeos/node/auth/authorized_keys"),
        &fingerprint(subject),
        &public_key_text(subject)["ed25519:".len()..],
        &content,
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            expires_at: GrantExpiry::At(4_102_444_800),
            authorized_by: AuthorizedBy::principal_request(&granter, None),
            // The role's entries ask for a key held in a file; a key with no
            // stated custody holds none of them.
            issued: ryeos_node_runtime::identity::Issuance::admission(
                ryeos_node_runtime::grant_body::test_identity(),
                "admission:mcp-role-fixture",
            )
            .with_receiver_custody(ryeos_engine::trust::KeyCustody::File),
        },
        &fixture.node,
    )?;
    Ok(())
}

async fn execute(
    harness: &DaemonHarness,
    fixture: &FastFixture,
    signer: &Ed25519SigningKey,
    service: &str,
    parameters: serde_json::Value,
) -> (reqwest::StatusCode, serde_json::Value) {
    let body = serde_json::json!({
        "item_ref": service,
        "ref_bindings": {},
        "project_path": null,
        "parameters": parameters,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let response = signed_post(harness, &fixture.node, signer, "/execute", body)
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

#[tokio::test(flavor = "multi_thread")]
async fn a_key_with_a_narrowed_grant_is_refused_what_the_grant_does_not_name() {
    let client = Ed25519SigningKey::from_seed(&[91u8; 32]);
    let stranger = Ed25519SigningKey::from_seed(&[92u8; 32]);
    let (harness, fixture) = DaemonHarness::start_fast_with(
        |state_path, _user, fixture| {
            register_workflow_bundles(state_path, fixture)?;
            plant_grant(state_path, fixture, &client, &[READ_CAP])
        },
        |_| {},
    )
    .await
    .expect("daemon starts");

    // What the grant names works.
    let (status, json) = execute(
        &harness,
        &fixture,
        &client,
        "service:threads/list",
        serde_json::json!({ "limit": 1 }),
    )
    .await;
    assert!(status.is_success(), "{status} {json}");

    // What it does not name is refused by capability: granting authority,
    // and recording an endorsement.
    let (status, json) = execute(
        &harness,
        &fixture,
        &client,
        "service:identity/authorize-key",
        serde_json::json!({
            "public_key": public_key_text(&stranger),
            "label": "self-promotion",
            "scopes": [READ_CAP],
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{json}");
    let (status, json) = execute(
        &harness,
        &fixture,
        &client,
        "service:endorsements/record",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{json}");

    // The same refusals hold for any holder of the key, and the operator, who
    // holds the capabilities, is served.
    let (status, json) = execute(
        &harness,
        &fixture,
        &fixture.user,
        "service:endorsements/record",
        serde_json::json!({}),
    )
    .await;
    assert!(status.is_success(), "{status} {json}");
}

/// The role item the MCP server's key is told to hold, and the capabilities
/// the integration page names, read from their own files.
const MCP_ROLE_ITEM: &str =
    include_str!("../../../../../bundles/core/.ryeos/node/roles/mcp-server.yaml");
const MCP_INTERFACE_PAGE: &str = include_str!(
    "../../../../../bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/node/mcp-interface.md"
);

fn role_capabilities() -> std::collections::BTreeSet<String> {
    MCP_ROLE_ITEM
        .lines()
        .filter_map(|line| line.trim().strip_prefix("- name: "))
        .map(|name| name.trim().to_owned())
        .collect()
}

#[test]
fn the_page_names_exactly_the_capabilities_the_role_item_holds() {
    let on_the_page: std::collections::BTreeSet<String> = MCP_INTERFACE_PAGE
        .lines()
        .filter_map(|line| line.strip_prefix("- `ryeos.execute."))
        .filter_map(|rest| rest.strip_suffix('`'))
        .map(|name| format!("ryeos.execute.{name}"))
        .filter(|name| !name.contains('<'))
        .collect();
    let in_the_role = role_capabilities();
    assert_eq!(in_the_role.len(), 3, "{in_the_role:?}");
    assert_eq!(on_the_page, in_the_role);
    // Every one is held at scope own.
    assert_eq!(MCP_ROLE_ITEM.matches("    scope: own\n").count(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_granted_by_the_mcp_role_alone_reads_its_threads_and_is_refused_the_rest() {
    let client = Ed25519SigningKey::from_seed(&[93u8; 32]);
    let (harness, fixture) = DaemonHarness::start_fast_with(
        |state_path, _user, fixture| {
            register_workflow_bundles(state_path, fixture)?;
            plant_role_grant(state_path, fixture, &client, &["mcp-server"])
        },
        |_| {},
    )
    .await
    .expect("daemon starts");

    let (status, json) = execute(
        &harness,
        &fixture,
        &client,
        "service:threads/list",
        serde_json::json!({ "limit": 1 }),
    )
    .await;
    assert!(status.is_success(), "{status} {json}");

    for (service, parameters, capability) in [
        (
            "service:identity/authorize-key",
            serde_json::json!({
                "public_key": public_key_text(&client),
                "label": "self-promotion",
                "scopes": [READ_CAP],
            }),
            "ryeos.execute.service.identity/authorize-key",
        ),
        (
            "service:endorsements/record",
            serde_json::json!({}),
            "ryeos.execute.service.endorsements/record",
        ),
        (
            "service:threads/cancel",
            serde_json::json!({ "thread_id": "T-absent" }),
            "ryeos.execute.service.threads/cancel",
        ),
    ] {
        let (status, json) = execute(&harness, &fixture, &client, service, parameters).await;
        assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{service}: {json}");
        assert!(
            json.to_string().contains(capability),
            "{service} names the missing capability: {json}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_naming_a_role_the_node_does_not_have_gives_nothing() {
    let client = Ed25519SigningKey::from_seed(&[94u8; 32]);
    let (harness, fixture) = DaemonHarness::start_fast_with(
        |state_path, _user, fixture| {
            register_workflow_bundles(state_path, fixture)?;
            plant_role_grant(state_path, fixture, &client, &["no-such-role"])
        },
        |_| {},
    )
    .await
    .expect("daemon starts");
    let (status, json) = execute(
        &harness,
        &fixture,
        &client,
        "service:threads/list",
        serde_json::json!({ "limit": 1 }),
    )
    .await;
    assert!(
        !status.is_success(),
        "an unknown role gave access: {status} {json}"
    );
}
