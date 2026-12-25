//! `service:identity/grants/list` over a daemon's signed `/execute` route.
//!
//! The operator (the harness principal) lists every grant on the node and
//! sees the grant of a second planted key, with who granted it. That second
//! key, an ordinary principal holding the capability at scope own, lists the
//! grants and sees only its own row,
//! with a total that counts only that row and without the granting authority.
//! A grant label holding a node secret value is answered to the operator and
//! withheld from that principal by the node's secret floor.

use ryeosd::test_support as common;

use std::path::Path;

use anyhow::Result;
use base64::Engine as _;
use common::DaemonHarness;
use common::build_signed_headers_for_bytes;
use common::fast_fixture::{FastFixture, write_authorized_key_with_capabilities};
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

const LIST_CAP: &str = "ryeos.execute.service.identity/grants/list";

fn second_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x74_u8; 32])
}

fn typed_fingerprint(key: &Ed25519SigningKey) -> String {
    format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&key.public_key())
    )
}

/// The second key planted with the capability at scope any.
fn plant_second_key_at_scope_any(
    state_path: &Path,
    _user: &Path,
    fixture: &FastFixture,
) -> Result<()> {
    write_authorized_key_with_capabilities(
        state_path,
        &second_key(),
        &fixture.node,
        &[ryeos_node_runtime::grant_body::GrantCapability::any(
            LIST_CAP,
        )],
    )
}

fn plant_second_key(state_path: &Path, _user: &Path, fixture: &FastFixture) -> Result<()> {
    write_authorized_key_with_capabilities(
        state_path,
        &second_key(),
        &fixture.node,
        &[own_list_capability()],
    )
}

/// The capability to list, held at scope own: the key reaches the grants of
/// keys with its own owner and no other.
fn own_list_capability() -> ryeos_node_runtime::grant_body::GrantCapability {
    ryeos_node_runtime::grant_body::GrantCapability {
        scope: ryeos_node_runtime::grant_body::GrantScope::Own,
        ..ryeos_node_runtime::grant_body::GrantCapability::any(LIST_CAP)
    }
}

async fn list_as_second_key(
    harness: &DaemonHarness,
    params: Value,
) -> Result<(reqwest::StatusCode, Value)> {
    let path = "/execute";
    let bytes = serde_json::to_vec(&json!({
        "item_ref": "service:identity/grants/list",
        "ref_bindings": {},
        "project_path": null,
        "parameters": params,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    }))?;
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{path}", harness.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in build_signed_headers_for_bytes(
        &second_key(),
        &common::fast_fixture::node_signing_key(),
        "POST",
        path,
        &bytes,
    ) {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    let value = response.json().await.unwrap_or_else(|_| json!({}));
    Ok((status, value))
}

fn row_of<'a>(answer: &'a Value, fingerprint: &str) -> Option<&'a Value> {
    answer["rows"]
        .as_array()?
        .iter()
        .find(|row| row["fingerprint"] == json!(fingerprint))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_operator_lists_every_grant_and_a_second_key_only_its_own() -> Result<()> {
    let (harness, _fixture) = DaemonHarness::start_fast_with(plant_second_key, |_| {}).await?;
    let planted = typed_fingerprint(&second_key());

    let (status, body) = harness
        .post_execute("service:identity/grants/list", ".", json!({}))
        .await?;
    assert!(status.is_success(), "{status} {body}");
    let all = &body["result"];
    assert_eq!(all["schema"], "ryeos.read.identity.grants.list/v1", "{all}");
    assert_eq!(all["coverage"]["state"], "complete", "{all}");
    let rows = all["rows"].as_array().expect("rows");
    assert!(
        rows.len() >= 2,
        "the operator's and the planted grant: {all}"
    );
    assert_eq!(all["page"]["total"], json!(rows.len()), "{all}");
    let planted_row = row_of(all, &planted)
        .unwrap_or_else(|| panic!("the operator does not see the planted grant: {all}"));
    assert_eq!(planted_row["state"], "current", "{planted_row}");
    assert_eq!(planted_row["label"], "fast-fixture-authorized-key");
    assert!(planted_row["issued"]["kind"].is_string(), "{planted_row}");
    let fingerprints: Vec<&str> = rows
        .iter()
        .filter_map(|row| row["fingerprint"].as_str())
        .collect();
    let mut sorted = fingerprints.clone();
    sorted.sort_unstable();
    assert_eq!(fingerprints, sorted, "rows are ordered by fingerprint");

    let (status, body) = list_as_second_key(&harness, json!({})).await?;
    assert!(status.is_success(), "{status} {body}");
    let own = &body["result"];
    let rows = own["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 1, "only its own grant: {own}");
    assert_eq!(rows[0]["fingerprint"], json!(planted), "{own}");
    assert_eq!(rows[0]["state"], "current", "{own}");
    assert_eq!(
        own["page"]["total"], 1,
        "the total counts its own rows: {own}"
    );
    let text = own.to_string();
    for withheld in ["\"issued\"", "public_key"] {
        assert!(
            !text.contains(withheld),
            "{withheld} reached a principal: {own}"
        );
    }
    Ok(())
}

/// The scope the capability is held at decides what a key sees, not who it
/// is: a key that is not the node's own, holding the capability at scope
/// any, lists every grant.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_key_holding_the_capability_at_scope_any_lists_every_grant() -> Result<()> {
    let (harness, _fixture) =
        DaemonHarness::start_fast_with(plant_second_key_at_scope_any, |_| {}).await?;
    let planted = typed_fingerprint(&second_key());

    let (status, body) = harness
        .post_execute("service:identity/grants/list", ".", json!({}))
        .await?;
    assert!(status.is_success(), "{status} {body}");
    let all_rows = body["result"]["rows"].as_array().expect("rows").len();
    assert!(all_rows >= 2, "{body}");

    let (status, body) = list_as_second_key(&harness, json!({})).await?;
    assert!(status.is_success(), "{status} {body}");
    let all = &body["result"];
    let rows = all["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), all_rows, "every grant on the node: {all}");
    assert!(row_of(all, &planted).is_some(), "its own grant: {all}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_limit_out_of_range_is_a_typed_refusal() -> Result<()> {
    let (harness, _fixture) = DaemonHarness::start_fast_with(plant_second_key, |_| {}).await?;
    for limit in [0, 201] {
        let (status, body) = harness
            .post_execute("service:identity/grants/list", ".", json!({"limit": limit}))
            .await?;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body.to_string().contains("grants_limit_out_of_range"),
            "{body}"
        );
    }
    Ok(())
}

/// A node secret value that is also the second key's grant label.
const LABEL_SECRET: &str = "grants-label-node-secret-41c7";

/// The second key's grant, labelled with [`LABEL_SECRET`], and the same value
/// sealed in the node's vault so the secret floor holds it.
fn plant_secret_label(state_path: &Path, _user: &Path, fixture: &FastFixture) -> Result<()> {
    let public = lillux::vault::read_public_key(
        &state_path
            .join(ryeos_engine::AI_DIR)
            .join("node")
            .join("vault")
            .join("public_key.pem"),
    )?;
    ryeos_app::vault::write_sealed_secrets(
        &ryeos_app::vault::default_sealed_store_path(state_path),
        &public,
        &std::collections::HashMap::from([(
            "GRANTS_LABEL_SECRET".to_owned(),
            LABEL_SECRET.to_owned(),
        )]),
    )?;
    let subject = second_key().public_key();
    let node = lillux::signature::compute_fingerprint(&fixture.node.public_key());
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state_path
            .join(ryeos_engine::AI_DIR)
            .join("node")
            .join("auth")
            .join("authorized_keys"),
        &lillux::signature::compute_fingerprint(&subject),
        &base64::engine::general_purpose::STANDARD.encode(subject.raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent {
            capabilities: vec![own_list_capability()],
            ..ryeos_node_runtime::identity::GrantContent::for_tests(LABEL_SECRET, &[])
        },
        common::fast_fixture::FAST_FIXTURE_TIME,
        &ryeos_node_runtime::identity::GrantTerms {
            expires_at: ryeos_node_runtime::identity::GrantExpiry::At(4_102_444_800),
            authorized_by: ryeos_node_runtime::identity::AuthorizedBy::principal_request(
                &node, None,
            ),
            issued: ryeos_node_runtime::identity::Issuance::admission(
                ryeos_node_runtime::grant_body::test_identity(),
                "test-fixture",
            ),
        },
        &fixture.node,
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_label_holding_a_node_secret_is_withheld_from_a_principal() -> Result<()> {
    let (harness, _fixture) = DaemonHarness::start_fast_with(plant_secret_label, |_| {}).await?;
    let planted = typed_fingerprint(&second_key());

    // The operator is answered, label and all.
    let (status, body) = harness
        .post_execute("service:identity/grants/list", ".", json!({}))
        .await?;
    assert!(status.is_success(), "{status} {body}");
    let row = row_of(&body["result"], &planted)
        .unwrap_or_else(|| panic!("the operator does not see the planted grant: {body}"));
    assert_eq!(row["label"], LABEL_SECRET, "{row}");

    // The principal's own row carries the label, so its whole answer is
    // withheld by the secret floor, and the value never reaches it.
    let (status, body) = list_as_second_key(&harness, json!({})).await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    let text = body.to_string();
    assert!(text.contains("secret_floor_withheld"), "{body}");
    assert!(
        !text.contains(LABEL_SECRET),
        "the secret reached a principal: {body}"
    );
    Ok(())
}
