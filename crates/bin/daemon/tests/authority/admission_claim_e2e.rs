//! A claim of a minted admission token on a running node: a person with no key
//! on the node yet claims over HTTP, the claim is admitted, the grant it
//! issues is on the node, and no run is recorded for it (the claim acts for no
//! identity, so the claim service records no thread and its authority-log act
//! is its record).

use ryeosd::test_support as common;

use base64::Engine as _;
use common::DaemonHarness;
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

const TOKEN: &str = "admission-claim-e2e-token";
const SCOPES: &[&str] = &[
    "ryeos.execute.service.objects/has",
    "ryeos.execute.service.objects/put",
    "ryeos.execute.service.objects/get",
    "ryeos.execute.service.system/push-head",
];

/// Two policy sections a node needs to admit a key by token: `hosted` turns
/// admission on and bounds a token's life, and `caller_roles` names the most
/// a token's role may hold (the shipped `core` profile names none).
fn enable_admission(
    state_path: &std::path::Path,
    fixture: &common::fast_fixture::FastFixture,
) -> anyhow::Result<()> {
    for (section, doc) in [
        (
            "hosted",
            json!({
                "schema": 1,
                "admission_enabled": true,
                "admission_token_ttl_secs": 600,
                "allow_loopback_http": true,
            }),
        ),
        (
            "caller_roles",
            json!({
                "schema": 1,
                "no_key": "no-key",
                "unknown_key": { "token": "full", "listed": null, "open": null },
            }),
        ),
    ] {
        std::fs::write(
            state_path.join(format!(".ryeos/node/policies/{section}.yaml")),
            lillux::signature::sign_content_at(
                &serde_yaml::to_string(&doc)?,
                &fixture.node,
                "#",
                None,
                common::fast_fixture::FAST_FIXTURE_TIME,
            ),
        )?;
    }
    Ok(())
}

fn token_file(state_path: &std::path::Path) -> std::path::PathBuf {
    state_path
        .join(".ryeos/node/admission/tokens")
        .join(format!(
            "{}.toml",
            lillux::cas::sha256_hex(TOKEN.as_bytes())
        ))
}

/// A token the operator minted, as `ryeos admission-token` writes it: the
/// node signs the file, and the minting identity is the operator's.
fn plant_token(
    state_path: &std::path::Path,
    operator: &Ed25519SigningKey,
    names_key: bool,
) -> anyhow::Result<()> {
    let identity = ryeos_node_runtime::identity::NodeIdentity::load(
        &state_path.join(".ryeos/node/identity/private_key.pem"),
    )?;
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(state_path)?;
    let minter = ryeos_node_runtime::identity::identity_of_key(
        &trust,
        &format!(
            "fp:{}",
            lillux::signature::compute_fingerprint(&operator.public_key())
        ),
    )?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    // A token a request minted records the key; the node's own names none.
    let minted_key = if names_key {
        format!(
            "minted_key = \"fp:{}\"\n",
            lillux::signature::compute_fingerprint(&operator.public_key())
        )
    } else {
        String::new()
    };
    let doc = format!(
        "version = 5\nminted_by = \"{minter}\"\n{minted_key}class = \"remote_node\"\nrole = \"full\"\ntoken_hash = \"{}\"\nscopes = [{}]\nissued_at_unix = {now}\nttl_secs = 600\nexpires_at_unix = {}\n",
        lillux::cas::sha256_hex(TOKEN.as_bytes()),
        SCOPES
            .iter()
            .map(|scope| format!("\"{scope}\""))
            .collect::<Vec<_>>()
            .join(", "),
        now + 600,
    );
    let path = token_file(state_path);
    std::fs::create_dir_all(path.parent().expect("tokens dir"))?;
    std::fs::write(
        path,
        ryeos_node_runtime::identity::sign_node_toml(&doc, &identity),
    )?;
    Ok(())
}

fn claim_body(state_path: &std::path::Path, claimant: &Ed25519SigningKey) -> anyhow::Result<Value> {
    let identity = ryeos_node_runtime::identity::NodeIdentity::load(
        &state_path.join(".ryeos/node/identity/private_key.pem"),
    )?;
    let public_key = format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(claimant.public_key().raw_bytes())
    );
    let origin_site_id = "site:claimant-fixture";
    let signed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let nonce = "admission-claim-e2e-nonce";
    // The node signs over the scopes in sorted order.
    let mut scopes: Vec<String> = SCOPES.iter().map(|scope| (*scope).to_owned()).collect();
    scopes.sort();
    let claim = ryeos_api::handlers::admission_claim::claim_string(
        &identity.principal_id(),
        &lillux::cas::sha256_hex(TOKEN.as_bytes()),
        ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::RemoteNode,
        &public_key,
        Some(origin_site_id),
        &scopes,
        signed_at,
        nonce,
        Some(ryeos_node_runtime::condition::KeyCustody::File),
    );
    let signature = claimant.sign(lillux::cas::sha256_hex(claim.as_bytes()).as_bytes());
    Ok(json!({
        "protocol_version": 4,
        "principal_class": "remote_node",
        "token": TOKEN,
        "public_key": public_key,
        "origin_site_id": origin_site_id,
        "scopes": scopes,
        "signed_at": signed_at,
        "nonce": nonce,
        "custody": "file",
        "signature": base64::engine::general_purpose::STANDARD.encode(signature.as_bytes()),
    }))
}

async fn post_claim(h: &DaemonHarness, body: &Value) -> (u16, bool, Value) {
    let response = reqwest::Client::new()
        .post(format!("http://{}/admission/claim", h.bind))
        .json(body)
        .send()
        .await
        .expect("claim request");
    let status = response.status().as_u16();
    let has_thread_header = response.headers().contains_key("x-ryeos-thread-id");
    let text = response.text().await.expect("claim body");
    (
        status,
        has_thread_header,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

async fn claim_on_a_running_node(minted_by_node: bool) {
    let (mut h, _fixture) = DaemonHarness::start_fast_core_only_with(|state_path, _, fixture| {
        enable_admission(state_path, fixture)?;
        common::fast_fixture::log_genesis_for_operator(state_path)?;
        plant_token(
            state_path,
            if minted_by_node {
                &fixture.node
            } else {
                &fixture.user
            },
            !minted_by_node,
        )
    })
    .await
    .expect("start the node");
    let claimant = Ed25519SigningKey::generate();
    let body = claim_body(&h.state_path, &claimant).expect("sign the claim");

    let (status, has_thread_header, answer) = post_claim(&h, &body).await;
    assert_eq!(
        status,
        200,
        "the claim is admitted: {answer}\ndaemon stderr:\n{}",
        h.stderr_tail(60)
    );
    assert!(
        !has_thread_header,
        "a claim records no run, so its answer names no thread: {answer}"
    );
    assert!(
        !token_file(&h.state_path).exists(),
        "the claimed token is spent"
    );

    // The same token claimed again is refused, and still names no run.
    let (again, again_header, refused) = post_claim(&h, &body).await;
    assert_ne!(again, 200, "a spent token is not claimed twice: {refused}");
    assert!(!again_header);

    h.kill_daemon().await.expect("stop the node");
    let store = common::open_stopped_node_store(&h.state_path).expect("open the stopped store");
    let claim_runs: Vec<_> = store
        .list_threads_filtered(500, None)
        .expect("list every thread")
        .into_iter()
        .filter(|thread| thread.item_ref.contains("admission/claim"))
        .collect();
    assert!(
        claim_runs.is_empty(),
        "the claim stored no thread: {claim_runs:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_the_operator_minted_is_claimed_on_a_running_node_and_the_claim_records_no_run() {
    claim_on_a_running_node(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_the_node_minted_is_claimed_on_a_running_node_and_the_claim_records_no_run() {
    claim_on_a_running_node(true).await;
}
