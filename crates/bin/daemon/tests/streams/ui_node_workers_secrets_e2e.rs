//! The Node Surface's Workers and Secrets tabs over real HTTP.
//!
//! The node's sealed vault holds one random value per run under a name whose
//! ceiling names the configured operator. The operator mints its own seat on
//! the Node Surface with its signed key, activates it in the browser way and
//! dispatches every source the two tabs bind through
//! `/ui/api/invocations/dispatch`: the worker sessions, the credential
//! profiles and the vault names are answered, the names list carries the
//! planted name, and no answer carries its value. The asks read passes the
//! operator check and answers 404 `not_found` for a chain that does not
//! exist. The same key's hosted-lane seat (the launch names the operator as
//! the hosted principal) is refused 403 `service_refused` on the
//! operator-only reads, the answer a non-operator is given, and is never
//! handed the value either. The Decline's legs are their own test, ignored
//! until the ruling on recorded acts from a browser seat lands.
//!
//! The in-process tests in `ryeos-ui` (node_workers_secrets.rs) cover the
//! member whose class admits the Surface and the linked device's key; this
//! test is the one that shows the tabs through the HTTP routes and the signed
//! mint.

use std::collections::HashMap;
use std::path::Path;

use ryeosd::test_support as common;

use common::DaemonHarness;
use common::fast_fixture::{FastFixture, register_config_fixture_bundle};
use reqwest::StatusCode;
use serde_json::{Value, json};

use super::ui_operator_seat_e2e::{activate_launch, claim_producer, cookie_request};

const NODE: &str = "surface:ryeos/ui/node";
const SECRET_NAME: &str = "UI_NODE_E2E_PLANTED_KEY";
/// A seat is opened from a shared presentation config: this one, planted in a
/// publisher-signed fixture bundle, opens the Node Surface as its one Surface.
const NODE_SEAT_CONFIG: &str = "config:test/node-seat";

fn plant_node_seat_config(state_path: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    register_config_fixture_bundle(state_path, "fixture-node-seat-config", fixture, |root| {
        let body = format!(
            "category: test\nversion: '1'\nshared_presentation:\n  schema: 2\n  title: Node seat\n  launcher: launch\n  dialogs:\n    - id: launch\n      title: Launch\n      view: 'view:ryeos/ui/launcher'\n  capabilities:\n    sources: []\n    affordances: []\n  initial_surfaces:\n    - id: node\n      title: Node\n      surface: {}\n",
            serde_json::to_string(NODE)?
        );
        let path = root.join(".ryeos/config/test/node-seat.yaml");
        std::fs::create_dir_all(path.parent().expect("config parent"))?;
        std::fs::write(
            path,
            lillux::signature::sign_content(&body, &fixture.publisher, "#", None),
        )?;
        Ok(())
    })
}

fn plant_sealed_vault_secrets(
    state_path: &Path,
    secrets: &HashMap<String, String>,
) -> anyhow::Result<()> {
    let vault_dir = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault");
    let sk = lillux::vault::VaultSecretKey::generate();
    lillux::vault::write_secret_key(&vault_dir.join("private_key.pem"), &sk)?;
    let pk = sk.public_key();
    lillux::vault::write_public_key(&vault_dir.join("public_key.pem"), &pk)?;
    let store_path = ryeos_app::vault::default_sealed_store_path(state_path);
    ryeos_app::vault::write_sealed_secrets(&store_path, &pk, secrets)?;
    Ok(())
}

/// Replace the node-signed `sealed_vault_names` section so that `operator` is
/// the only recipient and writer of the planted name.
fn write_sealed_vault_names(
    state_path: &Path,
    node: &lillux::crypto::SigningKey,
    operator: &str,
) -> anyhow::Result<()> {
    let list = json!({"principals": [operator], "capabilities": []});
    let body = serde_yaml::to_string(&json!({
        "schema": 1,
        "names": [{"name": SECRET_NAME, "recipients": list, "writers": list}],
    }))?;
    let signed = lillux::signature::sign_content(&body, node, "#", None);
    std::fs::write(
        state_path.join(".ryeos/node/policies/sealed_vault_names.yaml"),
        signed,
    )?;
    Ok(())
}

/// A seat on the Node Surface, opened and claimed the way a browser does.
struct NodeSeat {
    session_id: String,
    producer: Value,
    attachment: Value,
}

async fn open_node_seat(
    harness: &DaemonHarness,
    user_principal_id: Option<String>,
) -> anyhow::Result<NodeSeat> {
    let mut body = json!({
        "ui_binding_contract_revision": ryeos_ui::UI_BINDING_CONTRACT_REVISION,
        "root_ref": NODE_SEAT_CONFIG,
    });
    if let Some(principal) = user_principal_id {
        body["user_principal_id"] = json!(principal);
    }
    let (status, minted) = harness.post_json("/ui/api/launch/mint", body).await?;
    anyhow::ensure!(status == StatusCode::OK, "mint: {status} {minted}");
    let root = json!({
        "binding_attachment_id": minted["attachment"]["binding_attachment_id"],
        "binding_generation": minted["attachment"]["binding_generation"],
        "binding_digest": minted["attachment"]["binding_digest"],
    });
    let session_id = activate_launch(minted["launch_url"].as_str().expect("launch url")).await?;
    let producer = claim_producer(harness, &session_id, &root).await?;
    let (status, current) = cookie_request(
        harness,
        reqwest::Method::GET,
        "/ui/api/session/current",
        &session_id,
        None,
    )
    .await?;
    anyhow::ensure!(status == StatusCode::OK, "session: {status} {current}");
    let current = current.get("result").cloned().unwrap_or(current);
    let attachment = current["binding_attachments"]
        .as_array()
        .expect("session lists its attachments")
        .iter()
        .find(|attachment| attachment["root_ref"] == NODE)
        .cloned()
        .expect("the seat opens the Node Surface");
    Ok(NodeSeat {
        session_id,
        producer,
        attachment,
    })
}

async fn dispatch(
    harness: &DaemonHarness,
    seat: &NodeSeat,
    coordinate: Value,
    payload: Value,
) -> anyhow::Result<(StatusCode, Value)> {
    cookie_request(
        harness,
        reqwest::Method::POST,
        "/ui/api/invocations/dispatch",
        &seat.session_id,
        Some(json!({
            "producer": seat.producer,
            "binding": {
                "binding_attachment_id": seat.attachment["binding_attachment_id"],
                "binding_generation": seat.attachment["binding_generation"],
                "binding_digest": seat.attachment["binding_digest"],
                "coordinate": coordinate,
                "payload": payload,
            },
        })),
    )
    .await
}

fn source(view_ref: &str, params: Value) -> (Value, Value) {
    (
        json!({"kind": "source", "view_ref": view_ref, "channel": "default"}),
        json!({"kind": "source_parameters", "params": params}),
    )
}

fn asks() -> (Value, Value) {
    source(
        "view:ryeos/node/workers/asks",
        json!({"chain_root_id": "T-no-such-chain"}),
    )
}

fn decline() -> (Value, Value) {
    (
        json!({
            "kind": "affordance",
            "view_ref": "view:ryeos/node/workers/asks",
            "affordance_id": "decline"
        }),
        json!({"kind": "selection", "record": {
            "chain_root_id": "T-no-such-chain",
            "approval_id": "no-such-approval",
            "request_digest": format!("sha256:{}", "00".repeat(32)),
            "option_set_digest": format!("sha256:{}", "00".repeat(32)),
            "state": "pending"
        }}),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn the_operators_node_seat_reads_the_workers_and_secrets_tabs_over_http_and_never_a_value()
-> anyhow::Result<()> {
    let planted = format!("planted-{}", uuid::Uuid::new_v4().simple());
    let planted_for_plant = planted.clone();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            plant_node_seat_config(state_path, fixture)?;
            plant_sealed_vault_secrets(
                state_path,
                &HashMap::from([(SECRET_NAME.to_owned(), planted_for_plant.clone())]),
            )?;
            write_sealed_vault_names(
                state_path,
                &fixture.node,
                &format!("fp:{}", fixture.user_fp()),
            )
        };
    let (harness, fixture) = DaemonHarness::start_fast_with(plant, |_| {}).await?;
    let operator = format!("fp:{}", fixture.user_fp());

    // The operator's own seat. Every leg is dispatched before any is judged,
    // so a refusal shows next to what the other legs answered.
    let own = open_node_seat(&harness, None).await?;
    let mut answers = Vec::new();
    for (what, (coordinate, payload)) in [
        ("asks", asks()),
        (
            "sessions",
            source("view:ryeos/node/workers/sessions", json!({})),
        ),
        (
            "credential profiles",
            source("view:ryeos/node/credential-profiles", json!({})),
        ),
        ("secrets", source("view:ryeos/node/secrets", json!({}))),
    ] {
        let (status, answer) = dispatch(&harness, &own, coordinate, payload).await?;
        answers.push((what, status, answer));
    }
    let all = answers
        .iter()
        .map(|(what, status, answer)| format!("{what}: {status} {answer}"))
        .collect::<Vec<_>>()
        .join("\n");
    // The daemon withholds a refusal's detail from the caller; its own log
    // names the check, so a failure shows it beside the answers.
    let all = format!("{all}\n-- daemon stderr --\n{}", harness.stderr_tail(80));
    for (what, status, answer) in &answers {
        assert!(
            !answer.to_string().contains(&planted),
            "{what}: a vault value reached an answer"
        );
        match *what {
            "asks" => {
                assert_eq!(*status, StatusCode::NOT_FOUND, "own seat {what}:\n{all}");
                assert!(
                    answer.to_string().contains("not_found"),
                    "the operator's own seat is past the operator check for {what}:\n{all}"
                );
            }
            _ => assert_eq!(*status, StatusCode::OK, "own seat {what}:\n{all}"),
        }
    }
    assert!(
        answers
            .iter()
            .find(|(what, _, _)| *what == "secrets")
            .is_some_and(|(_, _, answer)| answer.to_string().contains(SECRET_NAME)),
        "the operator's secrets list names the planted secret:\n{all}"
    );

    // The same key's hosted-lane seat is answered as a non-operator.
    let hosted = open_node_seat(&harness, Some(operator)).await?;
    for (what, (coordinate, payload)) in [
        (
            "credential profiles",
            source("view:ryeos/node/credential-profiles", json!({})),
        ),
        ("asks", asks()),
    ] {
        let (status, answer) = dispatch(&harness, &hosted, coordinate, payload).await?;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "hosted-lane {what}: {answer}"
        );
        assert!(
            answer.to_string().contains("service_refused"),
            "the hosted-lane seat of the operator's key is refused {what}: {answer}"
        );
        assert!(
            !answer.to_string().contains(&planted),
            "{what}: a vault value reached an answer"
        );
    }
    let (coordinate, payload) = source("view:ryeos/node/secrets", json!({}));
    let (status, answer) = dispatch(&harness, &hosted, coordinate, payload).await?;
    assert_eq!(status, StatusCode::OK, "hosted-lane secrets: {answer}");
    assert!(
        !answer.to_string().contains(&planted),
        "the hosted-lane secrets list never carries a value"
    );
    Ok(())
}

/// The Node Surface's Decline from the same key's hosted-lane seat over
/// HTTP: answered as a non-operator, refused 403, and nothing executes (the
/// answer carries no thread and no result).
#[tokio::test(flavor = "multi_thread")]
async fn the_hosted_lane_decline_is_refused_and_runs_nothing() -> anyhow::Result<()> {
    let (harness, fixture) = DaemonHarness::start_fast_with(
        |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            plant_node_seat_config(state_path, fixture)
        },
        |_| {},
    )
    .await?;
    let operator = format!("fp:{}", fixture.user_fp());
    let hosted = open_node_seat(&harness, Some(operator)).await?;
    let (coordinate, payload) = decline();
    let (status, answer) = dispatch(&harness, &hosted, coordinate, payload).await?;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "hosted-lane decline: {answer}"
    );
    assert!(
        answer.get("thread").is_none() && answer.get("result").is_none(),
        "a refused Decline runs nothing: {answer}"
    );
    Ok(())
}

/// The Node Surface's Decline from the operator's own seat over HTTP: past
/// the operator check, an unknown chain answers `not_found`. Ignored until
/// U-114 (ruling 1.254 item 7) lands: today the dispatch requires
/// `ryeos.write.project.live` for every recorded act, which a projectless seat
/// lacks, so the act is refused `capability_required` before the approval
/// service runs.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "until U-114 (ruling 1.254 item 7): a projectless seat's recorded service act runs under explicit projectless authority"]
async fn the_node_surfaces_decline_passes_the_operator_check_over_http() -> anyhow::Result<()> {
    let (harness, _fixture) = DaemonHarness::start_fast_with(
        |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            plant_node_seat_config(state_path, fixture)
        },
        |_| {},
    )
    .await?;
    let own = open_node_seat(&harness, None).await?;
    let (coordinate, payload) = decline();
    let (status, answer) = dispatch(&harness, &own, coordinate, payload).await?;
    assert_eq!(status, StatusCode::NOT_FOUND, "own seat decline: {answer}");
    assert!(
        answer.to_string().contains("not_found"),
        "the operator's own seat is past the operator check: {answer}"
    );
    Ok(())
}
