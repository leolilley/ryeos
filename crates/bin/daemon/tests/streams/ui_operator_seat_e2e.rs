//! The configured operator's own browser seat over real HTTP (ruling 1.250).
//!
//! The operator mints a seat for itself (no hosted principal) with its signed
//! key, activates it in the browser way and reads the shipped Home's approvals
//! source through `/ui/api/invocations/dispatch`. The operator-only read
//! checks the operator before it looks the chain up, so an unknown chain is
//! answered 404 `not_found`: the operator check passed. The same key's
//! hosted-lane seat (the launch names the operator as the hosted principal)
//! reaches the same read and is refused 403 `service_refused`, the answer a
//! non-operator is given.
//!
//! The in-process tests in `ryeos-ui` (operator_seat_class.rs) cover the
//! rotation, linked-key, register-folder and planted-secret legs; this test is
//! the one that shows the class through the HTTP routes and the signed mint.

use ryeosd::test_support as common;

use common::DaemonHarness;
use common::fast_fixture::{FastFixture, register_config_fixture_bundle};
use reqwest::StatusCode;
use serde_json::{Value, json};

pub(super) async fn cookie_request(
    harness: &DaemonHarness,
    method: reqwest::Method,
    path: &str,
    session_id: &str,
    body: Option<Value>,
) -> anyhow::Result<(StatusCode, Value)> {
    let mut request = reqwest::Client::new()
        .request(method, format!("http://{}{path}", harness.bind))
        .header("cookie", format!("ryeos_session={session_id}"));
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await?;
    let status = response.status();
    let body = response.json().await.unwrap_or(Value::Null);
    Ok((status, body))
}

pub(super) async fn activate_launch(launch_url: &str) -> anyhow::Result<String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let response = client.get(launch_url).send().await?;
    anyhow::ensure!(
        response.status() == StatusCode::SEE_OTHER,
        "launch activation must redirect, got {}",
        response.status()
    );
    let set_cookie = response
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .ok_or_else(|| anyhow::anyhow!("launch activation set no cookie"))?
        .to_str()?
        .to_owned();
    set_cookie
        .split(';')
        .find_map(|part| part.trim().strip_prefix("ryeos_session="))
        .map(str::to_owned)
        .ok_or_else(|| anyhow::anyhow!("no ryeos_session cookie in `{set_cookie}`"))
}

pub(super) async fn claim_producer(
    harness: &DaemonHarness,
    session_id: &str,
    root: &Value,
) -> anyhow::Result<Value> {
    let post = |body: Value| {
        cookie_request(
            harness,
            reqwest::Method::POST,
            "/ui/api/session/seat/open",
            session_id,
            Some(body),
        )
    };
    let mut prepare = root.clone();
    prepare["action"] = json!("prepare");
    prepare["creation_request_id"] = json!(uuid::Uuid::new_v4().to_string());
    let (status, prepared) = post(prepare).await?;
    anyhow::ensure!(status == StatusCode::OK, "prepare: {status} {prepared}");
    let (status, observed) = post(json!({
        "action": "observe",
        "presentation_id": prepared["presentation_id"],
        "thread_id": prepared["thread_id"],
        "chain_root_id": prepared["chain_root_id"],
    }))
    .await?;
    anyhow::ensure!(status == StatusCode::OK, "observe: {status} {observed}");
    let observed: ryeos_client_base::ui::UiPresentationProducerObservation =
        serde_json::from_value(observed)?;
    let mut claim = ryeos_client_base::ui::UiSeatControlRequest::Claim {
        schema: 2,
        operation_id: String::new(),
        presentation_id: observed.presentation_id,
        thread_id: observed.thread_id,
        chain_root_id: observed.chain_root_id,
        predecessor: observed.control_predecessor,
        intent_nonce: uuid::Uuid::new_v4().to_string(),
        claim: ryeos_client_base::ui::UiSeatProducerClaim::Fresh,
    };
    claim
        .assign_identity()
        .map_err(|error| anyhow::anyhow!("derive claim identity: {error}"))?;
    let (status, claimed) = post(serde_json::to_value(claim)?).await?;
    anyhow::ensure!(status == StatusCode::OK, "claim: {status} {claimed}");
    Ok(json!({
        "presentation_id": claimed["presentation_id"],
        "thread_id": claimed["thread_id"],
        "producer_incarnation": claimed["producer_incarnation"],
    }))
}

/// Mint the shipped presentation with the operator's signed key, activate it,
/// claim its producer, and read the Home's approvals source for a chain that
/// does not exist. Returns the dispatch status and body.
async fn approvals_read(
    harness: &DaemonHarness,
    user_principal_id: Option<String>,
) -> anyhow::Result<(StatusCode, Value)> {
    let mut body = json!({
        "ui_binding_contract_revision": ryeos_ui::UI_BINDING_CONTRACT_REVISION,
        "root_ref": "config:ryeos/ui/presentation",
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
    let home = current["binding_attachments"]
        .as_array()
        .expect("session lists its attachments")
        .iter()
        .find(|attachment| attachment["root_ref"] == "surface:ryeos/ui/base-observe")
        .cloned()
        .expect("the shipped presentation opens the observation Home");
    cookie_request(
        harness,
        reqwest::Method::POST,
        "/ui/api/invocations/dispatch",
        &session_id,
        Some(json!({
            "producer": producer,
            "binding": {
                "binding_attachment_id": home["binding_attachment_id"],
                "binding_generation": home["binding_generation"],
                "binding_digest": home["binding_digest"],
                "coordinate": {"kind": "source", "view_ref": "view:ryeos/work/approvals", "channel": "default"},
                "payload": {"kind": "source_parameters", "params": {"chain_root_id": "T-no-such-chain"}},
            },
        })),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_operators_own_seat_passes_the_operator_check_over_http_and_its_hosted_lane_seat_does_not()
-> anyhow::Result<()> {
    let (harness, fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {}).await?;
    let operator = format!("fp:{}", fixture.user_fp());

    let (status, answer) = approvals_read(&harness, None).await?;
    assert_eq!(status, StatusCode::NOT_FOUND, "own seat: {answer}");
    assert!(
        answer.to_string().contains("not_found"),
        "the operator's own seat is past the operator check: {answer}"
    );

    let (status, answer) = approvals_read(&harness, Some(operator)).await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "hosted-lane seat: {answer}");
    assert!(
        answer.to_string().contains("service_refused"),
        "the hosted-lane seat of the operator's key is refused: {answer}"
    );
    Ok(())
}

const ASSISTANT: &str = "surface:ryeos/ui/assistant";
const ASSISTANT_SEAT_CONFIG: &str = "config:test/assistant-seat";

/// A seat is opened from a shared presentation config: this one, in a
/// publisher-signed fixture bundle, opens the assistant Surface, whose
/// approvals view carries the Decline act (the shipped Home is observation
/// only, so its acts compile out).
fn plant_assistant_seat_config(
    state_path: &std::path::Path,
    fixture: &FastFixture,
) -> anyhow::Result<()> {
    register_config_fixture_bundle(
        state_path,
        "fixture-assistant-seat-config",
        fixture,
        |root| {
            let body = format!(
                "category: test\nversion: '1'\nshared_presentation:\n  schema: 2\n  title: Assistant seat\n  launcher: launch\n  dialogs:\n    - id: launch\n      title: Launch\n      view: 'view:ryeos/ui/launcher'\n  capabilities:\n    sources: []\n    affordances: []\n  initial_surfaces:\n    - id: assistant\n      title: Assistant\n      surface: {}\n",
                serde_json::to_string(ASSISTANT)?
            );
            let path = root.join(".ryeos/config/test/assistant-seat.yaml");
            std::fs::create_dir_all(path.parent().expect("config parent"))?;
            std::fs::write(
                path,
                lillux::signature::sign_content(&body, &fixture.publisher, "#", None),
            )?;
            Ok(())
        },
    )
}

/// Mint the assistant seat with the operator's signed key (no hosted
/// principal: the operator's own projectless seat), activate it, claim its
/// producer, and Decline an approval of a chain that does not exist.
async fn assistant_decline(harness: &DaemonHarness) -> anyhow::Result<(StatusCode, Value)> {
    let (status, minted) = harness
        .post_json(
            "/ui/api/launch/mint",
            json!({
                "ui_binding_contract_revision": ryeos_ui::UI_BINDING_CONTRACT_REVISION,
                "root_ref": ASSISTANT_SEAT_CONFIG,
            }),
        )
        .await?;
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
    let assistant = current["binding_attachments"]
        .as_array()
        .expect("session lists its attachments")
        .iter()
        .find(|attachment| attachment["root_ref"] == ASSISTANT)
        .cloned()
        .expect("the seat opens the assistant Surface");
    cookie_request(
        harness,
        reqwest::Method::POST,
        "/ui/api/invocations/dispatch",
        &session_id,
        Some(json!({
            "producer": producer,
            "binding": {
                "binding_attachment_id": assistant["binding_attachment_id"],
                "binding_generation": assistant["binding_generation"],
                "binding_digest": assistant["binding_digest"],
                "coordinate": {"kind": "affordance", "view_ref": "view:ryeos/work/approvals", "affordance_id": "decline"},
                "payload": {"kind": "selection", "record": {
                    "chain_root_id": "T-no-such-chain",
                    "approval_id": "no-such-approval",
                    "request_digest": format!("sha256:{}", "00".repeat(32)),
                    "option_set_digest": format!("sha256:{}", "00".repeat(32)),
                    "state": "pending"
                }},
            },
        })),
    )
    .await
}

/// Ruling 1.254: a recorded service act from the operator's own projectless
/// seat runs under explicit projectless authority. The seat holds no
/// ryeos.write.project.live, and its Decline still reaches resolve-approval:
/// the approval does not exist, so it is answered 404 `not_found`, never 403
/// `capability_required`.
#[tokio::test(flavor = "multi_thread")]
async fn the_operators_projectless_decline_reaches_the_resolver_without_live_project_write()
-> anyhow::Result<()> {
    let (harness, _fixture) = DaemonHarness::start_fast_with(
        |state_path: &std::path::Path, _user: &std::path::Path, fixture: &FastFixture| {
            plant_assistant_seat_config(state_path, fixture)
        },
        |_| {},
    )
    .await?;
    let (status, answer) = assistant_decline(&harness).await?;
    assert!(
        !answer.to_string().contains("capability_required"),
        "a projectless service act needs no live-project write: {status} {answer}\n{}",
        harness.stderr_tail(40)
    );
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "decline: {answer}\n{}",
        harness.stderr_tail(40)
    );
    assert!(
        answer.to_string().contains("not_found"),
        "the Decline reached the resolver: {answer}"
    );
    Ok(())
}
