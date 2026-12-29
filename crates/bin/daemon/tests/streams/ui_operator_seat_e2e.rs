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
//! The operator's own Node seat also registers a project over HTTP (decision
//! 158), which the same key's hosted-lane seat may not.
//!
//! The in-process tests in `ryeos-ui` (operator_seat_class.rs) cover the
//! rotation, linked-key, member, register-folder refusal and planted-secret
//! legs; this test is the one that shows the class through the HTTP routes
//! and the signed mint.

use ryeosd::test_support as common;

use common::DaemonHarness;
use common::fast_fixture::{FastFixture, register_config_fixture_bundle};
use reqwest::StatusCode;
use serde_json::{Value, json};

async fn cookie_request(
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

async fn activate_launch(launch_url: &str) -> anyhow::Result<String> {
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

async fn claim_producer(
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

/// A seat is opened from a shared presentation config, planted in a
/// publisher-signed fixture bundle, that opens one Surface. The assistant's
/// approvals view carries the Decline act and the Node Surface's projects view
/// carries register-project (the shipped Home is observation only, so its
/// acts compile out).
fn plant_seat_config(
    state_path: &std::path::Path,
    fixture: &FastFixture,
    bundle: &str,
    config: &str,
    surface: &str,
) -> anyhow::Result<()> {
    let id = config
        .strip_prefix("config:test/")
        .expect("a test seat config");
    register_config_fixture_bundle(state_path, bundle, fixture, |root| {
        let body = format!(
            "category: test\nversion: '1'\nshared_presentation:\n  schema: 2\n  title: Seat\n  launcher: launch\n  dialogs:\n    - id: launch\n      title: Launch\n      view: 'view:ryeos/ui/launcher'\n  capabilities:\n    sources: []\n    affordances: []\n  initial_surfaces:\n    - id: seat\n      title: Seat\n      surface: {}\n",
            serde_json::to_string(surface)?
        );
        let path = root.join(format!(".ryeos/config/test/{id}.yaml"));
        std::fs::create_dir_all(path.parent().expect("config parent"))?;
        std::fs::write(
            path,
            lillux::signature::sign_content(&body, &fixture.publisher, "#", None),
        )?;
        Ok(())
    })
}

fn plant_assistant_seat_config(
    state_path: &std::path::Path,
    fixture: &FastFixture,
) -> anyhow::Result<()> {
    plant_seat_config(
        state_path,
        fixture,
        "fixture-assistant-seat-config",
        ASSISTANT_SEAT_CONFIG,
        ASSISTANT,
    )
}

/// A seat that is minted, activated and has claimed its producer.
struct OpenSeat {
    session_id: String,
    producer: Value,
    attachment: Value,
}

/// Mint a seat from `config` with the operator's signed key (`hosted` names a
/// hosted principal; none is the operator's own projectless seat), activate
/// it, claim its producer and find the attachment for `surface`. A refused
/// mint is returned as the mint's own status and body.
async fn open_seat(
    harness: &DaemonHarness,
    config: &str,
    surface: &str,
    hosted: Option<String>,
) -> anyhow::Result<Result<OpenSeat, (StatusCode, Value)>> {
    let mut body = json!({
        "ui_binding_contract_revision": ryeos_ui::UI_BINDING_CONTRACT_REVISION,
        "root_ref": config,
    });
    if let Some(principal) = hosted {
        body["user_principal_id"] = json!(principal);
    }
    let (status, minted) = harness.post_json("/ui/api/launch/mint", body).await?;
    if status != StatusCode::OK {
        return Ok(Err((status, minted)));
    }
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
        .find(|attachment| attachment["root_ref"] == surface)
        .cloned()
        .unwrap_or_else(|| panic!("the seat opens {surface}"));
    Ok(Ok(OpenSeat {
        session_id,
        producer,
        attachment,
    }))
}

/// The body of one dispatch on a seat's attachment.
fn dispatch_body(seat: &OpenSeat, producer: Value, coordinate: Value, payload: Value) -> Value {
    json!({
        "producer": producer,
        "binding": {
            "binding_attachment_id": seat.attachment["binding_attachment_id"],
            "binding_generation": seat.attachment["binding_generation"],
            "binding_digest": seat.attachment["binding_digest"],
            "coordinate": coordinate,
            "payload": payload,
        },
    })
}

/// Mint a seat from `config`, claim its producer and dispatch one act on
/// `surface`. A refused mint is returned as the mint's own status and body.
async fn seat_act(
    harness: &DaemonHarness,
    config: &str,
    surface: &str,
    hosted: Option<String>,
    coordinate: Value,
    payload: Value,
) -> anyhow::Result<(StatusCode, Value)> {
    let seat = match open_seat(harness, config, surface, hosted).await? {
        Ok(seat) => seat,
        Err(refused) => return Ok(refused),
    };
    cookie_request(
        harness,
        reqwest::Method::POST,
        "/ui/api/invocations/dispatch",
        &seat.session_id,
        Some(dispatch_body(
            &seat,
            seat.producer.clone(),
            coordinate,
            payload,
        )),
    )
    .await
}

/// Decline, from the operator's own projectless assistant seat, an approval
/// of a chain that does not exist.
async fn assistant_decline(harness: &DaemonHarness) -> anyhow::Result<(StatusCode, Value)> {
    seat_act(
        harness,
        ASSISTANT_SEAT_CONFIG,
        ASSISTANT,
        None,
        json!({"kind": "affordance", "view_ref": "view:ryeos/work/approvals", "affordance_id": "decline"}),
        json!({"kind": "selection", "record": {
            "chain_root_id": "T-no-such-chain",
            "approval_id": "no-such-approval",
            "request_digest": format!("sha256:{}", "00".repeat(32)),
            "option_set_digest": format!("sha256:{}", "00".repeat(32)),
            "state": "pending"
        }}),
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

const NODE: &str = "surface:ryeos/ui/node";
const NODE_SEAT_CONFIG: &str = "config:test/node-seat";

async fn node_register(
    harness: &DaemonHarness,
    hosted: Option<String>,
    root: &std::path::Path,
) -> anyhow::Result<(StatusCode, Value)> {
    seat_act(
        harness,
        NODE_SEAT_CONFIG,
        NODE,
        hosted,
        json!({"kind": "affordance", "view_ref": "view:ryeos/projects/list", "affordance_id": "register-project"}),
        json!({"kind": "selection", "record": {"root": root}}),
    )
    .await
}

/// Ruling 1.254 item 8 with decision 158 (operator seat only): projects/add is
/// signed operator_only and declares no live write. The same key's
/// hosted-lane seat is refused before the act runs. The operator's own Node
/// seat then registers the folder, and the answer says it is new, so the
/// refused leg wrote nothing. The registration lands in the daemon's own app
/// root (the harness's), never the machine's.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_operators_own_seat_registers_a_project_over_http() -> anyhow::Result<()> {
    let (harness, fixture) = DaemonHarness::start_fast_with(
        |state_path: &std::path::Path, _user: &std::path::Path, fixture: &FastFixture| {
            plant_seat_config(
                state_path,
                fixture,
                "fixture-node-seat-config",
                NODE_SEAT_CONFIG,
                NODE,
            )
        },
        |_| {},
    )
    .await?;
    let operator = format!("fp:{}", fixture.user_fp());
    let folder = tempfile::TempDir::new()?;
    // The UI adds only a folder the node already registers.
    std::fs::create_dir_all(folder.path().join(".ryeos"))?;
    std::fs::write(
        folder
            .path()
            .join(ryeos_state::project_identity::PROJECT_DECLARATION_PATH),
        "name: seat-register\n",
    )?;
    harness.register_checkout_for_key(&fixture.user, folder.path(), "seat-register")?;

    let (status, answer) = node_register(&harness, Some(operator), folder.path()).await?;
    assert!(
        status == StatusCode::FORBIDDEN || status == StatusCode::CONFLICT,
        "the hosted-lane seat is refused: {status} {answer}\n{}",
        harness.stderr_tail(40)
    );
    assert!(
        !answer.to_string().contains("\"created\""),
        "the hosted-lane seat registered nothing: {answer}"
    );

    let (status, answer) = node_register(&harness, None, folder.path()).await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "the operator's own seat registers: {answer}\n{}",
        harness.stderr_tail(40)
    );
    assert!(
        answer.to_string().contains("\"created\":true"),
        "the registration is new, so the refused leg wrote nothing: {answer}"
    );
    Ok(())
}

fn decline_coordinate() -> Value {
    json!({"kind": "affordance", "view_ref": "view:ryeos/work/approvals", "affordance_id": "decline"})
}

fn decline_payload() -> Value {
    json!({"kind": "selection", "record": {
        "chain_root_id": "T-no-such-chain",
        "approval_id": "no-such-approval",
        "request_digest": format!("sha256:{}", "00".repeat(32)),
        "option_set_digest": format!("sha256:{}", "00".repeat(32)),
        "state": "pending"
    }})
}

/// A signed graph whose one step calls the UI dispatch service with the
/// seat's own binding, as a run's callback does.
fn plant_dispatching_graph(
    project: &std::path::Path,
    fixture: &FastFixture,
    params: &Value,
) -> anyhow::Result<()> {
    let dir = project.join(".ryeos/graphs");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.service.ui/invocations/dispatch
config:
  start: act
  nodes:
    act:
      action:
        item_id: "service:ui/invocations/dispatch"
        ref_bindings: {{}}
        params: {params}
      next:
        type: unconditional
        to: done
    done:
      node_type: return
"#
    );
    std::fs::write(
        dir.join("seat_dispatch_probe.yaml"),
        lillux::signature::sign_content(&body, &fixture.publisher, "#", None),
    )?;
    Ok(())
}

/// A run started beside a real seat that calls `ui/invocations/dispatch`
/// with the seat's own binding is refused `fresh_request_required` and
/// resolves nothing, while the same seat's direct click still reaches the
/// service it targets. A request body that names another producer than the
/// seat's is not accepted as that producer.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_cannot_dispatch_for_a_real_seat_but_the_seats_own_click_can() -> anyhow::Result<()> {
    let (harness, fixture) = DaemonHarness::start_fast_with(
        |state_path: &std::path::Path, _user: &std::path::Path, fixture: &FastFixture| {
            common::fast_fixture::register_workflow_bundles(state_path, fixture)?;
            plant_assistant_seat_config(state_path, fixture)
        },
        |_| {},
    )
    .await?;
    let seat = open_seat(&harness, ASSISTANT_SEAT_CONFIG, ASSISTANT, None)
        .await?
        .map_err(|refused| anyhow::anyhow!("the operator's own seat mints: {refused:?}"))?;
    let body = dispatch_body(
        &seat,
        seat.producer.clone(),
        decline_coordinate(),
        decline_payload(),
    );

    // The run: its step carries the seat's binding to the dispatch service.
    let project = tempfile::TempDir::new()?;
    plant_dispatching_graph(project.path(), &fixture, &body)?;
    let (status, run) = harness
        .post_execute(
            "graph:seat_dispatch_probe",
            project.path().to_str().expect("utf-8 path"),
            json!({}),
        )
        .await?;
    let mut text = run.to_string();
    if let Some(thread) = run.pointer("/thread/thread_id").and_then(Value::as_str) {
        let (_, thread) = harness
            .post_execute("service:threads/get", ".", json!({ "thread_id": thread }))
            .await?;
        text.push_str(&thread.to_string());
    }
    assert!(
        text.contains("fresh_request_required"),
        "the run's dispatch is refused for want of the person's own request: {status} {text}"
    );
    assert!(
        !text.contains("not_found"),
        "the refused dispatch resolved nothing: {text}"
    );

    // The seat's direct click, after the run, still reaches the resolver.
    let (status, answer) = cookie_request(
        &harness,
        reqwest::Method::POST,
        "/ui/api/invocations/dispatch",
        &seat.session_id,
        Some(body.clone()),
    )
    .await?;
    assert!(
        !answer.to_string().contains("fresh_request_required"),
        "the seat's own click is the person's act: {status} {answer}"
    );
    assert_eq!(status, StatusCode::NOT_FOUND, "decline: {answer}");

    // A body naming another producer than the seat's is refused as it is.
    let mut other = body;
    other["producer"]["producer_incarnation"] = json!("not-this-seats-incarnation");
    let (status, answer) = cookie_request(
        &harness,
        reqwest::Method::POST,
        "/ui/api/invocations/dispatch",
        &seat.session_id,
        Some(other),
    )
    .await?;
    assert!(
        status.is_client_error() && status != StatusCode::NOT_FOUND,
        "another producer is not the seat's producer: {status} {answer}"
    );
    assert!(
        !answer.to_string().contains("not_found"),
        "the other producer reached nothing: {answer}"
    );
    Ok(())
}
