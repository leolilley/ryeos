//! A browser seat the configured local operator minted for itself is
//! answered by operator-only core services; no other seat is.
//!
//! The seat holds the operator class only when it was minted as the
//! operator's own (a launch naming no hosted principal, signed by the
//! configured operator key) and only while its principal is still that key.
//! A hosted-lane seat minted with the operator's key, a seat of any other key,
//! and an operator seat after the operator is reconfigured are all refused.
//!
//! The approvals read checks the operator before it looks the chain up, so
//! for a chain that does not exist an operator is told "not found" and every
//! other caller is told the service refused the request.

use std::path::Path;
use std::sync::Arc;

use ryeos_app::handler_context::HandlerContext;
use ryeos_ui::test_support as test_state;
use serde_json::{Value, json};

const ASSISTANT: &str = "surface:ryeos/ui/assistant";
const NODE: &str = "surface:ryeos/ui/node";

type Seat = (
    String,
    HandlerContext,
    ryeos_client_base::ui::UiPresentationProducer,
    ryeos_ui::browser_session::BindingAttachmentCoordinate,
);

async fn dispatch(
    state: &Arc<ryeos_app::state::AppState>,
    seat: &Seat,
    target: Value,
    payload: Value,
) -> anyhow::Result<Value> {
    let (_id, ctx, producer, coordinate) = seat;
    ryeos_app::state::test_support::call_service(
        &ryeos_ui::handlers::ui_invocations_dispatch::DESCRIPTOR,
        json!({
            "producer": producer,
            "binding": {
                "binding_attachment_id": coordinate.binding_attachment_id,
                "binding_generation": coordinate.binding_generation,
                "binding_digest": coordinate.binding_digest,
                "coordinate": target,
                "payload": payload,
            }
        }),
        ctx.clone(),
        state.clone(),
    )
    .await
}

async fn approvals(state: &Arc<ryeos_app::state::AppState>, seat: &Seat) -> String {
    let answer = dispatch(
        state,
        seat,
        json!({"kind": "source", "view_ref": "view:ryeos/work/approvals", "channel": "default"}),
        json!({"kind": "source_parameters", "params": {"chain_root_id": "T-no-such-chain"}}),
    )
    .await;
    match answer {
        Ok(value) => value.to_string(),
        Err(error) => format!("{error:#}"),
    }
}

async fn decline(state: &Arc<ryeos_app::state::AppState>, seat: &Seat) -> String {
    let answer = dispatch(
        state,
        seat,
        json!({"kind": "affordance", "view_ref": "view:ryeos/work/approvals", "affordance_id": "decline"}),
        json!({"kind": "selection", "record": {
            "chain_root_id": "T-no-such-chain",
            "approval_id": "no-such-approval",
            "request_digest": format!("sha256:{}", "00".repeat(32)),
            "option_set_digest": format!("sha256:{}", "00".repeat(32)),
            "state": "pending"
        }}),
    )
    .await;
    match answer {
        Ok(value) => value.to_string(),
        Err(error) => format!("{error:#}"),
    }
}

/// The stable code a dispatch answer carries: `not_found` when the operator
/// check passed and the chain or approval does not exist, `service_refused`
/// when a non-operator caller is refused (its detail is withheld from it by
/// design, so the code and the 403 are what it is told).
fn answer_code(answer: &str) -> Option<&str> {
    answer
        .strip_prefix("structured error: ")
        .and_then(|rest| rest.split(':').next())
}

/// Whether `answer` is the Surface policy's refusal: once the operator is
/// reconfigured the seat's key is no longer the operator's, and the policy,
/// which opens a Surface for the node's operator alone, answers first.
fn refused_as_not_the_operator(answer: &str) -> bool {
    answer.contains(ryeos_ui::session_surface_policy::SURFACE_NOT_IN_SESSION_POLICY)
}

/// The scopes a seat minted through the real launch path holds for these
/// tests: execution and item reads, and no live-project write.
fn real_seat_scopes() -> Vec<String> {
    ["ryeos.execute.*", "ryeos.fetch.item.*"]
        .map(str::to_owned)
        .to_vec()
}

/// A real seat's scopes with the act names the shipped standard profile's
/// browser-session ceiling lists: what the operator's own seat holds through
/// the re-signed profile.
fn shipped_seat_scopes() -> Vec<String> {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/.ryeos/node/init/profiles/standard.yaml"),
    )
    .unwrap();
    let profile: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
    let ceiling = profile
        .get("policies")
        .and_then(|policies| policies.get("ui_browser_sessions"))
        .and_then(|section| section.get("session_scopes"))
        .and_then(serde_yaml::Value::as_sequence)
        .expect("the standard profile lists its browser-session ceiling");
    let mut scopes = real_seat_scopes();
    scopes.extend(
        ceiling
            .iter()
            .filter_map(serde_yaml::Value::as_str)
            .filter(|name| name.starts_with("ryeos.act."))
            .map(str::to_owned),
    );
    scopes
}

fn operator_seat_field(state: &ryeos_app::state::AppState, session_id: &str) -> bool {
    ryeos_ui::state::get_ui_state(state)
        .unwrap()
        .browser_sessions
        .get_session(session_id)
        .unwrap()
        .operator_seat
        == ryeos_ui::browser_session::OperatorSeat::LocalOperatorSeat
}

#[tokio::test]
async fn only_the_operators_own_seat_passes_the_operator_check() {
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let operator = test_state::operator_launch_context(&state);
    let own =
        test_state::live_surface_presentation_as(&state, operator.clone(), ASSISTANT, None, None)
            .await
            .expect("the operator mints its own seat");
    let hosted = test_state::live_surface_presentation_as(
        &state,
        operator.clone(),
        ASSISTANT,
        Some(operator.fingerprint.clone()),
        None,
    )
    .await
    .expect("the operator's key mints a hosted-lane seat");
    // Another local_client key, as a linked device's would be: verified, the
    // local class, but not the configured operator key.
    let other = HandlerContext::new_with_authority(
        format!("fp:{}", "5b".repeat(32)),
        operator.scopes.clone(),
        true,
        Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient),
        None,
    );
    let device =
        test_state::live_surface_presentation_as(&state, other, ASSISTANT, None, None).await;
    // A remote principal's key (a link from another node) asking for the local
    // lane the same way.
    let remote = HandlerContext::new_with_authority(
        format!("fp:{}", "6c".repeat(32)),
        operator.scopes.clone(),
        true,
        Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::RemotePrincipal),
        Some("site:elsewhere".to_owned()),
    );
    let remote_mint =
        test_state::live_surface_presentation_as(&state, remote, ASSISTANT, None, None).await;

    assert!(
        operator_seat_field(&state, &own.0),
        "the operator's own seat"
    );
    assert!(
        !operator_seat_field(&state, &hosted.0),
        "a hosted-lane seat never"
    );
    let state = Arc::new(state);

    let own_answer = approvals(&state, &own).await;
    assert_eq!(
        answer_code(&own_answer),
        Some("not_found"),
        "the operator's own seat passes the operator check: {own_answer}"
    );
    let hosted_answer = approvals(&state, &hosted).await;
    assert_eq!(
        answer_code(&hosted_answer),
        Some("service_refused"),
        "a hosted-lane seat minted with the operator's key is refused: {hosted_answer}"
    );
    // A key that is not the configured operator never gets an operator seat:
    // asking for the local lane (no hosted principal) is refused at the mint,
    // so no session exists to carry the field (ruling 1.250 item 7 (l)).
    for (who, minted) in [
        ("another local key", device),
        ("a remote principal", remote_mint),
    ] {
        let refusal = match minted {
            Ok(seat) => panic!("{who} was given a local-lane seat: session {}", seat.0),
            Err(error) => format!("{error:#}"),
        };
        assert!(
            refusal.contains("configured local operator required"),
            "{who}'s local-lane mint is refused: {refusal}"
        );
    }
}

#[tokio::test]
async fn an_operator_seat_stops_holding_once_the_operator_is_reconfigured() {
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let operator = test_state::operator_launch_context(&state);
    let own = test_state::live_surface_presentation_as(&state, operator, ASSISTANT, None, None)
        .await
        .expect("the operator mints its own seat");
    let state = Arc::new(state);
    let before = approvals(&state, &own).await;
    assert_eq!(
        answer_code(&before),
        Some("not_found"),
        "holds before: {before}"
    );
    let decline_before = decline(&state, &own).await;
    assert_eq!(
        answer_code(&decline_before),
        Some("not_found"),
        "the operator's own Decline reaches the resolver before: {decline_before}"
    );

    // A new operator key is configured; the old key stays an active operator
    // signer, which is not enough for the seat it minted.
    ryeos_node_runtime::operator_identity::test_support::write_operator_records_for_key(
        &state.config.app_root,
        state.identity.signing_key(),
        &lillux::crypto::Ed25519SigningKey::from_seed(&[0x77; 32]),
    );
    let after = approvals(&state, &own).await;
    assert!(
        refused_as_not_the_operator(&after),
        "the open seat is refused by the Surface policy at its next read: {after}"
    );
    let decline_after = decline(&state, &own).await;
    assert!(
        refused_as_not_the_operator(&decline_after),
        "the same seat's Decline is refused by the Surface policy: {decline_after}"
    );
}

#[tokio::test]
async fn a_hosted_lane_seat_of_the_operators_key_may_not_register_a_folder() {
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let operator = test_state::operator_launch_context(&state);
    let hosted = test_state::live_surface_presentation_as(
        &state,
        operator.clone(),
        NODE,
        Some(operator.fingerprint.clone()),
        None,
    )
    .await
    .expect("the operator's key mints a hosted-lane seat");
    let state = Arc::new(state);
    let folder = tempfile::TempDir::new().expect("folder to register");
    let refused = dispatch(
        &state,
        &hosted,
        json!({"kind": "affordance", "view_ref": "view:ryeos/projects/list", "affordance_id": "register-project"}),
        json!({"kind": "selection", "record": {"root": folder.path()}}),
    )
    .await;
    let text = match refused {
        Ok(value) => value.to_string(),
        Err(error) => format!("{error:#}"),
    };
    assert!(
        text.contains("local_operator_required")
            || answer_code(&text) == Some("service_refused")
            || text.contains("absent from the compiled binding"),
        "register-host-folder is the operator's own seat's alone: {text}"
    );
}

/// No producer puts a vault value into its answer: a random value planted in
/// the node's vault is absent from the operator-tier answers the operator's
/// own seat now receives (the file read, the thread inspection, the raw
/// timeline, the item inspection and the presentation config).
#[tokio::test]
async fn a_planted_vault_value_is_absent_from_the_operators_answers() {
    let (_tmp, _owner, mut state) = test_state::build_test_state_with_live_bundles();
    state.vault = Arc::new(ryeos_app::vault::SealedEnvelopeVault::new(
        state
            .config
            .app_root
            .join(".ryeos/state/test-ui-planted-secrets.enc"),
        lillux::vault::VaultSecretKey::generate(),
    ));
    let planted = format!("planted-{}", uuid::Uuid::new_v4().simple());
    state
        .vault
        .set_secret("UI_LOOK_PLANTED_KEY", &planted)
        .expect("plant the secret");
    let project = test_state::fixture_project_root(&state);
    std::fs::write(project.join("notes.md"), "a note with no secret in it\n").unwrap();

    let operator = test_state::operator_launch_context(&state);
    let lens = test_state::live_surface_presentation_as(
        &state,
        operator.clone(),
        "surface:ryeos/ui/lens",
        None,
        Some(&project),
    )
    .await
    .expect("the operator's own seat on lens");
    let node = test_state::live_surface_presentation_as(&state, operator, NODE, None, None)
        .await
        .expect("the operator's own seat on the Node Surface");
    assert!(operator_seat_field(&state, &lens.0) && operator_seat_field(&state, &node.0));
    let seat_thread = lens.2.thread_id.as_str().to_owned();
    let state = Arc::new(state);

    let reads = [
        (
            &lens,
            json!({"kind": "source", "view_ref": "surface:ryeos/ui/lens", "channel": "theme_preference"}),
            json!({}),
        ),
        (
            &lens,
            json!({"kind": "source", "view_ref": "surface:ryeos/ui/lens", "channel": "file_read"}),
            json!({"root": "project", "project_path": project.display().to_string(), "path": "notes.md"}),
        ),
        (
            &lens,
            json!({"kind": "source", "view_ref": "view:ryeos/threads/detail", "channel": "detail"}),
            json!({"thread_id": seat_thread}),
        ),
        (
            &lens,
            json!({"kind": "source", "view_ref": "view:ryeos/thread/transcript", "channel": "raw"}),
            json!({"chain_root_id": seat_thread, "from_chain_seq": "", "to_chain_seq": ""}),
        ),
        (
            &node,
            json!({"kind": "source", "view_ref": "view:ryeos/item/inspector", "channel": "default"}),
            json!({"canonical_ref": "view:ryeos/node/status", "include_raw": false, "include_effective": true}),
        ),
    ];
    for (seat, target, params) in reads {
        let answer = dispatch(
            &state,
            seat,
            target.clone(),
            json!({"kind": "source_parameters", "params": params}),
        )
        .await;
        let text = match answer {
            Ok(value) => value.to_string(),
            Err(error) => format!("{error:#}"),
        };
        assert!(
            !text.contains(&planted),
            "{target}: a vault value reached an answer"
        );
    }
}

/// The browser's Decline reaches the resolve-approval act from the operator's
/// own seat, a seat without the decline act is refused it at the gate, and a
/// hosted-lane seat of the same key is judged by the same owner judgement as
/// any seat. For a chain that does not exist every seat is told "not found";
/// the act's own checks are the resolver's and are tested there.
#[tokio::test]
async fn the_decline_is_judged_at_the_gate_from_every_seat() {
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    // A real seat's scopes, not "*": no ryeos.write.project.live. The Decline
    // is a recorded service act from a projectless seat, so it runs under
    // explicit projectless authority and needs no live-project write
    // (ruling 1.254).
    let operator = test_state::local_operator_context(&state, shipped_seat_scopes());
    let own =
        test_state::live_surface_presentation_as(&state, operator.clone(), ASSISTANT, None, None)
            .await
            .expect("the operator's own seat on the assistant");
    // A seat without the decline act is refused it at the gate, naming it.
    let without_act = test_state::live_surface_presentation_as(
        &state,
        test_state::local_operator_context(&state, real_seat_scopes()),
        ASSISTANT,
        None,
        None,
    )
    .await
    .expect("the operator's own seat without the act");
    let hosted = test_state::live_surface_presentation_as(
        &state,
        operator.clone(),
        ASSISTANT,
        Some(operator.fingerprint.clone()),
        None,
    )
    .await
    .expect("a hosted-lane seat of the operator's key");
    let state = Arc::new(state);
    let own_answer = decline(&state, &own).await;
    assert_eq!(
        answer_code(&own_answer),
        Some("not_found"),
        "the operator's own Decline reaches the resolver: {own_answer}"
    );
    assert!(
        !own_answer.contains("capability_required"),
        "a projectless service act needs no live-project write: {own_answer}"
    );
    let refused = decline(&state, &without_act).await;
    assert_eq!(
        answer_code(&refused),
        Some("service_cap_denied"),
        "a seat without the decline act is refused it: {refused}"
    );
    assert!(
        refused.contains("ryeos.act.thread.decline"),
        "the refusal names the act: {refused}"
    );
    // No caller-kind check stands behind the gate: a hosted-lane seat's
    // Decline is judged by the same owner judgement as any other seat's, so
    // a chain it does not own answers exactly as a chain that does not exist.
    let hosted_answer = decline(&state, &hosted).await;
    assert_eq!(
        answer_code(&hosted_answer),
        Some("not_found"),
        "a hosted-lane seat's Decline is judged at the gate: {hosted_answer}"
    );
    assert_eq!(
        hosted_answer, own_answer,
        "the hosted-lane seat learns nothing the operator's own seat is not told"
    );
}

/// A member key's seat never opens: no Surface is admitted for a key that
/// is not the node's operator, whatever its grant holds, so its Decline is
/// never reached.
#[tokio::test]
async fn a_members_seat_is_refused_before_it_opens() {
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let member = ryeos_api::test_support::admit_key(
        &state,
        &lillux::crypto::Ed25519SigningKey::from_seed(&[0x5c; 32]),
        &[
            "ryeos.fetch.item.*",
            "ryeos.execute.service.worker-executions/approvals",
            "ryeos.execute.service.worker-executions/resolve-approval",
        ],
    );
    let refused = test_state::live_surface_presentation_as(
        &state,
        HandlerContext::new(member.clone(), real_seat_scopes(), true),
        ASSISTANT,
        Some(member),
        None,
    )
    .await;
    let error = match refused {
        Ok(seat) => panic!("a member key opened a seat: session {}", seat.0),
        Err(error) => format!("{error:#}"),
    };
    assert!(
        error.contains(ryeos_ui::session_surface_policy::SURFACE_NOT_IN_SESSION_POLICY),
        "the member's mint is refused by the Surface policy: {error}"
    );
}

async fn register_root(
    state: &Arc<ryeos_app::state::AppState>,
    seat: &Seat,
    root: &Path,
) -> String {
    let answer = dispatch(
        state,
        seat,
        json!({"kind": "affordance", "view_ref": "view:ryeos/projects/list", "affordance_id": "register-project"}),
        json!({"kind": "selection", "record": {"root": root}}),
    )
    .await;
    match answer {
        Ok(value) => value.to_string(),
        Err(error) => format!("{error:#}"),
    }
}

/// A refusal before anything is written: the operator-only class, the compile
/// leaving the act out of a non-operator seat, or the handler's first check,
/// the operator-seat predicate (`local_operator_required`), which runs before
/// the root is read or the registry is touched.
fn refused_before_any_write(answer: &str) -> bool {
    (answer_code(answer) == Some("service_refused")
        || answer_code(answer) == Some("local_operator_required")
        || answer.contains("absent from the compiled binding"))
        && !answer.contains("project root")
        && !answer.contains("\"created\"")
}

/// A second operator: an active operator-role signer record for the node's
/// registry, and its principal id.
fn second_operator() -> (String, ryeos_engine::trust::SignerRecord) {
    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[0x6e; 32]);
    let mut record = ryeos_engine::trust::SignerRecord::new(
        &key.public_key(),
        "second-operator",
        ryeos_engine::trust::SignerRole::Operator,
        ryeos_engine::trust::SignerScope {
            spaces: vec![ryeos_engine::trust::SignerSpace::Bundle],
            kinds: vec!["*".to_owned()],
            projects: Vec::new(),
        },
        ryeos_engine::trust::SignerStatus::Active,
    );
    record.event = "e".repeat(64);
    let principal = format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&key.public_key())
    );
    (principal, record)
}

/// Ruling 1.254 item 8 (operator seat only): projects/add is signed
/// operator_only and declares no live write. The operator's own seat, with a
/// real seat's scopes and no live write, passes the class, the capability and
/// the operator-seat check and reaches the handler: given a root that does not
/// exist, the handler refuses it, so nothing is written (a registering leg
/// would write the local operator's registry under the process app root, so
/// the success leg is the daemon e2e). The same key's hosted-lane seat, a
/// second admitted operator's seat are each refused before anything is
/// written, by the handler's first check, the operator-seat predicate; a
/// member key's seat never opens.
#[tokio::test]
async fn registering_a_folder_is_the_operators_own_seat_alone() {
    // A second admitted operator: an active operator-role signer beside the
    // configured operator, in the engine's trust store from the start. Only
    // the configured operator is given the local lane (ui_launch_mint.rs:
    // "configured local operator required"), so its own seat is a hosted-lane
    // one, which never carries the operator seat.
    let (second_key, second_record) = second_operator();
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles_and(|engine| {
        engine.trust_store = engine
            .trust_store
            .with_registry_record_for_tests(second_record);
    });
    let member_key = ryeos_api::test_support::admit_key(
        &state,
        &lillux::crypto::Ed25519SigningKey::from_seed(&[0x7d; 32]),
        &[
            "ryeos.fetch.item.*",
            "ryeos.execute.service.projects/add",
            "ryeos.execute.service.projects/list",
        ],
    );
    let operator = test_state::local_operator_context(&state, real_seat_scopes());
    let own = test_state::live_surface_presentation_as(&state, operator.clone(), NODE, None, None)
        .await
        .expect("the operator's own seat on the Node Surface");
    let hosted = test_state::live_surface_presentation_as(
        &state,
        operator.clone(),
        NODE,
        Some(operator.fingerprint.clone()),
        None,
    )
    .await
    .expect("a hosted-lane seat of the operator's key");
    let second = HandlerContext::new_with_authority(
        second_key.clone(),
        real_seat_scopes(),
        true,
        Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient),
        None,
    );
    let second_local =
        test_state::live_surface_presentation_as(&state, second.clone(), NODE, None, None).await;
    let refusal = match second_local {
        Ok(seat) => panic!(
            "a second admitted operator was given a local-lane seat: session {}",
            seat.0
        ),
        Err(error) => format!("{error:#}"),
    };
    assert!(
        refusal.contains("configured local operator required"),
        "the second operator's local-lane mint is refused: {refusal}"
    );
    let second_seat =
        test_state::live_surface_presentation_as(&state, second, NODE, Some(second_key), None)
            .await
            .expect("the second admitted operator mints its own hosted-lane seat");
    let member = test_state::live_surface_presentation_as(
        &state,
        HandlerContext::new(member_key.clone(), real_seat_scopes(), true),
        NODE,
        Some(member_key),
        None,
    )
    .await;
    assert!(
        member.is_err(),
        "a member key's seat on the Node Surface never opens"
    );
    let state = Arc::new(state);
    let folder = tempfile::TempDir::new().expect("folder to register");

    let own_answer = register_root(&state, &own, &folder.path().join("missing")).await;
    assert!(
        own_answer.contains("project root is not accessible"),
        "the operator's own seat reaches the handler: {own_answer}"
    );
    assert!(
        !own_answer.contains("capability_required")
            && answer_code(&own_answer) != Some("service_refused"),
        "the operator's own seat needs no live write and passes the operator-only class: {own_answer}"
    );

    let hosted_answer = register_root(&state, &hosted, folder.path()).await;
    assert!(
        refused_before_any_write(&hosted_answer),
        "the operator key's hosted-lane seat is refused: {hosted_answer}"
    );
    let second_answer = register_root(&state, &second_seat, folder.path()).await;
    assert!(
        refused_before_any_write(&second_answer),
        "a second admitted operator's seat is refused: {second_answer}"
    );
}
