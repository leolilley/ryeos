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
    (ryeos_ui::handlers::ui_invocations_dispatch::DESCRIPTOR.handler)(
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
    let own = test_state::live_surface_presentation_as(&state, operator.clone(), ASSISTANT, None)
        .await
        .expect("the operator mints its own seat");
    let hosted = test_state::live_surface_presentation_as(
        &state,
        operator.clone(),
        ASSISTANT,
        Some(operator.fingerprint.clone()),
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
    let device = test_state::live_surface_presentation_as(&state, other, ASSISTANT, None).await;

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
    assert!(
        !own_answer.contains("refused") && !own_answer.contains("operator required"),
        "the operator's own seat passes the operator check: {own_answer}"
    );
    let hosted_answer = approvals(&state, &hosted).await;
    assert!(
        hosted_answer.contains("refused"),
        "a hosted-lane seat minted with the operator's key is refused: {hosted_answer}"
    );
    if let Ok(device) = device {
        assert!(
            !operator_seat_field(&state, &device.0),
            "another key's seat never"
        );
        let device_answer = approvals(&state, &device).await;
        assert!(
            device_answer.contains("refused"),
            "another key's seat is refused: {device_answer}"
        );
    }
}

#[tokio::test]
async fn an_operator_seat_stops_holding_once_the_operator_is_reconfigured() {
    let (_tmp, _owner, mut state) = test_state::build_test_state_with_live_bundles();
    // The old operator key keeps a membership class that admits the Surface,
    // so after the reconfiguration its seat still opens and the refusal comes
    // from the operator check itself, not from Surface admission.
    let old_operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .expect("fixture operator");
    ryeos_api::test_support::set_membership_classes_with_surfaces(
        &mut state,
        &[(
            "former-operator",
            &[
                "ryeos.fetch.item.*",
                "ryeos.execute.service.worker-executions/approvals",
            ],
            &[ASSISTANT],
        )],
    );
    ryeos_api::test_support::admit_key_into_class(
        &state,
        old_operator.signing_key(),
        "former-operator",
        &[],
    );
    let operator = test_state::operator_launch_context(&state);
    let own = test_state::live_surface_presentation_as(&state, operator, ASSISTANT, None)
        .await
        .expect("the operator mints its own seat");
    let state = Arc::new(state);
    let before = approvals(&state, &own).await;
    assert!(!before.contains("refused"), "holds before: {before}");

    // A new operator key is configured; the old key stays an active operator
    // signer, which is not enough for the seat it minted.
    ryeos_node_runtime::operator_identity::test_support::write_operator_records_for_key(
        &state.config.app_root,
        state.identity.signing_key(),
        &lillux::crypto::SigningKey::from_bytes(&[0x77; 32]),
    );
    let after = approvals(&state, &own).await;
    assert!(
        after.contains("refused"),
        "the open seat is refused at its next read: {after}"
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
        text.contains("local_operator_required"),
        "register-host-folder is the operator's own seat's alone: {text}"
    );
}
