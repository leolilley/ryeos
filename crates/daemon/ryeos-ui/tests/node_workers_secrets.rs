//! The Node Surface's Workers and Secrets tabs, dispatched as a client does.
//!
//! The operator opens the Surface and every source its tabs bind is answered.
//! A member seat whose class admits the Surface and holds its capabilities
//! reaches the same coordinates,
//! and each service's own class refuses what the member may not read or do:
//! the credential profiles and the decline are operator-only. An Approve
//! from another Surface's approvals view is not part of the Node Surface's
//! binding, so a crafted call naming it is refused at dispatch.

use std::sync::Arc;

use ryeos_app::handler_context::HandlerContext;
use ryeos_ui::test_support as test_state;
use serde_json::{Value, json};

const NODE: &str = "surface:ryeos/ui/node";

async fn dispatch(
    state: &Arc<ryeos_app::state::AppState>,
    ctx: &HandlerContext,
    producer: &ryeos_client_base::ui::UiPresentationProducer,
    coordinate: &ryeos_ui::browser_session::BindingAttachmentCoordinate,
    target: Value,
    payload: Value,
) -> anyhow::Result<Value> {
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

fn source(view_ref: &str) -> (Value, Value) {
    (
        json!({"kind": "source", "view_ref": view_ref, "channel": "default"}),
        json!({"kind": "source_parameters", "params": {}}),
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

fn executed(answer: &anyhow::Result<Value>) -> bool {
    matches!(answer, Ok(value) if value["status"] == "executed")
}

fn text(answer: &anyhow::Result<Value>) -> String {
    match answer {
        Ok(value) => value.to_string(),
        Err(error) => format!("{error:#}"),
    }
}

#[tokio::test]
async fn the_operator_reads_every_workers_and_secrets_source() {
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let (_id, ctx, producer, coordinate) =
        test_state::live_presentation_with_surface(&state, NODE).await;
    let state = Arc::new(state);
    for view in [
        "view:ryeos/node/workers/sessions",
        "view:ryeos/node/credential-profiles",
        "view:ryeos/node/secrets",
    ] {
        let (target, payload) = source(view);
        let answer = dispatch(&state, &ctx, &producer, &coordinate, target, payload).await;
        assert!(executed(&answer), "{view}: {}", text(&answer));
    }
}

#[tokio::test]
async fn a_member_reaches_the_tabs_and_is_refused_what_only_the_operator_may_read_or_do() {
    let (_tmp, _owner, mut state) = test_state::build_test_state_with_live_bundles();
    // A class that admits the Node Surface and holds the tabs' capabilities,
    // so each service's own class is what judges the member.
    ryeos_api::test_support::set_membership_classes_with_surfaces(
        &mut state,
        &[(
            "node-reader",
            &[
                "ryeos.fetch.item.*",
                "ryeos.execute.service.threads/list",
                "ryeos.execute.service.vault/list",
                "ryeos.execute.service.credential-profiles/list",
                "ryeos.execute.service.worker-executions/approvals",
                "ryeos.execute.service.worker-executions/resolve-approval",
            ],
            &[NODE],
        )],
    );
    let member = ryeos_api::test_support::admit_key_into_class(
        &state,
        &lillux::crypto::SigningKey::from_bytes(&[0x5a; 32]),
        "node-reader",
        &[],
    );
    let (_id, ctx, producer, coordinate) = test_state::live_surface_presentation_as(
        &state,
        HandlerContext::new(member, vec!["*".into()], true),
        NODE,
    )
    .await
    .expect("the member's class admits the Node Surface");
    let state = Arc::new(state);

    // Its own vault names: the test vault holds none, and the call is answered.
    let (target, payload) = source("view:ryeos/node/secrets");
    let answer = dispatch(&state, &ctx, &producer, &coordinate, target, payload).await;
    assert!(
        executed(&answer),
        "a member lists its own vault names: {}",
        text(&answer)
    );

    // The credential profiles and the decline are the operator's alone.
    for (what, (target, payload)) in [
        (
            "credential profiles",
            source("view:ryeos/node/credential-profiles"),
        ),
        ("decline", decline()),
    ] {
        let answer = dispatch(&state, &ctx, &producer, &coordinate, target, payload).await;
        assert!(
            !executed(&answer),
            "a member's {what} is refused: {}",
            text(&answer)
        );
        assert!(
            text(&answer).to_lowercase().contains("operator"),
            "the {what} refusal names the operator: {}",
            text(&answer)
        );
    }
}

#[tokio::test]
async fn an_approve_from_another_surface_is_absent_from_the_node_binding() {
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let (_id, ctx, producer, coordinate) =
        test_state::live_presentation_with_surface(&state, NODE).await;
    let state = Arc::new(state);
    let refused = dispatch(
        &state,
        &ctx,
        &producer,
        &coordinate,
        json!({"kind": "affordance", "view_ref": "view:ryeos/work/approvals", "affordance_id": "accept"}),
        json!({"kind": "selection", "record": {"state": "pending"}}),
    )
    .await;
    assert!(
        text(&refused).contains("affordance coordinate is absent from the compiled binding"),
        "{}",
        text(&refused)
    );
}

/// The assistant's approvals source is a read the browser dispatches
/// unrecorded, as every view source is. The read declares no recorded
/// thread, so the executor answers it instead of refusing it as a recorded
/// service; an unknown chain may still be answered with nothing or refused
/// by the handler, never with a recording refusal.
#[tokio::test]
async fn the_assistant_approvals_source_is_not_refused_as_a_recorded_service() {
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let (_id, ctx, producer, coordinate) =
        test_state::live_presentation_with_surface(&state, "surface:ryeos/ui/assistant").await;
    let state = Arc::new(state);
    let answer = dispatch(
        &state,
        &ctx,
        &producer,
        &coordinate,
        json!({"kind": "source", "view_ref": "view:ryeos/work/approvals", "channel": "default"}),
        json!({"kind": "source_parameters", "params": {"chain_root_id": "T-no-such-chain"}}),
    )
    .await;
    assert!(
        !text(&answer).contains("recording integrity")
            && !text(&answer).contains("unrecorded-only"),
        "the approvals read is dispatched unrecorded: {}",
        text(&answer)
    );
    assert!(
        !text(&answer).contains("absent from the compiled binding"),
        "the assistant binds its approvals source: {}",
        text(&answer)
    );
}
