//! The Node Surface's Workers and Secrets tabs, dispatched as a client does.
//!
//! The operator opens the Surface and every source its tabs bind is answered;
//! the asks read and the Decline pass the operator check and answer
//! `not_found` for a chain that does not exist. A member seat whose class
//! admits the Surface and holds its capabilities reaches the same
//! coordinates, and each service's own class refuses what the member may not
//! read or do with `service_refused`: the credential profiles, the asks and
//! the decline are operator-only. A random vault value planted for each run is
//! absent from every answer, while its name is listed to the operator. A
//! linked device's key never gets the operator's seat on this Surface. An
//! Approve from another Surface's approvals view is not part of the Node
//! Surface's binding, so a crafted call naming it is refused at dispatch.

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

fn asks() -> (Value, Value) {
    (
        json!({"kind": "source", "view_ref": "view:ryeos/node/workers/asks", "channel": "default"}),
        json!({"kind": "source_parameters", "params": {"chain_root_id": "T-no-such-chain"}}),
    )
}

/// The stable code a refused dispatch carries: `not_found` when the operator
/// check passed and the chain does not exist, `service_refused` when a
/// non-operator caller is refused (its detail is withheld by design).
fn answer_code(answer: &anyhow::Result<Value>) -> Option<String> {
    let text = text(answer);
    text.strip_prefix("structured error: ")
        .and_then(|rest| rest.split(':').next())
        .map(str::to_owned)
}

/// Replace the test vault with a sealed one holding one random value per run,
/// under the node's default name ceilings with the node operator's own
/// principal as the operator (the test state's ceilings name a placeholder).
/// Returns its name and value.
fn plant_secret(state: &mut ryeos_app::state::AppState) -> (&'static str, String) {
    let operator = test_state::operator_launch_context(state).fingerprint;
    state.vault_ceilings = Arc::new(ryeos_app::vault::VaultCeilings::operator_only(operator));
    state.vault = Arc::new(ryeos_app::vault::SealedEnvelopeVault::new(
        state
            .config
            .app_root
            .join(".ryeos/state/test-ui-node-planted-secrets.enc"),
        lillux::vault::VaultSecretKey::generate(),
    ));
    let name = "UI_NODE_PLANTED_KEY";
    let value = format!("planted-{}", uuid::Uuid::new_v4().simple());
    state
        .vault
        .set_secret(name, &value)
        .expect("plant the secret");
    (name, value)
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
    let (_tmp, _owner, mut state) = test_state::build_test_state_with_live_bundles();
    let (name, planted) = plant_secret(&mut state);
    // The operator's own seat (a launch naming no hosted principal) holds the
    // operator class, so the operator-only credential profiles answer it.
    let operator = test_state::operator_launch_context(&state);
    let (_id, ctx, producer, coordinate) =
        test_state::live_surface_presentation_as(&state, operator, NODE, None, None)
            .await
            .expect("the operator's own seat on the Node Surface");
    let state = Arc::new(state);
    for view in [
        "view:ryeos/node/workers/sessions",
        "view:ryeos/node/credential-profiles",
        "view:ryeos/node/secrets",
    ] {
        let (target, payload) = source(view);
        let answer = dispatch(&state, &ctx, &producer, &coordinate, target, payload).await;
        assert!(executed(&answer), "{view}: {}", text(&answer));
        assert!(
            !text(&answer).contains(&planted),
            "{view}: a vault value reached an answer"
        );
        if view == "view:ryeos/node/secrets" {
            assert!(
                text(&answer).contains(name),
                "the operator's secrets list names the planted secret: {}",
                text(&answer)
            );
        }
    }
    // The asks read and the Decline pass the operator check: the chain does
    // not exist, so each is answered not_found, not refused.
    for (what, (target, payload)) in [("asks", asks()), ("decline", decline())] {
        let answer = dispatch(&state, &ctx, &producer, &coordinate, target, payload).await;
        assert_eq!(
            answer_code(&answer).as_deref(),
            Some("not_found"),
            "the operator's {what} is past the operator check: {}",
            text(&answer)
        );
        assert!(
            !text(&answer).contains(&planted),
            "{what}: a vault value reached an answer"
        );
    }
}

#[tokio::test]
async fn a_member_reaches_the_tabs_and_is_refused_what_only_the_operator_may_read_or_do() {
    let (_tmp, _owner, mut state) = test_state::build_test_state_with_live_bundles();
    let (_name, planted) = plant_secret(&mut state);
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
        HandlerContext::new(member.clone(), vec!["*".into()], true),
        NODE,
        // A member's seat is the hosted lane: the local lane is the configured
        // operator's alone.
        Some(member),
        None,
    )
    .await
    .expect("the member's class admits the Node Surface");
    let state = Arc::new(state);

    // Its own vault names only: the planted name has no ceiling naming the
    // member, so the call is answered without it, and never with its value.
    let (target, payload) = source("view:ryeos/node/secrets");
    let answer = dispatch(&state, &ctx, &producer, &coordinate, target, payload).await;
    assert!(
        executed(&answer),
        "a member lists its own vault names: {}",
        text(&answer)
    );
    assert!(
        !text(&answer).contains(&planted),
        "a vault value reached the member"
    );
    assert!(
        !text(&answer).contains("UI_NODE_PLANTED_KEY"),
        "the member is not shown a name it may not receive: {}",
        text(&answer)
    );

    // The credential profiles, the asks and the decline are the operator's
    // alone: each is refused by its own service.
    for (what, (target, payload)) in [
        (
            "credential profiles",
            source("view:ryeos/node/credential-profiles"),
        ),
        ("asks", asks()),
        ("decline", decline()),
    ] {
        let answer = dispatch(&state, &ctx, &producer, &coordinate, target, payload).await;
        assert_eq!(
            answer_code(&answer).as_deref(),
            Some("service_refused"),
            "a member's {what} is refused by its service: {}",
            text(&answer)
        );
        assert!(
            !text(&answer).contains(&planted),
            "{what}: a vault value reached the member"
        );
    }
}

/// A linked device's key is a local-client key that is not the configured
/// operator: asking for the operator's local-lane seat on the Node Surface is
/// refused at the mint, so no seat exists to reach its operator reads.
#[tokio::test]
async fn a_linked_devices_key_never_gets_the_operators_seat_on_the_node_surface() {
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let operator = test_state::operator_launch_context(&state);
    let device = HandlerContext::new_with_authority(
        format!("fp:{}", "5b".repeat(32)),
        operator.scopes.clone(),
        true,
        Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient),
        None,
    );
    let minted = test_state::live_surface_presentation_as(&state, device, NODE, None, None).await;
    match minted {
        Ok(_) => panic!("a linked device's key must not mint the operator's seat"),
        Err(error) => assert!(
            format!("{error:#}").contains("configured local operator required"),
            "{error:#}"
        ),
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
