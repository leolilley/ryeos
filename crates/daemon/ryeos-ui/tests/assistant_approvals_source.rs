//! The assistant's approvals source, dispatched as a client does. View sources
//! are dispatched unrecorded, so the read must declare that it records no
//! thread; otherwise the executor refuses it as a recorded service.

use std::sync::Arc;

use ryeos_ui::test_support as test_state;
use serde_json::json;

fn text(answer: &anyhow::Result<serde_json::Value>) -> String {
    match answer {
        Ok(value) => value.to_string(),
        Err(error) => format!("{error:#}"),
    }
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
    let answer = (ryeos_ui::handlers::ui_invocations_dispatch::DESCRIPTOR.handler)(
        json!({
            "producer": producer,
            "binding": {
                "binding_attachment_id": coordinate.binding_attachment_id,
                "binding_generation": coordinate.binding_generation,
                "binding_digest": coordinate.binding_digest,
                "coordinate": {"kind": "source", "view_ref": "view:ryeos/work/approvals", "channel": "default"},
                "payload": {"kind": "source_parameters", "params": {"chain_root_id": "T-no-such-chain"}},
            }
        }),
        ctx.clone(),
        state.clone(),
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
