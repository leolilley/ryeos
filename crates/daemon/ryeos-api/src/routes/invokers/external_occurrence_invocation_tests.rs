use super::*;
use crate::routes::invocation::RouteInvocationResult;
use std::sync::Arc;

/// Every file under `root` with its length and modification time.
fn snapshot(root: &std::path::Path) -> Vec<(std::path::PathBuf, u64, std::time::SystemTime)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                out.push((entry.path(), meta.len(), meta.modified().unwrap()));
            }
        }
    }
    out.sort();
    out
}

fn context(state: ryeos_app::state::AppState, body: Vec<u8>) -> RouteInvocationContext {
    RouteInvocationContext {
        route_id: "external-execution/channel-attach".into(),
        method: axum::http::Method::POST,
        uri: "/external-execution/channel/attach".parse().unwrap(),
        captures: Default::default(),
        headers: axum::http::HeaderMap::new(),
        body_raw: body,
        input: serde_json::Value::Null,
        principal: None,
        workspace_lifeline: None,
        launch_timings: None,
        state,
        publication: None,
        webhook_dedupe: Arc::new(crate::routes::webhook_dedupe::WebhookDedupeStore::new()),
        arrival: Default::default(),
    }
}

/// A keyless channel call is admitted only by its occurrence credential. One
/// that carries none the node issued is refused as unauthenticated, before
/// the caller is given the no-key role, and leaves the node's state as it was.
#[tokio::test]
async fn keyless_channel_calls_without_an_issued_occurrence_credential_are_refused_and_write_nothing()
 {
    let (tmp, _store_owner, state) = crate::test_support::build_test_state();
    let attach = serde_json::to_vec(&serde_json::json!({
        "schema": 1,
        "placement_thread_id": "T-placement",
        "occurrence_id": "occurrence-one",
        "bootstrap_capability": "A".repeat(43) + "=",
        "supervisor_public_key": ryeos_state::external_execution::encode_channel_public_key(
            &lillux::crypto::Ed25519SigningKey::from_seed(&[31; 32]).public_key(),
        )
        .unwrap(),
    }))
    .unwrap();
    let exchange = serde_json::to_vec(&serde_json::json!({
        "schema": 1,
        "placement_thread_id": "T-placement",
        "occurrence_id": "occurrence-one",
        "frame_base64": "e30=",
    }))
    .unwrap();
    let before = snapshot(tmp.path());
    let attach_verifier: &dyn CompiledRouteInvocation = &CompiledExternalOccurrenceVerifier;
    let exchange_verifier: &dyn CompiledRouteInvocation = &CompiledExternalChannelVerifier;
    for (verifier, body) in [
        (attach_verifier, attach.clone()),
        (exchange_verifier, exchange),
        (attach_verifier, b"{}".to_vec()),
        (attach_verifier, Vec::new()),
    ] {
        match verifier.invoke(context(state.clone(), body)).await {
            Err(RouteDispatchError::Unauthorized) => {}
            Err(other) => panic!("refused, but not as unauthenticated: {other:?}"),
            Ok(RouteInvocationResult::Principal(principal)) => {
                panic!("admitted as {}", principal.id)
            }
            Ok(other) => panic!("admitted: {:?}", other.variant_name()),
        }
    }
    assert_eq!(snapshot(tmp.path()), before, "a refused channel call wrote");
}
