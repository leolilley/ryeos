//! A call that has the node's key sign is signed by the caller's own key or
//! needs `ryeos.sign.node.outbound` at scope any. The services whose outbound
//! calls the node key always signs, and `outbound_principal: node` on push,
//! are refused `node_signature_not_granted` to any other key without it
//! (the operator's key included) before the request is read or any path is
//! touched; the node's own key and a holder of the capability are past it.

use ryeos_api::handlers::remote_push::{
    NODE_SIGNATURE_CAPABILITY, NODE_SIGNATURE_NOT_GRANTED, OutboundPrincipal,
};
use ryeos_api::test_support as test_state;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use serde_json::{Value, json};
use std::sync::Arc;

/// The capabilities of the services whose outbound calls the node key signs.
const SERVICE_CAPS: &[&str] = &[
    "ryeos.execute.service.remote/push",
    "ryeos.execute.service.remote/admin",
    "ryeos.execute.service.remote/descriptor",
    "ryeos.execute.service.remote/sync-project-ai",
    "ryeos.execute.service.remote/project-status",
    "ryeos.execute.service.remote/doctor",
];

fn local(fingerprint: String, scopes: Vec<String>) -> HandlerContext {
    HandlerContext::new_with_authority(
        fingerprint,
        scopes,
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
}

fn service_caps() -> Vec<String> {
    SERVICE_CAPS.iter().map(|cap| (*cap).to_owned()).collect()
}

fn operator_key(state: &AppState) -> String {
    ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
        .unwrap()
        .principal_id()
}

/// Keys holding every service capability at scope any but not the
/// node-signature one: another local key, the operator's own key, and a
/// forwarded remote principal.
fn without_the_capability(state: &AppState) -> Vec<(&'static str, HandlerContext)> {
    vec![
        (
            "another local key",
            local(format!("fp:{}", "b".repeat(64)), service_caps()),
        ),
        (
            "the operator's key without the capability",
            local(operator_key(state), service_caps()),
        ),
        (
            "a remote principal",
            HandlerContext::new_with_authority(
                format!("fp:{}", "a".repeat(64)),
                service_caps(),
                true,
                Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
                Some(format!("site:{}", "c".repeat(64))),
            ),
        ),
        (
            "the node's key forwarded under a delegation",
            forwarded_node_key(state, service_caps()),
        ),
    ]
}

/// The node's own key forwarded by another node under a delegation that
/// lends `scopes`.
fn forwarded_node_key(state: &AppState, scopes: Vec<String>) -> HandlerContext {
    let mut ctx = local(state.identity.principal_id(), scopes);
    ctx.delegated_via = Some(format!("site:{}", "e".repeat(64)));
    ctx
}

/// Keys that are past the node-signature check: a key holding the
/// capability, the full grant, and the node's own key in both spellings.
fn past_the_check(state: &AppState) -> Vec<(&'static str, HandlerContext)> {
    let mut holder = service_caps();
    holder.push(NODE_SIGNATURE_CAPABILITY.to_owned());
    vec![
        (
            "another key holding the capability",
            local(format!("fp:{}", "d".repeat(64)), holder),
        ),
        (
            "the full grant",
            local(operator_key(state), vec!["*".to_owned()]),
        ),
        (
            "the node's own key",
            local(state.identity.principal_id(), Vec::new()),
        ),
        (
            "the node's own key, bare",
            local(state.identity.fingerprint().to_owned(), Vec::new()),
        ),
        (
            "the node's key forwarded under a delegation lending the capability",
            forwarded_node_key(state, {
                let mut lent = service_caps();
                lent.push(NODE_SIGNATURE_CAPABILITY.to_owned());
                lent
            }),
        ),
    ]
}

async fn call(
    state: Arc<AppState>,
    endpoint: &str,
    ctx: HandlerContext,
    params: Value,
) -> anyhow::Result<Value> {
    ryeos_api::test_support::call_endpoint(endpoint, params, ctx, state).await
}

fn is_node_signature_refusal(error: &anyhow::Error) -> bool {
    format!("{error:#}").contains(NODE_SIGNATURE_NOT_GRANTED)
}

fn cases() -> Vec<(&'static str, Value)> {
    vec![
        (
            "remote.descriptor",
            json!({ "name": "n", "url": "https://example.invalid" }),
        ),
        (
            "remote.sync-project-ai",
            json!({ "project": "/nonexistent" }),
        ),
        (
            "remote.project-status",
            json!({ "project": "/nonexistent" }),
        ),
        ("remote.doctor", json!({})),
        ("remote.import-admitted-root-advanced", json!({})),
        (
            "remote.push",
            json!({ "project": "/nonexistent-node-signature", "outbound_principal": "node" }),
        ),
    ]
}

#[tokio::test]
async fn a_node_signature_needs_the_capability_or_the_nodes_own_key() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let state = Arc::new(state);
    for (endpoint, params) in cases() {
        for (label, ctx) in without_the_capability(&state) {
            let error = call(state.clone(), endpoint, ctx, params.clone())
                .await
                .expect_err(endpoint);
            assert!(
                is_node_signature_refusal(&error),
                "{endpoint}, {label}: {error:#}"
            );
        }
        for (label, ctx) in past_the_check(&state) {
            if let Err(error) = call(state.clone(), endpoint, ctx, params.clone()).await {
                assert!(
                    !is_node_signature_refusal(&error),
                    "{endpoint}, {label}: {error:#}"
                );
            }
        }
    }
}

#[test]
fn outbound_principal_node_is_admitted_by_the_key_rule() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    for (label, ctx) in past_the_check(&state) {
        assert_eq!(
            OutboundPrincipal::admit(Some(OutboundPrincipal::Node), &state, &ctx).unwrap(),
            OutboundPrincipal::Node,
            "{label}"
        );
    }
    for (label, ctx) in without_the_capability(&state) {
        let refused =
            OutboundPrincipal::admit(Some(OutboundPrincipal::Node), &state, &ctx).expect_err(label);
        assert!(
            format!("{refused:?}").contains(NODE_SIGNATURE_NOT_GRANTED),
            "{label}: {refused:?}"
        );
        assert_eq!(
            OutboundPrincipal::admit(None, &state, &ctx).unwrap(),
            OutboundPrincipal::Delegated,
            "{label}: with no choice a caller goes out as itself"
        );
    }
    let node = local(state.identity.principal_id(), Vec::new());
    assert_eq!(
        OutboundPrincipal::admit(None, &state, &node).unwrap(),
        OutboundPrincipal::Node,
        "the node's own key has no delegation to present"
    );
}

/// Every string under a key naming scopes or capabilities, anywhere in `value`.
fn granted_scopes(value: &serde_yaml::Value, under_scope_key: bool, out: &mut Vec<String>) {
    match value {
        serde_yaml::Value::String(text) if under_scope_key => out.push(text.clone()),
        serde_yaml::Value::Sequence(items) => {
            for item in items {
                granted_scopes(item, under_scope_key, out);
            }
        }
        serde_yaml::Value::Mapping(map) => {
            for (key, item) in map {
                let scope_key = key.as_str().is_some_and(|key| {
                    key.ends_with("scopes")
                        || key.ends_with("capabilities")
                        || key.ends_with("caps")
                });
                granted_scopes(item, scope_key, out);
            }
        }
        _ => {}
    }
}

/// No shipped init profile names a scope that covers the node-signature
/// capability: it is held only through the full grant.
#[test]
fn no_shipped_profile_grants_the_node_signature() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/.ryeos/node/init/profiles");
    let mut read = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("yaml") {
            continue;
        }
        let profile: serde_yaml::Value =
            serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mut scopes = Vec::new();
        granted_scopes(&profile, false, &mut scopes);
        for scope in &scopes {
            assert!(
                !ryeos_runtime::authorizer::cap_matches(scope, NODE_SIGNATURE_CAPABILITY),
                "{}: scope `{scope}` covers `{NODE_SIGNATURE_CAPABILITY}`",
                path.display()
            );
        }
        read += 1;
    }
    assert!(read >= 15, "read {read} profiles from {}", dir.display());
}
