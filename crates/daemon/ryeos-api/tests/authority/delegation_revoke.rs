//! A delegation's tombstone on the receiving node, each call carrying the
//! gate's proof as a real call does (the item declares no owner, so every
//! admitted call holds the capability at scope any): the identity that
//! signed the delegation revokes its own, from a remote node or forwarded;
//! a remote or forwarded caller is refused another identity's; only a
//! direct call from this node's own keys revokes any.

use ryeos_api::handlers::remote_delegation::{TombstoneRequest, tombstone};
use ryeos_api::test_support as test_state;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use ryeos_runtime::authorizer::AuthorizationPolicy;
use ryeos_runtime::grant_check::{CallerGrant, Target};
use std::sync::Arc;

const REVOKE: &str = "ryeos.execute.service.identity/revoke-delegation";

fn operator_key(state: &AppState) -> String {
    ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
        .unwrap()
        .principal_id()
}

fn local(key: String, scopes: &[&str]) -> HandlerContext {
    HandlerContext::new_with_authority(
        key,
        scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
}

/// `context` as the gate hands it on when it admitted the call at scope any.
fn admitted_at_scope_any(state: &AppState, context: HandlerContext) -> HandlerContext {
    let proof = state
        .authorizer
        .check(
            &CallerGrant::at_gate(None, &context.scopes),
            &AuthorizationPolicy::require(REVOKE),
            &Target::undeclared(),
        )
        .expect("the full grant meets the capability at scope any");
    context.with_gate_proof(proof)
}

fn remote(key: String) -> HandlerContext {
    HandlerContext::new_with_authority(
        key,
        vec![REVOKE.to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
        Some("site:home".to_owned()),
    )
}

fn other_identity() -> String {
    format!("fp:{}", "b".repeat(64))
}

fn request(delegator: &str, digit: char) -> TombstoneRequest {
    TombstoneRequest {
        delegator: delegator.to_owned(),
        delegation_digest: digit.to_string().repeat(64),
    }
}

#[tokio::test]
async fn a_remote_delegator_revokes_its_own_delegation() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let operator = operator_key(&state);
    let caller = admitted_at_scope_any(&state, remote(operator.clone()));
    let answer = tombstone(request(&operator, 'a'), caller, Arc::new(state))
        .await
        .expect("the delegator revokes its own");
    assert_eq!(answer["delegator"], operator);
}

#[tokio::test]
async fn a_remote_caller_is_refused_another_identitys_delegation() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let operator = operator_key(&state);
    let caller = admitted_at_scope_any(&state, remote(other_identity()));
    let refused = tombstone(request(&operator, 'b'), caller, Arc::new(state))
        .await
        .expect_err("a remote scope-any holder of another identity is refused");
    assert!(
        format!("{refused:?}").contains("not_the_delegator"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_forwarded_caller_is_refused_another_identitys_delegation() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let operator = operator_key(&state);
    let caller = admitted_at_scope_any(
        &state,
        local(other_identity(), &[REVOKE]).with_delegated_via(Some("site:home".to_owned())),
    );
    let refused = tombstone(request(&operator, 'c'), caller, Arc::new(state))
        .await
        .expect_err("a forwarded call does not reach every owner");
    assert!(
        format!("{refused:?}").contains("not_the_delegator"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_direct_local_scope_any_holder_revokes_any_delegation() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let operator = operator_key(&state);
    let caller = admitted_at_scope_any(&state, local(other_identity(), &[REVOKE]));
    tombstone(request(&operator, 'd'), caller, Arc::new(state))
        .await
        .expect("a direct scope-any holder revokes any delegation");
}
