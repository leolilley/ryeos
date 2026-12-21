//! A delegation's tombstone on the receiving node: the identity that signed
//! the delegation revokes its own with the service's capability at any
//! scope; another identity is refused; a holder of the capability at scope
//! any, as the gate admits it, revokes any.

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

fn request(delegator: &str, digit: char) -> TombstoneRequest {
    TombstoneRequest {
        delegator: delegator.to_owned(),
        delegation_digest: digit.to_string().repeat(64),
    }
}

#[tokio::test]
async fn the_delegators_own_identity_revokes_its_delegation() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let operator = operator_key(&state);
    let answer = tombstone(
        request(&operator, 'a'),
        local(operator.clone(), &[REVOKE]),
        Arc::new(state),
    )
    .await
    .expect("the delegator revokes its own");
    assert_eq!(answer["delegator"], operator);
}

#[tokio::test]
async fn another_identity_may_not_revoke_a_delegation() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let operator = operator_key(&state);
    tombstone(
        request(&operator, 'b'),
        local(format!("fp:{}", "b".repeat(64)), &[REVOKE]),
        Arc::new(state),
    )
    .await
    .expect_err("another identity is refused");
}

#[tokio::test]
async fn a_scope_any_holder_revokes_any_delegation() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let operator = operator_key(&state);
    let caller = admitted_at_scope_any(&state, local(format!("fp:{}", "b".repeat(64)), &["*"]));
    tombstone(request(&operator, 'c'), caller, Arc::new(state))
        .await
        .expect("a scope-any holder revokes any delegation");
}
