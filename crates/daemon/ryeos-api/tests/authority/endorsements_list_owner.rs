//! The endorsement ledger is the node's. A holder of the list capability at
//! scope any reads all of it and the ledger head, which moves when anyone
//! endorses; a holder at scope own reads only the endorsements whose project
//! it speaks for (the filter itself is tested beside its handler).

use std::sync::Arc;

use ryeos_api::handlers::endorsements::LIST;
use ryeos_api::test_support as test_state;
use ryeos_app::handler_context::HandlerContext;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;

fn key(byte: char) -> HandlerContext {
    HandlerContext::new_with_authority(
        format!("fp:{}", byte.to_string().repeat(64)),
        vec!["ryeos.execute.service.endorsements/list".to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
}

#[tokio::test]
async fn a_holder_at_scope_any_reads_the_ledger_and_its_head() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let state = Arc::new(state);
    for params in [
        serde_json::json!({}),
        serde_json::json!({"project": "pid:v1:none/nobody"}),
    ] {
        let answer =
            ryeos_app::state::test_support::call_service(&LIST, params, key('b'), state.clone())
                .await
                .expect("a verified holder reads the ledger");
        assert!(answer.get("ledger_head").is_some(), "{answer}");
        assert_eq!(answer["endorsements"], serde_json::json!([]), "{answer}");
    }
}

#[tokio::test]
async fn the_operator_still_reads_the_head() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .expect("fixture operator");
    let context = HandlerContext::new_with_authority(
        operator.principal_id(),
        vec!["ryeos.execute.service.endorsements/list".to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    );
    let answer = ryeos_app::state::test_support::call_service(
        &LIST,
        serde_json::json!({}),
        context,
        Arc::new(state),
    )
    .await
    .expect("the operator reads the ledger");
    assert!(answer.get("ledger_head").is_some(), "{answer}");
}
