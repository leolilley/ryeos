//! The candidate operation's execute-capability check runs through the one
//! check, over the caller's whole grant.

use std::collections::BTreeMap;

use ryeos_app::handler_context::HandlerContext;
use ryeos_runtime::grant_check::{CallerGrant, EntrySource, GrantEntry, Judged, Scope};

use super::authorize_candidate_operation_refs;

const EXECUTE_TOOL: &str = "ryeos.execute.tool.evaluator/run";

fn caller(scopes: &[&str], grant: Option<CallerGrant>) -> HandlerContext {
    HandlerContext::new(
        "fp:test".to_owned(),
        scopes.iter().map(|s| (*s).to_owned()).collect(),
        true,
    )
    .with_caller_grant(grant)
}

fn own_grant() -> CallerGrant {
    let identity: ryeos_state::principal_id::PrincipalId =
        format!("pid:v1:{}", "a".repeat(64)).parse().unwrap();
    CallerGrant {
        identity: Some(identity),
        entries: vec![GrantEntry {
            capability: EXECUTE_TOOL.to_owned(),
            scope: Scope::Own,
            resources: None,
            conditions: Judged::Met,
            source: EntrySource::Direct,
        }],
    }
}

#[test]
fn an_item_ref_needs_its_execute_capability() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = crate::test_support::build_test_state();
    let none = BTreeMap::new();
    let held = caller(&[EXECUTE_TOOL], None);
    assert!(authorize_candidate_operation_refs("tool:evaluator/run", &none, &held, &state).is_ok());
    let lacking = caller(&["ryeos.execute.tool.other/x"], None);
    assert!(
        authorize_candidate_operation_refs("tool:evaluator/run", &none, &lacking, &state).is_err()
    );
}

#[test]
fn a_scope_own_key_launches_what_it_owns_and_a_ref_binding_needs_its_own_capability() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = crate::test_support::build_test_state();
    let own = caller(&["x"], Some(own_grant()));
    let none = BTreeMap::new();
    assert!(authorize_candidate_operation_refs("tool:evaluator/run", &none, &own, &state).is_ok());
    let mut bindings = BTreeMap::new();
    bindings.insert("extra".to_owned(), "tool:evaluator/other".to_owned());
    assert!(
        authorize_candidate_operation_refs("tool:evaluator/run", &bindings, &own, &state).is_err()
    );
}
