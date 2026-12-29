//! An ordinary direct launch runs only under a guest runtime qualification
//! its signed binding selects, and only for the mechanisms it requires.

use super::*;

fn direct_contract() -> ExternalPlacementBackendContract {
    RetainedExternalExecutionBinding::test_fixture().backend_contract()
}

#[test]
fn a_binding_that_selects_no_qualification_is_refused() {
    let mut contract = direct_contract();
    contract.runtime_qualification = None;
    let error = require_guest_support_claim_selection(
        &contract,
        &[ryeos_external_execution_contract::DIRECT_PROGRAM_SUPPORT_CLAIM],
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("requires a selected guest runtime qualification"),
        "{error:#}"
    );
}
