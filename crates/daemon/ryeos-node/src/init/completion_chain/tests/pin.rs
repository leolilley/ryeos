//! The active-selection digest a completion pins, and who may change it.

use super::*;

#[test]
fn an_update_successor_that_pins_no_selection_is_refused_typed() {
    let (k, pred, regs, person) = update_case();
    let link = update_successor(
        &k,
        &pred,
        &regs,
        &person,
        Update {
            drop_selection: true,
            ..Update::good()
        },
    );
    let error = judged_with(&k, &pred, &link, &|_, _| Ok(())).unwrap_err();
    assert_eq!(error.code(), "completion_successor_selection_unpinned");
}
