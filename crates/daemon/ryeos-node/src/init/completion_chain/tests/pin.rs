//! The active-selection digest a completion pins, and who may change it.

use super::*;

#[test]
fn a_re_issue_successor_cannot_set_the_active_selection_pin() {
    let (k, pred, regs, _) = update_case();
    let link = reissue::reissue_link(&k, &pred, &regs, "2026-12-04T00:00:00Z", None, None);
    let mut document: Value = serde_json::from_slice(&link.bytes).unwrap();
    document["body"]["active_selection_digest"] = json!(hex('f'));
    let signature = encode_signature(&k.node, &canonical(&document["body"]));
    document["signature"] = json!(signature);
    let link = Link::parse(encode(&document)).unwrap();
    let error = judged_with(&k, &pred, &link, &position_holds).unwrap_err();
    assert_eq!(error.code(), "completion_successor_changed_field");
}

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
