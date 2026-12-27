use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::differing_sections;

fn policies(entries: &[(&str, Value)]) -> BTreeMap<String, Value> {
    entries
        .iter()
        .map(|(name, body)| ((*name).to_owned(), body.clone()))
        .collect()
}

#[test]
fn equal_maps_differ_nowhere() {
    let both = policies(&[("isolation", json!({"a": 1})), ("capacity", json!({}))]);
    assert!(differing_sections(&both, &both.clone()).is_empty());
}

#[test]
fn a_changed_body_and_a_section_only_one_side_holds_are_named_in_order() {
    let selected = policies(&[
        ("isolation", json!({"a": 1})),
        ("capacity", json!({})),
        ("extra", json!(true)),
    ]);
    let existing = policies(&[
        ("isolation", json!({"a": 2})),
        ("capacity", json!({})),
        ("alone", json!(1)),
    ]);
    assert_eq!(
        differing_sections(&selected, &existing),
        ["alone", "extra", "isolation"]
    );
}
