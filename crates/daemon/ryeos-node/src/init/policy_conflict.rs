//! Which policy sections a selected node profile and a node's existing policy
//! generation hold differently, named so a refusal says where to look.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

/// The names of the sections present in either map whose bodies differ, in
/// name order. A section only one side holds differs.
pub(super) fn differing_sections(
    selected: &BTreeMap<String, Value>,
    existing: &BTreeMap<String, Value>,
) -> Vec<String> {
    let names: BTreeSet<&String> = selected.keys().chain(existing.keys()).collect();
    names
        .into_iter()
        .filter(|name| selected.get(*name) != existing.get(*name))
        .cloned()
        .collect()
}

#[cfg(test)]
#[path = "policy_conflict_tests.rs"]
mod tests;
