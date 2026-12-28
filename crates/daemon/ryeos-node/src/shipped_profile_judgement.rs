//! The one judgement of a node's installed policy sections against the
//! profile a release ships.
//!
//! `ryeos node upgrade` and a consumer's bundle-set update both ask the same
//! question of a shipped profile: does the node's installed generation hold
//! every section the release requires? They ask it through
//! [`judge_installed_sections`], and both present a refusal through
//! [`sections_missing_detail`], so the code, the sections named and the cure
//! are the same wherever the question is asked.

use std::collections::BTreeMap;
use std::path::Path;

use ryeos_node_runtime::node_policy::NodePolicyTable;
use ryeos_node_runtime::node_policy::generation::{
    NodePolicySectionsMissing, POLICY_GENERATION_RESET_COMMAND,
};

use crate::ShippedNodeProfile;

/// The typed code a missing section refuses with.
pub const NODE_POLICY_SECTION_MISSING: &str = "node_policy_section_missing";

/// Refuse when the shipped profile carries a mandatory section the installed
/// generation lacks. `table` is the section table of the release judging: a
/// section it knows with a value for its own absence is optional, and a
/// section it does not know is mandatory, since only a release that registers
/// a section can say its absence is harmless. `directory` is named in the
/// refusal as the generation that lacks the section.
pub fn judge_installed_sections(
    directory: &Path,
    installed: &BTreeMap<String, serde_json::Value>,
    shipped: &ShippedNodeProfile,
    table: &NodePolicyTable,
) -> Result<(), NodePolicySectionsMissing> {
    let sections: Vec<String> = shipped
        .policies
        .keys()
        .filter(|name| !installed.contains_key(*name))
        .filter(|name| {
            table
                .get(name)
                .is_none_or(|section| section.when_absent().is_none())
        })
        .cloned()
        .collect();
    if sections.is_empty() {
        return Ok(());
    }
    Err(NodePolicySectionsMissing {
        directory: directory.to_path_buf(),
        sections,
    })
}

/// The structured refusal for a missing section: the one `ryeos node upgrade`,
/// `ryeos node doctor` and a consumer's update print.
pub fn sections_missing_detail(
    missing: &NodePolicySectionsMissing,
    error: &anyhow::Error,
) -> serde_json::Value {
    serde_json::json!({
        "code": NODE_POLICY_SECTION_MISSING,
        "sections": missing.sections,
        "error": format!("{error:#}"),
        "fix": format!("stop the daemon, then run: {POLICY_GENERATION_RESET_COMMAND}"),
    })
}

#[cfg(test)]
#[path = "shipped_profile_judgement_tests.rs"]
mod tests;
