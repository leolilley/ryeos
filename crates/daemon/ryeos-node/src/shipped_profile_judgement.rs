//! The judgement of a node's installed policy sections against the profile a
//! release ships.
//!
//! One rule says which absent sections refuse: [`mandatory_sections_absent`],
//! beside the policy table. The loader (which is how `ryeos node
//! upgrade` and `ryeos node doctor` judge a generation) applies it to its
//! table's section names; [`judge_installed_sections`] applies it to a shipped
//! profile's section names, for a consumer's update. A refusal is presented
//! through [`sections_missing_detail`], so the code, the sections named and
//! the cure are the same wherever the question is asked.

use std::collections::BTreeMap;
use std::path::Path;

use ryeos_node_runtime::node_policy::generation::{
    NodePolicySectionsMissing, POLICY_GENERATION_RESET_COMMAND,
};
use ryeos_node_runtime::node_policy::{NodePolicyTable, mandatory_sections_absent};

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
    let sections =
        mandatory_sections_absent(table, shipped.policies.keys().map(String::as_str), |name| {
            installed.contains_key(name)
        });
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
