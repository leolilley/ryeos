//! The recording depths installed items declare, as entries of the node
//! capability report.
//!
//! One entry per installed `(protocol, depth)`, named
//! `recording_depth:<protocol>:<depth>`, from the same function that lists
//! them for the operator (`Engine::installed_recording_depths`). The entry's
//! grade is `declared`: a signed installed item says it records that depth,
//! and nothing measured it. No capability floor accepts that grade, so these
//! entries never meet or change a floor, and nothing admits a launch from
//! them; a launch is judged against the one executor it resolves.

use lillux::process_control::{HostCapabilities, ProofSource};
use ryeos_engine::installed_recording_depths::InstalledRecordingDepths;

use crate::capability_report::NodeCapabilityReport;

/// The prefix of every recording-depth entry name.
pub const NAME_PREFIX: &str = "recording_depth:";

/// The provider the entries are attributed to.
pub const PROVIDER: &str = "installed_items";

/// The report entry name for one protocol and depth.
pub fn entry_name(protocol: &str, depth: &str) -> String {
    format!("{NAME_PREFIX}{protocol}:{depth}")
}

impl NodeCapabilityReport {
    /// The report with one `declared` entry per installed recording depth,
    /// replacing any recording-depth entry it already held.
    pub fn with_recording_depths(mut self, depths: &InstalledRecordingDepths) -> Self {
        self.provided
            .retain(|name, _| !name.starts_with(NAME_PREFIX));
        let mut view = HostCapabilities {
            provided: std::mem::take(&mut self.provided),
            missing: std::mem::take(&mut self.missing),
        };
        for declared in &depths.declared {
            view.provide(
                &entry_name(&declared.protocol, &declared.depth),
                ProofSource::Declared,
                PROVIDER,
                format!(
                    "declared by {}: not measured by this node",
                    declared.items.join(", ")
                ),
            );
        }
        self.provided = view.provided;
        self.missing = view.missing;
        self
    }
}
