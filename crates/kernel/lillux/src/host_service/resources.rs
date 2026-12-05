//! The administrator's resource record for one node's host service: the
//! enclosing envelope every job and the daemon share, the memory reserved for
//! the daemon inside it, and the OOM score the daemon is started at.
//!
//! It is what host setup passes to the administrator step as one JSON value,
//! and what that step validates before it provisions anything. Everything else
//! that takes a scope envelope receives [`NodeHostResources::envelope`], the
//! unchanged two-field limit.

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::ProcessScopeResourceLimits;

/// The lowest daemon OOM score admitted. -1000 is refused: jobs inherit the
/// daemon's floor at fork, so a daemon at -1000 would let any job make itself
/// unkillable.
pub const MINIMUM_CONTROLLER_OOM_SCORE_ADJ: i16 = -999;
/// The highest daemon OOM score admitted: the daemon is always protected
/// below the kernel's neutral 0.
pub const MAXIMUM_CONTROLLER_OOM_SCORE_ADJ: i16 = -1;

/// One node's host resources, as the administrator set them at host setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeHostResources {
    /// The enclosing memory ceiling for the daemon and every job.
    pub maximum_memory_bytes: u64,
    /// The enclosing task ceiling for the daemon and every job.
    pub maximum_processes: u32,
    /// Memory kept for the daemon: a job's own ceiling never exceeds the
    /// envelope minus this.
    pub controller_reserve_bytes: u64,
    /// The daemon's oom_score_adj, set while its start is still privileged;
    /// also the floor every job inherits.
    pub controller_oom_score_adj: i16,
}

/// Why a resource record was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeHostResourcesRefusal {
    /// The envelope's memory or task ceiling is zero.
    EmptyEnvelope,
    /// The reserve is zero, or leaves no memory for jobs.
    ReserveOutsideEnvelope { reserve: u64, envelope: u64 },
    /// The OOM score is outside -999..=-1.
    OomScoreOutsideRange { value: i16 },
}

impl NodeHostResourcesRefusal {
    /// The stable refusal code.
    pub const fn code(&self) -> &'static str {
        match self {
            NodeHostResourcesRefusal::EmptyEnvelope => "node_resources_envelope_empty",
            NodeHostResourcesRefusal::ReserveOutsideEnvelope { .. } => {
                "node_resources_reserve_outside_envelope"
            }
            NodeHostResourcesRefusal::OomScoreOutsideRange { .. } => {
                "node_resources_oom_score_outside_range"
            }
        }
    }
}

impl fmt::Display for NodeHostResourcesRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeHostResourcesRefusal::EmptyEnvelope => {
                f.write_str("the node memory and process ceilings must be positive")
            }
            NodeHostResourcesRefusal::ReserveOutsideEnvelope { reserve, envelope } => write!(
                f,
                "the controller reserve ({reserve} bytes) must be positive and below the node \
                 memory ceiling ({envelope} bytes)"
            ),
            NodeHostResourcesRefusal::OomScoreOutsideRange { value } => write!(
                f,
                "the controller oom_score_adj ({value}) must be between \
                 {MINIMUM_CONTROLLER_OOM_SCORE_ADJ} and {MAXIMUM_CONTROLLER_OOM_SCORE_ADJ}: \
                 -1000 would let jobs make themselves unkillable, and 0 or above leaves the \
                 daemon unprotected"
            ),
        }
    }
}

impl std::error::Error for NodeHostResourcesRefusal {}

impl NodeHostResources {
    /// Refuse a record the administrator step must not provision.
    pub fn validate(&self) -> Result<(), NodeHostResourcesRefusal> {
        if self.maximum_memory_bytes == 0 || self.maximum_processes == 0 {
            return Err(NodeHostResourcesRefusal::EmptyEnvelope);
        }
        if self.controller_reserve_bytes == 0
            || self.controller_reserve_bytes >= self.maximum_memory_bytes
        {
            return Err(NodeHostResourcesRefusal::ReserveOutsideEnvelope {
                reserve: self.controller_reserve_bytes,
                envelope: self.maximum_memory_bytes,
            });
        }
        if !(MINIMUM_CONTROLLER_OOM_SCORE_ADJ..=MAXIMUM_CONTROLLER_OOM_SCORE_ADJ)
            .contains(&self.controller_oom_score_adj)
        {
            return Err(NodeHostResourcesRefusal::OomScoreOutsideRange {
                value: self.controller_oom_score_adj,
            });
        }
        Ok(())
    }

    /// The two-field envelope every scope ceiling and lifecycle comparison
    /// already takes.
    pub fn envelope(&self) -> ProcessScopeResourceLimits {
        ProcessScopeResourceLimits {
            maximum_memory_bytes: self.maximum_memory_bytes,
            maximum_processes: self.maximum_processes,
        }
    }

    /// The memory a single job may be given: the envelope less the reserve.
    pub fn job_memory_ceiling(&self) -> u64 {
        self.maximum_memory_bytes
            .saturating_sub(self.controller_reserve_bytes)
    }

    /// Parse and validate the administrator's JSON value.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let resources: Self = serde_json::from_str(text)
            .map_err(|error| format!("node_resources_malformed: {error}"))?;
        resources
            .validate()
            .map_err(|refusal| format!("{}: {refusal}", refusal.code()))?;
        Ok(resources)
    }

    /// The compact JSON the administrator step receives as one argument.
    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> NodeHostResources {
        NodeHostResources {
            maximum_memory_bytes: 4_294_967_296,
            maximum_processes: 512,
            controller_reserve_bytes: 536_870_912,
            controller_oom_score_adj: -500,
        }
    }

    #[test]
    fn a_valid_record_round_trips_as_compact_json_without_spaces() {
        let resources = good();
        let json = resources.to_json().unwrap();
        assert!(!json.contains(' '), "one sudoers-matched argument: {json}");
        assert_eq!(NodeHostResources::from_json(&json).unwrap(), resources);
        assert_eq!(
            resources.envelope(),
            ProcessScopeResourceLimits {
                maximum_memory_bytes: 4_294_967_296,
                maximum_processes: 512,
            }
        );
        assert_eq!(resources.job_memory_ceiling(), 4_294_967_296 - 536_870_912);
    }

    #[test]
    fn the_oom_score_range_refuses_minus_1000_and_zero_or_above() {
        for (value, ok) in [
            (-1000, false),
            (-999, true),
            (-500, true),
            (-1, true),
            (0, false),
            (1, false),
        ] {
            let mut resources = good();
            resources.controller_oom_score_adj = value;
            assert_eq!(resources.validate().is_ok(), ok, "{value}");
            if !ok {
                assert_eq!(
                    resources.validate().unwrap_err().code(),
                    "node_resources_oom_score_outside_range"
                );
            }
        }
    }

    #[test]
    fn the_reserve_must_be_positive_and_below_the_envelope() {
        for reserve in [0, 4_294_967_296, 5_000_000_000] {
            let mut resources = good();
            resources.controller_reserve_bytes = reserve;
            assert_eq!(
                resources.validate().unwrap_err().code(),
                "node_resources_reserve_outside_envelope"
            );
        }
        let mut empty = good();
        empty.maximum_processes = 0;
        assert_eq!(
            empty.validate().unwrap_err().code(),
            "node_resources_envelope_empty"
        );
    }

    #[test]
    fn the_json_refuses_missing_and_unknown_fields_typed() {
        let missing = r#"{"maximum_memory_bytes":4294967296,"maximum_processes":512}"#;
        assert!(
            NodeHostResources::from_json(missing)
                .unwrap_err()
                .starts_with("node_resources_malformed")
        );
        let mut value = serde_json::to_value(good()).unwrap();
        value["ambient_allowance"] = true.into();
        assert!(
            NodeHostResources::from_json(&value.to_string())
                .unwrap_err()
                .starts_with("node_resources_malformed")
        );
        let mut bad = serde_json::to_value(good()).unwrap();
        bad["controller_oom_score_adj"] = (-1000).into();
        assert!(
            NodeHostResources::from_json(&bad.to_string())
                .unwrap_err()
                .starts_with("node_resources_oom_score_outside_range")
        );
    }
}
