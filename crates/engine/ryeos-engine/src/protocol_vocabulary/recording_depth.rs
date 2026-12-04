use serde::{Deserialize, Serialize};

/// How much of a run its protocol lets the node record. Each depth includes
/// everything below it. The set is closed: the node either provides the depth a
/// protocol declares or refuses the launch, and never runs it at another one.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RecordingDepth {
    /// Signed start and end, who launched it, the signed item and inputs, exit
    /// or cancel, time and resources.
    Opaque,
    /// Plus the raw streams in order.
    Captured,
    /// Plus the program's own status reports.
    Signalled,
    /// Plus typed actions and effects through a ryeos adapter.
    Structured,
}

impl RecordingDepth {
    pub const ALL: [Self; 4] = [
        Self::Opaque,
        Self::Captured,
        Self::Signalled,
        Self::Structured,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Opaque => "opaque",
            Self::Captured => "captured",
            Self::Signalled => "signalled",
            Self::Structured => "structured",
        }
    }
}

/// The depths this node can record. A computed fact of the build, never
/// policy: no configuration can claim a depth the node cannot provide.
pub const PROVIDED_RECORDING_DEPTHS: [RecordingDepth; 2] =
    [RecordingDepth::Opaque, RecordingDepth::Structured];

impl RecordingDepth {
    /// Whether this node can record a run at this depth.
    pub fn is_provided(self) -> bool {
        PROVIDED_RECORDING_DEPTHS.contains(&self)
    }
}

impl std::fmt::Display for RecordingDepth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_unknown_is_refused() {
        for depth in RecordingDepth::ALL {
            let text = serde_json::to_string(&depth).unwrap();
            assert_eq!(text, format!("\"{}\"", depth.name()));
            assert_eq!(
                serde_json::from_str::<RecordingDepth>(&text).unwrap(),
                depth
            );
        }
        assert!(serde_json::from_str::<RecordingDepth>("\"deep\"").is_err());
    }

    #[test]
    fn this_node_provides_opaque_and_structured_only() {
        assert!(RecordingDepth::Opaque.is_provided());
        assert!(RecordingDepth::Structured.is_provided());
        assert!(!RecordingDepth::Captured.is_provided());
        assert!(!RecordingDepth::Signalled.is_provided());
    }

    #[test]
    fn depths_are_ordered_opaque_to_structured() {
        let mut sorted = RecordingDepth::ALL;
        sorted.sort();
        assert_eq!(sorted, RecordingDepth::ALL);
    }
}
