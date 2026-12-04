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

/// One depth an executor provides for one protocol, declared as data in the
/// executor's own signed descriptor (a runtime's, a worker's). The node counts
/// it only for the launch that resolves that executor, and only while the
/// executor's bundle is installed and admitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordingDepthDeclaration {
    /// The protocol's canonical ref, e.g. `protocol:ryeos/core/runtime`.
    pub protocol: String,
    pub depth: RecordingDepth,
}

impl RecordingDepth {
    /// Whether an executor's declarations provide this depth for this
    /// protocol. `Opaque` is the floor: anything runs, so it needs none.
    pub fn is_provided_by(
        self,
        protocol: &str,
        declarations: &[RecordingDepthDeclaration],
    ) -> bool {
        self == Self::Opaque
            || declarations
                .iter()
                .any(|declaration| declaration.depth == self && declaration.protocol == protocol)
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
    fn only_a_declaration_for_that_protocol_provides_a_non_opaque_depth() {
        let declarations = [RecordingDepthDeclaration {
            protocol: "protocol:ryeos/core/runtime".to_owned(),
            depth: RecordingDepth::Structured,
        }];
        let runtime = "protocol:ryeos/core/runtime";
        let other = "protocol:ryeos/core/tool_callback";
        assert!(RecordingDepth::Opaque.is_provided_by(other, &[]));
        assert!(RecordingDepth::Structured.is_provided_by(runtime, &declarations));
        // Pairing: another protocol, another depth, or no declaration is not provided.
        assert!(!RecordingDepth::Structured.is_provided_by(other, &declarations));
        assert!(!RecordingDepth::Signalled.is_provided_by(runtime, &declarations));
        assert!(!RecordingDepth::Structured.is_provided_by(runtime, &[]));
        assert!(!RecordingDepth::Captured.is_provided_by(runtime, &declarations));
    }

    #[test]
    fn depths_are_ordered_opaque_to_structured() {
        let mut sorted = RecordingDepth::ALL;
        sorted.sort();
        assert_eq!(sorted, RecordingDepth::ALL);
    }
}

/// Whose declaration judges the depth a runtime's protocol requires. A runtime
/// that launches another item as its worker names the worker here, as data in
/// its own signed descriptor; the runtime-level admission then requires the
/// resolved worker's own `recording_depths` to declare the depth, and refuses
/// when there is no resolved worker or it does not.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RecordingDepthJudge {
    LaunchedWorker,
}
