//! Pinning an execution's project authority at another snapshot, for a
//! branch that starts from an earlier version of the project.

use super::execution_project_authority::ExecutionProjectAuthority;

impl ExecutionProjectAuthority {
    /// This authority pinned at `snapshot_hash`: the project, environment,
    /// capability ceiling, child policy and sealed signer project stay, and the
    /// generation the execution starts from (its base and its operational
    /// snapshot) becomes `snapshot_hash`, with no workspace outputs. Only a
    /// pinned generation can be pinned again; a live or projectless authority
    /// answers `None`.
    pub fn repinned_at(&self, snapshot_hash: &str) -> Option<Self> {
        let Self::PinnedGeneration { .. } = self else {
            return None;
        };
        let mut repinned = self.clone();
        if let Self::PinnedGeneration {
            base_snapshot_hash,
            snapshot_hash: operational,
            workspace_outputs,
            ..
        } = &mut repinned
        {
            *base_snapshot_hash = snapshot_hash.to_owned();
            *operational = snapshot_hash.to_owned();
            *workspace_outputs = None;
        }
        repinned.validate().ok()?;
        Some(repinned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::{
        EnvironmentAuthority, PinnedProjectRealization, PinnedTerminalPublication,
    };

    #[test]
    fn a_pinned_authority_moves_to_the_new_snapshot_and_keeps_the_rest() {
        let pinned = ExecutionProjectAuthority::pinned(
            "d".repeat(64),
            None,
            "a".repeat(64),
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::RetainResult,
            },
            EnvironmentAuthority::None,
            vec!["ryeos.read".to_owned()],
        )
        .unwrap();
        let moved = pinned.repinned_at(&"b".repeat(64)).unwrap();
        assert_eq!(
            moved.subject_base_snapshot_hash(),
            Some("b".repeat(64).as_str())
        );
        assert_eq!(
            moved.operational_snapshot_projection(),
            Some("b".repeat(64).as_str())
        );
        assert_eq!(moved.signer_project(), pinned.signer_project());
    }

    #[test]
    fn a_projectless_authority_cannot_be_pinned_again() {
        assert!(
            ExecutionProjectAuthority::PROJECTLESS
                .repinned_at(&"b".repeat(64))
                .is_none()
        );
    }
}
