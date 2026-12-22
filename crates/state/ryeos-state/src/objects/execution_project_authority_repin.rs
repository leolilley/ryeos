//! Pinning an execution's project authority at another snapshot, for a
//! branch that starts from an earlier version of the project.

use super::execution_project_authority::{
    ExecutionProjectAuthority, PinnedProjectRealization, PinnedTerminalPublication,
};

impl ExecutionProjectAuthority {
    /// This authority pinned at `snapshot_hash`: the project, environment,
    /// capability ceiling, child policy and sealed signer project stay, and the
    /// generation the execution starts from (its base and its operational
    /// snapshot) becomes `snapshot_hash`, with no workspace outputs. A
    /// copy-on-write realization that would publish its result to a project
    /// head keeps its result instead, so an execution that starts from an older
    /// snapshot can never move the head over the snapshots made since; one that
    /// keeps or discards its result is unchanged. The answer says whether the
    /// publication was cleared. Only a
    /// pinned generation can be pinned again; a live or projectless authority
    /// answers `None`.
    pub fn repinned_at(&self, snapshot_hash: &str) -> Option<(Self, bool)> {
        let Self::PinnedGeneration { .. } = self else {
            return None;
        };
        let mut repinned = self.clone();
        let mut cleared = false;
        if let Self::PinnedGeneration {
            base_snapshot_hash,
            snapshot_hash: operational,
            workspace_outputs,
            realization,
            ..
        } = &mut repinned
        {
            *base_snapshot_hash = snapshot_hash.to_owned();
            *operational = snapshot_hash.to_owned();
            *workspace_outputs = None;
            if matches!(
                realization,
                PinnedProjectRealization::Cow {
                    terminal_publication: PinnedTerminalPublication::AdvanceHead { .. }
                        | PinnedTerminalPublication::RetainCurrentHead { .. }
                }
            ) {
                *realization = PinnedProjectRealization::Cow {
                    terminal_publication: PinnedTerminalPublication::RetainResult,
                };
                cleared = true;
            }
        }
        repinned.validate().ok()?;
        Some((repinned, cleared))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::EnvironmentAuthority;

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
        let (moved, cleared) = pinned.repinned_at(&"b".repeat(64)).unwrap();
        assert!(!cleared);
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
    fn a_head_publishing_realization_is_cleared_so_an_old_base_never_moves_the_head() {
        let mut checked = 0;
        for publication in [
            PinnedTerminalPublication::AdvanceHead {
                head_ref: "refs/projects/demo".to_owned(),
                expected_hash: "a".repeat(64),
            },
            PinnedTerminalPublication::RetainCurrentHead {
                owner_component: "pid-v1-".to_owned() + &"1".repeat(64),
                project_hash: "a".repeat(64),
                expected_hash: "a".repeat(64),
            },
        ] {
            let pinned = ExecutionProjectAuthority::pinned(
                "d".repeat(64),
                None,
                "a".repeat(64),
                PinnedProjectRealization::Cow {
                    terminal_publication: publication,
                },
                EnvironmentAuthority::None,
                Vec::new(),
            )
            .unwrap();
            checked += 1;
            let (moved, cleared) = pinned.repinned_at(&"b".repeat(64)).unwrap();
            assert!(cleared);
            let ExecutionProjectAuthority::PinnedGeneration { realization, .. } = moved else {
                panic!("a pinned generation");
            };
            assert_eq!(
                realization,
                PinnedProjectRealization::Cow {
                    terminal_publication: PinnedTerminalPublication::RetainResult
                }
            );
        }
        assert_eq!(checked, 2);
    }

    #[test]
    fn a_discarding_realization_stays_discarding() {
        let pinned = ExecutionProjectAuthority::pinned(
            "d".repeat(64),
            None,
            "a".repeat(64),
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::Discard,
            },
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        let (moved, cleared) = pinned.repinned_at(&"b".repeat(64)).unwrap();
        assert!(!cleared);
        let ExecutionProjectAuthority::PinnedGeneration { realization, .. } = moved else {
            panic!("a pinned generation");
        };
        assert_eq!(
            realization,
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::Discard
            }
        );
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
