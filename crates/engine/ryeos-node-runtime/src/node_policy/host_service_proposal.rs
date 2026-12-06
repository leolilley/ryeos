//! The node ceilings a publisher proposes for host setup, and what a given
//! machine can take of them. A proposal is only shown, edited and confirmed;
//! nothing applies it unconfirmed.

use anyhow::{Result, bail};
use lillux::{NodeHostResources, NodeHostResourcesRefusal};
use serde::{Deserialize, Serialize};

/// A shown memory ceiling is a whole number of these.
const MEMORY_STEP_BYTES: u64 = 256 << 20;

/// An exact fraction.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Fraction {
    pub numerator: u32,
    pub denominator: u32,
}

impl Fraction {
    fn of(self, value: u64) -> u64 {
        (u128::from(value) * u128::from(self.numerator) / u128::from(self.denominator)) as u64
    }
}

/// The publisher's proposed node ceilings, with the share of the machine and
/// of the ceiling they may take.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostServiceProposal {
    pub memory_bytes: u64,
    pub processes: u32,
    pub controller_reserve_bytes: u64,
    pub controller_oom_score_adj: i16,
    /// The most of the machine's memory the node's ceiling takes.
    pub max_memory_fraction: Fraction,
    /// The most of the node's ceiling kept for the daemon.
    pub max_reserve_fraction: Fraction,
}

/// A ceiling the machine cannot give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeResourcesAboveMachine {
    Memory { asked: u64, available: u64 },
    Processes { asked: u32, available: u64 },
}

impl NodeResourcesAboveMachine {
    /// The stable refusal code.
    pub const fn code(&self) -> &'static str {
        "node_resources_above_machine"
    }
}

impl std::fmt::Display for NodeResourcesAboveMachine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Memory { asked, available } => write!(
                f,
                "{}: the memory ceiling ({asked} bytes) is above what this machine has \
                 ({available} bytes)",
                self.code()
            ),
            Self::Processes { asked, available } => write!(
                f,
                "{}: the process ceiling ({asked}) is above what this machine has ({available})",
                self.code()
            ),
        }
    }
}

impl std::error::Error for NodeResourcesAboveMachine {}

/// Refuse ceilings above the machine's memory or task maximum.
pub fn refuse_above_machine(
    resources: &NodeHostResources,
    machine_memory_bytes: u64,
    machine_tasks: u64,
) -> std::result::Result<(), NodeResourcesAboveMachine> {
    if resources.maximum_memory_bytes > machine_memory_bytes {
        return Err(NodeResourcesAboveMachine::Memory {
            asked: resources.maximum_memory_bytes,
            available: machine_memory_bytes,
        });
    }
    if u64::from(resources.maximum_processes) > machine_tasks {
        return Err(NodeResourcesAboveMachine::Processes {
            asked: resources.maximum_processes,
            available: machine_tasks,
        });
    }
    Ok(())
}

impl HostServiceProposal {
    fn published(&self) -> NodeHostResources {
        NodeHostResources {
            maximum_memory_bytes: self.memory_bytes,
            maximum_processes: self.processes,
            controller_reserve_bytes: self.controller_reserve_bytes,
            controller_oom_score_adj: self.controller_oom_score_adj,
        }
    }

    /// Refuse a published proposal host setup would not accept as it stands.
    pub fn validate(&self) -> Result<()> {
        let memory = self.max_memory_fraction;
        if memory.numerator == 0 || memory.numerator > memory.denominator {
            bail!("host_service_proposal max_memory_fraction must be above 0 and at most 1");
        }
        let reserve = self.max_reserve_fraction;
        if reserve.numerator == 0 || reserve.numerator >= reserve.denominator {
            bail!("host_service_proposal max_reserve_fraction must be above 0 and below 1");
        }
        if let Err(refusal) = self.published().validate() {
            bail!("host_service_proposal: {}: {refusal}", refusal.code());
        }
        Ok(())
    }

    /// What to show on a machine with this memory and task maximum: never
    /// more than published, never more than the machine's share. A machine
    /// too small for any valid ceiling is refused.
    pub fn for_machine(
        &self,
        machine_memory_bytes: u64,
        machine_tasks: u64,
    ) -> std::result::Result<NodeHostResources, NodeHostResourcesRefusal> {
        let published = self.published();
        let memory = published
            .maximum_memory_bytes
            .min(self.max_memory_fraction.of(machine_memory_bytes));
        let memory = memory - memory % MEMORY_STEP_BYTES;
        let shown = NodeHostResources {
            maximum_memory_bytes: memory,
            maximum_processes: u32::try_from(machine_tasks)
                .unwrap_or(u32::MAX)
                .min(published.maximum_processes),
            controller_reserve_bytes: published
                .controller_reserve_bytes
                .min(self.max_reserve_fraction.of(memory)),
            controller_oom_score_adj: published.controller_oom_score_adj,
        };
        shown.validate()?;
        Ok(shown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    fn proposal() -> HostServiceProposal {
        HostServiceProposal {
            memory_bytes: 8 * GIB,
            processes: 512,
            controller_reserve_bytes: GIB,
            controller_oom_score_adj: -500,
            max_memory_fraction: Fraction {
                numerator: 1,
                denominator: 2,
            },
            max_reserve_fraction: Fraction {
                numerator: 1,
                denominator: 4,
            },
        }
    }

    #[test]
    fn a_large_machine_is_shown_the_published_values() {
        let shown = proposal().for_machine(64 * GIB, 100_000).unwrap();
        assert_eq!(shown, proposal().published());
    }

    #[test]
    fn a_small_machine_lowers_each_value() {
        let shown = proposal().for_machine(3_900_000_000, 100).unwrap();
        assert_eq!(shown.maximum_memory_bytes, 7 * MEMORY_STEP_BYTES);
        assert_eq!(shown.controller_reserve_bytes, 7 * MEMORY_STEP_BYTES / 4);
        assert_eq!(shown.maximum_processes, 100);
        assert_eq!(shown.controller_oom_score_adj, -500);
    }

    #[test]
    fn a_machine_too_small_for_one_step_is_refused() {
        assert_eq!(
            proposal().for_machine(256 << 20, 100),
            Err(NodeHostResourcesRefusal::EmptyEnvelope)
        );
    }

    #[test]
    fn an_edit_above_the_machine_is_refused_by_value() {
        let mut edit = proposal().published();
        assert!(refuse_above_machine(&edit, 8 * GIB, 512).is_ok());
        assert_eq!(
            refuse_above_machine(&edit, 8 * GIB - 1, 512),
            Err(NodeResourcesAboveMachine::Memory {
                asked: 8 * GIB,
                available: 8 * GIB - 1,
            })
        );
        edit.maximum_processes = 513;
        assert_eq!(
            refuse_above_machine(&edit, 8 * GIB, 512),
            Err(NodeResourcesAboveMachine::Processes {
                asked: 513,
                available: 512,
            })
        );
    }

    #[test]
    fn an_improper_fraction_or_invalid_value_is_refused() {
        assert!(proposal().validate().is_ok());
        let broken: [fn(&mut HostServiceProposal); 4] = [
            |p| p.max_memory_fraction.denominator = 0,
            |p| p.max_reserve_fraction.numerator = 4,
            |p| p.processes = 0,
            |p| p.controller_oom_score_adj = 0,
        ];
        for (index, breaking) in broken.into_iter().enumerate() {
            let mut proposal = proposal();
            breaking(&mut proposal);
            assert!(proposal.validate().is_err(), "case {index}");
        }
    }
}
