//! The four host setup numbers, derived from the node's profile on the
//! machine host setup runs on, with any flag in their place.

use super::*;
use ryeos_node_runtime::node_policy::host_setup_rules::{
    Derivation, DerivedHostSetup, MachineFacts, Overrides, derive,
};

/// The numbers for the initialized node at `app_root`. When every flag is
/// given no profile is read; otherwise the rules come from the profile the
/// node was initialized from, in the bundle tree beside this binary.
pub(super) fn derive_for_node(
    app_root: &Path,
    overrides: Overrides,
    machine: &dyn MachineFacts,
) -> Result<DerivedHostSetup> {
    let all_given = overrides.node_memory_bytes.is_some()
        && overrides.node_processes.is_some()
        && overrides.controller_reserve_bytes.is_some()
        && overrides.controller_oom_score_adj.is_some();
    let rules = if all_given {
        // Unused: every field has its flag.
        std::array::from_fn(|_| ryeos_node_runtime::node_policy::host_setup_rules::Rule::Value(0))
    } else {
        let identity = ryeos_node::init::load_recorded_substrate_identity(app_root)?;
        let profile = identity.node_profile.as_deref().context(
            "this node records no init profile, so its host setup numbers cannot be derived; \
             pass all four of --node-memory-bytes, --node-processes, \
             --controller-reserve-bytes and --controller-oom-score-adj",
        )?;
        let source = resolve_bundle_source(None)?;
        ryeos_node::init::profile_host_setup_rules(&source, profile, app_root)?
    };
    derive(&rules, machine, overrides)
}

fn from(derivation: &Derivation) -> String {
    match derivation {
        Derivation::Flag => "the flag you gave".to_owned(),
        Derivation::Rule {
            field,
            measured: Some(measured),
        } => format!("profile host_setup.{field}, over {measured} measured"),
        Derivation::Rule {
            field,
            measured: None,
        } => format!("profile host_setup.{field}"),
        Derivation::OfNodeMemory { field, ceiling } => {
            format!("profile host_setup.{field}, a share of the {ceiling}-byte node memory above")
        }
    }
}

/// One line per number, naming where it came from.
pub(super) fn render(derived: &DerivedHostSetup) -> String {
    [
        format!(
            "node memory: {} bytes ({})",
            derived.node_memory_bytes.0,
            from(&derived.node_memory_bytes.1)
        ),
        format!(
            "node processes: {} ({})",
            derived.node_processes.0,
            from(&derived.node_processes.1)
        ),
        format!(
            "controller reserve: {} bytes ({})",
            derived.controller_reserve_bytes.0,
            from(&derived.controller_reserve_bytes.1)
        ),
        format!(
            "controller oom_score_adj: {} ({})",
            derived.controller_oom_score_adj.0,
            from(&derived.controller_oom_score_adj.1)
        ),
    ]
    .join("\n")
}

#[cfg(test)]
#[path = "host_setup_derive_tests.rs"]
mod tests;
