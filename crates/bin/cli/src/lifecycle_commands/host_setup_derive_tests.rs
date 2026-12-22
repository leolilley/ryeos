use super::*;
use ryeos_node_runtime::node_policy::host_setup_rules::{Rule, ThisMachine};

struct Machine;

impl MachineFacts for Machine {
    fn memory_bytes(&self) -> Result<u64> {
        Ok(16 << 30)
    }
    fn process_limit(&self) -> Result<u64> {
        Ok(4000)
    }
}

#[test]
fn the_shown_numbers_name_the_rule_or_the_flag_each_came_from() {
    let rules = [
        Rule::ShareOfMemory {
            numerator: 1,
            denominator: 2,
        },
        Rule::ShareOfProcessLimit {
            numerator: 1,
            denominator: 2,
        },
        Rule::Bytes(256 << 20),
        Rule::Value(-500),
    ];
    let derived = derive(
        &rules,
        &Machine,
        Overrides {
            node_processes: Some(100),
            ..Overrides::default()
        },
    )
    .unwrap();
    let shown = render(&derived);
    assert!(
        shown.contains(&format!(
            "node memory: {} bytes (profile host_setup.node_memory, over {} measured)",
            8u64 << 30,
            16u64 << 30
        )),
        "{shown}"
    );
    assert!(
        shown.contains("node processes: 100 (the flag you gave)"),
        "{shown}"
    );
    assert!(
        shown.contains(
            "controller oom_score_adj: -500 (profile host_setup.controller_oom_score_adj)"
        ),
        "{shown}"
    );
}

#[test]
fn with_every_flag_given_no_profile_is_read() {
    let home = tempfile::tempdir().unwrap();
    let derived = derive_for_node(
        home.path(),
        Overrides {
            node_memory_bytes: Some(1 << 30),
            node_processes: Some(64),
            controller_reserve_bytes: Some(128 << 20),
            controller_oom_score_adj: Some(-500),
        },
        &ThisMachine,
    )
    .unwrap();
    assert_eq!(derived.node_processes, (64, Derivation::Flag));
}

#[test]
fn a_reserve_from_the_ceiling_says_which_ceiling() {
    let rules = [
        Rule::ShareOfMemory {
            numerator: 1,
            denominator: 2,
        },
        Rule::Value(100),
        Rule::ShareOfNodeMemory {
            numerator: 1,
            denominator: 8,
        },
        Rule::Value(-500),
    ];
    let shown = render(&derive(&rules, &Machine, Overrides::default()).unwrap());
    assert!(
        shown.contains(&format!(
            "controller reserve: {} bytes (profile host_setup.controller_reserve, a share of the {}-byte node memory above)",
            1u64 << 30,
            8u64 << 30
        )),
        "{shown}"
    );
}
