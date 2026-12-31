use super::*;
use serde_json::json;

struct Machine {
    memory: u64,
    processes: u64,
}

impl MachineFacts for Machine {
    fn memory_bytes(&self) -> Result<u64> {
        Ok(self.memory)
    }
    fn process_limit(&self) -> Result<u64> {
        Ok(self.processes)
    }
}

const GIB: u64 = 1 << 30;

fn rules(memory: (u64, u64), processes: (u64, u64), reserve: u64) -> Value {
    json!({
        "node_memory": {"share_of_memory": {"numerator": memory.0, "denominator": memory.1}},
        "node_processes": {"share_of_process_limit": {"numerator": processes.0, "denominator": processes.1}},
        "controller_reserve": {"bytes": reserve},
        "controller_oom_score_adj": {"value": -500},
    })
}

#[test]
fn two_profiles_on_one_machine_give_their_own_numbers() {
    let machine = Machine {
        memory: 16 * GIB,
        processes: 4000,
    };
    let half = derive(
        &read_rules(&rules((1, 2), (1, 2), 256 << 20)).unwrap(),
        &machine,
        Overrides::default(),
    )
    .unwrap();
    let most = derive(
        &read_rules(&rules((3, 4), (3, 4), 512 << 20)).unwrap(),
        &machine,
        Overrides::default(),
    )
    .unwrap();
    assert_eq!(half.node_memory_bytes.0, 8 * GIB);
    assert_eq!(half.node_processes.0, 2000);
    assert_eq!(half.controller_reserve_bytes.0, 256 << 20);
    assert_eq!(most.node_memory_bytes.0, 12 * GIB);
    assert_eq!(most.node_processes.0, 3000);
    assert_eq!(most.controller_reserve_bytes.0, 512 << 20);
    assert_eq!(most.controller_oom_score_adj.0, -500);
    assert_eq!(
        half.node_memory_bytes.1,
        Derivation::Rule {
            field: "node_memory",
            measured: Some(16 * GIB)
        }
    );
}

#[test]
fn a_flag_replaces_its_rule_and_says_so() {
    let machine = Machine {
        memory: 16 * GIB,
        processes: 4000,
    };
    let derived = derive(
        &read_rules(&rules((1, 2), (1, 2), 256 << 20)).unwrap(),
        &machine,
        Overrides {
            node_memory_bytes: Some(GIB),
            ..Overrides::default()
        },
    )
    .unwrap();
    assert_eq!(derived.node_memory_bytes, (GIB, Derivation::Flag));
    assert_eq!(derived.node_processes.0, 2000);
}

#[test]
fn a_missing_rule_is_refused_naming_the_field() {
    let mut body = rules((1, 2), (1, 2), 1);
    body.as_object_mut().unwrap().remove("controller_reserve");
    let error = format!("{:#}", read_rules(&body).unwrap_err());
    assert!(
        error.starts_with("profile_host_setup_rule_missing:"),
        "{error}"
    );
    assert!(error.contains("`controller_reserve`"), "{error}");
}

#[test]
fn an_unknown_form_or_field_is_refused() {
    for body in [
        json!({"node_memory": {"all_of_memory": true}}),
        json!({"node_memory": {"share_of_memory": {"numerator": 3, "denominator": 2}}}),
        json!({"node_memory": {"bytes": 1, "value": 2}}),
    ] {
        let mut full = rules((1, 2), (1, 2), 1);
        full["node_memory"] = body["node_memory"].clone();
        let error = format!("{:#}", read_rules(&full).unwrap_err());
        assert!(
            error.starts_with("profile_host_setup_rule_unknown:"),
            "{error}"
        );
    }
    let mut extra = rules((1, 2), (1, 2), 1);
    extra["swap"] = json!({"bytes": 1});
    let error = format!("{:#}", read_rules(&extra).unwrap_err());
    assert!(
        error.starts_with("profile_host_setup_rule_unknown:"),
        "{error}"
    );
}

#[test]
fn the_machine_is_read_from_meminfo_and_cgroup_files() {
    assert_eq!(
        mem_total_bytes("MemTotal:       16384 kB\nMemFree: 1 kB\n"),
        Some(16384 * 1024)
    );
    assert_eq!(mem_total_bytes("MemFree: 1 kB\n"), None);
    assert_eq!(cgroup_limit("max\n").unwrap(), None);
    assert_eq!(cgroup_limit("1073741824\n").unwrap(), Some(1 << 30));
    assert!(cgroup_limit("lots").is_err());
    assert_eq!(
        own_cgroup_path("0::/user.slice/x.scope\n"),
        Some("/user.slice/x.scope")
    );
    assert_eq!(lower_of(8, Some(4)), 4);
    assert_eq!(lower_of(8, None), 8);
}

fn eighth_reserve(memory: (u64, u64)) -> Value {
    let mut body = rules(memory, (1, 2), 1);
    body["controller_reserve"] =
        json!({"share_of_node_memory": {"numerator": 1, "denominator": 8}});
    body
}

#[test]
fn a_reserve_share_of_node_memory_follows_the_ceiling_derived_or_flagged() {
    let machine = Machine {
        memory: 16 * GIB,
        processes: 4000,
    };
    let rules = read_rules(&eighth_reserve((1, 2))).unwrap();
    let derived = derive(&rules, &machine, Overrides::default()).unwrap();
    assert_eq!(derived.node_memory_bytes.0, 8 * GIB);
    assert_eq!(derived.controller_reserve_bytes.0, GIB);
    assert_eq!(
        derived.controller_reserve_bytes.1,
        Derivation::OfNodeMemory {
            field: "controller_reserve",
            ceiling: 8 * GIB
        }
    );
    // A flagged ceiling is the one the share is of.
    let flagged = derive(
        &rules,
        &machine,
        Overrides {
            node_memory_bytes: Some(4 * GIB),
            ..Overrides::default()
        },
    )
    .unwrap();
    assert_eq!(flagged.controller_reserve_bytes.0, GIB / 2);
    // A flagged reserve replaces the share.
    let reserve = derive(
        &rules,
        &machine,
        Overrides {
            controller_reserve_bytes: Some(3 << 20),
            ..Overrides::default()
        },
    )
    .unwrap();
    assert_eq!(
        reserve.controller_reserve_bytes,
        (3 << 20, Derivation::Flag)
    );
}

#[test]
fn a_reserve_share_of_node_memory_with_no_ceiling_rule_is_refused() {
    let mut body = eighth_reserve((1, 2));
    body.as_object_mut().unwrap().remove("node_memory");
    let error = format!("{:#}", read_rules(&body).unwrap_err());
    assert!(
        error.starts_with("profile_host_setup_rule_missing:") && error.contains("`node_memory`"),
        "{error}"
    );
}

#[test]
fn only_the_reserve_takes_a_share_of_node_memory() {
    for field in ["node_memory", "node_processes", "controller_oom_score_adj"] {
        let mut body = eighth_reserve((1, 2));
        body[field] = json!({"share_of_node_memory": {"numerator": 1, "denominator": 8}});
        let error = format!("{:#}", read_rules(&body).unwrap_err());
        assert!(
            error.starts_with("profile_host_setup_rule_unknown:")
                && error.contains(&format!("`{field}`"))
                && error.contains("only controller_reserve"),
            "{field}: {error}"
        );
    }
    let mut zero = eighth_reserve((1, 2));
    zero["controller_reserve"] =
        json!({"share_of_node_memory": {"numerator": 0, "denominator": 8}});
    let error = format!("{:#}", read_rules(&zero).unwrap_err());
    assert!(
        error.starts_with("profile_host_setup_rule_unknown:"),
        "{error}"
    );
}
