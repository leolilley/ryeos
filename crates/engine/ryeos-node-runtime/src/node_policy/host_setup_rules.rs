//! The rules a profile declares for the four numbers `node host setup`
//! hands the host service, and the numbers they give on one machine.
//!
//! Each rule is one of five forms: `share_of_memory` and
//! `share_of_process_limit` (a fraction of what the machine is measured to
//! have), `share_of_node_memory` (a fraction of the node memory ceiling the
//! `node_memory` rule or its flag gives; for `controller_reserve` only),
//! `bytes` (a stated byte count) and `value` (a stated number, for the
//! score). A missing rule is refused `profile_host_setup_rule_missing`
//! naming the field, and a form outside these, or one its field does not
//! take, `profile_host_setup_rule_unknown`.

use anyhow::{Result, anyhow, bail};
use serde_json::Value;

/// The four fields, in the order they are shown.
pub const FIELDS: [&str; 4] = [
    "node_memory",
    "node_processes",
    "controller_reserve",
    "controller_oom_score_adj",
];

/// One rule, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    ShareOfMemory {
        numerator: u64,
        denominator: u64,
    },
    ShareOfProcessLimit {
        numerator: u64,
        denominator: u64,
    },
    /// A share of the node memory ceiling, as derived or flagged.
    ShareOfNodeMemory {
        numerator: u64,
        denominator: u64,
    },
    Bytes(u64),
    Value(i64),
}

/// What the machine is measured to have.
pub trait MachineFacts {
    /// The memory the node may use: the lower of the machine's and its
    /// enclosing cgroup's ceiling.
    fn memory_bytes(&self) -> Result<u64>;
    /// The tasks the node may run: the lower of the kernel's thread limit
    /// and its enclosing cgroup's.
    fn process_limit(&self) -> Result<u64>;
}

/// Where a shown number came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Derivation {
    /// The profile's rule for the field, over `measured` when it is a share.
    Rule {
        field: &'static str,
        measured: Option<u64>,
    },
    /// The profile's rule for the field, a share of the node memory
    /// ceiling `ceiling` (itself from its own rule or flag).
    OfNodeMemory { field: &'static str, ceiling: u64 },
    /// A flag the command named.
    Flag,
}

/// The four numbers, each with where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedHostSetup {
    pub node_memory_bytes: (u64, Derivation),
    pub node_processes: (u32, Derivation),
    pub controller_reserve_bytes: (u64, Derivation),
    pub controller_oom_score_adj: (i16, Derivation),
}

/// Flags the command named, each replacing its rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Overrides {
    pub node_memory_bytes: Option<u64>,
    pub node_processes: Option<u32>,
    pub controller_reserve_bytes: Option<u64>,
    pub controller_oom_score_adj: Option<i16>,
}

/// This machine, read from `/proc` and the cgroup v2 tree it runs in.
pub struct ThisMachine;

impl MachineFacts for ThisMachine {
    fn memory_bytes(&self) -> Result<u64> {
        let meminfo = std::fs::read_to_string("/proc/meminfo")?;
        let total = mem_total_bytes(&meminfo)
            .ok_or_else(|| anyhow!("/proc/meminfo has no MemTotal line"))?;
        Ok(lower_of(total, own_cgroup_limit("memory.max")?))
    }

    fn process_limit(&self) -> Result<u64> {
        let threads = std::fs::read_to_string("/proc/sys/kernel/threads-max")?;
        let threads: u64 = threads
            .trim()
            .parse()
            .map_err(|_| anyhow!("/proc/sys/kernel/threads-max is not a number"))?;
        Ok(lower_of(threads, own_cgroup_limit("pids.max")?))
    }
}

fn lower_of(machine: u64, cgroup: Option<u64>) -> u64 {
    cgroup.map_or(machine, |limit| limit.min(machine))
}

/// `MemTotal` of a `/proc/meminfo` text, in bytes.
pub fn mem_total_bytes(meminfo: &str) -> Option<u64> {
    let line = meminfo.lines().find(|line| line.starts_with("MemTotal:"))?;
    let mut words = line["MemTotal:".len()..].split_whitespace();
    let kib: u64 = words.next()?.parse().ok()?;
    (words.next() == Some("kB")).then_some(kib.checked_mul(1024)?)
}

/// A cgroup v2 limit file's text: `None` for `max`, no limit.
pub fn cgroup_limit(text: &str) -> Result<Option<u64>> {
    match text.trim() {
        "max" => Ok(None),
        number => number
            .parse()
            .map(Some)
            .map_err(|_| anyhow!("cgroup limit `{number}` is neither max nor a number")),
    }
}

/// The cgroup v2 path of this process, from a `/proc/self/cgroup` text.
pub fn own_cgroup_path(proc_cgroup: &str) -> Option<&str> {
    proc_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
}

/// The limit `file` sets on this process's own cgroup, `None` when it sets
/// none or the process is in no cgroup v2 tree.
fn own_cgroup_limit(file: &str) -> Result<Option<u64>> {
    let Ok(proc_cgroup) = std::fs::read_to_string("/proc/self/cgroup") else {
        return Ok(None);
    };
    let Some(path) = own_cgroup_path(&proc_cgroup) else {
        return Ok(None);
    };
    let path = std::path::Path::new("/sys/fs/cgroup")
        .join(path.trim_start_matches('/'))
        .join(file);
    match std::fs::read_to_string(&path) {
        Ok(text) => cgroup_limit(&text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(anyhow!("read {}: {error}", path.display())),
    }
}

/// The rules of a profile's `host_setup` mapping, by field.
pub fn read_rules(body: &Value) -> Result<[Rule; 4]> {
    let mut rules = Vec::with_capacity(FIELDS.len());
    for field in FIELDS {
        let rule = body.get(field).ok_or_else(|| {
            anyhow!(
                "profile_host_setup_rule_missing: the profile's host_setup has no `{field}` rule"
            )
        })?;
        rules.push(read_rule(field, rule)?);
    }
    if let Some(extra) = body
        .as_object()
        .and_then(|map| map.keys().find(|key| !FIELDS.contains(&key.as_str())))
    {
        bail!(
            "profile_host_setup_rule_unknown: the profile's host_setup names `{extra}`, which is no field"
        );
    }
    Ok(rules.try_into().expect("four fields"))
}

fn read_rule(field: &str, rule: &Value) -> Result<Rule> {
    let unknown = || {
        anyhow!(
            "profile_host_setup_rule_unknown: the `{field}` rule is not one of share_of_memory, \
             share_of_process_limit, share_of_node_memory, bytes or value"
        )
    };
    let map = rule
        .as_object()
        .filter(|map| map.len() == 1)
        .ok_or_else(unknown)?;
    let (form, value) = map.iter().next().expect("one entry");
    let share = |value: &Value| -> Result<(u64, u64)> {
        let part = |name: &str| value.get(name).and_then(Value::as_u64);
        match (
            part("numerator"),
            part("denominator"),
            value.as_object().map(|m| m.len()),
        ) {
            (Some(numerator), Some(denominator), Some(2))
                if denominator > 0 && numerator > 0 && numerator <= denominator =>
            {
                Ok((numerator, denominator))
            }
            _ => bail!(
                "profile_host_setup_rule_unknown: the `{field}` share needs a numerator and a \
                 denominator with 0 < numerator <= denominator"
            ),
        }
    };
    Ok(match form.as_str() {
        "share_of_memory" => {
            let (numerator, denominator) = share(value)?;
            Rule::ShareOfMemory {
                numerator,
                denominator,
            }
        }
        "share_of_process_limit" => {
            let (numerator, denominator) = share(value)?;
            Rule::ShareOfProcessLimit {
                numerator,
                denominator,
            }
        }
        "share_of_node_memory" => {
            if field != "controller_reserve" {
                bail!(
                    "profile_host_setup_rule_unknown: the `{field}` rule is share_of_node_memory, \
                     which only controller_reserve takes"
                );
            }
            let (numerator, denominator) = share(value)?;
            Rule::ShareOfNodeMemory {
                numerator,
                denominator,
            }
        }
        "bytes" => Rule::Bytes(value.as_u64().ok_or_else(unknown)?),
        "value" => Rule::Value(value.as_i64().ok_or_else(unknown)?),
        _ => return Err(unknown()),
    })
}

fn apply(field: &'static str, rule: &Rule, facts: &dyn MachineFacts) -> Result<(i128, Derivation)> {
    let share = |measured: u64, numerator: u64, denominator: u64| {
        i128::from(measured) * i128::from(numerator) / i128::from(denominator)
    };
    Ok(match *rule {
        Rule::ShareOfMemory {
            numerator,
            denominator,
        } => {
            let measured = facts.memory_bytes()?;
            (
                share(measured, numerator, denominator),
                Derivation::Rule {
                    field,
                    measured: Some(measured),
                },
            )
        }
        Rule::ShareOfProcessLimit {
            numerator,
            denominator,
        } => {
            let measured = facts.process_limit()?;
            (
                share(measured, numerator, denominator),
                Derivation::Rule {
                    field,
                    measured: Some(measured),
                },
            )
        }
        Rule::ShareOfNodeMemory { .. } => bail!(
            "profile_host_setup_rule_unknown: the `{field}` rule is share_of_node_memory, which \
             only controller_reserve takes"
        ),
        Rule::Bytes(bytes) => (
            i128::from(bytes),
            Derivation::Rule {
                field,
                measured: None,
            },
        ),
        Rule::Value(value) => (
            i128::from(value),
            Derivation::Rule {
                field,
                measured: None,
            },
        ),
    })
}

fn fit<T: TryFrom<i128>>(field: &str, value: i128) -> Result<T> {
    T::try_from(value)
        .map_err(|_| anyhow!("host setup `{field}` comes to {value}, out of its range"))
}

/// The four numbers `rules` give on the machine `facts` describes, with
/// each flag in `overrides` taking its field's place.
pub fn derive(
    rules: &[Rule; 4],
    facts: &dyn MachineFacts,
    overrides: Overrides,
) -> Result<DerivedHostSetup> {
    let pick = |index: usize, flag: Option<i128>| -> Result<(i128, Derivation)> {
        match flag {
            Some(value) => Ok((value, Derivation::Flag)),
            None => apply(FIELDS[index], &rules[index], facts),
        }
    };
    let (memory, memory_from) = pick(0, overrides.node_memory_bytes.map(i128::from))?;
    let (processes, processes_from) = pick(1, overrides.node_processes.map(i128::from))?;
    // The reserve may be a share of the ceiling just derived (or flagged).
    let (reserve, reserve_from) = match (overrides.controller_reserve_bytes, &rules[2]) {
        (
            None,
            Rule::ShareOfNodeMemory {
                numerator,
                denominator,
            },
        ) => {
            let ceiling: u64 = fit(FIELDS[0], memory)?;
            (
                i128::from(ceiling) * i128::from(*numerator) / i128::from(*denominator),
                Derivation::OfNodeMemory {
                    field: FIELDS[2],
                    ceiling,
                },
            )
        }
        (flag, _) => pick(2, flag.map(i128::from))?,
    };
    let (score, score_from) = pick(3, overrides.controller_oom_score_adj.map(i128::from))?;
    Ok(DerivedHostSetup {
        node_memory_bytes: (fit(FIELDS[0], memory)?, memory_from),
        node_processes: (fit(FIELDS[1], processes)?, processes_from),
        controller_reserve_bytes: (fit(FIELDS[2], reserve)?, reserve_from),
        controller_oom_score_adj: (fit(FIELDS[3], score)?, score_from),
    })
}

#[cfg(test)]
#[path = "host_setup_rules_tests.rs"]
mod tests;
