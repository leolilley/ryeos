//! Whether a worker left behind by a dead daemon is proved gone because the
//! enclosure it ran in has ended.
//!
//! A daemon that runs as the only child of an init in its own pid namespace
//! ends that namespace when it exits: the init exits with its only child and
//! the kernel kills every process still in the namespace. A new daemon that
//! holds the node's exclusive state lock in the same boot knows the previous
//! daemon has exited, and that its enclosure, if it was shaped like that, is
//! gone with every worker in it. This module decides, from recorded facts
//! only, whether that chain holds for one held worker. It reads no host
//! state itself: the caller passes the facts, so each refusal is a plain
//! unit test, and nothing here settles a session or releases a lock.

use serde::{Deserialize, Serialize};

/// The stored shape of [`EnclosureGenerationRecord`].
pub const ENCLOSURE_RECORD_SCHEMA_VERSION: u32 = 1;

/// What one daemon generation recorded about its own enclosure when it
/// started. It names the generation the held worker row carries
/// (`worker_process.daemon_generation_id`), so a record cannot be confused
/// with another generation's even when a pid-namespace inode is reused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnclosureGenerationRecord {
    pub schema_version: u32,
    pub daemon_generation_id: String,
    pub boot_id: String,
    /// The daemon's pid namespace, `pid:[<inode>]`, as its workers record it.
    pub pid_namespace: String,
    pub pid1: EnclosurePid1,
}

/// Pid 1 of the daemon's pid namespace, as the daemon saw it at start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnclosurePid1 {
    /// Whether pid 1 was the daemon's parent. An init that is not the
    /// daemon's direct parent does not exit with it.
    pub is_daemon_parent: bool,
    /// The sha256 of pid 1's executable, or `None` when it could not be read.
    pub executable_sha256: Option<String>,
}

/// One entry of the node's signed list of inits trusted to exit with their
/// only child. Matching is by `sha256` alone; the name is for reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedInit {
    pub name: String,
    pub sha256: String,
}

/// Where the node's state directory lives. The state lock proves the previous
/// holder exited only where `flock` is real and shared by every incarnation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateFilesystem {
    Local,
    Network,
    /// The filesystem type could not be read.
    Unknown,
}

/// The facts the new daemon supplies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofFacts<'a> {
    pub current_boot_id: &'a str,
    /// The generation id of the daemon asking.
    pub current_daemon_generation_id: &'a str,
    /// The asking daemon's own pid namespace, or `None` when it cannot be
    /// read.
    pub current_pid_namespace: Option<&'a str>,
    pub state_filesystem: StateFilesystem,
    /// This daemon holds the exclusive state lock, taken in the current boot.
    pub state_lock_held_this_boot: bool,
    /// `cgroup.events` `populated` of the enclosure's cgroup, when one is
    /// delegated and readable.
    pub enclosure_cgroup_populated: Option<bool>,
    pub trusted_inits: &'a [TrustedInit],
    /// The digest of the admitted isolation policy the list came from.
    pub policy_digest: &'a str,
}

/// The identity a held worker row carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldWorker<'a> {
    pub boot_id: &'a str,
    pub pid_namespace: &'a str,
    pub daemon_generation_id: &'a str,
}

/// How strongly the enclosure's end is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofGrade {
    /// The init exited with its only child and the enclosure's cgroup is
    /// empty.
    Available,
    /// The init exited with its only child and the kernel ends the namespace;
    /// no cgroup reading shows it empty.
    InitExitOnly,
}

/// The verdict. `Unavailable` never settles anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnclosureProof {
    /// The worker ran in an earlier boot, so every pid namespace it could
    /// have been in is gone; no enclosure record is needed.
    SettledByBoot {
        held_boot_id: String,
        current_boot_id: String,
    },
    /// The worker ran in the previous daemon's enclosure, whose init exits
    /// with its only child, and this daemon holds the state lock.
    SettledByLock {
        grade: ProofGrade,
        init_name: String,
        init_sha256: String,
        policy_digest: String,
    },
    Unavailable {
        reason: String,
    },
}

fn unavailable(reason: impl Into<String>) -> EnclosureProof {
    EnclosureProof::Unavailable {
        reason: reason.into(),
    }
}

/// Decide whether `held` is proved gone. Every refusal names why.
pub fn evaluate(
    held: &HeldWorker<'_>,
    record: Option<&EnclosureGenerationRecord>,
    facts: &ProofFacts<'_>,
) -> EnclosureProof {
    if held.boot_id.is_empty() || facts.current_boot_id.is_empty() {
        return unavailable(
            "a boot id is unreadable, so the boot of the worker cannot be compared",
        );
    }
    if held.boot_id != facts.current_boot_id {
        return EnclosureProof::SettledByBoot {
            held_boot_id: held.boot_id.to_owned(),
            current_boot_id: facts.current_boot_id.to_owned(),
        };
    }
    // The lock proof is about a PREVIOUS daemon. A worker of the generation
    // that is asking has a live enclosure, and the lock this daemon holds
    // says nothing about it.
    if facts.current_daemon_generation_id.is_empty() {
        return unavailable("this daemon's generation id is unknown");
    }
    if held.daemon_generation_id == facts.current_daemon_generation_id {
        return unavailable("the worker belongs to this running daemon generation");
    }
    // A daemon inside the worker's own pid namespace shows that namespace's
    // init never ended. The same-namespace pid check judges that worker.
    match facts.current_pid_namespace {
        None => return unavailable("this daemon's own pid namespace is unreadable"),
        Some(own) if own == held.pid_namespace => {
            return unavailable(
                "this daemon runs in the worker's pid namespace, so that namespace's init never ended",
            );
        }
        Some(_) => {}
    }
    let Some(record) = record else {
        return unavailable(format!(
            "no enclosure record exists for daemon generation `{}`",
            held.daemon_generation_id
        ));
    };
    if record.schema_version != ENCLOSURE_RECORD_SCHEMA_VERSION {
        return unavailable("the enclosure record has an unknown schema version");
    }
    if record.daemon_generation_id != held.daemon_generation_id {
        return unavailable("the enclosure record names another daemon generation");
    }
    if record.boot_id != held.boot_id {
        return unavailable("the enclosure record names another boot");
    }
    if record.pid_namespace != held.pid_namespace {
        return unavailable("the worker's pid namespace is not the recorded enclosure's");
    }
    if !record.pid1.is_daemon_parent {
        return unavailable("pid 1 of the enclosure was not the daemon's parent");
    }
    let Some(digest) = record.pid1.executable_sha256.as_deref() else {
        return unavailable("the digest of the enclosure's pid 1 executable was not readable");
    };
    let Some(init) = facts
        .trusted_inits
        .iter()
        .find(|init| init.sha256 == digest)
    else {
        return unavailable(format!(
            "the enclosure's pid 1 executable (sha256 {digest}) is not a trusted exit-with-child init"
        ));
    };
    match facts.state_filesystem {
        StateFilesystem::Local => {}
        StateFilesystem::Network => {
            return unavailable("the state directory is on a network filesystem");
        }
        StateFilesystem::Unknown => {
            return unavailable("the state directory's filesystem was not shown to be local");
        }
    }
    if !facts.state_lock_held_this_boot {
        return unavailable(
            "this daemon does not hold the exclusive state lock taken in this boot",
        );
    }
    let grade = match facts.enclosure_cgroup_populated {
        Some(true) => return unavailable("the enclosure's cgroup still has processes"),
        Some(false) => ProofGrade::Available,
        None => ProofGrade::InitExitOnly,
    };
    EnclosureProof::SettledByLock {
        grade,
        init_name: init.name.clone(),
        init_sha256: init.sha256.clone(),
        policy_digest: facts.policy_digest.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOT: &str = "058abad3-df01-4d79-8d1c-b0749cbbe471";
    const NAMESPACE: &str = "pid:[4026532281]";
    const GENERATION: &str = "daemon-2-T-d1c908c6";
    const NEXT_GENERATION: &str = "daemon-3-T-7a1e0f42";
    const NEXT_NAMESPACE: &str = "pid:[4026532999]";
    const TINI: &str = "11111111111111111111111111111111111111111111111111111111111111aa";

    fn trusted() -> Vec<TrustedInit> {
        vec![TrustedInit {
            name: "tini".to_owned(),
            sha256: TINI.to_owned(),
        }]
    }

    fn record() -> EnclosureGenerationRecord {
        EnclosureGenerationRecord {
            schema_version: ENCLOSURE_RECORD_SCHEMA_VERSION,
            daemon_generation_id: GENERATION.to_owned(),
            boot_id: BOOT.to_owned(),
            pid_namespace: NAMESPACE.to_owned(),
            pid1: EnclosurePid1 {
                is_daemon_parent: true,
                executable_sha256: Some(TINI.to_owned()),
            },
        }
    }

    fn held() -> HeldWorker<'static> {
        HeldWorker {
            boot_id: BOOT,
            pid_namespace: NAMESPACE,
            daemon_generation_id: GENERATION,
        }
    }

    fn facts<'a>(inits: &'a [TrustedInit]) -> ProofFacts<'a> {
        ProofFacts {
            current_boot_id: BOOT,
            current_daemon_generation_id: NEXT_GENERATION,
            current_pid_namespace: Some(NEXT_NAMESPACE),
            state_filesystem: StateFilesystem::Local,
            state_lock_held_this_boot: true,
            enclosure_cgroup_populated: None,
            trusted_inits: inits,
            policy_digest: "policy-digest-1",
        }
    }

    fn reason(proof: EnclosureProof) -> String {
        match proof {
            EnclosureProof::Unavailable { reason } => reason,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_matching_record_with_the_lock_held_settles_and_names_the_entry_and_policy() {
        let inits = trusted();
        let proof = evaluate(&held(), Some(&record()), &facts(&inits));
        assert_eq!(
            proof,
            EnclosureProof::SettledByLock {
                grade: ProofGrade::InitExitOnly,
                init_name: "tini".to_owned(),
                init_sha256: TINI.to_owned(),
                policy_digest: "policy-digest-1".to_owned(),
            }
        );
    }

    #[test]
    fn an_empty_enclosure_cgroup_raises_the_grade_and_a_populated_one_refuses() {
        let inits = trusted();
        let mut shown = facts(&inits);
        shown.enclosure_cgroup_populated = Some(false);
        assert!(matches!(
            evaluate(&held(), Some(&record()), &shown),
            EnclosureProof::SettledByLock {
                grade: ProofGrade::Available,
                ..
            }
        ));
        shown.enclosure_cgroup_populated = Some(true);
        assert!(reason(evaluate(&held(), Some(&record()), &shown)).contains("cgroup"));
    }

    #[test]
    fn a_changed_boot_settles_with_no_record() {
        let inits = trusted();
        let mut later = facts(&inits);
        later.current_boot_id = "a-later-boot";
        let proof = evaluate(&held(), None, &later);
        assert_eq!(
            proof,
            EnclosureProof::SettledByBoot {
                held_boot_id: BOOT.to_owned(),
                current_boot_id: "a-later-boot".to_owned(),
            }
        );
    }

    #[test]
    fn an_unreadable_boot_id_is_never_a_changed_boot() {
        let inits = trusted();
        let mut unreadable = facts(&inits);
        unreadable.current_boot_id = "";
        assert!(reason(evaluate(&held(), Some(&record()), &unreadable)).contains("boot id"));
        let mut worker = held();
        worker.boot_id = "";
        assert!(reason(evaluate(&worker, Some(&record()), &facts(&inits))).contains("boot id"));
    }

    #[test]
    fn a_worker_of_the_asking_generation_is_never_settled_by_the_lock() {
        let inits = trusted();
        let mut own = facts(&inits);
        own.current_daemon_generation_id = GENERATION;
        assert!(
            reason(evaluate(&held(), Some(&record()), &own)).contains("running daemon generation")
        );
        own.current_daemon_generation_id = "";
        assert!(
            reason(evaluate(&held(), Some(&record()), &own)).contains("generation id is unknown")
        );
    }

    #[test]
    fn a_daemon_in_the_workers_own_namespace_or_an_unreadable_one_refuses() {
        let inits = trusted();
        let mut inside = facts(&inits);
        inside.current_pid_namespace = Some(NAMESPACE);
        assert!(reason(evaluate(&held(), Some(&record()), &inside)).contains("init never ended"));
        inside.current_pid_namespace = None;
        assert!(reason(evaluate(&held(), Some(&record()), &inside)).contains("unreadable"));
    }

    #[test]
    fn a_missing_record_refuses_and_names_the_generation() {
        let inits = trusted();
        let why = reason(evaluate(&held(), None, &facts(&inits)));
        assert!(why.contains(GENERATION), "{why}");
    }

    #[test]
    fn a_record_that_names_another_generation_namespace_or_boot_refuses() {
        let inits = trusted();
        let mut other_generation = record();
        other_generation.daemon_generation_id = "daemon-1-T-other".to_owned();
        assert!(
            reason(evaluate(&held(), Some(&other_generation), &facts(&inits)))
                .contains("another daemon generation")
        );
        let mut other_namespace = record();
        other_namespace.pid_namespace = "pid:[4026539999]".to_owned();
        assert!(
            reason(evaluate(&held(), Some(&other_namespace), &facts(&inits)))
                .contains("pid namespace")
        );
        let mut other_boot = record();
        other_boot.boot_id = "another-boot".to_owned();
        assert!(
            reason(evaluate(&held(), Some(&other_boot), &facts(&inits))).contains("another boot")
        );
        let mut future_shape = record();
        future_shape.schema_version = ENCLOSURE_RECORD_SCHEMA_VERSION + 1;
        assert!(
            reason(evaluate(&held(), Some(&future_shape), &facts(&inits)))
                .contains("schema version")
        );
    }

    #[test]
    fn pid_1_that_is_not_the_daemons_parent_refuses() {
        let inits = trusted();
        let mut grandparent = record();
        grandparent.pid1.is_daemon_parent = false;
        assert!(
            reason(evaluate(&held(), Some(&grandparent), &facts(&inits)))
                .contains("not the daemon's parent")
        );
    }

    #[test]
    fn a_listed_name_with_another_digest_is_refused_and_only_the_digest_matches() {
        let inits = trusted();
        // pid 1 is a different executable that a signed list does not hold.
        let mut impostor = record();
        impostor.pid1.executable_sha256 =
            Some("22222222222222222222222222222222222222222222222222222222222222bb".to_owned());
        let why = reason(evaluate(&held(), Some(&impostor), &facts(&inits)));
        assert!(why.contains("not a trusted exit-with-child init"), "{why}");
        // An init that exits with its child is never trusted by name: the list
        // entry for a name with a different digest does not match.
        let renamed = vec![TrustedInit {
            name: "tini".to_owned(),
            sha256: "33333333333333333333333333333333333333333333333333333333333333cc".to_owned(),
        }];
        assert!(
            reason(evaluate(&held(), Some(&record()), &facts(&renamed)))
                .contains("not a trusted exit-with-child init")
        );
        // An unreadable pid 1 executable refuses.
        let mut unreadable = record();
        unreadable.pid1.executable_sha256 = None;
        assert!(
            reason(evaluate(&held(), Some(&unreadable), &facts(&inits))).contains("not readable")
        );
        // A runit, s6 or systemd pid 1 is simply not on the list.
        assert!(reason(evaluate(&held(), Some(&record()), &facts(&[]))).contains("not a trusted"));
    }

    #[test]
    fn a_state_directory_not_shown_local_never_settles() {
        let inits = trusted();
        let mut network = facts(&inits);
        network.state_filesystem = StateFilesystem::Network;
        assert!(reason(evaluate(&held(), Some(&record()), &network)).contains("network"));
        let mut unknown = facts(&inits);
        unknown.state_filesystem = StateFilesystem::Unknown;
        assert!(
            reason(evaluate(&held(), Some(&record()), &unknown)).contains("not shown to be local")
        );
    }

    #[test]
    fn a_lock_not_held_in_this_boot_never_settles() {
        let inits = trusted();
        let mut unlocked = facts(&inits);
        unlocked.state_lock_held_this_boot = false;
        assert!(
            reason(evaluate(&held(), Some(&record()), &unlocked)).contains("exclusive state lock")
        );
    }

    #[test]
    fn the_record_round_trips_and_refuses_unknown_fields() {
        let encoded = serde_json::to_string(&record()).unwrap();
        let decoded: EnclosureGenerationRecord = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, record());
        let mut value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        value["note"] = serde_json::json!("extra");
        assert!(serde_json::from_value::<EnclosureGenerationRecord>(value).is_err());
    }
}
