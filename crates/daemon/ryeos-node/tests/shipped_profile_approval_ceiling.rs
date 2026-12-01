//! Every shipped init profile's `approval_ceiling` section lists `allow` only
//! under a host class the same profile's isolation section runs with mode
//! `enforce`, and only for an operation class some shipped worker profile has
//! a rule for that is not deny-only. Any other `allow` would let a person
//! accept a worker's request outside an enclosure, or would name a class no
//! shipped worker can offer.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ryeos_node_runtime::node_policy::sections::approval_ceiling::{
    ApprovalCeilingPolicy, ApprovalClassRule,
};

fn bundles_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../bundles")
}

fn profiles_dir() -> PathBuf {
    bundles_dir().join(".ryeos/node/init/profiles")
}

/// Operation classes some shipped worker profile has a rule for that is not
/// deny-only.
fn acceptable_worker_classes() -> BTreeSet<String> {
    let mut classes = BTreeSet::new();
    let mut profiles = 0usize;
    for bundle in std::fs::read_dir(bundles_dir()).unwrap() {
        let workers = bundle.unwrap().path().join(".ryeos/workers");
        let Ok(workers) = std::fs::read_dir(&workers) else {
            continue;
        };
        for worker in workers {
            let hosted = worker.unwrap().path().join("lib/hosted");
            let Ok(entries) = std::fs::read_dir(&hosted) else {
                continue;
            };
            for entry in entries {
                let path = entry.unwrap().path();
                if !path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".profile.json"))
                {
                    continue;
                }
                profiles += 1;
                let document: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&path).unwrap())
                        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
                let Some(rules) = document["server_requests"].as_array() else {
                    continue;
                };
                for rule in rules {
                    let deny_only = rule["deny_only"]
                        .as_bool()
                        .unwrap_or_else(|| panic!("{}: a rule has no deny_only", path.display()));
                    if !deny_only {
                        let class = rule["operation_class"].as_str().unwrap_or_else(|| {
                            panic!("{}: a rule has no operation class", path.display())
                        });
                        classes.insert(class.to_owned());
                    }
                }
            }
        }
    }
    assert!(profiles > 0, "no shipped worker profile was read");
    classes
}

/// The host classes a profile's isolation section runs with mode `enforce`.
fn enforced_host_classes(path: &Path, profile: &serde_yaml::Value) -> BTreeSet<String> {
    let host_classes = profile["policies"]["isolation"]["policy"]["host_classes"]
        .as_mapping()
        .unwrap_or_else(|| panic!("{} has no isolation host classes", path.display()));
    host_classes
        .iter()
        .filter(|(_, class)| class["mode"].as_str() == Some("enforce"))
        .map(|(name, _)| {
            name.as_str()
                .unwrap_or_else(|| panic!("{}: a host class name is not text", path.display()))
                .to_owned()
        })
        .collect()
}

#[test]
fn shipped_profiles_allow_accept_only_on_enforced_host_classes_for_acceptable_worker_classes() {
    let acceptable = acceptable_worker_classes();
    let mut checked = 0usize;
    for entry in std::fs::read_dir(profiles_dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "yaml") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let profile: serde_yaml::Value = serde_yaml::from_str(&text)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let section = profile["policies"]["approval_ceiling"].clone();
        assert!(
            !section.is_null(),
            "{} has no approval_ceiling policy section",
            path.display()
        );
        let ceiling: ApprovalCeilingPolicy = serde_yaml::from_value(section)
            .unwrap_or_else(|error| panic!("{}: approval_ceiling policy: {error}", path.display()));
        ceiling
            .validate()
            .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
        let enforced = enforced_host_classes(&path, &profile);
        for (host_class, classes) in &ceiling.host_classes {
            for (class, rule) in classes {
                if *rule != ApprovalClassRule::Allow {
                    continue;
                }
                assert!(
                    enforced.contains(host_class),
                    "{} allows `{class}` under host class `{host_class}`, whose isolation mode \
                     is not enforce",
                    path.display()
                );
                assert!(
                    acceptable.contains(class),
                    "{} allows `{class}`, which no shipped worker profile has a rule for that \
                     is not deny-only",
                    path.display()
                );
            }
        }
        checked += 1;
    }
    assert!(
        checked >= 15,
        "expected every shipped profile, saw {checked}"
    );
}

/// The init profiles that let an approval nobody decided in time pause for a
/// later decision. Every other shipped profile admits no pause.
const PAUSING_PROFILES: [&str; 2] = ["standard.yaml", "development.yaml"];

/// Only the standard and development init profiles set a pause ceiling, and
/// every shipped worker rule that pauses declares a lifetime within it; under
/// any other shipped profile a pausing worker profile is refused at admission.
#[test]
fn shipped_profiles_cap_the_pause_lifetime_of_every_shipped_pausing_rule() {
    let mut longest = 0u64;
    for bundle in std::fs::read_dir(bundles_dir()).unwrap() {
        let workers = bundle.unwrap().path().join(".ryeos/workers");
        let Ok(workers) = std::fs::read_dir(&workers) else {
            continue;
        };
        for worker in workers {
            let hosted = worker.unwrap().path().join("lib/hosted");
            let Ok(entries) = std::fs::read_dir(&hosted) else {
                continue;
            };
            for entry in entries {
                let path = entry.unwrap().path();
                if !path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".profile.json"))
                {
                    continue;
                }
                let document: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                if let Some(declared) =
                    ryeos_engine::structured_session_profile::longest_pause_lifetime_seconds(
                        &document,
                    )
                {
                    longest = longest.max(declared);
                }
            }
        }
    }
    assert!(longest > 0, "no shipped worker rule pauses");
    for entry in std::fs::read_dir(profiles_dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "yaml") {
            continue;
        }
        let profile: serde_yaml::Value =
            serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let ceiling: ApprovalCeilingPolicy =
            serde_yaml::from_value(profile["policies"]["approval_ceiling"].clone())
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let name = path.file_name().unwrap().to_str().unwrap();
        if PAUSING_PROFILES.contains(&name) {
            assert!(
                ceiling.max_pause_lifetime_seconds >= longest,
                "{} caps the pause below a shipped worker rule's {longest} seconds",
                path.display()
            );
        } else {
            assert_eq!(
                ceiling.max_pause_lifetime_seconds,
                0,
                "{} admits a pause",
                path.display()
            );
        }
    }
}
