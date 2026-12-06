//! Every shipped init profile carries a `key_custody` policy section the node
//! accepts, and it is the shipped default: a node's own keys and the
//! operator's key accept the platform's secret store, and the official
//! publisher key never does. The release authority's profile is the one
//! profile whose operator key must be a person's. A profile that loses the
//! section or loosens a publisher role fails here rather than at a node's
//! first start.

use std::path::PathBuf;

use ryeos_node_runtime::node_policy::sections::key_custody::{
    KeyCustodyPolicy, KeyRole, OperatorRecovery, StorageClass,
};

fn profiles_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../bundles/.ryeos/node/init/profiles")
}

#[test]
fn every_shipped_profile_carries_the_default_key_custody_policy() {
    let mut checked = 0usize;
    for entry in std::fs::read_dir(profiles_dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "yaml") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let profile: serde_yaml::Value = serde_yaml::from_str(&text)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let section = profile["policies"]["key_custody"].clone();
        assert!(
            !section.is_null(),
            "{} has no key_custody policy section",
            path.display()
        );
        let body: serde_json::Value = serde_yaml::from_value(section)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let policy = KeyCustodyPolicy::from_value(&body)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let mut expected = KeyCustodyPolicy::as_shipped();
        let stem = path.file_stem().unwrap().to_str().unwrap().to_owned();
        // The local default lets the operator's key be platform held; the
        // release authority's operator key is always a person's.
        if stem == "release-authority" {
            expected.roles.insert(
                KeyRole::Operator,
                vec![StorageClass::HardwareSealed, StorageClass::OperatorUnlocked],
            );
        }
        assert_eq!(
            policy
                .judge_role(KeyRole::Operator, StorageClass::PlatformHeld)
                .is_ok(),
            stem != "release-authority",
            "{}",
            path.display()
        );
        expected.operator_recovery = match stem.as_str() {
            "hosted-node" | "hosted-controller" | "hosted-workflow" | "member"
            | "release-authority" => OperatorRecovery::Nobody,
            _ => OperatorRecovery::AnyActiveRecordKey,
        };
        assert_eq!(policy, expected, "{}", path.display());
        // Adding platform_held to the operator row is wider, so a policy
        // apply that does it is judged as widening.
        if stem == "release-authority" {
            let shipped_local = KeyCustodyPolicy::as_shipped().to_value();
            assert!(
                ryeos_node_runtime::node_policy::sections::key_custody::widens(
                    &body,
                    &shipped_local
                ),
                "{}",
                path.display()
            );
        }
        assert!(
            policy
                .judge_role(KeyRole::OfficialPublisher, StorageClass::PlatformHeld)
                .is_err(),
            "{} lets the official publisher key be platform held",
            path.display()
        );
        assert!(
            policy
                .judge_role(KeyRole::Identity, StorageClass::PlatformHeld)
                .is_ok(),
            "{} refuses a platform held node identity key",
            path.display()
        );
        checked += 1;
    }
    assert!(
        checked >= 15,
        "expected every shipped profile, saw {checked}"
    );
}
