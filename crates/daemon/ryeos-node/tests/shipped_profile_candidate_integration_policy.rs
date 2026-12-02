//! Every shipped init profile carries a candidate integration policy section
//! the node accepts, and its wrapper ceiling is empty: no shipped profile lets
//! an integration wrapper hold any capability. A profile that loses the
//! section, or widens the ceiling, fails here rather than at a node's first
//! start.

use std::path::PathBuf;

use ryeos_node_runtime::node_policy::sections::candidate_integration::CandidateIntegrationPolicy;

fn profiles_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../bundles/.ryeos/node/init/profiles")
}

#[test]
fn every_shipped_profile_carries_an_empty_candidate_integration_wrapper_ceiling() {
    let mut checked = 0usize;
    for entry in std::fs::read_dir(profiles_dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "yaml") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let profile: serde_yaml::Value = serde_yaml::from_str(&text)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let section = profile["policies"]["candidate_integration"].clone();
        assert!(
            !section.is_null(),
            "{} has no candidate integration policy section",
            path.display()
        );
        let policy: CandidateIntegrationPolicy =
            serde_yaml::from_value(section).unwrap_or_else(|error| {
                panic!("{}: candidate integration policy: {error}", path.display())
            });
        policy
            .validate()
            .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
        assert_eq!(policy.schema, 1, "{}", path.display());
        assert!(
            policy.wrapper_ceiling.is_empty(),
            "{} lists a wrapper ceiling capability",
            path.display()
        );
        checked += 1;
    }
    assert!(
        checked >= 15,
        "expected every shipped profile, saw {checked}"
    );
}
