//! Every shipped init profile's `hosted` policy section is one the node
//! accepts: a profile whose admission is off states no token lifetime, and
//! one whose admission is on states a bounded one. A profile that breaks the
//! section's rule fails here rather than at a node's first start.

use std::path::PathBuf;

use ryeos_node_runtime::node_policy::sections::hosted::HostedNodePolicy;

fn profiles_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../bundles/.ryeos/node/init/profiles")
}

#[test]
fn every_shipped_profile_carries_a_hosted_section_the_node_accepts() {
    let mut checked = 0usize;
    for entry in std::fs::read_dir(profiles_dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "yaml") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let profile: serde_yaml::Value = serde_yaml::from_str(&text)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let section = profile["policies"]["hosted"].clone();
        assert!(
            !section.is_null(),
            "{} has no hosted policy section",
            path.display()
        );
        let hosted: HostedNodePolicy = serde_yaml::from_value(section)
            .unwrap_or_else(|error| panic!("{}: hosted policy: {error}", path.display()));
        hosted
            .validate()
            .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
        checked += 1;
    }
    assert!(
        checked >= 15,
        "expected every shipped profile, saw {checked}"
    );
}
