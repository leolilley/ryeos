//! Every shipped init profile states the three `authority_change` fields, with
//! the starting values the drafted table records, and a policy generation that
//! omits one refuses to load.

use std::path::PathBuf;

use ryeos_node_runtime::node_policy::NodePolicyTable;
use ryeos_node_runtime::node_policy::generation::NodeInitProfile;
use ryeos_node_runtime::node_policy::sections::authority_change::{
    AuthorityChangePolicy, FIELD_MISSING_CODE, RunOnGrantNarrowing, SECTION_NAME,
};

fn profiles_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../bundles/.ryeos/node/init/profiles")
}

fn shipped_profiles() -> Vec<(PathBuf, NodeInitProfile)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(profiles_dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "yaml") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let profile: NodeInitProfile =
            serde_yaml::from_str(&lillux::signature::strip_signature_lines(&text))
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        found.push((path, profile));
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

#[test]
fn every_shipped_profile_states_the_drafted_authority_change_values() {
    let profiles = shipped_profiles();
    assert_eq!(profiles.len(), 16, "every shipped profile is read");
    for (path, profile) in &profiles {
        let body = profile
            .policies
            .get(SECTION_NAME)
            .unwrap_or_else(|| panic!("{} has no {SECTION_NAME} section", path.display()));
        let policy = AuthorityChangePolicy::from_value(body)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(
            policy,
            AuthorityChangePolicy {
                run_on_grant_narrowing: RunOnGrantNarrowing::AtOnce,
                node_may_be_sealed: false,
                one_key_change_delay_secs: 0,
            },
            "{}",
            path.display()
        );
    }
}

#[test]
fn a_policy_generation_that_omits_a_field_or_the_section_refuses_to_load() {
    let table = NodePolicyTable::new();
    let (path, profile) = shipped_profiles()
        .into_iter()
        .find(|(path, _)| path.file_stem().is_some_and(|stem| stem == "standard"))
        .unwrap();
    let host_class = profile.host_classes().unwrap().remove(0);
    let load = |profile: &NodeInitProfile| {
        profile
            .for_host_class(&host_class)
            .and_then(|selected| selected.validated_generation(&table, &path))
    };
    load(&profile).expect("the shipped profile loads");

    for field in [
        "run_on_grant_narrowing",
        "node_may_be_sealed",
        "one_key_change_delay_secs",
    ] {
        let mut omitting = profile.clone();
        omitting
            .policies
            .get_mut(SECTION_NAME)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(field);
        let error = load(&omitting).unwrap_err();
        assert!(
            format!("{error:#}").contains(&format!("{FIELD_MISSING_CODE}: {field}")),
            "{field}: {error:#}"
        );
    }

    let mut without_section = profile.clone();
    without_section.policies.remove(SECTION_NAME);
    let error = load(&without_section).unwrap_err();
    assert!(
        format!("{error:#}").contains(&format!("requires exactly one `{SECTION_NAME}` policy")),
        "{error:#}"
    );
}
