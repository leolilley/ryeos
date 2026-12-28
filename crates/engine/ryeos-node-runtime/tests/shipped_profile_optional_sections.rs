//! Each shipped init profile lists the sections its release gives a value for
//! their absence, exactly as the release's own policy table does: the list is
//! derived from the table and never written by hand.

use std::path::Path;

use ryeos_node_runtime::node_policy::NodePolicyTable;
use ryeos_node_runtime::node_policy::generation::NodeInitProfile;

fn profiles_directory() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles/.ryeos/node/init/profiles")
}

fn read(path: &Path) -> NodeInitProfile {
    let raw = std::fs::read_to_string(path).unwrap();
    serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw)).unwrap()
}

#[test]
fn every_shipped_profile_lists_the_sections_the_table_says_are_optional() {
    let table = NodePolicyTable::new();
    let mut optional: Vec<String> = table
        .sections()
        .filter(|section| section.when_absent().is_some())
        .map(|section| section.name().to_owned())
        .collect();
    optional.sort();
    assert!(!optional.is_empty(), "the table has optional sections");
    let mut checked = 0;
    for entry in std::fs::read_dir(profiles_directory()).unwrap() {
        let path = entry.unwrap().path();
        let profile = read(&path);
        assert_eq!(
            profile.optional_sections(),
            optional,
            "{} lists other optional sections than the table",
            path.display()
        );
        profile.validate(&table, &path).unwrap();
        checked += 1;
    }
    assert!(checked >= 16, "the shipped profiles were found");
}

#[test]
fn a_profile_whose_optional_list_is_unsorted_or_repeats_is_refused() {
    let table = NodePolicyTable::new();
    let path = profiles_directory().join("core.yaml");
    let mut profile = read(&path);
    profile.optional_sections = vec!["self_enrolment".to_owned(), "host_resources".to_owned()];
    assert!(profile.validate(&table, &path).is_err());
    profile.optional_sections = vec!["host_resources".to_owned(), "host_resources".to_owned()];
    assert!(profile.validate(&table, &path).is_err());
}
