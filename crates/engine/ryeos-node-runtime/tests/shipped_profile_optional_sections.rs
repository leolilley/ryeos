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

#[test]
fn a_profile_that_lists_a_mandatory_section_as_optional_is_refused() {
    let table = NodePolicyTable::new();
    let path = profiles_directory().join("core.yaml");
    let mut profile = read(&path);
    let mandatory = table
        .sections()
        .find(|section| section.when_absent().is_none())
        .expect("the table has a mandatory section")
        .name()
        .to_owned();
    profile.optional_sections = vec![mandatory.clone()];
    let error = profile.validate(&table, &path).unwrap_err();
    assert!(format!("{error:#}").contains(&mandatory), "{error:#}");
    // A name this release's table does not register is allowed: that is the
    // case the list exists for.
    profile.optional_sections = vec!["a_section_a_later_release_adds".to_owned()];
    profile.validate(&table, &path).unwrap();
}

#[test]
fn a_profile_without_the_field_is_refused_naming_it() {
    let path = profiles_directory().join("core.yaml");
    let raw = std::fs::read_to_string(&path).unwrap();
    let body = lillux::signature::strip_signature_lines(&raw);
    let without: String = body
        .lines()
        .filter(|line| {
            !line.starts_with("optional_sections:")
                && !line.starts_with("  - host_resources")
                && !line.starts_with("  - self_enrolment")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let error = serde_yaml::from_str::<NodeInitProfile>(&without).unwrap_err();
    assert!(error.to_string().contains("optional_sections"), "{error}");
}
