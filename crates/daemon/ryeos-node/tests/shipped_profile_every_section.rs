//! Every shipped init profile lists every registered node policy section. A
//! section added to the registry lands in all profiles in the same change, or
//! this fails naming the profile and the section; no section is defaulted in
//! code.

use std::path::PathBuf;

use ryeos_node_runtime::node_policy::NodePolicyTable;

fn profiles_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../bundles/.ryeos/node/init/profiles")
}

/// The registered sections a profile's `policies` map does not list, as
/// `profile: section` lines.
fn missing_sections(profile: &str, text: &str, table: &NodePolicyTable) -> Vec<String> {
    let parsed: serde_yaml::Value =
        serde_yaml::from_str(text).unwrap_or_else(|error| panic!("{profile}: {error}"));
    let policies = parsed
        .get("policies")
        .and_then(|value| value.as_mapping())
        .unwrap_or_else(|| panic!("{profile} has no policies map"));
    table
        .sections()
        .map(|section| section.name())
        .filter(|name| !policies.contains_key(*name))
        .map(|name| format!("{profile}: {name}"))
        .collect()
}

#[test]
fn every_shipped_profile_lists_every_registered_policy_section() {
    let table = NodePolicyTable::new();
    let mut checked = 0usize;
    let mut missing = Vec::new();
    for entry in std::fs::read_dir(profiles_dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "yaml") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(&path).unwrap();
        missing.extend(missing_sections(&name, &text, &table));
        checked += 1;
    }
    assert_eq!(checked, 16, "expected the 16 shipped profiles");
    assert!(
        missing.is_empty(),
        "profiles missing registered policy sections:\n{}",
        missing.join("\n")
    );
}

#[test]
fn a_profile_with_one_section_removed_fails_naming_both() {
    let table = NodePolicyTable::new();
    let path = profiles_dir().join("standard.yaml");
    let text = std::fs::read_to_string(&path).unwrap();
    let mut parsed: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
    let section = table.sections().next().unwrap().name();
    parsed["policies"]
        .as_mapping_mut()
        .unwrap()
        .remove(section);
    let reduced = serde_yaml::to_string(&parsed).unwrap();
    assert_eq!(
        missing_sections("standard.yaml", &reduced, &table),
        vec![format!("standard.yaml: {section}")]
    );
}
