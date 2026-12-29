use super::*;
use ryeos_node_runtime::node_policy::sections::{authority_log, host_resources};
use serde_json::json;

fn shipped(names: &[&str]) -> ShippedNodeProfile {
    ShippedNodeProfile {
        digest: "sha256:x".to_owned(),
        policies: names
            .iter()
            .map(|name| ((*name).to_owned(), json!({})))
            .collect(),
        bundles: Vec::new(),
        optional_sections: Vec::new(),
    }
}

fn installed(names: &[&str]) -> BTreeMap<String, serde_json::Value> {
    names
        .iter()
        .map(|name| ((*name).to_owned(), json!({})))
        .collect()
}

#[test]
fn a_mandatory_section_the_node_lacks_is_refused_by_name() {
    let table = NodePolicyTable::new();
    let missing = judge_installed_sections(
        Path::new("/node/policies"),
        &installed(&[]),
        &shipped(&[authority_log::SECTION_NAME]),
        &table,
    )
    .unwrap_err();
    assert_eq!(missing.sections, [authority_log::SECTION_NAME]);
    assert_eq!(missing.directory, Path::new("/node/policies"));
}

#[test]
fn a_section_the_node_holds_is_not_missing() {
    let table = NodePolicyTable::new();
    judge_installed_sections(
        Path::new("/node/policies"),
        &installed(&[authority_log::SECTION_NAME]),
        &shipped(&[authority_log::SECTION_NAME]),
        &table,
    )
    .unwrap();
}

#[test]
fn a_section_with_a_stated_absence_is_optional() {
    let table = NodePolicyTable::new();
    let section = table.get(host_resources::SECTION_NAME).unwrap();
    assert!(
        section.when_absent().is_some(),
        "the fixture section stays optional"
    );
    judge_installed_sections(
        Path::new("/node/policies"),
        &installed(&[]),
        &shipped(&[host_resources::SECTION_NAME]),
        &table,
    )
    .unwrap();
}

#[test]
fn a_section_this_release_does_not_register_is_mandatory() {
    let table = NodePolicyTable::new();
    let missing = judge_installed_sections(
        Path::new("/node/policies"),
        &installed(&[]),
        &shipped(&["a_section_a_later_release_adds"]),
        &table,
    )
    .unwrap_err();
    assert_eq!(missing.sections, ["a_section_a_later_release_adds"]);
}

#[test]
fn the_detail_carries_the_code_the_sections_and_the_cure() {
    let missing = NodePolicySectionsMissing {
        directory: Path::new("/node/policies").to_path_buf(),
        sections: vec!["a".to_owned(), "b".to_owned()],
    };
    let error = anyhow::Error::new(missing.clone());
    let detail = sections_missing_detail(&missing, &error);
    assert_eq!(detail["code"], "node_policy_section_missing");
    assert_eq!(detail["sections"], json!(["a", "b"]));
    assert!(detail["error"].as_str().unwrap().contains("`a`, `b`"));
    assert!(
        detail["fix"]
            .as_str()
            .unwrap()
            .ends_with(POLICY_GENERATION_RESET_COMMAND)
    );
}
