//! The policy-generation reset is how a node initialised before the
//! `host_resources` section existed gains it: the new generation takes the
//! member from the profile with nothing recorded, and sections an operator
//! applied carry forward unchanged.

use std::collections::BTreeSet;

use super::{CarryFixture, PolicyCarryChoices, operator_ingest_ignore, sections};
use crate::authority_log::node_policies::NODE_POLICIES_DIR;

fn without_the_member(
    fixture: &CarryFixture,
) -> std::collections::BTreeMap<String, serde_json::Value> {
    let mut installed = fixture.profile.policies().clone();
    assert!(
        installed.remove("host_resources").is_some(),
        "the shipped profile carries the host_resources section"
    );
    installed
}

#[test]
fn a_reset_adds_the_host_resources_member_and_keeps_an_applied_section() {
    let fixture = CarryFixture::new();
    let mut installed = without_the_member(&fixture);
    installed.insert("ingest_ignore".into(), operator_ingest_ignore());
    fixture.install(&installed, Some(&["ingest_ignore"]));
    let member = fixture
        .root
        .path()
        .join(NODE_POLICIES_DIR)
        .join("host_resources.yaml");
    assert!(
        !member.is_file(),
        "the older node has no host_resources member, which is what host setup refuses"
    );

    let reset = fixture.cut(&PolicyCarryChoices::default()).unwrap();
    assert_eq!(
        reset.policies()["host_resources"],
        fixture.profile.policies()["host_resources"]
    );
    assert_eq!(
        reset.policies()["host_resources"]["recorded"],
        serde_json::Value::Null,
        "nothing is recorded until host setup runs"
    );
    assert_eq!(
        reset.policies()["ingest_ignore"],
        operator_ingest_ignore(),
        "the applied section is carried forward unchanged"
    );
    assert_eq!(
        reset.operator_sections(),
        Some(&sections(&["ingest_ignore"]))
    );

    // Published, the member is where host setup looks for it.
    fixture.install(reset.policies(), Some(&["ingest_ignore"]));
    assert!(
        member.is_file(),
        "host setup's member check passes on the reset node"
    );
}

#[test]
fn a_reset_of_an_older_node_without_the_record_names_each_differing_section() {
    let fixture = CarryFixture::new();
    let mut installed = without_the_member(&fixture);
    installed.insert("ingest_ignore".into(), operator_ingest_ignore());
    fixture.install(&installed, None);

    let refused = format!(
        "{:#}",
        fixture.cut(&PolicyCarryChoices::default()).expect_err(
            "a node whose generation predates the record must be told which sections differ"
        )
    );
    assert!(
        refused.contains("ingest_ignore")
            && refused.contains("--keep-section")
            && refused.contains("--reset-section"),
        "{refused}"
    );
    assert!(
        !refused.contains("host_resources"),
        "a member the node lacks is not a section the operator chose: {refused}"
    );

    // Naming the section lets the reset through, and it still adds the member.
    let kept = fixture
        .cut(&PolicyCarryChoices {
            keep: BTreeSet::from(["ingest_ignore".to_owned()]),
            ..Default::default()
        })
        .unwrap();
    assert!(kept.policies().contains_key("host_resources"));
    assert_eq!(kept.policies()["ingest_ignore"], operator_ingest_ignore());
}
