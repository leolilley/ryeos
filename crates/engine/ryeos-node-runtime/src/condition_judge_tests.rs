use super::*;

const NODE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn condition(yaml: &str) -> Condition {
    serde_yaml::from_str(yaml).unwrap()
}

fn refused(condition: &Condition, facts: &RequestFacts) -> ConditionUnmet {
    condition.judge(facts).unwrap_err()
}

#[test]
fn the_local_socket_fact_is_required_and_its_refusal_names_it() {
    let local = condition("fact: local_socket");
    let over_network = RequestFacts::default();
    let error = refused(&local, &over_network);
    assert_eq!(error.code(), "condition_unmet");
    assert_eq!(error.fact, "local_socket");
    assert!(error.to_string().contains("local_socket"), "{error}");
    let on_socket = RequestFacts {
        local_socket: true,
        ..RequestFacts::default()
    };
    local.judge(&on_socket).unwrap();
}

#[test]
fn an_origin_site_condition_admits_only_its_site() {
    let home = condition("fact: origin_site\nsite: site:home");
    let from = |site: &str| RequestFacts {
        origin_site: Some(site.to_owned()),
        ..RequestFacts::default()
    };
    home.judge(&from("site:home")).unwrap();
    let error = refused(&home, &from("site:away"));
    assert_eq!(
        (error.fact, error.wanted.as_str(), error.found.as_str()),
        ("origin_site", "site:home", "site:away")
    );
    assert_eq!(refused(&home, &RequestFacts::default()).found, "none");
}

#[test]
fn a_forwarded_by_condition_needs_that_node() {
    let by = condition(&format!("fact: forwarded_by\nnode: fp:{NODE}"));
    let via = |node: Option<&str>| RequestFacts {
        forwarded_by: node.map(str::to_owned),
        ..RequestFacts::default()
    };
    by.judge(&via(Some(NODE))).unwrap();
    assert_eq!(refused(&by, &via(Some(OTHER))).found, OTHER);
    assert_eq!(refused(&by, &via(None)).fact, "forwarded_by");
}

#[test]
fn the_flag_facts_need_their_flag() {
    for (yaml, facts) in [
        (
            "fact: delegation",
            RequestFacts {
                delegation: true,
                ..RequestFacts::default()
            },
        ),
        (
            "fact: browser_session",
            RequestFacts {
                browser_session: true,
                ..RequestFacts::default()
            },
        ),
        (
            "fact: host_enforces_tool_limits",
            RequestFacts {
                host_enforces_tool_limits: true,
                ..RequestFacts::default()
            },
        ),
    ] {
        let required = condition(yaml);
        required.judge(&facts).unwrap();
        assert_eq!(
            refused(&required, &RequestFacts::default()).fact,
            required.fact()
        );
    }
}

#[test]
fn an_algorithm_condition_refuses_another_algorithm() {
    let ed = condition("fact: algorithm\naccepted: [ed25519]");
    let key = |tag: &str| RequestFacts {
        algorithm: Some(tag.to_owned()),
        ..RequestFacts::default()
    };
    ed.judge(&key("ed25519")).unwrap();
    let error = refused(&ed, &key("p256"));
    assert_eq!(
        (error.wanted.as_str(), error.found.as_str()),
        ("ed25519", "p256")
    );
}

#[test]
fn custody_with_none_stated_is_refused_naming_custody() {
    let custody = condition("fact: custody\naccepted: [hardware_store]");
    let error = refused(&custody, &RequestFacts::default());
    assert_eq!(error.fact, "custody");
    assert_eq!(error.found, "none stated");
}

#[test]
fn stated_custody_is_labelled_stated_by_the_device() {
    let custody = condition("fact: custody\naccepted: [hardware_store]");
    let stated = |value| RequestFacts {
        custody: Some((value, CustodyProof::StatedByDevice)),
        ..RequestFacts::default()
    };
    custody.judge(&stated(KeyCustody::HardwareStore)).unwrap();
    let error = refused(&custody, &stated(KeyCustody::File));
    assert_eq!(error.found, "file (stated by the device)");
    assert!(
        error.to_string().contains("stated by the device"),
        "{error}"
    );
}

#[test]
fn a_node_volume_file_counts_only_when_the_node_found_it() {
    let custody = condition("fact: custody\naccepted: [node_volume_file]");
    let found = RequestFacts {
        custody: Some((KeyCustody::NodeVolumeFile, CustodyProof::FoundByNode)),
        ..RequestFacts::default()
    };
    custody.judge(&found).unwrap();
    let stated = RequestFacts {
        custody: Some((KeyCustody::NodeVolumeFile, CustodyProof::StatedByDevice)),
        ..RequestFacts::default()
    };
    let error = refused(&custody, &stated);
    assert!(error.found.contains("not found by the node"), "{error}");
}

#[test]
fn judge_all_refuses_on_the_first_unmet_condition() {
    let conditions = [
        condition("fact: local_socket"),
        condition("fact: delegation"),
    ];
    let facts = RequestFacts {
        local_socket: true,
        ..RequestFacts::default()
    };
    assert_eq!(
        judge_all(&conditions, &facts).unwrap_err().fact,
        "delegation"
    );
    judge_all(&[], &RequestFacts::default()).unwrap();
}

#[test]
fn a_custody_stated_at_genesis_is_labelled_so_and_never_counts_as_found() {
    let custody = condition("fact: custody\naccepted: [file, node_volume_file]");
    let at_genesis = |value| RequestFacts {
        custody: Some((value, CustodyProof::StatedAtGenesis)),
        ..RequestFacts::default()
    };
    custody.judge(&at_genesis(KeyCustody::File)).unwrap();
    let error = refused(&custody, &at_genesis(KeyCustody::NodeVolumeFile));
    assert!(error.found.contains("stated at genesis"), "{error}");
    assert!(error.found.contains("not found by the node"), "{error}");
}

#[test]
fn genesis_and_a_pinned_record_that_disagree_are_refused_naming_both() {
    use crate::condition::{NodeStatement, stated_custody};
    assert_eq!(
        stated_custody(Some((KeyCustody::File, NodeStatement::Genesis)), None),
        Some((KeyCustody::File, CustodyProof::StatedAtGenesis))
    );
    assert_eq!(
        stated_custody(None, Some(KeyCustody::HardwareStore)),
        Some((KeyCustody::HardwareStore, CustodyProof::StatedByDevice))
    );
    assert_eq!(
        stated_custody(
            Some((KeyCustody::File, NodeStatement::Genesis)),
            Some(KeyCustody::File)
        ),
        Some((KeyCustody::File, CustodyProof::StatedAtGenesis))
    );
    assert_eq!(stated_custody(None, None), None);
    let conflict = stated_custody(
        Some((KeyCustody::File, NodeStatement::Genesis)),
        Some(KeyCustody::HardwareStore),
    );
    let custody = condition("fact: custody\naccepted: [file, hardware_store]");
    let error = refused(
        &custody,
        &RequestFacts {
            custody: conflict,
            ..RequestFacts::default()
        },
    );
    assert!(error.found.starts_with("custody_conflict"), "{error}");
    assert!(error.found.contains("genesis states file"), "{error}");
    assert!(
        error
            .found
            .contains("the pinned record states hardware_store"),
        "{error}"
    );
}

#[test]
fn a_custody_stated_at_authorization_is_labelled_so_and_never_counts_as_found() {
    use crate::condition::{NodeStatement, stated_custody};
    let custody = condition("fact: custody\naccepted: [file, hardware_store, node_volume_file]");
    let at_authorization = |value| RequestFacts {
        custody: stated_custody(Some((value, NodeStatement::Authorization)), None),
        ..RequestFacts::default()
    };
    custody.judge(&at_authorization(KeyCustody::File)).unwrap();
    custody
        .judge(&at_authorization(KeyCustody::HardwareStore))
        .unwrap();
    let error = refused(&custody, &at_authorization(KeyCustody::NodeVolumeFile));
    assert!(error.found.contains("stated at authorization"), "{error}");
    assert!(error.found.contains("not found by the node"), "{error}");
    let outside = refused(
        &condition("fact: custody\naccepted: [hardware_store]"),
        &at_authorization(KeyCustody::File),
    );
    assert_eq!(outside.code(), "condition_unmet");
    assert!(
        outside.found.contains("file (stated at authorization"),
        "{outside}"
    );
}

#[test]
fn an_authorization_and_a_pinned_record_that_disagree_are_refused_naming_both() {
    use crate::condition::{NodeStatement, stated_custody};
    assert_eq!(
        stated_custody(
            Some((KeyCustody::File, NodeStatement::Authorization)),
            Some(KeyCustody::File)
        ),
        Some((KeyCustody::File, CustodyProof::StatedAtAuthorization))
    );
    let error = refused(
        &condition("fact: custody\naccepted: [file, hardware_store]"),
        &RequestFacts {
            custody: stated_custody(
                Some((KeyCustody::HardwareStore, NodeStatement::Authorization)),
                Some(KeyCustody::File),
            ),
            ..RequestFacts::default()
        },
    );
    assert!(error.found.starts_with("custody_conflict"), "{error}");
    assert!(
        error
            .found
            .contains("its authorization states hardware_store"),
        "{error}"
    );
    assert!(
        error.found.contains("the pinned record states file"),
        "{error}"
    );
}

#[test]
fn a_host_enforcement_condition_says_the_fact_is_absent() {
    let required = condition("fact: host_enforces_tool_limits");
    let unmet = refused(&required, &RequestFacts::default());
    assert_eq!(unmet.fact, "host_enforces_tool_limits");
    assert_eq!(unmet.found, "absent");
    assert!(unmet.to_string().contains("absent"), "{unmet}");
}
