use super::*;

fn read(name: &str, yaml: &str) -> Result<Role, RoleFieldError> {
    Role::parse(name, &serde_yaml::from_str(yaml).unwrap())
}

const FULL: &str = r#"
capabilities:
  - name: ryeos.execute.service.trust/list
    scope: any
    conditions:
      - fact: local_socket
      - fact: custody
        accepted: [file]
    pass_on: true
    max_hops: 2
  - name: ryeos.execute.service.vault/list
    scope: own
limits:
  grants_issued: 20
  sessions: 3
expiry_required: true
lifetime_secs: 2592000
notice_before_end_days: 30
data_period_days: 90
allow_short_notice_end: true
leaver_role: leaver
"#;

#[test]
fn a_role_with_every_field_loads_and_returns_each() {
    let role = read("reviewer", FULL).unwrap();
    assert_eq!(role.name, "reviewer");
    assert_eq!(role.capabilities.len(), 2);
    let first = &role.capabilities[0];
    assert_eq!(first.name, "ryeos.execute.service.trust/list");
    assert_eq!(first.scope, GrantScope::Any);
    assert_eq!(first.conditions.len(), 2);
    assert_eq!(first.conditions[0].fact(), "local_socket");
    assert_eq!(first.conditions[1].fact(), "custody");
    assert!(first.pass_on);
    assert_eq!(first.max_hops, Some(2));
    let second = &role.capabilities[1];
    assert_eq!(second.scope, GrantScope::Own);
    assert!(!second.pass_on, "pass_on defaults to no");
    assert_eq!(second.max_hops, None);
    assert_eq!(role.limits.get("grants_issued"), Some(&20));
    assert_eq!(role.limits.get("sessions"), Some(&3));
    assert!(role.expiry_required);
    assert_eq!(role.lifetime, Some(RoleLifetime::Secs(2_592_000)));
    assert_eq!(role.notice_before_end_days, 30);
    assert_eq!(role.data_period_days, 90);
    assert!(role.allow_short_notice_end);
}

const ENDING_FIELDS: [(&str, &str); 3] = [
    ("notice_before_end_days", "notice_before_end_days: 7\n"),
    ("data_period_days", "data_period_days: 14\n"),
    (
        "allow_short_notice_end",
        "allow_short_notice_end: false\nleaver_role: none\n",
    ),
];

fn with_ending_fields_except(skip: &str) -> String {
    let mut yaml = String::from("capabilities: []\nexpiry_required: false\n");
    for (field, line) in ENDING_FIELDS {
        if field != skip {
            yaml.push_str(line);
        }
    }
    yaml
}

#[test]
fn a_role_missing_any_of_the_three_ending_fields_is_refused_naming_it() {
    for (field, _) in ENDING_FIELDS {
        let error = read("r", &with_ending_fields_except(field)).unwrap_err();
        assert_eq!(error.field, field);
        assert!(error.problem.contains("missing"), "{error}");
    }
    assert!(read("r", &with_ending_fields_except("")).is_ok());
}

#[test]
fn zero_notice_and_zero_data_period_load_and_mean_zero() {
    let role = read(
        "r",
        "capabilities: []\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
    )
    .unwrap();
    assert_eq!(role.notice_before_end_days, 0);
    assert_eq!(role.data_period_days, 0);
    assert!(!role.allow_short_notice_end);
}

#[test]
fn a_malformed_ending_field_is_refused_naming_it() {
    for (field, bad) in [
        ("notice_before_end_days", "notice_before_end_days: -1\n"),
        ("notice_before_end_days", "notice_before_end_days: soon\n"),
        ("data_period_days", "data_period_days: 1.5\n"),
        ("allow_short_notice_end", "allow_short_notice_end: maybe\n"),
    ] {
        let mut yaml = with_ending_fields_except(field);
        yaml.push_str(bad);
        assert_eq!(read("r", &yaml).unwrap_err().field, field, "{yaml}");
    }
}

#[test]
fn named_owners_and_a_lifetime_of_none_load() {
    let role = read(
        "helper",
        "capabilities:\n  - name: ryeos.execute.service.trust/list\n    scope:\n      named_owners: [\"pid:v1:7777777777777777777777777777777777777777777777777777777777777777\"]\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\nlifetime_secs: none\n",
    )
    .unwrap();
    assert!(
        matches!(role.capabilities[0].scope, GrantScope::NamedOwners(ref owners) if owners.len() == 1)
    );
    assert_eq!(role.lifetime, Some(RoleLifetime::None));
}

#[test]
fn a_missing_required_field_is_refused_naming_it() {
    let cases = [
        (
            "expiry_required: true\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
            "capabilities",
        ),
        ("capabilities: []\n", "expiry_required"),
        (
            "capabilities:\n  - name: ryeos.execute.service.trust/list\nexpiry_required: true\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
            "capabilities[0].scope",
        ),
        (
            "capabilities:\n  - scope: any\nexpiry_required: true\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
            "capabilities[0].name",
        ),
    ];
    for (yaml, field) in cases {
        let error = read("r", yaml).unwrap_err();
        assert_eq!(error.field, field, "{yaml}");
        assert_eq!(error.code(), "role_field_invalid");
    }
}

#[test]
fn a_bad_hop_cap_or_limit_is_refused_naming_it() {
    let cap = |extra: &str| {
        format!(
            "capabilities:\n  - name: ryeos.execute.service.trust/list\n    scope: any\n{extra}expiry_required: true\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n"
        )
    };
    for (yaml, field) in [
        (cap("    max_hops: -1\n"), "capabilities[0].max_hops"),
        (cap("    max_hops: two\n"), "capabilities[0].max_hops"),
        (
            cap("limits:\n  grants_issued: many\n"),
            "limits.grants_issued",
        ),
        (cap("limits:\n  sessions: 1.5\n"), "limits.sessions"),
        (cap("lifetime_secs: never\n"), "lifetime_secs"),
        (cap("delegable: true\n"), "delegable"),
        (cap("    hops: 2\n"), "capabilities[0].hops"),
        (
            cap("    conditions:\n      - fact: moon_phase\n"),
            "capabilities[0].conditions[0]",
        ),
    ] {
        let error = read("r", &yaml).unwrap_err();
        assert_eq!(error.field, field, "{yaml}");
    }
}

#[test]
fn the_name_follows_the_grant_role_name_rule() {
    let body = "capabilities: []\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n";
    assert!(read("Reviewer", body).is_err());
    assert_eq!(read("Reviewer", body).unwrap_err().field, "name");
    assert!(read("reviewer-2", body).is_ok());
}

#[test]
fn a_capability_given_twice_is_refused() {
    let yaml = "capabilities:\n  - name: ryeos.execute.service.trust/list\n    scope: any\n  - name: ryeos.execute.service.trust/list\n    scope: own\nexpiry_required: true\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n";
    assert_eq!(read("r", yaml).unwrap_err().field, "capabilities[1].name");
}

#[test]
fn a_listed_role_holds_only_what_it_lists_and_a_wildcard_role_holds_the_wildcard() {
    let listed = read(
        "listed",
        "capabilities:\n  - name: ryeos.execute.service.trust/list\n    scope: any\n  - name: ryeos.execute.service.vault/list\n    scope: any\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
    )
    .unwrap();
    let names: Vec<&str> = listed
        .capabilities
        .iter()
        .map(|capability| capability.name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "ryeos.execute.service.trust/list",
            "ryeos.execute.service.vault/list"
        ]
    );

    let wildcard = read(
        "wild",
        "capabilities:\n  - name: \"*\"\n    scope: any\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
    )
    .unwrap();
    assert_eq!(wildcard.capabilities.len(), 1);
    assert_eq!(wildcard.capabilities[0].name, "*");
}

#[test]
fn the_leaver_role_is_required_and_is_none_or_a_role_name() {
    let base = "capabilities: []\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\n";
    let missing = read("r", base).unwrap_err();
    assert_eq!(missing.field, "leaver_role");
    assert!(missing.problem.contains("missing"));
    assert_eq!(
        read("r", &format!("{base}leaver_role: none\n"))
            .unwrap()
            .leaver_role,
        LeaverRole::None
    );
    assert_eq!(
        read("r", &format!("{base}leaver_role: leaver\n"))
            .unwrap()
            .leaver_role,
        LeaverRole::Named("leaver".to_owned())
    );
    for bad in ["Leaver", "5", "[none]", "\"\""] {
        assert_eq!(
            read("r", &format!("{base}leaver_role: {bad}\n"))
                .unwrap_err()
                .field,
            "leaver_role",
            "{bad}"
        );
    }
}
