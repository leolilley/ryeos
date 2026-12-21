use super::*;

fn parse(yaml: &str) -> Result<Condition, String> {
    serde_yaml::from_str::<Condition>(yaml).map_err(|error| error.to_string())
}

#[test]
fn each_fact_kind_reads_and_names_itself() {
    let cases = [
        ("fact: local_socket", "local_socket"),
        ("fact: origin_site\nsite: site:home", "origin_site"),
        ("fact: browser_session", "browser_session"),
        (
            "fact: forwarded_by\nnode: fp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "forwarded_by",
        ),
        ("fact: delegation", "delegation"),
        ("fact: custody\naccepted: [file, hardware_store]", "custody"),
        ("fact: algorithm\naccepted: [ed25519]", "algorithm"),
        (
            "fact: host_enforces_tool_limits",
            "host_enforces_tool_limits",
        ),
    ];
    for (yaml, fact) in cases {
        let condition = parse(yaml).unwrap_or_else(|error| panic!("{yaml}: {error}"));
        assert_eq!(condition.fact(), fact);
        condition
            .validate()
            .unwrap_or_else(|error| panic!("{yaml}: {error}"));
    }
}

#[test]
fn an_unknown_fact_or_field_does_not_read() {
    assert!(parse("fact: moon_phase").is_err());
    assert!(parse("fact: local_socket\nextra: 1").is_err());
}

#[test]
fn values_a_build_does_not_know_are_refused() {
    for yaml in [
        "fact: custody\naccepted: []",
        "fact: custody\naccepted: [file, file]",
        "fact: custody\naccepted: [on_paper]",
        "fact: algorithm\naccepted: [rsa]",
        "fact: origin_site\nsite: home",
        "fact: forwarded_by\nnode: not-a-key",
    ] {
        let refused = parse(yaml).map(|condition| condition.validate());
        assert!(
            !matches!(refused, Ok(Ok(()))),
            "{yaml} should be refused: {refused:?}"
        );
    }
}
