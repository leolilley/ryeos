use super::*;

#[test]
fn role_names_are_lowercase_letters_digits_and_dashes_starting_with_a_letter() {
    for name in ["reviewer", "full", "project-reviewer-2", &"a".repeat(64)] {
        validate_role_name(name).unwrap();
    }
    for name in [
        "",
        "Reviewer",
        "2nd",
        "-lead",
        "full access",
        "full_access",
        "ns/role",
        &"a".repeat(65),
    ] {
        assert!(validate_role_name(name).is_err(), "{name:?}");
    }
}

#[test]
fn a_role_named_twice_is_refused() {
    let error = validate_roles(&["a".to_owned(), "a".to_owned()]).unwrap_err();
    assert_eq!(error.field, "roles[1]");
}

#[test]
fn a_narrowing_names_at_least_one_plain_id_once() {
    validate_resources(&["project-one".to_owned(), "project-two".to_owned()]).unwrap();
    assert!(validate_resources(&[]).is_err());
    assert!(validate_resources(&["".to_owned()]).is_err());
    assert!(validate_resources(&["two words".to_owned()]).is_err());
    assert!(validate_resources(&["x".to_owned(), "x".to_owned()]).is_err());
}

#[test]
fn named_owners_must_name_someone() {
    let error = validate_capabilities(&[GrantCapability {
        name: "ryeos.execute.service.vault/list".to_owned(),
        scope: GrantScope::NamedOwners(Vec::new()),
        resources: None,
        pass_on: true,
        conditions: Vec::new(),
    }])
    .unwrap_err();
    assert_eq!(error.field, "capabilities[0].scope.named_owners");
}

#[test]
fn an_issue_states_a_key_only_when_passed_on_and_evidence_only_on_admission() {
    let issuer = test_identity();
    Issuance::passed_on(issuer.clone(), &"a".repeat(64))
        .validate()
        .unwrap();
    Issuance::admission(issuer.clone(), "admission:0123456789ab")
        .validate()
        .unwrap();
    Issuance::genesis(issuer.clone()).validate().unwrap();
    let mut passed_on = Issuance::passed_on(issuer.clone(), &"a".repeat(64));
    passed_on.evidence = Some("genesis".to_owned());
    assert_eq!(passed_on.validate().unwrap_err().field, "issued.evidence");
    passed_on.evidence = None;
    passed_on.key = None;
    assert_eq!(passed_on.validate().unwrap_err().field, "issued.key");
    let mut admission = Issuance::genesis(issuer);
    admission.key = Some(format!("fp:{}", "a".repeat(64)));
    assert_eq!(admission.validate().unwrap_err().field, "issued.key");
}

#[test]
fn a_receivers_custody_is_stated_only_on_a_passed_on_genesis_or_token_grant() {
    use ryeos_engine::trust::KeyCustody;
    let issuer = test_identity();
    Issuance::passed_on(issuer.clone(), &"a".repeat(64))
        .with_receiver_custody(KeyCustody::File)
        .validate()
        .unwrap();
    Issuance::genesis(issuer.clone())
        .with_receiver_custody(KeyCustody::NodeVolumeFile)
        .validate()
        .unwrap();
    Issuance::admission(issuer.clone(), "admission:0123456789ab")
        .with_receiver_custody(KeyCustody::File)
        .validate()
        .unwrap();
    let admission =
        Issuance::admission(issuer.clone(), "token").with_receiver_custody(KeyCustody::File);
    assert_eq!(admission.validate().unwrap_err().field, "issued.custody");
    let unknown =
        Issuance::passed_on(issuer, &"a".repeat(64)).with_receiver_custody(KeyCustody::Unknown);
    assert_eq!(unknown.validate().unwrap_err().field, "issued.custody");
}

#[test]
fn only_any_scope_with_no_narrowing_reaches_the_gate() {
    let mut content = GrantContent::for_tests("x", &["a.b".to_owned(), "c.d".to_owned()]);
    content.capabilities[1].scope = GrantScope::Own;
    assert_eq!(content.gate_scopes(), ["a.b"]);
    assert_eq!(content.capability_names(), ["a.b", "c.d"]);
}

#[test]
fn only_an_admission_or_a_token_claim_may_name_a_role() {
    let mut content = GrantContent::for_tests("g", &["ryeos.execute.service.x".to_owned()]);
    let passed = Issuance::passed_on(test_identity(), &"a".repeat(64));
    let admitted = Issuance::admission(test_identity(), "token");
    let claimed = Issuance::passed_on_by_token(
        test_identity(),
        &"a".repeat(64),
        format!("{TOKEN_EVIDENCE_PREFIX}0123456789ab"),
    );
    assert!(passes_on_no_role(&passed, &content));
    content.roles = vec!["full".to_owned()];
    assert!(!passes_on_no_role(&passed, &content));
    assert!(passes_on_no_role(&admitted, &content));
    assert!(passes_on_no_role(&claimed, &content));
}

#[test]
fn a_passed_on_grant_states_evidence_only_from_a_token_claim() {
    let claimed = Issuance::passed_on_by_token(
        test_identity(),
        &"a".repeat(64),
        format!("{TOKEN_EVIDENCE_PREFIX}0123456789ab"),
    );
    assert!(claimed.validate().is_ok());
    assert!(claimed.is_token_passed_on());
    let mut other = claimed.clone();
    other.evidence = Some("genesis".to_owned());
    assert_eq!(other.validate().unwrap_err().field, "issued.evidence");
    assert!(!other.is_token_passed_on());
}

#[test]
fn pass_on_is_written_either_way_and_an_older_entry_without_it_reads_as_passable() {
    #[derive(serde::Serialize, serde::Deserialize)]
    struct One {
        capabilities: Vec<GrantCapability>,
    }
    let written = toml::to_string(&One {
        capabilities: vec![
            GrantCapability::any("a.b"),
            GrantCapability::any("c.d").kept(),
        ],
    })
    .unwrap();
    assert!(written.contains("pass_on = true"), "{written}");
    assert!(written.contains("pass_on = false"), "{written}");
    let older: One = toml::from_str("[[capabilities]]\nname = \"a.b\"\nscope = \"any\"\n").unwrap();
    assert!(older.capabilities[0].pass_on);
}

#[test]
fn a_self_enrolment_written_as_an_admission_is_refused_and_the_enrolled_kind_is_not() {
    let owner = test_identity();
    let evidence = format!(
        "{}{owner}|{}|{{\"kind\":\"record\"}}",
        crate::node_policy::sections::self_enrolment::EVIDENCE_PREFIX,
        "a".repeat(64)
    );
    // The grants written before enrolled grants were bounded by their owner.
    let old = Issuance::admission(test_identity(), evidence.clone());
    let refusal = old.validate().unwrap_err();
    assert_eq!(refusal.field, "issued.evidence");
    assert!(
        refusal.problem.starts_with(ENROLMENT_PREDATES_OWNER_BOUND),
        "{}",
        refusal.problem
    );
    // Other admissions stand on their own, and the enrolled kind is accepted.
    assert!(
        Issuance::admission(test_identity(), "genesis")
            .validate()
            .is_ok()
    );
    assert!(
        Issuance::enrolled(owner, &"b".repeat(64), evidence)
            .validate()
            .is_ok()
    );
}
