use super::*;

const RESET: &str = "ryeos.execute.service.node/reset";
const LIST: &str = "ryeos.execute.service.project/list";

fn pid(digit: char) -> PrincipalId {
    format!("pid:v1:{}", digit.to_string().repeat(64))
        .parse()
        .unwrap()
}

fn a() -> PrincipalId {
    pid('a')
}

fn b() -> PrincipalId {
    pid('b')
}

fn entry(capability: &str, scope: Scope) -> GrantEntry {
    GrantEntry {
        capability: capability.to_owned(),
        scope,
        resources: None,
        conditions: Judged::Met,
        source: EntrySource::Direct,
    }
}

fn unmet(capability: &str, fact: &str) -> GrantEntry {
    GrantEntry {
        conditions: Judged::Unmet {
            fact: fact.to_owned(),
            wanted: "wanted".to_owned(),
            found: "found".to_owned(),
        },
        ..entry(capability, Scope::Any)
    }
}

fn grant(identity: Option<PrincipalId>, entries: Vec<GrantEntry>) -> CallerGrant {
    CallerGrant { identity, entries }
}

fn owned_by(owner: PrincipalId) -> Target {
    Target {
        owner: Owner::Known(owner),
        resource: None,
    }
}

fn check(grant: &CallerGrant, required: &str, target: &Target) -> Result<Proof, Refusal> {
    Authorizer::new().check(grant, &AuthorizationPolicy::require(required), target)
}

fn reason(result: Result<Proof, Refusal>) -> GrantRefusalReason {
    match result {
        Err(Refusal::Grant(refusal)) => refusal.reason,
        other => panic!("expected a grant refusal, got {other:?}"),
    }
}

#[test]
fn own_admits_the_owner_alone() {
    let caller = grant(Some(a()), vec![entry(LIST, Scope::Own)]);
    assert!(check(&caller, LIST, &owned_by(a())).is_ok());
    assert_eq!(
        reason(check(&caller, LIST, &owned_by(b()))),
        GrantRefusalReason::ScopeOutside { scope: Scope::Own }
    );
}

#[test]
fn named_owners_admit_only_the_named() {
    let named = Scope::NamedOwners(vec![a()]);
    let caller = grant(Some(b()), vec![entry(LIST, named.clone())]);
    assert!(check(&caller, LIST, &owned_by(a())).is_ok());
    assert_eq!(
        reason(check(&caller, LIST, &owned_by(b()))),
        GrantRefusalReason::ScopeOutside { scope: named }
    );
}

#[test]
fn a_reachable_target_admits_every_scope_that_can_name_an_owner() {
    let reachable = Target::reachable();
    let named_other = grant(Some(b()), vec![entry(LIST, Scope::NamedOwners(vec![a()]))]);
    let proof = check(&named_other, LIST, &reachable).unwrap();
    assert_eq!(proof.scope_of(LIST), Some(&Scope::NamedOwners(vec![a()])));
    assert!(
        check(
            &grant(Some(a()), vec![entry(LIST, Scope::Own)]),
            LIST,
            &reachable
        )
        .is_ok()
    );
    assert!(
        check(
            &grant(None, vec![entry(LIST, Scope::Any)]),
            LIST,
            &reachable
        )
        .is_ok()
    );

    assert_eq!(
        reason(check(
            &grant(None, vec![entry(LIST, Scope::Own)]),
            LIST,
            &reachable
        )),
        GrantRefusalReason::ScopeOutside { scope: Scope::Own }
    );
    assert_eq!(
        reason(check(
            &grant(Some(a()), vec![entry(LIST, Scope::NamedOwners(Vec::new()))]),
            LIST,
            &reachable
        )),
        GrantRefusalReason::ScopeOutside {
            scope: Scope::NamedOwners(Vec::new())
        }
    );
    assert_eq!(
        reason(check(&grant(Some(a()), vec![]), LIST, &reachable)),
        GrantRefusalReason::NoCapability
    );
}

#[test]
fn any_admits_every_owner_and_none_refuses_every_owner() {
    let any = grant(Some(b()), vec![entry(LIST, Scope::Any)]);
    let none = grant(Some(a()), vec![]);
    for owner in [a(), b()] {
        assert!(check(&any, LIST, &owned_by(owner.clone())).is_ok());
        assert_eq!(
            reason(check(&none, LIST, &owned_by(owner))),
            GrantRefusalReason::NoCapability
        );
    }
}

#[test]
fn a_capability_narrowed_to_a_resource_admits_that_resource_alone() {
    let narrowed = GrantEntry {
        resources: Some(vec!["r".to_owned()]),
        ..entry(LIST, Scope::Any)
    };
    let caller = grant(Some(a()), vec![narrowed]);
    let on = |resource: Option<&str>| Target {
        owner: Owner::NoneDeclared,
        resource: resource.map(str::to_owned),
    };
    assert!(check(&caller, LIST, &on(Some("r"))).is_ok());
    let outside = GrantRefusalReason::ResourceOutside {
        resources: vec!["r".to_owned()],
    };
    assert_eq!(reason(check(&caller, LIST, &on(Some("r2")))), outside);
    assert_eq!(reason(check(&caller, LIST, &on(None))), outside);
}

#[test]
fn an_unmet_condition_refuses_naming_it() {
    let caller = grant(Some(a()), vec![unmet(LIST, "local_socket")]);
    let refusal = check(&caller, LIST, &owned_by(a())).unwrap_err();
    assert_eq!(refusal.code(), "condition_unmet");
    assert!(matches!(
        reason(Err(refusal)),
        GrantRefusalReason::ConditionUnmet { fact, .. } if fact == "local_socket"
    ));
}

#[test]
fn the_specific_entry_of_a_role_governs_its_capability_over_the_wildcard() {
    let role = |capability: &str, scope| GrantEntry {
        source: EntrySource::Role {
            name: "full".to_owned(),
        },
        ..entry(capability, scope)
    };
    let caller = grant(
        Some(b()),
        vec![role("*", Scope::Any), role(RESET, Scope::Own)],
    );
    // The wildcard admits what it alone matches.
    assert!(check(&caller, LIST, &owned_by(a())).is_ok());
    // Reset follows its own entry: own, so A's object is outside for B.
    assert_eq!(
        reason(check(&caller, RESET, &owned_by(a()))),
        GrantRefusalReason::ScopeOutside { scope: Scope::Own }
    );
    assert!(check(&caller, RESET, &owned_by(b())).is_ok());
}

#[test]
fn a_direct_wildcard_does_not_widen_a_roles_exact_entry() {
    let caller = grant(
        Some(a()),
        vec![
            entry("*", Scope::Any),
            GrantEntry {
                source: EntrySource::Role {
                    name: "full".to_owned(),
                },
                ..unmet(RESET, "custody")
            },
        ],
    );
    assert!(matches!(
        reason(check(&caller, RESET, &owned_by(a()))),
        GrantRefusalReason::ConditionUnmet { fact, .. } if fact == "custody"
    ));
}

#[test]
fn the_longer_prefix_governs_over_the_shorter() {
    let caller = grant(
        Some(b()),
        vec![
            entry("ryeos.execute.*", Scope::Any),
            entry("ryeos.execute.service.*", Scope::Own),
        ],
    );
    assert_eq!(
        reason(check(&caller, LIST, &owned_by(a()))),
        GrantRefusalReason::ScopeOutside { scope: Scope::Own }
    );
    // A tool is matched by the shorter prefix alone.
    assert!(check(&caller, "ryeos.execute.tool.x", &owned_by(a())).is_ok());
}

#[test]
fn when_the_specific_entry_refuses_no_less_specific_entry_stands_in() {
    let caller = grant(
        Some(a()),
        vec![entry("*", Scope::Any), unmet(RESET, "custody")],
    );
    let refusal = check(&caller, RESET, &owned_by(a())).unwrap_err();
    assert!(matches!(
        reason(Err(refusal)),
        GrantRefusalReason::ConditionUnmet { fact, .. } if fact == "custody"
    ));
}

#[test]
fn entries_of_equal_specificity_admit_when_any_one_does() {
    let caller = grant(
        Some(b()),
        vec![entry(LIST, Scope::Own), entry(LIST, Scope::Any)],
    );
    let proof = check(&caller, LIST, &owned_by(a())).unwrap();
    assert_eq!(proof.clauses[0].scope, Scope::Any);
}

#[test]
fn the_proof_names_the_admitting_entry_and_its_role() {
    let caller = grant(
        Some(a()),
        vec![GrantEntry {
            source: EntrySource::Role {
                name: "reader".to_owned(),
            },
            ..entry("ryeos.execute.service.*", Scope::Own)
        }],
    );
    let proof = check(&caller, LIST, &owned_by(a())).unwrap();
    assert_eq!(
        proof.clauses,
        vec![ClauseProof {
            required: LIST.to_owned(),
            capability: "ryeos.execute.service.*".to_owned(),
            scope: Scope::Own,
            source: EntrySource::Role {
                name: "reader".to_owned()
            },
        }]
    );
}

#[test]
fn a_service_naming_no_owner_refuses_own_and_named_and_admits_any() {
    let target = Target::undeclared();
    for scope in [Scope::Own, Scope::NamedOwners(vec![a()])] {
        let caller = grant(Some(a()), vec![entry(LIST, scope.clone())]);
        assert_eq!(
            reason(check(&caller, LIST, &target)),
            GrantRefusalReason::ScopeOutside { scope }
        );
    }
    let any = grant(Some(a()), vec![entry(LIST, Scope::Any)]);
    assert!(check(&any, LIST, &target).is_ok());
}

#[test]
fn a_caller_with_no_identity_holding_own_is_outside_whatever_the_owner() {
    let caller = grant(None, vec![entry(LIST, Scope::Own)]);
    for target in [
        owned_by(a()),
        Target::undeclared(),
        Target {
            owner: Owner::Unresolved {
                cause: "owner lookup failed".to_owned(),
            },
            resource: None,
        },
    ] {
        assert_eq!(
            reason(check(&caller, LIST, &target)),
            GrantRefusalReason::ScopeOutside { scope: Scope::Own }
        );
    }
}

#[test]
fn the_grants_refusal_and_the_nodes_refusal_are_two_variants_naming_their_cause() {
    let unresolved = Target {
        owner: Owner::Unresolved {
            cause: "owner lookup failed".to_owned(),
        },
        resource: None,
    };
    let own = grant(Some(a()), vec![entry(LIST, Scope::Own)]);
    let machine = check(&own, LIST, &unresolved).unwrap_err();
    assert_eq!(machine.code(), "authority_unavailable");
    assert_eq!(
        machine,
        Refusal::Machine(MachineRefusal {
            cause: "owner lookup failed".to_owned()
        })
    );

    // A missing or unmet piece of the grant is never the node's refusal,
    // even when the owner could not be worked out.
    let missing = check(&grant(Some(a()), vec![]), LIST, &unresolved).unwrap_err();
    assert_eq!(
        missing,
        Refusal::Grant(GrantRefusal {
            required: vec![LIST.to_owned()],
            reason: GrantRefusalReason::NoCapability,
        })
    );
    assert!(missing.to_string().contains(LIST));
    let condition = check(
        &grant(Some(a()), vec![unmet(LIST, "custody")]),
        LIST,
        &unresolved,
    )
    .unwrap_err();
    assert_eq!(condition.code(), "condition_unmet");
}

#[test]
fn a_service_that_requires_nothing_needs_nothing_and_every_clause_must_be_met() {
    let none = grant(None, vec![]);
    assert_eq!(
        Authorizer::new().check(
            &none,
            &AuthorizationPolicy::require_all(&[]),
            &Target::undeclared()
        ),
        Ok(Proof::empty())
    );
    let caller = grant(Some(a()), vec![entry(LIST, Scope::Any)]);
    let both = AuthorizationPolicy::require_all(&[LIST, RESET]);
    assert_eq!(
        reason(Authorizer::new().check(&caller, &both, &Target::undeclared())),
        GrantRefusalReason::NoCapability
    );
}

#[test]
fn wildcards_in_granted_and_required_patterns_match_as_before() {
    let caller = grant(None, vec![entry("ryeos.execute.service.*", Scope::Any)]);
    for required in [LIST, "ryeos.execute.*", "ryeos.*"] {
        assert!(check(&caller, required, &Target::undeclared()).is_ok());
    }
    assert!(check(&caller, "ryeos.execute.tool.x", &Target::undeclared()).is_err());
}

#[test]
fn a_carried_context_holds_its_names_at_scope_any() {
    let carried = CallerGrant::carried(&[LIST.to_owned()]);
    assert!(check(&carried, LIST, &owned_by(a())).is_ok());
    assert_eq!(carried.unnarrowed_names(), vec![LIST.to_owned()]);
}

#[test]
fn only_unnarrowed_entries_are_handed_on_as_names() {
    let caller = grant(
        Some(a()),
        vec![
            entry(LIST, Scope::Any),
            entry(RESET, Scope::Own),
            GrantEntry {
                resources: Some(vec!["r".to_owned()]),
                ..entry("ryeos.execute.service.x", Scope::Any)
            },
            unmet("ryeos.execute.service.y", "custody"),
        ],
    );
    assert_eq!(caller.unnarrowed_names(), vec![LIST.to_owned()]);
}

#[test]
fn the_gate_reads_the_handed_on_names_and_only_the_narrowed_entries_of_the_grant() {
    let full = grant(
        Some(a()),
        vec![
            entry(LIST, Scope::Any),
            entry(RESET, Scope::Own),
            entry("ryeos.execute.service.wide", Scope::Any),
        ],
    );
    // A ceiling left only LIST in the handed-on names: the grant's other
    // unnarrowed entry does not come back at the gate.
    let at_gate = CallerGrant::at_gate(Some(&full), &[LIST.to_owned()]);
    assert_eq!(at_gate.identity, Some(a()));
    assert!(check(&at_gate, LIST, &owned_by(b())).is_ok());
    assert!(check(&at_gate, RESET, &owned_by(a())).is_ok());
    assert_eq!(
        reason(check(
            &at_gate,
            "ryeos.execute.service.wide",
            &owned_by(a())
        )),
        GrantRefusalReason::NoCapability
    );
    // With no grant behind it, a context holds exactly its names.
    let bare = CallerGrant::at_gate(None, &[LIST.to_owned()]);
    assert_eq!(bare, CallerGrant::carried(&[LIST.to_owned()]));
}

#[test]
fn nested_work_handed_the_names_of_an_own_holder_is_refused_on_anothers_object() {
    let parent = grant(Some(a()), vec![entry(LIST, Scope::Own)]);
    assert!(check(&parent, LIST, &owned_by(a())).is_ok());
    let nested = CallerGrant::at_gate(None, &parent.unnarrowed_names());
    assert_eq!(
        reason(check(&nested, LIST, &owned_by(b()))),
        GrantRefusalReason::NoCapability
    );
}

#[test]
fn a_caller_grant_round_trips_through_its_text_form() {
    let original = grant(
        Some(a()),
        vec![
            GrantEntry {
                resources: Some(vec!["r".to_owned()]),
                source: EntrySource::Role {
                    name: "full".to_owned(),
                },
                ..entry(LIST, Scope::NamedOwners(vec![b()]))
            },
            unmet(RESET, "custody"),
        ],
    );
    let text = serde_json::to_string(&original).unwrap();
    assert_eq!(
        serde_json::from_str::<CallerGrant>(&text).unwrap(),
        original
    );
}

#[test]
fn a_name_whose_passed_on_entry_broke_is_refused_naming_the_link() {
    let mut broken = entry(LIST, Scope::Any);
    broken.conditions = Judged::IssuerBroken {
        cause: IssuerBreak::NotHolding,
        link: Some(a().to_string()),
        capability: LIST.to_owned(),
    };
    let grant = CallerGrant {
        identity: Some(b()),
        entries: vec![entry(RESET, Scope::Any), broken],
    };

    let refusal = grant
        .issuer_broken(LIST, |pattern| pattern == LIST)
        .expect("the broken entry names the refusal");
    assert_eq!(refusal.code(), "issuer_not_holding");
    assert!(refusal.to_string().contains(&a().to_string()));
    assert_eq!(grant.issuer_broken(RESET, |pattern| pattern == RESET), None);
}

#[test]
fn a_thread_holds_its_minted_names_at_scope_any_on_an_undeclared_target() {
    let authorizer = Authorizer::new();
    let minted = vec![LIST.to_owned()];
    let caps = ThreadCaps::from_minted(&minted);
    assert!(
        authorizer
            .check_thread(&caps, &AuthorizationPolicy::require(LIST))
            .is_ok()
    );
    assert!(
        authorizer
            .check_thread(&caps, &AuthorizationPolicy::require(RESET))
            .is_err()
    );
    let none: Vec<String> = Vec::new();
    assert!(
        authorizer
            .check_thread(
                &ThreadCaps::from_minted(&none),
                &AuthorizationPolicy::require(LIST)
            )
            .is_err()
    );
}

#[test]
fn a_name_cover_answer_never_turns_a_refusal_into_an_admit() {
    // The probe only words a refusal: a broken entry covers its capability, and
    // the one check still refuses the same grant.
    let mut broken = entry(LIST, Scope::Any);
    broken.conditions = Judged::IssuerBroken {
        cause: IssuerBreak::Missing,
        link: None,
        capability: LIST.to_owned(),
    };
    let caller = grant(Some(a()), vec![broken]);
    assert!(name_covers(LIST, LIST));
    assert!(!name_covers(LIST, RESET));
    assert!(check(&caller, LIST, &Target::undeclared()).is_err());
}

/// The no-key role's grant names no identity. An owned service it lists at
/// scope own therefore reaches no record: not one with an owner, not one
/// whose owner the call has yet to read, and not a new one the caller would
/// own. Nor does the entry travel as a bare scope name, which reaches any
/// owner.
#[test]
fn an_owned_service_at_scope_own_in_the_no_key_role_reaches_no_record() {
    let keyless = grant(None, vec![entry(LIST, Scope::Own)]);
    for target in [
        owned_by(a()),
        owned_by(b()),
        Target::reachable(),
        Target::caller_owned(Some(&keyless)),
        Target::undeclared(),
    ] {
        assert!(
            check(&keyless, LIST, &target).is_err(),
            "the keyless caller reached {target:?}"
        );
    }
    assert!(keyless.unnarrowed_names().is_empty());
}
