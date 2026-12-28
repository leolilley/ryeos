use super::*;
use crate::grant_body::test_identity;

fn id(digit: char) -> PrincipalId {
    format!("pid:v1:{}", digit.to_string().repeat(64))
        .parse()
        .expect("fixture identity parses")
}

fn holding(name: &str, scope: Scope) -> Holding {
    Holding {
        capability: name.to_owned(),
        scope,
        resources: None,
        conditions: Vec::new(),
        pass_on: true,
        max_hops: None,
        hops: 0,
    }
}

fn admission(holder: &PrincipalId, holdings: Vec<Holding>) -> HeldGrant {
    HeldGrant {
        holder: holder.clone(),
        issued: Issuance::admission(test_identity(), "admission:0123456789ab"),
        holdings,
    }
}

fn passed_on(holder: &PrincipalId, issuer: &PrincipalId, holdings: Vec<Holding>) -> HeldGrant {
    HeldGrant {
        holder: holder.clone(),
        issued: Issuance::passed_on(issuer.clone(), &"a".repeat(64)),
        holdings,
    }
}

#[derive(Default)]
struct Grants(Vec<HeldGrant>);

impl IssuerGrants for Grants {
    fn grants_of(&mut self, identity: &PrincipalId) -> Result<Vec<HeldGrant>, String> {
        Ok(self
            .0
            .iter()
            .filter(|grant| grant.holder == *identity)
            .cloned()
            .collect())
    }
}

const READ: &str = "ryeos.execute.service.threads/get";

#[test]
fn a_passed_on_holding_works_while_the_issuer_holds_it_and_stops_when_it_does_not() {
    let (a, b) = (id('1'), id('2'));
    let mut source = Grants(vec![
        admission(&a, vec![holding(READ, Scope::Any)]),
        passed_on(&b, &a, vec![holding(READ, Scope::Any)]),
    ]);
    let (live, dead) = live_holdings(&b, &mut source).unwrap();
    assert_eq!(live.len(), 1);
    assert!(dead.is_empty());

    source.0[0].holdings.clear();
    let (live, dead) = live_holdings(&b, &mut source).unwrap();
    assert!(live.is_empty());
    assert_eq!(dead.len(), 1);

    source.0[0].holdings = vec![holding(READ, Scope::Any)];
    let (live, _) = live_holdings(&b, &mut source).unwrap();
    assert_eq!(live.len(), 1);
}

#[test]
fn an_admission_grant_stands_on_its_own() {
    let a = id('1');
    let mut source = Grants(vec![admission(&a, vec![holding(READ, Scope::Any)])]);
    let (live, dead) = live_holdings(&a, &mut source).unwrap();
    assert_eq!((live.len(), dead.len()), (1, 0));
}

#[test]
fn a_three_link_chain_breaks_at_the_first_link_that_lost_the_capability() {
    let (a, b, c) = (id('1'), id('2'), id('3'));
    let mut source = Grants(vec![
        admission(&a, vec![holding(READ, Scope::Any)]),
        passed_on(&b, &a, vec![holding(READ, Scope::Any)]),
        passed_on(&c, &b, vec![holding(READ, Scope::Any)]),
    ]);
    assert_eq!(live_holdings(&c, &mut source).unwrap().0.len(), 1);
    source.0[0].holdings.clear();
    let (live, dead) = live_holdings(&c, &mut source).unwrap();
    assert!(live.is_empty());
    // C's issuer B would hold it but for its own link to A, which broke: C's
    // refusal names that first broken link, A.
    assert_eq!(dead.len(), 1);
    assert_eq!(
        dead[0].1,
        IssuerRefusal::NotHolding {
            link: a.clone(),
            capability: READ.to_owned()
        }
    );
    let (b_live, b_dead) = live_holdings(&b, &mut source).unwrap();
    assert!(b_live.is_empty());
    assert_eq!(b_dead.len(), 1);
    assert_eq!(
        b_dead[0].1,
        IssuerRefusal::NotHolding {
            link: a.clone(),
            capability: READ.to_owned()
        }
    );
}

#[test]
fn narrowing_the_issuer_below_the_grant_refuses_the_receiver() {
    let (a, b, owner) = (id('1'), id('2'), id('4'));
    let mut source = Grants(vec![
        admission(&a, vec![holding(READ, Scope::Any)]),
        passed_on(&b, &a, vec![holding(READ, Scope::Any)]),
    ]);
    source.0[0].holdings = vec![holding(READ, Scope::NamedOwners(vec![owner]))];
    let (live, dead) = live_holdings(&b, &mut source).unwrap();
    assert!(live.is_empty());
    assert_eq!(dead.len(), 1);
}

#[test]
fn an_issuer_with_no_grant_is_missing() {
    let (a, b) = (id('1'), id('2'));
    let mut source = Grants(vec![passed_on(&b, &a, vec![holding(READ, Scope::Any)])]);
    let (_, dead) = live_holdings(&b, &mut source).unwrap();
    assert_eq!(dead[0].1, IssuerRefusal::Missing { issuer: a });
}

#[test]
fn a_cycle_is_refused() {
    let (a, b) = (id('1'), id('2'));
    let mut source = Grants(vec![
        passed_on(&a, &b, vec![holding(READ, Scope::Any)]),
        passed_on(&b, &a, vec![holding(READ, Scope::Any)]),
    ]);
    let refusal = live_holdings(&a, &mut source).unwrap_err();
    assert_eq!(refusal.code(), "issuer_cycle");
}

#[test]
fn own_covers_only_the_issuer_as_named_owner() {
    let (a, b) = (id('1'), id('2'));
    let issuer = [holding(READ, Scope::Own)];
    assert!(issuer_holds(
        &a,
        &issuer,
        &holding(READ, Scope::NamedOwners(vec![a.clone()]))
    ));
    assert!(!issuer_holds(
        &a,
        &issuer,
        &holding(READ, Scope::NamedOwners(vec![b]))
    ));
    assert!(!issuer_holds(&a, &issuer, &holding(READ, Scope::Own)));
    assert!(!issuer_holds(&a, &issuer, &holding(READ, Scope::Any)));
}

#[test]
fn a_passed_on_holding_never_sheds_a_condition_of_the_issuers() {
    let a = id('1');
    let mut with_condition = holding(READ, Scope::Any);
    with_condition.conditions = vec![Condition::LocalSocket {}];
    let issuer = [with_condition.clone()];
    assert!(!issuer_holds(&a, &issuer, &holding(READ, Scope::Any)));
    assert!(issuer_holds(&a, &issuer, &with_condition));
}

#[test]
fn the_issuers_wildcard_does_not_widen_a_narrower_entry_for_one_name() {
    let a = id('1');
    let issuer = [holding("*", Scope::Any), holding(READ, Scope::Own)];
    // The exact entry governs READ: own, not any.
    assert!(!issuer_holds(&a, &issuer, &holding(READ, Scope::Any)));
    // A wildcard passed on at any would reach READ with none of the restriction.
    assert!(!issuer_holds(
        &a,
        &issuer,
        &holding("ryeos.execute.*", Scope::Any)
    ));
    // A name the narrower entry does not touch is still held at any.
    assert!(issuer_holds(
        &a,
        &issuer,
        &holding("ryeos.execute.service.health/status", Scope::Any)
    ));
}

#[test]
fn an_entry_that_may_not_be_passed_on_is_not_held_for_passing() {
    let a = id('1');
    let mut no_pass = holding(READ, Scope::Any);
    no_pass.pass_on = false;
    assert!(!issuer_holds(&a, &[no_pass], &holding(READ, Scope::Any)));
}

#[test]
fn judging_one_presented_grant_reads_only_that_grant_and_its_issuers() {
    let (a, b) = (id('1'), id('2'));
    let presented = passed_on(&b, &a, vec![holding(READ, Scope::Any)]);
    // B also holds an admission grant on another key; it is not read.
    let mut source = Grants(vec![
        admission(&a, vec![holding(READ, Scope::Any)]),
        admission(&b, vec![holding("other", Scope::Any)]),
    ]);
    let (live, dead) = judge_grant(&presented, &mut source).unwrap();
    assert_eq!((live.len(), dead.len()), (1, 0));
    assert_eq!(live[0].capability, READ);
    source.0[0].holdings.clear();
    let (live, dead) = judge_grant(&presented, &mut source).unwrap();
    assert!(live.is_empty());
    assert_eq!(dead.len(), 1);
}

#[test]
fn a_grant_an_identity_passed_on_to_its_own_key_is_judged_against_its_other_grants() {
    let a = id('1');
    let mut source = Grants(vec![admission(&a, vec![holding(READ, Scope::Any)])]);
    let second_key = passed_on(
        &a,
        &a,
        vec![holding(READ, Scope::Any), holding("other", Scope::Any)],
    );
    let (live, dead) = judge_grant(&second_key, &mut source).unwrap();
    assert!(live.iter().any(|held| held.capability == READ));
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].0.capability, "other");
    assert_eq!(
        dead[0].1,
        IssuerRefusal::NotHolding {
            link: a.clone(),
            capability: "other".to_owned(),
        }
    );

    source.0[0].holdings.clear();
    let (_, dead) = judge_grant(&second_key, &mut source).unwrap();
    assert_eq!(dead.len(), 2);
}

/// The shipped full role's wildcard carries a custody condition. A passed
/// grant with no condition is wider than it and is not covered; one carrying
/// the same condition is, which is what the issuer's entry passes on.
#[test]
fn a_custody_conditioned_wildcard_does_not_cover_a_passed_holding_with_no_condition() {
    use crate::condition::{Condition, KeyCustody};
    let a = id('1');
    let custody = Condition::Custody {
        accepted: vec![
            KeyCustody::File,
            KeyCustody::HardwareStore,
            KeyCustody::NodeVolumeFile,
        ],
    };
    let full = Holding {
        conditions: vec![custody.clone()],
        ..holding("*", Scope::Any)
    };
    let unconditioned = holding(READ, Scope::Any);
    assert!(
        !issuer_holds(&a, std::slice::from_ref(&full), &unconditioned),
        "a passed grant with no condition is wider than the issuer's conditioned entry"
    );
    let carrying = Holding {
        conditions: vec![custody],
        ..holding(READ, Scope::Any)
    };
    assert!(
        issuer_holds(&a, &[full], &carrying),
        "a passed grant carrying the same condition is covered"
    );
}

#[test]
fn the_conditions_passed_on_are_those_of_the_most_specific_shareable_entries() {
    use crate::condition::{Condition, KeyCustody};
    let custody = Condition::Custody {
        accepted: vec![KeyCustody::File, KeyCustody::HardwareStore],
    };
    let local = Condition::LocalSocket {};
    let full = Holding {
        conditions: vec![custody.clone()],
        ..holding("*", Scope::Any)
    };
    assert_eq!(
        conditions_passed_on(std::slice::from_ref(&full), READ),
        vec![custody.clone()]
    );
    // A more specific entry for the name governs it, with its own conditions.
    let exact = Holding {
        conditions: vec![local.clone()],
        ..holding(READ, Scope::Any)
    };
    assert_eq!(
        conditions_passed_on(&[full.clone(), exact.clone()], READ),
        vec![local]
    );
    // An entry that may not be passed on gives nothing to carry.
    let kept = Holding {
        pass_on: false,
        ..full.clone()
    };
    assert!(conditions_passed_on(&[kept], READ).is_empty());
    // What it gives is covered: the passed holding carrying it is held.
    let a = id('1');
    let carrying = Holding {
        conditions: conditions_passed_on(std::slice::from_ref(&full), READ),
        ..holding(READ, Scope::Any)
    };
    assert!(issuer_holds(&a, &[full], &carrying));
}

fn capped(name: &str, max_hops: u64) -> Holding {
    Holding {
        max_hops: Some(max_hops),
        ..holding(name, Scope::Any)
    }
}

#[test]
fn a_role_cap_of_one_lets_a_capability_pass_one_hop_and_no_further() {
    let (a, b, c) = (id('1'), id('2'), id('3'));
    let mut source = Grants(vec![
        admission(&a, vec![capped(READ, 1)]),
        passed_on(&b, &a, vec![holding(READ, Scope::Any)]),
        passed_on(&c, &b, vec![holding(READ, Scope::Any)]),
    ]);
    let (live, dead) = live_holdings(&b, &mut source).unwrap();
    assert_eq!((live.len(), dead.len()), (1, 0));
    assert_eq!((live[0].hops, live[0].max_hops), (1, Some(1)));
    let (live, dead) = live_holdings(&c, &mut source).unwrap();
    assert!(live.is_empty());
    assert_eq!(
        dead[0].1,
        IssuerRefusal::HopCap {
            link: b.clone(),
            capability: READ.to_owned(),
            cap: 1
        }
    );
}

#[test]
fn the_smallest_cap_along_the_chain_binds_every_later_link() {
    let (a, b, c, d) = (id('1'), id('2'), id('3'), id('4'));
    // A's role allows three hops; B passed it to C under a grant that itself
    // carries a cap of one more hop.
    let mut source = Grants(vec![
        admission(&a, vec![capped(READ, 3)]),
        passed_on(&b, &a, vec![holding(READ, Scope::Any)]),
        passed_on(&c, &b, vec![capped(READ, 2)]),
        passed_on(&d, &c, vec![holding(READ, Scope::Any)]),
    ]);
    let (live, _) = live_holdings(&c, &mut source).unwrap();
    assert_eq!((live[0].hops, live[0].max_hops), (2, Some(2)));
    let (live, dead) = live_holdings(&d, &mut source).unwrap();
    assert!(live.is_empty());
    assert!(matches!(dead[0].1, IssuerRefusal::HopCap { cap: 2, .. }));
}

#[test]
fn no_cap_passes_on_without_a_hop_limit() {
    let ids: Vec<PrincipalId> = ['1', '2', '3', '4', '5'].into_iter().map(id).collect();
    let mut grants = vec![admission(&ids[0], vec![holding(READ, Scope::Any)])];
    for pair in ids.windows(2) {
        grants.push(passed_on(
            &pair[1],
            &pair[0],
            vec![holding(READ, Scope::Any)],
        ));
    }
    let (live, dead) = live_holdings(&ids[4], &mut Grants(grants)).unwrap();
    assert_eq!((live.len(), dead.len()), (1, 0));
    assert_eq!(live[0].hops, 4);
}

#[test]
fn a_cap_of_zero_passes_nothing_on() {
    let (a, b) = (id('1'), id('2'));
    let mut source = Grants(vec![
        admission(&a, vec![capped(READ, 0)]),
        passed_on(&b, &a, vec![holding(READ, Scope::Any)]),
    ]);
    let (live, dead) = live_holdings(&b, &mut source).unwrap();
    assert!(live.is_empty());
    assert_eq!(dead.len(), 1);
    let refused = pass_on_bound(&a, &[capped(READ, 0)], &[READ.to_owned()]).unwrap_err();
    assert_eq!(refused.code(), "pass_on_hop_cap_exceeded");
    assert_eq!(refused.hop_cap, Some(0));
}

#[test]
fn a_refusal_for_a_missing_capability_is_not_a_hop_cap() {
    let a = id('1');
    let refused = pass_on_bound(&a, &[], &[READ.to_owned()]).unwrap_err();
    assert_eq!(refused.code(), "issuer_not_holding");
    assert_eq!(refused.hop_cap, None);
}

#[test]
fn a_pass_on_is_judged_at_the_issuers_own_objects_and_the_resources_it_names() {
    let (a, other) = (id('1'), id('2'));
    let names = [READ.to_owned()];
    for held in [Scope::Any, Scope::Own, Scope::NamedOwners(vec![a.clone()])] {
        assert!(
            pass_on_bound_owned(&a, &[holding(READ, held)], &names, None).is_ok(),
            "an issuer holding it for its own objects passes it on"
        );
    }
    assert!(
        pass_on_bound_owned(
            &a,
            &[holding(READ, Scope::NamedOwners(vec![other]))],
            &names,
            None
        )
        .is_err(),
        "an issuer holding it only for another identity's objects passes nothing"
    );
    let narrowed = Holding {
        resources: Some(vec!["p1".to_owned()]),
        ..holding(READ, Scope::Any)
    };
    let held = [narrowed];
    assert!(pass_on_bound_owned(&a, &held, &names, Some(&["p1".to_owned()])).is_ok());
    let wider = pass_on_bound_owned(&a, &held, &names, Some(&["p1".to_owned(), "p2".to_owned()]))
        .unwrap_err();
    assert_eq!(wider.code(), "issuer_not_holding");
    assert!(
        wider.message(&a).contains("p1, p2"),
        "{}",
        wider.message(&a)
    );
    assert!(pass_on_bound_owned(&a, &held, &names, None).is_err());
}
