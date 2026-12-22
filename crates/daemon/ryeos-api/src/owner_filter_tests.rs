use super::*;
use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use ryeos_runtime::grant_check::{CallerGrant, EntrySource, GrantEntry, Judged, Owner, Target};

const CAP: &str = "ryeos.execute.service.threads/list";

fn pid(digit: char) -> PrincipalId {
    format!("pid:v1:{}", digit.to_string().repeat(64))
        .parse()
        .unwrap()
}

/// The proof the one check makes for a grant of `CAP` at `scope`, held by
/// identity `a`, judged at a list of `a`'s own records.
fn proof_at(scope: Scope) -> Proof {
    let grant = CallerGrant {
        identity: Some(pid('a')),
        entries: vec![GrantEntry {
            capability: CAP.to_owned(),
            scope,
            resources: None,
            conditions: Judged::Met,
            source: EntrySource::Direct,
        }],
    };
    Authorizer::new()
        .check(
            &grant,
            &AuthorizationPolicy::require(CAP),
            &Target {
                owner: Owner::Known(pid('a')),
                resource: None,
            },
        )
        .expect("the grant reaches the caller's own records")
}

#[test]
fn scope_any_reaches_every_owner_and_unowned_records() {
    let filter = OwnerFilter::from_proof(&proof_at(Scope::Any), CAP, Some(&pid('a')));
    assert_eq!(filter, OwnerFilter::Every);
    assert!(filter.admits(Some(&pid('a'))));
    assert!(filter.admits(Some(&pid('b'))));
    assert!(filter.admits(None));
}

#[test]
fn scope_own_reaches_only_the_callers_identity() {
    let filter = OwnerFilter::from_proof(&proof_at(Scope::Own), CAP, Some(&pid('a')));
    assert!(filter.admits(Some(&pid('a'))));
    assert!(!filter.admits(Some(&pid('b'))));
    assert!(!filter.admits(None));
    let nobody = OwnerFilter::from_proof(&proof_at(Scope::Own), CAP, None);
    assert!(!nobody.admits(Some(&pid('a'))));
}

#[test]
fn named_owners_reach_only_the_named() {
    let filter = OwnerFilter::from_proof(
        &proof_at(Scope::NamedOwners(vec![pid('a'), pid('c')])),
        CAP,
        Some(&pid('a')),
    );
    assert!(filter.admits(Some(&pid('a'))));
    assert!(filter.admits(Some(&pid('c'))));
    assert!(!filter.admits(Some(&pid('b'))));
    assert!(!filter.admits(None));
}

#[test]
fn a_proof_without_the_capability_reaches_nothing() {
    let filter = OwnerFilter::from_proof(&proof_at(Scope::Any), "ryeos.other", Some(&pid('a')));
    assert!(!filter.admits(Some(&pid('a'))));
    assert!(!filter.admits(None));
}
