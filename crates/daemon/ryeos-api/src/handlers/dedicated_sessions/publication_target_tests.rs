//! Candidate publication judges the caller's whole grant at the head's owner.

use ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY;
use ryeos_runtime::authorizer::Authorizer;
use ryeos_runtime::grant_check::{CallerGrant, EntrySource, GrantEntry, Judged, Scope};
use ryeos_state::principal_id::PrincipalId;

use super::check_publication_target;

fn pid(digit: char) -> PrincipalId {
    format!("pid:v1:{}", digit.to_string().repeat(64))
        .parse()
        .unwrap()
}

fn own_grant(identity: &PrincipalId) -> CallerGrant {
    CallerGrant {
        identity: Some(identity.clone()),
        entries: vec![GrantEntry {
            capability: LIVE_PROJECT_WRITE_CAPABILITY.to_owned(),
            scope: Scope::Own,
            resources: None,
            conditions: Judged::Met,
            source: EntrySource::Direct,
        }],
    }
}

#[test]
fn a_publication_is_judged_at_the_head_owner_for_every_grant_shape() {
    let authorizer = Authorizer::new();
    let (mine, theirs) = (pid('a'), pid('b'));
    let own = own_grant(&mine);

    // Scope own: its own head only.
    assert!(check_publication_target(&authorizer, Some(&own), &[], &mine).is_ok());
    assert!(check_publication_target(&authorizer, Some(&own), &[], &theirs).is_err());

    // Scope any: both.
    let any = [LIVE_PROJECT_WRITE_CAPABILITY.to_owned()];
    assert!(check_publication_target(&authorizer, Some(&own), &any, &mine).is_ok());
    assert!(check_publication_target(&authorizer, Some(&own), &any, &theirs).is_ok());

    // No capability: neither.
    let none = CallerGrant {
        identity: Some(mine.clone()),
        entries: Vec::new(),
    };
    assert!(check_publication_target(&authorizer, Some(&none), &[], &mine).is_err());
    assert!(check_publication_target(&authorizer, None, &[], &mine).is_err());
}
