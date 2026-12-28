use ryeos_runtime::authorizer::Authorizer;
use ryeos_runtime::grant_check::{CallerGrant, EntrySource, GrantEntry, Judged, Scope};
use ryeos_state::principal_id::PrincipalId;

use super::*;

const ITEM: &str = "directive:test/item";
const ITEM_CAP: &str = "ryeos.execute.directive.test/item";

fn pid(digit: char) -> PrincipalId {
    format!("pid:v1:{}", digit.to_string().repeat(64))
        .parse()
        .unwrap()
}

fn holding(identity: PrincipalId, scope: Scope) -> CallerGrant {
    CallerGrant {
        identity: Some(identity),
        entries: vec![GrantEntry {
            capability: ITEM_CAP.to_owned(),
            scope,
            resources: None,
            conditions: Judged::Met,
            source: EntrySource::Direct,
        }],
    }
}

#[test]
fn the_execute_capability_at_the_callers_own_scope_or_any_admits_the_ref() {
    let authorizer = Authorizer::new();
    for scope in [Scope::Own, Scope::Any] {
        assert_eq!(
            judge(&authorizer, &holding(pid('a'), scope.clone()), ITEM),
            Ok(()),
            "{}",
            scope.label()
        );
    }
}

/// An entry that names only another owner's objects is not the caller's: a
/// scope-list check would have counted it, the one check does not.
#[test]
fn the_execute_capability_held_only_at_another_owners_scope_is_refused_naming_it() {
    let grant = holding(pid('a'), Scope::NamedOwners(vec![pid('b')]));
    assert_eq!(
        judge(&Authorizer::new(), &grant, ITEM),
        Err(ExecuteRefRefusal::Missing {
            required: ITEM_CAP.to_owned()
        })
    );
}

#[test]
fn a_rebound_binding_needs_the_execute_capability_on_the_new_ref() {
    let authorizer = Authorizer::new();
    let only_item = CallerGrant::at_gate(None, &[ITEM_CAP.to_owned()]);
    assert_eq!(judge(&authorizer, &only_item, ITEM), Ok(()));
    let refused = judge(&authorizer, &only_item, "directive:test/models/second").unwrap_err();
    assert_eq!(
        refused.to_string(),
        "missing required capability: ryeos.execute.directive.test/models/second"
    );
}

#[test]
fn a_reference_that_does_not_parse_is_invalid_not_missing() {
    let grant = CallerGrant::at_gate(None, &["*".to_owned()]);
    assert!(matches!(
        judge(&Authorizer::new(), &grant, "not a ref"),
        Err(ExecuteRefRefusal::Invalid(_))
    ));
}
