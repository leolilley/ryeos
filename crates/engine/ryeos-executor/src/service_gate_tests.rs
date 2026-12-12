use axum::http::StatusCode;
use ryeos_runtime::grant_check::{EntrySource, GrantEntry, Judged, Owner, Scope};
use ryeos_state::principal_id::PrincipalId;

use super::*;

const SERVICE: &str = "service:project/list";
const LIST: &str = "ryeos.execute.service.project/list";

fn pid(digit: char) -> PrincipalId {
    format!("pid:v1:{}", digit.to_string().repeat(64))
        .parse()
        .unwrap()
}

fn owned_by(owner: PrincipalId) -> Target {
    Target {
        owner: Owner::Known(owner),
        resource: None,
    }
}

fn holding_own(identity: PrincipalId) -> CallerGrant {
    CallerGrant {
        identity: Some(identity),
        entries: vec![GrantEntry {
            capability: LIST.to_owned(),
            scope: Scope::Own,
            resources: None,
            conditions: Judged::Met,
            source: EntrySource::Direct,
        }],
    }
}

fn gate(
    grant: Option<&CallerGrant>,
    scopes: &[String],
    target: &Target,
) -> Result<Proof, DispatchError> {
    judge_grant(
        &Authorizer::new(),
        grant,
        scopes,
        SERVICE,
        &[LIST.to_owned()],
        target,
    )
}

#[test]
fn the_gate_admits_own_on_the_callers_object_and_refuses_it_on_anothers() {
    let a = pid('a');
    let grant = holding_own(a.clone());
    let proof = gate(Some(&grant), &[], &owned_by(a)).unwrap();
    assert_eq!(proof.clauses[0].scope, Scope::Own);

    let refused = gate(Some(&grant), &[], &owned_by(pid('b'))).unwrap_err();
    assert_eq!(refused.http_status(), StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "service_cap_denied");
    assert!(matches!(
        refused,
        DispatchError::ServiceCapDenied {
            reason_code: "scope_outside",
            ..
        }
    ));
}

#[test]
fn a_context_with_no_grant_is_judged_by_its_scopes_as_before() {
    let target = Target::undeclared();
    assert!(gate(None, &[LIST.to_owned()], &target).is_ok());
    assert!(gate(None, &["ryeos.execute.service.*".to_owned()], &target).is_ok());
    let refused = gate(None, &["ryeos.execute.tool.*".to_owned()], &target).unwrap_err();
    assert!(matches!(
        refused,
        DispatchError::ServiceCapDenied {
            reason_code: "capability_missing",
            ..
        }
    ));
}

#[test]
fn an_owner_the_node_cannot_work_out_is_the_nodes_refusal_not_the_grants() {
    let grant = holding_own(pid('a'));
    let unresolved = Target {
        owner: Owner::Unresolved {
            cause: "owner lookup failed".to_owned(),
        },
        resource: None,
    };
    let refused = gate(Some(&grant), &[], &unresolved).unwrap_err();
    assert_eq!(refused.http_status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.code(), "authority_unavailable");

    // Missing the capability outright stays the grant's refusal.
    let missing = gate(None, &[], &unresolved).unwrap_err();
    assert_eq!(missing.http_status(), StatusCode::FORBIDDEN);
}

#[test]
fn no_service_names_an_owner_yet_so_own_does_not_admit_at_the_gate() {
    let a = pid('a');
    let grant = holding_own(a);
    assert!(gate(Some(&grant), &[], &Target::undeclared()).is_err());
}
