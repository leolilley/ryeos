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
        None,
    )
}

#[test]
fn the_gate_admits_own_on_the_callers_object_and_refuses_it_on_anothers() {
    let a = pid('a');
    let grant = holding_own(a.clone());
    let proof = gate(Some(&grant), &[], &owned_by(a)).unwrap();
    assert_eq!(proof.clauses()[0].scope, Scope::Own);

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

/// The gate has no mode: a stopped-node call is judged from the operator's
/// stored grant as a live call is. The operator's stored grant (every
/// capability at scope any) admits a stopped-node service; a caller with no
/// stored grant, which is what a stopped-node call carried before it was
/// judged, holds nothing and is refused with the check's typed reason.
#[test]
fn a_stopped_node_call_is_judged_from_the_stored_grant_like_a_live_one() {
    const REBUILD: &str = "ryeos.execute.service.projection/rebuild";
    let judge = |grant: Option<&CallerGrant>, scopes: &[String]| {
        judge_grant(
            &Authorizer::new(),
            grant,
            scopes,
            "service:projection/rebuild",
            &[REBUILD.to_owned()],
            &Target::undeclared(),
            None,
        )
    };
    let operator = CallerGrant {
        identity: Some(pid('a')),
        entries: vec![GrantEntry {
            capability: "*".to_owned(),
            scope: Scope::Any,
            resources: None,
            conditions: Judged::Met,
            source: EntrySource::Direct,
        }],
    };
    judge(Some(&operator), &operator.unnarrowed_names()).unwrap();

    let refused = judge(None, &[]).unwrap_err();
    assert_eq!(refused.http_status(), StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "service_cap_denied");
    assert!(refused.to_string().contains(REBUILD), "{refused}");
}

#[test]
fn a_caller_turned_away_by_scope_is_told_no_such_record_when_the_item_hides_it() {
    let grant = holding_own(pid('a'));
    let judged = |non_owner| {
        judge_grant(
            &Authorizer::new(),
            Some(&grant),
            &[],
            SERVICE,
            &[LIST.to_owned()],
            &owned_by(pid('b')),
            non_owner,
        )
        .unwrap_err()
    };
    assert_eq!(
        judged(Some(NonOwnerRefusal::NotFound)).http_status(),
        StatusCode::NOT_FOUND
    );
    let forbidden = judged(Some(NonOwnerRefusal::Forbidden));
    assert_eq!(forbidden.http_status(), StatusCode::FORBIDDEN);
    assert_eq!(forbidden.code(), "service_cap_denied");
    assert_eq!(judged(None).http_status(), StatusCode::FORBIDDEN);

    // A caller who lacks the capability altogether is told so: that reveals
    // nothing about the record.
    let nothing = CallerGrant {
        identity: Some(pid('a')),
        entries: Vec::new(),
    };
    let refused = judge_grant(
        &Authorizer::new(),
        Some(&nothing),
        &[],
        SERVICE,
        &[LIST.to_owned()],
        &owned_by(pid('b')),
        Some(NonOwnerRefusal::NotFound),
    )
    .unwrap_err();
    assert_eq!(refused.http_status(), StatusCode::FORBIDDEN);
}

#[test]
fn a_grant_narrowed_to_one_resource_does_not_reach_another_record_in_the_request() {
    let a = pid('a');
    let narrowed = CallerGrant {
        identity: Some(a.clone()),
        entries: vec![GrantEntry {
            capability: LIST.to_owned(),
            scope: Scope::Own,
            resources: Some(vec!["T-1".to_owned()]),
            conditions: Judged::Met,
            source: EntrySource::Direct,
        }],
    };
    let at = |resource: &str| Target {
        owner: Owner::Known(a.clone()),
        resource: Some(resource.to_owned()),
    };
    gate(Some(&narrowed), &[], &at("T-1")).unwrap();
    assert!(gate(Some(&narrowed), &[], &at("T-2")).is_err());
}

/// `launch.cancel` hands its own proof on to the thread cancel it delegates
/// to, so it must never admit a caller by scope own: its item names no owner,
/// and a holder of the capability at scope own is refused at the gate. A
/// launch cannot become an own-scoped way around `threads/cancel`'s answer.
#[test]
fn launch_cancel_names_no_owner_so_a_scope_own_holder_is_refused_at_the_gate() {
    const CANCEL: &str = "ryeos.execute.service.launch/cancel";
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../bundles/core/.ryeos/services/launch/cancel.yaml"
    );
    let raw = std::fs::read_to_string(path).expect("the shipped launch/cancel item");
    let item: std::collections::HashMap<String, Value> =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))
            .expect("the launch/cancel item parses");
    assert!(matches!(
        extract_service_owner(&item),
        Ok(ServiceOwner::None)
    ));
    assert_eq!(item["required_caps"], serde_json::json!([CANCEL]));

    let a = pid('a');
    let mut grant = holding_own(a);
    grant.entries[0].capability = CANCEL.to_owned();
    let refused = judge_grant(
        &Authorizer::new(),
        Some(&grant),
        &[],
        "service:launch/cancel",
        &[CANCEL.to_owned()],
        &Target::undeclared(),
        None,
    )
    .unwrap_err();
    assert_eq!(refused.http_status(), StatusCode::FORBIDDEN);
}
