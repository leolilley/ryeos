use axum::http::StatusCode;
use ryeos_runtime::grant_check::{EntrySource, GrantEntry, Judged, Owner, Scope};
use ryeos_state::principal_id::PrincipalId;

use super::*;

/// [`super::judge_grant`] for an ordinary service whose call is the person's
/// own, stated by the capabilities it needs and whether it is an exact grant.
fn judge_grant(
    authorizer: &Authorizer,
    caller_grant: Option<&CallerGrant>,
    caller_scopes: &[String],
    service_ref: &str,
    needed: &[String],
    exact: bool,
    target: &Target,
    non_owner: Option<NonOwnerRefusal>,
) -> Result<Proof, DispatchError> {
    let terms = GateTerms {
        required_caps: needed.to_vec(),
        exact,
        named: Vec::new(),
        requires_fresh_act: false,
    };
    super::judge_grant(
        authorizer,
        caller_grant,
        caller_scopes,
        service_ref,
        &terms,
        false,
        target,
        non_owner,
    )
}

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
        false,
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

/// A collection of the caller's records is reached by a named-owners entry
/// that does not name the caller: the gate admits it at that scope, and the
/// service narrows what it lists to the named owners.
#[test]
fn a_named_owners_holder_reaches_a_collection_at_its_named_scope() {
    let named = Scope::NamedOwners(vec![pid('a')]);
    let grant = CallerGrant {
        identity: Some(pid('b')),
        entries: vec![GrantEntry {
            capability: LIST.to_owned(),
            scope: named.clone(),
            resources: None,
            conditions: Judged::Met,
            source: EntrySource::Direct,
        }],
    };
    let proof = gate(Some(&grant), &[], &Target::reachable()).unwrap();
    assert_eq!(proof.scope_of(LIST), Some(&named));

    let own = holding_own(pid('b'));
    let proof = gate(Some(&own), &[], &Target::reachable()).unwrap();
    assert_eq!(proof.scope_of(LIST), Some(&Scope::Own));

    let refused = gate(
        None,
        &["ryeos.execute.tool.*".to_owned()],
        &Target::reachable(),
    );
    assert!(matches!(
        refused.unwrap_err(),
        DispatchError::ServiceCapDenied {
            reason_code: "capability_missing",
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

/// `launch/cancel` declares no owner and hands its proof on to the thread
/// cancellation, so only a scope-any holder may reach it: a holder of its
/// capability at scope own is refused, whatever the launch it names, and
/// cannot use it to get past `threads/cancel`'s own-record rule.
#[test]
fn a_scope_own_holder_of_launch_cancel_is_refused_at_the_gate() {
    let item: serde_yaml::Value = serde_yaml::from_str(
        &std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../bundles/core/.ryeos/services/launch/cancel.yaml"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(item["owner"]["none"], serde_yaml::Value::Bool(true));
    let required: Vec<String> = item["required_caps"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|cap| cap.as_str().unwrap().to_owned())
        .collect();
    let own = |scope: Scope| CallerGrant {
        identity: Some(pid('a')),
        entries: required
            .iter()
            .map(|capability| GrantEntry {
                capability: capability.clone(),
                scope: scope.clone(),
                resources: None,
                conditions: Judged::Met,
                source: EntrySource::Direct,
            })
            .collect(),
    };
    let refused = judge_grant(
        &Authorizer::new(),
        Some(&own(Scope::Own)),
        &[],
        "service:launch/cancel",
        &required,
        false,
        &Target::undeclared(),
        None,
    )
    .unwrap_err();
    assert_eq!(refused.http_status(), StatusCode::FORBIDDEN);
    // A scope-any holder reaches it through the scopes the gate carries.
    judge_grant(
        &Authorizer::new(),
        None,
        &required,
        "service:launch/cancel",
        &required,
        false,
        &Target::undeclared(),
        None,
    )
    .expect("a scope-any holder reaches launch/cancel");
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
            false,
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
            false,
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
        false,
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

/// A record the item creates when it is absent: a scope-own holder creates a
/// record no one holds and acts on its own, and is told no such record on
/// another's and on one that exists with no owner, so a create never claims
/// an existing record.
#[test]
fn a_scope_own_holder_creates_an_absent_record_and_claims_no_existing_one() {
    let a = pid('a');
    let grant = holding_own(a.clone());
    let judged = |record: RecordOwner| {
        let owner = found_owner(record, WhenRecordAbsent::Creates, || {
            Owner::Known(a.clone())
        });
        judge_grant(
            &Authorizer::new(),
            Some(&grant),
            &[],
            SERVICE,
            &[LIST.to_owned()],
            false,
            &Target {
                owner,
                resource: None,
            },
            Some(NonOwnerRefusal::NotFound),
        )
    };
    assert_eq!(
        judged(RecordOwner::Absent).unwrap().clauses()[0].scope,
        Scope::Own
    );
    assert!(judged(RecordOwner::Owned(a.clone())).is_ok());
    assert_eq!(
        judged(RecordOwner::Owned(pid('b')))
            .unwrap_err()
            .http_status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        judged(RecordOwner::Unowned).unwrap_err().http_status(),
        StatusCode::NOT_FOUND
    );

    // An item that does not create judges an absent record as another's.
    assert_eq!(
        found_owner(RecordOwner::Absent, WhenRecordAbsent::Hidden, || {
            Owner::Known(a.clone())
        }),
        Owner::NoneDeclared
    );
}

/// An item that names two records is judged at each: a scope own holder is
/// admitted only when it owns both, and a scope any holder is admitted for
/// any pair.
#[test]
fn a_call_naming_two_records_needs_the_scope_to_reach_each() {
    let (a, b) = (pid('a'), pid('b'));
    let own = holding_own(a.clone());
    let any = CallerGrant {
        identity: Some(a.clone()),
        entries: vec![GrantEntry {
            capability: LIST.to_owned(),
            scope: Scope::Any,
            resources: None,
            conditions: Judged::Met,
            source: EntrySource::Direct,
        }],
    };
    let judge_pair = |grant: &CallerGrant, project: &PrincipalId, stage: &PrincipalId| {
        [project, stage].into_iter().try_for_each(|owner| {
            judge_grant(
                &Authorizer::new(),
                Some(grant),
                &grant.unnarrowed_names(),
                SERVICE,
                &[LIST.to_owned()],
                false,
                &owned_by(owner.clone()),
                Some(NonOwnerRefusal::NotFound),
            )
            .map(|_| ())
        })
    };
    assert!(judge_pair(&own, &a, &a).is_ok());
    assert!(matches!(
        judge_pair(&own, &a, &b),
        Err(DispatchError::NotFound)
    ));
    assert!(matches!(
        judge_pair(&own, &b, &a),
        Err(DispatchError::NotFound)
    ));
    assert!(judge_pair(&any, &a, &b).is_ok());
    assert!(judge_pair(&any, &b, &b).is_ok());
}

/// A service whose item declares an exact grant is met only by an entry that
/// names its capability; `*` never covers it.
#[test]
fn an_exact_grant_service_is_met_only_by_an_entry_that_names_it() {
    let entry = |capability: &str| GrantEntry {
        capability: capability.to_owned(),
        scope: Scope::Any,
        resources: None,
        conditions: Judged::Met,
        source: EntrySource::Direct,
    };
    let held = |capability: &str| CallerGrant {
        identity: Some(pid('a')),
        entries: vec![entry(capability)],
    };
    let judge = |grant: &CallerGrant, exact: bool| {
        judge_grant(
            &Authorizer::new(),
            Some(grant),
            &grant.unnarrowed_names(),
            SERVICE,
            &[LIST.to_owned()],
            exact,
            &Target::undeclared(),
            None,
        )
    };
    judge(&held("*"), false).expect("a wildcard meets an ordinary capability");
    let refused = judge(&held("*"), true).unwrap_err();
    assert_eq!(refused.http_status(), StatusCode::FORBIDDEN);
    assert!(refused.to_string().contains(LIST), "{refused}");
    let narrower = judge(&held("ryeos.execute.service.*"), true).unwrap_err();
    assert_eq!(narrower.http_status(), StatusCode::FORBIDDEN);
    judge(&held(LIST), true).expect("the exact entry meets it");
}

/// A request path with a `*` segment names the field of every list element,
/// so a call naming several records is judged at each; an element that lacks
/// the field refuses the whole path rather than being skipped.
#[test]
fn a_star_segment_names_the_field_of_each_list_element() {
    let params = serde_json::json!({
        "selections": [{"witness_hash": "a"}, {"witness_hash": "b"}],
        "consumer_ref": "x",
    });
    assert_eq!(
        fields_at(&params, "selections.*.witness_hash"),
        Some(vec![&serde_json::json!("a"), &serde_json::json!("b")])
    );
    assert_eq!(
        fields_at(&params, "consumer_ref"),
        Some(vec![&serde_json::json!("x")])
    );
    assert_eq!(fields_at(&params, "consumer_ref.*.witness_hash"), None);
    assert_eq!(fields_at(&params, "missing.*.field"), None);
    for broken in [
        serde_json::json!({"selections": [{"witness_hash": "a"}, {"other": "c"}]}),
        serde_json::json!({"selections": [{"witness_hash": "a"}, {"witness_hash": null}]}),
        serde_json::json!({"selections": [{"witness_hash": "a"}, "text"]}),
    ] {
        assert_eq!(fields_at(&broken, "selections.*.witness_hash"), None);
    }
}

/// A service that must be the person's own act is refused a call that is not
/// one before its capabilities are looked at, and met by one that is.
#[test]
fn a_fresh_act_service_refuses_a_call_that_is_not_the_persons_own() {
    let terms = GateTerms {
        required_caps: vec![LIST.to_owned()],
        exact: false,
        named: Vec::new(),
        requires_fresh_act: true,
    };
    let scopes = vec![LIST.to_owned()];
    let judge = |fresh_act: bool| {
        super::judge_grant(
            &Authorizer::new(),
            None,
            &scopes,
            SERVICE,
            &terms,
            fresh_act,
            &Target::undeclared(),
            None,
        )
    };
    let refused = judge(false).unwrap_err();
    assert_eq!(refused.http_status(), StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), FRESH_REQUEST_REQUIRED);
    judge(true).expect("the person's own call meets it");
}

/// Every shipped service item that declares `requires_fresh_act: true`, read
/// from the bundles as they ship, with the capabilities it requires.
fn shipped_fresh_act_items() -> Vec<(String, GateTerms)> {
    fn items(directory: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(directory) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                items(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "yaml") {
                out.push(path);
            }
        }
    }
    let bundles = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
    let mut files = Vec::new();
    for bundle in std::fs::read_dir(&bundles)
        .expect("the workspace's bundles")
        .flatten()
    {
        items(&bundle.path().join(".ryeos/services"), &mut files);
    }
    files.sort();
    let mut found = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path).expect("read the item");
        let item: serde_yaml::Value = serde_yaml::from_str(&text).expect("parse the item");
        if item["requires_fresh_act"].as_bool() != Some(true) {
            continue;
        }
        let required_caps = item["required_caps"]
            .as_sequence()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .map(|cap| cap.as_str().expect("a capability name").to_owned())
            .collect();
        let fields: std::collections::HashMap<String, serde_json::Value> =
            serde_json::from_value(serde_json::to_value(&item).expect("item as json"))
                .expect("the item's fields");
        let terms = GateTerms::from_item(required_caps, &fields)
            .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
        found.push((path.display().to_string(), terms));
    }
    found
}

/// Every shipped service item states `requires_fresh_act` as true or false: the
/// daemon refuses to start on one that does not, so a service added later is
/// caught here, before a node is started.
#[test]
fn every_shipped_service_item_states_requires_fresh_act() {
    fn items(directory: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(directory) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                items(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "yaml") {
                out.push(path);
            }
        }
    }
    let bundles = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
    let mut files = Vec::new();
    for bundle in std::fs::read_dir(&bundles)
        .expect("the workspace's bundles")
        .flatten()
    {
        items(&bundle.path().join(".ryeos/services"), &mut files);
    }
    assert!(
        files.len() > 100,
        "found only {} service items",
        files.len()
    );
    let missing: Vec<String> = files
        .iter()
        .filter(|path| {
            let item: serde_yaml::Value =
                serde_yaml::from_str(&std::fs::read_to_string(path).expect("read the item"))
                    .expect("parse the item");
            item["requires_fresh_act"].as_bool().is_none()
        })
        .map(|path| path.display().to_string())
        .collect();
    assert!(missing.is_empty(), "no requires_fresh_act: {missing:?}");
}

/// Each shipped service that declares `requires_fresh_act: true` is refused a
/// call that is not the person's own, though the caller holds every capability
/// it names, and is met by one that is. This is the one proof for the services
/// no other test calls.
#[test]
fn every_shipped_fresh_act_service_is_refused_without_the_fact_and_admitted_with_it() {
    let found = shipped_fresh_act_items();
    assert!(
        found.len() >= 25,
        "only {} shipped items declare requires_fresh_act: true",
        found.len()
    );
    for (path, terms) in &found {
        let scopes = terms.required_caps.clone();
        let judge = |fresh_act: bool| {
            super::judge_grant(
                &Authorizer::new(),
                None,
                &scopes,
                SERVICE,
                terms,
                fresh_act,
                &Target::undeclared(),
                None,
            )
        };
        let refused = judge(false).expect_err(path);
        assert_eq!(refused.http_status(), StatusCode::FORBIDDEN, "{path}");
        assert_eq!(refused.code(), FRESH_REQUEST_REQUIRED, "{path}");
        judge(true).unwrap_or_else(|error| panic!("{path}: the person's own call: {error}"));
    }
}

#[test]
fn a_capability_an_item_declares_must_be_named_is_refused_a_wildcard_with_the_items_code() {
    use ryeos_app::service_capability_clause::Added;
    const STOP: &str = "ryeos.execute.service.x/stop";
    let entry = |capability: &str| GrantEntry {
        capability: capability.to_owned(),
        scope: Scope::Any,
        resources: None,
        conditions: Judged::Met,
        source: EntrySource::Direct,
    };
    let held = |capabilities: &[&str]| CallerGrant {
        identity: Some(pid('a')),
        entries: capabilities.iter().map(|name| entry(name)).collect(),
    };
    let terms = GateTerms {
        required_caps: vec![LIST.to_owned(), STOP.to_owned()],
        exact: false,
        named: vec![Added {
            capability: STOP.to_owned(),
            must_be_named: true,
            refusal_code: Some("x_stop_required".to_owned()),
        }],
        requires_fresh_act: false,
    };
    let judge = |grant: &CallerGrant| {
        super::judge_grant(
            &Authorizer::new(),
            Some(grant),
            &grant.unnarrowed_names(),
            SERVICE,
            &terms,
            true,
            &Target::undeclared(),
            None,
        )
    };
    judge(&held(&[LIST, STOP])).expect("naming both meets the item");
    for grant in [
        held(&["*"]),
        held(&[LIST, "ryeos.execute.service.x/*"]),
        held(&[LIST]),
    ] {
        let refused = judge(&grant).unwrap_err();
        assert_eq!(refused.http_status(), StatusCode::FORBIDDEN);
        assert_eq!(refused.code(), "x_stop_required", "{refused}");
        match refused {
            DispatchError::StructuredService { body, status, .. } => {
                let declared = terms.named[0].refusal();
                assert_eq!((status, body), (declared.status, declared.body));
            }
            other => panic!("expected the declared refusal, got {other:?}"),
        }
    }
}

/// The shipped submit item's fields, with its `capability_by_value` clause
/// removed when `declared` is false: a planted copy that lacks the declaration.
fn submit_item_fields(declared: bool) -> std::collections::HashMap<String, serde_json::Value> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/core/.ryeos/services/offline-operations/submit.yaml");
    let item: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut fields: std::collections::HashMap<String, serde_json::Value> =
        serde_json::from_value(serde_json::to_value(&item).unwrap()).unwrap();
    if !declared {
        fields.remove("capability_by_value");
    }
    fields
}

#[test]
fn a_planted_submit_item_without_the_stop_declaration_admits_a_queue_only_grant_that_asks_to_stop()
{
    const SUBMIT: &str = "ryeos.execute.service.offline-operations/submit";
    const STOP: &str = "ryeos.execute.service.offline-operations/stop";
    let wildcard_with_queue = CallerGrant {
        identity: Some(pid('a')),
        entries: [SUBMIT, "ryeos.execute.service.*"]
            .iter()
            .map(|capability| GrantEntry {
                capability: (*capability).to_owned(),
                scope: Scope::Any,
                resources: None,
                conditions: Judged::Met,
                source: EntrySource::Direct,
            })
            .collect(),
    };
    let judged = |declared: bool| {
        let fields = submit_item_fields(declared);
        let clauses =
            ryeos_app::service_capability_clause::extract_capability_by_value(&fields).unwrap();
        let needed = super::needed_under(
            &clauses,
            &serde_json::json!({"stop": "now"}),
            false,
            &[SUBMIT.to_owned()],
        )
        .unwrap();
        let terms = GateTerms::from_item(needed.clone(), &fields).unwrap();
        let result = super::judge_grant(
            &Authorizer::new(),
            Some(&wildcard_with_queue),
            &wildcard_with_queue.unnarrowed_names(),
            SERVICE,
            &terms,
            true,
            &Target::undeclared(),
            None,
        );
        (needed, result)
    };
    let (needed, result) = judged(true);
    assert!(needed.contains(&STOP.to_owned()), "{needed:?}");
    assert_eq!(result.unwrap_err().code(), "offline_stop_scope_required");
    let (needed, result) = judged(false);
    assert!(!needed.contains(&STOP.to_owned()), "{needed:?}");
    result.expect("with no declaration the stop is not judged by the item");
}

/// The shipped item's fields, read from the core bundle.
fn shipped_fields(relative: &str) -> std::collections::HashMap<String, serde_json::Value> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/core/.ryeos/services")
        .join(relative);
    let item: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    serde_json::from_value(serde_json::to_value(&item).unwrap()).unwrap()
}

#[test]
fn a_rebind_into_a_named_thread_needs_both_the_follow_up_and_the_rebind_capability() {
    const INPUT: &str = "ryeos.execute.service.threads/input";
    const FOLLOWUP: &str = "ryeos.act.thread.followup";
    const REBIND: &str = "ryeos.execute.service.threads/input.rebind";
    let fields = shipped_fields("threads/input.yaml");
    let clauses =
        ryeos_app::service_capability_clause::extract_capability_by_value(&fields).unwrap();
    let needed = |params: serde_json::Value| {
        super::needed_under(&clauses, &params, true, &[INPUT.to_owned()]).unwrap()
    };
    // No intent and a rebind: the union of what each clause adds.
    assert_eq!(
        needed(serde_json::json!({"target": {"thread_id": "T", "rebind": {"model": "x"}}})),
        [INPUT, FOLLOWUP, REBIND]
    );
    // A rebind field that exists counts, whatever it holds.
    for rebind in [
        serde_json::Value::Null,
        serde_json::json!({}),
        serde_json::json!({"model": "x"}),
    ] {
        assert!(
            needed(serde_json::json!({"target": {"thread_id": "T", "rebind": rebind}}))
                .contains(&REBIND.to_owned()),
            "{rebind}"
        );
    }
    assert_eq!(
        needed(serde_json::json!({"target": {"thread_id": "T"}})),
        [INPUT, FOLLOWUP]
    );
    let holding = |capabilities: &[&str]| CallerGrant {
        identity: Some(pid('a')),
        entries: capabilities
            .iter()
            .map(|capability| GrantEntry {
                capability: (*capability).to_owned(),
                scope: Scope::Any,
                resources: None,
                conditions: Judged::Met,
                source: EntrySource::Direct,
            })
            .collect(),
    };
    let both = needed(serde_json::json!({"target": {"thread_id": "T", "rebind": {"model": "x"}}}));
    let judge = |grant: &CallerGrant| {
        judge_grant(
            &Authorizer::new(),
            Some(grant),
            &grant.unnarrowed_names(),
            "service:threads/input",
            &both,
            false,
            &Target::undeclared(),
            None,
        )
    };
    judge(&holding(&[INPUT, FOLLOWUP, REBIND])).expect("both capabilities meet it");
    // A follow-up holder without the rebind capability is refused naming it,
    // and a rebind holder without the follow-up is refused naming that.
    for (held, missing) in [([INPUT, FOLLOWUP], REBIND), ([INPUT, REBIND], FOLLOWUP)] {
        let refused = judge(&holding(&held)).unwrap_err();
        assert_eq!(refused.http_status(), StatusCode::FORBIDDEN);
        assert!(refused.to_string().contains(missing), "{refused}");
    }
}
