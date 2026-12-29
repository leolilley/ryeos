use serde_json::{Value, json};

use super::*;
use crate::service_owner::{NonOwnerRefusal, WhenRecordAbsent};

const INTERRUPT: &str = "ryeos.act.thread.interrupt";
const FOLLOWUP: &str = "ryeos.act.thread.followup";

/// An item whose `capability_by_value` list holds the one clause.
fn item(clause: Value) -> HashMap<String, Value> {
    items(json!([clause]))
}

fn items(list: Value) -> HashMap<String, Value> {
    HashMap::from([("capability_by_value".to_owned(), list)])
}

fn submit_clause() -> Value {
    json!({
        "request_field": "command_type",
        "applies": "always",
        "cases": [
            {"value": "interrupt", "adds": INTERRUPT, "must_be_named": false},
            {"value": "continue", "adds": FOLLOWUP, "must_be_named": false},
            {"value": "cancel", "adds": "nothing"},
        ],
        "other_value": "refused",
        "absent": "refused",
    })
}

fn parsed(clause: Value) -> CapabilityByValue {
    let mut clauses = extract_capability_by_value(&item(clause)).unwrap();
    assert_eq!(clauses.len(), 1);
    clauses.remove(0)
}

fn refused(clause: Value) -> &'static str {
    extract_capability_by_value(&item(clause))
        .unwrap_err()
        .code()
}

#[test]
fn an_item_without_the_clause_declares_none() {
    assert!(
        extract_capability_by_value(&HashMap::new())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_string_map_adds_the_mapped_capability_and_the_words_answer_the_rest() {
    let clause = parsed(submit_clause());
    assert_eq!(
        clause.requires(Some(&json!("interrupt"))),
        &Requires::Capability(Added::plain(INTERRUPT))
    );
    assert_eq!(
        clause.requires(Some(&json!("continue"))),
        &Requires::Capability(Added::plain(FOLLOWUP))
    );
    assert_eq!(clause.requires(Some(&json!("cancel"))), &Requires::Nothing);
    assert_eq!(clause.requires(Some(&json!("detach"))), &Requires::Refused);
    // A string case never matches a boolean of the same spelling.
    assert_eq!(clause.requires(Some(&json!(true))), &Requires::Refused);
    assert_eq!(clause.requires(None), &Requires::Refused);
    assert_eq!(clause.requires(Some(&Value::Null)), &Requires::Refused);
}

#[test]
fn a_boolean_map_adds_the_mapped_capability_and_absent_takes_its_word() {
    let decline = "ryeos.act.thread.decline";
    let clause = parsed(json!({
        "request_field": "accept",
        "applies": "always",
        "cases": [
            {"value": false, "adds": decline, "must_be_named": false},
            {"value": true, "adds": "nothing"},
        ],
        "other_value": "refused",
        "absent": FOLLOWUP,
    }));
    assert_eq!(
        clause.requires(Some(&json!(false))),
        &Requires::Capability(Added::plain(decline))
    );
    assert_eq!(clause.requires(Some(&json!(true))), &Requires::Nothing);
    assert_eq!(clause.requires(Some(&json!("false"))), &Requires::Refused);
    assert_eq!(
        clause.requires(None),
        &Requires::Capability(Added::plain(FOLLOWUP))
    );
}

#[test]
fn each_malformed_form_is_refused_with_its_own_code() {
    let with = |key: &str, value: Value| {
        let mut clause = submit_clause();
        clause[key] = value;
        clause
    };
    let without = |key: &str| {
        let mut clause = submit_clause();
        clause.as_object_mut().unwrap().remove(key);
        clause
    };
    let cases = [
        (json!("command_type"), "service_capability_clause_invalid"),
        (
            with("route", json!("x")),
            "service_capability_clause_invalid",
        ),
        (
            with("cases", json!({})),
            "service_capability_clause_invalid",
        ),
        (
            with(
                "cases",
                json!([{"value": "a", "adds": "nothing", "extra": 1}]),
            ),
            "service_capability_clause_invalid",
        ),
        (
            with("cases", json!([{"value": "a"}])),
            "service_capability_clause_invalid",
        ),
        (
            with("request_field", json!("a.b[0]")),
            "service_capability_clause_field_invalid",
        ),
        (
            without("request_field"),
            "service_capability_clause_field_invalid",
        ),
        (
            with("cases", json!([])),
            "service_capability_clause_cases_empty",
        ),
        (without("cases"), "service_capability_clause_cases_empty"),
        (
            with("cases", json!([{"value": 3, "adds": "nothing"}])),
            "service_capability_clause_value_invalid",
        ),
        (
            with("cases", json!([{"value": "", "adds": "nothing"}])),
            "service_capability_clause_value_invalid",
        ),
        (
            with(
                "cases",
                json!([{"value": "a", "adds": "nothing"}, {"value": "a", "adds": INTERRUPT, "must_be_named": false}]),
            ),
            "service_capability_clause_value_duplicate",
        ),
        (
            with(
                "cases",
                json!([{"value": "a", "adds": "interrupt", "must_be_named": false}]),
            ),
            "service_capability_clause_capability_invalid",
        ),
        (
            with("other_value", json!("ryeos.act")),
            "service_capability_clause_capability_invalid",
        ),
        (
            without("other_value"),
            "service_capability_clause_word_missing",
        ),
        (without("absent"), "service_capability_clause_word_missing"),
        (without("applies"), "service_capability_clause_word_missing"),
        (
            with("applies", json!("sometimes")),
            "service_capability_clause_applies_invalid",
        ),
    ];
    for (clause, code) in cases {
        assert_eq!(refused(clause.clone()), code, "{clause}");
    }
}

/// The two reserved words sit where a capability does, so neither may ever
/// parse as one; and `refused` is not a case's answer.
#[test]
fn the_reserved_words_are_never_capabilities() {
    for word in ["nothing", "refused"] {
        assert!(ryeos_runtime::authorizer::Capability::parse(word).is_err());
    }
    let mut clause = submit_clause();
    clause["cases"] = json!([{"value": "a", "adds": "refused", "must_be_named": false}]);
    assert_eq!(
        refused(clause),
        "service_capability_clause_capability_invalid"
    );
}

fn record(when_absent: Option<WhenAbsent>) -> ServiceOwner {
    ServiceOwner::Record {
        record_kind: "thread".to_owned(),
        request_fields: vec!["target.thread_id".to_owned()],
        when_absent,
        when_record_absent: WhenRecordAbsent::Hidden,
        non_owner_refusal: NonOwnerRefusal::NotFound,
    }
}

#[test]
fn record_named_is_declared_only_beside_a_record_created_when_absent() {
    let mut clause = parsed(submit_clause());
    clause.applies = Applies::RecordNamed;
    check_applies(&clause, &record(Some(WhenAbsent::Creates))).unwrap();
    for owner in [
        record(None),
        record(Some(WhenAbsent::Refused)),
        record(Some(WhenAbsent::Collection)),
        ServiceOwner::None,
        ServiceOwner::Collection {
            record_kind: "thread".to_owned(),
        },
    ] {
        assert_eq!(
            check_applies(&clause, &owner).unwrap_err().code(),
            "service_capability_clause_applies_invalid",
            "{owner:?}"
        );
    }
    clause.applies = Applies::Always;
    check_applies(&clause, &ServiceOwner::None).unwrap();
}

#[test]
fn a_declared_word_names_its_resolver_and_record_field() {
    let mut item = HashMap::new();
    item.insert(
        "capability_by_value".to_owned(),
        json!([{
            "request_field": "route_id",
            "declared_by": {"resolver": "session_route", "record_field": "chain_root_id"},
            "applies": "always",
            "cases": [{"value": "followup", "adds": "ryeos.act.thread.followup", "must_be_named": false}],
            "other_value": "refused",
            "absent": "refused",
        }]),
    );
    let clause = extract_capability_by_value(&item).unwrap().remove(0);
    assert_eq!(
        clause.declared_by,
        Some(DeclaredBy {
            resolver: "session_route".to_owned(),
            record_field: "chain_root_id".to_owned(),
        })
    );
    let registered = crate::value_resolvers::ValueResolvers::new(&[(
        "session_route",
        (|_, _, _| Ok(Default::default())) as crate::value_resolvers::ResolveValue,
    )]);
    check_declared_by(&clause, &registered).unwrap();
    let refused =
        check_declared_by(&clause, &crate::value_resolvers::ValueResolvers::new(&[])).unwrap_err();
    assert_eq!(refused.code(), "service_capability_clause_source_unknown");
    assert!(refused.to_string().contains("session_route"), "{refused}");
    for declared_by in [
        json!("session_route"),
        json!({"resolver": "session_route"}),
        json!({"resolver": "Session Route", "record_field": "chain_root_id"}),
        json!({"resolver": "session_route", "record_field": "chain_root_id", "extra": 1}),
        json!({"resolver": "session_route", "record_field": "chain..root"}),
    ] {
        let mut bad = item.clone();
        bad.get_mut("capability_by_value").unwrap()[0]["declared_by"] = declared_by.clone();
        assert!(extract_capability_by_value(&bad).is_err(), "{declared_by}");
    }
}

fn stop_clause() -> Value {
    json!({
        "request_field": "stop",
        "applies": "always",
        "cases": [
            {"value": "now", "adds": "ryeos.execute.service.x/stop",
             "must_be_named": true, "refusal_code": "x_stop_required"},
        ],
        "other_value": "nothing",
        "absent": "nothing",
    })
}

#[test]
fn a_case_names_the_capability_it_declares_must_be_named_and_its_refusal_code() {
    let clause = parsed(stop_clause());
    assert_eq!(
        clause.named(),
        vec![Added {
            capability: "ryeos.execute.service.x/stop".to_owned(),
            must_be_named: true,
            refusal_code: Some("x_stop_required".to_owned()),
        }]
    );
    assert!(parsed(submit_clause()).named().is_empty());
}

#[test]
fn a_case_that_adds_a_capability_must_state_must_be_named() {
    let mut clause = stop_clause();
    clause["cases"][0]
        .as_object_mut()
        .unwrap()
        .remove("must_be_named");
    assert_eq!(refused(clause), "service_capability_clause_invalid");
}

#[test]
fn a_case_that_adds_nothing_carries_no_must_be_named() {
    let mut clause = stop_clause();
    clause["cases"] = json!([{"value": "now", "adds": "nothing", "must_be_named": true}]);
    assert_eq!(refused(clause), "service_capability_clause_invalid");
}

const REBIND: &str = "ryeos.execute.service.threads/input.rebind";

fn rebind_clause() -> Value {
    json!({
        "request_field": "target.rebind",
        "applies": "always",
        "present": {"adds": REBIND, "must_be_named": false},
        "absent": "nothing",
    })
}

fn intent_clause() -> Value {
    json!({
        "request_field": "intent",
        "applies": "always",
        "cases": [{"value": "interrupt", "adds": INTERRUPT, "must_be_named": false}],
        "other_value": "refused",
        "absent": FOLLOWUP,
    })
}

#[test]
fn a_present_clause_adds_its_capability_for_any_value_the_field_holds() {
    let clause = parsed(rebind_clause());
    // A field that exists counts, whatever it holds: `null`, an empty map, an
    // empty list and a map naming a binding all add the capability.
    for value in [Value::Null, json!({}), json!([]), json!({"model": "x"})] {
        assert_eq!(
            clause.requires(Some(&value)),
            &Requires::Capability(Added::plain(REBIND)),
            "{value}"
        );
    }
    assert_eq!(clause.requires(None), &Requires::Nothing);
    assert_eq!(clause.named(), Vec::<Added>::new());
}

#[test]
fn each_malformed_present_form_is_refused_with_its_own_code() {
    let with = |key: &str, value: Value| {
        let mut clause = rebind_clause();
        clause[key] = value;
        clause
    };
    let without = |key: &str| {
        let mut clause = rebind_clause();
        clause.as_object_mut().unwrap().remove(key);
        clause
    };
    let cases = [
        (
            with("cases", json!([{"value": "a", "adds": "nothing"}])),
            "service_capability_clause_present_with_cases",
        ),
        (
            with("other_value", json!("refused")),
            "service_capability_clause_present_with_cases",
        ),
        (
            with(
                "declared_by",
                json!({"resolver": "session_route", "record_field": "chain_root_id"}),
            ),
            "service_capability_clause_present_with_cases",
        ),
        (
            with("present", json!(REBIND)),
            "service_capability_clause_invalid",
        ),
        (
            with(
                "present",
                json!({"value": true, "adds": REBIND, "must_be_named": false}),
            ),
            "service_capability_clause_invalid",
        ),
        (
            with("present", json!({"adds": "nothing"})),
            "service_capability_clause_invalid",
        ),
        (
            with("present", json!({"adds": REBIND})),
            "service_capability_clause_invalid",
        ),
        (
            with("present", json!({"adds": "rebind", "must_be_named": false})),
            "service_capability_clause_capability_invalid",
        ),
        (without("absent"), "service_capability_clause_word_missing"),
    ];
    for (clause, code) in cases {
        assert_eq!(refused(clause.clone()), code, "{clause}");
    }
}

#[test]
fn the_clauses_are_a_non_empty_list_with_one_clause_per_field() {
    let clauses =
        extract_capability_by_value(&items(json!([intent_clause(), rebind_clause()]))).unwrap();
    assert_eq!(
        clauses
            .iter()
            .map(|clause| clause.request_field.as_str())
            .collect::<Vec<_>>(),
        ["intent", "target.rebind"]
    );
    let code = |list: Value| {
        extract_capability_by_value(&items(list))
            .unwrap_err()
            .code()
    };
    // The single-mapping form read before the list is refused, typed, with
    // the step that fixes it.
    assert_eq!(
        code(submit_clause()),
        "service_capability_clause_list_required"
    );
    let old = extract_capability_by_value(&items(submit_clause())).unwrap_err();
    assert!(old.to_string().contains("re-sign"), "{old}");
    assert_eq!(code(json!("intent")), "service_capability_clause_invalid");
    assert_eq!(code(json!([])), "service_capability_clause_list_empty");
    // Two clauses on the same field are refused, naming the field.
    let twice =
        extract_capability_by_value(&items(json!([intent_clause(), intent_clause()]))).unwrap_err();
    assert_eq!(twice.code(), "service_capability_clause_field_duplicate");
    assert!(twice.to_string().contains("intent"), "{twice}");
    let mut present_on_intent = rebind_clause();
    present_on_intent["request_field"] = json!("intent");
    assert_eq!(
        code(json!([intent_clause(), present_on_intent])),
        "service_capability_clause_field_duplicate"
    );
    // At most one clause reads its word from a record.
    let declared = |field: &str| {
        json!({
            "request_field": field,
            "declared_by": {"resolver": "session_route", "record_field": "chain_root_id"},
            "applies": "always",
            "cases": [{"value": "followup", "adds": FOLLOWUP, "must_be_named": false}],
            "other_value": "refused",
            "absent": "refused",
        })
    };
    assert_eq!(
        code(json!([declared("a"), declared("b")])),
        "service_capability_clause_invalid"
    );
}
