use super::*;
use serde_json::json;

fn item(owner: Value, refusal: Option<&str>) -> HashMap<String, Value> {
    let mut map = HashMap::new();
    map.insert("owner".to_owned(), owner);
    if let Some(refusal) = refusal {
        map.insert("non_owner_refusal".to_owned(), json!(refusal));
    }
    map
}

#[test]
fn a_node_wide_service_says_none() {
    let owner = extract_service_owner(&item(json!({"none": true}), None)).unwrap();
    assert_eq!(owner, ServiceOwner::None);
}

#[test]
fn a_record_service_names_its_kind_field_and_refusal() {
    let owner = extract_service_owner(&item(
        json!({"record_kind": "thread", "request_field": "thread_id"}),
        Some("not_found"),
    ))
    .unwrap();
    assert_eq!(
        owner,
        ServiceOwner::Record {
            record_kind: "thread".to_owned(),
            request_fields: vec!["thread_id".to_owned()],
            when_absent: None,
            when_record_absent: WhenRecordAbsent::Hidden,
            non_owner_refusal: NonOwnerRefusal::NotFound,
        }
    );
    let forbidden = extract_service_owner(&item(
        json!({"record_kind": "schedule", "request_field": "schedule_id"}),
        Some("forbidden"),
    ))
    .unwrap();
    assert!(matches!(
        forbidden,
        ServiceOwner::Record {
            non_owner_refusal: NonOwnerRefusal::Forbidden,
            ..
        }
    ));
}

#[test]
fn a_collection_service_names_its_kind_and_takes_no_refusal() {
    let owner = extract_service_owner(&item(
        json!({"record_kind": "thread", "of": "caller"}),
        None,
    ))
    .unwrap();
    assert_eq!(
        owner,
        ServiceOwner::Collection {
            record_kind: "thread".to_owned()
        }
    );
    let refused = extract_service_owner(&item(
        json!({"record_kind": "thread", "of": "caller"}),
        Some("not_found"),
    ))
    .unwrap_err();
    assert_eq!(refused.code(), "service_refusal_not_allowed");
}

#[test]
fn an_item_with_no_owner_is_refused_with_its_code() {
    let refused = extract_service_owner(&HashMap::new()).unwrap_err();
    assert_eq!(refused.code(), "service_owner_missing");
}

#[test]
fn a_record_without_a_refusal_and_none_with_one_are_refused() {
    let missing = extract_service_owner(&item(
        json!({"record_kind": "thread", "request_field": "thread_id"}),
        None,
    ))
    .unwrap_err();
    assert_eq!(missing.code(), "service_refusal_missing");
    let extra = extract_service_owner(&item(json!({"none": true}), Some("forbidden"))).unwrap_err();
    assert_eq!(extra.code(), "service_refusal_not_allowed");
    let unknown = extract_service_owner(&item(
        json!({"record_kind": "thread", "request_field": "thread_id"}),
        Some("maybe"),
    ))
    .unwrap_err();
    assert_eq!(unknown.code(), "service_refusal_unknown");
}

#[test]
fn two_forms_none_and_unknown_keys_are_refused() {
    for owner in [
        json!({}),
        json!({"none": true, "record_kind": "thread", "request_field": "id"}),
        json!({"record_kind": "thread"}),
        json!({"record_kind": "thread", "request_field": "id", "of": "caller"}),
        json!({"none": false}),
        json!({"none": true, "extra": 1}),
        json!("none"),
    ] {
        let refused = extract_service_owner(&item(owner.clone(), Some("forbidden")))
            .or_else(|_| extract_service_owner(&item(owner.clone(), None)));
        assert!(refused.is_err(), "{owner}");
    }
}

#[test]
fn optional_fields_are_a_list_and_declare_what_none_present_asks_for() {
    let mut map = item(
        json!({"record_kind": "thread", "request_field": ["thread_id", "chain_root_id"], "when_absent": "collection"}),
        Some("not_found"),
    );
    let owner = extract_service_owner(&map).unwrap();
    assert_eq!(
        owner,
        ServiceOwner::Record {
            record_kind: "thread".to_owned(),
            request_fields: vec!["thread_id".to_owned(), "chain_root_id".to_owned()],
            when_absent: Some(WhenAbsent::Collection),
            when_record_absent: WhenRecordAbsent::Hidden,
            non_owner_refusal: NonOwnerRefusal::NotFound,
        }
    );
    map.insert(
        "owner".to_owned(),
        json!({"record_kind": "thread", "request_field": ["thread_id"], "when_absent": "node_wide"}),
    );
    assert!(matches!(
        extract_service_owner(&map).unwrap(),
        ServiceOwner::Record {
            when_absent: Some(WhenAbsent::NodeWide),
            ..
        }
    ));
}

#[test]
fn a_list_needs_when_absent_and_one_field_refuses_it() {
    let missing = extract_service_owner(&item(
        json!({"record_kind": "thread", "request_field": ["thread_id"]}),
        Some("not_found"),
    ))
    .unwrap_err();
    assert_eq!(missing.code(), "service_when_absent_missing");
    let extra = extract_service_owner(&item(
        json!({"record_kind": "thread", "request_field": "thread_id", "when_absent": "collection"}),
        Some("not_found"),
    ))
    .unwrap_err();
    assert_eq!(extra.code(), "service_when_absent_not_allowed");
    let unknown = extract_service_owner(&item(
        json!({"record_kind": "thread", "request_field": ["a"], "when_absent": "all"}),
        Some("not_found"),
    ))
    .unwrap_err();
    assert_eq!(unknown.code(), "service_when_absent_unknown");
    for fields in [json!([]), json!(["a", "a"]), json!([""]), json!([1])] {
        let refused = extract_service_owner(&item(
            json!({"record_kind": "thread", "request_field": fields, "when_absent": "collection"}),
            Some("not_found"),
        ));
        assert!(refused.is_err(), "{fields}");
    }
    let none_with = extract_service_owner(&item(
        json!({"none": true, "when_absent": "collection"}),
        None,
    ))
    .unwrap_err();
    assert_eq!(none_with.code(), "service_when_absent_not_allowed");
}

#[test]
fn a_request_that_must_name_a_record_declares_refused() {
    let owner = extract_service_owner(&item(
        json!({"record_kind": "thread", "request_field": ["thread_id", "chain_root_id"], "when_absent": "refused"}),
        Some("not_found"),
    ))
    .unwrap();
    assert!(matches!(
        owner,
        ServiceOwner::Record {
            when_absent: Some(WhenAbsent::Refused),
            ..
        }
    ));
}

#[test]
fn a_field_is_a_name_or_a_dotted_path_of_named_fields() {
    let owner = extract_service_owner(&item(
        json!({"record_kind": "thread", "request_field": ["target.thread_id"], "when_absent": "creates"}),
        Some("not_found"),
    ))
    .unwrap();
    assert!(matches!(
        owner,
        ServiceOwner::Record {
            ref request_fields,
            when_absent: Some(WhenAbsent::Creates),
            ..
        } if request_fields == &["target.thread_id".to_owned()]
    ));
    for path in ["a..b", ".a", "a.", "a[0]", "a.*", "A.b", "a b", "1a"] {
        let refused = extract_service_owner(&item(
            json!({"record_kind": "thread", "request_field": path}),
            Some("not_found"),
        ));
        assert!(refused.is_err(), "{path}");
    }
}

#[test]
fn a_record_absent_create_is_declared_only_beside_one_field() {
    let owner = extract_service_owner(&item(
        json!({"record_kind": "schedule", "request_field": "schedule_id", "when_record_absent": "creates"}),
        Some("not_found"),
    ))
    .unwrap();
    assert!(matches!(
        owner,
        ServiceOwner::Record {
            when_record_absent: WhenRecordAbsent::Creates,
            ..
        }
    ));
    for (declared, refusal) in [
        (
            json!({"record_kind": "schedule", "request_field": ["schedule_id"], "when_absent": "creates", "when_record_absent": "creates"}),
            Some("not_found"),
        ),
        (
            json!({"record_kind": "schedule", "of": "caller", "when_record_absent": "creates"}),
            None,
        ),
        (json!({"none": true, "when_record_absent": "creates"}), None),
    ] {
        assert_eq!(
            extract_service_owner(&item(declared.clone(), refusal)).unwrap_err(),
            ServiceOwnerRefusal::WhenRecordAbsentNotAllowed,
            "{declared}"
        );
    }
    let unknown = extract_service_owner(&item(
        json!({"record_kind": "schedule", "request_field": "schedule_id", "when_record_absent": "node_wide"}),
        Some("not_found"),
    ))
    .unwrap_err();
    assert_eq!(unknown.code(), "service_when_record_absent_unknown");
}

#[test]
fn a_records_service_names_each_record_kind_and_field() {
    let owner = extract_service_owner(&item(
        json!({"records": [
            {"record_kind": "project", "request_field": "project_identity"},
            {"record_kind": "upload_stage", "request_field": "staging_id"},
        ]}),
        Some("not_found"),
    ))
    .unwrap();
    assert_eq!(
        owner,
        ServiceOwner::Records {
            records: vec![
                ("project".to_owned(), "project_identity".to_owned()),
                ("upload_stage".to_owned(), "staging_id".to_owned()),
            ],
            non_owner_refusal: NonOwnerRefusal::NotFound,
        }
    );
}

#[test]
fn a_records_field_may_name_each_element_of_one_list() {
    let field = |path: &str| {
        extract_service_owner(&item(
            json!({"records": [{"record_kind": "product_witness", "request_field": path}]}),
            Some("not_found"),
        ))
    };
    assert!(field("selections.*.witness_hash").is_ok());
    for refused in ["*.witness_hash", "selections.*", "a.*.b.*.c", "a.**.b"] {
        assert_eq!(
            field(refused).unwrap_err().code(),
            "service_owner_records_invalid",
            "{refused}"
        );
    }
}

#[test]
fn a_records_declaration_that_is_not_the_whole_form_is_refused_typed() {
    let entry = json!({"record_kind": "project", "request_field": "project_identity"});
    let code = |owner: Value, refusal: Option<&str>| {
        extract_service_owner(&item(owner, refusal))
            .unwrap_err()
            .code()
    };
    assert_eq!(
        code(json!({"records": []}), Some("not_found")),
        "service_owner_records_invalid"
    );
    assert_eq!(
        code(json!({"records": ["project"]}), Some("not_found")),
        "service_owner_records_invalid"
    );
    assert_eq!(
        code(
            json!({"records": [{"record_kind": "project"}]}),
            Some("not_found")
        ),
        "service_owner_records_invalid"
    );
    assert_eq!(
        code(
            json!({"records": [entry.clone(), entry.clone()]}),
            Some("not_found")
        ),
        "service_owner_records_invalid"
    );
    assert_eq!(
        code(
            json!({"records": [entry.clone()], "record_kind": "project"}),
            Some("not_found")
        ),
        "service_owner_records_mixed"
    );
    assert_eq!(
        code(
            json!({"records": [entry.clone()], "when_absent": "creates"}),
            Some("not_found")
        ),
        "service_owner_records_mixed"
    );
    assert_eq!(
        code(json!({"records": [entry]}), None),
        "service_refusal_missing"
    );
}
