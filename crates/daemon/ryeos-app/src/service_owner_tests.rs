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
            request_field: "thread_id".to_owned(),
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
