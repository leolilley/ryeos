use super::*;
use serde_json::json;

fn item(value: Option<Value>) -> HashMap<String, Value> {
    let mut metadata = HashMap::new();
    if let Some(value) = value {
        metadata.insert("requires_fresh_act".to_owned(), value);
    }
    metadata
}

#[test]
fn a_service_item_without_the_field_is_refused() {
    for absent in [item(None), item(Some(Value::Null))] {
        let refusal = extract_requires_fresh_act(&absent).unwrap_err();
        assert_eq!(refusal, RequiresFreshActRefusal::Missing);
        assert_eq!(refusal.code(), "service_requires_fresh_act_missing");
    }
}

#[test]
fn the_field_reads_a_boolean_and_refuses_anything_else() {
    assert_eq!(
        extract_requires_fresh_act(&item(Some(json!(true)))),
        Ok(true)
    );
    assert_eq!(
        extract_requires_fresh_act(&item(Some(json!(false)))),
        Ok(false)
    );
    for other in [json!("yes"), json!(1), json!({})] {
        let refusal = extract_requires_fresh_act(&item(Some(other))).unwrap_err();
        assert_eq!(refusal.code(), "service_requires_fresh_act_invalid");
    }
}
