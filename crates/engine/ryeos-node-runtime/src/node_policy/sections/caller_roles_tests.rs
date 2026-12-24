use super::*;
use serde_json::json;

fn shipped() -> Value {
    json!({
        "schema": 1,
        "no_key": "no-key",
        "unknown_key": {"token": "full", "listed": null, "open": null},
    })
}

#[test]
fn a_stated_section_reads_with_each_role_it_names() {
    let policy = read(&shipped()).unwrap();
    assert_eq!(policy.no_key, "no-key");
    assert_eq!(
        policy.named_roles(),
        vec![("no_key", "no-key"), ("unknown_key.token", "full")]
    );
}

#[test]
fn every_field_left_out_is_refused_naming_it() {
    for (pointer, field) in [
        ("/no_key", "/no_key"),
        ("/unknown_key", "/unknown_key"),
        ("/unknown_key/token", "/unknown_key/token"),
        ("/unknown_key/listed", "/unknown_key/listed"),
        ("/unknown_key/open", "/unknown_key/open"),
    ] {
        let mut body = shipped();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        let parent = if parent.is_empty() {
            &mut body
        } else {
            body.pointer_mut(parent).unwrap()
        };
        parent.as_object_mut().unwrap().remove(key);
        let refusal = format!("{:#}", read(&body).unwrap_err());
        assert!(
            refusal.contains(FIELD_MISSING) && refusal.contains(field),
            "{pointer}: {refusal}"
        );
    }
}

#[test]
fn a_role_name_that_is_not_one_is_refused() {
    let mut body = shipped();
    body["no_key"] = json!("No Key");
    let refusal = format!("{:#}", read(&body).unwrap_err());
    assert!(refusal.contains(ROLE_NAME_INVALID), "{refusal}");
}

#[test]
fn an_unknown_field_and_another_schema_are_refused() {
    let mut body = shipped();
    body["extra"] = json!(true);
    assert!(read(&body).is_err());
    let mut body = shipped();
    body["schema"] = json!(2);
    assert!(read(&body).is_err());
}

#[test]
fn naming_a_role_widens_and_turning_a_path_off_does_not() {
    let base = shipped();
    assert!(!widens(&base, &base));
    let mut off = shipped();
    off["unknown_key"]["token"] = Value::Null;
    assert!(!widens(&base, &off));
    assert!(widens(&off, &base));
    let mut other = shipped();
    other["no_key"] = json!("no-key-ui");
    assert!(widens(&base, &other));
    let mut open = shipped();
    open["unknown_key"]["open"] = json!("guest");
    assert!(widens(&base, &open));
    assert!(widens(&base, &json!({"schema": 1})));
}

#[test]
fn the_section_that_grants_nothing_reads() {
    let nothing = read(&grants_nothing()).unwrap();
    assert!(nothing.named_roles().len() == 1);
}
