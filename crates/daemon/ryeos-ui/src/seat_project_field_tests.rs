use super::*;
use serde_json::json;

fn code(error: HandlerError) -> String {
    match error {
        HandlerError::Structured { code, .. } => code,
        HandlerError::Forbidden(message) => message,
        other => panic!("unexpected refusal {other:?}"),
    }
}

#[test]
fn a_seat_call_is_filled_with_its_bound_project() {
    let mut params = json!({ "root": "project" });
    fill_seat_project(&mut params, Some(Path::new("/srv/projects/a"))).unwrap();
    assert_eq!(params[PROJECT_FIELD], "/srv/projects/a");
}

#[test]
fn a_seat_call_naming_its_own_project_stands() {
    let mut params = json!({ PROJECT_FIELD: "/srv/projects/a" });
    fill_seat_project(&mut params, Some(Path::new("/srv/projects/a"))).unwrap();
    assert_eq!(params[PROJECT_FIELD], "/srv/projects/a");
}

#[test]
fn a_seat_call_naming_another_project_is_refused_typed() {
    let mut params = json!({ PROJECT_FIELD: "/srv/projects/b" });
    let refused = fill_seat_project(&mut params, Some(Path::new("/srv/projects/a"))).unwrap_err();
    assert_eq!(code(refused), "seat_project_mismatch");
    assert_eq!(
        params[PROJECT_FIELD], "/srv/projects/b",
        "nothing is rewritten"
    );
}

#[test]
fn a_seat_with_no_project_names_none() {
    let mut params = json!({});
    fill_seat_project(&mut params, None).unwrap();
    assert!(params.get(PROJECT_FIELD).is_none());
    let mut params = json!({ PROJECT_FIELD: "/srv/projects/b" });
    let refused = fill_seat_project(&mut params, None).unwrap_err();
    assert!(code(refused).starts_with("no_project_bound"));
}

#[test]
fn a_project_field_must_be_a_path() {
    let mut params = json!({ PROJECT_FIELD: 7 });
    assert!(matches!(
        fill_seat_project(&mut params, Some(Path::new("/srv/projects/a"))),
        Err(HandlerError::BadRequest(_))
    ));
}

#[test]
fn only_an_item_owned_by_its_named_project_is_filled() {
    let declared = |owner: Value| {
        let mut extra = std::collections::HashMap::new();
        extra.insert("owner".to_owned(), owner);
        extra.insert("non_owner_refusal".to_owned(), json!("not_found"));
        extra
    };
    assert!(reads_named_project(&declared(json!({
        "record_kind": "project",
        "request_field": [PROJECT_FIELD],
        "when_absent": "node_wide",
    }))));
    assert!(!reads_named_project(&declared(json!({
        "record_kind": "thread",
        "request_field": "thread_id",
    }))));
    let mut node_wide = std::collections::HashMap::new();
    node_wide.insert("owner".to_owned(), json!({ "none": true }));
    assert!(!reads_named_project(&node_wide));
}
