use super::*;
use serde_json::json;

fn contract() -> Value {
    json!({
        "routes": [
            {"id": "session.start"},
            {"id": "turn.start"},
            {"id": "turn.interrupt"},
            {"id": "credential.login.start"},
        ],
        "route_sets": {
            "session": ["session.start", "turn.interrupt", "turn.start"],
            "enrollment": ["credential.login.start"],
        },
    })
}

fn acts(value: Value) -> RouteActs {
    parse_route_acts(&value).unwrap()
}

#[test]
fn a_map_covering_exactly_the_set_passes() {
    let acts = acts(json!({
        "session.start": "none",
        "turn.start": "followup",
        "turn.interrupt": "interrupt",
    }));
    check_route_acts_against_profile(&contract(), "session", &acts).unwrap();
}

#[test]
fn a_route_of_the_set_without_a_word_is_refused_naming_it() {
    let acts = acts(json!({"session.start": "none", "turn.start": "followup"}));
    let error = check_route_acts_against_profile(&contract(), "session", &acts).unwrap_err();
    let text = format!("{error:#}");
    assert!(text.starts_with(SESSION_ROUTE_ACT_MISSING), "{text}");
    assert!(text.contains("`turn.interrupt`"), "{text}");
}

#[test]
fn a_word_for_a_route_outside_the_set_is_refused_naming_it() {
    let acts = acts(json!({
        "session.start": "none",
        "turn.start": "followup",
        "turn.interrupt": "interrupt",
        "credential.login.start": "none",
    }));
    let error = check_route_acts_against_profile(&contract(), "session", &acts).unwrap_err();
    let text = format!("{error:#}");
    assert!(text.starts_with(SESSION_ROUTE_ACT_UNKNOWN), "{text}");
    assert!(text.contains("`credential.login.start`"), "{text}");
}

#[test]
fn the_shape_is_closed_and_bounded() {
    for value in [
        json!(null),
        json!([]),
        json!({}),
        json!({"turn.start": 1}),
        json!({"turn.start": "Follow Up"}),
        json!({"Turn Start": "followup"}),
        json!({"turn.start": ""}),
    ] {
        assert!(parse_route_acts(&value).is_err(), "{value}");
    }
    let too_many: serde_json::Map<String, Value> = (0..=MAX_ROUTE_ACT_ROUTES)
        .map(|index| (format!("route.{index}"), json!("none")))
        .collect();
    assert!(parse_route_acts(&Value::Object(too_many)).is_err());
}

#[test]
fn a_route_is_selected_only_through_its_set() {
    let contract = contract();
    assert_eq!(
        select_route(&contract, "session", "turn.start").unwrap(),
        Some(&json!({"id": "turn.start"}))
    );
    assert_eq!(
        select_route(&contract, "session", "credential.login.start").unwrap(),
        None
    );
    assert!(select_route(&contract, "unknown", "turn.start").is_err());
    let mut undefined = contract.clone();
    undefined["routes"] = json!([]);
    assert!(select_route(&undefined, "session", "turn.start").is_err());
}
