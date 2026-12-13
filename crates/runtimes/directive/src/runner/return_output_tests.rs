//! A `directive_return` whose arguments do not fit the declared outputs is
//! refused with the typed `tool_arguments_invalid` result: never accepted as
//! given and never repaired into the declared type.

use super::*;

fn spec(name: &str, kind: Option<&str>) -> OutputSpec {
    OutputSpec {
        name: name.to_string(),
        description: None,
        r#type: kind.map(str::to_string),
    }
}

fn refusal(outputs: &[OutputSpec], arguments: Value) -> Option<Value> {
    directive_output_validation_error(Some(outputs), &arguments)
        .map(|body| serde_json::from_str(&body).expect("a refusal is JSON"))
}

#[test]
fn a_stringified_object_for_an_object_output_is_refused_not_repaired() {
    let outputs = [spec("report", Some("object"))];
    let body = refusal(&outputs, json!({"report": "{\"a\": 1}"})).expect("refused");
    assert_eq!(body["error"]["code"], TOOL_ARGUMENTS_INVALID);
    assert_eq!(
        body["error"]["fields"][0],
        json!({"path": "/report", "keyword": "type", "expected": "object", "found": "string"})
    );
    assert!(refusal(&outputs, json!({"report": {"a": 1}})).is_none());
}

#[test]
fn a_number_in_a_string_is_not_coerced_into_an_integer_output() {
    let outputs = [spec("count", Some("integer"))];
    let body = refusal(&outputs, json!({"count": "5"})).expect("refused");
    assert_eq!(body["error"]["code"], TOOL_ARGUMENTS_INVALID);
    assert!(refusal(&outputs, json!({"count": 5})).is_none());
}

#[test]
fn a_missing_or_null_output_is_refused_with_the_same_code() {
    let outputs = [spec("answer", None), spec("score", Some("number"))];
    let missing = refusal(&outputs, json!({"answer": "yes"})).expect("refused");
    assert_eq!(missing["error"]["code"], TOOL_ARGUMENTS_INVALID);
    assert_eq!(missing["error"]["fields"][0]["keyword"], "required");
    let null = refusal(&outputs, json!({"answer": "yes", "score": null})).expect("refused");
    assert_eq!(null["error"]["code"], TOOL_ARGUMENTS_INVALID);
    assert!(refusal(&outputs, json!({"answer": "yes", "score": 0.5})).is_none());
}

#[test]
fn an_undeclared_type_name_never_lets_a_return_through() {
    let outputs = [spec("answer", None), spec("x", Some("list"))];
    for arguments in [json!({}), json!({"answer": "yes", "x": []})] {
        let body = refusal(&outputs, arguments).expect("not accepted");
        assert_eq!(body["error"]["code"], DIRECTIVE_OUTPUTS_UNCHECKABLE);
        assert_eq!(body["error"]["retryable"], false);
    }
}

#[test]
fn a_directive_declaring_no_outputs_has_nothing_to_refuse() {
    assert!(directive_output_validation_error(None, &json!({"x": 1})).is_none());
}
