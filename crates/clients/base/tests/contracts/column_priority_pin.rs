// A column's signed priority is an integer in 0..=15 and nothing else. The
// client reads it from the view's projections; a value that is not an integer
// in range is not read, so the column falls back to its role's drop order.
// The view kind schema states the same bound, and this file pins both ends so
// neither moves alone.

use ryeos_client_base::ui::content::{COLUMN_PRIORITY_MAX, ViewBinding, table_columns};

fn priorities(values: &[serde_json::Value]) -> Vec<Option<u8>> {
    let columns: Vec<_> = values
        .iter()
        .enumerate()
        .map(|(index, priority)| serde_json::json!({"field": format!("f{index}"), "priority": priority}))
        .collect();
    let binding: ViewBinding = serde_json::from_value(serde_json::json!({
        "widget": "table",
        "projections": {"columns": columns}
    }))
    .unwrap();
    table_columns(&binding)
        .iter()
        .map(|column| column.priority)
        .collect()
}

#[test]
fn a_json_float_priority_is_not_read_even_when_it_has_an_integer_value() {
    // `2.0` is a float in JSON, whatever its value; a priority is an integer.
    let raw: serde_json::Value = serde_json::from_str("2.0").unwrap();
    assert!(raw.is_f64() && raw.as_u64().is_none());
    assert_eq!(priorities(&[raw]), [None]);
}

#[test]
fn only_an_integer_from_zero_to_the_maximum_is_read() {
    use serde_json::json;
    assert_eq!(COLUMN_PRIORITY_MAX, 15);
    assert_eq!(
        priorities(&[
            json!(0),
            json!(15),
            json!(16),
            json!(-1),
            json!("3"),
            json!(2.5),
            json!(null),
            json!(true),
        ]),
        [Some(0), Some(15), None, None, None, None, None, None]
    );
}

#[test]
fn the_view_kind_schema_declares_the_same_bound() {
    let schema: serde_yaml::Value = serde_yaml::from_str(include_str!(
        "../../../../../bundles/ryeos-ui/.ryeos/node/engine/kinds/view/view.kind-schema.yaml"
    ))
    .unwrap();
    let text = serde_yaml::to_string(&schema).unwrap();
    assert!(
        text.contains("integer_range")
            && text.contains("minimum: 0")
            && text.contains("maximum: 15"),
        "the view kind schema no longer bounds a column priority to 0..=15"
    );
}
