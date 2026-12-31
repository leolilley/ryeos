//! The four shipped tools that used to declare `input_schema` declare
//! `config_schema` now, and the engine checks a call against it: a call that
//! breaks the schema is refused and one that fits is accepted.

use serde_json::{Value, json};

use super::config_schema::{ParamCheck, check_caller_params};

const TOOLS: [&str; 4] = [
    "bundles/bundle-release/.ryeos/tools/ryeos/bundle-release/core-seed-build.yaml",
    "bundles/bundle-release/.ryeos/tools/ryeos/bundle-release/native-build.yaml",
    "bundles/bundle-release/.ryeos/tools/ryeos/bundle-release/portable-build.yaml",
    "bundles/knowledge/.ryeos/tools/ryeos/knowledge/compose.yaml",
];

fn declared(tool: &str) -> Value {
    let text = std::fs::read_to_string(crate::test_support::workspace_root().join(tool))
        .unwrap_or_else(|error| panic!("read {tool}: {error}"));
    let block: Value =
        serde_yaml::from_str(&text).unwrap_or_else(|error| panic!("{tool}: {error}"));
    assert!(
        block.get("input_schema").is_none() && block.get("parameters").is_none(),
        "{tool} declares a retired schema key"
    );
    block
        .get("config_schema")
        .cloned()
        .unwrap_or_else(|| panic!("{tool} declares no config_schema"))
}

/// A call that fits: each required property with an instance of its type.
fn fitting_call(schema: &Value) -> Value {
    let properties = schema["properties"].as_object().expect("properties");
    let call = schema["required"]
        .as_array()
        .expect("required")
        .iter()
        .map(|name| {
            let name = name.as_str().expect("name");
            let instance = match properties[name]["type"].as_str().expect("type") {
                "object" => json!({}),
                "string" => json!("x"),
                "integer" => json!(1),
                other => panic!("no instance for {other}"),
            };
            (name.to_owned(), instance)
        })
        .collect();
    Value::Object(call)
}

#[test]
fn each_of_the_four_tools_checks_a_call_against_its_config_schema() {
    for tool in TOOLS {
        let schema = declared(tool);
        assert!(
            matches!(
                check_caller_params(&schema, &fitting_call(&schema)),
                Ok(ParamCheck::Fits(_))
            ),
            "{tool} refuses a call that fits its schema"
        );
        assert!(
            matches!(
                check_caller_params(&schema, &json!({})),
                Ok(ParamCheck::Faults(ref faults)) if !faults.is_empty()
            ),
            "{tool} accepts a call missing its required input"
        );
    }
}
