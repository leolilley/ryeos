use serde_json::{Map, Value, json};

use crate::directive::{
    DIRECTIVE_RETURN_TOOL, ProviderMessage, ProviderMessageExt, TIME_LEFT_TOOL, ToolSchema,
};
use ryeos_directive_definition::OutputSpec;

pub(super) fn initial_messages(
    messages: Vec<ProviderMessage>,
    system_prompt: Option<&str>,
) -> Vec<ProviderMessage> {
    let mut initial_messages = Vec::new();
    if let Some(system_prompt) = system_prompt {
        initial_messages.push(ProviderMessage::system(system_prompt));
    }
    initial_messages.extend(messages);
    initial_messages
}

pub(super) fn visible_provider_tools(
    tools: &[ToolSchema],
    effective_caps: &[String],
    directive_outputs: Option<&[OutputSpec]>,
    dispatch_tools_available: bool,
    run_deadline: bool,
    plan: bool,
    delegates: Option<&ryeos_directive_definition::DelegateSpec>,
) -> Vec<ToolSchema> {
    let mut visible_tools_owned: Vec<_> = if dispatch_tools_available {
        crate::provider_adapter::tools::filter_tools_by_caps(tools, effective_caps)
            .into_iter()
            .cloned()
            .collect()
    } else {
        Vec::new()
    };

    // The lifecycle tool follows filtered dispatchable tools. It is intercepted
    // by the runner and never reaches capability lookup or tool dispatch.
    if let Some(outputs) = directive_outputs.filter(|outputs| !outputs.is_empty()) {
        visible_tools_owned.push(build_directive_return_tool(outputs));
    }
    // A run with a deadline can ask how much time is left. The tool is
    // answered in process and needs no capability.
    if run_deadline {
        visible_tools_owned.push(build_time_left_tool());
    }
    // A directive that declares a plan gets the in-process plan tool.
    if plan {
        visible_tools_owned.push(build_plan_tool());
    }
    // A directive whose signed header lists delegates gets the two in-process
    // delegation tools; the list is the only thing `delegate` may start.
    if let Some(spec) = delegates {
        visible_tools_owned.push(build_delegate_tool(spec));
        visible_tools_owned.push(build_delegate_status_tool());
    }
    // A run that holds the capability to ask gets the in-process `ask_user`
    // tool, offered like any tool the run's capabilities admit.
    if dispatch_tools_available
        && effective_caps.iter().any(|cap| {
            ryeos_runtime::cap_matches(cap, ryeos_runtime::callback::ASK_USER_CAPABILITY)
        })
    {
        visible_tools_owned.push(build_ask_user_tool());
    }
    visible_tools_owned
}

/// Synthesize the in-process `ask_user` provider tool.
fn build_ask_user_tool() -> ToolSchema {
    ToolSchema {
        name: crate::directive::ASK_USER_TOOL.to_string(),
        item_id: "tool:ryeos/core/ask_user".to_string(),
        description: Some(
            "Ask a person a question and wait for their answer. Offer a closed set of \
             options; the run stops until a person chooses one, which may take a long \
             time, and then carries on with the option they chose as this tool's result."
                .to_string(),
        ),
        input_schema: Some(crate::ask_user::input_schema()),
    }
}

/// Synthesize the in-process `delegate` provider tool.
fn build_delegate_tool(spec: &ryeos_directive_definition::DelegateSpec) -> ToolSchema {
    ToolSchema {
        name: crate::directive::DELEGATE_TOOL.to_string(),
        item_id: "lifecycle:delegate".to_string(),
        description: Some(
            "Start one of the listed directives as a delegate run. You get a handle at once \
             and carry on; when the delegate settles you are told before your next turn, \
             with its result quoted. Your run does not finish while a delegate it started is \
             still running."
                .to_string(),
        ),
        input_schema: Some(crate::delegate::delegate_input_schema(spec)),
    }
}

/// Synthesize the in-process `delegate_status` provider tool.
fn build_delegate_status_tool() -> ToolSchema {
    ToolSchema {
        name: crate::directive::DELEGATE_STATUS_TOOL.to_string(),
        item_id: "lifecycle:delegate_status".to_string(),
        description: Some(
            "Report a delegate's state by its handle: its status, whether it settled, and \
             its outcome code."
                .to_string(),
        ),
        input_schema: Some(crate::delegate::status_input_schema()),
    }
}

/// Synthesize the in-process `plan` provider tool.
fn build_plan_tool() -> ToolSchema {
    ToolSchema {
        name: crate::directive::PLAN_TOOL.to_string(),
        item_id: "lifecycle:plan".to_string(),
        description: Some(
            "Keep your plan as a checklist. Send the whole list every time; it replaces the \
             previous one. Each step is pending, in_progress or completed, and at most one \
             is in_progress. The runtime stores it and shows it to you again after a \
             context cut."
                .to_string(),
        ),
        input_schema: Some(crate::plan::input_schema()),
    }
}

/// Synthesize the in-process `time_left` provider tool.
fn build_time_left_tool() -> ToolSchema {
    ToolSchema {
        name: TIME_LEFT_TOOL.to_string(),
        item_id: "lifecycle:time_left".to_string(),
        description: Some(
            "Report how much time this run has left. `remaining_ms` counts down to the \
             hard stop, after which no new work can start; `phase` is `running`, \
             `wrap_up` or `hard_stop`."
                .to_string(),
        ),
        input_schema: Some(json!({"type": "object", "properties": {}})),
    }
}

/// Synthesize the lifecycle-only `directive_return` provider tool.
fn build_directive_return_tool(outputs: &[OutputSpec]) -> ToolSchema {
    ToolSchema {
        name: DIRECTIVE_RETURN_TOOL.to_string(),
        item_id: "lifecycle:directive_return".to_string(),
        description: Some(
            "Return final structured outputs and finish the directive. \
             Call this exactly once when you have a complete answer."
                .to_string(),
        ),
        input_schema: Some(directive_return_schema(outputs)),
    }
}

/// The schema `directive_return` advertises and its arguments are checked
/// against: one property per declared output, each required, typed as declared.
pub(super) fn directive_return_schema(outputs: &[OutputSpec]) -> Value {
    let mut props = Map::new();
    let mut required: Vec<Value> = Vec::with_capacity(outputs.len());
    for output in outputs {
        let mut property = Map::new();
        property.insert(
            "type".to_string(),
            json!(
                output
                    .r#type
                    .clone()
                    .unwrap_or_else(|| "string".to_string())
            ),
        );
        if let Some(description) = &output.description {
            property.insert("description".to_string(), json!(description));
        }
        props.insert(output.name.clone(), Value::Object(property));
        required.push(json!(output.name));
    }
    let mut schema = Map::new();
    schema.insert("type".to_string(), json!("object"));
    schema.insert("properties".to_string(), Value::Object(props));
    schema.insert("required".to_string(), Value::Array(required));
    Value::Object(schema)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user_message() -> ProviderMessage {
        ProviderMessage::user("hello")
    }

    #[test]
    fn system_prompt_is_prepended_without_reordering_messages() {
        let messages = initial_messages(vec![user_message()], Some("You are helpful"));
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].role(), "system");
        assert_eq!(messages[0].text().as_deref(), Some("You are helpful"));
        assert_eq!(messages[1].role(), "user");
    }

    #[test]
    fn directive_return_schema_preserves_output_order_and_defaults() {
        let tool = build_directive_return_tool(&[
            OutputSpec {
                name: "answer".to_string(),
                description: Some("Final answer".to_string()),
                r#type: None,
            },
            OutputSpec {
                name: "confidence".to_string(),
                description: None,
                r#type: Some("number".to_string()),
            },
        ]);

        assert_eq!(tool.name, DIRECTIVE_RETURN_TOOL);
        assert_eq!(tool.item_id, "lifecycle:directive_return");
        let schema = tool.input_schema.expect("directive return schema");
        assert_eq!(schema["required"], json!(["answer", "confidence"]));
        assert_eq!(schema["properties"]["answer"]["type"], "string");
        assert_eq!(
            schema["properties"]["answer"]["description"],
            "Final answer"
        );
        assert_eq!(schema["properties"]["confidence"]["type"], "number");
    }

    #[test]
    fn empty_outputs_do_not_advertise_directive_return() {
        assert!(visible_provider_tools(&[], &[], Some(&[]), true, false, false, None).is_empty());
    }

    #[test]
    fn exhausted_dispatch_budget_hides_tools_but_preserves_lifecycle_return() {
        let tool = ToolSchema {
            name: "search".to_string(),
            item_id: "tool:example/search".to_string(),
            description: None,
            input_schema: None,
        };
        let outputs = [OutputSpec {
            name: "answer".to_string(),
            description: None,
            r#type: None,
        }];
        let visible = visible_provider_tools(
            &[tool],
            &["ryeos.execute.tool.*".to_string()],
            Some(&outputs),
            false,
            false,
            false,
            None,
        );
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].name, DIRECTIVE_RETURN_TOOL);
    }

    #[test]
    fn a_directive_that_declares_a_plan_offers_the_plan_tool() {
        let visible = visible_provider_tools(&[], &[], None, false, false, true, None);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].name, crate::directive::PLAN_TOOL);
        assert!(visible_provider_tools(&[], &[], None, false, false, false, None).is_empty());
    }

    #[test]
    fn a_directive_that_declares_delegates_offers_both_delegation_tools() {
        let spec = ryeos_directive_definition::DelegateSpec {
            refs: vec!["directive:examples/child".to_string()],
            detach: false,
            wait_seconds: 60,
        };
        let visible = visible_provider_tools(&[], &[], None, false, false, false, Some(&spec));
        let names: Vec<_> = visible.iter().map(|tool| tool.name.as_str()).collect();
        assert_eq!(
            names,
            [
                crate::directive::DELEGATE_TOOL,
                crate::directive::DELEGATE_STATUS_TOOL
            ]
        );
        assert_eq!(
            visible[0].input_schema.as_ref().unwrap()["properties"]["ref"]["enum"],
            serde_json::json!(["directive:examples/child"])
        );
    }

    #[test]
    fn a_run_with_a_deadline_offers_time_left_even_without_other_tools() {
        let visible = visible_provider_tools(&[], &[], None, false, true, false, None);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].name, TIME_LEFT_TOOL);
        assert_eq!(visible[0].item_id, "lifecycle:time_left");
        assert!(visible_provider_tools(&[], &[], None, true, false, false, None).is_empty());
    }
}
