use serde_json::{Value, json};

use crate::directive::{ProviderMessage, ProviderMessageExt};
use ryeos_directive_definition::{
    AssistantToolCallsPlacement, MessageSchemas, ReasoningSchemaConfig, SystemMessageMode,
    TextPlacement, ToolResultWrapMode,
};
use ryeos_provider_contract::Part;

use super::images::{ImageRender, lower_images, user_holds_image};
use super::reasoning_replay::ReplayPlan;

/// What the request builder is told beyond the history and the message
/// schemas. Every field defaults to off.
#[derive(Debug, Default, Clone, Copy)]
pub struct ConvertOptions<'a> {
    /// The entry's reasoning schema, whose `replay` placements say what
    /// captured reasoning goes back on assistant messages. `None` sends none.
    pub reasoning: Option<&'a ReasoningSchemaConfig>,
    /// The entry's image form and the bytes of the images the request
    /// carries; `None` when the history holds no image.
    pub images: Option<&'a ImageRender<'a>>,
}

#[tracing::instrument(level = "debug", name = "provider:build_messages", skip(messages, schemas, options), fields(count = messages.len()))]
pub fn convert_messages(
    messages: &[ProviderMessage],
    schemas: &Option<MessageSchemas>,
    options: &ConvertOptions<'_>,
) -> (Vec<Value>, Option<String>) {
    // An assistant turn with no text and no tool call (empty, or reasoning
    // only, as when a turn is cut at the output limit) carries nothing the next
    // request needs, and providers reject an empty assistant message.
    let sendable: Vec<ProviderMessage> = messages
        .iter()
        .filter(|message| {
            message.role() != "assistant"
                || message.has_tool_calls()
                || message.text().is_some_and(|text| !text.is_empty())
        })
        .cloned()
        .collect();
    let plan = options
        .reasoning
        .and_then(|reasoning| ReplayPlan::new(&sendable, reasoning));
    // The plan reads the history as recorded: the open loop ends at the last
    // real user message, not at the one that carries moved images.
    let lowered = lower_images(&sendable, options.images);
    match schemas {
        None => convert_chat_completions(&lowered, plan.as_ref(), options.images),
        Some(s) => convert_with_schemas(&lowered, s, plan.as_ref(), options.images),
    }
}

fn convert_chat_completions(
    messages: &[(usize, ProviderMessage)],
    plan: Option<&ReplayPlan<'_>>,
    images: Option<&ImageRender<'_>>,
) -> (Vec<Value>, Option<String>) {
    let converted: Vec<Value> = messages
        .iter()
        .map(|(index, msg)| {
            let index = *index;
            let mut obj = json!({ "role": msg.role() });
            match (images, user_holds_image(msg)) {
                (Some(render), true) => obj["content"] = render.user_content(msg),
                _ => match msg.content_value() {
                    Some(content) => obj["content"] = content,
                    None => obj["content"] = Value::Null,
                },
            }
            if msg.has_tool_calls() {
                let mut calls = msg
                    .calls()
                    .iter()
                    .map(|tc| {
                        json!({
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.name,
                                "arguments": tc.arguments,
                            }
                        })
                    })
                    .collect::<Vec<_>>();
                if let Some(plan) = plan {
                    plan.apply_to_calls(index, msg, &mut calls);
                }
                obj["tool_calls"] = json!(calls);
            }
            if let Some(id) = msg.tool_call_id() {
                obj["tool_call_id"] = json!(id);
            }
            if msg.role() == "assistant"
                && let Some(plan) = plan
            {
                plan.apply_to_message(index, msg, &mut obj);
            }
            obj
        })
        .collect();
    (converted, None)
}

fn convert_with_schemas(
    messages: &[(usize, ProviderMessage)],
    schemas: &MessageSchemas,
    plan: Option<&ReplayPlan<'_>>,
    images: Option<&ImageRender<'_>>,
) -> (Vec<Value>, Option<String>) {
    use std::collections::HashMap;

    let role_map = schemas.role_map.as_ref();
    let content_key = schemas.content_key.as_deref().unwrap_or("content");
    let tc_placement = schemas.assistant_tool_calls_placement.unwrap_or_default();
    // When system_message is configured, use its declared mode.
    // When absent, system prompts stay inline as regular messages
    // (chat_completions behavior — no extraction, no injection).
    let system_mode = schemas
        .system_message
        .as_ref()
        .map(|s| s.mode)
        .unwrap_or(SystemMessageMode::MessageRole);

    // Tool-result buffering for `wrap_mode: content_blocks` mode.
    // Accumulates rendered blocks across consecutive tool messages;
    // flushed to `converted` when a non-tool message is seen or at end.
    let tr_role = schemas
        .tool_result
        .as_ref()
        .map(|t| t.role.as_str())
        .unwrap_or("tool");
    let tr_wrap_mode = schemas
        .tool_result
        .as_ref()
        .map(|t| t.wrap_mode)
        .unwrap_or_default();
    let tr_block_template = schemas.tool_result.as_ref().map(|t| &t.block_template);
    let tc_block_template = schemas.tool_call_block_template.as_ref();

    // Build tool_call_id → tool_name lookup so tool-result messages
    // can populate provider templates that reference {tool_name}
    // (Gemini's functionResponse.name needs this; Gemini doesn't
    // return tool_call IDs so it identifies tool results by name).
    let mut tc_id_to_name: HashMap<String, String> = HashMap::new();
    for (_, msg) in messages {
        for tc in msg.calls() {
            if let Some(id) = tc.id {
                tc_id_to_name.insert(id, tc.name);
            }
        }
    }

    let mut extracted_system: Option<String> = None;
    let mut converted = Vec::new();
    let mut pending_tool_results: Vec<Value> = Vec::new();

    for (msg_index, msg) in messages.iter().map(|(index, msg)| (*index, msg)) {
        // Extract system messages whenever they are NOT meant to ride
        // inline as a message-role entry. Both `body_field` (content_blocks)
        // and `body_inject` (Gemini) need extraction so the adapter can
        // route the text to the right place. Only `message_role`
        // (chat_completions) keeps the system message inline.
        if msg.role() == "system" && system_mode != SystemMessageMode::MessageRole {
            if let Some(content) = msg.content_value() {
                let text = match content {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                extracted_system = Some(text);
            }
            continue;
        }

        // Flush any pending tool-result blocks before processing a
        // non-tool message (content_blocks wrap_mode requirement).
        if msg.role() != "tool" && msg.tool_call_id().is_none() && !pending_tool_results.is_empty()
        {
            let mut tr_msg = json!({"role": tr_role});
            tr_msg[content_key] = json!(std::mem::take(&mut pending_tool_results));
            converted.push(tr_msg);
        }

        let mapped_role = match role_map {
            Some(rm) => rm
                .get(msg.role())
                .cloned()
                .unwrap_or_else(|| msg.role().to_string()),
            None => msg.role().to_string(),
        };

        let mut obj = json!({ "role": mapped_role });

        if msg.role() == "system" && system_mode == SystemMessageMode::MessageRole {
            match msg.content_value() {
                Some(content) => obj[content_key] = content,
                None => obj[content_key] = Value::Null,
            }
        } else if let Some(tc_id) = msg.tool_call_id() {
            // Tool-result message. Three behaviours by wrap_mode:
            //   "content_blocks" — render block_template, buffer; flush on next non-tool msg.
            //   "direct"         — render block_template, attach to {role: <tr_role>, ...rendered}.
            //   "parts"          — render block_template, set role.parts = [rendered].
            let result_content_value = msg.content_value().unwrap_or(Value::Null);
            let result_content_str = match &result_content_value {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };

            let rendered_block = if let Some(tmpl) = tr_block_template {
                use ryeos_runtime::template::apply_template;
                let tool_name = tc_id_to_name.get(tc_id).cloned().unwrap_or_else(|| {
                    tracing::warn!(
                        tool_call_id = tc_id,
                        "tool-result message has no preceding assistant tool-call \
                             with this id; tool_name in template will be empty"
                    );
                    String::new()
                });
                let mut ctx: HashMap<String, Value> = HashMap::new();
                ctx.insert("tool_call_id".to_string(), json!(tc_id));
                ctx.insert("tool_name".to_string(), json!(tool_name));
                ctx.insert("content".to_string(), json!(result_content_str));
                apply_template(tmpl, &ctx)
            } else {
                json!({"tool_call_id": tc_id, "content": result_content_value})
            };

            match tr_wrap_mode {
                ToolResultWrapMode::ContentBlocks => {
                    pending_tool_results.push(rendered_block);
                    continue; // Don't push obj this iteration.
                }
                ToolResultWrapMode::Parts => {
                    let mut tr_msg = json!({"role": tr_role});
                    tr_msg[content_key] = json!([rendered_block]);
                    converted.push(tr_msg);
                    continue;
                }
                ToolResultWrapMode::Direct => {
                    // flatten block keys into the message itself.
                    let mut tr_msg = json!({"role": tr_role});
                    if let Value::Object(obj_map) = rendered_block {
                        for (k, v) in obj_map {
                            tr_msg[k] = v;
                        }
                    }
                    converted.push(tr_msg);
                    continue;
                }
            }
        } else if let (Some(render), true) = (images, user_holds_image(msg)) {
            // A user message with images is a content array of the entry's
            // text and image parts, whatever its text placement.
            obj[content_key] = render.user_content(msg);
        } else {
            let nested_content = msg.content_value().unwrap_or(Value::Null);
            match schemas.text_placement {
                Some(TextPlacement::PartsArray) | Some(TextPlacement::BlocksArray) => {
                    let template = schemas.text_block_template.as_ref();
                    let wrapped = wrap_content(nested_content, content_key, template);
                    obj[content_key] = wrapped;
                }
                _ => {
                    // String (default) — content is the raw value.
                    obj[content_key] = nested_content;
                }
            }
        }

        if msg.has_tool_calls() {
            // Render each tool_call with the profile's template (if any).
            let mut rendered: Vec<Value> = msg
                .calls()
                .iter()
                .map(|tc| {
                    if let Some(tmpl) = tc_block_template {
                        use ryeos_runtime::template::apply_template;
                        let mut ctx: HashMap<String, Value> = HashMap::new();
                        ctx.insert("id".to_string(), json!(tc.id.clone().unwrap_or_default()));
                        ctx.insert("name".to_string(), json!(tc.name));
                        ctx.insert("input".to_string(), tc.arguments.clone());
                        // Provide both the structured input AND a JSON-string
                        // form, so chat_completions templates can use {input_json}.
                        let input_json = serde_json::to_string(&tc.arguments)
                            .unwrap_or_else(|_| "{}".to_string());
                        ctx.insert("input_json".to_string(), json!(input_json));
                        apply_template(tmpl, &ctx)
                    } else {
                        // Default chat_completions tool-call shape (no template).
                        json!({
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.name,
                                "arguments": serde_json::to_string(&tc.arguments).unwrap_or_default(),
                            }
                        })
                    }
                })
                .collect();
            if let Some(plan) = plan {
                plan.apply_to_calls(msg_index, msg, &mut rendered);
            }

            match tc_placement {
                AssistantToolCallsPlacement::InlineBlocks => {
                    // Text and tool-call blocks sit in one array, in the
                    // order the parts have in the message.
                    let mut blocks: Vec<Value> = Vec::new();
                    let mut rendered_calls = rendered.into_iter();
                    for part in &msg.parts {
                        match part {
                            Part::Text(text) => match schemas.text_placement {
                                Some(TextPlacement::PartsArray)
                                | Some(TextPlacement::BlocksArray) => {
                                    let wrapped = wrap_content(
                                        Value::String(text.text.clone()),
                                        content_key,
                                        schemas.text_block_template.as_ref(),
                                    );
                                    if let Value::Array(items) = wrapped {
                                        blocks.extend(items);
                                    }
                                }
                                _ => blocks.push(Value::String(text.text.clone())),
                            },
                            Part::ToolCall(_) => blocks.extend(rendered_calls.next()),
                            _ => {}
                        }
                    }
                    obj[content_key] = json!(blocks);
                }
                AssistantToolCallsPlacement::TopLevelField => {
                    // chat_completions-style: tool_calls is a top-level array field.
                    obj["tool_calls"] = json!(rendered);
                }
            }
        }

        if msg.role() == "assistant"
            && let Some(plan) = plan
        {
            plan.apply_to_message(msg_index, msg, &mut obj);
        }
        converted.push(obj);
    }

    // Final flush for any remaining pending tool-result blocks.
    if !pending_tool_results.is_empty() {
        let mut tr_msg = json!({"role": tr_role});
        tr_msg[content_key] = json!(std::mem::take(&mut pending_tool_results));
        converted.push(tr_msg);
    }

    (converted, extracted_system)
}

/// Wrap text content into a parts/blocks array using a per-block
/// template. The template's `{text}` placeholder is replaced with
/// each text fragment.
///
/// `template` MUST be `Some` — callers are responsible for checking
/// via `ProviderConfig::validate()` before reaching this function.
/// If `template` is `None`, this is a programmer error (not a valid
/// config state) and the function panics with a diagnostic.
///
/// Non-string content (already-array, already-object) is passed
/// through wholesale (assumed already in provider-native shape).
fn wrap_content(content: Value, _content_key: &str, template: Option<&Value>) -> Value {
    use ryeos_runtime::template::apply_template;
    use std::collections::HashMap;

    let render_text = |text: &str| -> Value {
        let t = template.expect(
            "wrap_content requires text_block_template — \
             ProviderConfig::validate() should have caught this",
        );
        let mut ctx: HashMap<String, Value> = HashMap::new();
        ctx.insert("text".to_string(), Value::String(text.to_string()));
        apply_template(t, &ctx)
    };

    match &content {
        Value::String(s) => json!([render_text(s)]),
        Value::Null => json!([]),
        Value::Array(arr) => {
            if arr.is_empty() {
                json!([])
            } else {
                let parts: Vec<Value> = arr
                    .iter()
                    .map(|v| {
                        if let Some(s) = v.as_str() {
                            render_text(s)
                        } else {
                            // Already a structured part (e.g. provider-native
                            // image part, tool_use block) — pass through.
                            v.clone()
                        }
                    })
                    .collect();
                json!(parts)
            }
        }
        other => {
            // Non-string scalar (number, bool) — coerce via to_string for
            // template substitution. Rare in practice.
            json!([render_text(&other.to_string())])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directive::{ProviderMessage, ProviderMessageExt};
    use ryeos_directive_definition::{MessageSchemas, SystemMessageConfig, ToolResultConfig};
    use ryeos_tracing::test as trace_test;

    fn sample_messages() -> Vec<ProviderMessage> {
        vec![
            ProviderMessage::system("You are helpful."),
            ProviderMessage::user("Hello"),
            ProviderMessage::assistant_text("Hi there!"),
        ]
    }

    #[test]
    fn an_assistant_turn_with_no_text_or_calls_is_not_sent() {
        use ryeos_provider_contract::{Message, Part, ReasoningPart, Role};
        let reasoning_only = ProviderMessage::new(
            Role::Assistant,
            vec![Part::Reasoning(ReasoningPart {
                text: Some("thinking".to_string()),
                artefact: None,
            })],
        );
        let empty = ProviderMessage::new(Role::Assistant, Vec::new());
        // The recorded shapes are valid messages; only the wire drops them.
        Message::validate(&reasoning_only).unwrap();
        Message::validate(&empty).unwrap();
        let msgs = vec![
            ProviderMessage::user("write it"),
            reasoning_only,
            empty,
            ProviderMessage::user("continue"),
            ProviderMessage::assistant_text("done"),
        ];
        for schemas in [None, Some(MessageSchemas::default())] {
            let (converted, _) = convert_messages(&msgs, &schemas, &ConvertOptions::default());
            let roles: Vec<&str> = converted
                .iter()
                .map(|message| message["role"].as_str().unwrap())
                .collect();
            assert_eq!(roles, ["user", "user", "assistant"]);
        }
    }

    #[test]
    fn default_openai_format() {
        let msgs = sample_messages();
        let (converted, system) = convert_messages(&msgs, &None, &ConvertOptions::default());
        assert_eq!(system, None);
        assert_eq!(converted.len(), 3);
        assert_eq!(converted[0]["role"], "system");
        assert_eq!(converted[1]["role"], "user");
        assert_eq!(converted[1]["content"], "Hello");
        assert_eq!(converted[2]["role"], "assistant");
    }

    #[test]
    fn role_map_gemini_style() {
        let msgs = vec![
            ProviderMessage::user("Hello"),
            ProviderMessage::assistant_text("Hi!"),
        ];
        let schemas = MessageSchemas {
            role_map: Some(
                vec![("assistant".to_string(), "model".to_string())]
                    .into_iter()
                    .collect(),
            ),
            content_key: None,
            text_placement: None,
            assistant_tool_calls_placement: None,
            text_block_template: None,
            tool_call_block_template: None,
            system_message: None,
            tool_result: None,
        };
        let (converted, _) = convert_messages(&msgs, &Some(schemas), &ConvertOptions::default());
        assert_eq!(converted[1]["role"], "model");
    }

    #[test]
    fn system_message_body_inject() {
        let msgs = sample_messages();
        let schemas = MessageSchemas {
            role_map: None,
            content_key: None,
            text_placement: None,
            assistant_tool_calls_placement: None,
            text_block_template: None,
            tool_call_block_template: None,
            system_message: Some(SystemMessageConfig {
                mode: SystemMessageMode::BodyInject,
                field: None,
                template: None,
            }),
            tool_result: None,
        };
        let (converted, system) =
            convert_messages(&msgs, &Some(schemas), &ConvertOptions::default());
        assert_eq!(system, Some("You are helpful.".to_string()));
        assert_eq!(converted.len(), 2);
        assert!(
            converted
                .iter()
                .all(|m| m.get("role").and_then(|r| r.as_str()) != Some("system"))
        );
    }

    #[test]
    fn system_message_as_message_role() {
        let msgs = sample_messages();
        let schemas = MessageSchemas {
            role_map: Some(
                vec![("system".to_string(), "my_system".to_string())]
                    .into_iter()
                    .collect(),
            ),
            content_key: None,
            text_placement: None,
            assistant_tool_calls_placement: None,
            text_block_template: None,
            tool_call_block_template: None,
            system_message: Some(SystemMessageConfig {
                mode: SystemMessageMode::MessageRole,
                field: None,
                template: None,
            }),
            tool_result: None,
        };
        let (converted, system) =
            convert_messages(&msgs, &Some(schemas), &ConvertOptions::default());
        assert_eq!(system, None);
        assert_eq!(converted.len(), 3);
        assert_eq!(converted[0]["role"], "my_system");
    }

    #[test]
    fn text_placement_parts() {
        let msgs = vec![ProviderMessage::user("Hello world")];
        // Without text_placement: plain string content.
        let schemas = MessageSchemas {
            role_map: None,
            content_key: Some("content".to_string()),
            text_placement: None,
            assistant_tool_calls_placement: None,
            text_block_template: None,
            tool_call_block_template: None,
            system_message: None,
            tool_result: None,
        };
        let (converted, _) =
            convert_messages(&msgs, &Some(schemas.clone()), &ConvertOptions::default());
        assert_eq!(converted[0]["content"], "Hello world");

        // With text_placement + text_block_template (Gemini-style):
        // content_key = "parts", wrap produces [{text: "..."}].
        let schemas_wrap = MessageSchemas {
            content_key: Some("parts".to_string()),
            text_placement: Some(TextPlacement::PartsArray),
            text_block_template: Some(json!({"text": "{text}"})),
            ..schemas.clone()
        };
        let (converted, _) =
            convert_messages(&msgs, &Some(schemas_wrap), &ConvertOptions::default());
        assert_eq!(
            converted[0]["parts"],
            json!([{"text": "Hello world"}]),
            "Gemini-style parts_array with text_block_template"
        );
    }

    #[test]
    fn content_key_custom() {
        let msgs = vec![ProviderMessage::user("test")];
        let schemas = MessageSchemas {
            role_map: None,
            content_key: Some("text".to_string()),
            text_placement: None,
            assistant_tool_calls_placement: None,
            text_block_template: None,
            tool_call_block_template: None,
            system_message: None,
            tool_result: None,
        };
        let (converted, _) = convert_messages(&msgs, &Some(schemas), &ConvertOptions::default());
        assert_eq!(converted[0]["text"], "test");
    }

    // ── Trace-capture tests ──────────────────────────────────────

    #[test]
    fn convert_messages_emits_span() {
        let msgs = sample_messages();
        let (_, spans) = trace_test::capture_traces(|| {
            convert_messages(&msgs, &None, &ConvertOptions::default());
        });

        let span = trace_test::find_span(&spans, "provider:build_messages");
        assert!(
            span.is_some(),
            "expected provider:build_messages span, got: {:?}",
            spans
                .iter()
                .map(|s: &ryeos_tracing::test::RecordedSpan| &s.name)
                .collect::<Vec<_>>()
        );

        let span = span.unwrap();
        let field_val = |name: &str| -> Option<&str> {
            span.fields
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(field_val("count"), Some(msgs.len().to_string().as_str()));
    }

    #[test]
    fn system_message_extracted_for_body_field_mode() {
        let msgs = vec![
            ProviderMessage::system("you are helpful"),
            ProviderMessage::user("hi"),
        ];
        let schemas = MessageSchemas {
            role_map: None,
            content_key: None,
            text_placement: None,
            assistant_tool_calls_placement: None,
            text_block_template: None,
            tool_call_block_template: None,
            system_message: Some(SystemMessageConfig {
                mode: SystemMessageMode::BodyField,
                field: Some("system".to_string()),
                template: None,
            }),
            tool_result: None,
        };
        let (converted, system) =
            convert_messages(&msgs, &Some(schemas), &ConvertOptions::default());
        assert_eq!(
            system,
            Some("you are helpful".to_string()),
            "body_field mode must extract system text out of messages"
        );
        assert_eq!(
            converted.len(),
            1,
            "system message should be removed from list"
        );
        assert_eq!(converted[0]["role"], "user");
    }

    #[test]
    fn wrap_content_with_gemini_template_produces_text_parts() {
        let template = json!({"text": "{text}"});
        let result = super::wrap_content(
            Value::String("hello world".to_string()),
            "parts",
            Some(&template),
        );
        assert_eq!(result, json!([{"text": "hello world"}]));
    }

    #[test]
    fn wrap_content_with_anthropic_blocks_template() {
        let template = json!({"type": "text", "text": "{text}"});
        let result =
            super::wrap_content(Value::String("hi".to_string()), "content", Some(&template));
        assert_eq!(result, json!([{"type": "text", "text": "hi"}]));
    }

    #[test]
    fn wrap_content_preserves_structured_array_parts() {
        let template = json!({"text": "{text}"});
        let result = super::wrap_content(
            json!([{"inlineData": {"mimeType": "image/png", "data": "..."}}]),
            "parts",
            Some(&template),
        );
        // Structured parts pass through unchanged.
        assert_eq!(
            result,
            json!([{"inlineData": {"mimeType": "image/png", "data": "..."}}])
        );
    }

    #[test]
    fn convert_messages_gemini_user_message_uses_text_in_parts() {
        let msgs = vec![ProviderMessage::user("hello")];
        let schemas = MessageSchemas {
            role_map: Some({
                let mut m = std::collections::HashMap::new();
                m.insert("user".to_string(), "user".to_string());
                m
            }),
            content_key: Some("parts".to_string()),
            text_placement: Some(TextPlacement::PartsArray),
            assistant_tool_calls_placement: None,
            text_block_template: Some(json!({"text": "{text}"})),
            tool_call_block_template: None,
            system_message: None,
            tool_result: None,
        };
        let (converted, _) = convert_messages(&msgs, &Some(schemas), &ConvertOptions::default());
        assert_eq!(converted.len(), 1);
        assert_eq!(converted[0]["role"], "user");
        assert_eq!(
            converted[0]["parts"],
            json!([{"text": "hello"}]),
            "Gemini wants {{text}}, not {{parts}}"
        );
    }

    #[test]
    fn convert_messages_anthropic_tool_result_uses_content_blocks_wrap() {
        let msgs = vec![
            ProviderMessage::tool_result("tc_1", "result-1"),
            ProviderMessage::tool_result("tc_2", "result-2"),
        ];
        let schemas = MessageSchemas {
            role_map: None,
            content_key: Some("content".to_string()),
            text_placement: None,
            assistant_tool_calls_placement: None,
            text_block_template: None,
            tool_call_block_template: None,
            system_message: None,
            tool_result: Some(ToolResultConfig {
                role: "user".to_string(),
                wrap_mode: ToolResultWrapMode::ContentBlocks,
                block_template: json!({
                    "type": "tool_result",
                    "tool_use_id": "{tool_call_id}",
                    "content": "{content}",
                }),
            }),
        };
        let (converted, _) = convert_messages(&msgs, &Some(schemas), &ConvertOptions::default());
        // Two consecutive tool messages → ONE user message with two blocks.
        assert_eq!(converted.len(), 1);
        assert_eq!(converted[0]["role"], "user");
        let blocks = converted[0]["content"].as_array().unwrap();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0]["type"], "tool_result");
        assert_eq!(blocks[0]["tool_use_id"], "tc_1");
        assert_eq!(blocks[0]["content"], "result-1");
        assert_eq!(blocks[1]["tool_use_id"], "tc_2");
    }

    #[test]
    fn convert_messages_openai_tool_result_uses_direct_wrap() {
        let msgs = vec![ProviderMessage::tool_result("tc_xyz", "calc result")];
        let schemas = MessageSchemas {
            role_map: None,
            content_key: Some("content".to_string()),
            text_placement: None,
            assistant_tool_calls_placement: None,
            text_block_template: None,
            tool_call_block_template: None,
            system_message: None,
            tool_result: Some(ToolResultConfig {
                role: "tool".to_string(),
                wrap_mode: ToolResultWrapMode::Direct,
                block_template: json!({
                    "tool_call_id": "{tool_call_id}",
                    "content": "{content}",
                }),
            }),
        };
        let (converted, _) = convert_messages(&msgs, &Some(schemas), &ConvertOptions::default());
        assert_eq!(converted.len(), 1);
        assert_eq!(converted[0]["role"], "tool");
        assert_eq!(converted[0]["tool_call_id"], "tc_xyz");
        assert_eq!(converted[0]["content"], "calc result");
    }

    #[test]
    fn inline_blocks_follow_the_order_of_the_parts() {
        // A provider that sent a tool call ahead of its text: the blocks go
        // out in the order the message holds them.
        let message = ProviderMessage::new(
            ryeos_provider_contract::Role::Assistant,
            vec![
                Part::tool_call("call_1", "search", json!({"q": "rust"})),
                Part::text("then some words"),
                Part::tool_call("call_2", "open", json!({})),
            ],
        );
        let schemas = MessageSchemas {
            role_map: None,
            content_key: Some("content".to_string()),
            text_placement: Some(TextPlacement::BlocksArray),
            assistant_tool_calls_placement: Some(AssistantToolCallsPlacement::InlineBlocks),
            text_block_template: Some(json!({"type": "text", "text": "{text}"})),
            tool_call_block_template: Some(json!({
                "type": "tool_use",
                "id": "{id}",
                "name": "{name}",
                "input": "{input}",
            })),
            system_message: None,
            tool_result: None,
        };
        let (converted, _) =
            convert_messages(&[message], &Some(schemas), &ConvertOptions::default());
        let blocks = converted[0]["content"].as_array().unwrap();
        let kinds: Vec<_> = blocks
            .iter()
            .map(|block| block["type"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["tool_use", "text", "tool_use"]);
        assert_eq!(blocks[0]["id"], "call_1");
        assert_eq!(blocks[2]["id"], "call_2");
    }

    #[test]
    fn convert_messages_anthropic_assistant_tool_calls_go_inline_as_blocks() {
        // Anthropic: text_placement=string (default), but assistant
        // tool_calls must land as content blocks.
        let msgs = vec![ProviderMessage::assistant(
            Some("Let me check that.".to_string()),
            vec![crate::directive::ToolCall {
                id: Some("toolu_01abc".to_string()),
                name: "search".to_string(),
                arguments: json!({"q": "rust"}),
            }],
            None,
        )];
        let schemas = MessageSchemas {
            role_map: None,
            content_key: Some("content".to_string()),
            text_placement: None, // default = string
            assistant_tool_calls_placement: Some(AssistantToolCallsPlacement::InlineBlocks),
            text_block_template: None,
            tool_call_block_template: Some(json!({
                "type": "tool_use",
                "id": "{id}",
                "name": "{name}",
                "input": "{input}",
            })),
            system_message: None,
            tool_result: None,
        };
        let (converted, _) = convert_messages(&msgs, &Some(schemas), &ConvertOptions::default());
        assert_eq!(converted.len(), 1);
        assert_eq!(converted[0]["role"], "assistant");
        // tool_calls MUST NOT be at top level
        assert!(
            converted[0].get("tool_calls").is_none(),
            "Anthropic must NOT have top-level tool_calls; got: {}",
            converted[0]
        );
        // The tool_use block MUST be inside content array (alongside the text content).
        let content = converted[0].get("content").unwrap();
        let arr = content
            .as_array()
            .expect("content should be an array after tool_call merge");
        let has_tool_use = arr
            .iter()
            .any(|v| v.get("type").and_then(|t| t.as_str()) == Some("tool_use"));
        assert!(
            has_tool_use,
            "tool_use block missing from content: {:?}",
            arr
        );
    }

    #[test]
    fn convert_messages_openai_assistant_tool_calls_go_top_level() {
        // OpenAI: defaults — text=string, tool_calls=top_level_field.
        let msgs = vec![ProviderMessage::assistant(
            None,
            vec![crate::directive::ToolCall {
                id: Some("call_xyz".to_string()),
                name: "search".to_string(),
                arguments: json!({"q": "rust"}),
            }],
            None,
        )];
        let schemas = MessageSchemas {
            role_map: None,
            content_key: Some("content".to_string()),
            text_placement: None,
            assistant_tool_calls_placement: None, // default = top_level_field
            text_block_template: None,
            tool_call_block_template: Some(json!({
                "id": "{id}",
                "type": "function",
                "function": {"name": "{name}", "arguments": "{input_json}"},
            })),
            system_message: None,
            tool_result: None,
        };
        let (converted, _) = convert_messages(&msgs, &Some(schemas), &ConvertOptions::default());
        assert_eq!(converted.len(), 1);
        let tc_arr = converted[0]["tool_calls"]
            .as_array()
            .expect("OpenAI must have top-level tool_calls array");
        assert_eq!(tc_arr.len(), 1);
        assert_eq!(tc_arr[0]["id"], "call_xyz");
        assert_eq!(tc_arr[0]["function"]["name"], "search");
    }

    #[test]
    fn convert_messages_gemini_tool_result_uses_function_name_from_lookup() {
        use crate::directive::ToolCall;
        // Gemini scenario: prior assistant tool_call followed by a
        // tool result. The tool_name MUST be threaded through to the
        // template (functionResponse.name).
        let msgs = vec![
            ProviderMessage::user("search rust"),
            ProviderMessage::assistant(
                None,
                vec![ToolCall {
                    id: Some("gemini_tc_0".to_string()),
                    name: "search".to_string(),
                    arguments: json!({"q": "rust"}),
                }],
                None,
            ),
            ProviderMessage::tool_result("gemini_tc_0", "results: ..."),
        ];
        let schemas = MessageSchemas {
            role_map: Some({
                let mut m = std::collections::HashMap::new();
                m.insert("user".to_string(), "user".to_string());
                m.insert("assistant".to_string(), "model".to_string());
                m
            }),
            content_key: Some("parts".to_string()),
            text_placement: Some(TextPlacement::PartsArray),
            assistant_tool_calls_placement: Some(AssistantToolCallsPlacement::InlineBlocks),
            text_block_template: Some(json!({"text": "{text}"})),
            tool_call_block_template: Some(json!({
                "functionCall": {"name": "{name}", "args": "{input}"},
            })),
            system_message: None,
            tool_result: Some(ToolResultConfig {
                role: "user".to_string(),
                wrap_mode: ToolResultWrapMode::ContentBlocks,
                block_template: json!({
                    "functionResponse": {
                        "name": "{tool_name}",
                        "response": {"content": "{content}"},
                    },
                }),
            }),
        };
        let (converted, _) = convert_messages(&msgs, &Some(schemas), &ConvertOptions::default());
        // Three messages → three converted messages (user, assistant, user-tool-result).
        assert_eq!(converted.len(), 3, "got: {:#?}", converted);
        // Find the tool-result message (last).
        let tool_result_msg = &converted[2];
        assert_eq!(tool_result_msg["role"], "user");
        let parts = tool_result_msg["parts"].as_array().expect("parts is array");
        let fr = parts[0]
            .get("functionResponse")
            .expect("functionResponse block");
        // The KEY assertion: name MUST come from the lookup, not "".
        assert_eq!(
            fr["name"], "search",
            "tool_name must be threaded from preceding assistant tool_call; got: {}",
            fr
        );
        assert_eq!(fr["response"]["content"], "results: ...");
    }

    #[test]
    fn convert_messages_anthropic_full_round_trip_system_extraction_into_body_field() {
        // End-to-end: system + user → extracted_system + 1 user message.
        let msgs = vec![
            ProviderMessage::system("be brief"),
            ProviderMessage::user("hello"),
        ];
        let schemas = MessageSchemas {
            role_map: None,
            content_key: Some("content".to_string()),
            text_placement: None, // string (default)
            assistant_tool_calls_placement: Some(AssistantToolCallsPlacement::InlineBlocks),
            text_block_template: None,
            tool_call_block_template: None,
            system_message: Some(SystemMessageConfig {
                mode: SystemMessageMode::BodyField,
                field: Some("system".to_string()),
                template: None,
            }),
            tool_result: None,
        };
        let (converted, system) =
            convert_messages(&msgs, &Some(schemas), &ConvertOptions::default());
        assert_eq!(
            system,
            Some("be brief".to_string()),
            "system must be extracted into the side-channel return"
        );
        assert_eq!(converted.len(), 1, "system msg removed; only user remains");
        assert_eq!(converted[0]["role"], "user");
        assert_eq!(
            converted[0]["content"], "hello",
            "Anthropic content stays as plain string when text_placement is unset"
        );
    }

    #[test]
    fn anthropic_assistant_text_plus_tool_use_produces_typed_blocks() {
        // When text_placement=blocks_array, assistant text MUST be wrapped
        // in {type: "text", text: "..."} blocks so the content array
        // contains only well-formed Anthropic blocks — no raw strings.
        let msgs = vec![ProviderMessage::assistant(
            Some("Let me check.".to_string()),
            vec![crate::directive::ToolCall {
                id: Some("toolu_01".to_string()),
                name: "search".to_string(),
                arguments: json!({"q":"rust"}),
            }],
            None,
        )];
        let schemas = MessageSchemas {
            role_map: None,
            content_key: Some("content".to_string()),
            text_placement: Some(TextPlacement::BlocksArray),
            assistant_tool_calls_placement: Some(AssistantToolCallsPlacement::InlineBlocks),
            text_block_template: Some(json!({"type":"text","text":"{text}"})),
            tool_call_block_template: Some(json!({
                "type":"tool_use","id":"{id}","name":"{name}","input":"{input}"
            })),
            system_message: None,
            tool_result: None,
        };
        let (converted, _) = convert_messages(&msgs, &Some(schemas), &ConvertOptions::default());
        assert_eq!(converted.len(), 1);
        let content = converted[0]["content"]
            .as_array()
            .expect("content must be array");
        // First block must be the typed text block, not a raw string.
        assert_eq!(
            content[0]["type"], "text",
            "Anthropic text must be wrapped in {{type:text,text:...}}, got: {}",
            content[0]
        );
        assert_eq!(content[0]["text"], "Let me check.");
        // Second block must be the tool_use.
        let has_tool_use = content
            .iter()
            .any(|v| v.get("type").and_then(|t| t.as_str()) == Some("tool_use"));
        assert!(has_tool_use, "tool_use block missing: {content:?}");
        // No raw strings allowed.
        assert!(
            content.iter().all(|v| !v.is_string()),
            "no element may be a raw string in Anthropic block array"
        );
    }
}
