use std::collections::HashMap;

use ryeos_engine::runtime::config_schema::{ParamCheck, ParamFault, check_caller_params};
use serde_json::Value;

use crate::adapter::parse_tool_arguments;
use crate::directive::{DIRECTIVE_RETURN_TOOL, ToolSchema};
use crate::provider_adapter::tools::required_cap_for;

#[derive(Debug, Clone, PartialEq)]
pub enum DispatchKind {
    Tool,
    DirectiveChild,
    GraphChild,
}

#[derive(Debug, Clone)]
pub struct ToolDispatchResult {
    pub call_id: Option<String>,
    pub arguments: Value,
    pub canonical_ref: String,
    pub dispatch_kind: DispatchKind,
}

fn classify_dispatch(canonical_ref: &str) -> DispatchKind {
    if canonical_ref.starts_with("directive:") {
        DispatchKind::DirectiveChild
    } else if canonical_ref.starts_with("graph:") {
        DispatchKind::GraphChild
    } else {
        DispatchKind::Tool
    }
}

pub struct Dispatcher {
    tools: Vec<ToolSchema>,
    effective_caps: Vec<String>,
    argument_schemas: HashMap<String, Value>,
}

impl Dispatcher {
    pub fn new(tools: Vec<ToolSchema>, effective_caps: Vec<String>) -> Self {
        Self {
            tools,
            effective_caps,
            argument_schemas: HashMap::new(),
        }
    }

    /// The `config_schema` per tool name that calls are checked against
    /// before dispatch; a tool without one is dispatched unchecked.
    pub fn with_argument_schemas(mut self, argument_schemas: HashMap<String, Value>) -> Self {
        self.argument_schemas = argument_schemas;
        self
    }

    /// The ways a call's arguments miss its tool's `config_schema`, judged by
    /// launch's own coercion and validation. Empty when the call fits, when
    /// the tool has no checked schema, or when the arguments do not parse
    /// (dispatch refuses those itself).
    pub fn argument_faults(&self, tool_name: &str, raw_args: &str) -> Vec<ParamFault> {
        let Some(schema) = self.argument_schemas.get(tool_name) else {
            return Vec::new();
        };
        let Ok(arguments) = parse_tool_arguments(raw_args) else {
            return Vec::new();
        };
        match check_caller_params(schema, &arguments) {
            Ok(ParamCheck::Faults(faults)) => faults,
            // A schema that does not compile is launch's to refuse, typed.
            Ok(ParamCheck::Fits(_)) | Err(_) => Vec::new(),
        }
    }

    #[tracing::instrument(name = "tool:resolve", skip(self, raw_args), fields(tool_name = %tool_name))]
    pub fn resolve(
        &self,
        tool_name: &str,
        raw_args: &str,
        call_id: Option<String>,
    ) -> Result<ToolDispatchResult, String> {
        // directive_return is a lifecycle signal, not a tool — the
        // runner intercepts it by name before reaching this path.
        // If we see it here, the runner bypass was missed.
        if tool_name == DIRECTIVE_RETURN_TOOL {
            return Err(
                "directive_return is a lifecycle signal, not a dispatchable tool".to_string(),
            );
        }

        // Typed-fail-loud per remediation: malformed tool-call args
        // bail at the dispatcher rather than dispatching with `{}`.
        let arguments = parse_tool_arguments(raw_args)?;

        let canonical_ref = self
            .find_tool(tool_name)
            .ok_or_else(|| format!("unknown tool: {}", tool_name))?;

        // Same cap shape as filter_tools_by_caps and the daemon
        // enforcer; required_cap_for hard-fails on a missing kind
        // prefix so we never silently disagree with the daemon.
        let required_cap = required_cap_for(&canonical_ref);
        if !self.check_permission(&required_cap) {
            return Err(format!(
                "permission denied: {} (no matching capability)",
                required_cap
            ));
        }

        let dispatch_kind = classify_dispatch(&canonical_ref);

        Ok(ToolDispatchResult {
            call_id,
            arguments,
            canonical_ref,
            dispatch_kind,
        })
    }

    /// The canonical reference of the item a tool name resolves to, or `None`
    /// for a name that resolves to no item: an unknown tool, or the
    /// `directive_return` lifecycle signal.
    pub fn item_ref(&self, tool_name: &str) -> Option<String> {
        if tool_name == DIRECTIVE_RETURN_TOOL {
            return None;
        }
        self.find_tool(tool_name)
    }

    fn find_tool(&self, name: &str) -> Option<String> {
        for tool in &self.tools {
            if tool.name == name {
                return Some(tool.item_id.clone());
            }
        }

        None
    }

    fn check_permission(&self, required: &str) -> bool {
        ryeos_runtime::cap_matches(&self.effective_caps.join(","), required)
            || self
                .effective_caps
                .iter()
                .any(|cap| ryeos_runtime::cap_matches(cap, required))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_is_checked_only_against_its_tools_argument_schema() {
        let tool = |name: &str| ToolSchema {
            name: name.to_string(),
            item_id: format!("tool:project/{name}"),
            description: None,
            input_schema: None,
        };
        let schema = serde_json::json!({
            "type": "object",
            "properties": {"count": {"type": "integer"}},
            "required": ["count"]
        });
        let dispatcher = Dispatcher::new(
            vec![tool("checked"), tool("loose")],
            vec!["ryeos.execute.tool.*".to_string()],
        )
        .with_argument_schemas(HashMap::from([("checked".to_string(), schema)]));

        let faults = dispatcher.argument_faults("checked", r#"{"count": "many"}"#);
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].path, "/count");
        // Launch coerces "2"; the check accepts what launch would run.
        assert!(
            dispatcher
                .argument_faults("checked", r#"{"count": "2"}"#)
                .is_empty()
        );
        assert!(
            dispatcher
                .argument_faults("checked", r#"{"count": 2}"#)
                .is_empty()
        );
        assert!(
            dispatcher
                .argument_faults("loose", r#"{"count": "many"}"#)
                .is_empty()
        );
        // A stringified object is not repaired on the way in: the check sees
        // a string where the schema wants an object and refuses the call.
        let nested = Dispatcher::new(
            vec![tool("nested")],
            vec!["ryeos.execute.tool.*".to_string()],
        )
        .with_argument_schemas(HashMap::from([(
            "nested".to_string(),
            serde_json::json!({
                "type": "object",
                "properties": { "options": { "type": "object" } },
                "required": ["options"]
            }),
        )]));
        let faults = nested.argument_faults("nested", r#"{"options": "{\"a\": 1}"}"#);
        assert_eq!(faults.len(), 1, "{faults:?}");
        assert_eq!(faults[0].path, "/options");
        assert!(
            nested
                .argument_faults("nested", r#"{"options": {"a": 1}}"#)
                .is_empty()
        );
        // Unparseable arguments are the malformed-call path's to refuse.
        assert!(
            dispatcher
                .argument_faults("checked", "{not json")
                .is_empty()
        );
    }
    use ryeos_tracing::test as trace_test;

    fn make_dispatcher(caps: Vec<String>) -> Dispatcher {
        let tools = vec![
            ToolSchema {
                name: "read_file".to_string(),
                item_id: "tool:read_file".to_string(),
                description: None,
                input_schema: None,
            },
            ToolSchema {
                name: "write_file".to_string(),
                item_id: "tool:write_file".to_string(),
                description: None,
                input_schema: None,
            },
        ];
        Dispatcher::new(tools, caps)
    }

    #[test]
    fn item_ref_names_the_resolved_item_and_nothing_for_lifecycle_or_unknown_tools() {
        let d = make_dispatcher(vec!["ryeos.execute.tool.*".to_string()]);
        assert_eq!(d.item_ref("read_file").as_deref(), Some("tool:read_file"));
        assert_eq!(d.item_ref("no_such_tool"), None);
        assert_eq!(d.item_ref(DIRECTIVE_RETURN_TOOL), None);
    }

    #[test]
    fn resolve_known_tool() {
        let d = make_dispatcher(vec!["ryeos.execute.tool.*".to_string()]);
        let result = d.resolve("read_file", r#"{"path": "/tmp"}"#, None).unwrap();
        assert_eq!(result.arguments["path"], "/tmp");
        assert_eq!(result.canonical_ref, "tool:read_file");
        assert_eq!(result.dispatch_kind, DispatchKind::Tool);
    }

    #[test]
    fn resolve_unknown_tool_fails() {
        let d = make_dispatcher(vec!["ryeos.execute.tool.*".to_string()]);
        assert!(d.resolve("nonexistent", "{}", None).is_err());
    }

    #[test]
    fn resolve_permission_denied() {
        let d = make_dispatcher(vec!["ryeos.execute.tool.read_file".to_string()]);
        assert!(d.resolve("write_file", "{}", None).is_err());
    }

    #[test]
    fn resolve_permission_wildcard() {
        let d = make_dispatcher(vec!["ryeos.execute.tool.*".to_string()]);
        assert!(d.resolve("write_file", "{}", None).is_ok());
    }

    #[test]
    fn resolve_passes_call_id() {
        let d = make_dispatcher(vec!["ryeos.execute.tool.*".to_string()]);
        let result = d
            .resolve(
                "read_file",
                r#"{"path": "/tmp"}"#,
                Some("call_42".to_string()),
            )
            .unwrap();
        assert_eq!(result.call_id.as_deref(), Some("call_42"));
    }

    #[test]
    fn directive_return_rejected_by_dispatcher() {
        // directive_return is a lifecycle signal, not a tool — the
        // dispatcher must refuse it so the runner is forced to
        // intercept by name.
        let d = make_dispatcher(vec![]);
        let err = d
            .resolve(DIRECTIVE_RETURN_TOOL, r#"{"answer": "42"}"#, None)
            .unwrap_err();
        assert!(
            err.contains("lifecycle signal"),
            "expected lifecycle-signal rejection, got: {err}"
        );
    }

    #[test]
    fn arg_repair_on_invalid_json_bails_typed() {
        let d = make_dispatcher(vec!["ryeos.execute.tool.*".to_string()]);
        let err = d
            .resolve("read_file", r#"{path: "/tmp"}"#, None)
            .unwrap_err();
        assert!(
            err.contains("malformed tool-call arguments JSON"),
            "expected typed dispatcher bail, got: {err}"
        );
    }

    #[test]
    fn classify_dispatch_correct() {
        assert_eq!(classify_dispatch("tool:read_file"), DispatchKind::Tool);
        assert_eq!(
            classify_dispatch("directive:my/work"),
            DispatchKind::DirectiveChild
        );
        assert_eq!(
            classify_dispatch("graph:my/graph"),
            DispatchKind::GraphChild
        );
    }

    // ── Trace-capture tests ──────────────────────────────────────

    #[test]
    fn resolve_emits_span() {
        let d = make_dispatcher(vec!["ryeos.execute.tool.*".to_string()]);
        let (_, spans) = trace_test::capture_traces(|| {
            let _ = d.resolve("read_file", r#"{"path": "/tmp"}"#, None);
        });

        let span = trace_test::find_span(&spans, "tool:resolve");
        assert!(
            span.is_some(),
            "expected tool:resolve span, got: {:?}",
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
        assert_eq!(field_val("tool_name"), Some("read_file"));
    }
}
