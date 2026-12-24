//! `json` response mode — synchronous JSON from any canonical ref.
//!
//! The mode holds a compiled `CompiledRouteInvocation` that resolves to a
//! `Json` result. At dispatch time it interpolates `source_config`, calls
//! the invoker, and frames the result as HTTP JSON. A non-null result is 200.
//! A null result is treated as "absent resource" → 404 for reads (GET), but as
//! a fault → 500 for mutations (non-GET), where a null is a wrong dispatch
//! target or handler bug rather than a legitimate not-found.
//!
//! Source invocation mechanics come from the admitted kind schema. Items
//! terminating in the daemon's Services registry consume flat handler params;
//! other executable items use engine dispatch with
//! `{ project_path, parameters }`.

use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::IntoResponse;

use crate::route_error::{RouteConfigError, RouteDispatchError};
use crate::routes::compile::{
    CompiledResponseMode, CompiledRoute, ResponseMode, RouteDispatchContext,
};
use crate::routes::interpolation;
use crate::routes::invocation::{
    CompiledRouteInvocation, InvocationCheck, RouteInvocationContext, RouteInvocationOutput,
    RouteInvocationResult, attach_recorded_thread_header,
};
use ryeos_engine::route_raw::RawRouteSpec;

pub struct JsonMode {
    /// Service descriptors used to validate `service:` refs at compile time.
    /// The composition root provides the full set (API + UI); API-only tests
    /// can pass `handlers::ALL`.
    pub service_descriptors: &'static [crate::registry::ServiceDescriptor],
    /// Immutable signed kind schemas used to select source invocation
    /// mechanics without naming concrete kinds in the route compiler.
    pub kinds: std::sync::Arc<ryeos_engine::kind_registry::KindRegistry>,
}

/// Compiled state for a `json` mode route.
pub struct CompiledJsonMode {
    /// The compiled service invoker.
    invoker: Arc<dyn CompiledRouteInvocation>,
    /// The canonical source ref (e.g. `service:project/apply-snapshot`),
    /// retained for diagnostic logging of null/404 results.
    source_ref: String,
    /// The source_config template for runtime interpolation.
    source_config_template: serde_json::Value,
    /// Whether the route declares `request.body: json`. When true and
    /// `source_config` is null/empty, the POST body is parsed as the
    /// handler input directly.
    body_is_json: bool,
    raw_objects_put_v1: bool,
}

impl ResponseMode for JsonMode {
    fn key(&self) -> &'static str {
        "json"
    }

    fn compile(
        &self,
        raw: &RawRouteSpec,
    ) -> Result<Arc<dyn CompiledResponseMode>, RouteConfigError> {
        if raw.execute.is_some() {
            return Err(RouteConfigError::InvalidResponseSpec {
                id: raw.id.clone(),
                mode: "json".into(),
                reason: "json mode must not have a top-level 'execute' block".into(),
            });
        }

        if raw.response.status.is_some()
            || raw.response.content_type.is_some()
            || raw.response.body_b64.is_some()
        {
            return Err(RouteConfigError::InvalidResponseSpec {
                id: raw.id.clone(),
                mode: "json".into(),
                reason: "json mode must not set static-mode fields \
                    (status / content_type / body_b64)"
                    .into(),
            });
        }

        let source_str = raw.response.source.as_deref().ok_or_else(|| {
            RouteConfigError::InvalidSourceConfig {
                id: raw.id.clone(),
                src: "json".into(),
                reason: "json mode requires `response.source` as a canonical ref \
                    (e.g. `service:threads/get`)"
                    .into(),
            }
        })?;

        // Compile the invoker via the universal canonical-ref compiler,
        // using the provided service descriptor set for `service:` ref lookup.
        let (invoker, mechanics) =
            crate::routes::invokers::compile_canonical_ref_invoker_with_descriptors(
                source_str,
                &raw.id,
                self.service_descriptors,
                &self.kinds,
            )?;

        let raw_objects_put_v1 =
            raw.request.body == ryeos_engine::route_raw::RawRequestBody::ObjectsPutV1;
        if raw_objects_put_v1 {
            let expected_methods = std::collections::HashSet::from(["POST".to_string()]);
            let valid = raw.id == "objects/put"
                && raw.path == "/objects/put"
                && raw.methods == expected_methods
                && raw.auth == "ryeos_signed"
                && source_str == "service:objects/put"
                && mechanics
                    == crate::routes::invokers::CanonicalRefInvocationMechanics::InProcess(
                        ryeos_engine::kind_registry::InProcessRegistryKind::Services,
                    )
                && raw.response.source_config.is_null()
                && raw.limits.body_bytes_max == 104_857_600;
            if !valid {
                return Err(RouteConfigError::InvalidSourceConfig {
                    id: raw.id.clone(),
                    src: source_str.into(),
                    reason: "objects_put_v1 is restricted to the exact signed POST /objects/put service route with a 100 MiB body limit".into(),
                });
            }
        }

        // Engine-dispatched sources require the typed project execution
        // envelope. In-process registry items consume handler parameters
        // directly. This distinction follows admitted execution mechanics,
        // never a canonical kind name.
        if mechanics == crate::routes::invokers::CanonicalRefInvocationMechanics::EngineDispatch {
            let config_obj = raw.response.source_config.as_object();
            match config_obj {
                None => {
                    return Err(RouteConfigError::InvalidSourceConfig {
                        id: raw.id.clone(),
                        src: source_str.into(),
                        reason: "engine-dispatched json source requires source_config with \
                            { project_path: \"...\", parameters: { ... } }"
                            .into(),
                    });
                }
                Some(obj) => {
                    interpolation::require_literal_project_path(
                        &raw.response.source_config,
                        &raw.id,
                        "json",
                    )?;
                    if !obj.contains_key("project_path") {
                        return Err(RouteConfigError::InvalidSourceConfig {
                            id: raw.id.clone(),
                            src: source_str.into(),
                            reason: "engine-dispatched json source requires \
                                'project_path' in source_config"
                                .into(),
                        });
                    }
                }
            }
        }

        // Validate source_config path templates against declared captures.
        if !raw.response.source_config.is_null() {
            let declared = extract_path_captures(&raw.path);
            interpolation::validate_path_templates(
                &raw.response.source_config,
                &declared,
                &raw.id,
                "json",
            )?;
        }

        Ok(Arc::new(CompiledJsonMode {
            invoker,
            source_ref: source_str.to_string(),
            source_config_template: raw.response.source_config.clone(),
            body_is_json: matches!(
                raw.request.body,
                ryeos_engine::route_raw::RawRequestBody::Json
                    | ryeos_engine::route_raw::RawRequestBody::ObjectsPutV1
            ),
            raw_objects_put_v1,
        }))
    }
}

#[axum::async_trait]
impl CompiledResponseMode for CompiledJsonMode {
    fn is_streaming(&self) -> bool {
        false
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    async fn handle(
        &self,
        compiled: &CompiledRoute,
        ctx: RouteDispatchContext,
    ) -> Result<axum::response::Response, RouteDispatchError> {
        if self.raw_objects_put_v1 {
            if !ctx.principal.verified || ctx.principal.verifier_key != "ryeos_signed" {
                return Err(RouteDispatchError::BadRequest(
                    "objects_put_v1 requires a verified ryeos_signed principal".into(),
                ));
            }
            crate::handlers::objects_put::validate_raw_object_put_request(&ctx.body_raw).map_err(
                |error| {
                    RouteDispatchError::BadRequest(format!("invalid objects.put body: {error:#}"))
                },
            )?;
        }
        // Determine input:
        // 1. If source_config is set, interpolate it with path captures.
        // 2. If source_config is null/empty and request.body is json,
        //    parse the POST body as the input directly.
        let input = if !self.source_config_template.is_null()
            && self.source_config_template != serde_json::Value::Object(serde_json::Map::new())
        {
            interpolation::interpolate_path(&self.source_config_template, &ctx.captures)?
        } else if self.body_is_json && !ctx.body_raw.is_empty() {
            serde_json::from_slice(&ctx.body_raw)
                .map_err(|e| RouteDispatchError::BadRequest(format!("invalid JSON body: {e}")))?
        } else if self.source_config_template.is_null() {
            query_params_to_json(ctx.request_parts.uri.query())
        } else {
            interpolation::interpolate_path(&self.source_config_template, &ctx.captures)?
        };

        // Captured before `ctx.request_parts` is consumed by `inv_ctx`, for
        // diagnostic logging and the GET-vs-mutation null policy below.
        let request_method = ctx.request_parts.method.clone();
        let request_uri = ctx.request_parts.uri.clone();

        let inv_ctx = RouteInvocationContext {
            route_id: compiled.id.clone().into(),
            method: ctx.request_parts.method,
            uri: ctx.request_parts.uri,
            captures: std::collections::BTreeMap::from_iter(ctx.captures),
            headers: ctx.request_parts.headers,
            body_raw: ctx.body_raw,
            input,
            principal: Some(ctx.principal),
            workspace_lifeline: None,
            launch_timings: None,
            state: ctx.state,
            publication: ctx.publication,
            webhook_dedupe: ctx.webhook_dedupe,
            arrival: crate::auth::RequestArrival::of(&ctx.request_parts.extensions),
        };

        let result = crate::routes::invocation::invoke_checked(
            self.invoker.as_ref(),
            InvocationCheck {
                expected_output: RouteInvocationOutput::Json,
            },
            inv_ctx,
        )
        .await?;

        match result {
            RouteInvocationResult::Json { value, thread_id } => {
                if value.is_null() {
                    // A null result is a legitimate "absent resource" only for
                    // reads. GET → 404. For a mutation (any non-GET) a null is
                    // almost always a wrong dispatch target or a handler bug, not
                    // a real not-found — returning 404 there makes the failure
                    // indistinguishable from "route not loaded" (the dispatcher
                    // emits the same body). Return 500 with an explicit message so
                    // the incident self-identifies instead of looking like drift.
                    if request_method == axum::http::Method::GET {
                        // debug!, not warn!: a null GET result is the normal
                        // "resource absent" path (e.g. a missing thread), not an
                        // incident.
                        tracing::debug!(
                            route_id = %compiled.id,
                            method = %request_method,
                            uri = %crate::routes::redaction::redact_secret_segments(
                                &compiled.path_pattern,
                                request_uri.path(),
                            ),
                            source = %self.source_ref,
                            "json route source returned null; mapping to HTTP 404"
                        );
                        let mut response = (
                            StatusCode::NOT_FOUND,
                            axum::Json(serde_json::json!({ "error": "not found" })),
                        )
                            .into_response();
                        attach_recorded_thread_header(&mut response, thread_id.as_deref())?;
                        Ok(response)
                    } else {
                        tracing::error!(
                            route_id = %compiled.id,
                            method = %request_method,
                            uri = %crate::routes::redaction::redact_secret_segments(
                                &compiled.path_pattern,
                                request_uri.path(),
                            ),
                            source = %self.source_ref,
                            "json route source returned null for a non-GET (mutation) route; returning HTTP 500"
                        );
                        Err(RouteDispatchError::Internal(format!(
                            "json route source '{}' returned null for mutation route '{}' ({})",
                            self.source_ref, compiled.id, request_method
                        )))
                    }
                } else {
                    let mut response = axum::Json(value).into_response();
                    attach_recorded_thread_header(&mut response, thread_id.as_deref())?;
                    Ok(response)
                }
            }
            // invoke_checked guarantees Json; any other variant is already
            // caught as an Internal error by the enforcement layer.
            _ => unreachable!("invoke_checked enforces Json"),
        }
    }
}

fn query_params_to_json(query: Option<&str>) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    let Some(query) = query else {
        return serde_json::Value::Object(map);
    };

    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        map.insert(key.into_owned(), query_value_to_json(&value));
    }

    serde_json::Value::Object(map)
}

fn query_value_to_json(value: &str) -> serde_json::Value {
    if value.eq_ignore_ascii_case("true") {
        serde_json::Value::Bool(true)
    } else if value.eq_ignore_ascii_case("false") {
        serde_json::Value::Bool(false)
    } else if let Ok(n) = value.parse::<u64>() {
        serde_json::Value::Number(n.into())
    } else if (value.starts_with('{') && value.ends_with('}'))
        || (value.starts_with('[') && value.ends_with(']'))
    {
        serde_json::from_str(value).unwrap_or_else(|_| serde_json::Value::String(value.to_string()))
    } else {
        serde_json::Value::String(value.to_string())
    }
}

/// Extract `{name}` capture names from a path template like `/threads/{thread_id}`.
fn extract_path_captures(path: &str) -> Vec<String> {
    let mut captures = Vec::new();
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '{' {
            let mut name = String::new();
            for inner in chars.by_ref() {
                if inner == '}' {
                    break;
                }
                name.push(inner);
            }
            if !name.is_empty() {
                captures.push(name);
            }
        }
    }
    captures
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_engine::route_raw::{RawLimits, RawRequest, RawRequestBody, RawResponseSpec};

    fn make_raw(
        path: &str,
        source: Option<&str>,
        source_config: serde_json::Value,
    ) -> RawRouteSpec {
        RawRouteSpec {
            id: "test-route".into(),
            path: path.into(),
            methods: ["GET".into()].into_iter().collect(),
            auth: "ryeos_signed".into(),
            auth_config: None,
            limits: RawLimits::default(),
            response: RawResponseSpec {
                mode: "json".into(),
                source: source.map(|s| s.into()),
                source_config,
                status: None,
                content_type: None,
                body_b64: None,
                frame_policy: false,
            },
            execute: None,
            request: RawRequest {
                body: RawRequestBody::None,
            },
            source_file: std::path::PathBuf::from("/test/r.yaml"),
            authority: None,
            public: false,
            required_caps: Vec::new(),
        }
    }

    fn api_mode() -> JsonMode {
        JsonMode {
            service_descriptors: crate::handlers::ALL,
            kinds: Arc::new(ryeos_engine::test_support::load_live_kind_registry()),
        }
    }

    fn objects_put_profile_route() -> RawRouteSpec {
        let mut raw = make_raw(
            "/objects/put",
            Some("service:objects/put"),
            serde_json::Value::Null,
        );
        raw.id = "objects/put".into();
        raw.methods = ["POST".into()].into_iter().collect();
        raw.request.body = RawRequestBody::ObjectsPutV1;
        raw.limits.body_bytes_max = 104_857_600;
        raw
    }

    #[test]
    fn objects_put_profile_compiles_only_for_exact_signed_service_tuple() {
        let mode = api_mode();
        assert!(mode.compile(&objects_put_profile_route()).is_ok());
        let mutations: [fn(&mut RawRouteSpec); 6] = [
            |raw: &mut RawRouteSpec| raw.auth = "none".into(),
            |raw: &mut RawRouteSpec| raw.methods = ["GET".into()].into_iter().collect(),
            |raw: &mut RawRouteSpec| raw.path = "/other".into(),
            |raw: &mut RawRouteSpec| raw.response.source = Some("service:threads/get".into()),
            |raw: &mut RawRouteSpec| raw.response.source_config = serde_json::json!({"x":1}),
            |raw: &mut RawRouteSpec| raw.limits.body_bytes_max -= 1,
        ];
        for mutate in mutations {
            let mut raw = objects_put_profile_route();
            mutate(&mut raw);
            assert!(mode.compile(&raw).is_err());
        }
    }

    #[test]
    fn compile_valid_service_ref() {
        let mode = api_mode();
        let raw = make_raw(
            "/threads/{thread_id}",
            Some("service:threads/get"),
            serde_json::json!({ "thread_id": "${path.thread_id}" }),
        );
        let result = mode.compile(&raw);
        assert!(result.is_ok(), "expected Ok, got: {:?}", result.err());
    }

    #[test]
    fn compile_rejects_missing_source() {
        let mode = api_mode();
        let raw = make_raw("/test", None, serde_json::Value::Null);
        let result = mode.compile(&raw);
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("expected error"),
        };
        let msg = format!("{err}");
        assert!(msg.contains("requires `response.source`"), "got: {msg}");
    }

    #[test]
    fn compile_accepts_tool_kind_with_project_path() {
        let mode = api_mode();
        let raw = make_raw(
            "/test",
            Some("tool:ryeos/core/execute"),
            serde_json::json!({ "project_path": "/tmp/test", "parameters": {} }),
        );
        let result = mode.compile(&raw);
        assert!(
            result.is_ok(),
            "tool: with project_path should be accepted, got: {:?}",
            result.err()
        );
    }

    #[test]
    fn compile_accepts_directive_kind_with_project_path() {
        let mode = api_mode();
        let raw = make_raw(
            "/test",
            Some("directive:my/agent"),
            serde_json::json!({ "project_path": "/tmp/test", "parameters": { "input": "val" } }),
        );
        let result = mode.compile(&raw);
        assert!(
            result.is_ok(),
            "directive: with project_path should be accepted, got: {:?}",
            result.err()
        );
    }

    #[test]
    fn compile_accepts_graph_kind_with_project_path() {
        let mode = api_mode();
        let raw = make_raw(
            "/test",
            Some("graph:workflows/approval"),
            serde_json::json!({ "project_path": "/tmp/test", "parameters": {} }),
        );
        let result = mode.compile(&raw);
        assert!(
            result.is_ok(),
            "graph: with project_path should be accepted, got: {:?}",
            result.err()
        );
    }

    #[test]
    fn compile_rejects_tool_without_project_path() {
        let mode = api_mode();
        let raw = make_raw(
            "/test",
            Some("tool:ryeos/core/execute"),
            serde_json::json!({ "parameters": {} }),
        );
        let result = mode.compile(&raw);
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("expected error for missing project_path"),
        };
        let msg = format!("{err}");
        assert!(msg.contains("project_path"), "got: {msg}");
    }

    #[test]
    fn compile_rejects_directive_with_null_source_config() {
        let mode = api_mode();
        let raw = make_raw("/test", Some("directive:my/agent"), serde_json::Value::Null);
        let result = mode.compile(&raw);
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("expected error for null source_config"),
        };
        let msg = format!("{err}");
        assert!(msg.contains("project_path"), "got: {msg}");
    }

    #[test]
    fn compile_rejects_unknown_kind() {
        let mode = api_mode();
        let raw = make_raw(
            "/test",
            Some("fictional:item/path"),
            serde_json::Value::Null,
        );
        let result = mode.compile(&raw);
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("expected error"),
        };
        let msg = format!("{err}");
        assert!(msg.contains("has no admitted kind schema"), "got: {msg}");
    }

    #[test]
    fn compile_rejects_unknown_service() {
        let mode = api_mode();
        let raw = make_raw(
            "/test",
            Some("service:nonexistent/handler"),
            serde_json::Value::Null,
        );
        let result = mode.compile(&raw);
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("expected error"),
        };
        let msg = format!("{err}");
        assert!(msg.contains("no service descriptor found"), "got: {msg}");
    }

    #[test]
    fn compile_rejects_static_fields() {
        use ryeos_engine::route_raw::{RawLimits, RawRequest, RawRequestBody, RawResponseSpec};
        let mode = api_mode();
        let raw = RawRouteSpec {
            id: "test-route".into(),
            path: "/test".into(),
            methods: ["GET".into()].into_iter().collect(),
            auth: "ryeos_signed".into(),
            auth_config: None,
            limits: RawLimits::default(),
            response: RawResponseSpec {
                mode: "json".into(),
                source: Some("service:threads/get".into()),
                source_config: serde_json::json!({ "thread_id": "${path.id}" }),
                status: Some(200),
                content_type: None,
                body_b64: None,
                frame_policy: false,
            },
            execute: None,
            request: RawRequest {
                body: RawRequestBody::None,
            },
            source_file: std::path::PathBuf::from("/test/r.yaml"),
            authority: None,
            public: false,
            required_caps: Vec::new(),
        };
        let result = mode.compile(&raw);
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("expected error"),
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("must not set static-mode fields"),
            "got: {msg}"
        );
    }

    #[test]
    fn compile_rejects_execute_block() {
        use ryeos_engine::route_raw::{
            RawExecute, RawLimits, RawRequest, RawRequestBody, RawResponseSpec,
        };
        let mode = api_mode();
        let raw = RawRouteSpec {
            id: "test-route".into(),
            path: "/test".into(),
            methods: ["GET".into()].into_iter().collect(),
            auth: "ryeos_signed".into(),
            auth_config: None,
            limits: RawLimits::default(),
            response: RawResponseSpec {
                mode: "json".into(),
                source: Some("service:threads/get".into()),
                source_config: serde_json::json!({ "thread_id": "${path.id}" }),
                status: None,
                content_type: None,
                body_b64: None,
                frame_policy: false,
            },
            execute: Some(RawExecute {
                item_ref: "tool:x/y".into(),
                params: serde_json::Value::Null,
            }),
            request: RawRequest {
                body: RawRequestBody::None,
            },
            source_file: std::path::PathBuf::from("/test/r.yaml"),
            authority: None,
            public: false,
            required_caps: Vec::new(),
        };
        let result = mode.compile(&raw);
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("expected error"),
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("must not have a top-level 'execute' block"),
            "got: {msg}"
        );
    }

    #[test]
    fn compile_rejects_undeclared_capture() {
        let mode = api_mode();
        let raw = make_raw(
            "/threads/{thread_id}",
            Some("service:threads/get"),
            serde_json::json!({ "thread_id": "${path.unknown}" }),
        );
        let result = mode.compile(&raw);
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("expected error"),
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("undeclared path capture 'unknown'"),
            "got: {msg}"
        );
    }

    #[test]
    fn query_params_to_json_coerces_expected_scalars() {
        let value = query_params_to_json(Some(
            "kind=tool&space=project&query=ryeos%2Fcore&limit=25&include_shadowed=true",
        ));
        assert_eq!(value["kind"], "tool");
        assert_eq!(value["space"], "project");
        assert_eq!(value["query"], "ryeos/core");
        assert_eq!(value["limit"], 25);
        assert_eq!(value["include_shadowed"], true);
    }

    #[test]
    fn query_params_to_json_accepts_bounded_service_structures() {
        let value = query_params_to_json(Some(
            "cursor=%7B%22mode%22%3A%22live%22%7D&expansions=%5B%7B%22root_id%22%3A%22run%3A1%22%2C%22max_depth%22%3A2%7D%5D",
        ));
        assert_eq!(value["cursor"], serde_json::json!({"mode": "live"}));
        assert_eq!(
            value["expansions"],
            serde_json::json!([{"root_id": "run:1", "max_depth": 2}])
        );
    }

    #[test]
    fn extract_path_captures_works() {
        let caps = extract_path_captures("/threads/{thread_id}/events/{event_id}");
        assert_eq!(caps, vec!["thread_id", "event_id"]);
    }

    #[test]
    fn extract_path_captures_no_captures() {
        let caps = extract_path_captures("/health");
        assert!(caps.is_empty());
    }
}
