pub mod abs_path;
pub(crate) mod caller_check;
pub mod compile;
pub mod dispatcher;
pub mod interpolation;
pub mod invocation;
pub mod invokers;
pub mod launch;
pub mod limits;
pub mod matcher;
pub mod parsed_ref;
pub mod public_address_limits;
pub mod public_limits;
pub mod redaction;
pub mod response_modes;
pub mod route_authority;
pub mod route_caps;
pub mod secret_floor_gate;
pub mod stream_envelope;
pub mod webhook_dedupe;
use std::collections::HashMap;
use std::sync::Arc;

use axum::http::Method;

use crate::route_error::RouteConfigError;
use compile::CompiledRoute;
use invokers::AuthInvokerRegistry;
use matcher::PathMatcher;
use response_modes::ResponseModeRegistry;
use ryeos_engine::route_raw::RawRouteSpec;

#[derive(Clone)]
pub struct RouteExtensionRegistry {
    pub auth: AuthInvokerRegistry,
}

impl Default for RouteExtensionRegistry {
    fn default() -> Self {
        Self::with_api_builtins()
    }
}

impl RouteExtensionRegistry {
    pub fn with_api_builtins() -> Self {
        Self {
            auth: AuthInvokerRegistry::with_api_builtins(),
        }
    }
}

pub struct RouteTable {
    matcher: PathMatcher,
    pub all: Vec<Arc<CompiledRoute>>,
    pub fingerprint: String,
}

impl RouteTable {
    /// The fixed principals of this table's handler routes that declare the
    /// operator vault: what the node's route-handler registry is replaced
    /// with each time this table is installed.
    pub fn operator_vault_route_handlers(
        &self,
    ) -> Vec<ryeos_app::route_handler_principal::RouteHandlerPrincipal> {
        self.all
            .iter()
            .filter_map(|route| route.response_mode.operator_vault_route_handler())
            .collect()
    }
}

impl std::fmt::Debug for RouteTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteTable")
            .field("route_count", &self.all.len())
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

impl RouteTable {
    pub fn match_request(
        &self,
        method: &Method,
        path: &str,
    ) -> Option<(Arc<CompiledRoute>, HashMap<String, String>)> {
        self.matcher.match_request(method, path)
    }

    /// Methods a path accepts regardless of the request method (for 405 vs 404).
    pub fn allowed_methods_for_path(&self, path: &str) -> Vec<Method> {
        self.matcher.allowed_methods_for_path(path)
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

/// Project a built route table into the diagnostic snapshot shape
/// published into `AppState::extensions` at boot (see
/// `ryeos_app::route_diagnostics`) for `service:system/routes`.
pub fn route_diagnostic_entries(
    table: &RouteTable,
) -> Vec<ryeos_app::route_diagnostics::RouteDiagnosticEntry> {
    table
        .all
        .iter()
        .map(|r| ryeos_app::route_diagnostics::RouteDiagnosticEntry {
            id: r.id.clone(),
            methods: r.methods.iter().map(|m| m.to_string()).collect(),
            path: r.path_pattern.clone(),
            source_file: r.source_file.display().to_string(),
            response_mode: r.raw_response.response.mode.clone(),
            response_source: r.raw_response.response.source.clone(),
            concurrent_max: r.limits.concurrent_max,
        })
        .collect()
}

pub fn build_route_table(
    raw_routes: &[RawRouteSpec],
    mode_registry: &ResponseModeRegistry,
) -> Result<RouteTable, Vec<RouteConfigError>> {
    build_route_table_with_extensions(
        raw_routes,
        mode_registry,
        &RouteExtensionRegistry::default(),
    )
}

pub fn build_route_table_with_extensions(
    raw_routes: &[RawRouteSpec],
    mode_registry: &ResponseModeRegistry,
    extensions: &RouteExtensionRegistry,
) -> Result<RouteTable, Vec<RouteConfigError>> {
    let mut errors: Vec<RouteConfigError> = Vec::new();
    let mut compiled: Vec<Arc<CompiledRoute>> = Vec::new();
    let mut seen_ids: HashMap<String, String> = HashMap::new();

    for raw in raw_routes {
        if let Some(first_source) = seen_ids.get(&raw.id) {
            errors.push(RouteConfigError::DuplicateRouteId {
                id: raw.id.clone(),
                first_source: first_source.clone(),
                second_source: raw.source_file.display().to_string(),
            });
            continue;
        }
        seen_ids.insert(raw.id.clone(), raw.source_file.display().to_string());

        let methods: Result<Vec<Method>, _> = raw
            .methods
            .iter()
            .map(|m| {
                m.parse::<Method>()
                    .map_err(|_| RouteConfigError::InvalidMethods {
                        id: raw.id.clone(),
                        reason: format!("unknown HTTP method '{m}'"),
                    })
            })
            .collect();

        let methods = match methods {
            Ok(m) => m,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };

        if methods.is_empty() {
            errors.push(RouteConfigError::InvalidMethods {
                id: raw.id.clone(),
                reason: "methods list is empty".to_string(),
            });
            continue;
        }

        // Note: /health and /execute were previously reserved as explicit
        // axum Router.route() registrations. In v0.4.0 they are ordinary
        // data-driven routes served through the route table, so no path
        // reservation is needed.

        if let Err(e) = route_authority::validate_route_authority(raw) {
            errors.push(e);
            continue;
        }

        // Compile auth invoker (no registry lookup).
        let auth_invoker = match invokers::compile_auth_invoker_with_registry(
            &raw.auth,
            raw.auth_config.as_ref(),
            &raw.id,
            &extensions.auth,
        ) {
            Ok(a) => a,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };

        let mode = match mode_registry.get(&raw.response.mode) {
            Some(m) => m,
            None => {
                errors.push(RouteConfigError::UnknownResponseMode {
                    id: raw.id.clone(),
                    name: raw.response.mode.clone(),
                });
                continue;
            }
        };

        if raw.response.frame_policy && !mode.carries_frame_policy() {
            errors.push(RouteConfigError::InvalidResponseSpec {
                id: raw.id.clone(),
                mode: raw.response.mode.clone(),
                reason: "`frame_policy` is only valid on a static or browser_launch response"
                    .into(),
            });
            continue;
        }

        if let Err(e) = route_caps::validate_route_caps(raw, mode.reaches_no_service()) {
            errors.push(e);
            continue;
        }

        let compiled_mode = match mode.compile(raw) {
            Ok(m) => m,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };

        if raw.limits.timeout_ms == 0 && !mode.allows_zero_timeout() {
            errors.push(RouteConfigError::InvalidLimits {
                id: raw.id.clone(),
                reason: format!(
                    "timeout_ms = 0 is only valid when the response mode explicitly permits disabling the dispatcher timeout; mode `{}` does not allow it",
                    raw.response.mode
                ),
            });
            continue;
        }

        compiled.push(Arc::new(CompiledRoute {
            id: raw.id.clone(),
            source_file: raw.source_file.clone(),
            path_pattern: raw.path.clone(),
            methods,
            auth_invoker,
            limits: compile::CompiledLimits {
                body_bytes_max: raw.limits.body_bytes_max,
                timeout_ms: raw.limits.timeout_ms,
                concurrent_max: raw.limits.concurrent_max,
            },
            response_mode: compiled_mode,
            raw_response: raw.clone(),
            semaphore: Arc::new(tokio::sync::Semaphore::new(
                raw.limits.concurrent_max as usize,
            )),
        }));
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let matcher = PathMatcher::new(compiled.clone()).map_err(|e| vec![e])?;

    let fingerprint = {
        let mut ids: Vec<&str> = compiled.iter().map(|r| r.id.as_str()).collect();
        ids.sort();
        lillux::cas::sha256_hex(ids.join(",").as_bytes())
    };

    Ok(RouteTable {
        matcher,
        all: compiled,
        fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_engine::route_raw::{
        RawLimits, RawRequest, RawRequestBody, RawResponseSpec, RawRouteSpec,
    };

    fn make_raw(id: &str, path: &str, methods: &[&str], auth: &str, mode: &str) -> RawRouteSpec {
        RawRouteSpec {
            id: id.to_string(),
            path: path.to_string(),
            methods: methods.iter().map(|s| s.to_string()).collect(),
            auth: auth.to_string(),
            auth_config: None,
            limits: RawLimits {
                body_bytes_max: 0,
                ..RawLimits::default()
            },
            response: RawResponseSpec {
                mode: mode.to_string(),
                source: None,
                source_config: serde_json::Value::Null,
                status: Some(200),
                content_type: Some("text/plain".to_string()),
                body_b64: Some("aGVsbG8=".to_string()),
                frame_policy: false,
            },
            execute: None,
            request: RawRequest {
                body: RawRequestBody::None,
            },
            source_file: std::path::PathBuf::from(format!("/test/{id}.yaml")),
            authority: None,
            required_caps: if mode == "static" {
                vec![format!("ryeos.serve.route.{id}")]
            } else {
                Vec::new()
            },
        }
    }

    fn build_table(raws: &[RawRouteSpec]) -> Result<RouteTable, Vec<RouteConfigError>> {
        let mode_registry = ResponseModeRegistry::with_builtins(Arc::new(
            ryeos_engine::kind_registry::KindRegistry::empty(),
        ));
        build_route_table(raws, &mode_registry)
    }

    #[test]
    fn single_valid_route() {
        let raw = make_raw("r1", "/api/test", &["GET"], "none", "static");
        let table = build_table(&[raw]).unwrap();
        assert_eq!(table.all.len(), 1);
        let (route, caps) = table.match_request(&Method::GET, "/api/test").unwrap();
        assert_eq!(route.id, "r1");
        assert!(caps.is_empty());
    }

    #[test]
    fn duplicate_id_rejected() {
        let r1 = make_raw("r1", "/a", &["GET"], "none", "static");
        let r2 = make_raw("r1", "/b", &["GET"], "none", "static");
        let err = build_table(&[r1, r2]).unwrap_err();
        assert_eq!(err.len(), 1);
        let msg = format!("{}", err[0]);
        assert!(msg.contains("duplicate route id"), "got: {msg}");
    }

    #[test]
    fn hook_prefix_allowed_for_config_routes() {
        // A keyless static route serves GET only; the path prefix is what is tested.
        let raw = make_raw("r1", "/hook/stripe", &["GET"], "none", "static");
        let table =
            build_table(&[raw]).expect("/hook/* must be admitted by the route table builder");
        assert_eq!(table.all.len(), 1);
    }

    #[test]
    fn fingerprint_is_deterministic() {
        let raw = make_raw("r1", "/a", &["GET"], "none", "static");
        let t1 = build_table(std::slice::from_ref(&raw)).unwrap();
        let t2 = build_table(&[raw]).unwrap();
        assert_eq!(t1.fingerprint, t2.fingerprint);
    }

    #[test]
    fn compiled_route_carries_semaphore_with_concurrent_max_permits() {
        let raw = make_raw("r1", "/api/test", &["GET"], "none", "static");
        let concurrent_max = raw.limits.concurrent_max;
        let table = build_table(&[raw]).unwrap();
        let route = &table.all[0];
        assert_eq!(route.semaphore.available_permits(), concurrent_max as usize);
    }
}
