//! ryeos-api: HTTP route table, service handlers, remote outbound client,
//! and the API-side daemon state.
//!
//! Owns the `ApiState` (router state), the compiled route table, response
//! modes, invokers, per-endpoint service handlers, the daemon-side
//! `ServiceRegistry` builder, and the remote-daemon client.

/// Owner token carried by the secure temporaries this crate publishes.
pub(crate) const API_TEMP_PURPOSE: lillux::TempPurpose = lillux::TempPurpose::new("api");

#[cfg(test)]
extern crate self as ryeos_api;

pub mod api_state;
pub mod auth;
pub(crate) mod authority_log_trim;
pub mod client_gone;
pub(crate) mod diff_side;
pub mod handler_context;
pub mod handler_error;
pub mod handlers;
pub(crate) mod line_diff;
pub mod machine_declaration;
pub mod maintenance;
pub mod maintenance_park;
pub mod objects_read_scope;
pub mod operator_socket;
pub mod owner_filter;
pub mod owner_resolvers;
pub mod project_deploy;
pub(crate) mod project_namespace;
pub(crate) mod project_tree_read;
pub mod published;
pub mod publisher_server;
pub mod read_envelope;
pub mod registry;
pub mod registry_pin;
pub mod remote;
pub mod route_error;
pub mod routes;
pub mod schedule_admission;
pub mod scheduler_selection;
pub(crate) mod signature_check;
pub mod surface_views;
#[cfg(feature = "test-support")]
pub mod test_support;
pub mod thread_inspection;
pub mod timeline_host;
pub mod value_resolvers;

pub use api_state::ApiState;
pub use registry::{RawHandlerFn, ServiceAvailability, ServiceDescriptor, build_service_registry};

/// Build the axum router for the API surface.
///
/// All requests are dispatched through the route-table fallback; per-route
/// auth/invocation/response-mode is compiled from `NodeConfigSnapshot.routes`.
pub fn build_router(state: ApiState) -> axum::Router {
    axum::Router::new()
        .fallback(routes::dispatcher::route_dispatcher)
        .with_state(state)
}
