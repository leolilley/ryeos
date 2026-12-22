//! Ryeos UI service layer.
//!
//! Browser sessions, `/ui` service handlers, and UI-specific route invokers
//! live here so `ryeos-api` can remain generic HTTP/route substrate.

#[cfg(test)]
extern crate self as ryeos_ui;
pub mod art;
pub mod assets;
pub mod browser_session;
pub mod compiled_binding;
pub mod handlers;
pub mod invokers;
pub mod item_hints;
mod phase_timing;
pub mod seat_auth;
mod seat_project;
mod seat_project_field;
pub mod seat_read_policy;
mod seat_store;
mod seat_stream_policy;
pub mod session_authority;
pub mod session_bus;
pub mod session_surface_policy;
pub mod state;
#[cfg(feature = "test-support")]
pub mod test_support;
pub mod themes;
mod thread_authorization;
pub mod thread_hints;
pub mod transfer_store;

pub use browser_session::{
    BrowserSession, BrowserSessionStore, LaunchContext, SessionSummary, SessionTiming,
};
pub use item_hints::ItemHintFanout;
pub use session_bus::SessionBus;
pub use state::UiState;
pub use thread_hints::ThreadHintFanout;

/// Exact signed UI binding contract served by this daemon build.
///
/// This intentionally has no compatibility range. Launchers must advertise
/// the same revision before the daemon will create a browser session.
pub const UI_BINDING_CONTRACT_REVISION: &str = ryeos_client_base::UI_BINDING_CONTRACT_REVISION;

/// Register UI extensions into the provided registries.
///
/// The daemon calls this during composition to add UI-specific auth
/// verifiers, stream sources, and static asset providers to the generic
/// API registries.
pub fn register_extensions(
    route_extensions: &mut ryeos_api::routes::RouteExtensionRegistry,
    response_modes: &mut ryeos_api::routes::response_modes::ResponseModeRegistry,
    ui: std::sync::Arc<UiState>,
) {
    // Register browser_session auth verifier.
    route_extensions.auth.register(
        "browser_session",
        std::sync::Arc::new(
            invokers::browser_session_invocation::BrowserSessionAuthFactory { ui: ui.clone() },
        ),
    );

    // Register browser-session stream sources + web asset provider.
    response_modes.register_event_stream_source(
        "session_events",
        std::sync::Arc::new(
            invokers::session_events_invocation::SessionEventsSourceFactory { ui: ui.clone() },
        ),
    );
    response_modes.register_event_stream_source(
        "ui_seat_history",
        std::sync::Arc::new(invokers::seat_history_invocation::SeatHistorySourceFactory),
    );
    response_modes.register_event_stream_source(
        "browser_chain_tail",
        std::sync::Arc::new(
            invokers::browser_chain_tail_invocation::BrowserChainTailSourceFactory {
                ui: ui.clone(),
            },
        ),
    );
    response_modes.set_static_asset_provider(
        "embedded_asset",
        std::sync::Arc::new(assets::WebAssetProvider),
    );
    // The signed-picture route: bytes only from verified bundle content, only
    // for hashes the calling session's bindings (or grant set) name.
    response_modes.register(std::sync::Arc::new(art::ArtMode { ui }));
}

// X-90 throwaway: whole-repository timing proof, not for merge.
