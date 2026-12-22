//! ryeos-client-base — Platform-neutral TUI model, layout, views, text surfaces,
//! animation, reducers, and frame construction.
//!
//! This crate must not depend on crossterm, tokio, hyper, ryeos-cli,
//! wasm-bindgen, or any platform-specific I/O.

pub mod art;
pub mod diagnostic;
pub mod effective_surface;
pub mod ids;
pub mod layout;
pub mod layout_table;
pub mod presentation;
pub mod signature_wording;
pub mod surface;
pub mod text_surface;
pub mod theme;
pub mod theme_preference;
pub mod ui;
pub mod view_set;

/// Exact signed UI binding contract understood by this client build.
///
/// Daemon, signed content, web, and terminal cut over together. There is no
/// compatibility parser: a session advertising any other revision is refused
/// before embedded view bindings are decoded or source effects are emitted.
pub const UI_BINDING_CONTRACT_REVISION: &str = "ryeos.ui.binding.v19";

// X-90 throwaway: whole-repository timing proof, not for merge.
