//! The UI project registry's rows are named by the project's identity and the
//! checkout id its node registration minted, never by an id of the UI's own
//! and never by a path. A row's root is read from the registration each time
//! the registry is loaded, so a moved folder is the same row at its new path;
//! a row no registration holds any more is not listed.

use std::path::Path;

use anyhow::Result;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::project_registry::{LoadedRegistration, load_registrations};
use ryeos_app::state::AppState;
use ryeos_node_runtime::item_revision::CheckoutKeys;

/// The path of the checkout `key` names, from `registrations`.
pub(crate) fn root_of(registrations: &[LoadedRegistration], key: &str) -> Option<String> {
    let (identity, id) = key.rsplit_once('/')?;
    registrations.iter().find_map(|loaded| {
        if loaded.registration.identity.to_string() != identity {
            return None;
        }
        loaded
            .registration
            .checkouts
            .iter()
            .find(|checkout| checkout.id == id)
            .map(|checkout| checkout.path.display().to_string())
    })
}

pub(crate) fn registrations(state: &AppState) -> Result<Vec<LoadedRegistration>> {
    load_registrations(&state.config.app_root, state.identity.verifying_key())
}

/// The row key of the registered checkout at `canonical`, or the typed
/// refusal `project_not_registered` when no registration holds it.
pub(crate) fn key_for_registered_checkout(state: &AppState, canonical: &Path) -> Result<String> {
    let keys = ryeos_app::project_registry::RegistryKeys::new(
        &state.config.app_root,
        state.identity.verifying_key().clone(),
    );
    let key = keys.key_for(canonical)?;
    if !key.is_registered() {
        return Err(HandlerError::Structured {
            code: "project_not_registered".into(),
            status: 409,
            body: serde_json::json!({
                "code": "project_not_registered",
                "error": "no node registration holds this folder; register it with `ryeos project register`, then add it again",
            }),
        }
        .into());
    }
    Ok(key.to_string())
}
