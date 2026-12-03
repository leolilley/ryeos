//! `ui.ryeos.principal.extensions` — the events the node pinned on the
//! caller's own request to extend their principal record, since an operator
//! last pinned it.
//!
//! The person sees every self-extension of their own record: revokes first,
//! each row naming the key that submitted it. A revoke or retire row states
//! what the pin did to the key's grants and bound sessions and what it did to
//! the key's past signatures. The read covers only the pinned records in which
//! the caller's own key is active, or which are the caller's own principal;
//! it reads no other principal's record.

use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use serde_json::{Value, json};

use lillux::crypto::VerifyingKey;
use ryeos_api::registry::ServiceDescriptor;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;
use ryeos_engine::trust::{
    PrincipalEventKind, PrincipalKeyState, load_principal_pins, unconfirmed_extension_events,
};
use ryeos_executor::executor::ServiceAvailability;

/// What a pinned revoke did, in the two-state wording for past signatures.
const REVOKED_TEXT: &str = "grants and bound sessions of this key ended; statements it signed \
     stand only for digests the record vouches for";
/// What a pinned retire did.
const RETIRED_TEXT: &str = "grants of this key ended and its bound sessions end at their next \
     request; statements it signed before stand";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionsRequest {}

fn kind_name(kind: PrincipalEventKind) -> &'static str {
    match kind {
        PrincipalEventKind::AddKey => "add_key",
        PrincipalEventKind::RetireKey => "retire_key",
        PrincipalEventKind::RevokeKey => "revoke_key",
        PrincipalEventKind::Vouch => "vouch",
    }
}

/// The rows for the principal records `caller` (`fp:<hex>` or a principal id)
/// speaks for, read fresh from the node's pin store.
pub fn extension_rows(
    app_root: &Path,
    node_key: &VerifyingKey,
    caller: &str,
) -> Result<Vec<Value>> {
    let bare = caller.strip_prefix("fp:").unwrap_or(caller);
    let key = format!("fp:{bare}");
    let mut rows = Vec::new();
    for pin in load_principal_pins(app_root, node_key)? {
        let own = pin.principal.to_string() == caller
            || pin.record.key_state(&key) == Some(PrincipalKeyState::Active);
        if !own {
            continue;
        }
        for event in unconfirmed_extension_events(app_root, node_key, &pin.record)? {
            let effect = match event.kind {
                PrincipalEventKind::RevokeKey => REVOKED_TEXT,
                PrincipalEventKind::RetireKey => RETIRED_TEXT,
                _ => "",
            };
            rows.push(json!({
                "id": format!("{}#{}", pin.principal, event.seq),
                "parent": Value::Null,
                "principal": pin.principal.to_string(),
                "seq": event.seq,
                "kind": kind_name(event.kind),
                "subject": event.subject,
                "submitted_by": event.submitted_by,
                "effect_text": effect,
            }));
        }
    }
    Ok(rows)
}

pub async fn handle_extensions(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let caller = crate::seat_auth::require_seat_caller(&ctx, &state)?;
    let _request: ExtensionsRequest = serde_json::from_value(params)
        .map_err(|error| HandlerError::BadRequest(format!("invalid request: {error}")))?;
    let rows = extension_rows(
        &state.config.app_root,
        &state.identity.signing_key().verifying_key(),
        caller.principal_id(),
    )?;
    Ok(json!({ "schema": 1, "rows": rows }))
}

pub const EXTENSIONS_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/ryeos-ui/principal/extensions",
    endpoint: "ui.ryeos.principal.extensions",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &[],
    handler: |params, ctx, state| {
        Box::pin(async move { handle_extensions(params, ctx, state).await })
    },
};

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_engine::trust::{
        extend_principal_pin, principal_record_for_tests, write_principal_pin,
    };

    fn key(seed: u8) -> lillux::crypto::SigningKey {
        lillux::crypto::SigningKey::from_bytes(&[seed; 32])
    }

    fn fp(key: &lillux::crypto::SigningKey) -> String {
        format!(
            "fp:{}",
            lillux::signature::compute_fingerprint(&key.verifying_key())
        )
    }

    #[test]
    fn principal_record_extend_ui_row_shows_an_added_revoke_with_its_key() {
        const ADD: PrincipalEventKind = PrincipalEventKind::AddKey;
        let (root, k2, k3, node) = (key(1), key(2), key(3), key(9));
        let app_root = tempfile::TempDir::new().unwrap();
        let digest = |n: u8| lillux::sha256_hex(&[n]);
        let pinned = principal_record_for_tests(&root, &[(ADD, &root, &k2), (ADD, &root, &k3)]);
        write_principal_pin(app_root.path(), &node, &pinned, &digest(1)).unwrap();
        let extended = principal_record_for_tests(
            &root,
            &[
                (ADD, &root, &k2),
                (ADD, &root, &k3),
                (PrincipalEventKind::RevokeKey, &k2, &k3),
            ],
        );
        extend_principal_pin(
            app_root.path(),
            &node,
            &extended,
            &fp(&k2),
            None,
            &digest(2),
        )
        .unwrap();

        // The person's own key sees the row: a revoke, the revoked key, the
        // submitting key, and what the pin did.
        let rows = extension_rows(app_root.path(), &node.verifying_key(), &fp(&k2)).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["kind"], "revoke_key");
        assert_eq!(rows[0]["subject"], fp(&k3));
        assert_eq!(rows[0]["submitted_by"], fp(&k2));
        assert_eq!(rows[0]["effect_text"], REVOKED_TEXT);

        // A key the record does not hold sees nothing of it.
        let stranger = key(50);
        let rows = extension_rows(app_root.path(), &node.verifying_key(), &fp(&stranger)).unwrap();
        assert!(rows.is_empty());

        // The operator's pin of the confirmed head clears the rows.
        write_principal_pin(app_root.path(), &node, &extended, &digest(3)).unwrap();
        let rows = extension_rows(app_root.path(), &node.verifying_key(), &fp(&k2)).unwrap();
        assert!(rows.is_empty());
    }
}
