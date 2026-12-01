//! A visitor's consent to a program: describe it, grant it, withdraw it.
//!
//! * `ui.program.consent.describe` is a node read. It returns the consent
//!   document the daemon builds for a bundle, both digests, whether the
//!   bundle's publisher is a listed first-party publisher, the visitor's
//!   consent state, and the signed wording a client draws it with. Through a
//!   browser session it answers only for a bundle the session's binding drew
//!   a consent widget for, which the daemon fixed.
//! * `ui.consent.grant` stores a record. It accepts only a request signed by
//!   the very key that signed the record; a browser session can never reach
//!   it. The record is verified afresh and both digests are recomputed before
//!   anything is written.
//! * `ui.consent.withdraw` deletes a record. It only narrows, so it needs no
//!   signature: a browser session reaches it through the withdraw act the
//!   daemon bound on its consent widget, for that widget's bundle only, and a
//!   signed caller reaches it for its own record.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use ryeos_api::registry::ServiceDescriptor;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

use crate::program_consent::{
    ConsentRefusal, ConsentState, CurrentProgram, DESCRIPTION_CONTRACT, SignedProgramConsent,
};

pub const WORDING_CONTRACT: &str = "ryeos.ui.program_consent_wording.v1";
pub const WORDING_CONFIG_REF: &str = "config:ryeos/ui/program-consent-wording";
const WORDING_CONFIG_PATH: &str = "ryeos/ui/program-consent-wording.yaml";

/// The signed words a client draws a consent widget with: a label per field,
/// a line per consent state and a line per stale reason. A client shows the
/// bare field name, state or reason code for anything not listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentWording {
    pub labels: BTreeMap<String, String>,
    pub states: BTreeMap<String, String>,
    pub reasons: BTreeMap<String, String>,
}

/// Parse and check a verified wording config body. The envelope fields are
/// dropped first; any other unknown field and any empty line are refused.
pub fn wording_from_config(mut value: Value) -> Result<ConsentWording, String> {
    let Some(object) = value.as_object_mut() else {
        return Err("program consent wording is not a mapping".into());
    };
    for envelope in ["category", "version", "description"] {
        object.remove(envelope);
    }
    let wording: ConsentWording = serde_json::from_value(value)
        .map_err(|error| format!("program consent wording: {error}"))?;
    let lines = wording
        .labels
        .values()
        .chain(wording.states.values())
        .chain(wording.reasons.values());
    for line in lines {
        if line.trim().is_empty() {
            return Err("program consent wording has an empty line".into());
        }
    }
    Ok(wording)
}

/// The signed wording, or `None` when it is not installed or does not
/// verify, in which case a client shows the bare names.
fn load_wording(state: &AppState) -> Option<Value> {
    let value =
        super::ui_attention::load_signed_config(state, WORDING_CONFIG_PATH, WORDING_CONFIG_REF)
            .ok()?;
    let wording = wording_from_config(value).ok()?;
    let mut response = serde_json::to_value(wording).ok()?;
    response["schema_version"] = json!(WORDING_CONTRACT);
    Some(response)
}

/// The visitor a consent read or withdrawal speaks for. Through a browser
/// session it is the binding's principal, and only for a bundle the binding
/// drew a consent widget for; otherwise it is a verified signed caller.
fn consent_principal(
    ctx: &HandlerContext,
    bundle: &str,
) -> std::result::Result<String, HandlerError> {
    if let Some(attachment) = crate::seat_auth::compiled_ui_attachment() {
        let binding = &attachment.compiled_binding.binding;
        if !binding
            .consent_widgets
            .values()
            .any(|bound| bound == bundle)
        {
            return Err(ConsentRefusal::NotBound {
                bundle: bundle.to_owned(),
            }
            .into_handler_error());
        }
        return Ok(binding.principal_id.clone());
    }
    if ctx.fingerprint.starts_with("session:") {
        return Err(HandlerError::Forbidden(
            "browser consent access requires a compiled binding coordinate".into(),
        ));
    }
    signed_fingerprint(ctx)
}

/// The `fp:` principal of a verified signed caller that was not forwarded
/// by another node.
fn signed_fingerprint(ctx: &HandlerContext) -> std::result::Result<String, HandlerError> {
    ctx.require_verified()?;
    if ctx.delegated_via.is_some() || ctx.authenticated_origin_site_id.is_some() {
        return Err(HandlerError::Forbidden(
            "consent is given and withdrawn on the visitor's own node only".into(),
        ));
    }
    ctx.fingerprint
        .strip_prefix("fp:")
        .filter(|fingerprint| lillux::valid_hash(fingerprint))
        .map(|_| ctx.fingerprint.clone())
        .ok_or_else(|| HandlerError::Forbidden("the caller is not a fingerprinted key".into()))
}

/// Refuse anything but a request that arrived signed by its caller's own
/// key: never a browser session, never a compiled UI dispatch, never a
/// forwarded request.
fn require_signed_request(ctx: &HandlerContext) -> std::result::Result<String, HandlerError> {
    let through_session = crate::seat_auth::compiled_ui_attachment().is_some()
        || ctx.fingerprint.starts_with("session:");
    if through_session || !ctx.verified || ctx.signed_request_digest.is_none() {
        return Err(ConsentRefusal::NeedsSignedRequest.into_handler_error());
    }
    signed_fingerprint(ctx).map_err(|_| ConsentRefusal::NeedsSignedRequest.into_handler_error())
}

/// The program as the current generation has it, read without any project.
fn recompute(
    ctx: &HandlerContext,
    state: &AppState,
    bundle: &str,
) -> std::result::Result<CurrentProgram, anyhow::Error> {
    let prepared =
        super::ui_invocations_dispatch::prepare_item_ref(ctx, state, &state.config.app_root, None)?;
    prepared.exec_ctx.engine.with_checked_bundle_generation(
        |generation| -> Result<CurrentProgram> {
            Ok(crate::program_consent::current_program(
                generation, &prepared, bundle,
            )?)
        },
    )
}

// ---------------------------------------------------------------------------
// ui.program.consent.describe
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescribeRequest {
    pub bundle: String,
}

pub async fn handle_describe(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let request: DescribeRequest = ryeos_app::handler_error::parse_request(params)?;
    let principal_id = consent_principal(&ctx, &request.bundle)?;
    let program = recompute(&ctx, &state, &request.bundle)?;
    let consent = crate::program_consent::consent_state(&state, &principal_id, &program)?;
    let program_authority = state.node_policy.require::<
        ryeos_node_runtime::node_policy::sections::ui_program_authority::UiProgramAuthorityPolicy,
    >()?;
    let publisher = &program.document.publisher_fingerprint;
    let first_party = program_authority
        .first_party_publishers
        .iter()
        .any(|listed| listed == publisher)
        && state.engine.signer_is_active(publisher);
    Ok(json!({
        "schema_version": DESCRIPTION_CONTRACT,
        "document": program.document,
        "consent_digest": program.consent_digest,
        "manifest_digest": program.manifest_digest,
        "first_party": first_party,
        "node": state.identity.principal_id(),
        "consent": consent,
        "wording": load_wording(&state),
    }))
}

pub const DESCRIBE_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/program/consent/describe",
    endpoint: "ui.program.consent.describe",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &[],
    handler: |params, ctx, state| {
        Box::pin(async move { handle_describe(params, ctx, state).await })
    },
};

// ---------------------------------------------------------------------------
// ui.consent.grant
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRequest {
    pub record: SignedProgramConsent,
}

pub async fn handle_grant(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let signer = require_signed_request(&ctx)?;
    let request: GrantRequest = ryeos_app::handler_error::parse_request(params)?;
    if request.record.body.signer != signer {
        return Err(ConsentRefusal::WrongSigner.into_handler_error().into());
    }
    let program = recompute(&ctx, &state, &request.record.body.bundle)?;
    crate::program_consent::store_record(&state, &signer, &request.record, &program).await?;
    Ok(json!({
        "bundle": program.document.bundle,
        "consent_digest": program.consent_digest,
        "manifest_digest": program.manifest_digest,
        "consent": ConsentState::Current,
    }))
}

pub const GRANT_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/consent/grant",
    endpoint: "ui.consent.grant",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &[],
    handler: |params, ctx, state| Box::pin(async move { handle_grant(params, ctx, state).await }),
};

// ---------------------------------------------------------------------------
// ui.consent.withdraw
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithdrawRequest {
    pub bundle: String,
}

pub async fn handle_withdraw(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let request: WithdrawRequest = ryeos_app::handler_error::parse_request(params)?;
    let principal_id = consent_principal(&ctx, &request.bundle)?;
    let path = crate::program_consent::record_path(&state, &principal_id, &request.bundle)
        .map_err(ConsentRefusal::into_handler_error)?;
    let resolver = ryeos_app::principal::HostedPrincipalResolver::for_app_root(
        &state.config.app_root,
        &state.engine.trust_store,
    );
    let _store = ryeos_app::principal::PrincipalStore::locked_with(&resolver, &principal_id)
        .await
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    let withdrawn = match std::fs::remove_file(&path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(HandlerError::Internal(format!(
                "remove consent record {}: {error}",
                path.display()
            ))
            .into());
        }
    };
    Ok(json!({
        "bundle": request.bundle,
        "withdrawn": withdrawn,
        "consent": ConsentState::None,
    }))
}

pub const WITHDRAW_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/consent/withdraw",
    endpoint: "ui.consent.withdraw",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &[],
    handler: |params, ctx, state| {
        Box::pin(async move { handle_withdraw(params, ctx, state).await })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    fn shipped() -> Value {
        let path = ryeos_engine::test_support::workspace_root()
            .join("bundles/ryeos-ui/.ryeos/config/ryeos/ui/program-consent-wording.yaml");
        serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn the_shipped_wording_reads_and_names_every_state_and_reason() {
        let wording = wording_from_config(shipped()).unwrap();
        for state in ["none", "current", "stale"] {
            assert!(wording.states.contains_key(state), "{state}");
        }
        for reason in [
            "publisher_changed",
            "manifest_changed",
            "consent_document_changed",
            "node_changed",
            "signature_invalid",
            "signer_not_granted",
            "signer_not_active_for_owner",
            "principal_space_unresolved",
        ] {
            assert!(wording.reasons.contains_key(reason), "{reason}");
        }
    }

    #[test]
    fn an_empty_line_or_a_stray_field_is_refused() {
        let mut empty = shipped();
        empty["labels"]["bundle"] = json!("  ");
        assert!(wording_from_config(empty).is_err());
        let mut stray = shipped();
        stray["colour"] = json!("red");
        assert!(wording_from_config(stray).is_err());
    }

    fn signed_ctx(digest: Option<&str>) -> HandlerContext {
        HandlerContext::new(format!("fp:{}", "ab".repeat(32)), Vec::new(), true)
            .with_signed_request_digest(digest.map(str::to_owned))
    }

    #[test]
    fn a_grant_from_a_session_token_or_an_unsigned_context_is_refused_typed() {
        let session = HandlerContext::new("session:abc".to_owned(), Vec::new(), false);
        let refusal = require_signed_request(&session).unwrap_err();
        assert!(
            matches!(&refusal, HandlerError::Structured { code, .. } if code == "program_consent_needs_signed_request"),
            "{refusal:?}"
        );
        // A context that names a key but arrived without a signed request,
        // as a compiled UI dispatch builds one, is refused the same way.
        let refusal = require_signed_request(&signed_ctx(None)).unwrap_err();
        assert!(
            matches!(&refusal, HandlerError::Structured { code, .. } if code == "program_consent_needs_signed_request"),
            "{refusal:?}"
        );
        assert_eq!(
            require_signed_request(&signed_ctx(Some(&"cd".repeat(32)))).unwrap(),
            format!("fp:{}", "ab".repeat(32))
        );
    }

    #[test]
    fn a_session_caller_reads_no_consent_without_a_bound_widget() {
        let session = HandlerContext::new("session:abc".to_owned(), Vec::new(), false);
        assert!(consent_principal(&session, "demo").is_err());
    }
}
