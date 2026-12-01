//! Command-registration services: grant caps to an installed bundle, revoke a
//! grant, list the grants, and show the vocabulary a grant may draw from.
//!
//! Every handler judges its caller with the admitted-operator check before it
//! reads or writes any state, whatever capability another key holds. A grant is bound
//! to the publisher the node recorded when it registered the bundle; a bundle
//! with no recorded publisher cannot be granted anything. Caps are always the
//! operator's explicit list: a bundle's own request document is shown, never
//! used to fill the list in.
//!
//! A grant or revocation rebuilds the live command registry and swaps it in
//! (see `ryeos_app::command_registry_swap`); commands already running keep the
//! registry they started under.

use std::sync::Arc;

use anyhow::Result;
use ryeos_app::command_registration_grant::{
    GrantAsk, GrantRefusal, MAX_REVOCATION_REASON_BYTES, build_grant, describe_grants,
    grantable_caps, load_grants,
};
use ryeos_app::command_registry_swap::{RebuildRefusal, RegistryChange, rebuild_command_registry};
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;

fn structured(message: String, status: u16) -> anyhow::Error {
    let code = message
        .split(':')
        .next()
        .unwrap_or("command_registration_refused")
        .to_owned();
    anyhow::Error::new(HandlerError::Structured {
        code: code.clone(),
        status,
        body: json!({ "code": code, "error": message }),
    })
}

fn grant_refusal(refusal: &GrantRefusal) -> anyhow::Error {
    let status = match refusal {
        GrantRefusal::Malformed(_) | GrantRefusal::CapUnknown { .. } => 400,
        GrantRefusal::BundleNotActive { .. } => 409,
        GrantRefusal::PublisherUnknown { .. } => 409,
        GrantRefusal::Store(_) | GrantRefusal::RecordInvalid { .. } => 500,
    };
    structured(refusal.to_string(), status)
}

fn rebuild_refusal(refusal: &RebuildRefusal) -> anyhow::Error {
    match refusal {
        RebuildRefusal::Grants(inner) => grant_refusal(inner),
        RebuildRefusal::UnknownGrant { .. } => structured(refusal.to_string(), 404),
        RebuildRefusal::Build(_) => structured(refusal.to_string(), 409),
        RebuildRefusal::Write(_) => structured(refusal.to_string(), 500),
    }
}

/// An operator fingerprint as `fp:<hex>`.
fn as_fingerprint(who: String) -> String {
    if who.starts_with("fp:") {
        who
    } else {
        format!("fp:{who}")
    }
}

fn policy(state: &AppState) -> Result<&CommandRegistrationAuthority> {
    state.node_policy.require::<CommandRegistrationAuthority>()
}

/// The digest recorded as the receipt of who asked: the signed request's
/// digest when the request arrived signed, else the digest of the request's
/// own fields.
fn request_digest(ctx: &HandlerContext, fields: &Value) -> Result<String> {
    match &ctx.signed_request_digest {
        Some(digest) => Ok(digest.clone()),
        None => Ok(lillux::sha256_hex(&serde_json::to_vec(fields)?)),
    }
}

// ---------------------------------------------------------------------------
// command-registration/grant
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRequest {
    /// The installed bundle's name.
    pub bundle: String,
    /// The caps to grant: explicit and non-empty, each a cap some claim rule
    /// of the policy requires. A single `--cap` arrives as one string.
    #[serde(
        alias = "cap",
        deserialize_with = "ryeos_runtime::scalar_or_vec::deserialize"
    )]
    pub caps: Vec<String>,
    /// Record the digest of the bundle's request document on the grant, as
    /// evidence of what the operator was shown. The document's caps are never
    /// used: `caps` stays the operator's own list.
    #[serde(default)]
    pub request_document: bool,
}

pub async fn handle_grant(
    req: GrantRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let operator = as_fingerprint(ryeos_app::operator_authority::require_admitted_operator(
        &state, &ctx,
    )?);
    if req.caps.is_empty() {
        return Err(structured(
            "command_registration_grant_malformed: a grant names at least one cap, stated \
             explicitly with --cap"
                .to_owned(),
            400,
        ));
    }
    let digest = request_digest(
        &ctx,
        &json!({
            "service": "command-registration/grant",
            "bundle": req.bundle,
            "caps": req.caps,
            "request_document": req.request_document,
        }),
    )?;
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let authority = policy(&state)?;
        let document_digest = if req.request_document {
            let record = state
                .node_config
                .bundles
                .iter()
                .find(|record| record.name == req.bundle)
                .ok_or_else(|| grant_refusal(&GrantRefusal::BundleNotActive {
                    bundle: req.bundle.clone(),
                }))?;
            match ryeos_app::command_registration_request::read_request_document(
                &record.path,
                &req.bundle,
            )? {
                Some(found) => Some(found.digest),
                None => {
                    return Err(structured(
                        format!(
                            "command_registration_request_document_missing: bundle `{}` carries no {}",
                            req.bundle,
                            ryeos_app::command_registration_request::REQUEST_DOCUMENT_PATH
                        ),
                        404,
                    ));
                }
            }
        } else {
            None
        };
        let grant = build_grant(
            authority,
            &state.node_config.bundles,
            &GrantAsk {
                bundle: &req.bundle,
                caps: &req.caps,
                granted_by: &operator,
                request_digest: &digest,
                request_document_digest: document_digest.as_deref(),
            },
        )
        .map_err(|refusal| grant_refusal(&refusal))?;
        let report = rebuild_command_registry(&state, RegistryChange::Grant(grant))
            .map_err(|refusal| rebuild_refusal(&refusal))?;
        Ok(serde_json::to_value(report)?)
    })
    .await?
}

pub const GRANT: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:command-registration/grant",
    endpoint: "command-registration.grant",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.command-registration/grant"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: GrantRequest = crate::handler_error::parse_request(params)?;
            handle_grant(req, ctx, state).await
        })
    },
};

// ---------------------------------------------------------------------------
// command-registration/revoke
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    pub grant_id: String,
    pub reason: String,
}

pub async fn handle_revoke(
    req: RevokeRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let operator = as_fingerprint(ryeos_app::operator_authority::require_admitted_operator(
        &state, &ctx,
    )?);
    let reason = req.reason.trim().to_owned();
    if reason.is_empty() || reason.len() > MAX_REVOCATION_REASON_BYTES {
        return Err(structured(
            format!(
                "command_registration_revoke_reason: a reason of 1 to \
                 {MAX_REVOCATION_REASON_BYTES} bytes is required"
            ),
            400,
        ));
    }
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let report = rebuild_command_registry(
            &state,
            RegistryChange::Revoke {
                grant_id: req.grant_id,
                revoked_by: operator,
                reason,
                now_iso: lillux::time::iso8601_now(),
            },
        )
        .map_err(|refusal| rebuild_refusal(&refusal))?;
        Ok(serde_json::to_value(report)?)
    })
    .await?
}

pub const REVOKE: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:command-registration/revoke",
    endpoint: "command-registration.revoke",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.command-registration/revoke"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: RevokeRequest = crate::handler_error::parse_request(params)?;
            handle_revoke(req, ctx, state).await
        })
    },
};

// ---------------------------------------------------------------------------
// command-registration/list
// ---------------------------------------------------------------------------

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ListRequest {}

pub async fn handle_list(
    _req: ListRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    ryeos_app::operator_authority::require_admitted_operator(&state, &ctx)?;
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let authority = policy(&state)?;
        let grants = load_grants(
            &state.config.app_root,
            &state.identity.signing_key().verifying_key(),
        )
        .map_err(|refusal| grant_refusal(&refusal))?;
        let views = describe_grants(authority, &grants, &state.node_config.bundles)
            .map_err(|refusal| grant_refusal(&refusal))?;
        let void = views.iter().filter(|view| view.void).count();
        Ok(json!({
            "grants": views,
            "count": views.len(),
            "void": void,
        }))
    })
    .await?
}

pub const LIST: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:command-registration/list",
    endpoint: "command-registration.list",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.command-registration/list"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: ListRequest = if params.is_null() {
                ListRequest::default()
            } else {
                crate::handler_error::parse_request(params)?
            };
            handle_list(req, ctx, state).await
        })
    },
};

// ---------------------------------------------------------------------------
// command-registration/policy
// ---------------------------------------------------------------------------

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyRequest {}

pub async fn handle_policy(
    _req: PolicyRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    ryeos_app::operator_authority::require_admitted_operator(&state, &ctx)?;
    let authority = policy(&state)?;
    let rules: Vec<Value> = authority
        .claim_rules
        .iter()
        .map(|rule| {
            json!({
                "claim": { "kind": rule.claim.kind, "value": rule.claim.value },
                "required_caps": rule.required_caps,
            })
        })
        .collect();
    Ok(json!({
        "grantable_caps": grantable_caps(authority),
        "claim_rules": rules,
    }))
}

pub const POLICY: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:command-registration/policy",
    endpoint: "command-registration.policy",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.command-registration/policy"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: PolicyRequest = if params.is_null() {
                PolicyRequest::default()
            } else {
                crate::handler_error::parse_request(params)?
            };
            handle_policy(req, ctx, state).await
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
    use ryeos_node_runtime::node_config_source::BundleRecord;

    const PUBLISHER: &str = "ab";

    fn rule(caps: &[&str]) -> ryeos_runtime::CommandRegistrationRule {
        ryeos_runtime::CommandRegistrationRule {
            claim: ryeos_runtime::CommandRegistrationClaimPattern {
                kind: "command.root".into(),
                value: "demo".into(),
            },
            required_caps: caps.iter().map(|cap| (*cap).to_owned()).collect(),
        }
    }

    /// A test node whose policy has one claim rule requiring `cap.a`, with
    /// two installed bundles: `laned` (a recorded publisher) and `native`
    /// (none). Each bundle is an empty directory under the node's root.
    fn node() -> (tempfile::TempDir, Arc<AppState>) {
        let (tmp, _owner, mut state) = crate::test_support::build_test_state();
        let mut bundles = Vec::new();
        for (name, lane) in [
            (
                "laned",
                Some(ryeos_engine::trust::BundleLane::publication(
                    PUBLISHER.repeat(32),
                    "cd".repeat(32),
                    "ef".repeat(32),
                    "1.0.0",
                )),
            ),
            ("native", None),
        ] {
            let path = state.config.app_root.join(".ryeos/bundles").join(name);
            std::fs::create_dir_all(path.join(".ryeos")).unwrap();
            bundles.push(BundleRecord {
                name: name.to_owned(),
                lane,
                path: path.clone(),
                source_file: path.join("registration.yaml"),
            });
        }
        state.node_config = Arc::new(ryeos_app::node_config::NodeConfigSnapshot {
            stale_bindings: Vec::new(),
            external_execution: Vec::new(),
            runtime_snapshot_production: Vec::new(),
            guest_runtime_materialization: Vec::new(),
            runtime_snapshot_qualification: Vec::new(),
            bundles,
            routes: Vec::new(),
            commands: Vec::new(),
        });
        state.node_policy = Arc::new((*state.node_policy).clone().with_test_record(Arc::new(
            CommandRegistrationAuthority {
                claim_rules: vec![rule(&["cap.a", "cap.b"])],
                system_source_caps: Vec::new(),
                bundle_source_caps: Default::default(),
            },
        )));
        (tmp, Arc::new(state))
    }

    fn operator_context(state: &AppState) -> HandlerContext {
        let operator = ryeos_node_runtime::operator_identity::test_support::load_operator(
            &state.config.app_root,
        )
        .unwrap();
        HandlerContext::new_with_authority(
            operator.principal_id(),
            vec!["*".into()],
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        )
        .with_signed_request_digest(Some("b".repeat(64)))
    }

    fn intruder() -> HandlerContext {
        HandlerContext::new_with_authority(
            format!("fp:{}", "ab".repeat(32)),
            vec!["*".into()],
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        )
    }

    fn code(error: &anyhow::Error) -> String {
        match error.downcast_ref::<HandlerError>() {
            Some(HandlerError::Structured { code, .. }) => code.clone(),
            other => panic!("expected a structured refusal, got {other:?} ({error:#})"),
        }
    }

    fn request(bundle: &str, caps: &[&str]) -> GrantRequest {
        GrantRequest {
            bundle: bundle.to_owned(),
            caps: caps.iter().map(|cap| (*cap).to_owned()).collect(),
            request_document: false,
        }
    }

    #[tokio::test]
    async fn a_grant_swaps_the_registry_and_writes_the_record() {
        let (_tmp, state) = node();
        let before = state.command_registry.current();
        let report = handle_grant(
            request("laned", &["cap.a"]),
            operator_context(&state),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(report["change"], "grant");
        assert_eq!(report["bundle"], "laned");
        assert_eq!(report["running_snapshots_continue"], true);
        // The snapshot taken before the swap is untouched.
        assert!(before.all_commands().is_empty());
        let listed = handle_list(
            ListRequest::default(),
            operator_context(&state),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(listed["count"], 1);
        assert_eq!(listed["void"], 0);
        assert_eq!(
            listed["grants"][0]["grant"]["granted_by"],
            ryeos_node_runtime::operator_identity::test_support::load_operator(
                &state.config.app_root
            )
            .unwrap()
            .principal_id()
        );
        assert_eq!(
            listed["grants"][0]["grant"]["publisher"],
            format!("fp:{}", PUBLISHER.repeat(32))
        );
        assert_eq!(
            listed["grants"][0]["grant"]["request_digest"],
            "b".repeat(64)
        );
    }

    #[tokio::test]
    async fn a_cap_no_claim_rule_requires_is_refused() {
        let (_tmp, state) = node();
        let error = handle_grant(
            request("laned", &["cap.unknown"]),
            operator_context(&state),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(code(&error), "command_registration_cap_unknown");
        assert!(
            load_grants(
                &state.config.app_root,
                &state.identity.signing_key().verifying_key()
            )
            .unwrap()
            .is_empty()
        );
    }

    #[tokio::test]
    async fn a_native_bundle_is_refused_with_the_cure_named() {
        let (_tmp, state) = node();
        let error = handle_grant(
            request("native", &["cap.a"]),
            operator_context(&state),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(code(&error), "command_registration_grant_publisher_unknown");
        assert!(format!("{error:#}").contains("command_registration policy"));
    }

    #[tokio::test]
    async fn a_bundle_outside_the_startup_set_is_refused_as_not_active() {
        let (_tmp, state) = node();
        let error = handle_grant(
            request("pulled-after-start", &["cap.a"]),
            operator_context(&state),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(code(&error), "command_registration_grant_bundle_not_active");
        assert!(format!("{error:#}").contains("activates at the next start"));
        assert!(
            load_grants(
                &state.config.app_root,
                &state.identity.signing_key().verifying_key()
            )
            .unwrap()
            .is_empty()
        );
    }

    #[tokio::test]
    async fn an_empty_cap_list_is_refused() {
        let (_tmp, state) = node();
        let error = handle_grant(
            request("laned", &[]),
            operator_context(&state),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(code(&error), "command_registration_grant_malformed");
    }

    #[tokio::test]
    async fn a_non_operator_key_is_refused_by_every_service() {
        let (_tmp, state) = node();
        assert!(
            handle_grant(request("laned", &["cap.a"]), intruder(), state.clone())
                .await
                .is_err()
        );
        assert!(
            handle_revoke(
                RevokeRequest {
                    grant_id: "a".repeat(64),
                    reason: "x".into(),
                },
                intruder(),
                state.clone()
            )
            .await
            .is_err()
        );
        assert!(
            handle_list(ListRequest::default(), intruder(), state.clone())
                .await
                .is_err()
        );
        assert!(
            handle_policy(PolicyRequest::default(), intruder(), state.clone())
                .await
                .is_err()
        );
        assert!(
            load_grants(
                &state.config.app_root,
                &state.identity.signing_key().verifying_key()
            )
            .unwrap()
            .is_empty()
        );
    }

    #[tokio::test]
    async fn a_revoke_of_an_unknown_grant_is_refused() {
        let (_tmp, state) = node();
        let error = handle_revoke(
            RevokeRequest {
                grant_id: "a".repeat(64),
                reason: "not wanted".into(),
            },
            operator_context(&state),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(code(&error), "command_registry_rebuild_unknown_grant");
    }

    #[tokio::test]
    async fn the_policy_names_the_grantable_caps() {
        let (_tmp, state) = node();
        let shown = handle_policy(
            PolicyRequest::default(),
            operator_context(&state),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(shown["grantable_caps"], json!(["cap.a", "cap.b"]));
    }
}
