//! `remote/push` — push project content to a remote node.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::registry::ServiceDescriptor;
use crate::remote::client::RemoteClient;
use crate::remote::config;
use crate::remote::push::{push_project, push_project_ai_only};
use ryeos_app::ignore::IgnoreMatcher;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_state::project_sync::ProjectSyncScope;

/// The capability that lets a caller have the node's key sign for it.
pub const NODE_SIGNATURE_CAPABILITY: &str = "ryeos.sign.node.outbound";

/// Code a call is refused with when it would have the node's key sign for a
/// caller whose grant does not hold [`NODE_SIGNATURE_CAPABILITY`].
pub const NODE_SIGNATURE_NOT_GRANTED: &str = "node_signature_not_granted";

/// Whether the calling key is the node's own key. This is the one key
/// comparison behind every node signature: the request's key, in either of
/// its spellings (`fp:<hex>` or the bare fingerprint), against the node
/// key's fingerprint. A request another node forwarded under a delegation
/// from the node's key is not the node's key calling: what that delegation
/// lent is judged like any other caller's grant.
fn caller_is_node_key(state: &AppState, context: &crate::handler_context::HandlerContext) -> bool {
    if context.delegated_via.is_some() {
        return false;
    }
    let key = context
        .fingerprint
        .strip_prefix("fp:")
        .unwrap_or(&context.fingerprint);
    key == state.identity.fingerprint()
}

/// Admit a call that has the node's key sign. An outbound call is signed by
/// the caller's own key, or under the caller's own delegation; signing with a
/// key that is not the caller's, the node's, needs
/// [`NODE_SIGNATURE_CAPABILITY`] at scope any. When the calling key is the
/// node's key, the node's signature is that caller's own, so no grant is
/// asked. This names no kind of caller: another key acting for the node's
/// identity needs the capability like any other key.
pub fn require_node_signature(
    state: &AppState,
    context: &crate::handler_context::HandlerContext,
) -> Result<(), crate::handler_error::HandlerError> {
    context.require_verified()?;
    if caller_is_node_key(state, context) {
        return Ok(());
    }
    state
        .authorizer
        .check(
            &context.grant_at_gate(),
            &ryeos_runtime::authorizer::AuthorizationPolicy::require(NODE_SIGNATURE_CAPABILITY),
            &ryeos_runtime::grant_check::Target::undeclared(),
        )
        .map(|_| ())
        .map_err(|_| {
            ryeos_app::handler_error::typed_refusal(
                NODE_SIGNATURE_NOT_GRANTED,
                403,
                "this call has the node's key sign for you; your grant does not hold \
                 `ryeos.sign.node.outbound` at scope any. Omit outbound_principal to go \
                 out as yourself",
            )
        })
}

/// Which principal an outbound remote call is made as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundPrincipal {
    /// The source node itself, under its own node-key grant on the remote.
    Node,
    /// The authenticated caller, under the delegation the caller signed for
    /// this remote. The remote records the work as the caller.
    Delegated,
}

impl OutboundPrincipal {
    /// The principal an outbound call is made as. An explicit choice stands;
    /// otherwise a call is made as the caller, except when the calling key is
    /// the node's own key, which has no delegation to present.
    pub fn resolve(
        requested: Option<Self>,
        state: &AppState,
        context: &crate::handler_context::HandlerContext,
    ) -> Self {
        requested.unwrap_or_else(|| {
            if caller_is_node_key(state, context) {
                Self::Node
            } else {
                Self::Delegated
            }
        })
    }

    /// [`Self::resolve`] for a request that may name its outbound principal:
    /// `node` is admitted by [`require_node_signature`], never quietly sent
    /// as the caller.
    pub fn admit(
        requested: Option<Self>,
        state: &AppState,
        context: &crate::handler_context::HandlerContext,
    ) -> Result<Self, crate::handler_error::HandlerError> {
        let principal = Self::resolve(requested, state, context);
        if principal == Self::Node {
            require_node_signature(state, context)?;
        }
        Ok(principal)
    }

    /// Wire spelling, as echoed in results.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Delegated => "delegated",
        }
    }

    /// Open the outbound client for this principal.
    pub fn client(
        self,
        state: &AppState,
        remote: &config::RemoteConfig,
        context: &crate::handler_context::HandlerContext,
    ) -> Result<RemoteClient, crate::handler_error::HandlerError> {
        match self {
            Self::Node => RemoteClient::from_remote_cfg(state, remote).map_err(Into::into),
            Self::Delegated => RemoteClient::from_remote_cfg_as_delegated(state, remote, context)
                .map_err(outbound_refusal),
        }
    }
}

/// A refused outbound client as a structured handler refusal: a typed pin or
/// delegation refusal keeps its stable code and cure.
pub fn outbound_refusal(error: anyhow::Error) -> crate::handler_error::HandlerError {
    config::typed_load_error_or(error, |error| {
        crate::handler_error::HandlerError::Forbidden(format!("{error:#}"))
    })
}

/// Open the outbound client for a named remote, as the caller under its signed
/// delegation or as the node when the caller is the node itself.
pub fn named_remote_client(
    state: &AppState,
    remote_name: &str,
    context: &crate::handler_context::HandlerContext,
) -> Result<RemoteClient> {
    let remotes = config::load_remotes(&state.config.app_root)?;
    let remote = config::get_remote(&remotes, remote_name)?;
    Ok(OutboundPrincipal::resolve(None, state, context).client(state, &remote, context)?)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Remote name (default: "default").
    #[serde(default = "default_remote")]
    pub remote: String,
    /// `--project <abs>` from the CLI. Required: pushing nothing
    /// is a no-op so `--no-project` is not accepted here. CLI must
    /// canonicalize before sending.
    pub project: PathBuf,
    /// Principal used to sign the remote CAS/HEAD transaction. Defaults to the
    /// authenticated caller under its signed delegation, or to the source node
    /// when the caller is the node itself.
    #[serde(default)]
    pub outbound_principal: Option<OutboundPrincipal>,
    /// Refuse, before anything is uploaded, when the remote cannot take every
    /// root of this node's sync table; without it those roots are dropped and
    /// reported in the result's `left_out`.
    #[serde(default)]
    pub strict: bool,
}

fn default_remote() -> String {
    "default".to_string()
}

fn refuse(code: &str, status: u16, message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(ryeos_app::handler_error::typed_refusal(
        code, status, message,
    ))
}

pub async fn handle(
    req: Request,
    context: crate::handler_context::HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    // Judged before any path is touched, so a refused request learns nothing.
    let principal = OutboundPrincipal::admit(req.outbound_principal, &state, &context)?;
    // The path names a live directory on the host, so it is admitted like any
    // other live project path.
    let canonical_abs =
        ryeos_app::live_project_path::admit_handler_live_path(&state, &context, &req.project)?
            .into_parts()
            .0;
    let mut project_path_for_ref = config::local_project_identity(&canonical_abs)?.to_owned();
    let abs_project_path = canonical_abs;

    // Resolve scope and remote-path-for-ref from any configured binding.
    // Default scope is `AiOnly` (see `ProjectSyncScope::default`) so an
    // unbound `remote push` ships only the `.ryeos/` subtree, never the
    // surrounding codebase or asset trees.
    let report = config::load_remotes_report(&state.config.app_root)?;
    let loaded_remote = config::get_loaded_remote(&report.remotes, &req.remote).ok();
    let remote_cfg = loaded_remote.as_ref().map(|loaded| loaded.config.clone());
    // A remote pinned without its signed descriptor has no ingest rules, and
    // this node pushes nothing to it: refused before any client is built.
    if let Some(cfg) = remote_cfg.as_ref() {
        cfg.ingest_rules()?;
    }
    let client = match principal {
        OutboundPrincipal::Node => RemoteClient::from_named_remote(&state, &req.remote)?,
        OutboundPrincipal::Delegated => {
            let remote = remote_cfg.as_ref().ok_or_else(|| {
                refuse(
                    "remote_not_configured",
                    404,
                    format!(
                        "configured remote '{}' is required for a delegated push",
                        req.remote
                    ),
                )
            })?;
            principal.client(&state, remote, &context)?
        }
    };
    let mut scope = ProjectSyncScope::default();
    let mut binding = None;
    if let Some(loaded) = loaded_remote.as_ref() {
        // No binding is required for the default ai_only push; one that
        // exists must resolve.
        binding = config::existing_project_binding(loaded, &abs_project_path)?;
    }
    if let Some(binding) = binding.as_ref() {
        scope = binding.sync_scope;
        project_path_for_ref = binding.remote_project_path.clone();
    }
    let project_name = config::push_project_name(binding.as_ref(), &abs_project_path)?;
    let remote_owner = binding.as_ref().map(|binding| binding.remote_owner.clone());

    let identity = crate::remote::move_job::checkout_identity(&state, &abs_project_path)?;
    let job = crate::remote::move_job::begin(
        &state,
        crate::remote::move_job::MoveKind::Push,
        &req.remote,
        &project_name,
        identity.as_ref(),
    )?;
    let outcome: Result<Value> = async {
    match scope {
        ProjectSyncScope::AiOnly => {
            // Apply remote ignore rules client-side so `.pyc`,
            // `__pycache__/`, etc. are dropped before we POST a
            // manifest the remote would reject.
            let remote_ignore = match remote_cfg.as_ref() {
                Some(cfg) => IgnoreMatcher::from_config(cfg.ingest_rules()?)?,
                None => {
                    let fetched = client.get_ingest_ignore().await.map_err(|e| {
                        anyhow::anyhow!(
                            "no remote config for '{}' and inline fetch failed: {e:#} \
                             — run `ryeos remote configure --remote {}` first",
                            req.remote,
                            req.remote
                        )
                    })?;
                    IgnoreMatcher::from_config(&fetched)?
                }
            };
            let authority = state
                .state_store
                .with_state_db(|db| db.pinned_authority())?;
            let result = push_project_ai_only(
                &client,
                &state,
                &authority,
                &abs_project_path,
                &project_name,
                &remote_ignore,
                remote_owner.as_ref(),
                req.strict,
            )
            .await?;
            Ok(ai_only_push_json(
                &result,
                &project_path_for_ref,
                &project_name,
                &req.remote,
            ))
        }
        ProjectSyncScope::FullProject => {
            // Full-project push requires the remote's ingest ignore rules.
            // Fetch inline on miss, but do not persist partial/invalid remote
            // config. Operators should use `remote configure` for durable config.
            let remote_ignore = match remote_cfg {
                Some(cfg) => IgnoreMatcher::from_config(cfg.ingest_rules()?)?,
                None => {
                    let fetched = client.get_ingest_ignore().await.map_err(|e| {
                        anyhow::anyhow!(
                            "no remote config for '{}' and inline fetch failed: {e:#} \
                             — run `ryeos remote configure --remote {}` first",
                            req.remote,
                            req.remote
                        )
                    })?;
                    IgnoreMatcher::from_config(&fetched)?
                }
            };
            let authority = state
                .state_store
                .with_state_db(|db| db.pinned_authority())?;
            let result = push_project(
                &client,
                &state,
                &authority,
                &abs_project_path,
                &project_name,
                &remote_ignore,
                remote_owner.as_ref(),
            )
            .await?;
            Ok(serde_json::json!({
                "scope": "full_project",
                "remote_project_path": project_path_for_ref,
                "project_name": project_name,
                "snapshot_hash": result.snapshot_hash,
                "tree_hash": result.tree_hash,
                "tree_entries": result.tree_entries,
                "blobs_uploaded": result.blobs_uploaded,
                "blobs_skipped": result.blobs_skipped,
                "objects_uploaded": result.objects_uploaded,
                "objects_skipped": result.objects_skipped,
                // See ai_only branch: push uploads only, it does not deploy.
                "applied": false,
                "note": "objects uploaded to the remote CAS and the snapshot recorded, but NOT applied to the live project worktree. `remote push` uploads only — it does not deploy.",
            }))
        }
    }
    }
    .await;
    crate::remote::move_job::finish(&state, &job, &outcome);
    outcome
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:remote/push",
    endpoint: "remote.push",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};

/// The result of an AI-only `remote push`. It carries the left-out list, so
/// a person who pushes without a binding sees what the push did not ship.
fn ai_only_push_json(
    result: &crate::remote::push::PushResult,
    project_path_for_ref: &str,
    project_name: &impl serde::Serialize,
    remote: &str,
) -> Value {
    serde_json::json!({
        "scope": "ai_only",
        "remote_project_path": project_path_for_ref,
        "project_name": project_name,
        "snapshot_hash": result.snapshot_hash,
        "tree_hash": result.tree_hash,
        "tree_entries": result.tree_entries,
        "blobs_uploaded": result.blobs_uploaded,
        "blobs_skipped": result.blobs_skipped,
        "objects_uploaded": result.objects_uploaded,
        "objects_skipped": result.objects_skipped,
        "left_out": result.left_out_json(),
        // `remote push` uploads CAS objects and records the snapshot; it
        // does NOT apply the snapshot to the live project. Say so, so a
        // successful push is not mistaken for a deploy.
        "applied": false,
        "note": "objects uploaded to the remote CAS and the snapshot recorded, but NOT applied to the live project. `remote push` uploads only — it does not deploy.",
        "next_step": format!(
            "run `ryeos remote sync-project-ai --remote {remote}` to apply the pushed AI content (push + apply-snapshot)"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::{OutboundPrincipal, Request, ai_only_push_json};

    #[test]
    fn an_ai_only_push_result_lists_what_was_left_out() {
        use ryeos_project_capture::{LeftOutPath, LeftOutReason};
        let result = crate::remote::push::PushResult {
            snapshot_hash: "s".into(),
            tree_hash: "t".into(),
            tree: ryeos_state::objects::project_tree::ProjectTree {
                files: Default::default(),
            },
            tree_entries: 0,
            blobs_uploaded: 0,
            blobs_skipped: 0,
            objects_uploaded: 0,
            objects_skipped: 0,
            left_out: vec![LeftOutPath {
                path: ".ryeos/custom".into(),
                reason: LeftOutReason::NotInSyncInclude,
            }],
        };
        let json = ai_only_push_json(&result, "p", &"n".to_owned(), "hosted");
        let left_out = json["left_out"].as_array().expect("left_out is present");
        assert_eq!(left_out.len(), 1);
        assert_eq!(left_out[0]["path"], ".ryeos/custom");
        assert_eq!(
            left_out[0]["reason"],
            LeftOutReason::NotInSyncInclude.as_str()
        );
    }

    #[test]
    fn outbound_principal_is_explicit_and_closed() {
        assert!(matches!(
            serde_json::from_str::<OutboundPrincipal>(r#""delegated""#).unwrap(),
            OutboundPrincipal::Delegated
        ));
        assert!(matches!(
            serde_json::from_str::<OutboundPrincipal>(r#""node""#).unwrap(),
            OutboundPrincipal::Node
        ));
        assert!(serde_json::from_str::<OutboundPrincipal>(r#""caller""#).is_err());
        assert!(serde_json::from_str::<OutboundPrincipal>(r#""configured_operator""#).is_err());
    }

    #[test]
    fn signed_service_payload_exposes_outbound_principal() {
        let request: Request = serde_json::from_value(serde_json::json!({
            "remote": "hosted",
            "project": "/project",
            "outbound_principal": "delegated"
        }))
        .unwrap();
        assert_eq!(
            request.outbound_principal,
            Some(OutboundPrincipal::Delegated)
        );
        let defaulted: Request = serde_json::from_value(serde_json::json!({
            "remote": "hosted",
            "project": "/project"
        }))
        .unwrap();
        assert_eq!(defaulted.outbound_principal, None);
    }
}
