//! `remote/execute` — synchronous push → execute → pull → apply orchestrator.
//!
//! The canonical end-to-end remote execution command. Delegates the
//! push → execute → pull/apply cycle to the shared
//! `remote::forward::execute_unary_forward` helper, keeping only the
//! request parsing, project binding resolution, and ignore rule loading
//! in the handler.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::Value;

use crate::handler_error::{HandlerError, HandlerResult};
use crate::handlers::remote_push::OutboundPrincipal;
use crate::registry::ServiceDescriptor;
use crate::remote::client::RemoteClient;
use crate::remote::config::{self, ResolvedRemote};
use crate::remote::forward;
use ryeos_app::ignore::IgnoreMatcher;
use ryeos_app::state::AppState;
use ryeos_executor::execution::project_source::ProjectPathSpec;
use ryeos_executor::executor::ServiceAvailability;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Remote name (default: "default").
    #[serde(default = "default_remote")]
    pub remote: String,
    /// Item to execute (canonical ref).
    pub item_ref: String,
    /// Complete canonical secondary execution identity.
    pub ref_bindings: BTreeMap<String, String>,
    /// `--no-project` flag from the CLI. Mutually exclusive with
    /// `project`. The two flat fields are translated into a
    /// `ProjectPathSpec` inside the handler.
    #[serde(default)]
    pub no_project: bool,
    /// `--project <abs>` from the CLI. The CLI is responsible for
    /// running `discover_project_root` and canonicalizing the result
    /// — by the time the request reaches the daemon this MUST be an
    /// absolute path (or absent in `--no-project` mode).
    #[serde(default)]
    pub project: Option<PathBuf>,
    /// Parameters for the item.
    #[serde(default)]
    pub parameters: Value,
    /// Explicit execution semantics for the destination. The shared forwarder
    /// binds its project source to the exact snapshot produced by the push.
    pub execution_policy: ryeos_app::execution_policy::ExecutionPolicy,
    /// Optional method call `{ method, args }` forwarded to the remote
    /// for method-dispatch kinds (knowledge query/graph/validate, …).
    /// Absent for terminator/delegate kinds.
    #[serde(default)]
    pub call: Option<ryeos_engine::method_call::MethodCall>,
}

fn default_remote() -> String {
    "default".to_string()
}

// `--no-project` sentinel value re-exported from the shared
// project_source module so push_head, execute_mode, and this handler
// all use the same constant.
pub use ryeos_executor::execution::project_source::NO_PROJECT_SENTINEL;

pub async fn handle(
    req: Request,
    ctx: crate::handler_context::HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    authorize_execution_refs(&req.item_ref, &req.ref_bindings, &ctx, &state)?;
    // Build the project spec from the two flat CLI fields.
    let project_spec = match (req.no_project, req.project.as_ref()) {
        (true, Some(_)) => {
            return Err(HandlerError::BadRequest(
                "cannot pass both --no-project and --project: choose one".into(),
            ));
        }
        (true, None) => ProjectPathSpec::NoProject,
        (false, Some(p)) => ProjectPathSpec::Explicit { path: p.clone() },
        (false, None) => {
            return Err(HandlerError::BadRequest(
                "must pass --project <abs> or --no-project. The daemon does \
                 NOT auto-discover from its own cwd; the CLI runs \
                 discover_project_root before sending."
                    .into(),
            ));
        }
    };

    let (abs_project_path, mut project_path_for_ref) = match &project_spec {
        ProjectPathSpec::NoProject => (None, NO_PROJECT_SENTINEL.to_string()),
        ProjectPathSpec::Explicit { path } => {
            // The path names a live directory on the host, so it is
            // admitted like any other live project path (absolute,
            // canonical, registered to the caller unless the caller is the
            // operator).
            let canonical =
                ryeos_app::live_project_path::admit_handler_live_path(&state, &ctx, path)?
                    .into_parts()
                    .0;
            let ref_str = config::local_project_identity(&canonical)
                .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?
                .to_owned();
            (Some(canonical), ref_str)
        }
    };

    let principal = OutboundPrincipal::resolve(None, &state, &ctx);
    let node_client = match principal {
        OutboundPrincipal::Node => Some(
            RemoteClient::from_named_remote(&state, &req.remote).map_err(|e| {
                config::typed_load_error_or(e, |e| {
                    HandlerError::BadRequest(format!("remote '{}': {e:#}", req.remote))
                })
            })?,
        ),
        OutboundPrincipal::Delegated => None,
    };

    // Load remote config for project binding and ignore rules.
    let report = config::load_remotes_report(&state.config.app_root).map_err(|e| {
        config::typed_load_error_or(e, |e| {
            HandlerError::Internal(format!("load remotes: {e:#}"))
        })
    })?;
    let loaded_remote = config::get_loaded_remote(&report.remotes, &req.remote).ok();
    let remote_cfg = loaded_remote.as_ref().map(|loaded| loaded.config.clone());

    // The client acts as the caller under its signed delegation, or as the node
    // when the caller is the node itself.
    let client = match node_client {
        Some(client) => client,
        None => {
            let cfg = remote_cfg.as_ref().ok_or_else(|| {
                HandlerError::BadRequest(format!(
                    "remote '{}' is not configured; run `ryeos remote configure {}` first",
                    req.remote, req.remote
                ))
            })?;
            principal.client(&state, cfg, &ctx)?
        }
    };

    // Resolve the project binding if one exists; one that exists must
    // resolve, including its name check.
    let mut project_name = None;
    let mut remote_owner = None;
    if let Some(proj_path) = abs_project_path.as_ref() {
        let binding = match loaded_remote.as_ref() {
            Some(loaded) => config::existing_project_binding(loaded, proj_path)
                .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?,
            None => None,
        };
        if let Some(binding) = binding.as_ref() {
            match binding.sync_scope {
                ryeos_state::project_sync::ProjectSyncScope::AiOnly => {
                    return Err(HandlerError::BadRequest(format!(
                        "remote execute is not supported for ai_only binding '{}' -> '{}' yet; use remote sync-project-ai for deployment or bind as full_project",
                        binding.local_project_path.display(),
                        binding.remote_project_path
                    )));
                }
                ryeos_state::project_sync::ProjectSyncScope::FullProject => {
                    project_path_for_ref = binding.remote_project_path.clone();
                }
            }
        }
        remote_owner = binding.as_ref().map(|binding| binding.remote_owner.clone());
        project_name = Some(
            config::push_project_name(binding.as_ref(), proj_path)
                .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?,
        );
    }

    // Load remote's cached ignore rules (required). Inline fetch on cache miss,
    // without persisting partial/invalid remote configs.
    let remote_ignore = match remote_cfg.as_ref() {
        Some(cfg) => IgnoreMatcher::from_config(cfg.ingest_rules()?)
            .map_err(|e| HandlerError::Internal(format!("remote ignore: {e:#}")))?,
        None => {
            let fetched = client.get_ingest_ignore().await.map_err(|e| {
                HandlerError::Internal(format!(
                    "no remote config for '{}' and inline fetch failed: {e:#} \
                     — run `ryeos remote configure --remote {}` first",
                    req.remote, req.remote
                ))
            })?;
            IgnoreMatcher::from_config(&fetched)
                .map_err(|e| HandlerError::Internal(format!("remote ignore: {e:#}")))?
        }
    };

    // Build a ResolvedRemote for the shared helper.
    let remote_config = remote_cfg.ok_or_else(|| {
        HandlerError::BadRequest(format!(
            "remote '{}' is not configured; run `ryeos remote configure {}` first",
            req.remote, req.remote
        ))
    })?;
    let resolved_remote = ResolvedRemote {
        remote: remote_config,
        config_key: req.remote.clone(),
    };

    // Delegate to the shared unary forward helper.
    let execution_policy = destination_execution_policy(&req.execution_policy)?;
    // The destination admits this request as the caller under its delegation,
    // or as the node. A caller may ask a remote to expose its operator vault
    // only if it holds that authority itself.
    ryeos_app::execution_policy::authorize_operator_vault_exposure(
        state.authorizer.as_ref(),
        &ctx.scopes,
        &execution_policy.environment,
    )
    .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
    let forward_result = forward::execute_unary_forward(
        &state,
        &client,
        forward::RemoteForwardRequest {
            remote: &resolved_remote,
            item_ref: &req.item_ref,
            ref_bindings: &req.ref_bindings,
            local_project_path: abs_project_path.as_deref(),
            source_snapshot_hash: None,
            remote_project_path: &project_path_for_ref,
            project_name: project_name.as_ref(),
            remote_owner: remote_owner.as_ref(),
            parameters: req.parameters.clone(),
            execution_policy: &execution_policy,
            acting_principal: &ctx.fingerprint,
            remote_ignore: &remote_ignore,
            call: req.call.as_ref(),
        },
    )
    .await
    .map_err(remote_forward_error_to_handler_error)?;

    Ok(remote_execute_response(forward_result))
}

fn remote_execute_response(forward_result: forward::RemoteForwardResult) -> Value {
    let pull = forward_result.pull_summary.as_ref().map(|summary| {
        serde_json::json!({
            "snapshot_hash": summary.snapshot_hash,
            "cas_objects_fetched": summary.cas_objects_fetched,
            "files_updated": summary.files_updated,
            "files_deleted": summary.files_deleted,
        })
    });
    serde_json::json!({
        "job_id": forward_result.job_id,
        "push": {
            "snapshot_hash": forward_result.push_summary.pushed_snapshot_hash,
            "tree_entries": forward_result.push_summary.tree_entries,
            "blobs_uploaded": forward_result.push_summary.blobs_uploaded,
            "blobs_skipped": forward_result.push_summary.blobs_skipped,
            "objects_uploaded": forward_result.push_summary.objects_uploaded,
            "objects_skipped": forward_result.push_summary.objects_skipped,
        },
        "remote": {
            "snapshot_hash": forward_result.result_snapshot_hash,
            "result": forward_result.remote_result,
        },
        "pull": pull,
    })
}

fn destination_execution_policy(
    requested: &ryeos_app::execution_policy::ExecutionPolicy,
) -> HandlerResult<ryeos_app::execution_policy::ExecutionPolicy> {
    use ryeos_app::execution_policy::{ExecutionTarget, PinnedSource, ProjectExecutionPolicy};

    requested
        .validate()
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    if requested.target != ExecutionTarget::Here {
        return Err(HandlerError::BadRequest(
            "remote execute receives a destination-local policy; target must be `here`".to_string(),
        ));
    }
    if matches!(
        &requested.project,
        ProjectExecutionPolicy::Pinned {
            realization: ryeos_app::execution_policy::PinnedRealization::Cow {
                terminal_publication:
                    ryeos_app::execution_policy::TerminalPublication::AdvanceHead { .. },
            },
            ..
        }
    ) {
        return Err(HandlerError::BadRequest(
            "remote advance-head publication requires destination-scoped delegated authority and is not supported in v1; use retain-result"
                .to_string(),
        ));
    }
    match &requested.project {
        ProjectExecutionPolicy::Projectless
        | ProjectExecutionPolicy::Pinned {
            source: PinnedSource::CaptureLive { .. },
            ..
        } => {}
        _ => {
            return Err(HandlerError::BadRequest(
                "remote execute accepts projectless execution or an explicit pinned capture_live project policy"
                    .to_string(),
            ));
        }
    }
    Ok(requested.clone())
}

fn authorize_execution_refs(
    item_ref: &str,
    ref_bindings: &BTreeMap<String, String>,
    ctx: &crate::handler_context::HandlerContext,
    state: &AppState,
) -> HandlerResult<()> {
    ctx.require_verified()?;
    ryeos_executor::execution::launch_preparation::validate_ref_bindings(ref_bindings)
        .map_err(|error| HandlerError::BadRequest(format!("invalid ref_bindings: {error}")))?;
    for (label, value) in std::iter::once(("item_ref", item_ref)).chain(
        ref_bindings
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    ) {
        let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(value)
            .map_err(|error| HandlerError::BadRequest(format!("invalid {label}: {error}")))?;
        let required = ryeos_runtime::authorizer::canonical_cap(
            &canonical.kind,
            &canonical.bare_id,
            "execute",
        );
        let policy = ryeos_runtime::authorizer::AuthorizationPolicy::require(&required);
        let grant = ctx.caller_grant.as_ref();
        crate::routes::caller_check::check_caller(
            &state.authorizer,
            grant,
            &ctx.scopes,
            &policy,
            &crate::routes::caller_check::launch_target(grant),
        )
        .map_err(|_| HandlerError::Forbidden(format!("missing required capability: {required}")))?;
    }
    Ok(())
}

fn remote_forward_error_to_handler_error(e: forward::RemoteForwardError) -> HandlerError {
    match e {
        forward::RemoteForwardError::ExecutionPolicyInvalid { message } => {
            HandlerError::BadRequest(message)
        }
        forward::RemoteForwardError::MissingSnapshotHash => HandlerError::BadRequest(
            "remote execution completed without the authoritative result_project_snapshot_hash required by its retain-result policy"
                .into(),
        ),
        forward::RemoteForwardError::PullLocalConflict { path } => {
            HandlerError::BadRequest(format!(
                "local workspace conflict at '{}' — local files changed since push. \
                 Resolve conflicts and retry.",
                path
            ))
        }
        forward::RemoteForwardError::PullMissingSnapshotHash => {
            HandlerError::BadRequest("remote execution result missing snapshot_hash".into())
        }
        forward::RemoteForwardError::PullInvalidRemoteSnapshot { message } => {
            HandlerError::BadRequest(format!("invalid remote snapshot: {message}"))
        }
        forward::RemoteForwardError::PullUnrelatedSnapshot { pushed, result } => {
            HandlerError::BadRequest(format!(
                "remote returned result snapshot '{}' which is not a \
                 descendant of pushed snapshot '{}' — refusing to apply. \
                 This indicates a misconfigured remote or a bug; do not \
                 re-run blindly. Inspect the remote's HEAD ref.",
                result, pushed
            ))
        }
        refused @ (forward::RemoteForwardError::ResultUnsigned
        | forward::RemoteForwardError::ResultAttestationInvalid { .. }) => {
            let code = refused.code();
            HandlerError::Structured {
                code: code.to_string(),
                status: 502,
                body: serde_json::json!({
                    "code": code,
                    "error": refused.to_string(),
                }),
            }
        }
        mismatch @ forward::RemoteForwardError::SnapshotAuthorityMismatch { .. } => {
            let code = mismatch.code();
            HandlerError::Internal(format!(
                "remote forward failed [{code}]: {mismatch:#}"
            ))
        }
        other => {
            let code = other.code();
            HandlerError::Internal(format!("remote forward failed [{code}]: {other:#}"))
        }
    }
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:remote/execute",
    endpoint: "remote.execute",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_response_retains_exact_source_job_coordinate() {
        let value = remote_execute_response(forward::RemoteForwardResult {
            job_id: "remote-execute:test".to_string(),
            remote_result: serde_json::json!({"status": "completed"}),
            push_summary: forward::PushSummary {
                pushed_snapshot_hash: "sha256:source".to_string(),
                tree_entries: 1,
                blobs_uploaded: 1,
                blobs_skipped: 0,
                objects_uploaded: 3,
                objects_skipped: 0,
            },
            result_snapshot_hash: Some("sha256:result".to_string()),
            pull_summary: Some(forward::PullSummary {
                snapshot_hash: "sha256:result".to_string(),
                cas_objects_fetched: 1,
                files_updated: 1,
                files_deleted: 0,
            }),
        });

        assert_eq!(value["job_id"], "remote-execute:test");
    }
}
