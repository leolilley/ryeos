//! `execute` response mode — data-driven `/execute` route.
//!
//! This mode is the sole entry point for the `/execute` endpoint. All execute
//! logic lives here, driven by the dispatcher's per-route auth chain.
//!
//! Compile-time validation:
//! * `auth` must be `ryeos_signed`
//! * `request.body` must be `json`
//! * rejects `execute` block, `response.source`, static-mode fields
//!
//! Dispatch time:
//! 1. Principal comes from `ctx.principal` (set by the auth invoker).
//! 2. Body parsed as `ExecuteRequest`.
//! 3. Capability check via the unified Authorizer (derived from item_ref).
//! 4. Full dispatch pipeline (token resolution, project source, engine dispatch).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::remote::config::{LoadedRemote, ProjectSyncScope, ResolvedRemote, TargetSiteError};
use crate::route_error::{RouteConfigError, RouteDispatchError};
use crate::routes::caller_check::{check_caller, check_launch_head, launch_target};
use crate::routes::compile::{
    CompiledResponseMode, CompiledRoute, ResponseMode, RouteDispatchContext,
};
use crate::routes::secret_floor_gate::caller_floor;
use ryeos_app::execution_policy::{
    ExecutionEnvironmentPolicy, ExecutionPolicy, ExecutionResponse, ExecutionTarget,
    PinnedRealization, PinnedSource, ProjectExecutionPolicy, TerminalPublication,
};
use ryeos_engine::route_raw::{RawRequestBody, RawRouteSpec};
use ryeos_executor::execution::project_source::{self, NO_PROJECT_SENTINEL, ProjectSource};
use ryeos_runtime::authorizer::AuthorizationPolicy;
use ryeos_runtime::grant_check::{CallerGrant, Owner, Target};
use ryeos_state::ignore::IgnoreMatcher;

// ── Request shape ─────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecuteRequest {
    /// Canonical item ref to execute (e.g. "directive:my/agent").
    pub item_ref: String,
    pub ref_bindings: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub product_selections:
        ryeos_state::external_content::products::composition::ProductSelectionInputs,
    /// Project root path for resolution.
    #[serde(default)]
    pub project_path: Option<String>,
    #[serde(default)]
    pub parameters: Value,
    #[serde(default)]
    pub parameter_encoding: ryeos_app::command_invocation::ParameterEncoding,
    pub execution_policy: ExecutionPolicy,
    /// Caller-retained coordinate for accepted execution. It lets an exact
    /// owner query the planning/bound state when an HTTP acknowledgement is
    /// lost, without discovering threads globally or risking a relaunch.
    #[serde(default)]
    pub launch_id: Option<String>,
    /// Signed assertion made by a forwarding ryeos node. The target compares
    /// it to origin from the verified source-node proof and target-signed
    /// grant constraints; it is not an origin claim by itself.
    #[serde(default)]
    pub required_origin_site_id: Option<String>,
    #[serde(skip)]
    pub launch_mode: String,
    #[serde(skip)]
    pub target_site_id: Option<String>,
    #[serde(default)]
    pub validate_only: bool,
    /// Non-executable authoring observations use a separate typed control.
    #[serde(default)]
    pub validation_scope: ryeos_runtime::command::ValidationScope,
    /// Method call: `{ method, args }`. The method selector is control
    /// plane — it chooses daemon-owned projection/validation/trust before
    /// the runtime is spawned — while the args are data plane. Absent for
    /// terminator/delegate kinds, which ignore it.
    #[serde(default)]
    pub call: Option<ryeos_engine::method_call::MethodCall>,
    #[serde(default)]
    pub usage_subject: Option<ryeos_state::UsageSubject>,
    /// When true, attach a `debug` block (resolved cmd/args/cwd/env keys +
    /// exit code and size-limited raw stdout/stderr) to the result.
    #[serde(default)]
    pub debug_raw: bool,
    /// Deliberate runtime state-root override: run against the live
    /// `project_path` source tree while runtime state (thread state,
    /// transcripts, thread knowledge) is placed under this absolute path
    /// instead of the project. Live-fs only (wait or detached; the
    /// `accepted` launch mode rejects it) and requires an explicit
    /// `project_path`. Both roots are echoed in the response's `execution`
    /// diagnostics block.
    #[serde(default)]
    pub state_root: Option<String>,
    /// Ask this node to sign the successful response envelope for this exact
    /// signed request and executed item ref
    /// (`crate::remote::result_attestation`). A forwarding node sets it
    /// and refuses an unsigned result.
    #[serde(default)]
    pub attest_result: bool,
    /// The project owner the caller recorded when it bound a remote project.
    /// It is compared with the owner this node resolves for the caller's key
    /// before any current-head admission resolves anything, and refused as
    /// `remote_owner_changed` on a difference; it is never used as the owner.
    #[serde(default)]
    pub expected_owner: Option<ryeos_state::principal_id::PrincipalId>,
}

impl ExecuteRequest {
    fn require_source_observation_shape(&self) -> Result<(), &'static str> {
        if !self.validate_only
            || self.execution_policy.response != ExecutionResponse::Wait
            || !matches!(self.execution_policy.target, ExecutionTarget::Here)
            || !matches!(
                self.execution_policy.project,
                ProjectExecutionPolicy::Projectless
            )
            || !matches!(
                self.execution_policy.environment,
                ExecutionEnvironmentPolicy::None
            )
            || self.project_path.is_some()
            || self.launch_id.is_some()
            || self.call.is_some()
            || self.state_root.is_some()
            || self.usage_subject.is_some()
            || self.debug_raw
            || !self.ref_bindings.is_empty()
            || !self.product_selections.is_empty()
            || !(self.parameters.is_null()
                || self
                    .parameters
                    .as_object()
                    .is_some_and(|value| value.is_empty()))
        {
            return Err(
                "source observation requires local projectless buffered validation without execution inputs",
            );
        }
        Ok(())
    }

    /// The requested method name, if a `call.method` was provided.
    pub fn method(&self) -> Option<String> {
        self.call.as_ref().and_then(|c| c.method.clone())
    }

    /// The requested method args, if `call.args` was provided.
    pub fn args(&self) -> Option<Value> {
        self.call.as_ref().and_then(|c| c.args.clone())
    }

    /// The requested call block, borrowed — the single caller-intent unit
    /// fed into `ExecutionContext.requested_call`.
    pub fn call(&self) -> Option<&ryeos_engine::method_call::MethodCall> {
        self.call.as_ref()
    }
}

fn execution_project_context(
    no_project_requested: bool,
    effective_path: &Path,
) -> ryeos_engine::contracts::ProjectContext {
    if no_project_requested {
        ryeos_engine::contracts::ProjectContext::None
    } else {
        ryeos_engine::contracts::ProjectContext::LocalPath {
            path: effective_path.to_path_buf(),
        }
    }
}

pub fn project_source_from_execution_policy(policy: &ProjectExecutionPolicy) -> ProjectSource {
    match policy {
        ProjectExecutionPolicy::Projectless | ProjectExecutionPolicy::LiveDirect { .. } => {
            ProjectSource::LiveFs
        }
        ProjectExecutionPolicy::Pinned {
            source: PinnedSource::CurrentHead { project },
            ..
        } => ProjectSource::PushedHead {
            project: project.clone(),
        },
        ProjectExecutionPolicy::Pinned {
            source: PinnedSource::Snapshot { hash },
            ..
        } => ProjectSource::Snapshot { hash: hash.clone() },
        ProjectExecutionPolicy::Pinned {
            source: PinnedSource::CaptureLive { .. },
            ..
        } => ProjectSource::CaptureLiveFullProject,
    }
}

pub fn pinned_realization_from_execution_policy(
    policy: &ProjectExecutionPolicy,
) -> Option<project_source::PinnedContextRealization> {
    match policy {
        ProjectExecutionPolicy::Projectless | ProjectExecutionPolicy::LiveDirect { .. } => None,
        ProjectExecutionPolicy::Pinned {
            realization: PinnedRealization::ReadOnly,
            ..
        } => Some(project_source::PinnedContextRealization::ReadOnly),
        ProjectExecutionPolicy::Pinned {
            realization: PinnedRealization::Cow { .. },
            ..
        } => Some(project_source::PinnedContextRealization::Cow),
    }
}

pub(crate) fn project_execution_dimension_classes(
    policy: &ProjectExecutionPolicy,
) -> (
    ryeos_app::launch_stage_timings::LaunchProjectSourceClass,
    ryeos_app::launch_stage_timings::LaunchProjectRealizationClass,
) {
    use ryeos_app::launch_stage_timings::{
        LaunchProjectRealizationClass as Realization, LaunchProjectSourceClass as Source,
    };
    match policy {
        ProjectExecutionPolicy::Projectless => (Source::Projectless, Realization::Isolated),
        ProjectExecutionPolicy::LiveDirect { .. } => (Source::LiveFs, Realization::Live),
        ProjectExecutionPolicy::Pinned {
            source: PinnedSource::CurrentHead { .. },
            realization,
            ..
        } => (
            Source::PushedHead,
            pinned_realization_dimension(realization),
        ),
        ProjectExecutionPolicy::Pinned {
            source: PinnedSource::Snapshot { .. },
            realization,
            ..
        } => (Source::Snapshot, pinned_realization_dimension(realization)),
        ProjectExecutionPolicy::Pinned {
            source: PinnedSource::CaptureLive { .. },
            realization,
            ..
        } => (
            Source::CaptureLive,
            pinned_realization_dimension(realization),
        ),
    }
}

fn pinned_realization_dimension(
    realization: &PinnedRealization,
) -> ryeos_app::launch_stage_timings::LaunchProjectRealizationClass {
    use ryeos_app::launch_stage_timings::LaunchProjectRealizationClass as Realization;
    match realization {
        PinnedRealization::ReadOnly => Realization::ReadOnly,
        PinnedRealization::Cow { .. } => Realization::Cow,
    }
}

pub(crate) fn validate_project_path_presence(
    policy: &ProjectExecutionPolicy,
    project_path: Option<&str>,
) -> Result<(), &'static str> {
    let projectless = matches!(policy, ProjectExecutionPolicy::Projectless);
    if projectless == project_path.is_none() {
        return Ok(());
    }
    Err(if projectless {
        "projectless execution policy must not carry project_path"
    } else {
        "project-backed execution policy requires project_path"
    })
}

pub(crate) fn create_isolated_no_project_workspace(
    state: &ryeos_app::state::AppState,
    checkout_id: &str,
) -> anyhow::Result<(PathBuf, Arc<ryeos_app::temp_dir_guard::TempDirGuard>)> {
    ryeos_app::temp_dir_guard::create_projectless_workspace(
        &state.config.runtime_root().cache(),
        &format!("no-project-{checkout_id}"),
    )
    .map_err(|error| anyhow::anyhow!("create isolated no-project workspace: {error:#}"))
}

/// The node's startup provider environment and the principal requesting
/// execution. Fixed route principals and daemon-internal principals are
/// passed here exactly like any authenticated caller.
#[derive(Clone, Copy)]
pub struct ProviderEnvironmentRecipient<'a> {
    pub environment: &'a ryeos_app::vault::ProviderEnvironment,
    pub principal: &'a str,
}

/// The capability names the run's live-project authority seals. A live run
/// is admitted above only when the caller's grant holds the live capability
/// at this checkout's owner, which a scope-own entry does for its identity's
/// own checkout though no name of it is held everywhere. The sealed ceiling
/// carries that capability beside the caller's names, so the run may do in
/// this checkout what its caller may do here. It is the project ceiling
/// only: secret delivery judges the caller's own names, because a capability
/// held at one checkout is no claim on a node secret.
fn sealed_capability_ceiling(policy: &ExecutionPolicy, caller_scopes: &[String]) -> Vec<String> {
    let mut ceiling = caller_scopes.to_vec();
    if let ProjectExecutionPolicy::LiveDirect { access, .. } = &policy.project {
        ceiling.push(access.required_capability().to_owned());
    }
    ceiling
}

/// Resolve the portable policy and one already-selected project coordinate
/// into the same persisted project authority used by ordinary execution.
/// Callers must separately retain any selected CAS generation until that
/// authority is durably rooted.
#[allow(clippy::too_many_arguments)]
pub fn resolve_execution_project_authority(
    policy: &ExecutionPolicy,
    project_path: Option<&Path>,
    snapshot_hash: Option<&str>,
    current_head_destination: Option<&project_source::ResolvedCurrentHeadDestination>,
    project_site_id: &str,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    capability_ceiling: &[String],
    provider_environment: ProviderEnvironmentRecipient<'_>,
) -> anyhow::Result<ryeos_state::objects::ExecutionProjectAuthority> {
    resolve_execution_project_authority_sealing(
        policy,
        project_path,
        snapshot_hash,
        current_head_destination,
        project_site_id,
        isolation,
        SealedCeilings {
            recipient: capability_ceiling,
            project: capability_ceiling,
        },
        provider_environment,
    )
}

/// The capability names an execution's authority seals: `recipient` is what
/// secret delivery judges (the caller's own names), `project` what the
/// project authority carries for the run.
pub struct SealedCeilings<'a> {
    pub recipient: &'a [String],
    pub project: &'a [String],
}

/// [`resolve_execution_project_authority`] with the recipient and project
/// ceilings sealed apart.
#[allow(clippy::too_many_arguments)]
pub fn resolve_execution_project_authority_sealing(
    policy: &ExecutionPolicy,
    project_path: Option<&Path>,
    snapshot_hash: Option<&str>,
    current_head_destination: Option<&project_source::ResolvedCurrentHeadDestination>,
    project_site_id: &str,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    ceilings: SealedCeilings<'_>,
    provider_environment: ProviderEnvironmentRecipient<'_>,
) -> anyhow::Result<ryeos_state::objects::ExecutionProjectAuthority> {
    use ryeos_state::objects::{
        ChildProjectAuthorityPolicy, EnvironmentAuthority, EnvironmentNameAuthority,
        ExecutionProjectAuthority, LiveProjectAccess, PinnedChildProjectRealization,
        PinnedProjectRealization, PinnedTerminalPublication,
    };

    ryeos_node_runtime::identity::validate_canonical_site_id(project_site_id)?;

    // Authorization scopes are a set. Authorized-key files and composed
    // grants need not preserve a particular ordering, while the immutable
    // project-authority evidence intentionally requires one canonical
    // representation. Canonicalize at that evidence boundary without
    // changing the caller's effective authorization.
    let canonical = |names: &[String]| {
        let mut names = names.to_vec();
        names.sort();
        names.dedup();
        names
    };
    let capability_ceiling = canonical(ceilings.recipient);
    let project_ceiling = canonical(ceilings.project);

    // The provider source is project-independent, so its recipient check
    // runs once, here, before any project or environment authority is
    // built. Only names the requesting principal may receive are sealed;
    // a name in play that it may not receive refuses the whole admission.
    let provider_environment_names = match &policy.environment {
        ExecutionEnvironmentPolicy::ProviderEnvironment { name_policy } => {
            let requested = match name_policy {
                ryeos_app::execution_policy::ExecutionEnvironmentNamePolicy::DeclaredRequired => {
                    None
                }
                ryeos_app::execution_policy::ExecutionEnvironmentNamePolicy::Exact { names } => {
                    Some(names.as_slice())
                }
            };
            provider_environment.environment.admit_recipient(
                provider_environment.principal,
                &capability_ceiling,
                requested,
            )?
        }
        _ => Vec::new(),
    };

    let resolve_name_authority =
        |policy: &ryeos_app::execution_policy::ExecutionEnvironmentNamePolicy| match policy {
            ryeos_app::execution_policy::ExecutionEnvironmentNamePolicy::DeclaredRequired => {
                EnvironmentNameAuthority::DeclaredRequired
            }
            ryeos_app::execution_policy::ExecutionEnvironmentNamePolicy::Exact { names } => {
                EnvironmentNameAuthority::Exact {
                    names: names.clone(),
                }
            }
        };

    // The vault-reading environments seal the admitted caller and its own
    // canonical scopes the same way, so delivery judges the recipient and
    // never the project's access ceiling (empty for a projectless launch).
    //
    // A project-overlay environment is part of the exact project authority,
    // not an independently authored path setting. Resolve it only after the
    // live or pinned project identity is known so remote pinned generations
    // bind to their destination-site identity instead of a synthetic local
    // identity. Vault, delegated and provider environments remain
    // project-independent.
    let resolve_environment =
        |project: Option<(&str, &Path)>| -> anyhow::Result<EnvironmentAuthority> {
            Ok(match &policy.environment {
                ExecutionEnvironmentPolicy::None => EnvironmentAuthority::None,
                ExecutionEnvironmentPolicy::ProjectOverlay {
                    include_operator_vault,
                    name_policy,
                } => {
                    let (project_identity, root) = project.ok_or_else(|| {
                        anyhow::anyhow!(
                            "project overlay requires an exact resolved project authority"
                        )
                    })?;
                    EnvironmentAuthority::ProjectOverlay {
                        project_authority_id: lillux::sha256_hex(
                            format!("live-project\0{}\0{}", project_identity, root.display())
                                .as_bytes(),
                        ),
                        source_identity: format!("dotenv:{}", root.join(".env").display()),
                        include_operator_vault: *include_operator_vault,
                        recipient_principal: provider_environment.principal.to_owned(),
                        recipient_scopes: capability_ceiling.clone(),
                        name_authority: resolve_name_authority(name_policy),
                    }
                }
                ExecutionEnvironmentPolicy::Vault {
                    namespace,
                    name_policy,
                } => EnvironmentAuthority::Vault {
                    namespace: namespace.clone(),
                    recipient_principal: provider_environment.principal.to_owned(),
                    recipient_scopes: capability_ceiling.clone(),
                    name_authority: resolve_name_authority(name_policy),
                },
                ExecutionEnvironmentPolicy::Delegated {
                    provider,
                    grant_id,
                    name_policy,
                } => EnvironmentAuthority::Delegated {
                    provider: provider.clone(),
                    grant_id: grant_id.clone(),
                    name_authority: resolve_name_authority(name_policy),
                },
                // Seal the declared names admitted for this principal and
                // the canonical scopes they were admitted under; every later
                // delivery under this authority judges exactly these.
                ExecutionEnvironmentPolicy::ProviderEnvironment { name_policy } => {
                    EnvironmentAuthority::ProviderEnvironment {
                        declared_names: provider_environment_names.clone(),
                        recipient_principal: provider_environment.principal.to_owned(),
                        recipient_scopes: capability_ceiling.clone(),
                        name_authority: resolve_name_authority(name_policy),
                    }
                }
            })
        };

    let child_policy = match &policy.project {
        ProjectExecutionPolicy::Projectless => ChildProjectAuthorityPolicy::Inherit,
        ProjectExecutionPolicy::LiveDirect { child_policy, .. }
        | ProjectExecutionPolicy::Pinned { child_policy, .. } => match child_policy {
            ryeos_app::execution_policy::ChildProjectPolicy::Inherit => {
                ChildProjectAuthorityPolicy::Inherit
            }
            ryeos_app::execution_policy::ChildProjectPolicy::PinAtSpawn { realization } => {
                ChildProjectAuthorityPolicy::PinAtSpawn {
                    realization: match realization {
                        ryeos_app::execution_policy::PinnedChildRealization::ReadOnly => {
                            PinnedChildProjectRealization::ReadOnly
                        }
                        ryeos_app::execution_policy::PinnedChildRealization::CowDiscard => {
                            PinnedChildProjectRealization::CowDiscard
                        }
                        ryeos_app::execution_policy::PinnedChildRealization::CowRetainResult => {
                            PinnedChildProjectRealization::CowRetainResult
                        }
                    },
                }
            }
        },
    };

    let authority = match &policy.project {
        ProjectExecutionPolicy::Projectless => {
            ExecutionProjectAuthority::projectless(resolve_environment(None)?)
        }
        ProjectExecutionPolicy::LiveDirect { access, .. } => {
            let root = project_path
                .ok_or_else(|| anyhow::anyhow!("live project policy requires project root"))?
                .to_path_buf();
            let authored_project_identity = format!("local:{}", root.display());
            ExecutionProjectAuthority::live(
                root.clone(),
                authored_project_identity.clone(),
                match access {
                    ryeos_app::execution_policy::LiveAccess::ReadOnly => {
                        LiveProjectAccess::ReadOnly
                    }
                    ryeos_app::execution_policy::LiveAccess::ReadWrite => {
                        LiveProjectAccess::ReadWrite
                    }
                },
                ryeos_app::execution_policy::live_filesystem_confinement_for_isolation(
                    isolation.inspection(),
                ),
                resolve_environment(Some((&authored_project_identity, &root)))?,
                project_ceiling.clone(),
            )
        }
        ProjectExecutionPolicy::Pinned { realization, .. } => {
            let root = project_path.map(Path::to_path_buf);
            let snapshot_hash = snapshot_hash.ok_or_else(|| {
                anyhow::anyhow!("pinned project policy did not resolve an immutable snapshot")
            })?;
            let stable_project_identity = root
                .as_ref()
                .map(|path| {
                    ryeos_app::launch_metadata::StableProjectIdentity::from_path(
                        path,
                        project_site_id,
                    )
                    .map(|identity| identity.normalized_logical_key)
                })
                .transpose()?
                .unwrap_or_else(|| format!("snapshot:{snapshot_hash}"));
            let realization = match realization {
                PinnedRealization::ReadOnly => PinnedProjectRealization::ReadOnly,
                PinnedRealization::Cow {
                    terminal_publication,
                } => PinnedProjectRealization::Cow {
                    terminal_publication: match terminal_publication {
                        TerminalPublication::Discard => PinnedTerminalPublication::Discard,
                        TerminalPublication::RetainResult => {
                            PinnedTerminalPublication::RetainResult
                        }
                        TerminalPublication::RetainCurrentHead => {
                            let destination = current_head_destination.ok_or_else(|| {
                                anyhow::anyhow!(
                                    "retain-current-head authority requires the destination proven by the authoritative HEAD lookup"
                                )
                            })?;
                            if destination.expected_hash != snapshot_hash {
                                anyhow::bail!(
                                    "retain-current-head destination expected hash does not match the admitted snapshot"
                                );
                            }
                            PinnedTerminalPublication::RetainCurrentHead {
                                owner_component: destination.head.owner_component(),
                                project_hash: destination.head.name_hash().to_owned(),
                                expected_hash: destination.expected_hash.clone(),
                            }
                        }
                        TerminalPublication::AdvanceHead {
                            head_ref,
                            expected_hash,
                        } => PinnedTerminalPublication::AdvanceHead {
                            head_ref: head_ref.clone(),
                            expected_hash: expected_hash.clone(),
                        },
                    },
                },
            };
            ExecutionProjectAuthority::pinned(
                stable_project_identity.clone(),
                root.clone(),
                snapshot_hash.to_string(),
                realization,
                resolve_environment(
                    root.as_deref()
                        .map(|root| (stable_project_identity.as_str(), root)),
                )?,
                project_ceiling,
            )
        }
    }?;
    let authority = authority.with_child_policy(child_policy)?;
    match &policy.project {
        ProjectExecutionPolicy::LiveDirect { intent, .. } => {
            authority.with_live_intent((*intent).into())
        }
        ProjectExecutionPolicy::Projectless | ProjectExecutionPolicy::Pinned { .. } => {
            Ok(authority)
        }
    }
}

/// Closed execution authority resolved at the HTTP admission boundary.
///
/// Both unary and streaming execution must construct this value from the
/// caller's exact policy and resolved project generation. Keeping provenance,
/// project/environment/child authority, and lifecycle authority in one value
/// prevents an endpoint from rebuilding any leg with local defaults.
pub struct ResolvedExecutionContract {
    pub provenance: ryeos_app::execution_provenance::ExecutionProvenance,
    pub lifecycle_authority: ryeos_state::objects::ExecutionLifecycleAuthority,
}

pub fn resolve_execution_contract(
    policy: &ExecutionPolicy,
    project_source: &ProjectSource,
    project_ctx: &project_source::ResolvedProjectContext,
    live_admission: Option<&ryeos_app::live_project_path::AdmittedLiveProject>,
    workspace_lifeline: Option<Arc<ryeos_app::temp_dir_guard::TempDirGuard>>,
    state_root: Option<PathBuf>,
    acting_principal: &str,
    caller_scopes: &[String],
    caller_grant: Option<&CallerGrant>,
    state: &ryeos_app::state::AppState,
) -> anyhow::Result<ResolvedExecutionContract> {
    resolve_execution_contract_with_posture(
        policy,
        project_source,
        project_ctx,
        live_admission,
        workspace_lifeline,
        state_root,
        acting_principal,
        caller_scopes,
        caller_grant,
        state,
        ryeos_engine::contracts::ExecutionPosture::Confined,
    )
}

/// [`resolve_execution_contract`] for an admitted execution posture. A
/// host-direct launch seals its live project as `unconfined_host`, because
/// that is what runs; only read-write live and projectless policies can be
/// true for it.
pub fn resolve_execution_contract_with_posture(
    policy: &ExecutionPolicy,
    project_source: &ProjectSource,
    project_ctx: &project_source::ResolvedProjectContext,
    live_admission: Option<&ryeos_app::live_project_path::AdmittedLiveProject>,
    workspace_lifeline: Option<Arc<ryeos_app::temp_dir_guard::TempDirGuard>>,
    state_root: Option<PathBuf>,
    acting_principal: &str,
    caller_scopes: &[String],
    caller_grant: Option<&CallerGrant>,
    state: &ryeos_app::state::AppState,
    posture: ryeos_engine::contracts::ExecutionPosture,
) -> anyhow::Result<ResolvedExecutionContract> {
    policy.validate()?;
    ryeos_app::execution_policy::authorize_operator_vault_exposure(
        state.authorizer.as_ref(),
        caller_scopes,
        &policy.environment,
    )?;
    if let ProjectExecutionPolicy::LiveDirect { access, .. } = &policy.project {
        let required_capability = access.required_capability();
        // Judged at the owner of the checkout's registration, so a scope-own
        // key runs live only in a project its identity owns.
        let live_target = ryeos_app::project_registry::live_project_target(
            state,
            project_ctx.original_path.as_path(),
        )?
        .unwrap_or_else(Target::undeclared);
        ryeos_app::execution_policy::authorize_live_project_access(
            state.authorizer.as_ref(),
            caller_grant,
            caller_scopes,
            *access,
            &live_target,
        )
        .map_err(|_| {
            anyhow::anyhow!(
                "live project execution requires admitted capability {required_capability:?}"
            )
        })?;
    }
    let source_matches_policy = match (&policy.project, project_source) {
        (ProjectExecutionPolicy::Projectless, ProjectSource::LiveFs)
        | (ProjectExecutionPolicy::LiveDirect { .. }, ProjectSource::LiveFs)
        | (
            ProjectExecutionPolicy::Pinned {
                source: PinnedSource::CaptureLive { .. },
                ..
            },
            ProjectSource::CaptureLiveFullProject,
        ) => true,
        (
            ProjectExecutionPolicy::Pinned {
                source: PinnedSource::Snapshot { hash: policy_hash },
                ..
            },
            ProjectSource::Snapshot { hash: source_hash },
        ) => policy_hash == source_hash,
        (
            ProjectExecutionPolicy::Pinned {
                source:
                    PinnedSource::CurrentHead {
                        project: policy_project,
                    },
                ..
            },
            ProjectSource::PushedHead {
                project: source_project,
            },
        ) => policy_project == source_project,
        _ => false,
    };
    if !source_matches_policy {
        anyhow::bail!(
            "resolved project source does not match the caller's execution project policy"
        );
    }
    let no_project_requested = matches!(&policy.project, ProjectExecutionPolicy::Projectless);
    if !no_project_requested
        && matches!(
            project_source,
            ProjectSource::LiveFs | ProjectSource::CaptureLiveFullProject
        )
        && !project_ctx
            .original_path
            .join(ryeos_engine::AI_DIR)
            .is_dir()
    {
        anyhow::bail!("live project authority requires a project root containing .ryeos");
    }
    let sealed_project_ceiling = sealed_capability_ceiling(policy, caller_scopes);
    let authority = resolve_execution_project_authority_sealing(
        policy,
        (!no_project_requested).then_some(project_ctx.original_path.as_path()),
        project_ctx.snapshot_hash.as_deref(),
        project_ctx.current_head_destination.as_ref(),
        state.threads.site_id(),
        &state.isolation,
        SealedCeilings {
            recipient: caller_scopes,
            project: &sealed_project_ceiling,
        },
        ProviderEnvironmentRecipient {
            environment: &state.provider_env,
            principal: acting_principal,
        },
    )?;
    let authority = authority.with_signer_project(admission_signer_project(
        state,
        policy,
        (!no_project_requested).then_some(project_ctx.original_path.as_path()),
        project_ctx.current_head_destination.as_ref(),
        acting_principal,
        caller_grant,
        caller_scopes,
    )?)?;
    let authority = if posture.is_host_direct() {
        authority.into_unconfined_host()?
    } else {
        authority
    };
    authorize_terminal_publication(
        policy,
        project_ctx.current_head_destination.as_ref(),
        caller_scopes,
        caller_grant,
        project_ctx.snapshot_hash.as_deref(),
        state,
    )?;

    let provenance = if no_project_requested {
        if state_root.is_some() {
            anyhow::bail!("projectless execution cannot declare a project state_root");
        }
        ryeos_app::execution_provenance::ExecutionProvenance::root_projectless(
            project_ctx.effective_path.clone(),
            project_ctx.request_engine.clone(),
            workspace_lifeline
                .ok_or_else(|| anyhow::anyhow!("projectless execution lost its workspace lease"))?,
            authority.clone(),
        )?
    } else {
        match project_source {
            ProjectSource::LiveFs => {
                ryeos_app::execution_provenance::ExecutionProvenance::root_live_fs(
                    live_admission
                        .ok_or_else(|| {
                            anyhow::anyhow!("a live project launch holds no admission of its path")
                        })?
                        .try_clone()?,
                    project_ctx.request_engine.clone(),
                    authority.clone(),
                )?
                .with_workspace_lifeline(project_ctx.temp_dir.clone().or(workspace_lifeline))
                .with_state_root(state_root)
            }
            ProjectSource::PushedHead { .. }
            | ProjectSource::Snapshot { .. }
            | ProjectSource::CaptureLiveFullProject => {
                ryeos_app::execution_provenance::ExecutionProvenance::root_pushed_head(
                    project_ctx.original_path.clone(),
                    project_ctx.request_engine.clone(),
                    project_ctx.temp_dir.clone().ok_or_else(|| {
                        anyhow::anyhow!("pinned project context lost its materialization lease")
                    })?,
                    project_ctx.pinned_materialization.clone().ok_or_else(|| {
                        anyhow::anyhow!(
                            "pinned project context has no verified materialization authority"
                        )
                    })?,
                    authority.clone(),
                )?
            }
        }
    };

    let lifecycle_authority = policy.lifecycle_authority();
    lifecycle_authority.validate()?;
    provenance.project_authority().validate()?;
    Ok(ResolvedExecutionContract {
        provenance,
        lifecycle_authority,
    })
}

/// The signer a host-access grant may be matched against: an untrusted item's
/// fingerprint is only what its header claims, so a grant pinned to a signer
/// matches a verified one alone.
fn verified_signer(root: &ryeos_engine::resolution::ResolvedAncestor) -> Option<&str> {
    root.signer_fingerprint.as_deref().filter(|_| {
        !matches!(
            root.trust_class,
            ryeos_engine::resolution::TrustClass::UntrustedProject
                | ryeos_engine::resolution::TrustClass::Unsigned
        )
    })
}

/// Admission-time check of a root that declares host authority.
///
/// Returns `None` for every ordinary root (its kind has no host-authority
/// projection, or the item does not declare it). For a host-direct root it
/// refuses, with a typed code, any project policy a host process cannot honour
/// and any caller other than the configured local operator, then admits the
/// item against the operator's grant. The runtime pin is checked at launch,
/// where the executor chain is resolved.
#[allow(clippy::too_many_arguments)]
pub(crate) fn admit_host_direct_execution(
    state: &ryeos_app::state::AppState,
    policy: &ExecutionPolicy,
    root: &ryeos_engine::canonical_ref::CanonicalRef,
    no_project_requested: bool,
    project_ctx: &project_source::ResolvedProjectContext,
    provenance: &ryeos_app::execution_provenance::ExecutionProvenance,
    principal: &crate::handler_context::HandlerContext,
    target_site_id: Option<&str>,
    origin_site_id: &str,
) -> Result<
    Option<ryeos_app::host_access::AdmittedHostAccess>,
    ryeos_executor::dispatch_error::DispatchError,
> {
    use ryeos_app::host_access::{HostAccessCaller, HostAccessRefusal, HostAccessSubject};
    let refused = |refusal: HostAccessRefusal| {
        ryeos_executor::dispatch_error::DispatchError::LaunchPolicyForbidden {
            code: refusal.code.to_owned(),
            message: refusal.message,
            binding: None,
        }
    };
    let engine = project_ctx.request_engine.clone();
    let Some(execution) = engine
        .kinds
        .get(&root.kind)
        .and_then(|schema| schema.execution.as_ref())
        .filter(|execution| execution.host_authority.is_some())
    else {
        return Ok(None);
    };
    // A root that does not resolve here is left to dispatch, which reports
    // its own error and re-judges host access at launch. That stays fail
    // closed: a host-direct launch whose authority was sealed confined is
    // refused by the launch-time gate or the disabled-shape compile.
    let Ok((_, output)) =
        engine.effective_item_with_resolution(ryeos_engine::engine::EffectiveItemRequest {
            logical_project: provenance.signer_project(),
            item_ref: root.clone(),
            expected_kind: Some(root.kind.clone()),
            project_root: (!no_project_requested).then(|| project_ctx.effective_path.clone()),
            subject_resolution_authority: provenance.subject_resolution_authority(),
        })
    else {
        return Ok(None);
    };
    let posture = execution
        .project_execution_posture(&output.composed.composed)
        .map_err(
            |error| ryeos_executor::dispatch_error::DispatchError::SchemaMisconfigured {
                kind: root.kind.clone(),
                detail: error.to_string(),
            },
        )?;
    if !posture.is_host_direct() {
        return Ok(None);
    }
    let honourable = match &policy.project {
        ProjectExecutionPolicy::Projectless => true,
        ProjectExecutionPolicy::LiveDirect { access, .. } => {
            *access == ryeos_app::execution_policy::LiveAccess::ReadWrite
        }
        ProjectExecutionPolicy::Pinned { .. } => false,
    };
    if !honourable {
        return Err(refused(HostAccessRefusal::new(
            HostAccessRefusal::PROJECT_REFUSED,
            format!(
                "`{}` runs unconfined on the host, so only a read-write live project or a projectless execution can be true for it; this request's project policy cannot be enforced",
                output.root.resolved_ref
            ),
        )));
    }
    let source_closure = ryeos_app::host_access::source_closure_digest(
        output
            .composed
            .derived
            .get(ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY),
    )
    .map_err(ryeos_executor::dispatch_error::DispatchError::Internal)?;
    let subject = HostAccessSubject {
        item: &output.root.resolved_ref,
        signer: verified_signer(&output.root),
        source_closure: source_closure.as_deref(),
        runtime: None,
    };
    let current_site_id = state.threads.site_id();
    ryeos_app::host_access::admit(
        state,
        &engine,
        &subject,
        &HostAccessCaller {
            acting_principal: &principal.fingerprint,
            handler_context: Some(principal),
            target_site_id: target_site_id.filter(|target| *target != current_site_id),
            current_site_id,
            origin_site_id,
            parent_thread_id: None,
            scheduled: false,
        },
    )
    .map(Some)
    .map_err(refused)
}

/// Project capture and checkout perform blocking filesystem/CAS work. Keep
/// that work off the async HTTP worker for every execution endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectRootNormalization {
    /// The caller already supplied the canonical root, or the path is a
    /// daemon-owned workspace whose lease is keyed by its exact spelling.
    Preserve,
    /// Canonicalize a caller-supplied live path on the blocking worker.
    CanonicalizeLive,
}

pub fn project_root_normalization_from_execution_policy(
    policy: &ProjectExecutionPolicy,
) -> ProjectRootNormalization {
    match policy {
        ProjectExecutionPolicy::Projectless => ProjectRootNormalization::Preserve,
        ProjectExecutionPolicy::LiveDirect { .. }
        | ProjectExecutionPolicy::Pinned {
            source: PinnedSource::CaptureLive { .. },
            ..
        } => ProjectRootNormalization::CanonicalizeLive,
        ProjectExecutionPolicy::Pinned {
            source: PinnedSource::CurrentHead { .. } | PinnedSource::Snapshot { .. },
            ..
        } => ProjectRootNormalization::Preserve,
    }
}

pub struct ResolveProjectContextRequest {
    pub state: ryeos_app::state::AppState,
    pub source: ProjectSource,
    pub project_path: PathBuf,
    pub principal_id: String,
    pub checkout_id: String,
    pub pinned_realization: Option<project_source::PinnedContextRealization>,
    pub normalization: ProjectRootNormalization,
    pub launch_timings: Option<ryeos_app::launch_stage_timings::LaunchStageTimings>,
    /// How the snapshot this source names stands to the reach check.
    pub reach: ryeos_executor::execution::snapshot_reach::ReachInput,
}

/// The reach input for a request that names a pinned snapshot: the scope at
/// which the caller's grant holds the execute capability of `item_ref`, the
/// capability the request is admitted under. A ref that does not parse reaches
/// nothing.
pub fn snapshot_reach_for_item(
    state: &ryeos_app::state::AppState,
    item_ref: &str,
    caller_grant: Option<&CallerGrant>,
    caller_scopes: &[String],
) -> ryeos_executor::execution::snapshot_reach::ReachInput {
    use ryeos_executor::execution::snapshot_reach::{ReachInput, reach_scope};
    let Some((kind, subject)) = item_ref.split_once(':') else {
        return ReachInput::Judged(None);
    };
    let admitting = ryeos_runtime::authorizer::canonical_cap(kind, subject, "execute");
    ReachInput::Judged(reach_scope(state, caller_grant, caller_scopes, &admitting))
}

pub async fn resolve_project_context_off_thread(
    request: ResolveProjectContextRequest,
) -> Result<project_source::ResolvedProjectContext, project_source::ProjectSourceError> {
    let ResolveProjectContextRequest {
        state,
        source,
        project_path,
        principal_id,
        checkout_id,
        pinned_realization,
        normalization,
        launch_timings,
        reach,
    } = request;
    let bounded_capture = !matches!(source, ProjectSource::LiveFs);
    let operation = move || {
        let project_path = if normalization == ProjectRootNormalization::CanonicalizeLive {
            std::fs::canonicalize(&project_path).map_err(|error| {
                project_source::ProjectSourceError::Other(format!(
                    "canonicalize live project root {}: {error}",
                    project_path.display()
                ))
            })?
        } else {
            project_path
        };
        project_source::resolve_project_context(
            &state,
            &source,
            &project_path,
            &principal_id,
            &checkout_id,
            pinned_realization,
            reach,
        )
    };
    if bounded_capture {
        ryeos_executor::execution::run_bounded_project_capture_observed(operation, launch_timings)
            .await
    } else {
        ryeos_executor::execution::run_unbounded_project_capture_observed(operation, launch_timings)
            .await
    }
}

/// Stable code of the refusal for a `worker_execution` root named on a
/// snapshot that is not in the caller's own head history.
pub const WORKER_SESSION_SNAPSHOT_NOT_REACHABLE: &str = "worker_session_snapshot_not_reachable";

/// The refusal for a `worker_execution` root whose pinned source names a
/// snapshot outside the caller's own head history, or `None` when the launch
/// may proceed. A worker session reads and writes its whole workspace, so a
/// snapshot hash alone must never stand in for read authority: the hash must
/// be one of the caller's own heads or an ancestor of one. The current-head
/// and capture-live sources resolve only the caller's own content and are not
/// judged here. Undecidable reachability refuses. This reads refs and CAS, so
/// it runs on a blocking thread.
pub fn worker_execution_snapshot_refusal(
    state: &ryeos_app::state::AppState,
    root_kind: &str,
    project: &ProjectExecutionPolicy,
    caller_principal_id: &str,
) -> Option<ryeos_executor::dispatch_error::DispatchError> {
    if root_kind != ryeos_runtime::envelope::WORKER_EXECUTION_ITEM_KIND {
        return None;
    }
    let ProjectExecutionPolicy::Pinned {
        source: PinnedSource::Snapshot { hash },
        ..
    } = project
    else {
        return None;
    };
    let message = match project_source::snapshot_in_own_head_history(
        state,
        caller_principal_id,
        hash,
    ) {
        Ok(true) => return None,
        Ok(false) => format!(
            "snapshot {hash} is not in the history of any of the caller's own project heads; a worker session runs only on the caller's own pushed generations"
        ),
        Err(error) => format!(
            "snapshot {hash} could not be shown to be in the caller's own head history: {error}"
        ),
    };
    Some(
        ryeos_executor::dispatch_error::DispatchError::LaunchPolicyForbidden {
            code: WORKER_SESSION_SNAPSHOT_NOT_REACHABLE.to_owned(),
            message,
            binding: None,
        },
    )
}

/// [`worker_execution_snapshot_refusal`] off the async executor.
async fn refuse_worker_execution_snapshot_outside_own_history(
    state: &ryeos_app::state::AppState,
    root: &ryeos_engine::canonical_ref::CanonicalRef,
    project: &ProjectExecutionPolicy,
    caller_principal_id: &str,
) -> Option<ryeos_executor::dispatch_error::DispatchError> {
    if root.kind != ryeos_runtime::envelope::WORKER_EXECUTION_ITEM_KIND
        || !matches!(
            project,
            ProjectExecutionPolicy::Pinned {
                source: PinnedSource::Snapshot { .. },
                ..
            }
        )
    {
        return None;
    }
    let task_state = state.clone();
    let root_kind = root.kind.clone();
    let task_project = project.clone();
    let principal = caller_principal_id.to_owned();
    match tokio::task::spawn_blocking(move || {
        worker_execution_snapshot_refusal(&task_state, &root_kind, &task_project, &principal)
    })
    .await
    {
        Ok(refusal) => refusal,
        Err(error) => Some(
            ryeos_executor::dispatch_error::DispatchError::LaunchPolicyForbidden {
                code: WORKER_SESSION_SNAPSHOT_NOT_REACHABLE.to_owned(),
                message: format!("snapshot reachability check stopped: {error}"),
                binding: None,
            },
        ),
    }
}

pub(crate) fn map_project_source_error(
    error: project_source::ProjectSourceError,
) -> ryeos_executor::dispatch_error::DispatchError {
    use ryeos_executor::dispatch_error::DispatchError;
    match error {
        error @ project_source::ProjectSourceError::PushFirst { .. } => {
            DispatchError::ProjectSourcePushFirst(error.to_string())
        }
        project_source::ProjectSourceError::CheckoutFailed(detail) => {
            DispatchError::ProjectSourceCheckoutFailed(detail)
        }
        project_source::ProjectSourceError::Other(detail) => DispatchError::ProjectSource(detail),
        project_source::ProjectSourceError::OwnBundles { code, detail } => {
            DispatchError::OwnBundles { code, detail }
        }
        error @ project_source::ProjectSourceError::PinnedSnapshotNotReachable => {
            DispatchError::LaunchPolicyForbidden {
                code: ryeos_executor::execution::snapshot_reach::PINNED_SNAPSHOT_NOT_REACHABLE
                    .to_owned(),
                message: error.to_string(),
                binding: None,
            }
        }
        error @ (project_source::ProjectSourceError::AiOnlyBaseNotMutable { .. }
        | project_source::ProjectSourceError::SnapshotNotCurrentHead { .. }) => {
            DispatchError::ProjectSource(error.to_string())
        }
    }
}

/// The project identity an execution states, established once at admission
/// and sealed into its authority; nothing re-derives it on resume.
///
/// - A live run states the identity the acting principal registered for the
///   checkout (and only when it holds live write).
/// - A current-head run states the acting principal's own identity for the
///   head it was admitted from: the lookup read exactly that owner and name,
///   and the snapshot is that head.
/// - A run of a named snapshot states the acting principal's own identity
///   only when that snapshot is the principal's current head for the name
///   the snapshot declares (the same judgement as a current-head run);
///   otherwise it states none and is not refused here.
/// - A no-project head or a projectless run states none.
pub fn admission_signer_project(
    state: &ryeos_app::state::AppState,
    policy: &ExecutionPolicy,
    live_root: Option<&Path>,
    current_head_destination: Option<&project_source::ResolvedCurrentHeadDestination>,
    acting_principal: &str,
    caller_grant: Option<&CallerGrant>,
    caller_scopes: &[String],
) -> anyhow::Result<ryeos_engine::contracts::LogicalProject> {
    use ryeos_engine::contracts::{LogicalProject, LogicalProjectAbsence};
    Ok(match &policy.project {
        ProjectExecutionPolicy::Projectless => {
            LogicalProject::Absent(LogicalProjectAbsence::Projectless)
        }
        ProjectExecutionPolicy::LiveDirect { .. }
        | ProjectExecutionPolicy::Pinned {
            source: PinnedSource::CaptureLive { .. },
            ..
        } => match live_root {
            Some(root) => ryeos_app::project_registry::live_logical_project(
                state,
                acting_principal,
                caller_grant,
                caller_scopes,
                root,
            ),
            None => LogicalProject::Absent(LogicalProjectAbsence::NotRegistered),
        },
        ProjectExecutionPolicy::Pinned {
            source:
                PinnedSource::CurrentHead {
                    project: ryeos_state::project_identity::PushedProject::Named { name },
                },
            ..
        } => {
            let destination = current_head_destination.ok_or_else(|| {
                anyhow::anyhow!("a current-head run was admitted without its head lookup")
            })?;
            let owner = ryeos_app::project_owner::owner_principal(state, acting_principal)?;
            let identity = ryeos_state::project_identity::ProjectIdentity::new(owner, name.clone());
            if ryeos_state::project_identity::ProjectHeadKey::for_project(&identity)
                != destination.head
            {
                anyhow::bail!(
                    "the admitted head is not the acting principal's head for {identity}"
                );
            }
            LogicalProject::Stated(identity)
        }
        ProjectExecutionPolicy::Pinned {
            source: PinnedSource::Snapshot { hash },
            ..
        } => match project_source::current_head_logical_project(state, acting_principal, hash) {
            Ok(identity) => LogicalProject::Stated(identity),
            // A snapshot that is not the principal's current head, or that
            // cannot be judged, states no identity: it grants less, never
            // more, and the launch is judged on its own terms as before.
            Err(_) => LogicalProject::Absent(LogicalProjectAbsence::NotStated),
        },
        ProjectExecutionPolicy::Pinned { .. } => {
            LogicalProject::Absent(LogicalProjectAbsence::NotStated)
        }
    })
}

pub fn authorize_terminal_publication(
    policy: &ExecutionPolicy,
    current_head_destination: Option<&project_source::ResolvedCurrentHeadDestination>,
    caller_scopes: &[String],
    caller_grant: Option<&CallerGrant>,
    resolved_snapshot_hash: Option<&str>,
    state: &ryeos_app::state::AppState,
) -> anyhow::Result<()> {
    let ProjectExecutionPolicy::Pinned {
        realization:
            PinnedRealization::Cow {
                terminal_publication:
                    TerminalPublication::AdvanceHead {
                        head_ref,
                        expected_hash,
                    },
            },
        ..
    } = &policy.project
    else {
        return Ok(());
    };

    // The only head an advance may name is the one the current-head lookup
    // admitted; nothing is rebuilt from a path. Whose it may be is the one
    // check's, at the head's owner, below.
    let destination = current_head_destination.ok_or_else(|| {
        anyhow::anyhow!("advance-head publication requires a current-head project source")
    })?;
    let admitted_head_ref = destination.head.ref_path();
    if head_ref != &admitted_head_ref {
        anyhow::bail!(
            "advance-head ref does not identify the acting principal's admitted project HEAD: expected {admitted_head_ref:?}, got {head_ref:?}"
        );
    }
    if resolved_snapshot_hash != Some(expected_hash.as_str()) {
        anyhow::bail!(
            "advance-head expected hash does not match the selected execution generation: expected {}, selected {:?}",
            expected_hash,
            resolved_snapshot_hash
        );
    }
    let current_head = state
        .state_store
        .with_state_db(|db| db.read_project_head(&destination.head))?;
    if current_head.as_deref() != Some(expected_hash.as_str()) {
        anyhow::bail!(
            "advance-head expected hash is stale: expected {}, current HEAD {:?}",
            expected_hash,
            current_head
        );
    }
    check_head_write(
        state.authorizer.as_ref(),
        caller_grant,
        caller_scopes,
        destination.head.owner(),
    )
    .map(|_| ())
    .map_err(|_| {
        anyhow::anyhow!(
            "advance-head publication requires fixed capability `{}`",
            ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY
        )
    })
}

/// The advance writes the destination head's project: the caller's whole
/// grant judged at that head's owner, so a scope-own key advances only a head
/// its own identity owns.
fn check_head_write(
    authorizer: &ryeos_runtime::authorizer::Authorizer,
    caller_grant: Option<&CallerGrant>,
    caller_scopes: &[String],
    head_owner: &ryeos_state::principal_id::PrincipalId,
) -> Result<ryeos_runtime::grant_check::Proof, ryeos_runtime::grant_check::Refusal> {
    check_caller(
        authorizer,
        caller_grant,
        caller_scopes,
        &AuthorizationPolicy::require(ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY),
        &Target {
            owner: Owner::Known(head_owner.clone()),
            resource: None,
        },
    )
}

pub fn preauthorize_execution_policy(
    policy: &ExecutionPolicy,
    caller_scopes: &[String],
    caller_grant: Option<&CallerGrant>,
    state: &ryeos_app::state::AppState,
) -> anyhow::Result<()> {
    preauthorize_execution_policy_with(
        policy,
        caller_scopes,
        caller_grant,
        state.authorizer.as_ref(),
    )
}

/// [`preauthorize_execution_policy`] over the authorizer alone, for callers
/// that hold no [`ryeos_app::state::AppState`].
pub fn preauthorize_execution_policy_with(
    policy: &ExecutionPolicy,
    caller_scopes: &[String],
    caller_grant: Option<&CallerGrant>,
    authorizer: &ryeos_runtime::authorizer::Authorizer,
) -> anyhow::Result<()> {
    policy.validate()?;
    // An environment that reads the operator's vault is operator authority,
    // not a consequence of holding execute rights on the item. Refuse it here,
    // before any capture, launch reservation, or secret read.
    ryeos_app::execution_policy::authorize_operator_vault_exposure(
        authorizer,
        caller_scopes,
        &policy.environment,
    )?;
    if let ProjectExecutionPolicy::LiveDirect { access, .. } = &policy.project {
        let required_capability = access.required_capability();
        // Before the checkout is named: the caller's own identity, judged
        // again at the registration's owner once the project is resolved.
        ryeos_app::execution_policy::authorize_live_project_access(
            authorizer,
            caller_grant,
            caller_scopes,
            *access,
            &launch_target(caller_grant),
        )
        .map_err(|_| {
            anyhow::anyhow!(
                "live project execution requires admitted capability `{required_capability}`"
            )
        })?;
    }
    if matches!(
        &policy.project,
        ProjectExecutionPolicy::Pinned {
            realization: PinnedRealization::Cow {
                terminal_publication: TerminalPublication::AdvanceHead { .. },
            },
            ..
        }
    ) {
        // The only head an advance may name is the caller's own, so this early
        // refusal judges the caller's grant at its own identity; the head's
        // owner is judged again once the destination is resolved.
        check_caller(
            authorizer,
            caller_grant,
            caller_scopes,
            &AuthorizationPolicy::require(
                ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY,
            ),
            &launch_target(caller_grant),
        )
        .map_err(|_| {
            anyhow::anyhow!(
                "advance-head publication requires fixed capability `{}`",
                ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY
            )
        })?;
    }
    Ok(())
}

/// The stable code of the execute route's refusal when the caller's scopes
/// do not hold `ryeos.execute.<kind>.<subject>` for the item it names.
pub const MISSING_REQUIRED_CAPABILITY: &str = "missing_required_capability";

/// The typed 403 for a caller whose scopes lack the execute capability of the
/// item it names. The message text is kept as before; the code is the field a
/// client reads.
fn missing_required_capability_error(required_cap: &str) -> RouteDispatchError {
    RouteDispatchError::Structured {
        code: MISSING_REQUIRED_CAPABILITY.to_owned(),
        status: StatusCode::FORBIDDEN.as_u16(),
        body: json!({
            "error": format!("missing required capability: {required_cap}"),
            "error_code": MISSING_REQUIRED_CAPABILITY,
            "required_capability": required_cap,
        }),
        thread_id: None,
    }
}

/// The typed 403 for a caller whose execute capability was passed on through
/// a chain that broke: the code names how (`issuer_not_holding`,
/// `issuer_missing`, `issuer_cycle`) and the message names the link.
fn issuer_broken_error(
    required_cap: &str,
    refusal: &ryeos_runtime::grant_check::Refusal,
) -> RouteDispatchError {
    RouteDispatchError::Structured {
        code: refusal.code().to_owned(),
        status: StatusCode::FORBIDDEN.as_u16(),
        body: json!({
            "error": refusal.to_string(),
            "error_code": refusal.code(),
            "required_capability": required_cap,
        }),
        thread_id: None,
    }
}

/// The typed 403 for an operator-vault preauthorization refusal, naming the
/// missing capability. Any other refusal returns `None` and keeps the
/// caller's existing route error shape.
pub(crate) fn operator_vault_route_error(error: &anyhow::Error) -> Option<RouteDispatchError> {
    use ryeos_app::execution_policy::OperatorVaultCapabilityRequired;
    let refusal = error.downcast_ref::<OperatorVaultCapabilityRequired>()?;
    Some(RouteDispatchError::Structured {
        code: OperatorVaultCapabilityRequired::CODE.to_owned(),
        status: StatusCode::FORBIDDEN.as_u16(),
        body: json!({
            "error": refusal.to_string(),
            "error_code": OperatorVaultCapabilityRequired::CODE,
            "required_capability": refusal.required_capability(),
        }),
        thread_id: None,
    })
}

// ── Mode ──────────────────────────────────────────────────────────────────

pub struct ExecuteMode;

pub struct CompiledExecuteMode;

impl ResponseMode for ExecuteMode {
    fn key(&self) -> &'static str {
        "execute"
    }

    fn allows_zero_timeout(&self) -> bool {
        true
    }

    fn compile(
        &self,
        raw: &RawRouteSpec,
    ) -> Result<Arc<dyn CompiledResponseMode>, RouteConfigError> {
        if raw.auth != "ryeos_signed" {
            return Err(RouteConfigError::InvalidResponseSpec {
                id: raw.id.clone(),
                mode: "execute".into(),
                reason: format!(
                    "execute mode requires auth = 'ryeos_signed'; got '{}'",
                    raw.auth
                ),
            });
        }

        if raw.execute.is_some() {
            return Err(RouteConfigError::InvalidResponseSpec {
                id: raw.id.clone(),
                mode: "execute".into(),
                reason: "execute mode must not have a top-level 'execute' block".into(),
            });
        }

        if raw.response.source.is_some() {
            return Err(RouteConfigError::InvalidResponseSpec {
                id: raw.id.clone(),
                mode: "execute".into(),
                reason: "execute mode must not declare response.source".into(),
            });
        }

        if raw.response.status.is_some()
            || raw.response.content_type.is_some()
            || raw.response.body_b64.is_some()
        {
            return Err(RouteConfigError::InvalidResponseSpec {
                id: raw.id.clone(),
                mode: "execute".into(),
                reason: "execute mode must not set static-mode fields \
                    (status / content_type / body_b64)"
                    .into(),
            });
        }

        match raw.request.body {
            RawRequestBody::Json => {}
            RawRequestBody::ObjectsPutV1 => {
                return Err(RouteConfigError::InvalidResponseSpec {
                    id: raw.id.clone(),
                    mode: "execute".into(),
                    reason: "execute mode does not accept the objects_put_v1 body profile".into(),
                });
            }
            _ => {
                return Err(RouteConfigError::InvalidResponseSpec {
                    id: raw.id.clone(),
                    mode: "execute".into(),
                    reason: format!(
                        "execute mode requires request.body = json; got {:?}",
                        raw.request.body
                    ),
                });
            }
        }

        Ok(Arc::new(CompiledExecuteMode))
    }
}

#[axum::async_trait]
impl CompiledResponseMode for CompiledExecuteMode {
    fn is_streaming(&self) -> bool {
        false
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    async fn handle(
        &self,
        _compiled: &CompiledRoute,
        ctx: RouteDispatchContext,
    ) -> Result<axum::response::Response, RouteDispatchError> {
        let request: ExecuteRequest = ryeos_handler_protocol::from_json_slice_strict(&ctx.body_raw)
            .map_err(|e| RouteDispatchError::BadRequest(format!("invalid JSON body: {e}")))?;
        // A forwarding node asks for a result signed for this exact request.
        // The request was verified by the `ryeos_signed` invoker; recompute
        // its digest from the same bytes.
        let attestation_binding = if request.attest_result {
            let request_digest = crate::auth::signed_request_digest(
                &ctx.state.identity.principal_id(),
                ctx.request_parts.method.as_str(),
                &ctx.request_parts.uri,
                &ctx.request_parts.headers,
                &ctx.body_raw,
            )
            .ok_or_else(|| {
                RouteDispatchError::BadRequest(
                    "attest_result requires a ryeos_signed request".to_string(),
                )
            })?;
            Some((request_digest, request.item_ref.clone()))
        } else {
            None
        };
        // This assertion belongs to the authenticated wire ingress. Nested
        // admission consumes verified handler authority, not a second proof.
        ryeos_node_runtime::identity::validate_forwarding_origin_assertion(
            request.required_origin_site_id.as_deref(),
            ctx.principal.authorized_key_class,
            ctx.principal.authenticated_origin_site_id.as_deref(),
        )
        .map_err(|e| RouteDispatchError::Forbidden(format!("{e:#}")))?;
        // HTTP only owns ingress/response adaptation, never a second admission.
        let accepted = ctx.request_parts.uri.path() == "/execute/launch";
        let identity = ctx.state.identity.clone();
        // The answer goes to whoever sent the request. Its secret floor is
        // built once, before the run: a caller that is not the operator
        // receives the outcome only when it holds none of the node's secrets.
        let floor = caller_floor(&ctx.state, Some(&ctx.principal))?;
        let admitted = admit_execution_with_publication(
            request,
            ctx.principal.handler_context(),
            ctx.state,
            accepted,
            ctx.launch_timings,
            ctx.publication,
        )
        .await;
        let mut outcome = floor_admission(floor.as_deref(), admitted)?;
        if let Some((request_digest, item_ref)) = attestation_binding
            && outcome.status.is_success()
        {
            crate::remote::result_attestation::attest(
                &mut outcome.body,
                &identity,
                &request_digest,
                &item_ref,
            )
            .map_err(|error| {
                RouteDispatchError::Internal(format!("sign remote execute result: {error}"))
            })?;
        }
        Ok((outcome.status, axum::Json(outcome.body)).into_response())
    }
}

/// What the caller receives of an admission: an outcome through
/// [`floor_outcome`], and a refusal or failure whole for the operator but,
/// for any other caller, only when its text and body hold none of the node's
/// secrets.
fn floor_admission(
    floor: Option<&ryeos_app::secret_floor::SecretFloor>,
    admitted: Result<AdmissionOutcome, RouteDispatchError>,
) -> Result<AdmissionOutcome, RouteDispatchError> {
    match admitted {
        Ok(outcome) => floor_outcome(floor, outcome),
        Err(error) => Err(crate::routes::secret_floor_gate::withhold_error(
            floor, error,
        )),
    }
}

/// What the caller receives of an execution outcome: the body whole for the
/// operator (`floor` is `None`), otherwise only a body that holds none of the
/// node's secrets.
fn floor_outcome(
    floor: Option<&ryeos_app::secret_floor::SecretFloor>,
    outcome: AdmissionOutcome,
) -> Result<AdmissionOutcome, RouteDispatchError> {
    Ok(AdmissionOutcome {
        status: outcome.status,
        body: crate::routes::secret_floor_gate::withhold_answer(floor, outcome.body)?,
    })
}

/// Typed execution result shared by HTTP and command-service callers. Errors
/// retain their exact structured payload and status without an HTTP roundtrip.
pub(crate) struct AdmissionOutcome {
    pub status: StatusCode,
    pub body: Value,
}

impl From<Value> for AdmissionOutcome {
    fn from(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body,
        }
    }
}
impl From<(StatusCode, Value)> for AdmissionOutcome {
    fn from((status, body): (StatusCode, Value)) -> Self {
        Self { status, body }
    }
}

/// The answer for a refused live project path: 403 with one fixed body for a
/// key that is not the operator (whatever the cause), and the operator's own
/// 400 or 403 texts.
fn live_project_path_response(
    refusal: &ryeos_app::live_project_path::LiveProjectPathRefusal,
) -> (StatusCode, Value) {
    use ryeos_app::live_project_path::LiveProjectPathRefusal as Refusal;
    let status = match refusal {
        Refusal::NotRegisteredToCaller
        | Refusal::NodeInternal(_)
        | Refusal::OutsideConfinedWorkspace => StatusCode::FORBIDDEN,
        Refusal::BadPath(_) => StatusCode::BAD_REQUEST,
        Refusal::ConfinedWalkFault(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, json!({ "error": refusal.to_string() }))
}

/// Sole buffered/accepted admission owner. Callers supply verified identity,
/// not reconstructed principals or synthetic HTTP requests. A nested call
/// retains identity/grants/origin but receives its own service-local root.
pub(crate) async fn admit_execution(
    request: ExecuteRequest,
    principal: crate::handler_context::HandlerContext,
    state: ryeos_app::state::AppState,
    accepted_ingress: bool,
    launch_timings: Option<ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> Result<AdmissionOutcome, RouteDispatchError> {
    admit_execution_with_publication(
        request,
        principal,
        state,
        accepted_ingress,
        launch_timings,
        None,
    )
    .await
}

async fn admit_execution_with_publication(
    mut request: ExecuteRequest,
    principal: crate::handler_context::HandlerContext,
    state: ryeos_app::state::AppState,
    accepted_ingress: bool,
    launch_timings: Option<ryeos_app::launch_stage_timings::LaunchStageTimings>,
    publication: Option<Arc<ryeos_executor::SelectedApplicationPublication>>,
) -> Result<AdmissionOutcome, RouteDispatchError> {
    principal
        .require_verified()
        .map_err(|_| RouteDispatchError::Unauthorized)?;
    let execution_origin_site_id = principal.execution_origin(state.threads.site_id());
    // Narrowing to the caller's own scopes changes nothing they hold, so the
    // grant behind those scopes still stands beside them at the gate.
    let caller_grant = principal.caller_grant.clone();
    // Narrowing is for what a run will carry, so it clears the request's own
    // act. That act is read first and held beside the narrowed context: only
    // the in-process service step of this request's root item takes it back.
    let request_act = principal.request_fresh_act();
    let principal = principal
        .narrowed_for_execution(
            principal.scopes.clone(),
            state.threads.site_id(),
            &execution_origin_site_id,
        )
        .map_err(|e| RouteDispatchError::Forbidden(format!("{e:#}")))?
        .holding_root_fresh_act(request_act);
    let caller_principal_id = principal.fingerprint.clone();
    ryeos_app::project_owner::require_expected_owner(
        &state,
        &caller_principal_id,
        request.expected_owner.as_ref(),
    )
    .map_err(|error| RouteDispatchError::Forbidden(format!("{error:#}")))?;
    let caller_scopes = principal.scopes.clone();
    request
        .execution_policy
        .validate()
        .map_err(|error| RouteDispatchError::BadRequest(format!("{error:#}")))?;
    request.launch_mode = match request.execution_policy.response {
        ExecutionResponse::Wait => "wait".to_string(),
        ExecutionResponse::Accepted => "accepted".to_string(),
    };
    request.target_site_id = match &request.execution_policy.target {
        ExecutionTarget::Here => None,
        ExecutionTarget::Site { site_id } => Some(site_id.clone()),
    };
    let project_source = project_source_from_execution_policy(&request.execution_policy.project);
    if let Some(timings) = launch_timings.as_ref() {
        let (source_class, realization_class) =
            project_execution_dimension_classes(&request.execution_policy.project);
        timings.set_project_dimensions(source_class, realization_class);
    }
    if accepted_ingress && request.execution_policy.response != ExecutionResponse::Accepted {
        return Err(RouteDispatchError::BadRequest(
            "/execute/launch requires execution_policy.response=accepted".to_string(),
        ));
    }
    if accepted_ingress && request.launch_id.is_none() {
        return Err(RouteDispatchError::BadRequest(
            "/execute/launch requires a caller-retained launch_id".to_string(),
        ));
    }
    if accepted_ingress
        && !request
            .launch_id
            .as_deref()
            .is_some_and(ryeos_app::state_store::is_canonical_launch_id)
    {
        return Err(RouteDispatchError::BadRequest(
            "launch_id must be L- followed by exactly 32 hexadecimal characters".to_string(),
        ));
    }
    if !accepted_ingress && request.execution_policy.response == ExecutionResponse::Accepted {
        return Err(RouteDispatchError::BadRequest(
            "execution_policy.response=accepted is supported only by /execute/launch".to_string(),
        ));
    }
    if !accepted_ingress && request.launch_id.is_some() {
        return Err(RouteDispatchError::BadRequest(
            "launch_id is accepted only by /execute/launch".to_string(),
        ));
    }

    let item_ref = &request.item_ref;
    if let Err(error) =
        ryeos_executor::execution::launch_preparation::validate_ref_bindings(&request.ref_bindings)
    {
        return Ok(dispatch_error_response(error));
    }
    request.product_selections = ryeos_state::external_content::products::composition::canonicalize_product_selection_inputs(request.product_selections)
        .map_err(|error| RouteDispatchError::BadRequest(format!("{error:#}")))?;
    let no_project_requested = matches!(
        &request.execution_policy.project,
        ProjectExecutionPolicy::Projectless
    );
    validate_project_path_presence(
        &request.execution_policy.project,
        request.project_path.as_deref(),
    )
    .map_err(|message| RouteDispatchError::BadRequest(message.to_string()))?;
    let root_canonical =
        ryeos_engine::canonical_ref::CanonicalRef::parse(item_ref).map_err(|error| {
            RouteDispatchError::BadRequest(format!("invalid item ref '{item_ref}': {error}"))
        })?;
    let remote_target_requested = request
        .target_site_id
        .as_deref()
        .is_some_and(|target| target != state.threads.site_id());
    if remote_target_requested && !request.product_selections.is_empty() {
        return Err(RouteDispatchError::BadRequest(
                "product selectors are not supported for remote execution in the first composition lane"
                    .to_string(),
            ));
    }
    if request.launch_mode == "accepted" && remote_target_requested {
        return Ok(dispatch_error_response(target_site_unsupported(
            request.target_site_id.as_deref().unwrap_or_default(),
            "launch_mode 'accepted' is not supported with remote target_site_id",
        )));
    }
    if request.launch_mode == "accepted" && request.validate_only {
        return Err(RouteDispatchError::BadRequest(
            "validate_only is not supported with launch_mode='accepted'".to_string(),
        ));
    }
    // Validation uses the same selected project generation, request engine
    // and root admission as execution. Do not replace pinned authority with
    // LiveFs to inspect it: that loses its exact content bindings. The
    // downstream validate-only branches prepare/preview the admitted route
    // without launching the workload or publishing a terminal candidate.
    if request.state_root.is_some()
        && !matches!(
            &request.execution_policy.project,
            ProjectExecutionPolicy::LiveDirect { .. }
        )
    {
        return Err(RouteDispatchError::BadRequest(
            "state_root requires live_direct project authority".to_string(),
        ));
    }

    // Capability check: derive the required cap from the item_ref
    // (e.g. "directive:apps/example-app/ai_chat" →
    //  "ryeos.execute.directive.apps/example-app/ai_chat") and check
    // via the unified Authorizer. This replaces the old ad-hoc
    // `s == "*" || s == "execute"` check, supporting fine-grained
    // `ryeos.execute.<kind>.<subject>` scopes and wildcards like
    // `ryeos.execute.*` or `ryeos.execute.directive.*`.
    {
        let (kind, subject) = item_ref.split_once(':').ok_or_else(|| {
            RouteDispatchError::BadRequest(format!("invalid item_ref: {}", item_ref))
        })?;
        let required_cap = ryeos_runtime::authorizer::canonical_cap(kind, subject, "execute");
        let policy = AuthorizationPolicy::require(&required_cap);
        check_launch_head(
            &state.authorizer,
            caller_grant.as_ref(),
            &caller_scopes,
            kind,
            &policy,
        )
        .map_err(|_| {
            // A name refused because the chain it was passed on through
            // broke is refused naming that link. The narrowed context
            // holds no grant, so the one admission read is used.
            caller_grant
                .as_ref()
                .and_then(|grant| {
                    grant.issuer_broken(&required_cap, |pattern| {
                        ryeos_runtime::grant_check::name_covers(pattern, &required_cap)
                    })
                })
                .map(|refusal| issuer_broken_error(&required_cap, &refusal))
                .unwrap_or_else(|| missing_required_capability_error(&required_cap))
        })?;
    }
    for (name, bound_ref) in &request.ref_bindings {
        let canonical =
            ryeos_engine::canonical_ref::CanonicalRef::parse(bound_ref).map_err(|error| {
                RouteDispatchError::BadRequest(format!("invalid ref_bindings.{name}: {error}"))
            })?;
        let required_cap = ryeos_runtime::authorizer::canonical_cap(
            &canonical.kind,
            &canonical.bare_id,
            "execute",
        );
        let policy = AuthorizationPolicy::require(&required_cap);
        check_caller(
            &state.authorizer,
            caller_grant.as_ref(),
            &caller_scopes,
            &policy,
            &launch_target(caller_grant.as_ref()),
        )
        .map_err(|_| {
            RouteDispatchError::Forbidden(format!(
                "missing required capability for ref binding '{name}': {required_cap}"
            ))
        })?;
    }

    let usage_subject = request.usage_subject.clone();
    let usage_subject_asserted_by = if let Some(subject) = &usage_subject {
        subject
            .validate()
            .map_err(|e| RouteDispatchError::BadRequest(format!("{e:#}")))?;
        let required_cap = format!("ryeos.execute.on_behalf_of.{}", subject.namespace);
        let policy = AuthorizationPolicy::require(&required_cap);
        // Acting on behalf of a usage subject names no record, so only a
        // scope-any entry reaches it.
        check_caller(
            &state.authorizer,
            caller_grant.as_ref(),
            &caller_scopes,
            &policy,
            &Target::undeclared(),
        )
        .map_err(|_| {
            RouteDispatchError::Forbidden(format!("missing required capability: {}", required_cap))
        })?;
        Some(caller_principal_id.clone())
    } else {
        None
    };

    // Reject unauthorized policy shapes before reserving a durable launch
    // coordinate. Everything above is bounded parsing/authorization; no
    // filesystem capture or execution-capable work has begun.
    if let Err(error) = preauthorize_execution_policy(
        &request.execution_policy,
        &caller_scopes,
        caller_grant.as_ref(),
        &state,
    ) {
        return Err(operator_vault_route_error(&error)
            .unwrap_or_else(|| RouteDispatchError::BadRequest(error.to_string())));
    }

    // A worker execution root on an explicitly named snapshot runs only on a
    // generation in the caller's own head history. Judged before the launch
    // coordinate is reserved and before any workspace is materialised.
    if let Some(refusal) = refuse_worker_execution_snapshot_outside_own_history(
        &state,
        &root_canonical,
        &request.execution_policy.project,
        &caller_principal_id,
    )
    .await
    {
        return Ok(dispatch_error_response(refusal));
    }

    // This authenticated read-side control returns before project realization,
    // product selection or any accepted-launch/CAS/thread owner is created.
    if request.validation_scope == ryeos_runtime::command::ValidationScope::SourceObservation {
        request
            .require_source_observation_shape()
            .map_err(|error| RouteDispatchError::BadRequest(error.to_owned()))?;
        let observation_state = state.clone();
        let observation_ref = request.item_ref.clone();
        let observation = tokio::task::spawn_blocking(move || {
            ryeos_app::source_closure_admission::observe_bundle_structured_source(
                &observation_state,
                &observation_ref,
            )
        })
        .await
        .map_err(|error| {
            RouteDispatchError::BadRequest(format!("source observation task failed: {error}"))
        })?
        .map_err(|error| RouteDispatchError::BadRequest(format!("{error:#}")))?;
        let value = serde_json::to_value(observation)
            .map_err(|error| RouteDispatchError::BadRequest(error.to_string()))?;
        return Ok(json!({"result": value}).into());
    }

    // The caller retained `launch_id` before sending the request. Reserve
    // it after authorization but before canonicalization, workspace
    // creation, capture, checkout, or runtime preflight can block. Once
    // this succeeds every uncertain HTTP outcome has an exact owner-bound
    // status and a retry can never race still-running admission work.
    let mut accepted_admission_guard = if request.launch_mode == "accepted" {
        let launch_id = request
            .launch_id
            .as_deref()
            .expect("accepted route validated caller-retained launch id");
        Some(
            crate::routes::launch::AcceptedLaunchAdmissionGuard::reserve(
                &state,
                launch_id,
                &caller_principal_id,
            )
                .map_err(|error| match error {
                    ryeos_app::state_store::LaunchPlanningReservationError::AlreadyReserved(_) => {
                        RouteDispatchError::Conflict(
                            "launch_id is unavailable; query its exact owner-bound status and do not relaunch while its state is planning, bound, or unknown"
                                .to_string(),
                        )
                    }
                    ryeos_app::state_store::LaunchPlanningReservationError::CapacityExceeded(_) => {
                        RouteDispatchError::ServiceUnavailable {
                            code: "launch_planning_capacity_exceeded".to_string(),
                            message: "pending launch admission reached node capacity".to_string(),
                        }
                    }
                    ryeos_app::state_store::LaunchPlanningReservationError::Internal(error) => {
                        RouteDispatchError::Internal(format!(
                            "reserve accepted launch identity: {error:#}"
                        ))
                    }
                })?,
        )
    } else {
        None
    };

    let site_id = state.threads.site_id();
    let checkout_id = format!(
        "pre-{}-{:08x}",
        lillux::time::timestamp_millis(),
        rand::random::<u32>()
    );
    let mut no_project_guard = None;
    // For PushedHead, the client MUST send a canonical path so
    // push and execute hash the same string. resolve_project_context
    // re-runs canonical_project_ref defensively, but we still need
    // a PathBuf here to feed it.
    //
    // The admission of a live project path, kept so the launch is built on
    // the directory it opened.
    let mut live_admission: Option<ryeos_app::live_project_path::AdmittedLiveProject> = None;
    let project_path = match &request.project_path {
        Some(p) => {
            let path = std::path::PathBuf::from(p);
            if p == NO_PROJECT_SENTINEL {
                if matches!(&project_source, ProjectSource::PushedHead { .. }) {
                    path
                } else {
                    return Ok((
                            StatusCode::BAD_REQUEST,
                            json!({
                                "error": "the no-project sentinel is valid only for pushed_head execution"
                            }),
                        )
                            .into());
                }
            } else {
                let live_source = matches!(
                    &project_source,
                    ProjectSource::LiveFs | ProjectSource::CaptureLiveFullProject
                );
                if !live_source && !path.is_absolute() {
                    return Ok((
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "project_path must be absolute" }),
                    )
                        .into());
                }
                if live_source {
                    // A launch reaches every owner's checkouts, and paths no
                    // registration holds, only when the caller holds the
                    // item's execute capability at scope any: the one check,
                    // at no declared owner.
                    let every_owner = item_ref.split_once(':').is_some_and(|(kind, subject)| {
                        check_caller(
                            &state.authorizer,
                            caller_grant.as_ref(),
                            &caller_scopes,
                            &AuthorizationPolicy::require(
                                &ryeos_runtime::authorizer::canonical_cap(kind, subject, "execute"),
                            ),
                            &Target::undeclared(),
                        )
                        .is_ok()
                    });
                    match ryeos_app::live_project_path::admit_live_project_path(
                        &state,
                        &caller_principal_id,
                        every_owner,
                        &path,
                    ) {
                        Ok(admitted) => {
                            let canonical = admitted.canonical().to_path_buf();
                            live_admission = Some(admitted);
                            canonical
                        }
                        Err(refusal) => return Ok(live_project_path_response(&refusal).into()),
                    }
                } else {
                    path
                }
            }
        }
        None => {
            if !matches!(&project_source, ProjectSource::LiveFs) {
                return Ok((
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "project_path is required when project_source is pushed_head" }),
                    ).into());
            }
            let (workspace, guard) = create_isolated_no_project_workspace(&state, &checkout_id)
                .map_err(|error| {
                    RouteDispatchError::Internal(format!(
                        "prepare isolated no-project workspace: {error:#}"
                    ))
                })?;
            no_project_guard = Some(guard);
            workspace
        }
    };

    if request.project_path.is_some()
        && matches!(
            &project_source,
            ProjectSource::LiveFs | ProjectSource::CaptureLiveFullProject
        )
        && !project_path.join(ryeos_engine::AI_DIR).is_dir()
    {
        return Ok((
            StatusCode::BAD_REQUEST,
            json!({
                "error": "live project_path must name a project root containing .ryeos"
            }),
        )
            .into());
    }

    // ── Runtime state-root override ─────────────────────────────
    // Validate the deliberate `state_root` control before it reaches
    // provenance: live-fs only, explicit project required,
    // absolute path. The directory must already exist: callers cannot use
    // this field to make the daemon create arbitrary host paths. Enforced
    // isolation launches additionally require it to fall under an explicit
    // operator-declared writable root.
    let state_root: Option<std::path::PathBuf> = match &request.state_root {
        None => None,
        Some(raw) => {
            let path = std::path::PathBuf::from(raw);
            if !matches!(&project_source, ProjectSource::LiveFs) {
                return Ok((
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "state_root is a live-fs control; pushed_head executions already run in an ephemeral checkout" }),
                    ).into());
            }
            if no_project_requested {
                return Ok((
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "state_root requires an explicit project_path (the source root it redirects state away from)" }),
                    ).into());
            }
            if !path.is_absolute() {
                return Ok((
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("state_root must be an absolute path, got '{raw}'") }),
                )
                    .into());
            }
            // The override's whole purpose is keeping runtime state OUT
            // of the executed source tree; a state root inside (or equal
            // to) the project recreates the pollution with extra
            // indirection. Lexical check first, then canonicalize both
            // existing paths so symlinked spellings cannot sneak one in.
            if path.starts_with(&project_path) {
                return Ok((
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!(
                            "state_root '{raw}' is inside the project source tree \
                             '{}'; the override exists to keep runtime state out of \
                             the executed source — pick a path outside the project",
                            project_path.display()
                        ) }),
                )
                    .into());
            }
            let canonical_state = match std::fs::canonicalize(&path) {
                Ok(path) if path.is_dir() => path,
                Ok(_) => {
                    return Ok((
                        StatusCode::BAD_REQUEST,
                        json!({ "error": format!(
                                "state_root '{raw}' must name an existing directory"
                            ) }),
                    )
                        .into());
                }
                Err(error) => {
                    return Ok((
                        StatusCode::BAD_REQUEST,
                        json!({ "error": format!(
                                "state_root '{raw}' must name an existing directory: {error}"
                            ) }),
                    )
                        .into());
                }
            };
            let canonical_project = match std::fs::canonicalize(&project_path) {
                Ok(path) => path,
                Err(error) => {
                    return Ok((
                        StatusCode::BAD_REQUEST,
                        json!({ "error": format!(
                                "project source '{}' could not be canonicalized: {error}",
                                project_path.display()
                            ) }),
                    )
                        .into());
                }
            };
            if canonical_state.starts_with(&canonical_project) {
                return Ok((
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!(
                            "state_root '{raw}' is inside the project source tree \
                             '{}'; the override exists to keep runtime state out of \
                             the executed source — pick a path outside the project",
                            project_path.display()
                        ) }),
                )
                    .into());
            }
            Some(canonical_state)
        }
    };

    // Resolve project execution context.
    let pinned_realization = pinned_realization_from_execution_policy(
        &request.execution_policy.project,
    )
    .map(|realization| {
        if request.validate_only {
            // Preflight resolves immutable source, not a running
            // workspace. Retain the requested execution policy for
            // admission checks, but borrow the exact read-only cache
            // generation for inspection. Allocating a CoW workspace
            // here would leave a journal owner with no thread to
            // settle it, and copy a project that is never executed.
            project_source::PinnedContextRealization::ReadOnly
        } else {
            realization
        }
    });
    let mut project_ctx = match resolve_project_context_off_thread(ResolveProjectContextRequest {
        state: state.clone(),
        source: project_source.clone(),
        project_path: project_path.clone(),
        principal_id: caller_principal_id.clone(),
        checkout_id: checkout_id.clone(),
        pinned_realization,
        normalization: ProjectRootNormalization::Preserve,
        launch_timings: None,
        reach: snapshot_reach_for_item(
            &state,
            &request.item_ref,
            caller_grant.as_ref(),
            &caller_scopes,
        ),
    })
    .await
    {
        Ok(ctx) => ctx,
        Err(err) => {
            return Ok(dispatch_error_response(map_project_source_error(err)));
        }
    };
    // The no-project scratch root remains live through capture. Execution
    // itself uses the immutable captured checkout and its own guard.
    let no_project_lifeline = no_project_guard.clone();
    let _no_project_source_guard = no_project_guard;

    let resolved_contract = resolve_execution_contract(
        &request.execution_policy,
        &project_source,
        &project_ctx,
        live_admission.as_ref(),
        no_project_lifeline.clone(),
        state_root.clone(),
        &caller_principal_id,
        &caller_scopes,
        caller_grant.as_ref(),
        &state,
    )
    .map_err(|error| RouteDispatchError::BadRequest(format!("{error:#}")))?;
    // A tool that declares host authority is admitted here, before anything
    // runs: the node lane, the operator's exact grant and the configured
    // local operator. Its project authority is then sealed as what actually
    // runs (`unconfined_host`). The executor checks again at launch.
    let host_access = match admit_host_direct_execution(
        &state,
        &request.execution_policy,
        &root_canonical,
        no_project_requested,
        &project_ctx,
        &resolved_contract.provenance,
        &principal,
        request.target_site_id.as_deref(),
        &execution_origin_site_id,
    ) {
        Ok(admitted) => admitted,
        Err(error) => return Ok(dispatch_error_response(error)),
    };
    let resolved_contract = if host_access.is_some() {
        resolve_execution_contract_with_posture(
            &request.execution_policy,
            &project_source,
            &project_ctx,
            live_admission.as_ref(),
            no_project_lifeline.clone(),
            state_root.clone(),
            &caller_principal_id,
            &caller_scopes,
            caller_grant.as_ref(),
            &state,
            ryeos_engine::contracts::ExecutionPosture::HostDirect,
        )
        .map_err(|error| RouteDispatchError::BadRequest(format!("{error:#}")))?
    } else {
        resolved_contract
    };
    let ResolvedExecutionContract {
        provenance,
        lifecycle_authority,
    } = resolved_contract;

    // Build plan context.
    use ryeos_engine::contracts::{EffectivePrincipal, PlanContext};

    let plan_ctx = PlanContext {
        logical_project: provenance.signer_project(),
        requested_by: EffectivePrincipal::Local(ryeos_engine::contracts::Principal {
            fingerprint: caller_principal_id.clone(),
            scopes: caller_scopes.clone(),
        }),
        // The isolated directory gives no-project execution a safe cwd; it
        // is runtime provenance, not project identity. Keep the explicit
        // `None` contract so service audit rows and policy never mistake a
        // disposable `no-project-pre-*` workspace for a real project.
        project_context: execution_project_context(
            no_project_requested,
            &project_ctx.effective_path,
        ),
        subject_resolution_authority: provenance.subject_resolution_authority(),
        current_site_id: site_id.to_string(),
        origin_site_id: execution_origin_site_id,
        execution_hints: {
            let mut hints = ryeos_engine::contracts::ExecutionHints::default();
            if request.debug_raw {
                hints.values.insert("debug_raw".to_string(), json!(true));
            }
            hints
        },
        scheduled_fire: None,
        validate_only: request.validate_only,
    };

    let exec_ctx = ryeos_executor::executor::ExecutionContext {
        principal_fingerprint: caller_principal_id.clone(),
        caller_scopes: caller_scopes.clone(),
        caller_grant: caller_grant.clone(),
        // Per-request engine: for PushedHead this is the
        // per-snapshot overlay engine (built against the caller's
        // materialised project + trust overlay). For LiveFs
        // it's just state.engine. Either way, all downstream
        // resolution flows through this Arc.
        engine: project_ctx.request_engine.clone(),
        plan_ctx,
        requested_call: request.call().cloned(),
        disclosure_class: ryeos_app::operator_authority::disclosure_class_for(&state, &principal),
        handler_dispatch_refs: Vec::new(),
    };

    ryeos_app::command_invocation::normalize_selected_parameters(
        request.parameter_encoding,
        &mut request.parameters,
        &exec_ctx.engine,
        item_ref,
        if no_project_requested {
            None
        } else {
            Some(project_ctx.effective_path.clone())
        },
        exec_ctx.plan_ctx.subject_resolution_authority.clone(),
    )
    .map_err(RouteDispatchError::from_parameter_normalization)?;

    // ── Phase 3: target-site forwarding ────────────────────────
    // After preflight validation passes, check whether the caller
    // requested execution on a remote site. This runs BEFORE the
    // local executor protocol dispatch, so protocol-specific
    // capability checks (e.g. "remote execution not yet supported
    // for native runtimes") don't reject us first.
    if request.launch_mode == "accepted" {
        let parsed_item_ref =
            crate::routes::parsed_ref::ParsedItemRef::parse(item_ref).map_err(|e| {
                RouteDispatchError::BadRequest(format!("invalid item_ref '{}': {}", item_ref, e))
            })?;
        // Accepted launch admits any kind whose schema declares it
        // root-executable in `execution.thread_profile.root_executable`,
        // read straight from the engine's kind registry rather than a
        // hardcoded kind list. (This is a stricter, API-level gate than
        // the dispatcher's `NotRootExecutable`, which only rejects kinds
        // with no `execution:` block at all.) Authorization is orthogonal
        // and already enforced above (per-ref execute cap) and below
        // (item-declared required caps).
        let kind = parsed_item_ref.kind();
        let root_executable = project_ctx
            .request_engine
            .kinds
            .get(kind)
            .and_then(|schema| schema.execution())
            .and_then(|exec| exec.thread_profile.as_ref())
            .is_some_and(|tp| tp.root_executable);
        if !root_executable {
            return Ok((
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": format!(
                            "launch_mode='accepted' requires a root-executable kind; '{kind}' is not root-executable"
                        )
                    }),
                )
                    .into());
        }
        // Route preflight: walk the dispatch chain and run the cheap
        // route-level checks dispatch makes before creating the thread
        // row (terminal `executor_id` + tool `requires` declaration,
        // direct-runtime registry caps, method-arg validation), so the
        // common pre-thread failures reject synchronously without minting
        // a `thread_id`. Deeper failures are caught by persistence-first
        // leaf dispatch + the launch finalize-on-error net, not here.
        // In-process service kinds run synchronously and never thread a
        // pre-minted id, so they are not eligible for accepted launch.
        let accepted_project_binding =
            ryeos_app::thread_lifecycle::AdmittedProjectBinding::from_provenance(
                &exec_ctx.engine,
                &exec_ctx.plan_ctx,
                &provenance,
            )
            .map_err(|error| {
                RouteDispatchError::Internal(format!(
                    "seal accepted-launch project authority: {error:#}"
                ))
            })?;
        let preflight_item_ref = item_ref.to_owned();
        let preflight_kind = root_canonical.kind.clone();
        let preflight_parameters = request.parameters.clone();
        let preflight_ref_bindings = request.ref_bindings.clone();
        let preflight_product_selections = request.product_selections.clone();
        let preflight_usage_subject = usage_subject.clone();
        let preflight_usage_authority = usage_subject_asserted_by.clone();
        let preflight_exec_ctx = ryeos_executor::executor::ExecutionContext {
            principal_fingerprint: exec_ctx.principal_fingerprint.clone(),
            caller_scopes: exec_ctx.caller_scopes.clone(),
            caller_grant: exec_ctx.caller_grant.clone(),
            engine: exec_ctx.engine.clone(),
            plan_ctx: exec_ctx.plan_ctx.clone(),
            requested_call: exec_ctx.requested_call.clone(),
            disclosure_class: exec_ctx.disclosure_class,
            handler_dispatch_refs: Vec::new(),
        };
        let preflight_state = state.clone();
        let preflight_timings = launch_timings.clone();
        let preflight_queue_timer = preflight_timings
            .as_ref()
            .map(|timings| timings.nested("preflight_admission", "preflight_blocking_queue_wait"));
        let accepted_preflight = tokio::task::spawn_blocking(move || {
            drop(preflight_queue_timer);
            let _preflight_work_timer = preflight_timings
                .as_ref()
                .map(|timings| timings.nested("preflight_admission", "preflight_blocking_work"));
            // The caller must cover what the item declares; an accepted launch
            // refuses that here, before a thread id exists.
            let preflight = ryeos_executor::dispatch::preflight_root_dispatch(
                &preflight_item_ref,
                &preflight_kind,
                &preflight_parameters,
                &preflight_ref_bindings,
                &preflight_product_selections,
                preflight_usage_subject.as_ref(),
                preflight_usage_authority.as_deref(),
                &accepted_project_binding,
                &preflight_exec_ctx,
                &preflight_state,
                preflight_timings.as_ref(),
            )?;
            ryeos_executor::dispatch::require_preflight_caller_coverage(
                &preflight,
                &preflight_exec_ctx,
            )?;
            Ok(preflight)
        })
        .await
        .map_err(|error| {
            RouteDispatchError::Internal(format!(
                "accepted-launch preflight blocking worker failed: {error}"
            ))
        })?;
        let accepted_preflight = match accepted_preflight {
            Ok(preflight) if !preflight.class.persists_pre_minted_root() => {
                return Ok((
                        StatusCode::BAD_REQUEST,
                        json!({
                            "error": "launch_mode='accepted' requires execution that persists a pre-minted thread root — call execute without --async",
                        }),
                    )
                        .into());
            }
            Ok(preflight) => preflight,
            Err(e) => return Ok(dispatch_error_response(e)),
        };
        let required_caps = ryeos_app::service_registry::extract_required_caps(
            &accepted_preflight.requested_subject.resolved.metadata.extra,
        );
        if !required_caps.is_empty() {
            let cap_refs = required_caps.iter().map(String::as_str).collect::<Vec<_>>();
            let policy = AuthorizationPolicy::require_all(&cap_refs);
            if check_caller(
                &state.authorizer,
                caller_grant.as_ref(),
                &caller_scopes,
                &policy,
                &launch_target(caller_grant.as_ref()),
            )
            .is_err()
            {
                return Ok((
                    StatusCode::FORBIDDEN,
                    json!({
                        "error": "accepted launch missing required item capabilities",
                        "required": required_caps,
                    }),
                )
                    .into());
            }
        }
        if let Err(err) = ryeos_app::vault::check_secret_availability(
            &state.secret_sources(),
            ryeos_app::vault::SecretRecipient {
                principal: &caller_principal_id,
                lineage: ryeos_app::vault::RecipientLineage::ServiceCall,
            },
            &accepted_preflight
                .requested_subject
                .resolved
                .metadata
                .required_secrets,
            provenance.project_authority(),
        ) {
            if let ryeos_app::vault::VaultReadError::NameRefused(refusal) = &err {
                return Ok((
                    StatusCode::FORBIDDEN,
                    json!({
                        "error": refusal.message(),
                        "error_code": refusal.code(),
                        "name": refusal.name,
                        "principal": refusal.principal,
                    }),
                )
                    .into());
            }
            if let ryeos_app::vault::VaultReadError::PrincipalVaultUnavailable {
                principal,
                names,
            } = &err
            {
                return Ok((
                    StatusCode::FORBIDDEN,
                    json!({
                        "error": err.to_string(),
                        "error_code": ryeos_app::vault::PRINCIPAL_VAULT_UNAVAILABLE,
                        "names": names,
                        "principal": principal,
                    }),
                )
                    .into());
            }
            return Ok((
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "error": format!("accepted launch secret preflight failed: {err}"),
                }),
            )
                .into());
        }
        let accepted_root_admission = accepted_preflight.root_admission.ok_or_else(|| {
            RouteDispatchError::Internal(
                "threaded dispatch preflight returned no root admission".to_string(),
            )
        })?;
        let mut launch_options = crate::routes::launch::DispatchLaunchOptions::admitted(
            accepted_root_admission,
            accepted_preflight.root_dispatch_evidence,
            &project_ctx.effective_path,
            request.ref_bindings.clone(),
            request.product_selections.clone(),
            lifecycle_authority,
            Some(principal.clone()),
        )
        .map_err(|error| {
            RouteDispatchError::Internal(format!(
                "validated accepted-launch policy rejected at dispatch boundary: {error:#}"
            ))
        })?
        .with_application_publication(publication.clone());
        launch_options.usage_subject = usage_subject.clone();
        launch_options.usage_subject_asserted_by = usage_subject_asserted_by.clone();
        launch_options.call = request.call().cloned();
        launch_options =
            launch_options.retain_captured_generation(project_ctx.take_captured_generation());
        let thread_id = accepted_admission_guard
            .as_ref()
            .expect("accepted route reserved admission guard")
            .reserved_thread_id
            .clone();
        let response_thread_id = thread_id.clone();
        let launch_id = request
            .launch_id
            .clone()
            .expect("accepted route validated caller-retained launch id");

        let (mut handle, ready) = crate::routes::launch::spawn_dispatch_launch_with_handoff(
            &state,
            parsed_item_ref,
            request.parameters.clone(),
            caller_principal_id.clone(),
            caller_scopes.clone(),
            thread_id.clone(),
            provenance.clone(),
            launch_options,
        );
        accepted_admission_guard
            .as_mut()
            .expect("accepted route retained admission guard")
            .disarm();
        // No-project execution uses a request-owned scratch workspace.
        // Keep its guard alive until the accepted background launch has
        // actually finished, not merely until this HTTP response returns.
        let workspace_guard = project_ctx.temp_dir.clone();

        let ready_thread_id = tokio::select! {
            biased;
            readiness = ready => match readiness {
                Ok(Ok(ready_thread_id)) => ready_thread_id,
                Ok(Err(failure)) => {
                    crate::routes::launch::retain_launch_workspace_until_task_terminal(
                        handle,
                        workspace_guard.clone(),
                        thread_id.clone(),
                    );
                    return Ok(launch_handoff_failure_response(failure));
                }
                Err(_) => {
                    return Ok(launch_task_result_response(handle.await));
                }
            },
            result = &mut handle => {
                return Ok(launch_task_result_response(result));
            }
        };
        if ready_thread_id != response_thread_id {
            crate::routes::launch::retain_launch_workspace_until_task_terminal(
                handle,
                workspace_guard.clone(),
                thread_id.clone(),
            );
            return Ok((
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "code": "launch_handoff_identity_mismatch",
                    "error": "authoritative handoff returned a different thread identity",
                }),
            )
                .into());
        }

        crate::routes::launch::retain_launch_workspace_until_task_terminal(
            handle,
            workspace_guard,
            thread_id,
        );

        return Ok((
            StatusCode::ACCEPTED,
            json!({
                "status": "accepted",
                "launch_id": launch_id,
                "thread_id": response_thread_id,
            }),
        )
            .into());
    }

    let request_can_need_remote_config = request.launch_mode == "wait"
        && !request.validate_only
        && request.method().is_none()
        && request.args().is_none();
    let remotes = if remote_target_requested && request_can_need_remote_config {
        Some(
            crate::remote::config::load_remotes_report(&state.config.app_root)
                .map(|report| report.remotes)
                .map_err(|e| {
                    match crate::remote::config::typed_load_error_or(e, |e| {
                        crate::handler_error::HandlerError::Internal(format!("load remotes: {e:#}"))
                    }) {
                        crate::handler_error::HandlerError::Structured { code, status, body } => {
                            RouteDispatchError::Structured {
                                code,
                                status,
                                body,
                                thread_id: None,
                            }
                        }
                        crate::handler_error::HandlerError::Internal(message) => {
                            RouteDispatchError::Internal(message)
                        }
                        other => RouteDispatchError::Internal(other.to_string()),
                    }
                })?,
        )
    } else {
        None
    };

    let target_site_plan = match plan_target_site_forward(
        &request,
        &project_source,
        no_project_requested,
        site_id,
        &project_ctx.original_path,
        remotes.as_ref(),
    ) {
        Ok(plan) => plan,
        Err(e) => return Ok(dispatch_error_response(e)),
    };

    let dispatch_target_site_id = match target_site_plan {
        TargetSitePlan::Local => None,
        TargetSitePlan::Remote(plan) => {
            if usage_subject.is_some() {
                return Ok(dispatch_error_response(target_site_unsupported(
                    &plan.target_site_id,
                    "usage_subject attribution is not supported for target-site forwarding",
                )));
            }
            // Resolve, verify, compose, and attest the caller-named root
            // immediately before the first remote side effect. This
            // route-neutral boundary preserves structured contract
            // failures without making local LiveFs launches repeat their
            // mutable authority walk before full route admission.
            let resolution_project_binding =
                ryeos_app::thread_lifecycle::AdmittedProjectBinding::from_provenance(
                    &exec_ctx.engine,
                    &exec_ctx.plan_ctx,
                    &provenance,
                )
                .map_err(|error| {
                    RouteDispatchError::Internal(format!(
                        "seal remote root-resolution project authority: {error:#}"
                    ))
                })?;
            let resolution_item_ref = item_ref.to_owned();
            let resolution_exec_ctx = exec_ctx.clone();
            let resolution_state = state.clone();
            let resolution_timings = launch_timings.clone();
            let resolution_preflight = tokio::task::spawn_blocking(move || {
                ryeos_executor::dispatch::preflight_root_resolution(
                    &resolution_item_ref,
                    &resolution_project_binding,
                    &resolution_exec_ctx,
                    &resolution_state,
                    resolution_timings.as_ref(),
                )
            })
            .await
            .map_err(|error| {
                RouteDispatchError::Internal(format!(
                    "remote root-resolution preflight blocking worker failed: {error}"
                ))
            })?;
            if let Err(error) = resolution_preflight {
                return Ok(dispatch_error_response(error));
            }
            let client =
                crate::handlers::remote_push::OutboundPrincipal::resolve(None, &state, &principal)
                    .client(&state, &plan.remote.remote, &principal)
                    .map_err(|error| match error {
                        crate::handler_error::HandlerError::Structured { code, status, body } => {
                            RouteDispatchError::Structured {
                                code,
                                status,
                                body,
                                thread_id: None,
                            }
                        }
                        other => RouteDispatchError::Forbidden(other.to_string()),
                    })?;
            let rules = plan
                .remote
                .remote
                .ingest_rules()
                .map_err(|refusal| match refusal {
                    crate::handler_error::HandlerError::Structured { code, status, body } => {
                        RouteDispatchError::Structured {
                            code,
                            status,
                            body,
                            thread_id: None,
                        }
                    }
                    other => RouteDispatchError::Internal(other.to_string()),
                })?;
            let remote_ignore = IgnoreMatcher::from_config(rules).map_err(|e| {
                RouteDispatchError::Internal(format!("remote ignore config: {e:#}"))
            })?;
            let state_arc = Arc::new(state.clone());
            let mut destination_policy = request.execution_policy.clone();
            destination_policy.target = ExecutionTarget::Here;
            destination_policy.validate().map_err(|error| {
                RouteDispatchError::BadRequest(format!(
                    "invalid destination execution policy: {error:#}"
                ))
            })?;
            let forward_req = crate::remote::forward::RemoteForwardRequest {
                remote: &plan.remote,
                item_ref,
                ref_bindings: &request.ref_bindings,
                local_project_path: plan.local_project_path.as_deref(),
                source_snapshot_hash: project_ctx.snapshot_hash.as_deref(),
                remote_project_path: &plan.remote_project_path,
                project_name: plan.project_name.as_ref(),
                remote_owner: plan.remote_owner.as_ref(),
                parameters: request.parameters.clone(),
                execution_policy: &destination_policy,
                acting_principal: &caller_principal_id,
                remote_ignore: &remote_ignore,
                call: None,
            };
            let forwarded =
                crate::remote::forward::execute_unary_forward(&state_arc, &client, forward_req)
                    .await;
            match forwarded {
                Ok(result) => {
                    // The remote executed successfully and pull-back
                    // completed. Return the remote result in the normal
                    // /execute response shape.
                    return Ok(result.remote_result.into());
                }
                Err(e) => {
                    let dispatch_err = map_forward_error_to_dispatch(&e, &plan.target_site_id);
                    return Ok(dispatch_error_response(dispatch_err));
                }
            }
        }
    };

    // Complete route admission for every local launch and hand its exact
    // caller-root evidence to dispatch. LiveFs retains normal mutable
    // dependency/config revalidation, but the caller-named executable
    // cannot change between composed-contract validation and execution.
    // Pushed immutable launches additionally complete their threadless
    // launch-contract admission under the sealed request authority.
    let (local_root_admission, local_root_dispatch_evidence) = {
        let project_binding = ryeos_app::thread_lifecycle::AdmittedProjectBinding::from_provenance(
            &exec_ctx.engine,
            &exec_ctx.plan_ctx,
            &provenance,
        )
        .map_err(|error| {
            RouteDispatchError::Internal(format!("seal local-launch project authority: {error:#}"))
        })?;
        let preflight_item_ref = item_ref.to_owned();
        let preflight_kind = root_canonical.kind.clone();
        let preflight_parameters = request.parameters.clone();
        let preflight_ref_bindings = request.ref_bindings.clone();
        let preflight_product_selections = request.product_selections.clone();
        let preflight_usage_subject = usage_subject.clone();
        let preflight_usage_authority = usage_subject_asserted_by.clone();
        let preflight_exec_ctx = exec_ctx.clone();
        let preflight_state = state.clone();
        let preflight_timings = launch_timings.clone();
        let preflight = tokio::task::spawn_blocking(move || {
            let preflight = ryeos_executor::dispatch::preflight_root_dispatch(
                &preflight_item_ref,
                &preflight_kind,
                &preflight_parameters,
                &preflight_ref_bindings,
                &preflight_product_selections,
                preflight_usage_subject.as_ref(),
                preflight_usage_authority.as_deref(),
                &project_binding,
                &preflight_exec_ctx,
                &preflight_state,
                preflight_timings.as_ref(),
            )?;
            ryeos_executor::dispatch::require_preflight_caller_coverage(
                &preflight,
                &preflight_exec_ctx,
            )?;
            Ok(preflight)
        })
        .await
        .map_err(|error| {
            RouteDispatchError::Internal(format!(
                "local-launch preflight blocking worker failed: {error}"
            ))
        })?;
        let preflight = match preflight {
            Ok(preflight) => preflight,
            Err(error) => return Ok(dispatch_error_response(error)),
        };
        let root_admission = preflight.root_admission.ok_or_else(|| {
            RouteDispatchError::Internal(
                "local root preflight returned no admitted resolution".to_string(),
            )
        })?;
        if !request.validate_only
            && !matches!(
                &exec_ctx.plan_ctx.subject_resolution_authority,
                ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs
            )
            && let Err(error) = ryeos_executor::dispatch::admit_launch_contract(
                preflight.root_dispatch_evidence.applicability(),
                &root_admission,
                &request.ref_bindings,
                &lifecycle_authority,
                &provenance,
                &exec_ctx,
                &state,
            )
            .await
        {
            return Ok(dispatch_error_response(error));
        }
        // An in-process admission is an exact threadless resolution
        // handoff: it carries no selected executor route and no pre-minted
        // identity. Persistent classes carry their admitted executor route.
        (Some(root_admission), Some(preflight.root_dispatch_evidence))
    };

    // ── Local dispatch ─────────────────────────────────────────
    // No target_site_id, or target_site_id == current_site_id
    // (normalized to None above). Build dispatch request and call
    // local executor.
    let dispatch_req = ryeos_executor::dispatch::DispatchRequest {
        launch_mode: request.launch_mode.as_str(),
        target_site_id: dispatch_target_site_id,
        validate_only: request.validate_only,
        params: request.parameters.clone(),
        ref_bindings: request.ref_bindings.clone(),
        product_selections: request.product_selections.clone(),
        acting_principal: caller_principal_id.as_str(),
        run_owner: None,
        project_path: &project_ctx.effective_path,
        provenance,
        lifecycle_authority,
        launch_timings: None,
        original_root_kind: root_canonical.kind.as_str(),
        pre_minted_thread_id: None,
        usage_subject,
        usage_subject_asserted_by,
        previous_thread_id: None,
        initial_facets: Default::default(),
        root_admission: local_root_admission,
        root_dispatch_evidence: local_root_dispatch_evidence,
        parent_execution_context: None,
        effect_authority: None,
    };

    let handler_context = principal.clone();
    let dispatch_result = match publication.as_ref() {
        Some(publication) => {
            ryeos_executor::dispatch::dispatch_with_application_publication(
                item_ref,
                publication,
                Some(handler_context),
                &dispatch_req,
                &exec_ctx,
                None,
            )
            .await
        }
        None => {
            ryeos_executor::dispatch::dispatch_with_handler_context(
                item_ref,
                handler_context,
                &dispatch_req,
                &exec_ctx,
                &state,
            )
            .await
        }
    };

    match dispatch_result {
        Ok(mut value) => {
            // Execution diagnostics: with a state-root override in play,
            // both selected roots ride on the response so the caller can
            // see exactly where source resolution and runtime state went.
            if let Some(sr) = &state_root
                && let Some(obj) = value.as_object_mut()
            {
                obj.insert(
                    "execution".to_string(),
                    json!({
                        "source_root": project_ctx.effective_path,
                        "state_root": sr,
                    }),
                );
            }
            Ok(value.into())
        }
        Err(e) => {
            let status = e.http_status();
            let payload = ryeos_executor::structured_error::dispatch_error_value(&e);
            Ok((status, payload).into())
        }
    }
}

/// Map a `DispatchError` into a typed outcome with the original status code
/// and structured error payload.
fn dispatch_error_response(e: ryeos_executor::dispatch_error::DispatchError) -> AdmissionOutcome {
    let status = e.http_status();
    let payload = ryeos_executor::structured_error::dispatch_error_value(&e);
    (status, payload).into()
}

fn launch_handoff_failure_response(
    failure: ryeos_executor::execution::launch::LaunchHandoffFailure,
) -> AdmissionOutcome {
    let status = StatusCode::from_u16(failure.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, failure.body).into()
}

fn launch_task_result_response(
    result: Result<Result<(), crate::routes::launch::LaunchSpawnError>, tokio::task::JoinError>,
) -> AdmissionOutcome {
    match result {
        Ok(Err(crate::routes::launch::LaunchSpawnError::Dispatch(error))) => {
            dispatch_error_response(error)
        }
        Ok(Err(error)) => (
            error.http_status(),
            json!({
                "code": error.code(),
                "error": error.to_string(),
            }),
        )
            .into(),
        Ok(Ok(())) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({
                "code": "launch_handoff_missing",
                "error": "launch completed without authoritative handoff",
            }),
        )
            .into(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({
                "code": "launch_task_failed",
                "error": error.to_string(),
            }),
        )
            .into(),
    }
}

#[derive(Debug)]
enum TargetSitePlan {
    Local,
    /// Boxed: the forward plan carries the whole resolved remote.
    Remote(Box<TargetSiteForwardPlan>),
}

#[derive(Debug)]
struct TargetSiteForwardPlan {
    target_site_id: String,
    remote: ResolvedRemote,
    local_project_path: Option<PathBuf>,
    remote_project_path: String,
    /// The bound project name; `None` only for a projectless forward.
    project_name: Option<ryeos_state::project_identity::ProjectName>,
    /// The owner the binding recorded at bind; asserted to the remote as
    /// `expected_owner`. `None` only for a projectless forward.
    remote_owner: Option<ryeos_state::principal_id::PrincipalId>,
}

fn plan_target_site_forward(
    request: &ExecuteRequest,
    _project_source: &ProjectSource,
    no_project_requested: bool,
    current_site_id: &str,
    effective_project_path: &Path,
    remotes: Option<&HashMap<String, LoadedRemote>>,
) -> Result<TargetSitePlan, ryeos_executor::dispatch_error::DispatchError> {
    let Some(target_site_id) = request.target_site_id.as_deref() else {
        return Ok(TargetSitePlan::Local);
    };

    if target_site_id == current_site_id {
        tracing::debug!(
            target_site_id = %target_site_id,
            "target_site_id equals current site; normalizing to local execution"
        );
        return Ok(TargetSitePlan::Local);
    }

    if request.launch_mode != "wait" {
        return Err(target_site_unsupported(
            target_site_id,
            format!(
                "launch_mode '{}' is not supported; target-site forwarding supports wait only",
                request.launch_mode
            ),
        ));
    }

    if request.validate_only {
        return Err(target_site_unsupported(
            target_site_id,
            "validate_only with remote target_site_id is not supported; validation already ran locally",
        ));
    }

    if request.method().is_some() || request.args().is_some() {
        return Err(target_site_unsupported(
            target_site_id,
            "call.method/call.args are not supported for target-site forwarding",
        ));
    }

    let remotes = remotes.ok_or_else(|| {
        ryeos_executor::dispatch_error::DispatchError::TargetSiteResolutionFailed {
            target_site_id: target_site_id.to_string(),
            detail: "remote config was not loaded for remote target".into(),
        }
    })?;

    let loaded_remote =
        crate::remote::config::resolve_loaded_remote_by_site_id(remotes, target_site_id)
            .map_err(|e| target_site_error_to_dispatch(e, target_site_id))?;
    let remote = ResolvedRemote {
        remote: loaded_remote.config.clone(),
        config_key: loaded_remote.config.name.clone(),
    };

    let (local_project_path, remote_project_path, project_name, remote_owner) =
        if no_project_requested {
            (None, NO_PROJECT_SENTINEL.to_string(), None, None)
        } else {
            let binding = crate::remote::config::resolve_loaded_project_binding(
                &loaded_remote,
                effective_project_path,
            )
            .map_err(|e| {
                ryeos_executor::dispatch_error::DispatchError::TargetSiteResolutionFailed {
                    target_site_id: target_site_id.to_string(),
                    detail: format!(
                        "project binding for '{}' is required for target-site forwarding: {e:#}",
                        effective_project_path.display()
                    ),
                }
            })?;

            if binding.sync_scope != ProjectSyncScope::FullProject {
                return Err(target_site_unsupported(
                    target_site_id,
                    format!(
                        "binding for '{}' has sync_scope {:?}; target-site forwarding requires full_project",
                        binding.local_project_path.display(),
                        binding.sync_scope
                    ),
                ));
            }

            (
                Some(binding.local_project_path),
                binding.remote_project_path,
                Some(binding.project_name),
                Some(binding.remote_owner),
            )
        };

    Ok(TargetSitePlan::Remote(Box::new(TargetSiteForwardPlan {
        target_site_id: target_site_id.to_string(),
        remote,
        local_project_path,
        remote_project_path,
        project_name,
        remote_owner,
    })))
}

fn target_site_unsupported(
    target_site_id: &str,
    reason: impl Into<String>,
) -> ryeos_executor::dispatch_error::DispatchError {
    ryeos_executor::dispatch_error::DispatchError::TargetSiteUnsupported {
        target_site_id: target_site_id.to_string(),
        reason: reason.into(),
    }
}

fn target_site_error_to_dispatch(
    e: TargetSiteError,
    requested_target_site_id: &str,
) -> ryeos_executor::dispatch_error::DispatchError {
    match e {
        TargetSiteError::UnknownSite {
            target_site_id,
            known_sites,
        } => ryeos_executor::dispatch_error::DispatchError::UnknownTargetSite {
            target_site_id,
            known_sites,
        },
        TargetSiteError::AmbiguousSite { .. } => {
            ryeos_executor::dispatch_error::DispatchError::TargetSiteResolutionFailed {
                target_site_id: requested_target_site_id.to_string(),
                detail: e.to_string(),
            }
        }
    }
}

/// Map a `RemoteForwardError` into a `DispatchError` for the client
/// response. Extracted as a pure function for testability.
fn map_forward_error_to_dispatch(
    e: &crate::remote::forward::RemoteForwardError,
    target_site_id: &str,
) -> ryeos_executor::dispatch_error::DispatchError {
    use crate::remote::forward::RemoteForwardError;
    match e {
        RemoteForwardError::ExecutionPolicyInvalid { message } => {
            ryeos_executor::dispatch_error::DispatchError::TargetSiteForwardInternal {
                target_site_id: target_site_id.to_string(),
                detail: message.clone(),
            }
        }
        RemoteForwardError::SnapshotAuthorityMismatch { .. } => {
            ryeos_executor::dispatch_error::DispatchError::TargetSiteForwardInternal {
                target_site_id: target_site_id.to_string(),
                detail: e.to_string(),
            }
        }
        RemoteForwardError::JobLedgerFailed(detail)
        | RemoteForwardError::PushFailed(detail)
        | RemoteForwardError::PullFailed(detail) => {
            ryeos_executor::dispatch_error::DispatchError::TargetSiteForwardInternal {
                target_site_id: target_site_id.to_string(),
                detail: detail.clone(),
            }
        }
        RemoteForwardError::ExecuteFailed(detail) => {
            ryeos_executor::dispatch_error::DispatchError::TargetSiteForwardBadGateway {
                target_site_id: target_site_id.to_string(),
                detail: detail.clone(),
            }
        }
        RemoteForwardError::ResultUnsigned
        | RemoteForwardError::ResultAttestationInvalid { .. } => {
            ryeos_executor::dispatch_error::DispatchError::TargetSiteForwardBadGateway {
                target_site_id: target_site_id.to_string(),
                detail: format!("[{}] {e}", e.code()),
            }
        }
        RemoteForwardError::MissingSnapshotHash => {
            ryeos_executor::dispatch_error::DispatchError::TargetSiteForwardBadGateway {
                target_site_id: target_site_id.to_string(),
                detail: "remote result missing authoritative result_project_snapshot_hash".into(),
            }
        }
        RemoteForwardError::PullLocalConflict { path } => {
            ryeos_executor::dispatch_error::DispatchError::TargetSiteForwardConflict {
                target_site_id: target_site_id.to_string(),
                detail: format!("local workspace conflict at '{path}' — files changed since push"),
            }
        }
        RemoteForwardError::PullMissingSnapshotHash => {
            ryeos_executor::dispatch_error::DispatchError::TargetSiteForwardBadGateway {
                target_site_id: target_site_id.to_string(),
                detail: "remote result missing snapshot hash for pull".into(),
            }
        }
        RemoteForwardError::PullInvalidRemoteSnapshot { message } => {
            ryeos_executor::dispatch_error::DispatchError::TargetSiteForwardBadGateway {
                target_site_id: target_site_id.to_string(),
                detail: format!("invalid remote snapshot: {message}"),
            }
        }
        RemoteForwardError::PullUnrelatedSnapshot { pushed, result } => {
            ryeos_executor::dispatch_error::DispatchError::TargetSiteForwardBadGateway {
                target_site_id: target_site_id.to_string(),
                detail: format!(
                    "remote result snapshot '{result}' is not a descendant of pushed snapshot '{pushed}'"
                ),
            }
        }
    }
}

#[cfg(test)]
mod head_write_tests {
    use super::*;
    use ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY;
    use ryeos_runtime::grant_check::{EntrySource, GrantEntry, Judged, Scope};
    use ryeos_state::principal_id::PrincipalId;

    fn pid(digit: char) -> PrincipalId {
        format!("pid:v1:{}", digit.to_string().repeat(64))
            .parse()
            .unwrap()
    }

    fn own_grant(identity: &PrincipalId) -> CallerGrant {
        CallerGrant {
            identity: Some(identity.clone()),
            entries: vec![GrantEntry {
                capability: LIVE_PROJECT_WRITE_CAPABILITY.to_owned(),
                scope: Scope::Own,
                resources: None,
                conditions: Judged::Met,
                source: EntrySource::Direct,
            }],
        }
    }

    #[test]
    fn an_advance_is_judged_at_the_head_owner_on_every_grant_shape() {
        let authorizer = ryeos_runtime::authorizer::Authorizer::new();
        let (mine, theirs) = (pid('a'), pid('b'));
        let own = own_grant(&mine);

        // Scope own: its own head only.
        assert!(check_head_write(&authorizer, Some(&own), &[], &mine).is_ok());
        assert!(check_head_write(&authorizer, Some(&own), &[], &theirs).is_err());

        // Scope any (the capability among the caller's scope names): both.
        let any = [LIVE_PROJECT_WRITE_CAPABILITY.to_owned()];
        assert!(check_head_write(&authorizer, Some(&own), &any, &mine).is_ok());
        assert!(check_head_write(&authorizer, Some(&own), &any, &theirs).is_ok());

        // Without the capability: neither.
        let none = CallerGrant {
            identity: Some(mine.clone()),
            entries: Vec::new(),
        };
        assert!(check_head_write(&authorizer, Some(&none), &[], &mine).is_err());
        assert!(check_head_write(&authorizer, None, &[], &mine).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use ryeos_engine::route_raw::{RawLimits, RawRequest, RawResponseSpec};
    use ryeos_node_runtime::node_policy::sections::provider_environment::ProviderEnvironmentName;
    use ryeos_node_runtime::node_policy::sections::recipients::NameRecipients;

    static NO_PROVIDER_ENVIRONMENT: ryeos_app::vault::ProviderEnvironment =
        ryeos_app::vault::ProviderEnvironment::none();

    #[test]
    fn host_access_signer_is_present_only_for_a_verified_root() {
        use ryeos_engine::contracts::{ItemSourceRoot, ItemSpace};
        use ryeos_engine::resolution::{ResolutionStepName, ResolvedAncestor, TrustClass};

        let root = |trust_class: TrustClass| ResolvedAncestor {
            requested_id: "directive:x".to_string(),
            resolved_ref: "directive:x".to_string(),
            source_path: std::path::PathBuf::from("/p/.ryeos/directives/x.md"),
            source_space: ItemSpace::Project,
            source_root: ItemSourceRoot::Project,
            trust_class,
            signer_fingerprint: Some("claimed-fp".to_string()),
            alias_resolution: None,
            added_by: ResolutionStepName::PipelineInit,
            raw_content: String::new(),
            source_content_digest: "s".to_string(),
            raw_content_digest: "r".to_string(),
        };
        assert_eq!(
            verified_signer(&root(TrustClass::TrustedProject)),
            Some("claimed-fp")
        );
        assert_eq!(verified_signer(&root(TrustClass::UntrustedProject)), None);
        assert_eq!(verified_signer(&root(TrustClass::Unsigned)), None);
    }

    fn scopes(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn a_missing_execute_capability_is_refused_typed_with_the_text_kept() {
        let RouteDispatchError::Structured {
            code,
            status,
            body,
            thread_id,
        } = missing_required_capability_error("ryeos.execute.tool.demo/echo")
        else {
            panic!("the refusal must be typed");
        };
        assert_eq!(code, MISSING_REQUIRED_CAPABILITY);
        assert_eq!(status, StatusCode::FORBIDDEN.as_u16());
        assert_eq!(thread_id, None);
        assert_eq!(
            body,
            json!({
                "error": "missing required capability: ryeos.execute.tool.demo/echo",
                "error_code": "missing_required_capability",
                "required_capability": "ryeos.execute.tool.demo/echo",
            })
        );
    }

    fn operator_vault_namespace_policy() -> ExecutionPolicy {
        ExecutionPolicy {
            environment: ExecutionEnvironmentPolicy::Vault {
                namespace: ryeos_app::execution_policy::OPERATOR_VAULT_NAMESPACE.to_owned(),
                name_policy:
                    ryeos_app::execution_policy::ExecutionEnvironmentNamePolicy::DeclaredRequired,
            },
            ..ExecutionPolicy::projectless(ExecutionResponse::Wait)
        }
    }

    #[test]
    fn an_execution_outcome_with_a_secret_is_refused_to_a_non_operator_whole() {
        const SECRET: &str = "sk-live-0123456789";
        let floor = ryeos_app::secret_floor::SecretFloor::from_values(vec![SECRET.to_owned()]);
        let outcome = || AdmissionOutcome {
            status: StatusCode::OK,
            body: json!({"result": {"stdout": format!("key {SECRET}")}}),
        };
        match floor_outcome(Some(&floor), outcome()) {
            Err(RouteDispatchError::Structured {
                code, status, body, ..
            }) => {
                assert_eq!((code.as_str(), status), ("secret_floor_withheld", 403));
                assert!(!body.to_string().contains(SECRET));
            }
            _ => panic!("a secret-bearing outcome was served"),
        }
        let served = floor_outcome(None, outcome()).unwrap();
        assert!(served.body.to_string().contains(SECRET));
        let clean = AdmissionOutcome {
            status: StatusCode::OK,
            body: json!({"result": "ok"}),
        };
        assert!(floor_outcome(Some(&floor), clean).is_ok());
    }

    #[test]
    fn an_admission_failure_with_a_secret_is_refused_to_a_non_operator_whole() {
        const SECRET: &str = "sk-live-0123456789";
        let floor = ryeos_app::secret_floor::SecretFloor::from_values(vec![SECRET.to_owned()]);
        let failure = || {
            Err(RouteDispatchError::Structured {
                code: "launch_refused".to_owned(),
                status: 400,
                body: json!({"detail": format!("provider said {SECRET}")}),
                thread_id: None,
            })
        };
        match floor_admission(Some(&floor), failure()) {
            Err(RouteDispatchError::Structured { code, body, .. }) => {
                assert_eq!(code, "secret_floor_withheld");
                assert!(!body.to_string().contains(SECRET));
            }
            _ => panic!("a secret-bearing admission failure was served"),
        }
        let text = Err(RouteDispatchError::Forbidden(format!("refused: {SECRET}")));
        assert!(matches!(
            floor_admission(Some(&floor), text),
            Err(RouteDispatchError::Structured { code, .. }) if code == "secret_floor_withheld"
        ));
        // The operator receives the failure whole; a clean failure passes.
        match floor_admission(None, failure()) {
            Err(RouteDispatchError::Structured { body, .. }) => {
                assert!(body.to_string().contains(SECRET));
            }
            _ => panic!("the operator's failure was changed"),
        }
        assert!(matches!(
            floor_admission(
                Some(&floor),
                Err(RouteDispatchError::BadRequest("no such item".to_owned()))
            ),
            Err(RouteDispatchError::BadRequest(_))
        ));
    }

    #[test]
    fn preauthorization_refuses_operator_vault_exposure_without_the_fixed_capability() {
        use ryeos_app::execution_policy::{
            LIVE_PROJECT_WRITE_CAPABILITY, OPERATOR_VAULT_CAPABILITY,
            OperatorVaultCapabilityRequired,
        };
        let (_state_root, _store_owner, state) = crate::test_support::build_test_state();
        let live = ExecutionPolicy::local_live(ExecutionResponse::Wait);
        let pinned = ExecutionPolicy::local_pinned_capture(ExecutionResponse::Wait);
        let vault = operator_vault_namespace_policy();
        for (policy, narrow) in [
            // Live write authority, and execute rights on the item, are not
            // operator-vault authority.
            (
                &live,
                scopes(&[LIVE_PROJECT_WRITE_CAPABILITY, "ryeos.execute.*"]),
            ),
            (&pinned, scopes(&["ryeos.execute.directive.*"])),
            (&vault, scopes(&["ryeos.get.vault.*"])),
            (&vault, Vec::new()),
        ] {
            let error = preauthorize_execution_policy(policy, &narrow, None, &state).unwrap_err();
            assert_eq!(
                error.downcast_ref::<OperatorVaultCapabilityRequired>(),
                Some(&OperatorVaultCapabilityRequired),
                "{policy:?} under {narrow:?}: {error:#}"
            );
            assert!(error.to_string().contains(OPERATOR_VAULT_CAPABILITY));
            let Some(RouteDispatchError::Structured {
                code, status, body, ..
            }) = operator_vault_route_error(&error)
            else {
                panic!("operator-vault refusal must map to a typed route error");
            };
            assert_eq!(code, OperatorVaultCapabilityRequired::CODE);
            assert_eq!(status, StatusCode::FORBIDDEN.as_u16());
            assert_eq!(body["error_code"], OperatorVaultCapabilityRequired::CODE);
            assert_eq!(body["required_capability"], OPERATOR_VAULT_CAPABILITY);
        }
    }

    #[test]
    fn preauthorization_admits_operator_vault_exposure_with_the_capability_or_operator_wildcard() {
        use ryeos_app::execution_policy::{
            LIVE_PROJECT_WRITE_CAPABILITY, OPERATOR_VAULT_CAPABILITY,
        };
        let (_state_root, _store_owner, state) = crate::test_support::build_test_state();
        let live = ExecutionPolicy::local_live(ExecutionResponse::Wait);
        let pinned = ExecutionPolicy::local_pinned_capture(ExecutionResponse::Wait);
        let vault = operator_vault_namespace_policy();
        // The configured operator's bootstrap grant.
        for policy in [&live, &pinned, &vault] {
            preauthorize_execution_policy(policy, &scopes(&["*"]), None, &state).unwrap();
        }
        preauthorize_execution_policy(
            &live,
            &scopes(&[LIVE_PROJECT_WRITE_CAPABILITY, OPERATOR_VAULT_CAPABILITY]),
            None,
            &state,
        )
        .unwrap();
        preauthorize_execution_policy(&pinned, &scopes(&[OPERATOR_VAULT_CAPABILITY]), None, &state)
            .unwrap();
        preauthorize_execution_policy(&vault, &scopes(&[OPERATOR_VAULT_CAPABILITY]), None, &state)
            .unwrap();

        // Without operator-vault exposure the capability is not required.
        preauthorize_execution_policy(
            &live.clone().exclude_operator_vault(),
            &scopes(&[LIVE_PROJECT_WRITE_CAPABILITY]),
            None,
            &state,
        )
        .unwrap();
        preauthorize_execution_policy(
            &ExecutionPolicy::projectless(ExecutionResponse::Wait),
            &[],
            None,
            &state,
        )
        .unwrap();

        // Any other refusal keeps its own route error shape.
        let live_refusal = preauthorize_execution_policy(
            &live,
            &scopes(&[OPERATOR_VAULT_CAPABILITY]),
            None,
            &state,
        )
        .unwrap_err();
        assert!(operator_vault_route_error(&live_refusal).is_none());
    }

    fn no_provider_environment() -> ProviderEnvironmentRecipient<'static> {
        ProviderEnvironmentRecipient {
            environment: &NO_PROVIDER_ENVIRONMENT,
            principal: "fp:test",
        }
    }

    #[test]
    fn vault_namespace_admission_seals_the_callers_principal_and_canonical_scopes() {
        // A projectless launch has an empty project ceiling; the recipient
        // sealed here is the caller and its own scopes, in canonical form.
        let authority = resolve_execution_project_authority(
            &operator_vault_namespace_policy(),
            None,
            None,
            None,
            "site:test",
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            &scopes(&[
                "ryeos.receive.vault.b",
                "ryeos.receive.vault.a",
                "ryeos.receive.vault.b",
            ]),
            ProviderEnvironmentRecipient {
                environment: &NO_PROVIDER_ENVIRONMENT,
                principal: "fp:caller",
            },
        )
        .unwrap();
        let ryeos_state::objects::EnvironmentAuthority::Vault {
            recipient_principal,
            recipient_scopes,
            ..
        } = authority.environment()
        else {
            panic!("expected a vault authority");
        };
        assert_eq!(recipient_principal, "fp:caller");
        assert_eq!(
            recipient_scopes,
            &scopes(&["ryeos.receive.vault.a", "ryeos.receive.vault.b"])
        );
        assert!(authority.capability_ceiling().is_empty());
        authority.validate().unwrap();
    }

    const OPENAI_VALUE: &str = "sk-node-provider-value";
    const ANTHROPIC_VALUE: &str = "sk-node-anthropic-value";
    const RECEIVE_ANTHROPIC: &str = "ryeos.receive.provider_env.anthropic_api_key";

    /// A node delivering `OPENAI_API_KEY` to the listed principals only, and
    /// `ANTHROPIC_API_KEY` to holders of a dedicated receive capability.
    fn recipient_bound_provider_environment() -> ryeos_app::vault::ProviderEnvironment {
        let strings = |values: &[&str]| {
            values
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>()
        };
        ryeos_app::vault::ProviderEnvironment::captured(
            vec![
                ProviderEnvironmentName {
                    name: "ANTHROPIC_API_KEY".to_owned(),
                    recipients: NameRecipients {
                        principals: Vec::new(),
                        capabilities: strings(&[RECEIVE_ANTHROPIC]),
                    },
                },
                ProviderEnvironmentName {
                    name: "OPENAI_API_KEY".to_owned(),
                    recipients: NameRecipients {
                        principals: strings(&["fp:alice", "route:fixed-handler"]),
                        capabilities: Vec::new(),
                    },
                },
            ],
            vec![
                (
                    "ANTHROPIC_API_KEY".to_owned(),
                    zeroize::Zeroizing::new(ANTHROPIC_VALUE.to_owned()),
                ),
                (
                    "OPENAI_API_KEY".to_owned(),
                    zeroize::Zeroizing::new(OPENAI_VALUE.to_owned()),
                ),
            ],
        )
        .unwrap()
    }

    fn provider_policy(
        name_policy: ryeos_app::execution_policy::ExecutionEnvironmentNamePolicy,
    ) -> ExecutionPolicy {
        ExecutionPolicy {
            schema_version: 2,
            ownership: ryeos_app::execution_policy::ExecutionOwnership::DaemonOwned,
            recovery: ryeos_app::execution_policy::ExecutionRecovery::RestartRecoverable,
            response: ExecutionResponse::Accepted,
            target: ryeos_app::execution_policy::ExecutionTarget::Here,
            environment: ExecutionEnvironmentPolicy::ProviderEnvironment { name_policy },
            project: ProjectExecutionPolicy::Projectless,
        }
    }

    fn exact(names: &[&str]) -> ryeos_app::execution_policy::ExecutionEnvironmentNamePolicy {
        ryeos_app::execution_policy::ExecutionEnvironmentNamePolicy::Exact {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
        }
    }

    fn admit_provider(
        environment: &ryeos_app::vault::ProviderEnvironment,
        policy: &ExecutionPolicy,
        principal: &str,
        scopes: &[String],
    ) -> anyhow::Result<ryeos_state::objects::ExecutionProjectAuthority> {
        resolve_execution_project_authority(
            policy,
            None,
            None,
            None,
            "site:test",
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            scopes,
            ProviderEnvironmentRecipient {
                environment,
                principal,
            },
        )
    }

    fn sealed_provider(
        authority: &ryeos_state::objects::ExecutionProjectAuthority,
    ) -> (Vec<String>, String) {
        let ryeos_state::objects::EnvironmentAuthority::ProviderEnvironment {
            declared_names,
            recipient_principal,
            recipient_scopes: _,
            name_authority: _,
        } = authority.environment()
        else {
            panic!("expected provider-environment authority");
        };
        (declared_names.clone(), recipient_principal.clone())
    }

    fn assert_plain_refusal(error: &anyhow::Error, name: &str, principal: &str) {
        let message = format!("{error:#}");
        assert!(
            message.contains(&format!("provider-environment name `{name}`"))
                && message.contains(&format!("principal `{principal}`")),
            "{message}"
        );
        assert!(
            !message.contains(OPENAI_VALUE) && !message.contains(ANTHROPIC_VALUE),
            "{message}"
        );
    }

    #[test]
    fn provider_environment_admission_seals_names_for_a_listed_principal() {
        let environment = recipient_bound_provider_environment();
        let authority = admit_provider(
            &environment,
            &provider_policy(exact(&["OPENAI_API_KEY"])),
            "fp:alice",
            &[],
        )
        .unwrap();
        authority.validate().unwrap();
        assert_eq!(
            sealed_provider(&authority),
            (vec!["OPENAI_API_KEY".to_owned()], "fp:alice".to_owned())
        );
        // A fixed route principal is a principal like any other.
        let authority = admit_provider(
            &environment,
            &provider_policy(exact(&["OPENAI_API_KEY"])),
            "route:fixed-handler",
            &[],
        )
        .unwrap();
        assert_eq!(sealed_provider(&authority).1, "route:fixed-handler");
    }

    #[test]
    fn provider_environment_admission_refuses_an_unlisted_principal_by_name() {
        let environment = recipient_bound_provider_environment();
        for principal in ["fp:mallory", "daemon:scheduler"] {
            let error = admit_provider(
                &environment,
                &provider_policy(exact(&["OPENAI_API_KEY"])),
                principal,
                &["ryeos.execute.tool.*".to_owned()],
            )
            .unwrap_err();
            assert_plain_refusal(&error, "OPENAI_API_KEY", principal);
        }
        // A wide operator grant does not make a principal a listed recipient.
        let error = admit_provider(
            &environment,
            &provider_policy(exact(&["OPENAI_API_KEY"])),
            "fp:operator",
            &["*".to_owned()],
        )
        .unwrap_err();
        assert_plain_refusal(&error, "OPENAI_API_KEY", "fp:operator");
    }

    #[test]
    fn provider_environment_admission_honours_capability_recipients() {
        let environment = recipient_bound_provider_environment();
        let policy = provider_policy(exact(&["ANTHROPIC_API_KEY"]));
        let authority = admit_provider(
            &environment,
            &policy,
            "fp:bob",
            &[RECEIVE_ANTHROPIC.to_owned()],
        )
        .unwrap();
        assert_eq!(
            sealed_provider(&authority),
            (vec!["ANTHROPIC_API_KEY".to_owned()], "fp:bob".to_owned())
        );
        // Wildcard grants covering the listed capability are refused by name.
        for wildcard in [
            "*",
            "ryeos.*",
            "ryeos.receive.*",
            "ryeos.receive.provider_env.*",
        ] {
            let error = admit_provider(&environment, &policy, "fp:bob", &[wildcard.to_owned()])
                .unwrap_err();
            let message = format!("{error:#}");
            assert!(
                message.contains(&format!(
                    "provider environment ANTHROPIC_API_KEY requires the exact recipient \
                     capability {RECEIVE_ANTHROPIC}; wildcard grants do not satisfy it"
                )),
                "{wildcard}: {message}"
            );
            assert!(!message.contains(ANTHROPIC_VALUE), "{message}");
        }
        let error = admit_provider(&environment, &policy, "fp:bob", &[]).unwrap_err();
        assert_plain_refusal(&error, "ANTHROPIC_API_KEY", "fp:bob");
        // Holding the capability for one name does not reach another.
        let error = admit_provider(
            &environment,
            &provider_policy(exact(&["ANTHROPIC_API_KEY", "OPENAI_API_KEY"])),
            "fp:bob",
            &[RECEIVE_ANTHROPIC.to_owned()],
        )
        .unwrap_err();
        assert_plain_refusal(&error, "OPENAI_API_KEY", "fp:bob");
    }

    #[test]
    fn provider_environment_admission_puts_every_name_in_play_for_declared_required() {
        let environment = recipient_bound_provider_environment();
        let policy = provider_policy(
            ryeos_app::execution_policy::ExecutionEnvironmentNamePolicy::DeclaredRequired,
        );
        let error = admit_provider(&environment, &policy, "fp:alice", &[]).unwrap_err();
        assert_plain_refusal(&error, "ANTHROPIC_API_KEY", "fp:alice");
        let authority = admit_provider(
            &environment,
            &policy,
            "fp:alice",
            &[RECEIVE_ANTHROPIC.to_owned()],
        )
        .unwrap();
        assert_eq!(
            sealed_provider(&authority),
            (
                vec!["ANTHROPIC_API_KEY".to_owned(), "OPENAI_API_KEY".to_owned()],
                "fp:alice".to_owned()
            )
        );
    }

    #[test]
    fn provider_environment_admitted_for_one_principal_is_not_delivered_to_another() {
        let environment = recipient_bound_provider_environment();
        let authority = admit_provider(
            &environment,
            &provider_policy(exact(&["OPENAI_API_KEY"])),
            "fp:alice",
            &[],
        )
        .unwrap();
        let vault = ryeos_app::vault::EmptyVault;
        let sources = ryeos_app::vault::SecretSources {
            vault: &vault,
            provider_env: &environment,
            ceilings: &ryeos_app::vault::VaultCeilings::operator_only("fp:alice"),
            node_recipients: &ryeos_app::vault::TestNodeSecretRecipients::Every,
        };
        let names = vec!["OPENAI_API_KEY".to_owned()];
        // A child acting for another principal under the inherited authority.
        let error = ryeos_app::vault::authorize_secret_delivery(
            &sources,
            ryeos_app::vault::SecretRecipient {
                principal: "fp:child",
                lineage: ryeos_app::vault::RecipientLineage::RootExecution,
            },
            &names,
            &authority,
        )
        .unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("OPENAI_API_KEY") && message.contains("principal `fp:child`"),
            "{message}"
        );
        assert!(!message.contains(OPENAI_VALUE), "{message}");
        let delivered = ryeos_app::vault::authorize_secret_delivery(
            &sources,
            ryeos_app::vault::SecretRecipient {
                principal: "fp:alice",
                lineage: ryeos_app::vault::RecipientLineage::RootExecution,
            },
            &names,
            &authority,
        )
        .unwrap();
        assert_eq!(delivered.get("OPENAI_API_KEY"), Some(OPENAI_VALUE));
    }

    /// The same node declaration and values with different recipient
    /// rules, as after an operator edits the policy and restarts.
    fn provider_environment_with_recipients(
        openai_principals: &[&str],
        anthropic_capabilities: &[&str],
    ) -> ryeos_app::vault::ProviderEnvironment {
        let strings = |values: &[&str]| {
            values
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>()
        };
        ryeos_app::vault::ProviderEnvironment::captured(
            vec![
                ProviderEnvironmentName {
                    name: "ANTHROPIC_API_KEY".to_owned(),
                    recipients: NameRecipients {
                        principals: strings(&["fp:placeholder"]),
                        capabilities: strings(anthropic_capabilities),
                    },
                },
                ProviderEnvironmentName {
                    name: "OPENAI_API_KEY".to_owned(),
                    recipients: NameRecipients {
                        principals: strings(openai_principals),
                        capabilities: Vec::new(),
                    },
                },
            ],
            vec![
                (
                    "ANTHROPIC_API_KEY".to_owned(),
                    zeroize::Zeroizing::new(ANTHROPIC_VALUE.to_owned()),
                ),
                (
                    "OPENAI_API_KEY".to_owned(),
                    zeroize::Zeroizing::new(OPENAI_VALUE.to_owned()),
                ),
            ],
        )
        .unwrap()
    }

    fn deliver(
        environment: &ryeos_app::vault::ProviderEnvironment,
        principal: &str,
        name: &str,
        authority: &ryeos_state::objects::ExecutionProjectAuthority,
    ) -> Result<ryeos_engine::contracts::DeliveredSecretEnv, ryeos_app::vault::VaultReadError> {
        let vault = ryeos_app::vault::EmptyVault;
        ryeos_app::vault::authorize_secret_delivery(
            &ryeos_app::vault::SecretSources {
                vault: &vault,
                provider_env: environment,
                ceilings: &ryeos_app::vault::VaultCeilings::operator_only("fp:alice"),
                node_recipients: &ryeos_app::vault::TestNodeSecretRecipients::Every,
            },
            ryeos_app::vault::SecretRecipient {
                principal,
                lineage: ryeos_app::vault::RecipientLineage::RootExecution,
            },
            &[name.to_owned()],
            authority,
        )
    }

    fn assert_plain_delivery_refusal(
        error: &ryeos_app::vault::VaultReadError,
        name: &str,
        principal: &str,
    ) {
        assert!(
            matches!(
                error,
                ryeos_app::vault::VaultReadError::AuthorityViolation(_)
            ),
            "{error}"
        );
        let message = error.to_string();
        assert!(
            message.contains(name) && message.contains(&format!("principal `{principal}`")),
            "{message}"
        );
        assert!(
            !message.contains(OPENAI_VALUE) && !message.contains(ANTHROPIC_VALUE),
            "{message}"
        );
    }

    #[test]
    fn provider_environment_delivery_rejudges_the_current_recipient_rules() {
        let admitted_under = recipient_bound_provider_environment();
        let authority = admit_provider(
            &admitted_under,
            &provider_policy(exact(&["OPENAI_API_KEY"])),
            "fp:alice",
            &[],
        )
        .unwrap();
        // Still listed after a restart: the recovered launch is delivered.
        let unchanged = provider_environment_with_recipients(&["fp:alice"], &[RECEIVE_ANTHROPIC]);
        let delivered = deliver(&unchanged, "fp:alice", "OPENAI_API_KEY", &authority).unwrap();
        assert_eq!(delivered.get("OPENAI_API_KEY"), Some(OPENAI_VALUE));
        // The operator removed the principal and restarted: the recovered
        // launch under the sealed authority receives nothing.
        let removed = provider_environment_with_recipients(&["fp:bob"], &[RECEIVE_ANTHROPIC]);
        let error = deliver(&removed, "fp:alice", "OPENAI_API_KEY", &authority).unwrap_err();
        assert_plain_delivery_refusal(&error, "OPENAI_API_KEY", "fp:alice");

        // A capability recipient removed after admission is refused alike.
        let authority = admit_provider(
            &admitted_under,
            &provider_policy(exact(&["ANTHROPIC_API_KEY"])),
            "fp:bob",
            &[RECEIVE_ANTHROPIC.to_owned()],
        )
        .unwrap();
        let narrowed_rule = provider_environment_with_recipients(
            &["fp:alice"],
            &["ryeos.receive.provider_env.other_key"],
        );
        let error = deliver(&narrowed_rule, "fp:bob", "ANTHROPIC_API_KEY", &authority).unwrap_err();
        assert_plain_delivery_refusal(&error, "ANTHROPIC_API_KEY", "fp:bob");
    }

    #[test]
    fn provider_environment_delivery_judges_the_scopes_sealed_at_admission() {
        let environment = recipient_bound_provider_environment();
        // Admission canonicalizes and seals the requesting principal's own
        // scopes alongside the admitted names.
        let authority = admit_provider(
            &environment,
            &provider_policy(exact(&["ANTHROPIC_API_KEY"])),
            "fp:bob",
            &[
                RECEIVE_ANTHROPIC.to_owned(),
                "ryeos.execute.tool.*".to_owned(),
                RECEIVE_ANTHROPIC.to_owned(),
            ],
        )
        .unwrap();
        let ryeos_state::objects::EnvironmentAuthority::ProviderEnvironment {
            declared_names: _,
            recipient_principal: _,
            recipient_scopes,
            name_authority: _,
        } = authority.environment()
        else {
            panic!("expected provider-environment authority");
        };
        assert_eq!(
            recipient_scopes,
            &[
                "ryeos.execute.tool.*".to_owned(),
                RECEIVE_ANTHROPIC.to_owned()
            ]
        );
        // Delivery takes no scopes from the delivering execution: the root
        // launch, a child narrowed away from the receive capability and a
        // provider-attempt callback all deliver under the sealed set.
        let delivered = deliver(&environment, "fp:bob", "ANTHROPIC_API_KEY", &authority).unwrap();
        assert_eq!(delivered.get("ANTHROPIC_API_KEY"), Some(ANTHROPIC_VALUE));
        // An authority whose sealed scopes lack the receive capability is
        // refused by name, whoever presents it.
        let unsealed = ryeos_state::objects::ExecutionProjectAuthority::projectless(
            ryeos_state::objects::EnvironmentAuthority::ProviderEnvironment {
                declared_names: vec!["ANTHROPIC_API_KEY".to_owned()],
                recipient_principal: "fp:bob".to_owned(),
                recipient_scopes: vec!["ryeos.execute.tool.*".to_owned()],
                name_authority: ryeos_state::objects::EnvironmentNameAuthority::DeclaredRequired,
            },
        )
        .unwrap();
        let error = deliver(&environment, "fp:bob", "ANTHROPIC_API_KEY", &unsealed).unwrap_err();
        assert_plain_delivery_refusal(&error, "ANTHROPIC_API_KEY", "fp:bob");
    }

    #[test]
    fn project_source_is_derived_only_from_execution_policy() {
        assert!(matches!(
            project_source_from_execution_policy(&ProjectExecutionPolicy::Projectless),
            ProjectSource::LiveFs
        ));
        assert!(matches!(
            project_source_from_execution_policy(
                &ExecutionPolicy::local_live(ExecutionResponse::Wait).project
            ),
            ProjectSource::LiveFs
        ));

        let current_head = ProjectExecutionPolicy::Pinned {
            source: PinnedSource::CurrentHead {
                project: ryeos_state::project_identity::PushedProject::test_named("demo"),
            },
            realization: PinnedRealization::ReadOnly,
            child_policy: ryeos_app::execution_policy::ChildProjectPolicy::Inherit,
        };
        assert!(matches!(
            project_source_from_execution_policy(&current_head),
            ProjectSource::PushedHead { .. }
        ));

        let snapshot = ProjectExecutionPolicy::Pinned {
            source: PinnedSource::Snapshot {
                hash: "a".repeat(64),
            },
            realization: PinnedRealization::Cow {
                terminal_publication: TerminalPublication::Discard,
            },
            child_policy: ryeos_app::execution_policy::ChildProjectPolicy::Inherit,
        };
        assert!(matches!(
            project_source_from_execution_policy(&snapshot),
            ProjectSource::Snapshot { hash } if hash == "a".repeat(64)
        ));

        let capture = ProjectExecutionPolicy::Pinned {
            source: PinnedSource::CaptureLive {
                scope: ryeos_app::execution_policy::ProjectCaptureScope::FullProject,
            },
            realization: PinnedRealization::ReadOnly,
            child_policy: ryeos_app::execution_policy::ChildProjectPolicy::Inherit,
        };
        assert!(matches!(
            project_source_from_execution_policy(&capture),
            ProjectSource::CaptureLiveFullProject
        ));
    }

    #[test]
    fn project_path_presence_follows_project_policy() {
        assert!(validate_project_path_presence(&ProjectExecutionPolicy::Projectless, None).is_ok());
        assert_eq!(
            validate_project_path_presence(
                &ProjectExecutionPolicy::Projectless,
                Some("/tmp/project")
            ),
            Err("projectless execution policy must not carry project_path")
        );

        let live = ExecutionPolicy::local_live(ExecutionResponse::Wait).project;
        assert!(validate_project_path_presence(&live, Some("/tmp/project")).is_ok());
        assert_eq!(
            validate_project_path_presence(&live, None),
            Err("project-backed execution policy requires project_path")
        );
    }

    #[test]
    fn a_live_run_seals_the_live_capability_it_was_admitted_for() {
        let names = vec!["ryeos.execute.tool.core/snapshot-create".to_owned()];
        let live = ExecutionPolicy::local_live(ExecutionResponse::Wait);
        let sealed = sealed_capability_ceiling(&live, &names);
        assert!(sealed.contains(&names[0]));
        assert!(
            sealed.contains(&ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY.to_owned())
        );
        let projectless = ExecutionPolicy::projectless(ExecutionResponse::Wait);
        assert_eq!(sealed_capability_ceiling(&projectless, &names), names);
    }

    /// The live capability a run is admitted for in its caller's own
    /// checkout reaches the project authority only: a provider name whose
    /// recipients list that capability is not delivered to a caller who does
    /// not hold the name everywhere. The positive control lists a name the
    /// caller does hold, in the same environment, and the name is delivered.
    #[test]
    fn the_sealed_live_capability_is_no_claim_on_a_node_secret() {
        let project = tempfile::tempdir().unwrap();
        let environment_listing = |capability: &str| {
            ryeos_app::vault::ProviderEnvironment::captured(
                vec![ProviderEnvironmentName {
                    name: "ANTHROPIC_API_KEY".to_owned(),
                    recipients: NameRecipients {
                        principals: Vec::new(),
                        capabilities: vec![capability.to_owned()],
                    },
                }],
                vec![(
                    "ANTHROPIC_API_KEY".to_owned(),
                    zeroize::Zeroizing::new(ANTHROPIC_VALUE.to_owned()),
                )],
            )
            .unwrap()
        };
        let mut policy = ExecutionPolicy::local_live(ExecutionResponse::Wait);
        policy.environment = ExecutionEnvironmentPolicy::ProviderEnvironment {
            name_policy: exact(&["ANTHROPIC_API_KEY"]),
        };
        let names = vec!["ryeos.execute.tool.core/snapshot-create".to_owned()];
        let project_ceiling = sealed_capability_ceiling(&policy, &names);
        let admit = |environment: &ryeos_app::vault::ProviderEnvironment| {
            resolve_execution_project_authority_sealing(
                &policy,
                Some(project.path()),
                None,
                None,
                "site:test",
                &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
                SealedCeilings {
                    recipient: &names,
                    project: &project_ceiling,
                },
                ProviderEnvironmentRecipient {
                    environment,
                    principal: "fp:bob",
                },
            )
        };

        let refused = admit(&environment_listing(
            ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY,
        ))
        .expect_err("a name the caller may not receive refuses the admission");
        let refusal = format!("{refused:#}");
        assert!(
            refusal.contains(
                &ryeos_app::vault::RecipientRefusal::NotListed
                    .message("ANTHROPIC_API_KEY", "fp:bob")
            ),
            "the refusal is the recipient rule's: {refusal}"
        );

        // The positive control: the same environment listing a name the
        // caller holds delivers the name.
        let admitted = admit(&environment_listing(&names[0]))
            .expect("a name listed for a capability the caller holds is admitted");
        let ryeos_state::objects::EnvironmentAuthority::ProviderEnvironment {
            declared_names,
            recipient_principal,
            ..
        } = admitted.environment()
        else {
            panic!("expected a provider-environment authority");
        };
        assert_eq!(declared_names, &["ANTHROPIC_API_KEY".to_owned()]);
        assert_eq!(recipient_principal, "fp:bob");

        // A vault environment seals the caller's own names as its
        // recipient, while the project authority carries the live name.
        let mut vault = policy.clone();
        vault.environment = operator_vault_namespace_policy().environment;
        let authority = resolve_execution_project_authority_sealing(
            &vault,
            Some(project.path()),
            None,
            None,
            "site:test",
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            SealedCeilings {
                recipient: &names,
                project: &project_ceiling,
            },
            no_provider_environment(),
        )
        .unwrap();
        assert!(
            authority
                .capability_ceiling()
                .contains(&ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY.to_owned()),
            "the project authority carries the live capability"
        );
        let ryeos_state::objects::EnvironmentAuthority::Vault {
            recipient_scopes, ..
        } = authority.environment()
        else {
            panic!("expected a vault authority");
        };
        assert_eq!(recipient_scopes, &names);
    }

    #[test]
    fn live_project_authority_seals_admitted_caller_capability_ceiling() {
        let project = tempfile::tempdir().unwrap();
        let policy = ExecutionPolicy::local_live(ExecutionResponse::Wait);
        let capability_ceiling = vec![
            ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY.to_string(),
            "ryeos.execute.tool.core/snapshot-create".to_string(),
            ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY.to_string(),
        ];

        let authority = resolve_execution_project_authority(
            &policy,
            Some(project.path()),
            None,
            None,
            "site:test",
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            &capability_ceiling,
            no_provider_environment(),
        )
        .unwrap();

        assert_eq!(
            authority.capability_ceiling(),
            &[
                "ryeos.execute.tool.core/snapshot-create".to_string(),
                ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY.to_string(),
            ]
        );
    }

    #[test]
    fn captured_release_authority_cannot_widen_into_live_or_ambient_authority() {
        let project = tempfile::tempdir().unwrap();
        let policy = crate::handlers::bundle_release_execution::pinned_release_execution_policy();
        let snapshot_hash = "a".repeat(64);
        let authority = resolve_execution_project_authority(
            &policy,
            Some(project.path()),
            Some(&snapshot_hash),
            None,
            "site:test",
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            &[
                ryeos_app::execution_policy::LIVE_PROJECT_READ_CAPABILITY.to_owned(),
                ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY.to_owned(),
                "*".to_owned(),
            ],
            no_provider_environment(),
        )
        .unwrap();

        assert!(matches!(
            &authority,
            ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                realization: ryeos_state::objects::PinnedProjectRealization::Cow {
                    terminal_publication:
                        ryeos_state::objects::PinnedTerminalPublication::RetainResult,
                },
                environment: ryeos_state::objects::EnvironmentAuthority::None,
                ..
            }
        ));
        assert!(!matches!(
            &authority,
            ryeos_state::objects::ExecutionProjectAuthority::LiveProject { .. }
        ));
    }

    #[test]
    fn retain_current_head_consumes_only_the_retained_lookup_destination() {
        let project = tempfile::tempdir().unwrap();
        let snapshot_hash = "a".repeat(64);
        let destination = project_source::ResolvedCurrentHeadDestination {
            head: ryeos_state::project_identity::ProjectHeadKey::from_sealed(
                &format!("pid-v1-{}", "d".repeat(64)),
                &"b".repeat(64),
            )
            .unwrap(),
            expected_hash: snapshot_hash.clone(),
        };
        let policy = ExecutionPolicy {
            schema_version: 2,
            ownership: ryeos_app::execution_policy::ExecutionOwnership::DaemonOwned,
            recovery: ryeos_app::execution_policy::ExecutionRecovery::RestartRecoverable,
            response: ExecutionResponse::Accepted,
            target: ryeos_app::execution_policy::ExecutionTarget::Here,
            environment: ExecutionEnvironmentPolicy::None,
            project: ProjectExecutionPolicy::Pinned {
                source: PinnedSource::CurrentHead {
                    project: ryeos_state::project_identity::PushedProject::test_named("demo"),
                },
                realization: PinnedRealization::Cow {
                    terminal_publication: TerminalPublication::RetainCurrentHead,
                },
                child_policy: ryeos_app::execution_policy::ChildProjectPolicy::Inherit,
            },
        };

        let authority = resolve_execution_project_authority(
            &policy,
            Some(project.path()),
            Some(&snapshot_hash),
            Some(&destination),
            "site:test",
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            &[],
            no_provider_environment(),
        )
        .unwrap();
        let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            stable_project_identity,
            ..
        } = &authority
        else {
            panic!("expected pinned project authority");
        };
        assert_eq!(
            stable_project_identity,
            &format!("site:test:{}", project.path().display())
        );
        assert_eq!(
            authority.terminal_publication(),
            Some(
                &ryeos_state::objects::PinnedTerminalPublication::RetainCurrentHead {
                    owner_component: destination.head.owner_component(),
                    project_hash: destination.head.name_hash().to_owned(),
                    expected_hash: snapshot_hash.clone(),
                }
            )
        );

        assert!(
            resolve_execution_project_authority(
                &policy,
                Some(project.path()),
                Some(&snapshot_hash),
                None,
                "site:test",
                &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
                &[],
                no_provider_environment(),
            )
            .is_err()
        );
        let mismatch = project_source::ResolvedCurrentHeadDestination {
            expected_hash: "c".repeat(64),
            ..destination
        };
        assert!(
            resolve_execution_project_authority(
                &policy,
                Some(project.path()),
                Some(&snapshot_hash),
                Some(&mismatch),
                "site:test",
                &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
                &[],
                no_provider_environment(),
            )
            .is_err()
        );
    }

    #[test]
    fn pinned_project_overlay_binds_to_destination_site_identity() {
        let project = tempfile::tempdir().unwrap();
        let snapshot_hash = "d".repeat(64);
        let destination = project_source::ResolvedCurrentHeadDestination {
            head: ryeos_state::project_identity::ProjectHeadKey::from_sealed(
                &format!("pid-v1-{}", "e".repeat(64)),
                &"f".repeat(64),
            )
            .unwrap(),
            expected_hash: snapshot_hash.clone(),
        };
        let policy = ExecutionPolicy {
            schema_version: 2,
            ownership: ryeos_app::execution_policy::ExecutionOwnership::DaemonOwned,
            recovery: ryeos_app::execution_policy::ExecutionRecovery::RestartRecoverable,
            response: ExecutionResponse::Accepted,
            target: ryeos_app::execution_policy::ExecutionTarget::Here,
            environment: ExecutionEnvironmentPolicy::ProjectOverlay {
                include_operator_vault: false,
                name_policy:
                    ryeos_app::execution_policy::ExecutionEnvironmentNamePolicy::DeclaredRequired,
            },
            project: ProjectExecutionPolicy::Pinned {
                source: PinnedSource::CurrentHead {
                    project: ryeos_state::project_identity::PushedProject::test_named("demo"),
                },
                realization: PinnedRealization::Cow {
                    terminal_publication: TerminalPublication::RetainCurrentHead,
                },
                child_policy: ryeos_app::execution_policy::ChildProjectPolicy::Inherit,
            },
        };

        let authority = resolve_execution_project_authority(
            &policy,
            Some(project.path()),
            Some(&snapshot_hash),
            Some(&destination),
            "site:test",
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            &[],
            no_provider_environment(),
        )
        .unwrap();

        let stable_identity = format!("site:test:{}", project.path().display());
        let expected_environment_id = lillux::sha256_hex(
            format!(
                "live-project\0{}\0{}",
                stable_identity,
                project.path().display()
            )
            .as_bytes(),
        );
        let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            stable_project_identity,
            environment:
                ryeos_state::objects::EnvironmentAuthority::ProjectOverlay {
                    project_authority_id,
                    ..
                },
            ..
        } = &authority
        else {
            panic!("expected pinned project-overlay authority");
        };
        assert_eq!(stable_project_identity, &stable_identity);
        assert_eq!(project_authority_id, &expected_environment_id);
        authority.validate().unwrap();
    }

    #[test]
    fn pinned_realization_and_metric_classes_follow_policy() {
        let read_only = ProjectExecutionPolicy::Pinned {
            source: PinnedSource::CurrentHead {
                project: ryeos_state::project_identity::PushedProject::test_named("demo"),
            },
            realization: PinnedRealization::ReadOnly,
            child_policy: ryeos_app::execution_policy::ChildProjectPolicy::Inherit,
        };
        assert_eq!(
            pinned_realization_from_execution_policy(&read_only),
            Some(project_source::PinnedContextRealization::ReadOnly)
        );
        assert_eq!(
            project_execution_dimension_classes(&read_only),
            (
                ryeos_app::launch_stage_timings::LaunchProjectSourceClass::PushedHead,
                ryeos_app::launch_stage_timings::LaunchProjectRealizationClass::ReadOnly,
            )
        );

        let cow = ProjectExecutionPolicy::Pinned {
            source: PinnedSource::Snapshot {
                hash: "b".repeat(64),
            },
            realization: PinnedRealization::Cow {
                terminal_publication: TerminalPublication::Discard,
            },
            child_policy: ryeos_app::execution_policy::ChildProjectPolicy::Inherit,
        };
        assert_eq!(
            pinned_realization_from_execution_policy(&cow),
            Some(project_source::PinnedContextRealization::Cow)
        );
        assert_eq!(
            project_execution_dimension_classes(&cow),
            (
                ryeos_app::launch_stage_timings::LaunchProjectSourceClass::Snapshot,
                ryeos_app::launch_stage_timings::LaunchProjectRealizationClass::Cow,
            )
        );
        assert_eq!(
            project_root_normalization_from_execution_policy(&read_only),
            ProjectRootNormalization::Preserve
        );
        assert_eq!(
            project_root_normalization_from_execution_policy(
                &ExecutionPolicy::local_live(ExecutionResponse::Wait).project
            ),
            ProjectRootNormalization::CanonicalizeLive
        );
    }

    #[test]
    fn project_source_failures_keep_the_canonical_typed_error() {
        let push_first = map_project_source_error(project_source::ProjectSourceError::PushFirst {
            project_path: "/project".to_string(),
        });
        assert!(matches!(
            &push_first,
            ryeos_executor::dispatch_error::DispatchError::ProjectSourcePushFirst(_)
        ));
        assert!(push_first.to_string().contains("push first"));

        let checkout = map_project_source_error(
            project_source::ProjectSourceError::CheckoutFailed("missing object".to_string()),
        );
        assert!(matches!(
            checkout,
            ryeos_executor::dispatch_error::DispatchError::ProjectSourceCheckoutFailed(_)
        ));

        let own = map_project_source_error(project_source::ProjectSourceError::OwnBundles {
            code: "own_bundle_shadowed",
            detail: "x".to_string(),
        });
        assert_eq!(own.code(), "own_bundle_shadowed");
    }

    fn make_raw(auth: &str, body: RawRequestBody) -> RawRouteSpec {
        RawRouteSpec {
            id: "core/execute".into(),
            path: "/execute".into(),
            methods: ["POST".into()].into_iter().collect(),
            auth: auth.into(),
            auth_config: None,
            limits: RawLimits::default(),
            response: RawResponseSpec {
                mode: "execute".into(),
                source: None,
                source_config: serde_json::Value::Null,
                status: None,
                content_type: None,
                body_b64: None,
                frame_policy: false,
            },
            execute: None,
            request: RawRequest { body },
            source_file: std::path::PathBuf::from("/test/execute.yaml"),
            authority: None,
            required_caps: Vec::new(),
        }
    }

    #[test]
    fn compile_succeeds_on_valid_route() {
        let mode = ExecuteMode;
        let raw = make_raw("ryeos_signed", RawRequestBody::Json);
        let result = mode.compile(&raw);
        assert!(result.is_ok(), "expected Ok, got: {:?}", result.err());
    }

    #[test]
    fn accepted_execute_route_may_disable_the_dispatcher_timeout() {
        assert!(ExecuteMode.allows_zero_timeout());
    }

    #[test]
    fn compile_rejects_non_ryeos_signed_auth() {
        let mode = ExecuteMode;
        let raw = make_raw("none", RawRequestBody::Json);
        let err = match mode.compile(&raw) {
            Err(e) => e,
            Ok(_) => panic!("expected error"),
        };
        let msg = format!("{err}");
        assert!(msg.contains("requires auth = 'ryeos_signed'"), "got: {msg}");
    }

    #[test]
    fn compile_rejects_body_none() {
        let mode = ExecuteMode;
        let raw = make_raw("ryeos_signed", RawRequestBody::None);
        let err = match mode.compile(&raw) {
            Err(e) => e,
            Ok(_) => panic!("expected error"),
        };
        let msg = format!("{err}");
        assert!(msg.contains("request.body = json"), "got: {msg}");
    }

    #[test]
    fn compile_rejects_objects_put_profile() {
        assert!(matches!(
            ExecuteMode.compile(&make_raw("ryeos_signed", RawRequestBody::ObjectsPutV1)),
            Err(RouteConfigError::InvalidResponseSpec { .. })
        ));
    }

    #[test]
    fn compile_rejects_response_source() {
        let mode = ExecuteMode;
        let mut raw = make_raw("ryeos_signed", RawRequestBody::Json);
        raw.response.source = Some("service:x".into());
        let err = match mode.compile(&raw) {
            Err(e) => e,
            Ok(_) => panic!("expected error"),
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("must not declare response.source"),
            "got: {msg}"
        );
    }

    #[test]
    fn compile_rejects_execute_block() {
        use ryeos_engine::route_raw::RawExecute;
        let mode = ExecuteMode;
        let mut raw = make_raw("ryeos_signed", RawRequestBody::Json);
        raw.execute = Some(RawExecute {
            item_ref: "tool:x/y".into(),
            params: serde_json::Value::Null,
        });
        let err = match mode.compile(&raw) {
            Err(e) => e,
            Ok(_) => panic!("expected error"),
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("must not have a top-level 'execute' block"),
            "got: {msg}"
        );
    }

    #[test]
    fn compile_rejects_static_mode_fields() {
        let mode = ExecuteMode;
        let mut raw = make_raw("ryeos_signed", RawRequestBody::Json);
        raw.response.status = Some(200);
        let err = match mode.compile(&raw) {
            Err(e) => e,
            Ok(_) => panic!("expected error"),
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("must not set static-mode fields"),
            "got: {msg}"
        );
    }

    // ── Target-site forwarding planning ────────────────────────────

    fn target_request(target_site_id: Option<&str>) -> ExecuteRequest {
        ExecuteRequest {
            item_ref: "tool:test/thing".into(),
            ref_bindings: std::collections::BTreeMap::new(),
            product_selections: Vec::new(),
            project_path: Some("/tmp/project".into()),
            parameters: serde_json::Value::Null,
            parameter_encoding: Default::default(),
            execution_policy: ExecutionPolicy {
                target: target_site_id.map_or(ExecutionTarget::Here, |site_id| {
                    ExecutionTarget::Site {
                        site_id: site_id.to_string(),
                    }
                }),
                ..ExecutionPolicy::local_live(ExecutionResponse::Wait)
            },
            launch_id: None,
            required_origin_site_id: None,
            launch_mode: "wait".into(),
            target_site_id: target_site_id.map(String::from),
            validate_only: false,
            validation_scope: Default::default(),
            call: None,
            usage_subject: None,
            debug_raw: false,
            state_root: None,
            attest_result: false,
            expected_owner: None,
        }
    }

    #[test]
    fn source_observation_scope_refuses_execution_and_project_controls() {
        fn observation() -> ExecuteRequest {
            let mut request = target_request(None);
            request.execution_policy = ExecutionPolicy::projectless(ExecutionResponse::Wait);
            request.project_path = None;
            request.validate_only = true;
            request.validation_scope = ryeos_runtime::command::ValidationScope::SourceObservation;
            request
        }
        assert!(observation().require_source_observation_shape().is_ok());
        let mutations: &[fn(&mut ExecuteRequest)] = &[
            |r| r.validate_only = false,
            |r| r.execution_policy.response = ExecutionResponse::Accepted,
            |r| r.execution_policy = ExecutionPolicy::local_live(ExecutionResponse::Wait),
            |r| {
                r.execution_policy.target = ExecutionTarget::Site {
                    site_id: "foreign".into(),
                }
            },
            |r| r.project_path = Some("/tmp/project".into()),
            |r| r.launch_id = Some("L-00000000000000000000000000000000".into()),
            |r| r.state_root = Some("/tmp/state".into()),
            |r| {
                r.call = Some(ryeos_engine::method_call::MethodCall {
                    method: Some("run".into()),
                    args: None,
                })
            },
            |r| {
                r.ref_bindings
                    .insert("extra".into(), "tool:example/run".into());
            },
            |r| r.parameters = json!({"source_only": true}),
            |r| r.debug_raw = true,
        ];
        for change in mutations {
            let mut request = observation();
            change(&mut request);
            assert!(request.require_source_observation_shape().is_err());
        }
        assert!(
            serde_json::from_value::<ryeos_runtime::command::ValidationScope>(json!(
                "admitted_source"
            ))
            .is_err()
        );
    }

    fn make_remote(name: &str, site_id: &str) -> crate::remote::config::RemoteConfig {
        let signing_key = lillux::crypto::Ed25519SigningKey::from_seed(&[name.as_bytes()[0]; 32]);
        let verifying_key = signing_key.public_key();
        crate::remote::config::RemoteConfig {
            name: name.to_string(),
            url: Some(format!("https://{name}.example.com")),
            reachability: Default::default(),
            principal_id: format!("fp:{}", lillux::crypto::fingerprint(&verifying_key)),
            signing_key: format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(verifying_key.raw_bytes())
            ),
            site_id: site_id.to_string(),
            vault_fingerprint: "sha256:test".into(),
            ingest_ignore: Some(ryeos_app::ignore::IgnoreConfig { patterns: vec![] }),
            project_bindings: HashMap::new(),
        }
    }

    fn loaded(remote: crate::remote::config::RemoteConfig) -> LoadedRemote {
        LoadedRemote {
            config: remote,
            config_path: PathBuf::new(),
            pin_source: crate::remote::config::PinSource::ExpectedFingerprint,
            pinned_at: String::new(),
        }
    }

    #[test]
    fn target_site_plan_no_target_is_local() {
        let req = target_request(None);
        let plan = plan_target_site_forward(
            &req,
            &ProjectSource::LiveFs,
            false,
            "site:local",
            Path::new("/tmp/project"),
            None,
        )
        .unwrap();
        assert!(matches!(plan, TargetSitePlan::Local));
    }

    #[test]
    fn target_site_plan_self_target_is_local() {
        let req = target_request(Some("site:local"));
        let plan = plan_target_site_forward(
            &req,
            &ProjectSource::LiveFs,
            false,
            "site:local",
            Path::new("/tmp/project"),
            None,
        )
        .unwrap();
        assert!(matches!(plan, TargetSitePlan::Local));
    }

    #[test]
    fn target_site_plan_rejects_non_wait_launch_mode() {
        let mut req = target_request(Some("site:remote"));
        req.launch_mode = "detached".into();
        let err = plan_target_site_forward(
            &req,
            &ProjectSource::LiveFs,
            false,
            "site:local",
            Path::new("/tmp/project"),
            None,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ryeos_executor::dispatch_error::DispatchError::TargetSiteUnsupported { .. }
        ));
        assert_eq!(err.http_status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn target_site_plan_rejects_validate_only() {
        let mut req = target_request(Some("site:remote"));
        req.validate_only = true;
        let err = plan_target_site_forward(
            &req,
            &ProjectSource::LiveFs,
            false,
            "site:local",
            Path::new("/tmp/project"),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("validate_only"));
    }

    #[test]
    fn target_site_plan_rejects_method_or_args() {
        let mut req = target_request(Some("site:remote"));
        req.call = Some(ryeos_engine::method_call::MethodCall {
            method: Some("query".into()),
            args: None,
        });
        let err = plan_target_site_forward(
            &req,
            &ProjectSource::LiveFs,
            false,
            "site:local",
            Path::new("/tmp/project"),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("call.method/call.args"));
    }

    #[test]
    fn target_site_plan_unknown_site_is_typed_error() {
        let req = target_request(Some("site:missing"));
        let mut remotes = HashMap::new();
        remotes.insert("gpu".into(), loaded(make_remote("gpu", "site:gpu")));
        let err = plan_target_site_forward(
            &req,
            &ProjectSource::LiveFs,
            true,
            "site:local",
            Path::new("/tmp/project"),
            Some(&remotes),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ryeos_executor::dispatch_error::DispatchError::UnknownTargetSite { .. }
        ));
    }

    #[test]
    fn target_site_plan_ambiguous_site_is_resolution_error() {
        let req = target_request(Some("site:gpu"));
        let mut remotes = HashMap::new();
        remotes.insert("gpu1".into(), loaded(make_remote("gpu1", "site:gpu")));
        remotes.insert("gpu2".into(), loaded(make_remote("gpu2", "site:gpu")));
        let err = plan_target_site_forward(
            &req,
            &ProjectSource::LiveFs,
            true,
            "site:local",
            Path::new("/tmp/project"),
            Some(&remotes),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ryeos_executor::dispatch_error::DispatchError::TargetSiteResolutionFailed { .. }
        ));
        assert!(err.to_string().contains("ambiguous"));
    }

    #[test]
    fn target_site_plan_no_project_uses_sentinel() {
        let mut req = target_request(Some("site:remote"));
        req.project_path = None;
        let mut remotes = HashMap::new();
        remotes.insert(
            "remote".into(),
            loaded(make_remote("remote", "site:remote")),
        );
        let plan = plan_target_site_forward(
            &req,
            &ProjectSource::LiveFs,
            true,
            "site:local",
            Path::new("/tmp/user-root"),
            Some(&remotes),
        )
        .unwrap();
        match plan {
            TargetSitePlan::Remote(plan) => {
                assert!(plan.local_project_path.is_none());
                assert_eq!(plan.remote_project_path, NO_PROJECT_SENTINEL);
            }
            TargetSitePlan::Local => panic!("expected remote plan"),
        }
    }

    #[test]
    fn target_site_plan_requires_project_binding() {
        let tmpdir = tempfile::tempdir().unwrap();
        let req = target_request(Some("site:remote"));
        let mut remotes = HashMap::new();
        remotes.insert(
            "remote".into(),
            loaded(make_remote("remote", "site:remote")),
        );
        let err = plan_target_site_forward(
            &req,
            &ProjectSource::LiveFs,
            false,
            "site:local",
            tmpdir.path(),
            Some(&remotes),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ryeos_executor::dispatch_error::DispatchError::TargetSiteResolutionFailed { .. }
        ));
        assert!(err.to_string().contains("project binding"));
    }

    #[test]
    fn target_site_plan_rejects_ai_only_binding() {
        let tmpdir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmpdir.path().join(".ryeos")).unwrap();
        std::fs::write(tmpdir.path().join(".ryeos/manifest.yaml"), "name: demo\n").unwrap();
        let local_key = tmpdir
            .path()
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .to_string();
        let req = target_request(Some("site:remote"));
        let mut remote = make_remote("remote", "site:remote");
        remote.project_bindings.insert(
            local_key,
            crate::remote::config::RemoteProjectBinding {
                project_name: ryeos_state::project_identity::ProjectName::new("demo").unwrap(),
                remote_owner: format!("pid:v1:{}", "a".repeat(64)).parse().unwrap(),
                remote_project_path: "/remote/project".into(),
                sync_scope: ProjectSyncScope::AiOnly,
            },
        );
        let mut remotes = HashMap::new();
        remotes.insert("remote".into(), loaded(remote));
        let err = plan_target_site_forward(
            &req,
            &ProjectSource::LiveFs,
            false,
            "site:local",
            tmpdir.path(),
            Some(&remotes),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ryeos_executor::dispatch_error::DispatchError::TargetSiteUnsupported { .. }
        ));
        assert!(err.to_string().contains("full_project"));
    }

    #[test]
    fn target_site_plan_uses_full_project_binding_for_pinned_source() {
        let tmpdir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmpdir.path().join(".ryeos")).unwrap();
        std::fs::write(tmpdir.path().join(".ryeos/manifest.yaml"), "name: demo\n").unwrap();
        let local_key = tmpdir
            .path()
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .to_string();
        let req = target_request(Some("site:remote"));
        let mut remote = make_remote("remote", "site:remote");
        remote.project_bindings.insert(
            local_key,
            crate::remote::config::RemoteProjectBinding {
                project_name: ryeos_state::project_identity::ProjectName::new("demo").unwrap(),
                remote_owner: format!("pid:v1:{}", "a".repeat(64)).parse().unwrap(),
                remote_project_path: "/remote/project".into(),
                sync_scope: ProjectSyncScope::FullProject,
            },
        );
        let mut remotes = HashMap::new();
        remotes.insert("remote".into(), loaded(remote));
        let plan = plan_target_site_forward(
            &req,
            &ProjectSource::PushedHead {
                project: ryeos_state::project_identity::PushedProject::test_named("demo"),
            },
            false,
            "site:local",
            tmpdir.path(),
            Some(&remotes),
        )
        .unwrap();
        match plan {
            TargetSitePlan::Remote(plan) => {
                assert_eq!(plan.local_project_path.as_deref(), Some(tmpdir.path()));
                assert_eq!(plan.remote_project_path, "/remote/project");
            }
            TargetSitePlan::Local => panic!("expected remote plan"),
        }
    }

    // ── Target-site forwarding error mapping ───────────────────────

    #[test]
    fn forward_error_push_failed_maps_to_internal() {
        use crate::remote::forward::RemoteForwardError;
        let err = RemoteForwardError::PushFailed("walk failed".into());
        let dispatch_err = map_forward_error_to_dispatch(&err, "site:remote");
        assert!(matches!(
            dispatch_err,
            ryeos_executor::dispatch_error::DispatchError::TargetSiteForwardInternal { .. }
        ));
        assert_eq!(
            dispatch_err.http_status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn forward_error_execute_failed_maps_to_bad_gateway() {
        use crate::remote::forward::RemoteForwardError;
        let err = RemoteForwardError::ExecuteFailed("remote 500".into());
        let dispatch_err = map_forward_error_to_dispatch(&err, "site:b");
        assert!(matches!(
            dispatch_err,
            ryeos_executor::dispatch_error::DispatchError::TargetSiteForwardBadGateway { .. }
        ));
        assert_eq!(dispatch_err.http_status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn forward_error_pull_local_conflict_maps_to_conflict() {
        use crate::remote::forward::RemoteForwardError;
        let err = RemoteForwardError::PullLocalConflict {
            path: "/src/main.rs".into(),
        };
        let dispatch_err = map_forward_error_to_dispatch(&err, "site:x");
        assert!(matches!(
            dispatch_err,
            ryeos_executor::dispatch_error::DispatchError::TargetSiteForwardConflict { .. }
        ));
        assert_eq!(dispatch_err.http_status(), StatusCode::CONFLICT);
        assert!(dispatch_err.to_string().contains("/src/main.rs"));
    }

    #[test]
    fn forward_error_pull_unrelated_snapshot_maps_to_bad_gateway() {
        use crate::remote::forward::RemoteForwardError;
        let err = RemoteForwardError::PullUnrelatedSnapshot {
            pushed: "abc123".into(),
            result: "def456".into(),
        };
        let dispatch_err = map_forward_error_to_dispatch(&err, "site:x");
        assert!(matches!(
            dispatch_err,
            ryeos_executor::dispatch_error::DispatchError::TargetSiteForwardBadGateway { .. }
        ));
        assert_eq!(dispatch_err.http_status(), StatusCode::BAD_GATEWAY);
        assert!(dispatch_err.to_string().contains("not a descendant"));
    }

    #[test]
    fn no_project_execution_keeps_none_identity() {
        assert_eq!(
            execution_project_context(true, Path::new("/runtime/no-project-pre-123")),
            ryeos_engine::contracts::ProjectContext::None
        );
    }

    #[test]
    fn project_execution_records_the_effective_path() {
        assert_eq!(
            execution_project_context(false, Path::new("/workspace/project")),
            ryeos_engine::contracts::ProjectContext::LocalPath {
                path: PathBuf::from("/workspace/project"),
            }
        );
    }
}
