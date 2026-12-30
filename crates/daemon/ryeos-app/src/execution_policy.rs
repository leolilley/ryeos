use anyhow::Context as _;

pub use ryeos_engine::execution_contract::*;

/// Resolve the portable execution-policy contract into daemon-local live
/// project authority. The wire policy itself lives in ryeos-engine so signed
/// schedules and every other entry point share one strict type.
pub trait ExecutionPolicyResolution {
    fn resolve_live_project_authority(
        &self,
        project_path: &std::path::Path,
        confinement: ryeos_state::objects::LiveFilesystemConfinement,
        capability_ceiling: Vec<String>,
        recipient_principal: Option<&str>,
    ) -> anyhow::Result<ryeos_state::objects::ExecutionProjectAuthority>;
}

impl ExecutionPolicyResolution for ExecutionPolicy {
    /// Compile the live-project leg of an execution policy into the exact
    /// authority consumed by provenance. This is the sole constructor used by
    /// daemon entry points; they may not manufacture a read/write or environment
    /// profile inside `ExecutionProvenance`.
    ///
    /// A project-overlay or vault environment seals `recipient_principal`
    /// and the canonical form of `capability_ceiling` as the recipient of
    /// every operator-vault name delivered under the authority; those
    /// environments refuse to resolve without a principal. An environment
    /// that reads no vault ignores it.
    fn resolve_live_project_authority(
        &self,
        project_path: &std::path::Path,
        confinement: ryeos_state::objects::LiveFilesystemConfinement,
        capability_ceiling: Vec<String>,
        recipient_principal: Option<&str>,
    ) -> anyhow::Result<ryeos_state::objects::ExecutionProjectAuthority> {
        self.validate()?;
        let mut recipient_scopes = capability_ceiling.clone();
        recipient_scopes.sort_unstable();
        recipient_scopes.dedup();
        let recipient = || {
            recipient_principal.map(str::to_owned).ok_or_else(|| {
                anyhow::anyhow!(
                    "an environment that can read the operator vault must seal the recipient principal"
                )
            })
        };
        let ProjectExecutionPolicy::LiveDirect {
            access,
            child_policy,
            intent,
        } = &self.project
        else {
            anyhow::bail!("live project authority requires a live-direct execution policy");
        };
        let root = project_path.canonicalize().with_context(|| {
            format!(
                "canonicalize live execution project {}",
                project_path.display()
            )
        })?;
        let name_authority = |policy: &ExecutionEnvironmentNamePolicy| match policy {
            ExecutionEnvironmentNamePolicy::DeclaredRequired => {
                ryeos_state::objects::EnvironmentNameAuthority::DeclaredRequired
            }
            ExecutionEnvironmentNamePolicy::Exact { names } => {
                ryeos_state::objects::EnvironmentNameAuthority::Exact {
                    names: names.clone(),
                }
            }
        };
        let environment = match &self.environment {
            ExecutionEnvironmentPolicy::None => ryeos_state::objects::EnvironmentAuthority::None,
            ExecutionEnvironmentPolicy::ProjectOverlay {
                include_operator_vault,
                name_policy,
            } => ryeos_state::objects::EnvironmentAuthority::ProjectOverlay {
                project_authority_id: "pending".to_string(),
                source_identity: format!("dotenv:{}", root.join(".env").display()),
                include_operator_vault: *include_operator_vault,
                recipient_principal: recipient()?,
                recipient_scopes: recipient_scopes.clone(),
                name_authority: name_authority(name_policy),
            },
            ExecutionEnvironmentPolicy::Vault {
                namespace,
                name_policy,
            } => ryeos_state::objects::EnvironmentAuthority::Vault {
                namespace: namespace.clone(),
                recipient_principal: recipient()?,
                recipient_scopes: recipient_scopes.clone(),
                name_authority: name_authority(name_policy),
            },
            ExecutionEnvironmentPolicy::Delegated {
                provider,
                grant_id,
                name_policy,
            } => ryeos_state::objects::EnvironmentAuthority::Delegated {
                provider: provider.clone(),
                grant_id: grant_id.clone(),
                name_authority: name_authority(name_policy),
            },
            // The node's provider declaration is sealed only by node
            // admission, which this local resolver does not perform.
            ExecutionEnvironmentPolicy::ProviderEnvironment { .. } => {
                anyhow::bail!(
                    "provider environment authority is resolved only by node execution admission"
                );
            }
        };
        let child_policy = match child_policy {
            ChildProjectPolicy::Inherit => {
                ryeos_state::objects::ChildProjectAuthorityPolicy::Inherit
            }
            ChildProjectPolicy::PinAtSpawn { realization } => {
                ryeos_state::objects::ChildProjectAuthorityPolicy::PinAtSpawn {
                    realization: match realization {
                        PinnedChildRealization::ReadOnly => {
                            ryeos_state::objects::PinnedChildProjectRealization::ReadOnly
                        }
                        PinnedChildRealization::CowDiscard => {
                            ryeos_state::objects::PinnedChildProjectRealization::CowDiscard
                        }
                        PinnedChildRealization::CowRetainResult => {
                            ryeos_state::objects::PinnedChildProjectRealization::CowRetainResult
                        }
                    },
                }
            }
        };
        ryeos_state::objects::ExecutionProjectAuthority::live(
            root.clone(),
            format!("local:{}", root.display()),
            match access {
                LiveAccess::ReadOnly => ryeos_state::objects::LiveProjectAccess::ReadOnly,
                LiveAccess::ReadWrite => ryeos_state::objects::LiveProjectAccess::ReadWrite,
            },
            confinement,
            environment,
            capability_ceiling,
        )?
        .with_child_policy(child_policy)?
        .with_live_intent((*intent).into())
    }
}

/// The inseparable authority contract produced by the standard local-live
/// policy profile. Keeping these values together prevents an operational
/// entry point from resolving project authority under one policy while
/// independently claiming different lifecycle semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedStandardLocalLiveAuthority {
    pub project: ryeos_state::objects::ExecutionProjectAuthority,
    pub lifecycle: ryeos_state::objects::ExecutionLifecycleAuthority,
}

/// Compile the standard local-live profile through the same closed policy
/// resolver used by explicit execution requests. Operational entry points use
/// this when they intentionally select that profile; provenance itself has no
/// defaults.
pub fn resolve_standard_local_live_authority(
    project_path: &std::path::Path,
    capability_ceiling: Vec<String>,
    recipient_principal: &str,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
) -> anyhow::Result<ResolvedStandardLocalLiveAuthority> {
    resolve_local_live_authority(
        project_path,
        capability_ceiling,
        recipient_principal,
        isolation,
        LocalLiveEnvironment::OverlayWithOperatorVault,
    )
}

/// The project environment of a daemon-selected local-live profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalLiveEnvironment {
    /// The standard profile: the project overlay including the operator
    /// vault. Requires [`OPERATOR_VAULT_CAPABILITY`].
    OverlayWithOperatorVault,
    /// The project overlay alone; the operator vault is never read.
    OverlayWithoutOperatorVault,
}

impl LocalLiveEnvironment {
    pub fn policy(self) -> ExecutionPolicy {
        let policy = ExecutionPolicy::local_live(ExecutionResponse::Wait);
        match self {
            Self::OverlayWithOperatorVault => policy,
            Self::OverlayWithoutOperatorVault => policy.exclude_operator_vault(),
        }
    }
}

/// Authorize a daemon-selected local-live profile before any project capture:
/// live project write, plus the operator-vault capability when its
/// environment exposes the operator vault.
pub fn authorize_local_live_execution(
    capabilities: &[String],
    environment: LocalLiveEnvironment,
) -> anyhow::Result<()> {
    let authorizer = ryeos_runtime::authorizer::Authorizer::new();
    // A daemon-selected profile names no project owner: only scope any reaches it.
    authorize_live_project_access(
        &authorizer,
        None,
        capabilities,
        LiveAccess::ReadWrite,
        &ryeos_runtime::grant_check::Target::undeclared(),
    )?;
    authorize_operator_vault_exposure(
        &authorizer,
        capabilities,
        &environment.policy().environment,
    )?;
    Ok(())
}

/// [`resolve_standard_local_live_authority`] with an explicit environment.
pub fn resolve_local_live_authority(
    project_path: &std::path::Path,
    capability_ceiling: Vec<String>,
    recipient_principal: &str,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    environment: LocalLiveEnvironment,
) -> anyhow::Result<ResolvedStandardLocalLiveAuthority> {
    // The sealed ceiling is a sorted set; callers hand over the caller's scopes
    // in whatever order the grant listed them.
    let mut capability_ceiling = capability_ceiling;
    capability_ceiling.sort_unstable();
    capability_ceiling.dedup();
    authorize_local_live_execution(&capability_ceiling, environment)?;
    let policy = environment.policy();
    policy.validate()?;
    Ok(ResolvedStandardLocalLiveAuthority {
        project: policy.resolve_live_project_authority(
            project_path,
            live_filesystem_confinement_for_isolation(isolation.inspection()),
            capability_ceiling,
            Some(recipient_principal),
        )?,
        lifecycle: policy.lifecycle_authority(),
    })
}

/// Resolve the live-project authority for a foreground offline CLI process.
///
/// This boundary is deliberately request-scoped and non-recoverable: no daemon
/// owns the child after the command exits. The local operator invocation keeps
/// the mutable-project contract explicit through its canonical capability,
/// while filesystem confinement still follows the installed isolation mode.
pub fn resolve_offline_local_live_project_authority(
    project_path: &std::path::Path,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    intent: LiveIntent,
) -> anyhow::Result<ryeos_state::objects::ExecutionProjectAuthority> {
    let policy = ExecutionPolicy {
        schema_version: EXECUTION_POLICY_SCHEMA_VERSION,
        ownership: ExecutionOwnership::RequestScoped,
        recovery: ExecutionRecovery::None,
        response: ExecutionResponse::Wait,
        target: ExecutionTarget::Here,
        environment: ExecutionEnvironmentPolicy::None,
        project: ProjectExecutionPolicy::LiveDirect {
            access: LiveAccess::ReadWrite,
            child_policy: ChildProjectPolicy::Inherit,
            intent,
        },
    };
    policy.validate()?;
    policy.resolve_live_project_authority(
        project_path,
        live_filesystem_confinement_for_isolation(isolation.inspection()),
        vec![LIVE_PROJECT_WRITE_CAPABILITY.to_string()],
        None,
    )
}

pub fn live_filesystem_confinement_for_isolation(
    isolation: &ryeos_engine::isolation::IsolationInspection,
) -> ryeos_state::objects::LiveFilesystemConfinement {
    match isolation.mode {
        ryeos_engine::isolation::IsolationMode::Enforce => {
            match isolation.filesystem.live_project {
                ryeos_engine::isolation::IsolationLiveProjectPolicy::FixedParents { .. } => {
                    ryeos_state::objects::LiveFilesystemConfinement::standard_fixed_parents()
                }
            }
        }
        ryeos_engine::isolation::IsolationMode::Disabled => {
            ryeos_state::objects::LiveFilesystemConfinement::UnconfinedHost
        }
    }
}

/// Authorize the standard read-write live profile before any project capture,
/// checkout, or other filesystem/CAS work begins. The profile's project
/// overlay includes the operator vault, so it also requires
/// [`OPERATOR_VAULT_CAPABILITY`].
pub fn authorize_standard_local_live_execution(capabilities: &[String]) -> anyhow::Result<()> {
    authorize_local_live_execution(capabilities, LocalLiveEnvironment::OverlayWithOperatorVault)
}

/// Typed refusal of an execution environment that would read the node
/// operator's vault for a principal that does not hold
/// [`OPERATOR_VAULT_CAPABILITY`]. It is raised at admission, before any
/// project capture, launch, or secret read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorVaultCapabilityRequired;

impl OperatorVaultCapabilityRequired {
    /// Stable public error code.
    pub const CODE: &'static str = "operator_vault_capability_required";

    pub const fn required_capability(self) -> &'static str {
        OPERATOR_VAULT_CAPABILITY
    }
}

impl std::fmt::Display for OperatorVaultCapabilityRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "execution environment exposes the operator vault and requires fixed capability `{OPERATOR_VAULT_CAPABILITY}`"
        )
    }
}

impl std::error::Error for OperatorVaultCapabilityRequired {}

/// Require [`OPERATOR_VAULT_CAPABILITY`] when an execution environment
/// exposes the operator vault. Environments that do not expose it pass
/// unconditionally.
pub fn authorize_operator_vault_exposure(
    authorizer: &ryeos_runtime::authorizer::Authorizer,
    capabilities: &[String],
    environment: &ExecutionEnvironmentPolicy,
) -> Result<(), OperatorVaultCapabilityRequired> {
    if !environment.exposes_operator_vault() {
        return Ok(());
    }
    authorizer
        .authorize(
            capabilities,
            &ryeos_runtime::authorizer::AuthorizationPolicy::require(OPERATOR_VAULT_CAPABILITY),
        )
        .map_err(|_| OperatorVaultCapabilityRequired)
}

/// Authorize one exact live-project access mode through the shared capability
/// evaluator. Write authority is intentionally not treated as an alias for the
/// distinct read capability: callers must request and hold the authority for
/// the operation they are performing.
///
/// The caller's whole grant is judged at `target`, the project's owner: a
/// scope-own key reaches a project its own identity owns.
pub fn authorize_live_project_access(
    authorizer: &ryeos_runtime::authorizer::Authorizer,
    grant: Option<&ryeos_runtime::grant_check::CallerGrant>,
    capabilities: &[String],
    access: LiveAccess,
    target: &ryeos_runtime::grant_check::Target,
) -> anyhow::Result<()> {
    let required = access.required_capability();
    authorizer
        .check(
            &ryeos_runtime::grant_check::CallerGrant::at_gate(grant, capabilities),
            &ryeos_runtime::authorizer::AuthorizationPolicy::require(required),
            target,
        )
        .map(|_| ())
        .map_err(|_| {
            anyhow::anyhow!("live project {access:?} access requires explicit {required} authority")
        })
}

/// Build a structurally valid live authority for unit tests whose filesystem
/// path is intentionally synthetic. Production code must always use
/// `resolve_live_project_authority`, which canonicalizes and proves the root.
#[cfg(test)]
pub(crate) fn synthetic_test_live_project_authority(
    project_path: &std::path::Path,
) -> ryeos_state::objects::ExecutionProjectAuthority {
    use ryeos_state::objects::{
        ChildProjectAuthorityPolicy, EnvironmentAuthority, EnvironmentNameAuthority,
        ExecutionProjectAuthority, LiveAccessAuthority, LiveFilesystemConfinement,
        LiveProjectAccess, LiveProjectIntent,
    };

    let authored_project_identity = format!("test:{}", project_path.display());
    let authority_id = lillux::sha256_hex(
        format!(
            "live-project\0{}\0{}",
            authored_project_identity,
            project_path.display()
        )
        .as_bytes(),
    );
    let authority = ExecutionProjectAuthority::LiveProject {
        authority_id: authority_id.clone(),
        authored_project_identity,
        canonical_root: project_path.to_path_buf(),
        live_access: LiveAccessAuthority {
            access: LiveProjectAccess::ReadWrite,
            intent: LiveProjectIntent::Default,
            authorized_write_namespaces: vec!["project".to_string()],
            confinement: LiveFilesystemConfinement::standard_fixed_parents(),
        },
        environment: EnvironmentAuthority::ProjectOverlay {
            project_authority_id: authority_id,
            source_identity: format!("dotenv:{}", project_path.join(".env").display()),
            include_operator_vault: true,
            recipient_principal: "fp:test".to_string(),
            recipient_scopes: Vec::new(),
            name_authority: EnvironmentNameAuthority::DeclaredRequired,
        },
        capability_ceiling: Vec::new(),
        child_policy: ChildProjectAuthorityPolicy::Inherit,
        signer_project: ryeos_state::project_identity::LogicalProject::Absent(
            ryeos_state::project_identity::LogicalProjectAbsence::NotRegistered,
        ),
    };
    authority
        .validate()
        .expect("synthetic test live authority must be valid");
    authority
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[cfg(unix)]
    fn enforced_runtime_fixture(
        app_root: &std::path::Path,
    ) -> ryeos_engine::isolation::IsolationRuntime {
        use ryeos_isolation_protocol::{
            InspectedArtifact, IsolationArtifactRole, IsolationBackendDeclaration,
            IsolationBackendSelection, IsolationCapability,
        };
        use std::{
            collections::{BTreeMap, BTreeSet},
            sync::Arc,
        };

        let selection = IsolationBackendSelection {
            bundle: "live-project-test-backend".to_owned(),
            implementation: "fixture".to_owned(),
        };
        let launcher = lillux::sealed_memfd(c"live-project-test-launcher", b"").unwrap();
        let backend = ryeos_engine::isolation::ResolvedIsolationBackend {
            inspection: ryeos_engine::isolation::BackendInspection::Inspected,
            selection: selection.clone(),
            declaration: IsolationBackendDeclaration {
                id: "fixture".to_owned(),
                protocol: ryeos_isolation_protocol::IsolationAdapterProtocolVersion::Current,
                targets: vec![
                    ryeos_isolation_protocol::IsolationTargetTriple::X86_64UnknownLinuxGnu,
                ],
                adapter: "adapter".to_owned(),
                artifacts: BTreeMap::from([(
                    IsolationArtifactRole::Launcher,
                    "launcher".to_owned(),
                )]),
                capabilities: BTreeSet::from([IsolationCapability::FilesystemPrivateRoot]),
            },
            bundle_manifest_digest: "a".repeat(64),
            signer_fingerprint: "b".repeat(64),
            adapter_digest: "c".repeat(64),
            adapter_handle: lillux::sealed_memfd(c"live-project-test-adapter", b"").unwrap(),
            artifact_handles: BTreeMap::from([(IsolationArtifactRole::Launcher, launcher)]),
            adapter_build: "test".to_owned(),
            effective_capabilities: BTreeSet::from([IsolationCapability::FilesystemPrivateRoot]),
            inspected_artifacts: BTreeMap::from([(
                IsolationArtifactRole::Launcher,
                InspectedArtifact {
                    version: "fixture".to_owned(),
                    digest: "d".repeat(64),
                },
            )]),
        };
        let mut policy = ryeos_engine::isolation::IsolationPolicy::disabled_for_authoring();
        policy.mode = ryeos_engine::isolation::IsolationMode::Enforce;
        policy.backend = Some(selection);
        ryeos_engine::isolation::IsolationRuntime::resolve_compiled_policy_for_definition_validation(
            app_root,
            policy,
            app_root.join("signed-isolation-policy.yaml"),
            format!("sha256:{}", "e".repeat(64)),
            Some(Arc::new(backend)),
        )
        .unwrap()
    }

    fn live_policy(access: LiveAccess) -> ExecutionPolicy {
        ExecutionPolicy {
            schema_version: EXECUTION_POLICY_SCHEMA_VERSION,
            ownership: ExecutionOwnership::RequestScoped,
            recovery: ExecutionRecovery::None,
            response: ExecutionResponse::Wait,
            target: ExecutionTarget::Here,
            environment: ExecutionEnvironmentPolicy::None,
            project: ProjectExecutionPolicy::LiveDirect {
                access,
                child_policy: ChildProjectPolicy::Inherit,
                intent: LiveIntent::Default,
            },
        }
    }

    #[test]
    fn live_async_is_daemon_owned_and_restart_recoverable() {
        let policy = ExecutionPolicy::local_live(ExecutionResponse::Accepted);
        policy.validate().unwrap();
        assert_eq!(policy.ownership, ExecutionOwnership::DaemonOwned);
        assert_eq!(policy.recovery, ExecutionRecovery::RestartRecoverable);
        assert_eq!(policy.response, ExecutionResponse::Accepted);
    }

    #[test]
    fn live_wait_is_daemon_owned_and_restart_recoverable() {
        let policy = ExecutionPolicy::local_live(ExecutionResponse::Wait);
        policy.validate().unwrap();
        assert_eq!(policy.ownership, ExecutionOwnership::DaemonOwned);
        assert_eq!(policy.recovery, ExecutionRecovery::RestartRecoverable);
        assert_eq!(policy.response, ExecutionResponse::Wait);
    }

    #[test]
    fn local_pinned_capture_is_daemon_owned_cow_with_retained_result() {
        let policy = ExecutionPolicy::local_pinned_capture(ExecutionResponse::Wait);
        policy.validate().unwrap();
        assert_eq!(policy.ownership, ExecutionOwnership::DaemonOwned);
        assert_eq!(policy.recovery, ExecutionRecovery::RestartRecoverable);
        assert!(matches!(
            policy.project,
            ProjectExecutionPolicy::Pinned {
                source: PinnedSource::CaptureLive {
                    scope: ProjectCaptureScope::FullProject,
                },
                realization: PinnedRealization::Cow {
                    terminal_publication: TerminalPublication::RetainResult,
                },
                child_policy: ChildProjectPolicy::Inherit,
            }
        ));
    }

    #[test]
    fn local_pinned_current_head_is_daemon_owned_cow_with_retained_current_head() {
        let policy = ExecutionPolicy::local_pinned_current_head(
            ExecutionResponse::Accepted,
            ryeos_state::project_identity::PushedProject::test_named("demo"),
        );
        assert_eq!(policy.response, ExecutionResponse::Accepted);
        assert_eq!(policy.ownership, ExecutionOwnership::DaemonOwned);
        assert_eq!(policy.recovery, ExecutionRecovery::RestartRecoverable);
        assert!(matches!(
            policy.project,
            ProjectExecutionPolicy::Pinned {
                source: PinnedSource::CurrentHead { .. },
                realization: PinnedRealization::Cow {
                    terminal_publication: TerminalPublication::RetainCurrentHead,
                },
                child_policy: ChildProjectPolicy::Inherit,
            }
        ));
        policy.validate().unwrap();
    }

    #[test]
    fn projectless_execution_can_be_restart_recoverable() {
        let policy = ExecutionPolicy::projectless(ExecutionResponse::Accepted);
        policy.validate().unwrap();
        assert_eq!(policy.recovery, ExecutionRecovery::RestartRecoverable);
    }

    #[test]
    fn live_access_capabilities_are_canonical_and_distinct() {
        let read = LiveAccess::ReadOnly.required_capability();
        let write = LiveAccess::ReadWrite.required_capability();
        assert_ne!(read, write);
        assert!(ryeos_runtime::authorizer::Capability::parse(read).is_ok());
        assert!(ryeos_runtime::authorizer::Capability::parse(write).is_ok());
    }

    #[test]
    fn live_access_authorization_is_exact_and_wildcard_aware() {
        let authorizer = ryeos_runtime::authorizer::Authorizer::new();
        let undeclared = ryeos_runtime::grant_check::Target::undeclared();
        for (access, capability) in [
            (LiveAccess::ReadOnly, LIVE_PROJECT_READ_CAPABILITY),
            (LiveAccess::ReadWrite, LIVE_PROJECT_WRITE_CAPABILITY),
        ] {
            authorize_live_project_access(
                &authorizer,
                None,
                &[capability.to_string()],
                access,
                &undeclared,
            )
            .unwrap();
            authorize_live_project_access(
                &authorizer,
                None,
                &["*".to_string()],
                access,
                &undeclared,
            )
            .unwrap();
        }

        assert!(
            authorize_live_project_access(
                &authorizer,
                None,
                &[LIVE_PROJECT_READ_CAPABILITY.to_string()],
                LiveAccess::ReadWrite,
                &undeclared,
            )
            .is_err()
        );
        assert!(
            authorize_live_project_access(
                &authorizer,
                None,
                &[LIVE_PROJECT_WRITE_CAPABILITY.to_string()],
                LiveAccess::ReadOnly,
                &undeclared,
            )
            .is_err()
        );
        assert!(
            authorize_live_project_access(
                &authorizer,
                None,
                &["project.write".to_string()],
                LiveAccess::ReadWrite,
                &undeclared,
            )
            .is_err()
        );
    }

    #[test]
    fn live_access_is_judged_at_the_project_owner_for_every_grant_shape() {
        use ryeos_runtime::grant_check::{
            CallerGrant, EntrySource, GrantEntry, Judged, Owner, Scope, Target,
        };
        let pid = |digit: char| -> ryeos_state::principal_id::PrincipalId {
            format!("pid:v1:{}", digit.to_string().repeat(64))
                .parse()
                .unwrap()
        };
        let (mine, theirs) = (pid('a'), pid('b'));
        let at = |owner: &ryeos_state::principal_id::PrincipalId| Target {
            owner: Owner::Known(owner.clone()),
            resource: None,
        };
        let authorizer = ryeos_runtime::authorizer::Authorizer::new();
        let own = CallerGrant {
            identity: Some(mine.clone()),
            entries: vec![GrantEntry {
                capability: LIVE_PROJECT_WRITE_CAPABILITY.to_owned(),
                scope: Scope::Own,
                resources: None,
                conditions: Judged::Met,
                source: EntrySource::Direct,
            }],
        };
        let check = |grant: Option<&CallerGrant>, scopes: &[String], target: &Target| {
            authorize_live_project_access(&authorizer, grant, scopes, LiveAccess::ReadWrite, target)
        };
        // Scope own: a project its identity owns, not another's, not an
        // unregistered path.
        assert!(check(Some(&own), &[], &at(&mine)).is_ok());
        assert!(check(Some(&own), &[], &at(&theirs)).is_err());
        assert!(check(Some(&own), &[], &Target::undeclared()).is_err());
        // Scope any: every project and an unregistered path.
        let any = [LIVE_PROJECT_WRITE_CAPABILITY.to_owned()];
        assert!(check(Some(&own), &any, &at(&mine)).is_ok());
        assert!(check(Some(&own), &any, &at(&theirs)).is_ok());
        assert!(check(Some(&own), &any, &Target::undeclared()).is_ok());
        // No capability: none.
        assert!(check(None, &[], &at(&mine)).is_err());
    }

    #[test]
    fn operator_vault_exposure_requires_the_fixed_capability() {
        let authorizer = ryeos_runtime::authorizer::Authorizer::new();
        let overlay = ExecutionPolicy::local_live(ExecutionResponse::Wait).environment;
        let operator_namespace = ExecutionEnvironmentPolicy::Vault {
            namespace: OPERATOR_VAULT_NAMESPACE.to_owned(),
            name_policy: ExecutionEnvironmentNamePolicy::DeclaredRequired,
        };
        for environment in [&overlay, &operator_namespace] {
            for granted in [
                vec![OPERATOR_VAULT_CAPABILITY.to_string()],
                vec!["*".to_string()],
            ] {
                authorize_operator_vault_exposure(&authorizer, &granted, environment).unwrap();
            }
            for insufficient in [
                Vec::new(),
                vec![LIVE_PROJECT_WRITE_CAPABILITY.to_string()],
                vec!["ryeos.execute.*".to_string()],
                vec!["ryeos.get.vault.*".to_string()],
            ] {
                let error =
                    authorize_operator_vault_exposure(&authorizer, &insufficient, environment)
                        .unwrap_err();
                assert_eq!(error.required_capability(), OPERATOR_VAULT_CAPABILITY);
                assert!(error.to_string().contains(OPERATOR_VAULT_CAPABILITY));
            }
        }
        for environment in [
            ExecutionEnvironmentPolicy::None,
            ExecutionPolicy::local_live(ExecutionResponse::Wait)
                .exclude_operator_vault()
                .environment,
        ] {
            authorize_operator_vault_exposure(&authorizer, &[], &environment).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn live_project_access_is_truthful_under_disabled_and_real_enforced_profiles() {
        let project = tempfile::tempdir().unwrap();
        let app_root = tempfile::tempdir().unwrap();
        let disabled = ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring();
        let enforced = enforced_runtime_fixture(app_root.path());
        assert!(enforced.is_enforced());

        let disabled_read_only = live_policy(LiveAccess::ReadOnly)
            .resolve_live_project_authority(
                project.path(),
                live_filesystem_confinement_for_isolation(disabled.inspection()),
                vec![LIVE_PROJECT_READ_CAPABILITY.to_owned()],
                None,
            )
            .unwrap_err();
        assert!(
            disabled_read_only
                .to_string()
                .contains("cannot truthfully enforce read-only")
        );

        for (runtime, accesses, expected_confinement) in [
            (
                &disabled,
                vec![(
                    LiveAccess::ReadWrite,
                    ryeos_state::objects::LiveProjectAccess::ReadWrite,
                    LIVE_PROJECT_WRITE_CAPABILITY,
                )],
                ryeos_state::objects::LiveFilesystemConfinement::UnconfinedHost,
            ),
            (
                &enforced,
                vec![
                    (
                        LiveAccess::ReadOnly,
                        ryeos_state::objects::LiveProjectAccess::ReadOnly,
                        LIVE_PROJECT_READ_CAPABILITY,
                    ),
                    (
                        LiveAccess::ReadWrite,
                        ryeos_state::objects::LiveProjectAccess::ReadWrite,
                        LIVE_PROJECT_WRITE_CAPABILITY,
                    ),
                ],
                ryeos_state::objects::LiveFilesystemConfinement::standard_fixed_parents(),
            ),
        ] {
            for (access, expected_access, capability) in accesses {
                let authority = live_policy(access)
                    .resolve_live_project_authority(
                        project.path(),
                        live_filesystem_confinement_for_isolation(runtime.inspection()),
                        vec![capability.to_owned()],
                        None,
                    )
                    .unwrap();
                assert!(matches!(
                    authority,
                    ryeos_state::objects::ExecutionProjectAuthority::LiveProject {
                        live_access: ryeos_state::objects::LiveAccessAuthority {
                            access,
                            confinement,
                            ..
                        },
                        environment: ryeos_state::objects::EnvironmentAuthority::None,
                        ..
                    } if access == expected_access && confinement == expected_confinement
                ));
            }
        }
    }

    #[test]
    fn standard_live_authority_requires_canonical_project_write_and_resolves_both_halves() {
        let project = tempfile::tempdir().unwrap();
        for insufficient in ["project.write", LIVE_PROJECT_READ_CAPABILITY] {
            let error = resolve_standard_local_live_authority(
                project.path(),
                vec![insufficient.to_string()],
                "fp:test",
                &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            )
            .unwrap_err();
            assert!(error.to_string().contains(LIVE_PROJECT_WRITE_CAPABILITY));
        }

        let error = resolve_standard_local_live_authority(
            project.path(),
            vec![LIVE_PROJECT_WRITE_CAPABILITY.to_string()],
            "fp:test",
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
        )
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<OperatorVaultCapabilityRequired>(),
            Some(&OperatorVaultCapabilityRequired),
            "the standard profile exposes the operator vault: {error:#}"
        );

        let without_vault = resolve_local_live_authority(
            project.path(),
            vec![LIVE_PROJECT_WRITE_CAPABILITY.to_string()],
            "fp:test",
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            LocalLiveEnvironment::OverlayWithoutOperatorVault,
        )
        .expect("the overlay without the operator vault needs no operator-vault capability");
        assert!(!without_vault.project.environment().exposes_operator_vault());

        let authority = resolve_standard_local_live_authority(
            project.path(),
            vec![
                LIVE_PROJECT_WRITE_CAPABILITY.to_string(),
                OPERATOR_VAULT_CAPABILITY.to_string(),
            ],
            "fp:test",
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
        )
        .unwrap();
        assert!(matches!(
            authority.project,
            ryeos_state::objects::ExecutionProjectAuthority::LiveProject {
                live_access: ryeos_state::objects::LiveAccessAuthority {
                    confinement: ryeos_state::objects::LiveFilesystemConfinement::UnconfinedHost,
                    ..
                },
                ..
            }
        ));
        assert!(authority.project.environment().exposes_operator_vault());

        resolve_standard_local_live_authority(
            project.path(),
            vec!["*".to_string()],
            "fp:test",
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
        )
        .expect("node-local wildcard authority remains valid");
        assert_eq!(
            authority.lifecycle,
            ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE
        );

        let mut inspection = ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()
            .inspection()
            .clone();
        inspection.mode = ryeos_engine::isolation::IsolationMode::Enforce;
        assert!(matches!(
            live_filesystem_confinement_for_isolation(&inspection),
            ryeos_state::objects::LiveFilesystemConfinement::DescriptorRootedFixedParents { .. }
        ));
    }

    #[test]
    fn offline_live_authority_is_explicitly_request_scoped_canonical_project_write() {
        let project = tempfile::tempdir().unwrap();
        let authority = resolve_offline_local_live_project_authority(
            project.path(),
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            LiveIntent::Default,
        )
        .unwrap();
        assert!(!authority.demands_live_project());
        let demanded = resolve_offline_local_live_project_authority(
            project.path(),
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            LiveIntent::Live,
        )
        .unwrap();
        assert!(demanded.demands_live_project());

        assert!(matches!(
            authority,
            ryeos_state::objects::ExecutionProjectAuthority::LiveProject {
                live_access: ryeos_state::objects::LiveAccessAuthority {
                    access: ryeos_state::objects::LiveProjectAccess::ReadWrite,
                    authorized_write_namespaces,
                    confinement: ryeos_state::objects::LiveFilesystemConfinement::UnconfinedHost,
                    ..
                },
                environment: ryeos_state::objects::EnvironmentAuthority::None,
                capability_ceiling,
                ..
            } if authorized_write_namespaces == vec!["project".to_string()]
                && capability_ceiling == vec![LIVE_PROJECT_WRITE_CAPABILITY.to_string()]
        ));
    }
}
