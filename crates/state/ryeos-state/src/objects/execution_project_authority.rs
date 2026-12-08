use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::validate_trimmed_control_free;

/// Persisted executor boundary used to launch and recover an admitted program.
/// This is deliberately independent of item kind and canonical-ref spelling:
/// recovery dispatches from the authority that crossed admission, not from a
/// later registry lookup or string convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionLaunchDriver {
    /// The verified runtime registry selected and prepared a managed envelope.
    ManagedRuntime,
    /// The item's verified executor is launched directly by the generic runner.
    DirectItemExecutor,
    /// A verified daemon service handler runs inside the owning daemon process.
    /// This driver records recovery identity only: it is never replayed after
    /// ownership is lost.
    InProcessHandler,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOwnershipAuthority {
    RequestScoped,
    DaemonOwned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionRecoveryAuthority {
    None,
    RestartRecoverable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionLifecycleAuthority {
    pub ownership: ExecutionOwnershipAuthority,
    pub recovery: ExecutionRecoveryAuthority,
}

impl ExecutionLifecycleAuthority {
    pub const DAEMON_RESTARTABLE: Self = Self {
        ownership: ExecutionOwnershipAuthority::DaemonOwned,
        recovery: ExecutionRecoveryAuthority::RestartRecoverable,
    };

    pub const DAEMON_NON_RECOVERABLE: Self = Self {
        ownership: ExecutionOwnershipAuthority::DaemonOwned,
        recovery: ExecutionRecoveryAuthority::None,
    };

    pub const REQUEST_SCOPED: Self = Self {
        ownership: ExecutionOwnershipAuthority::RequestScoped,
        recovery: ExecutionRecoveryAuthority::None,
    };

    pub fn validate(self) -> anyhow::Result<()> {
        if self.ownership == ExecutionOwnershipAuthority::RequestScoped
            && self.recovery == ExecutionRecoveryAuthority::RestartRecoverable
        {
            anyhow::bail!("request-scoped execution cannot be restart-recoverable");
        }
        Ok(())
    }

    pub fn permits_durable_handoff(self) -> bool {
        self.ownership == ExecutionOwnershipAuthority::DaemonOwned
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveProjectAccess {
    ReadOnly,
    ReadWrite,
}

/// What the request asked of the live project. `Default` accepts whatever
/// root the daemon selects for the tool shape; `Live` demands the live project
/// and is refused (`live_project_unavailable_to_sourced_runtime`) wherever the
/// resolved root is not live. Children inherit the parent's intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveProjectIntent {
    Default,
    Live,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveSymlinkPolicy {
    /// Symlinks resolve within the complete admitted execution namespace,
    /// including separately admitted mounts, not only within the project.
    AdmittedExecutionNamespace,
}

/// The actual filesystem confinement carried by a live-project authority.
///
/// This is persisted with the admitted execution. A descriptor-rooted
/// authority cannot later be reinterpreted as host access merely because the
/// recovering node has isolation disabled, and an explicit host-access grant
/// cannot be reported as though path masks were enforced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LiveFilesystemConfinement {
    /// Source-backed live access, with immutable immediate membership in
    /// connector directories leading to denied leaves. Permitted child mounts
    /// retain live writes; connector mutations refuse instead of being lost.
    /// This masks paths, not pre-existing hardlink/inode aliases, and does not
    /// fence host-side writers outside the execution namespace.
    DescriptorRootedFixedParents {
        denied_control_paths: Vec<String>,
        symlink_policy: LiveSymlinkPolicy,
    },
    UnconfinedHost,
}

impl LiveFilesystemConfinement {
    pub fn standard_fixed_parents() -> Self {
        Self::DescriptorRootedFixedParents {
            denied_control_paths: crate::project_sync::live_execution_denied_control_paths(),
            symlink_policy: LiveSymlinkPolicy::AdmittedExecutionNamespace,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveAccessAuthority {
    pub access: LiveProjectAccess,
    pub intent: LiveProjectIntent,
    pub authorized_write_namespaces: Vec<String>,
    pub confinement: LiveFilesystemConfinement,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PinnedProjectRealization {
    ReadOnly,
    Cow {
        terminal_publication: PinnedTerminalPublication,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PinnedTerminalPublication {
    Discard,
    RetainResult,
    RetainCurrentHead {
        owner_component: String,
        project_hash: String,
        expected_hash: String,
    },
    AdvanceHead {
        head_ref: String,
        expected_hash: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChildProjectAuthorityPolicy {
    Inherit,
    PinAtSpawn {
        realization: PinnedChildProjectRealization,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinnedChildProjectRealization {
    ReadOnly,
    CowDiscard,
    /// Give the child root an independent private COW generation whose
    /// terminal result remains retained for explicit owner disposition. This
    /// never inherits or manufactures a project-HEAD publication grant.
    CowRetainResult,
}

/// Explicit project-authority transitions over one chain's private operational
/// generation. Each segment's admitted launch capsule remains immutable; a
/// continuation receives a new segment capsule at the transitioned authority
/// while retaining the same base lineage and immutable program admission.
/// Selecting a child's sealed pinned generation is distinct from advancing a
/// running COW workspace, and checkpoint/continuation advances are restricted
/// to COW.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationalProjectAuthorityTransition<'a> {
    InheritContinuation,
    SelectPinnedChildGeneration { snapshot_hash: &'a str },
    SealPinnedCowCheckpoint { snapshot_hash: &'a str },
    AdvancePinnedCowContinuation { result_snapshot_hash: &'a str },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EnvironmentNameAuthority {
    /// Permit exactly the names declared as required by the admitted launch
    /// contract. This is an explicit selector, not an empty-list wildcard.
    DeclaredRequired,
    /// Permit only this canonical, sorted set of environment names.
    Exact { names: Vec<String> },
}

impl EnvironmentNameAuthority {
    pub fn validate(&self) -> anyhow::Result<()> {
        match self {
            Self::DeclaredRequired => Ok(()),
            Self::Exact { names } => validate_allowed_names(names),
        }
    }

    pub fn permits_declared(&self, name: &str) -> bool {
        match self {
            Self::DeclaredRequired => true,
            Self::Exact { names } => names
                .binary_search_by(|candidate| candidate.as_str().cmp(name))
                .is_ok(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EnvironmentAuthority {
    None,
    /// A project's `.env` overlay, optionally joined with the operator vault.
    /// `recipient_principal` and `recipient_scopes` are the admitted
    /// caller and its own canonical (sorted, unique) capability scopes at
    /// admission, sealed whether or not the operator vault is included.
    /// When `include_operator_vault` is set, every operator-vault name
    /// delivered under this authority, to the admitted launch or to a child
    /// or continuation that inherits it, is judged against exactly this
    /// principal and scope set, and any other principal receives none.
    ProjectOverlay {
        project_authority_id: String,
        source_identity: String,
        include_operator_vault: bool,
        recipient_principal: String,
        recipient_scopes: Vec<String>,
        name_authority: EnvironmentNameAuthority,
    },
    /// A vault namespace. `recipient_principal` and `recipient_scopes` are
    /// the admitted caller and its own canonical (sorted, unique) capability
    /// scopes at admission; every delivery under this authority judges the
    /// node's name ceilings against exactly this set, and refuses any other
    /// principal, including a child acting for someone else.
    Vault {
        namespace: String,
        recipient_principal: String,
        recipient_scopes: Vec<String>,
        name_authority: EnvironmentNameAuthority,
    },
    Delegated {
        provider: String,
        grant_id: String,
        name_authority: EnvironmentNameAuthority,
    },
    /// Values the executing node took from its own environment at startup.
    /// `declared_names` are the names of the node's signed declaration that
    /// admission found `recipient_principal` allowed to receive.
    /// `recipient_scopes` are that principal's own capability scopes at
    /// admission, canonical (sorted, unique); every delivery under this
    /// authority, whether to the admitted launch, a child that inherits it,
    /// or a provider-attempt callback, judges the node's current recipient
    /// rules against exactly this set and never against a launch's narrowed
    /// or item-declared capabilities. Delivery also requires the name in the
    /// node's live startup declaration and refuses any other principal.
    ProviderEnvironment {
        declared_names: Vec<String>,
        recipient_principal: String,
        recipient_scopes: Vec<String>,
        name_authority: EnvironmentNameAuthority,
    },
    /// One delegable credential profile the executing node holds, sealed to
    /// the principal it was admitted for. `profile_id` is the slot the launch
    /// named. `recipient_principal` and `recipient_scopes` are the admitted
    /// caller and its own canonical (sorted, unique) capability scopes at
    /// admission; the scopes must hold the exact
    /// `ryeos.use.credential_profile.<profile_id>` capability. Delivery under
    /// this authority reads only the profile's own stored values and refuses
    /// any other principal or profile.
    CredentialProfile {
        profile_id: String,
        recipient_principal: String,
        recipient_scopes: Vec<String>,
        name_authority: EnvironmentNameAuthority,
    },
}

impl EnvironmentAuthority {
    /// Whether delivery under this admitted authority reads the node
    /// operator's vault: a project overlay that includes it, or the
    /// `operator` vault namespace.
    pub fn exposes_operator_vault(&self) -> bool {
        match self {
            Self::ProjectOverlay {
                include_operator_vault,
                ..
            } => *include_operator_vault,
            Self::Vault { namespace, .. } => namespace == "operator",
            Self::None
            | Self::Delegated { .. }
            | Self::ProviderEnvironment { .. }
            | Self::CredentialProfile { .. } => false,
        }
    }

    pub fn validate(&self, project_backed: bool) -> anyhow::Result<()> {
        match self {
            Self::None => Ok(()),
            Self::ProjectOverlay {
                project_authority_id,
                source_identity,
                include_operator_vault: _,
                recipient_principal,
                recipient_scopes,
                name_authority,
            } => {
                if !project_backed {
                    anyhow::bail!("project environment overlay requires project authority");
                }
                validate_trimmed_control_free(
                    "environment project authority id",
                    project_authority_id,
                    false,
                )?;
                validate_trimmed_control_free(
                    "environment source identity",
                    source_identity,
                    false,
                )?;
                validate_trimmed_control_free(
                    "project environment recipient principal",
                    recipient_principal,
                    false,
                )?;
                validate_sorted_capabilities(
                    "project environment recipient scope",
                    recipient_scopes,
                )?;
                name_authority.validate()
            }
            Self::Vault {
                namespace,
                recipient_principal,
                recipient_scopes,
                name_authority,
            } => {
                validate_trimmed_control_free("vault namespace", namespace, false)?;
                validate_trimmed_control_free(
                    "vault environment recipient principal",
                    recipient_principal,
                    false,
                )?;
                validate_sorted_capabilities(
                    "vault environment recipient scope",
                    recipient_scopes,
                )?;
                name_authority.validate()
            }
            Self::Delegated {
                provider,
                grant_id,
                name_authority,
            } => {
                validate_trimmed_control_free("delegated environment provider", provider, false)?;
                validate_trimmed_control_free("delegated environment grant", grant_id, false)?;
                name_authority.validate()
            }
            Self::ProviderEnvironment {
                declared_names,
                recipient_principal,
                recipient_scopes,
                name_authority,
            } => {
                validate_allowed_names(declared_names)?;
                validate_trimmed_control_free(
                    "provider environment recipient principal",
                    recipient_principal,
                    false,
                )?;
                validate_sorted_capabilities(
                    "provider environment recipient scope",
                    recipient_scopes,
                )?;
                name_authority.validate()
            }
            Self::CredentialProfile {
                profile_id,
                recipient_principal,
                recipient_scopes,
                name_authority,
            } => {
                crate::credential_profile_slot::validate_delegable_profile_id(profile_id)?;
                validate_trimmed_control_free(
                    "credential profile recipient principal",
                    recipient_principal,
                    false,
                )?;
                validate_sorted_capabilities(
                    "credential profile recipient scope",
                    recipient_scopes,
                )?;
                if !crate::credential_profile_slot::scopes_grant_credential_profile(
                    recipient_scopes,
                    profile_id,
                )? {
                    anyhow::bail!(
                        "credential profile authority {profile_id:?} is sealed without its exact capability"
                    );
                }
                match name_authority {
                    EnvironmentNameAuthority::Exact { .. } => name_authority.validate(),
                    EnvironmentNameAuthority::DeclaredRequired => anyhow::bail!(
                        "credential profile authority seals the profile's exact names"
                    ),
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecutionProjectAuthority {
    Projectless {
        environment: EnvironmentAuthority,
    },
    LiveProject {
        authority_id: String,
        authored_project_identity: String,
        canonical_root: PathBuf,
        live_access: LiveAccessAuthority,
        environment: EnvironmentAuthority,
        capability_ceiling: Vec<String>,
        child_policy: ChildProjectAuthorityPolicy,
        /// The owner+name identity sealed at admission: `Stated` only when
        /// the launcher registered this checkout under its own owner and the
        /// tree declares that name. Never re-derived on resume.
        signer_project: crate::project_identity::LogicalProject,
    },
    PinnedGeneration {
        stable_project_identity: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        display_path: Option<PathBuf>,
        /// Immutable generation from which this pinned execution lineage
        /// originated. COW continuation advances `snapshot_hash` while this
        /// base remains stable.
        base_snapshot_hash: String,
        /// Current operational generation materialized for this transition.
        snapshot_hash: String,
        realization: PinnedProjectRealization,
        /// Exact output partition admitted before this generation's first
        /// capsule and workspace birth. Required-nullable distinguishes an
        /// ordinary pinned execution from an output-bearing one without a
        /// compatibility default.
        #[serde(deserialize_with = "super::deserialize_required_nullable")]
        workspace_outputs: Option<super::WorkspaceOutputAuthority>,
        environment: EnvironmentAuthority,
        capability_ceiling: Vec<String>,
        child_policy: ChildProjectAuthorityPolicy,
        /// The owner+name identity sealed at admission: `Stated` only when
        /// this node held the owner's head for that name at exactly this
        /// generation's base. Never re-derived from a head on resume, and
        /// never adopted from another node.
        signer_project: crate::project_identity::LogicalProject,
    },
}

impl ExecutionProjectAuthority {
    /// The project signer scopes judge this execution's items against: the
    /// identity sealed at admission. A projectless execution has none.
    pub fn signer_project(&self) -> crate::project_identity::LogicalProject {
        match self {
            Self::Projectless { .. } => crate::project_identity::LogicalProject::Absent(
                crate::project_identity::LogicalProjectAbsence::Projectless,
            ),
            Self::LiveProject { signer_project, .. }
            | Self::PinnedGeneration { signer_project, .. } => signer_project.clone(),
        }
    }

    /// Seal the signer project established at admission. A projectless
    /// authority states none; nothing else may state `Projectless`.
    pub fn with_signer_project(
        mut self,
        project: crate::project_identity::LogicalProject,
    ) -> anyhow::Result<Self> {
        match &mut self {
            Self::Projectless { .. } => {
                if !matches!(
                    project,
                    crate::project_identity::LogicalProject::Absent(
                        crate::project_identity::LogicalProjectAbsence::Projectless
                    )
                ) {
                    anyhow::bail!("a projectless authority cannot state a project identity");
                }
            }
            Self::LiveProject { signer_project, .. }
            | Self::PinnedGeneration { signer_project, .. } => {
                if matches!(
                    project,
                    crate::project_identity::LogicalProject::Absent(
                        crate::project_identity::LogicalProjectAbsence::Projectless
                    )
                ) {
                    anyhow::bail!("a project authority cannot be projectless");
                }
                *signer_project = project;
            }
        }
        Ok(self)
    }

    pub const PROJECTLESS: Self = Self::Projectless {
        environment: EnvironmentAuthority::None,
    };

    pub fn projectless(environment: EnvironmentAuthority) -> anyhow::Result<Self> {
        let authority = Self::Projectless { environment };
        authority.validate()?;
        Ok(authority)
    }

    pub fn with_capability_ceiling(
        mut self,
        mut capability_ceiling: Vec<String>,
    ) -> anyhow::Result<Self> {
        capability_ceiling.sort();
        capability_ceiling.dedup();
        match &mut self {
            Self::Projectless { .. } => {
                if !capability_ceiling.is_empty() {
                    anyhow::bail!(
                        "projectless authority cannot carry a project capability ceiling"
                    );
                }
            }
            Self::LiveProject {
                capability_ceiling: slot,
                ..
            }
            | Self::PinnedGeneration {
                capability_ceiling: slot,
                ..
            } => *slot = capability_ceiling,
        }
        self.validate()?;
        Ok(self)
    }

    pub fn for_child(mut self) -> anyhow::Result<Self> {
        if let Self::PinnedGeneration { realization, .. } = &mut self
            && matches!(realization, PinnedProjectRealization::Cow { .. })
        {
            *realization = PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::Discard,
            };
        }
        self.validate()?;
        Ok(self)
    }

    /// Rebind a pinned authority to a newly sealed operational generation.
    /// Realization, environment, capability ceiling, and child policy remain
    /// unchanged; callers cannot use this to turn live/projectless authority
    /// into pinned authority implicitly.
    fn with_pinned_snapshot_hash(mut self, snapshot_hash: String) -> anyhow::Result<Self> {
        validate_hash("project snapshot hash", &snapshot_hash)?;
        match &mut self {
            Self::PinnedGeneration {
                snapshot_hash: slot,
                ..
            } => *slot = snapshot_hash,
            Self::Projectless { .. } | Self::LiveProject { .. } => {
                anyhow::bail!("only pinned project authority can advance an operational generation")
            }
        }
        self.validate()?;
        Ok(self)
    }

    pub fn transition_operational_generation(
        &self,
        transition: OperationalProjectAuthorityTransition<'_>,
    ) -> anyhow::Result<Self> {
        match transition {
            OperationalProjectAuthorityTransition::InheritContinuation => {
                self.validate()?;
                Ok(self.clone())
            }
            OperationalProjectAuthorityTransition::SelectPinnedChildGeneration {
                snapshot_hash,
            } => {
                if self.workspace_outputs().is_some() {
                    anyhow::bail!(
                        "output-bearing project authority requires an explicit paired snapshot/capture transition"
                    );
                }
                let mut selected = self
                    .clone()
                    .with_pinned_snapshot_hash(snapshot_hash.to_string())?;
                if let Self::PinnedGeneration {
                    base_snapshot_hash, ..
                } = &mut selected
                {
                    *base_snapshot_hash = snapshot_hash.to_string();
                }
                selected.validate()?;
                Ok(selected)
            }
            OperationalProjectAuthorityTransition::SealPinnedCowCheckpoint { snapshot_hash }
            | OperationalProjectAuthorityTransition::AdvancePinnedCowContinuation {
                result_snapshot_hash: snapshot_hash,
            } => {
                validate_hash("operational project snapshot hash", snapshot_hash)?;
                let Self::PinnedGeneration { realization, .. } = self else {
                    anyhow::bail!(
                        "only pinned COW project authority can advance a continuation generation"
                    );
                };
                if !matches!(realization, PinnedProjectRealization::Cow { .. }) {
                    anyhow::bail!(
                        "read-only pinned project authority cannot advance a continuation generation"
                    );
                }
                if self.workspace_outputs().is_some() {
                    anyhow::bail!(
                        "output-bearing project authority requires an explicit paired snapshot/capture transition"
                    );
                }
                self.clone()
                    .with_pinned_snapshot_hash(snapshot_hash.to_string())
            }
        }
    }

    /// Attach the complete output partition to an initial retained COW
    /// generation without changing any existing project-authority field.
    /// Runtime ownership additionally restricts this operation to a fresh
    /// non-borrowed root provenance.
    pub fn condition_initial_workspace_outputs(
        &self,
        partition: super::WorkspaceOutputPartition,
    ) -> anyhow::Result<Self> {
        self.validate()?;
        partition.validate()?;
        let mut conditioned = self.clone();
        let Self::PinnedGeneration {
            base_snapshot_hash,
            snapshot_hash,
            realization:
                PinnedProjectRealization::Cow {
                    terminal_publication,
                },
            workspace_outputs,
            ..
        } = &mut conditioned
        else {
            anyhow::bail!("workspace outputs require pinned COW project authority");
        };
        if base_snapshot_hash != snapshot_hash {
            anyhow::bail!("workspace outputs must be conditioned on the initial COW generation");
        }
        if matches!(terminal_publication, PinnedTerminalPublication::Discard) {
            anyhow::bail!("workspace outputs require retained COW result authority");
        }
        if workspace_outputs.is_some() {
            anyhow::bail!("workspace output authority is already conditioned");
        }
        *workspace_outputs = Some(super::WorkspaceOutputAuthority::initial(partition)?);
        conditioned.validate()?;
        Ok(conditioned)
    }

    /// Advance an output-bearing COW generation, or select its immutable child
    /// generation, only when the caller supplies the capture object paired
    /// with the new snapshot. The lifecycle owner must verify that object's
    /// source/result/partition contract before invoking this state transition.
    pub fn transition_operational_generation_with_workspace_capture(
        &self,
        transition: OperationalProjectAuthorityTransition<'_>,
        workspace_output_capture_hash: &str,
    ) -> anyhow::Result<Self> {
        self.validate()?;
        validate_hash(
            "workspace output capture hash",
            workspace_output_capture_hash,
        )?;
        let (snapshot_hash, selects_child_generation) = match transition {
            OperationalProjectAuthorityTransition::SealPinnedCowCheckpoint { snapshot_hash } => {
                (snapshot_hash, false)
            }
            OperationalProjectAuthorityTransition::AdvancePinnedCowContinuation {
                result_snapshot_hash,
            } => (result_snapshot_hash, false),
            OperationalProjectAuthorityTransition::SelectPinnedChildGeneration {
                snapshot_hash,
            } => (snapshot_hash, true),
            OperationalProjectAuthorityTransition::InheritContinuation => {
                anyhow::bail!("workspace output capture pairing requires a generation transition")
            }
        };
        validate_hash("operational project snapshot hash", snapshot_hash)?;
        let mut transitioned = self.clone();
        let Self::PinnedGeneration {
            snapshot_hash: snapshot_slot,
            realization,
            workspace_outputs: Some(workspace_outputs),
            ..
        } = &mut transitioned
        else {
            anyhow::bail!("paired workspace capture requires output-bearing pinned authority");
        };
        if !selects_child_generation && !matches!(realization, PinnedProjectRealization::Cow { .. })
        {
            anyhow::bail!("paired workspace capture requires pinned COW authority");
        }
        *snapshot_slot = snapshot_hash.to_owned();
        workspace_outputs.capture_hash = Some(workspace_output_capture_hash.to_owned());
        if selects_child_generation {
            let Self::PinnedGeneration {
                base_snapshot_hash, ..
            } = &mut transitioned
            else {
                unreachable!("paired workspace transition already proved pinned authority")
            };
            *base_snapshot_hash = snapshot_hash.to_owned();
        }
        transitioned.validate()?;
        Ok(transitioned)
    }

    /// Return whether two admitted continuation segments belong to the same
    /// project-authority lineage.
    ///
    /// A pinned COW chain is the only authority whose private operational
    /// generation may advance between segments. Every other authority field is
    /// part of the immutable admission boundary: in particular, a continuation
    /// cannot change its base snapshot, publication fence, environment source,
    /// capability ceiling, or child policy.
    pub fn same_continuation_lineage(&self, other: &Self) -> anyhow::Result<bool> {
        self.validate()?;
        other.validate()?;
        match (self, other) {
            (
                Self::PinnedGeneration {
                    stable_project_identity: left_identity,
                    display_path: left_display_path,
                    base_snapshot_hash: left_base,
                    snapshot_hash: _,
                    realization: left_realization @ PinnedProjectRealization::Cow { .. },
                    workspace_outputs: left_workspace_outputs,
                    environment: left_environment,
                    capability_ceiling: left_capabilities,
                    child_policy: left_child_policy,
                    signer_project: left_signer_project,
                },
                Self::PinnedGeneration {
                    stable_project_identity: right_identity,
                    display_path: right_display_path,
                    base_snapshot_hash: right_base,
                    snapshot_hash: _,
                    realization: right_realization @ PinnedProjectRealization::Cow { .. },
                    workspace_outputs: right_workspace_outputs,
                    environment: right_environment,
                    capability_ceiling: right_capabilities,
                    child_policy: right_child_policy,
                    signer_project: right_signer_project,
                },
            ) => Ok(left_identity == right_identity
                && left_signer_project == right_signer_project
                && left_display_path == right_display_path
                && left_base == right_base
                && left_realization == right_realization
                && left_workspace_outputs
                    .as_ref()
                    .map(|value| &value.partition)
                    == right_workspace_outputs
                        .as_ref()
                        .map(|value| &value.partition)
                && left_environment == right_environment
                && left_capabilities == right_capabilities
                && left_child_policy == right_child_policy),
            _ => Ok(self == other),
        }
    }

    pub fn with_child_policy(
        mut self,
        child_policy: ChildProjectAuthorityPolicy,
    ) -> anyhow::Result<Self> {
        match &mut self {
            Self::Projectless { .. } => {
                if child_policy != ChildProjectAuthorityPolicy::Inherit {
                    anyhow::bail!("projectless execution cannot pin project state at child spawn");
                }
            }
            Self::LiveProject {
                child_policy: slot, ..
            }
            | Self::PinnedGeneration {
                child_policy: slot, ..
            } => *slot = child_policy,
        }
        self.validate()?;
        Ok(self)
    }

    /// Record whether the request demanded the live project. Only a live
    /// authority has an intent to record.
    pub fn with_live_intent(mut self, intent: LiveProjectIntent) -> anyhow::Result<Self> {
        match &mut self {
            Self::LiveProject { live_access, .. } => live_access.intent = intent,
            Self::Projectless { .. } | Self::PinnedGeneration { .. } => {
                anyhow::bail!("only a live project authority carries a live-project intent")
            }
        }
        self.validate()?;
        Ok(self)
    }

    /// True when the request explicitly demanded the live project.
    pub fn demands_live_project(&self) -> bool {
        matches!(
            self,
            Self::LiveProject { live_access, .. }
                if live_access.intent == LiveProjectIntent::Live
        )
    }

    pub fn child_policy(&self) -> ChildProjectAuthorityPolicy {
        match self {
            Self::Projectless { .. } => ChildProjectAuthorityPolicy::Inherit,
            Self::LiveProject { child_policy, .. }
            | Self::PinnedGeneration { child_policy, .. } => child_policy.clone(),
        }
    }

    pub fn terminal_publication(&self) -> Option<&PinnedTerminalPublication> {
        match self {
            Self::PinnedGeneration {
                realization:
                    PinnedProjectRealization::Cow {
                        terminal_publication,
                    },
                ..
            } => Some(terminal_publication),
            Self::Projectless { .. }
            | Self::LiveProject { .. }
            | Self::PinnedGeneration {
                realization: PinnedProjectRealization::ReadOnly,
                ..
            } => None,
        }
    }

    pub fn live(
        canonical_root: PathBuf,
        authored_project_identity: String,
        access: LiveProjectAccess,
        confinement: LiveFilesystemConfinement,
        mut environment: EnvironmentAuthority,
        capability_ceiling: Vec<String>,
    ) -> anyhow::Result<Self> {
        validate_absolute_normal_path("live project root", &canonical_root)?;
        validate_trimmed_control_free(
            "authored project identity",
            &authored_project_identity,
            false,
        )?;
        if !canonical_root.is_dir() {
            anyhow::bail!(
                "live project root is not a directory: {}",
                canonical_root.display()
            );
        }
        let authorized_write_namespaces = match access {
            LiveProjectAccess::ReadOnly => Vec::new(),
            LiveProjectAccess::ReadWrite => vec!["project".to_string()],
        };
        let live_access = LiveAccessAuthority {
            access,
            intent: LiveProjectIntent::Default,
            authorized_write_namespaces,
            confinement,
        };
        let authority_id = lillux::sha256_hex(
            format!(
                "live-project\0{}\0{}",
                authored_project_identity,
                canonical_root.display(),
            )
            .as_bytes(),
        );
        if let EnvironmentAuthority::ProjectOverlay {
            project_authority_id,
            ..
        } = &mut environment
        {
            project_authority_id.clone_from(&authority_id);
        }
        let authority = Self::LiveProject {
            authority_id,
            authored_project_identity,
            canonical_root,
            live_access,
            environment,
            capability_ceiling,
            child_policy: ChildProjectAuthorityPolicy::Inherit,
            // Fails closed until admission seals an established identity.
            signer_project: crate::project_identity::LogicalProject::Absent(
                crate::project_identity::LogicalProjectAbsence::NotStated,
            ),
        };
        authority.validate()?;
        Ok(authority)
    }

    pub fn pinned(
        stable_project_identity: String,
        display_path: Option<PathBuf>,
        snapshot_hash: String,
        realization: PinnedProjectRealization,
        environment: EnvironmentAuthority,
        capability_ceiling: Vec<String>,
    ) -> anyhow::Result<Self> {
        let authority = Self::PinnedGeneration {
            stable_project_identity,
            display_path,
            base_snapshot_hash: snapshot_hash.clone(),
            snapshot_hash,
            realization,
            workspace_outputs: None,
            environment,
            capability_ceiling,
            child_policy: ChildProjectAuthorityPolicy::Inherit,
            // Fails closed until admission seals an established identity.
            signer_project: crate::project_identity::LogicalProject::Absent(
                crate::project_identity::LogicalProjectAbsence::NotStated,
            ),
        };
        authority.validate()?;
        Ok(authority)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        match self {
            Self::Projectless { environment } => environment.validate(false),
            Self::LiveProject {
                authority_id,
                authored_project_identity,
                canonical_root,
                live_access,
                environment,
                capability_ceiling,
                ..
            } => {
                validate_hash("live project authority id", authority_id)?;
                validate_trimmed_control_free(
                    "authored project identity",
                    authored_project_identity,
                    false,
                )?;
                validate_absolute_normal_path("live project root", canonical_root)?;
                live_access.validate()?;
                let expected_authority_id = lillux::sha256_hex(
                    format!(
                        "live-project\0{}\0{}",
                        authored_project_identity,
                        canonical_root.display(),
                    )
                    .as_bytes(),
                );
                if authority_id != &expected_authority_id {
                    anyhow::bail!("live project authority id is not canonical");
                }
                if let EnvironmentAuthority::ProjectOverlay {
                    project_authority_id,
                    ..
                } = environment
                    && project_authority_id != authority_id
                {
                    anyhow::bail!("live project environment authority is bound to another project");
                }
                environment.validate(true)?;
                validate_capability_ceiling(capability_ceiling)
            }
            Self::PinnedGeneration {
                stable_project_identity,
                display_path,
                base_snapshot_hash,
                snapshot_hash,
                environment,
                capability_ceiling,
                realization,
                workspace_outputs,
                ..
            } => {
                validate_trimmed_control_free(
                    "stable project identity",
                    stable_project_identity,
                    false,
                )?;
                validate_hash("project base snapshot hash", base_snapshot_hash)?;
                if let Some(path) = display_path {
                    validate_absolute_normal_path("pinned project display path", path)?;
                }
                validate_hash("project snapshot hash", snapshot_hash)?;
                environment.validate(true)?;
                if let EnvironmentAuthority::ProjectOverlay {
                    project_authority_id,
                    ..
                } = environment
                {
                    let root = display_path.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "pinned project overlay requires its original live project path"
                        )
                    })?;
                    let expected = lillux::sha256_hex(
                        format!(
                            "live-project\0{}\0{}",
                            stable_project_identity,
                            root.display(),
                        )
                        .as_bytes(),
                    );
                    if project_authority_id != &expected {
                        anyhow::bail!(
                            "pinned project environment authority is not bound to its original live project"
                        );
                    }
                }
                if let PinnedProjectRealization::Cow {
                    terminal_publication:
                        PinnedTerminalPublication::AdvanceHead {
                            head_ref,
                            expected_hash,
                        },
                } = realization
                {
                    validate_trimmed_control_free("HEAD ref", head_ref, false)?;
                    validate_hash("HEAD expected hash", expected_hash)?;
                    // `expected_hash` fences the external HEAD observed at
                    // admission. `snapshot_hash` may advance through private
                    // operational generations before terminal publication.
                }
                if let PinnedProjectRealization::Cow {
                    terminal_publication:
                        PinnedTerminalPublication::RetainCurrentHead {
                            owner_component,
                            project_hash,
                            expected_hash,
                        },
                } = realization
                {
                    crate::principal_id::PrincipalId::from_storage_component(owner_component)
                        .map_err(|error| {
                            anyhow::anyhow!("explicit publication owner component: {error:#}")
                        })?;
                    validate_hash("explicit publication project hash", project_hash)?;
                    validate_hash("explicit publication expected hash", expected_hash)?;
                    if expected_hash != base_snapshot_hash {
                        anyhow::bail!(
                            "explicit publication expected hash must equal the admitted base generation"
                        );
                    }
                }
                if matches!(realization, PinnedProjectRealization::ReadOnly)
                    && base_snapshot_hash != snapshot_hash
                {
                    anyhow::bail!(
                        "read-only pinned authority base must equal its operational generation"
                    );
                }
                if let Some(workspace_outputs) = workspace_outputs {
                    workspace_outputs.validate()?;
                    if matches!(realization, PinnedProjectRealization::ReadOnly)
                        && workspace_outputs.capture_hash.is_none()
                    {
                        anyhow::bail!(
                            "read-only workspace output authority requires a paired capture"
                        );
                    }
                }
                validate_capability_ceiling(capability_ceiling)
            }
        }
    }

    pub fn project_root_projection(&self) -> Option<&Path> {
        match self {
            Self::Projectless { .. } => None,
            Self::LiveProject { canonical_root, .. } => Some(canonical_root),
            Self::PinnedGeneration { display_path, .. } => display_path.as_deref(),
        }
    }

    /// Snapshot generation that authorizes this exact execution transition.
    /// For COW lineages this advances while `subject_base_snapshot_hash`
    /// remains fixed.
    pub fn operational_snapshot_projection(&self) -> Option<&str> {
        match self {
            Self::PinnedGeneration { snapshot_hash, .. } => Some(snapshot_hash),
            Self::Projectless { .. } | Self::LiveProject { .. } => None,
        }
    }

    /// Opaque namespace identity for durable state owned by one logical
    /// project.
    ///
    /// This deliberately excludes the execution workspace and the current
    /// operational snapshot. A pinned COW continuation may relocate and
    /// advance its executable generation without becoming a different
    /// project. The value names a namespace only; it grants no authority to
    /// read or mutate state.
    pub fn project_state_scope_id(&self) -> anyhow::Result<Option<String>> {
        self.validate()?;
        let stable_identity = match self {
            Self::Projectless { .. } => return Ok(None),
            Self::LiveProject {
                authored_project_identity,
                ..
            } => authored_project_identity,
            Self::PinnedGeneration {
                stable_project_identity,
                ..
            } => stable_project_identity,
        };
        Ok(Some(lillux::sha256_hex(
            format!("ryeos.project-state-scope\0{stable_identity}").as_bytes(),
        )))
    }

    /// Stable execution-authority identity for content-addressed preparation
    /// caches. Diagnostic realization paths are deliberately excluded from
    /// pinned authority: the same admitted generation has the same preparation
    /// semantics wherever its verified materialization lives.
    ///
    /// Live authority keeps its canonical root because that pathname is the
    /// mutable content authority itself, not a disposable realization.
    pub fn stable_cache_identity(&self) -> anyhow::Result<serde_json::Value> {
        self.validate()?;
        Ok(match self {
            Self::Projectless { environment } => serde_json::json!({
                "schema_version": 1,
                "kind": "projectless",
                "environment": environment,
            }),
            Self::LiveProject {
                authority_id,
                authored_project_identity,
                canonical_root,
                live_access,
                environment,
                capability_ceiling,
                child_policy,
                signer_project,
            } => serde_json::json!({
                "schema_version": 1,
                "kind": "live_project",
                "signer_project": signer_project,
                "authority_id": authority_id,
                "authored_project_identity": authored_project_identity,
                "canonical_root": canonical_root,
                "live_access": live_access,
                "environment": environment,
                "capability_ceiling": capability_ceiling,
                "child_policy": child_policy,
            }),
            Self::PinnedGeneration {
                stable_project_identity,
                display_path: _,
                base_snapshot_hash,
                snapshot_hash,
                realization,
                workspace_outputs,
                environment,
                capability_ceiling,
                child_policy,
                signer_project,
            } => serde_json::json!({
                "schema_version": 1,
                "kind": "pinned_generation",
                "signer_project": signer_project,
                "stable_project_identity": stable_project_identity,
                "base_snapshot_hash": base_snapshot_hash,
                "snapshot_hash": snapshot_hash,
                "realization": realization,
                "workspace_outputs": workspace_outputs,
                "environment": environment,
                "capability_ceiling": capability_ceiling,
                "child_policy": child_policy,
            }),
        })
    }

    pub fn subject_base_snapshot_hash(&self) -> Option<&str> {
        match self {
            Self::PinnedGeneration {
                base_snapshot_hash, ..
            } => Some(base_snapshot_hash),
            Self::Projectless { .. } | Self::LiveProject { .. } => None,
        }
    }

    pub fn workspace_outputs(&self) -> Option<&super::WorkspaceOutputAuthority> {
        match self {
            Self::PinnedGeneration {
                workspace_outputs, ..
            } => workspace_outputs.as_ref(),
            Self::Projectless { .. } | Self::LiveProject { .. } => None,
        }
    }

    pub fn environment(&self) -> &EnvironmentAuthority {
        match self {
            Self::Projectless { environment } => environment,
            Self::LiveProject { environment, .. } | Self::PinnedGeneration { environment, .. } => {
                environment
            }
        }
    }

    /// Capabilities the admitted caller was authorized to exercise against
    /// this project authority.
    ///
    /// This ceiling is sealed with the execution authority and survives
    /// continuation/recovery. Runtime callbacks must use it instead of
    /// transient transport scopes when proving caller-derived project access.
    pub fn capability_ceiling(&self) -> &[String] {
        match self {
            Self::Projectless { .. } => &[],
            Self::LiveProject {
                capability_ceiling, ..
            }
            | Self::PinnedGeneration {
                capability_ceiling, ..
            } => capability_ceiling,
        }
    }

    /// The same authority for a host-direct launch: the process runs on the
    /// host, unconfined, so the live project is recorded as `unconfined_host`
    /// instead of a descriptor-rooted view nobody enforces. Only a read-write
    /// live project or a projectless launch can be true under host access; a
    /// read-only or pinned project cannot be enforced against a host process
    /// and is refused.
    pub fn into_unconfined_host(self) -> anyhow::Result<Self> {
        let authority = match self {
            Self::Projectless { .. } => self,
            Self::LiveProject {
                authority_id,
                authored_project_identity,
                canonical_root,
                live_access,
                environment,
                capability_ceiling,
                child_policy,
                signer_project,
            } => {
                if live_access.access != LiveProjectAccess::ReadWrite {
                    anyhow::bail!(
                        "a host-direct launch runs unconfined on the host and cannot honour a read-only live project; request read-write live project access"
                    );
                }
                Self::LiveProject {
                    authority_id,
                    authored_project_identity,
                    canonical_root,
                    live_access: LiveAccessAuthority {
                        confinement: LiveFilesystemConfinement::UnconfinedHost,
                        ..live_access
                    },
                    environment,
                    capability_ceiling,
                    child_policy,
                    signer_project,
                }
            }
            Self::PinnedGeneration { .. } => anyhow::bail!(
                "a host-direct launch runs unconfined on the host and cannot honour a pinned project generation; use a live read-write or projectless execution policy"
            ),
        };
        authority.validate()?;
        Ok(authority)
    }

    pub fn live_access(&self) -> Option<&LiveAccessAuthority> {
        match self {
            Self::LiveProject { live_access, .. } => Some(live_access),
            Self::Projectless { .. } | Self::PinnedGeneration { .. } => None,
        }
    }

    /// Resolve the canonical root authorized for live-project reads.
    ///
    /// Materialized pinned generations and projectless workspaces are
    /// execution views, not live-project read authority. Both fail closed.
    pub fn authorized_live_read_root(&self) -> anyhow::Result<&Path> {
        let Self::LiveProject { canonical_root, .. } = self else {
            anyhow::bail!("live-project read requires live project authority");
        };
        Ok(canonical_root)
    }

    /// Resolve a durable live-project write namespace to the canonical root
    /// that actually owns it.
    ///
    /// Execution workspaces and materialized snapshot views are deliberately
    /// not accepted here. A caller asking to mutate durable project state must
    /// hold live read-write authority for the named namespace; pinned and
    /// projectless authorities fail closed instead of redirecting the write to
    /// whichever directory happens to be the current execution cwd.
    pub fn authorized_live_write_root(&self, namespace: &str) -> anyhow::Result<&Path> {
        validate_trimmed_control_free("live write namespace", namespace, false)?;
        let Self::LiveProject {
            canonical_root,
            live_access,
            ..
        } = self
        else {
            anyhow::bail!(
                "durable live-project write namespace `{namespace}` requires live project authority"
            );
        };
        if live_access.access != LiveProjectAccess::ReadWrite {
            anyhow::bail!(
                "durable live-project write namespace `{namespace}` requires read-write project authority"
            );
        }
        if live_access
            .authorized_write_namespaces
            .binary_search_by(|candidate| candidate.as_str().cmp(namespace))
            .is_err()
        {
            anyhow::bail!("live project authority does not grant write namespace `{namespace}`");
        }
        Ok(canonical_root)
    }

    /// Open the local root used by an environment overlay through a
    /// descriptor and revalidate the persisted live-root fence against that
    /// same descriptor before any child file is read.
    pub fn open_environment_root(
        &self,
    ) -> anyhow::Result<Option<lillux::secure_fs::PinnedDirectory>> {
        let Some(path) = self.project_root_projection() else {
            return Ok(None);
        };
        let root = lillux::secure_fs::PinnedDirectory::open(path)?.ok_or_else(|| {
            anyhow::anyhow!("authorized project root is unavailable: {}", path.display())
        })?;
        Ok(Some(root))
    }

    pub fn requires_project_foldback(&self) -> bool {
        matches!(
            self,
            Self::PinnedGeneration {
                realization: PinnedProjectRealization::Cow { .. },
                ..
            }
        )
    }

    pub fn records_terminal_project_generation(&self) -> bool {
        matches!(
            self,
            Self::PinnedGeneration {
                realization: PinnedProjectRealization::Cow {
                    terminal_publication: PinnedTerminalPublication::RetainResult
                        | PinnedTerminalPublication::RetainCurrentHead { .. }
                        | PinnedTerminalPublication::AdvanceHead { .. },
                },
                ..
            }
        )
    }
}

impl LiveAccessAuthority {
    pub fn validate(&self) -> anyhow::Result<()> {
        match &self.confinement {
            LiveFilesystemConfinement::DescriptorRootedFixedParents {
                denied_control_paths,
                symlink_policy: LiveSymlinkPolicy::AdmittedExecutionNamespace,
            } => validate_sorted_relative_paths("denied live control path", denied_control_paths)?,
            LiveFilesystemConfinement::UnconfinedHost => {
                if self.access == LiveProjectAccess::ReadOnly {
                    anyhow::bail!(
                        "unconfined host live access cannot truthfully enforce read-only project authority"
                    );
                }
            }
        }
        let mut previous: Option<&str> = None;
        for namespace in &self.authorized_write_namespaces {
            validate_trimmed_control_free("live write namespace", namespace, false)?;
            if previous.is_some_and(|value| value >= namespace.as_str()) {
                anyhow::bail!("live write namespaces must be strictly sorted and unique");
            }
            previous = Some(namespace);
        }
        match self.access {
            LiveProjectAccess::ReadOnly if !self.authorized_write_namespaces.is_empty() => {
                anyhow::bail!("read-only live authority cannot carry write namespaces")
            }
            LiveProjectAccess::ReadWrite if self.authorized_write_namespaces.is_empty() => {
                anyhow::bail!("read-write live authority requires a write namespace")
            }
            _ => Ok(()),
        }
    }
}

fn validate_sorted_relative_paths(label: &str, paths: &[String]) -> anyhow::Result<()> {
    let mut previous: Option<&str> = None;
    for path in paths {
        validate_trimmed_control_free(label, path, false)?;
        let candidate = Path::new(path);
        if candidate.is_absolute()
            || candidate
                .components()
                .any(|component| !matches!(component, Component::Normal(_)))
        {
            anyhow::bail!("{label} must be a normalized relative path: {path}");
        }
        if previous.is_some_and(|value| value >= path.as_str()) {
            anyhow::bail!("{label}s must be strictly sorted and unique");
        }
        previous = Some(path);
    }
    Ok(())
}

fn validate_hash(label: &str, value: &str) -> anyhow::Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        anyhow::bail!("{label} must be a 64-character hexadecimal digest");
    }
    Ok(())
}

fn validate_absolute_normal_path(label: &str, path: &Path) -> anyhow::Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
    {
        anyhow::bail!(
            "{label} must be an absolute normalized path: {}",
            path.display()
        );
    }
    Ok(())
}

fn validate_allowed_names(names: &[String]) -> anyhow::Result<()> {
    let mut previous: Option<&str> = None;
    for name in names {
        validate_trimmed_control_free("environment name", name, false)?;
        if !name.bytes().enumerate().all(|(index, byte)| {
            byte == b'_' || byte.is_ascii_uppercase() || (index > 0 && byte.is_ascii_digit())
        }) {
            anyhow::bail!("invalid canonical environment name: {name}");
        }
        if previous.is_some_and(|value| value >= name.as_str()) {
            anyhow::bail!("environment names must be strictly sorted and unique");
        }
        previous = Some(name);
    }
    Ok(())
}

fn validate_capability_ceiling(capabilities: &[String]) -> anyhow::Result<()> {
    validate_sorted_capabilities("capability ceiling", capabilities)
}

fn validate_sorted_capabilities(label: &str, capabilities: &[String]) -> anyhow::Result<()> {
    let mut previous: Option<&str> = None;
    for capability in capabilities {
        validate_trimmed_control_free(&format!("{label} entry"), capability, false)?;
        if previous.is_some_and(|value| value >= capability.as_str()) {
            anyhow::bail!("{label} must be strictly sorted and unique");
        }
        previous = Some(capability);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn vault_environment_recipient_is_validated_and_canonical() {
        let vault = |principal: &str, scopes: &[&str]| EnvironmentAuthority::Vault {
            namespace: "operator".to_owned(),
            recipient_principal: principal.to_owned(),
            recipient_scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            name_authority: EnvironmentNameAuthority::DeclaredRequired,
        };
        vault("fp:a", &["a", "b"]).validate(false).unwrap();
        assert!(vault("", &[]).validate(false).is_err());
        assert!(vault("fp:a", &["b", "a"]).validate(false).is_err());
        assert!(vault("fp:a", &["a", "a"]).validate(false).is_err());
        let overlay = EnvironmentAuthority::ProjectOverlay {
            project_authority_id: "id".to_owned(),
            source_identity: "dotenv:/p/.env".to_owned(),
            include_operator_vault: true,
            recipient_principal: "fp:a".to_owned(),
            recipient_scopes: vec!["b".to_owned(), "a".to_owned()],
            name_authority: EnvironmentNameAuthority::DeclaredRequired,
        };
        assert!(overlay.validate(true).is_err());
    }

    #[test]
    fn credential_profile_authority_is_sealed_with_its_exact_capability_and_names() {
        let authority = |profile: &str, scopes: &[&str], names: EnvironmentNameAuthority| {
            EnvironmentAuthority::CredentialProfile {
                profile_id: profile.to_owned(),
                recipient_principal: "fp:a".to_owned(),
                recipient_scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                name_authority: names,
            }
        };
        let exact = |names: &[&str]| EnvironmentNameAuthority::Exact {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
        };
        let cap = "ryeos.use.credential_profile.team";
        let sealed = authority("team", &[cap], exact(&["A_KEY"]));
        sealed.validate(false).unwrap();
        sealed.validate(true).unwrap();
        assert!(!sealed.exposes_operator_vault());
        // Planted controls: each refusal is the only thing wrong.
        assert!(
            authority("team", &["*"], exact(&["A_KEY"]))
                .validate(false)
                .is_err()
        );
        assert!(
            authority(
                "team",
                &["ryeos.use.credential_profile.*"],
                exact(&["A_KEY"])
            )
            .validate(false)
            .is_err()
        );
        assert!(
            authority("team", &[cap], EnvironmentNameAuthority::DeclaredRequired)
                .validate(false)
                .is_err()
        );
        assert!(
            authority("Team", &[cap], exact(&["A_KEY"]))
                .validate(false)
                .is_err()
        );
        assert!(
            authority("team", &["z", cap], exact(&["A_KEY"]))
                .validate(false)
                .is_err()
        );
        let value = serde_json::to_value(&sealed).unwrap();
        assert_eq!(value["kind"], "credential_profile");
        assert_eq!(
            serde_json::from_value::<EnvironmentAuthority>(value).unwrap(),
            sealed
        );
    }

    use super::*;

    fn pinned_for(identity: &str, display: Option<&str>) -> ExecutionProjectAuthority {
        ExecutionProjectAuthority::pinned(
            identity.to_owned(),
            display.map(PathBuf::from),
            "a".repeat(64),
            PinnedProjectRealization::ReadOnly,
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap()
    }

    #[test]
    fn the_signer_project_is_sealed_and_never_derived_from_a_path() {
        use crate::project_identity::{LogicalProject, LogicalProjectAbsence};
        // A pinned generation states nothing until admission seals it, however
        // its display path or stable identity reads.
        let pinned = pinned_for("site:here:/srv/projects/alpha", Some("/srv/projects/alpha"));
        assert_eq!(
            pinned.signer_project(),
            LogicalProject::Absent(LogicalProjectAbsence::NotStated)
        );
        let identity: crate::project_identity::ProjectIdentity =
            format!("pid:v1:{}/alpha", "a".repeat(64)).parse().unwrap();
        let sealed = pinned
            .with_signer_project(LogicalProject::Stated(identity.clone()))
            .unwrap();
        assert_eq!(
            sealed.signer_project(),
            LogicalProject::Stated(identity.clone())
        );
        // A projectless authority states none, and nothing else is projectless.
        assert_eq!(
            ExecutionProjectAuthority::PROJECTLESS.signer_project(),
            LogicalProject::Absent(LogicalProjectAbsence::Projectless)
        );
        assert!(
            ExecutionProjectAuthority::PROJECTLESS
                .with_signer_project(LogicalProject::Stated(identity))
                .is_err()
        );
        assert!(
            sealed
                .with_signer_project(LogicalProject::Absent(LogicalProjectAbsence::Projectless))
                .is_err()
        );
    }

    fn output_partition() -> super::super::WorkspaceOutputPartition {
        let bounds = crate::external_content::products::ProductBounds {
            maximum_entries: 8,
            maximum_depth: 4,
            maximum_file_bytes: 1_024,
            maximum_total_bytes: 4_096,
        };
        let mut partition = super::super::WorkspaceOutputPartition {
            schema: super::super::WORKSPACE_OUTPUT_PARTITION_SCHEMA.to_owned(),
            recipe_binding: "product_recipe".to_owned(),
            recipe_ref: "config:test/products".to_owned(),
            recipe_raw_content_digest: "1".repeat(64),
            declarations_hash: "2".repeat(64),
            project_snapshot_policy_hash: "3".repeat(64),
            roots: vec![super::super::WorkspaceOutputRoot {
                name: "runtime".to_owned(),
                path: "products/runtime".to_owned(),
                storage: crate::external_content::products::ProductStorage::LargeContent,
                declared_bounds: bounds.clone(),
                effective_bounds: bounds,
            }],
            products: Vec::new(),
            partition_identity: String::new(),
            capture_policy_digest: "4".repeat(64),
        };
        partition.partition_identity = partition.derived_partition_identity().unwrap();
        partition
    }

    fn live_authority(root: &Path, access: LiveProjectAccess) -> ExecutionProjectAuthority {
        ExecutionProjectAuthority::live(
            root.to_path_buf(),
            "test-project".to_string(),
            access,
            LiveFilesystemConfinement::DescriptorRootedFixedParents {
                denied_control_paths: Vec::new(),
                symlink_policy: LiveSymlinkPolicy::AdmittedExecutionNamespace,
            },
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap()
    }

    #[test]
    fn live_access_schema_requires_explicit_confinement() {
        let missing = serde_json::json!({
            "access": "read_write",
            "intent": "default",
            "authorized_write_namespaces": ["project"]
        });
        let error = serde_json::from_value::<LiveAccessAuthority>(missing).unwrap_err();
        assert!(error.to_string().contains("confinement"));
    }

    #[test]
    fn pinned_authority_requires_explicit_nullable_workspace_outputs() {
        let authority = ExecutionProjectAuthority::pinned(
            "test-project".to_owned(),
            Some(PathBuf::from("/tmp/test-project")),
            "a".repeat(64),
            PinnedProjectRealization::ReadOnly,
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        let mut encoded = serde_json::to_value(authority).unwrap();
        assert!(encoded["workspace_outputs"].is_null());
        encoded.as_object_mut().unwrap().remove("workspace_outputs");
        assert!(serde_json::from_value::<ExecutionProjectAuthority>(encoded).is_err());
    }

    #[test]
    fn output_bearing_generation_advances_only_with_a_new_capture() {
        let base = "a".repeat(64);
        let authority = ExecutionProjectAuthority::pinned(
            "test-project".to_owned(),
            Some(PathBuf::from("/tmp/test-project")),
            base,
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::RetainResult,
            },
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap()
        .condition_initial_workspace_outputs(output_partition())
        .unwrap();
        let result = "b".repeat(64);
        let transition = OperationalProjectAuthorityTransition::AdvancePinnedCowContinuation {
            result_snapshot_hash: &result,
        };
        assert!(
            authority
                .transition_operational_generation(transition)
                .is_err()
        );
        let capture = "c".repeat(64);
        let advanced = authority
            .transition_operational_generation_with_workspace_capture(transition, &capture)
            .unwrap();
        assert_eq!(
            advanced.operational_snapshot_projection(),
            Some(result.as_str())
        );
        assert_eq!(
            advanced
                .workspace_outputs()
                .and_then(|outputs| outputs.capture_hash.as_deref()),
            Some(capture.as_str())
        );
        assert!(authority.same_continuation_lineage(&advanced).unwrap());

        let selected_hash = "d".repeat(64);
        let selected_capture = "e".repeat(64);
        let selected = authority
            .clone()
            .for_child()
            .unwrap()
            .transition_operational_generation_with_workspace_capture(
                OperationalProjectAuthorityTransition::SelectPinnedChildGeneration {
                    snapshot_hash: &selected_hash,
                },
                &selected_capture,
            )
            .unwrap();
        assert_eq!(
            selected.subject_base_snapshot_hash(),
            Some(selected_hash.as_str())
        );
        assert_eq!(
            selected
                .workspace_outputs()
                .and_then(|outputs| outputs.capture_hash.as_deref()),
            Some(selected_capture.as_str())
        );
    }

    #[test]
    fn live_access_schema_preserves_exact_confinement() {
        let unconfined = LiveAccessAuthority {
            access: LiveProjectAccess::ReadWrite,
            intent: LiveProjectIntent::Default,
            authorized_write_namespaces: vec!["project".to_string()],
            confinement: LiveFilesystemConfinement::UnconfinedHost,
        };
        let encoded = serde_json::to_value(&unconfined).unwrap();
        assert_eq!(encoded["confinement"]["kind"], "unconfined_host");
        assert_eq!(
            serde_json::from_value::<LiveAccessAuthority>(encoded).unwrap(),
            unconfined
        );

        let confined = LiveAccessAuthority {
            access: LiveProjectAccess::ReadOnly,
            intent: LiveProjectIntent::Default,
            authorized_write_namespaces: Vec::new(),
            confinement: LiveFilesystemConfinement::DescriptorRootedFixedParents {
                denied_control_paths: vec![".ryeos".to_string()],
                symlink_policy: LiveSymlinkPolicy::AdmittedExecutionNamespace,
            },
        };
        let encoded = serde_json::to_value(&confined).unwrap();
        assert_eq!(
            encoded["confinement"]["kind"],
            "descriptor_rooted_fixed_parents"
        );
        assert_eq!(
            serde_json::from_value::<LiveAccessAuthority>(encoded).unwrap(),
            confined
        );

        let false_read_only = LiveAccessAuthority {
            access: LiveProjectAccess::ReadOnly,
            intent: LiveProjectIntent::Default,
            authorized_write_namespaces: Vec::new(),
            confinement: LiveFilesystemConfinement::UnconfinedHost,
        };
        assert!(false_read_only.validate().is_err());
    }

    #[test]
    fn host_direct_records_unconfined_host_and_refuses_what_it_cannot_honour() {
        let root = tempfile::tempdir().unwrap();
        let writable = live_authority(root.path(), LiveProjectAccess::ReadWrite)
            .into_unconfined_host()
            .unwrap();
        assert_eq!(
            writable.live_access().unwrap().confinement,
            LiveFilesystemConfinement::UnconfinedHost
        );
        let error = live_authority(root.path(), LiveProjectAccess::ReadOnly)
            .into_unconfined_host()
            .unwrap_err()
            .to_string();
        assert!(error.contains("read-only"), "{error}");
        assert_eq!(
            ExecutionProjectAuthority::PROJECTLESS
                .into_unconfined_host()
                .unwrap(),
            ExecutionProjectAuthority::PROJECTLESS
        );
    }

    #[test]
    fn durable_write_root_comes_only_from_live_read_write_authority() {
        let root = tempfile::tempdir().unwrap();
        let writable = live_authority(root.path(), LiveProjectAccess::ReadWrite);
        assert_eq!(
            writable.authorized_live_write_root("project").unwrap(),
            root.path()
        );
        assert!(writable.authorized_live_write_root("other").is_err());

        let read_only = live_authority(root.path(), LiveProjectAccess::ReadOnly);
        assert!(read_only.authorized_live_write_root("project").is_err());

        let pinned = ExecutionProjectAuthority::pinned(
            "test-project".to_string(),
            Some(root.path().to_path_buf()),
            "a".repeat(64),
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::Discard,
            },
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        assert!(pinned.authorized_live_write_root("project").is_err());
    }

    #[test]
    fn live_read_root_excludes_pinned_and_projectless_authority() {
        let root = tempfile::tempdir().unwrap();
        let read_only = live_authority(root.path(), LiveProjectAccess::ReadOnly);
        assert_eq!(read_only.authorized_live_read_root().unwrap(), root.path());
        let writable = live_authority(root.path(), LiveProjectAccess::ReadWrite);
        assert_eq!(writable.authorized_live_read_root().unwrap(), root.path());

        let pinned = ExecutionProjectAuthority::pinned(
            "test-project".to_string(),
            Some(root.path().to_path_buf()),
            "a".repeat(64),
            PinnedProjectRealization::ReadOnly,
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        assert!(pinned.authorized_live_read_root().is_err());
        let projectless =
            ExecutionProjectAuthority::projectless(EnvironmentAuthority::None).unwrap();
        assert!(projectless.authorized_live_read_root().is_err());
    }

    #[test]
    fn cow_base_survives_multiple_advances_and_serialized_restart() {
        let root = tempfile::tempdir().unwrap();
        let base = "a".repeat(64);
        let generation_b = "b".repeat(64);
        let generation_c = "c".repeat(64);
        let authority = ExecutionProjectAuthority::pinned(
            "test-project".to_string(),
            Some(root.path().to_path_buf()),
            base.clone(),
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::Discard,
            },
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        let generation_b_authority = authority
            .transition_operational_generation(
                OperationalProjectAuthorityTransition::AdvancePinnedCowContinuation {
                    result_snapshot_hash: &generation_b,
                },
            )
            .unwrap();
        let restarted: ExecutionProjectAuthority =
            serde_json::from_value(serde_json::to_value(&generation_b_authority).unwrap()).unwrap();
        restarted.validate().unwrap();
        assert_eq!(restarted.subject_base_snapshot_hash(), Some(base.as_str()));
        assert_eq!(
            restarted.operational_snapshot_projection(),
            Some(generation_b.as_str())
        );

        let generation_c_authority = restarted
            .transition_operational_generation(
                OperationalProjectAuthorityTransition::AdvancePinnedCowContinuation {
                    result_snapshot_hash: &generation_c,
                },
            )
            .unwrap();
        assert_eq!(
            generation_c_authority.subject_base_snapshot_hash(),
            Some(base.as_str())
        );
        assert_eq!(
            generation_c_authority.operational_snapshot_projection(),
            Some(generation_c.as_str())
        );
    }

    #[test]
    fn pinned_stable_cache_identity_ignores_only_display_path() {
        let generation = "a".repeat(64);
        let left = ExecutionProjectAuthority::pinned(
            "test-project".to_string(),
            Some(PathBuf::from("/tmp/materialization-left")),
            generation.clone(),
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::Discard,
            },
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        let right = ExecutionProjectAuthority::pinned(
            "test-project".to_string(),
            Some(PathBuf::from("/tmp/materialization-right")),
            generation,
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::Discard,
            },
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            left.stable_cache_identity().unwrap(),
            right.stable_cache_identity().unwrap()
        );

        let advanced = right
            .transition_operational_generation(
                OperationalProjectAuthorityTransition::AdvancePinnedCowContinuation {
                    result_snapshot_hash: &"b".repeat(64),
                },
            )
            .unwrap();
        assert_ne!(
            left.stable_cache_identity().unwrap(),
            advanced.stable_cache_identity().unwrap()
        );
    }

    #[test]
    fn retained_current_head_freezes_exact_destination_and_admitted_base() {
        let base = "a".repeat(64);
        let principal_key = format!("pid-v1-{}", "b".repeat(64));
        let project_hash = "c".repeat(64);
        let authority = ExecutionProjectAuthority::pinned(
            "remote-project".to_string(),
            Some(PathBuf::from("/srv/remote/materialization")),
            base.clone(),
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::RetainCurrentHead {
                    owner_component: principal_key.clone(),
                    project_hash: project_hash.clone(),
                    expected_hash: base.clone(),
                },
            },
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        let restarted: ExecutionProjectAuthority =
            serde_json::from_value(serde_json::to_value(&authority).unwrap()).unwrap();
        restarted.validate().unwrap();
        let identity = restarted.stable_cache_identity().unwrap();
        assert_eq!(
            identity["realization"]["terminal_publication"]["owner_component"].as_str(),
            Some(principal_key.as_str())
        );
        assert_eq!(
            identity["realization"]["terminal_publication"]["project_hash"].as_str(),
            Some(project_hash.as_str())
        );
        assert_eq!(
            identity["realization"]["terminal_publication"]["expected_hash"].as_str(),
            Some(base.as_str())
        );

        let advanced = restarted
            .transition_operational_generation(
                OperationalProjectAuthorityTransition::AdvancePinnedCowContinuation {
                    result_snapshot_hash: &"d".repeat(64),
                },
            )
            .unwrap();
        advanced.validate().unwrap();
        assert_eq!(advanced.subject_base_snapshot_hash(), Some(base.as_str()));

        let wrong_base = ExecutionProjectAuthority::pinned(
            "remote-project".to_string(),
            None,
            base,
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::RetainCurrentHead {
                    owner_component: principal_key,
                    project_hash,
                    expected_hash: "e".repeat(64),
                },
            },
            EnvironmentAuthority::None,
            Vec::new(),
        );
        assert!(wrong_base.is_err());
    }

    #[test]
    fn project_state_scope_survives_pinning_relocation_and_generation_advance() {
        let root = tempfile::tempdir().unwrap();
        let stable_identity = format!("local:{}", root.path().display());
        let live = ExecutionProjectAuthority::live(
            root.path().to_path_buf(),
            stable_identity.clone(),
            LiveProjectAccess::ReadWrite,
            LiveFilesystemConfinement::standard_fixed_parents(),
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        let pinned = ExecutionProjectAuthority::pinned(
            stable_identity,
            Some(PathBuf::from("/different/materialization")),
            "a".repeat(64),
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::Discard,
            },
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        let advanced = pinned
            .transition_operational_generation(
                OperationalProjectAuthorityTransition::AdvancePinnedCowContinuation {
                    result_snapshot_hash: &"b".repeat(64),
                },
            )
            .unwrap();

        let scope = live.project_state_scope_id().unwrap().unwrap();
        assert_eq!(scope.len(), 64);
        assert_eq!(
            pinned.project_state_scope_id().unwrap(),
            Some(scope.clone())
        );
        assert_eq!(advanced.project_state_scope_id().unwrap(), Some(scope));
        assert_eq!(
            ExecutionProjectAuthority::PROJECTLESS
                .project_state_scope_id()
                .unwrap(),
            None
        );
    }

    #[test]
    fn project_state_scope_separates_logical_projects() {
        let left = ExecutionProjectAuthority::pinned(
            "local:/project/left".to_string(),
            None,
            "a".repeat(64),
            PinnedProjectRealization::ReadOnly,
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        let right = ExecutionProjectAuthority::pinned(
            "local:/project/right".to_string(),
            None,
            "a".repeat(64),
            PinnedProjectRealization::ReadOnly,
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        assert_ne!(
            left.project_state_scope_id().unwrap(),
            right.project_state_scope_id().unwrap()
        );
    }

    #[test]
    fn only_a_cow_operational_generation_may_change_within_a_continuation() {
        let base = ExecutionProjectAuthority::pinned(
            "test-project".to_string(),
            None,
            "a".repeat(64),
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::Discard,
            },
            EnvironmentAuthority::None,
            vec!["ryeos.read.project".to_string()],
        )
        .unwrap();
        let advanced = base
            .transition_operational_generation(
                OperationalProjectAuthorityTransition::AdvancePinnedCowContinuation {
                    result_snapshot_hash: &"b".repeat(64),
                },
            )
            .unwrap();
        assert!(base.same_continuation_lineage(&advanced).unwrap());

        let different_base = ExecutionProjectAuthority::pinned(
            "test-project".to_string(),
            None,
            "c".repeat(64),
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::Discard,
            },
            EnvironmentAuthority::None,
            vec!["ryeos.read.project".to_string()],
        )
        .unwrap();
        assert!(!base.same_continuation_lineage(&different_base).unwrap());

        let different_publication = ExecutionProjectAuthority::pinned(
            "test-project".to_string(),
            None,
            "a".repeat(64),
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::RetainResult,
            },
            EnvironmentAuthority::None,
            vec!["ryeos.read.project".to_string()],
        )
        .unwrap();
        assert!(
            !base
                .same_continuation_lineage(&different_publication)
                .unwrap()
        );

        let read_only = ExecutionProjectAuthority::pinned(
            "test-project".to_string(),
            None,
            "a".repeat(64),
            PinnedProjectRealization::ReadOnly,
            EnvironmentAuthority::None,
            vec!["ryeos.read.project".to_string()],
        )
        .unwrap();
        assert!(!base.same_continuation_lineage(&read_only).unwrap());
    }
}
