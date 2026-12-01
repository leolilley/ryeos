//! Full domain node-config loader; bundle bootstrap belongs to Node Runtime.
//!
//! Phase 2: `load_full()` — full engine-based scan across all sources.
//!
//! Section directories support recursive subfolders. For example:
//!
//!   .ryeos/node/routes/ui/session/current.yaml
//!   .ryeos/node/routes/ui/session/seat/open.yaml
//!   .ryeos/node/commands/web.yaml
//!
//! The section invariant requires the file to live under
//! `.ryeos/node/<section>/` (any depth). Section identity is derived from the
//! path, not duplicated in the YAML body.
//!
//! Security: signed-required, trusted-signer-required, symlinks rejected,
//! regular files only, deterministic traversal order.

use std::collections::BTreeSet;
#[cfg(test)]
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
#[cfg(test)]
use serde_json::Value;

use ryeos_engine::trust::TrustStore;

use super::sections::command::CommandRecord;
use super::{
    BundleRecord, NodeConfigSection, NodeConfigSnapshot, NodeConfigSourceScope, NodeConfigTable,
    SectionCardinality, SectionLoadPhase, SectionSignerPolicy, SectionTraversal,
};
use ryeos_engine::route_raw::RawRouteSpec;
use ryeos_node_runtime::node_config_source::{
    VerifiedNodeConfigItem, check_bundle_collisions, scan_yaml_files, scan_yaml_files_recursive,
    verify_and_parse_in_space,
};
#[cfg(test)]
use ryeos_node_runtime::node_config_source::{strip_signature, verify_and_parse};
use ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority;

/// Full loader for domain node-config items.
///
/// Phase 2: `load_full()` — full engine-based scan across all sources.
pub struct NodeConfigLoader<'a> {
    pub app_root: &'a Path,
    pub trust_store: &'a TrustStore,
}

#[derive(Debug, Clone)]
struct NodeConfigScanRoot {
    path: PathBuf,
    source: NodeConfigSource,
}

#[derive(Debug, Clone)]
enum NodeConfigSource {
    Node {
        command_registration_caps: Vec<String>,
    },
    Bundle {
        name: String,
        command_registration_caps: Vec<String>,
        /// False when the node policy has no entry for this bundle and no live
        /// grant covers it. An unnamed bundle holds no command-registration
        /// authority at all and may register no command; the policy entry
        /// `[]` is not the same.
        named: bool,
        /// A verified grant record for this bundle exists, live, revoked or
        /// void. With history, a command the bundle's current caps do not
        /// cover is left out instead of refusing the whole load.
        has_grant_history: bool,
        /// Grants to name when a command is left out: the revoked and void
        /// ones, or the live ones when none lapsed.
        report_grant_ids: Vec<String>,
    },
}

/// A bundle command left out of the registry because the grant that covered
/// it was revoked or is void. The rest of the bundle loads.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ExcludedCommand {
    /// Always `bundle_command_registration_revoked`.
    pub code: &'static str,
    pub bundle: String,
    pub command: String,
    pub source_file: PathBuf,
    /// A registration cap the bundle no longer holds for this command.
    pub missing_cap: String,
    /// Grant ids (revoked or void) behind the exclusion.
    pub grant_ids: Vec<String>,
}

/// Code carried by every [`ExcludedCommand`].
pub const EXCLUDED_COMMAND_CODE: &str = "bundle_command_registration_revoked";

impl NodeConfigSource {
    fn command_provenance(&self) -> Result<ryeos_runtime::CommandProvenance> {
        match self {
            Self::Node {
                command_registration_caps,
            } => Ok(ryeos_runtime::CommandProvenance {
                origin: ryeos_runtime::CommandOrigin::SystemSpace,
                command_registration_caps: command_registration_caps.clone(),
            }),
            Self::Bundle {
                name,
                command_registration_caps,
                ..
            } => {
                if name.is_empty() {
                    bail!("bundle source coordinate has an empty name");
                }
                Ok(ryeos_runtime::CommandProvenance {
                    origin: ryeos_runtime::CommandOrigin::InstalledBundle,
                    command_registration_caps: command_registration_caps.clone(),
                })
            }
        }
    }
}

/// A bundle the command-registration policy does not name carries a command
/// item. Typed so the install path can show the cure.
#[derive(Debug, thiserror::Error)]
#[error(
    "bundle_command_registration_not_authorized: bundle `{bundle}` contains a command \
     registration ({source_file}), and the node's command-registration policy has no entry \
     for it, so it holds no command-registration authority. Nothing from the bundle was \
     loaded. To let it register commands, name it in the policy with `ryeos node policy-apply \
     command_registration <source.yaml>`, or grant it caps with `ryeos command-registration \
     grant <bundle> --cap <cap>...`"
)]
pub struct UnnamedBundleCommand {
    pub bundle: String,
    pub source_file: PathBuf,
}

pub(crate) struct NodeConfigAdmission {
    pub(crate) source_file: PathBuf,
    pub(crate) command_provenance: ryeos_runtime::CommandProvenance,
    /// Exact bytes verified by the loader, never a re-read of source_file.
    pub(crate) signed_source: std::sync::Arc<str>,
    pub(crate) signer_fingerprint: String,
    pub(crate) signer_verifying_key: [u8; 32],
}

pub(crate) struct NodeConfigSnapshotBuilder {
    external_execution: Vec<super::sections::external_execution::InstalledExternalExecutionBinding>,
    runtime_snapshot_production: Vec<
        super::sections::runtime_snapshot_production::InstalledRuntimeSnapshotProductionBinding,
    >,
    guest_runtime_materialization: Vec<
        super::sections::guest_runtime_materialization::InstalledGuestRuntimeMaterializationBinding,
    >,
    runtime_snapshot_qualification: Vec<
        super::sections::runtime_snapshot_qualification::InstalledRuntimeSnapshotQualificationBinding,
    >,
    bundles: Vec<BundleRecord>,
    routes: Vec<RawRouteSpec>,
    commands: Vec<CommandRecord>,
    stale_bindings: Vec<super::coherence::StaleBinding>,
    command_registration_authority: CommandRegistrationAuthority,
    excluded_commands: Vec<ExcludedCommand>,
}

impl NodeConfigSnapshotBuilder {
    fn new(
        bundles: &[BundleRecord],
        command_registration_authority: CommandRegistrationAuthority,
    ) -> Result<Self> {
        Ok(Self {
            external_execution: Vec::new(),
            runtime_snapshot_production: Vec::new(),
            guest_runtime_materialization: Vec::new(),
            runtime_snapshot_qualification: Vec::new(),
            bundles: validate_prospective_bundle_records(bundles)?,
            routes: Vec::new(),
            commands: Vec::new(),
            stale_bindings: Vec::new(),
            command_registration_authority,
            excluded_commands: Vec::new(),
        })
    }

    fn admit(
        &mut self,
        record: Box<dyn super::CompiledNodeConfigItem>,
        verified: &VerifiedNodeConfigItem,
        source: &NodeConfigSource,
    ) -> Result<()> {
        let context = verified.context();
        let is_command = record.section_name() == super::sections::command::SECTION_NAME;
        if is_command
            && let NodeConfigSource::Bundle {
                name,
                named: false,
                has_grant_history: false,
                ..
            } = source
        {
            return Err(anyhow::Error::new(UnnamedBundleCommand {
                bundle: name.clone(),
                source_file: context.source_file.clone(),
            }));
        }
        if record.section_name() != context.section {
            bail!(
                "node-config compiler `{}` returned record for section `{}`",
                context.section,
                record.section_name()
            );
        }
        let admission = NodeConfigAdmission {
            source_file: context.source_file.clone(),
            command_provenance: source.command_provenance()?,
            signed_source: std::sync::Arc::clone(verified.signed_source()),
            signer_fingerprint: verified.signer_fingerprint().to_owned(),
            signer_verifying_key: verified.signer_verifying_key(),
        };
        let before = self.commands.len();
        record.admit(self, &admission)?;
        if is_command
            && self.commands.len() > before
            && let NodeConfigSource::Bundle {
                name,
                has_grant_history: true,
                report_grant_ids,
                ..
            } = source
        {
            // Grant history means a revoke or void always takes effect: a
            // command whose required caps the bundle no longer holds is
            // excluded, and nothing else about the bundle changes.
            let policy = self.command_registration_authority.runtime_policy();
            let missing = self.commands.last().and_then(|command| {
                match ryeos_runtime::CommandRegistry::from_records(
                    std::slice::from_ref(command),
                    &policy,
                ) {
                    Err(ryeos_runtime::CommandRegistryError::MissingRegistrationCap {
                        required_cap,
                        ..
                    }) => Some(required_cap),
                    _ => None,
                }
            });
            if let Some(missing_cap) = missing
                && let Some(command) = self.commands.pop()
            {
                self.excluded_commands.push(ExcludedCommand {
                    code: EXCLUDED_COMMAND_CODE,
                    bundle: name.clone(),
                    command: command.name,
                    source_file: command.source_file,
                    missing_cap,
                    grant_ids: report_grant_ids.clone(),
                });
            }
        }
        Ok(())
    }

    pub(crate) fn push_route(&mut self, record: RawRouteSpec) {
        self.routes.push(record);
    }

    pub(crate) fn push_external_execution(
        &mut self,
        record: super::sections::external_execution::InstalledExternalExecutionBinding,
    ) -> Result<()> {
        if self
            .external_execution
            .iter()
            .any(|prior| prior.id() == record.id())
        {
            bail!("duplicate external execution binding identity");
        }
        self.external_execution.push(record);
        Ok(())
    }

    pub(crate) fn push_runtime_snapshot_production(
        &mut self,
        record: super::sections::runtime_snapshot_production::InstalledRuntimeSnapshotProductionBinding,
    ) -> Result<()> {
        if self
            .runtime_snapshot_production
            .iter()
            .any(|prior| prior.id() == record.id())
        {
            bail!("duplicate runtime snapshot production binding identity");
        }
        self.runtime_snapshot_production.push(record);
        Ok(())
    }

    pub(crate) fn push_guest_runtime_materialization(
        &mut self,
        record: super::sections::guest_runtime_materialization::InstalledGuestRuntimeMaterializationBinding,
    ) -> Result<()> {
        if self
            .guest_runtime_materialization
            .iter()
            .any(|prior| prior.id() == record.id())
        {
            bail!("duplicate guest runtime materialization binding identity");
        }
        self.guest_runtime_materialization.push(record);
        Ok(())
    }

    pub(crate) fn push_runtime_snapshot_qualification(
        &mut self,
        record: super::sections::runtime_snapshot_qualification::InstalledRuntimeSnapshotQualificationBinding,
    ) -> Result<()> {
        if self
            .runtime_snapshot_qualification
            .iter()
            .any(|prior| prior.id() == record.id())
        {
            bail!("duplicate runtime snapshot qualification binding identity");
        }
        self.runtime_snapshot_qualification.push(record);
        Ok(())
    }

    pub(crate) fn push_command(&mut self, record: CommandRecord) {
        self.commands.push(record);
    }

    fn finish(self) -> Result<(NodeConfigSnapshot, Vec<ExcludedCommand>)> {
        check_bundle_collisions(&self.bundles)?;
        for qualification in &self.runtime_snapshot_qualification {
            ensure!(
                self.runtime_snapshot_production.iter().any(|producer| {
                    producer.id() == qualification.production_binding_id()
                        && producer.digest() == qualification.production_binding_digest()
                }),
                "snapshot qualification has no exact current producer binding"
            );
        }
        ryeos_runtime::CommandRegistry::from_records(
            &self.commands,
            &self.command_registration_authority.runtime_policy(),
        )
        .context("validate loaded command registry")?;

        let snapshot = NodeConfigSnapshot {
            external_execution: self.external_execution,
            runtime_snapshot_production: self.runtime_snapshot_production,
            guest_runtime_materialization: self.guest_runtime_materialization,
            runtime_snapshot_qualification: self.runtime_snapshot_qualification,
            bundles: self.bundles,
            routes: self.routes,
            commands: self.commands,
            stale_bindings: self.stale_bindings,
        };
        Ok((snapshot, self.excluded_commands))
    }
}

impl<'a> NodeConfigLoader<'a> {
    /// Phase 2: full node-config scan across all sections and sources.
    ///
    /// Sections explicitly select app-root-only or app-root-plus-bundle scan scope.
    ///
    /// The node's command-registration grants are read from the app root and
    /// verified under the node key; see [`Self::load_full_with_grants`].
    pub fn load_full(
        &self,
        config_table: &NodeConfigTable,
        bundles: &[BundleRecord],
        command_registration_authority: &CommandRegistrationAuthority,
        policy_table: &ryeos_node_runtime::node_policy::NodePolicyTable,
    ) -> Result<NodeConfigSnapshot> {
        // Grants are node-signed and verified under the node key, read from
        // the same node identity this loader already uses for the
        // command-registration policy.
        let key_path = self
            .app_root
            .join(ryeos_engine::AI_DIR)
            .join("node")
            .join("identity")
            .join("private_key.pem");
        let identity = ryeos_node_runtime::identity::NodeIdentity::load(&key_path)
            .with_context(|| format!("load node identity from {}", key_path.display()))?;
        let history = crate::command_registration_grant::load_grant_history(
            self.app_root,
            identity.verifying_key(),
        )?;
        self.load_full_with_grants(
            config_table,
            bundles,
            command_registration_authority,
            policy_table,
            &history,
        )
    }

    /// [`Self::load_full`] with the verified grant history given. A bundle
    /// the policy does not name but that holds a live grant from its current
    /// publisher is named for this load and gets the granted caps. Commands
    /// excluded because their grant was revoked or is void are logged here;
    /// use [`Self::load_full_reporting`] to receive them.
    pub fn load_full_with_grants(
        &self,
        config_table: &NodeConfigTable,
        bundles: &[BundleRecord],
        command_registration_authority: &CommandRegistrationAuthority,
        policy_table: &ryeos_node_runtime::node_policy::NodePolicyTable,
        history: &crate::command_registration_grant::GrantHistory,
    ) -> Result<NodeConfigSnapshot> {
        let (snapshot, excluded) = self.load_full_reporting(
            config_table,
            bundles,
            command_registration_authority,
            policy_table,
            history,
        )?;
        log_excluded_commands(&excluded);
        record_last_load_exclusions(excluded);
        Ok(snapshot)
    }

    /// The full load, returning with the snapshot every bundle command left
    /// out under `bundle_command_registration_revoked`. Nothing is logged.
    pub fn load_full_reporting(
        &self,
        config_table: &NodeConfigTable,
        bundles: &[BundleRecord],
        command_registration_authority: &CommandRegistrationAuthority,
        policy_table: &ryeos_node_runtime::node_policy::NodePolicyTable,
        history: &crate::command_registration_grant::GrantHistory,
    ) -> Result<(NodeConfigSnapshot, Vec<ExcludedCommand>)> {
        let node_fingerprint =
            ryeos_node_runtime::identity::node_identity_fingerprint(self.app_root)?;
        let mut builder =
            NodeConfigSnapshotBuilder::new(bundles, command_registration_authority.clone())?;
        reject_disallowed_bundle_section_contributions(config_table, policy_table, bundles)?;

        for section in config_table.sections() {
            let section_name = section.name();
            let spec = section.load_spec();
            if spec.phase != SectionLoadPhase::Full {
                continue;
            }
            let mut count = 0usize;
            let scan_roots = section_scan_roots(
                section,
                self.app_root,
                bundles,
                command_registration_authority,
                history,
            )?;
            for scan_root in scan_roots {
                let section_dir = scan_root
                    .path
                    .join(ryeos_engine::AI_DIR)
                    .join("node")
                    .join(section_name);
                let yaml_files = match spec.traversal {
                    SectionTraversal::Recursive => scan_yaml_files_recursive(&section_dir)
                        .with_context(|| {
                            format!(
                                "failed to scan node config section '{}' recursively in {}",
                                section_name,
                                section_dir.display()
                            )
                        })?,
                    SectionTraversal::Flat => scan_yaml_files(&section_dir, false)?,
                };
                for path in yaml_files {
                    let signer_space = match scan_root.source {
                        NodeConfigSource::Node { .. } => ryeos_engine::trust::SignerSpace::Node,
                        NodeConfigSource::Bundle { .. } => ryeos_engine::trust::SignerSpace::Bundle,
                    };
                    let verified = verify_and_parse_in_space(
                        &path,
                        &section_dir,
                        section_name,
                        self.trust_store,
                        signer_space,
                    )
                    .with_context(|| {
                        format!(
                            "failed to verify node config item {} in section '{}'",
                            path.path().display(),
                            section_name
                        )
                    })?;
                    verify_section_signer(
                        section,
                        &verified,
                        &node_fingerprint,
                        &scan_root.source,
                    )?;
                    // The signature and signer are verified above. A body signed
                    // under a schema number this node retired is set aside
                    // undecoded; any other parse failure stays fatal.
                    if let Some(schema) =
                        super::coherence::retired_binding_schema(section_name, verified.body())
                    {
                        let id = verified.context().id.clone();
                        let reason = super::coherence::StaleBinding::retired_reason(schema);
                        tracing::warn!(
                            section = section_name,
                            id = %id,
                            schema,
                            file = %verified.path().display(),
                            "node-config binding is signed under a retired schema and was not admitted; retire it with `ryeos node external-execution retire <section>/<id>` and compose it again"
                        );
                        builder.stale_bindings.push(super::coherence::StaleBinding {
                            section: section.name().to_owned(),
                            id,
                            schema,
                            file: verified.path().display().to_string(),
                            reason,
                        });
                        continue;
                    }
                    let record = section
                        .parse(verified.context(), verified.body())
                        .with_context(|| {
                            format!(
                                "failed to parse node config item {} in section '{}'",
                                verified.path().display(),
                                section_name
                            )
                        })?;
                    builder.admit(record, &verified, &scan_root.source)?;
                    count = count.saturating_add(1);
                }
            }
            validate_section_cardinality(section, count)?;
        }

        builder.finish()
    }
}

/// Log each excluded command, one warning per command.
/// The commands the most recent full load left out, kept so the daemon can
/// append them to its audit chain once its state exists (the startup load runs
/// before there is anywhere to append them).
static LAST_LOAD_EXCLUSIONS: std::sync::Mutex<Vec<ExcludedCommand>> =
    std::sync::Mutex::new(Vec::new());

fn record_last_load_exclusions(excluded: Vec<ExcludedCommand>) {
    let mut slot = LAST_LOAD_EXCLUSIONS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *slot = excluded;
}

/// Take the commands the most recent full load left out, leaving none.
pub fn take_last_load_exclusions() -> Vec<ExcludedCommand> {
    let mut slot = LAST_LOAD_EXCLUSIONS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    std::mem::take(&mut *slot)
}

pub fn log_excluded_commands(excluded: &[ExcludedCommand]) {
    for entry in excluded {
        tracing::warn!(
            code = entry.code,
            bundle = %entry.bundle,
            command = %entry.command,
            missing_cap = %entry.missing_cap,
            grants = ?entry.grant_ids,
            "bundle_command_registration_revoked: the command is not registered because the grant that covered it was revoked or is void; the rest of the bundle loaded"
        );
    }
}

fn system_scan_root(app_root: &Path, policy: &CommandRegistrationAuthority) -> NodeConfigScanRoot {
    NodeConfigScanRoot {
        path: app_root.to_path_buf(),
        source: NodeConfigSource::Node {
            command_registration_caps: policy.system_source_caps.clone(),
        },
    }
}

fn bundle_scan_root(
    bundle: &BundleRecord,
    policy: &CommandRegistrationAuthority,
    history: &crate::command_registration_grant::GrantHistory,
) -> Result<NodeConfigScanRoot> {
    // No policy entry and no live grant means no authority, and `admit`
    // refuses any command item the bundle carries. Init still requires an
    // entry for the bundles it selects. The publisher a grant is checked
    // against is the one the node recorded on the bundle's registration; a
    // bundle with none recorded cannot hold a live grant.
    let publisher = bundle
        .lane
        .as_ref()
        .map(|lane| format!("fp:{}", lane.publisher_fingerprint));
    let effective = crate::command_registration_grant::effective_bundle_caps(
        policy,
        &history.live,
        &bundle.name,
        publisher.as_deref(),
    )?;
    for id in &effective.voided_grant_ids {
        tracing::warn!(
            bundle = %bundle.name,
            grant = %id,
            "command_registration_grant_publisher_changed: the bundle's publisher is not the one the grant was made for, so the grant is void"
        );
    }
    let mut lapsed = history.revoked_ids_for(&bundle.name);
    lapsed.extend(effective.voided_grant_ids.iter().cloned());
    lapsed.sort();
    lapsed.dedup();
    let report_grant_ids = if lapsed.is_empty() {
        let mut live = history
            .live
            .iter()
            .filter(|grant| grant.bundle == bundle.name)
            .filter_map(|grant| grant.id().ok())
            .collect::<Vec<_>>();
        live.sort();
        live
    } else {
        lapsed
    };
    Ok(NodeConfigScanRoot {
        path: bundle.path.clone(),
        source: NodeConfigSource::Bundle {
            name: bundle.name.clone(),
            command_registration_caps: effective.caps,
            named: effective.granted || policy.bundle_source_caps.contains_key(&bundle.name),
            has_grant_history: history.names_bundle(&bundle.name),
            report_grant_ids,
        },
    })
}

fn section_scan_roots(
    section: &dyn NodeConfigSection,
    app_root: &Path,
    bundles: &[BundleRecord],
    policy: &CommandRegistrationAuthority,
    history: &crate::command_registration_grant::GrantHistory,
) -> Result<Vec<NodeConfigScanRoot>> {
    let mut roots = vec![system_scan_root(app_root, policy)];
    if section.source_scope() == NodeConfigSourceScope::AppRootAndBundleRoots {
        roots.extend(
            bundles
                .iter()
                .map(|bundle| bundle_scan_root(bundle, policy, history))
                .collect::<Result<Vec<_>>>()?,
        );
    }
    Ok(roots)
}

/// Bind a node-config item to the one key allowed to sign it.
///
/// Every item under the app root's `.ryeos/node/` is node state, written only by
/// the node, so it must be signed by the current node key whatever the
/// section's policy. Bundle-root items of a `Trusted` section (routes and
/// commands shipped by a publisher) keep their publisher signatures.
fn verify_section_signer(
    section: &dyn NodeConfigSection,
    item: &VerifiedNodeConfigItem,
    node_fingerprint: &str,
    source: &NodeConfigSource,
) -> Result<()> {
    let node_only = section.load_spec().signer == SectionSignerPolicy::CurrentNode
        || matches!(source, NodeConfigSource::Node { .. });
    if node_only {
        ryeos_engine::trust::require_document_signer(
            item.path(),
            item.signer_fingerprint(),
            node_fingerprint,
            "node",
            ryeos_engine::trust::NODE_DOCUMENT_CURE,
        )
        .with_context(|| {
            format!(
                "node-config item in section `{}` must be signed by the current node",
                section.name()
            )
        })?;
    }
    Ok(())
}

fn validate_section_cardinality(section: &dyn NodeConfigSection, count: usize) -> Result<()> {
    let valid = match section.load_spec().cardinality {
        SectionCardinality::Any => true,
        SectionCardinality::AtLeastOne => count >= 1,
        SectionCardinality::AtMostOne => count <= 1,
        SectionCardinality::ExactlyOne => count == 1,
    };
    if !valid {
        bail!(
            "node-config section `{}` violates {:?} cardinality with {count} record(s)",
            section.name(),
            section.load_spec().cardinality
        );
    }
    Ok(())
}

fn reject_disallowed_bundle_section_contributions(
    config_table: &NodeConfigTable,
    policy_table: &ryeos_node_runtime::node_policy::NodePolicyTable,
    bundles: &[BundleRecord],
) -> Result<()> {
    let mut forbidden_directories = BTreeSet::new();
    for section in config_table.sections() {
        if section.source_scope() != NodeConfigSourceScope::AppRootOnly {
            continue;
        }
        forbidden_directories.insert(section.name());
    }
    forbidden_directories.insert(ryeos_node_runtime::node_policy::generation::POLICIES_DIRECTORY);
    for section in policy_table.sections() {
        forbidden_directories.insert(section.name());
    }

    for bundle in bundles {
        let bundle_root = lillux::PinnedDirectory::open(&bundle.path)?
            .with_context(|| format!("bundle root disappeared: {}", bundle.path.display()))?;
        let Some(ai_root) =
            bundle_root.open_child_directory(std::ffi::OsStr::new(ryeos_engine::AI_DIR))?
        else {
            continue;
        };
        let Some(node_root) = ai_root.open_child_directory(std::ffi::OsStr::new("node"))? else {
            continue;
        };
        for directory in &forbidden_directories {
            if node_root
                .entry_no_follow(std::ffi::OsStr::new(directory))?
                .is_some()
            {
                bail!(
                    "bundle `{}` contributes forbidden node-owned namespace `{}` at {}",
                    bundle.name,
                    directory,
                    node_root.path().join(directory).display()
                );
            }
        }
    }
    Ok(())
}

/// Strip the signature line(s) from the top of a file.
fn validate_prospective_bundle_records(records: &[BundleRecord]) -> Result<Vec<BundleRecord>> {
    let mut validated = Vec::with_capacity(records.len());
    for record in records {
        if !record.path.is_absolute() {
            bail!(
                "prospective bundle '{}' path must be absolute, got {}",
                record.name,
                record.path.display()
            );
        }
        if !record.path.is_dir() {
            bail!(
                "prospective bundle '{}' path '{}' does not exist or is not a directory",
                record.name,
                record.path.display()
            );
        }
        let mut record = record.clone();
        record.path = record.path.canonicalize().with_context(|| {
            format!(
                "failed to canonicalize prospective bundle '{}' path '{}'",
                record.name,
                record.path.display()
            )
        })?;
        validated.push(record);
    }
    check_bundle_collisions(&validated)?;
    Ok(validated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_binding_admission_is_node_owned_and_rotation_preserves_capacity() {
        use super::super::sections::external_execution::{ExternalExecutionSection, SECTION_NAME};
        let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .find(|p| p.join("bundles").is_dir())
            .unwrap()
            .to_path_buf();
        let trust = ryeos_engine::test_support::live_trust_store();
        let system = temp_system_with_command_registration_policy(&workspace);
        let identity = ryeos_node_runtime::identity::NodeIdentity::load(
            &system.path().join(".ryeos/node/identity/private_key.pem"),
        )
        .unwrap();
        let dir = system.path().join(".ryeos/node").join(SECTION_NAME);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("primary.yaml");
        // The current signed binding shape; the loader signs it as this
        // node's own item.
        let mut body = super::super::sections::external_execution::RetainedExternalExecutionBinding::test_fixture_document_value();
        // Byte budgets whose admitted bounds the refusals below sit next to.
        body["max_workspace_bytes"] = Value::from(1_048_576_u64);
        body["max_export_bytes"] = Value::from(524_288_u64);
        body["max_transfer_bytes"] = Value::from(2_097_152_u64);
        let write = |body: &Value| {
            fs::write(
                &path,
                ryeos_node_runtime::node_document::render_signed_item(
                    SECTION_NAME,
                    "primary",
                    body,
                    &identity,
                )
                .unwrap(),
            )
            .unwrap()
        };
        write(&body);
        let loader = NodeConfigLoader {
            app_root: system.path(),
            trust_store: &trust,
        };
        let load = || {
            loader.load_full(
                &NodeConfigTable::new(),
                &[],
                &command_policy([]),
                &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
            )
        };
        let first = load().unwrap();
        let binding = &first.external_execution[0];
        assert_eq!(binding.id(), "primary");
        assert!(binding.credential_access().is_ok());
        let runtime_recipe =
            ryeos_state::external_execution::admission::ExternalCandidateRuntimeRecipe {
                schema: 2,
                runtime_mount_destination: "/runtime".into(),
                executable_relative_path: "bin/codex".into(),
                argv0: "codex".into(),
                arguments: vec!["exec-server".into(), "--listen".into(), "stdio".into()],
                cwd: "/workspace".into(),
                environment: std::collections::BTreeMap::new(),
                max_stdout_bytes: 1024 * 1024,
                max_stderr_bytes: 1024 * 1024,
                proc_filesystem:
                    ryeos_state::external_execution::admission::ExternalCandidateProcFilesystem::PidNamespaceNested,
                contain_process_group: false,
                nested_sandbox: true,
            };
        let runtime_recipe_digest = runtime_recipe.digest().unwrap();
        let requirement =
            ryeos_state::external_execution::admission::ExternalCandidateRequirement {
                schema: 7,
                required_lifecycle_capabilities: Default::default(),
                protocol: ryeos_state::external_execution::admission::PROTOCOL.into(),
                connector_protocol:
                    ryeos_state::external_execution::admission::CONNECTOR_PROTOCOL.into(),
                execution_route: ryeos_state::external_execution::admission::ExternalCandidateExecutionRoute::ConnectorOnly,
                provider_declaration_id: ryeos_state::external_execution::admission::test_support::FIXTURE_PROVIDER_ID.into(),
                provider_configuration_destination: "environments.toml".into(),
                runtime_product_declaration_id: "runtime".into(),
                runtime_authority: ryeos_state::external_execution::admission::ExternalCandidateRuntimeAuthority::CapturedProduct,
                runtime_recipe,
            };
        let qualification_use =
            ryeos_state::external_execution::admission::test_support::fixture_qualification_use(
                &requirement,
            )
            .unwrap();
        let program =
            ryeos_state::external_execution::admission::AdmittedExternalCandidateProgram {
                requirement,
                qualification_use,
                runtime_manifest_kind: ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND.into(),
                runtime_manifest_hash: "b".repeat(64),
                runtime_source: ryeos_state::external_execution::admission::ExternalCandidateRuntimeSource::CapturedProduct { witness_hash: "1".repeat(64) },
                qualification_attestation_hash: "2".repeat(64),
                selection_identity_digest: "c".repeat(64),
                runtime_recipe_digest,
                placement: ryeos_state::external_execution::admission::ExternalProgramPlacement {
                    workload_class: "fixture.workload".into(),
                    lease: Vec::new(),
                    guest: Vec::new(),
                    ready_timeout_ms: 60_000,
                },
            };
        binding.check_program(&program).unwrap();
        for field in [
            "runtime",
            "selection",
            "protocol",
            "connector_protocol",
            "provider_configuration_destination",
            "requirement_schema",
            "malformed",
        ] {
            let mut changed = program.clone();
            match field {
                "runtime" => changed.runtime_manifest_hash = "f".repeat(64),
                "selection" => changed.selection_identity_digest = "f".repeat(64),
                "protocol" => changed.requirement.protocol = "other".into(),
                "connector_protocol" => changed.requirement.connector_protocol = "other".into(),
                "provider_configuration_destination" => {
                    changed.requirement.provider_configuration_destination = "other.toml".into()
                }
                "requirement_schema" => changed.requirement.schema = 2,
                _ => changed.runtime_source = ryeos_state::external_execution::admission::ExternalCandidateRuntimeSource::CapturedProduct { witness_hash: "not-a-hash".into() },
            }
            assert!(binding.check_program(&changed).is_err());
        }
        assert!(!format!("{binding:?}").contains(&"a".repeat(64)));

        for (field, value) in [
            (
                "/controller_transport/https_origin",
                serde_json::json!("http://controller.example:7443"),
            ),
            (
                "/controller_transport/https_origin",
                serde_json::json!("https://controller.example:7443/path"),
            ),
            (
                "/controller_transport/route_contract",
                serde_json::json!("ryeos.external-channel.other"),
            ),
            (
                "/controller_transport/tls_root_bundle_digest",
                serde_json::json!("not-a-digest"),
            ),
            (
                "/controller_transport/connect_timeout_ms",
                serde_json::json!(0),
            ),
            (
                "/controller_transport/request_timeout_ms",
                serde_json::json!(30_001),
            ),
            (
                "/controller_transport/maximum_response_bytes",
                serde_json::json!(4_095),
            ),
            ("/workload/connector_protocol", serde_json::json!("other")),
            (
                "/workload/connector_artifact_hash",
                serde_json::json!("not-a-digest"),
            ),
            ("/workload/connector_artifact_bytes", serde_json::json!(0)),
        ] {
            let mut invalid = body.clone();
            *invalid.pointer_mut(field).unwrap() = value;
            write(&invalid);
            assert!(
                load().is_err(),
                "invalid controller transport field {field}"
            );
        }
        write(&body);

        // A valid direct workload has no provider/runtime-selection fields and
        // grants no candidate export. Loading its signed shape is not direct
        // execution admission: the existing session check must refuse it.
        let mut direct = body.clone();
        direct["workload"] = serde_json::json!({"kind":"direct_command"});
        direct["max_export_bytes"] = serde_json::json!(0);
        write(&direct);
        let direct_loaded = load().unwrap();
        let error = direct_loaded.external_execution[0]
            .check_program(&program)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot authorize a structured session")
        );
        assert_ne!(
            binding.digest(),
            direct_loaded.external_execution[0].digest()
        );
        assert_eq!(
            binding.capacity_owner(),
            direct_loaded.external_execution[0].capacity_owner()
        );
        direct["workload"]["provider_declaration_id"] = serde_json::json!(
            ryeos_state::external_execution::admission::test_support::FIXTURE_PROVIDER_ID
        );
        write(&direct);
        assert!(load().is_err());
        write(&body);

        let rotated_tls_roots = vec![base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            b"rotated fixture controller TLS root",
        )];
        body["controller_tls_root_certificates_der_base64"] = serde_json::json!(rotated_tls_roots);
        body["controller_transport"]["tls_root_bundle_digest"] = Value::String(
            ryeos_state::external_execution::transport::external_tls_root_bundle_digest(
                &rotated_tls_roots,
            )
            .unwrap(),
        );
        write(&body);
        let transport_rotated = load().unwrap();
        assert_ne!(
            binding.digest(),
            transport_rotated.external_execution[0].digest()
        );
        assert_eq!(
            binding.capacity_owner(),
            transport_rotated.external_execution[0].capacity_owner()
        );
        body["credential_generation"] = Value::String("e".repeat(64));
        write(&body);
        let second = load().unwrap();
        assert_ne!(
            transport_rotated.external_execution[0].digest(),
            second.external_execution[0].digest()
        );
        assert_eq!(
            binding.capacity_owner(),
            second.external_execution[0].capacity_owner()
        );
        let section = ExternalExecutionSection;
        assert_eq!(section.source_scope(), NodeConfigSourceScope::AppRootOnly);
        let files = scan_yaml_files(&dir, false).unwrap();
        let verified = verify_and_parse(&files[0], &dir, SECTION_NAME, &trust).unwrap();
        let source = NodeConfigSource::Node {
            command_registration_caps: Vec::new(),
        };
        assert!(verify_section_signer(&section, &verified, &"f".repeat(64), &source).is_err());
        let record = section.parse(verified.context(), verified.body()).unwrap();
        let mut builder = NodeConfigSnapshotBuilder::new(&[], command_policy([])).unwrap();
        builder.admit(record, &verified, &source).unwrap();
        assert!(
            builder
                .admit(
                    section.parse(verified.context(), verified.body()).unwrap(),
                    &verified,
                    &source
                )
                .is_err()
        );
        fs::copy(&path, dir.join("primary.yml")).unwrap();
        assert!(load().is_err());
        fs::remove_file(dir.join("primary.yml")).unwrap();
        let bundle = tempfile::tempdir().unwrap();
        let bundle_section = bundle.path().join(".ryeos/node").join(SECTION_NAME);
        fs::create_dir_all(&bundle_section).unwrap();
        fs::copy(&path, bundle_section.join("primary.yaml")).unwrap();
        let contributed = BundleRecord {
            name: "test".into(),
            lane: None,
            path: bundle.path().into(),
            source_file: path.clone(),
        };
        assert!(
            loader
                .load_full(
                    &NodeConfigTable::new(),
                    &[contributed],
                    &command_policy([("test", Vec::new())]),
                    &ryeos_node_runtime::node_policy::NodePolicyTable::new()
                )
                .is_err()
        );
        for (field, invalid) in [
            ("max_active", 0),
            ("max_active", 65),
            ("timeout_seconds", 0),
            ("timeout_seconds", 3601),
            ("contact_timeout_seconds", 0),
            ("contact_timeout_seconds", 61),
            ("observation_timeout_seconds", 0),
            ("observation_timeout_seconds", 901),
            ("cleanup_timeout_seconds", 0),
            ("cleanup_timeout_seconds", 601),
        ] {
            let original = body[field].clone();
            body[field] = Value::from(invalid);
            write(&body);
            assert!(load().is_err());
            body[field] = original;
        }
        for (active, timeout) in [(1, 1), (64, 3600)] {
            body["max_active"] = Value::from(active);
            body["timeout_seconds"] = Value::from(timeout);
            write(&body);
            assert_eq!(
                load().unwrap().external_execution[0].capacity_owner(),
                binding.capacity_owner()
            );
        }
        for field in ["network_policy", "storage_policy", "cleanup_proof"] {
            let original = body[field].clone();
            body[field] = Value::String("unsupported".into());
            write(&body);
            assert!(load().is_err(), "unsupported {field} was admitted");
            body[field] = original;
        }
        for (field, invalid) in [
            ("max_workspace_bytes", 0_u64),
            ("max_workspace_bytes", (1_u64 << 40) + 1),
            ("max_export_bytes", 0),
            ("max_export_bytes", 1_048_577),
            ("max_transfer_bytes", 524_287),
            ("max_transfer_bytes", (1_u64 << 40) + 1),
            ("max_guest_package_regular_bytes", 0),
            ("max_guest_package_regular_bytes", 2_097_152),
            ("max_guest_package_framed_bytes", 1_048_576),
            ("max_guest_package_framed_bytes", (4_u64 << 30) + 1),
        ] {
            let original = body[field].clone();
            body[field] = Value::from(invalid);
            write(&body);
            assert!(load().is_err(), "invalid {field} budget was admitted");
            body[field] = original;
        }
        for field in [
            "max_guest_package_regular_bytes",
            "max_guest_package_framed_bytes",
        ] {
            let original = body.as_object_mut().unwrap().remove(field).unwrap();
            write(&body);
            assert!(load().is_err(), "missing {field} budget was admitted");
            body[field] = original;
        }
        for (regular, framed) in [
            (1_048_576_u64, 2_097_152_u64),
            ((4_u64 << 30) - 1, 4_u64 << 30),
        ] {
            body["max_guest_package_regular_bytes"] = Value::from(regular);
            body["max_guest_package_framed_bytes"] = Value::from(framed);
            write(&body);
            let admitted = load().unwrap();
            let contract = admitted.external_execution[0].backend_contract();
            assert_eq!(contract.max_guest_package_regular_bytes, regular);
            assert_eq!(contract.max_guest_package_framed_bytes, framed);
        }
        body["max_guest_package_regular_bytes"] = Value::from(1_048_576_u64);
        body["max_guest_package_framed_bytes"] = Value::from(2_097_152_u64);
        for field in ["backend", "account", "capacity_group"] {
            let original = body[field].clone();
            body[field] = Value::String("other".into());
            write(&body);
            assert_ne!(
                load().unwrap().external_execution[0].capacity_owner(),
                binding.capacity_owner()
            );
            body[field] = original;
        }
        body["secret"] = Value::String("must-not-be-accepted".into());
        write(&body);
        assert!(load().is_err());
    }

    #[test]
    fn admission_retains_verified_bytes_after_source_replacement() {
        #[derive(Debug, Clone)]
        struct CheckSource {
            expected: std::sync::Arc<str>,
            signer: String,
        }
        impl super::super::CompiledNodeConfigItem for CheckSource {
            fn section_name(&self) -> &'static str {
                "routes"
            }
            fn admit(
                self: Box<Self>,
                _: &mut NodeConfigSnapshotBuilder,
                admission: &NodeConfigAdmission,
            ) -> Result<()> {
                assert_eq!(admission.signed_source, self.expected);
                assert_eq!(admission.signer_fingerprint, self.signer);
                assert_ne!(
                    fs::read_to_string(&admission.source_file)?,
                    self.expected.as_ref()
                );
                Ok(())
            }
        }
        let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .find(|p| p.join("bundles").is_dir())
            .unwrap()
            .to_path_buf();
        let trust = ryeos_engine::test_support::live_trust_store();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("current.yaml");
        fs::copy(
            workspace.join("bundles/ryeos-ui/.ryeos/node/routes/ui/session/current.yaml"),
            &path,
        )
        .unwrap();
        let original = fs::read_to_string(&path).unwrap();
        let expected_signer = ryeos_engine::item_resolution::parse_signature_header(
            &original,
            &ryeos_engine::contracts::SignatureEnvelope {
                prefix: "#".into(),
                suffix: None,
                after_shebang: false,
            },
        )
        .unwrap()
        .signer_fingerprint;
        let files = scan_yaml_files(dir.path(), false).unwrap();
        let verified = verify_and_parse(&files[0], dir.path(), "routes", &trust).unwrap();
        let check = CheckSource {
            expected: original.into(),
            signer: expected_signer,
        };
        fs::write(&path, "replaced after verification").unwrap();
        let mut builder = NodeConfigSnapshotBuilder::new(
            &[],
            CommandRegistrationAuthority {
                claim_rules: Vec::new(),
                system_source_caps: Vec::new(),
                bundle_source_caps: Default::default(),
            },
        )
        .unwrap();
        builder
            .admit(
                Box::new(check.clone()),
                &verified,
                &NodeConfigSource::Node {
                    command_registration_caps: Vec::new(),
                },
            )
            .unwrap();
        let replacement = dir.path().join("replacement.yaml");
        fs::write(&replacement, "atomic replacement after verification").unwrap();
        fs::rename(&replacement, &path).unwrap();
        builder
            .admit(
                Box::new(check),
                &verified,
                &NodeConfigSource::Node {
                    command_registration_caps: Vec::new(),
                },
            )
            .unwrap();
    }

    #[test]
    fn strip_signature_removes_signed_line() {
        let content = "# ryeos:signed:2026-01-01T00:00:00Z:abc123:sig456:fp789\npath: /foo\n";
        let stripped = strip_signature(content);
        assert!(stripped.starts_with("path: /foo"));
        assert!(!stripped.contains("ryeos:signed:"));
    }

    #[test]
    fn strip_signature_preserves_body() {
        let content = "# ryeos:signed:2026-01-01T00:00:00Z:abc:sig:fp\npath: /foo/bar\n";
        let stripped = strip_signature(content);
        let parsed: Value = serde_yaml::from_str(&stripped).unwrap();
        assert_eq!(parsed["path"], "/foo/bar");
    }

    fn make_record(name: &str, path: &str, source: &str) -> BundleRecord {
        BundleRecord {
            name: name.into(),
            lane: None,
            path: std::path::PathBuf::from(path),
            source_file: std::path::PathBuf::from(source),
        }
    }

    #[test]
    fn check_bundle_collisions_different_names_same_canonical_path_errors() {
        let records = vec![
            make_record(
                "alpha",
                "/var/lib/ryeos/bundles/core",
                "/etc/ryeos/.ryeos/node/bundles/alpha.yaml",
            ),
            make_record(
                "beta",
                "/var/lib/ryeos/bundles/core",
                "/etc/ryeos/.ryeos/node/bundles/beta.yaml",
            ),
        ];
        let err = check_bundle_collisions(&records).unwrap_err();
        let msg = format!("{}", err);
        assert!(msg.contains("duplicate canonical path"), "got: {}", msg);
        assert!(msg.contains("/var/lib/ryeos/bundles/core"), "got: {}", msg);
        assert!(msg.contains("alpha"), "got: {}", msg);
        assert!(msg.contains("beta"), "got: {}", msg);
    }

    #[test]
    fn check_bundle_collisions_same_name_errors() {
        let records = vec![
            make_record(
                "core",
                "/var/lib/ryeos/bundles/core-a",
                "/etc/ryeos/.ryeos/node/bundles/core.yaml",
            ),
            make_record(
                "core",
                "/var/lib/ryeos/bundles/core-b",
                "/etc/ryeos/.ryeos/node/bundles/core.yaml",
            ),
        ];
        let err = check_bundle_collisions(&records).unwrap_err();
        let msg = format!("{}", err);
        assert!(msg.contains("duplicate name"), "got: {}", msg);
        assert!(msg.contains("'core'"), "got: {}", msg);
    }

    #[test]
    fn check_bundle_collisions_different_names_different_paths_ok() {
        let records = vec![
            make_record(
                "core",
                "/var/lib/ryeos/bundles/core",
                "/etc/ryeos/.ryeos/node/bundles/core.yaml",
            ),
            make_record(
                "knowledge",
                "/var/lib/ryeos/bundles/knowledge",
                "/etc/ryeos/.ryeos/node/bundles/knowledge.yaml",
            ),
        ];
        check_bundle_collisions(&records).unwrap();
    }

    #[test]
    fn check_bundle_collisions_empty_ok() {
        check_bundle_collisions(&[]).unwrap();
    }

    // ── Recursive scan tests ──────────────────────────────────────────

    #[test]
    fn scan_yaml_files_recursive_finds_nested_files() {
        let dir = tempfile::tempdir().unwrap();
        let routes_dir = dir.path().join("routes");
        let ui_dir = routes_dir.join("ui");
        let ryeos_dir = ui_dir.join("ryeos-ui");
        fs::create_dir_all(&ryeos_dir).unwrap();

        // Flat file
        fs::write(routes_dir.join("health.yaml"), "id: health").unwrap();
        // Nested one level
        fs::write(ui_dir.join("index.yaml"), "id: ui.index").unwrap();
        // Nested two levels
        fs::write(
            ryeos_dir.join("dimension-get.yaml"),
            "id: ui.ryeos.dimension-get",
        )
        .unwrap();
        // Hidden file (should be found — no hidden filtering)
        fs::write(routes_dir.join(".hidden.yaml"), "id: hidden").unwrap();

        let files = scan_yaml_files_recursive(&routes_dir).unwrap();
        let names: Vec<String> = files
            .iter()
            .map(|f| f.path().file_name().unwrap().to_string_lossy().to_string())
            .collect();

        // Sorted: .hidden.yaml, health.yaml, then ui/index.yaml, ui/ryeos-ui/dimension-get.yaml
        assert_eq!(names.len(), 4, "expected 4 yaml files, got: {:?}", names);
        assert!(names.contains(&".hidden.yaml".to_string()));
        assert!(names.contains(&"health.yaml".to_string()));
        assert!(names.contains(&"dimension-get.yaml".to_string()));
        assert!(names.contains(&"index.yaml".to_string()));

        // Verify deterministic order: depth-first, sorted at each level
        // Level 1: .hidden.yaml, health.yaml, ui/
        //   Level 2: ui/index.yaml, ui/ryeos-ui/dimension-get.yaml
        assert_eq!(names[0], ".hidden.yaml");
        assert_eq!(names[1], "health.yaml");
        assert_eq!(names[2], "index.yaml");
        assert_eq!(names[3], "dimension-get.yaml");
    }

    #[test]
    fn scan_yaml_files_recursive_empty_dir() {
        let dir = tempfile::tempdir().unwrap();
        let files = scan_yaml_files_recursive(dir.path()).unwrap();
        assert!(files.is_empty());
    }

    #[test]
    fn scan_yaml_files_recursive_rejects_symlink_dir() {
        let dir = tempfile::tempdir().unwrap();
        let routes_dir = dir.path().join("routes");
        fs::create_dir_all(&routes_dir).unwrap();

        // Create a symlinked subdirectory
        let link_target = routes_dir.join("symlinked_subdir");
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), &link_target).unwrap();

        assert!(scan_yaml_files_recursive(&routes_dir).is_err());
    }

    #[test]
    fn scan_yaml_files_rejects_symlink_file() {
        let dir = tempfile::tempdir().unwrap();
        let routes_dir = dir.path().join("routes");
        fs::create_dir_all(&routes_dir).unwrap();

        // Create a real target file
        let target = dir.path().join("target.yaml");
        fs::write(&target, "id: target").unwrap();

        // Create a symlink to it inside routes dir
        let link = routes_dir.join("evil.yaml");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(scan_yaml_files_recursive(&routes_dir).is_err());
    }

    #[test]
    fn scan_yaml_files_recursive_rejects_non_yaml_entries() {
        let dir = tempfile::tempdir().unwrap();
        let routes_dir = dir.path().join("routes");
        fs::create_dir_all(&routes_dir).unwrap();
        fs::write(routes_dir.join("README.md"), "not yaml").unwrap();

        assert!(scan_yaml_files_recursive(&routes_dir).is_err());
    }

    #[test]
    fn scan_yaml_files_deterministic_order() {
        let dir = tempfile::tempdir().unwrap();
        let routes_dir = dir.path().join("routes");
        fs::create_dir_all(&routes_dir).unwrap();

        // Create files in non-alphabetical order
        fs::write(routes_dir.join("zebra.yaml"), "").unwrap();
        fs::write(routes_dir.join("alpha.yaml"), "").unwrap();
        fs::write(routes_dir.join("middle.yaml"), "").unwrap();

        let files = scan_yaml_files_recursive(&routes_dir).unwrap();
        let names: Vec<String> = files
            .iter()
            .map(|f| f.path().file_name().unwrap().to_string_lossy().to_string())
            .collect();

        assert_eq!(names, vec!["alpha.yaml", "middle.yaml", "zebra.yaml"]);
    }

    #[test]
    fn scan_yaml_files_nested_deterministic_order() {
        let dir = tempfile::tempdir().unwrap();
        let routes_dir = dir.path().join("routes");
        let api_dir = routes_dir.join("api");
        let ui_dir = routes_dir.join("ui");
        let ryeos_dir = ui_dir.join("ryeos-ui");
        fs::create_dir_all(&ryeos_dir).unwrap();
        fs::create_dir_all(&api_dir).unwrap();

        // api/a.yaml (alphabetically before ui/)
        fs::write(api_dir.join("a.yaml"), "").unwrap();
        // ui/aaa.yaml (alphabetically before ui/ryeos-ui/)
        fs::write(ui_dir.join("aaa.yaml"), "").unwrap();
        // ui/ryeos-ui/c.yaml (deeper under ui/)
        fs::write(ryeos_dir.join("c.yaml"), "").unwrap();

        let files = scan_yaml_files_recursive(&routes_dir).unwrap();
        let relative: Vec<String> = files
            .iter()
            .map(|f| {
                f.path()
                    .strip_prefix(&routes_dir)
                    .unwrap()
                    .to_string_lossy()
                    .to_string()
            })
            .collect();

        // api/ sorts before ui/
        // Within ui/: aaa.yaml sorts before RyeOS UI/ (a < c)
        // So order is: api/a.yaml, ui/aaa.yaml, ui/ryeos-ui/c.yaml
        assert_eq!(
            relative,
            vec![
                "api/a.yaml".to_string(),
                "ui/aaa.yaml".to_string(),
                "ui/ryeos-ui/c.yaml".to_string(),
            ]
        );
    }

    // ── Section invariant tests (new: under-section-root) ─────────────

    #[test]
    fn section_invariant_nested_file_under_correct_section() {
        let dir = tempfile::tempdir().unwrap();
        let routes_dir = dir.path().join("routes");
        let ryeos_dir = routes_dir.join("ui").join("ryeos-ui");
        fs::create_dir_all(&ryeos_dir).unwrap();

        let file = ryeos_dir.join("dimension-get.yaml");
        fs::write(&file, "id: ui.ryeos.dimension-get").unwrap();

        let body: Value = serde_yaml::from_str(&fs::read_to_string(&file).unwrap()).unwrap();

        // File is under routes/; section identity comes from containment.
        assert!(file.starts_with(&routes_dir));
        assert_eq!(
            body.get("id").and_then(|v| v.as_str()),
            Some("ui.ryeos.dimension-get")
        );
    }

    #[test]
    fn section_invariant_wrong_section_in_nested_dir() {
        let dir = tempfile::tempdir().unwrap();
        let routes_dir = dir.path().join("routes");
        let nested = routes_dir.join("aliased");
        fs::create_dir_all(&nested).unwrap();

        let file = nested.join("evil.yaml");
        // Legacy structural fields are no longer allowed in node YAML; section
        // identity comes from the containing directory.
        fs::write(&file, "section: aliases").unwrap();

        let body: Value = serde_yaml::from_str(&fs::read_to_string(&file).unwrap()).unwrap();

        assert!(file.starts_with(&routes_dir));
        assert!(body.get("section").is_some());
    }

    #[test]
    fn load_full_loads_real_ryeos_ui_bundle_nested_routes() {
        let workspace = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .find(|p| p.join("bundles").is_dir())
            .expect("workspace root with bundles/ directory")
            .to_path_buf();
        let trust_store = ryeos_engine::test_support::live_trust_store();

        let system = temp_system_with_command_registration_policy(&workspace);
        let ryeos_ui = temp_bundle_with_node_section(&workspace.join("bundles/ryeos-ui"), "routes");
        let bundles = vec![BundleRecord {
            name: "ryeos-ui".into(),
            lane: None,
            path: ryeos_ui.path().to_path_buf(),
            source_file: workspace.join("bundles/core/.ryeos/node/bundles/ryeos-ui.yaml"),
        }];
        let command_policy = command_policy([("ryeos-ui", Vec::new())]);

        let loader = NodeConfigLoader {
            app_root: system.path(),
            trust_store: &trust_store,
        };
        let snapshot = loader
            .load_full(
                &NodeConfigTable::new(),
                &bundles,
                &command_policy,
                &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
            )
            .expect("load full node config with RyeOS UI bundle");

        let nested_route = snapshot
            .routes
            .iter()
            .find(|route| route.path == "/ui/api/session/current")
            .expect("RyeOS UI session route should load from nested route directory");
        assert!(
            nested_route
                .source_file
                .ends_with(".ryeos/node/routes/ui/session/current.yaml"),
            "route source should preserve nested path, got {}",
            nested_route.source_file.display()
        );
        assert!(
            snapshot.routes.iter().any(|route| route.path == "/ui"),
            "moved RyeOS UI bundle should still provide base UI route"
        );
        assert!(
            snapshot
                .routes
                .iter()
                .all(|route| route.path != "/ui/api/items/effective"
                    && !route.path.starts_with("/ui/api/ryeos-ui/")),
            "UI reads are reachable only through seat dispatch, not direct signed routes"
        );
        assert!(
            snapshot
                .routes
                .iter()
                .any(|route| route.path == "/ui/api/invocations/dispatch"),
            "browser-session invocation route should load from nested route directory"
        );
    }

    /// Writes one node-signed item for each case and loads the node config.
    struct RetiredFixture {
        system: tempfile::TempDir,
        trust: ryeos_engine::trust::TrustStore,
        identity: ryeos_node_runtime::identity::NodeIdentity,
    }

    impl RetiredFixture {
        fn new() -> Self {
            let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .ancestors()
                .find(|p| p.join("bundles").is_dir())
                .unwrap()
                .to_path_buf();
            let system = temp_system_with_command_registration_policy(&workspace);
            let identity = ryeos_node_runtime::identity::NodeIdentity::load(
                &system.path().join(".ryeos/node/identity/private_key.pem"),
            )
            .unwrap();
            Self {
                system,
                trust: ryeos_engine::test_support::live_trust_store(),
                identity,
            }
        }

        fn write(&self, section: &str, id: &str, body: &Value) -> PathBuf {
            let dir = self.system.path().join(".ryeos/node").join(section);
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join(format!("{id}.yaml"));
            fs::write(
                &path,
                ryeos_node_runtime::node_document::render_signed_item(
                    section,
                    id,
                    body,
                    &self.identity,
                )
                .unwrap(),
            )
            .unwrap();
            path
        }

        fn load(&self) -> Result<NodeConfigSnapshot> {
            NodeConfigLoader {
                app_root: self.system.path(),
                trust_store: &self.trust,
            }
            .load_full(
                &NodeConfigTable::new(),
                &[],
                &command_policy([]),
                &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
            )
        }
    }

    fn placement_body(schema: u64) -> Value {
        let mut body = super::super::sections::external_execution::RetainedExternalExecutionBinding::test_fixture_document_value();
        body["schema"] = Value::from(schema);
        body
    }

    #[test]
    fn retired_schema_binding_is_set_aside_with_its_signature_verified() {
        use super::super::sections::{
            external_execution, runtime_snapshot_production, runtime_snapshot_qualification,
        };
        let fixture = RetiredFixture::new();
        // Old shape: no `required` on the network inputs, so it cannot decode.
        let mut old = placement_body(19);
        old["provider_network_inputs"] = serde_json::json!({"inputs": [{"unknown_old": true}]});
        fixture.write(external_execution::SECTION_NAME, "old-placement", &old);
        fixture.write(
            runtime_snapshot_production::SECTION_NAME,
            "old-producer",
            &serde_json::json!({"kind": "node", "schema": 1, "protocol": "any"}),
        );
        fixture.write(
            runtime_snapshot_qualification::SECTION_NAME,
            "old-qualification",
            &serde_json::json!({"kind": "node", "schema": 5, "protocol": "any"}),
        );
        let snapshot = fixture.load().unwrap();
        assert!(snapshot.external_execution.is_empty());
        assert!(snapshot.runtime_snapshot_production.is_empty());
        assert!(snapshot.runtime_snapshot_qualification.is_empty());
        let mut stale = snapshot
            .stale_bindings
            .iter()
            .map(|binding| {
                (
                    binding.section.as_str(),
                    binding.id.as_str(),
                    binding.schema,
                )
            })
            .collect::<Vec<_>>();
        stale.sort();
        assert_eq!(
            stale,
            [
                ("external_execution", "old-placement", 19),
                ("runtime_snapshot_production", "old-producer", 1),
                ("runtime_snapshot_qualification", "old-qualification", 5),
            ]
        );
        assert!(
            snapshot.stale_bindings[0]
                .fix()
                .contains("compose it again")
        );
        // Every retired item is also reported as a typed refusal on demand.
        let refusal = snapshot.absent_binding_error(
            external_execution::SECTION_NAME,
            Some("old-placement"),
            "absent",
        );
        let refusal = refusal
            .downcast_ref::<super::super::coherence::StaleBindingRefusal>()
            .expect("typed retired-binding refusal");
        assert_eq!(
            refusal.code(),
            super::super::coherence::BINDING_RETIRED_SCHEMA
        );
        assert!(refusal.to_string().contains("old-placement"));
        assert!(refusal.to_string().contains("retire and compose again"));
        // An id that is not stale stays a plain absence.
        let plain = snapshot.absent_binding_error(
            external_execution::SECTION_NAME,
            Some("other"),
            "absent",
        );
        assert!(
            plain
                .downcast_ref::<super::super::coherence::StaleBindingRefusal>()
                .is_none()
        );
    }

    #[test]
    fn retired_schema_with_a_bad_signature_is_still_fatal() {
        use super::super::sections::external_execution::SECTION_NAME;
        let fixture = RetiredFixture::new();
        let path = fixture.write(SECTION_NAME, "tampered", &placement_body(19));
        fixture.load().unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("schema: 19"), "{text}");
        fs::write(&path, text.replace("schema: 19", "schema: 18")).unwrap();
        let error = fixture.load().unwrap_err();
        assert!(
            format!("{error:#}").contains("failed to verify node config item"),
            "{error:#}"
        );
    }

    #[test]
    fn current_schema_decode_errors_and_unlisted_schemas_stay_fatal() {
        use super::super::sections::external_execution::SECTION_NAME;
        let fixture = RetiredFixture::new();
        let mut missing = placement_body(20);
        missing.as_object_mut().unwrap().remove("account");
        let path = fixture.write(SECTION_NAME, "primary", &missing);
        let error = fixture.load().unwrap_err();
        assert!(
            format!("{error:#}").contains("invalid external placement binding"),
            "{error:#}"
        );
        // A schema number outside the closed retired list is not skipped.
        fixture.write(SECTION_NAME, "primary", &placement_body(16));
        let error = fixture.load().unwrap_err();
        assert!(
            error.chain().any(|cause| cause
                .downcast_ref::<super::super::coherence::BindingSchemaUnsupported>()
                .is_some()),
            "{error:#}"
        );
        fs::remove_file(path).unwrap();
        fixture.write(SECTION_NAME, "primary", &placement_body(20));
        let snapshot = fixture.load().unwrap();
        assert_eq!(snapshot.external_execution.len(), 1);
        assert!(snapshot.stale_bindings.is_empty());
    }

    fn temp_system_with_command_registration_policy(
        workspace: &std::path::Path,
    ) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let identity_dir = dir.path().join(".ryeos/node/identity");
        fs::create_dir_all(&identity_dir).unwrap();
        fs::copy(
            workspace.join(".dev-keys/PUBLISHER_DEV.pem"),
            identity_dir.join("private_key.pem"),
        )
        .unwrap();
        dir
    }

    fn command_policy<const N: usize>(
        bundles: [(&str, Vec<String>); N],
    ) -> CommandRegistrationAuthority {
        CommandRegistrationAuthority {
            claim_rules: Vec::new(),
            system_source_caps: Vec::new(),
            bundle_source_caps: bundles
                .into_iter()
                .map(|(name, caps)| (name.to_owned(), caps))
                .collect(),
        }
    }

    fn temp_bundle_with_node_section(bundle: &std::path::Path, section: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let source = bundle.join(".ryeos/node").join(section);
        let target = dir.path().join(".ryeos/node").join(section);
        copy_dir_recursive_for_test(&source, &target);
        dir
    }

    fn copy_dir_recursive_for_test(source: &std::path::Path, target: &std::path::Path) {
        fs::create_dir_all(target).unwrap();
        for entry in fs::read_dir(source).unwrap() {
            let entry = entry.unwrap();
            let source_path = entry.path();
            let target_path = target.join(entry.file_name());
            if source_path.is_dir() {
                copy_dir_recursive_for_test(&source_path, &target_path);
            } else {
                fs::copy(&source_path, &target_path).unwrap();
            }
        }
    }

    fn load_one_bundle(
        bundle_name: &str,
        section: &str,
        policy: &CommandRegistrationAuthority,
    ) -> Result<NodeConfigSnapshot> {
        let workspace = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .find(|p| p.join("bundles").is_dir())
            .expect("workspace root with bundles/ directory")
            .to_path_buf();
        let trust_store = ryeos_engine::test_support::live_trust_store();
        let system = temp_system_with_command_registration_policy(&workspace);
        let bundle =
            temp_bundle_with_node_section(&workspace.join("bundles").join(bundle_name), section);
        let bundles = vec![BundleRecord {
            name: bundle_name.into(),
            lane: None,
            path: bundle.path().to_path_buf(),
            source_file: system
                .path()
                .join(format!(".ryeos/node/bundles/{bundle_name}.yaml")),
        }];
        NodeConfigLoader {
            app_root: system.path(),
            trust_store: &trust_store,
        }
        .load_full(
            &NodeConfigTable::new(),
            &bundles,
            policy,
            &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        )
    }

    #[test]
    fn an_unnamed_bundle_without_commands_loads() {
        let snapshot = load_one_bundle("ryeos-ui", "routes", &command_policy([]))
            .expect("an unnamed bundle with no command registration loads");
        assert!(snapshot.commands.is_empty());
        assert!(snapshot.routes.iter().any(|route| route.path == "/ui"));
    }

    #[test]
    fn an_unnamed_bundle_with_a_command_is_refused_typed_and_loads_nothing() {
        let error = load_one_bundle("knowledge", "commands", &command_policy([]))
            .expect_err("an unnamed bundle must not register a command");
        let typed = error
            .downcast_ref::<UnnamedBundleCommand>()
            .unwrap_or_else(|| panic!("not the typed refusal: {error:#}"));
        assert_eq!(typed.bundle, "knowledge");
        let text = error.to_string();
        assert!(text.contains("bundle_command_registration_not_authorized"));
        assert!(text.contains("ryeos node policy-apply command_registration"));
    }

    fn load_knowledge_with_publisher(
        publisher: &str,
        grant_publisher: Option<&str>,
    ) -> Result<NodeConfigSnapshot> {
        let workspace = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .find(|p| p.join("bundles").is_dir())
            .expect("workspace root with bundles/ directory")
            .to_path_buf();
        let trust_store = ryeos_engine::test_support::live_trust_store();
        let system = temp_system_with_command_registration_policy(&workspace);
        let bundle =
            temp_bundle_with_node_section(&workspace.join("bundles").join("knowledge"), "commands");
        if let Some(grant_publisher) = grant_publisher {
            let identity = ryeos_node_runtime::identity::NodeIdentity::load(
                &system.path().join(".ryeos/node/identity/private_key.pem"),
            )
            .unwrap();
            crate::command_registration_grant::write_grant(
                system.path(),
                identity.signing_key(),
                &crate::command_registration_grant::CommandRegistrationGrant {
                    schema: crate::command_registration_grant::GRANT_SCHEMA.to_owned(),
                    nonce: "1".repeat(32),
                    bundle: "knowledge".to_owned(),
                    publisher: format!("fp:{grant_publisher}"),
                    caps: vec!["ryeos.register.command.root.knowledge".to_owned()],
                    granted_by: format!("fp:{}", "9".repeat(64)),
                    request_digest: "cd".repeat(32),
                    request_document_digest: None,
                },
            )
            .unwrap();
        }
        let bundles = vec![BundleRecord {
            name: "knowledge".into(),
            lane: Some(ryeos_engine::trust::BundleLane::publication(
                publisher,
                "b".repeat(64),
                "c".repeat(64),
                "1.0.0",
            )),
            path: bundle.path().to_path_buf(),
            source_file: system.path().join(".ryeos/node/bundles/knowledge.yaml"),
        }];
        NodeConfigLoader {
            app_root: system.path(),
            trust_store: &trust_store,
        }
        .load_full(
            &NodeConfigTable::new(),
            &bundles,
            &command_policy([]),
            &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        )
    }

    #[test]
    fn a_command_bundle_with_a_live_grant_loads_and_one_without_is_refused() {
        let publisher = "a".repeat(64);
        let snapshot = load_knowledge_with_publisher(&publisher, Some(&publisher))
            .expect("a live grant from the bundle's publisher names it");
        assert!(!snapshot.commands.is_empty());

        let error = load_knowledge_with_publisher(&publisher, None)
            .expect_err("no policy entry and no grant is still refused");
        assert!(error.downcast_ref::<UnnamedBundleCommand>().is_some());

        let other = "d".repeat(64);
        let error = load_knowledge_with_publisher(&publisher, Some(&other))
            .expect_err("a grant for another publisher is void");
        assert!(error.downcast_ref::<UnnamedBundleCommand>().is_some());
    }

    #[test]
    fn a_named_bundle_registers_commands_as_before() {
        for caps in [Vec::new(), vec!["ryeos.register.command.*".to_owned()]] {
            let snapshot = load_one_bundle(
                "knowledge",
                "commands",
                &command_policy([("knowledge", caps)]),
            )
            .expect("a named bundle loads its commands");
            assert!(!snapshot.commands.is_empty());
        }
    }

    #[test]
    fn command_registration_caps_follow_policy_and_registration_not_bundle_name() {
        let system = std::path::PathBuf::from("/system");
        let mut policy = command_policy([
            ("core", Vec::new()),
            (
                "knowledge",
                vec!["ryeos.register.command.root.knowledge".into()],
            ),
        ]);
        policy.system_source_caps = vec!["ryeos.register.command.root.execute".into()];
        let core = BundleRecord {
            name: "core".into(),
            lane: None,
            path: std::path::PathBuf::from("/system/.ryeos/bundles/core"),
            source_file: std::path::PathBuf::from("/system/.ryeos/node/bundles/core.yaml"),
        };
        let knowledge = BundleRecord {
            name: "knowledge".into(),
            lane: None,
            path: std::path::PathBuf::from("/system/.ryeos/bundles/knowledge"),
            source_file: std::path::PathBuf::from("/system/.ryeos/node/bundles/knowledge.yaml"),
        };

        assert_eq!(
            system_scan_root(&system, &policy)
                .source
                .command_provenance()
                .unwrap()
                .command_registration_caps,
            vec!["ryeos.register.command.root.execute"]
        );
        assert_eq!(
            bundle_scan_root(&core, &policy, &Default::default())
                .unwrap()
                .source
                .command_provenance()
                .unwrap()
                .command_registration_caps,
            Vec::<String>::new()
        );
        assert_eq!(
            bundle_scan_root(&knowledge, &policy, &Default::default())
                .unwrap()
                .source
                .command_provenance()
                .unwrap()
                .command_registration_caps,
            vec!["ryeos.register.command.root.knowledge"]
        );
    }

    /// A node root plus an installed bundle whose command files are written
    /// here and signed with the node's own key, which the test trust store
    /// trusts. Each command claims its own root and the policy gives each
    /// root its own required cap, so the caps a bundle holds decide which
    /// commands register.
    struct GrantRig {
        system: tempfile::TempDir,
        bundle: tempfile::TempDir,
        key: lillux::crypto::SigningKey,
    }

    const RIG_BUNDLE: &str = "demo";

    fn rig_policy(named: &[(&str, &[&str])]) -> CommandRegistrationAuthority {
        let rule = |root: &str, cap: &str| ryeos_runtime::CommandRegistrationRule {
            claim: ryeos_runtime::CommandRegistrationClaimPattern {
                kind: "command.root".into(),
                value: root.into(),
            },
            required_caps: vec![cap.into()],
        };
        CommandRegistrationAuthority {
            claim_rules: vec![rule("alpha", "cap.a"), rule("beta", "cap.b")],
            system_source_caps: Vec::new(),
            bundle_source_caps: named
                .iter()
                .map(|(name, caps)| {
                    (
                        (*name).to_owned(),
                        caps.iter().map(|cap| (*cap).to_owned()).collect(),
                    )
                })
                .collect(),
        }
    }

    impl GrantRig {
        fn new() -> Self {
            let workspace = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .ancestors()
                .find(|p| p.join("bundles").is_dir())
                .expect("workspace root with bundles/ directory")
                .to_path_buf();
            let system = temp_system_with_command_registration_policy(&workspace);
            let identity = ryeos_node_runtime::identity::NodeIdentity::load(
                &system.path().join(".ryeos/node/identity/private_key.pem"),
            )
            .unwrap();
            let key = identity.signing_key().clone();
            let bundle = tempfile::tempdir().unwrap();
            let commands = bundle.path().join(".ryeos/node/commands");
            fs::create_dir_all(&commands).unwrap();
            for root in ["alpha", "beta"] {
                let body = format!(
                    "tokens:\n- {root}\ndescription: demo command\ndispatch:\n  kind: execute_ref\n  execute: service:commands/dispatch\n"
                );
                let signed = lillux::signature::sign_content(&body, &key, "#", None);
                fs::write(commands.join(format!("{root}.yaml")), signed).unwrap();
            }
            Self {
                system,
                bundle,
                key,
            }
        }

        fn records(&self, publisher: &str) -> Vec<BundleRecord> {
            vec![BundleRecord {
                name: RIG_BUNDLE.into(),
                lane: Some(ryeos_engine::trust::BundleLane::publication(
                    publisher,
                    "b".repeat(64),
                    "c".repeat(64),
                    "1.0.0",
                )),
                path: self.bundle.path().to_path_buf(),
                source_file: self
                    .system
                    .path()
                    .join(format!(".ryeos/node/bundles/{RIG_BUNDLE}.yaml")),
            }]
        }

        fn grant(&self, publisher: &str, caps: &[&str], nonce: char) -> String {
            crate::command_registration_grant::write_grant(
                self.system.path(),
                &self.key,
                &crate::command_registration_grant::CommandRegistrationGrant {
                    schema: crate::command_registration_grant::GRANT_SCHEMA.to_owned(),
                    nonce: nonce.to_string().repeat(32),
                    bundle: RIG_BUNDLE.to_owned(),
                    publisher: format!("fp:{publisher}"),
                    caps: caps.iter().map(|cap| (*cap).to_owned()).collect(),
                    granted_by: format!("fp:{}", "9".repeat(64)),
                    request_digest: "cd".repeat(32),
                    request_document_digest: None,
                },
            )
            .unwrap()
        }

        fn revoke(&self, grant_id: &str) {
            crate::command_registration_grant::revoke_grant(
                self.system.path(),
                &self.key,
                grant_id,
                &format!("fp:{}", "9".repeat(64)),
                "withdrawn",
                "2026-12-01T00:00:00Z",
            )
            .unwrap();
        }

        /// Load as a start does: history from the store, bundle recorded
        /// under `publisher`.
        fn load(
            &self,
            policy: &CommandRegistrationAuthority,
            publisher: &str,
        ) -> Result<(NodeConfigSnapshot, Vec<ExcludedCommand>)> {
            let trust_store = ryeos_engine::test_support::live_trust_store();
            NodeConfigLoader {
                app_root: self.system.path(),
                trust_store: &trust_store,
            }
            .load_full(
                &NodeConfigTable::new(),
                &self.records(publisher),
                policy,
                &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
            )
            .and_then(|snapshot| {
                let history = crate::command_registration_grant::load_grant_history(
                    self.system.path(),
                    &self.key.verifying_key(),
                )?;
                let (again, excluded) = NodeConfigLoader {
                    app_root: self.system.path(),
                    trust_store: &trust_store,
                }
                .load_full_reporting(
                    &NodeConfigTable::new(),
                    &self.records(publisher),
                    policy,
                    &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
                    &history,
                )?;
                assert_eq!(snapshot.commands.len(), again.commands.len());
                Ok((again, excluded))
            })
        }
    }

    fn command_names(snapshot: &NodeConfigSnapshot) -> Vec<String> {
        let mut names: Vec<String> = snapshot.commands.iter().map(|c| c.name.clone()).collect();
        names.sort();
        names
    }

    #[test]
    fn an_offline_revoke_then_a_good_start_excludes_the_command() {
        let rig = GrantRig::new();
        let publisher = "a".repeat(64);
        let id = rig.grant(&publisher, &["cap.a", "cap.b"], '1');
        let policy = rig_policy(&[]);
        let (snapshot, excluded) = rig.load(&policy, &publisher).unwrap();
        assert_eq!(command_names(&snapshot), vec!["alpha", "beta"]);
        assert!(excluded.is_empty());

        rig.revoke(&id);
        let (snapshot, excluded) = rig
            .load(&policy, &publisher)
            .expect("a revoke with the commands still shipped loads");
        assert!(snapshot.commands.is_empty());
        assert_eq!(excluded.len(), 2);
        for entry in &excluded {
            assert_eq!(entry.code, "bundle_command_registration_revoked");
            assert_eq!(entry.bundle, RIG_BUNDLE);
            assert_eq!(entry.grant_ids, vec![id.clone()]);
        }
    }

    #[test]
    fn a_publisher_change_void_then_a_good_start_excludes_the_command() {
        let rig = GrantRig::new();
        let id = rig.grant(&"a".repeat(64), &["cap.a", "cap.b"], '1');
        let (snapshot, excluded) = rig
            .load(&rig_policy(&[]), &"d".repeat(64))
            .expect("a void grant with the commands still shipped loads");
        assert!(snapshot.commands.is_empty());
        let names: Vec<_> = excluded.iter().map(|e| e.command.clone()).collect();
        assert_eq!(names, vec!["alpha", "beta"]);
        assert!(excluded.iter().all(|e| e.grant_ids == vec![id.clone()]));
    }

    #[test]
    fn a_partly_named_bundle_loses_only_the_revoked_grants_commands() {
        let rig = GrantRig::new();
        let publisher = "a".repeat(64);
        let id = rig.grant(&publisher, &["cap.b"], '1');
        let policy = rig_policy(&[(RIG_BUNDLE, &["cap.a"])]);
        let (snapshot, _) = rig.load(&policy, &publisher).unwrap();
        assert_eq!(command_names(&snapshot), vec!["alpha", "beta"]);

        rig.revoke(&id);
        let (snapshot, excluded) = rig.load(&policy, &publisher).unwrap();
        assert_eq!(command_names(&snapshot), vec!["alpha"]);
        assert_eq!(excluded.len(), 1);
        assert_eq!(excluded[0].command, "beta");
        assert_eq!(excluded[0].missing_cap, "cap.b");
    }

    #[test]
    fn a_bundle_never_named_and_never_granted_is_still_refused() {
        let rig = GrantRig::new();
        let error = rig
            .load(&rig_policy(&[]), &"a".repeat(64))
            .expect_err("no policy entry and no grant history refuses the whole load");
        assert!(error.downcast_ref::<UnnamedBundleCommand>().is_some());
    }

    #[test]
    fn a_forged_or_unsigned_tombstone_is_never_grant_history() {
        let rig = GrantRig::new();
        let publisher = "a".repeat(64);
        let revoked =
            crate::command_registration_grant::grants_dir(rig.system.path()).join("revoked");
        fs::create_dir_all(&revoked).unwrap();
        let id = "e".repeat(64);
        let body = format!(
            "{{\"schema_version\":1,\"grant_id\":\"{id}\",\"revoked_at\":\"2026-12-01T00:00:00Z\",\"revoked_by\":\"fp:{}\",\"reason\":\"x\"}}",
            "9".repeat(64)
        );
        // Unsigned.
        fs::write(revoked.join(format!("{id}.json")), &body).unwrap();
        assert!(rig.load(&rig_policy(&[]), &publisher).is_err());
        // Signed by a key that is not the node's.
        let forger = lillux::crypto::SigningKey::from_bytes(&[7; 32]);
        fs::write(
            revoked.join(format!("{id}.json")),
            lillux::signature::sign_content(&body, &forger, "#", None),
        )
        .unwrap();
        assert!(
            rig.load(&rig_policy(&[]), &publisher).is_err(),
            "a forged tombstone must not turn the refusal into a partial load"
        );
    }
}
