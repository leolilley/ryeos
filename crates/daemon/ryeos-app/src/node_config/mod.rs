//! Node-config: daemon-consumed control-plane configuration items.
//!
//! `kind: node` items are signed YAML files at `.ryeos/node/<section>/...`.
//! The first path segment under `.ryeos/node` selects the section handler; the
//! section is loader-owned structure, not YAML payload.
//!
//! Section directories (routes, commands) support recursive subfolders:
//!
//!   .ryeos/node/routes/ui/session/current.yaml
//!   .ryeos/node/routes/ui/session/seat/open.yaml
//!   .ryeos/node/commands/web.yaml
//!
//! The `bundles` section remains flat (no subdirectories).
//!
//! The daemon loads node-config at startup in two phases:
//! - **Phase 1 (bootstrap):** load only the `bundles` section from
//!   `app_root` to determine effective bundle roots.
//! - **Phase 2 (full pass):** build the engine with effective roots, then
//!   scan all sections from all sources (recursive for routes/commands).
//!
//! Trust model: signed-required, fail-closed. Unsigned, tampered, or
//! untrusted-signer items are startup errors.

pub mod coherence;
pub mod loader;
pub mod recompose;
pub mod retire;
pub mod sections;

use ryeos_node_runtime::node_config_source::{BundleRecord, NodeItemContext};
use std::collections::BTreeSet;

use crate::node_config::sections::command::CommandRecord;
use ryeos_engine::route_raw::RawRouteSpec;

/// Which sources a section scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeConfigSourceScope {
    /// Only `app_root`.
    /// Used by the `bundles` section so bundles can't self-register.
    AppRootOnly,
    /// `app_root` + all effective bundle roots.
    /// Used by sections like `routes` and `commands` that bundles can contribute to.
    AppRootAndBundleRoots,
}

/// When a registered section participates in node-config loading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionLoadPhase {
    /// Establishes the exact installed bundle generation used by every later
    /// scan. This is the first bootstrap boundary.
    BundleBootstrap,
    /// Loaded by the generic full-section pass.
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionTraversal {
    Flat,
    Recursive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionSignerPolicy {
    Trusted,
    CurrentNode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionCardinality {
    Any,
    AtLeastOne,
    AtMostOne,
    ExactlyOne,
}

/// Closed loading contract owned by the section compiler rather than the
/// filesystem walker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionLoadSpec {
    pub phase: SectionLoadPhase,
    pub traversal: SectionTraversal,
    pub signer: SectionSignerPolicy,
    pub cardinality: SectionCardinality,
}

/// A single parsed bundle registration record.
/// Immutable snapshot of all node-config sections loaded at startup.
#[derive(Debug, Clone)]
pub struct NodeConfigSnapshot {
    pub external_execution: Vec<sections::external_execution::InstalledExternalExecutionBinding>,
    pub runtime_snapshot_production:
        Vec<sections::runtime_snapshot_production::InstalledRuntimeSnapshotProductionBinding>,
    pub guest_runtime_materialization:
        Vec<sections::guest_runtime_materialization::InstalledGuestRuntimeMaterializationBinding>,
    pub runtime_snapshot_qualification:
        Vec<sections::runtime_snapshot_qualification::InstalledRuntimeSnapshotQualificationBinding>,
    /// All registered bundle records, in load order.
    pub bundles: Vec<BundleRecord>,
    /// All loaded route specifications, in load order.
    pub routes: Vec<RawRouteSpec>,
    /// All loaded command definitions.
    pub commands: Vec<CommandRecord>,
    /// Installed binding files set aside undecoded because they are signed
    /// under a retired schema (signature verified, nothing admitted).
    pub stale_bindings: Vec<coherence::StaleBinding>,
    /// Command items of installed bundles that no admission record lists:
    /// seen, verified and set aside, so they register nothing.
    pub unadmitted_commands: Vec<UnadmittedCommand>,
}

/// The typed code of a command item an install never admitted.
pub const BUNDLE_COMMAND_NOT_ADMITTED: &str = "bundle_command_not_admitted";

/// One command item of an installed bundle that was not admitted.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct UnadmittedCommand {
    pub bundle: String,
    pub item: String,
    /// The tokens the command would be typed with.
    pub tokens: Vec<String>,
    /// The capabilities the item's claims need to be admitted.
    pub required_caps: Vec<String>,
    pub file: String,
    /// The digest of the item's signed bytes, the one an admission record
    /// would list.
    pub digest: String,
}

impl UnadmittedCommand {
    pub fn code(&self) -> &'static str {
        BUNDLE_COMMAND_NOT_ADMITTED
    }

    pub fn fix(&self) -> String {
        format!(
            "install or re-admit bundle `{}` as an identity that holds {}",
            self.bundle,
            if self.required_caps.is_empty() {
                "the install capability".to_owned()
            } else {
                self.required_caps.join(", ")
            }
        )
    }

    /// Whether `typed` starts with this command's tokens, the way a
    /// registered command resolves.
    pub fn is_typed_as(&self, typed: &[String]) -> bool {
        !self.tokens.is_empty() && typed.starts_with(&self.tokens)
    }

    /// What help and dispatch say in place of "no such command": the command
    /// is set aside, which bundle's item it is, and the repair `doctor`
    /// shows for it.
    pub fn set_aside_text(&self) -> String {
        format!(
            "`ryeos {}` is set aside: command item `{}` of bundle `{}` was never admitted ({}); {}; `ryeos doctor` lists it under bundle_commands, and `ryeos bundle install` for the bundle, run as an identity whose grant holds what it needs, admits it once the commands that run it are admitted; no step restores the commands of bundle `core` itself today",
            self.tokens.join(" "),
            self.item,
            self.bundle,
            self.code(),
            self.fix()
        )
    }

    /// The row `doctor` and `status` show.
    pub fn report(&self) -> serde_json::Value {
        serde_json::json!({
            "code": self.code(),
            "bundle": self.bundle,
            "item": self.item,
            "tokens": self.tokens,
            "required_caps": self.required_caps,
            "file": self.file,
            "digest": self.digest,
            "fix": self.fix(),
        })
    }
}

/// The set-aside command `typed` names: the one with the most tokens among
/// those `typed` starts with, so `thread list` names `thread list` and not
/// `thread` when both are set aside.
pub fn set_aside_command<'a>(
    commands: &'a [UnadmittedCommand],
    typed: &[String],
) -> Option<&'a UnadmittedCommand> {
    commands
        .iter()
        .filter(|command| command.is_typed_as(typed))
        .max_by_key(|command| command.tokens.len())
}

/// Erased typed contribution returned by one registered node-config compiler.
///
/// Each section owns admission of its concrete record into the typed snapshot.
/// The generic loader verifies the registered section identity and invokes
/// this interface; it never enumerates record variants or branches on names.
pub(crate) trait CompiledNodeConfigItem: std::fmt::Debug + Send + Sync {
    fn section_name(&self) -> &'static str;

    fn admit(
        self: Box<Self>,
        target: &mut loader::NodeConfigSnapshotBuilder,
        admission: &loader::NodeConfigAdmission,
    ) -> anyhow::Result<()>;
}

/// Trait implemented by each node-config section handler.
pub(crate) trait NodeConfigSection: Send + Sync {
    /// Canonical first path segment and registry key for this compiler.
    fn name(&self) -> &'static str;

    /// Which sources this section scans.
    fn source_scope(&self) -> NodeConfigSourceScope;

    /// Complete loader-owned mechanics for this section.
    fn load_spec(&self) -> SectionLoadSpec;

    /// Parse a verified YAML body into a section record.
    fn parse(
        &self,
        ctx: &NodeItemContext,
        body: &serde_json::Value,
    ) -> anyhow::Result<Box<dyn CompiledNodeConfigItem>>;
}

/// Registry of all known sections, keyed by section name.
pub struct NodeConfigTable {
    sections: Vec<Box<dyn NodeConfigSection>>,
}

impl NodeConfigTable {
    /// Build the section table with all known sections.
    pub fn new() -> Self {
        Self::from_sections(vec![
            Box::new(sections::bundle::BundleSection),
            Box::new(sections::command::CommandSection),
            Box::new(sections::route::RouteSection),
            Box::new(sections::external_execution::ExternalExecutionSection),
            Box::new(sections::runtime_snapshot_production::RuntimeSnapshotProductionSection),
            Box::new(sections::guest_runtime_materialization::GuestRuntimeMaterializationSection),
            Box::new(sections::runtime_snapshot_qualification::RuntimeSnapshotQualificationSection),
        ])
        .expect("built-in node-config section table is valid")
    }

    fn from_sections(sections: Vec<Box<dyn NodeConfigSection>>) -> anyhow::Result<Self> {
        let mut names = BTreeSet::new();
        for section in &sections {
            let name = section.name();
            validate_section_name(name)?;
            if !names.insert(name) {
                anyhow::bail!("duplicate node-config section `{name}`");
            }
        }
        Ok(Self { sections })
    }

    pub(crate) fn sections(&self) -> impl Iterator<Item = &dyn NodeConfigSection> + '_ {
        self.sections.iter().map(|section| section.as_ref())
    }
}

impl Default for NodeConfigTable {
    fn default() -> Self {
        Self::new()
    }
}

fn validate_section_name(name: &str) -> anyhow::Result<()> {
    let valid = !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        && !name.ends_with('_')
        && !name.contains("__");
    if !valid {
        anyhow::bail!("invalid node-config section name `{name}`");
    }
    Ok(())
}
