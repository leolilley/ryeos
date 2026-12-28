//! Atomic node-owned operator policy generations.
//!
//! A source publisher may provide an init seed, but launch authority is always
//! the exact node-signed generation under `.ryeos/node/policies/`. Registered
//! section compilers validate every body. Publication requires the ordinary
//! stopped-node state lock and conditionally exchanges one pinned directory,
//! so readers cannot observe a mixed generation.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{NodePolicyContext, NodePolicyTable, TypedNodePolicy};
use crate::identity::NodeIdentity;

pub const POLICIES_DIRECTORY: &str = "policies";
const POLICY_STAGING_DIRECTORY: &str = ".policies.staging";
/// The most files the loader reads from a policy generation directory: one
/// file per section plus the operator-sections record. It bounds the traversal,
/// not what a node may configure; the test below keeps the registered sections
/// at no more than half of it, so a release that nears the bound fails at build
/// time instead of a node refusing to start.
const MAX_POLICY_FILES: usize = 128;
const MAX_POLICY_DEPTH: usize = 1;
/// The generation's signed record of which sections an operator applied. The
/// leading underscore is outside the canonical section-name grammar, so no
/// section can ever own this filename.
const OPERATOR_SECTIONS_FILE: &str = "_operator-sections.yaml";
const OPERATOR_SECTIONS_KEY: &str = "sections";

/// The installed generation lacks a section this release registers. Every
/// registered section is mandatory and has no code fallback, so the node
/// does not load. The cure is the stopped-node policy generation
/// replacement: it takes each newly required section from this release's
/// profile and carries operator-applied sections forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodePolicySectionsMissing {
    pub directory: PathBuf,
    pub sections: Vec<String>,
}

impl std::fmt::Display for NodePolicySectionsMissing {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sections = self
            .sections
            .iter()
            .map(|section| format!("`{section}`"))
            .collect::<Vec<_>>()
            .join(", ");
        write!(
            formatter,
            "the node policy generation at {} has no {sections} section, which this release \
             requires; with the daemon stopped, replace the generation from this release's \
             profile with `{POLICY_GENERATION_RESET_COMMAND}` (the new section comes from \
             the profile, and operator-applied sections carry forward)",
            self.directory.display(),
        )
    }
}

impl std::error::Error for NodePolicySectionsMissing {}

/// A section compiler refused a body because it is stored at a schema other
/// than the one this release reads. The generation loader turns it into
/// [`NodePolicySectionSchemaStale`], which knows the generation and the cure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionSchemaStale {
    pub section: String,
    pub stored: u32,
    pub required: u32,
}

impl std::fmt::Display for SectionSchemaStale {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "`{}` node policy is stored at schema {}; this release requires schema {} and \
             reads no earlier schema",
            self.section, self.stored, self.required
        )
    }
}

impl std::error::Error for SectionSchemaStale {}

/// Refuse a section body by its schema number, read before the body: older
/// than every number the build reads is [`SectionSchemaStale`] (the loader
/// adds the cure), newer is [`SectionSchemaNewer`], and a body of a section
/// that has a schema but names none is [`SectionSchemaMissing`].
pub(crate) fn check_section_schema(
    section: &str,
    accepted: &[u32],
    body: &serde_json::Value,
) -> Result<()> {
    let (Some(&oldest), Some(&current)) = (accepted.iter().min(), accepted.iter().max()) else {
        return Ok(());
    };
    let held = body
        .get("schema")
        .and_then(serde_json::Value::as_u64)
        .and_then(|held| u32::try_from(held).ok());
    let Some(held) = held else {
        return Err(SectionSchemaMissing {
            section: section.to_owned(),
            required: current,
        }
        .into());
    };
    if accepted.contains(&held) {
        Ok(())
    } else if held < oldest {
        Err(SectionSchemaStale {
            section: section.to_owned(),
            stored: held,
            required: current,
        }
        .into())
    } else {
        Err(SectionSchemaNewer {
            section: section.to_owned(),
            stored: held,
            required: current,
        }
        .into())
    }
}

/// A section body is stored at a schema newer than this release reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionSchemaNewer {
    pub section: String,
    pub stored: u32,
    pub required: u32,
}

impl std::fmt::Display for SectionSchemaNewer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "`{}` node policy is stored at schema {}, newer than the schema {} this release \
             reads; run the release that wrote it, or with the daemon stopped replace the \
             generation with `{POLICY_GENERATION_RESET_COMMAND}`",
            self.section, self.stored, self.required
        )
    }
}

impl std::error::Error for SectionSchemaNewer {}

/// A section body that must name its schema names none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionSchemaMissing {
    pub section: String,
    pub required: u32,
}

impl std::fmt::Display for SectionSchemaMissing {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "`{}` node policy names no schema; this release reads schema {}; with the daemon \
             stopped replace the generation with `{POLICY_GENERATION_RESET_COMMAND}`",
            self.section, self.required
        )
    }
}

impl std::error::Error for SectionSchemaMissing {}

/// A generation or profile holds a section this release does not read: one
/// a release retired, or one from a newer release. Nothing in it is
/// honoured, so the node refuses it whole rather than run without it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionUnknown {
    pub section: String,
}

impl SectionUnknown {
    pub const CODE: &'static str = "node_policy_section_unknown";
}

impl std::fmt::Display for SectionUnknown {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: node policy section `{}` is not a section this release reads; with the \
             daemon stopped replace the generation with `{POLICY_GENERATION_RESET_COMMAND}`",
            Self::CODE,
            self.section
        )
    }
}

impl std::error::Error for SectionUnknown {}

/// The installed generation holds a section at a schema this release no
/// longer reads, so the node does not load. The cure is the stopped-node
/// policy generation replacement. `profile` and `host_class` are the node's
/// own, when the caller could read them from the node's substrate identity;
/// otherwise the command shows placeholders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodePolicySectionSchemaStale {
    pub directory: PathBuf,
    pub section: String,
    pub stored: u32,
    pub required: u32,
    /// The section was operator-applied, or the generation does not record
    /// which sections were, so the replacement must be told to take the
    /// profile's body for it.
    pub reset_section_needed: bool,
    pub profile: Option<String>,
    pub host_class: Option<String>,
    /// What the section says to do after the replacement, if anything.
    pub after_reset: Option<&'static str>,
}

impl NodePolicySectionSchemaStale {
    /// This refusal with the node's own installed profile and host class.
    pub fn with_installed_profile(
        mut self,
        profile: Option<String>,
        host_class: Option<String>,
    ) -> Self {
        self.profile = profile;
        self.host_class = host_class;
        self
    }

    /// This refusal as a start refusal, so a node that meets it is not
    /// restarted by its supervisor until a person runs the cure.
    pub fn into_start_refusal(self) -> anyhow::Error {
        anyhow::Error::new(crate::startup_refusal::StartupRefused::from_error(
            Self::CODE,
            self,
        ))
    }

    /// The exact stopped-node command that cures this refusal.
    pub fn cure_command(&self) -> String {
        let profile = self.profile.as_deref().unwrap_or("<profile>");
        let host_class = self.host_class.as_deref().unwrap_or("<host-class>");
        let reset = if self.reset_section_needed {
            format!(" --reset-section {}", self.section)
        } else {
            String::new()
        };
        format!(
            "ryeos node reset policy-generation --node-profile {profile} \
             --host-class {host_class}{reset} --confirm"
        )
    }
}

impl std::fmt::Display for NodePolicySectionSchemaStale {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the node policy generation at {} holds a `{}` section at schema {}, but this \
             release requires schema {} and reads no earlier schema; with the daemon stopped, \
             run `{}` (add --source <seed-root> unless the image seed is at /usr/share/ryeos)",
            self.directory.display(),
            self.section,
            self.stored,
            self.required,
            self.cure_command(),
        )?;
        if let Some(after) = self.after_reset {
            write!(formatter, "; then {after}")?;
        }
        if self.reset_section_needed {
            write!(
                formatter,
                "; --reset-section {} is needed because that section was operator-applied or \
                 the generation does not record which were, and it re-applies the profile's \
                 body, so re-apply your own changes afterwards with `ryeos node policy-apply`",
                self.section
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for NodePolicySectionSchemaStale {}

impl NodePolicySectionSchemaStale {
    /// The code a start refused for this reason carries.
    pub const CODE: &'static str = "node_policy_section_schema_stale";

    /// The refusal inside an error from loading a generation, whether carried
    /// as a start refusal or bare.
    pub fn of(error: &anyhow::Error) -> Option<&Self> {
        crate::startup_refusal::StartupRefused::find(error)
            .and_then(crate::startup_refusal::StartupRefused::cause::<Self>)
            .or_else(|| error.chain().find_map(|cause| cause.downcast_ref::<Self>()))
    }
}

/// The stopped-node command that replaces a policy generation from the
/// release's profile, as an operator types it.
pub const POLICY_GENERATION_RESET_COMMAND: &str = "ryeos node reset policy-generation \
     --node-profile <profile> --host-class <host-class> --source <source> --confirm";

/// Publisher-authored initial policy generation. `exact_bundles` is the exact
/// bundle inventory selected by this node profile, not a minimum dependency
/// list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NodeInitProfile {
    pub schema: u32,
    pub exact_bundles: Vec<String>,
    /// The role items the first grants name. Read only by a first
    /// initialization; absent is refused there, typed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_roles: Option<GenesisRoles>,
    /// The bounds on offline requests the node starts with. Read only by a
    /// first initialization, which records them in the signed init
    /// completion; nothing reads them from the profile afterwards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_limits: Option<crate::offline_limits::OfflineLimits>,
    /// The host class a first initialization takes when the deployment
    /// names none: one class the isolation policy declares, or one for each
    /// answer to whether the machine has a host service (see
    /// [`HostClassRule`]). Read through [`NodeInitProfile::host_class_rule`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_class: Option<Value>,
    /// The rules `node host setup` derives its four numbers from (see
    /// [`super::host_setup_rules`]). Read only by host setup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_setup: Option<Value>,
    pub policies: BTreeMap<String, Value>,
    /// The policy sections a node may do without when it has none of its own
    /// for them: those the releasing build's own table gives a value for
    /// their absence. A node judging a release it has no table for reads
    /// this list instead of its own. The publish step derives it from the
    /// table, and a test holds each shipped profile to that list.
    pub optional_sections: Vec<String>,
}

/// The host class a profile gives a first initialization: one class, or one
/// for a machine with a host service (runit or systemd, which the sandboxed
/// classes are supervised under) and one for a machine without.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostClassRule {
    Always(String),
    ByHostService {
        with_host_service: String,
        without_host_service: String,
    },
}

impl HostClassRule {
    /// Read a profile's `host_class` value.
    pub fn read(value: &Value) -> Result<Self> {
        if let Some(class) = value.as_str() {
            return Ok(Self::Always(class.to_owned()));
        }
        let Some(map) = value.as_object() else {
            bail!(
                "profile_host_class_rule_unknown: host_class is neither a class name nor a \
                 mapping by host service"
            );
        };
        if let Some(key) = map
            .keys()
            .find(|key| !matches!(key.as_str(), "with_host_service" | "without_host_service"))
        {
            bail!("profile_host_class_rule_unknown: host_class names `{key}`, which is no key");
        }
        let class = |key: &str| -> Result<String> {
            match map.get(key) {
                Some(Value::String(class)) => Ok(class.clone()),
                Some(_) => {
                    bail!("profile_host_class_rule_unknown: host_class `{key}` is not a class name")
                }
                None => bail!("profile_host_class_rule_missing: host_class has no `{key}` class"),
            }
        };
        Ok(Self::ByHostService {
            with_host_service: class("with_host_service")?,
            without_host_service: class("without_host_service")?,
        })
    }

    /// Every class the rule can give.
    pub fn classes(&self) -> Vec<&str> {
        match self {
            Self::Always(class) => vec![class],
            Self::ByHostService {
                with_host_service,
                without_host_service,
            } => vec![with_host_service, without_host_service],
        }
    }

    /// The class for a machine that has a host service or not, and the
    /// profile field it came from.
    pub fn select(&self, has_host_service: bool) -> (&str, &'static str) {
        match self {
            Self::Always(class) => (class, "host_class"),
            Self::ByHostService {
                with_host_service, ..
            } if has_host_service => (with_host_service, "host_class.with_host_service"),
            Self::ByHostService {
                without_host_service,
                ..
            } => (without_host_service, "host_class.without_host_service"),
        }
    }
}

/// Which installed role item each first grant names: the role the identity
/// that runs first run takes, and the role the node's own key takes. The
/// person is named by genesis, not by the profile.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenesisRoles {
    pub first_holder: String,
    pub node: String,
}

impl NodeInitProfile {
    pub fn validate(&self, policy_table: &NodePolicyTable, source_file: &Path) -> Result<()> {
        if self.schema != 1 {
            bail!("node policy set schema is not current");
        }
        if self.exact_bundles.is_empty() {
            bail!("node policy set exact_bundles is empty");
        }
        if let Some(limits) = &self.offline_limits {
            limits.validate()?;
        }
        validate_sorted_unique_bundle_names(&self.exact_bundles)?;
        let mut previous: Option<&str> = None;
        for name in &self.optional_sections {
            validate_policy_name("node profile optional section", name)?;
            if previous.is_some_and(|candidate| candidate >= name.as_str()) {
                bail!("node init profile optional sections must be sorted and unique");
            }
            if policy_table
                .get(name)
                .is_some_and(|section| section.when_absent().is_none())
            {
                bail!(
                    "node init profile lists section `{name}` as optional, which its own release's table makes mandatory"
                );
            }
            previous = Some(name);
        }
        if let Some(rules) = &self.host_setup {
            super::host_setup_rules::read_rules(rules)?;
        }
        let declared = self.host_classes()?;
        if let Some(rule) = self.host_class_rule()? {
            for named in rule.classes() {
                if !declared.iter().any(|class| class == named) {
                    bail!(
                        "node profile names host class `{named}`, which its isolation policy \
                         does not declare; it declares {}",
                        declared.join(", ")
                    );
                }
            }
        }
        for host_class in declared {
            let selected = self.for_host_class(&host_class)?;
            validate_policy_bodies(policy_table, &selected.policies, source_file)
                .with_context(|| format!("validate node profile host class `{host_class}`"))?;
        }
        Ok(())
    }

    /// The profile's host-class rule, read; `None` when it names none.
    pub fn host_class_rule(&self) -> Result<Option<HostClassRule>> {
        self.host_class
            .as_ref()
            .map(HostClassRule::read)
            .transpose()
    }

    /// Host classes this profile declares in its isolation policy.
    pub fn host_classes(&self) -> Result<Vec<String>> {
        let body = self
            .policies
            .get(super::sections::isolation::SECTION_NAME)
            .context("node profile has no isolation policy")?;
        super::sections::isolation::declared_host_classes(body)
            .context("read the host classes of the node profile")
    }

    /// This profile with its isolation policy narrowed to the one host
    /// class the deployment names. A class the profile does not declare is
    /// refused; no other class stands in for it.
    pub fn for_host_class(&self, host_class: &str) -> Result<Self> {
        let declared = self.host_classes()?;
        if !declared.iter().any(|name| name == host_class) {
            bail!(
                "node profile does not declare host class `{host_class}`; it declares {}",
                declared.join(", ")
            );
        }
        let mut selected = self.clone();
        let body = selected
            .policies
            .get_mut(super::sections::isolation::SECTION_NAME)
            .context("node profile has no isolation policy")?;
        *body = super::sections::isolation::select_host_class(body, host_class)?;
        // The narrowed profile names the one class it now declares.
        selected.host_class = Some(Value::String(host_class.to_owned()));
        Ok(selected)
    }

    /// This profile with the declared external-content import roots measured
    /// against `app_root` and recorded with their filesystem identities. A
    /// profile without that section is returned unchanged.
    pub fn admit_import_roots(&self, app_root: &Path) -> Result<Self> {
        let mut admitted = self.clone();
        if let Some(body) = admitted
            .policies
            .get_mut(super::sections::external_content::SECTION_NAME)
        {
            *body = super::sections::external_content::admit_declared_roots(body, app_root)?;
        }
        Ok(admitted)
    }

    pub fn exact_bundles(&self) -> &[String] {
        &self.exact_bundles
    }

    pub fn policies(&self) -> &BTreeMap<String, Value> {
        &self.policies
    }

    /// The sections this profile's release says a node may do without.
    pub fn optional_sections(&self) -> &[String] {
        &self.optional_sections
    }

    pub fn validated_generation(
        &self,
        policy_table: &NodePolicyTable,
        source_file: &Path,
    ) -> Result<NodePolicyGeneration> {
        self.validate(policy_table, source_file)?;
        validate_policy_generation(
            policy_table,
            self.policies.clone(),
            Some(BTreeSet::new()),
            source_file,
        )
    }

    /// This profile's member for policy `T`, compiled by its registered
    /// section exactly as a node generation compiles it.
    pub fn typed_policy<T: TypedNodePolicy + Clone>(
        &self,
        policy_table: &NodePolicyTable,
        source_file: &Path,
    ) -> Result<T> {
        let body = self
            .policies
            .get(T::SECTION_NAME)
            .with_context(|| format!("node profile has no `{}` policy", T::SECTION_NAME))?;
        let section = policy_table
            .get(T::SECTION_NAME)
            .with_context(|| format!("unknown node policy section `{}`", T::SECTION_NAME))?;
        let context = NodePolicyContext {
            section: T::SECTION_NAME.to_owned(),
            source_file: source_file.with_file_name(format!("{}.yaml", T::SECTION_NAME)),
            signer_fingerprint: String::new(),
        };
        let record = section
            .parse_record(&context, body)
            .with_context(|| format!("validate `{}` node policy", T::SECTION_NAME))?;
        record
            .as_any()
            .downcast_ref::<T>()
            .cloned()
            .with_context(|| {
                format!(
                    "node policy compiler `{}` returned the wrong typed record",
                    T::SECTION_NAME
                )
            })
    }
}

/// One fully validated live policy generation.
#[derive(Debug, Clone, PartialEq)]
pub struct NodePolicyGeneration {
    policies: BTreeMap<String, Value>,
    /// Sections an operator applied with `policy-apply`, which a policy
    /// generation replacement carries forward. `None` only for a generation
    /// published before this record existed: nothing is known about which of
    /// its sections an operator chose, so a replacement asks rather than
    /// guessing.
    operator_sections: Option<BTreeSet<String>>,
    digest: String,
}

impl NodePolicyGeneration {
    pub fn policies(&self) -> &BTreeMap<String, Value> {
        &self.policies
    }

    pub fn operator_sections(&self) -> Option<&BTreeSet<String>> {
        self.operator_sections.as_ref()
    }

    /// This generation's policies with the operator-applied members of
    /// `current` in place of its own, for comparing a profile against a node
    /// whose operator changed some sections.
    pub fn with_operator_sections_of(
        &self,
        current: &NodePolicyGeneration,
    ) -> BTreeMap<String, Value> {
        let mut policies = self.policies.clone();
        for section in current.operator_sections.iter().flatten() {
            if let Some(body) = current.policies.get(section) {
                policies.insert(section.clone(), body.clone());
            }
        }
        policies
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Refuse unless this generation's isolation policy is the one for
    /// `host_class`, the class the node's signed substrate identity binds.
    /// A node's host class is fixed at initialization: a policy for another
    /// class would run the node under a floor and lane chosen for a
    /// different kind of host.
    pub fn require_host_class(&self, host_class: &str) -> Result<()> {
        let body = self
            .policies
            .get(super::sections::isolation::SECTION_NAME)
            .context("node policy generation has no isolation policy")?;
        let declared = super::sections::isolation::declared_host_classes(body)?;
        if declared != [host_class] {
            bail!(
                "the isolation policy is for host class {}, but this node was initialized \
                 under host class `{host_class}`; a node's host class does not change, so \
                 apply an isolation policy for `{host_class}`",
                declared
                    .iter()
                    .map(|name| format!("`{name}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        Ok(())
    }

    /// Prepare a complete replacement while retaining the exact observed
    /// generation as the compare-and-swap predecessor.
    pub fn prepare_replacement(
        &self,
        policy_table: &NodePolicyTable,
        policies: BTreeMap<String, Value>,
        source_file: &Path,
    ) -> Result<NodePolicyUpdate> {
        let generation = validate_policy_generation(
            policy_table,
            policies,
            self.operator_sections.clone(),
            source_file,
        )?;
        Ok(NodePolicyUpdate {
            generation,
            expected: ExpectedPolicyGeneration::ExactDigest(self.digest.clone()),
        })
    }
}

/// Validated conditional publication request. Fields are private so callers
/// cannot bypass section compilation or pathname validation.
pub struct NodePolicyUpdate {
    generation: NodePolicyGeneration,
    expected: ExpectedPolicyGeneration,
}

enum ExpectedPolicyGeneration {
    Absent,
    ExactDigest(String),
    /// The live directory's exact files, by [`crate::act_applier::tree_digest`].
    ExactTree(String),
    PresentSchemaCut,
}

impl NodePolicyUpdate {
    pub fn generation(&self) -> &NodePolicyGeneration {
        &self.generation
    }

    /// Prepare the first complete generation. Absence is represented only at
    /// this bootstrap CAS boundary and never as a valid empty policy.
    pub fn initial(generation: NodePolicyGeneration) -> Self {
        Self {
            generation,
            expected: ExpectedPolicyGeneration::Absent,
        }
    }

    /// Replace one pinned predecessor generation that the current registry
    /// cannot decode. Only an explicit stopped-node schema-cut operation may
    /// select this expectation.
    pub fn schema_cut(generation: NodePolicyGeneration) -> Self {
        Self {
            generation,
            expected: ExpectedPolicyGeneration::PresentSchemaCut,
        }
    }
}

pub fn validate_init_profile_name(value: &str) -> Result<()> {
    validate_policy_name("node init profile", value)
}

fn validate_sorted_unique_bundle_names(values: &[String]) -> Result<()> {
    let mut previous: Option<&str> = None;
    for value in values {
        ryeos_engine::protocol_vocabulary::validate_bundle_name(value)
            .map_err(|error| anyhow::anyhow!("invalid exact bundle name `{value}`: {error}"))?;
        if previous.is_some_and(|candidate| candidate >= value.as_str()) {
            bail!("node init profile exact bundle names must be sorted and unique");
        }
        previous = Some(value);
    }
    Ok(())
}

pub fn validate_policy_name(label: &str, value: &str) -> Result<()> {
    let valid = !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
        && !value.ends_with(['_', '-'])
        && !value.contains("__")
        && !value.contains("--");
    if !valid {
        bail!("{label} name `{value}` is not canonical");
    }
    Ok(())
}

pub fn policy_directory(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join(POLICIES_DIRECTORY)
}

pub fn validate_policy_bodies(
    policy_table: &NodePolicyTable,
    policies: &BTreeMap<String, Value>,
    source_file: &Path,
) -> Result<()> {
    if policies.len() > MAX_POLICY_FILES {
        bail!("node policy generation exceeds {MAX_POLICY_FILES} sections");
    }
    for (section_name, body) in policies {
        validate_policy_name("node policy section", section_name)?;
        let Some(section) = policy_table.get(section_name) else {
            return Err(SectionUnknown {
                section: section_name.clone(),
            }
            .into());
        };
        if !body.is_object() {
            bail!("node policy section `{section_name}` must contain a YAML mapping");
        }
        let body_bytes = serde_yaml::to_string(body)
            .with_context(|| format!("serialize `{section_name}` node policy"))?
            .len() as u64;
        let maximum_body_bytes = crate::node_document::MAX_ITEM_BYTES
            .saturating_sub(crate::node_document::MAX_SIGNATURE_OVERHEAD_BYTES);
        if body_bytes > maximum_body_bytes {
            bail!(
                "node policy section `{section_name}` exceeds {maximum_body_bytes} portable body bytes"
            );
        }
        for forbidden in ["category", "section"] {
            if body.get(forbidden).is_some() {
                bail!(
                    "node policy section `{section_name}` declares path-owned field `{forbidden}`"
                );
            }
        }
        let filename = format!("{section_name}.yaml");
        let context = NodePolicyContext {
            section: section_name.clone(),
            source_file: source_file.with_file_name(filename),
            signer_fingerprint: String::new(),
        };
        let record = section
            .parse_record(&context, body)
            .with_context(|| format!("validate `{section_name}` node policy"))?;
        if record.section_name() != section_name {
            bail!("node policy compiler `{section_name}` returned the wrong typed record");
        }
    }
    Ok(())
}

fn validate_policy_generation(
    policy_table: &NodePolicyTable,
    policies: BTreeMap<String, Value>,
    operator_sections: Option<BTreeSet<String>>,
    source_file: &Path,
) -> Result<NodePolicyGeneration> {
    validate_policy_bodies(policy_table, &policies, source_file)?;
    for section in policy_table.sections() {
        if !policies.contains_key(section.name()) && section.when_absent().is_none() {
            bail!(
                "node policy generation requires exactly one `{}` policy",
                section.name()
            );
        }
    }
    super::sections::host_access::check_generation(&policies)?;
    for section in operator_sections.iter().flatten() {
        if !policies.contains_key(section) {
            bail!(
                "node policy generation records operator section `{section}` it does not contain"
            );
        }
    }
    let digest = generation_digest(&policies, operator_sections.as_ref())?;
    Ok(NodePolicyGeneration {
        policies,
        operator_sections,
        digest,
    })
}

/// A generation without an operator record keeps the bodies-only digest it
/// was published under; one with a record binds the record too.
fn generation_digest(
    policies: &BTreeMap<String, Value>,
    operator_sections: Option<&BTreeSet<String>>,
) -> Result<String> {
    let value = match operator_sections {
        None => serde_json::to_value(policies),
        Some(sections) => serde_json::to_value(serde_json::json!({
            "policies": policies,
            "operator_sections": sections,
        })),
    }
    .context("serialize node policy generation")?;
    ryeos_state::objects::canonical_value_digest(&value)
}

fn operator_sections_body(sections: &BTreeSet<String>) -> Value {
    serde_json::json!({ OPERATOR_SECTIONS_KEY: sections })
}

fn parse_operator_sections(body: &Value) -> Result<BTreeSet<String>> {
    let map = body
        .as_object()
        .context("node policy operator record must be a mapping")?;
    if map.len() != 1 {
        bail!("node policy operator record declares fields other than `{OPERATOR_SECTIONS_KEY}`");
    }
    let names = map
        .get(OPERATOR_SECTIONS_KEY)
        .and_then(Value::as_array)
        .context("node policy operator record has no section list")?;
    let mut sections = BTreeSet::new();
    let mut previous: Option<&str> = None;
    for name in names {
        let name = name
            .as_str()
            .context("node policy operator record names a non-string section")?;
        validate_policy_name("node policy operator section", name)?;
        if previous.is_some_and(|candidate| candidate >= name) {
            bail!("node policy operator record sections must be sorted and unique");
        }
        previous = Some(name);
        sections.insert(name.to_owned());
    }
    Ok(sections)
}

/// Explicit replacement does not need to interpret the retired member's
/// schema. Verify the complete predecessor's signatures, replace exactly the
/// requested member, then compile every resulting member before publication.
/// Runtime loaders remain strict; this is not a predecessor reader or fallback.
/// `host_class` is the class the node's signed substrate identity binds; a
/// resulting generation whose isolation policy is for any other class is
/// refused.
pub fn prepare_policy_member_replacement(
    app_root: &Path,
    trust_store: &ryeos_engine::trust::TrustStore,
    policy_table: &NodePolicyTable,
    host_class: &str,
    section: &str,
    body: Value,
    source_file: &Path,
) -> Result<NodePolicyUpdate> {
    policy_table
        .get(section)
        .context("unknown replacement policy section")?;
    let directory = lillux::PinnedDirectory::open(&policy_directory(app_root))?
        .context("node has no explicit signed policy generation")?;
    let SignedPolicyBodies {
        mut policies,
        operator_sections,
    } = read_signed_policy_bodies(&directory, trust_store)?;
    if !policies.contains_key(section) {
        bail!("node policy generation has no `{section}` member to replace");
    }
    let expected = ExpectedPolicyGeneration::ExactDigest(generation_digest(
        &policies,
        operator_sections.as_ref(),
    )?);
    policies.insert(section.to_owned(), body);
    // A generation published before the record existed stays unrecorded: its
    // earlier operator changes are unknown, and recording only this one would
    // let the next replacement silently drop them. That replacement asks.
    let operator_sections = operator_sections.map(|mut sections| {
        sections.insert(section.to_owned());
        sections
    });
    let generation =
        validate_policy_generation(policy_table, policies, operator_sections, source_file)?;
    generation.require_host_class(host_class)?;
    Ok(NodePolicyUpdate {
        generation,
        expected,
    })
}

/// The member files of a generation that differ from the files `logged`
/// records, other than `member`'s, in name order: changed, added or missing.
pub fn policy_files_not_logged(
    live: &BTreeMap<String, String>,
    logged: &BTreeMap<String, String>,
    member: Option<&str>,
) -> Vec<String> {
    let names: BTreeSet<&String> = live.keys().chain(logged.keys()).collect();
    names
        .into_iter()
        .filter(|name| Some(name.as_str()) != member && live.get(*name) != logged.get(*name))
        .cloned()
        .collect()
}

/// [`prepare_policy_member_replacement`] for a node whose authority log
/// records the generation's files as `logged`, by name and digest. Every
/// member but `section`'s must be the file the log records, and node-signed;
/// `section`'s own file is replaced whole, so its bytes are not read and may
/// be a hand edit this replacement takes. The update expects the directory's
/// exact files, so any change before publication refuses it.
#[allow(clippy::too_many_arguments)]
pub fn prepare_logged_policy_member_replacement(
    app_root: &Path,
    trust_store: &ryeos_engine::trust::TrustStore,
    policy_table: &NodePolicyTable,
    host_class: &str,
    section: &str,
    body: Value,
    source_file: &Path,
    logged: &BTreeMap<String, String>,
) -> Result<NodePolicyUpdate> {
    policy_table
        .get(section)
        .context("unknown replacement policy section")?;
    let member = format!("{section}.yaml");
    let path = policy_directory(app_root);
    let live = crate::act_applier::tree_members(&path)?
        .context("node has no explicit signed policy generation")?;
    if !live.contains_key(&member) || !logged.contains_key(&member) {
        bail!("node policy generation has no `{section}` member to replace");
    }
    let stray = policy_files_not_logged(&live, logged, Some(&member));
    if !stray.is_empty() {
        bail!(
            "node_space_policy_not_logged: {} differ from the policy files the node's authority log records; restore them, then apply `{section}` again",
            stray
                .iter()
                .map(|name| path.join(name).display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let expected = ExpectedPolicyGeneration::ExactTree(
        crate::act_applier::tree_digest(&path)?
            .context("node has no explicit signed policy generation")?,
    );
    let directory = lillux::PinnedDirectory::open(&path)?
        .context("node has no explicit signed policy generation")?;
    let SignedPolicyBodies {
        mut policies,
        operator_sections,
    } = read_signed_policy_bodies_but(&directory, trust_store, Some(&member))?;
    policies.insert(section.to_owned(), body);
    let operator_sections = operator_sections.map(|mut sections| {
        sections.insert(section.to_owned());
        sections
    });
    let generation =
        validate_policy_generation(policy_table, policies, operator_sections, source_file)?;
    generation.require_host_class(host_class)?;
    Ok(NodePolicyUpdate {
        generation,
        expected,
    })
}

/// The operator's explicit choices for a policy generation replacement:
/// sections to keep from the installed generation and sections to take from
/// the new profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCarryChoices {
    #[serde(default)]
    pub keep: BTreeSet<String>,
    #[serde(default)]
    pub reset: BTreeSet<String>,
}

impl PolicyCarryChoices {
    pub fn is_empty(&self) -> bool {
        self.keep.is_empty() && self.reset.is_empty()
    }
}

/// Replace the node's policy generation with `profile`, carrying every
/// section an operator applied. Each carried body is compiled under the
/// current table; the replacement is refused, naming every section that no
/// longer validates, before anything changes. A generation published before
/// the operator record existed cannot say which sections were chosen, so
/// every member that differs from the profile must be named in
/// `choices.keep` or `choices.reset`. Nothing is reset silently.
///
/// The installed generation is read meaning-blind, as the schema cut already
/// proves it, and is unchanged until publication: a rerun after a crash
/// computes the same generation, including after the exchange, when the
/// installed generation is the one this produced.
pub fn prepare_schema_cut_carrying_operator_policy(
    app_root: &Path,
    trust_store: &ryeos_engine::trust::TrustStore,
    policy_table: &NodePolicyTable,
    host_class: &str,
    profile: NodePolicyGeneration,
    choices: &PolicyCarryChoices,
    source_file: &Path,
) -> Result<NodePolicyUpdate> {
    let directory = lillux::PinnedDirectory::open(&policy_directory(app_root))?
        .context("node has no existing policy generation to replace")?;
    validate_schema_cut_directory_occupant(&directory, trust_store)?;
    let installed = read_signed_policy_bodies(&directory, trust_store)?;
    for name in choices.keep.iter().chain(&choices.reset) {
        validate_policy_name("policy carry section", name)?;
    }
    if let Some(both) = choices.keep.intersection(&choices.reset).next() {
        bail!("section `{both}` is named both to keep and to reset");
    }
    for name in &choices.keep {
        if !installed.policies.contains_key(name) {
            bail!("the installed policy generation has no `{name}` section to keep");
        }
    }
    let carried: BTreeSet<String> = match &installed.operator_sections {
        Some(recorded) => recorded
            .union(&choices.keep)
            .filter(|section| !choices.reset.contains(*section))
            .cloned()
            .collect(),
        None => {
            let undecided = installed
                .policies
                .iter()
                .filter(|(section, body)| {
                    profile
                        .policies
                        .get(*section)
                        .is_some_and(|new| new != *body)
                        && !choices.keep.contains(*section)
                        && !choices.reset.contains(*section)
                })
                .map(|(section, _)| section.as_str())
                .collect::<Vec<_>>();
            if !undecided.is_empty() {
                bail!(
                    "this node's policy generation predates the operator record, so it cannot \
                     say which sections an operator chose; these differ from the new profile: \
                     {}. Name each with --keep-section (carry the installed policy) or \
                     --reset-section (take the profile's)",
                    undecided.join(", ")
                );
            }
            choices.keep.clone()
        }
    };
    let mut refused = Vec::new();
    let mut policies = profile.policies.clone();
    for section in &carried {
        let Some(body) = installed.policies.get(section) else {
            refused.push(format!(
                "`{section}`: recorded as operator-applied but absent from the installed generation"
            ));
            continue;
        };
        let single = BTreeMap::from([(section.clone(), body.clone())]);
        if let Err(error) = validate_policy_bodies(policy_table, &single, source_file) {
            refused.push(format!("`{section}`: {error:#}"));
            continue;
        }
        policies.insert(section.clone(), body.clone());
    }
    if !refused.is_empty() {
        bail!(
            "operator-applied policy no longer validates under this release; nothing was \
             changed. Fix and re-apply it after the replacement, or pass --reset-section \
             to take the profile's: {}",
            refused.join("; ")
        );
    }
    let generation =
        validate_policy_generation(policy_table, policies, Some(carried), source_file)?;
    generation
        .require_host_class(host_class)
        .context("check the replacement generation against this node's host class")?;
    Ok(NodePolicyUpdate::schema_cut(generation))
}

/// Load and validate the exact node-signed policy generation.
pub fn load_policy_generation(
    app_root: &Path,
    trust_store: &ryeos_engine::trust::TrustStore,
    policy_table: &NodePolicyTable,
) -> Result<NodePolicyGeneration> {
    let directory = lillux::PinnedDirectory::open(&policy_directory(app_root))?
        .context("node has no explicit signed policy generation")?;
    load_policy_generation_from_directory(app_root, &directory, trust_store, policy_table)
}

/// Observe whether first publication is still required. Runtime callers must
/// use [`load_policy_generation`] and can never receive implicit defaults.
pub fn load_optional_policy_generation(
    app_root: &Path,
    trust_store: &ryeos_engine::trust::TrustStore,
    policy_table: &NodePolicyTable,
) -> Result<Option<NodePolicyGeneration>> {
    let Some(directory) = lillux::PinnedDirectory::open(&policy_directory(app_root))? else {
        return Ok(None);
    };
    load_policy_generation_from_directory(app_root, &directory, trust_store, policy_table).map(Some)
}

/// Prove that an explicit schema cut is replacing a bounded, node-signed
/// policy generation without interpreting its predecessor section schemas.
/// This is intentionally meaning-blind: the current registry may be unable to
/// decode the very generation the operator is retiring.
pub fn validate_schema_cut_policy_occupant(
    app_root: &Path,
    trust_store: &ryeos_engine::trust::TrustStore,
) -> Result<()> {
    let directory = lillux::PinnedDirectory::open(&policy_directory(app_root))?
        .context("node has no existing policy generation to replace")?;
    validate_schema_cut_directory_occupant(&directory, trust_store)
}

fn validate_schema_cut_directory_occupant(
    directory: &lillux::PinnedDirectory,
    trust_store: &ryeos_engine::trust::TrustStore,
) -> Result<()> {
    let node_key = trust_store
        .node_verifying_key()
        .context("node trust registry has no node key")?;
    let entries = directory.entries_no_follow_bounded(MAX_POLICY_FILES)?;
    if entries.is_empty() {
        bail!("existing node policy generation is empty");
    }
    let mut names = BTreeMap::new();
    for entry in entries {
        if entry.entry_type != lillux::secure_fs::PinnedEntryType::Regular {
            bail!("existing node policy generation contains a non-regular entry");
        }
        let path = Path::new(&entry.name);
        if path.extension().and_then(OsStr::to_str) != Some("yaml") {
            bail!("existing node policy generation contains an unsupported filename");
        }
        let name = path
            .file_stem()
            .and_then(OsStr::to_str)
            .context("existing node policy filename is not UTF-8")?;
        if entry.name != OPERATOR_SECTIONS_FILE {
            validate_policy_name("existing node policy section", name)?;
        }
        let file = directory
            .open_pinned_regular(&entry.name, false)?
            .context("existing node policy entry disappeared")?;
        crate::node_document::verify_node_signed_document_file(&file, node_key)?;
        if names.insert(name.to_owned(), ()).is_some() {
            bail!("existing node policy generation contains duplicate section names");
        }
    }
    Ok(())
}

fn load_policy_generation_from_directory(
    _app_root: &Path,
    directory: &lillux::PinnedDirectory,
    trust_store: &ryeos_engine::trust::TrustStore,
    policy_table: &NodePolicyTable,
) -> Result<NodePolicyGeneration> {
    let SignedPolicyBodies {
        policies,
        operator_sections,
    } = read_signed_policy_bodies(directory, trust_store)?;
    let missing = crate::node_policy::mandatory_sections_absent(
        policy_table,
        policy_table.sections().map(|section| section.name()),
        |name| policies.contains_key(name),
    );
    if !missing.is_empty() {
        return Err(NodePolicySectionsMissing {
            directory: directory.path().to_path_buf(),
            sections: missing,
        }
        .into());
    }
    let recorded = operator_sections.clone();
    validate_policy_generation(policy_table, policies, operator_sections, directory.path()).map_err(
        |error| {
            let Some(stale) = error
                .chain()
                .find_map(|cause| cause.downcast_ref::<SectionSchemaStale>())
            else {
                return error;
            };
            NodePolicySectionSchemaStale {
                directory: directory.path().to_path_buf(),
                section: stale.section.clone(),
                stored: stale.stored,
                required: stale.required,
                reset_section_needed: recorded
                    .as_ref()
                    .is_none_or(|sections| sections.contains(&stale.section)),
                profile: None,
                host_class: None,
                after_reset: policy_table
                    .sections()
                    .find(|section| section.name() == stale.section)
                    .and_then(|section| section.after_reset()),
            }
            .into_start_refusal()
        },
    )
}

/// A generation's node-signed members, read without compiling any section.
struct SignedPolicyBodies {
    policies: BTreeMap<String, Value>,
    operator_sections: Option<BTreeSet<String>>,
}

/// The node-signed section bodies of an installed policy generation, and the
/// record of which sections an operator applied, read without compiling any
/// section.
#[derive(Debug, Clone)]
pub struct InstalledPolicyBodies {
    /// Raw section bodies by section name.
    pub policies: BTreeMap<String, Value>,
    /// The operator-applied record; `None` when the generation predates it.
    pub operator_sections: Option<BTreeSet<String>>,
}

/// Read the installed generation's signed members meaning-blind, exactly as a
/// policy replacement does before it carries operator sections: every member
/// must verify under the node key, but no section is compiled, so a
/// generation whose sections no longer load under this release's schemas can
/// still be listed. `Ok(None)` when the node has no generation directory.
pub fn read_installed_policy_bodies(
    app_root: &Path,
    trust_store: &ryeos_engine::trust::TrustStore,
) -> Result<Option<InstalledPolicyBodies>> {
    let Some(directory) = lillux::PinnedDirectory::open(&policy_directory(app_root))? else {
        return Ok(None);
    };
    validate_schema_cut_directory_occupant(&directory, trust_store)?;
    let installed = read_signed_policy_bodies(&directory, trust_store)?;
    Ok(Some(InstalledPolicyBodies {
        policies: installed.policies,
        operator_sections: installed.operator_sections,
    }))
}

/// Signature/shape verification shared by strict loading and explicit cuts.
/// Raw bodies never grant launch authority without full section compilation.
/// Whether every member of the node's live policy directory reads with a
/// valid signature under `trust_store`: false for a hand-edited member,
/// which carries none.
pub fn policy_members_all_signed(
    app_root: &Path,
    trust_store: &ryeos_engine::trust::TrustStore,
) -> bool {
    lillux::PinnedDirectory::open(&policy_directory(app_root))
        .ok()
        .flatten()
        .is_some_and(|directory| read_signed_policy_bodies(&directory, trust_store).is_ok())
}

fn read_signed_policy_bodies(
    directory: &lillux::PinnedDirectory,
    trust_store: &ryeos_engine::trust::TrustStore,
) -> Result<SignedPolicyBodies> {
    read_signed_policy_bodies_but(directory, trust_store, None)
}

/// [`read_signed_policy_bodies`], leaving out the member file `skip`: its
/// bytes are neither verified nor read.
fn read_signed_policy_bodies_but(
    directory: &lillux::PinnedDirectory,
    trust_store: &ryeos_engine::trust::TrustStore,
    skip: Option<&str>,
) -> Result<SignedPolicyBodies> {
    let node_key = trust_store
        .node_verifying_key()
        .context("node trust registry has no node key")?;
    let entries = directory.entries_no_follow_bounded(MAX_POLICY_FILES)?;
    let mut policies = BTreeMap::new();
    let mut operator_sections = None;
    for entry in entries {
        if entry.entry_type != lillux::secure_fs::PinnedEntryType::Regular {
            bail!(
                "node policies directory contains unsupported entry {}",
                directory.path().join(&entry.name).display()
            );
        }
        let path = directory.path().join(&entry.name);
        if path.extension().and_then(|extension| extension.to_str()) != Some("yaml") {
            bail!(
                "node policies directory contains unsupported entry {}",
                path.display()
            );
        }
        let section_name = Path::new(&entry.name)
            .file_stem()
            .and_then(OsStr::to_str)
            .context("node policy filename is not UTF-8")?
            .to_owned();
        let is_operator_record = entry.name == OPERATOR_SECTIONS_FILE;
        if !is_operator_record {
            validate_policy_name("node policy section", &section_name)?;
        }
        if skip.is_some_and(|skip| entry.name == std::ffi::OsStr::new(skip)) {
            continue;
        }
        let file = directory
            .open_pinned_regular(&entry.name, false)?
            .with_context(|| format!("node policy disappeared: {}", path.display()))?;
        let verified = crate::node_document::verify_node_signed_document_file(&file, node_key)?;
        if is_operator_record {
            operator_sections = Some(
                parse_operator_sections(&verified.body)
                    .with_context(|| format!("read {}", path.display()))?,
            );
            continue;
        }
        if policies
            .insert(section_name.clone(), verified.body)
            .is_some()
        {
            bail!("duplicate node policy section `{section_name}`");
        }
    }
    Ok(SignedPolicyBodies {
        policies,
        operator_sections,
    })
}

/// Fixtures that lay a policy generation on disk as a node writes one.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use super::*;

    /// Replace the generation under `app_root` with `policies`, every member
    /// signed by `identity` (the node key), plus the operator-applied record
    /// naming `record` when it is `Some`.
    pub fn install_signed_generation(
        app_root: &Path,
        identity: &NodeIdentity,
        policies: &BTreeMap<String, Value>,
        record: Option<&[&str]>,
    ) {
        let directory = policy_directory(app_root);
        if directory.exists() {
            std::fs::remove_dir_all(&directory).unwrap();
        }
        std::fs::create_dir_all(&directory).unwrap();
        for (section, body) in policies {
            std::fs::write(
                directory.join(format!("{section}.yaml")),
                crate::node_document::render_signed_item(section, "policy", body, identity)
                    .unwrap(),
            )
            .unwrap();
        }
        if let Some(record) = record {
            let sections = record.iter().map(|name| (*name).to_owned()).collect();
            std::fs::write(
                directory.join(OPERATOR_SECTIONS_FILE),
                crate::node_document::render_signed_item(
                    "operator_sections",
                    "policy",
                    &operator_sections_body(&sections),
                    identity,
                )
                .unwrap(),
            )
            .unwrap();
        }
    }
}

/// Read one node-signed policy member as a raw body, verifying only that
/// member's signature against the node's own key. Offline operations that
/// need a single section while the node is stopped use it; it neither
/// compiles the other sections nor admits a body the section's own parser
/// would refuse (the caller parses it).
pub fn load_signed_policy_member(
    app_root: &Path,
    node: &crate::identity::NodeIdentity,
    section: &str,
) -> Result<Value> {
    validate_policy_name("node policy section", section)?;
    let directory = lillux::PinnedDirectory::open(&policy_directory(app_root))?
        .context("node has no explicit signed policy generation")?;
    let trust_store =
        ryeos_engine::trust::TrustStore::from_registry(node.verifying_key().clone(), Vec::new())
            .context("build the node-key trust root")?;
    let mut bodies = read_signed_policy_bodies(&directory, &trust_store)?;
    bodies
        .policies
        .remove(section)
        .with_context(|| format!("node policy generation has no `{section}` member"))
}

/// A complete generation staged beside the live one and verified, not yet
/// in its place: [`publish_policy_update`] exchanges it in, and the act
/// applier does when an authority act changes the policy.
pub struct StagedPolicyGeneration {
    node_root: lillux::PinnedDirectory,
    current: Option<lillux::PinnedDirectory>,
    staging: lillux::PinnedDirectory,
    path: PathBuf,
}

impl StagedPolicyGeneration {
    /// Where the staged generation is, beside the live one.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Stage and verify one complete validated generation beside the live one,
/// after checking it replaces the generation it was prepared against. The
/// caller must hold the same state lock used by the daemon and every
/// offline node mutation.
pub fn stage_policy_update(
    app_root: &Path,
    update: &NodePolicyUpdate,
    identity: &NodeIdentity,
    trust_store: &ryeos_engine::trust::TrustStore,
    state_lock: &crate::state_lock::StateLock,
) -> Result<StagedPolicyGeneration> {
    state_lock
        .ensure_protects_app_root(app_root)
        .context("node policy publication requires this app root's state lock")?;
    let policy_table = NodePolicyTable::new();
    let current_node_fingerprint = crate::identity::node_identity_fingerprint(app_root)?;
    if identity.fingerprint() != current_node_fingerprint {
        bail!(
            "node policy signer {} is not the current node identity {}",
            identity.fingerprint(),
            current_node_fingerprint
        );
    }
    let node_root_path = app_root.join(ryeos_engine::AI_DIR).join("node");
    let node_root = lillux::PinnedDirectory::open_or_create(&node_root_path)
        .context("pin node root for policy publication")?;
    let target_name = OsStr::new(POLICIES_DIRECTORY);
    let current = node_root.open_child_directory(target_name)?;
    match &update.expected {
        ExpectedPolicyGeneration::Absent if current.is_some() => {
            bail!("node policy generation appeared before initial publication")
        }
        ExpectedPolicyGeneration::Absent => {}
        ExpectedPolicyGeneration::ExactDigest(expected) => {
            let current = current
                .as_ref()
                .context("node policy generation disappeared before replacement")?;
            let observed = read_signed_policy_bodies(current, trust_store)?;
            let found = generation_digest(&observed.policies, observed.operator_sections.as_ref())?;
            if &found != expected {
                bail!(
                    "node policy generation changed before publication: expected {expected}, found {found}"
                );
            }
        }
        ExpectedPolicyGeneration::ExactTree(expected) => {
            let found = crate::act_applier::tree_digest(&policy_directory(app_root))?
                .context("node policy generation disappeared before replacement")?;
            if &found != expected {
                bail!(
                    "node policy generation changed before publication: expected files {expected}, found {found}"
                );
            }
        }
        ExpectedPolicyGeneration::PresentSchemaCut if current.is_none() => {
            bail!("node policy generation disappeared before explicit schema cut")
        }
        ExpectedPolicyGeneration::PresentSchemaCut => {
            validate_schema_cut_directory_occupant(
                current.as_ref().expect("presence checked above"),
                trust_store,
            )?;
        }
    }

    let staging_name = OsString::from(POLICY_STAGING_DIRECTORY);
    if let Some(retired) = node_root.open_child_directory(&staging_name)? {
        retired.remove_contents_recursive_bounded(lillux::DirectoryTraversalBudget::new(
            MAX_POLICY_FILES,
            MAX_POLICY_DEPTH,
        ))?;
        if !node_root
            .remove_empty_child_if_same(&staging_name, &retired)
            .map(|receipt| receipt.is_some())?
        {
            bail!("stale node policy staging directory remained non-empty");
        }
    } else if node_root.entry_no_follow(&staging_name)?.is_some() {
        bail!("node policy staging name is occupied by a non-directory entry");
    }
    let staging = node_root
        .create_child(&staging_name, 0o700)
        .context("create node policy staging directory")?;
    let written = (|| {
        for (section_name, body) in &update.generation.policies {
            let filename = OsString::from(format!("{section_name}.yaml"));
            let bytes =
                crate::node_document::render_signed_item(section_name, "policy", body, identity)?;
            staging.atomic_write_pinned_if_same(
                &filename,
                None,
                &bytes,
                0o600,
                crate::NODE_RUNTIME_TEMP_PURPOSE,
            )?;
        }
        if let Some(sections) = &update.generation.operator_sections {
            let bytes = crate::node_document::render_signed_item(
                "operator_sections",
                "policy",
                &operator_sections_body(sections),
                identity,
            )?;
            staging.atomic_write_pinned_if_same(
                OsStr::new(OPERATOR_SECTIONS_FILE),
                None,
                &bytes,
                0o600,
                crate::NODE_RUNTIME_TEMP_PURPOSE,
            )?;
        }
        staging.sync_tree_bounded(lillux::DirectoryTraversalBudget::new(
            MAX_POLICY_FILES,
            MAX_POLICY_DEPTH,
        ))?;
        let staged_generation =
            load_policy_generation_from_directory(app_root, &staging, trust_store, &policy_table)
                .context("verify complete staged node policy generation")?;
        if staged_generation.digest != update.generation.digest {
            bail!(
                "staged node policy generation digest {} does not match requested {}",
                staged_generation.digest,
                update.generation.digest
            );
        }

        Ok::<(), anyhow::Error>(())
    })();
    if let Err(error) = written {
        if let Some(candidate) = node_root.open_child_directory(&staging_name)?
            && candidate.is_same_directory(&staging)?
        {
            let _ = candidate.remove_contents_recursive_bounded(
                lillux::DirectoryTraversalBudget::new(MAX_POLICY_FILES, MAX_POLICY_DEPTH),
            );
            let _ = node_root
                .remove_empty_child_if_same(&staging_name, &candidate)
                .map(|receipt| receipt.is_some());
        }
        return Err(error);
    }
    Ok(StagedPolicyGeneration {
        node_root,
        current,
        staging,
        path: node_root_path.join(POLICY_STAGING_DIRECTORY),
    })
}

/// Publish one complete validated generation. The caller must hold the same
/// state lock used by the daemon and every offline node mutation.
pub fn publish_policy_update(
    app_root: &Path,
    update: &NodePolicyUpdate,
    identity: &NodeIdentity,
    trust_store: &ryeos_engine::trust::TrustStore,
    state_lock: &crate::state_lock::StateLock,
) -> Result<PathBuf> {
    let StagedPolicyGeneration {
        node_root,
        current,
        staging,
        ..
    } = stage_policy_update(app_root, update, identity, trust_store, state_lock)?;
    let target_name = OsStr::new(POLICIES_DIRECTORY);
    let staging_name = OsString::from(POLICY_STAGING_DIRECTORY);
    let mut committed = false;
    let result = (|| {
        if let Some(current) = current.as_ref() {
            match node_root.exchange_child_directories_if_same(
                target_name,
                current,
                &staging_name,
                &staging,
            ) {
                Ok(()) => {}
                Err(error) if error.namespace_committed() => {
                    tracing::warn!(%error, "node policy generation committed before durability warning");
                }
                Err(error) => return Err(error.into()),
            }
            committed = true;
            let cleanup = current
                .remove_contents_recursive_bounded(lillux::DirectoryTraversalBudget::new(
                    MAX_POLICY_FILES,
                    MAX_POLICY_DEPTH,
                ))
                .and_then(|()| {
                    node_root
                        .remove_empty_child_if_same(&staging_name, current)
                        .map(|receipt| receipt.is_some())
                        .and_then(|removed| {
                            if removed {
                                Ok(())
                            } else {
                                bail!("retired node policy generation remained non-empty")
                            }
                        })
                });
            if let Err(error) = cleanup {
                tracing::warn!(error = %format!("{error:#}"), "node policy generation committed with retired staging cleanup pending");
            }
        } else {
            match node_root.rename_child_directory_noreplace(&staging_name, target_name, &staging) {
                Ok(()) => {}
                Err(error) if error.namespace_committed() => {
                    tracing::warn!(%error, "node policy generation published before durability warning");
                }
                Err(error) => return Err(error.into()),
            }
            committed = true;
        }
        Ok::<(), anyhow::Error>(())
    })();
    if result.is_err()
        && !committed
        && let Some(candidate) = node_root.open_child_directory(&staging_name)?
    {
        let is_unpublished_stage = candidate.is_same_directory(&staging)?;
        let is_proven_retired = if let Some(current) = current.as_ref() {
            let target_is_published_stage = match node_root.open_child_directory(target_name)? {
                Some(target) => target.is_same_directory(&staging)?,
                None => false,
            };
            candidate.is_same_directory(current)? && target_is_published_stage
        } else {
            false
        };
        if is_unpublished_stage || is_proven_retired {
            let _ = candidate.remove_contents_recursive_bounded(
                lillux::DirectoryTraversalBudget::new(MAX_POLICY_FILES, MAX_POLICY_DEPTH),
            );
            let _ = node_root
                .remove_empty_child_if_same(&staging_name, &candidate)
                .map(|receipt| receipt.is_some());
        }
    }
    result?;
    Ok(policy_directory(app_root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_sections_stay_within_half_of_the_policy_file_bound() {
        let registered = NodePolicyTable::new().sections().count();
        assert!(
            registered < MAX_POLICY_FILES / 2,
            "{registered} registered node-policy sections plus the operator-sections record \
             exceed half of the {MAX_POLICY_FILES}-file generation bound; raise the bound before \
             a node's policy directory reaches it"
        );
    }

    #[test]
    fn every_authored_init_profile_compiles_as_one_complete_generation() {
        let profile_directory =
            ryeos_engine::test_support::workspace_root().join("bundles/.ryeos/node/init/profiles");
        let mut profiles = std::fs::read_dir(&profile_directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        profiles.sort();
        assert!(!profiles.is_empty(), "init profile inventory is empty");

        let table = NodePolicyTable::new();
        for path in profiles {
            assert_eq!(
                path.extension().and_then(|value| value.to_str()),
                Some("yaml")
            );
            let raw = std::fs::read_to_string(&path).unwrap();
            let body = lillux::signature::strip_signature_lines(&raw);
            let profile: NodeInitProfile = serde_yaml::from_str(&body).unwrap();
            profile
                .validate(&table, &path)
                .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
            let host_classes = profile.host_classes().unwrap();
            assert!(!host_classes.is_empty(), "{}", path.display());
            for host_class in host_classes {
                profile
                    .for_host_class(&host_class)
                    .and_then(|selected| selected.validated_generation(&table, &path))
                    .unwrap_or_else(|error| panic!("{} {host_class}: {error:#}", path.display()));
            }
        }
    }

    #[test]
    fn a_section_this_release_does_not_read_is_refused_typed() {
        let table = NodePolicyTable::new();
        let mut policies = authored_profile("standard")
            .for_host_class("local_unconfined")
            .unwrap()
            .policies;
        policies.insert(
            "membership".to_owned(),
            serde_json::json!({ "schema": 2, "classes": {} }),
        );
        let error = validate_policy_bodies(&table, &policies, Path::new("standard.yaml"))
            .expect_err("a retired section must not load");
        let unknown = error
            .downcast_ref::<SectionUnknown>()
            .unwrap_or_else(|| panic!("expected the typed refusal, got {error:#}"));
        assert_eq!(unknown.section, "membership");
        assert!(error.to_string().starts_with(SectionUnknown::CODE));
    }

    fn authored_profile(name: &str) -> NodeInitProfile {
        let raw = std::fs::read_to_string(
            ryeos_engine::test_support::workspace_root()
                .join(format!("bundles/.ryeos/node/init/profiles/{name}.yaml")),
        )
        .unwrap();
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw)).unwrap()
    }

    #[test]
    fn the_isolation_section_digest_ignores_other_sections_and_follows_its_own() {
        use crate::node_policy::compile_generation;

        let table = NodePolicyTable::new();
        let app_root = tempfile::tempdir().unwrap();
        let path = std::path::Path::new("standard.yaml");
        let compile = |edit: &dyn Fn(&mut NodeInitProfile)| {
            let mut profile = authored_profile("standard")
                .for_host_class("local_unconfined")
                .unwrap();
            edit(&mut profile);
            let generation = profile.validated_generation(&table, path).unwrap();
            let snapshot =
                compile_generation(app_root.path(), &table, &generation, &"a".repeat(64)).unwrap();
            let isolation = snapshot
                .section_digest::<ryeos_engine::isolation::IsolationPolicy>()
                .unwrap()
                .to_owned();
            (snapshot.generation_digest().to_owned(), isolation)
        };
        let (base_generation, base_isolation) = compile(&|_| {});
        let (same_generation, same_isolation) = compile(&|_| {});
        assert_eq!(
            (base_generation.as_str(), base_isolation.as_str()),
            (same_generation.as_str(), same_isolation.as_str()),
            "an unchanged policy has stable digests"
        );

        // Another section changes: the generation digest moves, the isolation
        // section's own digest does not.
        let (other_generation, other_isolation) = compile(&|profile| {
            let authorization = profile.policies.get_mut("authorization").unwrap();
            let warn = authorization["warn_before_secs"].as_u64().unwrap();
            authorization["warn_before_secs"] = (warn + 1).into();
        });
        assert_ne!(other_generation, base_generation);
        assert_eq!(other_isolation, base_isolation);

        // The isolation policy changes: its own digest moves.
        let (_, changed_isolation) = compile(&|profile| {
            let isolation = profile.policies.get_mut("isolation").unwrap();
            let open = isolation
                .pointer("/policy/limits/open_files")
                .unwrap()
                .as_u64()
                .unwrap();
            *isolation.pointer_mut("/policy/limits/open_files").unwrap() = (open + 1).into();
        });
        assert_ne!(changed_isolation, base_isolation);
    }

    #[test]
    fn a_generation_takes_the_shipped_bundle_staging_member_and_refuses_a_bad_or_absent_one() {
        use crate::node_policy::compile_generation;
        use crate::node_policy::sections::bundle_staging::BundleStagingPolicy;

        let table = NodePolicyTable::new();
        let app_root = tempfile::tempdir().unwrap();
        let path = std::path::Path::new("standard.yaml");
        let compile = |edit: &dyn Fn(&mut NodeInitProfile)| {
            let mut profile = authored_profile("standard")
                .for_host_class("local_unconfined")
                .unwrap();
            edit(&mut profile);
            profile
                .validated_generation(&table, path)
                .and_then(|generation| {
                    compile_generation(app_root.path(), &table, &generation, &"a".repeat(64))
                })
        };

        // The shipped member compiles to the shipped bounds.
        let snapshot = compile(&|_| {}).unwrap();
        let bounds = snapshot.require::<BundleStagingPolicy>().unwrap();
        assert_eq!(
            (
                bounds.max_node_bytes,
                bounds.max_node_stages,
                bounds.max_owner_bytes,
                bounds.max_owner_stages
            ),
            (2 * 1024 * 1024 * 1024, 64, 512 * 1024 * 1024, 16)
        );

        // No code default: an absent member is an incomplete generation.
        assert!(
            compile(&|profile| {
                profile.policies.remove("bundle_staging").unwrap();
            })
            .is_err()
        );
        // A zero cap, an unknown field and a missing field are refused, not
        // replaced by a default.
        assert!(
            compile(&|profile| {
                profile.policies.get_mut("bundle_staging").unwrap()["max_owner_stages"] = 0.into();
            })
            .is_err()
        );
        assert!(
            compile(&|profile| {
                profile.policies.get_mut("bundle_staging").unwrap()["fallback"] = 1.into();
            })
            .is_err()
        );
        assert!(
            compile(&|profile| {
                profile
                    .policies
                    .get_mut("bundle_staging")
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove("max_node_bytes");
            })
            .is_err()
        );
    }

    #[test]
    fn declared_import_roots_are_admitted_into_the_generation() {
        let table = NodePolicyTable::new();
        let app_root = tempfile::tempdir().unwrap();
        let mut profile = authored_profile("core").for_host_class("local").unwrap();
        let mut body = serde_json::json!({
            "schema": 4,
            "roots": {},
            "declared_roots": {"inline": {"path": "{app_root}/imports/inline"}},
            "limits": {
                "max_depth": 8,
                "max_entries": 8,
                "max_file_bytes": 1024,
                "max_total_bytes": 1024,
                "store_budget_bytes": 2048,
                "minimum_free_bytes": 1024
            },
            "content_tier": {
                "max_entries": 8,
                "max_file_bytes": 1024,
                "max_total_bytes": 1024,
                "max_manifest_bytes": 4096
            },
            "managed_activation": {"enabled": false, "limits": null}
        });
        profile.policies.insert(
            super::super::sections::external_content::SECTION_NAME.to_owned(),
            body.take(),
        );
        let admitted = profile.admit_import_roots(app_root.path()).unwrap();
        let generation = admitted
            .validated_generation(&table, Path::new("inline.yaml"))
            .unwrap();
        let roots = &generation.policies()["external_content"]["roots"];
        assert_eq!(
            roots["inline"]["path"],
            serde_json::json!(app_root.path().join("imports/inline").to_string_lossy())
        );
        assert!(roots["inline"]["root_identity"]["inode"].as_u64().unwrap() != 0);
    }

    #[test]
    fn hosted_controller_declares_products_root_admitted_at_init() {
        let table = NodePolicyTable::new();
        let app_root = tempfile::tempdir().unwrap();
        let selected = authored_profile("hosted-controller")
            .for_host_class("hosted")
            .unwrap();
        let admitted = selected.admit_import_roots(app_root.path()).unwrap();
        let generation = admitted
            .validated_generation(&table, Path::new("hosted-controller.yaml"))
            .unwrap();
        let roots = &generation.policies()["external_content"]["roots"];
        assert_eq!(
            roots["products"]["path"],
            serde_json::json!(app_root.path().join("imports/products").to_string_lossy())
        );
        assert!(
            roots["products"]["root_identity"]["inode"]
                .as_u64()
                .unwrap()
                != 0
        );
    }

    #[test]
    fn composition_profiles_declare_a_local_and_a_hosted_class_and_init_selects_one() {
        let table = NodePolicyTable::new();
        let path = Path::new("profile.yaml");
        let declared: [(&str, &[&str]); 4] = [
            ("core", &["hosted", "local"]),
            ("core-scheduling", &["hosted", "local"]),
            ("hosted-controller", &["hosted", "hosted_enforced", "local"]),
            ("standard", &["hosted", "local", "local_unconfined"]),
        ];
        for (name, classes) in declared {
            let profile = authored_profile(name);
            assert_eq!(profile.host_classes().unwrap(), classes, "{name}");
            let listed = classes.join(", ");
            // The unselected profile is not a node generation.
            let error = format!(
                "{:#}",
                profile.validated_generation(&table, path).unwrap_err()
            );
            assert!(error.contains("exactly one host class"), "{name}: {error}");
            let refused = format!("{:#}", profile.for_host_class("edge").unwrap_err());
            assert!(
                refused.contains("does not declare host class `edge`") && refused.contains(&listed),
                "{name}: {refused}"
            );
            for host_class in classes.iter().copied() {
                let selected = profile.for_host_class(host_class).unwrap();
                assert_eq!(selected.host_classes().unwrap(), [host_class]);
                let policy: ryeos_engine::isolation::IsolationPolicy =
                    selected.typed_policy(&table, path).unwrap();
                assert_eq!(policy.host_class, host_class);
                // Every policy other than isolation is the profile's own.
                for (section, body) in profile.policies() {
                    if section != "isolation" {
                        assert_eq!(&selected.policies()[section], body);
                    }
                }
            }
        }
        // The hosted floor names the weaker grades a hosted container can
        // prove and never the per-scope guarantees only a qualified host
        // supervisor provides.
        let hosted: ryeos_engine::isolation::IsolationPolicy = authored_profile("core")
            .for_host_class("hosted")
            .unwrap()
            .typed_policy(&table, path)
            .unwrap();
        let names = hosted
            .requires_capabilities
            .iter()
            .map(|entry| entry.label())
            .collect::<Vec<_>>();
        assert!(
            names.contains(&"any_of(accounting, residency:swap_absent)".to_owned()),
            "{names:?}"
        );
        assert!(
            names
                .iter()
                .any(|label| label.contains("termination:enclosure_trusted_init")),
            "{names:?}"
        );
        assert!(
            hosted.required_process_scope_capabilities().is_empty(),
            "{names:?}"
        );
        let local: ryeos_engine::isolation::IsolationPolicy = authored_profile("core")
            .for_host_class("local")
            .unwrap()
            .typed_policy(&table, path)
            .unwrap();
        assert!(!local.required_process_scope_capabilities().is_empty());
        // A profile without a hosted variant declares its local classes only.
        assert_eq!(
            authored_profile("local-inference").host_classes().unwrap(),
            ["local", "local_unconfined"]
        );
        assert_eq!(
            authored_profile("hosted-node").host_classes().unwrap(),
            ["hosted"]
        );
    }

    #[test]
    fn explicit_member_cut_preserves_other_policies_and_checks_exact_predecessor() {
        use ryeos_engine::trust::TrustStore;
        let root = tempfile::tempdir().unwrap();
        let node = root.path().join(ryeos_engine::AI_DIR).join("node");
        let identity_path = node.join("identity/private_key.pem");
        std::fs::create_dir_all(identity_path.parent().unwrap()).unwrap();
        let identity = NodeIdentity::create(&identity_path).unwrap();
        let trust =
            TrustStore::from_registry(identity.verifying_key().clone(), Vec::new()).unwrap();
        let directory = policy_directory(root.path());
        std::fs::create_dir_all(&directory).unwrap();
        let profile_path = ryeos_engine::test_support::workspace_root()
            .join("bundles/.ryeos/node/init/profiles/standard.yaml");
        let profile: NodeInitProfile =
            serde_yaml::from_str(&std::fs::read_to_string(profile_path).unwrap()).unwrap();
        let mut policies = profile.for_host_class("local").unwrap().policies;
        let replacement = policies["isolation"].clone();
        policies.insert(
            "isolation".into(),
            serde_json::json!({"retired_shape": true}),
        );
        for (section, body) in &policies {
            std::fs::write(
                directory.join(format!("{section}.yaml")),
                crate::node_document::render_signed_item(section, "policy", body, &identity)
                    .unwrap(),
            )
            .unwrap();
        }
        let table = NodePolicyTable::new();
        assert!(load_policy_generation(root.path(), &trust, &table).is_err());
        let source = root.path().join("replacement.yaml");
        let update = prepare_policy_member_replacement(
            root.path(),
            &trust,
            &table,
            "local",
            "isolation",
            replacement.clone(),
            &source,
        )
        .unwrap();
        for (section, body) in &policies {
            if section != "isolation" {
                assert_eq!(&update.generation.policies[section], body);
            }
        }
        // The node's host class is fixed: a replacement isolation policy for
        // another class is refused, and so is any replacement on a node whose
        // binding names a class the resulting policy is not for.
        let mut reclassed = replacement.clone();
        let classes = reclassed["policy"]["host_classes"].as_object_mut().unwrap();
        let local = classes.remove("local").unwrap();
        classes.insert("hosted".to_owned(), local);
        let refused = format!(
            "{:#}",
            prepare_policy_member_replacement(
                root.path(),
                &trust,
                &table,
                "local",
                "isolation",
                reclassed,
                &source,
            )
            .err()
            .expect("a replacement for another host class is refused")
        );
        assert!(
            refused.contains("for host class `hosted`")
                && refused.contains("initialized under host class `local`"),
            "{refused}"
        );
        let refused = format!(
            "{:#}",
            prepare_policy_member_replacement(
                root.path(),
                &trust,
                &table,
                "hosted",
                "isolation",
                replacement.clone(),
                &source,
            )
            .err()
            .expect("a replacement for another host class is refused")
        );
        assert!(
            refused.contains("a node's host class does not change"),
            "{refused}"
        );
        // A different obsolete body is still a different predecessor. Exact
        // byte authority matters even though the retired schema is opaque.
        std::fs::write(
            directory.join("isolation.yaml"),
            crate::node_document::render_signed_item(
                "isolation",
                "policy",
                &serde_json::json!({"different_retired_shape": true}),
                &identity,
            )
            .unwrap(),
        )
        .unwrap();
        let lock = crate::state_lock::StateLock::acquire(&crate::state_lock::default_lock_path(
            root.path(),
        ))
        .unwrap();
        let error =
            publish_policy_update(root.path(), &update, &identity, &trust, &lock).unwrap_err();
        assert!(
            error.to_string().contains("changed before publication"),
            "{error:#}"
        );
        let update = prepare_policy_member_replacement(
            root.path(),
            &trust,
            &table,
            "local",
            "isolation",
            replacement,
            &source,
        )
        .unwrap();
        publish_policy_update(root.path(), &update, &identity, &trust, &lock).unwrap();
        assert_eq!(
            load_policy_generation(root.path(), &trust, &table).unwrap(),
            update.generation
        );
    }

    struct CarryFixture {
        root: tempfile::TempDir,
        identity: NodeIdentity,
        trust: ryeos_engine::trust::TrustStore,
        table: NodePolicyTable,
        profile: NodePolicyGeneration,
    }

    impl CarryFixture {
        fn new() -> Self {
            use ryeos_engine::trust::TrustStore;
            let root = tempfile::tempdir().unwrap();
            let identity_path = root
                .path()
                .join(ryeos_engine::AI_DIR)
                .join("node/identity/private_key.pem");
            std::fs::create_dir_all(identity_path.parent().unwrap()).unwrap();
            let identity = NodeIdentity::create(&identity_path).unwrap();
            let trust =
                TrustStore::from_registry(identity.verifying_key().clone(), Vec::new()).unwrap();
            let table = NodePolicyTable::new();
            let profile = authored_profile("standard")
                .for_host_class("local")
                .unwrap()
                .validated_generation(&table, Path::new("profile.yaml"))
                .unwrap();
            Self {
                root,
                identity,
                trust,
                table,
                profile,
            }
        }

        /// Install a generation as it lies on disk, with or without a record.
        fn install(&self, policies: &BTreeMap<String, Value>, record: Option<&[&str]>) {
            super::test_support::install_signed_generation(
                self.root.path(),
                &self.identity,
                policies,
                record,
            );
        }

        fn cut(&self, choices: &PolicyCarryChoices) -> Result<NodePolicyGeneration> {
            prepare_schema_cut_carrying_operator_policy(
                self.root.path(),
                &self.trust,
                &self.table,
                "local",
                self.profile.clone(),
                choices,
                Path::new("profile.yaml"),
            )
            .map(|update| update.generation)
        }
    }

    fn operator_ingest_ignore() -> Value {
        serde_json::json!({"schema": 2, "patterns": ["operator-only/", "target/"]})
    }

    fn sections(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn a_replacement_carries_recorded_operator_sections_and_retakes_the_rest() {
        let fixture = CarryFixture::new();
        let mut installed = fixture.profile.policies().clone();
        installed.insert("ingest_ignore".into(), operator_ingest_ignore());
        // A profile section in a retired shape is retaken, not interpreted.
        installed.insert(
            "isolation".into(),
            serde_json::json!({"retired_shape": true}),
        );
        fixture.install(&installed, Some(&["ingest_ignore"]));

        let carried = fixture.cut(&PolicyCarryChoices::default()).unwrap();
        assert_eq!(
            carried.policies()["ingest_ignore"],
            operator_ingest_ignore()
        );
        assert_eq!(
            carried.policies()["isolation"],
            fixture.profile.policies()["isolation"]
        );
        assert_eq!(
            carried.operator_sections(),
            Some(&sections(&["ingest_ignore"]))
        );

        // A rerun after the exchange computes the same generation.
        fixture.install(carried.policies(), Some(&["ingest_ignore"]));
        assert_eq!(
            fixture
                .cut(&PolicyCarryChoices::default())
                .unwrap()
                .digest(),
            carried.digest()
        );
        assert_eq!(
            load_policy_generation(fixture.root.path(), &fixture.trust, &fixture.table)
                .unwrap()
                .digest(),
            carried.digest()
        );

        // Resetting a recorded section takes the profile's and forgets it.
        let reset = fixture
            .cut(&PolicyCarryChoices {
                reset: sections(&["ingest_ignore"]),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            reset.policies()["ingest_ignore"],
            fixture.profile.policies()["ingest_ignore"]
        );
        assert_eq!(reset.operator_sections(), Some(&BTreeSet::new()));
    }

    #[test]
    fn a_replacement_names_every_operator_section_that_no_longer_validates() {
        let fixture = CarryFixture::new();
        let mut installed = fixture.profile.policies().clone();
        installed.insert(
            "ingest_ignore".into(),
            serde_json::json!({"retired_shape": true}),
        );
        fixture.install(&installed, Some(&["ingest_ignore"]));
        let refused = format!(
            "{:#}",
            fixture
                .cut(&PolicyCarryChoices::default())
                .expect_err("a carried section must validate")
        );
        assert!(
            refused.contains("`ingest_ignore`") && refused.contains("nothing was changed"),
            "{refused}"
        );
        // The explicit reset takes the profile's instead.
        assert!(
            fixture
                .cut(&PolicyCarryChoices {
                    reset: sections(&["ingest_ignore"]),
                    ..Default::default()
                })
                .is_ok()
        );
    }

    #[test]
    fn an_unrecorded_generation_asks_about_every_section_that_differs() {
        let fixture = CarryFixture::new();
        let mut installed = fixture.profile.policies().clone();
        installed.insert("ingest_ignore".into(), operator_ingest_ignore());
        fixture.install(&installed, None);
        let installed_generation =
            load_policy_generation(fixture.root.path(), &fixture.trust, &fixture.table).unwrap();
        assert_eq!(installed_generation.operator_sections(), None);

        let refused = format!(
            "{:#}",
            fixture
                .cut(&PolicyCarryChoices::default())
                .expect_err("an unrecorded difference is never reset silently")
        );
        assert!(
            refused.contains("ingest_ignore") && refused.contains("--keep-section"),
            "{refused}"
        );

        let kept = fixture
            .cut(&PolicyCarryChoices {
                keep: sections(&["ingest_ignore"]),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(kept.policies()["ingest_ignore"], operator_ingest_ignore());
        assert_eq!(
            kept.operator_sections(),
            Some(&sections(&["ingest_ignore"]))
        );

        let reset = fixture
            .cut(&PolicyCarryChoices {
                reset: sections(&["ingest_ignore"]),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(reset.digest(), fixture.profile.digest());

        assert!(
            fixture
                .cut(&PolicyCarryChoices {
                    keep: sections(&["ingest_ignore"]),
                    reset: sections(&["ingest_ignore"]),
                })
                .is_err()
        );
    }

    #[test]
    fn a_generation_without_a_record_keeps_its_bodies_only_digest() {
        let fixture = CarryFixture::new();
        let policies = fixture.profile.policies().clone();
        fixture.install(&policies, None);
        let unrecorded =
            load_policy_generation(fixture.root.path(), &fixture.trust, &fixture.table).unwrap();
        let bodies_only =
            ryeos_state::objects::canonical_value_digest(&serde_json::to_value(&policies).unwrap())
                .unwrap();
        assert_eq!(unrecorded.digest(), bodies_only);
        fixture.install(&policies, Some(&[]));
        let recorded =
            load_policy_generation(fixture.root.path(), &fixture.trust, &fixture.table).unwrap();
        assert_ne!(recorded.digest(), bodies_only);
        assert_eq!(recorded.digest(), fixture.profile.digest());
    }

    #[test]
    fn policy_apply_records_its_section_only_where_a_record_exists() {
        let fixture = CarryFixture::new();
        let policies = fixture.profile.policies().clone();
        let apply = || {
            prepare_policy_member_replacement(
                fixture.root.path(),
                &fixture.trust,
                &fixture.table,
                "local",
                "ingest_ignore",
                operator_ingest_ignore(),
                Path::new("policy.yaml"),
            )
            .unwrap()
            .generation
        };
        fixture.install(&policies, Some(&[]));
        assert_eq!(
            apply().operator_sections(),
            Some(&sections(&["ingest_ignore"]))
        );
        // Recording only this section on an unrecorded generation would let
        // the next replacement drop earlier, unknown operator changes.
        fixture.install(&policies, None);
        assert_eq!(apply().operator_sections(), None);
    }

    #[test]
    fn a_generation_missing_a_registered_section_refuses_with_the_cure() {
        let fixture = CarryFixture::new();
        let section = crate::node_policy::sections::event_storage::SECTION_NAME;
        let mut installed = fixture.profile.policies().clone();
        installed.remove(section);
        fixture.install(&installed, Some(&[]));
        let error = load_policy_generation(fixture.root.path(), &fixture.trust, &fixture.table)
            .expect_err("a generation without a registered section does not load");
        let missing = error
            .downcast_ref::<NodePolicySectionsMissing>()
            .expect("the refusal is typed");
        assert_eq!(missing.sections, vec![section.to_owned()]);
        // The refusal is the shared rule's answer for the table's own names.
        assert_eq!(
            missing.sections,
            crate::node_policy::mandatory_sections_absent(
                &fixture.table,
                fixture.table.sections().map(|section| section.name()),
                |name| installed.contains_key(name),
            )
        );
        let message = error.to_string();
        assert!(
            message.contains(POLICY_GENERATION_RESET_COMMAND) && message.contains(section),
            "{message}"
        );
    }

    #[test]
    fn a_generation_that_cannot_be_read_is_not_a_start_refusal() {
        let root = tempfile::tempdir().unwrap();
        let error = load_policy_generation(
            root.path(),
            &ryeos_engine::trust::TrustStore::empty(),
            &NodePolicyTable::new(),
        )
        .expect_err("no generation is installed");
        assert!(
            crate::startup_refusal::StartupRefused::find(&error).is_none(),
            "{error:#}"
        );
    }

    #[test]
    fn a_stale_section_refusal_shows_text_that_begins_with_its_code_through_any_context() {
        let error = NodePolicySectionSchemaStale {
            directory: std::path::PathBuf::from("generation"),
            section: "section".to_owned(),
            stored: 1,
            required: 2,
            reset_section_needed: false,
            profile: None,
            host_class: None,
            after_reset: None,
        }
        .into_start_refusal()
        .context("settle authority acts")
        .context("start");
        let shown = crate::startup_refusal::StartupRefused::shown(&error);
        assert!(
            shown.starts_with(NodePolicySectionSchemaStale::CODE),
            "{shown}"
        );
    }

    #[test]
    fn a_stale_section_schema_refuses_with_the_exact_cure() {
        let section = crate::node_policy::sections::ui_browser_sessions::SECTION_NAME;
        let fixture = CarryFixture::new();
        let mut installed = fixture.profile.policies().clone();
        let body = installed.get_mut(section).unwrap();
        body["schema"] = serde_json::json!(5);
        body.as_object_mut().unwrap().remove("max_art_grants");

        // An operator-applied section also needs --reset-section.
        fixture.install(&installed, Some(&[section]));
        let error = load_policy_generation(fixture.root.path(), &fixture.trust, &fixture.table)
            .expect_err("a schema-5 section does not load");
        let stale = NodePolicySectionSchemaStale::of(&error)
            .expect("the refusal is typed")
            .clone();
        assert_eq!((stale.stored, stale.required), (5, 8));
        assert!(stale.reset_section_needed);
        // The refusal is one of what the files say: the daemon stops its
        // supervisor on it, and the text a status shows begins with its code
        // and carries the cure.
        let refused = crate::startup_refusal::StartupRefused::find(&error)
            .expect("a stale section is a start refusal");
        assert_eq!(refused.code(), NodePolicySectionSchemaStale::CODE);
        assert!(
            error
                .to_string()
                .starts_with("node_policy_section_schema_stale: "),
            "{error:#}"
        );
        assert!(
            error
                .to_string()
                .contains("ryeos node reset policy-generation"),
            "{error:#}"
        );
        let filled = stale
            .clone()
            .with_installed_profile(Some("standard".to_owned()), Some("local".to_owned()));
        assert_eq!(
            filled.cure_command(),
            "ryeos node reset policy-generation --node-profile standard --host-class local \
             --reset-section ui_browser_sessions --confirm"
        );
        let message = filled.to_string();
        assert!(
            message.contains(&filled.cure_command())
                && message.contains("schema 5")
                && message.contains("schema 8"),
            "{message}"
        );

        // The named cure works: without the reset the operator-applied body is
        // carried and refused; with it the replacement validates.
        fixture
            .cut(&PolicyCarryChoices::default())
            .expect_err("the stale operator body is not carried");
        fixture
            .cut(&PolicyCarryChoices {
                reset: sections(&[section]),
                ..PolicyCarryChoices::default()
            })
            .expect("the reset replacement validates");

        // A profile-sourced section needs no --reset-section.
        fixture.install(&installed, Some(&[]));
        let error = load_policy_generation(fixture.root.path(), &fixture.trust, &fixture.table)
            .expect_err("a schema-5 section does not load");
        let stale = NodePolicySectionSchemaStale::of(&error).unwrap();
        assert!(!stale.reset_section_needed);
        assert!(
            stale
                .cure_command()
                .ends_with("--host-class <host-class> --confirm"),
            "{}",
            stale.cure_command()
        );
    }

    /// A node whose generation holds `bundle_staging` at schema 1, which
    /// bounded each requesting key, refuses to load it, naming the section,
    /// both schemas and the cure.
    #[test]
    fn a_bundle_staging_section_at_schema_one_refuses_with_the_cure() {
        let section = crate::node_policy::sections::bundle_staging::SECTION_NAME;
        let fixture = CarryFixture::new();
        let mut installed = fixture.profile.policies().clone();
        installed.insert(
            section.to_owned(),
            serde_json::json!({
                "schema": 1,
                "max_node_bytes": 2147483648_u64,
                "max_node_stages": 64,
                "max_key_bytes": 536870912_u64,
                "max_key_stages": 16
            }),
        );
        fixture.install(&installed, Some(&[]));
        let error = load_policy_generation(fixture.root.path(), &fixture.trust, &fixture.table)
            .expect_err("a schema-1 bundle_staging section does not load");
        let stale = NodePolicySectionSchemaStale::of(&error)
            .expect("the refusal is typed")
            .clone()
            .with_installed_profile(Some("standard".to_owned()), Some("local".to_owned()));
        assert_eq!(stale.section, section);
        assert_eq!((stale.stored, stale.required), (1, 2));
        assert!(!stale.reset_section_needed);
        let message = stale.to_string();
        println!("{message}");
        let tail = message
            .split_once(" holds ")
            .map(|(_, tail)| tail)
            .expect("the refusal names the generation's directory first");
        assert_eq!(
            tail,
            "a `bundle_staging` section at schema 1, but this release requires schema 2 and \
             reads no earlier schema; with the daemon stopped, run `ryeos node reset \
             policy-generation --node-profile standard --host-class local --confirm` (add \
             --source <seed-root> unless the image seed is at /usr/share/ryeos)"
        );
    }

    #[test]
    fn a_stale_command_registration_names_the_init_that_admits_commands_and_no_other_section_does()
    {
        let fixture = CarryFixture::new();
        let section = crate::node_policy::sections::command_registration::SECTION_NAME;
        let mut installed = fixture.profile.policies().clone();
        let body = installed.get_mut(section).unwrap();
        body["schema"] = serde_json::json!(1);
        body["bundle_source_caps"] = serde_json::json!({"core": []});
        fixture.install(&installed, Some(&[]));
        let error = load_policy_generation(fixture.root.path(), &fixture.trust, &fixture.table)
            .expect_err("a schema-1 section does not load");
        let stale = NodePolicySectionSchemaStale::of(&error)
            .expect("the refusal is typed")
            .clone();
        assert_eq!((stale.stored, stale.required), (1, 2));
        let message = stale
            .with_installed_profile(Some("standard".to_owned()), Some("local".to_owned()))
            .to_string();
        assert!(
            message.contains("ryeos node reset policy-generation --node-profile standard")
                && message.contains("then run `ryeos init`"),
            "{message}"
        );
        // The replacement the printed command makes validates.
        fixture
            .cut(&PolicyCarryChoices::default())
            .expect("the replacement validates");

        // Another stale section is not told to run an init.
        let other = crate::node_policy::sections::ui_browser_sessions::SECTION_NAME;
        let mut installed = fixture.profile.policies().clone();
        let body = installed.get_mut(other).unwrap();
        body["schema"] = serde_json::json!(5);
        body.as_object_mut().unwrap().remove("max_art_grants");
        fixture.install(&installed, Some(&[]));
        let error = load_policy_generation(fixture.root.path(), &fixture.trust, &fixture.table)
            .expect_err("a schema-5 section does not load");
        assert!(!error.to_string().contains("ryeos init"), "{error}");
    }

    #[test]
    fn installed_bodies_list_a_generation_the_strict_loader_refuses() {
        let section = crate::node_policy::sections::ui_browser_sessions::SECTION_NAME;
        let fixture = CarryFixture::new();
        let mut installed = fixture.profile.policies().clone();
        let body = installed.get_mut(section).unwrap();
        body["schema"] = serde_json::json!(5);
        body.as_object_mut().unwrap().remove("max_art_grants");
        fixture.install(&installed, Some(&[section]));

        // The strict loader refuses the stale section.
        let error = load_policy_generation(fixture.root.path(), &fixture.trust, &fixture.table)
            .expect_err("a schema-5 section does not load");
        assert!(NodePolicySectionSchemaStale::of(&error).is_some());

        // The meaning-blind read lists every section and the operator record.
        let listed = read_installed_policy_bodies(fixture.root.path(), &fixture.trust)
            .unwrap()
            .expect("the node has a generation");
        assert_eq!(listed.policies, installed);
        assert_eq!(listed.operator_sections, Some(sections(&[section])));

        // A generation without the record lists it as absent.
        fixture.install(&installed, None);
        let listed = read_installed_policy_bodies(fixture.root.path(), &fixture.trust)
            .unwrap()
            .unwrap();
        assert_eq!(listed.operator_sections, None);

        // A node with no generation directory lists nothing.
        std::fs::remove_dir_all(policy_directory(fixture.root.path())).unwrap();
        assert!(
            read_installed_policy_bodies(fixture.root.path(), &fixture.trust)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn installed_bodies_refuse_a_member_changed_after_signing() {
        let section = crate::node_policy::sections::ui_browser_sessions::SECTION_NAME;
        let fixture = CarryFixture::new();
        let mut installed = fixture.profile.policies().clone();
        installed.get_mut(section).unwrap()["schema"] = serde_json::json!(5);
        fixture.install(&installed, Some(&[section]));
        read_installed_policy_bodies(fixture.root.path(), &fixture.trust)
            .expect("the untouched generation reads");

        let path = policy_directory(fixture.root.path()).join(format!("{section}.yaml"));
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str("tampered: true\n");
        std::fs::write(&path, text).unwrap();
        read_installed_policy_bodies(fixture.root.path(), &fixture.trust)
            .expect_err("a member changed after signing is refused");

        // The operator record is a signed member too.
        fixture.install(&installed, Some(&[section]));
        let path = policy_directory(fixture.root.path()).join(OPERATOR_SECTIONS_FILE);
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str("tampered: true\n");
        std::fs::write(&path, text).unwrap();
        read_installed_policy_bodies(fixture.root.path(), &fixture.trust)
            .expect_err("an operator record changed after signing is refused");
    }

    #[test]
    fn a_replacement_takes_a_newly_required_section_from_the_profile() {
        let fixture = CarryFixture::new();
        let section = crate::node_policy::sections::event_storage::SECTION_NAME;
        let mut installed = fixture.profile.policies().clone();
        installed.remove(section);
        installed.insert("ingest_ignore".into(), operator_ingest_ignore());

        // Recorded generation: the operator's section carries forward and the
        // new section comes from the profile, with or without naming it.
        fixture.install(&installed, Some(&["ingest_ignore"]));
        for choices in [
            PolicyCarryChoices::default(),
            PolicyCarryChoices {
                reset: sections(&[section]),
                ..Default::default()
            },
        ] {
            let cut = fixture.cut(&choices).unwrap();
            assert_eq!(cut.policies()[section], fixture.profile.policies()[section]);
            assert_eq!(cut.policies()["ingest_ignore"], operator_ingest_ignore());
            assert_eq!(cut.operator_sections(), Some(&sections(&["ingest_ignore"])));
        }
        // A section the installed generation lacks cannot be kept.
        let refused = fixture
            .cut(&PolicyCarryChoices {
                keep: sections(&[section]),
                ..Default::default()
            })
            .expect_err("an absent section cannot be kept")
            .to_string();
        assert!(refused.contains("section to keep"), "{refused}");

        // Unrecorded generation: only sections it holds that differ from the
        // profile need a choice; the new section is not one of them.
        fixture.install(&installed, None);
        let refused = format!(
            "{:#}",
            fixture
                .cut(&PolicyCarryChoices::default())
                .expect_err("the unrecorded difference still needs a choice")
        );
        assert!(
            refused.contains("ingest_ignore") && !refused.contains(section),
            "{refused}"
        );
        let cut = fixture
            .cut(&PolicyCarryChoices {
                keep: sections(&["ingest_ignore"]),
                reset: sections(&[section]),
            })
            .unwrap();
        assert_eq!(cut.policies()[section], fixture.profile.policies()[section]);
        assert_eq!(cut.policies()["ingest_ignore"], operator_ingest_ignore());
    }

    mod host_resources_carry;
}
