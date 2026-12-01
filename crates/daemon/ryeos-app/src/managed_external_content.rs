//! Trusted acquisition recipes for external content that is intentionally not
//! shipped in an installed bundle.
//!
//! The portable recipe says only how to obtain exact bytes and which existing
//! consumer declaration each member supplies. The consumer remains authority
//! for realization ID, file/tree kind, pinned manifest digest, and mount. Node
//! policy separately controls whether and within what limits acquisition may
//! run on this site.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::managed_external_content_operation::AcquisitionMode;
use ryeos_node_runtime::node_policy::sections::external_content::{
    ExternalContentImportLimits, ManagedExternalContentActivationPolicy,
};

pub const MANAGED_ACTIVATION_SCHEMA: &str = "ryeos.external_content_activation.v3";
pub const MANAGED_ACTIVATION_ARCHIVE_FORMAT: &str = "tar_gzip";
const MAX_PORTABLE_ARCHIVES: usize = 8;
const MAX_PORTABLE_MEMBERS: usize = 1024;
const MAX_PORTABLE_ARCHIVE_ENTRIES: usize =
    ryeos_state::objects::MAX_EXTERNAL_REALIZATION_ENTRIES + 1;
const MAX_MAPPED_ACTIVATION_STAGING_ENTRIES: usize = MAX_PORTABLE_MEMBERS
    * (ryeos_state::external_content::MAX_CAPTURE_DEPTH + 1)
    + ryeos_state::objects::MAX_EXTERNAL_CONTENT_ACTIVATION_COMPONENTS;
const MAX_WHOLE_TREE_ACTIVATION_STAGING_ENTRIES: usize = MAX_PORTABLE_ARCHIVES
    * MAX_PORTABLE_ARCHIVE_ENTRIES
    + ryeos_state::objects::MAX_EXTERNAL_CONTENT_ACTIVATION_COMPONENTS;
// One portable document may use mapped and whole-tree shapes on different
// sources. Cleanup/reset must therefore cover their joint legal namespace,
// not merely the larger shape in isolation.
pub const MAX_MANAGED_ACTIVATION_STAGING_ENTRIES: usize =
    MAX_MAPPED_ACTIVATION_STAGING_ENTRIES + MAX_WHOLE_TREE_ACTIVATION_STAGING_ENTRIES;

fn deserialize_required_nullable<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedMemberDisposition {
    Import,
    VerifyOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedComponentStorage {
    Content,
    LargeContent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedActivationMember {
    pub path: String,
    pub disposition: ManagedMemberDisposition,
    pub sha256: String,
    pub maximum_bytes: u64,
    pub executable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedActivationSource {
    pub id: String,
    pub url: String,
    pub archive_format: String,
    pub sha256: String,
    pub maximum_compressed_bytes: u64,
    pub maximum_expanded_bytes: u64,
    pub maximum_entries: usize,
    #[serde(default)]
    pub members: Vec<ManagedActivationMember>,
}

/// One selected archive member placed into a consumer realization. File-shaped
/// consumers require exactly one mapping with no target. Tree-shaped consumers
/// require a canonical target for every mapping; acquisition creates only
/// those regular files and their parent directories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedActivationComponentMember {
    pub source: String,
    pub member: String,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub target: Option<String>,
}

/// Signed capture ceilings for an exact publisher-produced archive subtree.
/// These are acquisition bounds, not manifest authority: the resolved
/// consumer still supplies the required manifest kind and digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedActivationComponentBounds {
    pub maximum_entries: usize,
    pub maximum_depth: usize,
    pub maximum_file_bytes: u64,
    pub maximum_total_bytes: u64,
}

/// The two deliberately closed ways acquisition may materialize one existing
/// consumer declaration. `Mapped` selects exact regular members. A
/// `WholeArchiveTree` strips one canonical archive prefix and admits only its
/// already-final directory, regular-file, and internal-relative-symlink
/// entries. Neither shape can run a transform or author bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManagedActivationComponentShape {
    Mapped {
        members: Vec<ManagedActivationComponentMember>,
    },
    WholeArchiveTree {
        source: String,
        prefix: String,
        bounds: ManagedActivationComponentBounds,
    },
}

/// Selected acquisition members mapped to one existing consumer
/// external-content ID. Kind, pinned manifest digest, schema, and mount are
/// deliberately absent: admission derives them from the resolved consumer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedActivationComponent {
    pub id: String,
    pub storage: ManagedComponentStorage,
    pub shape: ManagedActivationComponentShape,
}

impl ManagedActivationComponent {
    pub fn mapped_members(&self) -> Option<&[ManagedActivationComponentMember]> {
        match &self.shape {
            ManagedActivationComponentShape::Mapped { members } => Some(members),
            ManagedActivationComponentShape::WholeArchiveTree { .. } => None,
        }
    }

    pub fn whole_archive_tree(&self) -> Option<(&str, &str, &ManagedActivationComponentBounds)> {
        match &self.shape {
            ManagedActivationComponentShape::WholeArchiveTree {
                source,
                prefix,
                bounds,
            } => Some((source, prefix, bounds)),
            ManagedActivationComponentShape::Mapped { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedExternalContentActivation {
    pub schema: String,
    pub consumer_ref: String,
    pub sources: Vec<ManagedActivationSource>,
    pub components: Vec<ManagedActivationComponent>,
}

#[derive(Debug, Clone)]
pub struct ResolvedManagedActivationComponent {
    pub recipe: ManagedActivationComponent,
    pub expected_manifest_hash: String,
    pub expected_manifest_kind: String,
    pub declaration_kind: ryeos_engine::external_content::ExternalContentKind,
    pub declaration_mount_root: ryeos_engine::external_content::ExternalContentMountRoot,
    pub declaration_mount: String,
    pub qualification_allowance: Option<
        ryeos_state::external_content::qualification_allowance::ContentQualificationAllowance,
    >,
    pub capture_bounds: ManagedActivationComponentBounds,
    pub expected_file_sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ResolvedManagedExternalContentActivation {
    pub activation_ref: String,
    pub activation_program_digest: String,
    pub publisher_fingerprint: String,
    pub document: ManagedExternalContentActivation,
    pub components: Vec<ResolvedManagedActivationComponent>,
}

impl ManagedExternalContentActivation {
    /// Compile the portable signed recipe without consulting this node.
    pub fn from_value(value: &Value) -> anyhow::Result<Self> {
        let mut payload = value.clone();
        if let Some(category) = payload
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("managed external-content config must be an object"))?
            .remove("category")
            && !category.is_string()
        {
            bail!("managed external-content config category must be a string");
        }
        let document: Self = serde_json::from_value(payload)
            .context("parse managed external-content acquisition config")?;
        document.validate_portable()?;
        Ok(document)
    }

    pub fn validate_portable(&self) -> anyhow::Result<()> {
        if self.schema != MANAGED_ACTIVATION_SCHEMA {
            bail!("managed external-content activation schema is not current");
        }
        validate_canonical_ref("activation consumer ref", &self.consumer_ref)?;
        if self.sources.is_empty() || self.sources.len() > MAX_PORTABLE_ARCHIVES {
            bail!("managed activation source count exceeds the portable contract");
        }
        if self.components.is_empty()
            || self.components.len()
                > ryeos_state::objects::MAX_EXTERNAL_CONTENT_ACTIVATION_COMPONENTS
        {
            bail!("managed activation component count is outside the supported range");
        }

        let mut source_ids = BTreeSet::new();
        let mut source_members = BTreeMap::<(&str, &str), &ManagedActivationMember>::new();
        let mut imported_members = BTreeSet::new();
        let mut total_members = 0usize;
        for source in &self.sources {
            validate_id("activation source id", &source.id)?;
            if !source_ids.insert(source.id.as_str()) {
                bail!("managed activation repeats a source id");
            }
            validate_portable_source_url(&source.url)?;
            if source.archive_format != MANAGED_ACTIVATION_ARCHIVE_FORMAT {
                bail!("managed activation source archive format is unsupported");
            }
            validate_hash("activation archive digest", &source.sha256)?;
            if source.maximum_compressed_bytes == 0
                || source.maximum_expanded_bytes == 0
                || source.maximum_compressed_bytes
                    > ryeos_state::objects::MAX_LARGE_CONTENT_TOTAL_BYTES
                || source.maximum_expanded_bytes
                    > ryeos_state::objects::MAX_LARGE_CONTENT_TOTAL_BYTES
            {
                bail!("managed activation archive bounds exceed the portable contract");
            }
            if source.maximum_entries == 0 || source.maximum_entries > MAX_PORTABLE_ARCHIVE_ENTRIES
            {
                bail!("managed activation archive entry bound exceeds the portable contract");
            }
            total_members = total_members
                .checked_add(source.members.len())
                .ok_or_else(|| anyhow::anyhow!("activation member ceiling overflow"))?;
            for member in &source.members {
                validate_member_path(&member.path)?;
                validate_hash("activation member digest", &member.sha256)?;
                if member.maximum_bytes == 0
                    || member.maximum_bytes > ryeos_state::objects::MAX_LARGE_CONTENT_FILE_BYTES
                {
                    bail!("managed activation member bound exceeds the portable contract");
                }
                if source_members
                    .insert((source.id.as_str(), member.path.as_str()), member)
                    .is_some()
                {
                    bail!("managed activation repeats a source member");
                }
                if member.disposition == ManagedMemberDisposition::Import {
                    imported_members.insert((source.id.as_str(), member.path.as_str()));
                }
            }
        }
        if total_members > MAX_PORTABLE_MEMBERS {
            bail!("managed activation selected-member count exceeds the portable contract");
        }

        let mut component_ids = BTreeSet::new();
        let mut consumed_imports = BTreeSet::new();
        let mut mapped_sources = BTreeSet::new();
        let mut whole_tree_sources = BTreeSet::new();
        for component in &self.components {
            validate_id("activation component id", &component.id)?;
            if !component_ids.insert(component.id.as_str()) {
                bail!("managed activation repeats a component id");
            }
            match &component.shape {
                ManagedActivationComponentShape::Mapped { members } => {
                    validate_mapped_component(
                        component,
                        members,
                        &source_members,
                        &mut consumed_imports,
                        &mut mapped_sources,
                    )?;
                }
                ManagedActivationComponentShape::WholeArchiveTree {
                    source,
                    prefix,
                    bounds,
                } => {
                    validate_id("whole-tree activation source", source)?;
                    validate_member_path(prefix)?;
                    if prefix.len() > ryeos_state::objects::MAX_EXTERNAL_CONTENT_PATH_BYTES {
                        bail!("whole-tree activation prefix exceeds the portable path bound");
                    }
                    validate_component_bounds(bounds, component.storage)?;
                    let source_recipe = self.source_by_id(source)?;
                    if !source_recipe.members.is_empty() {
                        bail!("whole-tree activation source cannot also select members");
                    }
                    if source_recipe.maximum_entries < bounds.maximum_entries.saturating_add(1) {
                        bail!("whole-tree activation source entry bound cannot contain its tree");
                    }
                    if !whole_tree_sources.insert(source.as_str()) {
                        bail!("whole-tree activation source is consumed more than once");
                    }
                }
            }
        }
        if !mapped_sources.is_disjoint(&whole_tree_sources) {
            bail!("managed activation source cannot mix mapped and whole-tree consumption");
        }
        for source in &self.sources {
            if source.members.is_empty() && !whole_tree_sources.contains(source.id.as_str()) {
                bail!("managed activation source has neither selected members nor a whole tree");
            }
        }
        if consumed_imports != imported_members {
            bail!("every imported activation member must map to exactly one component");
        }
        Ok(())
    }

    /// Admit the portable recipe against this node and the already-resolved
    /// consumer. Repeated facts are derived here and retained only as compiled
    /// assertions for the import/bind operation.
    pub fn admit(
        &self,
        acquisition_mode: AcquisitionMode,
        policy: &ManagedExternalContentActivationPolicy,
        import_limits: &ExternalContentImportLimits,
        declarations: &[ryeos_engine::external_content::ExternalContentDeclaration],
        large_content_supported: bool,
    ) -> anyhow::Result<Vec<ResolvedManagedActivationComponent>> {
        self.validate_portable()?;
        policy.validate()?;
        import_limits.validate()?;
        if self.sources.len() > policy.max_archives {
            bail!("managed activation archive count exceeds node policy");
        }
        let mut total_compressed = 0u64;
        let mut total_expanded = 0u64;
        let mut total_entries = 0usize;
        for source in &self.sources {
            if acquisition_mode == AcquisitionMode::Online {
                if !policy.allow_online {
                    bail!(
                        "node policy does not permit online managed external-content acquisition"
                    );
                }
                admit_source_url(&source.url, policy)?;
            }
            if source.maximum_compressed_bytes > policy.max_compressed_bytes
                || source.maximum_expanded_bytes > policy.max_expanded_bytes
            {
                bail!("managed activation archive bounds exceed node policy");
            }
            total_compressed = total_compressed
                .checked_add(source.maximum_compressed_bytes)
                .ok_or_else(|| anyhow::anyhow!("activation compressed byte ceiling overflow"))?;
            total_expanded = total_expanded
                .checked_add(source.maximum_expanded_bytes)
                .ok_or_else(|| anyhow::anyhow!("activation expanded byte ceiling overflow"))?;
            total_entries = total_entries
                .checked_add(source.maximum_entries)
                .ok_or_else(|| anyhow::anyhow!("activation archive entry ceiling overflow"))?;
            if source
                .members
                .iter()
                .any(|member| member.maximum_bytes > policy.max_member_bytes)
            {
                bail!("managed activation member bound exceeds node policy");
            }
        }
        if total_compressed > policy.max_compressed_bytes
            || total_expanded > policy.max_expanded_bytes
            || total_entries > policy.max_members
        {
            bail!("managed activation aggregate bounds exceed node policy");
        }

        let required = declarations
            .iter()
            .filter(|declaration| {
                declaration.mode == ryeos_engine::external_content::ExternalContentMode::Pinned
                    && declaration.locator.is_none()
            })
            .map(|declaration| (declaration.id.as_str(), declaration))
            .collect::<BTreeMap<_, _>>();
        if required.len() != self.components.len() {
            bail!(
                "managed activation must supply every locator-free pinned consumer realization exactly once"
            );
        }
        let mut resolved = Vec::with_capacity(self.components.len());
        for component in &self.components {
            let declaration = required.get(component.id.as_str()).ok_or_else(|| {
                anyhow::anyhow!(
                    "managed activation component {} is not a pinned consumer realization",
                    component.id
                )
            })?;
            let (capture_bounds, expected_file_sha256) = match &component.shape {
                ManagedActivationComponentShape::Mapped { members } => {
                    derive_mapped_capture_bounds(self, members, declaration.kind)?
                }
                ManagedActivationComponentShape::WholeArchiveTree { bounds, .. } => {
                    if declaration.kind != ryeos_engine::external_content::ExternalContentKind::Tree
                    {
                        bail!("whole-archive-tree activation requires a tree consumer");
                    }
                    (bounds.clone(), None)
                }
            };
            if capture_bounds.maximum_file_bytes > policy.max_member_bytes {
                bail!("managed activation component file bound exceeds node policy");
            }
            if capture_bounds.maximum_depth > import_limits.max_depth
                || capture_bounds.maximum_entries > import_limits.max_entries
                || capture_bounds.maximum_file_bytes > import_limits.max_file_bytes
                || capture_bounds.maximum_total_bytes > import_limits.max_total_bytes
            {
                bail!("managed activation component exceeds node import policy");
            }
            let expected_manifest_hash = declaration
                .digest
                .clone()
                .ok_or_else(|| anyhow::anyhow!("pinned consumer realization has no digest"))?;
            let expected_manifest_kind = match component.storage {
                ManagedComponentStorage::Content => {
                    ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND
                }
                ManagedComponentStorage::LargeContent if large_content_supported => {
                    ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND
                }
                ManagedComponentStorage::LargeContent => {
                    bail!("consumer kind has no signed large-content grant")
                }
            };
            resolved.push(ResolvedManagedActivationComponent {
                recipe: component.clone(),
                expected_manifest_hash,
                expected_manifest_kind: expected_manifest_kind.to_owned(),
                declaration_kind: declaration.kind,
                declaration_mount_root: declaration.mount_root,
                declaration_mount: declaration.mount.clone(),
                qualification_allowance: declaration.qualification_allowance.clone(),
                capture_bounds,
                expected_file_sha256,
            });
        }
        resolved.sort_by(|left, right| left.recipe.id.cmp(&right.recipe.id));
        Ok(resolved)
    }

    fn source_by_id(&self, id: &str) -> anyhow::Result<&ManagedActivationSource> {
        self.sources
            .iter()
            .find(|source| source.id == id)
            .ok_or_else(|| anyhow::anyhow!("managed activation component names an absent source"))
    }
}

fn validate_mapped_component<'a>(
    component: &'a ManagedActivationComponent,
    members: &'a [ManagedActivationComponentMember],
    source_members: &BTreeMap<(&'a str, &'a str), &'a ManagedActivationMember>,
    consumed_imports: &mut BTreeSet<(&'a str, &'a str)>,
    mapped_sources: &mut BTreeSet<&'a str>,
) -> anyhow::Result<()> {
    if members.is_empty() || members.len() > MAX_PORTABLE_MEMBERS {
        bail!("managed activation component member count is outside the portable contract");
    }
    let tree_candidate = members.iter().any(|mapping| mapping.target.is_some());
    if tree_candidate && members.iter().any(|mapping| mapping.target.is_none()) {
        bail!("tree-shaped activation component has a member without a target");
    }
    if !tree_candidate && members.len() != 1 {
        bail!("file-shaped activation component candidate must select exactly one member");
    }
    let mut targets = BTreeSet::new();
    let mut tree_entries = BTreeSet::new();
    let mut component_maximum_bytes = 0u64;
    for mapping in members {
        validate_id("activation component source", &mapping.source)?;
        validate_member_path(&mapping.member)?;
        mapped_sources.insert(mapping.source.as_str());
        if let Some(target) = &mapping.target {
            validate_member_path(target)?;
            if target.len() > ryeos_state::objects::MAX_EXTERNAL_CONTENT_PATH_BYTES {
                bail!("activation tree target exceeds the portable path bound");
            }
            if target.split('/').count() > ryeos_state::external_content::MAX_CAPTURE_DEPTH {
                bail!("activation tree target exceeds the portable depth bound");
            }
            if !targets.insert(target.as_str()) {
                bail!("activation tree component repeats a target path");
            }
            insert_tree_namespace(target, &mut tree_entries);
            let maximum_entries = match component.storage {
                ManagedComponentStorage::Content => {
                    ryeos_state::objects::MAX_EXTERNAL_CONTENT_ENTRIES
                }
                ManagedComponentStorage::LargeContent => {
                    ryeos_state::objects::MAX_LARGE_CONTENT_MANIFEST_ENTRIES
                }
            };
            if tree_entries.len() > maximum_entries {
                bail!("activation tree component exceeds the portable entry bound");
            }
        }
        let Some(member) = source_members.get(&(mapping.source.as_str(), mapping.member.as_str()))
        else {
            bail!("activation component names an absent source member");
        };
        if member.disposition != ManagedMemberDisposition::Import {
            bail!("activation component does not name an imported source member");
        }
        component_maximum_bytes = component_maximum_bytes
            .checked_add(member.maximum_bytes)
            .ok_or_else(|| anyhow::anyhow!("activation component byte bound overflow"))?;
        if component.storage == ManagedComponentStorage::Content
            && member.maximum_bytes > ryeos_state::objects::MAX_EXTERNAL_CONTENT_FILE_BYTES
        {
            bail!("ordinary-content activation member has a large-content byte bound");
        }
        if !consumed_imports.insert((mapping.source.as_str(), mapping.member.as_str())) {
            bail!("an imported activation member is consumed more than once");
        }
    }
    if component.storage == ManagedComponentStorage::Content
        && component_maximum_bytes > ryeos_state::objects::MAX_EXTERNAL_CONTENT_TOTAL_BYTES
    {
        bail!("ordinary-content activation component has an excessive aggregate byte bound");
    }
    Ok(())
}

fn validate_component_bounds(
    bounds: &ManagedActivationComponentBounds,
    storage: ManagedComponentStorage,
) -> anyhow::Result<()> {
    let (maximum_entries, maximum_file_bytes, maximum_total_bytes) = match storage {
        ManagedComponentStorage::Content => (
            ryeos_state::objects::MAX_EXTERNAL_CONTENT_ENTRIES,
            ryeos_state::objects::MAX_EXTERNAL_CONTENT_FILE_BYTES,
            ryeos_state::objects::MAX_EXTERNAL_CONTENT_TOTAL_BYTES,
        ),
        ManagedComponentStorage::LargeContent => (
            ryeos_state::objects::MAX_LARGE_CONTENT_MANIFEST_ENTRIES,
            ryeos_state::objects::MAX_LARGE_CONTENT_FILE_BYTES,
            ryeos_state::objects::MAX_LARGE_CONTENT_TOTAL_BYTES,
        ),
    };
    if bounds.maximum_entries == 0
        || bounds.maximum_entries > maximum_entries
        || bounds.maximum_depth == 0
        || bounds.maximum_depth > ryeos_state::external_content::MAX_CAPTURE_DEPTH
        || bounds.maximum_file_bytes == 0
        || bounds.maximum_file_bytes > maximum_file_bytes
        || bounds.maximum_total_bytes == 0
        || bounds.maximum_total_bytes > maximum_total_bytes
        || bounds.maximum_file_bytes > bounds.maximum_total_bytes
    {
        bail!("whole-tree activation bounds exceed the portable storage contract");
    }
    Ok(())
}

fn derive_mapped_capture_bounds(
    document: &ManagedExternalContentActivation,
    members: &[ManagedActivationComponentMember],
    declaration_kind: ryeos_engine::external_content::ExternalContentKind,
) -> anyhow::Result<(ManagedActivationComponentBounds, Option<String>)> {
    let mut maximum_total_bytes = 0u64;
    let mut maximum_file_bytes = 0u64;
    let mut maximum_depth = 1usize;
    let mut tree_entries = BTreeSet::new();
    for mapping in members {
        let member = document.member(&mapping.source, &mapping.member)?;
        maximum_total_bytes = maximum_total_bytes
            .checked_add(member.maximum_bytes)
            .ok_or_else(|| anyhow::anyhow!("activation component byte bound overflow"))?;
        maximum_file_bytes = maximum_file_bytes.max(member.maximum_bytes);
        if let Some(target) = mapping.target.as_deref() {
            maximum_depth = maximum_depth.max(target.split('/').count());
            insert_tree_namespace(target, &mut tree_entries);
        }
    }
    let (maximum_entries, expected_file_sha256) = match declaration_kind {
        ryeos_engine::external_content::ExternalContentKind::File => {
            if members.len() != 1 || members[0].target.is_some() {
                bail!("managed activation file realization requires one untargeted member");
            }
            let member = document.member(&members[0].source, &members[0].member)?;
            (1, Some(member.sha256.clone()))
        }
        ryeos_engine::external_content::ExternalContentKind::Tree => {
            if members.iter().any(|mapping| mapping.target.is_none()) {
                bail!("managed activation tree realization requires targeted members");
            }
            let mut targets = members
                .iter()
                .map(|mapping| mapping.target.as_deref().expect("checked above"))
                .collect::<Vec<_>>();
            targets.sort_unstable();
            for (index, left) in targets.iter().enumerate() {
                for right in targets.iter().skip(index + 1) {
                    if path_contains(left, right) || path_contains(right, left) {
                        bail!("managed activation tree targets overlap");
                    }
                }
            }
            (tree_entries.len(), None)
        }
    };
    Ok((
        ManagedActivationComponentBounds {
            maximum_entries,
            maximum_depth,
            maximum_file_bytes,
            maximum_total_bytes,
        },
        expected_file_sha256,
    ))
}

impl ResolvedManagedExternalContentActivation {
    /// Read the consumer's signed selection, not a policy chosen by the
    /// acquisition recipe or qualification caller. This remains input data;
    /// resolving the policy and authenticating execution are separate joins.
    pub fn qualification_allowance(
        &self,
        id: &str,
    ) -> anyhow::Result<
        &ryeos_state::external_content::qualification_allowance::ContentQualificationAllowance,
    > {
        let allowance = self
            .component(id)?
            .qualification_allowance
            .as_ref()
            .ok_or_else(|| {
                anyhow::anyhow!("consumer declaration has no qualification allowance")
            })?;
        allowance.validate()?;
        anyhow::ensure!(
            allowance.activation_ref == self.activation_ref,
            "consumer qualification allowance names a different activation"
        );
        Ok(allowance)
    }

    pub fn component(&self, id: &str) -> anyhow::Result<&ResolvedManagedActivationComponent> {
        self.components
            .iter()
            .find(|component| component.recipe.id == id)
            .ok_or_else(|| anyhow::anyhow!("managed activation component {id} is absent"))
    }

    pub fn source(&self, id: &str) -> anyhow::Result<&ManagedActivationSource> {
        self.document
            .sources
            .iter()
            .find(|source| source.id == id)
            .ok_or_else(|| anyhow::anyhow!("managed activation source {id} is absent"))
    }

    pub fn member(&self, source: &str, member: &str) -> anyhow::Result<&ManagedActivationMember> {
        self.source(source)?
            .members
            .iter()
            .find(|candidate| candidate.path == member)
            .ok_or_else(|| anyhow::anyhow!("managed activation component member is absent"))
    }
}

impl ManagedExternalContentActivation {
    fn member(&self, source: &str, member: &str) -> anyhow::Result<&ManagedActivationMember> {
        self.sources
            .iter()
            .find(|candidate| candidate.id == source)
            .and_then(|candidate| {
                candidate
                    .members
                    .iter()
                    .find(|candidate| candidate.path == member)
            })
            .ok_or_else(|| anyhow::anyhow!("managed activation component member is absent"))
    }
}

pub fn resolve_activation(
    state: &crate::state::AppState,
    activation_ref: &str,
    acquisition_mode: AcquisitionMode,
) -> anyhow::Result<ResolvedManagedExternalContentActivation> {
    Ok(resolve_activation_with_policy(state, activation_ref, acquisition_mode, None)?.0)
}

/// Qualification-only resolution. Ordinary acquisition does not resolve or
/// interpret compatibility policy. The selected policy is read under the
/// same checked generation operation as activation and consuming item.
pub fn resolve_activation_for_qualification(
    state: &crate::state::AppState,
    activation_ref: &str,
    acquisition_mode: AcquisitionMode,
    declaration_id: &str,
) -> anyhow::Result<(
    ResolvedManagedExternalContentActivation,
    ryeos_state::external_content::products::qualification::ProductQualificationPolicySource,
)> {
    let (activation, policy, _) = resolve_activation_qualification_authority(
        state,
        activation_ref,
        acquisition_mode,
        declaration_id,
    )?;
    Ok((activation, policy))
}

/// Retain the exact signed activation definition from the same generation as
/// its consumer-selected policy. The caller must still authenticate the
/// activation receipt and content binding before using this declaration.
pub fn resolve_activation_qualification_authority(
    state: &crate::state::AppState,
    activation_ref: &str,
    acquisition_mode: AcquisitionMode,
    declaration_id: &str,
) -> anyhow::Result<(
    ResolvedManagedExternalContentActivation,
    ryeos_state::external_content::products::qualification::ProductQualificationPolicySource,
    ryeos_state::external_content::products::qualification::QualificationConsumerDeclarationAuthority,
)>{
    let (activation, selection) = resolve_activation_with_policy(
        state,
        activation_ref,
        acquisition_mode,
        Some(declaration_id),
    )?;
    let (policy, authority) = selection
        .ok_or_else(|| anyhow::anyhow!("qualification resolution has no selected policy"))?;
    Ok((activation, policy, authority))
}

fn resolve_activation_with_policy(
    state: &crate::state::AppState,
    activation_ref: &str,
    acquisition_mode: AcquisitionMode,
    qualification_declaration_id: Option<&str>,
) -> anyhow::Result<(
    ResolvedManagedExternalContentActivation,
    Option<(
        ryeos_state::external_content::products::qualification::ProductQualificationPolicySource,
        ryeos_state::external_content::products::qualification::QualificationConsumerDeclarationAuthority,
    )>,
)>{
    let import_policy = state.node_policy.require::<
        ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportPolicyRecord,
    >()?;
    let policy = import_policy.managed_activation.require_enabled()?;
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(activation_ref)
        .map_err(|error| anyhow::anyhow!("invalid activation ref: {error}"))?;
    if canonical.to_string() != activation_ref || canonical.kind != "config" {
        bail!("managed activation requires one canonical config ref");
    }
    // The activation and its consumer are one signed relationship. Resolving
    // them in separate generation operations permits a Bundle replacement
    // between reads to assemble a source program that never existed.
    let (effective, consumer, document, publisher_fingerprint, qualification_policy) =
        state.engine.with_checked_bundle_generation(|generation| {
            let effective =
                generation.effective_item(ryeos_engine::engine::EffectiveItemRequest {
                    logical_project: ryeos_engine::contracts::LogicalProject::Absent(ryeos_engine::contracts::LogicalProjectAbsence::Projectless),
                    item_ref: canonical,
                    expected_kind: Some("config".to_owned()),
                    project_root: None,
                    subject_resolution_authority:
                        ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
                })?;
            require_trusted_bundle_item(&effective, "managed activation config")?;
            let publisher_fingerprint = item_publisher(&effective, "managed activation config")?;
            let document = ManagedExternalContentActivation::from_value(&effective.composed_value)?;
            let consumer_ref =
                ryeos_engine::canonical_ref::CanonicalRef::parse(&document.consumer_ref)
                    .map_err(|error| anyhow::anyhow!("invalid activation consumer ref: {error}"))?;
            let consumer =
                generation.effective_item(ryeos_engine::engine::EffectiveItemRequest {
                    logical_project: ryeos_engine::contracts::LogicalProject::Absent(ryeos_engine::contracts::LogicalProjectAbsence::Projectless),
                    item_ref: consumer_ref,
                    expected_kind: None,
                    project_root: None,
                    subject_resolution_authority:
                        ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
                })?;
            let qualification_policy = if let Some(id) = qualification_declaration_id {
                require_trusted_bundle_item(&consumer, "qualification consumer")?;
                let declarations: Vec<ryeos_engine::external_content::ExternalContentDeclaration> = serde_json::from_value(
                    consumer.composed_value.get("external_content").cloned()
                        .context("qualification consumer has no content declarations")?,
                )?;
                let declaration = declarations.iter().find(|entry| entry.id == id)
                    .context("qualification consumer declaration is absent")?;
                let allowance = declaration.qualification_allowance.as_ref()
                    .context("qualification consumer has no signed allowance")?;
                allowance.validate()?;
                anyhow::ensure!(allowance.activation_ref == activation_ref,
                    "qualification consumer selected a different activation");
                let source = crate::operator_external_content::product_qualification::resolve_current_bundle_qualification_policy_in_generation(generation, &allowance.policy_ref)?;
                allowance.validate_policy_source(&source)?;
                let activation_definition = ryeos_state::external_content::products::qualification::ProductQualificationBundleDefinitionIdentity {
                    canonical_ref: effective.canonical_ref.clone(),
                    raw_content_digest: effective.source.content_hash.clone(),
                    effective_definition_digest: effective.effective_definition_digest.as_str().into(),
                    publisher_fingerprint: publisher_fingerprint.clone(),
                };
                activation_definition.validate()?;
                let authority = ryeos_state::external_content::products::qualification::QualificationConsumerDeclarationAuthority::ActivatedContent {
                    activation_definition,
                    declaration_id: id.into(),
                    allowance: allowance.clone(),
                };
                Some((source, authority))
            } else { None };
            Ok::<_, anyhow::Error>((effective, consumer, document, publisher_fingerprint, qualification_policy))
        })?;
    require_trusted_bundle_item(&consumer, "managed activation consumer")?;
    let consumer_publisher = item_publisher(&consumer, "managed activation consumer")?;
    if consumer_publisher != publisher_fingerprint {
        bail!("managed activation and consumer must share one trusted bundle publisher");
    }
    let external_contract = state
        .engine
        .kinds
        .get(&consumer.kind)
        .and_then(|kind| kind.external_content_contract())
        .ok_or_else(|| {
            anyhow::anyhow!("managed activation consumer kind has no external-content contract")
        })?;
    let declarations: Vec<ryeos_engine::external_content::ExternalContentDeclaration> =
        serde_json::from_value(
            consumer
                .composed_value
                .get("external_content")
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!("managed activation consumer declares no external content")
                })?,
        )
        .context("parse resolved consumer external-content declarations")?;
    let components = document.admit(
        acquisition_mode,
        policy,
        &import_policy.limits,
        &declarations,
        external_contract.large_content.is_some(),
    )?;
    let activation_program_digest =
        ryeos_state::objects::canonical_value_digest(&serde_json::json!({
            "activation": {
                "canonical_ref": effective.canonical_ref,
                "kind": effective.kind,
                "publisher_fingerprint": publisher_fingerprint,
                "trust_class": effective.trust_class,
                "composed_value": effective.composed_value,
            },
            "consumer": {
                "canonical_ref": consumer.canonical_ref,
                "kind": consumer.kind,
                "publisher_fingerprint": consumer_publisher,
                "trust_class": consumer.trust_class,
                "external_content": declarations,
                "large_content_supported": external_contract.large_content.is_some(),
            }
        }))?;
    Ok((
        ResolvedManagedExternalContentActivation {
            activation_ref: effective.canonical_ref,
            activation_program_digest,
            publisher_fingerprint,
            document,
            components,
        },
        qualification_policy,
    ))
}

fn require_trusted_bundle_item(
    item: &ryeos_engine::engine::EffectiveItem,
    label: &str,
) -> anyhow::Result<()> {
    if !item.trusted
        || item.trust_class != ryeos_engine::resolution::TrustClass::TrustedBundle
        || item.source.bundle_root.is_none()
    {
        bail!("{label} must be a trusted installed-bundle item");
    }
    Ok(())
}

fn item_publisher(
    item: &ryeos_engine::engine::EffectiveItem,
    label: &str,
) -> anyhow::Result<String> {
    item.provenance
        .root
        .signer_fingerprint
        .clone()
        .ok_or_else(|| anyhow::anyhow!("{label} has no publisher"))
}

fn validate_portable_source_url(value: &str) -> anyhow::Result<()> {
    let parsed = url::Url::parse(value).context("parse managed activation source URL")?;
    if parsed.as_str() != value
        || parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.port().is_some() && !loopback_test_source(&parsed))
    {
        bail!("managed activation source must be a canonical HTTPS URL");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("managed activation source has no HTTPS host"))?;
    if host != host.to_ascii_lowercase() {
        bail!("managed activation source host is not canonical");
    }
    Ok(())
}

/// Whether a source URL names a loopback address, which a test-support build
/// lets carry a port so its harness can serve archives from an ephemeral
/// loopback listener. Every other rule still holds: HTTPS only, no userinfo,
/// query or fragment, and the node policy must still admit the host.
#[cfg(feature = "test-support")]
fn loopback_test_source(parsed: &url::Url) -> bool {
    match parsed.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        _ => false,
    }
}

/// A production build admits no source URL with a port.
#[cfg(not(feature = "test-support"))]
fn loopback_test_source(_parsed: &url::Url) -> bool {
    false
}

/// The fixed loopback TLS material a test-support build trusts for managed
/// archive downloads, and the server identity its harness serves them with.
/// The leaf names only 127.0.0.1 and ::1. None of this exists in a production
/// build.
#[cfg(feature = "test-support")]
pub mod loopback_test_tls {
    /// The root certificate (DER, base64) test-support archive downloads trust
    /// beside the public roots.
    pub const ROOT_DER_BASE64: &str = "MIIBljCCATygAwIBAgIUfyK76pJK0p0q/9kl452zws7bAW0wCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweUnllT1MgbG9vcGJhY2sga25vd24gdGVzdCByb290MB4XDTI2MTIwMTAzNTgwMVoXDTQ2MTEyNjAzNTgwMVowKTEnMCUGA1UEAwweUnllT1MgbG9vcGJhY2sga25vd24gdGVzdCByb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEQJfOD73W/bqx0ocaSvAPGtKPFSRXuzC1SRKeueFiPo+BguGAavEfHw3aYQIeYp6fr4auOGtwTHF0T29AosT/PKNCMEAwHQYDVR0OBBYEFJqjc/PZYak3XK9+KU5imuSKxc6YMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIBpkOeJ7Vy2+wHeUs3Ym9wre+ziJ47BMoinlUZwvxi9xAiEAkJdnT6u26a93JhKm9ORFsZLo4GGUjKO/RFhzRrEYFiU=";
    /// The loopback server certificate (DER, base64), issued by the root above.
    pub const SERVER_DER_BASE64: &str = "MIIBrTCCAVSgAwIBAgIUcYM0hheURVEm/pncqGKT1YMoFd4wCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwweUnllT1MgbG9vcGJhY2sga25vd24gdGVzdCByb290MB4XDTI2MTIwMTAzNTgwMloXDTQ2MTEyNjAzNTgwMlowKzEpMCcGA1UEAwwgUnllT1MgbG9vcGJhY2sga25vd24gdGVzdCBzZXJ2ZXIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAR/BBaosN72S7ql2zKvtLxrPPEAP+NWaFtw/hRBrwQ2sazqu3tu2t8iGOMa1xbVii+x1cnsVqmJLvZRUcK6zZaSo1gwVjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAhBgNVHREEGjAYhwR/AAABhxAAAAAAAAAAAAAAAAAAAAABMAoGCCqGSM49BAMCA0cAMEQCIDvF6/+3yc2Z9gzJjkMC14+00P6SJwcFjRYN34chnby3AiBhPG+voRYaep353hVzXisOJrne4nfpXja+hV59/LsJWQ==";
    /// The loopback server key (PKCS#8 DER, base64).
    pub const SERVER_KEY_DER_BASE64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgabP6tAhh6lnnKaB/DsEE3uT2WEknAChEnHbTO2WzeIuhRANCAAR/BBaosN72S7ql2zKvtLxrPPEAP+NWaFtw/hRBrwQ2sazqu3tu2t8iGOMa1xbVii+x1cnsVqmJLvZRUcK6zZaS";
}

fn admit_source_url(
    value: &str,
    policy: &ManagedExternalContentActivationPolicy,
) -> anyhow::Result<()> {
    validate_portable_source_url(value)?;
    let parsed = url::Url::parse(value)?;
    let host = parsed
        .host_str()
        .expect("portable URL validation checked host");
    if !policy
        .allowed_https_hosts
        .iter()
        .any(|allowed| allowed == host)
    {
        return Err(anyhow::Error::new(source_host_not_admitted(host)));
    }
    Ok(())
}

/// The stable code of a managed activation source host the node policy does not admit.
pub const SOURCE_HOST_NOT_ADMITTED_CODE: &str = "managed_activation_host_not_admitted";
/// The node policy field that lists the admitted hosts.
pub const SOURCE_HOST_POLICY_FIELD: &str = "managed_activation.limits.allowed_https_hosts";

/// Where a managed activation met a host the node policy does not admit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationHostSite {
    /// The source URL the signed activation names, checked before any attempt.
    Source,
    /// A redirect the source server answered with, met during the download.
    Redirect,
}

impl ActivationHostSite {
    fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Redirect => "redirect",
        }
    }
}

/// A managed activation host the node policy does not admit. It carries the
/// host name only, never a URL's path, query or userinfo, which can hold a
/// credential, so it may be stored and shown as it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationHostNotAdmitted {
    pub code: String,
    pub kind: ActivationHostSite,
    pub host: String,
    pub policy_field: String,
}

impl ActivationHostNotAdmitted {
    pub fn new(kind: ActivationHostSite, host: &str) -> Self {
        Self {
            code: SOURCE_HOST_NOT_ADMITTED_CODE.to_owned(),
            kind,
            host: host.to_owned(),
            policy_field: SOURCE_HOST_POLICY_FIELD.to_owned(),
        }
    }

    /// A stored refusal is accepted back only in the shape this type writes.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.code == SOURCE_HOST_NOT_ADMITTED_CODE
                && self.policy_field == SOURCE_HOST_POLICY_FIELD,
            "retained activation host refusal has an unknown code or policy field"
        );
        anyhow::ensure!(
            !self.host.is_empty()
                && !self.host.contains(['/', '?', '#', '@', ' '])
                && self.host.is_ascii(),
            "retained activation host refusal does not hold a bare host name"
        );
        Ok(())
    }

    /// A 403 naming the host and the policy field that would admit it: the
    /// caller is known, and only the node's signed policy can change the answer.
    pub fn handler_error(&self) -> crate::handler_error::HandlerError {
        crate::handler_error::HandlerError::Structured {
            code: self.code.clone(),
            status: 403,
            body: serde_json::json!({
                "code": self.code,
                "kind": self.kind,
                "error": self.to_string(),
                "host": self.host,
                "policy_field": self.policy_field,
                "retryable": false,
            }),
        }
    }
}

impl std::fmt::Display for ActivationHostNotAdmitted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "managed activation {} host `{}` is not admitted by node policy: add it to `{}`",
            self.kind.as_str(),
            self.host,
            self.policy_field
        )
    }
}

impl std::error::Error for ActivationHostNotAdmitted {}

fn source_host_not_admitted(host: &str) -> crate::handler_error::HandlerError {
    ActivationHostNotAdmitted::new(ActivationHostSite::Source, host).handler_error()
}

fn validate_member_path(value: &str) -> anyhow::Result<()> {
    ryeos_state::objects::validate_canonical_project_relative_path(value)
}

fn validate_hash(label: &str, value: &str) -> anyhow::Result<()> {
    if !lillux::valid_hash(value) || value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        bail!("{label} is not a canonical sha256 digest");
    }
    Ok(())
}

fn validate_id(label: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty()
        || value.len() > 64
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
    {
        bail!("{label} is not canonical");
    }
    Ok(())
}

fn path_contains(parent: &str, child: &str) -> bool {
    child
        .strip_prefix(parent)
        .is_some_and(|suffix| suffix.starts_with('/'))
}

fn insert_tree_namespace(target: &str, entries: &mut BTreeSet<String>) {
    let mut path = String::new();
    for part in target.split('/') {
        if !path.is_empty() {
            path.push('/');
        }
        path.push_str(part);
        entries.insert(path.clone());
    }
}

fn validate_canonical_ref(label: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty()
        || value.len() > 512
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        bail!("{label} is empty, unbounded, or non-canonical");
    }
    let parsed = ryeos_engine::canonical_ref::CanonicalRef::parse(value)
        .map_err(|error| anyhow::anyhow!("invalid {label}: {error}"))?;
    if parsed.to_string() != value {
        bail!("{label} is not canonical");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Source URLs every build refuses, test-support builds included: plain
    /// HTTP anywhere, an explicit port on any host that is not a loopback
    /// address, and a loopback name rather than an address.
    const REFUSED_IN_EVERY_BUILD: [&str; 6] = [
        "http://releases.example.test/archive.tar.gz",
        "http://127.0.0.1:8443/archive.tar.gz",
        "https://releases.example.test:8443/archive.tar.gz",
        "https://10.0.0.1:8443/archive.tar.gz",
        "https://localhost:8443/archive.tar.gz",
        "https://127.0.0.1:8443/archive.tar.gz?token=x",
    ];

    #[cfg(feature = "test-support")]
    #[test]
    fn a_test_support_build_admits_a_port_only_on_a_loopback_https_source() {
        for admitted in [
            "https://127.0.0.1:8443/archive.tar.gz",
            "https://127.1.2.3:8443/archive.tar.gz",
            "https://[::1]:8443/archive.tar.gz",
            "https://releases.example.test/archive.tar.gz",
        ] {
            validate_portable_source_url(admitted)
                .unwrap_or_else(|error| panic!("{admitted}: {error:#}"));
        }
        for refused in REFUSED_IN_EVERY_BUILD {
            assert!(
                validate_portable_source_url(refused).is_err(),
                "{refused} must stay refused in a test-support build"
            );
        }
    }

    #[cfg(not(feature = "test-support"))]
    #[test]
    fn a_production_build_refuses_a_port_even_on_a_loopback_source() {
        for refused in REFUSED_IN_EVERY_BUILD.iter().chain(&[
            "https://127.0.0.1:8443/archive.tar.gz",
            "https://[::1]:8443/archive.tar.gz",
        ]) {
            assert!(
                validate_portable_source_url(refused).is_err(),
                "{refused} must be refused in a production build"
            );
        }
        validate_portable_source_url("https://releases.example.test/archive.tar.gz")
            .expect("a canonical HTTPS source");
    }

    #[test]
    fn shipped_standard_producer_python_activation_matches_native_authoring_consumer() {
        let repository = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .expect("ryeos-app lives below the repository root");
        let activation_path = repository
            .join("bundles/environment-qualification/.ryeos/config/development/ryeos/producer-python-activation.yaml");
        let activation_value: Value =
            serde_yaml::from_str(&lillux::signature::strip_signature_lines(
                &std::fs::read_to_string(&activation_path).expect("read shipped activation"),
            ))
            .expect("parse shipped activation");
        let activation = ManagedExternalContentActivation::from_value(&activation_value)
            .expect("shipped activation must satisfy the portable contract");

        assert_eq!(
            activation.consumer_ref,
            "tool:ryeos/environments/qualification/native-authoring/verify"
        );
        assert_eq!(activation.components.len(), 1);
        let component = &activation.components[0];
        assert_eq!(component.id, "producer-python");
        assert_eq!(
            component.whole_archive_tree().map(|(_, prefix, _)| prefix),
            Some("ryeos-local-inference-qwen3-0.6b-runtime-v1")
        );

        let consumer_path = repository.join(
            "bundles/environment-qualification/.ryeos/tools/ryeos/environments/qualification/native-authoring/verify.py",
        );
        let consumer = std::fs::read_to_string(consumer_path).expect("read shipped consumer");
        assert!(consumer.contains("#     - id: producer-python\n"));
        assert!(consumer.contains(
            "#       digest: 800d4969489634cc3bbc5774bd9e99a330cdc23bbc1fd0fd231ec6a88ca9acdf\n"
        ));
    }

    #[test]
    fn shipped_local_inference_activation_is_admitted_by_full_profiles() {
        let repository = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .expect("ryeos-app lives below the repository root");
        let policy_table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
        for worker_profile in ["qwen3-0.6b-cpu-4096", "qwen3-0.6b-cpu-2048"] {
            let activation_path = repository
                .join("bundles/local-inference/.ryeos/config/ryeos-runtime")
                .join(format!("{worker_profile}-activation.yaml"));
            let activation_value: Value =
                serde_yaml::from_str(&lillux::signature::strip_signature_lines(
                    &std::fs::read_to_string(&activation_path).unwrap(),
                ))
                .unwrap();
            let activation =
                ManagedExternalContentActivation::from_value(&activation_value).unwrap();
            let worker_path = repository
                .join("bundles/local-inference/.ryeos/workers/local-inference")
                .join(format!("{worker_profile}.yaml"));
            let worker: Value = serde_yaml::from_str(&lillux::signature::strip_signature_lines(
                &std::fs::read_to_string(&worker_path).unwrap(),
            ))
            .unwrap();
            let declarations: Vec<ryeos_engine::external_content::ExternalContentDeclaration> =
                serde_json::from_value(worker["external_content"].clone()).unwrap();

            {
                let node_profile = "standard";
                let profile_path = repository
                    .join("bundles/.ryeos/node/init/profiles")
                    .join(format!("{node_profile}.yaml"));
                let profile: ryeos_node_runtime::node_policy::generation::NodeInitProfile =
                    serde_yaml::from_str(&lillux::signature::strip_signature_lines(
                        &std::fs::read_to_string(&profile_path).unwrap(),
                    ))
                    .unwrap();
                let generation = profile
                    .for_host_class("local")
                    .unwrap()
                    .validated_generation(&policy_table, &profile_path)
                    .unwrap();
                let external: ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportPolicyRecord =
                    serde_json::from_value(generation.policies()["external_content"].clone()).unwrap();
                activation
                    .admit(
                        AcquisitionMode::Online,
                        external.managed_activation.require_enabled().unwrap(),
                        &external.limits,
                        &declarations,
                        true,
                    )
                    .unwrap_or_else(|error| {
                        panic!(
                            "{node_profile} does not admit local-inference profile {worker_profile}: {error:#}"
                        )
                    });
            }
        }
    }

    fn policy() -> ManagedExternalContentActivationPolicy {
        ManagedExternalContentActivationPolicy {
            allow_online: true,
            allowed_https_hosts: vec!["releases.example.test".to_owned()],
            max_redirects: 0,
            max_archives: 2,
            max_compressed_bytes: 4096,
            max_expanded_bytes: 8192,
            max_members: 8,
            max_member_bytes: 4096,
            max_concurrent_activations: 1,
            cache_budget_bytes: 16384,
            store_budget_bytes: 32768,
            minimum_free_bytes: 4096,
            max_attempts: 3,
        }
    }

    fn import_limits() -> ExternalContentImportLimits {
        ExternalContentImportLimits {
            max_depth: 8,
            max_entries: 64,
            max_file_bytes: 8192,
            max_total_bytes: 16384,
            store_budget_bytes: 32768,
            minimum_free_bytes: 4096,
        }
    }

    fn document_value(host: &str) -> Value {
        serde_json::json!({
            "schema":MANAGED_ACTIVATION_SCHEMA,
            "consumer_ref":"worker:fixture/hosted",
            "sources":[{
                "id":"package",
                "url":format!("https://{host}/fixture.tar.gz"),
                "archive_format":MANAGED_ACTIVATION_ARCHIVE_FORMAT,
                "sha256":"a".repeat(64),
                "maximum_compressed_bytes":4096,
                "maximum_expanded_bytes":8192,
                "maximum_entries":8,
                "members":[{
                    "path":"bin/runtime",
                    "disposition":"import",
                    "sha256":"b".repeat(64),
                    "maximum_bytes":4096,
                    "executable":true
                }]
            }],
            "components":[{
                "id":"runtime",
                "storage":"large_content",
                "shape":{
                    "kind":"mapped",
                    "members":[{
                        "source":"package",
                        "member":"bin/runtime",
                        "target":null
                    }]
                }
            }]
        })
    }

    fn declarations() -> Vec<ryeos_engine::external_content::ExternalContentDeclaration> {
        vec![ryeos_engine::external_content::ExternalContentDeclaration {
            id: "runtime".to_owned(),
            kind: ryeos_engine::external_content::ExternalContentKind::File,
            locator: None,
            bundle_binary: None,
            mode: ryeos_engine::external_content::ExternalContentMode::Pinned,
            digest: Some("c".repeat(64)),
            exclude: Vec::new(),
            metadata_hint: None,
            qualification_allowance: None,
            mount_root: ryeos_engine::external_content::ExternalContentMountRoot::Project,
            mount: "bin/runtime".to_owned(),
        }]
    }

    fn whole_tree_document_value() -> Value {
        serde_json::json!({
            "schema":MANAGED_ACTIVATION_SCHEMA,
            "consumer_ref":"worker:fixture/hosted",
            "sources":[{
                "id":"runtime-package",
                "url":"https://releases.example.test/runtime.tar.gz",
                "archive_format":MANAGED_ACTIVATION_ARCHIVE_FORMAT,
                "sha256":"a".repeat(64),
                "maximum_compressed_bytes":4096,
                "maximum_expanded_bytes":8192,
                "maximum_entries":8
            }],
            "components":[{
                "id":"runtime",
                "storage":"content",
                "shape":{
                    "kind":"whole_archive_tree",
                    "source":"runtime-package",
                    "prefix":"runtime-root",
                    "bounds":{
                        "maximum_entries":7,
                        "maximum_depth":4,
                        "maximum_file_bytes":4096,
                        "maximum_total_bytes":8192
                    }
                }
            }]
        })
    }

    #[test]
    fn acquisition_mode_selects_transport_policy_without_weakening_portable_validation() {
        let document =
            ManagedExternalContentActivation::from_value(&document_value("foreign.example.test"))
                .unwrap();
        assert!(
            document
                .admit(
                    AcquisitionMode::Online,
                    &policy(),
                    &import_limits(),
                    &declarations(),
                    true,
                )
                .is_err()
        );

        let mut offline_policy = policy();
        offline_policy.allow_online = false;
        offline_policy.allowed_https_hosts.clear();
        document
            .admit(
                AcquisitionMode::Offline,
                &offline_policy,
                &import_limits(),
                &declarations(),
                true,
            )
            .unwrap();

        let mut invalid = document_value("foreign.example.test");
        invalid["sources"][0]["url"] = Value::String("file:///tmp/fixture.tar.gz".to_owned());
        assert!(ManagedExternalContentActivation::from_value(&invalid).is_err());
    }

    #[test]
    fn an_unadmitted_source_host_is_a_typed_403_naming_the_host_and_the_policy_field() {
        let document =
            ManagedExternalContentActivation::from_value(&document_value("foreign.example.test"))
                .unwrap();
        let error = document
            .admit(
                AcquisitionMode::Online,
                &policy(),
                &import_limits(),
                &declarations(),
                true,
            )
            .unwrap_err();
        let Some(crate::handler_error::HandlerError::Structured { code, status, body }) =
            crate::handler_error::extract_handler_error(&error)
        else {
            panic!("the refusal is not typed: {error:#}");
        };
        assert_eq!(code, SOURCE_HOST_NOT_ADMITTED_CODE);
        assert_eq!(status, 403);
        assert_eq!(body["host"], "foreign.example.test");
        assert_eq!(body["policy_field"], SOURCE_HOST_POLICY_FIELD);
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("foreign.example.test")
        );
        assert_eq!(body["kind"], "source");
        // An admitted host passes the same check.
        let admitted =
            ManagedExternalContentActivation::from_value(&document_value("releases.example.test"))
                .unwrap();
        admitted
            .admit(
                AcquisitionMode::Online,
                &policy(),
                &import_limits(),
                &declarations(),
                true,
            )
            .unwrap();
    }

    #[test]
    fn portable_compilation_accepts_the_generic_config_category_envelope() {
        let mut value = document_value("releases.example.test");
        value["category"] = Value::String("fixture".to_owned());
        ManagedExternalContentActivation::from_value(&value).unwrap();

        value["category"] = Value::Bool(true);
        assert!(ManagedExternalContentActivation::from_value(&value).is_err());
    }

    #[test]
    fn compressed_and_expanded_archive_bounds_are_independent() {
        let mut value = document_value("releases.example.test");
        value["sources"][0]["maximum_compressed_bytes"] = Value::from(4096u64);
        value["sources"][0]["maximum_expanded_bytes"] = Value::from(2048u64);
        ManagedExternalContentActivation::from_value(&value).unwrap();
    }

    #[test]
    fn admission_derives_consumer_manifest_authority() {
        let document =
            ManagedExternalContentActivation::from_value(&document_value("releases.example.test"))
                .unwrap();
        let resolved = document
            .admit(
                AcquisitionMode::Online,
                &policy(),
                &import_limits(),
                &declarations(),
                true,
            )
            .unwrap();
        assert_eq!(resolved[0].expected_manifest_hash, "c".repeat(64));
        assert_eq!(
            resolved[0].expected_manifest_kind,
            ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND
        );
    }

    #[test]
    fn recipe_cannot_establish_a_second_consumer_realization() {
        let mut value = document_value("releases.example.test");
        value["components"][0]["id"] = Value::String("other".to_owned());
        let document = ManagedExternalContentActivation::from_value(&value).unwrap();
        assert!(
            document
                .admit(
                    AcquisitionMode::Online,
                    &policy(),
                    &import_limits(),
                    &declarations(),
                    true,
                )
                .is_err()
        );
        value["expected_manifest_hash"] = Value::String("d".repeat(64));
        assert!(ManagedExternalContentActivation::from_value(&value).is_err());
    }

    #[test]
    fn tree_realization_is_derived_from_consumer_kind() {
        let mut value = document_value("releases.example.test");
        value["components"][0]["shape"]["members"][0]["target"] =
            Value::String("bin/runtime".to_owned());
        let document = ManagedExternalContentActivation::from_value(&value).unwrap();
        let mut declarations = declarations();
        declarations[0].kind = ryeos_engine::external_content::ExternalContentKind::Tree;
        let resolved = document
            .admit(
                AcquisitionMode::Online,
                &policy(),
                &import_limits(),
                &declarations,
                true,
            )
            .unwrap();
        assert_eq!(
            resolved[0].declaration_kind,
            ryeos_engine::external_content::ExternalContentKind::Tree
        );
    }

    #[test]
    fn file_and_tree_member_shapes_cannot_be_confused() {
        let mut value = document_value("releases.example.test");
        value["components"][0]["shape"]["members"][0]["target"] =
            Value::String("bin/runtime".to_owned());
        let document = ManagedExternalContentActivation::from_value(&value).unwrap();
        assert!(
            document
                .admit(
                    AcquisitionMode::Online,
                    &policy(),
                    &import_limits(),
                    &declarations(),
                    true,
                )
                .is_err()
        );
    }

    #[test]
    fn target_is_required_even_when_explicitly_null() {
        let mut value = document_value("releases.example.test");
        value["components"][0]["shape"]["members"][0]
            .as_object_mut()
            .unwrap()
            .remove("target");
        assert!(ManagedExternalContentActivation::from_value(&value).is_err());
    }

    #[test]
    fn node_import_limits_fence_managed_tree_capture() {
        let mut value = document_value("releases.example.test");
        value["components"][0]["shape"]["members"][0]["target"] =
            Value::String("bin/runtime".to_owned());
        let document = ManagedExternalContentActivation::from_value(&value).unwrap();
        let mut declarations = declarations();
        declarations[0].kind = ryeos_engine::external_content::ExternalContentKind::Tree;
        let mut limits = import_limits();
        limits.max_depth = 1;
        assert!(
            document
                .admit(
                    AcquisitionMode::Online,
                    &policy(),
                    &limits,
                    &declarations,
                    true,
                )
                .is_err()
        );
    }

    #[test]
    fn whole_archive_tree_is_compact_and_consumer_derived() {
        let value = whole_tree_document_value();
        assert!(serde_json::to_vec(&value).unwrap().len() < 1024);
        let document = ManagedExternalContentActivation::from_value(&value).unwrap();
        let mut declarations = declarations();
        declarations[0].kind = ryeos_engine::external_content::ExternalContentKind::Tree;
        let resolved = document
            .admit(
                AcquisitionMode::Online,
                &policy(),
                &import_limits(),
                &declarations,
                true,
            )
            .unwrap();
        assert_eq!(resolved[0].capture_bounds.maximum_entries, 7);
        assert_eq!(resolved[0].expected_manifest_hash, "c".repeat(64));
        assert!(resolved[0].expected_file_sha256.is_none());
    }

    #[test]
    fn whole_archive_tree_cannot_supply_a_file_or_mix_selected_members() {
        let value = whole_tree_document_value();
        let document = ManagedExternalContentActivation::from_value(&value).unwrap();
        assert!(
            document
                .admit(
                    AcquisitionMode::Online,
                    &policy(),
                    &import_limits(),
                    &declarations(),
                    true,
                )
                .is_err()
        );

        let mut mixed = value;
        mixed["sources"][0]["members"] = serde_json::json!([{
            "path":"runtime-root/bin/runtime",
            "disposition":"verify_only",
            "sha256":"b".repeat(64),
            "maximum_bytes":4096,
            "executable":true
        }]);
        assert!(ManagedExternalContentActivation::from_value(&mixed).is_err());
    }

    #[test]
    fn whole_archive_tree_refuses_transform_vocabulary_and_incoherent_bounds() {
        let mut value = whole_tree_document_value();
        value["components"][0]["shape"]["command"] = Value::String("strip".to_owned());
        assert!(ManagedExternalContentActivation::from_value(&value).is_err());

        let mut value = whole_tree_document_value();
        value["sources"][0]["maximum_entries"] = Value::from(7);
        assert!(ManagedExternalContentActivation::from_value(&value).is_err());
    }

    #[test]
    fn staging_cleanup_budget_covers_every_portable_whole_tree_entry() {
        const {
            assert!(
                MAX_MANAGED_ACTIVATION_STAGING_ENTRIES
                    >= MAX_PORTABLE_ARCHIVES * MAX_PORTABLE_ARCHIVE_ENTRIES
                        + ryeos_state::objects::MAX_EXTERNAL_CONTENT_ACTIVATION_COMPONENTS
            )
        };
    }

    #[test]
    fn staging_cleanup_budget_covers_mixed_mapped_and_whole_tree_shapes() {
        const {
            assert!(
                MAX_MANAGED_ACTIVATION_STAGING_ENTRIES
                    >= MAX_MAPPED_ACTIVATION_STAGING_ENTRIES
                        + MAX_WHOLE_TREE_ACTIVATION_STAGING_ENTRIES
            )
        };
    }
}
