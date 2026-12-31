//! Item resolution — project-first space search with clash diagnostics.
//!
//! Resolution order: project → bundles.
//! Clash warnings emitted when items exist in multiple spaces.
//!
//! All directory names and extension lists come from `KindSchema`.
//! This module never hardcodes kind strings, directories, or extensions.

use std::path::{Path, PathBuf};

use crate::canonical_ref::CanonicalRef;
use crate::contracts::{
    ItemSourceRoot, ItemSpace, LogicalProject, ProbedAbsence, ShadowedCandidate, SignatureEnvelope,
    SignatureHeader,
};
use crate::error::EngineError;
use crate::kind_registry::{InProcessRegistryKind, KindRegistry, KindSchema};

/// Maximum source bytes accepted for one resolvable ryeos item.
///
/// This is shared by live-filesystem and admitted-CAS reads so changing the
/// source authority cannot change the item language's resource contract.
pub const MAX_ITEM_SOURCE_BYTES: u64 = 16 * 1024 * 1024;

/// Read one live item source under the same bound used by admitted content.
pub fn read_item_source_no_follow(path: &std::path::Path) -> Result<String, EngineError> {
    let bytes = lillux::read_regular_file_bounded_no_follow(path, MAX_ITEM_SOURCE_BYTES).map_err(
        |error| {
            EngineError::Internal(format!(
                "securely read item source {}: {error:#}",
                path.display()
            ))
        },
    )?;
    String::from_utf8(bytes).map_err(|error| {
        EngineError::Internal(format!(
            "item source {} is not UTF-8: {error}",
            path.display()
        ))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredBundleRoot {
    pub name: String,
    pub canonical_root: PathBuf,
    /// Namespaces this bundle's signed manifest declares it owns. Empty for a
    /// bundle that owns none. A project item inside an owned namespace is
    /// refused at resolution rather than shadowing the bundle.
    pub owned_namespaces: Vec<String>,
}

/// One namespace claimed by one installed bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedNamespace {
    pub bundle: String,
    pub namespace: String,
}

/// Validate a manifest's `owns_namespaces` list: each entry is a canonical
/// slash-separated run of segments (alphanumerics, `-`, `_`, `.`), with no
/// wildcards, no empty or dot segments, and no entry equal to or inside
/// another entry of the same list.
pub fn validate_owned_namespaces(namespaces: &[String]) -> Result<(), String> {
    for namespace in namespaces {
        if namespace.is_empty() {
            return Err("owned namespace is empty".to_owned());
        }
        for segment in namespace.split('/') {
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(format!(
                    "owned namespace `{namespace}` has an empty or relative segment"
                ));
            }
            if !segment
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                return Err(format!(
                    "owned namespace `{namespace}` must be literal segments of letters, digits, `-`, `_` and `.`; wildcards are not allowed"
                ));
            }
        }
    }
    for (index, left) in namespaces.iter().enumerate() {
        for right in &namespaces[index + 1..] {
            if owned_namespaces_overlap(left, right) {
                return Err(format!(
                    "owned namespaces `{left}` and `{right}` overlap; declare each namespace once"
                ));
            }
        }
    }
    Ok(())
}

/// Refuse two different bundles claiming overlapping namespaces. Each entry
/// is one bundle's name and its declared claims. Two entries with the same
/// bundle name are one bundle seen twice (a replacement) and never conflict.
pub fn check_owned_namespace_claims(claims: &[(String, Vec<String>)]) -> Result<(), String> {
    for (index, (left_bundle, left_namespaces)) in claims.iter().enumerate() {
        for (right_bundle, right_namespaces) in &claims[index + 1..] {
            if left_bundle == right_bundle {
                continue;
            }
            for left in left_namespaces {
                for right in right_namespaces {
                    if owned_namespaces_overlap(left, right) {
                        return Err(format!(
                            "bundle `{left_bundle}` claims namespace `{left}` and bundle `{right_bundle}` claims `{right}`; two bundles cannot own overlapping namespaces"
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Whether `bare_id` is the namespace itself or sits inside it.
pub fn namespace_contains(namespace: &str, bare_id: &str) -> bool {
    bare_id == namespace
        || bare_id
            .strip_prefix(namespace)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether two namespaces are equal or one sits inside the other.
pub fn owned_namespaces_overlap(left: &str, right: &str) -> bool {
    namespace_contains(left, right) || namespace_contains(right, left)
}

/// How a derived resolution generation uses one named registered bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisteredBundleSelection {
    /// Search only the named bundle; every other registered bundle is absent
    /// from the derived generation.
    ///
    /// No selection that reorders the full registered list exists: a derived
    /// generation in which one bundle's copies outrank the others would let
    /// that bundle govern every later resolution of a run.
    Only,
}

/// Why a named registered bundle could not be selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisteredBundleSelectionRefusal {
    /// No registered bundle carries the name.
    NotRegistered,
    /// More than one registered bundle carries the name.
    RegisteredMoreThanOnce,
}

impl std::fmt::Display for RegisteredBundleSelectionRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotRegistered => "no registered bundle has this name",
            Self::RegisteredMoreThanOnce => "more than one registered bundle has this name",
        })
    }
}

/// Derive the registered bundle list for one named-bundle selection.
///
/// The name must identify exactly one registered bundle. Each entry keeps its
/// typed identity and canonical root, so items resolved through the derived
/// list carry the same source identity and trust as through the full list.
pub fn select_registered_bundle(
    registered: &[RegisteredBundleRoot],
    name: &str,
    selection: RegisteredBundleSelection,
) -> Result<Vec<RegisteredBundleRoot>, EngineError> {
    let mut named = registered.iter().filter(|bundle| bundle.name == name);
    let refused = |refusal| EngineError::RegisteredBundleSelectionRefused {
        name: name.to_owned(),
        refusal,
    };
    let selected = named
        .next()
        .ok_or_else(|| refused(RegisteredBundleSelectionRefusal::NotRegistered))?;
    if named.next().is_some() {
        return Err(refused(
            RegisteredBundleSelectionRefusal::RegisteredMoreThanOnce,
        ));
    }
    match selection {
        RegisteredBundleSelection::Only => Ok(vec![selected.clone()]),
    }
}

/// The node's registered bundles with one person's own bundles after them.
///
/// The node's roots keep their order and are never displaced: an own bundle
/// that has the name of a node bundle, or of another of the same person's, is
/// refused and the caller's run does not start. Only the person's own roots
/// are passed; another person's are never read.
pub fn with_own_bundles(
    registered: &[RegisteredBundleRoot],
    own: &[RegisteredBundleRoot],
) -> Result<Vec<RegisteredBundleRoot>, EngineError> {
    let mut combined = registered.to_vec();
    for bundle in own {
        if combined.iter().any(|held| held.name == bundle.name) {
            return Err(EngineError::OwnBundleShadowed {
                name: bundle.name.clone(),
            });
        }
        combined.push(bundle.clone());
    }
    Ok(combined)
}

/// A single labeled search root.
#[derive(Debug, Clone)]
pub struct ResolutionRoot {
    pub space: ItemSpace,
    pub identity: ItemSourceRoot,
    /// Human-readable label, e.g. "project", "bundle:standard"
    pub label: String,
    /// Path to the `.ryeos/` directory
    pub ai_root: PathBuf,
    /// Exact registered content root, when this root was admitted from a
    /// canonical project or bundle registration.
    ///
    /// A caller that only supplies a loose `.ryeos` search path does not thereby
    /// grant access to its parent directory. Consumers of named content roots
    /// must require this explicit authority rather than reconstructing it from
    /// filesystem layout.
    pub content_root: Option<PathBuf>,
}

/// Ordered list of search roots for item resolution.
///
/// Constructed in project-first order: project, then bundles.
#[derive(Debug, Clone)]
pub struct ResolutionRoots {
    /// Search roots in resolution priority order (first match wins)
    pub ordered: Vec<ResolutionRoot>,
    /// Namespaces installed bundles own, including each installed bundle's
    /// own name. A project candidate inside one is refused; only bundle space
    /// can supply it.
    pub owned_namespaces: Vec<OwnedNamespace>,
    /// The logical project of the project root. Signer project scopes are
    /// judged against [`ResolutionRoots::signer_project`]. Every
    /// constructor takes it explicitly: a pinned or COW checkout must never be
    /// judged as its own project by omission.
    pub logical_project: LogicalProject,
}

impl ResolutionRoots {
    /// Replace the logical project of this resolution.
    pub fn with_logical_project(mut self, logical_project: LogicalProject) -> Self {
        self.logical_project = logical_project;
        self
    }

    /// The project a signer's project scope is matched against: the identity
    /// admission established, never a root or checkout path.
    pub fn signer_project(&self) -> &LogicalProject {
        &self.logical_project
    }

    /// Root directory of the project (the parent of its `.ryeos` root), when a
    /// project root participates in this resolution.
    pub fn project_root(&self) -> Option<&Path> {
        self.ordered
            .iter()
            .find(|root| root.space == ItemSpace::Project)
            .and_then(|root| root.ai_root.parent())
    }

    /// Build from already-normalized `.ryeos` roots.
    /// The project `.ryeos` root is ordered first, then bundle `.ryeos` roots.
    pub fn from_flat(
        project_ai_root: Option<PathBuf>,
        bundle_ai_roots: Vec<PathBuf>,
        logical_project: LogicalProject,
    ) -> Self {
        let mut ordered = Vec::new();

        if let Some(project_ai_root) = project_ai_root {
            ordered.push(ResolutionRoot {
                space: ItemSpace::Project,
                identity: ItemSourceRoot::Search {
                    label: "project".to_owned(),
                },
                label: "project".to_owned(),
                ai_root: project_ai_root,
                content_root: None,
            });
        }

        for (i, bundle_ai_root) in bundle_ai_roots.iter().enumerate() {
            ordered.push(ResolutionRoot {
                space: ItemSpace::Bundle,
                identity: ItemSourceRoot::Search {
                    label: format!("bundle:{i}"),
                },
                label: format!("bundle:{i}"),
                ai_root: bundle_ai_root.clone(),
                content_root: None,
            });
        }

        Self {
            ordered,
            owned_namespaces: Vec::new(),
            logical_project,
        }
    }

    /// The installed bundle owning the namespace that contains `bare_id`.
    pub fn owner_of(&self, bare_id: &str) -> Option<&OwnedNamespace> {
        self.owned_namespaces
            .iter()
            .find(|owned| namespace_contains(&owned.namespace, bare_id))
    }

    /// Build from canonical source roots. Unlike [`Self::from_flat`], these
    /// inputs are bundle/project directories, so this constructor appends
    /// `.ryeos` exactly once.
    pub fn from_registered(
        project_root: Option<PathBuf>,
        bundles: &[RegisteredBundleRoot],
        logical_project: LogicalProject,
    ) -> Self {
        let mut ordered = Vec::new();
        if let Some(project_root) = project_root {
            ordered.push(ResolutionRoot {
                space: ItemSpace::Project,
                identity: ItemSourceRoot::Project,
                label: "project".to_owned(),
                ai_root: project_root.join(crate::AI_DIR),
                content_root: Some(project_root),
            });
        }
        ordered.extend(bundles.iter().map(|bundle| ResolutionRoot {
            space: ItemSpace::Bundle,
            identity: ItemSourceRoot::Bundle {
                name: bundle.name.clone(),
            },
            label: format!("bundle:{}", bundle.name),
            ai_root: bundle.canonical_root.join(crate::AI_DIR),
            content_root: Some(bundle.canonical_root.clone()),
        }));
        // A bundle's name is reserved alongside its declared namespaces: the
        // first segment of an item ref names the bundle that owns its runtime
        // authority, so a project item under an installed bundle's name would
        // read as that bundle.
        let owned_namespaces = bundles
            .iter()
            .flat_map(|bundle| {
                std::iter::once(OwnedNamespace {
                    bundle: bundle.name.clone(),
                    namespace: bundle.name.clone(),
                })
                .chain(bundle.owned_namespaces.iter().map(|namespace| {
                    OwnedNamespace {
                        bundle: bundle.name.clone(),
                        namespace: namespace.clone(),
                    }
                }))
            })
            .collect();
        Self {
            ordered,
            owned_namespaces,
            logical_project,
        }
    }

    /// Resolve one authority-bearing source identity to its exact registered
    /// content root. Diagnostic paths and labels never participate in the
    /// identity join; they are checked only for consistency after the typed
    /// winner has been selected.
    pub fn authoritative_root(
        &self,
        identity: &ItemSourceRoot,
        space: ItemSpace,
        source_path: Option<&Path>,
    ) -> Result<&ResolutionRoot, EngineError> {
        if matches!(identity, ItemSourceRoot::Search { .. }) {
            return Err(EngineError::Internal(
                "a loose search root cannot supply content authority".to_owned(),
            ));
        }
        if !identity.matches_space(space) {
            return Err(EngineError::Internal(format!(
                "typed source root {identity:?} contradicts source space {space:?}"
            )));
        }
        let mut matches = self
            .ordered
            .iter()
            .filter(|root| root.identity == *identity && root.space == space);
        let root = matches.next().ok_or_else(|| {
            EngineError::Internal(format!(
                "typed source root {identity:?} is absent from the admitted resolution roots"
            ))
        })?;
        if matches.next().is_some() {
            return Err(EngineError::Internal(format!(
                "typed source root {identity:?} is duplicated in the admitted resolution roots"
            )));
        }
        let content_root = root.content_root.as_deref().ok_or_else(|| {
            EngineError::Internal(format!(
                "typed source root {identity:?} has no registered content authority"
            ))
        })?;
        let expected_ai_root = content_root.join(crate::AI_DIR);
        if root.ai_root != expected_ai_root {
            return Err(EngineError::Internal(format!(
                "typed source root {identity:?} has incoherent content and .ryeos roots"
            )));
        }
        if let Some(path) = source_path
            && !path.starts_with(&root.ai_root)
        {
            return Err(EngineError::Internal(format!(
                "resolved source {} contradicts typed root {identity:?}",
                path.display()
            )));
        }
        Ok(root)
    }

    pub fn authoritative_bundle(&self, name: &str) -> Result<&ResolutionRoot, EngineError> {
        self.authoritative_root(
            &ItemSourceRoot::Bundle {
                name: name.to_owned(),
            },
            ItemSpace::Bundle,
            None,
        )
    }

    /// Return the exact registered project content root, if this resolution
    /// generation has project space. A loose search path is not promoted into
    /// project authority.
    pub fn authoritative_project_root(&self) -> Result<Option<&Path>, EngineError> {
        let mut projects = self
            .ordered
            .iter()
            .filter(|root| root.space == ItemSpace::Project);
        let Some(_) = projects.next() else {
            return Ok(None);
        };
        if projects.next().is_some() {
            return Err(EngineError::Internal(
                "multiple project roots exist in one resolution generation".to_owned(),
            ));
        }
        let project =
            self.authoritative_root(&ItemSourceRoot::Project, ItemSpace::Project, None)?;
        Ok(project.content_root.as_deref())
    }

    /// Return installed bundle content roots in resolution order. Every entry
    /// must carry an exact bundle identity; labels and `.ryeos` parents are never
    /// used to reconstruct authority.
    pub fn authoritative_bundle_roots(&self) -> Result<Vec<&Path>, EngineError> {
        let mut result = Vec::new();
        for root in self
            .ordered
            .iter()
            .filter(|root| root.space == ItemSpace::Bundle)
        {
            let ItemSourceRoot::Bundle { name } = &root.identity else {
                return Err(EngineError::Internal(
                    "bundle space contains a non-authoritative search root".to_owned(),
                ));
            };
            let selected = self.authoritative_bundle(name)?;
            result.push(selected.content_root.as_deref().ok_or_else(|| {
                EngineError::Internal(format!(
                    "typed bundle root {name} has no registered content authority"
                ))
            })?);
        }
        Ok(result)
    }
}

/// Full result of item resolution, including clash diagnostics.
#[derive(Debug, Clone)]
pub struct ResolutionResult {
    pub winner_path: PathBuf,
    pub winner_space: ItemSpace,
    pub winner_root_identity: ItemSourceRoot,
    pub winner_label: String,
    pub matched_ext: String,
    /// `.ryeos/` root directory under which the winner was found.
    /// Needed by the path-anchoring validator so it can compute the
    /// expected `<ai_root>/<kind.directory>` base for `match: path`
    /// rules without re-deriving it by walking parent components.
    pub winner_ai_root: PathBuf,
    pub shadowed: Vec<ShadowedCandidate>,
    /// Paths probed and found absent at a precedence at least as high as the
    /// winner (negative dependencies of this resolution). Empty when the
    /// winner is the first, highest-precedence candidate probed.
    pub probed_absent: Vec<ProbedAbsence>,
}

/// Resolve a canonical ref to a concrete file path, space, and clash info.
///
/// Searches roots in order (project-first). Returns the first match plus
/// all lower-priority matches (shadowed candidates).
#[tracing::instrument(
    level = "debug",
    name = "engine:resolve_ref",
    skip(roots, kind_schema),
    fields(ref = %ref_)
)]
pub fn resolve_item_full(
    roots: &ResolutionRoots,
    kind_schema: &KindSchema,
    ref_: &CanonicalRef,
) -> Result<ResolutionResult, EngineError> {
    resolve_item_full_inner(roots, kind_schema, ref_, None)
}

/// Resolve one canonical ref while treating the supplied admitted project
/// content as the sole existence authority for project-space candidates.
/// Bundle candidates still come from the retained registered generation.
pub fn resolve_item_full_under_project_authority(
    roots: &ResolutionRoots,
    kind_schema: &KindSchema,
    ref_: &CanonicalRef,
    project_root: &std::path::Path,
    project_content: &dyn crate::project_content::AuthoritativeProjectContent,
) -> Result<ResolutionResult, EngineError> {
    resolve_item_full_inner(
        roots,
        kind_schema,
        ref_,
        Some((project_root, project_content)),
    )
}

fn resolve_item_full_inner(
    roots: &ResolutionRoots,
    kind_schema: &KindSchema,
    ref_: &CanonicalRef,
    project_authority: Option<(
        &std::path::Path,
        &dyn crate::project_content::AuthoritativeProjectContent,
    )>,
) -> Result<ResolutionResult, EngineError> {
    if kind_schema.excludes_relative_path(std::path::Path::new(&ref_.bare_id)) {
        let mut searched_spaces = Vec::new();
        for root in &roots.ordered {
            let space = root.space.as_str().to_owned();
            if !searched_spaces.contains(&space) {
                searched_spaces.push(space);
            }
        }
        return Err(EngineError::ItemNotFound {
            canonical_ref: ref_.to_string(),
            searched_spaces,
        });
    }
    let mut winner: Option<(PathBuf, ItemSpace, ItemSourceRoot, String, String, PathBuf)> = None;
    let mut shadowed = Vec::new();
    // The first admitted bundle candidate found behind a project winner.
    let mut bundle_behind_project: Option<(String, PathBuf)> = None;
    let mut probed_absent = Vec::new();
    let mut searched_spaces = Vec::new();

    for root in &roots.ordered {
        // A kind that names the spaces allowed to supply it never takes a
        // candidate from another space. A file there is reported, so a
        // planted item is visible, but it can neither win nor shadow.
        let space_admitted = kind_schema
            .launch_trust
            .as_ref()
            .is_none_or(|launch_trust| launch_trust.admits_space(root.space));
        if space_admitted {
            let space_label = root.space.as_str().to_owned();
            if !searched_spaces.contains(&space_label) {
                searched_spaces.push(space_label);
            }
        }

        let kind_dir = root.ai_root.join(&kind_schema.directory);
        let candidate_exists = |path: &Path| -> Result<bool, EngineError> {
            match (root.space, project_authority) {
                (ItemSpace::Project, Some((project_root, content))) => {
                    if root.ai_root != project_root.join(crate::AI_DIR) {
                        return Err(EngineError::Internal(format!(
                            "project resolution root {} differs from admitted root {}",
                            root.ai_root.display(),
                            project_root.display()
                        )));
                    }
                    let relative = path.strip_prefix(project_root).map_err(|_| {
                        EngineError::Internal(format!(
                            "project candidate {} is outside admitted root {}",
                            path.display(),
                            project_root.display()
                        ))
                    })?;
                    Ok(!content.validates_absence(relative)?)
                }
                _ => match lillux::inspect_optional_entry_no_follow(path) {
                    Ok(Some(lillux::secure_fs::PinnedEntryType::Regular)) => Ok(true),
                    Ok(None) | Ok(Some(_)) => Ok(false),
                    Err(error) => Err(EngineError::ItemResolutionUnavailable {
                        canonical_ref: ref_.to_string(),
                        path: path.to_path_buf(),
                        source: std::io::Error::other(format!("{error:#}")),
                    }),
                },
            }
        };
        for (ext_index, ext_spec) in kind_schema.extensions.iter().enumerate() {
            let path = kind_dir.join(format!("{}{}", ref_.bare_id, ext_spec.ext));
            tracing::trace!(candidate = %path.display(), label = %root.label, "checking candidate path");
            let is_file = candidate_exists(&path)?;
            if is_file && !space_admitted {
                tracing::warn!(
                    item_ref = %ref_,
                    ignored = %path.display(),
                    space = root.space.as_str(),
                    "ignoring a candidate from a space this kind does not admit"
                );
                shadowed.push(ShadowedCandidate {
                    label: root.label.clone(),
                    space: root.space,
                    path,
                });
                break;
            }
            if !space_admitted {
                // Nothing in this space can change the winner, so its
                // absences are not dependencies of the resolution.
                continue;
            }
            if is_file
                && root.space == ItemSpace::Project
                && let Some(owned) = roots.owner_of(&ref_.bare_id)
            {
                return Err(EngineError::ReservedNamespaceShadow {
                    canonical_ref: ref_.to_string(),
                    namespace: owned.namespace.clone(),
                    bundle: owned.bundle.clone(),
                    project_path: path,
                });
            }
            if is_file {
                if winner.is_none() {
                    // One name, one item: a second format of the same name in
                    // the winning folder is refused rather than silently
                    // ranked, and each later format's absence is a dependency
                    // so a collision appearing later is never served from a
                    // stale resolution.
                    let relative = |extension: &str| {
                        PathBuf::from(format!(
                            "{}/{}/{}{}",
                            crate::AI_DIR,
                            kind_schema.directory,
                            ref_.bare_id,
                            extension
                        ))
                    };
                    for later in &kind_schema.extensions[ext_index + 1..] {
                        let sibling = kind_dir.join(format!("{}{}", ref_.bare_id, later.ext));
                        if candidate_exists(&sibling)? {
                            return Err(EngineError::AmbiguousResolution {
                                canonical_ref: ref_.to_string(),
                                space: format!("{} ({})", root.space.as_str(), root.label),
                                candidates: vec![relative(&ext_spec.ext), relative(&later.ext)],
                            });
                        }
                        probed_absent.push(ProbedAbsence {
                            space: root.space,
                            path: sibling,
                        });
                    }
                    winner = Some((
                        path,
                        root.space,
                        root.identity.clone(),
                        root.label.clone(),
                        ext_spec.ext.clone(),
                        root.ai_root.clone(),
                    ));
                } else {
                    if bundle_behind_project.is_none()
                        && let Some((_, ItemSpace::Project, ..)) = &winner
                        && root.space == ItemSpace::Bundle
                    {
                        let bundle = match &root.identity {
                            ItemSourceRoot::Bundle { name } => name.clone(),
                            _ => root.label.clone(),
                        };
                        bundle_behind_project = Some((bundle, path.clone()));
                    }
                    shadowed.push(ShadowedCandidate {
                        label: root.label.clone(),
                        space: root.space,
                        path,
                    });
                }
                break; // A root supplies at most one candidate.
            } else if winner.is_none() {
                // Absent at a precedence >= the (not-yet-found) winner: a
                // negative dependency. If this exact path (or an earlier
                // sibling) appears, it becomes the new winner.
                probed_absent.push(ProbedAbsence {
                    space: root.space,
                    path,
                });
            }
        }
    }

    // A kind may declare that a project item never replaces a bundle item.
    // The refusal is decided here, on file presence alone, so it holds for
    // every consumer of resolution, for every member of an extends chain, and
    // before any signature is read: a trusted signer changes nothing.
    if kind_schema.project_shadowing == crate::kind_registry::ProjectShadowing::Refuse
        && let Some((project_path, ItemSpace::Project, ..)) = &winner
        && let Some((bundle, bundle_path)) = bundle_behind_project
    {
        return Err(EngineError::ProjectShadowsBundleItem {
            canonical_ref: ref_.to_string(),
            kind: ref_.kind.clone(),
            bundle,
            project_path: project_path.clone(),
            bundle_path,
        });
    }

    match winner {
        Some((path, space, root_identity, label, ext, ai_root)) => {
            if !shadowed.is_empty() {
                tracing::debug!(
                    item_ref = %ref_,
                    resolved_from = %label,
                    shadowed_count = shadowed.len(),
                    "item exists in multiple spaces"
                );
            }
            Ok(ResolutionResult {
                winner_path: path,
                winner_space: space,
                winner_root_identity: root_identity,
                winner_label: label,
                matched_ext: ext,
                winner_ai_root: ai_root,
                shadowed,
                probed_absent,
            })
        }
        None => Err(EngineError::ItemNotFound {
            canonical_ref: ref_.to_string(),
            searched_spaces,
        }),
    }
}

/// Read the exact source selected by a resolution result. Project winners are
/// read from admitted CAS content; bundle winners are read through Lillux's
/// no-follow path boundary.
pub fn read_resolved_source_under_project_authority(
    result: &ResolutionResult,
    project_root: &std::path::Path,
    project_content: &dyn crate::project_content::AuthoritativeProjectContent,
) -> Result<String, EngineError> {
    let bytes = if result.winner_space == ItemSpace::Project {
        let relative = result.winner_path.strip_prefix(project_root).map_err(|_| {
            EngineError::Internal(format!(
                "project winner {} is outside admitted root {}",
                result.winner_path.display(),
                project_root.display()
            ))
        })?;
        project_content
            .read_file(relative, MAX_ITEM_SOURCE_BYTES)?
            .ok_or_else(|| {
                EngineError::Internal(format!(
                    "admitted project winner disappeared from content authority: {}",
                    relative.display()
                ))
            })?
    } else {
        return read_item_source_no_follow(&result.winner_path);
    };
    String::from_utf8(bytes).map_err(|error| {
        EngineError::Internal(format!(
            "resolved source {} is not UTF-8: {error}",
            result.winner_path.display()
        ))
    })
}

/// Winner-only resolve: returns just the winner without clash info.
pub fn resolve_item(
    roots: &ResolutionRoots,
    kind_schema: &KindSchema,
    ref_: &CanonicalRef,
) -> Result<(PathBuf, ItemSpace, String), EngineError> {
    let result = resolve_item_full(roots, kind_schema, ref_)?;
    Ok((result.winner_path, result.winner_space, result.matched_ext))
}

/// Enumerate every canonical ref of `kind_schema` reachable from `roots`,
/// honouring resolution priority and the kind schema's own
/// `directory`, `excluded_directories`, and `extensions` declarations.
///
/// Walks `<root.ai_root>/<kind_schema.directory>/` recursively for each
/// root in `roots.ordered`. Files whose extension matches one of
/// `kind_schema.extensions[].ext` produce a `CanonicalRef { kind,
/// bare_id }` where `bare_id` is the path relative to the kind
/// directory with the matched extension stripped (slashes preserved
/// for nested layouts: `<dir>/ryeos/core/read.py` → `ryeos/core/read`).
///
/// Precedence semantics mirror `resolve_item_full`: the first root in
/// `roots.ordered` to surface a given `bare_id` wins, later occurrences
/// in lower-priority roots are silently dropped. Symlink loops, hidden
/// directories (starting with `.`), and IO errors on individual entries
/// are skipped — the loud failure modes are reserved for **resolving**
/// (where the caller asked for a specific ref); enumeration is a
/// best-effort discovery primitive.
///
/// Returns refs in deterministic order — sorted by `bare_id` after
/// precedence-collapse — so callers can rely on stable output for
/// caching / fingerprinting.
///
/// NB: this is intentionally **schema-driven**. There is no hardcoded
/// extension list, no hardcoded subdirectory; adding a new format =
/// adding an entry to the kind schema's `formats` block. Runtime /
/// daemon code consuming this primitive must not duplicate either.
pub fn enumerate_kind_refs(
    roots: &ResolutionRoots,
    kind_schema: &KindSchema,
    kind: &str,
) -> Vec<CanonicalRef> {
    try_enumerate_kind_refs(roots, kind_schema, kind).unwrap_or_default()
}

/// Discover candidates while preserving traversal/budget failures for callers
/// that report inventory coverage. This is a bounded live filesystem read, not
/// an authenticated or atomic snapshot of the installed corpus.
pub fn try_enumerate_kind_refs(
    roots: &ResolutionRoots,
    kind_schema: &KindSchema,
    kind: &str,
) -> Result<Vec<CanonicalRef>, EngineError> {
    enumerate_kind_refs_inner(roots, kind_schema, kind, None)
}

/// Enumerate the installed item corpus whose signed kind schemas select one
/// daemon-owned in-process registry.
///
/// This is the registry-side discovery boundary: callers name the registry
/// they implement, while kind names, directories, formats, and item IDs all
/// remain authored by admitted schemas and installed content.
pub fn enumerate_in_process_registry_refs(
    roots: &ResolutionRoots,
    kinds: &KindRegistry,
    registry: InProcessRegistryKind,
) -> Result<Vec<CanonicalRef>, EngineError> {
    let mut refs = Vec::new();
    for (kind, schema) in kinds.kinds_for_in_process_registry(registry) {
        refs.extend(enumerate_kind_refs_inner(roots, schema, kind, None)?);
    }
    refs.sort_by_key(ToString::to_string);
    Ok(refs)
}

pub fn enumerate_kind_refs_under_project_authority(
    roots: &ResolutionRoots,
    kind_schema: &KindSchema,
    kind: &str,
    project_root: &std::path::Path,
    project_content: &dyn crate::project_content::AuthoritativeProjectContent,
) -> Result<Vec<CanonicalRef>, EngineError> {
    enumerate_kind_refs_inner(
        roots,
        kind_schema,
        kind,
        Some((project_root, project_content)),
    )
}

const MAX_CORPUS_ENUMERATION_FILES: usize = 100_000;
const MAX_CORPUS_TRAVERSAL_ENTRIES: usize = MAX_CORPUS_ENUMERATION_FILES * 2;
const MAX_CORPUS_TRAVERSAL_DEPTH: usize = 64;

fn enumerate_kind_refs_inner(
    roots: &ResolutionRoots,
    kind_schema: &KindSchema,
    kind: &str,
    project_authority: Option<(
        &std::path::Path,
        &dyn crate::project_content::AuthoritativeProjectContent,
    )>,
) -> Result<Vec<CanonicalRef>, EngineError> {
    use std::collections::HashSet;

    let mut seen = HashSet::new();
    let mut refs = Vec::new();
    for root in &roots.ordered {
        // Enumeration lists only what resolution could select.
        if kind_schema
            .launch_trust
            .as_ref()
            .is_some_and(|launch_trust| !launch_trust.admits_space(root.space))
        {
            continue;
        }
        let kind_dir = root.ai_root.join(&kind_schema.directory);
        let mut relative_files = Vec::new();
        match (root.space, project_authority) {
            (ItemSpace::Project, Some((project_root, content))) => {
                if root.ai_root != project_root.join(crate::AI_DIR) {
                    return Err(EngineError::Internal(format!(
                        "project corpus root {} differs from admitted root {}",
                        root.ai_root.display(),
                        project_root.display()
                    )));
                }
                let prefix = Path::new(crate::AI_DIR).join(&kind_schema.directory);
                relative_files.extend(
                    content
                        .list_files(&prefix, true, MAX_CORPUS_ENUMERATION_FILES)?
                        .into_iter()
                        .map(|entry| entry.relative_path),
                );
            }
            _ => {
                let mut count = 0_usize;
                lillux::visit_regular_files_no_follow_bounded(
                    &kind_dir,
                    lillux::DirectoryTraversalBudget::new(
                        MAX_CORPUS_TRAVERSAL_ENTRIES,
                        MAX_CORPUS_TRAVERSAL_DEPTH,
                    ),
                    |relative, is_directory| {
                        let hidden = relative.components().any(|component| {
                            component
                                .as_os_str()
                                .to_str()
                                .is_some_and(|name| name.starts_with('.'))
                        });
                        let excluded = is_directory
                            && relative.file_name().and_then(|name| name.to_str()).is_some_and(
                                |name| kind_schema.excluded_directories.iter().any(|value| value == name),
                            );
                        Ok(hidden || excluded)
                    },
                    |relative, _file| {
                        count = count.saturating_add(1);
                        if count > MAX_CORPUS_ENUMERATION_FILES {
                            anyhow::bail!(
                                "corpus enumeration exceeds {MAX_CORPUS_ENUMERATION_FILES} regular files"
                            );
                        }
                        relative_files.push(relative.to_path_buf());
                        Ok(())
                    },
                )
                .map_err(|error| EngineError::Internal(format!(
                    "securely enumerate corpus root {}: {error:#}",
                    kind_dir.display()
                )))?;
            }
        }
        for relative in relative_files {
            if kind_schema.excludes_relative_path(&relative)
                || relative.components().any(|component| {
                    component
                        .as_os_str()
                        .to_str()
                        .is_none_or(|name| name.starts_with('.'))
                })
            {
                continue;
            }
            let Some(extension) = kind_schema.extensions.iter().find(|extension| {
                relative
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(&extension.ext))
            }) else {
                continue;
            };
            let Some(relative_text) = relative.to_str() else {
                continue;
            };
            let Some(bare_id) = relative_text.strip_suffix(&extension.ext) else {
                continue;
            };
            let bare_id = bare_id.replace('\\', "/");
            if !bare_id.is_empty() && seen.insert(bare_id.clone()) {
                refs.push(CanonicalRef {
                    kind: kind.to_owned(),
                    bare_id,
                    suffix: None,
                });
            }
        }
    }
    refs.sort_by(|left, right| left.bare_id.cmp(&right.bare_id));
    Ok(refs)
}

/// Parse a `ryeos:signed:<timestamp>:<content_hash>:<sig_b64>:<signer_fp>` header
/// from file content, using the envelope to locate the signature line.
pub fn parse_signature_header(
    content: &str,
    envelope: &SignatureEnvelope,
) -> Option<SignatureHeader> {
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return None;
    }

    // Determine which lines to inspect. Line 2 is only a signature
    // candidate when line 1 is a real shebang; otherwise accepting a
    // line-2 signature would exclude arbitrary line 1 content from the
    // signed hash.
    let candidates: Vec<usize> =
        if envelope.after_shebang && lines.first().is_some_and(|line| line.starts_with("#!")) {
            let mut c = Vec::new();
            if lines.len() > 1 {
                c.push(1);
            }
            c.push(0);
            c
        } else {
            vec![0]
        };

    for idx in candidates {
        let line = lines[idx];
        if let Some(header) = try_parse_signature_line(line, envelope) {
            return Some(header);
        }
    }

    None
}

fn try_parse_signature_line(line: &str, envelope: &SignatureEnvelope) -> Option<SignatureHeader> {
    let header = lillux::signature::parse_signature_line(
        line,
        &envelope.prefix,
        envelope.suffix.as_deref(),
    )?;
    Some(SignatureHeader {
        timestamp: header.timestamp,
        content_hash: header.content_hash,
        signature_b64: header.signature_b64,
        signer_fingerprint: header.signer_fingerprint,
    })
}

/// Compute a SHA-256 hex digest of the given content.
pub fn content_hash(content: &str) -> String {
    lillux::signature::content_hash(content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::LogicalProjectAbsence;
    use crate::kind_registry::ExtensionSpec;
    use ryeos_tracing::test as trace_test;
    use std::fs;
    use std::path::Path;

    #[test]
    fn the_signer_project_is_never_the_checkout() {
        let checkout = || {
            ResolutionRoots::from_flat(
                Some(PathBuf::from("/cache/pinned/ab12/project/.ryeos")),
                Vec::new(),
                LogicalProject::Absent(LogicalProjectAbsence::NotStated),
            )
        };
        // A pinned checkout that states no project is never judged as its own.
        assert_eq!(
            checkout().signer_project(),
            &LogicalProject::Absent(LogicalProjectAbsence::NotStated)
        );
        let identity: ryeos_state::project_identity::ProjectIdentity =
            format!("pid:v1:{}/alpha", "a".repeat(64)).parse().unwrap();
        let stated = checkout().with_logical_project(LogicalProject::Stated(identity.clone()));
        assert_eq!(stated.signer_project(), &LogicalProject::Stated(identity));
    }

    #[test]
    fn authoritative_roots_select_typed_identity_not_nested_path_prefix() {
        let roots = ResolutionRoots::from_registered(
            Some(PathBuf::from("/projects/demo")),
            &[
                RegisteredBundleRoot {
                    owned_namespaces: Vec::new(),
                    name: "outer".to_owned(),
                    canonical_root: PathBuf::from("/bundles/root"),
                },
                RegisteredBundleRoot {
                    owned_namespaces: Vec::new(),
                    name: "inner".to_owned(),
                    canonical_root: PathBuf::from("/bundles/root/nested"),
                },
            ],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let selected = roots
            .authoritative_root(
                &ItemSourceRoot::Bundle {
                    name: "inner".to_owned(),
                },
                ItemSpace::Bundle,
                Some(Path::new("/bundles/root/nested/.ryeos/tools/example.yaml")),
            )
            .unwrap();
        assert_eq!(
            selected.content_root.as_deref(),
            Some(Path::new("/bundles/root/nested"))
        );
        assert!(
            roots
                .authoritative_root(
                    &ItemSourceRoot::Bundle {
                        name: "outer".to_owned(),
                    },
                    ItemSpace::Bundle,
                    Some(Path::new("/bundles/root/nested/.ryeos/tools/example.yaml")),
                )
                .is_err()
        );
    }

    #[test]
    fn loose_search_and_duplicate_typed_roots_cannot_supply_authority() {
        let loose = ResolutionRoots::from_flat(
            None,
            vec![PathBuf::from("/bundle/.ryeos")],
            LogicalProject::Absent(LogicalProjectAbsence::Projectless),
        );
        assert!(loose.authoritative_bundle_roots().is_err());

        let duplicate = ResolutionRoots {
            logical_project: LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            owned_namespaces: Vec::new(),
            ordered: vec![
                ResolutionRoot {
                    space: ItemSpace::Bundle,
                    identity: ItemSourceRoot::Bundle {
                        name: "same".to_owned(),
                    },
                    label: "diagnostic-a".to_owned(),
                    ai_root: PathBuf::from("/a/.ryeos"),
                    content_root: Some(PathBuf::from("/a")),
                },
                ResolutionRoot {
                    space: ItemSpace::Bundle,
                    identity: ItemSourceRoot::Bundle {
                        name: "same".to_owned(),
                    },
                    label: "diagnostic-b".to_owned(),
                    ai_root: PathBuf::from("/b/.ryeos"),
                    content_root: Some(PathBuf::from("/b")),
                },
            ],
        };
        assert!(duplicate.authoritative_bundle("same").is_err());
    }

    fn make_kind_schema(directory: &str, extensions: Vec<(&str, &str)>) -> KindSchema {
        KindSchema {
            directory: directory.to_owned(),
            excluded_directories: Vec::new(),
            extraction_rules: std::collections::HashMap::new(),
            resolution: Vec::new(),
            effective_trust: crate::kind_registry::EffectiveTrustPolicy::default(),
            content: None,
            execution: Some(crate::kind_registry::ExecutionSchema {
                effect_class_ceiling: None,
                workspace_access: None,
                network_authority_ceiling: None,
                pushed_head_declaration: None,
                filesystem_authority_ceiling: None,
                host_authority: None,
                target: None,
                endpoint: None,
                resource_authority_ceiling: None,
                subprocess_limits: None,
                aliases: std::collections::HashMap::new(),
                alias_max_depth: 8,
                terminator: None,
                delegate: None,
                thread_profile: None,
                history_policy: None,
                result_policy: None,
                method_dispatch: None,
                methods: std::collections::BTreeMap::new(),
                augmentation_methods: std::collections::BTreeMap::new(),
                launch_augmentations: Vec::new(),
                hooks: None,
                external_content: None,
                source_closure: None,
                effective_validator: None,
                persistent_session: None,
            }),
            extensions: extensions
                .into_iter()
                .map(|(ext, parser)| ExtensionSpec {
                    ext: ext.to_owned(),
                    parser: parser.to_owned(),
                    signature: SignatureEnvelope {
                        prefix: "#".to_owned(),
                        suffix: None,
                        after_shebang: false,
                    },
                })
                .collect(),
            thread_profile: None,
            composed_value_contract: crate::contracts::ValueShape::any_mapping(),
            source_value_contract: None,
            composer: "handler:ryeos/core/identity".to_owned(),
            composer_config: serde_json::Value::Null,
            runtime: None,
            inventory_kinds: Vec::new(),
            inventory_schema_keys: Vec::new(),
            inventory_policy: Default::default(),
            launch_trust: None,
            project_shadowing: Default::default(),
            runtime_authoring: Default::default(),
            standing_endorsement: Default::default(),
            activation: Default::default(),
            version: None,
            display_name: None,
            form: None,
        }
    }

    fn tempdir() -> PathBuf {
        use std::time::SystemTime;
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos() as u64;
        let dir = std::env::temp_dir().join(format!(
            "rye_resolution_test_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_item(root: &Path, kind_dir: &str, bare_id: &str, ext: &str, content: &str) {
        let dir = root.join(kind_dir);
        // Handle nested bare_ids like "ryeos/bash/bash"
        let file_path = dir.join(format!("{bare_id}{ext}"));
        if let Some(parent) = file_path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&file_path, content).unwrap();
    }

    #[test]
    fn fallible_enumeration_preserves_traversal_budget_failure() {
        let root = tempdir();
        let schema = make_kind_schema("tools", vec![(".yaml", "yaml")]);
        let mut nested = root.join("tools");
        for _ in 0..(MAX_CORPUS_TRAVERSAL_DEPTH + 2) {
            nested.push("nested");
        }
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("item.yaml"), "name: item").unwrap();
        let roots = ResolutionRoots::from_flat(
            None,
            vec![root.clone()],
            LogicalProject::Absent(LogicalProjectAbsence::Projectless),
        );
        assert!(try_enumerate_kind_refs(&roots, &schema, "tool").is_err());
        // The best-effort wrapper deliberately keeps its lossy contract.
        assert!(enumerate_kind_refs(&roots, &schema, "tool").is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn enumeration_skips_schema_excluded_directories() {
        let root = tempdir();
        let mut schema = make_kind_schema(
            "tools",
            vec![(".py", "python/tool-header"), (".yaml", "yaml")],
        );
        schema.excluded_directories = vec!["lib".to_owned()];
        write_item(
            &root,
            "tools",
            "ryeos/demo/run",
            ".yaml",
            "executor_id: run",
        );
        write_item(&root, "tools", "ryeos/demo/lib/helper", ".py", "# support");

        let roots = ResolutionRoots::from_flat(
            None,
            vec![root.clone()],
            LogicalProject::Absent(LogicalProjectAbsence::Projectless),
        );
        let refs = enumerate_kind_refs(&roots, &schema, "tool");
        assert_eq!(
            refs.iter()
                .map(|item| item.bare_id.as_str())
                .collect::<Vec<_>>(),
            ["ryeos/demo/run"]
        );
        let excluded = CanonicalRef::parse("tool:ryeos/demo/lib/helper").unwrap();
        assert!(matches!(
            resolve_item_full(&roots, &schema, &excluded),
            Err(EngineError::ItemNotFound { .. })
        ));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn two_formats_of_one_name_in_one_folder_are_refused() {
        let root = tempdir();
        let schema = make_kind_schema(
            "tools",
            vec![(".py", "python/tool-header"), (".yaml", "yaml")],
        );
        write_item(&root, "tools", "demo/x", ".py", "# python");
        write_item(&root, "tools", "demo/x", ".yaml", "executor_id: run");
        let roots = ResolutionRoots::from_flat(
            None,
            vec![root.clone()],
            LogicalProject::Absent(LogicalProjectAbsence::Projectless),
        );
        let item = CanonicalRef::parse("tool:demo/x").unwrap();
        match resolve_item_full(&roots, &schema, &item) {
            Err(EngineError::AmbiguousResolution { candidates, .. }) => {
                assert_eq!(
                    candidates,
                    [
                        PathBuf::from(".ryeos/tools/demo/x.py"),
                        PathBuf::from(".ryeos/tools/demo/x.yaml")
                    ]
                );
            }
            other => panic!("expected an ambiguous-format refusal, got {other:?}"),
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_single_format_records_its_later_siblings_as_absences() {
        let root = tempdir();
        let schema = make_kind_schema(
            "tools",
            vec![(".py", "python/tool-header"), (".yaml", "yaml")],
        );
        write_item(&root, "tools", "demo/x", ".py", "# python");
        let roots = ResolutionRoots::from_flat(
            None,
            vec![root.clone()],
            LogicalProject::Absent(LogicalProjectAbsence::Projectless),
        );
        let item = CanonicalRef::parse("tool:demo/x").unwrap();
        let result = resolve_item_full(&roots, &schema, &item).unwrap();
        assert!(
            result
                .probed_absent
                .iter()
                .any(|absence| absence.path.ends_with("tools/demo/x.yaml"))
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_same_name_across_roots_is_a_shadow_not_a_collision() {
        let project = tempdir();
        let bundle = tempdir();
        let schema = make_kind_schema(
            "tools",
            vec![(".py", "python/tool-header"), (".yaml", "yaml")],
        );
        write_item(&project, "tools", "demo/x", ".yaml", "executor_id: run");
        write_item(&bundle, "tools", "demo/x", ".py", "# python");
        let roots = ResolutionRoots::from_flat(
            Some(project.clone()),
            vec![bundle.clone()],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let item = CanonicalRef::parse("tool:demo/x").unwrap();
        let result = resolve_item_full(&roots, &schema, &item).unwrap();
        assert_eq!(result.winner_space, ItemSpace::Project);
        assert_eq!(result.shadowed.len(), 1);
        fs::remove_dir_all(project).unwrap();
        fs::remove_dir_all(bundle).unwrap();
    }

    fn owning_roots(project: &Path, bundle: &Path) -> ResolutionRoots {
        let mut roots = ResolutionRoots::from_flat(
            Some(project.to_path_buf()),
            vec![bundle.to_path_buf()],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        roots.owned_namespaces = vec![OwnedNamespace {
            bundle: "core".to_owned(),
            namespace: "ryeos/core".to_owned(),
        }];
        roots
    }

    #[test]
    fn project_candidate_under_an_installed_bundle_name_is_refused() {
        let project = tempdir();
        let bundle = tempdir();
        let schema = make_kind_schema("tools", vec![(".yaml", "yaml")]);
        let project_ai = project.join(crate::AI_DIR);
        write_item(&project_ai, "tools", "core/x", ".yaml", "executor_id: run");
        write_item(&project_ai, "tools", "mine/x", ".yaml", "executor_id: run");
        let installed = vec![RegisteredBundleRoot {
            name: "core".to_owned(),
            canonical_root: bundle.clone(),
            owned_namespaces: vec!["ryeos/core".to_owned()],
        }];
        let roots = ResolutionRoots::from_registered(
            Some(project.clone()),
            &installed,
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let item = CanonicalRef::parse("tool:core/x").unwrap();
        match resolve_item_full(&roots, &schema, &item) {
            Err(EngineError::ReservedNamespaceShadow {
                namespace, bundle, ..
            }) => {
                assert_eq!(namespace, "core");
                assert_eq!(bundle, "core");
            }
            other => panic!("expected reserved_namespace_shadow, got {other:?}"),
        }
        let unique = CanonicalRef::parse("tool:mine/x").unwrap();
        assert!(resolve_item_full(&roots, &schema, &unique).is_ok());
        fs::remove_dir_all(project).unwrap();
        fs::remove_dir_all(bundle).unwrap();
    }

    #[test]
    fn project_candidate_in_owned_namespace_is_refused() {
        let project = tempdir();
        let bundle = tempdir();
        let schema = make_kind_schema("tools", vec![(".yaml", "yaml")]);
        write_item(
            &project,
            "tools",
            "ryeos/core/runtimes/python/function",
            ".yaml",
            "executor_id: run",
        );
        write_item(
            &bundle,
            "tools",
            "ryeos/core/runtimes/python/function",
            ".yaml",
            "executor_id: run",
        );
        let roots = owning_roots(&project, &bundle);
        let item = CanonicalRef::parse("tool:ryeos/core/runtimes/python/function").unwrap();
        match resolve_item_full(&roots, &schema, &item) {
            Err(EngineError::ReservedNamespaceShadow {
                namespace,
                bundle,
                project_path,
                ..
            }) => {
                assert_eq!(namespace, "ryeos/core");
                assert_eq!(bundle, "core");
                assert!(project_path.ends_with("tools/ryeos/core/runtimes/python/function.yaml"));
            }
            other => panic!("expected reserved_namespace_shadow, got {other:?}"),
        }
        fs::remove_dir_all(project).unwrap();
        fs::remove_dir_all(bundle).unwrap();
    }

    /// A project recipe under an installed bundle's name is refused with the
    /// shadow refusal, while the same file under a namespace no bundle owns
    /// resolves from the project.
    #[test]
    fn project_item_under_installed_bundle_name_is_refused_and_unowned_namespace_is_admitted() {
        let project = tempdir();
        let bundle = tempdir();
        let schema = make_kind_schema("config", vec![(".yaml", "yaml")]);
        let project_ai = project.join(crate::AI_DIR);
        write_item(
            &project_ai,
            "config",
            "bundle-release/native-build-products",
            ".yaml",
            "category: x",
        );
        write_item(
            &project_ai,
            "config",
            "release-execution/native-build-products",
            ".yaml",
            "category: x",
        );
        let installed = vec![RegisteredBundleRoot {
            name: "bundle-release".to_owned(),
            canonical_root: bundle.clone(),
            owned_namespaces: Vec::new(),
        }];
        let roots = ResolutionRoots::from_registered(
            Some(project.clone()),
            &installed,
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let refused = CanonicalRef::parse("config:bundle-release/native-build-products").unwrap();
        match resolve_item_full(&roots, &schema, &refused) {
            Err(EngineError::ReservedNamespaceShadow {
                namespace, bundle, ..
            }) => {
                assert_eq!(namespace, "bundle-release");
                assert_eq!(bundle, "bundle-release");
            }
            other => panic!("expected the namespace shadow refusal, got {other:?}"),
        }
        let admitted =
            CanonicalRef::parse("config:release-execution/native-build-products").unwrap();
        let resolved = resolve_item_full(&roots, &schema, &admitted)
            .expect("a namespace no bundle owns resolves from the project");
        assert!(
            resolved
                .winner_path
                .to_string_lossy()
                .contains("release-execution/native-build-products.yaml"),
            "{resolved:?}"
        );
        fs::remove_dir_all(project).unwrap();
        fs::remove_dir_all(bundle).unwrap();
    }

    #[test]
    fn project_candidate_outside_owned_namespace_still_wins_and_is_reported() {
        let project = tempdir();
        let bundle = tempdir();
        let schema = make_kind_schema("tools", vec![(".yaml", "yaml")]);
        write_item(
            &project,
            "tools",
            "ryeos/other/x",
            ".yaml",
            "executor_id: run",
        );
        write_item(
            &bundle,
            "tools",
            "ryeos/other/x",
            ".yaml",
            "executor_id: run",
        );
        // A namespace that merely shares a name prefix owns nothing here.
        write_item(
            &project,
            "tools",
            "ryeos/corex/y",
            ".yaml",
            "executor_id: run",
        );
        let roots = owning_roots(&project, &bundle);

        let item = CanonicalRef::parse("tool:ryeos/other/x").unwrap();
        let result = resolve_item_full(&roots, &schema, &item).unwrap();
        assert_eq!(result.winner_space, ItemSpace::Project);
        assert_eq!(result.shadowed.len(), 1);
        assert_eq!(result.shadowed[0].space, ItemSpace::Bundle);

        let item = CanonicalRef::parse("tool:ryeos/corex/y").unwrap();
        let result = resolve_item_full(&roots, &schema, &item).unwrap();
        assert_eq!(result.winner_space, ItemSpace::Project);
        fs::remove_dir_all(project).unwrap();
        fs::remove_dir_all(bundle).unwrap();
    }

    #[test]
    fn executor_hop_into_owned_namespace_resolves_bundle_only() {
        let project = tempdir();
        let bundle = tempdir();
        let schema = make_kind_schema("tools", vec![(".yaml", "yaml")]);
        write_item(
            &bundle,
            "tools",
            "ryeos/core/runtimes/python/function",
            ".yaml",
            "executor_id: run",
        );
        // The project owns other names; none of them are in the namespace.
        write_item(
            &project,
            "tools",
            "mine/runtimes/python/function",
            ".yaml",
            "executor_id: run",
        );
        let roots = owning_roots(&project, &bundle);
        let hop = CanonicalRef::parse("tool:ryeos/core/runtimes/python/function").unwrap();
        let result = resolve_item_full(&roots, &schema, &hop).unwrap();
        assert_eq!(result.winner_space, ItemSpace::Bundle);
        assert!(result.shadowed.is_empty());
        fs::remove_dir_all(project).unwrap();
        fs::remove_dir_all(bundle).unwrap();
    }

    #[test]
    fn owned_namespaces_validate_as_canonical_non_overlapping_segments() {
        assert!(
            validate_owned_namespaces(&["ryeos/core".to_owned(), "ryeos/coreutils".to_owned()])
                .is_ok()
        );
        for bad in [
            "",
            "ryeos/*",
            "/ryeos",
            "ryeos//core",
            "ryeos/../core",
            "ryeos/core/",
        ] {
            assert!(
                validate_owned_namespaces(&[bad.to_owned()]).is_err(),
                "{bad}"
            );
        }
        assert!(validate_owned_namespaces(&["ryeos".to_owned(), "ryeos/core".to_owned()]).is_err());
        assert!(
            validate_owned_namespaces(&["ryeos/core".to_owned(), "ryeos/core".to_owned()]).is_err()
        );
    }

    fn shadow_refusing_schema(directory: &str) -> KindSchema {
        let mut schema = make_kind_schema(directory, vec![(".yaml", "yaml")]);
        schema.project_shadowing = crate::kind_registry::ProjectShadowing::Refuse;
        schema
    }

    #[test]
    fn a_project_item_shadowing_a_bundle_item_is_refused_when_the_kind_declares_it() {
        let project = tempdir();
        let bundle = tempdir();
        let project_ai = project.join(crate::AI_DIR);
        let bundle_ai = bundle.join(crate::AI_DIR);
        write_item(&project_ai, "views", "shared/x", ".yaml", "widget: text");
        write_item(&bundle_ai, "views", "shared/x", ".yaml", "widget: rows");
        write_item(&project_ai, "views", "mine/x", ".yaml", "widget: text");
        write_item(&bundle_ai, "views", "theirs/x", ".yaml", "widget: rows");
        let installed = vec![RegisteredBundleRoot {
            name: "shipper".to_owned(),
            canonical_root: bundle.clone(),
            owned_namespaces: Vec::new(),
        }];
        let roots = ResolutionRoots::from_registered(
            Some(project.clone()),
            &installed,
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let schema = shadow_refusing_schema("views");

        let item = CanonicalRef::parse("view:shared/x").unwrap();
        match resolve_item_full(&roots, &schema, &item) {
            Err(EngineError::ProjectShadowsBundleItem {
                canonical_ref,
                kind,
                bundle: named,
                project_path,
                bundle_path,
            }) => {
                assert_eq!(canonical_ref, "view:shared/x");
                assert_eq!(kind, "view");
                assert_eq!(named, "shipper");
                assert!(project_path.starts_with(&project));
                assert!(bundle_path.starts_with(&bundle));
            }
            other => panic!("expected project_shadows_bundle_item, got {other:?}"),
        }

        // A project item under its own ref, and a bundle item nothing in the
        // project names, both resolve as before.
        let mine = resolve_item_full(
            &roots,
            &schema,
            &CanonicalRef::parse("view:mine/x").unwrap(),
        )
        .unwrap();
        assert_eq!(mine.winner_space, ItemSpace::Project);
        let theirs = resolve_item_full(
            &roots,
            &schema,
            &CanonicalRef::parse("view:theirs/x").unwrap(),
        )
        .unwrap();
        assert_eq!(theirs.winner_space, ItemSpace::Bundle);

        // Without the project the bundle item answers for the shared ref.
        let node_only = ResolutionRoots::from_registered(
            None,
            &installed,
            LogicalProject::Absent(LogicalProjectAbsence::Projectless),
        );
        assert_eq!(
            resolve_item_full(&node_only, &schema, &item)
                .unwrap()
                .winner_space,
            ItemSpace::Bundle
        );
        fs::remove_dir_all(project).unwrap();
        fs::remove_dir_all(bundle).unwrap();
    }

    #[test]
    fn a_kind_that_does_not_declare_the_refusal_keeps_project_first_shadowing() {
        let project = tempdir();
        let bundle = tempdir();
        let project_ai = project.join(crate::AI_DIR);
        let bundle_ai = bundle.join(crate::AI_DIR);
        write_item(&project_ai, "views", "shared/x", ".yaml", "widget: text");
        write_item(&bundle_ai, "views", "shared/x", ".yaml", "widget: rows");
        let installed = vec![RegisteredBundleRoot {
            name: "shipper".to_owned(),
            canonical_root: bundle.clone(),
            owned_namespaces: Vec::new(),
        }];
        let roots = ResolutionRoots::from_registered(
            Some(project.clone()),
            &installed,
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let schema = make_kind_schema("views", vec![(".yaml", "yaml")]);
        let item = CanonicalRef::parse("view:shared/x").unwrap();

        let result = resolve_item_full(&roots, &schema, &item).unwrap();
        assert_eq!(result.winner_space, ItemSpace::Project);
        assert_eq!(result.shadowed.len(), 1);
        assert_eq!(result.shadowed[0].space, ItemSpace::Bundle);
        fs::remove_dir_all(project).unwrap();
        fs::remove_dir_all(bundle).unwrap();
    }

    fn bundle_only_schema() -> KindSchema {
        let mut schema = make_kind_schema("services", vec![(".yaml", "yaml")]);
        schema.launch_trust = Some(crate::kind_registry::launch_trust::LaunchTrustPolicy {
            allowed_spaces: vec![ItemSpace::Bundle],
            allowed_trust: vec![crate::resolution::TrustClass::TrustedBundle],
            operator_may_admit: Vec::new(),
        });
        schema
    }

    #[test]
    fn a_project_file_never_wins_for_a_bundle_only_kind_and_is_reported() {
        let project = tempdir();
        let bundle = tempdir();
        write_item(
            &project,
            "services",
            "health/status",
            ".yaml",
            "endpoint: remote.list",
        );
        write_item(
            &bundle,
            "services",
            "health/status",
            ".yaml",
            "endpoint: health.status",
        );
        let roots = ResolutionRoots::from_flat(
            Some(project.clone()),
            vec![bundle.clone()],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let schema = bundle_only_schema();
        let item = CanonicalRef::parse("service:health/status").unwrap();

        let result = resolve_item_full(&roots, &schema, &item).unwrap();
        assert_eq!(result.winner_space, ItemSpace::Bundle);
        assert!(result.winner_path.starts_with(&bundle));
        assert_eq!(result.shadowed.len(), 1);
        assert_eq!(result.shadowed[0].space, ItemSpace::Project);
        assert!(
            result
                .probed_absent
                .iter()
                .all(|absence| absence.space != ItemSpace::Project)
        );
        assert_eq!(enumerate_kind_refs(&roots, &schema, "service").len(), 1);

        fs::remove_dir_all(project).unwrap();
        fs::remove_dir_all(bundle).unwrap();
    }

    #[test]
    fn a_project_only_item_of_a_bundle_only_kind_is_not_found() {
        let project = tempdir();
        let bundle = tempdir();
        write_item(
            &project,
            "services",
            "planted/x",
            ".yaml",
            "endpoint: remote.configure",
        );
        let roots = ResolutionRoots::from_flat(
            Some(project.clone()),
            vec![bundle.clone()],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let schema = bundle_only_schema();
        let item = CanonicalRef::parse("service:planted/x").unwrap();
        assert!(matches!(
            resolve_item_full(&roots, &schema, &item),
            Err(EngineError::ItemNotFound { .. })
        ));
        assert!(enumerate_kind_refs(&roots, &schema, "service").is_empty());

        fs::remove_dir_all(project).unwrap();
        fs::remove_dir_all(bundle).unwrap();
    }

    fn registered_pair() -> (PathBuf, PathBuf, Vec<RegisteredBundleRoot>) {
        let early = tempdir().join("early");
        let chosen = tempdir().join("chosen");
        fs::create_dir_all(early.join(crate::AI_DIR)).unwrap();
        fs::create_dir_all(chosen.join(crate::AI_DIR)).unwrap();
        let registered = vec![
            RegisteredBundleRoot {
                owned_namespaces: Vec::new(),
                name: "early".to_owned(),
                canonical_root: early.clone(),
            },
            RegisteredBundleRoot {
                owned_namespaces: Vec::new(),
                name: "chosen".to_owned(),
                canonical_root: chosen.clone(),
            },
        ];
        (early, chosen, registered)
    }

    #[test]
    fn named_bundle_item_resolution_finds_the_named_bundle_item_over_an_earlier_bundle() {
        let (early, chosen, registered) = registered_pair();
        let schema = make_kind_schema("tools", vec![(".py", "python/tool-header")]);
        let ai = crate::AI_DIR;
        write_item(&early.join(ai), "tools", "chosen/hook", ".py", "# early");
        write_item(&chosen.join(ai), "tools", "chosen/hook", ".py", "# chosen");
        let ref_ = CanonicalRef::parse("tool:chosen/hook").unwrap();

        let all = ResolutionRoots::from_registered(
            None,
            &registered,
            LogicalProject::Absent(LogicalProjectAbsence::Projectless),
        );
        let unselected = resolve_item_full(&all, &schema, &ref_).unwrap();
        assert!(unselected.winner_path.starts_with(&early));

        {
            let selection = RegisteredBundleSelection::Only;
            let selected = select_registered_bundle(&registered, "chosen", selection).unwrap();
            let roots = ResolutionRoots::from_registered(
                None,
                &selected,
                LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            );
            let result = resolve_item_full(&roots, &schema, &ref_).unwrap();
            assert!(result.winner_path.starts_with(&chosen), "{selection:?}");
            assert_eq!(result.winner_space, ItemSpace::Bundle);
            assert_eq!(
                result.winner_root_identity,
                ItemSourceRoot::Bundle {
                    name: "chosen".to_owned()
                }
            );
            assert_eq!(result.winner_ai_root, chosen.join(ai));
        }
    }

    #[test]
    fn named_bundle_item_resolution_does_not_fall_back_to_another_bundle() {
        let (early, _chosen, registered) = registered_pair();
        let schema = make_kind_schema("tools", vec![(".py", "python/tool-header")]);
        write_item(
            &early.join(crate::AI_DIR),
            "tools",
            "chosen/hook",
            ".py",
            "# early",
        );
        let ref_ = CanonicalRef::parse("tool:chosen/hook").unwrap();

        let only = select_registered_bundle(&registered, "chosen", RegisteredBundleSelection::Only)
            .unwrap();
        let roots = ResolutionRoots::from_registered(
            None,
            &only,
            LogicalProject::Absent(LogicalProjectAbsence::Projectless),
        );
        assert!(matches!(
            resolve_item_full(&roots, &schema, &ref_),
            Err(EngineError::ItemNotFound { .. })
        ));
        assert!(roots.authoritative_bundle("early").is_err());
    }

    #[test]
    fn named_bundle_item_resolution_selects_exactly_the_named_entry() {
        let registered = ["a", "b", "c"]
            .into_iter()
            .map(|name| RegisteredBundleRoot {
                owned_namespaces: Vec::new(),
                name: name.to_owned(),
                canonical_root: PathBuf::from(format!("/bundles/{name}")),
            })
            .collect::<Vec<_>>();
        let only =
            select_registered_bundle(&registered, "b", RegisteredBundleSelection::Only).unwrap();
        assert_eq!(only, vec![registered[1].clone()]);
    }

    #[test]
    fn named_bundle_item_resolution_refuses_an_unregistered_or_duplicated_name() {
        let registered = vec![
            RegisteredBundleRoot {
                owned_namespaces: Vec::new(),
                name: "twice".to_owned(),
                canonical_root: PathBuf::from("/bundles/one"),
            },
            RegisteredBundleRoot {
                owned_namespaces: Vec::new(),
                name: "twice".to_owned(),
                canonical_root: PathBuf::from("/bundles/two"),
            },
        ];
        {
            let selection = RegisteredBundleSelection::Only;
            assert!(matches!(
                select_registered_bundle(&registered, "absent", selection),
                Err(EngineError::RegisteredBundleSelectionRefused {
                    refusal: RegisteredBundleSelectionRefusal::NotRegistered,
                    name: _,
                })
            ));
            assert!(matches!(
                select_registered_bundle(&registered, "twice", selection),
                Err(EngineError::RegisteredBundleSelectionRefused {
                    refusal: RegisteredBundleSelectionRefusal::RegisteredMoreThanOnce,
                    name: _,
                })
            ));
        }
    }

    #[test]
    fn resolve_finds_project_space_when_only_source() {
        let project_root = tempdir();
        let system_root = tempdir();
        let schema = make_kind_schema("tools", vec![(".py", "python/tool-header")]);

        write_item(&project_root, "tools", "my_tool", ".py", "# project");
        write_item(&system_root, "tools", "my_tool", ".py", "# system");

        // When only project has it (bundle root empty), project wins
        let roots = ResolutionRoots::from_flat(
            Some(project_root.clone()),
            vec![system_root],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let ref_ = CanonicalRef::parse("tool:my_tool").unwrap();

        let (_path, space, ext) = resolve_item(&roots, &schema, &ref_).unwrap();
        assert_eq!(space, ItemSpace::Project);
        assert_eq!(ext, ".py");
    }

    #[test]
    fn resolve_project_wins_over_system() {
        let project_root = tempdir();
        let system_root = tempdir();
        let schema = make_kind_schema("tools", vec![(".py", "python/tool-header")]);

        write_item(&system_root, "tools", "my_tool", ".py", "# system");
        write_item(&project_root, "tools", "my_tool", ".py", "# project");

        let roots = ResolutionRoots::from_flat(
            Some(project_root.clone()),
            vec![system_root.clone()],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let ref_ = CanonicalRef::parse("tool:my_tool").unwrap();

        let (path, space, _) = resolve_item(&roots, &schema, &ref_).unwrap();
        assert_eq!(space, ItemSpace::Project);
        assert!(path.starts_with(&project_root));
    }

    #[test]
    fn probed_absent_records_higher_precedence_misses() {
        // The case that justifies negative-dependency recording: a bundle
        // winner while the project slot is empty. If the project slot later
        // fills, the winner flips — so the probed-and-absent project path is a
        // dependency of the current outcome.
        let project_root = tempdir();
        let bundle_root = tempdir();
        let schema = make_kind_schema("tools", vec![(".py", "python/tool-header")]);

        write_item(&bundle_root, "tools", "my_tool", ".py", "# bundle");
        let roots = ResolutionRoots::from_flat(
            Some(project_root.clone()),
            vec![bundle_root.clone()],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let ref_ = CanonicalRef::parse("tool:my_tool").unwrap();

        let result = resolve_item_full(&roots, &schema, &ref_).unwrap();
        assert_eq!(result.winner_space, ItemSpace::Bundle);
        assert_eq!(result.probed_absent.len(), 1, "{:?}", result.probed_absent);
        assert_eq!(result.probed_absent[0].space, ItemSpace::Project);
        assert_eq!(
            result.probed_absent[0].path,
            project_root.join("tools").join("my_tool.py")
        );

        // The shadowing item appears in the project → the winner flips and no
        // higher-precedence absence remains (project is the first root probed).
        write_item(&project_root, "tools", "my_tool", ".py", "# project");
        let result = resolve_item_full(&roots, &schema, &ref_).unwrap();
        assert_eq!(result.winner_space, ItemSpace::Project);
        assert!(
            result.probed_absent.is_empty(),
            "{:?}",
            result.probed_absent
        );
    }

    #[test]
    fn probed_absent_records_earlier_extension_miss_at_winner_root() {
        // Within the winner's own root, an earlier extension probed-and-absent
        // is a negative dependency: "first ext wins", so if the earlier
        // extension appears it becomes the new winner.
        let project_root = tempdir();
        let schema = make_kind_schema(
            "tools",
            vec![(".py", "python/tool-header"), (".yaml", "yaml")],
        );
        write_item(&project_root, "tools", "my_tool", ".yaml", "# yaml");
        let roots = ResolutionRoots::from_flat(
            Some(project_root.clone()),
            vec![],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let ref_ = CanonicalRef::parse("tool:my_tool").unwrap();

        let result = resolve_item_full(&roots, &schema, &ref_).unwrap();
        assert_eq!(result.matched_ext, ".yaml");
        assert_eq!(result.probed_absent.len(), 1, "{:?}", result.probed_absent);
        assert_eq!(
            result.probed_absent[0].path,
            project_root.join("tools").join("my_tool.py")
        );
    }

    #[test]
    fn resolve_finds_app_root() {
        let system_root = tempdir();
        let schema = make_kind_schema("directives", vec![(".md", "markdown/xml")]);

        write_item(&system_root, "directives", "init", ".md", "# system");

        let roots = ResolutionRoots::from_flat(
            None,
            vec![system_root.clone()],
            LogicalProject::Absent(LogicalProjectAbsence::Projectless),
        );
        let ref_ = CanonicalRef::parse("directive:init").unwrap();

        let (path, space, _) = resolve_item(&roots, &schema, &ref_).unwrap();
        assert_eq!(space, ItemSpace::Bundle);
        assert!(path.starts_with(&system_root));
    }

    #[test]
    fn resolve_finds_an_item_in_any_declared_format() {
        let project_root = tempdir();
        // Only the second declared format exists: every format is probed,
        // and the single match resolves. Two formats of one name in one
        // folder are refused (see two_formats_of_one_name_in_one_folder_are_refused).
        let schema = make_kind_schema(
            "tools",
            vec![(".py", "python/tool-header"), (".yaml", "yaml/yaml")],
        );

        write_item(&project_root, "tools", "my_tool", ".yaml", "name: yaml");

        let roots = ResolutionRoots::from_flat(
            Some(project_root),
            vec![],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let ref_ = CanonicalRef::parse("tool:my_tool").unwrap();

        let (path, _, ext) = resolve_item(&roots, &schema, &ref_).unwrap();
        assert_eq!(ext, ".yaml");
        assert!(path.to_string_lossy().ends_with(".yaml"));
    }

    #[test]
    fn resolve_not_found() {
        let project_root = tempdir();
        let schema = make_kind_schema("tools", vec![(".py", "python/tool-header")]);

        let roots = ResolutionRoots::from_flat(
            Some(project_root),
            vec![],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let ref_ = CanonicalRef::parse("tool:nonexistent").unwrap();

        let err = resolve_item(&roots, &schema, &ref_).unwrap_err();
        match err {
            EngineError::ItemNotFound {
                canonical_ref,
                searched_spaces,
            } => {
                assert_eq!(canonical_ref, "tool:nonexistent");
                assert!(searched_spaces.contains(&"project".to_owned()));
            }
            other => panic!("expected ItemNotFound, got: {other:?}"),
        }
    }

    #[test]
    fn resolve_clash_diagnostics() {
        let project_root = tempdir();
        let system_root = tempdir();
        let schema = make_kind_schema("tools", vec![(".py", "python/tool-header")]);

        write_item(&system_root, "tools", "my_tool", ".py", "# system");
        write_item(&project_root, "tools", "my_tool", ".py", "# project");

        let roots = ResolutionRoots::from_flat(
            Some(project_root),
            vec![system_root],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let ref_ = CanonicalRef::parse("tool:my_tool").unwrap();

        let result = resolve_item_full(&roots, &schema, &ref_).unwrap();
        assert_eq!(result.winner_space, ItemSpace::Project);
        assert_eq!(result.winner_label, "project");
        assert_eq!(result.shadowed.len(), 1);
        assert_eq!(result.shadowed[0].space, ItemSpace::Bundle);
    }

    #[test]
    fn parse_signature_header_hash_prefix() {
        let content =
            "# ryeos:signed:2026-04-10T00:00:00Z:abc123:sigB64data:fp_signer\nprint('hello')";
        let envelope = SignatureEnvelope {
            prefix: "#".to_owned(),
            suffix: None,
            after_shebang: false,
        };

        let header = parse_signature_header(content, &envelope).unwrap();
        assert_eq!(header.timestamp, "2026-04-10T00:00:00Z");
        assert_eq!(header.content_hash, "abc123");
        assert_eq!(header.signature_b64, "sigB64data");
        assert_eq!(header.signer_fingerprint, "fp_signer");
    }

    #[test]
    fn parse_signature_header_slash_prefix() {
        let content =
            "// ryeos:signed:2026-04-10T00:00:00Z:abc123:sigB64data:fp_signer\nconsole.log('hi')";
        let envelope = SignatureEnvelope {
            prefix: "//".to_owned(),
            suffix: None,
            after_shebang: false,
        };

        let header = parse_signature_header(content, &envelope).unwrap();
        assert_eq!(header.timestamp, "2026-04-10T00:00:00Z");
        assert_eq!(header.content_hash, "abc123");
        assert_eq!(header.signature_b64, "sigB64data");
        assert_eq!(header.signer_fingerprint, "fp_signer");
    }

    #[test]
    fn parse_signature_header_html_prefix() {
        let content =
            "<!-- ryeos:signed:2026-04-10T00:00:00Z:abc123:sigB64data:fp_signer -->\n# Hello";
        let envelope = SignatureEnvelope {
            prefix: "<!--".to_owned(),
            suffix: Some("-->".to_owned()),
            after_shebang: false,
        };

        let header = parse_signature_header(content, &envelope).unwrap();
        assert_eq!(header.timestamp, "2026-04-10T00:00:00Z");
        assert_eq!(header.content_hash, "abc123");
        assert_eq!(header.signature_b64, "sigB64data");
        assert_eq!(header.signer_fingerprint, "fp_signer");
    }

    #[test]
    fn parse_signature_header_after_shebang() {
        let content = "#!/usr/bin/env python3\n# ryeos:signed:2026-04-10T00:00:00Z:abc123:sigB64data:fp_signer\nprint('hello')";
        let envelope = SignatureEnvelope {
            prefix: "#".to_owned(),
            suffix: None,
            after_shebang: true,
        };

        let header = parse_signature_header(content, &envelope).unwrap();
        assert_eq!(header.timestamp, "2026-04-10T00:00:00Z");
        assert_eq!(header.content_hash, "abc123");
        assert_eq!(header.signature_b64, "sigB64data");
        assert_eq!(header.signer_fingerprint, "fp_signer");
    }

    #[test]
    fn parse_signature_header_rejects_line_two_without_shebang() {
        let content = "not a shebang\n# ryeos:signed:2026-04-10T00:00:00Z:abc123:sigB64data:fp_signer\nprint('hello')";
        let envelope = SignatureEnvelope {
            prefix: "#".to_owned(),
            suffix: None,
            after_shebang: true,
        };

        assert!(parse_signature_header(content, &envelope).is_none());
    }

    // ── Trace-capture tests ──────────────────────────────────────

    #[test]
    fn resolve_item_full_emits_span() {
        let project_root = tempdir();
        let system_root = tempdir();
        let schema = make_kind_schema("tools", vec![(".py", "python/tool-header")]);
        write_item(&project_root, "tools", "trace_tool", ".py", "# content");

        let roots = ResolutionRoots::from_flat(
            Some(project_root.clone()),
            vec![system_root],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let ref_ = CanonicalRef::parse("tool:trace_tool").unwrap();

        let (_, spans) = trace_test::capture_traces(|| {
            let _ = resolve_item_full(&roots, &schema, &ref_);
        });

        let span = trace_test::find_span(&spans, "engine:resolve_ref");
        assert!(
            span.is_some(),
            "expected engine:resolve_ref span, got: {:?}",
            spans
                .iter()
                .map(|s: &ryeos_tracing::test::RecordedSpan| &s.name)
                .collect::<Vec<_>>()
        );

        let span = span.unwrap();
        let field_val = |name: &str| -> Option<&str> {
            span.fields
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(field_val("ref"), Some("tool:trace_tool"));
    }

    /// A project whose superseded control directory holds plausible control
    /// files (a tool, a node policy section, a trust record and a bundle
    /// manifest) resolves none of them: every project and bundle read goes
    /// through a root's control directory, which is `.ryeos`. The same files
    /// under `.ryeos` are the project's control, resolved by the normal rules
    /// and its node-owned control paths are denied to a run's writes.
    #[test]
    fn a_planted_superseded_control_directory_is_ordinary_content() {
        use crate::control_directory::SUPERSEDED_CONTROL_DIR;
        let schema = make_kind_schema("tools", vec![(".py", "python/tool-header")]);
        let tool = CanonicalRef::parse("tool:planted").unwrap();
        let plant = |control_root: &Path| {
            write_item(control_root, "tools", "planted", ".py", "# planted");
            write_item(
                control_root,
                "config/node",
                "policy",
                ".yaml",
                "planted: true\n",
            );
            write_item(
                control_root,
                "node/trust/signers",
                "planted",
                ".toml",
                "fingerprint = \"0\"\n",
            );
            write_item(control_root, "", "manifest", ".yaml", "name: planted\n");
        };

        let project = tempdir();
        let bundle = tempdir();
        plant(&project.join(SUPERSEDED_CONTROL_DIR));
        plant(&bundle.join(SUPERSEDED_CONTROL_DIR));
        let registered = [RegisteredBundleRoot {
            owned_namespaces: Vec::new(),
            // Named apart from the tool, so the project's own `.ryeos` copy
            // is not refused as shadowing an installed bundle's namespace.
            name: "fixture-bundle".to_owned(),
            canonical_root: bundle.clone(),
        }];
        let roots = ResolutionRoots::from_registered(
            Some(project.clone()),
            &registered,
            LogicalProject::Absent(LogicalProjectAbsence::NotRegistered),
        );
        for root in &roots.ordered {
            assert!(
                root.ai_root.ends_with(crate::AI_DIR),
                "every control read is under the current directory: {}",
                root.ai_root.display()
            );
        }
        match resolve_item(&roots, &schema, &tool) {
            Err(EngineError::ItemNotFound { .. }) => {}
            other => panic!("a planted tool resolved: {other:?}"),
        }
        assert!(enumerate_kind_refs(&roots, &schema, "tool").is_empty());
        // A node root holding only the old name is refused at start, never
        // read: its trust records and policy are not loaded.
        assert!(crate::control_directory::refuse_superseded_control_directory(&project).is_err());

        plant(&project.join(crate::AI_DIR));
        let (path, space, _) = resolve_item(&roots, &schema, &tool).unwrap();
        assert_eq!(space, ItemSpace::Project);
        assert!(path.starts_with(project.join(crate::AI_DIR)));
        // A run's writes are denied the node-owned control paths, every one
        // of them under `.ryeos/`; none is under the old name, which is
        // ordinary project content.
        let denied = ryeos_state::project_sync::live_execution_denied_control_paths();
        assert!(!denied.is_empty());
        for path in &denied {
            let first = Path::new(path).components().next();
            assert_eq!(
                first,
                Some(std::path::Component::Normal(crate::AI_DIR.as_ref())),
                "{denied:?}"
            );
            assert!(
                !Path::new(path)
                    .components()
                    .any(|part| part.as_os_str() == SUPERSEDED_CONTROL_DIR),
                "{denied:?}"
            );
        }

        fs::remove_dir_all(project).unwrap();
        fs::remove_dir_all(bundle).unwrap();
    }
}
