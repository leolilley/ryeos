//! Checkout registrations: which checkouts (registered live folders on disk)
//! an owner principal has registered under a project name on this node.
//!
//! A registration is a node-signed record
//! `<app_root>/.ryeos/node/projects/pid-v1-<hex>/<name>.yaml` listing the
//! canonical checkout paths registered for the project
//! `pid:v1:<owner>/<name>`. A pre-cut owner directory (bare key fingerprint
//! hex, schema 1) is never read as trust; it is only reported, so doctor
//! can name it. It is
//! written only by the `node.project.register` / `node.project.unregister`
//! offline operations, which the node's own operator signs on a stopped node.
//!
//! This module is the only reader. A checkout states its project only when
//! the launcher holds live write, the node's ownership resolver says the
//! launcher acts for the registered owner, and the checkout's manifest still
//! says the registered name ([`live_signer_project`]); a changed manifest
//! name refuses `checkout_name_changed`. The writer lives in `ryeos-node` and reads
//! records through [`read_registration`].

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use ryeos_state::project_identity::{ProjectDeclaration, ProjectIdentity, ProjectName};
use serde::{Deserialize, Serialize};

/// Schema of a registration record body. Schema 3 gives each registered
/// checkout a minted id that survives a move; schema 2 (paths only) and
/// schema 1 (owner as a key fingerprint) are never read.
pub const PROJECT_REGISTRATION_SCHEMA: u32 = 3;

/// Directory under `.ryeos/node` holding one directory per owner.
pub const PROJECTS_DIR: &str = "projects";

/// Most checkout paths one registration may list.
pub const MAX_REGISTERED_PATHS: usize = 64;

const MAX_OWNERS: usize = 256;
const MAX_NAMES_PER_OWNER: usize = 1024;
const MAX_PATH_BYTES: usize = 4096;

/// One registered checkout: the id minted when it was registered, which a
/// move keeps, and where it is now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredCheckout {
    /// 32 lowercase hex characters.
    pub id: String,
    /// Canonical absolute checkout path.
    pub path: PathBuf,
}

impl RegisteredCheckout {
    /// The id of a checkout registered by the request with `request_digest`
    /// at `path` under `identity`. Distinct registrations of the same path
    /// carry distinct request digests, so a path registered again after an
    /// unregister is a new checkout.
    pub fn mint(identity: &ProjectIdentity, path: &Path, request_digest: &str) -> String {
        let text = format!("{identity}\n{}\n{request_digest}", path.display());
        lillux::sha256_hex(text.as_bytes())[..32].to_owned()
    }
}

/// The signed body of one registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectRegistration {
    pub schema: u32,
    /// The project, `pid:v1:<64 lowercase hex>/<name>`.
    pub identity: ProjectIdentity,
    /// The registered checkouts, sorted by path, paths and ids unique.
    pub checkouts: Vec<RegisteredCheckout>,
    /// Digest of the offline request that last wrote this record.
    pub request_digest: String,
}

impl ProjectRegistration {
    /// The registered checkout paths, sorted.
    pub fn paths(&self) -> impl Iterator<Item = &PathBuf> {
        self.checkouts.iter().map(|checkout| &checkout.path)
    }

    /// The id of the checkout registered at `path`.
    pub fn checkout_id(&self, path: &Path) -> Option<&str> {
        self.checkouts
            .iter()
            .find(|checkout| checkout.path == path)
            .map(|checkout| checkout.id.as_str())
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == PROJECT_REGISTRATION_SCHEMA,
            "project registration schema {} is not supported (expected {PROJECT_REGISTRATION_SCHEMA})",
            self.schema
        );
        ensure!(
            !self.checkouts.is_empty() && self.checkouts.len() <= MAX_REGISTERED_PATHS,
            "a project registration lists 1 to {MAX_REGISTERED_PATHS} checkouts"
        );
        let mut previous: Option<&Path> = None;
        let mut ids = std::collections::BTreeSet::new();
        for checkout in &self.checkouts {
            validate_checkout_path(&checkout.path)?;
            ensure!(
                checkout.id.len() == 32
                    && checkout
                        .id
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "a checkout id is 32 lowercase hex characters"
            );
            ensure!(
                ids.insert(checkout.id.as_str()),
                "project registration checkout ids must be unique"
            );
            if let Some(previous) = previous {
                ensure!(
                    previous < checkout.path.as_path(),
                    "project registration paths must be sorted and unique"
                );
            }
            previous = Some(&checkout.path);
        }
        ensure!(
            self.request_digest.len() == 64
                && self
                    .request_digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "project registration request digest must be 64 lowercase hex"
        );
        Ok(())
    }
}

pub fn validate_checkout_path(path: &Path) -> Result<()> {
    let text = path
        .to_str()
        .with_context(|| format!("checkout path {} is not UTF-8", path.display()))?;
    ensure!(
        path.is_absolute()
            && !text.is_empty()
            && text.len() <= MAX_PATH_BYTES
            && !text.contains(['\0', '\n', '\r'])
            && path.components().all(|part| matches!(
                part,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )),
        "checkout path must be a normalized absolute path: {}",
        path.display()
    );
    Ok(())
}

/// `<app_root>/.ryeos/node/projects`.
pub fn projects_dir(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join(PROJECTS_DIR)
}

/// The owner directory name of a project's registration,
/// `pid-v1-<64 lowercase hex>`.
pub fn owner_directory_name(identity: &ProjectIdentity) -> String {
    identity.owner().storage_component()
}

/// One verified registration and where it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedRegistration {
    pub file: PathBuf,
    pub registration: ProjectRegistration,
}

/// Read and verify every registration under the node key. A missing
/// directory is an empty registry. Links, stray entries, unsigned or
/// foreign-signed files, and records whose owner or name disagree with their
/// path are refused. Pre-cut owner directories are skipped, never read.
pub fn load_registrations(
    app_root: &Path,
    node_key: &lillux::crypto::PublicKey,
) -> Result<Vec<LoadedRegistration>> {
    Ok(load_registrations_reporting(app_root, node_key)?.0)
}

/// [`load_registrations`], plus the pre-cut (schema 1) owner directories
/// it skipped: directories named by a bare key fingerprint hex. Each must be
/// registered again with `ryeos project register`.
pub fn load_registrations_reporting(
    app_root: &Path,
    node_key: &lillux::crypto::PublicKey,
) -> Result<(Vec<LoadedRegistration>, Vec<PathBuf>)> {
    let mut pre_cut = Vec::new();
    let root = projects_dir(app_root);
    let Some(directory) = lillux::PinnedDirectory::open(&root)
        .with_context(|| format!("open project registrations {}", root.display()))?
    else {
        return Ok((Vec::new(), pre_cut));
    };
    let mut loaded = Vec::new();
    for owner_entry in directory.entries_no_follow_bounded(MAX_OWNERS)? {
        // A live remove_if_same may own a file under Lillux's quarantine name; skip it.
        if lillux::is_quarantine_leftover_name(&owner_entry.name) {
            continue;
        }
        let owner_name = owner_entry
            .name
            .to_str()
            .with_context(|| format!("stray entry under {}: name is not UTF-8", root.display()))?;
        ensure!(
            owner_entry.entry_type == lillux::PinnedEntryType::Directory,
            "stray entry {} under {}: only owner directories belong here",
            owner_name,
            root.display()
        );
        if ryeos_state::refs::principal_storage_key(&format!("fp:{owner_name}")).is_ok() {
            pre_cut.push(root.join(owner_name));
            continue;
        }
        let owner = ryeos_state::principal_id::PrincipalId::from_storage_component(owner_name)
            .with_context(|| format!("owner directory {owner_name} under {}", root.display()))?;
        let owner_directory = directory
            .open_child_directory(&owner_entry.name)?
            .with_context(|| format!("owner directory {owner_name} vanished"))?;
        for entry in owner_directory.entries_no_follow_bounded(MAX_NAMES_PER_OWNER)? {
            // A live remove_if_same may own a file under Lillux's quarantine name; skip it.
            if lillux::is_quarantine_leftover_name(&entry.name) {
                continue;
            }
            let file_name = entry.name.to_str().with_context(|| {
                format!(
                    "stray entry under {}: name is not UTF-8",
                    owner_directory.path().display()
                )
            })?;
            let name = file_name
                .strip_suffix(".yaml")
                .filter(|_| entry.entry_type == lillux::PinnedEntryType::Regular);
            let Some(name) = name else {
                bail!(
                    "stray entry {} under {}: only <name>.yaml registration records belong here",
                    file_name,
                    owner_directory.path().display()
                );
            };
            let name = ProjectName::new(name).with_context(|| {
                format!(
                    "registration file name {file_name} under {}",
                    owner_directory.path().display()
                )
            })?;
            let (file, registration) = read_registration(&owner_directory, &entry.name, node_key)?
                .with_context(|| format!("registration {file_name} vanished"))?;
            let path = file.path().to_path_buf();
            ensure!(
                registration.identity.owner() == &owner && registration.identity.name() == &name,
                "project registration {} names {} but is stored under {owner}/{name}",
                path.display(),
                registration.identity
            );
            loaded.push(LoadedRegistration {
                file: path,
                registration,
            });
        }
    }
    loaded.sort_by(|left, right| left.registration.identity.cmp(&right.registration.identity));
    pre_cut.sort();
    Ok((loaded, pre_cut))
}

/// Canonicalize a checkout path, refuse node-internal roots, and read the
/// name the tree declares. Used by register (which requires a declaration)
/// and by doctor (which reports a mismatch).
pub fn inspect_checkout(app_root: &Path, raw: &Path) -> Result<(PathBuf, Option<ProjectName>)> {
    ensure!(
        raw.is_absolute(),
        "checkout path must be absolute: {}",
        raw.display()
    );
    let canonical = std::fs::canonicalize(raw)
        .with_context(|| format!("checkout path {} is not reachable", raw.display()))?;
    validate_checkout_path(&canonical)?;
    crate::project_root_guard::refuse_node_internal_project_root_for_app(&canonical, app_root)
        .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;
    let pinned = lillux::PinnedDirectory::open(&canonical)?
        .with_context(|| format!("checkout {} is not a directory", canonical.display()))?;
    let declared = ProjectDeclaration::read(&pinned)
        .with_context(|| format!("read the project declaration of {}", canonical.display()))?
        .map(|declaration| declaration.name);
    Ok((canonical, declared))
}

/// Read and verify one registration record under the node key.
pub fn read_registration(
    owner_directory: &lillux::PinnedDirectory,
    file_name: &OsStr,
    node_key: &lillux::crypto::PublicKey,
) -> Result<Option<(lillux::PinnedRegularFile, ProjectRegistration)>> {
    let Some(file) = owner_directory.open_pinned_regular(file_name, false)? else {
        return Ok(None);
    };
    let verified =
        ryeos_node_runtime::node_document::verify_node_signed_document_file(&file, node_key)
            .with_context(|| format!("verify project registration {}", file.path().display()))?;
    let registration: ProjectRegistration = serde_json::from_value(verified.body)
        .with_context(|| format!("decode project registration {}", file.path().display()))?;
    registration.validate()?;
    Ok(Some((file, registration)))
}

/// Names checkouts for the revision heads and the announce cursor from the
/// node's registrations: a checkout exactly one registration holds is named
/// by its identity and checkout id, which a move keeps; any other checkout is
/// named by its canonical path.
pub struct RegistryKeys {
    app_root: PathBuf,
    node_key: lillux::crypto::PublicKey,
}

impl RegistryKeys {
    pub fn new(app_root: &Path, node_key: lillux::crypto::PublicKey) -> Self {
        Self {
            app_root: app_root.to_path_buf(),
            node_key,
        }
    }
}

/// The node's revision heads for reading, naming checkouts through its
/// registrations.
pub fn registry_heads_reader(
    app_root: &Path,
    node_key: lillux::crypto::PublicKey,
) -> ryeos_node_runtime::item_revision::RevisionHeads {
    ryeos_node_runtime::item_revision::RevisionHeads::for_reader(app_root, node_key.clone())
        .with_keys(std::sync::Arc::new(RegistryKeys::new(app_root, node_key)))
}

impl ryeos_node_runtime::item_revision::CheckoutKeys for RegistryKeys {
    fn key_for(&self, checkout: &Path) -> Result<ryeos_node_runtime::item_revision::HeadKey> {
        use ryeos_node_runtime::item_revision::HeadKey;
        let canonical = std::fs::canonicalize(checkout)
            .with_context(|| format!("resolve project root {}", checkout.display()))?;
        let registrations = load_registrations(&self.app_root, &self.node_key)?;
        let mut holding = registrations.iter().filter_map(|loaded| {
            loaded
                .registration
                .checkout_id(&canonical)
                .map(|id| (&loaded.registration.identity, id))
        });
        match (holding.next(), holding.next()) {
            (Some((identity, id)), None) => Ok(HeadKey::registered(identity, id)),
            _ => HeadKey::unregistered(&canonical),
        }
    }

    fn checkout_of(&self, key: &ryeos_node_runtime::item_revision::HeadKey) -> Option<PathBuf> {
        if !key.is_registered() {
            return Some(PathBuf::from(key.as_str()));
        }
        let (identity, id) = key.as_str().rsplit_once('/')?;
        let registrations = load_registrations(&self.app_root, &self.node_key).ok()?;
        registrations.iter().find_map(|loaded| {
            (loaded.registration.identity.to_string() == identity)
                .then(|| {
                    loaded
                        .registration
                        .checkouts
                        .iter()
                        .find(|checkout| checkout.id == id)
                        .map(|checkout| checkout.path.clone())
                })
                .flatten()
        })
    }
}

/// The project a checkout states for `launcher`: `Stated` only when the
/// launcher holds live project write, the node's ownership resolver (`trust`,
/// the node registry store) says the launcher acts for an owner that
/// registered `checkout`, and the tree still declares that name. Every other
/// case is `Absent(NotRegistered)` (or `NoProjectName` when the checkout has no manifest name
/// declares none); a retired or revoked launcher key acts for no owner. A
/// registry that cannot be read refuses.
pub fn live_signer_project(
    app_root: &Path,
    node_key: &lillux::crypto::PublicKey,
    trust: &ryeos_engine::trust::TrustStore,
    launcher: &str,
    launcher_holds_live_write: bool,
    checkout: &Path,
) -> Result<ryeos_state::project_identity::LogicalProject> {
    use ryeos_state::project_identity::{LogicalProject, LogicalProjectAbsence};
    Ok(
        match live_signer_project_outcome(
            app_root,
            node_key,
            trust,
            launcher,
            launcher_holds_live_write,
            checkout,
        )? {
            LiveSignerOutcome::Stated(identity) => LogicalProject::Stated(identity),
            LiveSignerOutcome::NoLiveWrite
            | LiveSignerOutcome::OwnerKeyNotActive
            | LiveSignerOutcome::NotRegistered => {
                LogicalProject::Absent(LogicalProjectAbsence::NotRegistered)
            }
            LiveSignerOutcome::NoProjectName => {
                LogicalProject::Absent(LogicalProjectAbsence::NoProjectName)
            }
            LiveSignerOutcome::CheckoutNameChanged {
                checkout,
                registered,
                declared,
            } => bail!(
                "checkout_name_changed: checkout {} is registered as project {} but its manifest \
                 now says `name: {}`; register it again with `ryeos project register {}` if the \
                 rename is intended",
                checkout.display(),
                registered,
                declared,
                checkout.display()
            ),
        },
    )
}

/// Every answer [`live_signer_project`] can reach, without folding any of
/// them together. Admission folds them into the sealed `LogicalProject`; a
/// seat reports them as its project state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveSignerOutcome {
    Stated(ProjectIdentity),
    /// The launcher does not hold live project write.
    NoLiveWrite,
    /// The launcher key is retired or revoked, so it acts for no owner.
    OwnerKeyNotActive,
    /// No registration of this checkout under the launcher's owner, or the
    /// node cannot resolve an owner for the launcher.
    NotRegistered,
    /// The checkout's manifest declares no name.
    NoProjectName,
    /// The checkout is registered for the launcher's owner under another name
    /// than its manifest now declares.
    CheckoutNameChanged {
        checkout: PathBuf,
        registered: ProjectIdentity,
        declared: ProjectName,
    },
}

/// [`live_signer_project`] with each outcome kept apart. A registry or
/// checkout that cannot be read refuses.
pub fn live_signer_project_outcome(
    app_root: &Path,
    node_key: &lillux::crypto::PublicKey,
    trust: &ryeos_engine::trust::TrustStore,
    launcher: &str,
    launcher_holds_live_write: bool,
    checkout: &Path,
) -> Result<LiveSignerOutcome> {
    if !launcher_holds_live_write {
        return Ok(LiveSignerOutcome::NoLiveWrite);
    }
    registered_project_outcome(app_root, node_key, trust, launcher, checkout)
}

/// The project `key`'s owner registered `checkout` as, judged from the
/// registration alone: the part of [`live_signer_project_outcome`] after its
/// live-write check, so it never answers `NoLiveWrite`. It states what a
/// seat is bound to and grants nothing. Its one caller is the seat's own
/// project judgement (`seat_authority::resolve_seat_project`);
/// admission and every offline caller go through
/// [`live_signer_project_outcome`], which keeps requiring live write
/// (pinned by `admission_never_judges_by_registration_alone`).
pub fn registered_project_outcome(
    app_root: &Path,
    node_key: &lillux::crypto::PublicKey,
    trust: &ryeos_engine::trust::TrustStore,
    launcher: &str,
    checkout: &Path,
) -> Result<LiveSignerOutcome> {
    let owner = match trust.owner_for(launcher) {
        Ok(owner) => owner,
        Err(ryeos_engine::trust::OwnerRefusal::KeyNotActive { .. }) => {
            return Ok(LiveSignerOutcome::OwnerKeyNotActive);
        }
        Err(_) => return Ok(LiveSignerOutcome::NotRegistered),
    };
    let (canonical, declared) = inspect_checkout(app_root, checkout)?;
    let Some(declared) = declared else {
        return Ok(LiveSignerOutcome::NoProjectName);
    };
    let identity = ProjectIdentity::new(owner.principal, declared);
    let registrations = load_registrations(app_root, node_key)?;
    let holding: Vec<&ProjectIdentity> = registrations
        .iter()
        .filter(|loaded| {
            loaded.registration.identity.owner() == identity.owner()
                && loaded.registration.paths().any(|path| path == &canonical)
        })
        .map(|loaded| &loaded.registration.identity)
        .collect();
    if holding.contains(&&identity) {
        return Ok(LiveSignerOutcome::Stated(identity));
    }
    // Registered for this owner under another name: the manifest name was
    // changed since. The registration is the source of truth, so this is
    // never a silent re-label.
    if let Some(registered) = holding.first() {
        return Ok(LiveSignerOutcome::CheckoutNameChanged {
            checkout: canonical,
            registered: (*registered).clone(),
            declared: identity.name().clone(),
        });
    }
    Ok(LiveSignerOutcome::NotRegistered)
}

/// What a live checkout's project acts on: the owner of the one registration
/// that lists it. `None` when the checkout cannot be inspected or no single
/// registration lists it; `Err` when the registry cannot be read.
pub fn live_project_target(
    state: &crate::state::AppState,
    checkout: &Path,
) -> Result<Option<ryeos_runtime::grant_check::Target>> {
    let Ok((canonical, _)) = inspect_checkout(&state.config.app_root, checkout) else {
        return Ok(None);
    };
    Ok(
        match crate::live_project_path::read_named_checkout(state, &canonical)? {
            crate::live_project_path::NamedCheckout::Registered { identity, .. } => {
                Some(ryeos_runtime::grant_check::Target {
                    owner: ryeos_runtime::grant_check::Owner::Known(identity.owner().clone()),
                    resource: None,
                })
            }
            _ => None,
        },
    )
}

/// Whether the caller's grant authorizes `ryeos.write.project.live` at the
/// owner of `checkout`'s registration. A checkout no single registration lists
/// names no owner, so only a scope-any entry reaches it (and the registration
/// lookup that follows then answers not registered, as it always did). A
/// registry the node cannot read is `Err`.
pub fn holds_live_project_write(
    state: &crate::state::AppState,
    grant: Option<&ryeos_runtime::grant_check::CallerGrant>,
    scopes: &[String],
    checkout: &Path,
) -> Result<bool> {
    let target = live_project_target(state, checkout)?
        .unwrap_or_else(ryeos_runtime::grant_check::Target::undeclared);
    Ok(state
        .authorizer
        .check(
            &ryeos_runtime::grant_check::CallerGrant::at_gate(grant, scopes),
            &ryeos_runtime::authorizer::AuthorizationPolicy::require(
                ryeos_engine::execution_contract::LIVE_PROJECT_WRITE_CAPABILITY,
            ),
            &target,
        )
        .is_ok())
}

/// [`live_signer_project`] for a caller of this node: the caller is the
/// launcher, and it holds live write only when its scopes authorize
/// `ryeos.write.project.live`. A registry that cannot be read is logged and
/// treated as no registration, which admits no scoped signer.
pub fn live_logical_project(
    state: &crate::state::AppState,
    principal: &str,
    grant: Option<&ryeos_runtime::grant_check::CallerGrant>,
    scopes: &[String],
    checkout: &Path,
) -> ryeos_state::project_identity::LogicalProject {
    let project = holds_live_project_write(state, grant, scopes, checkout).and_then(|holds| {
        live_signer_project(
            &state.config.app_root,
            state.identity.verifying_key(),
            &state.engine.trust_store,
            principal,
            holds,
            checkout,
        )
    });
    match project {
        Ok(project) => project,
        Err(error) => {
            tracing::warn!(
                checkout = %checkout.display(),
                error = %format!("{error:#}"),
                "live project identity unavailable; no scoped signer is admitted"
            );
            ryeos_state::project_identity::LogicalProject::Absent(
                ryeos_state::project_identity::LogicalProjectAbsence::NotRegistered,
            )
        }
    }
}

#[cfg(test)]
mod quarantine_skip_tests {
    use super::*;

    #[test]
    fn load_skips_exact_quarantine_name_but_refuses_near_miss() {
        let app = tempfile::tempdir().unwrap();
        let root = projects_dir(app.path());
        std::fs::create_dir_all(&root).unwrap();
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[7; 32]).public_key();
        std::fs::write(root.join(".ryeos-quarantine.4242.1.YS5qc29u"), "q").unwrap();
        assert!(load_registrations(app.path(), &key).unwrap().is_empty());
        std::fs::write(root.join(".ryeos-quarantine.4242.01.YS5qc29u"), "q").unwrap();
        assert!(load_registrations(app.path(), &key).is_err());
    }
}
