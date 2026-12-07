//! Principal path and YAML helpers for RyeOS UI state.
//!
//! This module is the local-install seam for future principal/tenant-aware
//! resolution. Callers should use logical `config/*` and `state/*` paths here
//! instead of constructing app-root paths ad hoc.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context, Result};
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::{Mutex, MutexGuard};

/// Synthetic principal for the current local single-user install.
///
/// Hosted/multi-principal mode should derive a real principal from the
/// authenticated caller and resolve through [`PrincipalResolver`] without
/// changing callers that operate on [`PrincipalPaths`].
pub const LOCAL_PRINCIPAL_ID: &str = "local";

static PRINCIPAL_YAML_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalPaths {
    pub root: PathBuf,
}

impl PrincipalPaths {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn config(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.root.join(".ryeos").join("config").join(rel.as_ref())
    }

    pub fn state(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.root.join(".ryeos").join("state").join(rel.as_ref())
    }

    pub fn projects_config(&self) -> PathBuf {
        self.config("projects.yaml")
    }

    pub fn ryeos_config(&self) -> PathBuf {
        self.config("ryeos-ui.yaml")
    }

    pub fn ryeos_tty_config(&self) -> PathBuf {
        self.config("ryeos-tty.yaml")
    }

    pub fn ryeos_recent(&self) -> PathBuf {
        self.state("ryeos-ui/recent.yaml")
    }

    pub fn ryeos_tty_home(&self) -> PathBuf {
        self.state("ryeos-tty/home.yaml")
    }
}

/// Resolves logical storage space for a principal.
///
/// Local RyeOS maps every caller to the same local space. Future hosted
/// mode can replace this with a resolver backed by per-principal filesystem,
/// database, or object storage while preserving the logical config/state paths.
pub trait PrincipalResolver {
    fn resolve(&self, principal_id: &str) -> Result<PrincipalPaths>;
}

/// Resolves the local single-user space: the node's own app root, the one
/// the daemon was started on. It is never looked up from the process
/// environment or the user's data directory, because a daemon started by the
/// host service carries no app-root variable, and a daemon on one app root
/// must never write another's files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPrincipalResolver {
    app_root: PathBuf,
}

impl LocalPrincipalResolver {
    pub fn for_app_root(app_root: impl Into<PathBuf>) -> Self {
        Self {
            app_root: app_root.into(),
        }
    }
}

impl PrincipalResolver for LocalPrincipalResolver {
    fn resolve(&self, principal_id: &str) -> Result<PrincipalPaths> {
        if principal_id.trim().is_empty() {
            anyhow::bail!("principal id is required to resolve principal space");
        }
        Ok(PrincipalPaths::new(self.app_root.clone()))
    }
}

/// A key's per-person space could not be resolved. There is no fallback to a
/// path derived from the key itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalSpaceRefusal {
    pub key: String,
    pub refusal: PrincipalSpaceReason,
}

/// Why a key has no per-person space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrincipalSpaceReason {
    /// The node's ownership resolver gave the key no owner.
    Owner(ryeos_engine::trust::OwnerRefusal),
    /// The key was joined to a person by a key link that is no longer in
    /// force. Its own solo space would be a stray copy that never rejoins the
    /// person's, so the key reaches no space until it is linked again.
    LinkNotLive { link: String },
}

impl PrincipalSpaceReason {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Owner(refusal) => refusal.code(),
            Self::LinkNotLive { .. } => "principal_space_link_expired",
        }
    }
}

impl std::fmt::Display for PrincipalSpaceReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Owner(refusal) => write!(formatter, "{refusal}"),
            Self::LinkNotLive { link } => write!(
                formatter,
                "principal_space_link_expired: key link {link} that joined this key to a \
                 person is no longer in force; link the key again"
            ),
        }
    }
}

impl std::fmt::Display for PrincipalSpaceRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "principal_space_unresolved: key {} has no space on this node: {}",
            self.key, self.refusal
        )
    }
}

impl std::error::Error for PrincipalSpaceRefusal {}

/// Resolves the hosted per-person space. The space is keyed by the owner
/// principal the node's registry names for the key, looked up at every
/// `resolve` call, so every key that speaks for one person reaches the same
/// space and an owner change takes effect at the key's next use.
#[derive(Clone)]
pub struct HostedPrincipalResolver<'a> {
    principal_root: PathBuf,
    trust: &'a ryeos_engine::trust::TrustStore,
}

impl<'a> HostedPrincipalResolver<'a> {
    pub fn for_app_root(
        app_root: impl Into<PathBuf>,
        trust: &'a ryeos_engine::trust::TrustStore,
    ) -> Self {
        Self {
            principal_root: app_root.into().join(".ryeos").join("principals"),
            trust,
        }
    }
}

impl PrincipalResolver for HostedPrincipalResolver<'_> {
    fn resolve(&self, principal_id: &str) -> Result<PrincipalPaths> {
        let owner =
            self.trust
                .owner_for(principal_id)
                .map_err(|refusal| PrincipalSpaceRefusal {
                    key: principal_id.to_owned(),
                    refusal: PrincipalSpaceReason::Owner(refusal),
                })?;
        if owner.via == ryeos_engine::trust::OwnerVia::Solo {
            // A key that resolves to itself while the ledger still holds a
            // link for it had a person and lost the link to expiry; it gets no
            // fresh space of its own. A key that never had a link keeps its
            // solo space.
            let bare = principal_id.strip_prefix("fp:").unwrap_or(principal_id);
            if let Some(link) = self
                .trust
                .succession()
                .and_then(|graph| graph.links().find(|link| link.key == bare))
            {
                return Err(PrincipalSpaceRefusal {
                    key: principal_id.to_owned(),
                    refusal: PrincipalSpaceReason::LinkNotLive {
                        link: link.id.clone(),
                    },
                }
                .into());
            }
        }
        Ok(PrincipalPaths::new(
            self.principal_root
                .join(owner.principal.storage_component())
                .join("space"),
        ))
    }
}

pub fn principal_storage_key(principal_id: &str) -> Result<String> {
    Ok(ryeos_state::refs::principal_storage_key(principal_id)?.to_owned())
}

#[derive(Debug, Clone)]
pub struct PrincipalStore {
    paths: PrincipalPaths,
}

pub struct LockedPrincipalStore {
    store: PrincipalStore,
    _guard: MutexGuard<'static, ()>,
}

impl PrincipalStore {
    /// The local space of the node at `app_root` (the daemon's own
    /// `config.app_root`).
    pub fn resolve_principal(app_root: &Path, principal_id: &str) -> Result<Self> {
        Self::resolve_with(
            &LocalPrincipalResolver::for_app_root(app_root),
            principal_id,
        )
    }

    pub fn resolve_with<R>(resolver: &R, principal_id: &str) -> Result<Self>
    where
        R: PrincipalResolver,
    {
        Ok(Self {
            paths: resolver.resolve(principal_id)?,
        })
    }

    /// [`Self::resolve_principal`] with the principal YAML gate held.
    pub async fn locked_principal(
        app_root: &Path,
        principal_id: &str,
    ) -> Result<LockedPrincipalStore> {
        Self::locked_with(
            &LocalPrincipalResolver::for_app_root(app_root),
            principal_id,
        )
        .await
    }

    pub async fn locked_with<R>(resolver: &R, principal_id: &str) -> Result<LockedPrincipalStore>
    where
        R: PrincipalResolver,
    {
        let store = Self::resolve_with(resolver, principal_id)?;
        let guard = principal_yaml_lock().lock().await;
        Ok(LockedPrincipalStore {
            store,
            _guard: guard,
        })
    }

    pub fn paths(&self) -> &PrincipalPaths {
        &self.paths
    }

    pub fn load_yaml<T>(&self, path: &Path) -> Result<T>
    where
        T: DeserializeOwned + Default,
    {
        read_yaml_or_default(path)
    }
}

impl LockedPrincipalStore {
    pub fn write_yaml<T>(&self, path: &Path, value: &T) -> Result<()>
    where
        T: Serialize,
    {
        write_yaml_atomic(path, value)
    }
}

impl std::ops::Deref for LockedPrincipalStore {
    type Target = PrincipalStore;

    fn deref(&self) -> &Self::Target {
        &self.store
    }
}

fn principal_yaml_lock() -> &'static Mutex<()> {
    PRINCIPAL_YAML_LOCK.get_or_init(|| Mutex::new(()))
}

pub fn read_yaml_or_default<T>(path: &Path) -> Result<T>
where
    T: DeserializeOwned + Default,
{
    if !path.exists() {
        return Ok(T::default());
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    serde_yaml::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))
}

pub fn write_yaml_atomic<T>(path: &Path, value: &T) -> Result<()>
where
    T: Serialize,
{
    ensure_private_parent_dirs(path)?;
    let body = serde_yaml::to_string(value)
        .with_context(|| format!("failed to serialize {}", path.display()))?;
    crate::io::atomic::atomic_write(path, body.as_bytes())?;
    set_private_file_permissions(path)?;
    Ok(())
}

fn ensure_private_parent_dirs(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create parent dir {}", parent.display()))?;
        let mut dirs = Vec::new();
        let mut current = Some(parent);
        let mut outermost_ai_dir_index = None;
        while let Some(dir) = current {
            if dir.file_name().is_some_and(|name| name == ".ryeos") {
                outermost_ai_dir_index = Some(dirs.len());
            }
            dirs.push(dir);
            current = dir.parent();
        }
        let dirs_to_chmod: Vec<&Path> = if let Some(outermost_ai_dir_index) = outermost_ai_dir_index
        {
            dirs.into_iter()
                .take(outermost_ai_dir_index + 1)
                .rev()
                .collect()
        } else {
            vec![parent]
        };
        for dir in dirs_to_chmod {
            set_private_dir_permissions(dir)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_private_dir_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to chmod 0700 {}", path.display()))
}

#[cfg(not(unix))]
fn set_private_dir_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_private_file_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to chmod 0600 {}", path.display()))
}

#[cfg(not(unix))]
fn set_private_file_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[derive(Debug, Default, Serialize, serde::Deserialize, PartialEq)]
    struct Demo {
        value: String,
    }

    struct FixedResolver {
        root: PathBuf,
    }

    impl PrincipalResolver for FixedResolver {
        fn resolve(&self, principal_id: &str) -> Result<PrincipalPaths> {
            if principal_id != "fp:test" {
                anyhow::bail!("unexpected principal {principal_id}");
            }
            Ok(PrincipalPaths::new(self.root.clone()))
        }
    }

    #[test]
    fn logical_paths_live_under_user_ai_config_and_state() {
        let paths = PrincipalPaths::new(PathBuf::from("/tmp/user"));
        assert_eq!(
            paths.projects_config(),
            PathBuf::from("/tmp/user/.ryeos/config/projects.yaml")
        );
        assert_eq!(
            paths.ryeos_recent(),
            PathBuf::from("/tmp/user/.ryeos/state/ryeos-ui/recent.yaml")
        );
        assert_eq!(
            paths.ryeos_tty_config(),
            PathBuf::from("/tmp/user/.ryeos/config/ryeos-tty.yaml")
        );
        assert_eq!(
            paths.ryeos_tty_home(),
            PathBuf::from("/tmp/user/.ryeos/state/ryeos-tty/home.yaml")
        );
    }

    #[test]
    fn local_resolver_requires_a_principal_but_keeps_local_storage() {
        let local = LocalPrincipalResolver::for_app_root("/srv/node-a");
        let err = local.resolve("").unwrap_err();
        assert!(err.to_string().contains("principal id is required"));

        let resolved = local
            .resolve("fp:test")
            .expect("local resolver should ignore principal storage partitioning");
        assert_eq!(resolved, PrincipalPaths::new(PathBuf::from("/srv/node-a")));
    }

    /// The local space is the node's own app root, the one the resolver is
    /// given, whatever the process environment names.
    #[test]
    fn the_local_space_is_the_nodes_app_root() {
        let resolved = PrincipalStore::resolve_principal(Path::new("/srv/node-a"), "local")
            .expect("resolve the local space");
        assert_eq!(
            resolved.paths().projects_config(),
            PathBuf::from("/srv/node-a/.ryeos/config/projects.yaml")
        );
    }

    fn record(
        key: &lillux::crypto::SigningKey,
        status: ryeos_engine::trust::SignerStatus,
    ) -> ryeos_engine::trust::SignerRecord {
        ryeos_engine::trust::SignerRecord::new(
            &key.verifying_key(),
            "principal-test",
            ryeos_engine::trust::SignerRole::ProjectAuthor,
            ryeos_engine::trust::SignerScope::authoring_default(),
            status,
        )
    }

    fn key_fp(key: &lillux::crypto::SigningKey) -> String {
        format!(
            "fp:{}",
            ryeos_engine::trust::compute_fingerprint(&key.verifying_key())
        )
    }

    fn solo_component(fingerprint: &str) -> String {
        ryeos_engine::trust::SuccessionGraph::default()
            .ownership_of(fingerprint.strip_prefix("fp:").unwrap())
            .unwrap()
            .principal
            .storage_component()
    }

    /// A node registry where `successor` descends from the retired `root`,
    /// plus an unrelated active `solo` key.
    fn rotated_registry() -> (
        ryeos_engine::trust::TrustStore,
        [lillux::crypto::SigningKey; 3],
    ) {
        use ryeos_engine::trust::{SignerStatus, TrustEvent, TrustEventKind};
        let node = lillux::crypto::SigningKey::from_bytes(&[1u8; 32]).verifying_key();
        let root = lillux::crypto::SigningKey::from_bytes(&[2u8; 32]);
        let successor = lillux::crypto::SigningKey::from_bytes(&[3u8; 32]);
        let solo = lillux::crypto::SigningKey::from_bytes(&[4u8; 32]);
        let succeeded = TrustEvent {
            schema: "x".into(),
            seq: 1,
            previous: None,
            kind: TrustEventKind::Succeeded,
            signer: key_fp(&successor).strip_prefix("fp:").unwrap().to_owned(),
            record_digest: String::new(),
            request_digest: String::new(),
            operator: String::new(),
            predecessor: Some(key_fp(&root).strip_prefix("fp:").unwrap().to_owned()),
        };
        let trust = ryeos_engine::trust::TrustStore::from_registry(
            node,
            vec![
                record(&root, SignerStatus::Retired),
                record(&successor, SignerStatus::Active),
                record(&solo, SignerStatus::Active),
            ],
        )
        .unwrap()
        .with_succession_chain(std::slice::from_ref(&succeeded));
        (trust, [root, successor, solo])
    }

    #[test]
    fn hosted_space_is_keyed_by_the_owner_principal_of_every_key_that_speaks_for_it() {
        let (trust, [root, successor, solo]) = rotated_registry();
        let resolver = HostedPrincipalResolver::for_app_root("/tmp/system", &trust);

        // The successor reaches the space of the principal it descends from.
        let person = resolver.resolve(&key_fp(&successor)).unwrap();
        assert_eq!(
            person.root,
            PathBuf::from(format!(
                "/tmp/system/.ryeos/principals/{}/space",
                solo_component(&key_fp(&root))
            ))
        );
        // The bare-hex spelling of the same key reaches the same space.
        let bare = key_fp(&successor).strip_prefix("fp:").unwrap().to_owned();
        assert_eq!(resolver.resolve(&bare).unwrap(), person);

        // An unrelated key has its own space, under its solo principal.
        let own = resolver.resolve(&key_fp(&solo)).unwrap();
        assert_ne!(own, person);
        assert!(own.root.ends_with(format!(
            "principals/{}/space",
            solo_component(&key_fp(&solo))
        )));
        assert!(own.root.to_string_lossy().contains("pid-v1-"));
        assert!(!own.root.to_string_lossy().contains("principals/ab"));
    }

    #[test]
    fn hosted_space_for_a_key_with_no_owner_is_a_typed_refusal_not_a_key_path() {
        let (trust, [root, ..]) = rotated_registry();
        let resolver = HostedPrincipalResolver::for_app_root("/tmp/system", &trust);

        // A retired key owns nothing.
        let refused = resolver.resolve(&key_fp(&root)).unwrap_err();
        let typed = refused
            .downcast_ref::<PrincipalSpaceRefusal>()
            .expect("typed refusal");
        assert_eq!(typed.key, key_fp(&root));
        assert_eq!(typed.refusal.code(), "owner_key_not_active");

        // A value that is not a key fingerprint has none either.
        let refused = resolver.resolve("session:abc").unwrap_err();
        assert_eq!(
            refused
                .downcast_ref::<PrincipalSpaceRefusal>()
                .expect("typed refusal")
                .refusal
                .code(),
            "owner_not_a_key_fingerprint"
        );

        // A store that never loaded the registry cannot say.
        let empty = ryeos_engine::trust::TrustStore::empty();
        let resolver = HostedPrincipalResolver::for_app_root("/tmp/system", &empty);
        let refused = resolver.resolve(&key_fp(&root)).unwrap_err();
        assert_eq!(
            refused
                .downcast_ref::<PrincipalSpaceRefusal>()
                .expect("typed refusal")
                .refusal
                .code(),
            "owner_resolution_unavailable"
        );
    }

    fn link_entry(
        id: &str,
        key: &lillux::crypto::SigningKey,
        to: &lillux::crypto::SigningKey,
        not_after_secs: u64,
    ) -> ryeos_engine::trust::KeyLinkEntry {
        ryeos_engine::trust::KeyLinkEntry {
            id: id.to_owned(),
            principal: ryeos_engine::trust::SuccessionGraph::default()
                .ownership_of(key_fp(to).strip_prefix("fp:").unwrap())
                .unwrap()
                .principal,
            key: key_fp(key).strip_prefix("fp:").unwrap().to_owned(),
            linked_by: key_fp(to).strip_prefix("fp:").unwrap().to_owned(),
            created_at_secs: 0,
            not_after_secs,
        }
    }

    #[test]
    fn hosted_space_for_a_key_whose_link_expired_is_a_typed_refusal_not_a_solo_space() {
        let (trust, [_, _, person]) = rotated_registry();
        let added = lillux::crypto::SigningKey::from_bytes(&[5u8; 32]);
        let live =
            trust
                .clone()
                .with_key_links(vec![link_entry("link-live", &added, &person, u64::MAX)]);
        let linked = HostedPrincipalResolver::for_app_root("/tmp/system", &live)
            .resolve(&key_fp(&added))
            .unwrap();
        let person_space = HostedPrincipalResolver::for_app_root("/tmp/system", &live)
            .resolve(&key_fp(&person))
            .unwrap();
        assert_eq!(linked, person_space);

        // The same link, past its expiry.
        let expired = trust.with_key_links(vec![link_entry("link-old", &added, &person, 1)]);
        let refused = HostedPrincipalResolver::for_app_root("/tmp/system", &expired)
            .resolve(&key_fp(&added))
            .unwrap_err();
        let typed = refused
            .downcast_ref::<PrincipalSpaceRefusal>()
            .expect("typed refusal");
        assert_eq!(typed.refusal.code(), "principal_space_link_expired");
        assert_eq!(
            typed.refusal,
            PrincipalSpaceReason::LinkNotLive {
                link: "link-old".to_owned()
            }
        );
        // A key that never had a link still has its own space.
        assert!(
            HostedPrincipalResolver::for_app_root("/tmp/system", &expired)
                .resolve(&key_fp(&person))
                .is_ok()
        );
    }

    #[test]
    fn hosted_space_for_a_key_linked_to_two_people_is_a_typed_conflict() {
        let (trust, [_, _, solo]) = rotated_registry();
        let added = lillux::crypto::SigningKey::from_bytes(&[6u8; 32]);
        let other = lillux::crypto::SigningKey::from_bytes(&[7u8; 32]);
        let conflicted = trust.with_key_links(vec![
            link_entry("link-a", &added, &solo, u64::MAX),
            link_entry("link-b", &added, &other, u64::MAX),
        ]);
        let refused = HostedPrincipalResolver::for_app_root("/tmp/system", &conflicted)
            .resolve(&key_fp(&added))
            .unwrap_err();
        assert_eq!(
            refused
                .downcast_ref::<PrincipalSpaceRefusal>()
                .expect("typed refusal")
                .refusal
                .code(),
            "owner_link_conflict"
        );
    }

    #[test]
    fn hosted_space_for_a_revoked_key_is_a_typed_refusal() {
        use ryeos_engine::trust::SignerStatus;
        let node = lillux::crypto::SigningKey::from_bytes(&[1u8; 32]).verifying_key();
        let revoked = lillux::crypto::SigningKey::from_bytes(&[8u8; 32]);
        let trust = ryeos_engine::trust::TrustStore::from_registry(
            node,
            vec![record(&revoked, SignerStatus::Revoked)],
        )
        .unwrap()
        .with_succession_chain(&[]);
        let refused = HostedPrincipalResolver::for_app_root("/tmp/system", &trust)
            .resolve(&key_fp(&revoked))
            .unwrap_err();
        assert_eq!(
            refused
                .downcast_ref::<PrincipalSpaceRefusal>()
                .expect("typed refusal")
                .refusal
                .code(),
            "owner_key_not_active"
        );
    }

    #[test]
    fn hosted_space_follows_a_changed_registry_at_the_next_resolve() {
        let (trust, [_, successor, _]) = rotated_registry();
        let before = HostedPrincipalResolver::for_app_root("/tmp/system", &trust)
            .resolve(&key_fp(&successor))
            .unwrap();
        // The same key under a registry that does not join it to the root
        // resolves to its own solo principal: nothing is cached on the key.
        let node = lillux::crypto::SigningKey::from_bytes(&[1u8; 32]).verifying_key();
        let moved = ryeos_engine::trust::TrustStore::from_registry(
            node,
            vec![record(
                &successor,
                ryeos_engine::trust::SignerStatus::Active,
            )],
        )
        .unwrap()
        .with_succession_chain(&[]);
        let after = HostedPrincipalResolver::for_app_root("/tmp/system", &moved)
            .resolve(&key_fp(&successor))
            .unwrap();
        assert_ne!(before, after);
        assert!(after.root.ends_with(format!(
            "principals/{}/space",
            solo_component(&key_fp(&successor))
        )));
    }

    #[test]
    fn principal_storage_key_rejects_non_fp_principals() {
        let err = principal_storage_key("session:abc").unwrap_err();
        assert!(err.to_string().contains("fp:<64 lowercase hex>"));

        let err = principal_storage_key("fp:not-hex").unwrap_err();
        assert!(err.to_string().contains("fp:<64 lowercase hex>"));

        let err = principal_storage_key(&format!("fp:{}", "AB".repeat(32))).unwrap_err();
        assert!(err.to_string().contains("fp:<64 lowercase hex>"));
    }

    #[test]
    fn yaml_helpers_round_trip_atomically() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nested/config.yaml");

        let missing: Demo = read_yaml_or_default(&path).unwrap();
        assert_eq!(missing, Demo::default());

        write_yaml_atomic(&path, &Demo { value: "ok".into() }).unwrap();

        let loaded: Demo = read_yaml_or_default(&path).unwrap();
        assert_eq!(loaded.value, "ok");
        assert!(!path.with_extension("tmp~").exists());
    }

    #[tokio::test]
    async fn principal_store_resolves_principal_and_serializes_yaml() {
        let tmp = tempfile::tempdir().unwrap();
        let resolver = FixedResolver {
            root: tmp.path().to_path_buf(),
        };
        let store = PrincipalStore::resolve_with(&resolver, "fp:test").unwrap();
        let path = store.paths().ryeos_config();

        let missing: Demo = store.load_yaml(&path).unwrap();
        assert_eq!(missing, Demo::default());

        let locked = PrincipalStore::locked_with(&resolver, "fp:test")
            .await
            .expect("locked store should resolve through supplied resolver");
        locked
            .write_yaml(&path, &Demo { value: "ok".into() })
            .unwrap();
        let loaded: Demo = store.load_yaml(&path).unwrap();
        assert_eq!(loaded.value, "ok");
    }

    #[cfg(unix)]
    #[test]
    fn yaml_helpers_write_private_files_and_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nested/config.yaml");

        write_yaml_atomic(&path, &Demo { value: "ok".into() }).unwrap();

        let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let dir_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
        assert_eq!(dir_mode, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn yaml_helpers_make_ai_dir_chain_private() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp
            .path()
            .join(".ryeos")
            .join("state")
            .join("ryeos-ui")
            .join("recent.yaml");

        write_yaml_atomic(&path, &Demo { value: "ok".into() }).unwrap();

        for dir in [".ryeos", ".ryeos/state", ".ryeos/state/ryeos-ui"] {
            let mode = std::fs::metadata(tmp.path().join(dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "{dir} should be private");
        }
    }

    #[cfg(unix)]
    #[test]
    fn yaml_helpers_make_hosted_principal_dir_chain_private() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp
            .path()
            .join(".ryeos")
            .join("principals")
            .join("ab".repeat(32))
            .join("space")
            .join(".ryeos")
            .join("config")
            .join("ryeos-ui.yaml");

        write_yaml_atomic(&path, &Demo { value: "ok".into() }).unwrap();

        let principal_key = "ab".repeat(32);
        let dirs = vec![
            ".ryeos".to_string(),
            ".ryeos/principals".to_string(),
            format!(".ryeos/principals/{principal_key}"),
            format!(".ryeos/principals/{principal_key}/space"),
            format!(".ryeos/principals/{principal_key}/space/.ryeos"),
            format!(".ryeos/principals/{principal_key}/space/.ryeos/config"),
        ];
        for dir in dirs {
            let mode = std::fs::metadata(tmp.path().join(&dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "{dir} should be private");
        }
    }
}
