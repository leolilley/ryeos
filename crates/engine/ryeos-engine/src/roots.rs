//! Canonical root-discovery for daemon, CLI, and subprocess tools.
//!
//! RyeOS uses one app root plus project roots:
//!
//!   * `app_root()`     → operator-owned `.ryeos/` tree
//!   * `runtime_root()` → typed writable runtime/config/state view
//!   * `install_root()` → typed read-only installed-content view
//!   * `bundle_roots()` → ordered list of installed bundle roots
//!
//! Every Rye-aware root is identified by the presence of a `.ryeos/`
//! sub-directory. The *parent* of that `.ryeos/` is the root. Callers needing
//! operator roots go through this module rather than reading app-root env vars
//! ad hoc.

use std::path::{Path, PathBuf};

use crate::AI_DIR;

pub const DAEMON_STATE_DIR: &str = "daemon";
pub const DAEMON_CONTROL_SOCKET: &str = "ryeosd.sock";
pub const DAEMON_LIFECYCLE_DIR: &str = "lifecycle";

/// Read-only handle to the installed bundle/config zone.
///
/// Today install and runtime roots share one physical app root. The type split
/// keeps write-capable APIs from accidentally receiving the install zone, and
/// leaves room for a physical split later.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct InstallRoot(PathBuf);

impl InstallRoot {
    pub fn new(root: PathBuf) -> Self {
        Self(root)
    }

    fn ai(&self) -> PathBuf {
        self.0.join(AI_DIR)
    }

    pub fn read_path(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.ai().join(rel)
    }

    pub fn bundles(&self) -> PathBuf {
        self.ai().join("bundles")
    }
}

/// Writable handle to the runtime/config/state zone.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct RuntimeRoot(PathBuf);

impl RuntimeRoot {
    pub fn new(root: PathBuf) -> Self {
        Self(root)
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }

    pub fn ai(&self) -> PathBuf {
        self.0.join(AI_DIR)
    }

    pub fn config(&self) -> PathBuf {
        self.ai().join("config")
    }

    pub fn state(&self) -> PathBuf {
        self.ai().join("state")
    }

    /// Node-private state owned by the daemon process itself rather than an
    /// execution, scheduler, cache, or durable object-store subsystem.
    pub fn daemon_state(&self) -> PathBuf {
        self.state().join(DAEMON_STATE_DIR)
    }

    /// Stable local control endpoint for this exact app-root node.
    pub fn daemon_control_socket(&self) -> PathBuf {
        self.daemon_state().join(DAEMON_CONTROL_SOCKET)
    }

    /// Directory whose inode carries the short-lived local lifecycle-operation
    /// lock. This is deliberately distinct from `.ryeos/state`, whose inode is
    /// retained by the live StateStore for the daemon's complete lifetime.
    pub fn daemon_lifecycle(&self) -> PathBuf {
        self.daemon_state().join(DAEMON_LIFECYCLE_DIR)
    }

    pub fn node(&self) -> PathBuf {
        self.ai().join("node")
    }

    pub fn cache(&self) -> PathBuf {
        self.state().join("cache")
    }

    /// Node-signed heads of the project item revision chains, one document
    /// per project.
    pub fn revision_heads_dir(&self) -> PathBuf {
        self.state().join("revision-heads")
    }

    /// The node's record of the newest revision it has announced for each
    /// project item, one document per project.
    pub fn item_revised_cursor_dir(&self) -> PathBuf {
        self.state().join("item-revised-cursor")
    }

    /// Node-private implementation root for declarative external-content
    /// activation. Callers must still open and mutate it through Lillux
    /// descriptor-relative primitives; this method owns only canonical layout.
    pub fn managed_external_content(&self) -> PathBuf {
        self.state().join("managed-external-content")
    }

    pub fn managed_external_content_cache(&self) -> PathBuf {
        self.cache()
            .join("managed-external-content")
            .join("archives")
    }

    pub fn managed_external_content_staging(&self) -> PathBuf {
        self.managed_external_content().join("staging")
    }

    /// Node-volume home of the local operator's key material
    /// (`.ryeos/node/operator`).
    pub fn operator_dir(&self) -> PathBuf {
        self.node().join("operator")
    }

    /// The local operator's signing key. This is the only owner of the path;
    /// every reader and writer goes through it.
    pub fn operator_signing_key_path(&self) -> PathBuf {
        self.operator_dir().join("signing").join("private_key.pem")
    }

    /// Node-volume home of the authoring key (`.ryeos/node/authoring`): the key
    /// the daemon signs runtime-authored items with. It is not the operator
    /// key and not the node key.
    pub fn authoring_dir(&self) -> PathBuf {
        self.node().join("authoring")
    }

    /// The authoring key. This is the only owner of the path.
    pub fn authoring_signing_key_path(&self) -> PathBuf {
        self.authoring_dir().join("signing").join("private_key.pem")
    }

    /// The operator-signed genesis record created by `ryeos init`.
    pub fn operator_genesis_path(&self) -> PathBuf {
        self.operator_dir().join("genesis.json")
    }

    /// Node-signed remote pin records, one `<name>.yaml` per remote
    /// (`.ryeos/node/remotes`).
    pub fn remote_pins_dir(&self) -> PathBuf {
        self.node().join("remotes")
    }

    /// Node-signed registry pin records, one `<name>.yaml` per pinned
    /// registry (`.ryeos/node/registries`).
    pub fn registry_pins_dir(&self) -> PathBuf {
        self.node().join("registries")
    }

    /// Node-signed machine declaration records, one `<label>.yaml` per
    /// machine (`.ryeos/node/machines`).
    pub fn machine_declarations_dir(&self) -> PathBuf {
        self.node().join("machines")
    }

    /// Node-owned signer registry root (`.ryeos/node/trust`).
    pub fn trust_dir(&self) -> PathBuf {
        self.ai().join(crate::trust::NODE_TRUST_DIR)
    }

    /// Node-signed signer records, one `<fingerprint>.yaml` per signer.
    pub fn trust_signers_dir(&self) -> PathBuf {
        crate::trust::signers_dir(self.as_path())
    }

    /// Hash-chained, node-signed key events.
    pub fn trust_events_dir(&self) -> PathBuf {
        crate::trust::events_dir(self.as_path())
    }

    pub fn node_signing_key_path(&self) -> PathBuf {
        self.node().join("identity").join("private_key.pem")
    }

    pub fn authorized_keys_dir(&self) -> PathBuf {
        self.node().join("auth").join("authorized_keys")
    }

    /// Node-signed remote delegations stored for local principals, one
    /// directory per delegator.
    pub fn delegations_dir(&self) -> PathBuf {
        self.node().join("auth").join("delegations")
    }

    /// Node-signed tombstones of revoked delegations, keyed by digest.
    pub fn delegation_revocations_dir(&self) -> PathBuf {
        self.node().join("auth").join("delegation_revocations")
    }
}

impl AsRef<Path> for RuntimeRoot {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

pub fn write_guarded<'a>(runtime_root: &RuntimeRoot, path: &'a Path) -> &'a Path {
    let runtime_ai = runtime_root.ai();
    let install_bundles = runtime_ai.join("bundles");
    debug_assert!(
        path.starts_with(&runtime_ai),
        "runtime write outside runtime root: {} not under {}",
        path.display(),
        runtime_ai.display()
    );
    debug_assert!(
        !path.starts_with(&install_bundles),
        "runtime write attempted under install bundles: {}",
        path.display()
    );
    path
}

#[derive(Debug, thiserror::Error)]
pub enum RootError {
    #[error(
        "could not resolve app root: set RYEOS_APP_ROOT or run \
             under a user account with a discoverable data directory"
    )]
    AppRootUnresolvable,
}

/// Resolve the single Rye app root.
///
/// Precedence: `RYEOS_APP_ROOT` env > `<data_dir>/ryeos` > error.
///
/// Built with the `test-support` feature (test builds only: every crate
/// enables it as a dev-dependency or an opt-in feature, and the workspace
/// resolver keeps dev-dependency features out of normal builds), a pinned
/// per-process test root is consulted first, and the platform default is
/// never returned: with no pin and no `RYEOS_APP_ROOT`, the first call pins a
/// fresh temporary root for the process. A test can therefore never write the
/// default app root of the machine it runs on.
pub fn app_root() -> Result<PathBuf, RootError> {
    #[cfg(feature = "test-support")]
    if let Some(root) = test_app_root::pinned() {
        return Ok(root.to_path_buf());
    }
    if let Some(p) = std::env::var_os("RYEOS_APP_ROOT") {
        // A test build honours an inherited RYEOS_APP_ROOT only inside the
        // temporary directory: a developer's shell may export the root of a
        // real node, which a test must never write.
        #[cfg(feature = "test-support")]
        return Ok(
            test_app_root::inherited_root_allowed(Path::new(&p), &std::env::temp_dir())
                .unwrap_or_else(|refusal| panic!("{refusal}")),
        );
        #[cfg(not(feature = "test-support"))]
        return Ok(PathBuf::from(p));
    }
    #[cfg(feature = "test-support")]
    {
        Ok(test_app_root::pin().to_path_buf())
    }
    #[cfg(not(feature = "test-support"))]
    {
        platform_default_app_root().ok_or(RootError::AppRootUnresolvable)
    }
}

/// The platform's default app root, `<data_dir>/ryeos`, whatever the
/// environment says. Under `test-support` `app_root()` never returns it; tests
/// compare against it to prove that.
pub fn platform_default_app_root() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|dirs| dirs.data_dir().join("ryeos"))
}

/// The once-per-process app root of a test build. A `OnceLock`, never
/// `std::env::set_var`: a test binary runs its tests on threads, so writing the
/// environment from a test would race every concurrent read of it.
#[cfg(feature = "test-support")]
pub mod test_app_root {
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;

    static PINNED: OnceLock<PathBuf> = OnceLock::new();

    /// Whether an inherited `RYEOS_APP_ROOT` may be used by a test build: only
    /// when it lies inside `temp_dir`. A root with a `..` component is refused
    /// outright; otherwise the comparison is canonical, through the root
    /// itself when it exists or its nearest existing ancestor when it does
    /// not, so a symlink under the temporary directory cannot lead out of it.
    /// The refusal names the variable and the path.
    pub fn inherited_root_allowed(root: &Path, temp_dir: &Path) -> Result<PathBuf, String> {
        let refuse = || {
            Err(format!(
                "RYEOS_APP_ROOT is {} in a test build; a test may use it only inside the \
                 temporary directory {}, so it can never write a real node. Unset it for the \
                 test run, or point it inside the temporary directory.",
                root.display(),
                temp_dir.display()
            ))
        };
        if root
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return refuse();
        }
        let Ok(temp) = std::fs::canonicalize(temp_dir) else {
            return refuse();
        };
        // The nearest existing ancestor (the root itself when it exists),
        // canonicalized, and the part below it that does not exist yet.
        let mut existing = root;
        let mut missing = Vec::new();
        let resolved = loop {
            match std::fs::canonicalize(existing) {
                Ok(path) => break path,
                Err(_) => match (existing.parent(), existing.file_name()) {
                    (Some(parent), Some(name)) => {
                        missing.push(name.to_owned());
                        existing = parent;
                    }
                    _ => return refuse(),
                },
            }
        };
        if !resolved.starts_with(&temp) {
            return refuse();
        }
        let mut allowed = resolved;
        allowed.extend(missing.into_iter().rev());
        Ok(allowed)
    }

    /// The pinned root, if this process has one.
    pub fn pinned() -> Option<&'static Path> {
        PINNED.get().map(PathBuf::as_path)
    }

    /// The process's test app root, pinned on first use: a fresh directory
    /// under the temporary directory, never the platform default.
    pub fn pin() -> &'static Path {
        PINNED.get_or_init(|| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.subsec_nanos())
                .unwrap_or_default();
            let root = std::env::temp_dir().join(format!(
                "ryeos-test-app-root-{}-{nanos:09}",
                std::process::id()
            ));
            std::fs::create_dir_all(&root).unwrap_or_else(|error| {
                panic!("create the test app root {}: {error}", root.display())
            });
            root
        })
    }
}

pub fn install_root() -> Result<InstallRoot, RootError> {
    Ok(InstallRoot::new(app_root()?))
}

pub fn runtime_root() -> Result<RuntimeRoot, RootError> {
    Ok(RuntimeRoot::new(app_root()?))
}

/// Ordered list of system bundle roots.
///
/// Precedence (each appended in order, deduplicated):
///
///   1. `RYEOS_APP_ROOT` env (single path)
///   2. `additional_roots` (caller-supplied — e.g. node-config
///      `bundles` registrations)
///   3. `BaseDirs::data_dir()/ryeos` (default XDG core install)
///
/// Callers MUST pass `additional_roots` explicitly. There is no
/// "use the daemon's state dir" magic in this module; the caller
/// resolves bundle registrations and passes them in.
pub fn bundle_roots(additional_roots: &[PathBuf]) -> Vec<PathBuf> {
    bundle_roots_with_app_root(
        additional_roots,
        std::env::var_os("RYEOS_APP_ROOT").map(PathBuf::from),
    )
}

fn bundle_roots_with_app_root(
    additional_roots: &[PathBuf],
    app_root: Option<PathBuf>,
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.iter().any(|q| q == &p) {
            out.push(p);
        }
    };
    if let Some(p) = app_root {
        push(p);
    }
    for r in additional_roots {
        push(r.clone());
    }
    if let Some(dirs) = directories::BaseDirs::new() {
        push(dirs.data_dir().join("ryeos"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn bundle_roots_dedupes_and_orders() {
        let extra = vec![PathBuf::from("/tmp/sys-a"), PathBuf::from("/tmp/sys-b")];
        let r = bundle_roots_with_app_root(&extra, Some(PathBuf::from("/tmp/sys-a")));
        // /tmp/sys-a appears first (env), de-duplicated when seen again
        // in additional_roots; /tmp/sys-b after that.
        assert_eq!(r[0], PathBuf::from("/tmp/sys-a"));
        assert!(r.iter().any(|p| p == &PathBuf::from("/tmp/sys-b")));
        // No duplicate /tmp/sys-a.
        let count = r.iter().filter(|p| **p == Path::new("/tmp/sys-a")).count();
        assert_eq!(count, 1);
    }

    #[test]
    fn daemon_control_socket_is_scoped_below_daemon_state() {
        let root = RuntimeRoot::new(PathBuf::from("/tmp/ryeos-test-root"));
        assert_eq!(
            root.daemon_control_socket(),
            PathBuf::from("/tmp/ryeos-test-root/.ryeos/state/daemon/ryeosd.sock")
        );
        assert_eq!(
            root.daemon_lifecycle(),
            PathBuf::from("/tmp/ryeos-test-root/.ryeos/state/daemon/lifecycle")
        );
    }

    #[test]
    #[should_panic(expected = "runtime write attempted under install bundles")]
    fn write_guarded_rejects_install_bundle_path() {
        let root = RuntimeRoot::new(PathBuf::from("/tmp/ryeos-test-root"));
        let path = root.ai().join("bundles/core/.ryeos/some-file");
        let _ = write_guarded(&root, &path);
    }
}
