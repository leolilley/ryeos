//! Who may run a live project at a path. One function, called by every site
//! that takes a project path from a request and turns it into a live project.
//!
//! A call that reaches every owner (the gate admitted it at scope any) names
//! any directory the node-internal guard allows. Any other call may run a
//! live project only at a canonical
//! root that an owner the key speaks for has registered on this node
//! (`project_registry`), compared exactly: never a subdirectory, never an
//! ancestor. Every way that can fail for such a call (a relative path, a path
//! that does not exist or cannot be opened, a node-internal root, an
//! unregistered root, a registry that cannot be read) is the one refusal,
//! [`LiveProjectPathRefusal::NotRegisteredToCaller`], so the answer is no
//! oracle for what exists on the host.

use std::path::{Path, PathBuf};

use crate::state::AppState;

/// Typed refusal code of [`LiveProjectPathRefusal::NotRegisteredToCaller`].
pub const LIVE_PROJECT_NOT_REGISTERED_TO_CALLER: &str = "live_project_not_registered_to_caller";

/// Why a requested live project path was not admitted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LiveProjectPathRefusal {
    /// A call that does not reach every owner named a path that is not a
    /// registered checkout of an owner it speaks for. The body is one fixed
    /// text for every cause.
    #[error(
        "live_project_not_registered_to_caller: a live project path must be a checkout \
         registered to an owner this key speaks for"
    )]
    NotRegisteredToCaller,
    /// A call that reaches every owner named a path that cannot be used.
    /// Carries the text the sites gave before this function existed.
    #[error("{0}")]
    BadPath(String),
    /// A call that reaches every owner named a node-internal root.
    #[error("{0}")]
    NodeInternal(String),
    /// A launch confined to its route's workspace named a path that is not
    /// inside it, or that reaches it through a link or a `..`. Distinct from
    /// an unregistered path: no registration would admit it.
    #[error(
        "live_path_outside_workspace: the project path is not a folder inside the workspace this route declares"
    )]
    OutsideConfinedWorkspace,
    /// A part of a confined path could not be read for a reason that is the
    /// node's, not the caller's (an unreadable folder, a failed stat). It is
    /// a fault of the node, answered as one, and never as a grant refusal.
    ///
    /// The carried text is the detail for the node's log; callers are shown
    /// only the fixed text below.
    #[error("live_path_walk_failed: the node could not read the project path")]
    ConfinedWalkFault(String),
}

/// A live project path that was admitted: the canonical root and the pinned
/// directory that was checked. Use the pinned directory, not a second
/// resolution of the path.
///
/// The fields are private and only the admission functions build one, so a
/// value of this type is proof that a path was admitted and its directory
/// opened by that admission.
#[derive(Debug)]
pub struct AdmittedLiveProject {
    canonical: PathBuf,
    directory: lillux::PinnedDirectory,
}

impl AdmittedLiveProject {
    /// The canonical root the admission resolved.
    pub fn canonical(&self) -> &Path {
        &self.canonical
    }

    /// The directory the admission opened and checked.
    pub fn directory(&self) -> &lillux::PinnedDirectory {
        &self.directory
    }

    /// Another holder of the same admission: the same canonical root and a
    /// duplicate of the same open directory descriptor, with no second
    /// resolution of the path. For a flow that builds its launch more than
    /// once from one admission.
    pub fn try_clone(&self) -> anyhow::Result<Self> {
        Ok(Self {
            canonical: self.canonical.clone(),
            directory: self.directory.try_clone()?,
        })
    }

    /// Take the canonical root and the opened directory apart, for the one
    /// caller that moves the directory into a launch.
    pub fn into_parts(self) -> (PathBuf, lillux::PinnedDirectory) {
        (self.canonical, self.directory)
    }

    /// A fixture's admission of a directory no node admitted. Not available
    /// to a shipped build.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test(path: &Path) -> anyhow::Result<Self> {
        let canonical = path.canonicalize()?;
        let directory = lillux::PinnedDirectory::open(&canonical)?
            .ok_or_else(|| anyhow::anyhow!("{} is not a directory", canonical.display()))?;
        Ok(Self {
            canonical,
            directory,
        })
    }

    /// A fixture that names a root path no folder holds: the path is only
    /// text for the test to compare, and the held directory is a fresh empty
    /// folder of its own. Not available to a shipped build.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test_named(path: &Path) -> anyhow::Result<Self> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let folder = std::env::temp_dir().join(format!(
            "ryeos-named-fixture-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        // `create_dir` refuses a folder an earlier process left under a reused
        // process id, so a fixture never inherits one. The folder lives in the
        // system temp folder, which the host clears; tests do not remove it.
        std::fs::create_dir(&folder)?;
        let directory = lillux::PinnedDirectory::open(&folder)?
            .ok_or_else(|| anyhow::anyhow!("the fixture folder is not a directory"))?;
        Ok(Self {
            canonical: path.to_path_buf(),
            directory,
        })
    }
}

/// Admit `requested` as a live project for `key`. `every_owner` is whether
/// the call reaches every owner's checkouts, and paths no registration holds;
/// otherwise only a checkout registered to the key's identity is admitted,
/// and every other path answers as one not registered to the caller.
pub fn admit_live_project_path(
    state: &AppState,
    key: &str,
    every_owner: bool,
    requested: &Path,
) -> Result<AdmittedLiveProject, LiveProjectPathRefusal> {
    admit_live_project_path_reaching(state, key, every_owner, &|_, _| false, requested)
}

/// [`admit_live_project_path`] that also admits a checkout whose
/// registration `reaches` admits, given the registering identity and the
/// checkout's canonical path.
pub fn admit_live_project_path_reaching(
    state: &AppState,
    key: &str,
    every_owner: bool,
    reaches: &dyn Fn(&ryeos_state::principal_id::PrincipalId, &Path) -> bool,
    requested: &Path,
) -> Result<AdmittedLiveProject, LiveProjectPathRefusal> {
    use LiveProjectPathRefusal::{BadPath, NodeInternal, NotRegisteredToCaller};

    if !requested.is_absolute() {
        return Err(if every_owner {
            BadPath("project_path must be absolute".to_owned())
        } else {
            NotRegisteredToCaller
        });
    }
    let canonical = match std::fs::canonicalize(requested) {
        Ok(canonical) => canonical,
        Err(error) => {
            return Err(if every_owner {
                BadPath(format!(
                    "live project_path '{}' cannot be resolved for the selected execution policy: {error}",
                    requested.display()
                ))
            } else {
                NotRegisteredToCaller
            });
        }
    };
    if let Err(refusal) = crate::project_root_guard::refuse_node_internal_project_root_for_app(
        &canonical,
        &state.config.app_root,
    ) {
        return Err(if every_owner {
            NodeInternal(refusal.to_string())
        } else {
            NotRegisteredToCaller
        });
    }
    if !every_owner
        && !registered_to_key(state, key, &canonical)
        && !registered_to_reached_owner(state, reaches, &canonical)
    {
        return Err(NotRegisteredToCaller);
    }
    let directory = match lillux::PinnedDirectory::open(&canonical) {
        Ok(Some(directory)) => directory,
        Ok(None) => {
            return Err(if every_owner {
                BadPath(format!(
                    "live project_path '{}' is not a directory",
                    canonical.display()
                ))
            } else {
                NotRegisteredToCaller
            });
        }
        Err(error) => {
            return Err(if every_owner {
                BadPath(format!(
                    "live project_path '{}' cannot be opened: {error:#}",
                    canonical.display()
                ))
            } else {
                NotRegisteredToCaller
            });
        }
    };
    Ok(AdmittedLiveProject {
        canonical,
        directory,
    })
}

/// Admit `requested` as the live project of a launch confined to the
/// workspace its route declared. No registration is read: the node's own
/// route names the workspace. The workspace is pinned first, and the
/// requested path, taken relative to it without resolving any link, is walked
/// one folder at a time from that pin with no-follow opens, so a link at any
/// step is refused and nothing is opened a second time by path. The answer's
/// directory is the last pinned folder; its path is the workspace's path
/// joined with the parts, for messages and records only. That path names the
/// folder the pin already holds only because the workspace itself was opened
/// without following a link; do not loosen that open. This is the only
/// admission for a root no caller named.
pub fn admit_confined_live_workspace(
    workspace: &Path,
    requested: &Path,
) -> Result<AdmittedLiveProject, LiveProjectPathRefusal> {
    use LiveProjectPathRefusal::{BadPath, OutsideConfinedWorkspace};
    use std::path::Component;

    let pinned = lillux::PinnedDirectory::open(workspace)
        .map_err(|error| {
            BadPath(format!(
                "confined workspace '{}' cannot be opened: {error:#}",
                workspace.display()
            ))
        })?
        .ok_or_else(|| {
            BadPath(format!(
                "confined workspace '{}' is not a directory",
                workspace.display()
            ))
        })?;
    // The parts below the workspace, lexically. A `..`, a root or a prefix
    // part is never admitted, and neither is a path outside the workspace.
    let relative: &Path = if requested.is_absolute() {
        requested
            .strip_prefix(workspace)
            .map_err(|_| OutsideConfinedWorkspace)?
    } else {
        requested
    };
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(name) => parts.push(name.to_owned()),
            Component::CurDir => {}
            _ => return Err(OutsideConfinedWorkspace),
        }
    }
    let mut directory = pinned;
    let mut canonical = workspace.to_path_buf();
    for name in &parts {
        canonical.push(name);
        directory = match directory.open_child_directory(name) {
            Ok(Some(child)) => child,
            // The no-follow open said no. Say why, by looking at the entry
            // for the message only: nothing is opened from this look.
            Ok(None) | Err(_) => return Err(classify_unopened_part(&canonical)),
        };
    }
    Ok(AdmittedLiveProject {
        canonical,
        directory,
    })
}

/// Why a part of a confined path could not be opened as a folder: a link is
/// outside the workspace, a missing part or one that is not a folder is a bad
/// path naming the part, and anything else is a fault of the node.
fn classify_unopened_part(part: &Path) -> LiveProjectPathRefusal {
    fn fault(detail: String) -> LiveProjectPathRefusal {
        tracing::error!(detail = %detail, "confined project path walk failed on the node side");
        LiveProjectPathRefusal::ConfinedWalkFault(detail)
    }
    use LiveProjectPathRefusal::{BadPath, OutsideConfinedWorkspace};
    match std::fs::symlink_metadata(part) {
        Ok(meta) if meta.file_type().is_symlink() => OutsideConfinedWorkspace,
        Ok(meta) if !meta.is_dir() => BadPath(format!("'{}' is not a folder", part.display())),
        Ok(_) => fault(format!(
            "'{}' could not be opened as a folder",
            part.display()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            BadPath(format!("'{}' does not exist", part.display()))
        }
        Err(error) => fault(format!("'{}' could not be read: {error}", part.display())),
    }
}

/// Whether a registration of exactly `canonical` is one `reaches` admits.
/// A registry that cannot be read is "no".
fn registered_to_reached_owner(
    state: &AppState,
    reaches: &dyn Fn(&ryeos_state::principal_id::PrincipalId, &Path) -> bool,
    canonical: &Path,
) -> bool {
    crate::project_registry::load_registrations(
        &state.config.app_root,
        state.identity.verifying_key(),
    )
    .is_ok_and(|registrations| {
        registrations.iter().any(|loaded| {
            reaches(loaded.registration.identity.owner(), canonical)
                && loaded
                    .registration
                    .paths
                    .iter()
                    .any(|path| path == canonical)
        })
    })
}

/// Whether an owner `key` acts for has registered exactly `canonical`. Read
/// live on every call. A key the node cannot resolve to an owner, a retired
/// or revoked key, and a registry that cannot be read are all "no".
fn registered_to_key(state: &AppState, key: &str, canonical: &Path) -> bool {
    let Ok(owner) = crate::handler_context::acting_identity_of_key(&state.engine.trust_store, key)
    else {
        return false;
    };
    match crate::project_registry::load_registrations(
        &state.config.app_root,
        state.identity.verifying_key(),
    ) {
        Ok(registrations) => registrations.iter().any(|loaded| {
            loaded.registration.identity.owner() == &owner
                && loaded
                    .registration
                    .paths
                    .iter()
                    .any(|path| path == canonical)
        }),
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "project registrations unreadable; no registered live project path is admitted"
            );
            false
        }
    }
}

/// Every (checkout path, identity) pair the node's registry holds, one per
/// registered path. Empty when the registry cannot be read: no revision is
/// then announced with an identity.
pub fn registered_checkout_identities(
    state: &AppState,
) -> Vec<(PathBuf, ryeos_state::project_identity::ProjectIdentity)> {
    match read_checkout_identities(state) {
        Ok(identities) => identities,
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "project registrations unreadable; revisions are announced with no project identity"
            );
            Vec::new()
        }
    }
}

/// The identity of the one registration that lists exactly `canonical`, or
/// `None` when none does or when more than one does (two owners claim one
/// checkout, so none of them is named).
pub fn sole_identity_for_checkout(
    registered: &[(PathBuf, ryeos_state::project_identity::ProjectIdentity)],
    canonical: &Path,
) -> Option<ryeos_state::project_identity::ProjectIdentity> {
    let mut holders = registered.iter().filter(|(path, _)| path == canonical);
    let first = holders.next()?;
    holders.next().is_none().then(|| first.1.clone())
}

/// The project identity the node's registry holds for the checkout at
/// `canonical`. Admission establishes it (the registration an owner made is
/// what admits a non-operator key), so a producer announcing a revision uses
/// this and never derives an identity from the caller's key.
pub fn registered_identity_for_checkout(
    state: &AppState,
    canonical: &Path,
) -> Option<ryeos_state::project_identity::ProjectIdentity> {
    sole_identity_for_checkout(&registered_checkout_identities(state), canonical)
}

/// [`registered_identity_for_checkout`], with a registry the node cannot
/// read as `Err` rather than as no registration, for a reader that must not
/// take an unreadable registry for an absent project.
pub fn read_identity_for_checkout(
    state: &AppState,
    canonical: &Path,
) -> anyhow::Result<Option<ryeos_state::project_identity::ProjectIdentity>> {
    Ok(sole_identity_for_checkout(
        &read_checkout_identities(state)?,
        canonical,
    ))
}

/// A checkout path a caller names, read the one way the service gate's
/// `project` owner resolver and a handler that opens the path both read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamedCheckout {
    /// The path does not resolve.
    Unresolved,
    /// The path resolves somewhere else: it passes through a symbolic link
    /// or a `.`/`..` step. Only a canonical path is judged, so the owner the
    /// gate reads and the directory a handler opens (with no link followed)
    /// are the same registration's.
    NotCanonical,
    /// The path is canonical and no single registration lists it.
    Unregistered,
    /// The path is canonical and one registration lists it.
    Registered {
        canonical: PathBuf,
        identity: ryeos_state::project_identity::ProjectIdentity,
    },
}

/// Read the checkout `given` names: canonical, then the registration that
/// lists it. A registry the node cannot read is `Err`, never `Unregistered`.
pub fn read_named_checkout(state: &AppState, given: &Path) -> anyhow::Result<NamedCheckout> {
    let Ok(canonical) = std::fs::canonicalize(given) else {
        return Ok(NamedCheckout::Unresolved);
    };
    if canonical != given {
        return Ok(NamedCheckout::NotCanonical);
    }
    Ok(match read_identity_for_checkout(state, &canonical)? {
        Some(identity) => NamedCheckout::Registered {
            canonical,
            identity,
        },
        None => NamedCheckout::Unregistered,
    })
}

/// Every registered checkout path with its registration's identity.
fn read_checkout_identities(
    state: &AppState,
) -> anyhow::Result<Vec<(PathBuf, ryeos_state::project_identity::ProjectIdentity)>> {
    Ok(crate::project_registry::load_registrations(
        &state.config.app_root,
        state.identity.verifying_key(),
    )?
    .iter()
    .flat_map(|loaded| {
        loaded
            .registration
            .paths
            .iter()
            .map(|path| (path.clone(), loaded.registration.identity.clone()))
    })
    .collect())
}

impl LiveProjectPathRefusal {
    /// The handler answer for this refusal: 403 for a path not registered to
    /// the caller and for a node-internal root, 400 for a bad path of a call
    /// that reaches every owner.
    pub fn into_handler_error(self) -> crate::handler_error::HandlerError {
        use crate::handler_error::HandlerError;
        match self {
            Self::NotRegisteredToCaller
            | Self::NodeInternal(_)
            | Self::OutsideConfinedWorkspace => HandlerError::Forbidden(self.to_string()),
            Self::BadPath(_) => HandlerError::BadRequest(self.to_string()),
            Self::ConfinedWalkFault(_) => HandlerError::Internal(self.to_string()),
        }
    }
}

/// [`admit_live_project_path`] for a handler: the key comes from the request
/// context, and a call that reaches every owner
/// ([`HandlerContext::reaches_every_owner`]; for a service that names no
/// capability, a grant holding live project reads at scope any) reaches every
/// path; any other call reaches only checkouts registered to its key's
/// identity.
///
/// [`HandlerContext::reaches_every_owner`]: crate::handler_context::HandlerContext::reaches_every_owner
pub fn admit_handler_live_path(
    state: &AppState,
    ctx: &crate::handler_context::HandlerContext,
    requested: &Path,
) -> Result<AdmittedLiveProject, crate::handler_error::HandlerError> {
    // A checkout registered to another identity is admitted when the one
    // check admits the call's grant, for the capabilities the gate judged,
    // at that identity with the checkout's path as the resource. A browser
    // seat's capability names carry no owner scope, so a seat reaches only
    // the checkouts its own identity registered.
    let required = ctx.gate_required();
    let required: Vec<&str> = required.iter().map(String::as_str).collect();
    let grant = ctx.grant_at_gate();
    let reaches = |owner: &ryeos_state::principal_id::PrincipalId, canonical: &Path| {
        !ctx.has_seat_reader()
            && !required.is_empty()
            && state
                .authorizer
                .check(
                    &grant,
                    &ryeos_runtime::authorizer::AuthorizationPolicy::require_all(&required),
                    &ryeos_runtime::grant_check::Target {
                        owner: ryeos_runtime::grant_check::Owner::Known(owner.clone()),
                        resource: Some(canonical.to_string_lossy().into_owned()),
                    },
                )
                .is_ok()
    };
    // A service that names no capability leaves no proof to read scope
    // from; naming a live directory is then judged as the live project read
    // it is, by the one check at no owner.
    let every_owner = if required.is_empty() {
        !ctx.has_seat_reader()
            && ctx.verified
            && state
                .authorizer
                .check(
                    &grant,
                    &ryeos_runtime::authorizer::AuthorizationPolicy::require(
                        crate::execution_policy::LIVE_PROJECT_READ_CAPABILITY,
                    ),
                    &ryeos_runtime::grant_check::Target::undeclared(),
                )
                .is_ok()
    } else {
        ctx.reaches_every_owner()
    };
    admit_live_project_path_reaching(state, &ctx.fingerprint, every_owner, &reaches, requested)
        .map_err(LiveProjectPathRefusal::into_handler_error)
}

#[cfg(all(test, unix))]
mod confined_workspace_tests;

#[cfg(test)]
mod identity_resolution_tests {
    use super::*;
    use ryeos_state::project_identity::ProjectIdentity;

    fn identity(owner_digit: char, name: &str) -> ProjectIdentity {
        format!("pid:v1:{}/{name}", owner_digit.to_string().repeat(64))
            .parse()
            .unwrap()
    }

    #[test]
    fn a_checkout_held_by_one_registration_resolves_to_its_identity() {
        let registered = vec![
            (PathBuf::from("/work/a"), identity('a', "acme")),
            (PathBuf::from("/work/b"), identity('b', "other")),
        ];
        assert_eq!(
            sole_identity_for_checkout(&registered, Path::new("/work/a")),
            Some(identity('a', "acme"))
        );
    }

    #[test]
    fn an_unregistered_checkout_resolves_to_none() {
        let registered = vec![(PathBuf::from("/work/a"), identity('a', "acme"))];
        assert_eq!(
            sole_identity_for_checkout(&registered, Path::new("/work/elsewhere")),
            None
        );
        assert_eq!(sole_identity_for_checkout(&[], Path::new("/work/a")), None);
    }

    #[test]
    fn a_checkout_two_registrations_claim_resolves_to_none() {
        let registered = vec![
            (PathBuf::from("/work/a"), identity('a', "acme")),
            (PathBuf::from("/work/a"), identity('b', "acme")),
        ];
        assert_eq!(
            sole_identity_for_checkout(&registered, Path::new("/work/a")),
            None
        );
    }
}
