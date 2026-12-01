//! One live writer per checkout, and the live worker session's checkout.
//!
//! The stored rule lives in `runtime_db::live_checkout_lock`. This module
//! names a checkout, takes and releases holds for the three kinds of live
//! writer (a worker session, a live writing run, a local apply), and releases
//! stranded holds at startup.
//!
//! It also owns [`LiveCheckoutAuthority`], the only way a worker session gets
//! the operator's own checkout as its workspace, and the session's end: the
//! honest record, the closed workspace row and the released hold, with
//! nothing frozen, captured, published or removed.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::json;

use crate::runtime_db::{
    LiveCheckoutHeld, LiveCheckoutLockMode, LiveCheckoutLockOutcome, LiveCheckoutLockTake,
};
use crate::state::AppState;

pub use crate::runtime_db::LIVE_CHECKOUT_HELD;

/// The lock key of the checkout at `canonical`: the identity of the one
/// registration that lists it, or, for a checkout no single registration
/// names (an operator's unregistered directory), its canonical path.
pub fn checkout_key(state: &AppState, canonical: &Path) -> String {
    checkout_key_for(
        crate::live_project_path::registered_identity_for_checkout(state, canonical),
        canonical,
    )
}

fn checkout_key_for(
    identity: Option<ryeos_state::project_identity::ProjectIdentity>,
    canonical: &Path,
) -> String {
    match identity {
        Some(identity) => format!("project:{identity}"),
        None => format!("path:{}", canonical.display()),
    }
}

/// Hold the checkout `checkout_key` for the thread `thread_id` in `mode`.
/// The hold follows the thread: finalizing it releases the hold, and startup
/// reconcile releases it once the thread is terminal or absent. A conflicting
/// hold is the typed [`LiveCheckoutHeld`] error and writes nothing.
pub fn hold_for_thread(
    state: &AppState,
    checkout_key: &str,
    thread_id: &str,
    mode: LiveCheckoutLockMode,
) -> Result<()> {
    match state
        .state_store
        .take_live_checkout_lock(&LiveCheckoutLockTake {
            checkout_key,
            holder_id: thread_id,
            mode,
            owner_thread_id: Some(thread_id),
        })? {
        LiveCheckoutLockOutcome::Taken => Ok(()),
        LiveCheckoutLockOutcome::Held { holders } => {
            Err(LiveCheckoutHeld::from_holders(&holders).into())
        }
    }
}

/// An exclusive hold that lives as long as this value: a local apply holds
/// the checkout while it writes. Dropping it releases the hold; if the daemon
/// dies first, startup reconcile releases it, since the process that held it
/// is gone.
pub struct ScopedCheckoutHold {
    state: AppState,
    holder_id: String,
}

impl ScopedCheckoutHold {
    pub fn exclusive(state: &AppState, checkout_key: &str) -> Result<Self> {
        let holder_id = format!("scoped:{:032x}", rand::random::<u128>());
        match state
            .state_store
            .take_live_checkout_lock(&LiveCheckoutLockTake {
                checkout_key,
                holder_id: &holder_id,
                mode: LiveCheckoutLockMode::Exclusive,
                owner_thread_id: None,
            })? {
            LiveCheckoutLockOutcome::Taken => Ok(Self {
                state: state.clone(),
                holder_id,
            }),
            LiveCheckoutLockOutcome::Held { holders } => {
                Err(LiveCheckoutHeld::from_holders(&holders).into())
            }
        }
    }
}

impl Drop for ScopedCheckoutHold {
    fn drop(&mut self) {
        if let Err(error) = self
            .state
            .state_store
            .release_live_checkout_lock(&self.holder_id)
        {
            tracing::warn!(
                holder_id = %self.holder_id,
                error = %format!("{error:#}"),
                "failed to release a scoped live checkout hold; startup reconcile releases it"
            );
        }
    }
}

/// Release every hold whose holder can no longer be writing: a thread holder
/// whose thread is terminal or absent, and a scoped holder taken by an
/// earlier daemon process. A hold whose thread is still nonterminal (a
/// session waiting to recover, a run about to resume) is kept: it is never
/// released early. Returns the number of holds released.
pub fn reconcile_stranded_holds(state: &AppState) -> Result<usize> {
    let current_generation = crate::runtime_db::daemon_generation_id();
    let mut released = 0usize;
    for holder in state.state_store.live_checkout_locks()? {
        let stranded = match holder.owner_thread_id.as_deref() {
            Some(thread_id) => state
                .state_store
                .get_thread(thread_id)?
                .is_none_or(|thread| crate::state_store::is_terminal_status(&thread.status)),
            None => holder.lifeline_id != current_generation,
        };
        if stranded {
            released += state
                .state_store
                .release_live_checkout_lock(&holder.holder_id)?;
        }
    }
    Ok(released)
}

/// Typed refusal code: the session's key is not the node's admitted operator.
pub const LIVE_SESSION_REQUIRES_OPERATOR: &str = "live_session_requires_operator";
/// Typed refusal code: the root's capabilities do not hold live write.
pub const LIVE_SESSION_REQUIRES_LIVE_WRITE: &str = "live_session_requires_live_write";
/// Typed refusal code: a live session's admitted program carries evidence
/// attachments, which would be written into the operator's checkout.
pub const LIVE_SESSION_EVIDENCE_REFUSED: &str = "live_session_evidence_refused";
/// Typed refusal code: a live session's environment declares runtime-view
/// directories, which would be created inside the operator's checkout.
pub const LIVE_SESSION_RUNTIME_VIEW_REFUSED: &str = "live_session_runtime_view_refused";
/// The session record written when a live session publishes nothing.
pub const ENDED_LIVE: &str = "ended_live";

/// The operator's own checkout, admitted as a live worker session's
/// workspace.
///
/// The only constructor is [`admit_live_session`]. It takes the pinned
/// directory that live-path admission returned (never a path or a request
/// field), and it runs only after the operator and live-write checks and
/// while the session's thread holds the checkout exclusive. The worker spawn
/// mounts the same descriptor-rooted live view a live run gets, from this
/// directory, re-checking its identity at mount.
pub struct LiveCheckoutAuthority {
    root: Arc<lillux::PinnedDirectory>,
    admitted_identity: lillux::PinnedDirectoryIdentity,
    canonical: PathBuf,
    live_access: ryeos_state::objects::LiveAccessAuthority,
    thread_id: String,
}

impl std::fmt::Debug for LiveCheckoutAuthority {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LiveCheckoutAuthority")
            .field("canonical", &self.canonical)
            .field("thread_id", &self.thread_id)
            .finish_non_exhaustive()
    }
}

/// Admit `directory` as the workspace of the live worker session rooted at
/// `thread_id`, in this order, before any effect:
///
/// 1. the key in `operator` is the node's admitted operator;
/// 2. `effective_caps` hold live write;
/// 3. `project_authority` is the root's read-write live project, and
///    `directory` is exactly its checkout, with a real `.ryeos` control
///    directory;
/// 4. the checkout is held exclusive for `thread_id` (a held checkout is
///    refused typed `live_checkout_held`).
pub fn admit_live_session(
    state: &AppState,
    operator: &crate::handler_context::HandlerContext,
    effective_caps: &[String],
    project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
    directory: lillux::PinnedDirectory,
    thread_id: &str,
) -> Result<LiveCheckoutAuthority> {
    crate::operator_authority::require_admitted_operator(state, operator).map_err(|_| {
        anyhow!(
            "{LIVE_SESSION_REQUIRES_OPERATOR}: a live worker session runs only for the node's \
             admitted operator key"
        )
    })?;
    crate::execution_policy::authorize_live_project_access(
        state.authorizer.as_ref(),
        effective_caps,
        crate::execution_policy::LiveAccess::ReadWrite,
    )
    .map_err(|_| {
        anyhow!(
            "{LIVE_SESSION_REQUIRES_LIVE_WRITE}: a live worker session requires capability `{}`",
            crate::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY
        )
    })?;
    let ryeos_state::objects::ExecutionProjectAuthority::LiveProject {
        canonical_root,
        live_access,
        ..
    } = project_authority
    else {
        bail!("a live worker session requires a live-project root");
    };
    if live_access.access != ryeos_state::objects::LiveProjectAccess::ReadWrite {
        bail!("a live worker session requires read-write live project access");
    }
    if directory.path() != canonical_root.as_path() {
        bail!("a live worker session's checkout differs from the root the launch admitted");
    }
    directory.ensure_path_binding()?;
    require_control_directory(&directory)?;
    let admitted_identity = directory.identity()?;
    hold_for_thread(
        state,
        &checkout_key(state, canonical_root),
        thread_id,
        LiveCheckoutLockMode::Exclusive,
    )?;
    Ok(LiveCheckoutAuthority {
        root: Arc::new(directory),
        admitted_identity,
        canonical: canonical_root.clone(),
        live_access: live_access.clone(),
        thread_id: thread_id.to_owned(),
    })
}

fn require_control_directory(directory: &lillux::PinnedDirectory) -> Result<()> {
    directory
        .open_child_directory(std::ffi::OsStr::new(ryeos_engine::AI_DIR))?
        .map(drop)
        .ok_or_else(|| {
            anyhow!(
                "a live checkout has no real descriptor-relative {} directory",
                ryeos_engine::AI_DIR
            )
        })
}

impl LiveCheckoutAuthority {
    /// The checkout's canonical path, as admission resolved it.
    pub fn checkout_path(&self) -> &Path {
        &self.canonical
    }

    /// The session thread holding the checkout exclusive.
    pub fn thread_id(&self) -> &str {
        &self.thread_id
    }

    /// The workspace id of the session's `live_checkout` row.
    pub fn workspace_id(&self) -> String {
        live_workspace_id(&self.thread_id)
    }

    /// The session's non-removing lifeline: it names the checkout and owns no
    /// removal.
    pub fn lifeline(&self) -> Arc<crate::temp_dir_guard::TempDirGuard> {
        Arc::new(crate::temp_dir_guard::TempDirGuard::new_live_checkout(
            self.canonical.clone(),
        ))
    }

    /// The live filesystem authority the worker spawn mounts: the same
    /// descriptor-rooted view a live run gets, built from the admitted
    /// directory. The directory's identity and path binding are checked again
    /// here, at mount, and the `.ryeos` control directory must still be real.
    /// Control paths stay denied and only the authorized write namespaces
    /// are writable.
    pub fn isolation_live_access(
        &self,
    ) -> Result<ryeos_engine::isolation::IsolationLiveAccessAuthority> {
        self.root.ensure_path_binding()?;
        if self.root.identity()? != self.admitted_identity {
            bail!("the live checkout was replaced after admission");
        }
        require_control_directory(&self.root)?;
        Ok(match &self.live_access.confinement {
            ryeos_state::objects::LiveFilesystemConfinement::DescriptorRootedFixedParents {
                denied_control_paths,
                ..
            } => ryeos_engine::isolation::IsolationLiveAccessAuthority::DescriptorRootedFixedParents {
                root: Arc::clone(&self.root),
                root_identity: self.admitted_identity.clone(),
                denied_control_paths: denied_control_paths.iter().map(PathBuf::from).collect(),
                authorized_write_namespaces: self.live_access.authorized_write_namespaces.clone(),
            },
            ryeos_state::objects::LiveFilesystemConfinement::UnconfinedHost => {
                ryeos_engine::isolation::IsolationLiveAccessAuthority::UnconfinedHost {
                    authorized_write_namespaces: self.live_access.authorized_write_namespaces.clone(),
                }
            }
        })
    }

    /// Record the checkout as the session's `live_checkout` workspace row.
    pub fn reserve_workspace(&self, state: &AppState, launch_owner: &str) -> Result<String> {
        let workspace_id = self.workspace_id();
        state.state_store.reserve_live_checkout_workspace(
            &workspace_id,
            &self.thread_id,
            launch_owner,
            self.canonical
                .to_str()
                .ok_or_else(|| anyhow!("live checkout path is not UTF-8"))?,
        )?;
        Ok(workspace_id)
    }
}

/// The workspace id of the live session rooted at `thread_id`.
pub fn live_workspace_id(thread_id: &str) -> String {
    format!(
        "live-{}",
        &lillux::cas::sha256_hex(thread_id.as_bytes())[..32]
    )
}

/// The honest record of the live session rooted at `placement_thread_id`,
/// from the root's admitted live authority and this node's isolation facts.
fn live_session_record(
    state: &AppState,
    placement_thread_id: &str,
    workspace: &crate::runtime_db::WorkspaceRecord,
) -> Result<crate::live_session_record::LiveSessionRecord> {
    use crate::live_session_record::{LiveSessionEnclosure, LiveSessionRecord};
    let live_access = state
        .state_store
        .get_thread(placement_thread_id)?
        .and_then(|thread| thread.runtime.launch_metadata)
        .and_then(|metadata| metadata.resume_context)
        .and_then(|resume| resume.project_authority.live_access().cloned());
    let inspection = state.isolation.inspection();
    let host_class = inspection.host_class.clone();
    let mode = serde_json::to_value(&inspection.mode)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned());
    let enclosure = match live_access.as_ref().map(|access| &access.confinement) {
        Some(ryeos_state::objects::LiveFilesystemConfinement::DescriptorRootedFixedParents {
            ..
        }) if state.isolation.is_enforced() => LiveSessionEnclosure::Enforced { host_class, mode },
        Some(_) => LiveSessionEnclosure::NotEnforced { host_class, mode },
        None => LiveSessionEnclosure::Unmeasured,
    };
    let namespaces = live_access
        .as_ref()
        .map(|access| access.authorized_write_namespaces.clone())
        .unwrap_or_default();
    let mut record = LiveSessionRecord::new(!namespaces.is_empty(), enclosure);
    record.record_unsigned_ai_items(crate::live_session_record::unsigned_ai_items(
        Path::new(&workspace.root_path),
        &namespaces,
        crate::live_session_record::signed_item_verifies,
    ));
    Ok(record)
}

/// End the live session rooted at `placement_thread_id`, once it is
/// terminal: write the honest record on the root, mark the session
/// `ended_live` with no publication, close its `live_checkout` row (nothing
/// on disk is touched) and release its hold. Nothing is frozen, captured or
/// removed. Repeating it is a no-op. Returns whether the session was live.
pub fn settle_live_session_end(state: &AppState, placement_thread_id: &str) -> Result<bool> {
    let Some(session) = state.state_store.dedicated_session(placement_thread_id)? else {
        return Ok(false);
    };
    let Some(workspace) = state
        .state_store
        .execution_workspace(&session.workspace_id)?
    else {
        return Ok(false);
    };
    if workspace.kind != crate::runtime_db::WorkspaceKind::LiveCheckout {
        return Ok(false);
    }
    if session.state != "terminal" {
        return Ok(true);
    }
    settle_ended_live_workspace(state, placement_thread_id, &workspace)?;
    Ok(true)
}

fn settle_ended_live_workspace(
    state: &AppState,
    placement_thread_id: &str,
    workspace: &crate::runtime_db::WorkspaceRecord,
) -> Result<()> {
    if workspace.state != crate::runtime_db::WorkspaceState::Closed {
        let record = live_session_record(state, placement_thread_id, workspace)?;
        let operation_id = ryeos_state::objects::canonical_value_digest(&json!({
            "schema":"ryeos.live_session_recorded.v1",
            "placement_thread_id":placement_thread_id,
        }))?;
        if let Err(error) = crate::authoritative_root_fact::append_once_to_settled_thread(
            &state.state_store,
            placement_thread_id,
            ryeos_state::event_types::LIVE_SESSION_RECORDED,
            &operation_id,
            serde_json::to_value(&record)?,
        ) {
            // A retry after a crash between the record and the row close sees
            // the record already present; a walk that differs then is
            // refused here and the first record stands.
            tracing::warn!(
                placement_thread_id,
                error = %format!("{error:#}"),
                "live session record was not appended again"
            );
        }
        state
            .state_store
            .mark_dedicated_session_ended_live(placement_thread_id)?;
        state
            .state_store
            .close_live_checkout_workspace(&workspace.workspace_id)?;
    }
    state
        .state_store
        .release_live_checkout_locks_of_thread(placement_thread_id)?;
    Ok(())
}

/// Reconcile one open `live_checkout` row: when its session is terminal or
/// gone, or its root thread is terminal or gone (a crash or kill), end it
/// exactly as a normal end does, with nothing captured. A session that is
/// still running or waiting to recover keeps its row and its hold. Returns
/// whether the row was ended.
pub fn reconcile_live_checkout_workspace(
    state: &AppState,
    workspace: &crate::runtime_db::WorkspaceRecord,
) -> Result<bool> {
    if workspace.kind != crate::runtime_db::WorkspaceKind::LiveCheckout {
        bail!("not a live checkout row");
    }
    let thread_id = workspace
        .thread_id
        .as_deref()
        .context("live checkout row has no session thread")?;
    let session_ended = state
        .state_store
        .dedicated_session(thread_id)?
        .is_none_or(|session| session.state == "terminal");
    let root_ended = state
        .state_store
        .get_thread(thread_id)?
        .is_none_or(|thread| crate::state_store::is_terminal_status(&thread.status));
    if !(session_ended || root_ended) {
        return Ok(false);
    }
    settle_ended_live_workspace(state, thread_id, workspace)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_live_workspace_id_is_a_valid_workspace_id_per_thread() {
        let id = live_workspace_id("T-root");
        ryeos_engine::execution_workspace::validate_workspace_id(&id).unwrap();
        assert_ne!(id, live_workspace_id("T-other"));
    }

    #[test]
    fn a_registered_checkout_is_keyed_by_its_identity_and_any_other_by_its_path() {
        let identity: ryeos_state::project_identity::ProjectIdentity =
            format!("pid:v1:{}/acme", "a".repeat(64)).parse().unwrap();
        assert_eq!(
            checkout_key_for(Some(identity.clone()), Path::new("/work/a")),
            format!("project:{identity}")
        );
        assert_eq!(checkout_key_for(None, Path::new("/work/a")), "path:/work/a");
    }
}
