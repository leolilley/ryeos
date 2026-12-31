//! Who may read a thread from a seat, and what project a seat is bound to.
//!
//! A thread read is judged by key and principal only, never by the kind of
//! caller. The thread's sealed project identity names its owner; a reader key
//! that speaks for that owner now reads it, unless the seat is a view of
//! another project. A thread with no project identity is read by the keys of
//! the identity its birth was stamped with. Every path also requires the reader key to be active, so a
//! retired or revoked key reads nothing. A checkout path is never authority:
//! two principals sharing a folder see only their own threads.
//!
//! A seat's project state is reported to the client as data. It is never a
//! reason a thread read gives: missing and refused threads are both
//! `NotFound`.

use std::path::{Path, PathBuf};

use anyhow::Result;
use ryeos_engine::trust::TrustStore;
use ryeos_state::objects::ExecutionProjectAuthority;
use ryeos_state::project_identity::ProjectIdentity;
use serde::{Deserialize, Serialize};

use crate::handler_error::HandlerError;
use crate::project_registry::LiveSignerOutcome;
use crate::state::AppState;
use crate::state_store::AuthoritativeThreadSubject;

/// What a seat is bound to, as the compiled binding recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeatProjectSubject {
    /// A checkout the binding resolved to a project identity.
    Project {
        identity: ProjectIdentity,
        checkout: PathBuf,
    },
    /// A checkout the binding sealed no identity for (its launch was not
    /// admitted as a scoped signer); judged from the registration now.
    Checkout { checkout: PathBuf },
    /// A host folder registered in a seat registry. It has no identity.
    Folder { local_id: String },
    /// No project at all.
    Projectless,
}

/// Why a seat bound to a checkout states no project identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeatProjectAbsence {
    /// No registration of the checkout under the seat key's owner.
    Unregistered,
    /// The seat key is retired or revoked.
    OwnerKeyNotActive,
    /// The checkout's manifest declares no name.
    NoProjectName,
    /// The checkout is registered under another name than its manifest now
    /// declares.
    CheckoutNameChanged,
}

impl SeatProjectAbsence {
    pub fn code(self) -> &'static str {
        match self {
            Self::Unregistered => "unregistered",
            Self::OwnerKeyNotActive => "owner_key_not_active",
            Self::NoProjectName => "no_project_name",
            Self::CheckoutNameChanged => "checkout_name_changed",
        }
    }
}

/// A seat's project. Serialized as
/// `{"state": "stated"|"absent"|"projectless", "project"?: "<identity>", "absence"?: "<code>"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SeatProjectStateWire", into = "SeatProjectStateWire")]
pub enum SeatProjectState {
    Stated(ProjectIdentity),
    Absent(SeatProjectAbsence),
    Projectless,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SeatProjectStateTag {
    Stated,
    Absent,
    Projectless,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeatProjectStateWire {
    state: SeatProjectStateTag,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    project: Option<ProjectIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    absence: Option<SeatProjectAbsence>,
}

impl From<SeatProjectState> for SeatProjectStateWire {
    fn from(state: SeatProjectState) -> Self {
        match state {
            SeatProjectState::Stated(identity) => Self {
                state: SeatProjectStateTag::Stated,
                project: Some(identity),
                absence: None,
            },
            SeatProjectState::Absent(absence) => Self {
                state: SeatProjectStateTag::Absent,
                project: None,
                absence: Some(absence),
            },
            SeatProjectState::Projectless => Self {
                state: SeatProjectStateTag::Projectless,
                project: None,
                absence: None,
            },
        }
    }
}

impl TryFrom<SeatProjectStateWire> for SeatProjectState {
    type Error = String;

    fn try_from(wire: SeatProjectStateWire) -> std::result::Result<Self, Self::Error> {
        match (wire.state, wire.project, wire.absence) {
            (SeatProjectStateTag::Stated, Some(identity), None) => Ok(Self::Stated(identity)),
            (SeatProjectStateTag::Absent, None, Some(absence)) => Ok(Self::Absent(absence)),
            (SeatProjectStateTag::Projectless, None, None) => Ok(Self::Projectless),
            _ => Err(
                "seat project state: `stated` carries only `project`, `absent` only `absence`, \
                 `projectless` neither"
                    .to_string(),
            ),
        }
    }
}

impl SeatProjectState {
    /// The project a seat states from the identity its binding sealed at
    /// mint. A seat bound to a checkout without an identity is `Absent`.
    pub fn from_sealed(
        bound_to_checkout: bool,
        signer_project: &ryeos_state::project_identity::LogicalProject,
    ) -> Self {
        use ryeos_state::project_identity::{LogicalProject, LogicalProjectAbsence};
        match (bound_to_checkout, signer_project) {
            (false, _) => Self::Projectless,
            (true, LogicalProject::Stated(identity)) => Self::Stated(identity.clone()),
            (true, LogicalProject::Absent(LogicalProjectAbsence::NoProjectName)) => {
                Self::Absent(SeatProjectAbsence::NoProjectName)
            }
            (true, LogicalProject::Absent(_)) => Self::Absent(SeatProjectAbsence::Unregistered),
        }
    }
}

/// The seat's project as this node judges it now, from the seat key's
/// registration alone: a seat states what it is bound to whether or not its
/// session holds live project write, which stays the gate on writes and on
/// admission. The identity the binding recorded is `Stated` only while the
/// seat key still resolves the checkout to it; a checkout the binding sealed
/// no identity for states whatever its registration says now. Called at mint,
/// launch and dispatch revalidation, and for `@session:project`. A registry or
/// checkout that cannot be read refuses.
pub fn resolve_seat_project(
    state: &AppState,
    key: &str,
    subject: &SeatProjectSubject,
) -> Result<SeatProjectState> {
    match subject {
        SeatProjectSubject::Projectless => Ok(SeatProjectState::Projectless),
        SeatProjectSubject::Folder { .. } => {
            Ok(SeatProjectState::Absent(SeatProjectAbsence::Unregistered))
        }
        SeatProjectSubject::Project { identity, checkout } => {
            seat_state_from_outcome(Some(identity), registered_outcome(state, key, checkout)?)
        }
        SeatProjectSubject::Checkout { checkout } => {
            seat_state_from_outcome(None, registered_outcome(state, key, checkout)?)
        }
    }
}

fn registered_outcome(state: &AppState, key: &str, checkout: &Path) -> Result<LiveSignerOutcome> {
    crate::project_registry::registered_project_outcome(
        &state.config.app_root,
        state.identity.verifying_key(),
        &state.engine.trust_store,
        key,
        checkout,
    )
}

fn seat_state_from_outcome(
    recorded: Option<&ProjectIdentity>,
    outcome: LiveSignerOutcome,
) -> Result<SeatProjectState> {
    Ok(match outcome {
        LiveSignerOutcome::Stated(current)
            if recorded.is_none_or(|recorded| &current == recorded) =>
        {
            SeatProjectState::Stated(current)
        }
        LiveSignerOutcome::Stated(_) | LiveSignerOutcome::NotRegistered => {
            SeatProjectState::Absent(SeatProjectAbsence::Unregistered)
        }
        // The registration-only judgement never asks about live write, so
        // this answer cannot reach a seat; never fold it into another state.
        LiveSignerOutcome::NoLiveWrite => anyhow::bail!(
            "a seat's project is judged from its registration alone and never answers no_live_write"
        ),
        LiveSignerOutcome::OwnerKeyNotActive => {
            SeatProjectState::Absent(SeatProjectAbsence::OwnerKeyNotActive)
        }
        LiveSignerOutcome::NoProjectName => {
            SeatProjectState::Absent(SeatProjectAbsence::NoProjectName)
        }
        LiveSignerOutcome::CheckoutNameChanged { .. } => {
            SeatProjectState::Absent(SeatProjectAbsence::CheckoutNameChanged)
        }
    })
}

/// One reader of threads: a key, the project its seat is bound to, and
/// whether the read is made by a source a project-authored item declared.
///
/// The fields are private and the constructors below are the only way to
/// make one, so every thread read in every crate is judged as either a signed
/// key or a sealed seat binding, never a reader assembled by hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadReader {
    /// The reader key, `fp:<hex>`.
    key: String,
    seat_project: SeatProjectState,
    /// A source a project-authored view or Surface declared reads threads of
    /// its seat's own project and nothing else.
    project_authored_source: bool,
    /// The read was admitted at scope any: it reaches threads of every owner.
    every_owner: bool,
    /// The read was admitted at scope named owners: it reaches the threads
    /// these identities own and nothing else.
    named_owners: Option<Vec<ryeos_state::principal_id::PrincipalId>>,
}

impl ThreadReader {
    /// The reader a signed request is: its key and no seat. It reads the
    /// threads of projects its key speaks for now and the unstated threads its
    /// identity owns. A bare fingerprint is written in its `fp:` form.
    pub fn for_signed_key(fingerprint: &str) -> Self {
        let key = if fingerprint.starts_with("fp:") {
            fingerprint.to_owned()
        } else {
            format!("fp:{fingerprint}")
        };
        Self {
            key,
            seat_project: SeatProjectState::Projectless,
            project_authored_source: false,
            every_owner: false,
            named_owners: None,
        }
    }

    /// [`Self::for_signed_key`] for a read the service gate admitted at scope
    /// any: it reads threads of every owner while its key is active.
    pub fn for_signed_key_at_scope_any(fingerprint: &str) -> Self {
        Self {
            every_owner: true,
            ..Self::for_signed_key(fingerprint)
        }
    }

    /// [`Self::for_signed_key`] for a read the service gate admitted at scope
    /// named owners: it reads the threads those identities own, and nothing
    /// of any other owner, while its key is active.
    pub fn for_signed_key_at_named_owners(
        fingerprint: &str,
        owners: Vec<ryeos_state::principal_id::PrincipalId>,
    ) -> Self {
        Self {
            named_owners: Some(owners),
            ..Self::for_signed_key(fingerprint)
        }
    }

    /// The reader a seat binding is: the key it was compiled for, the project
    /// it sealed at mint (see [`SeatProjectState::from_sealed`]), and whether
    /// the read comes from a source a project-authored item declared.
    pub fn for_sealed_seat(
        key: &str,
        bound_to_checkout: bool,
        signer_project: &ryeos_state::project_identity::LogicalProject,
        project_authored_source: bool,
    ) -> Self {
        Self {
            key: key.to_owned(),
            seat_project: SeatProjectState::from_sealed(bound_to_checkout, signer_project),
            project_authored_source,
            every_owner: false,
            named_owners: None,
        }
    }

    /// The key this reader reads as, `fp:<hex>`.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The project the reader's seat sealed at mint; `Projectless` for a
    /// signed key.
    pub fn seat_project(&self) -> &SeatProjectState {
        &self.seat_project
    }

    /// Everything this reader's judgement depends on, as canonical text, so a
    /// cursor or revision can be bound to the reader it was issued to.
    pub fn judgement_text(&self) -> String {
        let mut text = serde_json::json!({
            "key": self.key,
            "seat_project": self.seat_project,
            "project_authored_source": self.project_authored_source,
        });
        if self.every_owner {
            text["every_owner"] = serde_json::Value::Bool(true);
        }
        if let Some(owners) = &self.named_owners {
            text["named_owners"] =
                serde_json::json!(owners.iter().map(ToString::to_string).collect::<Vec<_>>());
        }
        text.to_string()
    }

    /// Whether this reader may read `subject`, judged against `trust` (the
    /// node registry store) now.
    pub fn admits(&self, trust: &TrustStore, subject: &AuthoritativeThreadSubject) -> bool {
        // A retired or revoked key reads nothing, whichever path would admit
        // it. A key the registry has never recorded acts for itself.
        let Ok(reader) = crate::handler_context::acting_identity_of_key(trust, &self.key) else {
            return false;
        };
        if self.every_owner {
            return true;
        }
        if let Some(owners) = &self.named_owners {
            return subject
                .owner
                .as_ref()
                .is_some_and(|owner| owners.contains(owner));
        }
        // The identity the thread was stamped with at its birth, never the
        // key that launched it.
        let owns = subject.owner.as_ref() == Some(&reader);
        let (sealed, live) = match &subject.project_authority {
            ExecutionProjectAuthority::LiveProject { signer_project, .. } => {
                (signer_project.identity(), true)
            }
            ExecutionProjectAuthority::PinnedGeneration { signer_project, .. } => {
                (signer_project.identity(), false)
            }
            ExecutionProjectAuthority::Projectless { .. } => (None, false),
        };
        // A stated project's threads are read by the keys of its owner: an
        // ownership consequence, never a grant of any act. The key's identity,
        // resolved once above, is compared with the project's owner.
        let owns_project = |project: &ryeos_state::project_identity::ProjectIdentity| {
            ryeos_runtime::grant_check::is_own(Some(&reader), Some(project.owner()))
        };
        if self.project_authored_source {
            return live
                && sealed.is_some_and(|project| {
                    self.seat_project == SeatProjectState::Stated(project.clone())
                        && owns_project(project)
                });
        }
        match sealed {
            Some(project) => match &self.seat_project {
                // A project view reads only its own project.
                SeatProjectState::Stated(seat) => seat == project && owns_project(project),
                SeatProjectState::Projectless => owns_project(project),
                // Bound to a checkout that states no identity now (renamed, or
                // its registration lapsed): the reader still reads what its
                // identity owns, and nothing else of the project.
                SeatProjectState::Absent(_) => owns,
            },
            None => owns,
        }
    }
}

/// The signed subjects of `thread_ids` when `reader` may read every one of
/// them. Missing and refused subjects are both `NotFound`.
pub fn authorize_thread_subjects(
    state: &AppState,
    reader: &ThreadReader,
    thread_ids: &[&str],
) -> Result<Vec<AuthoritativeThreadSubject>, HandlerError> {
    let subjects = load_thread_subjects(state, thread_ids)?;
    if subjects.iter().any(Option::is_none) {
        return Err(HandlerError::NotFound);
    }
    let subjects = subjects.into_iter().flatten().collect::<Vec<_>>();
    let trust = &state.engine.trust_store;
    if subjects.iter().all(|subject| reader.admits(trust, subject)) {
        Ok(subjects)
    } else {
        Err(HandlerError::NotFound)
    }
}

/// The signed subjects of `thread_ids` when `reader` may read every one of
/// them, for a handler call. A call that arrived from another site reads no
/// thread here: missing, refused and cross-site subjects are all `NotFound`.
/// This is the one place a handler's thread read checks its origin site.
pub fn authorize_exact_thread_subjects(
    ctx: &crate::handler_context::HandlerContext,
    state: &AppState,
    reader: &ThreadReader,
    thread_ids: &[&str],
) -> Result<Vec<AuthoritativeThreadSubject>, HandlerError> {
    if ctx.authenticated_origin_site_id.is_some() {
        return Err(HandlerError::NotFound);
    }
    authorize_thread_subjects(state, reader, thread_ids)
}

/// The signed subjects of `thread_ids`, `None` for each that does not exist.
/// Unjudged: a caller judging one subject for many readers uses this and
/// [`ThreadReader::admits`].
pub fn load_thread_subjects(
    state: &AppState,
    thread_ids: &[&str],
) -> Result<Vec<Option<AuthoritativeThreadSubject>>, HandlerError> {
    state
        .state_store
        .authoritative_thread_subjects(thread_ids)
        .map_err(|error| {
            tracing::error!(error = %format!("{error:#}"), "exact thread authority read failed");
            HandlerError::Internal("exact thread authority read failed".to_string())
        })
}

#[cfg(test)]
#[path = "seat_authority_tests.rs"]
mod tests;
