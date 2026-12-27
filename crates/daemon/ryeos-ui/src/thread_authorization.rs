//! Exact-thread authorization shared by ryeos UI read services.
//!
//! Seat authentication establishes who is reading. It does not prove that the
//! reader may observe an arbitrary thread ID. This module reads the signed
//! thread subject first and judges it with `ryeos_app::seat_authority` before
//! any result, event, artifact, child, capsule, or definition evidence is
//! loaded. The judgement is by key and principal only; this crate builds the
//! reader from the seat and makes no ownership call of its own.

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::seat_authority::ThreadReader;
use ryeos_app::state::AppState;
use ryeos_app::state_store::AuthoritativeThreadSubject;

use crate::seat_auth::SeatCaller;

/// The reader a seat reads threads as: its key, the project its binding
/// sealed at mint, and whether the read comes from a project-authored source.
/// A seat whose project authority no longer validates reads nothing.
pub(crate) fn thread_reader(caller: &SeatCaller) -> Result<ThreadReader, HandlerError> {
    Ok(match caller {
        SeatCaller::Attachment(attachment) => {
            let bound_to_checkout = crate::seat_auth::attachment_project_query_identity(attachment)
                .map_err(|_| HandlerError::NotFound)?
                .is_some();
            let binding = &attachment.compiled_binding.binding;
            ThreadReader::for_sealed_seat(
                binding.named_principal()?,
                bound_to_checkout,
                &binding.signer_project,
                crate::seat_auth::compiled_ui_source_is_project_authored(),
            )
        }
        SeatCaller::Direct {
            principal_id,
            every_owner: false,
        } => ThreadReader::for_signed_key(principal_id),
        SeatCaller::Direct {
            principal_id,
            every_owner: true,
        } => ThreadReader::for_signed_key_at_scope_any(principal_id),
    })
}

/// Authorize one or two exact thread subjects as one indistinguishable read,
/// through `ryeos_app::seat_authority::authorize_exact_thread_subjects`, which
/// owns the origin-site check. Missing and unauthorized subjects both return
/// `NotFound`.
pub(crate) fn authorize_exact_thread_subjects(
    ctx: &HandlerContext,
    state: &AppState,
    caller: &SeatCaller,
    thread_ids: &[&str],
) -> Result<Vec<AuthoritativeThreadSubject>, HandlerError> {
    let reader = thread_reader(caller)?;
    ryeos_app::seat_authority::authorize_exact_thread_subjects(ctx, state, &reader, thread_ids)
}

/// The subject check of [`authorize_exact_thread_subjects`] for a caller that
/// has no handler context, such as an event stream opened by a browser
/// session. The caller names the seat; the answer is the same signed-subject
/// judgement, with missing and unauthorized subjects both `NotFound`.
///
/// No origin-site check applies: the only callers are a browser session's own
/// streams, and a browser seat has no origin site (it is minted and read on
/// this node). A future caller that can carry an origin site uses
/// [`authorize_exact_thread_subjects`] instead.
pub(crate) fn authorize_exact_thread_subjects_for(
    state: &AppState,
    caller: &SeatCaller,
    thread_ids: &[&str],
) -> Result<Vec<AuthoritativeThreadSubject>, HandlerError> {
    let reader = thread_reader(caller)?;
    ryeos_app::seat_authority::authorize_thread_subjects(state, &reader, thread_ids)
}

/// The signed subject of one thread, `None` when no such thread exists.
/// This is the read half of [`authorize_exact_thread_subjects_for`] for a
/// caller that judges the same subject for many seats.
pub(crate) fn load_thread_subject(
    state: &AppState,
    thread_id: &str,
) -> Result<Option<AuthoritativeThreadSubject>, HandlerError> {
    Ok(
        ryeos_app::seat_authority::load_thread_subjects(state, &[thread_id])?
            .pop()
            .flatten(),
    )
}

/// What one browser session may observe: the union of what each of its
/// attachments authorizes as a seat, by the same signed-subject judgement as
/// [`authorize_exact_thread_subjects_for`]. An attachment whose project
/// authority cannot be validated authorizes nothing, and a session with no
/// attachment observes nothing. The ownership check runs on every
/// observation, so a key retired while the session is open stops observing.
pub(crate) struct SessionObserver {
    readers: Vec<ThreadReader>,
}

impl SessionObserver {
    pub(crate) fn new(
        attachments: &[std::sync::Arc<crate::browser_session::AdmittedBindingAttachment>],
    ) -> Self {
        Self {
            readers: attachments
                .iter()
                .filter_map(|attachment| {
                    thread_reader(&SeatCaller::Attachment(attachment.clone())).ok()
                })
                .collect(),
        }
    }

    pub(crate) fn observes(&self, state: &AppState, subject: &AuthoritativeThreadSubject) -> bool {
        let trust = &state.engine.trust_store;
        self.readers
            .iter()
            .any(|reader| reader.admits(trust, subject))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minted(seat_project: ryeos_client_base::ui::UiSeatProject) -> SeatCaller {
        let mut context = crate::browser_session::tests::test_context();
        context.seat_project = seat_project;
        let store = crate::browser_session::BrowserSessionStore::new();
        let (_, _, attachment) = store
            .mint_token(context, 4, &"22".repeat(32))
            .expect("mint fixture");
        SeatCaller::Attachment(attachment)
    }

    /// The seat project a descriptor carries is display data. A thread read
    /// rebuilds its reader from the sealed binding and the live trust store,
    /// so a binding minted `stated` whose registration has since lapsed, one
    /// minted `absent` and one minted `projectless` read exactly the same
    /// threads: nothing here follows the carried value, and the carried value
    /// itself only changes when a successor generation is admitted.
    #[test]
    fn the_thread_reader_never_follows_the_carried_seat_project() {
        use ryeos_client_base::ui::{UiSeatAbsence, UiSeatProject};

        let stated = UiSeatProject::Stated {
            project: format!("pid:v1:{}/snap-track", "ab".repeat(32)),
        };
        let carried = [
            stated.clone(),
            UiSeatProject::Absent {
                absence: UiSeatAbsence::Unregistered,
            },
            UiSeatProject::Projectless,
        ];
        let callers = carried.iter().cloned().map(minted).collect::<Vec<_>>();
        let readers = callers
            .iter()
            .map(|caller| thread_reader(caller).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(readers[0], readers[1]);
        assert_eq!(readers[1], readers[2]);
        // The descriptor still shows what was admitted: the chip does not move
        // until a rebind carries a new judgement.
        let SeatCaller::Attachment(attachment) = &callers[0] else {
            unreachable!()
        };
        let descriptor = attachment.public_descriptor(Default::default());
        assert_eq!(descriptor.seat_project, stated);
    }
}
