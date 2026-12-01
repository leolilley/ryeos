//! Enforcement of key-bound browser sessions.
//!
//! A session minted with `bind_session_to_key` records the minting key and
//! the owner that key acted for. Every request authenticated by that
//! session's cookie must also carry the `ryeos_signed` headers, signed by
//! exactly the bound key over the request's own canonical string (method,
//! canonical path, body digest, timestamp, nonce, audience), so a signature
//! cannot be replayed onto another route, and a nonce is spent in the same
//! replay guard signed requests use. Each request also checks the key live
//! against the trust store: a key that no longer acts for the owner the
//! session recorded ends the session.

use ryeos_api::auth::{BoundKeyRefusal, verify_request_by_bound_key};
use ryeos_app::state::AppState;
use ryeos_engine::trust::{OwnerRefusal, ResolvedOwner};

use crate::browser_session::BrowserSession;
use crate::state::UiState;

/// Why a request on a key-bound session was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundSessionRefusal {
    /// The signature, its key, its timestamp or its nonce was refused.
    Signature(BoundKeyRefusal),
    /// The bound key no longer acts for the owner the session recorded; the
    /// session has ended.
    NoLongerOwner,
}

impl BoundSessionRefusal {
    /// Stable machine code for the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Signature(refusal) => refusal.code(),
            Self::NoLongerOwner => "browser_session_key_no_longer_owner",
        }
    }

    /// Human-readable cure for the refusal.
    pub fn message(&self) -> &'static str {
        match self {
            Self::Signature(BoundKeyRefusal::SignatureRequired) => {
                "this session is bound to a key; sign the request with that key"
            }
            Self::Signature(BoundKeyRefusal::KeyMismatch) => {
                "this session is bound to a different key than the one that signed the request"
            }
            Self::Signature(BoundKeyRefusal::GrantUnusable) | Self::NoLongerOwner => {
                "the key this session is bound to no longer acts for its owner; launch a new session"
            }
            Self::Signature(BoundKeyRefusal::InvalidTimestamp) => {
                "the request timestamp is not a number"
            }
            Self::Signature(BoundKeyRefusal::Expired) => {
                "the request timestamp is outside the accepted window; sign it again"
            }
            Self::Signature(BoundKeyRefusal::PredatesNodeStart) => {
                "the request was signed before this node started; sign it again"
            }
            Self::Signature(BoundKeyRefusal::InvalidSignature) => {
                "the request signature does not verify"
            }
            Self::Signature(BoundKeyRefusal::Replayed) => {
                "this request nonce was already used; sign the request again with a fresh nonce"
            }
        }
    }
}

/// Whether the key's live owner is still the one the session recorded. A key
/// the trust store now refuses (retired or revoked), or one that now acts for
/// a different principal (a re-pin or an unlink changed it), no longer
/// stands for the session's owner. How the owner is reached (`via`) is
/// evidence only and may change without ending the session.
pub fn judge_owner(
    recorded: Option<&ResolvedOwner>,
    live: Result<ResolvedOwner, OwnerRefusal>,
) -> Result<(), BoundSessionRefusal> {
    match (recorded, live) {
        (Some(recorded), Ok(live)) if recorded.principal == live.principal => Ok(()),
        _ => Err(BoundSessionRefusal::NoLongerOwner),
    }
}

/// Judge one request on `session`. A session with no bound key passes
/// unchanged. On any refusal that means the key lost its standing, the
/// session is ended before the refusal is returned.
pub fn enforce(
    state: &AppState,
    ui: &UiState,
    session: &BrowserSession,
    method: &str,
    uri: &axum::http::Uri,
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> Result<(), BoundSessionRefusal> {
    let Some(bound_key) = session.bound_key.as_deref() else {
        return Ok(());
    };
    let live = state.engine.trust_store.owner_for(bound_key);
    if let Err(refusal) = judge_owner(session.owner.as_ref(), live) {
        end_session(ui, &session.session_id);
        return Err(refusal);
    }
    match verify_request_by_bound_key(state, bound_key, method, uri, headers, body) {
        Ok(_) => Ok(()),
        Err(BoundKeyRefusal::GrantUnusable) => {
            end_session(ui, &session.session_id);
            Err(BoundSessionRefusal::NoLongerOwner)
        }
        Err(refusal) => Err(BoundSessionRefusal::Signature(refusal)),
    }
}

fn end_session(ui: &UiState, session_id: &str) {
    let _transition = ui.lock_seat_transition();
    ui.browser_sessions.end_session(session_id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_engine::trust::OwnerVia;
    use ryeos_state::principal_id::PrincipalId;

    fn owner(digit: char, via: OwnerVia) -> ResolvedOwner {
        ResolvedOwner {
            principal: format!("pid:v1:{}", digit.to_string().repeat(64))
                .parse::<PrincipalId>()
                .expect("fixture principal"),
            via,
        }
    }

    #[test]
    fn the_same_owner_keeps_the_session() {
        let recorded = owner('a', OwnerVia::Solo);
        assert_eq!(judge_owner(Some(&recorded), Ok(recorded.clone())), Ok(()));
    }

    #[test]
    fn a_changed_route_to_the_same_owner_keeps_the_session() {
        let recorded = owner('a', OwnerVia::Solo);
        let live = owner(
            'a',
            OwnerVia::Linked {
                id: "link-1".into(),
            },
        );
        assert_eq!(judge_owner(Some(&recorded), Ok(live)), Ok(()));
    }

    #[test]
    fn a_key_with_no_owner_now_ends_the_session() {
        let recorded = owner('a', OwnerVia::Solo);
        assert_eq!(
            judge_owner(Some(&recorded), Err(OwnerRefusal::Unavailable)),
            Err(BoundSessionRefusal::NoLongerOwner)
        );
    }

    #[test]
    fn a_key_now_acting_for_another_principal_ends_the_session() {
        let recorded = owner('a', OwnerVia::Solo);
        let live = owner('b', OwnerVia::Solo);
        assert_eq!(
            judge_owner(Some(&recorded), Ok(live)),
            Err(BoundSessionRefusal::NoLongerOwner)
        );
    }

    #[test]
    fn a_bound_session_with_no_recorded_owner_is_refused() {
        let live = owner('a', OwnerVia::Solo);
        assert_eq!(
            judge_owner(None, Ok(live)),
            Err(BoundSessionRefusal::NoLongerOwner)
        );
    }

    #[test]
    fn refusal_codes_are_the_published_ones() {
        let code = |refusal: BoundKeyRefusal| BoundSessionRefusal::Signature(refusal).code();
        assert_eq!(
            code(BoundKeyRefusal::SignatureRequired),
            "browser_session_signature_required"
        );
        assert_eq!(
            code(BoundKeyRefusal::KeyMismatch),
            "browser_session_key_mismatch"
        );
        assert_eq!(
            BoundSessionRefusal::NoLongerOwner.code(),
            "browser_session_key_no_longer_owner"
        );
        assert_eq!(
            code(BoundKeyRefusal::GrantUnusable),
            "browser_session_key_no_longer_owner"
        );
    }
}
