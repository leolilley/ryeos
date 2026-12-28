//! What a decline may carry and what reaches the worker.
//!
//! An item's signed `decline` block says whether a decline takes a reason
//! (`none`, `in_reply` or `next_prompt`) and, when it does, the longest the
//! reason may be. The limit is signed data with no default here: an item that
//! takes a reason and states none is refused where it loads, and a sealed block
//! that got past load without one still bounds nothing, so a reason on it is
//! refused too.

use serde::Serialize;

use super::{NOT_TAKEN, SealedThreadActs};
use crate::handler_error::{HandlerError, typed_refusal};

/// A decline that carries a reason on an item that takes none.
pub const DECLINE_REASON_NOT_TAKEN: &str = "decline_reason_not_taken";
/// A decline reason over the item's limit. The text is never cut.
pub const DECLINE_REASON_TOO_LONG: &str = "decline_reason_too_long";
/// A sealed block that takes a reason and states no limit.
pub const DECLINE_LIMIT_MISSING: &str = "decline_limit_missing";

/// The one sentence a worker gets for a decline whose reason it may not see.
pub const DECLINE_MARKER_TEXT: &str = "The request was declined.";

/// What a decline sends the worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeclineForWorker {
    /// The decline, with the owner's own reason: delivered as the item
    /// declares (`in_reply` or `next_prompt`).
    WithReason { reason: String },
    /// The decline alone: a fixed typed marker, never any text a decliner
    /// wrote.
    Declined,
}

impl DeclineForWorker {
    /// The text a prompt or a reply carries.
    pub fn text(&self) -> String {
        match self {
            Self::WithReason { reason } => reason.clone(),
            Self::Declined => DECLINE_MARKER_TEXT.to_owned(),
        }
    }
}

impl SealedThreadActs {
    /// The reason a decline carries, bounded by this item's signed limit: the
    /// trimmed text, or `None` when none was given (empty or whitespace only
    /// counts as none). Refused, typed and with nothing cut, when the item
    /// takes no reason, states no limit, or the reason is over it.
    pub fn bound_decline_reason(
        &self,
        reason: Option<&str>,
    ) -> Result<Option<String>, HandlerError> {
        let Some(text) = reason.map(str::trim).filter(|text| !text.is_empty()) else {
            return Ok(None);
        };
        if self.decline == NOT_TAKEN {
            return Err(typed_refusal(
                DECLINE_REASON_NOT_TAKEN,
                409,
                "this item takes no reason with a decline; decline without one",
            ));
        }
        let Some(limit) = self.decline_max_chars else {
            return Err(typed_refusal(
                DECLINE_LIMIT_MISSING,
                500,
                "the item takes a reason with a decline but its sealed block states no limit",
            ));
        };
        let length = text.chars().count();
        if length > limit as usize {
            return Err(typed_refusal(
                DECLINE_REASON_TOO_LONG,
                400,
                format!("the reason is {length} characters; this item takes at most {limit}"),
            ));
        }
        Ok(Some(text.to_owned()))
    }
}

/// What the adapter sends the worker for a recorded decline: the owner's own
/// reason, and for anyone else only the fixed marker. The reason stays in the
/// record for the owner to read and never reaches the model.
pub fn decline_for_worker(decider_is_owner: bool, reason: Option<&str>) -> DeclineForWorker {
    match reason.filter(|_| decider_is_owner) {
        Some(reason) => DeclineForWorker::WithReason {
            reason: reason.to_owned(),
        },
        None => DeclineForWorker::Declined,
    }
}
