//! A client's check of the log against the head it pinned earlier.
//!
//! A head with a lower sequence than the pin, or a different envelope at the
//! pinned sequence, is a rollback or a fork. A pin that a checkpoint trimmed
//! is reported as trimmed only when the pinned head is older than the node's
//! envelope window; a checkpoint that trimmed a younger pin cannot be an
//! honest trim, so it is reported as one more kind of rollback.

use serde::{Deserialize, Serialize};

use super::{Checkpoint, Envelope, SignedHead};

/// What a client keeps from a head it verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub seq: u64,
    pub envelope_hash: String,
    /// The pinned head's signed time.
    pub time: u64,
}

impl Pin {
    pub fn of(head: &SignedHead) -> Self {
        Self {
            seq: head.body.seq,
            envelope_hash: head.body.envelope_hash.clone(),
            time: head.body.time,
        }
    }
}

/// What a client fetched: the head, the envelopes from its pin (or the
/// first kept) to the head, and the newest checkpoint's act.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fetched {
    pub head: SignedHead,
    pub envelopes: Vec<Envelope>,
    pub checkpoint: Option<Checkpoint>,
}

/// The answer to a pin check, each a typed code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinCheck {
    /// The log extends the pin; pin the new head.
    Extends(Pin),
    /// `authority_log_rollback`: the head is behind the pin.
    Rollback { pinned: u64, head: u64 },
    /// `authority_log_fork`: the envelope at the pinned sequence differs.
    Fork { seq: u64 },
    /// `authority_log_pin_trimmed`: an honest trim passed the pin, which is
    /// older than the envelope window. Pin the new head.
    PinTrimmed { pinned: u64, trimmed_through: u64 },
    /// `authority_log_pin_trimmed_early`: a checkpoint trimmed a pin younger
    /// than the envelope window.
    PinTrimmedEarly { pinned: u64, trimmed_through: u64 },
    /// `authority_log_unverifiable`: the answer does not verify on its own.
    Unverifiable(String),
}

impl PinCheck {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Extends(_) => "ok",
            Self::Rollback { .. } => "authority_log_rollback",
            Self::Fork { .. } => "authority_log_fork",
            Self::PinTrimmed { .. } => "authority_log_pin_trimmed",
            Self::PinTrimmedEarly { .. } => "authority_log_pin_trimmed_early",
            Self::Unverifiable(_) => "authority_log_unverifiable",
        }
    }
}

/// Check `fetched` against `pin` under the node key.
pub fn check(pin: &Pin, fetched: &Fetched, node_key: &lillux::crypto::VerifyingKey) -> PinCheck {
    let unverifiable = |reason: &str| PinCheck::Unverifiable(reason.to_owned());
    if fetched.head.verify(node_key).is_err() {
        return unverifiable("the head is not signed by the node");
    }
    let head = &fetched.head.body;
    if head.seq < pin.seq {
        return PinCheck::Rollback {
            pinned: pin.seq,
            head: head.seq,
        };
    }
    let Some(first) = fetched.envelopes.first() else {
        return unverifiable("no envelopes reach the head");
    };
    for pair in fetched.envelopes.windows(2) {
        match pair[0].hash() {
            Ok(hash) if pair[1].seq == pair[0].seq + 1 && pair[1].prev == hash => {}
            _ => return unverifiable("the envelopes do not link"),
        }
    }
    let last = fetched.envelopes.last().expect("non-empty");
    if last.seq != head.seq || last.hash().ok().as_deref() != Some(&head.envelope_hash) {
        return unverifiable("the envelopes do not end at the head");
    }
    if pin.seq >= first.seq {
        let at = &fetched.envelopes[(pin.seq - first.seq) as usize];
        return match at.hash() {
            Ok(hash) if hash == pin.envelope_hash => PinCheck::Extends(Pin::of(&fetched.head)),
            _ => PinCheck::Fork { seq: pin.seq },
        };
    }
    // The pin is before the first kept envelope: only a checkpoint naming
    // that envelope's link explains it.
    let Some(checkpoint) = &fetched.checkpoint else {
        return unverifiable("envelopes before the first kept one are missing");
    };
    if checkpoint.trimmed_through + 1 != first.seq || checkpoint.trimmed_hash != first.prev {
        return unverifiable("the checkpoint does not name the first kept envelope");
    }
    if head.time.saturating_sub(pin.time) > head.envelope_window_secs {
        PinCheck::PinTrimmed {
            pinned: pin.seq,
            trimmed_through: checkpoint.trimmed_through,
        }
    } else {
        PinCheck::PinTrimmedEarly {
            pinned: pin.seq,
            trimmed_through: checkpoint.trimmed_through,
        }
    }
}
