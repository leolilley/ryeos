//! The recorded fact that the run stopped carrying one of its own inputs.
//!
//! A `cognition_input_dropped` event names the recorded kind of a harness
//! input and why the conversation no longer carries it. It reports a decision
//! the resume fold made; it is not a conversation input and no fold reads it
//! back into the conversation.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// Why a recorded input is no longer carried. A closed vocabulary: the
/// payload shape of a recorded fact, not a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputDroppedReason {
    /// A later reply answered an empty-reply correction.
    Answered,
}

/// Payload of a `cognition_input_dropped` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CognitionInputDropped {
    /// The recorded `kind` of the `cognition_input` that is no longer carried.
    pub kind: String,
    pub reason: InputDroppedReason,
}

impl CognitionInputDropped {
    pub fn answered(kind: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            reason: InputDroppedReason::Answered,
        }
    }

    pub fn validate(&self) -> Result<()> {
        crate::cognition::validate_token("cognition_input_dropped kind", &self.kind)?;
        match self.reason {
            InputDroppedReason::Answered => {
                if crate::cognition::empty_reply_of_kind(&self.kind).is_none() {
                    bail!("cognition_input_dropped answered names no empty-reply correction");
                }
            }
        }
        Ok(())
    }

    /// Parse a recorded payload; an unknown field or reason is refused.
    pub fn from_payload(payload: &serde_json::Value) -> Result<Self> {
        let parsed: Self = serde_json::from_value(payload.clone())?;
        parsed.validate()?;
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn answered_names_an_empty_reply_correction() {
        let kind = crate::cognition::empty_reply_kind(4, 1);
        let payload = serde_json::to_value(CognitionInputDropped::answered(&kind)).unwrap();
        assert_eq!(payload, json!({"kind": kind, "reason": "answered"}));
        assert_eq!(
            CognitionInputDropped::from_payload(&payload).unwrap().kind,
            kind
        );
    }

    #[test]
    fn refuses_unknown_reason_field_and_foreign_kind() {
        let kind = crate::cognition::empty_reply_kind(2, 1);
        assert!(
            CognitionInputDropped::from_payload(&json!({"kind": kind, "reason": "expired"}))
                .is_err()
        );
        assert!(
            CognitionInputDropped::from_payload(
                &json!({"kind": kind, "reason": "answered", "text": "x"})
            )
            .is_err()
        );
        assert!(
            CognitionInputDropped::from_payload(
                &json!({"kind": "loop_warning_x", "reason": "answered"})
            )
            .is_err()
        );
    }
}
