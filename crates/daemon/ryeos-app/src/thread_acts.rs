//! The acts a worker execution thread takes, as its item signed them and its
//! launch sealed them.
//!
//! The item's `config.thread_acts` rides into the launch capsule's runtime data
//! with the rest of the item's config, so a later change to the item changes no
//! live thread. A thread launched before the item declared them has nothing
//! sealed: it reads as `None`, never as a mode, so nothing treats an absent
//! declaration as `none`.

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;

use ryeos_state::objects::{AdmittedExecutionClosure, AdmittedLaunchCapsule};

/// The value of a mode or reason that says the act is not taken.
pub const NOT_TAKEN: &str = "none";

/// The stable code of the refusal for an act a thread does not take.
pub const THREAD_ACT_NOT_SUPPORTED: &str = "thread_act_not_supported";

/// An act (`interrupt` or `continue`) the thread's sealed acts do not take.
/// `mode` is `none` when its item signed the act as not taken, and `not_sealed`
/// when the thread's launch sealed no acts at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{THREAD_ACT_NOT_SUPPORTED}: {act} is not taken by thread {thread_id} (mode {mode})")]
pub struct ThreadActNotSupported {
    pub act: String,
    pub thread_id: String,
    pub mode: &'static str,
}

impl ThreadActNotSupported {
    /// The typed refusal a caller receives: 409, the stable code, and the
    /// mode and act in the body.
    pub fn into_handler_error(&self) -> crate::handler_error::HandlerError {
        crate::handler_error::HandlerError::Structured {
            code: THREAD_ACT_NOT_SUPPORTED.to_owned(),
            status: 409,
            body: serde_json::json!({
                "code": THREAD_ACT_NOT_SUPPORTED,
                "error": self.to_string(),
                "act": self.act,
                "mode": self.mode,
                "retryable": false,
            }),
        }
    }
}

/// The stable code of the refusal for a command the thread's kind or status
/// does not allow.
pub const COMMAND_NOT_ALLOWED: &str = "command_not_allowed";

/// A command the thread's kind and status do not allow (a cancel of a settled
/// thread, an interrupt of a kind that takes none).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{COMMAND_NOT_ALLOWED}: command {command} is not allowed for thread {thread_id} in status {status}"
)]
pub struct CommandNotAllowed {
    pub command: String,
    pub thread_id: String,
    pub status: String,
}

impl CommandNotAllowed {
    /// The typed refusal a caller receives: 409, the stable code, and the
    /// command and status in the body.
    pub fn into_handler_error(&self) -> crate::handler_error::HandlerError {
        crate::handler_error::HandlerError::Structured {
            code: COMMAND_NOT_ALLOWED.to_owned(),
            status: 409,
            body: serde_json::json!({
                "code": COMMAND_NOT_ALLOWED,
                "error": self.to_string(),
                "command": self.command,
                "thread_status": self.status,
                "retryable": false,
            }),
        }
    }
}

/// The three acts' declared delivery, each exactly as the item wrote it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SealedThreadActs {
    /// How an interrupt is delivered: the item's `interrupt.mode`.
    pub interrupt: String,
    /// How a follow-up is delivered: the item's `followup.mode`.
    pub followup: String,
    /// When a decline's reason reaches the worker: the item's `decline.reason`.
    pub decline: String,
    /// The longest reason a decline may carry: the item's `decline.max_chars`.
    /// Present exactly when the item takes a reason; read, never defaulted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decline_max_chars: Option<u32>,
}

impl SealedThreadActs {
    /// Whether a thread takes an interrupt at all.
    pub fn takes_interrupt(&self) -> bool {
        self.interrupt != NOT_TAKEN
    }

    /// Whether a thread takes a follow-up at all.
    pub fn takes_followup(&self) -> bool {
        self.followup != NOT_TAKEN
    }

    /// Read the acts sealed in a launch capsule. `None` when the capsule seals
    /// none (a launch before the item declared them, or a closure that has no
    /// worker execution config); an error when the sealed block is malformed.
    pub fn from_capsule(capsule: &AdmittedLaunchCapsule) -> Result<Option<Self>> {
        let AdmittedExecutionClosure::ManagedRuntime {
            prepared_runtime_launch,
            ..
        } = &capsule.execution_closure
        else {
            return Ok(None);
        };
        Self::from_runtime_launch(prepared_runtime_launch)
    }

    /// The same read over a managed runtime's prepared launch value.
    pub fn from_runtime_launch(prepared_runtime_launch: &Value) -> Result<Option<Self>> {
        let Some(acts) = prepared_runtime_launch
            .get("runtime_data")
            .and_then(|data| data.get("worker_execution"))
            .and_then(|config| config.get("thread_acts"))
        else {
            return Ok(None);
        };
        Ok(Some(Self {
            interrupt: declared(acts, "interrupt", "mode")?,
            followup: declared(acts, "followup", "mode")?,
            decline: declared(acts, "decline", "reason")?,
            decline_max_chars: declared_limit(acts)?,
        }))
    }
}

fn declared_limit(acts: &Value) -> Result<Option<u32>> {
    let Some(value) = acts.get("decline").and_then(|entry| entry.get("max_chars")) else {
        return Ok(None);
    };
    value
        .as_u64()
        .and_then(|number| u32::try_from(number).ok())
        .map(Some)
        .context("sealed thread_acts decline.max_chars is not a whole number")
}

fn declared(acts: &Value, act: &str, field: &str) -> Result<String> {
    let value = acts
        .get(act)
        .and_then(|entry| entry.get(field))
        .with_context(|| format!("sealed thread_acts has no {act}.{field}"))?;
    match value.as_str() {
        Some(text) if !text.is_empty() => Ok(text.to_owned()),
        _ => bail!("sealed thread_acts {act}.{field} is not a non-empty string"),
    }
}

mod decline;
pub use decline::*;

#[cfg(test)]
mod tests;
