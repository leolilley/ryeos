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

/// The three acts' declared delivery, each exactly as the item wrote it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SealedThreadActs {
    /// How an interrupt is delivered: the item's `interrupt.mode`.
    pub interrupt: String,
    /// How a follow-up is delivered: the item's `followup.mode`.
    pub followup: String,
    /// When a decline's reason reaches the worker: the item's `decline.reason`.
    pub decline: String,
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
        }))
    }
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

#[cfg(test)]
mod tests;
