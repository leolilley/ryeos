//! The typed refusal a bounded directory walk makes when a tree is over a
//! declared limit.
//!
//! Callers that answer a person or a script match the limit and its value,
//! never the wording of the message.

use std::fmt;

/// Which limit a walk refused on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryLimit {
    /// More child names were observed than the declared entry count.
    EntryCount,
    /// A directory sits deeper below the root than the declared depth.
    Depth,
}

/// A tree is over a declared limit: which limit, and its declared value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryLimitExceeded {
    pub limit: DirectoryLimit,
    pub value: usize,
    /// Where the walk stopped, when the refusal belongs to one directory.
    /// Operator-facing only: never part of a caller's answer.
    pub at: Option<String>,
}

impl DirectoryLimitExceeded {
    pub fn entry_count(value: usize) -> Self {
        Self {
            limit: DirectoryLimit::EntryCount,
            value,
            at: None,
        }
    }

    pub fn depth(value: usize, at: Option<String>) -> Self {
        Self {
            limit: DirectoryLimit::Depth,
            value,
            at,
        }
    }

    /// The limit refusal in an error chain, if there is one.
    pub fn in_chain(error: &anyhow::Error) -> Option<&DirectoryLimitExceeded> {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<DirectoryLimitExceeded>())
    }
}

impl fmt::Display for DirectoryLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.limit, &self.at) {
            (DirectoryLimit::EntryCount, _) => write!(
                f,
                "secure directory traversal exceeds maximum entry count {}",
                self.value
            ),
            (DirectoryLimit::Depth, Some(at)) => write!(
                f,
                "secure directory traversal exceeds maximum depth {} at {at}",
                self.value
            ),
            (DirectoryLimit::Depth, None) => write!(
                f,
                "secure directory traversal exceeds maximum depth {}",
                self.value
            ),
        }
    }
}

impl std::error::Error for DirectoryLimitExceeded {}
