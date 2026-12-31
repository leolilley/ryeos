//! How the service gate reads a word a record declares for a request's
//! value.
//!
//! A service item's capability clause may take the word it matches against
//! its cases from a record the request names (`declared_by: { resolver,
//! record_field }`) instead of from the request's value itself. Each
//! resolver is registered at start by name, like the owner resolvers, and
//! reads the word from the record's signed, admitted data. A name with none
//! registered refuses the item when it loads.

use std::collections::BTreeMap;

use crate::state::AppState;

/// What a resolver read: the word, `None` when the record declares none
/// for the value (which the clause answers as an absent value), and the
/// record instance it read the word at, which the handler must act at.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolved {
    pub word: Option<String>,
    pub at: Option<String>,
}

/// Reads the word the record `record_id` declares for the request value
/// `value`; `Err` only when the record cannot be read.
pub type ResolveValue = fn(&AppState, &str, &str) -> Result<Resolved, String>;

/// The node's value resolvers, keyed by name.
pub struct ValueResolvers {
    by_name: BTreeMap<&'static str, ResolveValue>,
}

impl ValueResolvers {
    pub fn new(entries: &[(&'static str, ResolveValue)]) -> Self {
        Self {
            by_name: entries.iter().copied().collect(),
        }
    }

    /// The resolver registered as `name`, when there is one.
    pub fn get(&self, name: &str) -> Option<ResolveValue> {
        self.by_name.get(name).copied()
    }

    /// The registered names, in order.
    pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.by_name.keys().copied()
    }
}
