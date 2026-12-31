//! How the service gate learns who owns the record a request names.
//!
//! A signed service item declares the kind of record its request names
//! (`owner: { record_kind, request_field }`). Each kind has one resolver,
//! registered at start, that reads the record's stored owner. The gate calls
//! the resolver for the kind the item names; a kind with none registered
//! refuses the call, typed, as the node's own failure.

use std::collections::BTreeMap;

use ryeos_state::principal_id::PrincipalId;

use crate::state::AppState;

/// What a resolver found for one record id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordOwner {
    /// The record exists and an identity owns it.
    Owned(PrincipalId),
    /// The record exists and no identity owns it.
    Unowned,
    /// No record has that id.
    Absent,
}

/// Reads the owner of the record `id` of one kind. A store that cannot be
/// read is `Err`, never `Absent`.
pub type ResolveOwner = fn(&AppState, &str) -> Result<RecordOwner, String>;

/// The resolvers of the node's record kinds, keyed by kind.
pub struct OwnerResolvers {
    by_kind: BTreeMap<&'static str, ResolveOwner>,
}

impl OwnerResolvers {
    pub fn new(entries: &[(&'static str, ResolveOwner)]) -> Self {
        Self {
            by_kind: entries.iter().copied().collect(),
        }
    }

    /// The resolver for `record_kind`, when one is registered.
    pub fn get(&self, record_kind: &str) -> Option<ResolveOwner> {
        self.by_kind.get(record_kind).copied()
    }

    /// The registered kinds, in order.
    pub fn kinds(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.by_kind.keys().copied()
    }
}
