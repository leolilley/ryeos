//! Node-owned limits on what the node publishes to strangers.
//!
//! `daily_bytes` is the node-wide ceiling on bytes the `/published` routes
//! serve over a rolling 24 hours, counted across every publication and every
//! reader. It bounds the node's bill, not its availability: a stranger can use
//! up the day's cap. `max_lifetime_days` is how far ahead a publication's
//! `not_after` may be; `max_stored`, `retired_report_days` and
//! `clock_skew_secs` are the store's capacity, how long a retired publication
//! is reported and how far a record's clock may differ.
//! `max_in_flight` bounds how many `/published` requests are worked at once.
//! `index_validity_secs` is how long the signed index the node serves stays
//! valid after it is generated; code holds its bounds.

use std::sync::Arc;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "publication";

/// Shortest index validity node data may set: one hour. A signed index that
/// expired before a reader could fetch and check it would serve nothing, so
/// this is a floor on a working index, not a capacity an owner tunes.
pub const MIN_INDEX_VALIDITY_SECS: u64 = 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationPolicy {
    pub schema: u32,
    pub daily_bytes: u64,
    pub max_lifetime_days: u32,
    /// Most `/published` requests the node works on at once, node-wide. A
    /// request beyond it is answered `publication_busy` before any read.
    pub max_in_flight: u32,
    /// Seconds the signed index stays valid after it is generated: at least
    /// [`MIN_INDEX_VALIDITY_SECS`] and at most `max_lifetime_days`.
    pub index_validity_secs: u64,
    /// Most publications the store holds, live and retired together.
    pub max_stored: u32,
    /// Days the capability report lists a retired publication.
    pub retired_report_days: u32,
    /// Seconds a record's creation time may differ from the node's clock.
    pub clock_skew_secs: u64,
}

impl PublicationPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != 3 {
            bail!("node publication policy schema is not current");
        }
        if self.daily_bytes == 0 {
            bail!("node publication policy daily_bytes must be positive");
        }
        if self.max_lifetime_days == 0 {
            bail!("node publication policy max_lifetime_days must be positive");
        }
        if self.max_stored == 0 {
            bail!("node publication policy max_stored must be positive");
        }
        if self.max_in_flight == 0 {
            bail!("node publication policy max_in_flight must be at least 1");
        }
        let lifetime_secs = u64::from(self.max_lifetime_days) * 24 * 60 * 60;
        if self.index_validity_secs < MIN_INDEX_VALIDITY_SECS
            || self.index_validity_secs > lifetime_secs
        {
            bail!(
                "node publication policy index_validity_secs must be {MIN_INDEX_VALIDITY_SECS} to \
                 {lifetime_secs} (max_lifetime_days)"
            );
        }
        Ok(())
    }

    /// The policy every shipped init profile carries: one gibibyte a day, a
    /// 90-day lifetime and a three-day index. Builds exact test snapshots
    /// only.
    #[cfg(any(test, feature = "test-support"))]
    pub fn as_shipped() -> Self {
        Self {
            schema: 3,
            daily_bytes: 1 << 30,
            max_lifetime_days: 90,
            max_in_flight: 16,
            index_validity_secs: 3 * 24 * 60 * 60,
            max_stored: 256,
            retired_report_days: 30,
            clock_skew_secs: 300,
        }
    }
}

impl TypedNodePolicy for PublicationPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct PublicationPolicySection;

impl NodePolicySection for PublicationPolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[3]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        let record: PublicationPolicy =
            serde_json::from_value(body.clone()).context("parse node publication policy")?;
        record.validate()?;
        Ok(Arc::new(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_policy_validates_and_bad_ones_do_not() {
        PublicationPolicy::as_shipped().validate().unwrap();
        let mut zero = PublicationPolicy::as_shipped();
        zero.daily_bytes = 0;
        assert!(zero.validate().is_err());
        let mut empty = PublicationPolicy::as_shipped();
        empty.max_stored = 0;
        assert!(empty.validate().is_err());
        let mut busy = PublicationPolicy::as_shipped();
        busy.max_in_flight = 0;
        assert!(busy.validate().is_err());
        let mut none = PublicationPolicy::as_shipped();
        none.max_lifetime_days = 0;
        assert!(none.validate().is_err());
        let mut brief = PublicationPolicy::as_shipped();
        brief.index_validity_secs = MIN_INDEX_VALIDITY_SECS - 1;
        assert!(brief.validate().is_err());
        let mut long = PublicationPolicy::as_shipped();
        long.index_validity_secs = u64::from(long.max_lifetime_days) * 24 * 60 * 60 + 1;
        assert!(long.validate().is_err());
        let mut old = PublicationPolicy::as_shipped();
        old.schema = 1;
        assert!(old.validate().is_err());
    }

    #[test]
    fn a_policy_omitting_any_required_field_does_not_parse() {
        let shipped = serde_json::to_value(PublicationPolicy::as_shipped()).unwrap();
        serde_json::from_value::<PublicationPolicy>(shipped.clone()).unwrap();
        for field in [
            "index_validity_secs",
            "max_stored",
            "retired_report_days",
            "clock_skew_secs",
        ] {
            let mut value = shipped.clone();
            value.as_object_mut().unwrap().remove(field);
            assert!(
                serde_json::from_value::<PublicationPolicy>(value).is_err(),
                "{field}"
            );
        }
    }
}
