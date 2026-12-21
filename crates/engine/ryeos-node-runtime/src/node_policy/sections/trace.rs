//! Node-owned size of the daemon's on-disk trace sink.
//!
//! `rotate_bytes` is the size past which the sink moves its file to the one
//! rotated copy, so the sink holds at most twice it. The field has no daemon
//! fallback: registration makes the section a required member of every
//! complete node-policy generation. Code holds only the bounds node data may
//! choose inside.

use std::sync::Arc;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "trace";

/// Smallest size node data may set: one mebibyte.
pub const MIN_ROTATE_BYTES: u64 = 1024 * 1024;

/// Largest size node data may set: 256 MiB, so the sink holds at most 512 MiB.
pub const MAX_ROTATE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TracePolicy {
    pub schema: u32,
    /// Bytes past which the trace sink rotates; the sink holds at most twice
    /// this with its one rotated copy.
    pub rotate_bytes: u64,
}

impl TracePolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != 1 {
            bail!("trace node policy schema is not current");
        }
        if self.rotate_bytes < MIN_ROTATE_BYTES || self.rotate_bytes > MAX_ROTATE_BYTES {
            bail!(
                "trace node policy rotate_bytes must be {MIN_ROTATE_BYTES} to {MAX_ROTATE_BYTES}"
            );
        }
        Ok(())
    }

    /// The policy every shipped init profile carries: 32 MiB, so the sink
    /// holds at most 64 MiB. Builds exact test snapshots only.
    #[cfg(any(test, feature = "test-support"))]
    pub fn as_shipped() -> Self {
        Self {
            schema: 1,
            rotate_bytes: 32 * 1024 * 1024,
        }
    }
}

impl TypedNodePolicy for TracePolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct TracePolicySection;

impl NodePolicySection for TracePolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[1]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        let record: TracePolicy =
            serde_json::from_value(body.clone()).context("parse trace node policy")?;
        record.validate()?;
        Ok(Arc::new(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> NodePolicyContext {
        NodePolicyContext {
            section: SECTION_NAME.to_owned(),
            source_file: "/node/policies/trace.yaml".into(),
            signer_fingerprint: "ab".repeat(32),
        }
    }

    #[test]
    fn parses_the_shipped_size() {
        let parsed = TracePolicySection
            .parse(
                &context(),
                &serde_json::json!({"schema": 1, "rotate_bytes": 33554432}),
            )
            .unwrap();
        let policy = parsed.as_any().downcast_ref::<TracePolicy>().unwrap();
        assert_eq!(*policy, TracePolicy::as_shipped());
    }

    #[test]
    fn refuses_an_absent_field_a_size_outside_the_bounds_and_stale_or_unknown_keys() {
        let mut bad = vec![
            serde_json::json!({"schema": 1}),
            serde_json::json!({"rotate_bytes": 33554432}),
            serde_json::json!({"schema": 1, "rotate_bytes": 0}),
            serde_json::json!({"schema": 1, "rotate_bytes": MIN_ROTATE_BYTES - 1}),
            serde_json::json!({"schema": 1, "rotate_bytes": MAX_ROTATE_BYTES + 1}),
            serde_json::json!({"schema": 2, "rotate_bytes": 33554432}),
            serde_json::json!({"schema": 1, "rotate_bytes": 33554432, "fallback": 1}),
        ];
        bad.push(serde_json::json!({"schema": 1, "rotate_bytes": "33554432"}));
        for body in bad {
            assert!(
                TracePolicySection.parse(&context(), &body).is_err(),
                "{body}"
            );
        }
        for edge in [MIN_ROTATE_BYTES, MAX_ROTATE_BYTES] {
            TracePolicySection
                .parse(
                    &context(),
                    &serde_json::json!({"schema": 1, "rotate_bytes": edge}),
                )
                .unwrap();
        }
    }
}
