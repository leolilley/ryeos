//! The standing realization of an executor runtime's product slots.
//!
//! A bundle runtime that declares product slots is filled by the applied node
//! profile, never by a request. At launch admission each such slot is judged
//! once and the result is recorded in the launch's composed `derived` map, so
//! the effective definition digest commits to it and a recovered launch can be
//! compared with a fresh judgement. The record carries identity only: the
//! profile entry's digest and the hashes of the acceptance it stands on.

use std::collections::BTreeMap;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};

use super::{validate_canonical_unsuffixed_ref, validate_name};
use crate::objects::{
    ExternalContentKind, ExternalContentMountRoot, validate_canonical_project_relative_path,
};

pub const EXTERNAL_RUNTIME_STANDING_REALIZATIONS_DERIVED_KEY: &str =
    "effective_runtime_standing_realizations";
pub const STANDING_RUNTIME_REALIZATIONS_SCHEMA: &str = "ryeos.standing_runtime_realizations.v1";
pub const STANDING_RUNTIME_REALIZATIONS_VERSION: u32 = 1;
pub const MAX_STANDING_RUNTIME_REALIZATIONS: usize = 32;

/// How one runtime slot stands for a launch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum StandingRuntimeSource {
    /// The slot is filled by an exact accepted product. The slot's own
    /// declared kind and mount are carried so the realization of the pinned
    /// manifest needs no second resolution of the runtime.
    Pinned {
        acceptance_hash: String,
        manifest_hash: String,
        qualification_hash: String,
        product_witness_hash: String,
        /// Canonical digest of the applied `runtime_products` entry.
        entry_digest: String,
        /// Digest of the node policy generation applied at this launch. It is
        /// the authority the realization of the pinned manifest rests on; the
        /// generation that accepted the testimony stays in the acceptance.
        generation_digest: String,
        kind: ExternalContentKind,
        mount_root: ExternalContentMountRoot,
        mount: String,
    },
    /// The applied profile leaves the slot to the host's own interpreter.
    /// Nothing is pinned.
    Host,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandingRuntimeRealization {
    pub source: StandingRuntimeSource,
}

/// The record stored under
/// [`EXTERNAL_RUNTIME_STANDING_REALIZATIONS_DERIVED_KEY`], keyed by
/// `<runtime_ref>#<slot_id>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandingRuntimeRealizations {
    pub schema: String,
    pub version: u32,
    pub realizations: BTreeMap<String, StandingRuntimeRealization>,
}

pub fn standing_realization_key(runtime_ref: &str, slot_id: &str) -> String {
    format!("{runtime_ref}#{slot_id}")
}

impl StandingRuntimeRealizations {
    pub fn new(realizations: BTreeMap<String, StandingRuntimeRealization>) -> anyhow::Result<Self> {
        let record = Self {
            schema: STANDING_RUNTIME_REALIZATIONS_SCHEMA.to_owned(),
            version: STANDING_RUNTIME_REALIZATIONS_VERSION,
            realizations,
        };
        record.validate()?;
        Ok(record)
    }

    pub fn get(&self, runtime_ref: &str, slot_id: &str) -> Option<&StandingRuntimeRealization> {
        self.realizations
            .get(&standing_realization_key(runtime_ref, slot_id))
    }

    /// The `(runtime ref, slot id, record)` triples in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str, &StandingRuntimeRealization)> {
        self.realizations.iter().filter_map(|(key, record)| {
            key.split_once('#')
                .map(|(runtime_ref, slot_id)| (runtime_ref, slot_id, record))
        })
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != STANDING_RUNTIME_REALIZATIONS_SCHEMA
            || self.version != STANDING_RUNTIME_REALIZATIONS_VERSION
        {
            bail!("standing runtime realizations have an unknown schema or version");
        }
        if self.realizations.is_empty()
            || self.realizations.len() > MAX_STANDING_RUNTIME_REALIZATIONS
        {
            bail!("standing runtime realizations exceed the bounded contract");
        }
        for (key, record) in &self.realizations {
            let (runtime_ref, slot_id) = key
                .split_once('#')
                .context("standing runtime realization key is not `<runtime_ref>#<slot_id>`")?;
            validate_canonical_unsuffixed_ref("standing runtime realization runtime", runtime_ref)?;
            validate_name(slot_id)?;
            if let StandingRuntimeSource::Pinned {
                acceptance_hash,
                manifest_hash,
                qualification_hash,
                product_witness_hash,
                entry_digest,
                generation_digest,
                mount,
                ..
            } = &record.source
            {
                for hash in [
                    acceptance_hash,
                    manifest_hash,
                    qualification_hash,
                    product_witness_hash,
                    entry_digest,
                    generation_digest,
                ] {
                    if !lillux::valid_hash(hash) || hash.bytes().any(|b| b.is_ascii_uppercase()) {
                        bail!("standing runtime realization carries a non-canonical hash");
                    }
                }
                validate_canonical_project_relative_path(mount)?;
            }
        }
        Ok(())
    }

    pub fn to_value(&self) -> anyhow::Result<serde_json::Value> {
        self.validate()?;
        Ok(serde_json::to_value(self)?)
    }

    pub fn from_value(value: &serde_json::Value) -> anyhow::Result<Self> {
        let record: Self = serde_json::from_value(value.clone())
            .map_err(|error| anyhow::anyhow!("invalid standing runtime realizations: {error}"))?;
        record.validate()?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUNTIME: &str = "tool:ryeos/core/runtimes/python/function";

    fn pinned() -> StandingRuntimeRealization {
        StandingRuntimeRealization {
            source: StandingRuntimeSource::Pinned {
                acceptance_hash: "a".repeat(64),
                manifest_hash: "b".repeat(64),
                qualification_hash: "c".repeat(64),
                product_witness_hash: "d".repeat(64),
                entry_digest: "e".repeat(64),
                generation_digest: "f".repeat(64),
                kind: ExternalContentKind::Tree,
                mount_root: ExternalContentMountRoot::ExecutionRuntime,
                mount: "python".to_owned(),
            },
        }
    }

    fn record() -> StandingRuntimeRealizations {
        StandingRuntimeRealizations::new(BTreeMap::from([
            (standing_realization_key(RUNTIME, "python"), pinned()),
            (
                standing_realization_key("tool:ryeos/core/runtimes/python/script", "python"),
                StandingRuntimeRealization {
                    source: StandingRuntimeSource::Host,
                },
            ),
        ]))
        .unwrap()
    }

    #[test]
    fn the_record_round_trips_pinned_and_host_through_its_value() {
        let record = record();
        let back = StandingRuntimeRealizations::from_value(&record.to_value().unwrap()).unwrap();
        assert_eq!(back, record);
        assert_eq!(back.get(RUNTIME, "python"), Some(&pinned()));
        assert_eq!(
            back.get("tool:ryeos/core/runtimes/python/script", "python")
                .unwrap()
                .source,
            StandingRuntimeSource::Host
        );
        assert!(back.get(RUNTIME, "other").is_none());
    }

    #[test]
    fn the_record_is_closed_and_bounded() {
        let mut value = record().to_value().unwrap();
        value["extra"] = serde_json::json!(true);
        assert!(StandingRuntimeRealizations::from_value(&value).is_err());

        let mut value = record().to_value().unwrap();
        value["version"] = serde_json::json!(2);
        assert!(StandingRuntimeRealizations::from_value(&value).is_err());

        assert!(StandingRuntimeRealizations::new(BTreeMap::new()).is_err());

        let mut bad = record();
        bad.realizations.insert("no-separator".to_owned(), pinned());
        assert!(bad.validate().is_err());

        let mut bad = record();
        if let StandingRuntimeSource::Pinned { manifest_hash, .. } = &mut bad
            .realizations
            .get_mut(&standing_realization_key(RUNTIME, "python"))
            .unwrap()
            .source
        {
            *manifest_hash = "not-a-hash".to_owned();
        }
        assert!(bad.validate().is_err());

        let mut bad = record();
        if let StandingRuntimeSource::Pinned {
            generation_digest, ..
        } = &mut bad
            .realizations
            .get_mut(&standing_realization_key(RUNTIME, "python"))
            .unwrap()
            .source
        {
            *generation_digest = "F".repeat(64);
        }
        assert!(bad.validate().is_err());
    }
}
