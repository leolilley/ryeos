//! Explicit authority to issue a finite local native-capacity allowance.
//!
//! This is not a currency account, an execution resource tariff or a factory
//! receipt. The admission producer must verify the installed signed generation,
//! record the allowance once, and durably debit the same account before any
//! native allocation. Parsing this policy performs none of those operations.

use std::sync::Arc;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "native_capacity";
const NATIVE_CONTROL_STORAGE_BYTES: u64 = 65_536;
const MAX_CONNECTIONS_PER_INCARNATION: u64 = 64;

/// Nonfinancial units. In particular, storage or work cannot satisfy USD spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCapacityUnits {
    pub storage_bytes: u64,
    /// Separate allowance for actual host owners/allocator, never native arena credit.
    pub host_control_storage_bytes: u64,
    pub allocator_steps: u64,
    pub connection_tickets: u64,
    pub cleanup_steps: u64,
}

/// Fixed-size refusal usable before a host allocator has been admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeCapacityUnitsRefusal {
    Storage,
    HostControlStorage,
    Work,
    Tickets,
    Cleanup,
    CleanupConsumesWork,
}
impl std::fmt::Display for NativeCapacityUnitsRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Storage => "invalid native storage allowance",
            Self::HostControlStorage => "invalid host control storage allowance",
            Self::Work => "invalid native work allowance",
            Self::Tickets => "invalid native ticket allowance",
            Self::Cleanup => "invalid native cleanup allowance",
            Self::CleanupConsumesWork => "native cleanup consumes work allowance",
        })
    }
}
impl std::error::Error for NativeCapacityUnitsRefusal {}

impl NativeCapacityUnits {
    pub fn validate(&self) -> std::result::Result<(), NativeCapacityUnitsRefusal> {
        for (value, refusal) in [
            (self.storage_bytes, NativeCapacityUnitsRefusal::Storage),
            (
                self.host_control_storage_bytes,
                NativeCapacityUnitsRefusal::HostControlStorage,
            ),
            (self.allocator_steps, NativeCapacityUnitsRefusal::Work),
            (self.connection_tickets, NativeCapacityUnitsRefusal::Tickets),
            (self.cleanup_steps, NativeCapacityUnitsRefusal::Cleanup),
        ] {
            if value == 0 || value > i64::MAX as u64 {
                return Err(refusal);
            }
        }
        if self.cleanup_steps >= self.allocator_steps {
            return Err(NativeCapacityUnitsRefusal::CleanupConsumesWork);
        }
        Ok(())
    }

    pub fn covers(&self, other: &Self) -> bool {
        self.storage_bytes >= other.storage_bytes
            && self.host_control_storage_bytes >= other.host_control_storage_bytes
            && self.allocator_steps >= other.allocator_steps
            && self.connection_tickets >= other.connection_tickets
            && self.cleanup_steps >= other.cleanup_steps
    }
}

/// A bounded request envelope for one actual process incarnation. Its clock is
/// sampled once by the producer before reservation, never reconstructed at Ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeIncarnationEnvelope {
    pub units: NativeCapacityUnits,
    pub maximum_occupancy_ms: u64,
    pub cleanup_occupancy_ms: u64,
    /// How long before the service-window edge the incarnation begins its
    /// planned graceful stop, while service SQL is still admitted. Required:
    /// greater than zero and shorter than the service window.
    pub rollover_drain_margin_ms: u64,
    /// Spent service work that begins the same planned graceful stop as the
    /// time margin: when the work charged to service SQL reaches
    /// `units.allocator_steps - units.cleanup_steps - rollover_work_margin_steps`
    /// the incarnation rolls over instead of running its prepaid work dry.
    /// Schema 7 requires it, greater than zero and smaller than the service
    /// work envelope; schema 6 has no such margin and must not name one, so
    /// an issuance recorded under schema 6 still reads and digests as issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollover_work_margin_steps: Option<u64>,
    /// Original cleanup steps transferred to the outside mapping owner.
    /// Bounds syscall attempts, not a promise that cleanup always succeeds.
    pub host_release_steps: u64,
    /// Original cleanup work retained outside the resident/native graph.
    /// Shares units.cleanup_steps with native work and host release.
    pub outside_cleanup_steps: u64,
}

/// Finite control authority for reconciling interrupted capacity records.
/// Separate from native incarnation credit: recovery never maps a new region
/// or refunds the predecessor's consumption. The account durably burns one
/// attempt before repair and retains its original clock/counters on retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeRecoveryEnvelope {
    pub maximum_attempts: u64,
    pub work_per_attempt: u64,
    pub control_storage_bytes: u64,
    pub maximum_duration_ms: u64,
}

impl NativeRecoveryEnvelope {
    pub fn validate(&self) -> std::result::Result<(), NativeCapacityPolicyRefusal> {
        // Structural bounds only. The real account producer checks its actual
        // record/namespace/publication/descriptor quote before any mutation.
        for value in [
            self.maximum_attempts,
            self.work_per_attempt,
            self.control_storage_bytes,
        ] {
            if value == 0 || value > i64::MAX as u64 {
                return Err(NativeCapacityPolicyRefusal::Recovery);
            }
        }
        if self.maximum_duration_ms == 0
            || self.maximum_duration_ms.checked_mul(1_000_000).is_none()
        {
            return Err(NativeCapacityPolicyRefusal::Recovery);
        }
        if self
            .maximum_attempts
            .checked_mul(self.work_per_attempt)
            .is_none()
            || self
                .maximum_attempts
                .checked_mul(self.control_storage_bytes)
                .is_none()
        {
            return Err(NativeCapacityPolicyRefusal::Recovery);
        }
        Ok(())
    }
}

/// Which epoch renewals the signed policy pre-authorises. Each epoch is a
/// fresh allowance and fresh recovery attempts for the same issuance; nothing
/// in an earlier epoch is ever refunded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeRenewalEnvelope {
    /// A settled orderly rollover opens the next epoch by itself.
    pub at_orderly_rollover: bool,
    /// `ryeos node capacity reissue` may open the next epoch on a stopped node.
    pub operator_reissue: bool,
    /// Highest epoch number that may ever be opened; `null` is unbounded.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub maximum_epochs: Option<u64>,
}

/// A present key whose value may be `null`. The key itself stays required:
/// an absent renewal bound is not a silent "unbounded".
fn deserialize_required_nullable<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

impl NativeRenewalEnvelope {
    pub fn validate(&self) -> std::result::Result<(), NativeCapacityPolicyRefusal> {
        // The booleans are independent of the bound: `maximum_epochs: 1` with
        // both paths disabled is a legitimate "one epoch, ever" statement.
        if let Some(bound) = self.maximum_epochs
            && (bound == 0 || bound > i64::MAX as u64)
        {
            return Err(NativeCapacityPolicyRefusal::Renewal);
        }
        Ok(())
    }
}

/// Fixed refusals retained by the pre-allocation admission owner. These
/// validate shape only; a parsed policy is not authentication or funding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeCapacityPolicyRefusal {
    Schema,
    IssuanceNonce,
    Units(NativeCapacityUnitsRefusal),
    ControlStorage,
    Tickets,
    OccupancyInterval,
    OccupancyOverflow,
    Allowance,
    Recovery,
    RolloverMargin,
    RolloverWorkMargin,
    Renewal,
}
impl std::fmt::Display for NativeCapacityPolicyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Units(error) => std::fmt::Display::fmt(error, f),
            _ => f.write_str(match self {
                Self::Schema => "native capacity policy schema is not current",
                Self::IssuanceNonce => "native capacity issuance nonce is not canonical lowercase hex",
                Self::ControlStorage => "native storage omits control storage",
                Self::Tickets => "native ticket envelope exceeds the supported factory",
                Self::OccupancyInterval => "native service/cleanup interval is invalid",
                Self::OccupancyOverflow => "native occupancy overflows nanoseconds",
                Self::Allowance => "native account allowance cannot fund the incarnation",
                Self::Recovery => "capacity recovery allowance is invalid or overflows",
                Self::RolloverMargin => "native rollover drain margin must be positive and shorter than the service window",
                Self::RolloverWorkMargin => "native rollover work margin must be positive and smaller than the service work envelope",
                Self::Renewal => "native capacity renewal bound must be absent or a positive epoch count",
                Self::Units(_) => unreachable!(),
            }),
        }
    }
}
impl std::error::Error for NativeCapacityPolicyRefusal {}
impl From<NativeCapacityUnitsRefusal> for NativeCapacityPolicyRefusal {
    fn from(error: NativeCapacityUnitsRefusal) -> Self {
        Self::Units(error)
    }
}
impl NativeIncarnationEnvelope {
    pub fn validate(&self) -> std::result::Result<(), NativeCapacityPolicyRefusal> {
        self.units.validate()?;
        if self.units.storage_bytes <= NATIVE_CONTROL_STORAGE_BYTES {
            return Err(NativeCapacityPolicyRefusal::ControlStorage);
        }
        if self.units.connection_tickets > MAX_CONNECTIONS_PER_INCARNATION {
            return Err(NativeCapacityPolicyRefusal::Tickets);
        }
        if self.host_release_steps < 2
            || self.outside_cleanup_steps == 0
            || self
                .host_release_steps
                .checked_add(self.outside_cleanup_steps)
                .is_none_or(|outside| outside >= self.units.cleanup_steps)
        {
            return Err(NativeCapacityPolicyRefusal::Units(
                NativeCapacityUnitsRefusal::Cleanup,
            ));
        }
        if self.cleanup_occupancy_ms == 0 || self.cleanup_occupancy_ms >= self.maximum_occupancy_ms
        {
            return Err(NativeCapacityPolicyRefusal::OccupancyInterval);
        }
        if self.maximum_occupancy_ms.checked_mul(1_000_000).is_none() {
            return Err(NativeCapacityPolicyRefusal::OccupancyOverflow);
        }
        if self.rollover_drain_margin_ms == 0
            || self.rollover_drain_margin_ms
                >= self.maximum_occupancy_ms - self.cleanup_occupancy_ms
        {
            return Err(NativeCapacityPolicyRefusal::RolloverMargin);
        }
        // Validated units guarantee cleanup_steps < allocator_steps. Whether
        // the margin may be absent is the policy schema's decision.
        if let Some(margin) = self.rollover_work_margin_steps
            && (margin == 0 || margin >= self.units.allocator_steps - self.units.cleanup_steps)
        {
            return Err(NativeCapacityPolicyRefusal::RolloverWorkMargin);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeNativeCapacityPolicy {
    pub schema: u32,
    /// Explicit issuance nonce, scoped to the actual node signer and root.
    /// Policy refresh cannot mint another copy of this allowance. Changing its
    /// dimensions under the same nonce must refuse, even after completion.
    pub issuance_nonce: String,
    pub allowance: NativeCapacityUnits,
    pub incarnation: NativeIncarnationEnvelope,
    pub recovery: NativeRecoveryEnvelope,
    pub renewal: NativeRenewalEnvelope,
}

impl NodeNativeCapacityPolicy {
    pub fn validate(&self) -> std::result::Result<(), NativeCapacityPolicyRefusal> {
        if !matches!(self.schema, 6 | 7) {
            return Err(NativeCapacityPolicyRefusal::Schema);
        }
        // Schema 7 added the work margin; a schema 6 policy that names one, or
        // a schema 7 policy without one, is not the policy its schema says.
        if (self.schema == 7) != self.incarnation.rollover_work_margin_steps.is_some() {
            return Err(NativeCapacityPolicyRefusal::RolloverWorkMargin);
        }
        if self.issuance_nonce.len() != 32
            || !self
                .issuance_nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(NativeCapacityPolicyRefusal::IssuanceNonce);
        }
        self.allowance.validate()?;
        self.incarnation.validate()?;
        self.recovery.validate()?;
        self.renewal.validate()?;
        if !self.allowance.covers(&self.incarnation.units) {
            return Err(NativeCapacityPolicyRefusal::Allowance);
        }
        Ok(())
    }
}

impl TypedNodePolicy for NodeNativeCapacityPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct NodeNativeCapacityPolicySection;

impl NodePolicySection for NodeNativeCapacityPolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[6, 7]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> Result<Arc<dyn ErasedNodePolicy>> {
        let policy: NodeNativeCapacityPolicy = serde_json::from_value(body.clone())
            .context("parse explicit node native-capacity authority")?;
        policy.validate()?;
        Ok(Arc::new(policy))
    }
}

/// The body as this section's current schema, or `None`.
fn read_current(body: &Value) -> Option<NodeNativeCapacityPolicy> {
    serde_json::from_value::<NodeNativeCapacityPolicy>(body.clone())
        .ok()
        .filter(|policy| matches!(policy.schema, 6 | 7))
}

/// Whether `body` reads as a current schema of this section.
pub fn parses(body: &Value) -> bool {
    read_current(body).is_some()
}

/// The body of a section that issues no allowance: every unit, step,
/// duration and attempt is zero, no renewal path is open and no further epoch
/// may open. It is the base a section absent from a node is judged against,
/// not a body a node can run with.
pub fn grants_nothing() -> Value {
    let units = serde_json::json!({
        "storage_bytes": 0,
        "host_control_storage_bytes": 0,
        "allocator_steps": 0,
        "connection_tickets": 0,
        "cleanup_steps": 0
    });
    serde_json::json!({
        "schema": 7,
        "issuance_nonce": "",
        "allowance": units,
        "incarnation": {
            "units": units,
            "maximum_occupancy_ms": 0,
            "cleanup_occupancy_ms": 0,
            "rollover_drain_margin_ms": 0,
            "rollover_work_margin_steps": 0,
            "host_release_steps": 0,
            "outside_cleanup_steps": 0
        },
        "recovery": {
            "maximum_attempts": 0,
            "work_per_attempt": 0,
            "control_storage_bytes": 0,
            "maximum_duration_ms": 0
        },
        "renewal": {
            "at_orderly_rollover": false,
            "operator_reissue": false,
            "maximum_epochs": 0
        }
    })
}

fn units_widen(base: &NativeCapacityUnits, candidate: &NativeCapacityUnits) -> bool {
    let NativeCapacityUnits {
        storage_bytes: base_storage,
        host_control_storage_bytes: base_host_control,
        allocator_steps: base_steps,
        connection_tickets: base_tickets,
        cleanup_steps: base_cleanup,
    } = base;
    let NativeCapacityUnits {
        storage_bytes,
        host_control_storage_bytes,
        allocator_steps,
        connection_tickets,
        cleanup_steps,
    } = candidate;
    storage_bytes > base_storage
        || host_control_storage_bytes > base_host_control
        || allocator_steps > base_steps
        || connection_tickets > base_tickets
        || cleanup_steps > base_cleanup
}

/// Whether `candidate` allows more than `base`: any unit of the allowance or
/// of an incarnation raised, a longer occupancy or cleanup occupancy, more
/// host-release or outside-cleanup steps, any recovery bound raised, a
/// renewal path opened, a higher epoch bound (or none, where there was one),
/// or another issuance nonce, which issues a new allowance. A body that does
/// not read as a current schema of this section is judged wider; [`parses`]
/// tells that case apart.
pub fn widens(base: &Value, candidate: &Value) -> bool {
    let (Some(base), Some(candidate)) = (read_current(base), read_current(candidate)) else {
        return true;
    };
    // Every field of the policy and of each nested struct is named, so a
    // field added later is a compile error here until it is given a rule or
    // stated to grant nothing.
    let NodeNativeCapacityPolicy {
        // Both current schemas are read; the number grants nothing.
        schema: _,
        issuance_nonce: base_nonce,
        allowance: base_allowance,
        incarnation: base_incarnation,
        recovery: base_recovery,
        renewal: base_renewal,
    } = &base;
    let NodeNativeCapacityPolicy {
        schema: _,
        issuance_nonce,
        allowance,
        incarnation,
        recovery,
        renewal,
    } = &candidate;
    let NativeIncarnationEnvelope {
        units: base_units,
        maximum_occupancy_ms: base_occupancy,
        cleanup_occupancy_ms: base_cleanup_occupancy,
        // A margin moves when a planned rollover begins; it adds no
        // allowance.
        rollover_drain_margin_ms: _,
        rollover_work_margin_steps: _,
        host_release_steps: base_host_release,
        outside_cleanup_steps: base_outside_cleanup,
    } = base_incarnation;
    let NativeIncarnationEnvelope {
        units,
        maximum_occupancy_ms,
        cleanup_occupancy_ms,
        rollover_drain_margin_ms: _,
        rollover_work_margin_steps: _,
        host_release_steps,
        outside_cleanup_steps,
    } = incarnation;
    let NativeRecoveryEnvelope {
        maximum_attempts: base_attempts,
        work_per_attempt: base_work,
        control_storage_bytes: base_control_storage,
        maximum_duration_ms: base_duration,
    } = base_recovery;
    let NativeRecoveryEnvelope {
        maximum_attempts,
        work_per_attempt,
        control_storage_bytes,
        maximum_duration_ms,
    } = recovery;
    let NativeRenewalEnvelope {
        at_orderly_rollover: base_at_rollover,
        operator_reissue: base_reissue,
        maximum_epochs: base_epochs,
    } = base_renewal;
    let NativeRenewalEnvelope {
        at_orderly_rollover,
        operator_reissue,
        maximum_epochs,
    } = renewal;
    // Another issuance nonce issues a new allowance. `None` epochs is
    // unbounded: removing the bound widens.
    let epochs_widen = match (base_epochs, maximum_epochs) {
        (_, None) => base_epochs.is_some(),
        (None, Some(_)) => false,
        (Some(base), Some(candidate)) => candidate > base,
    };
    issuance_nonce != base_nonce
        || units_widen(base_allowance, allowance)
        || units_widen(base_units, units)
        || maximum_occupancy_ms > base_occupancy
        || cleanup_occupancy_ms > base_cleanup_occupancy
        || host_release_steps > base_host_release
        || outside_cleanup_steps > base_outside_cleanup
        || maximum_attempts > base_attempts
        || work_per_attempt > base_work
        || control_storage_bytes > base_control_storage
        || maximum_duration_ms > base_duration
        || (*at_orderly_rollover && !base_at_rollover)
        || (*operator_reissue && !base_reissue)
        || epochs_widen
}

#[cfg(test)]
mod outside_cleanup_tests {
    use super::*;

    fn policy() -> NodeNativeCapacityPolicy {
        let units = NativeCapacityUnits {
            storage_bytes: 67_108_864,
            host_control_storage_bytes: 1_048_576,
            allocator_steps: 20_000_000,
            connection_tickets: 64,
            cleanup_steps: 300_000,
        };
        NodeNativeCapacityPolicy {
            schema: 7,
            issuance_nonce: "a".repeat(32),
            allowance: units,
            incarnation: NativeIncarnationEnvelope {
                units,
                maximum_occupancy_ms: 7_200_000,
                cleanup_occupancy_ms: 120_000,
                rollover_drain_margin_ms: 90_000,
                rollover_work_margin_steps: Some(2_000_000),
                host_release_steps: 64,
                outside_cleanup_steps: 32_768,
            },
            recovery: NativeRecoveryEnvelope {
                maximum_attempts: 32,
                work_per_attempt: 65_536,
                control_storage_bytes: 262_144,
                maximum_duration_ms: 120_000,
            },
            renewal: NativeRenewalEnvelope {
                at_orderly_rollover: true,
                operator_reissue: true,
                maximum_epochs: None,
            },
        }
    }

    #[test]
    fn explicit_outside_split_preserves_native_work_and_refuses_exhausted_total() {
        let mut policy = policy();
        policy.validate().unwrap();
        policy.incarnation.outside_cleanup_steps = 0;
        assert!(policy.validate().is_err());
        policy.incarnation.outside_cleanup_steps = policy.incarnation.units.cleanup_steps - 64;
        assert!(policy.validate().is_err());
        policy.incarnation.outside_cleanup_steps = u64::MAX;
        assert!(policy.validate().is_err());
    }

    #[test]
    fn every_shipped_profile_carries_a_valid_rollover_work_margin() {
        let profiles = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/.ryeos/node/init/profiles");
        let mut checked = 0;
        for entry in std::fs::read_dir(&profiles).expect("init profiles directory") {
            let path = entry.expect("profile entry").path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("yaml") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("profile text");
            let profile: serde_json::Value = serde_yaml::from_str(&text).expect("profile YAML");
            let Some(document) = profile.pointer("/policies/native_capacity") else {
                continue;
            };
            let policy: NodeNativeCapacityPolicy =
                serde_json::from_value(document.clone()).expect("native capacity policy");
            policy
                .validate()
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            checked += 1;
        }
        assert!(
            checked > 0,
            "no shipped profile carries a native capacity policy"
        );
    }

    #[test]
    fn rollover_work_margin_is_required_by_schema_7_and_bounded_by_the_service_work_envelope() {
        let mut policy = policy();
        policy.validate().unwrap();
        let mut encoded = serde_json::to_value(&policy).unwrap();
        encoded["incarnation"]
            .as_object_mut()
            .unwrap()
            .remove("rollover_work_margin_steps");
        let without = serde_json::from_value::<NodeNativeCapacityPolicy>(encoded).unwrap();
        assert_eq!(without.incarnation.rollover_work_margin_steps, None);
        assert_eq!(
            without.validate(),
            Err(NativeCapacityPolicyRefusal::RolloverWorkMargin)
        );
        policy.incarnation.rollover_work_margin_steps = Some(0);
        assert_eq!(
            policy.validate(),
            Err(NativeCapacityPolicyRefusal::RolloverWorkMargin)
        );
        let envelope =
            policy.incarnation.units.allocator_steps - policy.incarnation.units.cleanup_steps;
        policy.incarnation.rollover_work_margin_steps = Some(envelope);
        assert_eq!(
            policy.validate(),
            Err(NativeCapacityPolicyRefusal::RolloverWorkMargin)
        );
        policy.incarnation.rollover_work_margin_steps = Some(envelope - 1);
        policy.validate().unwrap();
    }

    #[test]
    fn schema_6_has_no_work_margin_and_still_reads_as_issued() {
        let mut issued = policy();
        issued.schema = 6;
        issued.incarnation.rollover_work_margin_steps = None;
        issued.validate().unwrap();
        // The serialized form carries no margin key, so an issuance recorded
        // before the margin existed canonicalizes and digests unchanged.
        let encoded = serde_json::to_value(&issued).unwrap();
        assert!(
            encoded["incarnation"]
                .get("rollover_work_margin_steps")
                .is_none()
        );
        assert_eq!(
            serde_json::from_value::<NodeNativeCapacityPolicy>(encoded).unwrap(),
            issued
        );
        issued.incarnation.rollover_work_margin_steps = Some(1);
        assert_eq!(
            issued.validate(),
            Err(NativeCapacityPolicyRefusal::RolloverWorkMargin)
        );
    }

    #[test]
    fn outside_split_is_required_and_previous_schema_is_refused() {
        let mut policy = policy();
        let mut encoded = serde_json::to_value(&policy).unwrap();
        encoded["incarnation"]
            .as_object_mut()
            .unwrap()
            .remove("outside_cleanup_steps");
        assert!(serde_json::from_value::<NodeNativeCapacityPolicy>(encoded).is_err());
        policy.schema = 5;
        assert!(policy.validate().is_err());
        policy.schema = 7;
        let mut unrenewed = serde_json::to_value(&policy).unwrap();
        unrenewed.as_object_mut().unwrap().remove("renewal");
        assert!(serde_json::from_value::<NodeNativeCapacityPolicy>(unrenewed).is_err());
        policy.renewal.maximum_epochs = Some(0);
        assert_eq!(policy.validate(), Err(NativeCapacityPolicyRefusal::Renewal));
    }

    #[test]
    fn renewal_bound_is_required_nullable_data_independent_of_the_paths() {
        let mut policy = policy();
        let mut absent_bound = serde_json::to_value(&policy).unwrap();
        absent_bound["renewal"]
            .as_object_mut()
            .unwrap()
            .remove("maximum_epochs");
        assert!(serde_json::from_value::<NodeNativeCapacityPolicy>(absent_bound).is_err());
        let mut null_bound = serde_json::to_value(&policy).unwrap();
        null_bound["renewal"]["maximum_epochs"] = serde_json::Value::Null;
        let parsed = serde_json::from_value::<NodeNativeCapacityPolicy>(null_bound).unwrap();
        assert_eq!(parsed.renewal.maximum_epochs, None);
        parsed.validate().unwrap();
        policy.renewal = NativeRenewalEnvelope {
            at_orderly_rollover: false,
            operator_reissue: false,
            maximum_epochs: Some(1),
        };
        policy.validate().unwrap();
        policy.renewal.maximum_epochs = Some(i64::MAX as u64 + 1);
        assert_eq!(policy.validate(), Err(NativeCapacityPolicyRefusal::Renewal));
    }

    #[test]
    fn recovery_is_explicit_finite_and_independent_of_exhausted_native_credit() {
        let mut policy = policy();
        policy.validate().unwrap();
        assert_eq!(policy.allowance, policy.incarnation.units);
        let mut encoded = serde_json::to_value(&policy).unwrap();
        encoded.as_object_mut().unwrap().remove("recovery");
        assert!(serde_json::from_value::<NodeNativeCapacityPolicy>(encoded).is_err());
        for field in [
            "maximum_attempts",
            "work_per_attempt",
            "control_storage_bytes",
            "maximum_duration_ms",
        ] {
            let mut invalid = serde_json::to_value(&policy).unwrap();
            invalid["recovery"][field] = 0.into();
            assert!(
                serde_json::from_value::<NodeNativeCapacityPolicy>(invalid)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        policy.recovery.maximum_attempts = i64::MAX as u64;
        assert!(policy.validate().is_err());
    }
}

#[cfg(test)]
mod judge_tests {
    use super::*;
    use serde_json::json;

    fn current() -> Value {
        let units = json!({
            "storage_bytes": 67_108_864,
            "host_control_storage_bytes": 1_048_576,
            "allocator_steps": 20_000_000,
            "connection_tickets": 64,
            "cleanup_steps": 300_000
        });
        json!({
            "schema": 7,
            "issuance_nonce": "a".repeat(32),
            "allowance": units,
            "incarnation": {
                "units": units,
                "maximum_occupancy_ms": 7_200_000,
                "cleanup_occupancy_ms": 120_000,
                "rollover_drain_margin_ms": 90_000,
                "rollover_work_margin_steps": 2_000_000,
                "host_release_steps": 64,
                "outside_cleanup_steps": 32_768
            },
            "recovery": {
                "maximum_attempts": 32,
                "work_per_attempt": 65_536,
                "control_storage_bytes": 262_144,
                "maximum_duration_ms": 120_000
            },
            "renewal": {
                "at_orderly_rollover": false,
                "operator_reissue": false,
                "maximum_epochs": 4
            }
        })
    }

    fn with(pointer: &str, value: Value) -> Value {
        let mut body = current();
        *body.pointer_mut(pointer).unwrap() = value;
        body
    }

    #[test]
    fn a_raised_unit_or_amount_is_wider() {
        for (what, pointer, value) in [
            (
                "allowance storage",
                "/allowance/storage_bytes",
                json!(67_108_865),
            ),
            (
                "allowance host control",
                "/allowance/host_control_storage_bytes",
                json!(1_048_577),
            ),
            (
                "allowance steps",
                "/allowance/allocator_steps",
                json!(20_000_001),
            ),
            (
                "allowance tickets",
                "/allowance/connection_tickets",
                json!(65),
            ),
            (
                "allowance cleanup",
                "/allowance/cleanup_steps",
                json!(300_001),
            ),
            (
                "incarnation storage",
                "/incarnation/units/storage_bytes",
                json!(67_108_865),
            ),
            (
                "incarnation steps",
                "/incarnation/units/allocator_steps",
                json!(20_000_001),
            ),
            (
                "occupancy",
                "/incarnation/maximum_occupancy_ms",
                json!(7_200_001),
            ),
            (
                "cleanup occupancy",
                "/incarnation/cleanup_occupancy_ms",
                json!(120_001),
            ),
            ("host release", "/incarnation/host_release_steps", json!(65)),
            (
                "outside cleanup",
                "/incarnation/outside_cleanup_steps",
                json!(32_769),
            ),
            ("recovery attempts", "/recovery/maximum_attempts", json!(33)),
            ("recovery work", "/recovery/work_per_attempt", json!(65_537)),
            (
                "recovery storage",
                "/recovery/control_storage_bytes",
                json!(262_145),
            ),
            (
                "recovery duration",
                "/recovery/maximum_duration_ms",
                json!(120_001),
            ),
            (
                "rollover renewal opened",
                "/renewal/at_orderly_rollover",
                json!(true),
            ),
            ("reissue opened", "/renewal/operator_reissue", json!(true)),
            ("epochs raised", "/renewal/maximum_epochs", json!(5)),
            ("epochs unbounded", "/renewal/maximum_epochs", Value::Null),
            ("new issuance", "/issuance_nonce", json!("b".repeat(32))),
        ] {
            let candidate = with(pointer, value);
            assert!(super::parses(&candidate), "{what}");
            assert!(super::widens(&current(), &candidate), "{what}");
        }
    }

    #[test]
    fn a_lowered_amount_is_not_wider() {
        for (what, pointer, value) in [
            ("allowance storage", "/allowance/storage_bytes", json!(1)),
            (
                "incarnation steps",
                "/incarnation/units/allocator_steps",
                json!(1),
            ),
            ("occupancy", "/incarnation/maximum_occupancy_ms", json!(1)),
            ("recovery attempts", "/recovery/maximum_attempts", json!(1)),
            ("epochs lowered", "/renewal/maximum_epochs", json!(1)),
            (
                "margins are not allowances",
                "/incarnation/rollover_drain_margin_ms",
                json!(900_000),
            ),
        ] {
            assert!(!super::widens(&current(), &with(pointer, value)), "{what}");
        }
        let unbounded = with("/renewal/maximum_epochs", Value::Null);
        assert!(!super::widens(&unbounded, &current()));
        assert!(!super::widens(&unbounded, &unbounded));
    }

    #[test]
    fn a_same_native_capacity_body_is_not_wider() {
        assert!(!super::widens(&current(), &current()));
        assert!(!super::widens(
            &super::grants_nothing(),
            &super::grants_nothing()
        ));
    }

    #[test]
    fn schema_6_and_7_both_read_and_other_schemas_do_not() {
        let mut six = current();
        six["schema"] = json!(6);
        six["incarnation"]
            .as_object_mut()
            .unwrap()
            .remove("rollover_work_margin_steps");
        assert!(super::parses(&six));
        assert!(!super::widens(&six, &six));
        assert!(!super::parses(&with("/schema", json!(5))));
    }

    #[test]
    fn an_unparsable_native_capacity_body_is_not_judged() {
        let mut missing = current();
        missing.as_object_mut().unwrap().remove("renewal");
        for unparsable in [json!({"schema": 7}), with("/schema", json!(8)), missing] {
            assert!(!super::parses(&unparsable));
            assert!(super::widens(&super::grants_nothing(), &unparsable));
        }
        assert!(super::parses(&super::grants_nothing()));
    }

    #[test]
    fn a_new_native_capacity_section_is_judged_against_an_empty_base() {
        assert!(super::widens(&super::grants_nothing(), &current()));
    }
}
