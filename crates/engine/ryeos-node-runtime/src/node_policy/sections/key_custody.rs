//! Node-owned statement of which key storage satisfies each key role and
//! workload.
//!
//! A host offers some mix of four storage mechanisms, and none is required of
//! it: a host with no secure chip is not refused, it simply cannot satisfy a
//! role that needs one. This section is where signed policy says, per key
//! role and per named workload, which of the mechanisms are enough. The
//! mechanisms are the closed set [`StorageClass`]; which classes satisfy a
//! role is only data in the signed section. Nothing here ranks the classes.
//!
//! - `hardware_sealed`: the key can only be unsealed by this host's secure
//!   hardware.
//! - `operator_unlocked`: a person supplies the secret that unlocks the key.
//! - `platform_held`: the key is stored encrypted on the node's volume and
//!   the secret that unlocks it lives in the host platform's secret store,
//!   readable by the platform, its dashboard users and code in the container.
//! - `memory_only`: the key exists only in the running process.
//!
//! The shipped default accepts `platform_held` for a node's own keys and
//! for the operator's key on every profile but the official publisher's
//! release authority, and never for the publisher keys, nor for the key of the
//! official publisher. Whether the operator's key may be platform held is only
//! data in this section (the operator row of `roles`); the one thing code
//! refuses for it is `memory_only`.
//!
//! The section also states, as the required `operator_recovery` field, which
//! keys of the operator's pinned principal record may perform operator
//! recovery. It is written as one of:
//!
//! - `operator_recovery: any_active_record_key`: any key Active in the record.
//! - `operator_recovery: {keys: [fp:<64 lowercase hex>, ...]}`: only the
//!   named keys (non-empty, no duplicates).
//! - `operator_recovery: none`: no key may.
//!
//! There is no default: a policy that omits it is refused.
//!
//! The section only states need. The host's discovery of what it achieved is
//! separate; [`KeyCustodyPolicy::judge`] compares the two and names every
//! role or workload whose need is unmet as [`KeyCustodyBelowPolicy`], so
//! start and doctor refuse exactly those and nothing else.

use std::collections::BTreeMap;
use std::sync::Arc;

use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "key_custody";
pub const CURRENT_SCHEMA: u32 = 1;

/// Most workloads one policy may name.
pub const MAX_WORKLOADS: usize = 64;
/// Longest workload name.
pub const MAX_WORKLOAD_NAME_BYTES: usize = 64;

/// The refusal code of a role or workload whose need the host cannot meet.
pub const BELOW_POLICY_CODE: &str = "key_custody_below_policy";

/// How a key is stored. A closed set of mechanisms; which of them is enough
/// for a role is policy data, never decided here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageClass {
    HardwareSealed,
    OperatorUnlocked,
    PlatformHeld,
    MemoryOnly,
}

impl StorageClass {
    pub const ALL: [StorageClass; 4] = [
        StorageClass::HardwareSealed,
        StorageClass::OperatorUnlocked,
        StorageClass::PlatformHeld,
        StorageClass::MemoryOnly,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            StorageClass::HardwareSealed => "hardware_sealed",
            StorageClass::OperatorUnlocked => "operator_unlocked",
            StorageClass::PlatformHeld => "platform_held",
            StorageClass::MemoryOnly => "memory_only",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|class| class.as_str() == name)
    }
}

/// A key the node, or a person using it, holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRole {
    /// The node's own identity key.
    Identity,
    /// The key the node's vault is sealed to.
    Vault,
    /// The node's authoring key.
    Authoring,
    /// A publisher's own signing key.
    Publisher,
    /// The operator's key.
    Operator,
    /// The key of the official publisher.
    OfficialPublisher,
}

impl KeyRole {
    pub const ALL: [KeyRole; 6] = [
        KeyRole::Identity,
        KeyRole::Vault,
        KeyRole::Authoring,
        KeyRole::Publisher,
        KeyRole::Operator,
        KeyRole::OfficialPublisher,
    ];

    /// The classes no policy may accept for this role, whatever the signed
    /// data says: a publisher's key and the official publisher's key never
    /// accept platform-held or memory-only storage, and the operator's key
    /// never accepts memory-only storage. Whether the operator's key may be
    /// platform held is a choice the signed policy makes.
    fn forbidden_classes(self) -> &'static [StorageClass] {
        match self {
            KeyRole::Publisher | KeyRole::OfficialPublisher => &FORBIDDEN_FOR_PUBLISHER_ROLES,
            KeyRole::Operator => &FORBIDDEN_FOR_OPERATOR,
            KeyRole::Identity | KeyRole::Vault | KeyRole::Authoring => &[],
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            KeyRole::Identity => "identity",
            KeyRole::Vault => "vault",
            KeyRole::Authoring => "authoring",
            KeyRole::Publisher => "publisher",
            KeyRole::Operator => "operator",
            KeyRole::OfficialPublisher => "official_publisher",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.as_str() == name)
    }
}

/// Classes no policy may accept for a publisher's key or the official
/// publisher's: the parse refuses them whatever the signed data says.
const FORBIDDEN_FOR_PUBLISHER_ROLES: [StorageClass; 2] =
    [StorageClass::PlatformHeld, StorageClass::MemoryOnly];

/// The class no policy may accept for the operator's key.
const FORBIDDEN_FOR_OPERATOR: [StorageClass; 1] = [StorageClass::MemoryOnly];

/// Which keys of the operator's pinned principal record may perform operator
/// recovery. Serialized externally tagged: `"none"`,
/// `"any_active_record_key"` or `{"keys": [...]}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum OperatorRecovery {
    /// No key may.
    #[serde(rename = "none")]
    Nobody,
    /// Only the named keys, as canonical `fp:<64 lowercase hex>`.
    #[serde(rename = "keys")]
    Keys(BTreeSet<String>),
    /// Any key Active in the operator's pinned principal record.
    #[serde(rename = "any_active_record_key")]
    AnyActiveRecordKey,
}

impl OperatorRecovery {
    /// Position in the order none < keys < any_active_record_key.
    fn breadth(&self) -> u8 {
        match self {
            OperatorRecovery::Nobody => 0,
            OperatorRecovery::Keys(_) => 1,
            OperatorRecovery::AnyActiveRecordKey => 2,
        }
    }

    /// Whether `self` lets more keys recover than `base`: a broader form, or
    /// a named set holding a fingerprint the base set does not.
    fn wider_than(&self, base: &OperatorRecovery) -> bool {
        match (self, base) {
            (OperatorRecovery::Keys(candidate), OperatorRecovery::Keys(base)) => {
                !candidate.is_subset(base)
            }
            _ => self.breadth() > base.breadth(),
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawOperatorRecovery {
    None,
    AnyActiveRecordKey,
    Keys(Vec<String>),
}

fn canonical_fingerprint(text: &str) -> bool {
    text.strip_prefix("fp:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// Why a section body is not a valid `key_custody` policy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyCustodyPolicyError {
    #[error("key_custody_policy_shape: {0}")]
    Shape(String),
    #[error("key_custody_schema_not_current: schema {found}, this build reads {CURRENT_SCHEMA}")]
    SchemaNotCurrent { found: u64 },
    #[error("key_custody_unknown_role: `{role}`")]
    UnknownRole { role: String },
    #[error("key_custody_role_missing: `{role}` is not listed")]
    RoleMissing { role: &'static str },
    #[error("key_custody_unknown_class: `{class}` for `{subject}`")]
    UnknownClass { subject: String, class: String },
    #[error("key_custody_class_forbidden_for_role: `{class}` for `{role}`")]
    ClassForbiddenForRole {
        role: &'static str,
        class: &'static str,
    },
    #[error("key_custody_duplicate_class: `{class}` for `{subject}`")]
    DuplicateClass {
        subject: String,
        class: &'static str,
    },
    #[error("key_custody_workload_name_invalid: `{name}`")]
    WorkloadNameInvalid { name: String },
    #[error("key_custody_too_many_workloads: more than {MAX_WORKLOADS}")]
    TooManyWorkloads,
    #[error("key_custody_operator_recovery_missing: `operator_recovery` is not stated")]
    OperatorRecoveryMissing,
    #[error("key_custody_operator_recovery_keys_empty: `keys` lists no fingerprint")]
    OperatorRecoveryKeysEmpty,
    #[error("key_custody_operator_recovery_key_invalid: `{key}` is not `fp:<64 lowercase hex>`")]
    OperatorRecoveryKeyInvalid { key: String },
    #[error("key_custody_operator_recovery_key_duplicate: `{key}` is listed twice")]
    OperatorRecoveryKeyDuplicate { key: String },
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    schema: u64,
    roles: BTreeMap<String, Vec<String>>,
    workloads: BTreeMap<String, Vec<String>>,
    /// No serde default: an absent field reads as `None` and is refused as
    /// missing.
    operator_recovery: Option<RawOperatorRecovery>,
}

/// The classes that satisfy each key role and each named workload.
///
/// A list may be empty: nothing satisfies it, so that role or workload is
/// refused wherever it is judged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyCustodyPolicy {
    pub schema: u32,
    /// Every role is listed.
    pub roles: BTreeMap<KeyRole, Vec<StorageClass>>,
    /// A workload not listed declares no need and is never refused here.
    pub workloads: BTreeMap<String, Vec<StorageClass>>,
    /// Which keys of the operator's pinned principal record may perform
    /// operator recovery.
    pub operator_recovery: OperatorRecovery,
}

fn parse_classes(
    subject: &str,
    names: &[String],
) -> Result<Vec<StorageClass>, KeyCustodyPolicyError> {
    let mut classes: Vec<StorageClass> = Vec::with_capacity(names.len());
    for name in names {
        let class =
            StorageClass::from_name(name).ok_or_else(|| KeyCustodyPolicyError::UnknownClass {
                subject: subject.to_owned(),
                class: name.clone(),
            })?;
        if classes.contains(&class) {
            return Err(KeyCustodyPolicyError::DuplicateClass {
                subject: subject.to_owned(),
                class: class.as_str(),
            });
        }
        classes.push(class);
    }
    Ok(classes)
}

fn canonical_workload_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_WORKLOAD_NAME_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
}

impl KeyCustodyPolicy {
    /// Read a section body: current schema, every role listed, no unknown
    /// role, class or field.
    pub fn from_value(body: &Value) -> Result<Self, KeyCustodyPolicyError> {
        let raw: RawPolicy = serde_json::from_value(body.clone())
            .map_err(|error| KeyCustodyPolicyError::Shape(error.to_string()))?;
        if raw.schema != u64::from(CURRENT_SCHEMA) {
            return Err(KeyCustodyPolicyError::SchemaNotCurrent { found: raw.schema });
        }
        let mut roles = BTreeMap::new();
        for (name, classes) in &raw.roles {
            let role = KeyRole::from_name(name)
                .ok_or_else(|| KeyCustodyPolicyError::UnknownRole { role: name.clone() })?;
            let classes = parse_classes(name, classes)?;
            if let Some(class) = classes
                .iter()
                .find(|class| role.forbidden_classes().contains(class))
            {
                return Err(KeyCustodyPolicyError::ClassForbiddenForRole {
                    role: role.as_str(),
                    class: class.as_str(),
                });
            }
            roles.insert(role, classes);
        }
        for role in KeyRole::ALL {
            if !roles.contains_key(&role) {
                return Err(KeyCustodyPolicyError::RoleMissing {
                    role: role.as_str(),
                });
            }
        }
        if raw.workloads.len() > MAX_WORKLOADS {
            return Err(KeyCustodyPolicyError::TooManyWorkloads);
        }
        let mut workloads = BTreeMap::new();
        for (name, classes) in &raw.workloads {
            if !canonical_workload_name(name) {
                return Err(KeyCustodyPolicyError::WorkloadNameInvalid { name: name.clone() });
            }
            workloads.insert(name.clone(), parse_classes(name, classes)?);
        }
        let operator_recovery = match raw.operator_recovery {
            None => return Err(KeyCustodyPolicyError::OperatorRecoveryMissing),
            Some(RawOperatorRecovery::None) => OperatorRecovery::Nobody,
            Some(RawOperatorRecovery::AnyActiveRecordKey) => OperatorRecovery::AnyActiveRecordKey,
            Some(RawOperatorRecovery::Keys(keys)) => {
                if keys.is_empty() {
                    return Err(KeyCustodyPolicyError::OperatorRecoveryKeysEmpty);
                }
                let mut named = BTreeSet::new();
                for key in keys {
                    if !canonical_fingerprint(&key) {
                        return Err(KeyCustodyPolicyError::OperatorRecoveryKeyInvalid { key });
                    }
                    if !named.insert(key.clone()) {
                        return Err(KeyCustodyPolicyError::OperatorRecoveryKeyDuplicate { key });
                    }
                }
                OperatorRecovery::Keys(named)
            }
        };
        Ok(Self {
            schema: CURRENT_SCHEMA,
            roles,
            workloads,
            operator_recovery,
        })
    }

    /// Which keys of the operator's pinned principal record may perform
    /// operator recovery.
    pub fn operator_recovery(&self) -> &OperatorRecovery {
        &self.operator_recovery
    }

    /// The body as signed data; [`from_value`](Self::from_value) reads it
    /// back to an equal policy.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("a key_custody policy serializes")
    }

    /// The classes that satisfy `role`.
    pub fn accepted_for_role(&self, role: KeyRole) -> &[StorageClass] {
        self.roles.get(&role).map(Vec::as_slice).unwrap_or(&[])
    }

    /// The classes that satisfy `workload`, or `None` when the policy names
    /// no need for it.
    pub fn accepted_for_workload(&self, workload: &str) -> Option<&[StorageClass]> {
        self.workloads.get(workload).map(Vec::as_slice)
    }

    /// Whether `role`, held in class `found`, meets the policy.
    pub fn judge_role(
        &self,
        role: KeyRole,
        found: StorageClass,
    ) -> Result<(), KeyCustodyBelowPolicy> {
        let required = self.accepted_for_role(role);
        if required.contains(&found) {
            return Ok(());
        }
        Err(KeyCustodyBelowPolicy {
            role: Some(role),
            workload: None,
            found,
            required: required.to_vec(),
        })
    }

    /// Whether `workload`, running with keys held in class `found`, meets the
    /// policy. A workload the policy does not name always does.
    pub fn judge_workload(
        &self,
        workload: &str,
        found: StorageClass,
    ) -> Result<(), KeyCustodyBelowPolicy> {
        let Some(required) = self.accepted_for_workload(workload) else {
            return Ok(());
        };
        if required.contains(&found) {
            return Ok(());
        }
        Err(KeyCustodyBelowPolicy {
            role: None,
            workload: Some(workload.to_owned()),
            found,
            required: required.to_vec(),
        })
    }

    /// Judge everything the host achieved, and name every need it does not
    /// meet. A role or workload the host holds no key for is not judged, so a
    /// node without, say, a publisher key is not refused for lacking one.
    pub fn judge(&self, achieved: &KeyCustodyAchieved) -> Vec<KeyCustodyBelowPolicy> {
        let roles = achieved
            .roles
            .iter()
            .filter_map(|(role, found)| self.judge_role(*role, *found).err());
        let workloads = achieved
            .workloads
            .iter()
            .filter_map(|(name, found)| self.judge_workload(name, *found).err());
        roles.chain(workloads).collect()
    }

    /// The default of the shipped init profiles for a local node: a node's own
    /// keys (identity, vault, authoring) and the operator's key accept any
    /// storage but memory, the platform's secret store included; the
    /// publisher and official publisher keys accept only hardware sealing or
    /// an operator's unlock. Any active key of the operator's record may
    /// perform operator recovery.
    ///
    /// Profiles state this section themselves and some differ from it:
    /// `operator_recovery` is `none` on the hosted, member and release
    /// authority profiles, and the release authority's operator row drops
    /// `platform_held`. The operator row is where the local default for the
    /// operator's key is changed: it is signed data in each profile, not code.
    pub fn as_shipped() -> Self {
        use StorageClass::{HardwareSealed, OperatorUnlocked, PlatformHeld};
        let own = vec![HardwareSealed, OperatorUnlocked, PlatformHeld];
        let person = vec![HardwareSealed, OperatorUnlocked];
        Self {
            schema: CURRENT_SCHEMA,
            roles: BTreeMap::from([
                (KeyRole::Identity, own.clone()),
                (KeyRole::Vault, own.clone()),
                (KeyRole::Authoring, own.clone()),
                (KeyRole::Publisher, person.clone()),
                (KeyRole::Operator, own),
                (KeyRole::OfficialPublisher, person),
            ]),
            workloads: BTreeMap::new(),
            operator_recovery: OperatorRecovery::AnyActiveRecordKey,
        }
    }
}

/// What the host achieved: the class each held key is stored in, and the class
/// each running workload's keys are held in. Supplied by the host's discovery.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyCustodyAchieved {
    pub roles: BTreeMap<KeyRole, StorageClass>,
    pub workloads: BTreeMap<String, StorageClass>,
}

/// A role or workload whose need the host cannot meet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyCustodyBelowPolicy {
    /// Set when a key role is refused.
    pub role: Option<KeyRole>,
    /// Set when a workload is refused.
    pub workload: Option<String>,
    pub found: StorageClass,
    pub required: Vec<StorageClass>,
}

impl std::fmt::Display for KeyCustodyBelowPolicy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let subject = match (&self.role, &self.workload) {
            (Some(role), _) => format!("role `{}`", role.as_str()),
            (None, Some(workload)) => format!("workload `{workload}`"),
            (None, None) => "key".to_owned(),
        };
        let required: Vec<&str> = self.required.iter().map(|class| class.as_str()).collect();
        write!(
            formatter,
            "{BELOW_POLICY_CODE}: {subject} stored as `{}`, policy requires one of [{}]",
            self.found.as_str(),
            required.join(", ")
        )
    }
}

impl std::error::Error for KeyCustodyBelowPolicy {}

impl KeyCustodyBelowPolicy {
    pub fn code(&self) -> &'static str {
        BELOW_POLICY_CODE
    }
}

impl TypedNodePolicy for KeyCustodyPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct KeyCustodyPolicySection;

impl NodePolicySection for KeyCustodyPolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[CURRENT_SCHEMA]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        Ok(Arc::new(KeyCustodyPolicy::from_value(body)?))
    }
}

/// Whether the body reads as the current schema of this section.
pub fn parses(body: &Value) -> bool {
    KeyCustodyPolicy::from_value(body).is_ok()
}

/// The body of a section that accepts nothing: every role lists no class, so
/// nothing satisfies any role. The base a section absent from a node is
/// judged against.
pub fn grants_nothing() -> Value {
    let roles: serde_json::Map<String, Value> = KeyRole::ALL
        .iter()
        .map(|role| (role.as_str().to_owned(), serde_json::json!([])))
        .collect();
    serde_json::json!({
        "schema": CURRENT_SCHEMA,
        "roles": roles,
        "workloads": {},
        "operator_recovery": "none",
    })
}

/// Whether `candidate` accepts more than `base`: a role, or a workload the
/// base also names, accepting a class the base does not accept (a weaker class
/// swapped in, or one added), or a workload the base names that the candidate
/// drops (it then declares no need). A body that does not read as the current
/// schema is judged wider, so a section that cannot be compared is never
/// passed as safe; [`parses`] tells that case apart. `operator_recovery` is
/// wider when it moves up none < keys < any_active_record_key, or names a
/// fingerprint the base set does not.
pub fn widens(base: &Value, candidate: &Value) -> bool {
    let (Ok(base), Ok(candidate)) = (
        KeyCustodyPolicy::from_value(base),
        KeyCustodyPolicy::from_value(candidate),
    ) else {
        return true;
    };
    let role_wider = candidate.roles.iter().any(|(role, classes)| {
        let accepted = base.accepted_for_role(*role);
        classes.iter().any(|class| !accepted.contains(class))
    });
    let workload_wider = candidate.workloads.iter().any(|(name, classes)| {
        base.accepted_for_workload(name)
            .is_some_and(|accepted| classes.iter().any(|class| !accepted.contains(class)))
    });
    let workload_dropped = base
        .workloads
        .keys()
        .any(|name| !candidate.workloads.contains_key(name));
    let recovery_wider = candidate
        .operator_recovery
        .wider_than(&base.operator_recovery);
    role_wider || workload_wider || workload_dropped || recovery_wider
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn shipped_body() -> Value {
        KeyCustodyPolicy::as_shipped().to_value()
    }

    fn with_role(role: &str, classes: Value) -> Value {
        let mut body = shipped_body();
        body["roles"][role] = classes;
        body
    }

    #[test]
    fn the_shipped_policy_parses_and_round_trips() {
        let policy = KeyCustodyPolicy::from_value(&shipped_body()).unwrap();
        assert_eq!(policy, KeyCustodyPolicy::as_shipped());
        assert_eq!(policy.to_value(), shipped_body());
        let mut with_workload = shipped_body();
        with_workload["workloads"] = json!({"short_lived_worker": ["memory_only"]});
        let policy = KeyCustodyPolicy::from_value(&with_workload).unwrap();
        assert_eq!(
            policy.accepted_for_workload("short_lived_worker"),
            Some([StorageClass::MemoryOnly].as_slice())
        );
        assert_eq!(
            KeyCustodyPolicy::from_value(&policy.to_value()).unwrap(),
            policy
        );
    }

    #[test]
    fn the_section_compiles_through_the_registered_parser() {
        let context = NodePolicyContext {
            section: SECTION_NAME.to_owned(),
            source_file: std::path::PathBuf::from("/policies/key_custody.yaml"),
            signer_fingerprint: String::new(),
        };
        let record = KeyCustodyPolicySection
            .parse_record(&context, &shipped_body())
            .unwrap();
        assert_eq!(record.section_name(), SECTION_NAME);
    }

    #[test]
    fn unknown_classes_roles_and_fields_are_refused_typed() {
        assert_eq!(
            KeyCustodyPolicy::from_value(&with_role("identity", json!(["tpm_sealed"]))),
            Err(KeyCustodyPolicyError::UnknownClass {
                subject: "identity".to_owned(),
                class: "tpm_sealed".to_owned()
            })
        );
        let mut unknown_role = shipped_body();
        unknown_role["roles"]["backup"] = json!(["operator_unlocked"]);
        assert_eq!(
            KeyCustodyPolicy::from_value(&unknown_role),
            Err(KeyCustodyPolicyError::UnknownRole {
                role: "backup".to_owned()
            })
        );
        let mut missing_role = shipped_body();
        missing_role["roles"]
            .as_object_mut()
            .unwrap()
            .remove("vault");
        assert_eq!(
            KeyCustodyPolicy::from_value(&missing_role),
            Err(KeyCustodyPolicyError::RoleMissing { role: "vault" })
        );
        assert!(matches!(
            KeyCustodyPolicy::from_value(&with_role(
                "vault",
                json!(["platform_held", "platform_held"])
            )),
            Err(KeyCustodyPolicyError::DuplicateClass { .. })
        ));
        let mut extra = shipped_body();
        extra["extra"] = json!(true);
        assert!(matches!(
            KeyCustodyPolicy::from_value(&extra),
            Err(KeyCustodyPolicyError::Shape(_))
        ));
        let mut schema = shipped_body();
        schema["schema"] = json!(2);
        assert_eq!(
            KeyCustodyPolicy::from_value(&schema),
            Err(KeyCustodyPolicyError::SchemaNotCurrent { found: 2 })
        );
        let mut workload_name = shipped_body();
        workload_name["workloads"] = json!({"Worker": ["memory_only"]});
        assert!(matches!(
            KeyCustodyPolicy::from_value(&workload_name),
            Err(KeyCustodyPolicyError::WorkloadNameInvalid { .. })
        ));
        let mut workload_class = shipped_body();
        workload_class["workloads"] = json!({"worker": ["swap"]});
        assert!(matches!(
            KeyCustodyPolicy::from_value(&workload_class),
            Err(KeyCustodyPolicyError::UnknownClass { .. })
        ));
    }

    #[test]
    fn the_code_floor_refuses_weak_storage_for_the_publisher_keys_and_memory_only_for_the_operator()
    {
        for role in ["publisher", "official_publisher"] {
            for class in ["platform_held", "memory_only"] {
                let error = KeyCustodyPolicy::from_value(&with_role(
                    role,
                    json!(["hardware_sealed", class]),
                ))
                .unwrap_err();
                assert!(
                    matches!(
                        &error,
                        KeyCustodyPolicyError::ClassForbiddenForRole { role: r, class: c }
                            if *r == role && *c == class
                    ),
                    "{role} {class}: {error:?}"
                );
            }
        }
        // The operator's key may be platform held when the signed data says so,
        // and never memory only.
        assert!(
            KeyCustodyPolicy::from_value(&with_role(
                "operator",
                json!(["operator_unlocked", "platform_held"])
            ))
            .is_ok()
        );
        assert!(matches!(
            KeyCustodyPolicy::from_value(&with_role("operator", json!(["memory_only"]))),
            Err(KeyCustodyPolicyError::ClassForbiddenForRole {
                role: "operator",
                class: "memory_only"
            })
        ));
        assert!(KeyCustodyPolicy::from_value(&shipped_body()).is_ok());
    }

    #[test]
    fn the_floor_refuses_platform_held_for_publisher_keys_whatever_the_data_allows() {
        // A body whose data lists platform_held for the publisher and the
        // official publisher is refused outright, not narrowed.
        for role in ["publisher", "official_publisher"] {
            let body = with_role(role, json!(["operator_unlocked", "platform_held"]));
            assert!(!parses(&body), "{role}");
            assert!(matches!(
                KeyCustodyPolicy::from_value(&body),
                Err(KeyCustodyPolicyError::ClassForbiddenForRole {
                    class: "platform_held",
                    ..
                })
            ));
        }
        // The operator's key is the only role whose platform_held is data.
        assert!(parses(&with_role("operator", json!(["platform_held"]))));
    }

    #[test]
    fn adding_platform_held_to_the_operator_row_is_wider() {
        let strict = with_role("operator", json!(["hardware_sealed", "operator_unlocked"]));
        let loose = with_role(
            "operator",
            json!(["hardware_sealed", "operator_unlocked", "platform_held"]),
        );
        assert!(widens(&strict, &loose));
        assert!(!widens(&loose, &strict));
        // Whatever the stricter operator row holds, adding platform_held to
        // it is wider.
        for row in [
            json!(["hardware_sealed"]),
            json!(["operator_unlocked"]),
            json!(["hardware_sealed", "operator_unlocked"]),
        ] {
            let base = with_role("operator", row.clone());
            let mut widened = row.as_array().unwrap().clone();
            widened.push(json!("platform_held"));
            let candidate = with_role("operator", json!(widened));
            assert!(widens(&base, &candidate), "{row}");
            assert!(!widens(&candidate, &base), "{row}");
        }
    }

    #[test]
    fn the_registered_parser_refuses_with_the_typed_error() {
        let context = NodePolicyContext {
            section: SECTION_NAME.to_owned(),
            source_file: std::path::PathBuf::from("/policies/key_custody.yaml"),
            signer_fingerprint: String::new(),
        };
        let error = match KeyCustodyPolicySection
            .parse_record(&context, &with_role("identity", json!(["tpm_sealed"])))
        {
            Ok(_) => panic!("accepted an unknown class"),
            Err(error) => error,
        };
        assert!(matches!(
            error.downcast_ref::<KeyCustodyPolicyError>(),
            Some(KeyCustodyPolicyError::UnknownClass { .. })
        ));
    }

    #[test]
    fn an_unmet_need_is_refused_with_role_found_and_required() {
        let policy = KeyCustodyPolicy::as_shipped();
        let refusal = policy
            .judge_role(KeyRole::Publisher, StorageClass::MemoryOnly)
            .unwrap_err();
        assert_eq!(refusal.code(), "key_custody_below_policy");
        assert_eq!(refusal.role, Some(KeyRole::Publisher));
        assert_eq!(refusal.found, StorageClass::MemoryOnly);
        assert_eq!(
            refusal.required,
            [StorageClass::HardwareSealed, StorageClass::OperatorUnlocked]
        );
        assert!(refusal.to_string().starts_with("key_custody_below_policy:"));
    }

    #[test]
    fn a_met_need_passes_and_only_the_unmet_roles_are_named() {
        let policy = KeyCustodyPolicy::as_shipped();
        assert!(
            policy
                .judge_role(KeyRole::Identity, StorageClass::PlatformHeld)
                .is_ok()
        );
        let achieved = KeyCustodyAchieved {
            roles: BTreeMap::from([
                (KeyRole::Identity, StorageClass::PlatformHeld),
                (KeyRole::Vault, StorageClass::PlatformHeld),
                (KeyRole::OfficialPublisher, StorageClass::PlatformHeld),
            ]),
            workloads: BTreeMap::new(),
        };
        let refused = policy.judge(&achieved);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0].role, Some(KeyRole::OfficialPublisher));
        let met = KeyCustodyAchieved {
            roles: BTreeMap::from([
                (KeyRole::Identity, StorageClass::PlatformHeld),
                (KeyRole::OfficialPublisher, StorageClass::OperatorUnlocked),
            ]),
            workloads: BTreeMap::new(),
        };
        assert!(policy.judge(&met).is_empty());
        assert!(policy.judge(&KeyCustodyAchieved::default()).is_empty());
    }

    #[test]
    fn a_workload_is_judged_only_when_the_policy_names_it() {
        let mut body = shipped_body();
        body["workloads"] = json!({"short_lived_worker": ["memory_only"]});
        let policy = KeyCustodyPolicy::from_value(&body).unwrap();
        assert!(
            policy
                .judge_workload("short_lived_worker", StorageClass::MemoryOnly)
                .is_ok()
        );
        let refusal = policy
            .judge_workload("short_lived_worker", StorageClass::PlatformHeld)
            .unwrap_err();
        assert_eq!(refusal.workload.as_deref(), Some("short_lived_worker"));
        assert_eq!(refusal.role, None);
        assert_eq!(refusal.required, [StorageClass::MemoryOnly]);
        assert!(
            policy
                .judge_workload("unlisted", StorageClass::PlatformHeld)
                .is_ok()
        );
        let achieved = KeyCustodyAchieved {
            roles: BTreeMap::new(),
            workloads: BTreeMap::from([(
                "short_lived_worker".to_owned(),
                StorageClass::PlatformHeld,
            )]),
        };
        assert_eq!(policy.judge(&achieved), [refusal]);
    }

    #[test]
    fn the_default_never_lets_the_official_publisher_key_be_platform_held() {
        let policy = KeyCustodyPolicy::as_shipped();
        let refusal = policy
            .judge_role(KeyRole::OfficialPublisher, StorageClass::PlatformHeld)
            .unwrap_err();
        assert_eq!(refusal.found, StorageClass::PlatformHeld);
        assert_eq!(
            refusal.required,
            [StorageClass::HardwareSealed, StorageClass::OperatorUnlocked]
        );
        for class in [StorageClass::HardwareSealed, StorageClass::OperatorUnlocked] {
            assert!(policy.judge_role(KeyRole::OfficialPublisher, class).is_ok());
        }
        assert!(
            !policy
                .accepted_for_role(KeyRole::OfficialPublisher)
                .contains(&StorageClass::PlatformHeld)
        );
        // A node's own keys accept the platform's secret store.
        for role in [KeyRole::Identity, KeyRole::Vault, KeyRole::Authoring] {
            assert!(policy.judge_role(role, StorageClass::PlatformHeld).is_ok());
        }
    }

    #[test]
    fn an_added_or_weaker_accepted_class_is_wider() {
        let strict = with_role("identity", json!(["hardware_sealed", "operator_unlocked"]));
        // An added, weaker class.
        assert!(widens(
            &strict,
            &with_role(
                "identity",
                json!(["hardware_sealed", "operator_unlocked", "platform_held"])
            )
        ));
        // A weaker class in place of a stronger one.
        assert!(widens(
            &strict,
            &with_role("identity", json!(["hardware_sealed", "memory_only"]))
        ));
        assert!(widens(&strict, &with_role("vault", json!(["memory_only"]))));
        let shipped = shipped_body();
        // A new workload entry only adds a need, so it is not wider.
        let mut named = shipped_body();
        named["workloads"] = json!({"worker": ["memory_only"]});
        assert!(!widens(&shipped, &named));
        // Widening a workload the base names, or dropping it, is wider.
        let mut more = named.clone();
        more["workloads"]["worker"] = json!(["memory_only", "platform_held"]);
        assert!(widens(&named, &more));
        assert!(widens(&named, &shipped));
    }

    #[test]
    fn a_forbidden_class_makes_the_candidate_unparsable_and_so_wider() {
        let shipped = shipped_body();
        for role in ["publisher", "official_publisher"] {
            let candidate = with_role(role, json!(["hardware_sealed", "platform_held"]));
            assert!(!parses(&candidate), "{role}");
            assert!(widens(&shipped, &candidate), "{role}");
        }
        let memory = with_role("operator", json!(["operator_unlocked", "memory_only"]));
        assert!(!parses(&memory));
        assert!(widens(&shipped, &memory));
    }

    #[test]
    fn the_operator_row_is_where_the_local_default_for_the_operator_key_lives() {
        let policy = KeyCustodyPolicy::as_shipped();
        for class in [
            StorageClass::HardwareSealed,
            StorageClass::OperatorUnlocked,
            StorageClass::PlatformHeld,
        ] {
            assert!(policy.judge_role(KeyRole::Operator, class).is_ok());
        }
        // Requiring a person's unlock is a data change, and it narrows.
        let strict = with_role("operator", json!(["hardware_sealed", "operator_unlocked"]));
        let strict_policy = KeyCustodyPolicy::from_value(&strict).unwrap();
        assert!(
            strict_policy
                .judge_role(KeyRole::Operator, StorageClass::PlatformHeld)
                .is_err()
        );
        assert!(!widens(&shipped_body(), &strict));
        assert!(widens(&strict, &shipped_body()));
    }

    const FP_A: &str = "fp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const FP_B: &str = "fp:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn with_recovery(value: Value) -> Value {
        let mut body = shipped_body();
        body["operator_recovery"] = value;
        body
    }

    #[test]
    fn a_body_without_operator_recovery_is_refused_typed() {
        let mut body = shipped_body();
        body.as_object_mut().unwrap().remove("operator_recovery");
        let error = KeyCustodyPolicy::from_value(&body).unwrap_err();
        assert_eq!(error, KeyCustodyPolicyError::OperatorRecoveryMissing);
        assert!(
            error
                .to_string()
                .starts_with("key_custody_operator_recovery_missing")
        );
        assert!(!parses(&body));
    }

    #[test]
    fn the_three_operator_recovery_forms_parse_and_are_exposed() {
        let any =
            KeyCustodyPolicy::from_value(&with_recovery(json!("any_active_record_key"))).unwrap();
        assert_eq!(
            any.operator_recovery(),
            &OperatorRecovery::AnyActiveRecordKey
        );
        let none = KeyCustodyPolicy::from_value(&with_recovery(json!("none"))).unwrap();
        assert_eq!(none.operator_recovery(), &OperatorRecovery::Nobody);
        let body = with_recovery(json!({"keys": [FP_B, FP_A]}));
        let keys = KeyCustodyPolicy::from_value(&body).unwrap();
        assert_eq!(
            keys.operator_recovery(),
            &OperatorRecovery::Keys(BTreeSet::from([FP_A.to_owned(), FP_B.to_owned()]))
        );
        for policy in [any, none, keys] {
            assert_eq!(
                KeyCustodyPolicy::from_value(&policy.to_value()).unwrap(),
                policy
            );
        }
    }

    #[test]
    fn malformed_operator_recovery_keys_are_refused_typed() {
        assert_eq!(
            KeyCustodyPolicy::from_value(&with_recovery(json!({"keys": []}))),
            Err(KeyCustodyPolicyError::OperatorRecoveryKeysEmpty)
        );
        for bad in [
            "fp:abc",
            "abc",
            FP_A.to_uppercase().as_str(),
            FP_A.trim_start_matches("fp:"),
        ] {
            assert_eq!(
                KeyCustodyPolicy::from_value(&with_recovery(json!({"keys": [bad]}))),
                Err(KeyCustodyPolicyError::OperatorRecoveryKeyInvalid {
                    key: bad.to_owned()
                }),
                "{bad}"
            );
        }
        assert_eq!(
            KeyCustodyPolicy::from_value(&with_recovery(json!({"keys": [FP_A, FP_A]}))),
            Err(KeyCustodyPolicyError::OperatorRecoveryKeyDuplicate {
                key: FP_A.to_owned()
            })
        );
        assert!(matches!(
            KeyCustodyPolicy::from_value(&with_recovery(json!("everyone"))),
            Err(KeyCustodyPolicyError::Shape(_))
        ));
    }

    #[test]
    fn operator_recovery_orders_none_below_keys_below_any() {
        let none = with_recovery(json!("none"));
        let keys_a = with_recovery(json!({"keys": [FP_A]}));
        let keys_ab = with_recovery(json!({"keys": [FP_A, FP_B]}));
        let keys_b = with_recovery(json!({"keys": [FP_B]}));
        let any = with_recovery(json!("any_active_record_key"));
        assert!(widens(&none, &keys_a));
        assert!(widens(&keys_a, &any));
        assert!(widens(&none, &any));
        assert!(!widens(&any, &keys_a));
        assert!(!widens(&keys_a, &none));
        assert!(!widens(&any, &none));
        assert!(widens(&keys_a, &keys_ab));
        assert!(!widens(&keys_ab, &keys_a));
        assert!(!widens(&keys_a, &keys_a));
        assert!(widens(&keys_a, &keys_b));
    }

    #[test]
    fn a_stricter_or_equal_policy_is_not_wider() {
        let shipped = shipped_body();
        assert!(!widens(&shipped, &shipped));
        assert!(!widens(
            &shipped,
            &with_role("identity", json!(["hardware_sealed", "operator_unlocked"]))
        ));
        assert!(!widens(&shipped, &with_role("identity", json!([]))));
        // The same classes in another order accept the same.
        assert!(!widens(
            &shipped,
            &with_role("publisher", json!(["operator_unlocked", "hardware_sealed"]))
        ));
    }

    #[test]
    fn a_body_that_does_not_parse_is_wider_and_the_empty_base_is_exceeded_by_the_shipped_default() {
        let other = json!({"schema": 2, "roles": {}, "workloads": {}, "operator_recovery": "none"});
        assert!(!parses(&other));
        assert!(widens(&grants_nothing(), &other));
        assert!(widens(&shipped_body(), &json!({"schema": 1})));
        assert!(widens(
            &shipped_body(),
            &json!({"schema": 1, "roles": {}, "workloads": {}})
        ));
        assert!(parses(&grants_nothing()));
        assert!(!widens(&grants_nothing(), &grants_nothing()));
        assert!(widens(&grants_nothing(), &shipped_body()));
        assert!(!widens(&shipped_body(), &grants_nothing()));
    }
}
