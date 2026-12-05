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
//! never for the publisher keys, nor for the key of the official publisher.
//!
//! The section only states need. The host's discovery of what it achieved is
//! separate; [`KeyCustodyPolicy::judge`] compares the two and names every
//! role or workload whose need is unmet as [`KeyCustodyBelowPolicy`], so
//! start and doctor refuse exactly those and nothing else.

use std::collections::BTreeMap;
use std::sync::Arc;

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

    /// Roles whose key is a person's or a publisher's: they never accept
    /// platform-held or memory-only storage.
    fn forbids_weak_storage(self) -> bool {
        matches!(
            self,
            KeyRole::Publisher | KeyRole::Operator | KeyRole::OfficialPublisher
        )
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

/// Classes no policy may accept for the publisher, operator or official
/// publisher keys: the parse refuses them whatever the signed data says.
const FORBIDDEN_FOR_PUBLISHER_ROLES: [StorageClass; 2] =
    [StorageClass::PlatformHeld, StorageClass::MemoryOnly];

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
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    schema: u64,
    roles: BTreeMap<String, Vec<String>>,
    workloads: BTreeMap<String, Vec<String>>,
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
            if role.forbids_weak_storage() {
                if let Some(class) = classes
                    .iter()
                    .find(|class| FORBIDDEN_FOR_PUBLISHER_ROLES.contains(class))
                {
                    return Err(KeyCustodyPolicyError::ClassForbiddenForRole {
                        role: role.as_str(),
                        class: class.as_str(),
                    });
                }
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
        Ok(Self {
            schema: CURRENT_SCHEMA,
            roles,
            workloads,
        })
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

    /// The policy every shipped init profile carries: a node's own keys
    /// (identity, vault, authoring) accept any storage but memory; the
    /// publisher, operator and official publisher keys accept only hardware
    /// sealing or an operator's unlock, never the platform's secret store.
    pub fn as_shipped() -> Self {
        use StorageClass::{HardwareSealed, OperatorUnlocked, PlatformHeld};
        let own = vec![HardwareSealed, OperatorUnlocked, PlatformHeld];
        let person = vec![HardwareSealed, OperatorUnlocked];
        Self {
            schema: CURRENT_SCHEMA,
            roles: BTreeMap::from([
                (KeyRole::Identity, own.clone()),
                (KeyRole::Vault, own.clone()),
                (KeyRole::Authoring, own),
                (KeyRole::Publisher, person.clone()),
                (KeyRole::Operator, person.clone()),
                (KeyRole::OfficialPublisher, person),
            ]),
            workloads: BTreeMap::new(),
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
    serde_json::json!({"schema": CURRENT_SCHEMA, "roles": roles, "workloads": {}})
}

/// Whether `candidate` accepts more than `base`: a role, or a workload the
/// base also names, accepting a class the base does not accept (a weaker class
/// swapped in, or one added), or a workload the base names that the candidate
/// drops (it then declares no need). A body that does not read as the current
/// schema is judged wider, so a section that cannot be compared is never
/// passed as safe; [`parses`] tells that case apart.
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
    role_wider || workload_wider || workload_dropped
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
    fn the_code_floor_refuses_weak_storage_for_publisher_operator_and_official_publisher() {
        for role in ["publisher", "operator", "official_publisher"] {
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
        assert!(KeyCustodyPolicy::from_value(&shipped_body()).is_ok());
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
        for role in ["publisher", "operator", "official_publisher"] {
            let candidate = with_role(role, json!(["hardware_sealed", "platform_held"]));
            assert!(!parses(&candidate), "{role}");
            assert!(widens(&shipped, &candidate), "{role}");
        }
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
        let other = json!({"schema": 2, "roles": {}, "workloads": {}});
        assert!(!parses(&other));
        assert!(widens(&grants_nothing(), &other));
        assert!(widens(&shipped_body(), &json!({"schema": 1})));
        assert!(parses(&grants_nothing()));
        assert!(!widens(&grants_nothing(), &grants_nothing()));
        assert!(widens(&grants_nothing(), &shipped_body()));
        assert!(!widens(&shipped_body(), &grants_nothing()));
    }
}
