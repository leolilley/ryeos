//! Node-owned membership policy: the classes a token-admitted key can belong
//! to, and what each class may do.
//!
//! The section is required in every profile. An empty `classes` map means no
//! class exists, so no token-admitted grant has a class. Every field of a class
//! is stated by the operator: there is no default class, no default quota and
//! no code-owned ceiling. A quota is either a number or an explicit `null`.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, bail};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "membership";

/// One concrete capability of each launch kind. A ceiling pattern that
/// matches any of them can launch work.
const LAUNCH_CAPABILITY_PROBES: [&str; 3] = [
    "ryeos.execute.directive.x",
    "ryeos.execute.graph.x",
    "ryeos.execute.tool.x",
];

/// The capability namespaces of the launch kinds. A ceiling pattern inside
/// one of them names a launch capability, literal or wildcard.
const LAUNCH_CAPABILITY_NAMESPACES: [&str; 3] = [
    "ryeos.execute.directive.",
    "ryeos.execute.graph.",
    "ryeos.execute.tool.",
];

const MAX_CLASS_ID_LEN: usize = 64;

/// Whether `scope`, a literal capability or a pattern, names a launch
/// capability or covers one.
pub fn names_launch_capability(scope: &str) -> bool {
    LAUNCH_CAPABILITY_NAMESPACES
        .iter()
        .any(|namespace| scope.starts_with(namespace))
        || LAUNCH_CAPABILITY_PROBES
            .iter()
            .any(|probe| ryeos_runtime::authorizer::cap_matches(scope, probe))
}

/// How a key is placed in a class. A closed set: only the admission-token
/// path makes a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmittedThrough {
    AdmissionToken,
}

impl<'de> Deserialize<'de> for AdmittedThrough {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        match name.as_str() {
            "admission_token" => Ok(Self::AdmissionToken),
            "operator_grant" => Err(serde::de::Error::custom(
                "`operator_grant` is never a member class: a key the operator authorizes directly is not a member",
            )),
            other => Err(serde::de::Error::custom(format!(
                "unknown admitted_through `{other}`; the only allowed value is `admission_token`"
            ))),
        }
    }
}

/// A quota key must be present: a number, or an explicit `null`.
fn required_nullable<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    Option::<u64>::deserialize(deserializer)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipQuotas {
    #[serde(deserialize_with = "required_nullable")]
    pub sessions: Option<u64>,
    #[serde(deserialize_with = "required_nullable")]
    pub requests_per_minute: Option<u64>,
    #[serde(deserialize_with = "required_nullable")]
    pub max_request_bytes: Option<u64>,
    #[serde(deserialize_with = "required_nullable")]
    pub max_response_bytes: Option<u64>,
    #[serde(deserialize_with = "required_nullable")]
    pub enrolled_keys: Option<u64>,
    #[serde(deserialize_with = "required_nullable")]
    pub storage_bytes: Option<u64>,
    #[serde(deserialize_with = "required_nullable")]
    pub live_threads: Option<u64>,
    #[serde(deserialize_with = "required_nullable")]
    pub schedules: Option<u64>,
    #[serde(deserialize_with = "required_nullable")]
    pub provider_contacts_per_day: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipLifetime {
    pub session_sliding_days: u64,
    pub retention_days_after_last_renewal: u64,
    pub purge_after_retention: bool,
}

/// The refusal of a class that sets `record_self_extension: allowed` while
/// nothing reads it.
pub const RECORD_SELF_EXTENSION_NOT_ENFORCED: &str = "record_self_extension_not_enforced";

/// Whether the node pins, by its own act, an extension of a member's
/// already-pinned principal record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordSelfExtension {
    /// The node pins an extension of an already-pinned member record that
    /// verifies from inception, extends the pinned head, is submitted by an
    /// active key of that principal, and stays within `enrolled_keys`.
    Allowed,
    /// Only the operator's pins change the record.
    NotAllowed,
}

/// The refusal of a class that sets `owner_head_statements: required` while
/// nothing enforces it.
pub const OWNER_HEAD_STATEMENTS_REQUIRED_NOT_ENFORCED: &str =
    "owner_head_statements_required_not_enforced";

/// Whether a head advance by a key of a class must carry an owner head
/// statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerHeadStatements {
    /// A head advance by a key of this class needs a valid owner head
    /// statement.
    Required,
    /// A head advance by a key of this class goes through without one, and
    /// the head is shown as attested by the node only. A statement that is
    /// present is still checked.
    NotRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipSelfEnrolment {
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipClass {
    pub admitted_through: Vec<AdmittedThrough>,
    pub scope_ceiling: Vec<String>,
    /// The Surfaces a session of this class may open, each an exact
    /// `surface:` ref. Opening any other Surface is refused at open and at
    /// dispatch.
    pub surfaces: Vec<String>,
    pub execute_allowlist: Vec<String>,
    pub runtime_cap_bundles_reviewed: Vec<String>,
    pub interpreter_products: Vec<String>,
    pub quotas: MembershipQuotas,
    pub lifetime: MembershipLifetime,
    pub directory_listed_by_default: bool,
    pub self_enrolment: MembershipSelfEnrolment,
    /// Whether this class's head advances need an owner head statement.
    /// Required in every class, with no default.
    pub owner_head_statements: OwnerHeadStatements,
    /// Whether a member of this class may have the node extend their
    /// pinned principal record. Required in every class, with no default.
    pub record_self_extension: RecordSelfExtension,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipPolicy {
    pub schema: u32,
    pub classes: BTreeMap<String, MembershipClass>,
}

fn validate_class_id(id: &str) -> anyhow::Result<()> {
    if id.is_empty() || id.len() > MAX_CLASS_ID_LEN {
        bail!("membership class id `{id}` must be 1 to {MAX_CLASS_ID_LEN} characters");
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        bail!("membership class id `{id}` must use only lowercase letters, digits and `-`");
    }
    Ok(())
}

impl MembershipClass {
    fn validate(&self, id: &str) -> anyhow::Result<()> {
        if self.admitted_through.is_empty() {
            bail!("membership class `{id}` must name at least one admitted_through");
        }
        // No class may claim a protection nothing enforces yet: owner head
        // statements are not checked on a head advance, so `required` is
        // refused until that check exists.
        if self.owner_head_statements == OwnerHeadStatements::Required {
            bail!(
                "{OWNER_HEAD_STATEMENTS_REQUIRED_NOT_ENFORCED}: membership class `{id}` sets \
                 owner_head_statements: required, which this node does not yet enforce"
            );
        }
        // Likewise, self-extension of a member record is not read yet, so
        // `allowed` is refused until it is.
        if self.record_self_extension == RecordSelfExtension::Allowed {
            bail!(
                "{RECORD_SELF_EXTENSION_NOT_ENFORCED}: membership class `{id}` sets \
                 record_self_extension: allowed, which this node does not yet enforce"
            );
        }
        // The section cannot see the node's host class when it compiles, so a
        // ceiling that covers a launch capability is refused on every host
        // class.
        for pattern in &self.scope_ceiling {
            if pattern.is_empty() {
                bail!("membership class `{id}` has an empty scope_ceiling pattern");
            }
            if let Some(namespace) = LAUNCH_CAPABILITY_NAMESPACES
                .iter()
                .find(|namespace| pattern.starts_with(*namespace))
            {
                bail!(
                    "membership class `{id}` scope_ceiling `{pattern}` names a launch capability (under `{namespace}`); a member holds no launch capability"
                );
            }
            if let Some(probe) = LAUNCH_CAPABILITY_PROBES
                .iter()
                .find(|probe| ryeos_runtime::authorizer::cap_matches(pattern, probe))
            {
                bail!(
                    "membership class `{id}` scope_ceiling `{pattern}` covers a launch capability (it matches `{probe}`); a member holds no launch capability"
                );
            }
        }
        if self.surfaces.is_empty() {
            bail!("membership class `{id}` must name at least one surface");
        }
        for surface in &self.surfaces {
            let name = surface.strip_prefix("surface:").unwrap_or_default();
            if name.is_empty() || name.contains('*') {
                bail!(
                    "membership class `{id}` surface `{surface}` must be an exact `surface:` ref"
                );
            }
        }
        if self.self_enrolment.enabled {
            bail!(
                "membership class `{id}` self_enrolment.enabled is refused until it has its own ruling"
            );
        }
        Ok(())
    }
}

impl MembershipPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != 2 {
            bail!("membership policy schema is not current");
        }
        for (id, class) in &self.classes {
            validate_class_id(id)?;
            class.validate(id)?;
        }
        Ok(())
    }
}

impl TypedNodePolicy for MembershipPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct MembershipPolicySection;

impl NodePolicySection for MembershipPolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[2]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        let record: MembershipPolicy = serde_json::from_value(body.clone())
            .context("failed to parse membership policy record")?;
        record.validate()?;
        Ok(Arc::new(record))
    }
}

/// The cross-section check of one complete node generation or profile: a
/// membership section that declares any class is refused unless every host
/// class the isolation policy declares lists `storage:durable_root` as a plain
/// required entry of its floor. A key admitted into a class must outlive a
/// restart, so a node whose floor can be met on disposable storage cannot
/// hold members. A floor that offers durable storage only inside an `any_of`
/// set does not count.
pub fn check_generation(
    policies: &std::collections::BTreeMap<String, Value>,
) -> anyhow::Result<()> {
    let Some(membership) = policies.get(SECTION_NAME) else {
        return Ok(());
    };
    let membership: MembershipPolicy = serde_json::from_value(membership.clone())
        .context("failed to parse membership policy record")?;
    if membership.classes.is_empty() {
        return Ok(());
    }
    let isolation = policies
        .get(super::isolation::SECTION_NAME)
        .context("membership_requires_durable_storage: the profile has no isolation policy")?;
    let lacking = super::isolation::host_classes_lacking_required_capability(
        isolation,
        lillux::process_control::STORAGE_DURABLE_ROOT,
    )?;
    if !lacking.is_empty() {
        bail!(
            "membership_requires_durable_storage: the membership section declares a class, but \
             host class {} does not require {} in its capability floor",
            lacking
                .iter()
                .map(|name| format!("`{name}`"))
                .collect::<Vec<_>>()
                .join(", "),
            lillux::process_control::STORAGE_DURABLE_ROOT
        );
    }
    Ok(())
}

/// The body as this section's current schema, or `None`.
fn read_current(body: &Value) -> Option<MembershipPolicy> {
    serde_json::from_value::<MembershipPolicy>(body.clone())
        .ok()
        .filter(|policy| policy.schema == 2)
}

/// Whether `body` reads as the current schema of this section.
pub fn parses(body: &Value) -> bool {
    read_current(body).is_some()
}

/// The body of a section that declares no class, so no token-admitted key has
/// a class.
pub fn grants_nothing() -> Value {
    serde_json::json!({"schema": 2, "classes": {}})
}

/// Whether `candidate` is more than `base` for a limit where `None` is
/// unlimited: removing a limit, or raising it, widens.
fn limit_widens(base: Option<u64>, candidate: Option<u64>) -> bool {
    match (base, candidate) {
        (_, None) => base.is_some(),
        (None, Some(_)) => false,
        (Some(base), Some(candidate)) => candidate > base,
    }
}

/// Whether `candidate` holds an entry `base` lacks.
fn gains_entry<T: PartialEq>(base: &[T], candidate: &[T]) -> bool {
    candidate.iter().any(|entry| !base.contains(entry))
}

fn class_widens(base: &MembershipClass, candidate: &MembershipClass) -> bool {
    // Every field is named, so a field added to the class is a compile error
    // here until it is given a rule or stated to grant nothing.
    let MembershipClass {
        admitted_through: base_admitted_through,
        scope_ceiling: base_scope_ceiling,
        surfaces: base_surfaces,
        execute_allowlist: base_execute_allowlist,
        runtime_cap_bundles_reviewed: base_reviewed,
        interpreter_products: base_interpreter_products,
        quotas: base_quotas,
        lifetime: base_lifetime,
        directory_listed_by_default: base_listed,
        self_enrolment: base_self_enrolment,
        owner_head_statements: base_owner_head,
        record_self_extension: base_record_extension,
    } = base;
    let MembershipClass {
        admitted_through,
        scope_ceiling,
        surfaces,
        execute_allowlist,
        runtime_cap_bundles_reviewed,
        interpreter_products,
        quotas,
        lifetime,
        directory_listed_by_default,
        self_enrolment,
        owner_head_statements,
        record_self_extension,
    } = candidate;
    let MembershipQuotas {
        sessions: base_sessions,
        requests_per_minute: base_requests,
        max_request_bytes: base_request_bytes,
        max_response_bytes: base_response_bytes,
        enrolled_keys: base_enrolled_keys,
        storage_bytes: base_storage,
        live_threads: base_threads,
        schedules: base_schedules,
        provider_contacts_per_day: base_contacts,
    } = base_quotas;
    let MembershipQuotas {
        sessions,
        requests_per_minute,
        max_request_bytes,
        max_response_bytes,
        enrolled_keys,
        storage_bytes,
        live_threads,
        schedules,
        provider_contacts_per_day,
    } = quotas;
    let MembershipLifetime {
        session_sliding_days: base_sliding,
        retention_days_after_last_renewal: base_retention,
        // Whether expired records are purged takes nothing away from a
        // member and grants nothing.
        purge_after_retention: _,
    } = base_lifetime;
    let MembershipLifetime {
        session_sliding_days,
        retention_days_after_last_renewal,
        purge_after_retention: _,
    } = lifetime;
    let MembershipSelfEnrolment {
        enabled: base_self_enrolment_enabled,
    } = base_self_enrolment;
    let MembershipSelfEnrolment {
        enabled: self_enrolment_enabled,
    } = self_enrolment;
    let owner_head_loosened = match (base_owner_head, owner_head_statements) {
        (OwnerHeadStatements::Required, OwnerHeadStatements::NotRequired) => true,
        (OwnerHeadStatements::Required, OwnerHeadStatements::Required)
        | (OwnerHeadStatements::NotRequired, OwnerHeadStatements::Required)
        | (OwnerHeadStatements::NotRequired, OwnerHeadStatements::NotRequired) => false,
    };
    let extension_opened = match (base_record_extension, record_self_extension) {
        (RecordSelfExtension::NotAllowed, RecordSelfExtension::Allowed) => true,
        (RecordSelfExtension::NotAllowed, RecordSelfExtension::NotAllowed)
        | (RecordSelfExtension::Allowed, RecordSelfExtension::Allowed)
        | (RecordSelfExtension::Allowed, RecordSelfExtension::NotAllowed) => false,
    };
    gains_entry(base_admitted_through, admitted_through)
        || gains_entry(base_scope_ceiling, scope_ceiling)
        || gains_entry(base_surfaces, surfaces)
        || gains_entry(base_execute_allowlist, execute_allowlist)
        || gains_entry(base_reviewed, runtime_cap_bundles_reviewed)
        || gains_entry(base_interpreter_products, interpreter_products)
        || [
            (base_sessions, sessions),
            (base_requests, requests_per_minute),
            (base_request_bytes, max_request_bytes),
            (base_response_bytes, max_response_bytes),
            (base_enrolled_keys, enrolled_keys),
            (base_storage, storage_bytes),
            (base_threads, live_threads),
            (base_schedules, schedules),
            (base_contacts, provider_contacts_per_day),
        ]
        .into_iter()
        .any(|(base, candidate)| limit_widens(*base, *candidate))
        || session_sliding_days > base_sliding
        || retention_days_after_last_renewal > base_retention
        || (*directory_listed_by_default && !base_listed)
        || (*self_enrolment_enabled && !base_self_enrolment_enabled)
        || owner_head_loosened
        || extension_opened
}

/// Whether `candidate` grants more than `base`: a class `base` lacks, an entry
/// in any list a class grants (admission paths, scope ceiling, Surfaces,
/// execute allowlist, reviewed runtime-capability bundles, interpreter
/// products) that the base class lacks, a raised quota, a quota whose limit
/// is removed (`null` is unlimited), a longer session or retention lifetime,
/// or a class flag that turns on listing, self-enrolment, record
/// self-extension or turns off owner head statements. A body that does not
/// read as the current schema of this section is judged wider; [`parses`]
/// tells that case apart.
pub fn widens(base: &Value, candidate: &Value) -> bool {
    let (Some(base), Some(candidate)) = (read_current(base), read_current(candidate)) else {
        return true;
    };
    // The schema number was checked on reading and grants nothing.
    let MembershipPolicy {
        schema: _,
        classes: base_classes,
    } = &base;
    let MembershipPolicy { schema: _, classes } = &candidate;
    classes.iter().any(|(id, class)| {
        base_classes
            .get(id)
            .is_none_or(|known| class_widens(known, class))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUOTA_KEYS: [&str; 9] = [
        "sessions",
        "requests_per_minute",
        "max_request_bytes",
        "max_response_bytes",
        "enrolled_keys",
        "storage_bytes",
        "live_threads",
        "schedules",
        "provider_contacts_per_day",
    ];

    fn ctx() -> NodePolicyContext {
        NodePolicyContext {
            section: SECTION_NAME.into(),
            source_file: format!("/node/policies/{SECTION_NAME}.yaml").into(),
            signer_fingerprint: "ab".repeat(32),
        }
    }

    fn class() -> Value {
        serde_json::json!({
            "admitted_through": ["admission_token"],
            "scope_ceiling": ["ryeos.fetch.item.*"],
            "surfaces": ["surface:ryeos/ui/member-home"],
            "execute_allowlist": [],
            "runtime_cap_bundles_reviewed": [],
            "interpreter_products": [],
            "quotas": {
                "sessions": 2,
                "requests_per_minute": 60,
                "max_request_bytes": 1048576,
                "max_response_bytes": 1048576,
                "enrolled_keys": 3,
                "storage_bytes": null,
                "live_threads": 0,
                "schedules": 0,
                "provider_contacts_per_day": 0
            },
            "lifetime": {
                "session_sliding_days": 7,
                "retention_days_after_last_renewal": 90,
                "purge_after_retention": true
            },
            "directory_listed_by_default": false,
            "self_enrolment": {"enabled": false},
            "owner_head_statements": "not_required",
            "record_self_extension": "not_allowed"
        })
    }

    fn body(class: Value) -> Value {
        serde_json::json!({"schema": 2, "classes": {"guest": class}})
    }

    fn refusal(body: &Value) -> String {
        format!(
            "{:#}",
            MembershipPolicySection.parse(&ctx(), body).err().unwrap()
        )
    }

    #[test]
    fn empty_classes_compile() {
        let body = serde_json::json!({"schema": 2, "classes": {}});
        assert!(MembershipPolicySection.parse(&ctx(), &body).is_ok());
    }

    #[test]
    fn a_valid_class_parses() {
        let parsed = MembershipPolicySection
            .parse(&ctx(), &body(class()))
            .unwrap();
        let record = parsed.as_any().downcast_ref::<MembershipPolicy>().unwrap();
        let guest = &record.classes["guest"];
        assert_eq!(guest.admitted_through, [AdmittedThrough::AdmissionToken]);
        assert_eq!(guest.quotas.sessions, Some(2));
        assert_eq!(guest.quotas.storage_bytes, None);
    }

    #[test]
    fn every_missing_quota_key_is_refused() {
        for key in QUOTA_KEYS {
            let mut class = class();
            class["quotas"].as_object_mut().unwrap().remove(key);
            let message = refusal(&body(class));
            assert!(message.contains(key), "{key}: {message}");
        }
    }

    #[test]
    fn every_missing_class_field_is_refused() {
        for key in [
            "admitted_through",
            "scope_ceiling",
            "surfaces",
            "execute_allowlist",
            "runtime_cap_bundles_reviewed",
            "interpreter_products",
        ] {
            let mut class = class();
            class.as_object_mut().unwrap().remove(key);
            let message = refusal(&body(class));
            assert!(message.contains(key), "{key}: {message}");
        }
        let mut without_enabled = class();
        without_enabled["self_enrolment"]
            .as_object_mut()
            .unwrap()
            .remove("enabled");
        assert!(
            MembershipPolicySection
                .parse(&ctx(), &body(without_enabled))
                .is_err()
        );
        for key in ["schema", "classes"] {
            let mut body = body(class());
            body.as_object_mut().unwrap().remove(key);
            assert!(
                MembershipPolicySection.parse(&ctx(), &body).is_err(),
                "{key}"
            );
        }
    }

    #[test]
    fn missing_lifetime_and_flags_are_refused() {
        for key in [
            "lifetime",
            "directory_listed_by_default",
            "self_enrolment",
            "owner_head_statements",
            "record_self_extension",
            "quotas",
        ] {
            let mut class = class();
            class.as_object_mut().unwrap().remove(key);
            assert!(MembershipPolicySection.parse(&ctx(), &body(class)).is_err());
        }
        for key in [
            "session_sliding_days",
            "retention_days_after_last_renewal",
            "purge_after_retention",
        ] {
            let mut class = class();
            class["lifetime"].as_object_mut().unwrap().remove(key);
            assert!(MembershipPolicySection.parse(&ctx(), &body(class)).is_err());
        }
    }

    #[test]
    fn operator_grant_is_refused_by_name() {
        let mut class = class();
        class["admitted_through"] = serde_json::json!(["admission_token", "operator_grant"]);
        assert!(refusal(&body(class)).contains("operator_grant"));
    }

    #[test]
    fn admitted_through_must_be_non_empty_and_closed() {
        let mut empty = class();
        empty["admitted_through"] = serde_json::json!([]);
        assert!(refusal(&body(empty)).contains("admitted_through"));

        let mut unknown = class();
        unknown["admitted_through"] = serde_json::json!(["self_service"]);
        assert!(refusal(&body(unknown)).contains("self_service"));
    }

    #[test]
    fn a_launch_capability_ceiling_is_refused() {
        for pattern in [
            "ryeos.execute.tool.ryeos/core/fetch",
            "ryeos.execute.graph.ryeos/bundle-release/submit",
            "ryeos.execute.directive.ryeos/core/hello",
            "ryeos.execute.directive.x",
            "ryeos.execute.directive.*",
            "ryeos.execute.graph.*",
            "ryeos.execute.tool.*",
            "ryeos.execute.*",
            "ryeos.*",
            "*",
        ] {
            let mut class = class();
            class["scope_ceiling"] = serde_json::json!(["ryeos.fetch.item.*", pattern]);
            let message = refusal(&body(class));
            assert!(
                message.contains("launch capability"),
                "{pattern}: {message}"
            );
        }
    }

    #[test]
    fn a_non_launch_ceiling_is_accepted() {
        let mut class = class();
        class["scope_ceiling"] =
            serde_json::json!(["ryeos.execute.service.ui/*", "ryeos.fetch.item.*"]);
        assert!(MembershipPolicySection.parse(&ctx(), &body(class)).is_ok());
    }

    #[test]
    fn self_enrolment_enabled_is_refused() {
        let mut class = class();
        class["self_enrolment"]["enabled"] = Value::Bool(true);
        assert!(refusal(&body(class)).contains("self_enrolment"));
    }

    #[test]
    fn surfaces_must_be_a_non_empty_list_of_exact_refs() {
        let mut empty = class();
        empty["surfaces"] = serde_json::json!([]);
        assert!(refusal(&body(empty)).contains("must name at least one surface"));

        for bad in [
            "member-home",
            "surface:",
            "surface:ryeos/ui/*",
            "view:ryeos/ui/member-home",
        ] {
            let mut class = class();
            class["surfaces"] = serde_json::json!([bad]);
            assert!(
                refusal(&body(class)).contains("must be an exact `surface:` ref"),
                "{bad} must be refused"
            );
        }

        // The single-Surface field it replaced is refused, not read.
        let mut old = class();
        old.as_object_mut().unwrap().remove("surfaces");
        old["surface"] = Value::from("member-home");
        assert!(refusal(&body(old)).contains("unknown field"));
    }

    #[test]
    fn unknown_fields_are_refused() {
        let mut class = class();
        class["default"] = Value::Bool(true);
        assert!(refusal(&body(class)).contains("unknown field"));

        let mut quota = self::class();
        quota["quotas"]["bandwidth"] = Value::from(1);
        assert!(refusal(&body(quota)).contains("unknown field"));

        let mut body = body(self::class());
        body["ceiling"] = Value::from(1);
        assert!(refusal(&body).contains("unknown field"));
    }

    #[test]
    fn class_ids_are_validated() {
        let long = "a".repeat(65);
        for bad in ["", "Guest", "a_b", "a.b", long.as_str()] {
            let mut classes = serde_json::Map::new();
            classes.insert(bad.to_string(), class());
            let body = serde_json::json!({"schema": 2, "classes": classes});
            assert!(
                MembershipPolicySection.parse(&ctx(), &body).is_err(),
                "{bad:?}"
            );
        }
        let mut classes = serde_json::Map::new();
        classes.insert("a-1".into(), class());
        classes.insert("a".repeat(64), class());
        let ok = serde_json::json!({"schema": 2, "classes": classes});
        assert!(MembershipPolicySection.parse(&ctx(), &ok).is_ok());
    }

    #[test]
    fn unknown_schema_is_refused() {
        let mut body = body(class());
        body["schema"] = Value::from(3);
        assert!(MembershipPolicySection.parse(&ctx(), &body).is_err());
    }

    /// The member profile's policies with its membership section replaced by
    /// one class, so the cross-section check sees a real isolation body.
    fn member_profile_policies() -> std::collections::BTreeMap<String, Value> {
        let raw = std::fs::read_to_string(
            ryeos_engine::test_support::workspace_root()
                .join("bundles/.ryeos/node/init/profiles/member.yaml"),
        )
        .unwrap();
        let profile: crate::node_policy::generation::NodeInitProfile =
            serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw)).unwrap();
        let mut policies = profile.policies().clone();
        policies.insert(SECTION_NAME.into(), body(class()));
        policies
    }

    fn hosted_floor(policies: &mut std::collections::BTreeMap<String, Value>) -> &mut Vec<Value> {
        policies
            .get_mut("isolation")
            .unwrap()
            .pointer_mut("/policy/host_classes/hosted/requires_capabilities")
            .unwrap()
            .as_array_mut()
            .unwrap()
    }

    #[test]
    fn a_class_is_accepted_when_every_host_class_floor_requires_durable_storage() {
        let policies = member_profile_policies();
        check_generation(&policies).unwrap();
    }

    #[test]
    fn a_class_is_refused_when_a_host_class_floor_lacks_durable_storage() {
        let mut policies = member_profile_policies();
        hosted_floor(&mut policies).retain(|entry| entry != "storage:durable_root");
        let message = format!("{:#}", check_generation(&policies).unwrap_err());
        assert!(
            message.contains("membership_requires_durable_storage") && message.contains("`hosted`"),
            "{message}"
        );
    }

    #[test]
    fn the_hosted_node_profile_refuses_a_membership_class() {
        let raw = std::fs::read_to_string(
            ryeos_engine::test_support::workspace_root()
                .join("bundles/.ryeos/node/init/profiles/hosted-node.yaml"),
        )
        .unwrap();
        let profile: crate::node_policy::generation::NodeInitProfile =
            serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw)).unwrap();
        let mut policies = profile.policies().clone();
        policies.insert(SECTION_NAME.into(), body(class()));
        let message = format!("{:#}", check_generation(&policies).unwrap_err());
        assert!(
            message.contains("membership_requires_durable_storage"),
            "{message}"
        );
    }

    #[test]
    fn an_empty_membership_section_needs_no_durable_floor() {
        let mut policies = member_profile_policies();
        hosted_floor(&mut policies).retain(|entry| entry != "storage:durable_root");
        policies.insert(
            SECTION_NAME.into(),
            serde_json::json!({"schema": 2, "classes": {}}),
        );
        check_generation(&policies).unwrap();
    }

    #[test]
    fn owner_head_statements_not_required_parses_and_validates() {
        assert!(
            MembershipPolicySection
                .parse(&ctx(), &body(class()))
                .is_ok()
        );
    }

    #[test]
    fn owner_head_statements_required_is_refused_until_it_is_enforced() {
        let mut class = class();
        class["owner_head_statements"] = Value::String("required".into());
        let message = refusal(&body(class));
        assert!(
            message.contains(OWNER_HEAD_STATEMENTS_REQUIRED_NOT_ENFORCED),
            "{message}"
        );
    }

    #[test]
    fn an_unknown_owner_head_statements_value_is_refused() {
        let mut class = class();
        class["owner_head_statements"] = Value::String("sometimes".into());
        let message = refusal(&body(class));
        assert!(message.contains("sometimes"), "{message}");
    }

    #[test]
    fn a_schema_1_membership_section_is_refused_as_stale() {
        let body = serde_json::json!({"schema": 1, "classes": {}});
        assert!(refusal(&body).contains("schema is not current"));
    }

    #[test]
    fn record_self_extension_allowed_is_refused_until_it_is_read() {
        let mut class = class();
        class["record_self_extension"] = Value::String("allowed".into());
        let message = refusal(&body(class));
        assert!(
            message.contains(RECORD_SELF_EXTENSION_NOT_ENFORCED),
            "{message}"
        );
    }

    #[test]
    fn an_unknown_record_self_extension_value_is_refused() {
        let mut class = class();
        class["record_self_extension"] = Value::String("sometimes".into());
        let message = refusal(&body(class));
        assert!(message.contains("sometimes"), "{message}");
    }

    /// The base body and a candidate whose class has the value at `pointer`
    /// (a path inside the class) replaced.
    fn judged(pointer: &str, value: Value) -> (Value, Value) {
        let mut candidate_class = class();
        *candidate_class.pointer_mut(pointer).unwrap() = value;
        (body(class()), body(candidate_class))
    }

    #[test]
    fn a_widened_class_field_is_wider() {
        use serde_json::json;
        let cases = [
            (
                "scope added",
                "/scope_ceiling",
                json!(["ryeos.fetch.item.*", "x.y"]),
            ),
            (
                "surface added",
                "/surfaces",
                json!(["surface:ryeos/ui/member-home", "surface:a/b"]),
            ),
            (
                "allowlist entry added",
                "/execute_allowlist",
                json!(["tool:a/b"]),
            ),
            (
                "reviewed bundle added",
                "/runtime_cap_bundles_reviewed",
                json!(["core"]),
            ),
            (
                "interpreter product added",
                "/interpreter_products",
                json!(["python"]),
            ),
            ("limit raised", "/quotas/sessions", json!(3)),
            ("limit removed", "/quotas/requests_per_minute", Value::Null),
            ("zero limit raised", "/quotas/live_threads", json!(1)),
            ("bytes raised", "/quotas/max_request_bytes", json!(2097152)),
            (
                "daily provider contacts raised",
                "/quotas/provider_contacts_per_day",
                json!(5),
            ),
            (
                "session lifetime raised",
                "/lifetime/session_sliding_days",
                json!(8),
            ),
            (
                "retention raised",
                "/lifetime/retention_days_after_last_renewal",
                json!(91),
            ),
            (
                "listing turned on",
                "/directory_listed_by_default",
                json!(true),
            ),
            (
                "self enrolment turned on",
                "/self_enrolment/enabled",
                json!(true),
            ),
            (
                "record self extension allowed",
                "/record_self_extension",
                json!("allowed"),
            ),
        ];
        for (what, pointer, value) in cases {
            let (base, candidate) = judged(pointer, value);
            assert!(super::parses(&candidate), "{what}");
            assert!(super::widens(&base, &candidate), "{what}");
        }
    }

    #[test]
    fn an_added_class_is_wider() {
        let base = body(class());
        let mut candidate = base.clone();
        candidate["classes"]["visitor"] = class();
        assert!(super::widens(&base, &candidate));
        assert!(!super::widens(&candidate, &base));
    }

    #[test]
    fn lowered_or_removed_grants_are_not_wider() {
        use serde_json::json;
        let cases = [
            ("limit lowered", "/quotas/sessions", json!(1)),
            (
                "limit added where unlimited",
                "/quotas/storage_bytes",
                json!(10),
            ),
            ("limit zeroed", "/quotas/requests_per_minute", json!(0)),
            ("scope removed", "/scope_ceiling", json!([])),
            ("allowlist emptied", "/execute_allowlist", json!([])),
            (
                "lifetime lowered",
                "/lifetime/session_sliding_days",
                json!(1),
            ),
            (
                "purge flag flipped",
                "/lifetime/purge_after_retention",
                json!(false),
            ),
        ];
        for (what, pointer, value) in cases {
            let (base, candidate) = judged(pointer, value);
            assert!(!super::widens(&base, &candidate), "{what}");
        }
        let with_extra = {
            let mut two = body(class());
            two["classes"]["visitor"] = class();
            two
        };
        assert!(!super::widens(&with_extra, &body(class())));
    }

    #[test]
    fn the_same_body_is_not_wider() {
        let same = body(class());
        assert!(!super::widens(&same, &same));
        assert!(!super::widens(
            &super::grants_nothing(),
            &super::grants_nothing()
        ));
    }

    #[test]
    fn an_unparsable_body_is_not_judged() {
        let other_schema = serde_json::json!({"schema": 1, "classes": {}});
        let bare = serde_json::json!({"schema": 2});
        let mut missing_quota = body(class());
        missing_quota["classes"]["guest"]["quotas"]
            .as_object_mut()
            .unwrap()
            .remove("sessions");
        for unparsable in [other_schema, bare, missing_quota] {
            assert!(!super::parses(&unparsable));
            assert!(super::widens(&super::grants_nothing(), &unparsable));
            assert!(super::widens(&unparsable, &super::grants_nothing()));
        }
        assert!(super::parses(&super::grants_nothing()));
    }

    #[test]
    fn a_new_section_is_judged_against_an_empty_base() {
        let base = super::grants_nothing();
        assert!(super::widens(&base, &body(class())));
        assert!(!super::widens(
            &base,
            &serde_json::json!({"schema": 2, "classes": {}})
        ));
    }
}
