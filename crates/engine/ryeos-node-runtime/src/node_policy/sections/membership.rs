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
    /// Memory ceiling of the per-member parent scope every tool launch of a
    /// member runs under. `null` for a class that holds no launch capability.
    #[serde(deserialize_with = "required_nullable")]
    pub tool_memory_bytes: Option<u64>,
    /// Process ceiling of that same per-member parent scope.
    #[serde(deserialize_with = "required_nullable")]
    pub tool_processes: Option<u64>,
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
    /// What a member of this class may spend in one period, in USD
    /// nano-units, from the member's own principal account. The ledger reads
    /// it at each hold, never copying it when the account is created; zero
    /// refuses every spend. Required, with no default.
    pub spend_usd_nanos_per_period: u64,
    /// The length of that period, in seconds. Required, with no default.
    pub spend_period_secs: u64,
}

/// The shortest spend period a class may name (one hour).
pub const MIN_SPEND_PERIOD_SECS: u64 = 60 * 60;
/// The longest spend period a class may name (366 days).
pub const MAX_SPEND_PERIOD_SECS: u64 = 366 * 24 * 60 * 60;

/// The current schema of the membership section. Any other number is refused.
pub const MEMBERSHIP_POLICY_SCHEMA: u32 = 3;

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
        if !(MIN_SPEND_PERIOD_SECS..=MAX_SPEND_PERIOD_SECS).contains(&self.spend_period_secs) {
            bail!(
                "membership class `{id}` spend_period_secs must be between \
                 {MIN_SPEND_PERIOD_SECS} and {MAX_SPEND_PERIOD_SECS} (got {})",
                self.spend_period_secs
            );
        }
        // Whether a launch capability is allowed depends on the node's host
        // classes, which this section cannot see; `check_generation` judges
        // it against the isolation section.
        if self.scope_ceiling.iter().any(String::is_empty) {
            bail!("membership class `{id}` has an empty scope_ceiling pattern");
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

impl MembershipClass {
    /// How this class's ceiling reaches a launch capability, if it does: the
    /// pattern and whether it names one or covers one.
    fn launch_capability_reach(&self) -> Option<String> {
        self.scope_ceiling.iter().find_map(|pattern| {
            if let Some(namespace) = LAUNCH_CAPABILITY_NAMESPACES
                .iter()
                .find(|namespace| pattern.starts_with(*namespace))
            {
                return Some(format!(
                    "scope_ceiling `{pattern}` names a launch capability (under `{namespace}`)"
                ));
            }
            LAUNCH_CAPABILITY_PROBES
                .iter()
                .find(|probe| ryeos_runtime::authorizer::cap_matches(pattern, probe))
                .map(|probe| {
                    format!(
                        "scope_ceiling `{pattern}` covers a launch capability (it matches `{probe}`)"
                    )
                })
        })
    }
}

/// A class whose ceiling reaches a launch capability on a node with a host
/// class that does not enforce what a member's tool needs.
pub const MEMBERSHIP_LAUNCH_REQUIRES_ENFORCED_HOST_CLASS: &str =
    "membership_launch_requires_enforced_host_class";

/// A class whose ceiling reaches a launch capability without the per-member
/// tool scope quotas.
pub const MEMBERSHIP_LAUNCH_REQUIRES_TOOL_QUOTAS: &str = "membership_launch_requires_tool_quotas";

impl MembershipPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != MEMBERSHIP_POLICY_SCHEMA {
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
    // A member may hold a launch capability only where every host class the
    // profile declares enforces what a member's tool needs, and only with
    // its per-member tool scope quotas.
    let not_enforcing = super::isolation::host_classes_not_member_tool_enforcing(isolation)?;
    for (id, class) in &membership.classes {
        let Some(reach) = class.launch_capability_reach() else {
            continue;
        };
        if let Some((host_class, gap)) = not_enforcing.first() {
            bail!(
                "{MEMBERSHIP_LAUNCH_REQUIRES_ENFORCED_HOST_CLASS}: membership class `{id}` {reach}, \
                 but host class `{host_class}` does not enforce a member's tool: {gap}"
            );
        }
        if class
            .quotas
            .tool_memory_bytes
            .is_none_or(|bytes| bytes == 0)
            || class.quotas.tool_processes.is_none_or(|count| count == 0)
        {
            bail!(
                "{MEMBERSHIP_LAUNCH_REQUIRES_TOOL_QUOTAS}: membership class `{id}` {reach}, but \
                 tool_memory_bytes and tool_processes are not both set and positive"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUOTA_KEYS: [&str; 11] = [
        "sessions",
        "requests_per_minute",
        "max_request_bytes",
        "max_response_bytes",
        "enrolled_keys",
        "storage_bytes",
        "live_threads",
        "schedules",
        "provider_contacts_per_day",
        "tool_memory_bytes",
        "tool_processes",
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
                "provider_contacts_per_day": 0,
                "tool_memory_bytes": null,
                "tool_processes": null
            },
            "lifetime": {
                "session_sliding_days": 7,
                "retention_days_after_last_renewal": 90,
                "purge_after_retention": true
            },
            "directory_listed_by_default": false,
            "self_enrolment": {"enabled": false},
            "owner_head_statements": "not_required",
            "record_self_extension": "not_allowed",
            "spend_usd_nanos_per_period": 0,
            "spend_period_secs": 86400
        })
    }

    fn body(class: Value) -> Value {
        serde_json::json!({"schema": MEMBERSHIP_POLICY_SCHEMA, "classes": {"guest": class}})
    }

    fn refusal(body: &Value) -> String {
        format!(
            "{:#}",
            MembershipPolicySection.parse(&ctx(), body).err().unwrap()
        )
    }

    #[test]
    fn empty_classes_compile() {
        let body = serde_json::json!({"schema": MEMBERSHIP_POLICY_SCHEMA, "classes": {}});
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
            "spend_usd_nanos_per_period",
            "spend_period_secs",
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

    const LAUNCH_PATTERNS: [&str; 10] = [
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
    ];

    fn profile_policies(name: &str, class: Value) -> std::collections::BTreeMap<String, Value> {
        let raw = std::fs::read_to_string(
            ryeos_engine::test_support::workspace_root()
                .join(format!("bundles/.ryeos/node/init/profiles/{name}.yaml")),
        )
        .unwrap();
        let profile: crate::node_policy::generation::NodeInitProfile =
            serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw)).unwrap();
        let mut policies = profile.policies().clone();
        policies.insert(SECTION_NAME.into(), body(class));
        policies
    }

    fn tool_class(pattern: &str) -> Value {
        let mut class = class();
        class["scope_ceiling"] = serde_json::json!(["ryeos.fetch.item.*", pattern]);
        class["quotas"]["tool_memory_bytes"] = Value::from(268_435_456_u64);
        class["quotas"]["tool_processes"] = Value::from(64_u64);
        class
    }

    fn generation_refusal(policies: &std::collections::BTreeMap<String, Value>) -> String {
        format!("{:#}", check_generation(policies).unwrap_err())
    }

    #[test]
    fn a_launch_capability_ceiling_is_refused_on_a_non_enforcing_profile() {
        // `member` declares only `hosted`, which runs jobs without a sandbox.
        for pattern in LAUNCH_PATTERNS {
            let message = generation_refusal(&profile_policies("member", tool_class(pattern)));
            assert!(
                message.contains(MEMBERSHIP_LAUNCH_REQUIRES_ENFORCED_HOST_CLASS)
                    && message.contains("launch capability")
                    && message.contains("`hosted`"),
                "{pattern}: {message}"
            );
        }
    }

    #[test]
    fn a_launch_capability_ceiling_compiles_where_every_host_class_enforces() {
        // `contained-workflow` declares one fully enforcing `local` class.
        for pattern in LAUNCH_PATTERNS {
            check_generation(&profile_policies("contained-workflow", tool_class(pattern)))
                .unwrap_or_else(|error| panic!("{pattern}: {error:#}"));
        }
    }

    #[test]
    fn each_missing_enforcement_condition_refuses_a_launch_capability() {
        let local = "/policy/host_classes/local";
        let mut cases: Vec<(String, Box<dyn Fn(&mut Value)>)> = vec![
            (
                "mode".into(),
                Box::new(|class: &mut Value| class["mode"] = Value::from("disabled")),
            ),
            (
                "backend".into(),
                Box::new(|class: &mut Value| class["backend"] = Value::Null),
            ),
            (
                "process scopes".into(),
                Box::new(|class: &mut Value| {
                    class["process_scopes"] = serde_json::json!({"mode": "unconfigured"})
                }),
            ),
            (
                "trusted process-group sessions".into(),
                Box::new(|class: &mut Value| {
                    class["trusted_process_group_sessions"] = Value::Bool(true)
                }),
            ),
        ];
        for entry in ryeos_engine::isolation::MEMBER_TOOL_FLOOR {
            cases.push((
                format!("`{entry}`"),
                Box::new(move |class: &mut Value| {
                    class["requires_capabilities"]
                        .as_array_mut()
                        .unwrap()
                        .retain(|item| item != entry)
                }),
            ));
        }
        for (condition, mutate) in cases {
            let mut policies =
                profile_policies("contained-workflow", tool_class("ryeos.execute.tool.*"));
            mutate(
                policies
                    .get_mut("isolation")
                    .unwrap()
                    .pointer_mut(local)
                    .unwrap(),
            );
            // A class that no longer validates as an isolation class is
            // refused too; either way the launch-capable class does not compile.
            let error = match check_generation(&policies) {
                Ok(()) => panic!("{condition}: compiled"),
                Err(error) => format!("{error:#}"),
            };
            assert!(
                error.contains(MEMBERSHIP_LAUNCH_REQUIRES_ENFORCED_HOST_CLASS)
                    || error.contains("validate node isolation policy"),
                "{condition}: {error}"
            );
        }
    }

    #[test]
    fn a_launch_capability_needs_both_tool_quotas() {
        for (memory, processes) in [
            (Value::Null, Value::from(64_u64)),
            (Value::from(268_435_456_u64), Value::Null),
            (Value::from(0_u64), Value::from(64_u64)),
            (Value::from(268_435_456_u64), Value::from(0_u64)),
        ] {
            let mut class = tool_class("ryeos.execute.tool.*");
            class["quotas"]["tool_memory_bytes"] = memory.clone();
            class["quotas"]["tool_processes"] = processes.clone();
            let message = generation_refusal(&profile_policies("contained-workflow", class));
            assert!(
                message.contains(MEMBERSHIP_LAUNCH_REQUIRES_TOOL_QUOTAS),
                "{memory} {processes}: {message}"
            );
        }
    }

    #[test]
    fn a_class_without_a_launch_capability_needs_no_tool_quotas() {
        check_generation(&profile_policies("contained-workflow", class())).unwrap();
        check_generation(&profile_policies("member", class())).unwrap();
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
            let body = serde_json::json!({"schema": MEMBERSHIP_POLICY_SCHEMA, "classes": classes});
            assert!(
                MembershipPolicySection.parse(&ctx(), &body).is_err(),
                "{bad:?}"
            );
        }
        let mut classes = serde_json::Map::new();
        classes.insert("a-1".into(), class());
        classes.insert("a".repeat(64), class());
        let ok = serde_json::json!({"schema": MEMBERSHIP_POLICY_SCHEMA, "classes": classes});
        assert!(MembershipPolicySection.parse(&ctx(), &ok).is_ok());
    }

    #[test]
    fn unknown_schema_is_refused() {
        let mut body = body(class());
        body["schema"] = Value::from(MEMBERSHIP_POLICY_SCHEMA + 1);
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
            serde_json::json!({"schema": MEMBERSHIP_POLICY_SCHEMA, "classes": {}}),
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
    fn an_older_membership_schema_is_refused_as_stale() {
        for schema in 1..MEMBERSHIP_POLICY_SCHEMA {
            let body = serde_json::json!({"schema": schema, "classes": {}});
            assert!(refusal(&body).contains("schema is not current"), "{schema}");
        }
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
    fn a_spend_period_outside_its_bounds_is_refused_and_a_zero_spend_is_a_class() {
        for secs in [0, MIN_SPEND_PERIOD_SECS - 1, MAX_SPEND_PERIOD_SECS + 1] {
            let mut class = class();
            class["spend_period_secs"] = Value::from(secs);
            let message = refusal(&body(class));
            assert!(message.contains("spend_period_secs"), "{secs}: {message}");
        }
        for secs in [MIN_SPEND_PERIOD_SECS, MAX_SPEND_PERIOD_SECS] {
            let mut class = class();
            class["spend_period_secs"] = Value::from(secs);
            assert!(
                MembershipPolicySection.parse(&ctx(), &body(class)).is_ok(),
                "{secs}"
            );
        }
        // Zero is a valid limit: it refuses every spend at the hold.
        assert_eq!(class()["spend_usd_nanos_per_period"], 0);
        assert!(
            MembershipPolicySection
                .parse(&ctx(), &body(class()))
                .is_ok()
        );
        let mut negative = class();
        negative["spend_usd_nanos_per_period"] = Value::from(-1);
        assert!(
            MembershipPolicySection
                .parse(&ctx(), &body(negative))
                .is_err()
        );
    }

    #[test]
    fn an_unknown_record_self_extension_value_is_refused() {
        let mut class = class();
        class["record_self_extension"] = Value::String("sometimes".into());
        let message = refusal(&body(class));
        assert!(message.contains("sometimes"), "{message}");
    }
}
