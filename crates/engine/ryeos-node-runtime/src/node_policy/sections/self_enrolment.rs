//! Node-owned self-enrolment policy: which principals' keys may enrol
//! themselves on this node, and how long the grant of an enrolled key lives.
//! What the grant gives is the role `caller_roles.unknown_key.listed` names.
//!
//! The operator signs the section once. A key whose owner (a pinned principal
//! record or a succession lineage) is one of `principals`
//! presents itself to the node, and the node writes an expiring grant of the
//! listed role. Eligibility decides only whether the grant is written; the
//! key's requests then run under the grant like any key's.
//!
//! Every field is stated by the operator: there is no code default. An empty
//! `principals` list disables self-enrolment. A generation that carries no
//! section at all compiles to [`SelfEnrolmentRecord::Absent`], which also
//! disables it, so a node whose profile predates the section keeps working.
//! The section's old `scopes` field is refused by name
//! ([`SELF_ENROLMENT_SCOPES_RETIRED`]): the listed role says what an enrolled
//! key holds.
//!
//! The role a key gets with no grant of its own ([`PathRole`]: the listed
//! role, and the role of a key's first contact) is capped. A capability of it
//! is refused, naming the field, the role and the capability, when:
//! - it holds a wildcard;
//! - it names a service (a service capability is not enrollable until the
//!   roles an enrolled key takes name what it may do), or an
//!   `authority_bearing` offline operation (so an enrolled key can never enrol
//!   or authorize another key, or touch trust, policy or authorization);
//! - it names a service or an offline operation that does not exist;
//! - the configured operator's own grant does not cover it;
//! - it is a launch capability on a hosted-class node, where no key holds one.
//!
//! The classification of a capability reads the signed service items and the
//! offline-operation table, never a list of names kept here. The node checks
//! the role when it loads the policy and again each time it issues.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "self_enrolment";

/// The only schema this section is read at.
pub const CURRENT_SCHEMA: u32 = 1;

/// Longest a self-enrolled grant may live, whatever the operator states.
pub const MAX_GRANT_LIFETIME_SECS: u64 = 366 * 24 * 60 * 60;

/// Most principals one policy may list.
pub const MAX_ENTRIES: usize = 256;

/// The host class whose nodes never grant a launch capability to a key.
pub const HOSTED_HOST_CLASS: &str = "hosted";

pub const SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE: &str = "self_enrolment_scope_not_enrollable";
pub const SELF_ENROLMENT_SCOPE_UNKNOWN: &str = "self_enrolment_scope_unknown";
pub const SELF_ENROLMENT_SCOPE_WILDCARD: &str = "self_enrolment_scope_wildcard";
pub const SELF_ENROLMENT_SCOPE_NOT_COVERED: &str = "self_enrolment_scope_not_covered_by_operator";
pub const SELF_ENROLMENT_SCOPE_BEYOND_HOST_FLOOR: &str =
    "self_enrolment_scope_beyond_host_class_floor";
/// The refusal for a section that still states `scopes`.
pub const SELF_ENROLMENT_SCOPES_RETIRED: &str = "self_enrolment_scopes_retired";

/// The policy as the operator states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfEnrolmentPolicy {
    pub schema: u32,
    /// `pid:v1:<64 hex>` principals whose keys may self-enrol. Empty disables.
    pub principals: Vec<String>,
    /// Seconds an enrolled grant lasts from issue or renewal.
    pub grant_lifetime_secs: u64,
    /// A grant may be renewed once fewer than this many seconds remain.
    pub renew_before_secs: u64,
}

fn is_principal_id(text: &str) -> bool {
    text.strip_prefix("pid:v1:")
        .is_some_and(|hex| lillux::crypto::Fingerprint::parse(hex).is_ok())
}

/// The operator-facing reason `text` is not a principal id: the parser's
/// reason, plus the lowercased form when only the case is wrong.
fn principal_id_reason(text: &str) -> String {
    let Some(hex) = text.strip_prefix("pid:v1:") else {
        return "it does not start with `pid:v1:`".to_owned();
    };
    match lillux::crypto::Fingerprint::parse(hex) {
        Ok(_) => "it is valid".to_owned(),
        Err(error) => {
            let lower = hex.to_ascii_lowercase();
            if lillux::crypto::Fingerprint::parse(&lower).is_ok() {
                format!("{error}; did you mean `pid:v1:{lower}`?")
            } else {
                error.to_string()
            }
        }
    }
}

impl SelfEnrolmentPolicy {
    /// Whether any principal may self-enrol under this policy.
    pub fn enabled(&self) -> bool {
        !self.principals.is_empty()
    }

    /// Whether `principal` (`pid:v1:` text) is one the operator listed.
    pub fn lists_principal(&self, principal: &str) -> bool {
        self.principals.iter().any(|listed| listed == principal)
    }

    /// Structural checks that need nothing outside the section.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != CURRENT_SCHEMA {
            bail!("self_enrolment policy schema is not current");
        }
        if self.principals.len() > MAX_ENTRIES {
            bail!("self_enrolment lists more than {MAX_ENTRIES} principals");
        }
        let mut seen = std::collections::BTreeSet::new();
        for principal in &self.principals {
            if !is_principal_id(principal) {
                bail!(
                    "self_enrolment principal `{principal}` is not a `pid:v1:<64 lowercase hex>` id: {}",
                    principal_id_reason(principal)
                );
            }
            if !seen.insert(principal.as_str()) {
                bail!("self_enrolment lists principal `{principal}` more than once");
            }
        }
        if self.enabled() {
            if self.grant_lifetime_secs == 0 || self.grant_lifetime_secs > MAX_GRANT_LIFETIME_SECS {
                bail!(
                    "self_enrolment grant_lifetime_secs must be between 1 and \
                     {MAX_GRANT_LIFETIME_SECS}"
                );
            }
            if self.renew_before_secs == 0 || self.renew_before_secs > self.grant_lifetime_secs {
                bail!("self_enrolment renew_before_secs must be between 1 and grant_lifetime_secs");
            }
        }
        Ok(())
    }
}

/// What the generation says about self-enrolment: a stated policy, or no
/// section at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelfEnrolmentRecord {
    /// The generation carries no `self_enrolment` section: self-enrolment is
    /// off.
    Absent,
    /// The operator's signed section.
    Configured(SelfEnrolmentPolicy),
}

impl TypedNodePolicy for SelfEnrolmentRecord {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

impl SelfEnrolmentRecord {
    /// The record in `snapshot`; a snapshot that holds none reads as absent.
    pub fn of(snapshot: &crate::node_policy::NodePolicySnapshot) -> Self {
        snapshot.require::<Self>().cloned().unwrap_or(Self::Absent)
    }

    /// The policy, when one is stated and lists at least one principal.
    pub fn enabled_policy(&self) -> Option<&SelfEnrolmentPolicy> {
        match self {
            Self::Configured(policy) if policy.enabled() => Some(policy),
            _ => None,
        }
    }

    /// Check the listed role against everything outside the section and
    /// return the admitted policy, or `None` when self-enrolment is off: no
    /// principal listed, or no role named under `unknown_key.listed`.
    /// `classify` says what a capability names; it is read from the signed
    /// service items and the offline-operation table by the caller.
    pub fn admit(
        &self,
        listed: Option<&PathRole<'_>>,
        facts: &AdmissionFacts<'_>,
        classify: &dyn Fn(&str) -> ScopeSubject,
    ) -> Result<Option<AdmittedSelfEnrolment>, RoleRefusal> {
        let (Some(policy), Some(listed)) = (self.enabled_policy(), listed) else {
            return Ok(None);
        };
        Ok(Some(AdmittedSelfEnrolment {
            policy: policy.clone(),
            role: AdmittedRole::admit(listed, facts, classify)?,
        }))
    }
}

/// The role a path gives a key the node holds no grant for, as the node read
/// it: the `caller_roles` field that names it, its name, and the names of its
/// capabilities.
#[derive(Debug, Clone, Copy)]
pub struct PathRole<'a> {
    /// `unknown_key.listed` or `unknown_key.open`.
    pub field: &'static str,
    pub role: &'a str,
    pub capabilities: &'a [String],
}

/// A path's role whose capabilities passed the caps, with what each named
/// when it was read. The node judges the same capabilities again, against
/// the current operator grant and host class, each time it issues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedRole {
    field: &'static str,
    role: String,
    capabilities: Vec<String>,
    subjects: BTreeMap<String, ScopeSubject>,
    #[cfg(any(test, feature = "test-support"))]
    unchecked: bool,
}

impl AdmittedRole {
    /// Judge `role`'s capabilities against what each names and the node's
    /// facts.
    pub fn admit(
        role: &PathRole<'_>,
        facts: &AdmissionFacts<'_>,
        classify: &dyn Fn(&str) -> ScopeSubject,
    ) -> Result<Self, RoleRefusal> {
        let subjects = role
            .capabilities
            .iter()
            .map(|capability| (capability.clone(), classify(capability)))
            .collect();
        let admitted = Self {
            field: role.field,
            role: role.role.to_owned(),
            capabilities: role.capabilities.to_vec(),
            subjects,
            #[cfg(any(test, feature = "test-support"))]
            unchecked: false,
        };
        admitted.recheck(facts)?;
        Ok(admitted)
    }

    /// A role kept as admitted without judging its capabilities, so a test
    /// can exercise the issue path over one the node's rules would refuse.
    #[cfg(any(test, feature = "test-support"))]
    pub fn unchecked_for_tests(field: &'static str, role: &str, capabilities: &[String]) -> Self {
        Self {
            field,
            role: role.to_owned(),
            capabilities: capabilities.to_vec(),
            subjects: BTreeMap::new(),
            unchecked: true,
        }
    }

    /// The role's name.
    pub fn role(&self) -> &str {
        &self.role
    }

    /// The names of the role's capabilities, as read when it was admitted.
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    /// Judge the capabilities again against `facts`. Called at every issue
    /// and renewal.
    pub fn recheck(&self, facts: &AdmissionFacts<'_>) -> Result<(), RoleRefusal> {
        #[cfg(any(test, feature = "test-support"))]
        if self.unchecked {
            return Ok(());
        }
        check_scopes(&self.capabilities, &self.subjects, facts).map_err(|refusal| RoleRefusal {
            field: self.field,
            role: self.role.clone(),
            refusal,
        })
    }
}

/// A capability of a path's role refused by the caps, naming the field and
/// the role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleRefusal {
    pub field: &'static str,
    pub role: String,
    pub refusal: SelfEnrolmentRefusal,
}

impl RoleRefusal {
    pub fn code(&self) -> &'static str {
        self.refusal.code()
    }

    /// The capability the refusal names.
    pub fn scope(&self) -> &str {
        self.refusal.scope()
    }
}

impl std::fmt::Display for RoleRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: node caller_roles policy `{}` names role `{}`, whose {}; a key holds that role \
             with no grant of its own",
            self.code(),
            self.field,
            self.role,
            self.refusal
        )
    }
}

impl std::error::Error for RoleRefusal {}

/// What a scope names, read from signed data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeSubject {
    /// A service item.
    Service,
    /// An offline operation.
    OfflineOperation { authority_bearing: bool },
    /// In the service or offline-operation namespace, but names no item.
    Unresolved,
    /// Any other capability family (fetch, launch, and so on). Never
    /// enrollable: it names no service item and no offline operation.
    Other,
}

/// The node facts a scope is judged against.
#[derive(Debug, Clone, Copy)]
pub struct AdmissionFacts<'a> {
    /// The scopes of the configured operator's own current grant.
    pub operator_scopes: &'a [String],
    /// The node's host class.
    pub host_class: &'a str,
}

/// Why a stated scope is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelfEnrolmentRefusal {
    ScopeNotEnrollable {
        scope: String,
        reason: NotEnrollable,
    },
    ScopeUnknown {
        scope: String,
    },
    ScopeWildcard {
        scope: String,
    },
    ScopeNotCovered {
        scope: String,
    },
    ScopeBeyondHostFloor {
        scope: String,
        host_class: String,
    },
}

/// Why a scope can never be enrolled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotEnrollable {
    /// A service scope: not enrollable until the roles an enrolled key takes
    /// name what it may do.
    ServiceScope,
    AuthorityBearingOperation,
}

impl SelfEnrolmentRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ScopeNotEnrollable { .. } => SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE,
            Self::ScopeUnknown { .. } => SELF_ENROLMENT_SCOPE_UNKNOWN,
            Self::ScopeWildcard { .. } => SELF_ENROLMENT_SCOPE_WILDCARD,
            Self::ScopeNotCovered { .. } => SELF_ENROLMENT_SCOPE_NOT_COVERED,
            Self::ScopeBeyondHostFloor { .. } => SELF_ENROLMENT_SCOPE_BEYOND_HOST_FLOOR,
        }
    }

    /// The scope the refusal names.
    pub fn scope(&self) -> &str {
        match self {
            Self::ScopeNotEnrollable { scope, .. }
            | Self::ScopeUnknown { scope }
            | Self::ScopeWildcard { scope }
            | Self::ScopeNotCovered { scope }
            | Self::ScopeBeyondHostFloor { scope, .. } => scope,
        }
    }
}

impl std::fmt::Display for SelfEnrolmentRefusal {
    /// What is wrong with the capability, for [`RoleRefusal`] to name the
    /// role around.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ScopeNotEnrollable { scope, reason } => {
                let why = match reason {
                    NotEnrollable::ServiceScope => {
                        "it names a service, and no role yet says what an enrolled key may do through one"
                    }
                    NotEnrollable::AuthorityBearingOperation => {
                        "it names an authority-bearing offline operation"
                    }
                };
                write!(formatter, "capability `{scope}` cannot be enrolled: {why}")
            }
            Self::ScopeUnknown { scope } => write!(
                formatter,
                "capability `{scope}` names no installed service and no offline operation"
            ),
            Self::ScopeWildcard { scope } => write!(
                formatter,
                "capability `{scope}` holds a wildcard; an enrolled key holds exact capabilities only"
            ),
            Self::ScopeNotCovered { scope } => write!(
                formatter,
                "capability `{scope}` is not covered by the configured operator's own grant; an enrolled key never holds more than the operator"
            ),
            Self::ScopeBeyondHostFloor { scope, host_class } => write!(
                formatter,
                "capability `{scope}` is a launch capability, which no key holds on a `{host_class}` node"
            ),
        }
    }
}

impl std::error::Error for SelfEnrolmentRefusal {}

/// One concrete capability of each launch kind. A scope pattern that
/// matches any of them can launch work.
const LAUNCH_CAPABILITY_PROBES: [&str; 3] = [
    "ryeos.execute.directive.x",
    "ryeos.execute.graph.x",
    "ryeos.execute.tool.x",
];

/// The capability namespaces of the launch kinds. A scope pattern inside
/// one of them names a launch capability, literal or wildcard.
const LAUNCH_CAPABILITY_NAMESPACES: [&str; 3] = [
    "ryeos.execute.directive.",
    "ryeos.execute.graph.",
    "ryeos.execute.tool.",
];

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

/// Judge `scopes` against what each names and the node's facts.
fn check_scopes(
    scopes: &[String],
    subjects: &BTreeMap<String, ScopeSubject>,
    facts: &AdmissionFacts<'_>,
) -> Result<(), SelfEnrolmentRefusal> {
    let authorizer = ryeos_runtime::authorizer::Authorizer::new();
    for scope in scopes {
        if scope.contains('*') {
            return Err(SelfEnrolmentRefusal::ScopeWildcard {
                scope: scope.clone(),
            });
        }
        if facts.host_class == HOSTED_HOST_CLASS && names_launch_capability(scope) {
            return Err(SelfEnrolmentRefusal::ScopeBeyondHostFloor {
                scope: scope.clone(),
                host_class: facts.host_class.to_owned(),
            });
        }
        let not_enrollable = |reason| SelfEnrolmentRefusal::ScopeNotEnrollable {
            scope: scope.clone(),
            reason,
        };
        match subjects
            .get(scope)
            .copied()
            .unwrap_or(ScopeSubject::Unresolved)
        {
            ScopeSubject::Service => return Err(not_enrollable(NotEnrollable::ServiceScope)),
            ScopeSubject::OfflineOperation {
                authority_bearing: true,
            } => return Err(not_enrollable(NotEnrollable::AuthorityBearingOperation)),
            ScopeSubject::Unresolved | ScopeSubject::Other => {
                return Err(SelfEnrolmentRefusal::ScopeUnknown {
                    scope: scope.clone(),
                });
            }
            ScopeSubject::OfflineOperation { .. } => {}
        }
        let covered = authorizer
            .authorize(
                facts.operator_scopes,
                &ryeos_runtime::authorizer::AuthorizationPolicy::require(scope),
            )
            .is_ok();
        if !covered {
            return Err(SelfEnrolmentRefusal::ScopeNotCovered {
                scope: scope.clone(),
            });
        }
    }
    Ok(())
}

/// A policy whose listed role passed the caps. The node keeps it and judges
/// the role again, against the current operator grant and host class, each
/// time it issues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedSelfEnrolment {
    policy: SelfEnrolmentPolicy,
    role: AdmittedRole,
}

impl AdmittedSelfEnrolment {
    /// A policy kept as admitted without judging the role, so a test can
    /// exercise the issue path over a capability the node's rules would
    /// refuse.
    #[cfg(any(test, feature = "test-support"))]
    pub fn unchecked_for_tests(
        policy: SelfEnrolmentPolicy,
        role: &str,
        capabilities: &[String],
    ) -> Self {
        Self {
            policy,
            role: AdmittedRole::unchecked_for_tests("unknown_key.listed", role, capabilities),
        }
    }

    pub fn policy(&self) -> &SelfEnrolmentPolicy {
        &self.policy
    }

    /// The listed role, as admitted.
    pub fn role(&self) -> &AdmittedRole {
        &self.role
    }

    /// Judge the role again against `facts`. Called at every issue and
    /// renewal.
    pub fn recheck(&self, facts: &AdmissionFacts<'_>) -> Result<(), RoleRefusal> {
        self.role.recheck(facts)
    }
}

pub struct SelfEnrolmentPolicySection;

impl NodePolicySection for SelfEnrolmentPolicySection {
    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn accepted_schemas(&self) -> &'static [u32] {
        &[CURRENT_SCHEMA]
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        refuse_retired_scopes(body)?;
        let policy: SelfEnrolmentPolicy =
            serde_json::from_value(body.clone()).context("parse self_enrolment policy")?;
        policy.validate()?;
        Ok(Arc::new(SelfEnrolmentRecord::Configured(policy)))
    }

    fn when_absent(&self) -> Option<Arc<dyn ErasedNodePolicy>> {
        Some(Arc::new(SelfEnrolmentRecord::Absent))
    }
}

/// A body that still states `scopes`, from before the listed role said what
/// an enrolled key holds, is refused by name.
fn refuse_retired_scopes(body: &Value) -> anyhow::Result<()> {
    if body.get("scopes").is_some() {
        bail!(
            "{SELF_ENROLMENT_SCOPES_RETIRED}: node self_enrolment policy states `scopes`, which \
             is retired: an enrolled key's grant is the role `caller_roles.unknown_key.listed` \
             names; remove `scopes` and name that role"
        );
    }
    Ok(())
}

// ── Grant evidence ───────────────────────────────────────────────────────

/// Marks a grant the node wrote for a self-enrolled key. The grant's
/// `granted_by` field carries the evidence behind it.
/// What the evidence of a self-enrolled grant starts with.
pub const EVIDENCE_PREFIX: &str = "self-enrol|";

/// What the node recorded about why it wrote an enrolled grant: the principal
/// the key's owner resolved to, the policy generation it read, and how the
/// owner resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolmentEvidence {
    /// `pid:v1:` text of the key's owner when the grant was written.
    pub owner: String,
    /// Digest of the node-policy generation the grant was issued under.
    pub policy_generation: String,
    /// How the owner resolved, as the owner graph's tagged form (it holds no
    /// `|`).
    pub via: String,
    /// Bare fingerprint of the owner's key whose grant bounded the
    /// enrolment: revoking that grant withdraws the enrolled one.
    pub bound_by: String,
}

impl EnrolmentEvidence {
    /// The text a grant's `granted_by` field holds.
    pub fn to_granted_by(&self) -> String {
        format!(
            "{EVIDENCE_PREFIX}{}|{}|{}|{}",
            self.owner, self.policy_generation, self.via, self.bound_by
        )
    }

    /// The evidence in `granted_by`, or `None` when the grant is not an
    /// enrolled one.
    pub fn parse(granted_by: &str) -> Option<Self> {
        let rest = granted_by.strip_prefix(EVIDENCE_PREFIX)?;
        let mut parts = rest.splitn(4, '|');
        let owner = parts.next().filter(|owner| is_principal_id(owner))?;
        let policy_generation = parts.next().filter(|part| !part.is_empty())?;
        let via = parts.next().filter(|part| !part.is_empty())?;
        let bound_by = parts.next().filter(|part| !part.is_empty())?;
        Some(Self {
            bound_by: bound_by.to_owned(),
            owner: owner.to_owned(),
            policy_generation: policy_generation.to_owned(),
            via: via.to_owned(),
        })
    }
}

/// The body as this section's current schema, or `None`.
fn read_current(body: &Value) -> Option<SelfEnrolmentPolicy> {
    serde_json::from_value::<SelfEnrolmentPolicy>(body.clone())
        .ok()
        .filter(|policy| policy.schema == CURRENT_SCHEMA)
}

/// Whether `body` reads as the current schema of this section.
pub fn parses(body: &Value) -> bool {
    read_current(body).is_some()
}

/// The body of a section that lets no principal self-enrol: an empty
/// principal list is off.
pub fn grants_nothing() -> Value {
    serde_json::json!({
        "schema": CURRENT_SCHEMA,
        "principals": [],
        "grant_lifetime_secs": 0,
        "renew_before_secs": 0
    })
}

/// Whether `candidate` lets more keys enrol or gives an enrolled key more: it
/// turns self-enrolment on from off (no principals), lists a principal the
/// base does not, or raises the grant lifetime. What an enrolled key holds is
/// the listed role, judged with `caller_roles`. A candidate with no principals enrols nobody and is never wider.
/// A body that does not read as the current schema of this section is judged
/// wider; [`parses`] tells that case apart.
pub fn widens(base: &Value, candidate: &Value) -> bool {
    let (Some(base), Some(candidate)) = (read_current(base), read_current(candidate)) else {
        return true;
    };
    // Every field is named, so a field added to the policy is a compile error
    // here until it is given a rule or stated to grant nothing.
    let SelfEnrolmentPolicy {
        // Checked on reading; grants nothing.
        schema: _,
        principals: base_principals,
        grant_lifetime_secs: base_lifetime,
        // How early a grant may be renewed changes when a grant is renewed,
        // not what it holds or for how long.
        renew_before_secs: _,
    } = &base;
    let SelfEnrolmentPolicy {
        schema: _,
        principals,
        grant_lifetime_secs,
        renew_before_secs: _,
    } = &candidate;
    // No principals is off: nobody enrols, whatever else the body holds.
    if principals.is_empty() {
        return false;
    }
    base_principals.is_empty()
        || principals
            .iter()
            .any(|principal| !base_principals.contains(principal))
        || grant_lifetime_secs > base_lifetime
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn context() -> NodePolicyContext {
        NodePolicyContext {
            section: SECTION_NAME.to_owned(),
            source_file: "/node/policies/self_enrolment.yaml".into(),
            signer_fingerprint: "ab".repeat(32),
        }
    }

    fn principal(byte: char) -> String {
        format!("pid:v1:{}", byte.to_string().repeat(64))
    }

    fn body() -> Value {
        json!({
            "schema": 1,
            "principals": [principal('a')],
            "grant_lifetime_secs": 3600,
            "renew_before_secs": 600,
        })
    }

    fn parsed(body: &Value) -> anyhow::Result<SelfEnrolmentRecord> {
        SelfEnrolmentPolicySection
            .parse(&context(), body)
            .map(|record| {
                record
                    .as_any()
                    .downcast_ref::<SelfEnrolmentRecord>()
                    .expect("typed record")
                    .clone()
            })
    }

    const OPERATOR_SCOPES: &[&str] = &["*"];

    #[test]
    fn uppercase_principal_is_refused_with_the_lowercased_fix() {
        let upper = "AB".repeat(32);
        let lower = upper.to_ascii_lowercase();
        let mut value = body();
        value["principals"] = json!([format!("pid:v1:{upper}")]);
        let error = parsed(&value).expect_err("refused").to_string();
        assert!(error.contains("64 lowercase hex"), "{error}");
        assert!(
            error.contains(&format!("did you mean `pid:v1:{lower}`?")),
            "{error}"
        );
        assert!(!is_principal_id(&format!("pid:v1:{upper}")));
        assert!(is_principal_id(&format!("pid:v1:{lower}")));
    }

    fn operator_scopes() -> Vec<String> {
        OPERATOR_SCOPES.iter().map(|s| (*s).to_owned()).collect()
    }

    fn facts<'a>(scopes: &'a [String], host_class: &'a str) -> AdmissionFacts<'a> {
        AdmissionFacts {
            operator_scopes: scopes,
            host_class,
        }
    }

    fn plain_operation(_: &str) -> ScopeSubject {
        ScopeSubject::OfflineOperation {
            authority_bearing: false,
        }
    }

    const LISTED: &str = "enrolled";

    fn capabilities(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn listed(capabilities: &[String]) -> PathRole<'_> {
        PathRole {
            field: "unknown_key.listed",
            role: LISTED,
            capabilities,
        }
    }

    fn example() -> Vec<String> {
        capabilities(&["ryeos.offline.node.example"])
    }

    fn admit(
        record: &SelfEnrolmentRecord,
        role: &[String],
        facts: &AdmissionFacts<'_>,
        classify: &dyn Fn(&str) -> ScopeSubject,
    ) -> Result<Option<AdmittedSelfEnrolment>, RoleRefusal> {
        record.admit(Some(&listed(role)), facts, classify)
    }

    fn refusal(
        record: &SelfEnrolmentRecord,
        role: &[String],
        facts: &AdmissionFacts<'_>,
        classify: &dyn Fn(&str) -> ScopeSubject,
    ) -> RoleRefusal {
        admit(record, role, facts, classify).expect_err("a refusal")
    }

    #[test]
    fn section_compiles_a_stated_policy() {
        let record = parsed(&body()).unwrap();
        assert!(record.enabled_policy().is_some());
    }

    #[test]
    fn a_missing_field_is_refused_there_is_no_code_default() {
        for field in [
            "schema",
            "principals",
            "grant_lifetime_secs",
            "renew_before_secs",
        ] {
            let mut body = body();
            body.as_object_mut().unwrap().remove(field);
            assert!(parsed(&body).is_err(), "{field} must be required");
        }
        let mut extra = body();
        extra["unknown"] = json!(1);
        assert!(parsed(&extra).is_err());
    }

    #[test]
    fn empty_principals_disables_self_enrolment() {
        let mut body = body();
        body["principals"] = json!([]);
        let record = parsed(&body).unwrap();
        assert!(record.enabled_policy().is_none());
        let scopes = operator_scopes();
        assert_eq!(
            admit(
                &record,
                &example(),
                &facts(&scopes, "local"),
                &plain_operation
            ),
            Ok(None)
        );
    }

    #[test]
    fn no_listed_role_disables_self_enrolment() {
        let record = parsed(&body()).unwrap();
        let scopes = operator_scopes();
        assert_eq!(
            record.admit(None, &facts(&scopes, "local"), &plain_operation),
            Ok(None)
        );
    }

    #[test]
    fn a_section_that_still_states_scopes_is_refused_by_name() {
        let mut body = body();
        body["scopes"] = json!(["ryeos.offline.node.example"]);
        let error = parsed(&body).expect_err("refused").to_string();
        assert!(error.starts_with(SELF_ENROLMENT_SCOPES_RETIRED), "{error}");
        assert!(error.contains("`scopes`"), "{error}");
        assert!(error.contains("caller_roles.unknown_key.listed"), "{error}");
        // An empty list is still the retired field.
        body["scopes"] = json!([]);
        assert!(
            parsed(&body)
                .unwrap_err()
                .to_string()
                .starts_with(SELF_ENROLMENT_SCOPES_RETIRED)
        );
    }

    #[test]
    fn an_absent_section_is_a_typed_record_that_disables_it() {
        let absent = SelfEnrolmentPolicySection
            .when_absent()
            .expect("the section states what its absence means");
        let record = absent
            .as_any()
            .downcast_ref::<SelfEnrolmentRecord>()
            .unwrap();
        assert_eq!(record, &SelfEnrolmentRecord::Absent);
        assert!(record.enabled_policy().is_none());
    }

    #[test]
    fn a_wildcard_capability_is_refused_naming_the_field_and_role() {
        let record = parsed(&body()).unwrap();
        let held = operator_scopes();
        for scope in ["*", "ryeos.execute.service.*", "ryeos.*"] {
            let refused = refusal(
                &record,
                &capabilities(&[scope]),
                &facts(&held, "local"),
                &plain_operation,
            );
            assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_WILDCARD);
            assert_eq!(refused.scope(), scope);
            let text = refused.to_string();
            assert!(text.starts_with(SELF_ENROLMENT_SCOPE_WILDCARD), "{text}");
            assert!(text.contains("`unknown_key.listed`"), "{text}");
            assert!(text.contains(&format!("role `{LISTED}`")), "{text}");
        }
    }

    #[test]
    fn principals_and_numbers_are_checked() {
        for (field, value) in [
            ("principals", json!(["not-a-principal"])),
            ("principals", json!([principal('a'), principal('a')])),
            ("grant_lifetime_secs", json!(0)),
            ("renew_before_secs", json!(0)),
            ("renew_before_secs", json!(7200)),
            ("schema", json!(2)),
        ] {
            let mut body = body();
            body[field] = value;
            assert!(parsed(&body).is_err(), "{field}");
        }
    }

    #[test]
    fn a_service_scope_is_refused_by_name_whatever_its_item_says() {
        let record = parsed(&body()).unwrap();
        let scopes = operator_scopes();
        let role = capabilities(&["ryeos.execute.service.vault/list"]);
        let refused = refusal(&record, &role, &facts(&scopes, "local"), &|_| {
            ScopeSubject::Service
        });
        assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE);
        assert_eq!(refused.scope(), "ryeos.execute.service.vault/list");
    }

    #[test]
    fn an_authority_bearing_offline_operation_is_refused_and_a_plain_one_is_not() {
        let record = parsed(&body()).unwrap();
        let scopes = operator_scopes();
        let refused = refusal(&record, &example(), &facts(&scopes, "local"), &|_| {
            ScopeSubject::OfflineOperation {
                authority_bearing: true,
            }
        });
        assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE);
        assert!(
            admit(
                &record,
                &example(),
                &facts(&scopes, "local"),
                &plain_operation
            )
            .unwrap()
            .is_some()
        );
    }

    #[test]
    fn a_scope_that_names_no_item_is_unknown() {
        let record = parsed(&body()).unwrap();
        let scopes = operator_scopes();
        let refused = refusal(&record, &example(), &facts(&scopes, "local"), &|_| {
            ScopeSubject::Unresolved
        });
        assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_UNKNOWN);
    }

    #[test]
    fn a_scope_beyond_the_operators_own_grant_is_refused() {
        let record = parsed(&body()).unwrap();
        let held = vec!["ryeos.offline.node.other".to_owned()];
        let refused = refusal(
            &record,
            &example(),
            &facts(&held, "local"),
            &plain_operation,
        );
        assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_NOT_COVERED);
        let held = vec!["ryeos.offline.node.example".to_owned()];
        assert!(
            admit(
                &record,
                &example(),
                &facts(&held, "local"),
                &plain_operation
            )
            .unwrap()
            .is_some()
        );
    }

    #[test]
    fn a_hosted_class_node_refuses_a_launch_scope_at_load() {
        let record = parsed(&body()).unwrap();
        let scopes = operator_scopes();
        let role = capabilities(&["ryeos.execute.tool.example"]);
        let refused = refusal(&record, &role, &facts(&scopes, HOSTED_HOST_CLASS), &|_| {
            ScopeSubject::Other
        });
        assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_BEYOND_HOST_FLOOR);
    }

    #[test]
    fn a_launch_family_scope_is_unknown_at_load() {
        let record = parsed(&body()).unwrap();
        let scopes = operator_scopes();
        let role = capabilities(&["ryeos.execute.directive.example"]);
        let refused = refusal(&record, &role, &facts(&scopes, "local"), &|_| {
            ScopeSubject::Other
        });
        assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_UNKNOWN);
    }

    #[test]
    fn the_scopes_are_judged_again_at_issue() {
        let record = parsed(&body()).unwrap();
        let scopes = operator_scopes();
        let admitted = admit(
            &record,
            &example(),
            &facts(&scopes, "local"),
            &plain_operation,
        )
        .unwrap()
        .unwrap();
        assert_eq!(admitted.role().role(), LISTED);
        assert_eq!(admitted.role().capabilities(), example().as_slice());
        admitted.recheck(&facts(&scopes, "local")).unwrap();
        let narrowed = vec!["ryeos.execute.service.vault/get".to_owned()];
        assert_eq!(
            admitted
                .recheck(&facts(&narrowed, "local"))
                .unwrap_err()
                .code(),
            SELF_ENROLMENT_SCOPE_NOT_COVERED
        );
    }

    #[test]
    fn evidence_round_trips_through_the_grant_text() {
        let evidence = EnrolmentEvidence {
            owner: principal('c'),
            policy_generation: "d".repeat(64),
            via: format!(
                "{{\"kind\":\"record\",\"principal_head\":\"{}\"}}",
                "e".repeat(16)
            ),
            bound_by: "f".repeat(64),
        };
        assert_eq!(
            EnrolmentEvidence::parse(&evidence.to_granted_by()),
            Some(evidence)
        );
        assert_eq!(EnrolmentEvidence::parse("admission:token"), None);
        assert_eq!(
            EnrolmentEvidence::parse(&format!("fp:{}", "a".repeat(64))),
            None
        );
    }

    fn with(mutate: impl Fn(&mut Value)) -> Value {
        let mut candidate = body();
        mutate(&mut candidate);
        candidate
    }

    #[test]
    fn a_judged_self_enrolment_widening_is_a_principal_or_lifetime_gain() {
        let base = body();
        for (what, candidate) in [
            (
                "principal added",
                with(|b| b["principals"] = json!([principal('a'), principal('b')])),
            ),
            (
                "principal replaced",
                with(|b| b["principals"] = json!([principal('b')])),
            ),
            (
                "lifetime raised",
                with(|b| b["grant_lifetime_secs"] = json!(7200)),
            ),
        ] {
            assert!(super::widens(&base, &candidate), "{what}");
        }
    }

    #[test]
    fn off_to_opened_is_wider() {
        let off = with(|b| b["principals"] = json!([]));
        assert!(super::widens(&off, &body()));
        assert!(super::widens(&super::grants_nothing(), &body()));
    }

    #[test]
    fn a_lowered_or_removed_self_enrolment_is_not_wider() {
        let base = body();
        for (what, candidate) in [
            (
                "lifetime lowered",
                with(|b| b["grant_lifetime_secs"] = json!(60)),
            ),
            ("principals removed", with(|b| b["principals"] = json!([]))),
            (
                "renewal window raised alone",
                with(|b| b["renew_before_secs"] = json!(900)),
            ),
        ] {
            assert!(!super::widens(&base, &candidate), "{what}");
        }
        let two = with(|b| b["principals"] = json!([principal('a'), principal('b')]));
        assert!(!super::widens(&two, &base));
    }

    #[test]
    fn a_same_self_enrolment_body_is_not_wider() {
        assert!(!super::widens(&body(), &body()));
        assert!(!super::widens(
            &super::grants_nothing(),
            &super::grants_nothing()
        ));
    }

    #[test]
    fn an_unparsable_self_enrolment_body_is_not_judged() {
        for unparsable in [
            json!({"schema": 1}),
            with(|b| b["schema"] = json!(2)),
            with(|b| {
                b.as_object_mut().unwrap().remove("principals");
            }),
            with(|b| b["scopes"] = json!([])),
        ] {
            assert!(!super::parses(&unparsable));
            assert!(super::widens(&super::grants_nothing(), &unparsable));
        }
        assert!(super::parses(&body()));
        assert!(super::parses(&super::grants_nothing()));
    }

    #[test]
    fn a_new_self_enrolment_section_is_judged_against_an_empty_base() {
        assert!(super::widens(&super::grants_nothing(), &body()));
        let closed = with(|b| b["principals"] = json!([]));
        assert!(!super::widens(&super::grants_nothing(), &closed));
    }
}
