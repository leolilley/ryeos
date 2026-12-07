//! Node-owned self-enrolment policy: which principals' keys may enrol
//! themselves on this node, the scopes the grant of an enrolled key holds, and
//! how long the grant lives.
//!
//! The operator signs the section once. A key whose owner (a pinned principal
//! record or a succession lineage) is one of `principals`
//! presents itself to the node, and the node writes an expiring grant carrying
//! exactly `scopes`. Eligibility decides only whether the grant is written; the
//! key's requests then run under the grant's scopes like any key's.
//!
//! Every field is stated by the operator: there is no code default. An empty
//! `principals` list disables self-enrolment. A generation that carries no
//! section at all compiles to [`SelfEnrolmentRecord::Absent`], which also
//! disables it, so a node whose profile predates the section keeps working.
//!
//! The section caps itself. A scope is refused, naming it, when:
//! - it holds a wildcard;
//! - its service item is classed `operator_only` or declares
//!   `issues_authority: true`, or it names an `authority_bearing` offline
//!   operation (so an enrolled key can never enrol or authorize another key,
//!   or touch trust, policy or authorization);
//! - it names a service or an offline operation that does not exist;
//! - the configured operator's own grant does not cover it;
//! - it is a launch capability on a hosted-class node, where no key holds one.
//!
//! The classification of a scope reads the signed service items and the
//! offline-operation table, never a list of names kept here, so a newly added
//! `operator_only` service is refused with no change to this file. The node
//! checks the scopes when it loads the policy and again each time it issues.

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

/// Most principals and most scopes one policy may list.
pub const MAX_ENTRIES: usize = 256;

/// The host class whose nodes never grant a launch capability to a key.
pub const HOSTED_HOST_CLASS: &str = "hosted";

pub const SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE: &str = "self_enrolment_scope_not_enrollable";
pub const SELF_ENROLMENT_SCOPE_UNKNOWN: &str = "self_enrolment_scope_unknown";
pub const SELF_ENROLMENT_SCOPE_WILDCARD: &str = "self_enrolment_scope_wildcard";
pub const SELF_ENROLMENT_SCOPE_NOT_COVERED: &str = "self_enrolment_scope_not_covered_by_operator";
pub const SELF_ENROLMENT_GAP_LIST_UNAVAILABLE: &str = "self_enrolment_gap_list_unavailable";
pub const SELF_ENROLMENT_SCOPE_BEYOND_HOST_FLOOR: &str =
    "self_enrolment_scope_beyond_host_class_floor";

/// The policy as the operator states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfEnrolmentPolicy {
    pub schema: u32,
    /// `pid:v1:<64 hex>` principals whose keys may self-enrol. Empty disables.
    pub principals: Vec<String>,
    /// The scopes an enrolled key's grant carries, exactly.
    pub scopes: Vec<String>,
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

    /// Structural checks that need nothing outside the section. A scope's
    /// wildcard is refused here whatever the principal list holds.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != CURRENT_SCHEMA {
            bail!("self_enrolment policy schema is not current");
        }
        if self.principals.len() > MAX_ENTRIES || self.scopes.len() > MAX_ENTRIES {
            bail!("self_enrolment lists more than {MAX_ENTRIES} principals or scopes");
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
        let mut seen = std::collections::BTreeSet::new();
        for scope in &self.scopes {
            if scope.contains('*') {
                return Err(SelfEnrolmentRefusal::ScopeWildcard {
                    scope: scope.clone(),
                }
                .into());
            }
            ryeos_runtime::authorizer::validate_scope_pattern(scope).map_err(|reason| {
                anyhow::anyhow!("self_enrolment scope `{scope}` is not a canonical scope: {reason}")
            })?;
            if !seen.insert(scope.as_str()) {
                bail!("self_enrolment lists scope `{scope}` more than once");
            }
        }
        if self.enabled() {
            if self.scopes.is_empty() {
                bail!("self_enrolment names principals but no scopes");
            }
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

    /// Check the stated scopes against everything outside the section and
    /// return the admitted policy, or `None` when self-enrolment is off.
    /// `classify` says what a scope names; it is read from the signed service
    /// items and the offline-operation table by the caller.
    pub fn admit(
        &self,
        facts: &AdmissionFacts<'_>,
        classify: &dyn Fn(&str) -> ScopeSubject,
    ) -> Result<Option<AdmittedSelfEnrolment>, SelfEnrolmentRefusal> {
        let Some(policy) = self.enabled_policy() else {
            return Ok(None);
        };
        let mut subjects = BTreeMap::new();
        for scope in &policy.scopes {
            subjects.insert(scope.clone(), classify(scope));
        }
        check_scopes(&policy.scopes, &subjects, facts)?;
        Ok(Some(AdmittedSelfEnrolment {
            policy: policy.clone(),
            gaps: facts.gaps.cloned().unwrap_or_default(),
            subjects,
        }))
    }
}

/// The services whose class is still unproven, read from the signed
/// service-class gap item in core. A scope whose service is listed is refused.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceGapList {
    services: std::collections::BTreeSet<String>,
}

impl ServiceGapList {
    /// The list a gap item's body states: `gaps` is a list of entries, each
    /// naming its `service`. Anything else is refused.
    pub fn from_value(body: &Value) -> anyhow::Result<Self> {
        let entries = body
            .get("gaps")
            .and_then(Value::as_array)
            .context("the gap item has no `gaps` list")?;
        let mut services = std::collections::BTreeSet::new();
        for entry in entries {
            let service = entry
                .get("service")
                .and_then(Value::as_str)
                .filter(|service| !service.is_empty())
                .context("a gap entry names no `service`")?;
            services.insert(service.to_owned());
        }
        Ok(Self { services })
    }

    /// A list that holds exactly `services`.
    pub fn of_services<'a>(services: impl IntoIterator<Item = &'a str>) -> Self {
        Self {
            services: services.into_iter().map(str::to_owned).collect(),
        }
    }

    pub fn lists(&self, service: &str) -> bool {
        self.services.contains(service)
    }
}

/// What a scope names, read from signed data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeSubject {
    /// A service item.
    Service {
        operator_only: bool,
        issues_authority: bool,
    },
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
    /// The signed gap list. `None` means it is absent, unreadable or failed
    /// verification: every scope is then refused, never read as "no gaps".
    /// [`AdmittedSelfEnrolment::recheck`] uses the list it was admitted with.
    pub gaps: Option<&'a ServiceGapList>,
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
    GapListUnavailable {
        scope: String,
    },
}

/// Why a scope can never be enrolled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotEnrollable {
    OperatorOnlyService,
    IssuesAuthority,
    AuthorityBearingOperation,
    /// The service's class is still listed as unproven in the signed gap item.
    ClassUnproven,
}

impl SelfEnrolmentRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ScopeNotEnrollable { .. } => SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE,
            Self::ScopeUnknown { .. } => SELF_ENROLMENT_SCOPE_UNKNOWN,
            Self::ScopeWildcard { .. } => SELF_ENROLMENT_SCOPE_WILDCARD,
            Self::ScopeNotCovered { .. } => SELF_ENROLMENT_SCOPE_NOT_COVERED,
            Self::ScopeBeyondHostFloor { .. } => SELF_ENROLMENT_SCOPE_BEYOND_HOST_FLOOR,
            Self::GapListUnavailable { .. } => SELF_ENROLMENT_GAP_LIST_UNAVAILABLE,
        }
    }

    /// The scope the refusal names.
    pub fn scope(&self) -> &str {
        match self {
            Self::ScopeNotEnrollable { scope, .. }
            | Self::ScopeUnknown { scope }
            | Self::ScopeWildcard { scope }
            | Self::ScopeNotCovered { scope }
            | Self::ScopeBeyondHostFloor { scope, .. }
            | Self::GapListUnavailable { scope } => scope,
        }
    }
}

impl std::fmt::Display for SelfEnrolmentRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let code = self.code();
        match self {
            Self::ScopeNotEnrollable { scope, reason } => {
                let why = match reason {
                    NotEnrollable::OperatorOnlyService => {
                        "its service is operator-only: only the operator may act through it"
                    }
                    NotEnrollable::IssuesAuthority => {
                        "its service issues authority, which an enrolled key must never hold"
                    }
                    NotEnrollable::AuthorityBearingOperation => {
                        "it names an authority-bearing offline operation"
                    }
                    NotEnrollable::ClassUnproven => {
                        "its service's class is still unproven (class unproven: it is listed in the signed service-class gap list)"
                    }
                };
                write!(
                    formatter,
                    "{code}: scope `{scope}` cannot be enrolled: {why}; remove it from the self_enrolment scopes"
                )
            }
            Self::ScopeUnknown { scope } => write!(
                formatter,
                "{code}: scope `{scope}` names no installed service and no offline operation; fix or remove it"
            ),
            Self::ScopeWildcard { scope } => write!(
                formatter,
                "{code}: scope `{scope}` holds a wildcard; self-enrolment grants exact scopes only"
            ),
            Self::ScopeNotCovered { scope } => write!(
                formatter,
                "{code}: scope `{scope}` is not covered by the configured operator's own grant; an enrolled key never holds more than the operator"
            ),
            Self::GapListUnavailable { scope } => write!(
                formatter,
                "{code}: scope `{scope}` cannot be judged: the signed service-class gap list is absent, unreadable or failed verification, so no scope is enrollable"
            ),
            Self::ScopeBeyondHostFloor { scope, host_class } => write!(
                formatter,
                "{code}: scope `{scope}` is a launch capability, which no key holds on a `{host_class}` node"
            ),
        }
    }
}

impl std::error::Error for SelfEnrolmentRefusal {}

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
        if facts.host_class == HOSTED_HOST_CLASS
            && super::membership::names_launch_capability(scope)
        {
            return Err(SelfEnrolmentRefusal::ScopeBeyondHostFloor {
                scope: scope.clone(),
                host_class: facts.host_class.to_owned(),
            });
        }
        let Some(gaps) = facts.gaps else {
            return Err(SelfEnrolmentRefusal::GapListUnavailable {
                scope: scope.clone(),
            });
        };
        let not_enrollable = |reason| SelfEnrolmentRefusal::ScopeNotEnrollable {
            scope: scope.clone(),
            reason,
        };
        match subjects
            .get(scope)
            .copied()
            .unwrap_or(ScopeSubject::Unresolved)
        {
            ScopeSubject::Service { .. }
                if scope
                    .strip_prefix("ryeos.execute.service.")
                    .is_some_and(|service| gaps.lists(service)) =>
            {
                return Err(not_enrollable(NotEnrollable::ClassUnproven));
            }
            ScopeSubject::Service {
                operator_only: true,
                ..
            } => return Err(not_enrollable(NotEnrollable::OperatorOnlyService)),
            ScopeSubject::Service {
                issues_authority: true,
                ..
            } => return Err(not_enrollable(NotEnrollable::IssuesAuthority)),
            ScopeSubject::OfflineOperation {
                authority_bearing: true,
            } => return Err(not_enrollable(NotEnrollable::AuthorityBearingOperation)),
            ScopeSubject::Unresolved | ScopeSubject::Other => {
                return Err(SelfEnrolmentRefusal::ScopeUnknown {
                    scope: scope.clone(),
                });
            }
            ScopeSubject::Service { .. } | ScopeSubject::OfflineOperation { .. } => {}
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

/// A policy whose scopes passed the load-time checks, with what each scope
/// named when it was read. The node keeps it and judges the same scopes again,
/// against the current operator grant and host class, each time it issues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedSelfEnrolment {
    policy: SelfEnrolmentPolicy,
    gaps: ServiceGapList,
    subjects: BTreeMap<String, ScopeSubject>,
}

impl AdmittedSelfEnrolment {
    pub fn policy(&self) -> &SelfEnrolmentPolicy {
        &self.policy
    }

    /// Judge the scopes again against `facts`. Called at every issue and
    /// renewal.
    pub fn recheck(&self, facts: &AdmissionFacts<'_>) -> Result<(), SelfEnrolmentRefusal> {
        let facts = AdmissionFacts {
            gaps: Some(&self.gaps),
            ..*facts
        };
        check_scopes(&self.policy.scopes, &self.subjects, &facts)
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
        let policy: SelfEnrolmentPolicy =
            serde_json::from_value(body.clone()).context("parse self_enrolment policy")?;
        policy.validate()?;
        Ok(Arc::new(SelfEnrolmentRecord::Configured(policy)))
    }

    fn when_absent(&self) -> Option<Arc<dyn ErasedNodePolicy>> {
        Some(Arc::new(SelfEnrolmentRecord::Absent))
    }
}

// ── Grant evidence ───────────────────────────────────────────────────────

/// Marks a grant the node wrote for a self-enrolled key. The grant's
/// `granted_by` field carries the evidence behind it.
const EVIDENCE_PREFIX: &str = "self-enrol|";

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
}

impl EnrolmentEvidence {
    /// The text a grant's `granted_by` field holds.
    pub fn to_granted_by(&self) -> String {
        format!(
            "{EVIDENCE_PREFIX}{}|{}|{}",
            self.owner, self.policy_generation, self.via
        )
    }

    /// The evidence in `granted_by`, or `None` when the grant is not an
    /// enrolled one.
    pub fn parse(granted_by: &str) -> Option<Self> {
        let rest = granted_by.strip_prefix(EVIDENCE_PREFIX)?;
        let mut parts = rest.splitn(3, '|');
        let owner = parts.next().filter(|owner| is_principal_id(owner))?;
        let policy_generation = parts.next().filter(|part| !part.is_empty())?;
        let via = parts.next().filter(|part| !part.is_empty())?;
        Some(Self {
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
        "scopes": [],
        "grant_lifetime_secs": 0,
        "renew_before_secs": 0
    })
}

/// Whether `candidate` lets more keys enrol or gives an enrolled key more: it
/// turns self-enrolment on from off (no principals), lists a principal the
/// base does not, lists a scope the base does not, or raises the grant
/// lifetime. A candidate with no principals enrols nobody and is never wider.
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
        scopes: base_scopes,
        grant_lifetime_secs: base_lifetime,
        // How early a grant may be renewed changes when a grant is renewed,
        // not what it holds or for how long.
        renew_before_secs: _,
    } = &base;
    let SelfEnrolmentPolicy {
        schema: _,
        principals,
        scopes,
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
        || scopes.iter().any(|scope| !base_scopes.contains(scope))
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
            "scopes": ["ryeos.execute.service.vault/list"],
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

    static NO_GAPS: ServiceGapList = ServiceGapList {
        services: std::collections::BTreeSet::new(),
    };

    fn facts<'a>(scopes: &'a [String], host_class: &'a str) -> AdmissionFacts<'a> {
        AdmissionFacts {
            operator_scopes: scopes,
            host_class,
            gaps: Some(&NO_GAPS),
        }
    }

    fn plain_service(_: &str) -> ScopeSubject {
        ScopeSubject::Service {
            operator_only: false,
            issues_authority: false,
        }
    }

    fn refusal(
        record: &SelfEnrolmentRecord,
        facts: &AdmissionFacts<'_>,
        classify: &dyn Fn(&str) -> ScopeSubject,
    ) -> SelfEnrolmentRefusal {
        record.admit(facts, classify).expect_err("a refusal")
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
            "scopes",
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
            record.admit(&facts(&scopes, "local"), &plain_service),
            Ok(None)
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
    fn a_wildcard_scope_is_refused_by_name() {
        for scope in ["*", "ryeos.execute.service.*", "ryeos.*"] {
            let mut body = body();
            body["scopes"] = json!([scope]);
            let error = parsed(&body).unwrap_err();
            let refusal = error
                .downcast_ref::<SelfEnrolmentRefusal>()
                .expect("a typed refusal");
            assert_eq!(refusal.code(), SELF_ENROLMENT_SCOPE_WILDCARD);
            assert_eq!(refusal.scope(), scope);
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
            ("scopes", json!([])),
            ("schema", json!(2)),
        ] {
            let mut body = body();
            body[field] = value;
            assert!(parsed(&body).is_err(), "{field}");
        }
    }

    #[test]
    fn an_operator_only_service_scope_is_refused_by_name() {
        let record = parsed(&body()).unwrap();
        let scopes = operator_scopes();
        let refused = refusal(&record, &facts(&scopes, "local"), &|_| {
            ScopeSubject::Service {
                operator_only: true,
                issues_authority: false,
            }
        });
        assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE);
        assert_eq!(refused.scope(), "ryeos.execute.service.vault/list");
    }

    #[test]
    fn a_service_that_issues_authority_is_refused_whatever_its_class() {
        let record = parsed(&body()).unwrap();
        let scopes = operator_scopes();
        let refused = refusal(&record, &facts(&scopes, "local"), &|_| {
            ScopeSubject::Service {
                operator_only: false,
                issues_authority: true,
            }
        });
        assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE);
    }

    #[test]
    fn an_authority_bearing_offline_operation_is_refused_and_a_plain_one_is_not() {
        let mut body = body();
        body["scopes"] = json!(["ryeos.offline.node.example"]);
        let record = parsed(&body).unwrap();
        let scopes = operator_scopes();
        let refused = refusal(&record, &facts(&scopes, "local"), &|_| {
            ScopeSubject::OfflineOperation {
                authority_bearing: true,
            }
        });
        assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE);
        assert!(
            record
                .admit(&facts(&scopes, "local"), &|_| {
                    ScopeSubject::OfflineOperation {
                        authority_bearing: false,
                    }
                })
                .unwrap()
                .is_some()
        );
    }

    fn owner_filtered(_: &str) -> ScopeSubject {
        ScopeSubject::Service {
            operator_only: false,
            issues_authority: false,
        }
    }

    #[test]
    fn a_gap_listed_service_is_refused_and_clearing_its_gap_makes_it_enrollable() {
        let record = parsed(&body()).unwrap();
        let scopes = operator_scopes();
        let listed = ServiceGapList::from_value(&json!({
            "gaps": [{ "service": "vault/list", "check": "filter_absent:x" }]
        }))
        .unwrap();
        let with_gap = AdmissionFacts {
            gaps: Some(&listed),
            ..facts(&scopes, "local")
        };
        let refused = refusal(&record, &with_gap, &owner_filtered);
        assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_NOT_ENROLLABLE);
        assert!(refused.to_string().contains("class unproven"), "{refused}");

        // The same list without that entry: no code change.
        let cleared = ServiceGapList::from_value(&json!({
            "gaps": [{ "service": "other/service", "check": "x" }]
        }))
        .unwrap();
        let without_gap = AdmissionFacts {
            gaps: Some(&cleared),
            ..facts(&scopes, "local")
        };
        assert!(
            record
                .admit(&without_gap, &owner_filtered)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn an_unavailable_gap_list_refuses_every_scope() {
        let mut body = body();
        body["scopes"] = json!([
            "ryeos.execute.service.vault/list",
            "ryeos.execute.service.vault/get"
        ]);
        let record = parsed(&body).unwrap();
        let scopes = operator_scopes();
        let unavailable = AdmissionFacts {
            gaps: None,
            ..facts(&scopes, "local")
        };
        let refused = refusal(&record, &unavailable, &owner_filtered);
        assert_eq!(refused.code(), SELF_ENROLMENT_GAP_LIST_UNAVAILABLE);
        assert!(ServiceGapList::from_value(&json!({})).is_err());
        assert!(ServiceGapList::from_value(&json!({"gaps": [{}]})).is_err());
    }

    #[test]
    fn a_scope_that_names_no_item_is_unknown() {
        let record = parsed(&body()).unwrap();
        let scopes = operator_scopes();
        let refused = refusal(&record, &facts(&scopes, "local"), &|_| {
            ScopeSubject::Unresolved
        });
        assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_UNKNOWN);
    }

    #[test]
    fn a_scope_beyond_the_operators_own_grant_is_refused() {
        let record = parsed(&body()).unwrap();
        let held = vec!["ryeos.execute.service.vault/get".to_owned()];
        let refused = refusal(&record, &facts(&held, "local"), &plain_service);
        assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_NOT_COVERED);
        let held = vec!["ryeos.execute.service.vault/list".to_owned()];
        assert!(
            record
                .admit(&facts(&held, "local"), &plain_service)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn a_hosted_class_node_refuses_a_launch_scope_at_load() {
        let mut body = body();
        body["scopes"] = json!(["ryeos.execute.tool.example"]);
        let record = parsed(&body).unwrap();
        let scopes = operator_scopes();
        let refused = refusal(&record, &facts(&scopes, HOSTED_HOST_CLASS), &|_| {
            ScopeSubject::Other
        });
        assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_BEYOND_HOST_FLOOR);
    }

    #[test]
    fn a_launch_family_scope_is_unknown_at_load() {
        let mut body = body();
        body["scopes"] = json!(["ryeos.execute.directive.example"]);
        let record = parsed(&body).unwrap();
        let scopes = operator_scopes();
        let refused = refusal(&record, &facts(&scopes, "local"), &|_| ScopeSubject::Other);
        assert_eq!(refused.code(), SELF_ENROLMENT_SCOPE_UNKNOWN);
    }

    #[test]
    fn the_scopes_are_judged_again_at_issue() {
        let record = parsed(&body()).unwrap();
        let scopes = operator_scopes();
        let admitted = record
            .admit(&facts(&scopes, "local"), &plain_service)
            .unwrap()
            .unwrap();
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
    fn a_judged_self_enrolment_widening_is_a_principal_scope_or_lifetime_gain() {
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
                "scope added",
                with(|b| {
                    b["scopes"] = json!(["ryeos.execute.service.vault/list", "ryeos.fetch.item.x"])
                }),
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
            ("scopes removed", with(|b| b["scopes"] = json!([]))),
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
                b.as_object_mut().unwrap().remove("scopes");
            }),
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
