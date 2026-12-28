//! What a node-signed authorized-key grant says beyond its key: the identity
//! that holds it, the roles it names, the capabilities it gives directly with
//! their scope, the conditions it requires, and how it was issued.
//!
//! The writer and the loader validate every field with the same functions in
//! this module, so a grant the node writes always loads and a grant the loader
//! accepts is one the writer could have written.
//!
//! A role is named, never copied: a grant naming a role holds the role's name
//! and none of its capabilities, so a role changed later gives its holders
//! what it says now.

use serde::{Deserialize, Serialize};

pub use ryeos_state::principal_id::PrincipalId;

/// Longest role name, in bytes.
pub const ROLE_NAME_MAX_BYTES: usize = 64;

/// A grant field that is missing, unknown or malformed, named by its path in
/// the grant body (for example `capabilities[2].scope` or `expires_at`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("grant field `{field}` {problem}")]
pub struct GrantFieldError {
    pub field: String,
    pub problem: String,
}

impl GrantFieldError {
    pub fn new(field: impl Into<String>, problem: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            problem: problem.into(),
        }
    }
}

/// Whose objects a capability reaches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantScope {
    /// Objects of every owner.
    Any,
    /// Objects the grant's own identity owns.
    Own,
    /// Objects these identities own.
    NamedOwners(Vec<PrincipalId>),
}

/// One capability a grant gives directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantCapability {
    /// The capability's name, in the pattern form service items require.
    pub name: String,
    pub scope: GrantScope,
    /// When present, the capability reaches only these resources: ids of the
    /// kind the service's owner declaration names. Absent means no narrowing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Vec<String>>,
    /// Whether the holder may pass this capability on. Every grant written
    /// states it; one written before the field existed reads as `true`, as
    /// such a capability could be passed on then.
    #[serde(default = "passed_on_by_default")]
    pub pass_on: bool,
    /// Facts the request must show for this capability to count. Empty: none.
    /// Judged beside the grant's own conditions, for this entry alone, so an
    /// entry can ask for the operator socket while its siblings do not.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<GrantCondition>,
}

fn passed_on_by_default() -> bool {
    true
}

impl GrantCapability {
    /// `name` at scope any, not narrowed.
    pub fn any(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            scope: GrantScope::Any,
            resources: None,
            pass_on: true,
            conditions: Vec::new(),
        }
    }

    /// `name` at the objects `owner` owns, narrowed to `resources` when given:
    /// what a holder passes on, which reaches no further than the giver's own.
    pub fn owned_by(
        name: impl Into<String>,
        owner: PrincipalId,
        resources: Option<Vec<String>>,
    ) -> Self {
        Self {
            scope: GrantScope::NamedOwners(vec![owner]),
            resources,
            ..Self::any(name)
        }
    }

    /// This capability, counting only for a request that shows `condition`.
    pub fn when(mut self, condition: GrantCondition) -> Self {
        self.conditions.push(condition);
        self
    }

    /// This capability, kept by its holder: it may not be passed on.
    pub fn kept(mut self) -> Self {
        self.pass_on = false;
        self
    }
}

/// A fact about how a request arrived or how its key is held that a grant
/// requires: the one condition type grants and roles share.
pub type GrantCondition = crate::condition::Condition;

/// How a grant came to be. Read by the check that judges a passed-on grant
/// against its issuer's holdings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueKind {
    /// Passed on from a capability the issuer holds; it works only while the
    /// issuer still holds it.
    PassedOn,
    /// Issued for the node under the capability to admit people; it stands on
    /// its own when its issuer changes or leaves.
    Admission,
    /// A key enrolled itself for its owner: it holds the role's capabilities
    /// only while its owner still holds them through a grant that is not
    /// itself enrolled, judged at every request like a passed-on grant. The
    /// issuer is the owner; the node did the writing.
    Enrolled,
}

impl IssueKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PassedOn => "passed_on",
            Self::Admission => "admission",
            Self::Enrolled => "enrolled",
        }
    }

    /// Whether a grant of this kind holds only what its issuer still holds,
    /// so the issuer chain judges it at every request.
    pub fn stands_on_issuer(self) -> bool {
        matches!(self, Self::PassedOn | Self::Enrolled)
    }
}

/// Who issued a grant and under what. The key and signed request that asked
/// for this generation of it (a renewal is a new generation) are the grant's
/// `authorized_by`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issuance {
    pub kind: IssueKind,
    /// The identity that issued the grant.
    pub issuer: PrincipalId,
    /// `fp:<64 hex>` of the key that passed the grant on. Stated only on a
    /// passed-on grant, and kept when the grant is renewed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// What an admission was made under, as text: the admission token, the
    /// self-enrolment evidence, or `genesis`. Absent on a passed-on grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// Where the receiving key's private half is held, as stated when the
    /// grant was issued: by the issuer of a passed-on grant, at genesis for a
    /// first holder's key, or by the claimant of an admission token. Stated
    /// on no other admission; the node cannot check it, and a custody
    /// condition judges it as stated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody: Option<ryeos_engine::trust::KeyCustody>,
}

/// Evidence text of the grants written when a node is first set up or its
/// authorization is reset.
pub const GENESIS_EVIDENCE: &str = "genesis";

/// Evidence prefix of a grant an admission-token claim writes; the token's
/// hash prefix follows it.
pub const TOKEN_EVIDENCE_PREFIX: &str = "admission:";

impl Issuance {
    /// Passed on by `issuer` from what it holds, through its key `key` (bare
    /// hex or `fp:<hex>`).
    pub fn passed_on(issuer: PrincipalId, key: &str) -> Self {
        Self {
            kind: IssueKind::PassedOn,
            issuer,
            key: Some(format!("fp:{}", key.strip_prefix("fp:").unwrap_or(key))),
            evidence: None,
            custody: None,
        }
    }

    /// This passed-on, genesis or token-admitted grant with the receiving
    /// key's custody as it is stated when the grant is issued.
    pub fn with_receiver_custody(mut self, custody: ryeos_engine::trust::KeyCustody) -> Self {
        self.custody = Some(custody);
        self
    }

    /// Passed on by `issuer` through its key `key` to the key that claimed
    /// the admission token `evidence` names (`admission:<token hash prefix>`):
    /// judged at use against what the minting key still holds, as any
    /// passed-on grant is.
    pub fn passed_on_by_token(issuer: PrincipalId, key: &str, evidence: String) -> Self {
        Self {
            evidence: Some(evidence),
            ..Self::passed_on(issuer, key)
        }
    }

    /// Whether this passed-on grant was written by the claim of an admission
    /// token the issuer's key minted.
    pub fn is_token_passed_on(&self) -> bool {
        self.kind == IssueKind::PassedOn
            && self
                .evidence
                .as_deref()
                .is_some_and(|evidence| evidence.starts_with(TOKEN_EVIDENCE_PREFIX))
    }

    /// Enrolled by a key of `owner` for itself: bounded by `owner`'s holdings
    /// now, through the grant of its key `bound_by` (bare hex or `fp:<hex>`)
    /// that held what the enrolment gives when it was written, under
    /// `evidence`.
    pub fn enrolled(owner: PrincipalId, bound_by: &str, evidence: impl Into<String>) -> Self {
        Self {
            kind: IssueKind::Enrolled,
            issuer: owner,
            key: Some(format!(
                "fp:{}",
                bound_by.strip_prefix("fp:").unwrap_or(bound_by)
            )),
            evidence: Some(evidence.into()),
            custody: None,
        }
    }

    /// Whether the key `key` (bare hex or `fp:<hex>`) is the owner's key
    /// whose grant bounded this enrolment.
    pub fn was_enrolled_under(&self, key: &str) -> bool {
        let bare = key.strip_prefix("fp:").unwrap_or(key);
        self.kind == IssueKind::Enrolled
            && self
                .key
                .as_deref()
                .and_then(|own| own.strip_prefix("fp:"))
                .is_some_and(|own| own == bare)
    }

    /// Issued for the node by `issuer` under `evidence`.
    pub fn admission(issuer: PrincipalId, evidence: impl Into<String>) -> Self {
        Self {
            kind: IssueKind::Admission,
            issuer,
            key: None,
            evidence: Some(evidence.into()),
            custody: None,
        }
    }

    /// The grant a node's setup, authorization reset or key rotation writes
    /// for its first holder: an admission by the node's own identity.
    pub fn genesis(node_identity: PrincipalId) -> Self {
        Self::admission(node_identity, GENESIS_EVIDENCE)
    }

    /// For fixtures written before grants recorded how they were issued: a
    /// key fingerprint (bare or `fp:`) passed the grant on, any other text is
    /// the evidence of an admission. The issuer is [`test_identity`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests(granted_by: &str) -> Self {
        let bare = granted_by.strip_prefix("fp:").unwrap_or(granted_by);
        if is_lower_sha256_hex(bare) {
            Self::passed_on(test_identity(), bare)
        } else {
            Self::admission(test_identity(), granted_by)
        }
    }

    /// Whether this is a grant the node issued at genesis (or an
    /// authorization reset) for one of its first holders: an admission by
    /// `node_identity` under the genesis evidence.
    pub fn is_genesis_by(&self, node_identity: &PrincipalId) -> bool {
        self.kind == IssueKind::Admission
            && self.issuer == *node_identity
            && self.evidence.as_deref() == Some(GENESIS_EVIDENCE)
    }

    /// Whether the key `key` (bare hex or `fp:<hex>`) passed this grant on.
    pub fn was_passed_on_by(&self, key: &str) -> bool {
        let bare = key.strip_prefix("fp:").unwrap_or(key);
        self.kind == IssueKind::PassedOn
            && self
                .key
                .as_deref()
                .and_then(|own| own.strip_prefix("fp:"))
                .is_some_and(|own| own == bare)
    }

    pub fn validate(&self) -> Result<(), GrantFieldError> {
        match (self.kind, &self.key) {
            (IssueKind::PassedOn | IssueKind::Enrolled, None) => {
                return Err(GrantFieldError::new(
                    "issued.key",
                    "is required on a passed-on or enrolled grant",
                ));
            }
            (IssueKind::Admission, Some(_)) => {
                return Err(GrantFieldError::new(
                    "issued.key",
                    "is not stated on an admission",
                ));
            }
            (_, Some(key)) if !key.strip_prefix("fp:").is_some_and(is_lower_sha256_hex) => {
                return Err(GrantFieldError::new(
                    "issued.key",
                    "must be `fp:` and a SHA-256 fingerprint",
                ));
            }
            _ => {}
        }
        match (self.kind, self.custody) {
            (IssueKind::Enrolled, Some(_)) => {
                return Err(GrantFieldError::new(
                    "issued.custody",
                    "is not stated on an enrolled grant",
                ));
            }
            (IssueKind::Admission, Some(_))
                if self.evidence.as_deref() != Some(GENESIS_EVIDENCE)
                    && !self
                        .evidence
                        .as_deref()
                        .is_some_and(|evidence| evidence.starts_with(TOKEN_EVIDENCE_PREFIX)) =>
            {
                return Err(GrantFieldError::new(
                    "issued.custody",
                    "is stated only on a passed-on, genesis or token-admitted grant",
                ));
            }
            (_, Some(ryeos_engine::trust::KeyCustody::Unknown)) => {
                return Err(GrantFieldError::new(
                    "issued.custody",
                    "names a custody this build does not know",
                ));
            }
            _ => {}
        }
        match (self.kind, &self.evidence) {
            (IssueKind::Admission | IssueKind::Enrolled, None) => Err(GrantFieldError::new(
                "issued.evidence",
                "is required on an admission or an enrolled grant",
            )),
            (IssueKind::PassedOn, Some(evidence))
                if !evidence.starts_with(TOKEN_EVIDENCE_PREFIX) =>
            {
                Err(GrantFieldError::new(
                    "issued.evidence",
                    "is stated on a passed-on grant only when an admission token's claim wrote it",
                ))
            }
            (_, Some(evidence)) if !is_plain_text(evidence) => Err(GrantFieldError::new(
                "issued.evidence",
                "must be non-empty text with no control character",
            )),
            _ => Ok(()),
        }
    }
}

/// Whether a grant issued as `issued` may name the roles of `content`: a
/// passed-on grant gives capabilities its issuer holds, and a role is not a
/// capability, so it names none. The one exception is the grant an
/// admission token's claim writes: the token names a role its minter held
/// entry by entry with leave to pass it on, and each entry of that role is
/// judged at use against what the minting key still holds. The writer and
/// the loader both ask.
pub fn passes_on_no_role(issued: &Issuance, content: &GrantContent) -> bool {
    issued.kind != IssueKind::PassedOn || content.roles.is_empty() || issued.is_token_passed_on()
}

/// Everything a grant says about who holds it and what it gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantContent {
    /// The identity that holds the grant.
    pub identity: PrincipalId,
    /// Display text only; nothing decides by it.
    pub label: String,
    pub roles: Vec<String>,
    pub capabilities: Vec<GrantCapability>,
    pub conditions: Vec<GrantCondition>,
}

impl GrantContent {
    /// A grant held by `identity` that gives each of `names` directly at
    /// scope any, names no role and requires no condition.
    pub fn direct_any(identity: PrincipalId, label: impl Into<String>, names: &[String]) -> Self {
        Self {
            identity,
            label: label.into(),
            roles: Vec::new(),
            capabilities: names.iter().cloned().map(GrantCapability::any).collect(),
            conditions: Vec::new(),
        }
    }

    /// A grant held by `identity` that gives each of `names` directly as
    /// `issued` says: a passed-on grant gives them at the objects its giver
    /// owns, narrowed to `resources` when given; any other grant at scope
    /// any. It names no role and requires no condition.
    pub fn given(
        identity: PrincipalId,
        label: impl Into<String>,
        names: &[String],
        issued: &Issuance,
        resources: Option<&[String]>,
    ) -> Self {
        if issued.kind != IssueKind::PassedOn {
            return Self::direct_any(identity, label, names);
        }
        Self {
            capabilities: names
                .iter()
                .map(|name| {
                    GrantCapability::owned_by(
                        name.clone(),
                        issued.issuer.clone(),
                        resources.map(<[String]>::to_vec),
                    )
                })
                .collect(),
            ..Self::direct_any(identity, label, &[])
        }
    }

    /// [`Self::direct_any`] held by a fixed identity, for fixtures that do
    /// not exercise who holds a grant.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests(label: impl Into<String>, names: &[String]) -> Self {
        Self::direct_any(test_identity(), label, names)
    }

    /// The names of the capabilities given directly at scope any with no
    /// narrowing: the only ones the service gate reads until it judges scope.
    pub fn gate_scopes(&self) -> Vec<String> {
        self.capabilities
            .iter()
            .filter(|capability| {
                capability.scope == GrantScope::Any && capability.resources.is_none()
            })
            .map(|capability| capability.name.clone())
            .collect()
    }

    /// The names of every direct capability, whatever its scope.
    pub fn capability_names(&self) -> Vec<String> {
        self.capabilities
            .iter()
            .map(|capability| capability.name.clone())
            .collect()
    }

    pub fn validate(&self) -> Result<(), GrantFieldError> {
        validate_label(&self.label)?;
        validate_roles(&self.roles)?;
        validate_capabilities(&self.capabilities)?;
        validate_conditions(&self.conditions)
    }
}

/// The identity fixtures hold grants under.
#[cfg(any(test, feature = "test-support"))]
pub fn test_identity() -> PrincipalId {
    format!("pid:v1:{}", "7".repeat(64))
        .parse()
        .expect("fixture identity parses")
}

/// `label`: non-empty display text.
pub fn validate_label(label: &str) -> Result<(), GrantFieldError> {
    if label.trim().is_empty() {
        return Err(GrantFieldError::new("label", "must not be empty"));
    }
    Ok(())
}

/// A role name: a lowercase ASCII letter, then lowercase letters, digits and
/// `-`, at most [`ROLE_NAME_MAX_BYTES`] bytes. Role items take their names
/// under the same rule.
pub fn validate_role_name(name: &str) -> Result<(), String> {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return Err("is empty".to_owned());
    };
    if name.len() > ROLE_NAME_MAX_BYTES {
        return Err(format!("is longer than {ROLE_NAME_MAX_BYTES} bytes"));
    }
    if !first.is_ascii_lowercase() {
        return Err(format!("{name:?} must begin with a lowercase letter"));
    }
    if !bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-') {
        return Err(format!(
            "{name:?} may hold only lowercase letters, digits and `-`"
        ));
    }
    Ok(())
}

/// `roles`: each a valid role name, none twice.
pub fn validate_roles(roles: &[String]) -> Result<(), GrantFieldError> {
    for (index, role) in roles.iter().enumerate() {
        validate_role_name(role).map_err(|problem| {
            GrantFieldError::new(
                format!("roles[{index}]"),
                format!("is not a role name: {problem}"),
            )
        })?;
        if roles[..index].contains(role) {
            return Err(GrantFieldError::new(
                format!("roles[{index}]"),
                format!("names {role:?} twice"),
            ));
        }
    }
    Ok(())
}

/// `capabilities`: each name a canonical capability pattern, each
/// `named_owners` and `resources` list non-empty with no duplicate.
pub fn validate_capabilities(capabilities: &[GrantCapability]) -> Result<(), GrantFieldError> {
    for (index, capability) in capabilities.iter().enumerate() {
        let field = |part: &str| format!("capabilities[{index}].{part}");
        ryeos_runtime::authorizer::validate_scope_pattern(&capability.name)
            .map_err(|reason| GrantFieldError::new(field("name"), reason))?;
        if let GrantScope::NamedOwners(owners) = &capability.scope {
            if owners.is_empty() {
                return Err(GrantFieldError::new(
                    field("scope.named_owners"),
                    "must name at least one owner",
                ));
            }
            if has_duplicate(owners) {
                return Err(GrantFieldError::new(
                    field("scope.named_owners"),
                    "names an owner twice",
                ));
            }
        }
        if let Some(resources) = &capability.resources {
            validate_resources(resources)
                .map_err(|problem| GrantFieldError::new(field("resources"), problem))?;
        }
        validate_conditions(&capability.conditions)
            .map_err(|error| GrantFieldError::new(field(&error.field), error.problem))?;
    }
    Ok(())
}

/// A capability's narrowing: at least one id, each non-empty text with no
/// whitespace or control character, none twice.
pub fn validate_resources(resources: &[String]) -> Result<(), String> {
    if resources.is_empty() {
        return Err("must name at least one resource; leave it out for no narrowing".to_owned());
    }
    for resource in resources {
        if resource.is_empty()
            || resource
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err(format!(
                "id {resource:?} must be non-empty with no whitespace or control character"
            ));
        }
    }
    if has_duplicate(resources) {
        return Err("names a resource twice".to_owned());
    }
    Ok(())
}

/// `conditions`: each names a known fact with known values, and no
/// condition twice.
pub fn validate_conditions(conditions: &[GrantCondition]) -> Result<(), GrantFieldError> {
    for (index, condition) in conditions.iter().enumerate() {
        condition
            .validate()
            .map_err(|problem| GrantFieldError::new(format!("conditions[{index}]"), problem))?;
        if conditions[..index].contains(condition) {
            return Err(GrantFieldError::new(
                format!("conditions[{index}]"),
                "names a condition twice",
            ));
        }
    }
    Ok(())
}

/// The keys a grant body may hold, and which of them it must.
const BODY_KEYS: &[(&str, bool)] = &[
    ("schema_version", true),
    ("principal_class", true),
    ("origin_site_id", false),
    ("fingerprint", true),
    ("public_key", true),
    ("identity", true),
    ("label", true),
    ("roles", true),
    ("conditions", true),
    ("created_at", true),
    ("expires_at", true),
    ("ends_at", false),
    ("capabilities", false),
    ("issued", true),
    ("authorized_by", true),
];
const CAPABILITY_KEYS: &[(&str, bool)] = &[
    ("name", true),
    ("scope", true),
    ("resources", false),
    ("pass_on", false),
    ("conditions", false),
];
const ISSUED_KEYS: &[(&str, bool)] = &[
    ("kind", true),
    ("issuer", true),
    ("key", false),
    ("evidence", false),
    ("custody", false),
];

/// Name the first missing or unknown key of a grant body before it is read
/// into its typed form, so a refusal names the field instead of carrying a
/// parser message.
pub fn check_body_keys(body: &toml::Table) -> Result<(), GrantFieldError> {
    check_keys(body, BODY_KEYS, "")?;
    if let Some(capabilities) = body.get("capabilities") {
        let toml::Value::Array(capabilities) = capabilities else {
            return Err(GrantFieldError::new(
                "capabilities",
                "must be a list of tables",
            ));
        };
        for (index, capability) in capabilities.iter().enumerate() {
            let toml::Value::Table(capability) = capability else {
                return Err(GrantFieldError::new(
                    format!("capabilities[{index}]"),
                    "must be a table",
                ));
            };
            check_keys(
                capability,
                CAPABILITY_KEYS,
                &format!("capabilities[{index}]."),
            )?;
        }
    }
    match body.get("conditions") {
        Some(toml::Value::Array(conditions)) => {
            for (index, condition) in conditions.iter().enumerate() {
                if !condition.is_table() {
                    return Err(GrantFieldError::new(
                        format!("conditions[{index}]"),
                        "must be a table",
                    ));
                }
            }
        }
        _ => return Err(GrantFieldError::new("conditions", "must be a list")),
    }
    match body.get("issued") {
        Some(toml::Value::Table(issued)) => check_keys(issued, ISSUED_KEYS, "issued.")?,
        _ => return Err(GrantFieldError::new("issued", "must be a table")),
    }
    Ok(())
}

fn check_keys(
    table: &toml::Table,
    allowed: &[(&str, bool)],
    prefix: &str,
) -> Result<(), GrantFieldError> {
    for (key, required) in allowed {
        if *required && !table.contains_key(*key) {
            return Err(GrantFieldError::new(format!("{prefix}{key}"), "is missing"));
        }
    }
    for key in table.keys() {
        if !allowed.iter().any(|(name, _)| name == key) {
            return Err(GrantFieldError::new(
                format!("{prefix}{key}"),
                "is not a grant field",
            ));
        }
    }
    Ok(())
}

fn has_duplicate<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(index, item)| items[..index].contains(item))
}

fn is_lower_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_plain_text(text: &str) -> bool {
    !text.trim().is_empty() && !text.chars().any(char::is_control)
}

#[cfg(test)]
#[path = "grant_body_tests.rs"]
mod tests;
