//! The delegated credential-profile slot: the name of a credential profile a
//! target node offers to a forwarded principal, the exact capability that
//! lets the principal use it, and the typed refusals around both.
//!
//! The slot is a profile id and nothing else. The values behind it never
//! travel with a launch; the target operator stores them under the profile on
//! the target node. The capability is exact: a wildcard grant never satisfies
//! it, so a broad grant cannot reach a credential by accident.

/// The capability family a forwarded principal needs, one exact capability per
/// profile: `ryeos.use.credential_profile.<profile id>`. Only the target
/// operator issues it, through the principal's authorized-key grant.
pub const CREDENTIAL_PROFILE_CAPABILITY_PREFIX: &str = "ryeos.use.credential_profile.";

/// Longest delegable profile id.
pub const DELEGABLE_PROFILE_ID_MAX_BYTES: usize = 64;

pub const CODE_SLOT_ABSENT: &str = "credential_profile_slot_absent";
pub const CODE_SLOT_INVALID: &str = "credential_profile_slot_invalid";
pub const CODE_UNGRANTED: &str = "credential_profile_ungranted";
pub const CODE_UNKNOWN: &str = "credential_profile_unknown";
pub const CODE_NOT_DELEGABLE: &str = "credential_profile_not_delegable";
pub const CODE_OWNER_MISMATCH: &str = "credential_profile_owner_mismatch";
pub const CODE_REVOKED: &str = "credential_profile_revoked";
pub const CODE_SLOT_MISMATCH: &str = "credential_profile_slot_mismatch";
pub const CODE_CAP_UNENFORCED: &str = "credential_profile_cap_unenforced";
pub const CODE_CAP_REQUIRED: &str = "credential_profile_cap_required";

/// Why a delegated credential-profile slot, or the profile behind it, was
/// refused. Every variant carries its facts as fields; none carries a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialProfileRefusal {
    /// The launch named no slot where one is required.
    SlotAbsent,
    /// The slot is not a delegable profile id.
    SlotInvalid { slot: String, reason: String },
    /// The principal's scopes lack the exact capability for the profile.
    Ungranted {
        profile_id: String,
        required_capability: String,
    },
    /// The target node holds no such profile.
    Unknown { profile_id: String },
    /// The profile exists but its operator did not create it delegable.
    NotDelegable { profile_id: String },
    /// The profile is held for another principal.
    OwnerMismatch { profile_id: String },
    /// The profile is not active; `state` is its recorded state.
    Revoked { profile_id: String, state: String },
    /// A session names a profile other than the one its launch sealed.
    SlotMismatch {
        sealed_profile_id: String,
        requested_profile_id: String,
    },
    /// A delegable profile was created with a spend cap the node cannot
    /// enforce yet. Only an explicit `null` cap is accepted.
    CapUnenforced { profile_id: String },
    /// A delegable profile was created without stating its spend cap.
    CapRequired { profile_id: String },
}

impl CredentialProfileRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::SlotAbsent => CODE_SLOT_ABSENT,
            Self::SlotInvalid { .. } => CODE_SLOT_INVALID,
            Self::Ungranted { .. } => CODE_UNGRANTED,
            Self::Unknown { .. } => CODE_UNKNOWN,
            Self::NotDelegable { .. } => CODE_NOT_DELEGABLE,
            Self::OwnerMismatch { .. } => CODE_OWNER_MISMATCH,
            Self::Revoked { .. } => CODE_REVOKED,
            Self::SlotMismatch { .. } => CODE_SLOT_MISMATCH,
            Self::CapUnenforced { .. } => CODE_CAP_UNENFORCED,
            Self::CapRequired { .. } => CODE_CAP_REQUIRED,
        }
    }

    /// The HTTP status the refusal answers with.
    pub fn status(&self) -> u16 {
        match self {
            Self::SlotAbsent
            | Self::SlotInvalid { .. }
            | Self::CapUnenforced { .. }
            | Self::CapRequired { .. } => 400,
            Self::Ungranted { .. } | Self::NotDelegable { .. } | Self::OwnerMismatch { .. } => 403,
            Self::Unknown { .. } => 404,
            Self::Revoked { .. } | Self::SlotMismatch { .. } => 409,
        }
    }

    /// The refusal's structured answer: its stable code, a sentence naming the
    /// cure, and each fact as its own field.
    pub fn body(&self) -> serde_json::Value {
        let mut body = serde_json::json!({
            "code": self.code(),
            "error": self.to_string(),
        });
        let fields = match self {
            Self::SlotAbsent => serde_json::json!({}),
            Self::SlotInvalid { slot, reason } => {
                serde_json::json!({ "slot": slot, "reason": reason })
            }
            Self::Ungranted {
                profile_id,
                required_capability,
            } => serde_json::json!({
                "profile_id": profile_id,
                "required_capability": required_capability,
            }),
            Self::Unknown { profile_id }
            | Self::NotDelegable { profile_id }
            | Self::OwnerMismatch { profile_id }
            | Self::CapUnenforced { profile_id }
            | Self::CapRequired { profile_id } => serde_json::json!({ "profile_id": profile_id }),
            Self::Revoked { profile_id, state } => {
                serde_json::json!({ "profile_id": profile_id, "state": state })
            }
            Self::SlotMismatch {
                sealed_profile_id,
                requested_profile_id,
            } => serde_json::json!({
                "sealed_profile_id": sealed_profile_id,
                "requested_profile_id": requested_profile_id,
            }),
        };
        if let (Some(body), serde_json::Value::Object(fields)) = (body.as_object_mut(), fields) {
            body.extend(fields);
        }
        body
    }
}

impl std::fmt::Display for CredentialProfileRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SlotAbsent => write!(
                f,
                "{CODE_SLOT_ABSENT}: the launch names no credential profile slot"
            ),
            Self::SlotInvalid { slot, reason } => write!(
                f,
                "{CODE_SLOT_INVALID}: credential profile slot {slot:?} is not valid: {reason}"
            ),
            Self::Ungranted {
                profile_id,
                required_capability,
            } => write!(
                f,
                "{CODE_UNGRANTED}: credential profile {profile_id:?} is not granted to this principal; \
                 the target operator grants it with the exact capability {required_capability}"
            ),
            Self::Unknown { profile_id } => write!(
                f,
                "{CODE_UNKNOWN}: this node holds no credential profile {profile_id:?}"
            ),
            Self::NotDelegable { profile_id } => write!(
                f,
                "{CODE_NOT_DELEGABLE}: credential profile {profile_id:?} was not created delegable; \
                 that is fixed when the profile is created"
            ),
            Self::OwnerMismatch { profile_id } => write!(
                f,
                "{CODE_OWNER_MISMATCH}: credential profile {profile_id:?} is held for another principal"
            ),
            Self::Revoked { profile_id, state } => write!(
                f,
                "{CODE_REVOKED}: credential profile {profile_id:?} is {state}, not active"
            ),
            Self::SlotMismatch {
                sealed_profile_id,
                requested_profile_id,
            } => write!(
                f,
                "{CODE_SLOT_MISMATCH}: the launch was sealed to credential profile \
                 {sealed_profile_id:?}, not {requested_profile_id:?}"
            ),
            Self::CapUnenforced { profile_id } => write!(
                f,
                "{CODE_CAP_UNENFORCED}: credential profile {profile_id:?} states a spend cap, which \
                 this node cannot enforce yet; state `spend_cap: null` (each execution is bounded \
                 by its own spend limit)"
            ),
            Self::CapRequired { profile_id } => write!(
                f,
                "{CODE_CAP_REQUIRED}: a delegable credential profile ({profile_id:?}) must state \
                 `spend_cap`; only `null` is accepted today"
            ),
        }
    }
}

impl std::error::Error for CredentialProfileRefusal {}

/// Check that `profile_id` can be a delegable profile id: 1 to
/// [`DELEGABLE_PROFILE_ID_MAX_BYTES`] bytes of lowercase ASCII letters,
/// digits, `_` and `-`. The charset keeps the capability string a plain
/// `verb.kind.subject` with no separator inside the subject.
pub fn validate_delegable_profile_id(profile_id: &str) -> Result<(), CredentialProfileRefusal> {
    let invalid = |reason: &str| CredentialProfileRefusal::SlotInvalid {
        slot: profile_id.to_owned(),
        reason: reason.to_owned(),
    };
    if profile_id.is_empty() {
        return Err(invalid("it is empty"));
    }
    if profile_id.len() > DELEGABLE_PROFILE_ID_MAX_BYTES {
        return Err(invalid("it is longer than 64 bytes"));
    }
    if !profile_id.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
    }) {
        return Err(invalid(
            "it may hold only lowercase letters, digits, `_` and `-`",
        ));
    }
    Ok(())
}

/// The exact capability that lets a principal use the delegable profile.
pub fn credential_profile_capability(profile_id: &str) -> Result<String, CredentialProfileRefusal> {
    validate_delegable_profile_id(profile_id)?;
    Ok(format!(
        "{CREDENTIAL_PROFILE_CAPABILITY_PREFIX}{profile_id}"
    ))
}

/// Whether `scopes` hold the exact capability for `profile_id`. Only equality
/// counts: `*`, `ryeos.*` and `ryeos.use.*` never satisfy it.
pub fn scopes_grant_credential_profile(
    scopes: &[String],
    profile_id: &str,
) -> Result<bool, CredentialProfileRefusal> {
    let required = credential_profile_capability(profile_id)?;
    Ok(scopes.iter().any(|scope| scope == &required))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_capability_is_the_exact_family_string() {
        assert_eq!(
            credential_profile_capability("team-claude_2").unwrap(),
            "ryeos.use.credential_profile.team-claude_2"
        );
    }

    #[test]
    fn profile_ids_outside_the_charset_are_refused_with_the_slot_as_a_field() {
        let too_long = "a".repeat(DELEGABLE_PROFILE_ID_MAX_BYTES + 1);
        for slot in [
            "",
            "Team",
            "team claude",
            "team:claude",
            "team.claude",
            "team/claude",
            "team*",
            "\u{e9}",
            too_long.as_str(),
        ] {
            let refusal = validate_delegable_profile_id(slot).unwrap_err();
            assert_eq!(refusal.code(), CODE_SLOT_INVALID, "{slot:?}");
            assert_eq!(refusal.status(), 400);
            assert_eq!(refusal.body()["slot"], slot);
        }
        assert!(validate_delegable_profile_id(&"a".repeat(DELEGABLE_PROFILE_ID_MAX_BYTES)).is_ok());
    }

    #[test]
    fn only_the_exact_capability_grants_the_profile() {
        let scopes = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let exact = scopes(&["ryeos.use.credential_profile.team"]);
        assert!(scopes_grant_credential_profile(&exact, "team").unwrap());
        // Planted controls: every wider or neighbouring grant is refused.
        for wider in [
            "*",
            "ryeos.*",
            "ryeos.use.*",
            "ryeos.use.credential_profile.*",
            "ryeos.use.credential_profile.team2",
            "ryeos.use.credential_profile.tea",
            "ryeos.use.vault.operator",
        ] {
            assert!(
                !scopes_grant_credential_profile(&scopes(&[wider]), "team").unwrap(),
                "{wider} must not grant the profile"
            );
        }
        assert!(!scopes_grant_credential_profile(&[], "team").unwrap());
    }

    #[test]
    fn every_refusal_carries_a_distinct_code_and_its_facts_as_fields() {
        let refusals = [
            CredentialProfileRefusal::SlotAbsent,
            CredentialProfileRefusal::SlotInvalid {
                slot: "S".into(),
                reason: "r".into(),
            },
            CredentialProfileRefusal::Ungranted {
                profile_id: "p".into(),
                required_capability: "ryeos.use.credential_profile.p".into(),
            },
            CredentialProfileRefusal::Unknown {
                profile_id: "p".into(),
            },
            CredentialProfileRefusal::NotDelegable {
                profile_id: "p".into(),
            },
            CredentialProfileRefusal::OwnerMismatch {
                profile_id: "p".into(),
            },
            CredentialProfileRefusal::Revoked {
                profile_id: "p".into(),
                state: "revoked".into(),
            },
            CredentialProfileRefusal::SlotMismatch {
                sealed_profile_id: "a".into(),
                requested_profile_id: "b".into(),
            },
            CredentialProfileRefusal::CapUnenforced {
                profile_id: "p".into(),
            },
            CredentialProfileRefusal::CapRequired {
                profile_id: "p".into(),
            },
        ];
        let mut codes = std::collections::BTreeSet::new();
        for refusal in &refusals {
            let body = refusal.body();
            assert_eq!(body["code"], refusal.code());
            assert!(body["error"].as_str().unwrap().starts_with(refusal.code()));
            assert!(codes.insert(refusal.code()), "{}", refusal.code());
        }
        assert_eq!(codes.len(), 10);
        let ungranted = refusals[2].body();
        assert_eq!(
            ungranted["required_capability"],
            "ryeos.use.credential_profile.p"
        );
        assert_eq!(refusals[2].status(), 403);
        assert_eq!(refusals[3].status(), 404);
        assert_eq!(refusals[6].status(), 409);
        assert_eq!(refusals[7].body()["sealed_profile_id"], "a");
    }
}
