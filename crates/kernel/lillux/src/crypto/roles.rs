//! The key algorithms each key role admits, held in one table. A boundary that
//! takes a key for a role reads the role's admitted set here and refuses any
//! other algorithm with `key_algorithm_not_admitted_for_role`.
//!
//! A trust-registry signer is judged under the row named by its own persisted
//! role string (`publisher`, `operator`, `project_author`, `authoring`), so a
//! key's row follows what the registry records it as.
//!
//! Roles held by the node, the operator, the trust registry and the vault and
//! recovery paths, and every item signature, admit Ed25519 only, always.
//! Person-held keys (a member principal's keys, member client keys, device
//! keys) are the only roles whose set may grow, when the path admitting them
//! is built; until then they admit Ed25519 only. The operator principal's keys
//! enter through the operator role, which never grows.

use std::fmt;

use super::key::{KeyAlgorithm, KeyNotAdmitted, KeyParseError, PublicKey};

/// The role names a boundary passes; each is a row of [`KEY_ROLES`].
pub mod role {
    pub const OPERATOR: &str = "operator";
    pub const NODE: &str = "node";
    pub const REMOTE_NODE: &str = "remote node";
    pub const PUBLISHER: &str = "publisher";
    pub const PROJECT_AUTHOR: &str = "project_author";
    pub const AUTHORING: &str = "authoring";
    pub const ITEM_SIGNER: &str = "item signer";
    pub const VAULT: &str = "vault";
    pub const RECOVERY: &str = "recovery";
    pub const PRINCIPAL_KEY: &str = "principal key";
    pub const ADMITTED_MEMBER: &str = "admitted member";
    pub const AUTHORIZED_KEY: &str = "authorized key";
    pub const DEVICE: &str = "device";
}

const ED25519: &[KeyAlgorithm] = &[KeyAlgorithm::Ed25519];

/// One key role and the algorithms it admits.
pub struct KeyRoleEntry {
    pub role: &'static str,
    pub admitted: &'static [KeyAlgorithm],
    /// Whether the role may ever admit another algorithm: true only for
    /// person-held keys used for that person's own acts.
    pub person_held: bool,
}

/// Every key role a boundary names.
pub const KEY_ROLES: &[KeyRoleEntry] = &[
    KeyRoleEntry {
        role: role::OPERATOR,
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: role::NODE,
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: role::REMOTE_NODE,
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: role::PUBLISHER,
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: role::PROJECT_AUTHOR,
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: role::AUTHORING,
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: role::ITEM_SIGNER,
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: role::VAULT,
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: role::RECOVERY,
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: role::PRINCIPAL_KEY,
        admitted: ED25519,
        person_held: true,
    },
    KeyRoleEntry {
        role: role::ADMITTED_MEMBER,
        admitted: ED25519,
        person_held: true,
    },
    KeyRoleEntry {
        role: role::AUTHORIZED_KEY,
        admitted: ED25519,
        person_held: true,
    },
    KeyRoleEntry {
        role: role::DEVICE,
        admitted: ED25519,
        person_held: true,
    },
];

/// The algorithms `role` admits. An unknown role admits nothing, so a
/// boundary naming a role missing from the table refuses every key.
pub fn admitted_algorithms(role: &str) -> &'static [KeyAlgorithm] {
    admitted_algorithms_in(KEY_ROLES, role)
}

/// [`admitted_algorithms`] read from `table`: production passes
/// [`KEY_ROLES`]; a test may pass a planted table.
pub fn admitted_algorithms_in(table: &[KeyRoleEntry], role: &str) -> &'static [KeyAlgorithm] {
    table
        .iter()
        .find(|entry| entry.role == role)
        .map_or(&[], |entry| entry.admitted)
}

/// Admit `key` for `role` from the table.
pub fn require_role<'k>(key: &'k PublicKey, role: &str) -> Result<&'k PublicKey, KeyNotAdmitted> {
    key.require(admitted_algorithms(role), role)
}

/// Why a key offered for a role was refused: it did not parse, or the role
/// does not admit its algorithm. Both carry their stable code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoleKeyRefusal {
    Malformed(KeyParseError),
    NotAdmitted(KeyNotAdmitted),
}

impl RoleKeyRefusal {
    /// The stable refusal code.
    pub const fn code(&self) -> &'static str {
        match self {
            RoleKeyRefusal::Malformed(error) => error.code(),
            RoleKeyRefusal::NotAdmitted(error) => error.code(),
        }
    }
}

impl fmt::Display for RoleKeyRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RoleKeyRefusal::Malformed(error) => write!(f, "{}: {error}", error.code()),
            RoleKeyRefusal::NotAdmitted(error) => write!(f, "{}: {error}", error.code()),
        }
    }
}

impl std::error::Error for RoleKeyRefusal {}

/// Parse a tagged `<algorithm>:<base64>` key and admit it for `role`.
pub fn admit_tagged(text: &str, role: &str) -> Result<PublicKey, RoleKeyRefusal> {
    admit_tagged_in(KEY_ROLES, text, role)
}

/// Admit an already parsed key for `role`.
pub fn admit_key(key: PublicKey, role: &str) -> Result<PublicKey, RoleKeyRefusal> {
    admit_key_in(KEY_ROLES, key, role)
}

/// [`admit_tagged`] judged against `table`.
pub fn admit_tagged_in(
    table: &[KeyRoleEntry],
    text: &str,
    role: &str,
) -> Result<PublicKey, RoleKeyRefusal> {
    let key = PublicKey::parse(text).map_err(RoleKeyRefusal::Malformed)?;
    admit_key_in(table, key, role)
}

/// [`admit_key`] judged against `table`.
pub fn admit_key_in(
    table: &[KeyRoleEntry],
    key: PublicKey,
    role: &str,
) -> Result<PublicKey, RoleKeyRefusal> {
    key.require(admitted_algorithms_in(table, role), role)
        .map_err(RoleKeyRefusal::NotAdmitted)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The P-256 base point, uncompressed.
    const P256_GENERATOR: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    fn p256_key() -> PublicKey {
        let bytes: Vec<u8> = (0..P256_GENERATOR.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&P256_GENERATOR[i..i + 2], 16).unwrap())
            .collect();
        PublicKey::from_raw(KeyAlgorithm::P256, &bytes).unwrap()
    }

    #[test]
    fn roles_never_admitting_p256_are_exactly_the_non_person_roles() {
        for entry in KEY_ROLES {
            if !entry.person_held {
                assert_eq!(
                    entry.admitted, ED25519,
                    "{} must admit Ed25519 only",
                    entry.role
                );
            }
            assert!(
                entry.admitted.contains(&KeyAlgorithm::Ed25519),
                "{}",
                entry.role
            );
        }
        let never: Vec<&str> = KEY_ROLES
            .iter()
            .filter(|e| !e.person_held)
            .map(|e| e.role)
            .collect();
        for role in [
            role::OPERATOR,
            role::NODE,
            role::REMOTE_NODE,
            role::PUBLISHER,
            role::PROJECT_AUTHOR,
            role::AUTHORING,
            role::ITEM_SIGNER,
            role::VAULT,
            role::RECOVERY,
        ] {
            assert!(never.contains(&role), "{role} is a never-P-256 role");
        }
        let flippable: Vec<&str> = KEY_ROLES
            .iter()
            .filter(|e| e.person_held)
            .map(|e| e.role)
            .collect();
        assert_eq!(
            flippable,
            [
                role::PRINCIPAL_KEY,
                role::ADMITTED_MEMBER,
                role::AUTHORIZED_KEY,
                role::DEVICE
            ]
        );
    }

    #[test]
    fn every_role_refuses_p256_today_typed() {
        let key = p256_key();
        for entry in KEY_ROLES {
            let refused = require_role(&key, entry.role).unwrap_err();
            assert_eq!(
                refused.code(),
                "key_algorithm_not_admitted_for_role",
                "{}",
                entry.role
            );
            assert_eq!(refused.role, entry.role);
        }
    }

    #[test]
    fn admit_tagged_refuses_typed_and_admits_ed25519_unchanged() {
        use base64::Engine as _;
        let tagged = format!(
            "p256:{}",
            base64::engine::general_purpose::STANDARD.encode(p256_key().raw_bytes())
        );
        for entry in KEY_ROLES {
            let refused = admit_tagged(&tagged, entry.role).unwrap_err();
            assert_eq!(refused.code(), "key_algorithm_not_admitted_for_role");
            assert!(
                refused
                    .to_string()
                    .starts_with("key_algorithm_not_admitted_for_role: ")
            );
        }
        let untagged = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        assert!(matches!(
            admit_tagged(&untagged, role::PRINCIPAL_KEY),
            Err(RoleKeyRefusal::Malformed(KeyParseError::MissingTag))
        ));
        let ed = super::super::Ed25519SigningKey::from_seed(&[4u8; 32]).public_key();
        let admitted = admit_tagged(&ed.to_tagged_string(), role::PRINCIPAL_KEY).unwrap();
        assert_eq!(admitted, ed);
        assert_eq!(admitted.fingerprint(), ed.fingerprint());
    }

    /// Every role name a call site passes is one of these constants, and
    /// each names a row: an unknown role would admit nothing.
    #[test]
    fn every_role_constant_names_a_row_and_every_row_has_a_constant() {
        let constants = [
            role::OPERATOR,
            role::NODE,
            role::REMOTE_NODE,
            role::PUBLISHER,
            role::PROJECT_AUTHOR,
            role::AUTHORING,
            role::ITEM_SIGNER,
            role::VAULT,
            role::RECOVERY,
            role::PRINCIPAL_KEY,
            role::ADMITTED_MEMBER,
            role::AUTHORIZED_KEY,
            role::DEVICE,
        ];
        for name in constants {
            assert!(
                !admitted_algorithms(name).is_empty(),
                "{name} has no row in KEY_ROLES"
            );
        }
        let rows: Vec<&str> = KEY_ROLES.iter().map(|entry| entry.role).collect();
        assert_eq!(rows.len(), constants.len());
        for row in rows {
            assert!(constants.contains(&row), "{row} has no constant");
        }
    }

    #[test]
    fn an_unknown_role_admits_nothing() {
        let ed = super::super::Ed25519SigningKey::from_seed(&[1u8; 32]).public_key();
        assert!(require_role(&ed, "not a role").is_err());
        assert!(require_role(&ed, role::OPERATOR).is_ok());
    }
}
