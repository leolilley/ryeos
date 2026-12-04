//! The key algorithms each key role admits, held in one table. A boundary that
//! takes a key for a role reads the role's admitted set here and refuses any
//! other algorithm with `key_algorithm_not_admitted_for_role`.
//!
//! Roles held by the node, the operator, the trust registry and the vault and
//! recovery paths, and every item signature, admit Ed25519 only, always.
//! Person-held member and device keys are the only roles whose set may grow,
//! when the path admitting them is built; until then they admit Ed25519 only.

use super::key::{KeyAlgorithm, KeyNotAdmitted, PublicKey};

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
        role: "operator",
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: "node",
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: "remote node",
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: "trusted signer",
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: "successor signer",
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: "item signer",
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: "vault",
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: "recovery",
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: "principal record",
        admitted: ED25519,
        person_held: false,
    },
    KeyRoleEntry {
        role: "admitted member",
        admitted: ED25519,
        person_held: true,
    },
    KeyRoleEntry {
        role: "authorized key",
        admitted: ED25519,
        person_held: true,
    },
    KeyRoleEntry {
        role: "device",
        admitted: ED25519,
        person_held: true,
    },
];

/// The algorithms `role` admits. An unknown role admits nothing, so a
/// boundary naming a role missing from the table refuses every key.
pub fn admitted_algorithms(role: &str) -> &'static [KeyAlgorithm] {
    KEY_ROLES
        .iter()
        .find(|entry| entry.role == role)
        .map_or(&[], |entry| entry.admitted)
}

/// Admit `key` for `role` from the table.
pub fn require_role<'k>(key: &'k PublicKey, role: &str) -> Result<&'k PublicKey, KeyNotAdmitted> {
    key.require(admitted_algorithms(role), role)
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
            "operator",
            "node",
            "trusted signer",
            "item signer",
            "vault",
            "recovery",
        ] {
            assert!(never.contains(&role), "{role} is a never-P-256 role");
        }
        let flippable: Vec<&str> = KEY_ROLES
            .iter()
            .filter(|e| e.person_held)
            .map(|e| e.role)
            .collect();
        assert_eq!(flippable, ["admitted member", "authorized key", "device"]);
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
    fn an_unknown_role_admits_nothing() {
        let ed = super::super::Ed25519SigningKey::from_seed(&[1u8; 32]).public_key();
        assert!(require_role(&ed, "not a role").is_err());
        assert!(require_role(&ed, "operator").is_ok());
    }
}
