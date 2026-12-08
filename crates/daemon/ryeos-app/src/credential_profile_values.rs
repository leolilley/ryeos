//! The values of delegable credential profiles.
//!
//! A delegable profile's values are stored on the node that offers the
//! profile, in that node's sealed store, under a namespace derived from the
//! profile's home id. They are written only by the profile's operator, never
//! travel with a launch and are never present on the node that forwards one.
//! The namespace lives in the sealed store's internal runtime keyspace, so the
//! operator's secret listing never shows these entries and the same name can
//! exist under any number of profiles.

use anyhow::{Result, anyhow, bail};
use ryeos_state::credential_profile_slot::CredentialProfileRefusal;

use crate::runtime_db::CredentialProfileRecord;
use crate::vault::{NodeVault, VaultScope};

/// The owner of the internal keyspace the profile values live in. It is a
/// fixed name, not a bundle: no bundle's own runtime vault reaches it.
pub const VALUES_OWNER_ID: &str = "ryeos:credential-profile-values";

const HOME_ID_PREFIX: &str = "credential-";
const HOME_ID_DIGEST_BYTES: usize = 32;

/// The sealed-store scope holding one profile's values. The home id already
/// binds the profile to its owner, so a recreated profile reuses the scope
/// and a profile of another owner never shares it.
pub fn value_scope(home_id: &str) -> Result<VaultScope> {
    let digest = home_id
        .strip_prefix(HOME_ID_PREFIX)
        .filter(|digest| {
            digest.len() == HOME_ID_DIGEST_BYTES
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .ok_or_else(|| anyhow!("credential profile home id is not canonical"))?;
    VaultScope::runtime_bundle(VALUES_OWNER_ID, format!("profile_{digest}"))
}

/// The exact capability for a delegable profile. The state crate's charset
/// rule is the authority; this adds the check that the string parses as a
/// `ryeos.<verb>.<kind>.<subject>` capability whose subject is the profile id.
pub fn delegable_profile_capability(profile_id: &str) -> Result<String, CredentialProfileRefusal> {
    let capability =
        ryeos_state::credential_profile_slot::credential_profile_capability(profile_id)?;
    match ryeos_runtime::authorizer::Capability::parse(&capability) {
        Ok(parsed)
            if parsed.verb == "use"
                && parsed.kind == "credential_profile"
                && parsed.subject == profile_id
                && parsed.to_wire() == capability =>
        {
            Ok(capability)
        }
        _ => Err(CredentialProfileRefusal::SlotInvalid {
            slot: profile_id.to_owned(),
            reason: "its capability does not parse as `ryeos.use.credential_profile.<id>`"
                .to_owned(),
        }),
    }
}

/// Judge whether `principal` may store values under `profile`: the profile
/// must be held for that principal, created delegable, and active.
pub fn require_value_writer(
    profile: &CredentialProfileRecord,
    principal: &str,
) -> Result<(), CredentialProfileRefusal> {
    if profile.owner_principal != principal {
        return Err(CredentialProfileRefusal::OwnerMismatch {
            profile_id: profile.profile_id.clone(),
        });
    }
    if !profile.activation.is_delegable() {
        return Err(CredentialProfileRefusal::NotDelegable {
            profile_id: profile.profile_id.clone(),
        });
    }
    if profile.state != "active" {
        return Err(CredentialProfileRefusal::Revoked {
            profile_id: profile.profile_id.clone(),
            state: profile.state.clone(),
        });
    }
    Ok(())
}

/// Store one value under a delegable profile. The name must be one the
/// profile's activation declares; the profile's own record decides that, not
/// the caller.
pub fn set_value(
    vault: &dyn NodeVault,
    profile: &CredentialProfileRecord,
    name: &str,
    value: &str,
) -> Result<()> {
    let declared = profile
        .activation
        .slot_names()
        .ok_or_else(|| anyhow!("credential profile declares no names"))?;
    if declared
        .binary_search_by(|candidate| candidate.as_str().cmp(name))
        .is_err()
    {
        bail!("credential profile does not declare the name `{name}`");
    }
    vault.put_scoped_secret(&value_scope(&profile.home_id)?, name, value)
}

/// The names stored for a profile, sorted. Values are never returned.
pub fn stored_names(vault: &dyn NodeVault, home_id: &str) -> Result<Vec<String>> {
    vault.list_scoped_secret_keys(&value_scope(home_id)?)
}

/// The declared names of `profile` that have no stored value, sorted.
pub fn missing_names(
    vault: &dyn NodeVault,
    profile: &CredentialProfileRecord,
) -> Result<Vec<String>> {
    let stored = stored_names(vault, &profile.home_id)?;
    Ok(profile
        .activation
        .slot_names()
        .unwrap_or_default()
        .iter()
        .filter(|name| stored.binary_search(name).is_err())
        .cloned()
        .collect())
}

/// Delete every value stored for a profile; the number removed is returned.
/// A profile's values never outlive the profile.
pub fn remove_all(vault: &dyn NodeVault, home_id: &str) -> Result<usize> {
    let scope = value_scope(home_id)?;
    let mut removed = 0;
    for name in vault.list_scoped_secret_keys(&scope)? {
        if vault.delete_scoped_secret(&scope, &name)? {
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_db::CredentialActivation;
    use crate::vault::SealedEnvelopeVault;

    fn home(digit: char) -> String {
        format!("credential-{}", digit.to_string().repeat(32))
    }

    fn profile(
        id: &str,
        home_id: &str,
        activation: CredentialActivation,
    ) -> CredentialProfileRecord {
        CredentialProfileRecord {
            profile_id: id.to_owned(),
            owner_principal: "fp:operator".to_owned(),
            home_id: home_id.to_owned(),
            authority_revision: 1,
            credential_generation: 1,
            state: "active".to_owned(),
            active_login_id: None,
            login_epoch: 0,
            login_expires_at_ms: None,
            sanitized_account: None,
            lock_owner: None,
            created_at_ms: 0,
            updated_at_ms: 0,
            activation,
            slot_value_digests: None,
        }
    }

    fn vault() -> (tempfile::TempDir, SealedEnvelopeVault) {
        let dir = tempfile::tempdir().unwrap();
        let key = lillux::vault::VaultSecretKey::generate();
        let vault = SealedEnvelopeVault::new(dir.path().join("store.enc"), key);
        (dir, vault)
    }

    #[test]
    fn the_capability_parses_and_names_the_profile() {
        assert_eq!(
            delegable_profile_capability("team-claude").unwrap(),
            "ryeos.use.credential_profile.team-claude"
        );
        for bad in ["", "Team", "team:claude", "team.claude"] {
            assert_eq!(
                delegable_profile_capability(bad).unwrap_err().code(),
                "credential_profile_slot_invalid",
                "{bad:?}"
            );
        }
    }

    #[test]
    fn scopes_are_derived_from_a_canonical_home_id_only() {
        assert!(value_scope(&home('a')).is_ok());
        assert_ne!(
            value_scope(&home('a')).unwrap(),
            value_scope(&home('b')).unwrap()
        );
        for bad in [
            "",
            "credential-",
            "credential-ABCDEF",
            "home-aaaa",
            "credential-aaaa",
        ] {
            assert!(value_scope(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn values_are_stored_per_profile_declared_names_only_and_hidden_from_the_operator_listing() {
        let (_dir, vault) = vault();
        let delegable = CredentialActivation::delegable_secret(["A_KEY", "B_KEY"]).unwrap();
        let team = profile("team", &home('a'), delegable.clone());
        let other = profile("other", &home('b'), delegable);

        set_value(&vault, &team, "A_KEY", "team-a").unwrap();
        set_value(&vault, &other, "A_KEY", "other-a").unwrap();
        // Planted control: an undeclared name is refused and stores nothing.
        assert!(set_value(&vault, &team, "C_KEY", "x").is_err());

        assert_eq!(stored_names(&vault, &team.home_id).unwrap(), ["A_KEY"]);
        assert_eq!(stored_names(&vault, &other.home_id).unwrap(), ["A_KEY"]);
        assert_eq!(missing_names(&vault, &team).unwrap(), ["B_KEY"]);
        // The same name holds a different value under each profile.
        assert_eq!(
            vault
                .get_scoped_secret(&value_scope(&team.home_id).unwrap(), "A_KEY")
                .unwrap()
                .as_deref(),
            Some("team-a")
        );
        assert_eq!(
            vault
                .get_scoped_secret(&value_scope(&other.home_id).unwrap(), "A_KEY")
                .unwrap()
                .as_deref(),
            Some("other-a")
        );
        // The operator's own listing never shows these entries.
        assert!(vault.list_keys().unwrap().is_empty());

        assert_eq!(remove_all(&vault, &team.home_id).unwrap(), 1);
        assert!(stored_names(&vault, &team.home_id).unwrap().is_empty());
        assert_eq!(stored_names(&vault, &other.home_id).unwrap(), ["A_KEY"]);
    }

    #[test]
    fn only_the_owner_may_store_values_and_only_for_an_active_delegable_profile() {
        let delegable = CredentialActivation::delegable_secret(["A_KEY"]).unwrap();
        let team = profile("team", &home('a'), delegable);
        require_value_writer(&team, "fp:operator").unwrap();
        assert_eq!(
            require_value_writer(&team, "fp:other").unwrap_err().code(),
            "credential_profile_owner_mismatch"
        );
        let plain = profile(
            "plain",
            &home('b'),
            CredentialActivation::delivered_secret(["A_KEY"]).unwrap(),
        );
        assert_eq!(
            require_value_writer(&plain, "fp:operator")
                .unwrap_err()
                .code(),
            "credential_profile_not_delegable"
        );
        let mut revoked = team.clone();
        revoked.state = "revoked".to_owned();
        let refusal = require_value_writer(&revoked, "fp:operator").unwrap_err();
        assert_eq!(refusal.code(), "credential_profile_revoked");
        assert_eq!(refusal.body()["state"], "revoked");
    }
}
