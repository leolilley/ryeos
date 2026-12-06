//! The capabilities an operator holds, as data.
//!
//! "The operator" used to be an identity compare at every site that gave an
//! operator something. Each of those sites now names the capability it needs
//! (IH-123). The names and who holds each one live in this one table; sites
//! ask through one `require_capability`, never by comparing a key with the
//! configured operator.
//!
//! Two classes hold capabilities today:
//! - the **configured operator identity** holds all five;
//! - an **Active `Operator`-role signer** of the node's registry holds the
//!   three that are not tied to the configured identity. It can be revoked,
//!   renewed and narrowed through the API, so it never holds
//!   [`IMMUTABLE`], and it never holds [`LOCAL_KEY`].
//!
//! No grant issues a subset of these in this row; the resolver answers all
//! five or the signer's three or none. [`IMMUTABLE`] is class-only: a grant
//! document that names it is refused (`reject_grantable`).

/// Act as the operator: the operator-only services and handlers.
pub const ADMIT: &str = "operator.admit";
/// Use the node's own private operator key. Judged on the verified local
/// origin; a forwarded remote principal never holds it.
pub const LOCAL_KEY: &str = "operator.local_key";
/// See the whole answer of a service, not a declared principal tier.
pub const DISCLOSURE_OPERATOR: &str = "disclosure.operator";
/// Receive the node's own secrets.
pub const NODE_SECRETS_RECEIVE: &str = "node.secrets.receive";
/// Cannot be revoked, renewed or narrowed through the API.
pub const IMMUTABLE: &str = "operator.immutable";

/// Who holds a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    /// The configured operator identity only.
    ConfiguredIdentityOnly,
    /// The configured operator identity, and an Active `Operator`-role
    /// signer of the node's registry.
    ConfiguredOrActiveSigner,
}

/// One row of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorCapability {
    pub name: &'static str,
    pub holder: Holder,
}

/// Every operator capability. Compiled in and never read from a file, a
/// bundle or node policy: a capability table on disk would make authority
/// editable by whoever writes it.
pub const OPERATOR_CAPABILITIES: &[OperatorCapability] = &[
    OperatorCapability {
        name: ADMIT,
        holder: Holder::ConfiguredOrActiveSigner,
    },
    OperatorCapability {
        name: LOCAL_KEY,
        holder: Holder::ConfiguredIdentityOnly,
    },
    OperatorCapability {
        name: DISCLOSURE_OPERATOR,
        holder: Holder::ConfiguredOrActiveSigner,
    },
    OperatorCapability {
        name: NODE_SECRETS_RECEIVE,
        holder: Holder::ConfiguredOrActiveSigner,
    },
    OperatorCapability {
        name: IMMUTABLE,
        holder: Holder::ConfiguredIdentityOnly,
    },
];

/// The capabilities a key holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeldCapabilities {
    names: Vec<&'static str>,
}

impl HeldCapabilities {
    /// No capability.
    pub fn none() -> Self {
        Self::default()
    }

    /// The capabilities of a key judged as `configured` (the configured
    /// operator identity) or `active_signer` (an Active `Operator`-role
    /// registry signer). The configured identity wins when both are true.
    pub fn of(configured: bool, active_signer: bool) -> Self {
        let names = OPERATOR_CAPABILITIES
            .iter()
            .filter(|row| match row.holder {
                Holder::ConfiguredIdentityOnly => configured,
                Holder::ConfiguredOrActiveSigner => configured || active_signer,
            })
            .map(|row| row.name)
            .collect();
        Self { names }
    }

    pub fn has(&self, name: &str) -> bool {
        self.names.iter().any(|held| *held == name)
    }

    pub fn names(&self) -> &[&'static str] {
        &self.names
    }
}

/// Refuse a grant document that names a capability only the class holds:
/// [`IMMUTABLE`] is never grantable, alone or in a subset.
pub fn reject_grantable(named: &str) -> Result<(), String> {
    if named == IMMUTABLE {
        return Err(format!(
            "operator_capability_not_grantable: `{IMMUTABLE}` belongs to the configured \
             operator identity and is never carried in a grant"
        ));
    }
    if !OPERATOR_CAPABILITIES.iter().any(|row| row.name == named) {
        return Err(format!(
            "operator_capability_unknown: `{named}` is not an operator capability"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_configured_identity_holds_all_five() {
        let held = HeldCapabilities::of(true, false);
        for row in OPERATOR_CAPABILITIES {
            assert!(held.has(row.name), "{}", row.name);
        }
        assert_eq!(held.names().len(), 5);
    }

    #[test]
    fn an_active_signer_holds_exactly_the_three_it_holds_today() {
        let held = HeldCapabilities::of(false, true);
        assert_eq!(
            held.names(),
            [ADMIT, DISCLOSURE_OPERATOR, NODE_SECRETS_RECEIVE]
        );
        assert!(!held.has(IMMUTABLE));
        assert!(!held.has(LOCAL_KEY));
    }

    #[test]
    fn a_key_that_is_neither_holds_nothing() {
        assert_eq!(HeldCapabilities::of(false, false), HeldCapabilities::none());
        assert!(!HeldCapabilities::none().has(ADMIT));
    }

    #[test]
    fn immutable_and_local_key_are_the_configured_identity_only() {
        for name in [IMMUTABLE, LOCAL_KEY] {
            let row = OPERATOR_CAPABILITIES
                .iter()
                .find(|row| row.name == name)
                .unwrap();
            assert_eq!(row.holder, Holder::ConfiguredIdentityOnly, "{name}");
        }
    }

    #[test]
    fn a_grant_naming_immutable_or_an_unknown_capability_is_refused() {
        assert!(
            reject_grantable(IMMUTABLE)
                .unwrap_err()
                .contains("operator_capability_not_grantable")
        );
        assert!(
            reject_grantable("operator.nothing")
                .unwrap_err()
                .contains("operator_capability_unknown")
        );
        assert!(reject_grantable(ADMIT).is_ok());
    }

    #[test]
    fn names_are_unique_and_namespaced() {
        let mut seen = std::collections::BTreeSet::new();
        for row in OPERATOR_CAPABILITIES {
            assert!(seen.insert(row.name), "{} twice", row.name);
            assert!(row.name.contains('.'), "{}", row.name);
        }
    }
}
