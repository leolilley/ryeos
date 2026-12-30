//! A node judges a new release's shipped init profiles before it fetches any
//! of its bundles, so every composed bundle set carries them as one data-only
//! member. A set without it is refused where it is composed.

use crate::handler_error::{HandlerError, typed_refusal};
use ryeos_bundle_publication_contract::BundleSet;

/// The ordinary data-only bundle that holds the release's shipped profiles.
pub const NODE_PROFILES_BUNDLE: &str = "node-profiles";

/// The refusal code for a set composed without the profiles member.
pub const BUNDLE_RELEASE_SET_PROFILES_MISSING: &str = "bundle_release_set_profiles_missing";

/// Refuse a set that does not list the `node-profiles` member.
pub fn require_node_profiles_member(set: &BundleSet) -> Result<(), HandlerError> {
    let present = set
        .entries
        .iter()
        .any(|entry| entry.bundle_name == NODE_PROFILES_BUNDLE);
    if present {
        return Ok(());
    }
    Err(typed_refusal(
        BUNDLE_RELEASE_SET_PROFILES_MISSING,
        409,
        format!(
            "bundle set `{}` has no `{NODE_PROFILES_BUNDLE}` member, so a node could not judge \
             the release's shipped profiles before fetching its bundles; publish the \
             `{NODE_PROFILES_BUNDLE}` bundle and name it in the set",
            set.set_name
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_with(names: &[&str]) -> BundleSet {
        let mut set: BundleSet = serde_json::from_value(serde_json::json!({
            "schema": ryeos_bundle_publication_contract::BUNDLE_SET_SCHEMA,
            "kind": ryeos_bundle_publication_contract::BUNDLE_SET_KIND,
            "set_name": "standard",
            "target": {"kind": "portable"},
            "migration_requirement": "none",
            "substrate_protocol": 1,
            "substrate_release_attestation_hash": "0".repeat(64),
            "entries": [],
        }))
        .expect("set shape");
        for name in names {
            set.entries.push(
                serde_json::from_value(serde_json::json!({
                    "bundle_name": name,
                    "generation_hash": "1".repeat(64),
                    "publisher_attestation_hash": "2".repeat(64),
                }))
                .expect("entry shape"),
            );
        }
        set
    }

    #[test]
    fn a_set_without_the_profiles_member_is_refused_with_its_code() {
        let error = require_node_profiles_member(&set_with(&["core"])).unwrap_err();
        match error {
            HandlerError::Structured { code, status, .. } => {
                assert_eq!(code, BUNDLE_RELEASE_SET_PROFILES_MISSING);
                assert_eq!(status, 409);
            }
            other => panic!("not a typed refusal: {other:?}"),
        }
    }

    #[test]
    fn a_set_with_the_profiles_member_is_accepted() {
        require_node_profiles_member(&set_with(&["core", "node-profiles"])).unwrap();
    }
}
