//! Node-owned declaration that a node trusting a publicly known key is a
//! rehearsal node.
//!
//! The repository's development publisher key is public: anyone can sign with
//! it, so a node that trusts it Active loads whatever anyone signs. Such a node
//! admits no principal other than its own configured operator. The one way
//! out short of moving the node off the key is this section, which the
//! operator applies to a node they run for rehearsal (an acceptance node, a CI
//! node, the test harness):
//!
//! ```yaml
//! known_public_trust:
//!   schema: 1
//!   mode: rehearsal
//! ```
//!
//! The section is never carried by a shipped profile; a test over the shipped
//! set refuses one that does. It changes nothing on a node that trusts no
//! Active known-public key, and doctor warns while it is left set there. It
//! never opens sign-up by itself: self-enrolment's own policy still decides
//! who may enrol. Adding it is judged wider than its absence.
//!
//! A generation that carries no section compiles to
//! [`KnownPublicTrust::Refuse`], so no profile needs to carry it.

use std::sync::Arc;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "known_public_trust";

/// The only schema this section is read at.
pub const CURRENT_SCHEMA: u32 = 1;

/// What the node does about principals other than its operator while it
/// trusts an Active known-public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownPublicTrustMode {
    /// Admit none of them. The meaning of no section.
    Refuse,
    /// Admit them, on a node the operator runs for rehearsal, and say so to
    /// every principal.
    Rehearsal,
}

/// The section as the operator states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownPublicTrustPolicy {
    pub schema: u32,
    pub mode: KnownPublicTrustMode,
}

/// What the generation says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownPublicTrust {
    /// No section, or `mode: refuse`.
    Refuse,
    /// `mode: rehearsal`.
    Rehearsal,
}

impl TypedNodePolicy for KnownPublicTrust {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

impl KnownPublicTrust {
    /// The value in `snapshot`; a snapshot that holds none reads as refuse.
    pub fn of(snapshot: &crate::node_policy::NodePolicySnapshot) -> Self {
        snapshot.require::<Self>().copied().unwrap_or(Self::Refuse)
    }

    pub fn is_rehearsal(self) -> bool {
        self == Self::Rehearsal
    }
}

pub struct KnownPublicTrustPolicySection;

impl NodePolicySection for KnownPublicTrustPolicySection {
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
        let policy: KnownPublicTrustPolicy =
            serde_json::from_value(body.clone()).context("parse known_public_trust policy")?;
        Ok(Arc::new(match policy.mode {
            KnownPublicTrustMode::Refuse => KnownPublicTrust::Refuse,
            KnownPublicTrustMode::Rehearsal => KnownPublicTrust::Rehearsal,
        }))
    }

    fn when_absent(&self) -> Option<Arc<dyn ErasedNodePolicy>> {
        Some(Arc::new(KnownPublicTrust::Refuse))
    }
}

/// The body as this section's current schema, or `None`.
fn read_current(body: &Value) -> Option<KnownPublicTrustPolicy> {
    serde_json::from_value::<KnownPublicTrustPolicy>(body.clone())
        .ok()
        .filter(|policy| policy.schema == CURRENT_SCHEMA)
}

/// Whether `body` reads as the current schema of this section.
pub fn parses(body: &Value) -> bool {
    read_current(body).is_some()
}

/// The body that admits no principal other than the operator: what a node
/// without the section does.
pub fn grants_nothing() -> Value {
    serde_json::json!({ "schema": CURRENT_SCHEMA, "mode": "refuse" })
}

/// Whether `candidate` admits more than `base`: it declares a rehearsal node
/// where the base does not. A body that does not read as the current schema
/// is judged wider; [`parses`] tells that case apart.
pub fn widens(base: &Value, candidate: &Value) -> bool {
    let (Some(base), Some(candidate)) = (read_current(base), read_current(candidate)) else {
        return true;
    };
    candidate.mode == KnownPublicTrustMode::Rehearsal
        && base.mode != KnownPublicTrustMode::Rehearsal
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> NodePolicyContext {
        NodePolicyContext {
            section: SECTION_NAME.to_owned(),
            source_file: "policies/known_public_trust.yaml".into(),
            signer_fingerprint: "a".repeat(64),
        }
    }

    fn compile(body: Value) -> anyhow::Result<KnownPublicTrust> {
        let compiled = KnownPublicTrustPolicySection.parse_record(&context(), &body)?;
        Ok(*compiled
            .as_any()
            .downcast_ref::<KnownPublicTrust>()
            .expect("the section compiles to its typed value"))
    }

    #[test]
    fn each_mode_compiles_and_absence_refuses() {
        let rehearsal = serde_json::json!({ "schema": 1, "mode": "rehearsal" });
        assert_eq!(compile(rehearsal).unwrap(), KnownPublicTrust::Rehearsal);
        assert_eq!(compile(grants_nothing()).unwrap(), KnownPublicTrust::Refuse);
        let absent = KnownPublicTrustPolicySection
            .when_absent()
            .expect("the section states what its absence means");
        assert_eq!(
            absent.as_any().downcast_ref::<KnownPublicTrust>(),
            Some(&KnownPublicTrust::Refuse)
        );
    }

    #[test]
    fn any_other_body_is_refused() {
        for body in [
            serde_json::json!({ "schema": 1, "mode": "open" }),
            serde_json::json!({ "schema": 1 }),
            serde_json::json!({ "schema": 1, "mode": "rehearsal", "allow": ["*"] }),
            serde_json::json!({ "mode": "rehearsal" }),
            serde_json::json!({ "schema": 2, "mode": "rehearsal" }),
            serde_json::json!("rehearsal"),
        ] {
            assert!(compile(body.clone()).is_err(), "{body} must be refused");
        }
    }

    #[test]
    fn declaring_a_rehearsal_node_is_wider_and_nothing_else_is() {
        let rehearsal = serde_json::json!({ "schema": 1, "mode": "rehearsal" });
        assert!(widens(&grants_nothing(), &rehearsal));
        assert!(!widens(&rehearsal, &grants_nothing()));
        assert!(!widens(&rehearsal, &rehearsal));
        assert!(!widens(&grants_nothing(), &grants_nothing()));
        let unreadable = serde_json::json!({ "schema": 1, "mode": "open" });
        assert!(widens(&grants_nothing(), &unreadable));
        assert!(!parses(&unreadable));
        assert!(parses(&grants_nothing()));
    }

    #[test]
    fn the_section_is_judged() {
        let judge = super::super::section_judge(SECTION_NAME).expect("the section has a judge");
        assert!((judge.widens)(
            &(judge.grants_nothing)(),
            &serde_json::json!({ "schema": 1, "mode": "rehearsal" })
        ));
    }

    /// Each shipped profile that declares the section, by file name.
    fn profiles_declaring_it(directory: &std::path::Path) -> Vec<String> {
        let mut found = Vec::new();
        let mut seen = 0;
        for entry in std::fs::read_dir(directory).expect("the shipped profile directory") {
            let path = entry.expect("a profile entry").path();
            if path.extension().is_none_or(|ext| ext != "yaml") {
                continue;
            }
            seen += 1;
            let text = std::fs::read_to_string(&path).expect("a readable profile");
            let profile: serde_yaml::Value = serde_yaml::from_str(&text)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            if profile
                .get("policies")
                .and_then(|policies| policies.get(SECTION_NAME))
                .is_some()
            {
                found.push(path.file_name().unwrap().to_string_lossy().into_owned());
            }
        }
        assert!(seen > 0, "no profile under {}", directory.display());
        found.sort();
        found
    }

    /// The rehearsal declaration is the operator's own, on a node they run:
    /// no profile the release ships carries the section at all.
    #[test]
    fn no_shipped_profile_declares_the_section() {
        let shipped = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .expect("workspace root above crates/engine/ryeos-node-runtime")
            .join("bundles/.ryeos/node/init/profiles");
        assert_eq!(profiles_declaring_it(&shipped), Vec::<String>::new());
    }

    #[test]
    fn the_shipped_profile_check_turns_red_on_a_planted_declaration() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("plain.yaml"),
            "schema: 1\npolicies:\n  membership: {}\n",
        )
        .unwrap();
        std::fs::write(
            directory.path().join("planted.yaml"),
            "# a signature line\nschema: 1\npolicies:\n  known_public_trust:\n    schema: 1\n    mode: rehearsal\n",
        )
        .unwrap();
        assert_eq!(profiles_declaring_it(directory.path()), ["planted.yaml"]);
    }

    #[test]
    fn applying_rehearsal_over_refuse_widens_and_the_reverse_does_not() {
        let rehearsal = serde_json::json!({ "schema": 1, "mode": "rehearsal" });
        let refuse = grants_nothing();
        let applied_widens = super::super::applied_widens;
        // Replacing an installed section.
        assert!(applied_widens(SECTION_NAME, Some(&refuse), &rehearsal));
        assert!(!applied_widens(SECTION_NAME, Some(&rehearsal), &refuse));
        assert!(!applied_widens(SECTION_NAME, Some(&rehearsal), &rehearsal));
        // Adding it where the generation holds none.
        assert!(applied_widens(SECTION_NAME, None, &rehearsal));
        assert!(!applied_widens(SECTION_NAME, None, &refuse));
        // A section with no judge reads as widening.
        assert!(applied_widens("no_such_section", Some(&refuse), &refuse));
    }
}
