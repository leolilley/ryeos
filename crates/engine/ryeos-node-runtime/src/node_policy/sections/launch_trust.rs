//! Node-owned admission of launch-root trust classes beyond each kind's
//! default.
//!
//! A kind schema declares the trust classes its launch roots carry by default
//! and which further classes an operator may admit. This section is where the
//! operator admits them, per kind, in the node-signed policy generation. It can
//! only widen within what each kind allows: the gates intersect it with the
//! kind's `operator_may_admit`, and a kind that does not list a class gains
//! nothing from it. Unsigned work (no signature line) is never
//! admissible.
//!
//! `untrusted_project` means the item's signature line is well formed and
//! its content hash matches the body, and either the key is not pinned or it
//! is pinned but outside its scope in project space. The signature is
//! checked for a pinned key alone, so under a fingerprint the node does not
//! pin, a signature that would not verify is still `untrusted_project`, not
//! unsigned; admitting the class admits such items. A hash mismatch, a
//! signature that is not valid base64 or not 64 bytes, a bad signature
//! under a pinned key, and a revoked signer under any fingerprint are
//! refused outright, with no class.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use ryeos_engine::resolution::TrustClass;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "launch_trust";
const MAX_KINDS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeLaunchTrustPolicy {
    pub schema: u32,
    /// Kind name → trust classes the operator admits for launch roots of
    /// that kind, in addition to the kind's default.
    pub admit: BTreeMap<String, Vec<TrustClass>>,
}

impl NodeLaunchTrustPolicy {
    /// The shipped default: the operator admits nothing beyond each kind's
    /// default.
    pub fn admitting_nothing() -> Self {
        Self {
            schema: 1,
            admit: BTreeMap::new(),
        }
    }

    /// A policy admitting `classes` for each named kind. Unvalidated; used to
    /// build exact snapshots in tests.
    pub fn admitting(entries: &[(&str, &[TrustClass])]) -> Self {
        Self {
            schema: 1,
            admit: entries
                .iter()
                .map(|(kind, classes)| ((*kind).to_owned(), classes.to_vec()))
                .collect(),
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != 1 {
            bail!("node launch_trust policy schema is not current");
        }
        if self.admit.len() > MAX_KINDS {
            bail!("node launch_trust policy names more than {MAX_KINDS} kinds");
        }
        for (kind, classes) in &self.admit {
            let canonical = !kind.is_empty()
                && kind.len() <= 64
                && kind
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
                && kind
                    .bytes()
                    .next()
                    .is_some_and(|byte| byte.is_ascii_lowercase());
            if !canonical {
                bail!("node launch_trust policy names a non-canonical kind `{kind}`");
            }
            for (index, class) in classes.iter().enumerate() {
                if classes[..index].contains(class) {
                    bail!("node launch_trust policy admits a class twice for kind `{kind}`");
                }
                if *class != TrustClass::UntrustedProject {
                    bail!(
                        "node launch_trust policy may admit only `untrusted_project`; \
                         kind `{kind}` lists another class"
                    );
                }
            }
        }
        Ok(())
    }

    /// Refuse a policy that admits anything the installed kinds do not let an
    /// operator admit, or that names a kind which is not launched as a root.
    /// Run at boot, once the kind registry is loaded, so an entry that would
    /// have no effect is an error rather than a silent drop.
    pub fn check_against_kinds(
        &self,
        kinds: &ryeos_engine::kind_registry::KindRegistry,
    ) -> anyhow::Result<()> {
        for (kind, classes) in &self.admit {
            let schema = kinds
                .get(kind)
                .with_context(|| format!("node launch_trust policy names unknown kind `{kind}`"))?;
            let declared = schema.launch_trust.as_ref().with_context(|| {
                format!(
                    "node launch_trust policy names kind `{kind}`, which is not launched as a root"
                )
            })?;
            for class in classes {
                if !declared.operator_may_admit.contains(class) {
                    bail!(
                        "node launch_trust policy admits a class for kind `{kind}` that its kind schema \
                         does not let an operator admit"
                    );
                }
            }
        }
        Ok(())
    }

    /// Read and verify the `launch_trust` member of a stopped node's signed
    /// policy generation.
    pub fn load_offline(
        app_root: &std::path::Path,
        node: &crate::identity::NodeIdentity,
    ) -> anyhow::Result<Self> {
        let body = crate::node_policy::generation::load_signed_policy_member(
            app_root,
            node,
            SECTION_NAME,
        )?;
        let record: Self =
            serde_json::from_value(body).context("parse node launch_trust policy")?;
        record.validate()?;
        Ok(record)
    }

    /// Whether the policy admits any class for any kind.
    pub fn admits_anything(&self) -> bool {
        self.admit.values().any(|classes| !classes.is_empty())
    }

    /// The classes the operator admits for `kind`; empty when the policy does
    /// not name it.
    pub fn admitted_for(&self, kind: &str) -> &[TrustClass] {
        self.admit.get(kind).map(Vec::as_slice).unwrap_or(&[])
    }
}

impl TypedNodePolicy for NodeLaunchTrustPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct NodeLaunchTrustPolicySection;

impl NodePolicySection for NodeLaunchTrustPolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[1]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        let record: NodeLaunchTrustPolicy =
            serde_json::from_value(body.clone()).context("parse node launch_trust policy")?;
        record.validate()?;
        Ok(Arc::new(record))
    }
}

/// Whether `body` reads as this section.
pub fn parses(body: &Value) -> bool {
    read_current(body).is_some()
}

/// The body as this section's current schema, or `None`.
fn read_current(body: &Value) -> Option<NodeLaunchTrustPolicy> {
    serde_json::from_value::<NodeLaunchTrustPolicy>(body.clone())
        .ok()
        .filter(|policy| policy.schema == 1)
}

/// The body of a section that admits nothing beyond each kind's default.
pub fn grants_nothing() -> Value {
    serde_json::json!({"schema": 1, "admit": {}})
}

/// Whether `node` admits more than `shipped`: an admit key `shipped` lacks,
/// whatever its classes (every key is checked against its kind schema when
/// the node starts, so a new key can change whether the node starts even
/// with no classes), or a (kind, class) pair `shipped` does not admit. A body
/// that does not read as the current schema of this section is judged wider,
/// so a section that cannot be compared is never passed as safe; [`parses`]
/// tells that case apart.
pub fn widens(shipped: &Value, node: &Value) -> bool {
    let (Some(shipped), Some(node)) = (read_current(shipped), read_current(node)) else {
        return true;
    };
    // Every field is named, so a field added to the policy is a compile
    // error here until it is given a rule or stated to grant nothing.
    let NodeLaunchTrustPolicy {
        // Checked on reading; grants nothing.
        schema: _,
        admit: shipped_admit,
    } = &shipped;
    let NodeLaunchTrustPolicy { schema: _, admit } = &node;
    admit.iter().any(|(kind, classes)| {
        let Some(admitted) = shipped_admit.get(kind) else {
            return true;
        };
        classes.iter().any(|class| !admitted.contains(class))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(body: Value) -> anyhow::Result<NodeLaunchTrustPolicy> {
        let record: NodeLaunchTrustPolicy = serde_json::from_value(body)?;
        record.validate()?;
        Ok(record)
    }

    #[test]
    fn default_body_admits_nothing() {
        let policy = parse(serde_json::json!({"schema": 1, "admit": {}})).unwrap();
        assert!(policy.admitted_for("tool").is_empty());
    }

    #[test]
    fn an_operator_may_admit_unpinned_signers_per_kind() {
        let policy = parse(serde_json::json!({
            "schema": 1,
            "admit": {"tool": ["untrusted_project"]}
        }))
        .unwrap();
        assert_eq!(policy.admitted_for("tool"), [TrustClass::UntrustedProject]);
        assert!(policy.admitted_for("knowledge").is_empty());
    }

    #[test]
    fn widening_is_an_added_admit_entry() {
        let shipped = serde_json::json!({"schema": 1, "admit": {"tool": ["untrusted_project"]}});
        let more = serde_json::json!({
            "schema": 1,
            "admit": {"tool": ["untrusted_project"], "knowledge": ["untrusted_project"]}
        });
        assert!(super::widens(&shipped, &more));
        assert!(super::widens(
            &serde_json::json!({"schema": 1, "admit": {}}),
            &shipped
        ));
        let none = serde_json::json!({"schema": 1, "admit": {}});
        assert!(!super::widens(&shipped, &none));
        assert!(!super::widens(&shipped, &shipped));
        assert!(super::widens(&shipped, &serde_json::json!({"schema": 1})));
    }

    #[test]
    fn an_admit_key_the_base_lacks_is_wider_even_with_no_classes() {
        let empty_key = serde_json::json!({"schema": 1, "admit": {"tool": []}});
        let none = serde_json::json!({"schema": 1, "admit": {}});
        assert!(super::widens(&none, &empty_key));
        assert!(super::widens(&super::grants_nothing(), &empty_key));
        assert!(!super::widens(&empty_key, &none));
        assert!(!super::widens(&empty_key, &super::grants_nothing()));
    }

    #[test]
    fn a_body_of_another_schema_does_not_parse_and_is_wider() {
        let other = serde_json::json!({"schema": 2, "admit": {}});
        assert!(!super::parses(&other));
        assert!(super::widens(&super::grants_nothing(), &other));
    }

    #[test]
    fn the_grants_nothing_body_parses_and_a_bare_schema_does_not() {
        assert!(super::parses(&super::grants_nothing()));
        assert!(!super::parses(&serde_json::json!({"schema": 1})));
        assert!(!super::widens(
            &super::grants_nothing(),
            &super::grants_nothing()
        ));
    }

    #[test]
    fn unsigned_and_other_classes_are_refused() {
        for class in ["unsigned", "trusted_bundle", "trusted_node"] {
            assert!(
                parse(serde_json::json!({"schema": 1, "admit": {"tool": [class]}})).is_err(),
                "{class}"
            );
        }
    }

    #[test]
    fn malformed_shapes_are_refused() {
        assert!(parse(serde_json::json!({"schema": 2, "admit": {}})).is_err());
        assert!(parse(serde_json::json!({"schema": 1, "admit": {"Tool": []}})).is_err());
        assert!(
            parse(serde_json::json!({
                "schema": 1,
                "admit": {"tool": ["untrusted_project", "untrusted_project"]}
            }))
            .is_err()
        );
        assert!(parse(serde_json::json!({"schema": 1, "admit": {}, "extra": true})).is_err());
    }
}
