//! Operator-owned binding between retained external bytes and one consumer.
//!
//! Importing bytes proves only that the node captured them. This object is the
//! separate target-local grant that permits one exact consumer authority to
//! use the retained manifest. A signed generic head selects the current grant
//! for a stable subject coordinate. The selected immutable binding identity
//! additionally commits to the local authorizer and its node-signed grant.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::EffectiveSourceClosureProjection;
use crate::project_identity::ProjectIdentity;

pub const EXTERNAL_CONTENT_BINDING_KIND: &str = "external_content_binding";
pub const EXTERNAL_CONTENT_BINDING_SCHEMA: &str = "ryeos.external_content_binding.v5";
pub const EXTERNAL_CONTENT_BINDING_HEAD_NAMESPACE: &str = "external-content-bindings";
pub const EXTERNAL_CONTENT_BINDING_SCHEMA_EPOCH: u32 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalContentBindingState {
    Active,
    Released,
}

/// Exact authority of the item for which retained bytes are authorized.
///
/// Bundle consumers retain the installed-publisher boundary used by managed
/// activation. A project consumer without product selections binds to the
/// project identity (owner and name) only: any revision of the project whose
/// signed item names the manifest, and whose signer the node trusts for that
/// project, uses the one binding. The bytes of each revision are checked by
/// signature verification and source admission, not by this authority.
/// A consumer with product selections stays generation-scoped and commits to
/// the effective item after exact source admission but before external
/// realization admission; using the post-realization digest would make
/// binding authority circular.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExternalContentConsumerAuthority {
    InstalledBundle {
        consumer_ref: String,
        publisher_fingerprint: String,
    },
    PinnedProject {
        consumer_ref: String,
        publisher_fingerprint: String,
        project_snapshot_hash: String,
        effective_consumer_digest: String,
        // Explicit null means the admitted program has no separately executed
        // source tree (for example a declarative exact-realization command).
        // The pinned generation and effective digest still bind its definition.
        // Missing fields are invalid; this is not a source-admission fallback.
        #[serde(deserialize_with = "super::deserialize_required_nullable")]
        source_closure: Option<EffectiveSourceClosureProjection>,
    },
    ProjectProduct {
        project: ProjectIdentity,
    },
}

impl ExternalContentConsumerAuthority {
    pub fn installed_bundle(
        consumer_ref: String,
        publisher_fingerprint: String,
    ) -> anyhow::Result<Self> {
        let authority = Self::InstalledBundle {
            consumer_ref,
            publisher_fingerprint,
        };
        authority.validate()?;
        Ok(authority)
    }

    pub fn pinned_project(
        consumer_ref: String,
        publisher_fingerprint: String,
        project_snapshot_hash: String,
        effective_consumer_digest: String,
        source_closure: Option<EffectiveSourceClosureProjection>,
    ) -> anyhow::Result<Self> {
        let authority = Self::PinnedProject {
            consumer_ref,
            publisher_fingerprint,
            project_snapshot_hash,
            effective_consumer_digest,
            source_closure,
        };
        authority.validate()?;
        Ok(authority)
    }

    /// A binding for every revision of one project; the identity is already
    /// validated by its own parser.
    pub fn project_product(project: ProjectIdentity) -> Self {
        Self::ProjectProduct { project }
    }

    /// The consumer item, for authorities that name one. A project-product
    /// binding names a project, not an item.
    pub fn consumer_ref(&self) -> Option<&str> {
        match self {
            Self::InstalledBundle { consumer_ref, .. }
            | Self::PinnedProject { consumer_ref, .. } => Some(consumer_ref),
            Self::ProjectProduct { .. } => None,
        }
    }

    /// The pinned publisher, for authorities that pin one. A project-product
    /// binding leaves signer trust to the live project-scoped trust check.
    pub fn publisher_fingerprint(&self) -> Option<&str> {
        match self {
            Self::InstalledBundle {
                publisher_fingerprint,
                ..
            }
            | Self::PinnedProject {
                publisher_fingerprint,
                ..
            } => Some(publisher_fingerprint),
            Self::ProjectProduct { .. } => None,
        }
    }

    /// The project identity of a project-product binding.
    pub fn project(&self) -> Option<&ProjectIdentity> {
        match self {
            Self::ProjectProduct { project } => Some(project),
            Self::InstalledBundle { .. } | Self::PinnedProject { .. } => None,
        }
    }

    pub fn source_closure(&self) -> Option<&EffectiveSourceClosureProjection> {
        match self {
            Self::InstalledBundle { .. } | Self::ProjectProduct { .. } => None,
            Self::PinnedProject { source_closure, .. } => source_closure.as_ref(),
        }
    }

    /// A human-readable name of the consumer: its item ref, or the project
    /// identity of a project-product binding.
    pub fn display_name(&self) -> String {
        match self {
            Self::InstalledBundle { consumer_ref, .. }
            | Self::PinnedProject { consumer_ref, .. } => consumer_ref.clone(),
            Self::ProjectProduct { project } => format!("project {project}"),
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if let (Some(consumer_ref), Some(publisher_fingerprint)) =
            (self.consumer_ref(), self.publisher_fingerprint())
        {
            validate_bounded_identity("external-content consumer ref", consumer_ref)?;
            validate_hash(
                "external-content consumer publisher fingerprint",
                publisher_fingerprint,
            )?;
        }
        if let Self::PinnedProject {
            project_snapshot_hash,
            effective_consumer_digest,
            source_closure,
            ..
        } = self
        {
            validate_hash(
                "external-content consumer project snapshot",
                project_snapshot_hash,
            )?;
            validate_hash(
                "external-content effective consumer digest",
                effective_consumer_digest,
            )?;
            if let Some(source_closure) = source_closure {
                source_closure.validate()?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalContentBinding {
    pub schema: String,
    pub kind: String,
    /// Stable head coordinate for manifest + consumer + target node.
    pub binding_subject_id: String,
    /// Immutable identity of this exact authorization event.
    pub binding_id: String,
    pub manifest_hash: String,
    pub manifest_kind: String,
    pub consumer: ExternalContentConsumerAuthority,
    pub target_node_fingerprint: String,
    pub state: ExternalContentBindingState,
    /// The key that acted when the binding was written.
    pub authorized_by: String,
    /// The service capability the call held. At every later use the key must
    /// still be active, still act for its identity, and that identity must
    /// still hold this capability at the scope the call needed.
    pub authorized_capability: String,
    /// The identity each record the call acted on belonged to when the gate
    /// judged it, in the order the service names them (`None` for a record
    /// held by a key that acts for no identity). The capability is judged
    /// again at each of them at every later use, so a grant narrowed after
    /// the bind is seen.
    pub bound_owners: Vec<Option<String>>,
    pub recorded_at: String,
}

impl ExternalContentBinding {
    /// An active binding that names no bound owner; the later re-check then
    /// judges it as a record no identity holds.
    pub fn active(
        manifest_hash: String,
        manifest_kind: String,
        consumer: ExternalContentConsumerAuthority,
        target_node_fingerprint: String,
        authorized_by: String,
        authorized_capability: String,
    ) -> anyhow::Result<Self> {
        Self::active_for(
            manifest_hash,
            manifest_kind,
            consumer,
            target_node_fingerprint,
            authorized_by,
            authorized_capability,
            Vec::new(),
        )
    }

    /// An active binding that records the identity of each record the call
    /// acted on.
    pub fn active_for(
        manifest_hash: String,
        manifest_kind: String,
        consumer: ExternalContentConsumerAuthority,
        target_node_fingerprint: String,
        authorized_by: String,
        authorized_capability: String,
        bound_owners: Vec<Option<String>>,
    ) -> anyhow::Result<Self> {
        let recorded_at = lillux::time::iso8601_now();
        let binding_subject_id = Self::derive_binding_subject_id(
            &manifest_hash,
            &manifest_kind,
            &consumer,
            &target_node_fingerprint,
        )?;
        let binding_id = Self::derive_binding_id(
            &binding_subject_id,
            ExternalContentBindingState::Active,
            &authorized_by,
            &authorized_capability,
            &bound_owners,
            &recorded_at,
        )?;
        let value = Self {
            schema: EXTERNAL_CONTENT_BINDING_SCHEMA.to_owned(),
            kind: EXTERNAL_CONTENT_BINDING_KIND.to_owned(),
            binding_subject_id,
            binding_id,
            manifest_hash,
            manifest_kind,
            consumer,
            target_node_fingerprint,
            state: ExternalContentBindingState::Active,
            authorized_by,
            authorized_capability,
            bound_owners,
            recorded_at,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn released_from(
        active: &Self,
        released_by: String,
        authorized_capability: String,
    ) -> anyhow::Result<Self> {
        active.validate()?;
        if active.state != ExternalContentBindingState::Active {
            anyhow::bail!("only an active external-content binding can be released");
        }
        let mut value = Self {
            state: ExternalContentBindingState::Released,
            authorized_by: released_by,
            authorized_capability,
            recorded_at: lillux::time::iso8601_now(),
            ..active.clone()
        };
        value.binding_id = Self::derive_binding_id(
            &value.binding_subject_id,
            value.state,
            &value.authorized_by,
            &value.authorized_capability,
            &value.bound_owners,
            &value.recorded_at,
        )?;
        value.validate()?;
        Ok(value)
    }

    pub fn from_value(value: &Value) -> anyhow::Result<Self> {
        if value.get("schema").and_then(Value::as_str) != Some(EXTERNAL_CONTENT_BINDING_SCHEMA) {
            anyhow::bail!("unsupported external-content binding schema");
        }
        let binding: Self = serde_json::from_value(value.clone())?;
        binding.validate()?;
        Ok(binding)
    }

    pub fn to_value(&self) -> anyhow::Result<Value> {
        self.validate()?;
        Ok(serde_json::to_value(self)?)
    }

    pub fn derive_binding_subject_id(
        manifest_hash: &str,
        manifest_kind: &str,
        consumer: &ExternalContentConsumerAuthority,
        target_node_fingerprint: &str,
    ) -> anyhow::Result<String> {
        validate_hash("external-content binding manifest", manifest_hash)?;
        validate_manifest_kind(manifest_kind)?;
        consumer.validate()?;
        validate_hash(
            "external-content binding target node",
            target_node_fingerprint,
        )?;
        let canonical = lillux::canonical_json(&serde_json::json!({
            "schema": "ryeos.external_content_binding_subject.v4",
            "manifest_hash": manifest_hash,
            "manifest_kind": manifest_kind,
            "consumer": consumer,
            "target_node_fingerprint": target_node_fingerprint,
        }))?;
        Ok(lillux::sha256_hex(canonical.as_bytes()))
    }

    pub fn derive_binding_id(
        binding_subject_id: &str,
        state: ExternalContentBindingState,
        authorized_by: &str,
        authorized_capability: &str,
        bound_owners: &[Option<String>],
        recorded_at: &str,
    ) -> anyhow::Result<String> {
        validate_hash("external-content binding subject", binding_subject_id)?;
        validate_hash("external-content binding authorizer", authorized_by)?;
        validate_capability(authorized_capability)?;
        super::parse_canonical_timestamp(recorded_at)?;
        let canonical = lillux::canonical_json(&serde_json::json!({
            "schema": EXTERNAL_CONTENT_BINDING_SCHEMA,
            "binding_subject_id": binding_subject_id,
            "state": state,
            "authorized_by": authorized_by,
            "authorized_capability": authorized_capability,
            "bound_owners": bound_owners,
            "recorded_at": recorded_at,
        }))?;
        Ok(lillux::sha256_hex(canonical.as_bytes()))
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != EXTERNAL_CONTENT_BINDING_SCHEMA {
            anyhow::bail!("external-content binding schema is not current");
        }
        if self.kind != EXTERNAL_CONTENT_BINDING_KIND {
            anyhow::bail!("external-content binding kind is invalid");
        }
        validate_hash("external-content binding subject", &self.binding_subject_id)?;
        validate_hash("external-content binding id", &self.binding_id)?;
        validate_hash("external-content binding manifest", &self.manifest_hash)?;
        validate_manifest_kind(&self.manifest_kind)?;
        self.consumer.validate()?;
        validate_hash(
            "external-content binding target node",
            &self.target_node_fingerprint,
        )?;
        validate_hash("external-content binding authorizer", &self.authorized_by)?;
        validate_capability(&self.authorized_capability)?;
        for owner in self.bound_owners.iter().flatten() {
            owner.parse::<crate::principal_id::PrincipalId>()?;
        }
        super::parse_canonical_timestamp(&self.recorded_at)?;
        let expected_subject = Self::derive_binding_subject_id(
            &self.manifest_hash,
            &self.manifest_kind,
            &self.consumer,
            &self.target_node_fingerprint,
        )?;
        if self.binding_subject_id != expected_subject {
            anyhow::bail!("external-content binding subject contradicts its authority tuple");
        }
        let expected_binding = Self::derive_binding_id(
            &self.binding_subject_id,
            self.state,
            &self.authorized_by,
            &self.authorized_capability,
            &self.bound_owners,
            &self.recorded_at,
        )?;
        if self.binding_id != expected_binding {
            anyhow::bail!("external-content binding id contradicts its authorization tuple");
        }
        Ok(())
    }
}

/// The capability the binding was written under: the service capability of the
/// call that bound it, which the binding's authorizer must still hold at every
/// later use.
fn validate_capability(value: &str) -> anyhow::Result<()> {
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_whitespace) {
        anyhow::bail!("external-content binding authorized_capability is not a capability name");
    }
    Ok(())
}

fn validate_manifest_kind(value: &str) -> anyhow::Result<()> {
    if !matches!(
        value,
        super::EXTERNAL_CONTENT_MANIFEST_KIND | super::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND
    ) {
        anyhow::bail!("external-content binding names an unsupported manifest kind");
    }
    Ok(())
}

fn validate_hash(label: &str, value: &str) -> anyhow::Result<()> {
    super::thread_snapshot::validate_canonical_hash(label, value)
}

fn validate_bounded_identity(label: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty()
        || value.len() > 512
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        anyhow::bail!("{label} is empty, unbounded, or non-canonical");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarative_consumer_requires_explicit_absence_and_preserves_exact_identity() {
        let consumer = ExternalContentConsumerAuthority::pinned_project(
            "tool:project/build".to_owned(),
            "b".repeat(64),
            "c".repeat(64),
            "d".repeat(64),
            None,
        )
        .unwrap();
        let mut value = serde_json::to_value(&consumer).unwrap();
        assert!(value.get("source_closure").unwrap().is_null());
        assert_eq!(
            serde_json::from_value::<ExternalContentConsumerAuthority>(value.clone()).unwrap(),
            consumer
        );
        value.as_object_mut().unwrap().remove("source_closure");
        assert!(serde_json::from_value::<ExternalContentConsumerAuthority>(value).is_err());

        let subject = |consumer: &ExternalContentConsumerAuthority| {
            ExternalContentBinding::derive_binding_subject_id(
                &"a".repeat(64),
                super::super::EXTERNAL_CONTENT_MANIFEST_KIND,
                consumer,
                &"2".repeat(64),
            )
            .unwrap()
        };
        let mut source_owning = consumer.clone();
        let ExternalContentConsumerAuthority::PinnedProject { source_closure, .. } =
            &mut source_owning
        else {
            unreachable!()
        };
        *source_closure = Some(EffectiveSourceClosureProjection {
            schema: super::super::EFFECTIVE_SOURCE_BINDING_SCHEMA,
            binding_hash: "e".repeat(64),
            content_manifest_hash: "f".repeat(64),
            owner_key: "1".repeat(64),
            file_count: 1,
            total_bytes: 1,
        });
        assert_ne!(subject(&consumer), subject(&source_owning));

        let binding = ExternalContentBinding::active(
            "a".repeat(64),
            super::super::EXTERNAL_CONTENT_MANIFEST_KIND.to_owned(),
            consumer,
            "2".repeat(64),
            "3".repeat(64),
            "4".repeat(64),
        )
        .unwrap();
        let mut predecessor = binding.to_value().unwrap();
        predecessor["schema"] = serde_json::json!("ryeos.external_content_binding.v3");
        assert!(ExternalContentBinding::from_value(&predecessor).is_err());
    }

    fn project(name: &str) -> ProjectIdentity {
        format!("pid:v1:{}/{name}", "9".repeat(64)).parse().unwrap()
    }

    #[test]
    fn project_product_subject_depends_only_on_manifest_kind_project_and_node() {
        let subject = |manifest: char, kind: &str, project_name: &str, node: char| {
            ExternalContentBinding::derive_binding_subject_id(
                &manifest.to_string().repeat(64),
                kind,
                &ExternalContentConsumerAuthority::project_product(project(project_name)),
                &node.to_string().repeat(64),
            )
            .unwrap()
        };
        let content = super::super::EXTERNAL_CONTENT_MANIFEST_KIND;
        let large = super::super::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND;
        let base = subject('a', content, "alpha", '2');
        assert_eq!(base, subject('a', content, "alpha", '2'));
        assert_ne!(base, subject('b', content, "alpha", '2'));
        assert_ne!(base, subject('a', large, "alpha", '2'));
        assert_ne!(base, subject('a', content, "beta", '2'));
        assert_ne!(base, subject('a', content, "alpha", '3'));
        let other_owner: ProjectIdentity =
            format!("pid:v1:{}/alpha", "8".repeat(64)).parse().unwrap();
        assert_ne!(
            base,
            ExternalContentBinding::derive_binding_subject_id(
                &"a".repeat(64),
                content,
                &ExternalContentConsumerAuthority::project_product(other_owner),
                &"2".repeat(64),
            )
            .unwrap()
        );
    }

    #[test]
    fn project_product_names_no_snapshot_digest_publisher_or_source() {
        let consumer = ExternalContentConsumerAuthority::project_product(project("alpha"));
        assert_eq!(consumer.consumer_ref(), None);
        assert_eq!(consumer.publisher_fingerprint(), None);
        assert!(consumer.source_closure().is_none());
        assert_eq!(consumer.project(), Some(&project("alpha")));
        let value = serde_json::to_value(&consumer).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "kind": "project_product",
                "project": format!("pid:v1:{}/alpha", "9".repeat(64)),
            })
        );
        assert_eq!(
            serde_json::from_value::<ExternalContentConsumerAuthority>(value.clone()).unwrap(),
            consumer
        );
        for (field, extra) in [
            ("project_snapshot_hash", serde_json::json!("c".repeat(64))),
            (
                "effective_consumer_digest",
                serde_json::json!("d".repeat(64)),
            ),
            ("consumer_ref", serde_json::json!("tool:project/build")),
        ] {
            let mut widened = value.clone();
            widened[field] = extra;
            assert!(
                serde_json::from_value::<ExternalContentConsumerAuthority>(widened).is_err(),
                "{field} must be refused"
            );
        }
        let mut bad_project = value;
        bad_project["project"] = serde_json::json!("alpha");
        assert!(serde_json::from_value::<ExternalContentConsumerAuthority>(bad_project).is_err());
    }

    #[test]
    fn project_binding_identity_includes_project_node_and_authorizer() {
        let consumer = ExternalContentConsumerAuthority::project_product(project("alpha"));
        let active = ExternalContentBinding::active(
            "a".repeat(64),
            super::super::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND.to_owned(),
            consumer,
            "2".repeat(64),
            "3".repeat(64),
            "4".repeat(64),
        )
        .unwrap();
        let active_value = active.to_value().unwrap();
        assert_eq!(
            ExternalContentBinding::from_value(&active_value).unwrap(),
            active
        );
        assert!(active_value.get("project_path").is_none());
        let mut predecessor = active_value.clone();
        predecessor["schema"] = serde_json::json!("ryeos.external_content_binding.v3");
        assert!(ExternalContentBinding::from_value(&predecessor).is_err());
        let foreign_subject = ExternalContentBinding::derive_binding_subject_id(
            &active.manifest_hash,
            &active.manifest_kind,
            &active.consumer,
            &"7".repeat(64),
        )
        .unwrap();
        assert_ne!(foreign_subject, active.binding_subject_id);
        let released =
            ExternalContentBinding::released_from(&active, "5".repeat(64), "6".repeat(64)).unwrap();
        assert_eq!(released.binding_subject_id, active.binding_subject_id);
        assert_ne!(released.binding_id, active.binding_id);
        assert_eq!(released.state, ExternalContentBindingState::Released);
    }
}
