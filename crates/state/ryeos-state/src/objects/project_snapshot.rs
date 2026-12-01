//! ProjectSnapshot — a snapshot of a project's source state.

use std::collections::HashSet;

use anyhow::Context;
use serde::Deserialize;
use serde_json::{Value, json};

use super::thread_snapshot::{parse_canonical_timestamp, validate_canonical_hash};

/// A snapshot of a project's source files at a point in time.
///
/// Stored in CAS as an immutable object. Linked from thread snapshots
/// via `base_project_snapshot_hash` and `result_project_snapshot_hash`.
#[derive(Debug, Clone)]
pub struct ProjectSnapshot {
    /// Hash of the canonical `ProjectTree` root descriptor.
    pub project_tree_hash: String,
    /// Hash of the exact effective snapshot policy used for this generation.
    pub effective_policy_hash: String,
    /// Optional operator-facing description for manually created snapshots.
    pub message: Option<String>,
    /// Parent snapshot hashes (DAG structure for versioning).
    pub parent_hashes: Vec<String>,
    /// ISO-8601 timestamp of creation.
    pub created_at: String,
    /// What produced the snapshot (e.g. [`ProjectSnapshot::SOURCE_PUSH`],
    /// [`ProjectSnapshot::SOURCE_SNAPSHOT_CREATE`], "fold_back"). Retention
    /// keeps operator snapshots in their own bucket; see
    /// [`ProjectSnapshot::is_operator_source`].
    pub source: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectSnapshotWire {
    kind: String,
    schema: u32,
    project_tree_hash: String,
    effective_policy_hash: String,
    message: Value,
    parent_hashes: Vec<String>,
    created_at: String,
    source: String,
}

impl ProjectSnapshot {
    /// Current immutable CAS wire schema for project snapshots. Earlier schema
    /// identifiers remain occupied even though no legacy reader is provided.
    /// Schema 6 is the first layout whose tree keeps the project's control
    /// directory at `.ryeos`; schema 5 trees kept it under the old name.
    pub const SCHEMA: u32 = 6;

    /// The last schema whose layout is superseded by [`Self::SCHEMA`]. Such a
    /// head is kept as history (see [`ProjectSnapshotHistory`]) but is never
    /// launched, applied, transferred or captured from.
    pub const SUPERSEDED_LAYOUT_SCHEMA: u32 = 5;

    /// Source of a snapshot pushed from a remote node by an operator.
    pub const SOURCE_PUSH: &'static str = "push";
    /// Source of a snapshot an operator made with `ryeos snapshot create`.
    pub const SOURCE_SNAPSHOT_CREATE: &'static str = "snapshot_create";

    /// Whether `source` is an operator's deliberate snapshot. Retention counts
    /// these against `manual_pushes`; every other source (fold-backs, remote
    /// sync, captures, and any unknown string) counts against
    /// `auto_snapshots`.
    pub fn is_operator_source(source: &str) -> bool {
        source == Self::SOURCE_PUSH || source == Self::SOURCE_SNAPSHOT_CREATE
    }

    /// Serialize to a CAS JSON object.
    pub fn to_value(&self) -> Value {
        json!({
            "kind": "project_snapshot",
            "schema": Self::SCHEMA,
            "project_tree_hash": self.project_tree_hash,
            "effective_policy_hash": self.effective_policy_hash,
            "message": self.message,
            "parent_hashes": self.parent_hashes,
            "created_at": self.created_at,
            "source": self.source,
        })
    }

    /// Deserialize from a CAS JSON value.
    pub fn from_value(value: &Value) -> anyhow::Result<Self> {
        let wire: ProjectSnapshotWire = serde_json::from_value(value.clone())
            .context("failed to deserialize project_snapshot")?;
        if wire.kind != "project_snapshot" {
            anyhow::bail!(
                "project_snapshot kind mismatch: expected project_snapshot, got {}",
                wire.kind
            );
        }
        if wire.schema == Self::SUPERSEDED_LAYOUT_SCHEMA {
            return Err(ProjectSnapshotLayoutSuperseded {
                schema: wire.schema,
            }
            .into());
        }
        if wire.schema != Self::SCHEMA {
            anyhow::bail!(
                "project_snapshot schema mismatch: expected {}, got {}",
                Self::SCHEMA,
                wire.schema
            );
        }
        validate_canonical_hash("project_tree_hash", &wire.project_tree_hash)?;
        validate_canonical_hash("effective_policy_hash", &wire.effective_policy_hash)?;
        let message = required_nullable_string("project_snapshot message", &wire.message)?;
        let mut parents = HashSet::with_capacity(wire.parent_hashes.len());
        for hash in &wire.parent_hashes {
            validate_canonical_hash("parent_hash", hash)?;
            if !parents.insert(hash.as_str()) {
                anyhow::bail!("project_snapshot contains duplicate parent hash {hash}");
            }
        }
        parse_canonical_timestamp(&wire.created_at)
            .map_err(|error| anyhow::anyhow!("invalid project_snapshot created_at: {error:#}"))?;
        super::validate_trimmed_control_free("project_snapshot source", &wire.source, false)?;
        if let Some(message) = &message {
            super::validate_trimmed_control_free("project_snapshot message", message, false)?;
        }

        Ok(Self {
            project_tree_hash: wire.project_tree_hash,
            effective_policy_hash: wire.effective_policy_hash,
            message,
            parent_hashes: wire.parent_hashes,
            created_at: wire.created_at,
            source: wire.source,
        })
    }
}

/// A project snapshot head whose layout predates the current one: its tree
/// keeps the project's control directory under the old name. It is refused by
/// every reader that would launch, apply, transfer or capture from it; the
/// operator captures the project again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectSnapshotLayoutSuperseded {
    pub schema: u32,
}

impl ProjectSnapshotLayoutSuperseded {
    pub const CODE: &'static str = "project_snapshot_layout_superseded";
}

impl std::fmt::Display for ProjectSnapshotLayoutSuperseded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: project snapshot schema {} predates layout schema {}; capture the project again",
            Self::CODE,
            self.schema,
            ProjectSnapshot::SCHEMA
        )
    }
}

impl std::error::Error for ProjectSnapshotLayoutSuperseded {}

/// The links of a project snapshot head as history: what the history walkers
/// (garbage collection, compaction and the object-closure checks) follow for
/// reachability. It reads the current schema and the superseded layout alike,
/// keeps the schema it was read in, and is never a [`ProjectSnapshot`]: no
/// launch, apply, transfer or capture input is built from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectSnapshotHistory {
    pub schema: u32,
    pub project_tree_hash: String,
    pub effective_policy_hash: String,
    pub parent_hashes: Vec<String>,
    /// What retention sorts and buckets on; never an input to a launch.
    pub created_at: String,
    pub source: String,
}

impl ProjectSnapshotHistory {
    /// Read a project snapshot head as history.
    pub fn from_value(value: &Value) -> anyhow::Result<Self> {
        let schema = value
            .get("schema")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow::anyhow!("project_snapshot history has no schema"))?;
        let schema = u32::try_from(schema).context("project_snapshot schema out of range")?;
        if schema != ProjectSnapshot::SCHEMA && schema != ProjectSnapshot::SUPERSEDED_LAYOUT_SCHEMA
        {
            anyhow::bail!(
                "project_snapshot history schema {schema} is neither {} nor {}",
                ProjectSnapshot::SCHEMA,
                ProjectSnapshot::SUPERSEDED_LAYOUT_SCHEMA
            );
        }
        // The wire fields are identical across the two layouts: validate them
        // exactly as the current reader does, under the current schema number.
        let mut current = value.clone();
        current["schema"] = Value::from(ProjectSnapshot::SCHEMA);
        let snapshot = ProjectSnapshot::from_value(&current)?;
        Ok(Self {
            schema,
            project_tree_hash: snapshot.project_tree_hash,
            effective_policy_hash: snapshot.effective_policy_hash,
            parent_hashes: snapshot.parent_hashes,
            created_at: snapshot.created_at,
            source: snapshot.source,
        })
    }

    /// Whether this head is of the superseded layout.
    pub fn is_superseded_layout(&self) -> bool {
        self.schema == ProjectSnapshot::SUPERSEDED_LAYOUT_SCHEMA
    }
}

fn required_nullable_string(label: &str, value: &Value) -> anyhow::Result<Option<String>> {
    match value {
        Value::Null => Ok(None),
        Value::String(value) => Ok(Some(value.clone())),
        _ => anyhow::bail!("{label} must be a string or null"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let original = ProjectSnapshot {
            project_tree_hash: "ab".repeat(32),
            effective_policy_hash: "cd".repeat(32),
            message: None,
            parent_hashes: vec![],
            created_at: "2026-04-23T00:00:00Z".to_string(),
            source: "fold_back".to_string(),
        };
        let value = original.to_value();
        let restored = ProjectSnapshot::from_value(&value).unwrap();
        assert_eq!(restored.project_tree_hash, original.project_tree_hash);
        assert_eq!(
            restored.effective_policy_hash,
            original.effective_policy_hash
        );
        assert_eq!(restored.source, "fold_back");
    }

    #[test]
    fn rejects_non_current_or_incomplete_wire_objects() {
        let value = json!({
            "kind": "project_snapshot",
            "schema": 4,
            "project_manifest_hash": "ab".repeat(32),
            "parent_hashes": [],
            "created_at": "2026-04-23T00:00:00Z",
            "source": "old_push",
        });
        assert!(ProjectSnapshot::from_value(&value).is_err());

        let mut current = value;
        current["schema"] = json!(ProjectSnapshot::SCHEMA);
        assert!(ProjectSnapshot::from_value(&current).is_err());
        current["project_tree_hash"] = json!("ab".repeat(32));
        current["effective_policy_hash"] = json!("cd".repeat(32));
        current
            .as_object_mut()
            .unwrap()
            .remove("project_manifest_hash");
        assert!(ProjectSnapshot::from_value(&current).is_err());
        current["message"] = Value::Null;
        assert!(ProjectSnapshot::from_value(&current).is_ok());
    }

    fn head(schema: u32) -> Value {
        json!({
            "kind": "project_snapshot",
            "schema": schema,
            "project_tree_hash": "ab".repeat(32),
            "effective_policy_hash": "cd".repeat(32),
            "message": null,
            "parent_hashes": ["ef".repeat(32)],
            "created_at": "2026-04-23T00:00:00Z",
            "source": "snapshot_create",
        })
    }

    #[test]
    fn a_superseded_layout_head_is_refused_typed_by_the_current_reader() {
        let error = ProjectSnapshot::from_value(&head(ProjectSnapshot::SUPERSEDED_LAYOUT_SCHEMA))
            .unwrap_err();
        let typed = error
            .downcast_ref::<ProjectSnapshotLayoutSuperseded>()
            .expect("typed superseded-layout refusal");
        assert_eq!(typed.schema, ProjectSnapshot::SUPERSEDED_LAYOUT_SCHEMA);
        assert!(
            error
                .to_string()
                .starts_with("project_snapshot_layout_superseded:")
        );
        assert!(error.to_string().contains("capture the project again"));
        assert!(ProjectSnapshot::from_value(&head(ProjectSnapshot::SCHEMA)).is_ok());
    }

    #[test]
    fn history_reads_both_layouts_keeps_each_schema_and_refuses_others() {
        for schema in [
            ProjectSnapshot::SUPERSEDED_LAYOUT_SCHEMA,
            ProjectSnapshot::SCHEMA,
        ] {
            let history = ProjectSnapshotHistory::from_value(&head(schema)).unwrap();
            assert_eq!(history.schema, schema);
            assert_eq!(history.project_tree_hash, "ab".repeat(32));
            assert_eq!(history.parent_hashes, vec!["ef".repeat(32)]);
            assert_eq!(
                history.is_superseded_layout(),
                schema == ProjectSnapshot::SUPERSEDED_LAYOUT_SCHEMA
            );
        }
        assert!(ProjectSnapshotHistory::from_value(&head(4)).is_err());
        let mut malformed = head(ProjectSnapshot::SUPERSEDED_LAYOUT_SCHEMA);
        malformed["parent_hashes"] = json!(["not-a-hash"]);
        assert!(ProjectSnapshotHistory::from_value(&malformed).is_err());
    }

    #[test]
    fn rejects_malformed_parent_entries_instead_of_dropping_them() {
        let value = json!({
            "kind": "project_snapshot",
            "schema": ProjectSnapshot::SCHEMA,
            "project_tree_hash": "ab".repeat(32),
            "effective_policy_hash": "cd".repeat(32),
            "message": null,
            "parent_hashes": ["cd".repeat(32), 7],
            "created_at": "2026-04-23T00:00:00Z",
            "source": "manual_push",
        });
        assert!(ProjectSnapshot::from_value(&value).is_err());
    }

    #[test]
    fn roundtrip_with_message() {
        let original = ProjectSnapshot {
            project_tree_hash: "ab".repeat(32),
            effective_policy_hash: "cd".repeat(32),
            message: Some("Update deployment workflow".to_string()),
            parent_hashes: vec![],
            created_at: "2026-04-23T00:00:00Z".to_string(),
            source: "snapshot_create".to_string(),
        };
        let value = original.to_value();
        let restored = ProjectSnapshot::from_value(&value).unwrap();
        assert_eq!(
            restored.message,
            Some("Update deployment workflow".to_string())
        );
    }
}
