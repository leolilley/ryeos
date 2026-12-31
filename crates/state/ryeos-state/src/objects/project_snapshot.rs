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
    /// The snapshot a restore snapshot was made from: its tree and policy are
    /// that snapshot's, its parent is the head it replaced. Present exactly
    /// when `source` is [`ProjectSnapshot::SOURCE_RESTORE`].
    pub restored_from: Option<String>,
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
    /// Absent in the superseded layouts, which are refused before it is read.
    #[serde(default)]
    restored_from: Value,
}

impl ProjectSnapshot {
    /// Current immutable CAS wire schema for project snapshots. Earlier schema
    /// identifiers remain occupied even though no legacy reader is provided.
    /// Schema 6 is the first layout whose tree keeps the project's control
    /// directory at `.ryeos`; schema 5 trees kept it under the old name.
    /// Schema 7 adds `restored_from`.
    pub const SCHEMA: u32 = 7;

    /// The last schema whose layout is superseded by [`Self::SCHEMA`]. Such a
    /// head, and every earlier one down to [`Self::FIRST_HISTORY_SCHEMA`], is
    /// kept as history (see [`ProjectSnapshotHistory`]) but is never
    /// launched, applied, transferred, captured from or restored.
    pub const SUPERSEDED_LAYOUT_SCHEMA: u32 = 6;

    /// The earliest schema history still reads.
    pub const FIRST_HISTORY_SCHEMA: u32 = 5;

    /// Whether `schema` is a superseded layout that history reads.
    pub fn is_superseded_schema(schema: u32) -> bool {
        (Self::FIRST_HISTORY_SCHEMA..=Self::SUPERSEDED_LAYOUT_SCHEMA).contains(&schema)
    }

    /// Source of a snapshot pushed from a remote node by an operator.
    pub const SOURCE_PUSH: &'static str = "push";
    /// Source of a snapshot an operator made with `ryeos snapshot create`.
    pub const SOURCE_SNAPSHOT_CREATE: &'static str = "snapshot_create";
    /// Source of a snapshot a restore made from an earlier snapshot of the
    /// same project.
    pub const SOURCE_RESTORE: &'static str = "restore";

    /// Whether `source` is an operator's deliberate snapshot. Retention counts
    /// these against `manual_pushes`; every other source (fold-backs, remote
    /// sync, captures, and any unknown string) counts against
    /// `auto_snapshots`.
    pub fn is_operator_source(source: &str) -> bool {
        source == Self::SOURCE_PUSH
            || source == Self::SOURCE_SNAPSHOT_CREATE
            || source == Self::SOURCE_RESTORE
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
            "restored_from": self.restored_from,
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
        if Self::is_superseded_schema(wire.schema) {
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
        if value.get("restored_from").is_none() {
            anyhow::bail!("project_snapshot restored_from is required (null when absent)");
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

        let restored_from =
            required_nullable_string("project_snapshot restored_from", &wire.restored_from)?;
        match (&restored_from, wire.source == Self::SOURCE_RESTORE) {
            (Some(hash), true) => validate_canonical_hash("restored_from", hash)?,
            (None, true) => {
                anyhow::bail!("project_snapshot of source restore requires restored_from")
            }
            (Some(_), false) => {
                anyhow::bail!("project_snapshot restored_from is only valid when source is restore")
            }
            (None, false) => {}
        }

        Ok(Self {
            project_tree_hash: wire.project_tree_hash,
            effective_policy_hash: wire.effective_policy_hash,
            message,
            parent_hashes: wire.parent_hashes,
            created_at: wire.created_at,
            source: wire.source,
            restored_from,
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
        if schema != ProjectSnapshot::SCHEMA && !ProjectSnapshot::is_superseded_schema(schema) {
            anyhow::bail!(
                "project_snapshot history schema {schema} is neither {} nor a superseded layout ({} to {})",
                ProjectSnapshot::SCHEMA,
                ProjectSnapshot::FIRST_HISTORY_SCHEMA,
                ProjectSnapshot::SUPERSEDED_LAYOUT_SCHEMA
            );
        }
        // The wire fields of the superseded layouts are those of the current
        // one without `restored_from`: validate them exactly as the current
        // reader does, under the current schema number and with the link null.
        let mut current = value.clone();
        current["schema"] = Value::from(ProjectSnapshot::SCHEMA);
        if schema != ProjectSnapshot::SCHEMA {
            current["restored_from"] = Value::Null;
        }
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
        ProjectSnapshot::is_superseded_schema(self.schema)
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
            restored_from: None,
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
        assert!(ProjectSnapshot::from_value(&current).is_err());
        current["restored_from"] = Value::Null;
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
            "restored_from": null,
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
        // The first superseded layout is refused the same way, and a layout
        // that predates both is not a snapshot at all.
        let earlier =
            ProjectSnapshot::from_value(&head(ProjectSnapshot::FIRST_HISTORY_SCHEMA)).unwrap_err();
        assert!(
            earlier
                .downcast_ref::<ProjectSnapshotLayoutSuperseded>()
                .is_some()
        );
        assert!(ProjectSnapshot::from_value(&head(ProjectSnapshot::SCHEMA)).is_ok());
    }

    fn restore_head(restored_from: Value, source: &str) -> Value {
        let mut value = head(ProjectSnapshot::SCHEMA);
        value["source"] = json!(source);
        value["restored_from"] = restored_from;
        value
    }

    #[test]
    fn a_restore_snapshot_round_trips_with_its_link_and_parent() {
        let original = ProjectSnapshot {
            project_tree_hash: "ab".repeat(32),
            effective_policy_hash: "cd".repeat(32),
            message: None,
            parent_hashes: vec!["ef".repeat(32)],
            created_at: "2026-04-23T00:00:00Z".to_string(),
            source: ProjectSnapshot::SOURCE_RESTORE.to_string(),
            restored_from: Some("12".repeat(32)),
        };
        let restored = ProjectSnapshot::from_value(&original.to_value()).unwrap();
        assert_eq!(restored.restored_from, Some("12".repeat(32)));
        assert_eq!(restored.parent_hashes, vec!["ef".repeat(32)]);
        assert_eq!(restored.source, "restore");
    }

    #[test]
    fn restored_from_is_required_for_a_restore_and_refused_on_any_other_source() {
        let link = json!("12".repeat(32));
        assert!(ProjectSnapshot::from_value(&restore_head(link.clone(), "restore")).is_ok());
        assert!(ProjectSnapshot::from_value(&restore_head(Value::Null, "restore")).is_err());
        for source in ["push", "snapshot_create", "fold_back"] {
            assert!(
                ProjectSnapshot::from_value(&restore_head(link.clone(), source)).is_err(),
                "{source}"
            );
        }
        assert!(
            ProjectSnapshot::from_value(&restore_head(json!("not-a-hash"), "restore")).is_err()
        );
        // The field is part of the wire: its absence is not read as null.
        let mut absent = restore_head(Value::Null, "push");
        absent.as_object_mut().unwrap().remove("restored_from");
        assert!(ProjectSnapshot::from_value(&absent).is_err());
    }

    #[test]
    fn retention_counts_a_restore_with_the_deliberate_snapshots() {
        assert!(ProjectSnapshot::is_operator_source(
            ProjectSnapshot::SOURCE_RESTORE
        ));
        assert!(!ProjectSnapshot::is_operator_source("fold_back"));
    }

    #[test]
    fn history_reads_both_layouts_keeps_each_schema_and_refuses_others() {
        for schema in [
            ProjectSnapshot::FIRST_HISTORY_SCHEMA,
            ProjectSnapshot::SUPERSEDED_LAYOUT_SCHEMA,
            ProjectSnapshot::SCHEMA,
        ] {
            let mut value = head(schema);
            if schema != ProjectSnapshot::SCHEMA {
                // A superseded layout has no `restored_from`.
                value.as_object_mut().unwrap().remove("restored_from");
            }
            let history = ProjectSnapshotHistory::from_value(&value).unwrap();
            assert_eq!(history.schema, schema);
            assert_eq!(history.project_tree_hash, "ab".repeat(32));
            assert_eq!(history.parent_hashes, vec!["ef".repeat(32)]);
            assert_eq!(
                history.is_superseded_layout(),
                schema != ProjectSnapshot::SCHEMA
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
            "restored_from": null,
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
            restored_from: None,
        };
        let value = original.to_value();
        let restored = ProjectSnapshot::from_value(&value).unwrap();
        assert_eq!(
            restored.message,
            Some("Update deployment workflow".to_string())
        );
    }
}
