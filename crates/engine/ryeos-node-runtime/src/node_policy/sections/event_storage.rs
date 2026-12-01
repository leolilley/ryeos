//! Node-owned storage class of each progressive runtime event.
//!
//! The daemon stores every runtime-appended event under this section, not
//! under any class a runtime chooses; runtimes send none. The code floor is
//! [`RuntimeEventType::is_progressive`]: only progressive events (token,
//! stream and reasoning deltas, observations, foreach iteration results) are
//! named here, and each must be named exactly once. Every other event is
//! lifecycle, audit, launch or terminal evidence and is always `indexed`; a
//! policy that names one is refused rather than ignored. There is no code
//! fallback: a generation without this section does not load.
//!
//! The section also says which records carry a running text: one text a run
//! streams in pieces across several records (`running_texts`). The secret
//! floor reads that list to hold back the end of each piece served to a
//! caller that is not the operator, so a secret split across two records is
//! never assembled. Any known runtime event type may be listed, since the list
//! says what a record's text is, not where it is stored.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use ryeos_runtime::events::{
    RuntimeEventType, StorageClass, cognition_out_is_progressive, defined_payload_fields,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "event_storage";

/// Every progressive event type, in wire form. A policy names exactly these.
const PROGRESSIVE_EVENT_TYPES: [RuntimeEventType; 5] = [
    RuntimeEventType::TokenDelta,
    RuntimeEventType::StreamSnapshot,
    RuntimeEventType::CognitionReasoning,
    RuntimeEventType::Observation,
    RuntimeEventType::GraphForeachIteration,
];

/// The current schema of the section.
const SCHEMA: u32 = 2;

/// The refusal of a running-text entry that names no known runtime event type.
pub const RUNNING_TEXT_EVENT_TYPE_UNKNOWN: &str = "running_text_event_type_unknown";

/// One running text: the records of `event_type` whose payload holds a string
/// at `text` are pieces of one text, and records with the same thread and the
/// same values at every `key` pointer are pieces of the same text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunningTextEntry {
    pub event_type: String,
    /// A JSON pointer into the record's payload.
    pub text: String,
    /// JSON pointers into the record's payload; the thread is always part of
    /// the key as well.
    pub key: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventStoragePolicy {
    schema: u32,
    /// Progressive event type (wire name) → storage class. Private: a node's
    /// record comes only from [`EventStoragePolicySection::parse`], which
    /// validates it.
    classes: BTreeMap<String, StorageClass>,
    /// The records that carry a running text. Private, like `classes`.
    running_texts: Vec<RunningTextEntry>,
}

impl EventStoragePolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != SCHEMA {
            bail!("node event_storage policy schema is not current");
        }
        validate_running_texts(&self.running_texts)?;
        for name in self.classes.keys() {
            let event_type = RuntimeEventType::parse(name)
                .with_context(|| format!("node event_storage policy names `{name}`"))?;
            if !event_type.is_progressive() {
                bail!(
                    "node event_storage policy names `{name}`, which is lifecycle, audit, launch \
                     or terminal evidence and is always indexed; only progressive events ({}) \
                     take a storage class from policy",
                    progressive_names().join(", ")
                );
            }
        }
        let missing = progressive_names()
            .into_iter()
            .filter(|name| !self.classes.contains_key(*name))
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            bail!(
                "node event_storage policy does not name {}; every progressive event needs an \
                 explicit storage class",
                missing.join(", ")
            );
        }
        Ok(())
    }

    /// The class the daemon stores `event_type` under. A progressive event
    /// takes this policy's class; a `cognition_out` streaming fragment is
    /// live-only, because the turn-complete `cognition_out` is its durable
    /// record; every other event is `indexed`.
    pub fn class_for(&self, event_type: RuntimeEventType, payload: &Value) -> StorageClass {
        if event_type.is_progressive() {
            // `validate` proves every progressive type is named, so this is
            // unreachable for a node's record. Were one missing, the most
            // durable class is the safe one.
            return self
                .classes
                .get(event_type.as_str())
                .copied()
                .unwrap_or(StorageClass::Indexed);
        }
        if event_type == RuntimeEventType::CognitionOut && cognition_out_is_progressive(payload) {
            return StorageClass::Ephemeral;
        }
        StorageClass::Indexed
    }

    /// The running-text entries for records of `event_type`.
    pub fn running_texts_for(
        &self,
        event_type: &str,
    ) -> impl Iterator<Item = &RunningTextEntry> + '_ {
        let event_type = event_type.to_owned();
        self.running_texts
            .iter()
            .filter(move |entry| entry.event_type == event_type)
    }

    /// Every running-text entry, in the policy's order.
    pub fn running_texts(&self) -> &[RunningTextEntry] {
        &self.running_texts
    }

    /// The shipped running-text entries a node's list lacks, as
    /// `event_type text` pairs. A missing entry is reported, not refused.
    pub fn missing_shipped_running_texts(&self) -> Vec<String> {
        shipped_running_texts()
            .into_iter()
            .filter(|shipped| !self.running_texts.contains(shipped))
            .map(|missing| format!("{} {}", missing.event_type, missing.text))
            .collect()
    }

    /// The mapping every shipped init profile carries. Builds exact test
    /// snapshots only; a node's policy always comes from its signed
    /// generation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn as_shipped() -> Self {
        Self {
            schema: SCHEMA,
            classes: PROGRESSIVE_EVENT_TYPES
                .iter()
                .map(|event_type| (event_type.as_str().to_owned(), event_type.storage_class()))
                .collect(),
            running_texts: shipped_running_texts(),
        }
    }
}

/// The running texts every shipped init profile declares: streamed model
/// text and tool-call arguments, and a large input carried in chunks.
pub fn shipped_running_texts() -> Vec<RunningTextEntry> {
    let entry = |event_type: &str, text: &str, key: &str| RunningTextEntry {
        event_type: event_type.to_owned(),
        text: text.to_owned(),
        key: vec![key.to_owned()],
    };
    vec![
        entry("cognition_out", "/delta", "/turn"),
        entry(
            "cognition_out",
            "/tool_use_partial/delta",
            "/tool_use_partial/id",
        ),
        entry("cognition_in", "/content_chunk", "/content_hash"),
    ]
}

fn validate_running_texts(entries: &[RunningTextEntry]) -> anyhow::Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for entry in entries {
        let event_type = RuntimeEventType::parse(&entry.event_type).map_err(|_| {
            anyhow::anyhow!(
                "{RUNNING_TEXT_EVENT_TYPE_UNKNOWN}: node event_storage running_texts names \
                 `{}`, which is not a runtime event type",
                entry.event_type
            )
        })?;
        for pointer in std::iter::once(&entry.text).chain(&entry.key) {
            if !pointer.starts_with('/') || pointer.len() < 2 {
                bail!(
                    "node event_storage running_texts entry for `{}` has `{pointer}`, which is \
                     not a JSON pointer into the payload",
                    entry.event_type
                );
            }
            if let Some(fields) = defined_payload_fields(event_type) {
                let top = pointer[1..].split('/').next().unwrap_or_default();
                if !fields.iter().any(|field| field == top) {
                    bail!(
                        "node event_storage running_texts entry for `{}` points at `{pointer}`, \
                         which the runtime's `{}` payload does not carry",
                        entry.event_type,
                        entry.event_type
                    );
                }
            }
        }
        if entry.key.contains(&entry.text) {
            bail!(
                "node event_storage running_texts entry for `{}` uses its text `{}` as a key",
                entry.event_type,
                entry.text
            );
        }
        if !seen.insert((entry.event_type.as_str(), entry.text.as_str())) {
            bail!(
                "node event_storage running_texts names `{} {}` twice",
                entry.event_type,
                entry.text
            );
        }
    }
    Ok(())
}

fn progressive_names() -> Vec<&'static str> {
    PROGRESSIVE_EVENT_TYPES
        .iter()
        .map(|event_type| event_type.as_str())
        .collect()
}

impl TypedNodePolicy for EventStoragePolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct EventStoragePolicySection;

impl NodePolicySection for EventStoragePolicySection {
    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        let record: EventStoragePolicy =
            serde_json::from_value(body.clone()).context("parse node event_storage policy")?;
        record.validate()?;
        Ok(Arc::new(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(body: Value) -> anyhow::Result<EventStoragePolicy> {
        let record: EventStoragePolicy = serde_json::from_value(body)?;
        record.validate()?;
        Ok(record)
    }

    fn shipped_body() -> Value {
        json!({
            "schema": 2,
            "classes": {
                "cognition_reasoning": "ephemeral",
                "graph_foreach_iteration": "journal_only",
                "observation": "journal_only",
                "stream_snapshot": "ephemeral",
                "token_delta": "ephemeral",
            },
            "running_texts": [
                {"event_type": "cognition_out", "text": "/delta", "key": ["/turn"]},
                {
                    "event_type": "cognition_out",
                    "text": "/tool_use_partial/delta",
                    "key": ["/tool_use_partial/id"]
                },
                {"event_type": "cognition_in", "text": "/content_chunk", "key": ["/content_hash"]},
            ]
        })
    }

    #[test]
    fn the_progressive_set_is_the_runtime_floor() {
        for event_type in PROGRESSIVE_EVENT_TYPES {
            assert!(event_type.is_progressive(), "{}", event_type.as_str());
        }
    }

    #[test]
    fn the_shipped_body_parses_and_matches_the_shipped_classes() {
        let policy = parse(shipped_body()).unwrap();
        assert_eq!(policy, EventStoragePolicy::as_shipped());
        assert_eq!(
            policy.class_for(RuntimeEventType::Observation, &json!({})),
            StorageClass::JournalOnly
        );
        assert_eq!(
            policy.class_for(RuntimeEventType::TokenDelta, &json!({})),
            StorageClass::Ephemeral
        );
    }

    #[test]
    fn the_policy_chooses_each_progressive_class() {
        let mut body = shipped_body();
        body["classes"]["token_delta"] = json!("journal_only");
        body["classes"]["observation"] = json!("indexed");
        let policy = parse(body).unwrap();
        assert_eq!(
            policy.class_for(RuntimeEventType::TokenDelta, &json!({})),
            StorageClass::JournalOnly
        );
        assert_eq!(
            policy.class_for(RuntimeEventType::Observation, &json!({})),
            StorageClass::Indexed
        );
    }

    #[test]
    fn floor_events_cannot_be_named() {
        for name in [
            "thread_completed",
            "tool_call_result",
            "cognition_out",
            "milestone",
        ] {
            let mut body = shipped_body();
            body["classes"][name] = json!("ephemeral");
            let error = parse(body).unwrap_err().to_string();
            assert!(error.contains("always indexed"), "{name}: {error}");
        }
    }

    #[test]
    fn floor_events_are_always_indexed() {
        let policy = parse(shipped_body()).unwrap();
        for event_type in [
            RuntimeEventType::ThreadCompleted,
            RuntimeEventType::ToolCallStart,
            RuntimeEventType::RuntimeLaunchFacts,
            RuntimeEventType::Milestone,
        ] {
            assert_eq!(
                policy.class_for(event_type, &json!({"delta": "x"})),
                StorageClass::Indexed,
                "{}",
                event_type.as_str()
            );
        }
    }

    #[test]
    fn cognition_out_fragments_stay_live_only() {
        let policy = parse(shipped_body()).unwrap();
        assert_eq!(
            policy.class_for(RuntimeEventType::CognitionOut, &json!({"delta": "x"})),
            StorageClass::Ephemeral
        );
        assert_eq!(
            policy.class_for(
                RuntimeEventType::CognitionOut,
                &json!({"content": "done", "tool_calls": []})
            ),
            StorageClass::Indexed
        );
    }

    #[test]
    fn every_progressive_event_must_be_named() {
        let mut body = shipped_body();
        body["classes"]
            .as_object_mut()
            .unwrap()
            .remove("observation");
        let error = parse(body).unwrap_err().to_string();
        assert!(error.contains("does not name observation"), "{error}");
    }

    #[test]
    fn malformed_shapes_are_refused() {
        for stale in [1, 3] {
            let mut wrong_schema = shipped_body();
            wrong_schema["schema"] = json!(stale);
            assert!(parse(wrong_schema).is_err(), "schema {stale}");
        }
        let mut no_running_texts = shipped_body();
        no_running_texts
            .as_object_mut()
            .unwrap()
            .remove("running_texts");
        assert!(parse(no_running_texts).is_err());
        let mut unknown_class = shipped_body();
        unknown_class["classes"]["token_delta"] = json!("discard");
        assert!(parse(unknown_class).is_err());
        let mut unknown_event = shipped_body();
        unknown_event["classes"]["not_an_event"] = json!("ephemeral");
        assert!(parse(unknown_event).is_err());
        let mut extra = shipped_body();
        extra["extra"] = json!(true);
        assert!(parse(extra).is_err());
    }

    #[test]
    fn the_shipped_body_declares_the_three_running_texts() {
        let policy = parse(shipped_body()).unwrap();
        let declared: Vec<(&str, &str, &[String])> = policy
            .running_texts()
            .iter()
            .map(|entry| {
                (
                    entry.event_type.as_str(),
                    entry.text.as_str(),
                    &entry.key[..],
                )
            })
            .collect();
        assert_eq!(
            declared,
            vec![
                ("cognition_out", "/delta", &["/turn".to_owned()][..]),
                (
                    "cognition_out",
                    "/tool_use_partial/delta",
                    &["/tool_use_partial/id".to_owned()][..]
                ),
                (
                    "cognition_in",
                    "/content_chunk",
                    &["/content_hash".to_owned()][..]
                ),
            ]
        );
        assert_eq!(policy.running_texts_for("cognition_out").count(), 2);
        assert!(policy.missing_shipped_running_texts().is_empty());
    }

    #[test]
    fn an_unknown_running_text_event_type_is_refused_typed() {
        let mut body = shipped_body();
        body["running_texts"][0]["event_type"] = json!("not_an_event");
        let error = parse(body).unwrap_err().to_string();
        assert!(error.contains(RUNNING_TEXT_EVENT_TYPE_UNKNOWN), "{error}");
    }

    #[test]
    fn a_running_text_named_twice_is_refused() {
        let mut body = shipped_body();
        let first = body["running_texts"][0].clone();
        body["running_texts"].as_array_mut().unwrap().push(first);
        assert!(parse(body).unwrap_err().to_string().contains("twice"));
    }

    #[test]
    fn a_pointer_outside_a_defined_payload_shape_is_refused() {
        let mut body = shipped_body();
        body["running_texts"][2]["text"] = json!("/content");
        let error = parse(body).unwrap_err().to_string();
        assert!(error.contains("does not carry"), "{error}");
        let mut not_a_pointer = shipped_body();
        not_a_pointer["running_texts"][0]["key"] = json!(["turn"]);
        assert!(parse(not_a_pointer).is_err());
    }

    #[test]
    fn a_list_without_a_shipped_entry_loads_and_is_reported() {
        let mut body = shipped_body();
        body["running_texts"].as_array_mut().unwrap().remove(1);
        let policy = parse(body).unwrap();
        assert_eq!(
            policy.missing_shipped_running_texts(),
            vec!["cognition_out /tool_use_partial/delta".to_owned()]
        );
    }
}
