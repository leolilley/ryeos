//! The secret floor across the records of one served stream.
//!
//! [`StreamGate`] wraps a stream's [`CallerFloor`]. For the operator it passes
//! every record through untouched. For any other caller it runs each persisted
//! record through a [`StreamFloor`], which masks the record and holds back the
//! end of each running text, so a secret split across two records is never
//! assembled; a malformed running-text record is withheld whole. Before a
//! thread's terminal record it serves the held tails of that thread's open
//! texts, each as a record without a replay id.
//!
//! A durable running text the stream did not open itself (a resumed stream,
//! or one that joined mid-text) is primed from the store first: its earlier
//! pieces pass through the floor again and are not sent. An ephemeral running
//! text cannot be read back, so a stream keeps its open ephemeral tails in
//! memory when it ends, keyed by caller, and a resumed stream of the same
//! caller in the same process takes them back. They are never persisted; a
//! resumed stream with nothing to take back withholds the front of each
//! ephemeral text's first piece instead.

use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};

use ryeos_app::secret_floor::SecretFloor;
use ryeos_app::state::AppState;
use ryeos_app::state_store::PersistedEventRecord;
use ryeos_app::stream_envelope::RouteStreamEnvelope;
use ryeos_app::stream_floor::{OpenText, Piece, StreamFloor, TextStorage};
use ryeos_node_runtime::node_policy::sections::event_storage::EventStoragePolicy;
use serde_json::Value;

use crate::route_error::RouteDispatchError;
use crate::routes::invocation::RoutePrincipal;
use crate::routes::invokers::stream_helpers::{envelope_for_persisted, is_terminal};
use crate::routes::secret_floor_gate::{CallerFloor, mask_envelope, withheld};

/// How many open ephemeral texts the node keeps for resumed streams, across
/// every caller. The oldest goes first.
const KEPT_EPHEMERAL_TEXTS: usize = 4096;

/// Records read per page when a durable running text is primed.
const PRIME_PAGE: usize = 200;
/// Bytes read per page when a durable running text is primed.
const PRIME_PAGE_BYTES: usize = 8 * 1024 * 1024;

struct KeptText {
    caller: String,
    key: String,
    text: OpenText,
}

fn kept() -> &'static Mutex<VecDeque<KeptText>> {
    static KEPT: OnceLock<Mutex<VecDeque<KeptText>>> = OnceLock::new();
    KEPT.get_or_init(|| Mutex::new(VecDeque::new()))
}

/// The floor of one served stream.
pub struct StreamGate {
    floor: CallerFloor,
    stream: Option<StreamFloor>,
    caller: Option<String>,
    /// The store a durable running text is primed from; `None` for a gate
    /// that serves records it is handed without reading more.
    state: Option<AppState>,
}

impl StreamGate {
    /// The gate for a stream served to `principal`. `resumed` is whether the
    /// stream continues one the caller held before (a replay cursor).
    pub fn open(
        state: &AppState,
        principal: Option<&RoutePrincipal>,
        floor: CallerFloor,
        resumed: bool,
    ) -> Result<Self, RouteDispatchError> {
        let caller = principal
            .filter(|principal| principal.verified)
            .map(|principal| principal.id.clone());
        let stream = match floor.as_deref() {
            None => None,
            Some(secrets) => Some(Self::stream_floor(
                state,
                secrets,
                caller.as_deref(),
                resumed,
            )?),
        };
        Ok(Self {
            floor,
            stream,
            caller,
            state: Some(state.clone()),
        })
    }

    /// A gate over `floor` holding back the texts `running_texts` names,
    /// without a store: a durable text it did not open is not primed.
    pub fn without_store(
        floor: CallerFloor,
        running_texts: Vec<
            ryeos_node_runtime::node_policy::sections::event_storage::RunningTextEntry,
        >,
    ) -> Self {
        let stream = floor
            .as_deref()
            .map(|secrets| StreamFloor::new(secrets, running_texts));
        Self {
            floor,
            stream,
            caller: None,
            state: None,
        }
    }

    fn stream_floor(
        state: &AppState,
        secrets: &SecretFloor,
        caller: Option<&str>,
        resumed: bool,
    ) -> Result<StreamFloor, RouteDispatchError> {
        let running_texts = state
            .node_policy
            .require::<EventStoragePolicy>()
            .map_err(|error| {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "event_storage policy unavailable; a stream is withheld from a non-operator caller"
                );
                withheld()
            })?
            .running_texts()
            .to_vec();
        let mut stream = StreamFloor::new(secrets, running_texts);
        if resumed {
            stream = stream.resumed();
            if let Some(caller) = caller {
                stream.refill(take_kept(caller));
            }
        }
        Ok(stream)
    }

    /// The caller's floor, for records the gate does not frame.
    pub fn floor(&self) -> Option<&SecretFloor> {
        self.floor.as_deref()
    }

    /// One persisted record as the envelopes the caller receives.
    pub fn persisted(&mut self, record: &PersistedEventRecord) -> Vec<RouteStreamEnvelope> {
        self.serve(envelope_for_persisted(record))
    }

    /// One stored record inside a frame that carries many, in place: masked,
    /// with the end of each running text held back. `false` when the floor
    /// withholds it. No record is added for a held tail, so a frame whose
    /// positions must only increase keeps them; the tail of a text that never
    /// ended is not shown.
    pub fn record_in_place(&mut self, record: &mut Value) -> bool {
        let Some(event_type) = record
            .get("event_type")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            if let Some(floor) = self.floor.as_deref() {
                floor.mask(record);
            }
            return true;
        };
        let envelope = RouteStreamEnvelope::new(event_type, std::mem::take(record));
        match self.pass(envelope, false).pop() {
            Some(served) => {
                *record = served.payload;
                true
            }
            None => false,
        }
    }

    /// One envelope as the envelopes the caller receives: none when the floor
    /// withholds it; the held tails of its thread's open texts first when it
    /// ends its thread.
    pub fn serve(&mut self, envelope: RouteStreamEnvelope) -> Vec<RouteStreamEnvelope> {
        self.pass(envelope, true)
    }

    fn pass(
        &mut self,
        mut envelope: RouteStreamEnvelope,
        closing_records: bool,
    ) -> Vec<RouteStreamEnvelope> {
        let Some(stream) = self.stream.as_mut() else {
            return vec![envelope];
        };
        let Some((thread_id, storage, chain_root_id, chain_seq)) = record_frame(&envelope) else {
            return vec![mask_envelope(self.floor.as_deref(), envelope)];
        };
        let event_type = envelope.event_type.clone();
        let Some(mut payload) = envelope
            .payload
            .as_object_mut()
            .and_then(|record| record.remove("payload"))
        else {
            return vec![mask_envelope(self.floor.as_deref(), envelope)];
        };
        if storage == TextStorage::Durable
            && let (Some(state), Some(chain_root_id), Some(chain_seq)) =
                (self.state.as_ref(), chain_root_id, chain_seq)
        {
            prime_durable(
                stream,
                state,
                &event_type,
                &thread_id,
                &chain_root_id,
                chain_seq,
                &payload,
            );
        }
        let frame = envelope.payload.clone();
        let piece = stream.piece_in_frame(&event_type, &thread_id, storage, &mut payload, &frame);
        if piece == Piece::Withheld {
            return Vec::new();
        }
        if let Some(record) = envelope.payload.as_object_mut() {
            record.insert("payload".to_owned(), payload);
        }
        let mut served = Vec::new();
        if is_terminal(&event_type) && closing_records {
            for closing in stream.finish_thread(&thread_id) {
                let mut frame = closing.frame;
                if let Some(record) = frame.as_object_mut() {
                    record.insert("payload".to_owned(), closing.payload);
                    record.insert(
                        "storage_class".to_owned(),
                        Value::String("ephemeral".to_owned()),
                    );
                }
                served.push(mask_envelope(
                    self.floor.as_deref(),
                    RouteStreamEnvelope::new(closing.event_type, frame),
                ));
            }
        }
        served.push(mask_envelope(self.floor.as_deref(), envelope));
        served
    }
}

impl Drop for StreamGate {
    fn drop(&mut self) {
        let (Some(stream), Some(caller)) = (self.stream.as_ref(), self.caller.as_ref()) else {
            return;
        };
        let open = stream.open_ephemeral();
        if open.is_empty() {
            return;
        }
        let Ok(mut kept) = kept().lock() else {
            return;
        };
        kept.retain(|text| text.caller != *caller);
        for (key, text) in open {
            kept.push_back(KeptText {
                caller: caller.clone(),
                key,
                text,
            });
        }
        while kept.len() > KEPT_EPHEMERAL_TEXTS {
            kept.pop_front();
        }
    }
}

/// Take back the open ephemeral texts kept for `caller`.
fn take_kept(caller: &str) -> Vec<(String, OpenText)> {
    let Ok(mut kept) = kept().lock() else {
        return Vec::new();
    };
    let mut taken = Vec::new();
    kept.retain_mut(|text| {
        if text.caller == caller {
            taken.push((std::mem::take(&mut text.key), text.text.clone()));
            false
        } else {
            true
        }
    });
    taken
}

/// The thread, storage, chain and chain position of a persisted-record
/// envelope; `None` for an envelope that is not one.
fn record_frame(
    envelope: &RouteStreamEnvelope,
) -> Option<(String, TextStorage, Option<String>, Option<i64>)> {
    let record = envelope.payload.as_object()?;
    let thread_id = record.get("thread_id")?.as_str()?.to_owned();
    let storage = TextStorage::from_storage_class(record.get("storage_class")?.as_str()?);
    let chain_root_id = record
        .get("chain_root_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let chain_seq = record.get("chain_seq").and_then(Value::as_i64);
    Some((thread_id, storage, chain_root_id, chain_seq))
}

/// Pass the earlier pieces of each durable running text `payload` carries
/// through `stream`, unsent, when the stream has not opened that text itself.
/// A store that cannot be read leaves the text unprimed: its earlier pieces
/// were then never sent by this stream either.
fn prime_durable(
    stream: &mut StreamFloor,
    state: &AppState,
    event_type: &str,
    thread_id: &str,
    chain_root_id: &str,
    chain_seq: i64,
    payload: &Value,
) {
    let wanted: Vec<String> = stream
        .text_keys(event_type, thread_id, payload)
        .into_iter()
        .filter(|key| !stream.is_open(key))
        .collect();
    if wanted.is_empty() {
        return;
    }
    let types = [event_type.to_owned()];
    let mut after = None;
    loop {
        let page = match state.state_store.replay_events_of_types(
            chain_root_id,
            Some(thread_id),
            after,
            PRIME_PAGE,
            PRIME_PAGE_BYTES,
            Some(&types),
        ) {
            Ok(page) => page,
            Err(error) => {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "earlier pieces of a durable running text could not be read; it is not primed"
                );
                return;
            }
        };
        let mut reached = false;
        for earlier in &page.events {
            if earlier.chain_seq >= chain_seq {
                reached = true;
                break;
            }
            let keys = stream.text_keys(&earlier.event_type, thread_id, &earlier.payload);
            if keys.iter().any(|key| wanted.contains(key)) {
                stream.prime(
                    &earlier.event_type,
                    thread_id,
                    TextStorage::Durable,
                    &earlier.payload,
                );
            }
        }
        if reached || !page.has_more {
            return;
        }
        after = page.events.last().map(|event| event.chain_seq);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_runtime::workload_client::SECRET_FLOOR_MARKER;
    use serde_json::json;
    use std::sync::Arc;

    const SECRET: &str = "sk-live-0123456789";

    fn gate(floor: bool) -> StreamGate {
        let floor: CallerFloor =
            floor.then(|| Arc::new(SecretFloor::from_values(vec![SECRET.to_owned()])));
        StreamGate::without_store(
            floor,
            ryeos_node_runtime::node_policy::sections::event_storage::shipped_running_texts(),
        )
    }

    fn record(
        seq: i64,
        event_type: &str,
        storage_class: &str,
        payload: Value,
    ) -> PersistedEventRecord {
        PersistedEventRecord {
            event_id: seq,
            event_hash: None,
            chain_root_id: "T-root".into(),
            chain_seq: seq,
            thread_id: "T-root".into(),
            thread_seq: seq,
            event_type: event_type.into(),
            storage_class: storage_class.into(),
            ts: "2026-12-02T00:00:00Z".into(),
            prev_chain_event_hash: None,
            prev_thread_event_hash: None,
            payload,
        }
    }

    /// A turn streamed as two deltas around an unrelated record, then the
    /// thread's end; what the caller receives, in order.
    fn served(gate: &mut StreamGate, a: &str, b: &str) -> Vec<RouteStreamEnvelope> {
        let mut out = Vec::new();
        for record in [
            record(
                1,
                "cognition_out",
                "ephemeral",
                json!({"turn": 1, "delta": a}),
            ),
            record(2, "cognition_usage", "indexed", json!({"input_tokens": 3})),
            record(
                3,
                "cognition_out",
                "ephemeral",
                json!({"turn": 1, "delta": b}),
            ),
            record(4, "thread_completed", "indexed", json!({})),
        ] {
            out.extend(gate.persisted(&record));
        }
        out
    }

    fn deltas(envelopes: &[RouteStreamEnvelope]) -> String {
        envelopes
            .iter()
            .filter_map(|envelope| envelope.payload.pointer("/payload/delta"))
            .filter_map(Value::as_str)
            .collect()
    }

    #[test]
    fn a_secret_split_across_two_served_records_never_reaches_a_non_operator() {
        let full = format!("before {SECRET} after");
        for cut in 0..=full.len() {
            let (a, b) = full.split_at(cut);
            let out = served(&mut gate(true), a, b);
            let everything: String = out.iter().map(|e| e.payload.to_string()).collect();
            assert!(!everything.contains(SECRET), "cut {cut}");
            assert_eq!(
                deltas(&out),
                full.replace(SECRET, SECRET_FLOOR_MARKER),
                "cut {cut}"
            );
            let last = out.last().unwrap();
            assert_eq!(last.event_type, "thread_completed", "cut {cut}");
            assert_eq!(last.id.as_deref(), Some("4"));
        }
    }

    #[test]
    fn a_held_tail_closes_before_the_terminal_record_without_a_replay_id() {
        let out = served(&mut gate(true), "short", " tail");
        let closing = &out[out.len() - 2];
        assert_eq!(closing.event_type, "cognition_out");
        assert!(closing.id.is_none());
        assert_eq!(closing.payload["storage_class"], "ephemeral");
        assert_eq!(closing.payload["thread_id"], "T-root");
    }

    #[test]
    fn the_operator_receives_every_record_unchanged() {
        let full = format!("before {SECRET} after");
        let (a, b) = full.split_at(10);
        let out = served(&mut gate(false), a, b);
        assert_eq!(out.len(), 4);
        assert_eq!(deltas(&out), full);
    }

    #[test]
    fn a_malformed_running_text_record_is_withheld_whole() {
        let mut gate = gate(true);
        let out = gate.persisted(&record(
            1,
            "cognition_out",
            "ephemeral",
            json!({"delta": "x"}),
        ));
        assert!(out.is_empty());
    }

    #[test]
    fn history_records_are_held_in_place_and_never_complete_a_secret() {
        let full = format!("input {SECRET} text");
        for cut in 1..full.len() {
            let (a, b) = full.split_at(cut);
            let mut gate = gate(true);
            let mut seen = String::new();
            for (index, piece) in [a, b].into_iter().enumerate() {
                let mut event = serde_json::to_value(record(
                    index as i64 + 1,
                    "cognition_in",
                    "indexed",
                    json!({"content_hash": "h", "chunk_index": index, "chunk_count": 2, "content_chunk": piece}),
                ))
                .unwrap();
                assert!(gate.record_in_place(&mut event));
                assert_eq!(event["chain_seq"], index as i64 + 1);
                seen.push_str(event["payload"]["content_chunk"].as_str().unwrap());
            }
            assert_eq!(seen, full.replace(SECRET, SECRET_FLOOR_MARKER), "cut {cut}");
        }
    }

    #[test]
    fn a_resumed_stream_of_the_same_caller_takes_back_its_held_tails() {
        let full = format!("say {SECRET} now");
        for cut in 1..full.len() {
            let (a, b) = full.split_at(cut);
            let caller = format!("fp:resume-test-{cut}");
            let mut first = gate(true);
            first.caller = Some(caller.clone());
            let sent = deltas(&first.persisted(&record(
                1,
                "cognition_out",
                "ephemeral",
                json!({"turn": 1, "delta": a}),
            )));
            drop(first);

            let mut second = gate(true);
            second.caller = Some(caller.clone());
            let mut stream = StreamFloor::new(
                &SecretFloor::from_values(vec![SECRET.to_owned()]),
                ryeos_node_runtime::node_policy::sections::event_storage::shipped_running_texts(),
            )
            .resumed();
            stream.refill(take_kept(&caller));
            second.stream = Some(stream);
            let mut rest = Vec::new();
            for record in [
                record(
                    2,
                    "cognition_out",
                    "ephemeral",
                    json!({"turn": 1, "delta": b}),
                ),
                record(3, "thread_completed", "indexed", json!({})),
            ] {
                rest.extend(second.persisted(&record));
            }
            let seen = format!("{sent}{}", deltas(&rest));
            assert_eq!(seen, full.replace(SECRET, SECRET_FLOOR_MARKER), "cut {cut}");
        }
    }
}
