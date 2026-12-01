//! The secret floor across the records of one stream.
//!
//! [`SecretFloor::mask`] sees one record at a time, so a secret a run streams
//! in two pieces, part in each record, passes it. For a stream served to a
//! caller that is not the operator, [`StreamFloor`] holds back the end of each
//! running text: the records the node's `event_storage` policy names in
//! `running_texts`. Of each piece it sends all but the last `window` bytes,
//! where `window` is one less than the longest form of any secret it masks;
//! the held tail goes out at the front of the next piece of the same text, or
//! when the text ends. A secret that would straddle two pieces is therefore
//! whole in the text the floor masks before any byte of it leaves.
//!
//! A text ends with its last chunk (a record whose `chunk_index` is one less
//! than its `chunk_count`) or with its thread's terminal event. A stream that
//! closes keeps its held tails unsent: a resumed stream refills them, by
//! replaying the pieces sent before the cursor ([`StreamFloor::prime`]) for a
//! durable text, or from the tails kept in memory for an ephemeral one
//! ([`StreamFloor::refill`]). An ephemeral text first seen on a resumed stream
//! with nothing to refill from loses the first `window` bytes of its first
//! piece, so a secret's remainder cannot complete a prefix sent before.

use std::collections::{BTreeMap, BTreeSet};

use ryeos_node_runtime::node_policy::sections::event_storage::RunningTextEntry;
use ryeos_runtime::workload_client::{mask_text_with, mask_value_with};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::secret_floor::SecretFloor;

/// The code logged when a record that carries a running text cannot be read
/// as one; the record is withheld whole.
pub const RUNNING_TEXT_MALFORMED: &str = "running_text_malformed";

/// Whether a record is kept by the store. The class is the store's own
/// decision for the record, read from it, never decided again here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextStorage {
    Ephemeral,
    Durable,
}

impl TextStorage {
    /// The storage of a record from the class the store gave it.
    pub fn from_storage_class(class: &str) -> Self {
        if class == "ephemeral" {
            Self::Ephemeral
        } else {
            Self::Durable
        }
    }
}

/// The record that carries an ended text's held tail: the text's last record
/// with the tail as its text, and the frame that record was served in.
pub struct ClosingRecord {
    pub event_type: String,
    pub payload: Value,
    pub frame: Value,
}

/// What to do with one record after the floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Piece {
    /// Send the record as it now stands.
    Send,
    /// Send nothing of the record.
    Withheld,
}

/// One running text that has not ended: the tail not yet sent, and the last
/// record of it, whose shape carries the tail when the text ends. It has no
/// `Debug`: the held tail can be part of a secret.
#[derive(Clone)]
pub struct OpenText {
    pub event_type: String,
    pub text_pointer: String,
    pub thread_id: String,
    pub storage: TextStorage,
    held: Zeroizing<String>,
    template: Value,
    frame: Value,
}

impl OpenText {
    /// The bytes held back, not yet sent.
    pub fn held(&self) -> &str {
        &self.held
    }
}

/// The secret floor of one stream served to a caller that is not the
/// operator. The operator's streams never build one.
pub struct StreamFloor {
    needles: Zeroizing<Vec<String>>,
    window: usize,
    entries: Vec<RunningTextEntry>,
    open: BTreeMap<String, OpenText>,
    seen: BTreeSet<String>,
    resumed_without_tails: bool,
}

impl StreamFloor {
    /// A floor over `floor`'s secrets that holds back the running texts
    /// `entries` names.
    pub fn new(floor: &SecretFloor, entries: Vec<RunningTextEntry>) -> Self {
        let needles = Zeroizing::new(floor.needles());
        let window = window_for(&needles);
        Self {
            needles,
            window,
            entries,
            open: BTreeMap::new(),
            seen: BTreeSet::new(),
            resumed_without_tails: false,
        }
    }

    /// Mark the stream as resumed. An ephemeral text with no tail refilled
    /// for it then loses the first `window` bytes of its first piece.
    pub fn resumed(mut self) -> Self {
        self.resumed_without_tails = true;
        self
    }

    /// The number of bytes held back of each running text.
    pub fn window(&self) -> usize {
        self.window
    }

    /// Add `floor`'s secrets. The window only grows: each piece uses the
    /// window in force when it arrives, so bytes sent before a longer secret
    /// joined were held back by the smaller window.
    pub fn grow(&mut self, floor: &SecretFloor) {
        let mut needles: Vec<String> = self.needles.iter().cloned().collect();
        needles.extend(floor.needles());
        needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        needles.dedup();
        self.window = self.window.max(window_for(&needles));
        self.needles = Zeroizing::new(needles);
    }

    /// One record for the caller. Every secret in the whole record is masked;
    /// the end of each running text in it is held back. A record that names a
    /// running text it does not carry in a readable form is withheld whole.
    pub fn piece(
        &mut self,
        event_type: &str,
        thread_id: &str,
        storage: TextStorage,
        payload: &mut Value,
    ) -> Piece {
        self.piece_in_frame(event_type, thread_id, storage, payload, &Value::Null)
    }

    /// [`Self::piece`] for a record served inside `frame`, which a closing
    /// record of the same text is served in again.
    pub fn piece_in_frame(
        &mut self,
        event_type: &str,
        thread_id: &str,
        storage: TextStorage,
        payload: &mut Value,
        frame: &Value,
    ) -> Piece {
        let texts = match self.running_texts_in(event_type, thread_id, payload) {
            Ok(texts) => texts,
            Err(()) => {
                tracing::warn!(
                    code = RUNNING_TEXT_MALFORMED,
                    event_type,
                    thread_id,
                    "a record that carries a running text has no readable text or key; withheld whole"
                );
                return Piece::Withheld;
            }
        };
        for found in &texts {
            if let Some(slot) = payload.pointer_mut(&found.pointer) {
                *slot = Value::String(String::new());
            }
        }
        mask_value_with(payload, &self.needles);
        let last_piece = is_last_piece(payload);
        for found in texts {
            let send = self.hold(
                found, event_type, thread_id, storage, last_piece, payload, frame,
            );
            if let Some(slot) = payload.pointer_mut(&send.0) {
                *slot = Value::String(send.1);
            }
        }
        Piece::Send
    }

    /// Pass a record sent to the caller before a resume through the floor
    /// again, sending nothing, so its held tails are what they were.
    pub fn prime(
        &mut self,
        event_type: &str,
        thread_id: &str,
        storage: TextStorage,
        payload: &Value,
    ) {
        let mut copy = payload.clone();
        let _ = self.piece(event_type, thread_id, storage, &mut copy);
    }

    /// The keys of the running texts `payload` carries; empty when it carries
    /// none or cannot be read as one.
    pub fn text_keys(&self, event_type: &str, thread_id: &str, payload: &Value) -> Vec<String> {
        self.running_texts_in(event_type, thread_id, payload)
            .map(|texts| texts.into_iter().map(|found| found.key).collect())
            .unwrap_or_default()
    }

    /// Whether the running text `key` names is open in this stream.
    pub fn is_open(&self, key: &str) -> bool {
        self.open.contains_key(key)
    }

    /// The open ephemeral texts, to keep in memory for a resume.
    pub fn open_ephemeral(&self) -> Vec<(String, OpenText)> {
        self.open
            .iter()
            .filter(|(_, text)| text.storage == TextStorage::Ephemeral)
            .map(|(key, text)| (key.clone(), text.clone()))
            .collect()
    }

    /// Take back open texts kept from an earlier stream of the same caller.
    pub fn refill(&mut self, texts: Vec<(String, OpenText)>) {
        for (key, text) in texts {
            self.seen.insert(key.clone());
            self.open.insert(key, text);
        }
    }

    /// End every open text of `thread_id`: the records that carry their held
    /// tails, in the order the texts opened.
    pub fn finish_thread(&mut self, thread_id: &str) -> Vec<ClosingRecord> {
        let keys: Vec<String> = self
            .open
            .iter()
            .filter(|(_, text)| text.thread_id == thread_id)
            .map(|(key, _)| key.clone())
            .collect();
        keys.into_iter()
            .filter_map(|key| self.open.remove(&key))
            .filter_map(closing_record)
            .collect()
    }

    fn running_texts_in(
        &self,
        event_type: &str,
        thread_id: &str,
        payload: &Value,
    ) -> Result<Vec<FoundText>, ()> {
        let mut found = Vec::new();
        for entry in self
            .entries
            .iter()
            .filter(|entry| entry.event_type == event_type)
        {
            let Some(text) = payload.pointer(&entry.text) else {
                continue;
            };
            let Value::String(text) = text else {
                return Err(());
            };
            let mut key_values = Vec::with_capacity(entry.key.len());
            for key in &entry.key {
                match payload.pointer(key) {
                    Some(value) if !value.is_null() => key_values.push(value.to_string()),
                    _ => return Err(()),
                }
            }
            found.push(FoundText {
                key: format!(
                    "{event_type}\u{0}{}\u{0}{thread_id}\u{0}{}",
                    entry.text,
                    key_values.join("\u{0}")
                ),
                pointer: entry.text.clone(),
                text: Zeroizing::new(text.clone()),
            });
        }
        Ok(found)
    }

    /// The text to send for one piece, and its pointer; the rest is held.
    fn hold(
        &mut self,
        found: FoundText,
        event_type: &str,
        thread_id: &str,
        storage: TextStorage,
        last_piece: bool,
        payload: &Value,
        frame: &Value,
    ) -> (String, String) {
        let first_seen = self.seen.insert(found.key.clone());
        let mut text: &str = &found.text;
        if first_seen
            && self.resumed_without_tails
            && storage == TextStorage::Ephemeral
            && !self.open.contains_key(&found.key)
        {
            text = &text[ceil_char_boundary(text, self.window)..];
        }
        let earlier = self.open.remove(&found.key);
        let mut combined = Zeroizing::new(
            earlier
                .as_ref()
                .map(|open| open.held.as_str().to_owned())
                .unwrap_or_default(),
        );
        combined.push_str(text);
        let masked = Zeroizing::new(
            mask_text_with(&combined, &self.needles).unwrap_or_else(|| combined.to_string()),
        );
        if last_piece {
            return (found.pointer, masked.to_string());
        }
        let cut = floor_char_boundary(&masked, masked.len().saturating_sub(self.window));
        let (send, held) = masked.split_at(cut);
        self.open.insert(
            found.key,
            OpenText {
                event_type: event_type.to_owned(),
                text_pointer: found.pointer.clone(),
                thread_id: thread_id.to_owned(),
                storage,
                held: Zeroizing::new(held.to_owned()),
                template: payload.clone(),
                frame: frame.clone(),
            },
        );
        (found.pointer, send.to_owned())
    }
}

struct FoundText {
    key: String,
    pointer: String,
    text: Zeroizing<String>,
}

/// One less than the longest needle: a secret longer than what is held can
/// never have all its bytes in the held tail and the next piece's front.
fn window_for(needles: &[String]) -> usize {
    needles
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .saturating_sub(1)
}

/// Whether a record is the last piece of its text: its `chunk_index` is one
/// less than its `chunk_count`.
fn is_last_piece(payload: &Value) -> bool {
    match (
        payload.get("chunk_index").and_then(Value::as_u64),
        payload.get("chunk_count").and_then(Value::as_u64),
    ) {
        (Some(index), Some(count)) => index + 1 >= count,
        _ => false,
    }
}

/// The largest character boundary at or below `at`.
fn floor_char_boundary(text: &str, at: usize) -> usize {
    let mut at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// The smallest character boundary at or above `at`.
fn ceil_char_boundary(text: &str, at: usize) -> usize {
    let mut at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at += 1;
    }
    at
}

/// The record that carries an ended text's held tail: its last record with
/// the tail as its text. `None` when nothing is held.
fn closing_record(text: OpenText) -> Option<ClosingRecord> {
    if text.held.is_empty() {
        return None;
    }
    let mut payload = text.template;
    *payload.pointer_mut(&text.text_pointer)? = Value::String(text.held.to_string());
    Some(ClosingRecord {
        event_type: text.event_type,
        payload,
        frame: text.frame,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_runtime::workload_client::SECRET_FLOOR_MARKER;
    use serde_json::json;

    const SECRET: &str = "sk-live-0123456789";

    fn entries() -> Vec<RunningTextEntry> {
        ryeos_node_runtime::node_policy::sections::event_storage::shipped_running_texts()
    }

    fn floor(secrets: &[&str]) -> StreamFloor {
        StreamFloor::new(
            &SecretFloor::from_values(secrets.iter().map(|s| (*s).to_owned()).collect()),
            entries(),
        )
    }

    fn delta(text: &str) -> Value {
        json!({"turn": 1, "delta": text})
    }

    /// Send `pieces` as deltas of one turn, an unrelated record between each
    /// pair when `interleave`, then end the thread; the text the caller saw.
    fn stream(floor: &mut StreamFloor, pieces: &[&str], interleave: bool) -> String {
        let mut seen = String::new();
        for piece in pieces {
            let mut record = delta(piece);
            assert_eq!(
                floor.piece("cognition_out", "T1", TextStorage::Ephemeral, &mut record),
                Piece::Send
            );
            seen.push_str(record["delta"].as_str().unwrap());
            if interleave {
                let mut usage = json!({"usage": {"input_tokens": 3}});
                floor.piece("cognition_usage", "T1", TextStorage::Durable, &mut usage);
            }
        }
        for closing in floor.finish_thread("T1") {
            seen.push_str(closing.payload["delta"].as_str().unwrap());
        }
        seen
    }

    fn masked(text: &str) -> String {
        text.replace(SECRET, SECRET_FLOOR_MARKER)
    }

    #[test]
    fn a_secret_split_at_every_offset_never_reaches_the_caller() {
        let full = format!("before {SECRET} after");
        for interleave in [false, true] {
            for cut in 0..=full.len() {
                let (a, b) = full.split_at(cut);
                let mut floor = floor(&[SECRET]);
                let seen = stream(&mut floor, &[a, b], interleave);
                assert!(!seen.contains(SECRET), "cut {cut}: {seen}");
                assert_eq!(seen, masked(&full), "cut {cut}");
            }
        }
    }

    #[test]
    fn a_secret_split_across_three_pieces_never_reaches_the_caller() {
        let full = format!("x{SECRET}y");
        for first in 1..full.len() {
            for second in first + 1..full.len() {
                let mut floor = floor(&[SECRET]);
                let seen = stream(
                    &mut floor,
                    &[&full[..first], &full[first..second], &full[second..]],
                    false,
                );
                assert_eq!(seen, masked(&full), "cuts {first} {second}");
            }
        }
    }

    #[test]
    fn the_held_tail_rounds_up_to_a_character_boundary() {
        let full = format!("é€{SECRET}€é");
        let boundaries: Vec<usize> = (0..=full.len())
            .filter(|at| full.is_char_boundary(*at))
            .collect();
        for cut in boundaries {
            let (a, b) = full.split_at(cut);
            let mut floor = floor(&[SECRET]);
            let seen = stream(&mut floor, &[a, b], false);
            assert_eq!(seen, masked(&full), "cut {cut}");
        }
    }

    #[test]
    fn a_secret_added_between_pieces_is_held_from_then_on() {
        const LONGER: &str = "pk-test-abcdefghijklmnopqrstuvwxyz";
        let rest = format!("{LONGER} end");
        for cut in 1..rest.len() {
            let mut floor = floor(&["short-secret"]);
            let before = floor.window();
            let mut first = delta("start ");
            floor.piece("cognition_out", "T1", TextStorage::Ephemeral, &mut first);
            let mut seen = first["delta"].as_str().unwrap().to_owned();
            floor.grow(&SecretFloor::from_values(vec![LONGER.to_owned()]));
            assert!(floor.window() > before);
            let (a, b) = rest.split_at(cut);
            seen.push_str(&stream(&mut floor, &[a, b], false));
            assert!(!seen.contains(LONGER), "cut {cut}: {seen}");
            assert_eq!(
                seen,
                format!("start {SECRET_FLOOR_MARKER} end"),
                "cut {cut}"
            );
        }
    }

    #[test]
    fn a_record_with_its_text_but_no_key_is_withheld_whole() {
        let mut floor = floor(&[SECRET]);
        let mut no_key = json!({"delta": "text"});
        assert_eq!(
            floor.piece("cognition_out", "T1", TextStorage::Ephemeral, &mut no_key),
            Piece::Withheld
        );
        let mut not_text = json!({"turn": 1, "delta": 5});
        assert_eq!(
            floor.piece("cognition_out", "T1", TextStorage::Ephemeral, &mut not_text),
            Piece::Withheld
        );
        let mut no_text = json!({"turn": 1, "content": "done"});
        assert_eq!(
            floor.piece("cognition_out", "T1", TextStorage::Durable, &mut no_text),
            Piece::Send
        );
    }

    #[test]
    fn the_last_chunk_of_an_input_sends_everything_held() {
        let full = format!("input {SECRET} text");
        for cut in 1..full.len() {
            let (a, b) = full.split_at(cut);
            let mut floor = floor(&[SECRET]);
            let mut seen = String::new();
            for (index, piece) in [a, b].into_iter().enumerate() {
                let mut chunk = json!({
                    "content_hash": "h1",
                    "chunk_index": index,
                    "chunk_count": 2,
                    "content_chunk": piece,
                });
                floor.piece("cognition_in", "T1", TextStorage::Durable, &mut chunk);
                seen.push_str(chunk["content_chunk"].as_str().unwrap());
            }
            assert_eq!(seen, masked(&full), "cut {cut}");
            assert!(floor.finish_thread("T1").is_empty());
        }
    }

    #[test]
    fn a_resumed_durable_text_refills_by_replay_and_never_completes_a_secret() {
        let full = format!("input {SECRET} text");
        for cut in 1..full.len() {
            let (a, b) = full.split_at(cut);
            let chunk = |index: usize, piece: &str| {
                json!({
                    "content_hash": "h1",
                    "chunk_index": index,
                    "chunk_count": 2,
                    "content_chunk": piece,
                })
            };
            let mut before = floor(&[SECRET]);
            let mut first = chunk(0, a);
            before.piece("cognition_in", "T1", TextStorage::Durable, &mut first);
            let mut seen = first["content_chunk"].as_str().unwrap().to_owned();

            let mut after = floor(&[SECRET]).resumed();
            after.prime("cognition_in", "T1", TextStorage::Durable, &chunk(0, a));
            let mut second = chunk(1, b);
            after.piece("cognition_in", "T1", TextStorage::Durable, &mut second);
            seen.push_str(second["content_chunk"].as_str().unwrap());
            assert_eq!(seen, masked(&full), "cut {cut}");
        }
    }

    #[test]
    fn a_resumed_ephemeral_text_refills_from_memory_or_drops_its_front() {
        let full = format!("say {SECRET} now");
        for cut in 1..full.len() {
            let (a, b) = full.split_at(cut);
            let mut before = floor(&[SECRET]);
            let mut first = delta(a);
            before.piece("cognition_out", "T1", TextStorage::Ephemeral, &mut first);
            let sent_before = first["delta"].as_str().unwrap().to_owned();

            // In one process: the held tail is refilled from memory.
            let mut refilled = floor(&[SECRET]).resumed();
            refilled.refill(before.open_ephemeral());
            let seen = format!("{sent_before}{}", stream(&mut refilled, &[b], false));
            assert_eq!(seen, masked(&full), "refilled, cut {cut}");

            // After a restart: nothing to refill, so the front is withheld.
            let mut restarted = floor(&[SECRET]).resumed();
            let rest = stream(&mut restarted, &[b], false);
            let seen = format!("{sent_before}{rest}");
            assert!(!seen.contains(SECRET), "restarted, cut {cut}: {seen}");
        }
    }

    #[test]
    fn the_floor_reads_storage_as_the_store_classes_each_running_text() {
        use ryeos_node_runtime::node_policy::sections::event_storage::EventStoragePolicy;
        use ryeos_runtime::events::RuntimeEventType;
        let policy = EventStoragePolicy::as_shipped();
        let samples = [
            (
                RuntimeEventType::CognitionOut,
                delta("x"),
                TextStorage::Ephemeral,
            ),
            (
                RuntimeEventType::CognitionOut,
                json!({"turn": 1, "tool_use_partial": {"id": "c", "delta": "{"}}),
                TextStorage::Ephemeral,
            ),
            (
                RuntimeEventType::CognitionIn,
                json!({"content_hash": "h", "chunk_index": 0, "chunk_count": 2, "content_chunk": "x"}),
                TextStorage::Durable,
            ),
        ];
        for (event_type, payload, expected) in samples {
            let class = policy.class_for(event_type, &payload);
            assert_eq!(
                TextStorage::from_storage_class(class.as_str()),
                expected,
                "{payload}"
            );
        }
    }

    #[test]
    fn a_floor_with_no_secrets_holds_nothing_back() {
        let mut floor = floor(&[]);
        assert_eq!(floor.window(), 0);
        assert_eq!(stream(&mut floor, &["a", "b"], false), "ab");
    }
}
