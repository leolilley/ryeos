use super::pin::{Pin, PinCheck, check};
use super::trim::Retention;
use super::*;
use crate::state_lock::{StateLock, default_lock_path};

const WINDOW: u64 = 1_000;
const RETENTION: Retention = Retention {
    body_retention_secs: WINDOW,
    envelope_retention_secs: WINDOW,
    max_bytes: 1 << 30,
};

pub(super) struct Node {
    _dir: tempfile::TempDir,
    pub(super) root: PathBuf,
    pub(super) lock: StateLock,
    pub(super) key: lillux::crypto::Ed25519SigningKey,
}

pub(super) fn node() -> Node {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let lock = StateLock::acquire(&default_lock_path(&root)).unwrap();
    Node {
        _dir: dir,
        root,
        lock,
        key: lillux::crypto::signing_key_from_seed(&[7; 32]),
    }
}

fn identity(tag: u8) -> PrincipalId {
    format!("pid:v1:{}", format!("{tag:02x}").repeat(32))
        .parse()
        .unwrap()
}

fn act(actor: u8, subject: Option<u8>, n: u64) -> Body {
    Body {
        actor: identity(actor),
        subject: subject.map(identity),
        act: serde_json::json!({"grant": "issue", "n": n}),
        before: None,
        after: Some(format!("{n:064x}")),
    }
}

impl Node {
    fn open(&self, now: u64) -> AuthorityLog {
        AuthorityLog::open(&self.root, &self.lock, &self.key, &RETENTION, now).unwrap()
    }

    pub(super) fn plant(&self, times: &[u64]) -> AuthorityLog {
        let mut log = self.open(times.first().copied().unwrap_or(0));
        for (index, time) in times.iter().enumerate() {
            log.append(
                &self.lock,
                &self.key,
                &RETENTION,
                *time,
                "grant_issue",
                act(1, Some(2), index as u64),
            )
            .unwrap();
        }
        log
    }

    pub(super) fn log_path(&self) -> PathBuf {
        authority_log_dir(&self.root).join("log.jsonl")
    }

    pub(super) fn vk(&self) -> lillux::crypto::PublicKey {
        self.key.public_key()
    }
}

fn retention(body: u64, envelope: u64, max_bytes: u64) -> Retention {
    Retention {
        body_retention_secs: body,
        envelope_retention_secs: envelope,
        max_bytes,
    }
}

fn chain_broken(error: anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<LogError>(),
        Some(LogError::ChainBroken { .. })
    )
}

#[test]
fn a_planted_series_verifies_and_reopens() {
    let node = node();
    let log = node.plant(&[10, 20, 30, 40]);
    assert_eq!(log.entries().len(), 4);
    let reopened = AuthorityLog::open_read(&node.root, &node.vk()).unwrap();
    assert_eq!(reopened.entries(), log.entries());
    assert_eq!(reopened.head().unwrap().body.seq, 4);
}

#[test]
fn a_client_pinned_earlier_sees_the_log_extend() {
    let node = node();
    let mut log = node.plant(&[10, 20]);
    let pin = Pin::of(log.head().unwrap());
    log.append(
        &node.lock,
        &node.key,
        &RETENTION,
        30,
        "grant_issue",
        act(1, None, 9),
    )
    .unwrap();
    let answer = check(&pin, &log.fetch_from(pin.seq).unwrap(), &node.vk());
    assert_eq!(answer, PinCheck::Extends(Pin::of(log.head().unwrap())));
}

#[test]
fn a_truncated_log_is_a_rollback_to_a_client_that_pinned_later() {
    let node = node();
    let log = node.plant(&[10, 20, 30, 40]);
    let pin = Pin::of(log.head().unwrap());
    // The node is restored from a copy holding the first two entries.
    let other = self::node();
    let restored = other_with_key(&other, &node.key, &[10, 20]);
    let answer = check(&pin, &restored.fetch_from(pin.seq).unwrap(), &node.vk());
    assert_eq!(answer, PinCheck::Rollback { pinned: 4, head: 2 });
    assert_eq!(answer.code(), "authority_log_rollback");
}

fn other_with_key(
    other: &Node,
    key: &lillux::crypto::Ed25519SigningKey,
    times: &[u64],
) -> AuthorityLog {
    let mut log = AuthorityLog::open(&other.root, &other.lock, key, &RETENTION, 0).unwrap();
    for (index, time) in times.iter().enumerate() {
        log.append(
            &other.lock,
            key,
            &RETENTION,
            *time,
            "grant_issue",
            act(1, Some(2), index as u64),
        )
        .unwrap();
    }
    log
}

#[test]
fn a_forked_log_is_reported_at_the_pinned_entry() {
    let node = node();
    let log = node.plant(&[10, 20, 30]);
    let pin = Pin::of(log.head().unwrap());
    // Another history of the same length, from the same node key.
    let other = self::node();
    let mut forked =
        AuthorityLog::open(&other.root, &other.lock, &node.key, &RETENTION, 0).unwrap();
    for n in 0..4 {
        forked
            .append(
                &other.lock,
                &node.key,
                &RETENTION,
                10 + n,
                "grant_issue",
                act(3, None, n),
            )
            .unwrap();
    }
    let answer = check(&pin, &forked.fetch_from(pin.seq).unwrap(), &node.vk());
    assert_eq!(answer, PinCheck::Fork { seq: 3 });
    assert_eq!(answer.code(), "authority_log_fork");
}

#[test]
fn a_head_another_key_signed_does_not_verify() {
    let node = node();
    let log = node.plant(&[10]);
    let pin = Pin::of(log.head().unwrap());
    let stranger = lillux::crypto::signing_key_from_seed(&[9; 32]);
    assert!(matches!(
        check(&pin, &log.fetch_from(1).unwrap(), &stranger.public_key()),
        PinCheck::Unverifiable(_)
    ));
}

/// The one check, modelled: a reader reaches a party it is, or every party
/// at scope any.
fn reader(who: Option<u8>, any: bool) -> impl Fn(&[&PrincipalId]) -> bool {
    move |parties| any || who.is_some_and(|tag| parties.contains(&&identity(tag)))
}

#[test]
fn the_envelope_is_every_readers_and_the_body_its_parties() {
    let node = node();
    let log = node.plant(&[10]);
    let entry = &log.entries()[0];
    assert!(matches!(
        entry.read_body(reader(Some(1), false)),
        BodyRead::Body(_)
    ));
    assert!(matches!(
        entry.read_body(reader(Some(2), false)),
        BodyRead::Body(_)
    ));
    assert_eq!(entry.read_body(reader(Some(3), false)), BodyRead::Refused);
    assert!(matches!(
        entry.read_body(reader(Some(3), true)),
        BodyRead::Body(_)
    ));
    // The envelope carries no party and no act.
    let envelope = serde_json::to_value(&entry.envelope).unwrap();
    assert_eq!(
        envelope.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["entry_digest", "kind", "prev", "seq", "time"]
    );
}

#[test]
fn a_body_with_no_subject_is_its_actors() {
    let body = act(1, None, 0);
    assert_eq!(body.parties(), [&identity(1)]);
    assert_eq!(act(1, Some(1), 0).parties(), [&identity(1)]);
}

#[test]
fn body_retention_removes_bodies_and_the_chain_still_verifies() {
    let node = node();
    let mut log = node.plant(&[10, 20, 3_000]);
    let pin = Pin::of(log.head().unwrap());
    let report = log
        .trim(
            &node.lock,
            &node.key,
            &identity(0),
            retention(1_000, 10_000, 1 << 30),
            2_500,
        )
        .unwrap();
    assert_eq!(report.bodies_removed, 2);
    assert_eq!(report.checkpoint, None);
    assert_eq!(log.entries()[0].read_body(|_| true), BodyRead::NotRetained);
    let reopened = AuthorityLog::open_read(&node.root, &node.vk()).unwrap();
    assert_eq!(reopened.entries().len(), 3);
    assert!(matches!(
        check(&pin, &reopened.fetch_from(pin.seq).unwrap(), &node.vk()),
        PinCheck::Extends(_)
    ));
}

#[test]
fn envelope_retention_trims_behind_a_checkpoint_that_still_verifies() {
    let node = node();
    let mut log = node.plant(&[10, 20, 30, 5_000]);
    let report = log
        .trim(
            &node.lock,
            &node.key,
            &identity(0),
            retention(100, 1_000, 1 << 30),
            5_100,
        )
        .unwrap();
    let checkpoint = report.checkpoint.unwrap();
    assert_eq!(checkpoint.trimmed_through, 3);
    assert_eq!(checkpoint.trimmed_count, 3);
    let seqs: Vec<u64> = log
        .entries()
        .iter()
        .map(|entry| entry.envelope.seq)
        .collect();
    assert_eq!(seqs, [4, 5]);
    assert_eq!(log.entries()[1].envelope.kind, CHECKPOINT_KIND);
    AuthorityLog::open(&node.root, &node.lock, &node.key, &RETENTION, 5_100).unwrap();
}

#[test]
fn a_pin_older_than_the_window_is_reported_trimmed_not_rolled_back() {
    let node = node();
    let mut log = node.plant(&[10]);
    let pin = Pin::of(log.head().unwrap());
    log.append(
        &node.lock,
        &node.key,
        &RETENTION,
        5_000,
        "grant_issue",
        act(1, None, 1),
    )
    .unwrap();
    log.trim(
        &node.lock,
        &node.key,
        &identity(0),
        retention(100, WINDOW, 1 << 30),
        5_100,
    )
    .unwrap();
    let answer = check(&pin, &log.fetch_from(pin.seq).unwrap(), &node.vk());
    assert_eq!(
        answer,
        PinCheck::PinTrimmed {
            pinned: 1,
            trimmed_through: 1
        }
    );
}

#[test]
fn a_checkpoint_past_a_pin_younger_than_the_window_is_a_rollback() {
    let node = node();
    let mut log = node.plant(&[10, 20]);
    // The client pinned at time 20; a node that trims through it at time
    // 500 claims a window of 1_000 it did not honour.
    let pin = Pin::of(log.head().unwrap());
    log.append(
        &node.lock,
        &node.key,
        &RETENTION,
        500,
        "grant_issue",
        act(1, None, 2),
    )
    .unwrap();
    log.trim(
        &node.lock,
        &node.key,
        &identity(0),
        retention(1, 1, 1 << 30),
        500,
    )
    .unwrap();
    let mut fetched = log.fetch_from(pin.seq).unwrap();
    // The head it signs states the window the client is owed.
    fetched.head = SignedHead::sign(
        HeadBody {
            envelope_window_secs: WINDOW,
            ..fetched.head.body.clone()
        },
        &node.key,
    )
    .unwrap();
    let answer = check(&pin, &fetched, &node.vk());
    assert_eq!(answer.code(), "authority_log_pin_trimmed_early");
}

#[test]
fn nothing_inside_a_window_is_dropped_to_meet_the_size_bound() {
    let node = node();
    let mut log = node.plant(&[10, 20, 30]);
    let report = log
        .trim(
            &node.lock,
            &node.key,
            &identity(0),
            retention(1_000, 1_000, 1),
            40,
        )
        .unwrap();
    assert!(report.over_size);
    assert_eq!(report.bodies_removed, 0);
    assert_eq!(report.checkpoint, None);
    assert_eq!(log.entries().len(), 3);
    // It still takes appends.
    log.append(
        &node.lock,
        &node.key,
        &RETENTION,
        50,
        "grant_issue",
        act(1, None, 3),
    )
    .unwrap();
    assert_eq!(log.entries().len(), 4);
}

#[test]
fn a_partial_last_line_is_cut_on_open() {
    let node = node();
    node.plant(&[10, 20]);
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(node.log_path())
        .unwrap();
    std::io::Write::write_all(&mut file, b"{\"envelope\":{\"seq\":3").unwrap();
    drop(file);
    let log = node.open(30);
    assert_eq!(log.entries().len(), 2);
    assert!(std::fs::read(node.log_path()).unwrap().ends_with(b"\n"));
}

#[test]
fn verifying_entries_past_the_head_are_kept_and_a_head_is_signed() {
    let node = node();
    let log = node.plant(&[10, 20]);
    // A crash after the line and before the head: append the line alone.
    let entry = log.next_entry(30, "grant_issue", act(1, None, 7)).unwrap();
    let mut line = serde_json::to_vec(&entry).unwrap();
    line.push(b'\n');
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(node.log_path())
        .unwrap();
    std::io::Write::write_all(&mut file, &line).unwrap();
    drop(file);
    assert_eq!(
        AuthorityLog::open_read(&node.root, &node.vk())
            .unwrap()
            .entries()
            .len(),
        2,
        "a reader sees only what a head covers"
    );
    let log = node.open(40);
    assert_eq!(log.head().unwrap().body.seq, 3);
}

#[test]
fn an_edited_entry_is_a_broken_chain() {
    let node = node();
    node.plant(&[10, 20, 30]);
    let text = std::fs::read_to_string(node.log_path()).unwrap();
    std::fs::write(node.log_path(), text.replacen("\"n\":1", "\"n\":5", 1)).unwrap();
    let error = AuthorityLog::open(&node.root, &node.lock, &node.key, &RETENTION, 40).unwrap_err();
    assert!(chain_broken(error));
}

#[test]
fn a_dropped_entry_is_a_broken_chain() {
    let node = node();
    node.plant(&[10, 20, 30]);
    let text = std::fs::read_to_string(node.log_path()).unwrap();
    let kept: Vec<&str> = text
        .lines()
        .enumerate()
        .filter(|(i, _)| *i != 1)
        .map(|(_, l)| l)
        .collect();
    std::fs::write(node.log_path(), format!("{}\n", kept.join("\n"))).unwrap();
    let error = AuthorityLog::open(&node.root, &node.lock, &node.key, &RETENTION, 40).unwrap_err();
    assert!(chain_broken(error));
}

#[test]
fn a_head_past_the_stored_log_is_a_broken_chain() {
    let node = node();
    node.plant(&[10, 20, 30]);
    let text = std::fs::read_to_string(node.log_path()).unwrap();
    let first_two: Vec<&str> = text.lines().take(2).collect();
    std::fs::write(node.log_path(), format!("{}\n", first_two.join("\n"))).unwrap();
    let error = AuthorityLog::open(&node.root, &node.lock, &node.key, &RETENTION, 40).unwrap_err();
    assert!(chain_broken(error));
}

/// An append carries the window the head already states, whatever
/// retention it is given: only a trim signs a new window.
#[test]
fn an_append_keeps_the_window_the_head_states() {
    let node = node();
    let mut log = node.plant(&[10]);
    assert_eq!(log.head().unwrap().body.envelope_window_secs, WINDOW);
    let policy = crate::node_policy::sections::authority_log::AuthorityLogPolicy::from_value(
        &serde_json::json!({
            "schema": 1,
            "body_retention_days": 2,
            "envelope_retention_days": 3,
            "max_bytes": 1 << 20,
        }),
    )
    .unwrap();
    let retention = policy.retention();
    assert_eq!(retention.envelope_retention_secs, 3 * 86_400);
    log.append(
        &node.lock,
        &node.key,
        &retention,
        20,
        "grant_issue",
        act(1, None, 1),
    )
    .unwrap();
    assert_eq!(log.head().unwrap().body.envelope_window_secs, WINDOW);
}

fn position_of(log: &AuthorityLog, seq: u64) -> (u64, String, String) {
    let entry = log
        .entries()
        .iter()
        .find(|entry| entry.envelope.seq == seq)
        .unwrap();
    (
        seq,
        entry.envelope.hash().unwrap(),
        entry.body.as_ref().unwrap().after.clone().unwrap(),
    )
}

#[test]
fn a_recorded_position_holds_with_its_body_with_only_its_envelope_and_behind_a_checkpoint() {
    use super::position::PositionRefusal;
    let node = node();
    let mut log = node.plant(&[10, 20, 5_000]);
    let (seq, hash, grant) = position_of(&log, 1);
    log.position_holds(seq, &hash, &grant).unwrap();
    // A wrong grant digest or envelope hash does not hold while the body is.
    assert_eq!(
        log.position_holds(seq, &hash, &"f".repeat(64)),
        Err(PositionRefusal::GrantDiffers)
    );
    assert_eq!(
        log.position_holds(seq, &"e".repeat(64), &grant),
        Err(PositionRefusal::EnvelopeDiffers)
    );
    // After the body trim only the envelope is held.
    log.trim(
        &node.lock,
        &node.key,
        &identity(0),
        retention(100, 100_000, 1 << 30),
        5_100,
    )
    .unwrap();
    assert_eq!(log.entries()[0].read_body(|_| true), BodyRead::NotRetained);
    log.position_holds(seq, &hash, &grant).unwrap();
    assert_eq!(
        log.position_holds(seq, &"e".repeat(64), &grant),
        Err(PositionRefusal::EnvelopeDiffers)
    );
    // After the envelope trim a checkpoint covers it.
    log.trim(
        &node.lock,
        &node.key,
        &identity(0),
        retention(100, 1_000, 1 << 30),
        5_200,
    )
    .unwrap();
    assert!(log.entries().iter().all(|entry| entry.envelope.seq != seq));
    log.position_holds(seq, &hash, &grant).unwrap();
    // A position the log never had is refused, and one past the head too.
    assert_eq!(
        log.position_holds(1_000, &hash, &grant),
        Err(PositionRefusal::PastHead)
    );
}

fn digest(n: u64) -> String {
    format!("{n:064x}")
}

/// A grant act on `key` held by identity `subject`; no `after` ends the grant.
fn grant_act(key: &str, subject: u8, after: Option<u64>) -> Body {
    Body {
        actor: identity(1),
        subject: Some(identity(subject)),
        act: serde_json::json!({"issue": "offline", "key": key}),
        before: None,
        after: after.map(digest),
    }
}

fn append(node: &Node, log: &mut AuthorityLog, now: u64, kind: &str, body: Body) {
    log.append(&node.lock, &node.key, &RETENTION, now, kind, body)
        .unwrap();
}

fn trim_at(node: &Node, log: &mut AuthorityLog, body: u64, envelope: u64, now: u64) {
    log.trim(
        &node.lock,
        &node.key,
        &identity(0),
        retention(body, envelope, 1 << 30),
        now,
    )
    .unwrap();
}

fn found(log: &AuthorityLog, n: u64) -> Option<(u64, String)> {
    log.grant_position(&digest(n)).unwrap()
}

#[test]
fn a_grant_in_force_is_found_after_its_body_and_then_its_envelope_are_trimmed() {
    use super::position::PositionRefusal;
    let node = node();
    let mut log = node.open(10);
    append(
        &node,
        &mut log,
        10,
        "genesis_grant",
        grant_act("fp:a", 2, Some(1)),
    );
    append(&node, &mut log, 20, "policy_change", act(1, None, 90));
    let before = found(&log, 1).expect("found live");
    // The body window passes: the grant entry's body stays.
    trim_at(&node, &mut log, 100, 100_000, 5_000);
    assert!(log.entries()[0].body.is_some());
    assert_eq!(log.entries()[1].read_body(|_| true), BodyRead::NotRetained);
    assert_eq!(found(&log, 1), Some(before.clone()));
    // The envelope window passes: the entry is gone, the checkpoint names it.
    append(&node, &mut log, 6_000, "policy_change", act(1, None, 91));
    trim_at(&node, &mut log, 100, 1_000, 7_000);
    assert!(
        log.entries()
            .iter()
            .all(|entry| entry.envelope.seq != before.0)
    );
    assert_eq!(found(&log, 1), Some(before.clone()));
    log.position_holds(before.0, &before.1, &digest(1)).unwrap();
    // The retained hash and digest are judged, not only the coverage.
    assert_eq!(
        log.position_holds(before.0, &"e".repeat(64), &digest(1)),
        Err(PositionRefusal::EnvelopeDiffers)
    );
    assert_eq!(
        log.position_holds(before.0, &before.1, &digest(2)),
        Err(PositionRefusal::GrantDiffers)
    );
    // A digest the log never held is still not found.
    assert_eq!(found(&log, 99), None);
}

#[test]
fn a_holder_from_genesis_survives_three_trims_across_two_envelope_windows() {
    let node = node();
    let mut log = node.open(10);
    append(
        &node,
        &mut log,
        10,
        "genesis_grant",
        grant_act("fp:a", 2, Some(1)),
    );
    let first = found(&log, 1).unwrap();
    for (round, now) in [3_000_u64, 6_000, 9_000].into_iter().enumerate() {
        append(
            &node,
            &mut log,
            now - 500,
            "policy_change",
            act(1, None, 50 + round as u64),
        );
        trim_at(&node, &mut log, 100, 1_000, now);
        assert_eq!(found(&log, 1), Some(first.clone()), "after trim {round}");
    }
    // The earlier checkpoints are dropped; only the newest carries it.
    let checkpoints = log
        .entries()
        .iter()
        .filter(|entry| entry.envelope.kind == CHECKPOINT_KIND)
        .count();
    assert_eq!(checkpoints, 1);
}

#[test]
fn a_superseded_digest_is_not_found_once_trimmed_and_the_new_one_is() {
    let node = node();
    let mut log = node.open(10);
    append(
        &node,
        &mut log,
        10,
        "genesis_grant",
        grant_act("fp:a", 2, Some(1)),
    );
    append(
        &node,
        &mut log,
        20,
        "grant_issue",
        grant_act("fp:a", 2, Some(2)),
    );
    trim_at(&node, &mut log, 100, 1_000, 5_000);
    assert_eq!(found(&log, 1), None);
    assert!(found(&log, 2).is_some());
}

#[test]
fn two_keys_of_one_identity_and_a_role_act_each_stay_findable() {
    let node = node();
    let mut log = node.open(10);
    append(
        &node,
        &mut log,
        10,
        "genesis_grant",
        grant_act("fp:a", 2, Some(1)),
    );
    append(
        &node,
        &mut log,
        20,
        "grant_issue",
        grant_act("fp:b", 2, Some(2)),
    );
    // A role act on the same identity carries an `after` of its own.
    append(&node, &mut log, 30, "role_change", act(1, Some(2), 3));
    trim_at(&node, &mut log, 100, 1_000, 5_000);
    assert!(found(&log, 1).is_some() && found(&log, 2).is_some());
    assert_eq!(found(&log, 3), None);
}

#[test]
fn an_ended_grant_keeps_nothing() {
    let node = node();
    let mut log = node.open(10);
    append(
        &node,
        &mut log,
        10,
        "genesis_grant",
        grant_act("fp:a", 2, Some(1)),
    );
    append(
        &node,
        &mut log,
        20,
        "grant_issue",
        grant_act("fp:b", 2, Some(2)),
    );
    append(
        &node,
        &mut log,
        30,
        "grant_withdraw",
        grant_act("fp:a", 2, None),
    );
    trim_at(&node, &mut log, 100, 1_000, 5_000);
    assert_eq!(found(&log, 1), None);
    assert!(found(&log, 2).is_some());
    let checkpoint = super::store::newest_checkpoint(log.entries()).expect("a checkpoint");
    assert_eq!(checkpoint.retained.len(), 1);
    assert_eq!(checkpoint.retained[0].key, "fp:b");
}

#[test]
fn a_checkpoint_in_an_old_form_is_refused_with_a_typed_code() {
    let node = node();
    let mut log = node.open(10);
    append(&node, &mut log, 10, "policy_change", act(1, None, 1));
    append(
        &node,
        &mut log,
        20,
        CHECKPOINT_KIND,
        Body {
            actor: identity(0),
            subject: None,
            act: serde_json::json!({
                "trimmed_through": 0, "trimmed_hash": GENESIS_PREV, "trimmed_count": 0,
                "trimmed_from_time": 0, "trimmed_to_time": 0, "envelope_window_secs": 1
            }),
            before: None,
            after: None,
        },
    );
    drop(log);
    let error = AuthorityLog::open(&node.root, &node.lock, &node.key, &RETENTION, 30)
        .map(|_| ())
        .unwrap_err();
    match error.downcast_ref::<LogError>() {
        Some(LogError::CheckpointOldForm { .. }) => {}
        other => panic!("expected the old-form code, got {other:?}"),
    }
}

#[test]
fn a_topped_up_grant_stays_findable_through_both_trims() {
    let node = node();
    let mut log = node.open(10);
    append(
        &node,
        &mut log,
        10,
        "genesis_grant",
        grant_act("fp:a", 2, Some(1)),
    );
    append(
        &node,
        &mut log,
        20,
        crate::act_applier::TOP_UP_KIND,
        Body {
            act: serde_json::json!({"files": [{
                "file": ".ryeos/node/auth/authorized_keys/a.toml",
                "change": "put",
                "before": digest(1),
                "after": digest(2),
            }]}),
            ..grant_act("fp:a", 2, Some(2))
        },
    );
    append(&node, &mut log, 6_000, "policy_change", act(1, None, 91));
    trim_at(&node, &mut log, 100, 1_000, 7_000);
    // The top-up's grant is the one in force; the genesis one is superseded.
    assert_eq!(found(&log, 1), None);
    assert!(found(&log, 2).is_some());
}

#[test]
fn the_grants_directory_is_the_one_the_layout_builds_relative_to_an_app_root() {
    let root = std::path::Path::new("/n");
    let built = ryeos_engine::roots::RuntimeRoot::new(root.to_path_buf()).authorized_keys_dir();
    let relative = super::grant_keep::grants_dir();
    assert_eq!(root.join(&relative), built);
    assert!(relative.is_relative());
}

#[test]
fn a_rotation_ends_the_retired_grant_and_keeps_the_new_one_findable() {
    let node = node();
    let mut log = node.open(10);
    append(
        &node,
        &mut log,
        10,
        "genesis_grant",
        grant_act("fp:old", 2, Some(1)),
    );
    let directory = super::grant_keep::grants_dir();
    let file = |name: &str, change: &str, before: Option<u64>, after: Option<u64>| {
        serde_json::json!({
            "file": directory.join(format!("{name}.toml")),
            "change": change,
            "before": before.map(digest),
            "after": after.map(digest),
        })
    };
    // A rotation removes the old key's grant file and puts the new key's.
    append(
        &node,
        &mut log,
        20,
        crate::act_applier::ROTATE_KIND,
        Body {
            actor: identity(1),
            subject: Some(identity(2)),
            act: serde_json::json!({
                "retired": "fp:old",
                "issued": "fp:new",
                "files": [file("old", "remove", Some(1), None), file("new", "put", None, Some(2))],
            }),
            before: None,
            after: Some(digest(2)),
        },
    );
    append(&node, &mut log, 6_000, "policy_change", act(1, None, 91));
    trim_at(&node, &mut log, 100, 1_000, 7_000);
    assert_eq!(found(&log, 1), None);
    assert!(found(&log, 2).is_some());
}

#[test]
fn a_policy_generation_is_found_by_the_entry_whose_act_names_it() {
    let node = node();
    let mut log = node.open(10);
    let change = |generation: &str| Body {
        actor: identity(1),
        subject: None,
        act: serde_json::json!({"change": "offline", "generation": generation}),
        before: None,
        // The file a policy change writes is the policies tree, so its
        // digest is not the generation's.
        after: Some(digest(7)),
    };
    append(&node, &mut log, 10, "policy_change", change("sha256:g1"));
    append(&node, &mut log, 20, "policy_change", change("sha256:g2"));
    let first = log.policy_position("sha256:g1").expect("g1 is written");
    let second = log.policy_position("sha256:g2").expect("g2 is written");
    assert!(first.0 < second.0);
    assert_eq!(first.1, log.entries()[0].envelope.hash().unwrap());
    // A generation no entry wrote has no position.
    assert_eq!(log.policy_position("sha256:init"), None);
}
