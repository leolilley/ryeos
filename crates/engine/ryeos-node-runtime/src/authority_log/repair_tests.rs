use super::super::tests::{Node, node};
use super::super::trim::Retention;
use super::super::{AuthorityLog, Body};
use super::*;

const RETENTION: Retention = Retention {
    body_retention_secs: 1_000,
    envelope_retention_secs: 1_000,
    max_bytes: 1 << 30,
};
const SIGNER: &str = "fp:signer";

fn actor() -> crate::grant_body::PrincipalId {
    format!("pid:v1:{}", "01".repeat(32)).parse().unwrap()
}

fn digest(tag: u8) -> String {
    format!("{tag:02x}").repeat(32)
}

fn body(act: serde_json::Value, after: Option<String>) -> Body {
    Body {
        actor: actor(),
        subject: None,
        act,
        before: None,
        after,
    }
}

fn role_put(name: &str, after: &str) -> serde_json::Value {
    serde_json::json!({"files": [{
        "file": format!(".ryeos/node/roles/{name}"),
        "change": "put",
        "before": null,
        "after": after,
    }]})
}

/// Append `bodies` in order as acts of `kind`.
fn append(node: &Node, log: &mut AuthorityLog, acts: Vec<(&str, Body)>) {
    for (n, (kind, body)) in acts.into_iter().enumerate() {
        log.append(&node.lock, &node.key, &RETENTION, 10 + n as u64, kind, body)
            .unwrap();
    }
}

/// A log of six entries: the signer's grant at 1, a role put at 2, plain
/// acts at 3 and 4, a later role put at 5 and an act at 6.
fn planted(node: &Node, signer_at: usize) -> AuthorityLog {
    let mut log = AuthorityLog::open(&node.root, &node.lock, &node.key, &RETENTION, 1).unwrap();
    let mut acts: Vec<(&str, Body)> = vec![
        (
            "grant_issue",
            body(serde_json::json!({"n": 1}), Some(digest(1))),
        ),
        (
            "role_change",
            body(role_put("member.yaml", &digest(2)), None),
        ),
        (
            "grant_issue",
            body(serde_json::json!({"n": 3}), Some(digest(3))),
        ),
        (
            "grant_issue",
            body(serde_json::json!({"n": 4}), Some(digest(4))),
        ),
        (
            "role_change",
            body(role_put("member.yaml", &digest(5)), None),
        ),
        (
            "grant_issue",
            body(serde_json::json!({"n": 6}), Some(digest(6))),
        ),
    ];
    acts[signer_at].1 = body(serde_json::json!({"key": SIGNER}), Some(digest(9)));
    append(node, &mut log, acts);
    log
}

/// Break the link of the entry at seq `seq`.
fn break_at(node: &Node, seq: usize) {
    let mut stored: Vec<String> = std::fs::read_to_string(node.log_path())
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let mut entry: serde_json::Value = serde_json::from_str(&stored[seq - 1]).unwrap();
    entry["envelope"]["prev"] = serde_json::json!("0".repeat(64));
    stored[seq - 1] = serde_json::to_string(&entry).unwrap();
    std::fs::write(node.log_path(), format!("{}\n", stored.join("\n"))).unwrap();
}

fn expect_of(node: &Node) -> RepairExpect {
    let broken = examine(&node.root, &node.vk()).unwrap().broken.unwrap();
    RepairExpect {
        truncate_at: broken.truncate_at,
        kept_hash: broken.kept_hash.unwrap(),
        dropped_digest: broken.dropped.digest,
    }
}

fn run(node: &Node, expect: &RepairExpect) -> Result<Envelope, RepairRefusal> {
    repair(
        &node.root,
        &node.key,
        expect,
        actor(),
        SIGNER,
        &digest(9),
        serde_json::json!({"request": "signed request"}),
        100,
    )
}

fn stored(node: &Node) -> (Vec<u8>, Vec<u8>) {
    (
        std::fs::read(node.log_path()).unwrap(),
        std::fs::read(authority_log_dir(&node.root).join("head.json")).unwrap(),
    )
}

#[test]
fn a_repair_truncates_at_the_break_and_logs_itself_there() {
    let node = node();
    planted(&node, 0);
    break_at(&node, 4);
    let envelope = run(&node, &expect_of(&node)).unwrap();
    assert_eq!(envelope.seq, 4);
    let log = AuthorityLog::open_read(&node.root, &node.vk()).unwrap();
    let seqs: Vec<u64> = log
        .entries()
        .iter()
        .map(|entry| entry.envelope.seq)
        .collect();
    assert_eq!(seqs, [1, 2, 3, 4]);
    let repaired = &log.entries()[3];
    assert_eq!(repaired.envelope.kind, REPAIR_KIND);
    let act = &repaired.body.as_ref().unwrap().act;
    assert_eq!(act["request"], "signed request");
    assert_eq!(act["found"]["truncate_at"], 4);
    // The head the node had signed stood at 6, past the break.
    assert_eq!(act["dropped_head_seq"], 6);
    assert_eq!(log.head().unwrap().body.seq, 4);
}

#[test]
fn the_head_records_the_roles_the_kept_entries_leave() {
    let node = node();
    planted(&node, 0);
    break_at(&node, 4);
    run(&node, &expect_of(&node)).unwrap();
    let log = AuthorityLog::open_read(&node.root, &node.vk()).unwrap();
    let roles = log.head().unwrap().body.node_roles.clone().unwrap();
    // The dropped role put at 5 is set back to the kept one at 2.
    assert_eq!(roles.get("member.yaml"), Some(&digest(2)));
}

#[test]
fn a_mismatch_or_a_sound_log_is_refused_typed_and_changes_nothing() {
    let node = node();
    planted(&node, 0);
    break_at(&node, 4);
    let expect = expect_of(&node);
    let before = stored(&node);
    let mut wrong = expect.clone();
    wrong.truncate_at = 3;
    assert_eq!(
        run(&node, &wrong).unwrap_err().code(),
        "authority_log_repair_position_differs"
    );
    let mut wrong = expect.clone();
    wrong.kept_hash = "0".repeat(64);
    assert_eq!(
        run(&node, &wrong).unwrap_err().code(),
        "authority_log_repair_kept_differs"
    );
    let mut wrong = expect.clone();
    wrong.dropped_digest = "0".repeat(64);
    assert_eq!(
        run(&node, &wrong).unwrap_err().code(),
        "authority_log_repair_digest_differs"
    );
    assert_eq!(stored(&node), before);
    let sound = super::super::tests::node();
    planted(&sound, 0);
    assert_eq!(
        run(&sound, &expect).unwrap_err().code(),
        "authority_log_not_broken"
    );
}

#[test]
fn a_grant_a_dropped_entry_issued_cannot_sign_its_own_repair() {
    let node = node();
    planted(&node, 4);
    break_at(&node, 4);
    let before = stored(&node);
    assert_eq!(
        run(&node, &expect_of(&node)).unwrap_err().code(),
        "authority_log_repair_signer_not_kept"
    );
    assert_eq!(stored(&node), before);
}

#[test]
fn a_repair_a_crash_cut_before_its_head_is_finished_at_the_next_open() {
    let node = node();
    planted(&node, 0);
    break_at(&node, 4);
    let (_, old_head) = stored(&node);
    run(&node, &expect_of(&node)).unwrap();
    let (log, new_head) = stored(&node);
    // As if the node stopped between the log's rename and the head's.
    let dir = authority_log_dir(&node.root);
    let marker = serde_json::json!({
        "log_digest": lillux::cas::sha256_hex(&log),
        "head": serde_json::from_slice::<serde_json::Value>(&new_head).unwrap(),
    });
    std::fs::write(
        dir.join("repair.json"),
        serde_json::to_vec(&marker).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("head.json"), &old_head).unwrap();
    assert!(AuthorityLog::open_read(&node.root, &node.vk()).is_err());
    AuthorityLog::open(&node.root, &node.lock, &node.key, &RETENTION, 200).unwrap();
    assert!(!dir.join("repair.json").exists());
    assert_eq!(
        AuthorityLog::open_read(&node.root, &node.vk())
            .unwrap()
            .head()
            .unwrap()
            .body
            .seq,
        4
    );
}

/// The log and head as a crash between the log's rename and the head's
/// leaves them: the repaired log, the old head, and the marker.
fn crash_cut_before_head(node: &Node, request_digest: &str) {
    planted(node, 0);
    break_at(node, 4);
    let (_, old_head) = stored(node);
    repair(
        &node.root,
        &node.key,
        &expect_of(node),
        actor(),
        SIGNER,
        &digest(9),
        serde_json::json!({"request_digest": request_digest}),
        100,
    )
    .unwrap();
    let (log, new_head) = stored(node);
    let dir = authority_log_dir(&node.root);
    let marker = serde_json::json!({
        "log_digest": lillux::cas::sha256_hex(&log),
        "head": serde_json::from_slice::<serde_json::Value>(&new_head).unwrap(),
    });
    std::fs::write(
        dir.join("repair.json"),
        serde_json::to_vec(&marker).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("head.json"), &old_head).unwrap();
}

#[test]
fn a_rerun_after_a_crash_cut_before_the_head_finds_its_own_repair() {
    let node = node();
    crash_cut_before_head(&node, "the request");
    let made = recorded(&node.root, "the request").unwrap().unwrap();
    assert_eq!(made.seq, 4);
    assert_eq!(made.kind, REPAIR_KIND);
    assert!(!authority_log_dir(&node.root).join("repair.json").exists());
    let (log, _) = stored(&node);
    assert!(recorded(&node.root, "another request").unwrap().is_none());
    assert_eq!(stored(&node).0, log, "looking truncates nothing");
    assert_eq!(
        AuthorityLog::open_read(&node.root, &node.vk())
            .unwrap()
            .head()
            .unwrap()
            .body
            .seq,
        4
    );
}

#[test]
fn a_log_that_cannot_be_read_is_a_failure_not_unrepaired() {
    let node = node();
    planted(&node, 0);
    std::fs::remove_file(node.log_path()).unwrap();
    std::fs::create_dir(node.log_path()).unwrap();
    assert!(recorded(&node.root, "the request").is_err());
}

#[test]
fn a_head_that_does_not_read_keeps_its_cause_and_a_missing_head_is_named() {
    let node = node();
    planted(&node, 0);
    break_at(&node, 4);
    let expect = expect_of(&node);
    let head = authority_log_dir(&node.root).join("head.json");
    std::fs::remove_file(&head).unwrap();
    let missing = run(&node, &expect).unwrap_err();
    assert_eq!(missing.code(), "authority_log_head_missing", "{missing}");
    std::fs::create_dir(&head).unwrap();
    let unreadable = run(&node, &expect).unwrap_err();
    assert_eq!(
        unreadable.code(),
        "authority_log_repair_failed",
        "{unreadable}"
    );
    assert!(
        unreadable.to_string().contains("head"),
        "the cause is kept: {unreadable}"
    );
}

#[test]
fn only_a_signed_stopped_node_request_is_judged_for_a_repair() {
    let node = node();
    planted(&node, 0);
    break_at(&node, 4);
    let expect = expect_of(&node);
    let before = stored(&node);
    let refused = crate::act_applier::Applier {
        authorized_keys_dir: None,
        app_root: &node.root,
        held: &node.lock,
        node_key: &node.key,
        retention: Some(&RETENTION),
        now: 100,
    }
    .repair_log(
        crate::act_applier::Admission::Gated,
        &expect,
        actor(),
        SIGNER,
        &digest(9),
        "the request",
        serde_json::json!({}),
    )
    .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("authority_log_repair_offline_only"),
        "{refused}"
    );
    assert_eq!(stored(&node), before, "a refused repair changes nothing");
}
