use super::*;
use crate::authority_log::authority_log_dir;
use crate::state_lock::{StateLock, default_lock_path};

const RETENTION: Retention = Retention {
    body_retention_secs: 1_000,
    envelope_retention_secs: 1_000,
    max_bytes: 1 << 30,
};

struct Node {
    _dir: tempfile::TempDir,
    root: PathBuf,
    lock: StateLock,
    key: Ed25519SigningKey,
}

fn node() -> Node {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let lock = StateLock::acquire(&default_lock_path(&root)).unwrap();
    Node {
        _dir: dir,
        root,
        lock,
        key: lillux::crypto::signing_key_from_seed(&[9; 32]),
    }
}

fn identity(tag: u8) -> PrincipalId {
    format!("pid:v1:{}", format!("{tag:02x}").repeat(32))
        .parse()
        .unwrap()
}

impl Node {
    fn applier(&self, now: u64) -> Applier<'_> {
        Applier {
            authorized_keys_dir: None,
            app_root: &self.root,
            held: &self.lock,
            node_key: &self.key,
            retention: Some(&RETENTION),
            now,
        }
    }

    fn entries(&self) -> Vec<Entry> {
        self.applier(10).entries().unwrap()
    }

    fn pending(&self) -> Vec<String> {
        match std::fs::read_dir(recover::pending_dir(&self.root)) {
            Ok(read) => read
                .map(|item| item.unwrap().file_name().to_string_lossy().into_owned())
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// A crash after the entry was logged and before the rename: the
    /// staged file and the entry exist, the target is as it was.
    fn crash_after_append(&self, target: &str, before: Option<&[u8]>, staged: &[u8]) -> u64 {
        let path = self.root.join(target);
        if let Some(before) = before {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, before).unwrap();
        }
        let mut log =
            AuthorityLog::open(&self.root, &self.lock, &self.key, &RETENTION, 10).unwrap();
        let seq = log.entries().len() as u64 + 1;
        let staging = recover::staging_dir(&self.root, seq);
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("0"), staged).unwrap();
        let before = before.map(lillux::cas::sha256_hex);
        let after = Some(lillux::cas::sha256_hex(staged));
        log.append(
            &self.lock,
            &self.key,
            &RETENTION,
            10,
            "role_change",
            Body {
                actor: identity(1),
                subject: None,
                act: serde_json::json!({
                    "role": "member",
                    "files": [{"file": target, "change": "put", "before": before, "after": after}],
                }),
                before,
                after,
            },
        )
        .unwrap();
        seq
    }
}

fn file_act(target: &str, replaces: Option<&[u8]>, bytes: &[u8]) -> Act {
    Act {
        kind: "role_change".to_owned(),
        actor: identity(1),
        subject: None,
        act: serde_json::json!({"role": "member"}),
        writes: vec![FileWrite::put(
            PathBuf::from(target),
            bytes.to_vec(),
            replaces.map(lillux::cas::sha256_hex),
        )],
    }
}

#[test]
fn an_act_writes_its_file_and_exactly_one_entry_naming_both_digests() {
    let node = node();
    let target = ".ryeos/node/roles/member.yaml";
    std::fs::create_dir_all(node.root.join(".ryeos/node/roles")).unwrap();
    std::fs::write(node.root.join(target), b"old").unwrap();
    let applier = node.applier(10);
    let mut log = applier.open_log().unwrap();
    applier
        .write(&mut log, file_act(target, Some(b"old"), b"new"))
        .unwrap();
    assert_eq!(std::fs::read(node.root.join(target)).unwrap(), b"new");
    let entries = node.entries();
    assert_eq!(entries.len(), 1);
    let body = entries[0].body.as_ref().unwrap();
    assert_eq!(body.before, Some(lillux::cas::sha256_hex(b"old")));
    assert_eq!(body.after, Some(lillux::cas::sha256_hex(b"new")));
    assert_eq!(body.act["files"][0]["file"], target);
    assert!(node.pending().is_empty(), "nothing is left staged");
}

#[test]
fn a_target_outside_the_app_root_is_refused_and_nothing_is_written() {
    let node = node();
    let applier = node.applier(10);
    let mut log = applier.open_log().unwrap();
    for target in ["../escape", "/etc/passwd"] {
        assert!(
            applier
                .write(&mut log, file_act(target, None, b"x"))
                .is_err()
        );
    }
    assert!(node.entries().is_empty());
    assert!(node.pending().is_empty());
}

fn genesis_body(n: u8) -> Body {
    Body {
        actor: identity(1),
        subject: Some(identity(n)),
        act: serde_json::json!({"issue": "genesis", "key": format!("fp:{n}")}),
        before: None,
        after: Some(format!("{n:064x}")),
    }
}

#[test]
fn genesis_is_admitted_into_an_empty_log_and_resumes_its_own_start() {
    let node = node();
    node.applier(10)
        .genesis(vec![genesis_body(1)])
        .expect("an empty log takes genesis");
    node.applier(11)
        .genesis(vec![genesis_body(1), genesis_body(2)])
        .expect("a crashed first run resumes");
    assert_eq!(node.entries().len(), 2);
    let refused = node.applier(12).genesis(vec![genesis_body(3)]).unwrap_err();
    assert!(matches!(refused, ActRefusal::Genesis(_)), "{refused}");
    assert_eq!(node.entries().len(), 2, "a refused genesis writes nothing");
}

#[test]
fn genesis_resumes_over_a_log_that_holds_it_whole_and_the_acts_after_it() {
    let node = node();
    node.applier(10)
        .genesis(vec![genesis_body(1), genesis_body(2)])
        .expect("an empty log takes genesis");
    node.applier(11)
        .apply(
            Admission::Gated,
            file_act(".ryeos/node/roles/member.yaml", None, b"x"),
        )
        .expect("an act after genesis applies");
    assert_eq!(node.entries().len(), 3);
    node.applier(12)
        .genesis(vec![genesis_body(1), genesis_body(2)])
        .expect("a crashed first run resumes over the acts it applied after genesis");
    assert_eq!(node.entries().len(), 3, "nothing is appended");
    let refused = node
        .applier(13)
        .genesis(vec![genesis_body(1), genesis_body(3)])
        .unwrap_err();
    assert!(matches!(refused, ActRefusal::Genesis(_)), "{refused}");
    assert_eq!(node.entries().len(), 3, "a refused genesis writes nothing");
}

#[test]
fn genesis_is_refused_once_the_first_run_has_completed() {
    let node = node();
    let completion = init_completion_path(&node.root);
    std::fs::create_dir_all(completion.parent().unwrap()).unwrap();
    std::fs::write(&completion, b"{}").unwrap();
    let refused = node.applier(10).genesis(vec![genesis_body(1)]).unwrap_err();
    assert!(matches!(refused, ActRefusal::Genesis(_)), "{refused}");
    assert!(node.entries().is_empty());
}

#[test]
fn recover_renames_a_logged_act_whose_target_still_holds_before() {
    let node = node();
    let target = ".ryeos/node/roles/member.yaml";
    let seq = node.crash_after_append(target, Some(b"old"), b"new");
    let report = node.applier(10).recover().unwrap();
    assert_eq!(report.finished, vec![seq]);
    assert_eq!(std::fs::read(node.root.join(target)).unwrap(), b"new");
    assert!(node.pending().is_empty());
}

#[test]
fn recover_removes_a_staged_file_whose_rename_already_happened() {
    let node = node();
    let target = ".ryeos/node/roles/member.yaml";
    let seq = node.crash_after_append(target, Some(b"old"), b"new");
    std::fs::write(node.root.join(target), b"new").unwrap();
    let report = node.applier(10).recover().unwrap();
    assert_eq!(report.discarded, vec![seq]);
    assert!(node.pending().is_empty());
}

#[test]
fn recover_removes_a_staged_file_no_entry_names() {
    let node = node();
    let staging = recover::staging_dir(&node.root, 1);
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("0"), b"never logged").unwrap();
    let report = node.applier(10).recover().unwrap();
    assert_eq!(report.discarded, vec![1]);
    assert!(node.entries().is_empty());
    assert!(node.pending().is_empty());
}

#[test]
fn recover_refuses_a_target_that_holds_neither_digest() {
    let node = node();
    let target = ".ryeos/node/roles/member.yaml";
    node.crash_after_append(target, Some(b"old"), b"new");
    std::fs::write(node.root.join(target), b"someone else").unwrap();
    let error = format!("{:#}", node.applier(10).recover().unwrap_err());
    assert!(error.contains("authority_act_torn"), "{error}");
    assert!(
        authority_log_dir(&node.root).join("pending/1").exists(),
        "a torn act is left for the operator to see"
    );
}

#[test]
fn an_act_worked_out_against_another_file_is_refused_and_nothing_is_written() {
    let node = node();
    let target = ".ryeos/node/roles/member.yaml";
    std::fs::create_dir_all(node.root.join(".ryeos/node/roles")).unwrap();
    std::fs::write(node.root.join(target), b"changed since").unwrap();
    let applier = node.applier(10);
    let mut log = applier.open_log().unwrap();
    let error = format!(
        "{:#}",
        applier
            .write(&mut log, file_act(target, Some(b"old"), b"new"))
            .unwrap_err()
    );
    assert!(error.contains("authority_act_stale"), "{error}");
    assert_eq!(
        std::fs::read(node.root.join(target)).unwrap(),
        b"changed since"
    );
    assert!(node.entries().is_empty());
    assert!(node.pending().is_empty());
}

/// A withdrawal: a record written, then the grant it ends removed.
fn withdrawal(record: &str, grant: &str) -> Act {
    Act {
        kind: "grant_withdraw".to_owned(),
        actor: identity(1),
        subject: Some(identity(2)),
        act: serde_json::json!({"withdraw": "offline"}),
        writes: vec![
            FileWrite::put(PathBuf::from(record), b"tombstone".to_vec(), None),
            FileWrite::remove(PathBuf::from(grant), lillux::cas::sha256_hex(b"grant")),
        ],
    }
}

#[test]
fn an_act_of_several_files_publishes_them_in_order_under_one_entry() {
    let node = node();
    let (record, grant) = (".ryeos/keys/revoked/a.toml", ".ryeos/keys/a.toml");
    std::fs::create_dir_all(node.root.join(".ryeos/keys")).unwrap();
    std::fs::write(node.root.join(grant), b"grant").unwrap();
    let applier = node.applier(10);
    let mut log = applier.open_log().unwrap();
    applier.write(&mut log, withdrawal(record, grant)).unwrap();
    assert_eq!(std::fs::read(node.root.join(record)).unwrap(), b"tombstone");
    assert!(!node.root.join(grant).exists());
    let entries = node.entries();
    assert_eq!(entries.len(), 1);
    let body = entries[0].body.as_ref().unwrap();
    assert_eq!(body.before, Some(lillux::cas::sha256_hex(b"grant")));
    assert_eq!(body.after, None, "the last change settles the act");
    assert_eq!(body.act["files"].as_array().unwrap().len(), 2);
    assert!(node.pending().is_empty());
}

#[test]
fn recover_finishes_a_removal_the_crash_left() {
    let node = node();
    let (record, grant) = (".ryeos/keys/revoked/a.toml", ".ryeos/keys/a.toml");
    std::fs::create_dir_all(node.root.join(".ryeos/keys")).unwrap();
    std::fs::write(node.root.join(grant), b"grant").unwrap();
    let applier = node.applier(10);
    let mut log = applier.open_log().unwrap();
    applier.write(&mut log, withdrawal(record, grant)).unwrap();
    // As if the crash came after the record was published and before the
    // grant was removed.
    std::fs::write(node.root.join(grant), b"grant").unwrap();
    let staging = recover::staging_dir(&node.root, 1);
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("1"), b"").unwrap();
    let report = node.applier(10).recover().unwrap();
    assert_eq!(report.finished, vec![1]);
    assert!(!node.root.join(grant).exists());
    assert_eq!(std::fs::read(node.root.join(record)).unwrap(), b"tombstone");
    assert!(node.pending().is_empty());
}

#[test]
fn an_act_that_changes_one_file_twice_is_refused() {
    let node = node();
    let target = ".ryeos/node/roles/member.yaml";
    let mut act = file_act(target, None, b"one");
    act.writes
        .push(FileWrite::put(PathBuf::from(target), b"two".to_vec(), None));
    let applier = node.applier(10);
    let mut log = applier.open_log().unwrap();
    assert!(applier.write(&mut log, act).is_err());
    assert!(node.entries().is_empty());
    assert!(node.pending().is_empty());
}

/// A directory of `files` built beside the target, as a reset builds its
/// new namespace.
fn built_tree(node: &Node, files: &[(&str, &[u8])]) -> PathBuf {
    let tree = PathBuf::from(BUILT);
    std::fs::create_dir_all(node.root.join(&tree)).unwrap();
    for (name, bytes) in files {
        std::fs::write(node.root.join(&tree).join(name), bytes).unwrap();
    }
    tree
}

/// Where a test builds a directory, beside `.ryeos/keys/authorized`.
const BUILT: &str = ".ryeos/keys/authorized.building";

fn tree_act(node: &Node, target: &str, files: &[(&str, &[u8])]) -> Act {
    let replaces = tree_digest(&node.root.join(target)).unwrap();
    Act {
        kind: "authorization_reset".to_owned(),
        actor: identity(1),
        subject: None,
        act: serde_json::json!({"reset": "offline"}),
        writes: vec![FileWrite::tree(
            PathBuf::from(target),
            built_tree(node, files),
            replaces,
        )],
    }
}

#[test]
fn a_tree_act_exchanges_the_directory_whole_under_one_entry() {
    let node = node();
    let target = ".ryeos/keys/authorized";
    std::fs::create_dir_all(node.root.join(target)).unwrap();
    std::fs::write(node.root.join(target).join("old.toml"), b"old").unwrap();
    let before = tree_digest(&node.root.join(target)).unwrap();
    let applier = node.applier(10);
    let mut log = applier.open_log().unwrap();
    applier
        .write(&mut log, tree_act(&node, target, &[("op.toml", b"op")]))
        .unwrap();
    let names: Vec<_> = std::fs::read_dir(node.root.join(target))
        .unwrap()
        .map(|item| item.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["op.toml"]);
    let body = node.entries()[0].body.clone().unwrap();
    assert_eq!(body.before, before);
    assert_eq!(body.after, tree_digest(&node.root.join(target)).unwrap());
    assert!(node.pending().is_empty());
    assert!(!node.root.join(BUILT).exists());
}

#[test]
fn recover_exchanges_a_logged_tree_or_drops_the_retired_one() {
    let node = node();
    let target = ".ryeos/keys/authorized";
    std::fs::create_dir_all(node.root.join(target)).unwrap();
    std::fs::write(node.root.join(target).join("old.toml"), b"old").unwrap();
    let applier = node.applier(10);
    let mut log = applier.open_log().unwrap();
    applier
        .write(&mut log, tree_act(&node, target, &[("op.toml", b"op")]))
        .unwrap();
    // As if the crash came before the exchange: the old tree is back in
    // place, the new one built beside it, and its marker staged.
    let marker = recover::staging_dir(&node.root, 1).join("0");
    let built = node.root.join(BUILT);
    std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
    std::fs::write(&marker, b"").unwrap();
    std::fs::rename(node.root.join(target), &built).unwrap();
    std::fs::create_dir_all(node.root.join(target)).unwrap();
    std::fs::write(node.root.join(target).join("old.toml"), b"old").unwrap();
    let report = node.applier(10).recover().unwrap();
    assert_eq!(report.finished, vec![1]);
    assert!(node.root.join(target).join("op.toml").exists());
    assert!(!node.root.join(target).join("old.toml").exists());
    // As if the crash came after the exchange: the retired tree is left
    // built beside it.
    std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
    std::fs::write(&marker, b"").unwrap();
    std::fs::create_dir_all(&built).unwrap();
    std::fs::write(built.join("old.toml"), b"old").unwrap();
    let report = node.applier(10).recover().unwrap();
    assert_eq!(report.discarded, vec![1]);
    assert!(node.root.join(target).join("op.toml").exists());
    assert!(!built.exists());
    assert!(node.pending().is_empty());
}

#[test]
fn a_tree_that_is_not_flat_is_refused() {
    let node = node();
    let target = ".ryeos/keys/authorized";
    std::fs::create_dir_all(node.root.join(target).join("nested")).unwrap();
    let error = format!("{:#}", tree_digest(&node.root.join(target)).unwrap_err());
    assert!(error.contains("authority_act_tree_not_flat"), "{error}");
}

#[test]
fn a_failed_head_write_leaves_the_staging_for_recover_to_publish() {
    let node = node();
    let target = ".ryeos/node/roles/member.yaml";
    let applier = node.applier(10);
    let mut log = applier.open_log().unwrap();
    // The head cannot be written: its path is a directory.
    let head = authority_log_dir(&node.root).join("head.json");
    std::fs::create_dir_all(&head).unwrap();
    assert!(
        applier
            .write(&mut log, file_act(target, None, b"new"))
            .is_err()
    );
    assert_eq!(node.pending(), ["1"], "the staging stays for recover");
    assert!(!node.root.join(target).exists());
    std::fs::remove_dir(&head).unwrap();
    let report = node.applier(11).recover().unwrap();
    assert_eq!(report.finished, vec![1]);
    assert_eq!(std::fs::read(node.root.join(target)).unwrap(), b"new");
    assert!(node.pending().is_empty());
}

#[test]
fn an_append_settles_what_a_crash_staged_before_it_takes_the_next_seq() {
    let node = node();
    // A crash after staging and before the append: no entry names it.
    let staging = recover::staging_dir(&node.root, 1);
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("0"), b"never logged").unwrap();
    node.applier(10)
        .genesis(vec![genesis_body(1)])
        .expect("the stale staging is settled first");
    assert_eq!(node.entries().len(), 1);
    assert!(node.pending().is_empty());
}

#[test]
fn an_act_carries_the_heads_window_and_needs_no_retention() {
    let node = node();
    node.applier(10).genesis(vec![genesis_body(1)]).unwrap();
    let window = |node: &Node| {
        AuthorityLog::open_read(&node.root, &node.key.public_key())
            .unwrap()
            .head()
            .unwrap()
            .body
            .envelope_window_secs
    };
    let before = window(&node);
    let applier = Applier {
        authorized_keys_dir: None,
        retention: None,
        ..node.applier(11)
    };
    let mut log = applier.open_settled().unwrap();
    applier
        .write(
            &mut log,
            file_act(".ryeos/node/roles/member.yaml", None, b"new"),
        )
        .unwrap();
    assert_eq!(node.entries().len(), 2);
    assert_eq!(window(&node), before, "the window is the head's, unchanged");
    assert!(
        applier.checkpoint(&identity(1)).is_err(),
        "a trim needs the policy's retention"
    );
}

#[test]
fn an_act_on_a_node_with_no_log_and_no_window_is_refused_typed_and_writes_nothing() {
    // A node set up before the authority log has no head to take a window
    // from, and no default window is written in code.
    let node = node();
    let none = Applier {
        authorized_keys_dir: None,
        retention: None,
        ..node.applier(10)
    };
    let outcome = none.open_settled().and_then(|mut log| {
        none.write(&mut log, file_act(".ryeos/node/roles/a.yaml", None, b"one"))
    });
    let message = format!("{:#}", outcome.unwrap_err());
    assert!(
        message.contains("authority_log_window_unknown"),
        "{message}"
    );
    assert!(!node.root.join(".ryeos/node/roles/a.yaml").exists());
    assert!(node.entries().is_empty());
}

#[test]
fn an_act_on_a_node_with_no_log_starts_it_under_the_policys_window() {
    let node = node();
    let applier = node.applier(11);
    let mut log = applier.open_settled().unwrap();
    applier
        .write(&mut log, file_act(".ryeos/node/roles/b.yaml", None, b"two"))
        .unwrap();
    assert_eq!(node.entries().len(), 1);
}

#[test]
fn settle_finishes_a_two_file_act_whose_head_write_failed_and_writes_no_second_entry() {
    // A rotation's shape: the old file goes and the new one is put, as one
    // act. The head cannot be written, so both files stay staged.
    let node = node();
    let old = ".ryeos/node/auth/authorized_keys/old.toml";
    let new = ".ryeos/node/auth/authorized_keys/new.toml";
    node.applier(10)
        .write(
            &mut node.applier(10).open_log().unwrap(),
            file_act(old, None, b"old"),
        )
        .unwrap();
    let applier = node.applier(11);
    let mut log = applier.open_log().unwrap();
    let head = authority_log_dir(&node.root).join("head.json");
    let saved = head.with_extension("saved");
    std::fs::rename(&head, &saved).unwrap();
    std::fs::create_dir_all(&head).unwrap();
    let act = Act {
        kind: "grant_rotate".to_owned(),
        actor: identity(1),
        subject: None,
        act: serde_json::json!({"rotation": true}),
        writes: vec![
            FileWrite::remove(old.into(), lillux::cas::sha256_hex(b"old")),
            FileWrite::put(new.into(), b"new".to_vec(), None),
        ],
    };
    assert!(applier.write(&mut log, act).is_err());
    std::fs::remove_dir(&head).unwrap();
    std::fs::rename(&saved, &head).unwrap();
    // The crash took the old file before the new one was published.
    let _ = std::fs::remove_file(node.root.join(old));
    node.applier(12).settle().unwrap();
    assert_eq!(std::fs::read(node.root.join(new)).unwrap(), b"new");
    assert!(!node.root.join(old).exists());
    assert_eq!(node.entries().len(), 2, "the settle writes no second entry");
    assert!(node.pending().is_empty());
}

/// Acts at once on one node, as two bundle installs admitting their
/// commands at the same time: each takes its own log position and the log
/// opens again, its chain verified.
#[test]
fn acts_at_once_take_one_log_position_each_and_the_log_verifies() {
    let node = node();
    std::thread::scope(|scope| {
        for n in 0..8 {
            let node = &node;
            scope.spawn(move || {
                node.applier(10)
                    .apply(
                        Admission::Gated,
                        file_act(&format!(".ryeos/node/roles/r{n}.yaml"), None, b"role"),
                    )
                    .unwrap();
            });
        }
    });
    let seqs: Vec<u64> = node
        .entries()
        .iter()
        .map(|entry| entry.envelope.seq)
        .collect();
    assert_eq!(seqs, (1..=8).collect::<Vec<u64>>());
}

/// An open-role self-enrolment racing the gc's retention checkpoint, the
/// live pair: the enrolment reads the log to count open grants, then
/// writes; the checkpoint rewrites it. Both write one at a time, and the log
/// still verifies.
#[test]
fn an_open_enrolment_and_the_retention_checkpoint_at_once_leave_a_log_that_verifies() {
    let node = node();
    node.applier(10)
        .apply(
            Admission::Gated,
            file_act(".ryeos/node/roles/first.yaml", None, b"role"),
        )
        .unwrap();
    std::thread::scope(|scope| {
        let enrols = &node;
        scope.spawn(move || {
            for n in 0..20 {
                let applier = enrols.applier(10);
                applier.entries().unwrap();
                applier
                    .apply(
                        Admission::OpenContact,
                        file_act(&format!(".ryeos/node/roles/i{n}.yaml"), None, b"role"),
                    )
                    .unwrap();
            }
        });
        let gc = &node;
        scope.spawn(move || {
            for _ in 0..20 {
                gc.applier(10).checkpoint(&identity(7)).unwrap();
            }
        });
    });
    // The log opens to write again: its chain verifies end to end.
    let applier = node.applier(10);
    applier.open_settled().unwrap();
    let seqs: Vec<u64> = node
        .entries()
        .iter()
        .map(|entry| entry.envelope.seq)
        .collect();
    assert!(
        seqs.windows(2).all(|pair| pair[1] == pair[0] + 1),
        "{seqs:?}"
    );
}

/// An act asked for on a thread that already holds the node's act lock is
/// refused at once instead of waiting on itself, and writes nothing.
#[test]
fn an_act_inside_another_act_on_the_same_thread_is_refused_not_hung() {
    let node = node();
    let held = super::act_lock::take(&node.root).unwrap();
    let refusal = node
        .applier(10)
        .apply(
            Admission::Gated,
            file_act(".ryeos/node/roles/inner.yaml", None, b"role"),
        )
        .unwrap_err();
    assert!(
        refusal.to_string().contains("authority_act_lock_reentered"),
        "{refusal}"
    );
    let checkpoint = node.applier(10).checkpoint(&identity(7)).unwrap_err();
    assert!(
        format!("{checkpoint:#}").contains("authority_act_lock_reentered"),
        "{checkpoint:#}"
    );
    let settle = node.applier(10).settle().unwrap_err();
    assert!(
        format!("{settle:#}").contains("authority_act_lock_reentered"),
        "{settle:#}"
    );
    drop(held);
    assert!(node.entries().is_empty());
    node.applier(10)
        .apply(
            Admission::Gated,
            file_act(".ryeos/node/roles/after.yaml", None, b"role"),
        )
        .unwrap();
    assert_eq!(node.entries().len(), 1);
}

/// An act asked for while a trim is between its read of the entries and
/// its rewrite of the log waits for the trim and is then written after it:
/// it is in the log, and the chain verifies. Without the act lock the act
/// would append during the pause and the rewrite would drop it.
#[test]
fn an_act_asked_for_mid_trim_lands_after_the_trim_and_is_kept() {
    let node = node();
    for n in 0..4 {
        node.applier(10)
            .apply(
                Admission::Gated,
                file_act(&format!(".ryeos/node/roles/old{n}.yaml"), None, b"role"),
            )
            .unwrap();
    }
    let (go, asked) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let node = &node;
        let act = scope.spawn(move || {
            asked.recv().unwrap();
            node.applier(5_000)
                .apply(
                    Admission::Gated,
                    file_act(".ryeos/node/roles/mid.yaml", None, b"role"),
                )
                .unwrap();
        });
        crate::authority_log::trim::MID_TRIM.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                go.send(()).unwrap();
                // Time for the act to write, had nothing held it back.
                std::thread::sleep(std::time::Duration::from_millis(300));
            }));
        });
        let report = node.applier(5_000).checkpoint(&identity(7)).unwrap();
        assert!(report.checkpoint.is_some());
        act.join().unwrap();
    });
    node.applier(5_000).open_settled().unwrap();
    let entries = node.entries();
    let last = entries.last().unwrap();
    assert_eq!(last.envelope.kind, "role_change");
    assert_eq!(
        last.body.as_ref().unwrap().act["files"][0]["file"],
        ".ryeos/node/roles/mid.yaml"
    );
    assert_eq!(
        entries[entries.len() - 2].envelope.kind,
        crate::authority_log::CHECKPOINT_KIND
    );
    assert!(node.root.join(".ryeos/node/roles/mid.yaml").exists());
}
