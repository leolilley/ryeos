use serde_json::json;

use super::*;
use crate::objects::thread_event::NewEvent;
use crate::objects::thread_snapshot::{
    CapturedItemTrustClass, CapturedNodeHistoryPolicyProvenance, CapturedPolicyProvenance,
    CapturedThreadHistoryPolicy, ThreadHistoryRetention, ThreadSnapshotBuilder,
};
use crate::projection::{project_event, project_thread_snapshot};
use crate::queries::{ThreadListFilter, ThreadSort, list_threads_query};
use crate::test_support::TestProjection;

fn id(digit: char) -> PrincipalId {
    format!("pid:v1:{}", digit.to_string().repeat(64))
        .parse()
        .expect("fixture identity parses")
}

/// One thread: its snapshot (requested by `key`) and its birth event,
/// stamped with `owner` when one is given.
struct Thread {
    chain_root_id: &'static str,
    thread_id: &'static str,
    key: &'static str,
    owner: Option<PrincipalId>,
    chain_seq: u64,
}

impl Thread {
    fn snapshot(&self, db: &ProjectionDb) {
        let mut builder = ThreadSnapshotBuilder::new(
            self.thread_id,
            self.chain_root_id,
            "directive",
            "directive:test/owner",
            "runtime:directive-runtime",
        )
        .requested_by(Some(self.key.to_owned()))
        .created_at(format!("2026-12-01T00:00:{:02}Z", self.chain_seq));
        if self.thread_id == self.chain_root_id {
            builder = builder.captured_history_policy(Some(CapturedThreadHistoryPolicy {
                retention: ThreadHistoryRetention::Durable,
                canonical_item_ref: "directive:test/owner".to_string(),
                item_content_hash: "11".repeat(32),
                item_signer_fingerprint: Some("22".repeat(32)),
                item_trust_class: CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: "33".repeat(32),
                resolved_from: CapturedPolicyProvenance::NodeDefault {
                    node_policy: CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }));
        }
        let snapshot = builder.build();
        project_thread_snapshot(db, &snapshot, self.chain_root_id).unwrap();
    }

    fn birth(&self, db: &ProjectionDb) {
        let mut payload = json!({
            "kind": "directive",
            "item_ref": "directive:test/owner",
            "executor_ref": "runtime:directive-runtime",
            "launch_mode": "wait",
        });
        if let Some(owner) = &self.owner {
            crate::owner_stamp::stamp(&mut payload, owner).unwrap();
        }
        let event = NewEvent::new(
            self.chain_root_id,
            self.thread_id,
            crate::event_types::THREAD_CREATED,
        )
        .chain_seq(self.chain_seq)
        .thread_seq(1)
        .payload(payload)
        .build_with_ts(format!("2026-12-01T00:00:{:02}Z", self.chain_seq));
        project_event(db, &event).unwrap();
    }
}

/// Two chains of identity `a` started by two of its keys (the second with a
/// child that carries no stamp of its own), one chain of identity `b`, and a
/// node-started chain with no stamp.
fn threads() -> Vec<Thread> {
    vec![
        Thread {
            chain_root_id: "T-a1",
            thread_id: "T-a1",
            key: "fp:key-one",
            owner: Some(id('a')),
            chain_seq: 1,
        },
        Thread {
            chain_root_id: "T-a2",
            thread_id: "T-a2",
            key: "fp:key-two",
            owner: Some(id('a')),
            chain_seq: 1,
        },
        Thread {
            chain_root_id: "T-a2",
            thread_id: "T-a2-child",
            key: "fp:key-two",
            owner: None,
            chain_seq: 2,
        },
        Thread {
            chain_root_id: "T-b",
            thread_id: "T-b",
            key: "fp:key-b",
            owner: Some(id('b')),
            chain_seq: 1,
        },
        Thread {
            chain_root_id: "T-node",
            thread_id: "T-node",
            key: "fp:node",
            owner: None,
            chain_seq: 1,
        },
    ]
}

fn listed(db: &ProjectionDb, owner: PrincipalId) -> Vec<String> {
    list_threads_query(
        db,
        100,
        &ThreadListFilter {
            owner: Some(owner),
            ..Default::default()
        },
        ThreadSort::Default,
    )
    .unwrap()
    .into_iter()
    .map(|row| row.thread_id)
    .collect()
}

/// The projection's column and the derivation read from the stored birth
/// events, for every thread.
fn columns(db: &ProjectionDb) -> Vec<(String, Option<PrincipalId>, Option<PrincipalId>)> {
    threads()
        .iter()
        .map(|thread| {
            let column = thread_owner(db, thread.chain_root_id, thread.thread_id).unwrap();
            let derived = db
                .with_sql(|connection| {
                    effective_owner(connection, thread.chain_root_id, thread.thread_id)
                })
                .unwrap();
            (thread.thread_id.to_owned(), column, derived)
        })
        .collect()
}

#[test]
fn a_second_key_of_the_owner_lists_the_first_keys_threads_and_a_child_lists_under_its_root() {
    let db = TestProjection::open();
    for thread in threads() {
        thread.snapshot(&db);
        thread.birth(&db);
    }
    assert_eq!(listed(&db, id('a')), ["T-a1", "T-a2", "T-a2-child"]);
    assert_eq!(
        thread_owner(&db, "T-a2", "T-a2-child").unwrap(),
        Some(id('a'))
    );
}

#[test]
fn another_identity_lists_none_of_them_and_an_unowned_chain_lists_for_no_one() {
    let db = TestProjection::open();
    for thread in threads() {
        thread.snapshot(&db);
        thread.birth(&db);
    }
    assert_eq!(listed(&db, id('b')), ["T-b"]);
    assert!(listed(&db, id('c')).is_empty());
    assert_eq!(thread_owner(&db, "T-node", "T-node").unwrap(), None);
    for owner in [id('a'), id('b'), id('c')] {
        assert!(!listed(&db, owner).contains(&"T-node".to_owned()));
    }
}

#[test]
fn the_column_is_the_same_whichever_of_row_and_birth_is_projected_first() {
    // Rows first, then births: a rebuild that writes the chain's rows before
    // it replays the events.
    let rows_first = TestProjection::open();
    for thread in threads() {
        thread.snapshot(&rows_first);
    }
    for thread in threads() {
        thread.birth(&rows_first);
    }
    // Births first, the child's row before its root's birth, then rows.
    let births_first = TestProjection::open();
    for thread in threads().iter().rev() {
        thread.birth(&births_first);
    }
    for thread in threads() {
        thread.snapshot(&births_first);
    }
    // A row written again (a later status) keeps its owner.
    threads()[2].snapshot(&births_first);

    let expected = [
        ("T-a1", Some(id('a'))),
        ("T-a2", Some(id('a'))),
        ("T-a2-child", Some(id('a'))),
        ("T-b", Some(id('b'))),
        ("T-node", None),
    ];
    for db in [&rows_first, &births_first] {
        let columns = columns(db);
        for ((thread, column, derived), (name, owner)) in columns.iter().zip(expected.iter()) {
            assert_eq!(thread, name);
            assert_eq!(column, owner, "{thread}: the column");
            assert_eq!(
                column, derived,
                "{thread}: the column against the stored births"
            );
        }
    }
}

#[test]
fn a_birth_whose_stamp_is_not_an_identity_is_refused_by_the_projection() {
    let db = TestProjection::open();
    let thread = &threads()[0];
    thread.snapshot(&db);
    let event = NewEvent::new(
        thread.chain_root_id,
        thread.thread_id,
        crate::event_types::THREAD_CREATED,
    )
    .chain_seq(1)
    .thread_seq(1)
    .payload(json!({ "owner": "fp:a-key-is-never-an-owner" }))
    .build_with_ts("2026-12-01T00:00:01Z".to_owned());
    let refused = project_event(&db, &event).unwrap_err();
    assert!(
        format!("{refused:#}").contains("owner_stamp_malformed"),
        "{refused:#}"
    );
    assert!(listed(&db, id('a')).is_empty());
}

#[test]
fn an_oversize_birth_of_a_child_is_an_error_not_its_roots_owner() {
    let db = TestProjection::open();
    let all = threads();
    for thread in &all[1..3] {
        thread.snapshot(&db);
        thread.birth(&db);
    }
    // The child's stored birth grows past the bound the owner read takes.
    db.with_sql(|connection| {
        connection.execute(
            "UPDATE events SET payload = ?1 WHERE thread_id = 'T-a2-child'",
            [format!("{{\"pad\":\"{}\"}}", "x".repeat(2 * 1024 * 1024)).into_bytes()],
        )?;
        Ok(())
    })
    .unwrap();
    let derived = db.with_sql(|connection| effective_owner(connection, "T-a2", "T-a2-child"));
    let error = derived.expect_err("an oversize birth is an error, never the root's owner");
    assert!(format!("{error:#}").contains("over the"), "{error:#}");
    let refreshed = db.with_sql(|connection| refresh_after_birth(connection, "T-a2", "T-a2-child"));
    assert!(refreshed.is_err());
}
