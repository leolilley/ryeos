//! A daemon that stops without a handled exit leaves its cause: a fatal signal
//! the daemon's own recorder saw is named in the node journal at the next
//! start, a stop no handler can see says so plainly, and one lost run stays
//! one record.

use ryeosd::test_support as common;

use common::DaemonHarness;
use ryeos_node::node_journal::{JournalType, NodeJournal};
use ryeos_node::stop_cause::{NO_IN_PROCESS_CAUSE, cause_path};
use ryeos_node_runtime::identity::NodeIdentity;
use std::os::unix::process::ExitStatusExt;

fn journal_of(app_root: &std::path::Path) -> NodeJournal {
    let node = NodeIdentity::load(&app_root.join(".ryeos/node/identity/private_key.pem"))
        .expect("load the node identity");
    NodeJournal::for_app_root(app_root, node)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_daemon_ended_by_a_fatal_signal_and_one_killed_outright_each_name_their_cause()
-> anyhow::Result<()> {
    let (mut harness, _fixture) = DaemonHarness::start_fast().await?;
    let app_root = harness.state_path.clone();
    let state_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.clone()).state();

    // The daemon is ended by SIGSEGV: its recorder writes the line, then the
    // signal ends it as it would have.
    let status = harness.end_daemon_by_signal(libc::SIGSEGV).await?;
    assert_eq!(status.signal(), Some(libc::SIGSEGV), "{status:?}");
    let left = std::fs::read_to_string(cause_path(&state_dir))?;
    let mut lines = left.lines();
    let started_at = lines.next().expect("the incarnation header").to_owned();
    assert_eq!(lines.next(), Some("fatal signal SIGSEGV (11)"), "{left}");

    // The next start journals the cause once, and the file is its own again.
    harness.respawn_with(|_| {}).await?;
    let records = journal_of(&app_root).read()?.records;
    let inferred: Vec<_> = records
        .iter()
        .filter(|record| record.body.record_type == JournalType::NodeExitInferredUnclean)
        .collect();
    assert_eq!(inferred.len(), 1, "{records:?}");
    assert_eq!(
        inferred[0].body.detail["cause"],
        "fatal signal SIGSEGV (11)"
    );
    assert_eq!(inferred[0].body.detail["started_at"], started_at);
    let own = std::fs::read_to_string(cause_path(&state_dir))?;
    assert!(
        own.lines().count() == 1 && own.lines().next() != Some(started_at.as_str()),
        "the running daemon's file names only its own start: {own}"
    );
    let last = journal_of(&app_root).last_exit()?.expect("a recorded exit");
    assert_eq!(last.cause.as_deref(), Some("fatal signal SIGSEGV (11)"));

    // A SIGKILL is invisible to any handler: the record says so.
    harness.kill_daemon().await?;
    harness.respawn_with(|_| {}).await?;
    let last = journal_of(&app_root).last_exit()?.expect("a recorded exit");
    assert_eq!(last.record_type, "node.exit_inferred_unclean");
    assert_eq!(last.cause.as_deref(), Some(NO_IN_PROCESS_CAUSE));

    // A further start of the same lost run adds no record.
    harness.stop_gracefully().await?;
    harness.respawn_with(|_| {}).await?;
    let unclean = journal_of(&app_root)
        .read()?
        .records
        .iter()
        .filter(|record| record.body.record_type == JournalType::NodeExitInferredUnclean)
        .count();
    assert_eq!(unclean, 2);
    Ok(())
}
