//! The one publisher of a bundle-set update's new completion.

use super::*;

fn chain_of(k: &Keys, disk: &Disk, head: &Link) -> Chain {
    let node = k.node.public_key();
    let operator = k.operator_key();
    let named = head.digest.clone();
    read_chain(
        disk.onboarding(),
        &disk.head_bytes(),
        &verifier(k, &node, &operator),
        &move |_| {
            if named.is_empty() {
                Ok(Receipt::Dropped)
            } else {
                Ok(Receipt::Names(named.clone()))
            }
        },
    )
    .unwrap()
}

/// A chain read where no receipt names a successor, as after a rollback.
fn chain_without_receipt(k: &Keys, disk: &Disk) -> Chain {
    let node = k.node.public_key();
    let operator = k.operator_key();
    read_chain(
        disk.onboarding(),
        &disk.head_bytes(),
        &verifier(k, &node, &operator),
        &|_| Ok(Receipt::Dropped),
    )
    .unwrap()
}

fn link_files(disk: &Disk) -> usize {
    std::fs::read_dir(disk.onboarding().join(CHAIN_DIRECTORY))
        .map(|entries| entries.count())
        .unwrap_or(0)
}

fn root_and_successor(k: &Keys, disk: &Disk) -> (Link, Link) {
    let pred = root(k, &registrations(&[("core", 'a')]));
    disk.publish_root(&pred);
    let next = successor(
        k,
        &pred,
        &registrations(&[("core", 'a'), ("docs", 'c')]),
        "docs",
        Shape::good(),
    );
    (pred, next)
}

#[test]
fn a_successor_published_over_a_root_reads_back_as_a_chain_and_a_repeat_changes_nothing() {
    let k = keys();
    let disk = Disk::new();
    let (_, next) = root_and_successor(&k, &disk);
    publish_at(&disk.head(), &next.bytes).unwrap();
    assert_eq!(disk.head_bytes(), next.bytes);
    assert_eq!(link_files(&disk), 2);
    assert_eq!(chain_of(&k, &disk, &next).head().digest, next.digest);

    publish_at(&disk.head(), &next.bytes).unwrap();
    assert_eq!(disk.head_bytes(), next.bytes);
    assert_eq!(link_files(&disk), 2);
}

#[test]
fn a_crash_between_the_link_and_the_head_boots_and_the_retry_writes_the_head_once() {
    let k = keys();
    let disk = Disk::new();
    let (pred, next) = root_and_successor(&k, &disk);
    // The link files are down; the head still is the root.
    let directory = disk.onboarding().join(CHAIN_DIRECTORY);
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(link_file_name(0, &pred.digest)), &pred.bytes).unwrap();
    std::fs::write(directory.join(link_file_name(1, &next.digest)), &next.bytes).unwrap();

    let booted = chain_without_receipt(&k, &disk);
    // A root head is judged alone; the link files beside it are not read.
    assert_eq!(booted.head().digest, pred.digest);
    assert_eq!(booted.links.len(), 1);

    publish_at(&disk.head(), &next.bytes).unwrap();
    assert_eq!(disk.head_bytes(), next.bytes);
    assert_eq!(link_files(&disk), 2);
    assert!(chain_of(&k, &disk, &next).unpublished.is_empty());
}

#[test]
fn a_rollback_after_the_link_boots_on_the_old_head_and_the_next_publication_sets_the_leftover_aside()
 {
    let k = keys();
    let disk = Disk::new();
    let (pred, next) = root_and_successor(&k, &disk);
    let directory = disk.onboarding().join(CHAIN_DIRECTORY);
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(link_file_name(0, &pred.digest)), &pred.bytes).unwrap();
    std::fs::write(directory.join(link_file_name(1, &next.digest)), &next.bytes).unwrap();
    // The rollback wrote the old root bytes back as the head.
    disk.publish_root(&pred);
    let chain = chain_without_receipt(&k, &disk);
    assert_eq!(chain.head().digest, pred.digest);
    assert!(chain.unpublished.is_empty());

    // A later update starts from the old head: the leftover chain is set
    // aside and the new chain is written afresh.
    publish_at(&disk.head(), &next.bytes).unwrap();
    assert_eq!(link_files(&disk), 2);
    assert!(chain_of(&k, &disk, &next).unpublished.is_empty());
}

#[test]
fn a_root_published_over_a_chain_ends_it() {
    let k = keys();
    let disk = Disk::new();
    let (_, next) = root_and_successor(&k, &disk);
    publish_at(&disk.head(), &next.bytes).unwrap();
    let fresh = root(&k, &registrations(&[("core", 'b')]));
    publish_at(&disk.head(), &fresh.bytes).unwrap();
    assert_eq!(disk.head_bytes(), fresh.bytes);
    assert_eq!(link_files(&disk), 0);
}

#[test]
fn a_successor_with_no_head_to_succeed_is_refused() {
    let k = keys();
    let disk = Disk::new();
    let (_, next) = root_and_successor(&k, &disk);
    std::fs::remove_file(disk.head()).unwrap();
    assert!(publish_at(&disk.head(), &next.bytes).is_err());
    assert!(!disk.head().exists());
}
