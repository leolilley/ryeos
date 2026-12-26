//! A successor stands on its own proof when the chain is read back at boot,
//! and a link staged by a killed run is set aside by the rerun.

use super::*;

#[test]
fn a_holder_outside_the_operator_lineage_updates_and_the_chain_still_reads_back() {
    // The signer is a holder the one check admitted: not the init operator
    // and not any key the operator lookup knows. Nothing here resolves it.
    let (k, pred, regs, person) = update_case();
    assert!(k.operator_key()(&fingerprint(&person)).is_err());
    let link = update_successor(&k, &pred, &regs, &person, Update::good());
    judged_with(&k, &pred, &link, &position_holds).unwrap();

    // At boot the chain is read with a lookup that knows only the init
    // operator (for the root) and a ledger that holds no receipt: the
    // successor stands on its own proof, so neither the outsider's key nor a
    // rotated receipt is asked for.
    let disk = Disk::new();
    disk.publish_root(&pred);
    write_successor(disk.onboarding(), &disk.head(), &pred, &link).unwrap();
    let node = k.node.public_key();
    let operator = k.root_signer();
    let chain = read_chain(
        disk.onboarding(),
        &disk.head_bytes(),
        &verifier(&k, &node, &operator),
    )
    .unwrap();
    assert_eq!(chain.links.len(), 2);
    assert_eq!(chain.head().digest, link.digest);
}

#[test]
fn a_run_killed_after_staging_leaves_a_link_the_rerun_sets_aside_and_the_chain_reads_back() {
    let k = keys();
    let person = key(9);
    let disk = Disk::new();
    let base = root(&k, &registrations(&[("core", 'a'), ("extra", 'b')]));
    disk.publish_root(&base);
    let node = k.node.public_key();
    let operator = k.root_signer();
    // The head is already a successor, so the stray sits beyond a real link.
    let pred = update_successor(
        &k,
        &base,
        &registrations(&[("core", 'e'), ("extra", 'b')]),
        &person,
        Update::good(),
    );
    write_successor(disk.onboarding(), &disk.head(), &base, &pred).unwrap();

    // The first run staged its link and was killed before the head.
    let first = update_successor(
        &k,
        &pred,
        &registrations(&[("core", 'c'), ("extra", 'd')]),
        &person,
        Update::good(),
    );
    stage_successor(disk.onboarding(), &disk.head(), &pred, &first).unwrap();
    assert_eq!(disk.head_bytes(), pred.bytes);

    // The rerun is a new request whose bytes differ; its link follows the
    // head, and the stray goes aside instead of standing in the chain.
    let second = update_successor(
        &k,
        &pred,
        &registrations(&[("core", 'c'), ("extra", 'f')]),
        &person,
        Update::good(),
    );
    stage_successor(disk.onboarding(), &disk.head(), &pred, &second).unwrap();
    publish_head(&disk.head(), &second).unwrap();
    assert!(
        disk.onboarding()
            .join(UNPUBLISHED_DIRECTORY)
            .join(link_file_name(2, &first.digest))
            .is_file()
    );
    let chain = read_chain(
        disk.onboarding(),
        &disk.head_bytes(),
        &verifier(&k, &node, &operator),
    )
    .unwrap();
    assert_eq!(chain.links.len(), 3);
    assert_eq!(chain.head().digest, second.digest);
    assert!(chain.unpublished.is_empty());
}
