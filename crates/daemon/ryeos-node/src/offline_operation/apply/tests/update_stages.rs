//! A set staged for a request that never reached the inbox is removed at the
//! next apply, under the state lock; a record whose request is queued stays.

use super::*;
use crate::bundle_set_update_stage::{self, BundleSetUpdateStage, STAGE_SCHEMA};

fn stage_for(digest: &str) -> BundleSetUpdateStage {
    let hash = "c".repeat(64);
    BundleSetUpdateStage {
        schema: STAGE_SCHEMA.to_owned(),
        request_digest: digest.to_owned(),
        catalog_remote: "release".into(),
        catalog_namespace: "ryeos".into(),
        catalog_publication_attestation_hash: hash.clone(),
        catalog_publication_hash: hash.clone(),
        catalog_snapshot_hash: hash.clone(),
        set_attestation_hash: hash.clone(),
        set_hash: hash,
        catalog_publication_sequence: 1,
        expected_bundle_set: "e".repeat(64),
        allow_catalog_rollback: false,
        staged_at: "2026-12-24T00:00:00Z".into(),
    }
}

#[test]
fn a_stage_with_no_request_is_removed_at_the_next_apply_and_one_with_a_queued_request_is_kept() {
    let fx = fixture();
    // A `daemon_start_only` request stays queued under a host that is not the
    // daemon's startup, so its stage must stay too.
    let digest = "a".repeat(64);
    let queued = fx.sign(fx.body(
        "node.bundle-set.update",
        json!({
            "catalog_remote": "release",
            "catalog_namespace": "ryeos",
            "selection": {
                "mode": "exact",
                "catalog_publication_attestation_hash": digest,
                "catalog_publication_hash": digest,
                "catalog_snapshot_hash": digest,
                "set_attestation_hash": digest,
                "set_hash": digest,
            },
            "expected_bundle_set": "b".repeat(64),
        }),
    ));
    let queued_digest = queued.digest().unwrap();
    fx.drop_request(&queued);
    let orphan_digest = "9".repeat(64);
    for digest in [&queued_digest, &orphan_digest] {
        bundle_set_update_stage::write(fx.path(), fx.node.signing_key(), &stage_for(digest))
            .unwrap();
    }
    fx.run();
    assert_eq!(
        fx.inbox_names().len(),
        1,
        "the daemon-start-only request is still queued"
    );
    let records = bundle_set_update_stage::record_digests(fx.path()).unwrap();
    assert_eq!(records, vec![queued_digest], "only the orphan was removed");
}
