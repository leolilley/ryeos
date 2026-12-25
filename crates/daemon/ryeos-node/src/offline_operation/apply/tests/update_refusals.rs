//! A `node.bundle-set.update` that its prepare refuses leaves nothing behind:
//! no receipt, no stage, no prepared record, and no intent record. The refusal
//! is signed with its code and is not tried again, and the start log names it.

use super::*;
use crate::bundle_set_update_prepared;
use crate::bundle_set_update_stage::{self, BundleSetUpdateStage, STAGE_SCHEMA};
use crate::offline_operation::bundle_set_update_op::{
    BUNDLE_SET_UPDATE_GRANT_UNRECORDED, BUNDLE_SET_UPDATE_STAGE_MISMATCH,
    BUNDLE_SET_UPDATE_UNSTAGED,
};

/// Stands for the daemon's startup: the update is applied, and the host is
/// never asked to build anything because every case here refuses first.
struct StartHost;

impl OfflineHost for StartHost {
    fn image_seed(&self) -> Option<crate::offline_operation::host::ImageSeed> {
        None
    }

    fn applies_daemon_start_only(&self) -> bool {
        true
    }

    fn scheduler_history_participant(
        &self,
        _app_root: &Path,
    ) -> anyhow::Result<
        Option<Box<dyn ryeos_app::execution_history_reset::SchedulerHistoryResetParticipant>>,
    > {
        Ok(None)
    }
}

fn arguments() -> Value {
    let digest = "a".repeat(64);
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
    })
}

fn stage_for(digest: &str, expected_bundle_set: &str) -> BundleSetUpdateStage {
    let hash = "a".repeat(64);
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
        expected_bundle_set: expected_bundle_set.to_owned(),
        allow_catalog_rollback: false,
        staged_at: "2026-12-24T00:00:00Z".into(),
    }
}

/// Queue a signed update request, optionally with a stage, and start.
fn start(
    fx: &Fixture,
    mutate: impl FnOnce(&mut RequestBody),
    stage_expecting: Option<&str>,
) -> (String, ApplyReport) {
    let mut body = fx.body("node.bundle-set.update", arguments());
    mutate(&mut body);
    let request = fx.sign(body);
    let digest = request.digest().unwrap();
    fx.drop_request(&request);
    if let Some(expected) = stage_expecting {
        bundle_set_update_stage::write(
            fx.path(),
            fx.node.signing_key(),
            &stage_for(&digest, expected),
        )
        .unwrap();
    }
    let report = apply_pending_offline_operations(fx.path(), &StartHost).unwrap();
    (digest, report)
}

/// Everything a refused update must leave absent, and the refusal it must
/// leave: signed, naming `code`, shown in the log, and not queued again.
fn assert_refused_with(
    fx: &Fixture,
    digest: &str,
    report: &ApplyReport,
    reason: RefusalReason,
    code: &str,
) {
    assert_eq!(report.refused.len(), 1, "{:?}", report.refused);
    assert_eq!(report.refused[0].reason, reason);
    assert!(
        report
            .log_lines()
            .iter()
            .any(|line| line.contains("refused request") && line.contains(reason.code()))
    );
    // A second start has nothing to do, and sweeps a stage no request owns.
    let again = apply_pending_offline_operations(fx.path(), &StartHost).unwrap();
    assert!(again.refused.is_empty() && again.applied.is_empty());
    let refusals = fx.refusals();
    assert_eq!(refusals.len(), 1);
    assert!(
        refusals[0].body.detail.contains(code),
        "{}",
        refusals[0].body.detail
    );
    assert!(
        !fx.ledger().request_digests.contains(digest),
        "a refusal has no receipt"
    );
    assert!(
        bundle_set_update_stage::record_digests(fx.path())
            .unwrap()
            .is_empty(),
        "the stage went with the refusal"
    );
    let key = fx.node.signing_key().public_key();
    assert!(
        bundle_set_update_prepared::read(fx.path(), digest, &key)
            .unwrap()
            .is_none()
    );
    assert!(
        fx.store.load_pending(digest).unwrap().is_none(),
        "no intent record"
    );
    assert!(
        fx.inbox_names().is_empty(),
        "the request is consumed, not retried"
    );
}

#[test]
fn every_typed_refusal_leaves_no_receipt_no_record_and_no_stage_and_is_not_retried() {
    // No stage was ever made.
    let fx = fixture();
    let (digest, report) = start(&fx, |_| {}, None);
    assert_refused_with(
        &fx,
        &digest,
        &report,
        RefusalReason::HandlerRefused,
        BUNDLE_SET_UPDATE_UNSTAGED,
    );

    // A stage made for another expected set.
    let fx = fixture();
    let (digest, report) = start(&fx, |_| {}, Some(&"f".repeat(64)));
    assert_refused_with(
        &fx,
        &digest,
        &report,
        RefusalReason::HandlerRefused,
        BUNDLE_SET_UPDATE_STAGE_MISMATCH,
    );

    // No grant digest: the envelope refuses it before the handler runs, and
    // the orphaned stage goes at the next start.
    let fx = fixture();
    let (digest, report) = start(
        &fx,
        |body| body.signer_grant_digest = None,
        Some(&"b".repeat(64)),
    );
    assert_refused_with(
        &fx,
        &digest,
        &report,
        RefusalReason::GrantMissing,
        "names no grant digest",
    );

    // A grant the authority log never held.
    let fx = fixture();
    let (digest, report) = start(&fx, |_| {}, Some(&"b".repeat(64)));
    assert_refused_with(
        &fx,
        &digest,
        &report,
        RefusalReason::HandlerRefused,
        BUNDLE_SET_UPDATE_GRANT_UNRECORDED,
    );
}
