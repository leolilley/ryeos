//! `node.bundle-set.update`: a signed request that applies one exact bundle
//! set at the node's next start.
//!
//! The arguments carry the set's coordinate (a pinned remote's name, a
//! namespace and a selection) and the digest of the bundle set the update must
//! leave. They never carry a URL or a key path: the remote is named in the
//! node's own pinned remotes, and who may sign is decided by the signing key's
//! own grant for this operation's exact scope, like every other offline
//! operation.
//!
//! Applying works from the node's own staging only. A request with no staged
//! material is refused `bundle_set_update_unstaged` and nothing is fetched.
//!
//! The operation is receipt-first, and a receipt never stands for a refusal:
//! every check that can refuse runs in `prepare`, which builds and signs the
//! exact successor completion and keeps the whole transaction input in a
//! node-signed prepared record before the receipt names it. `effect` applies
//! that record and nothing else, so a start that dies between the two
//! finishes the same transaction.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::bundle_set_update::BundleSetUpdateSelection;
use crate::bundle_set_update_prepared::{self, BundleSetUpdatePrepared, PREPARED_SCHEMA};
use crate::bundle_set_update_stage::{self, BundleSetUpdateStage, StageReadError};
use crate::init::update_proof::GrantPosition;

use crate::bundle_set_update_outcome::{self, BundleSetUpdateOutcome, OUTCOME_SCHEMA};

use super::applied_update;
use super::contract::is_digest;
use super::host::BundleSetUpdatePrepare;
use super::table::{HandlerContext, HandlerRefusal, Prepared};

/// The stable code of a request whose set was never staged.
pub const BUNDLE_SET_UPDATE_UNSTAGED: &str = "bundle_set_update_unstaged";

/// A stage record that is not signed by this node, or names another request.
pub const BUNDLE_SET_UPDATE_STAGE_UNVERIFIED: &str = "bundle_set_update_stage_unverified";

/// A stage record made for other arguments than the request's.
pub const BUNDLE_SET_UPDATE_STAGE_MISMATCH: &str = "bundle_set_update_stage_mismatch";

/// Most bytes of a remote, namespace, set or channel name.
const MAX_NAME: usize = 128;

/// The arguments of `node.bundle-set.update`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSetUpdateArguments {
    /// Name of a remote pinned in the node's signed remote configuration.
    pub catalog_remote: String,
    pub catalog_namespace: String,
    pub selection: BundleSetUpdateSelection,
    /// Let the exact coordinate sit below the node's catalog high-water. The
    /// allowed rollback is recorded with the update.
    #[serde(default)]
    pub allow_catalog_rollback: bool,
    /// The digest of the bundle set the update leaves. It is signed with the
    /// request and checked before any byte is copied.
    pub expected_bundle_set: String,
}

fn validate_name(what: &str, value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= MAX_NAME
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')),
        "`{what}` is not 1-{MAX_NAME} letters, digits, `_`, `-` or `.`; a remote is named, never a URL"
    );
    Ok(())
}

impl BundleSetUpdateArguments {
    pub fn validate(&self) -> Result<()> {
        validate_name("catalog_remote", &self.catalog_remote)?;
        validate_name("catalog_namespace", &self.catalog_namespace)?;
        ensure!(
            is_digest(&self.expected_bundle_set),
            "`expected_bundle_set` is not a lowercase SHA-256 digest"
        );
        match &self.selection {
            BundleSetUpdateSelection::Channel {
                set_name,
                channel,
                expected_catalog_publication_attestation_hash,
            } => {
                validate_name("selection.set_name", set_name)?;
                validate_name("selection.channel", channel)?;
                if let Some(hash) = expected_catalog_publication_attestation_hash {
                    ensure!(
                        is_digest(hash),
                        "`expected_catalog_publication_attestation_hash` is not a lowercase SHA-256 digest"
                    );
                }
            }
            BundleSetUpdateSelection::Exact {
                catalog_publication_attestation_hash,
                catalog_publication_hash,
                catalog_snapshot_hash,
                set_attestation_hash,
                set_hash,
            } => {
                for (what, hash) in [
                    (
                        "catalog_publication_attestation_hash",
                        catalog_publication_attestation_hash,
                    ),
                    ("catalog_publication_hash", catalog_publication_hash),
                    ("catalog_snapshot_hash", catalog_snapshot_hash),
                    ("set_attestation_hash", set_attestation_hash),
                    ("set_hash", set_hash),
                ] {
                    ensure!(
                        is_digest(hash),
                        "`{what}` is not a lowercase SHA-256 digest"
                    );
                }
            }
        }
        Ok(())
    }
}

/// A request whose signer's grant digest is not in the authority log.
pub const BUNDLE_SET_UPDATE_GRANT_UNRECORDED: &str = "bundle_set_update_grant_unrecorded";

/// A request that names no grant digest. A retry cannot change what the
/// person signed, so this is a refusal, not a fault.
pub const BUNDLE_SET_UPDATE_GRANT_DIGEST_MISSING: &str = "bundle_set_update_grant_digest_missing";

/// A request whose bundle set, once built from the staged objects, is not the
/// one the person signed.
pub const BUNDLE_SET_UPDATE_SET_MISMATCH: &str = "bundle_set_update_set_mismatch";

/// A request whose arguments do not validate.
pub const BUNDLE_SET_UPDATE_ARGUMENTS_INVALID: &str = "bundle_set_update_arguments_invalid";

/// Whether the stage's resolved coordinate is the one the request selected:
/// an exact selection names all five hashes; a channel selection that pinned
/// an expected catalog head must resolve to that head.
fn coordinate_matches(arguments: &BundleSetUpdateArguments, stage: &BundleSetUpdateStage) -> bool {
    match &arguments.selection {
        BundleSetUpdateSelection::Exact {
            catalog_publication_attestation_hash,
            catalog_publication_hash,
            catalog_snapshot_hash,
            set_attestation_hash,
            set_hash,
        } => {
            catalog_publication_attestation_hash == &stage.catalog_publication_attestation_hash
                && catalog_publication_hash == &stage.catalog_publication_hash
                && catalog_snapshot_hash == &stage.catalog_snapshot_hash
                && set_attestation_hash == &stage.set_attestation_hash
                && set_hash == &stage.set_hash
        }
        BundleSetUpdateSelection::Channel {
            expected_catalog_publication_attestation_hash,
            ..
        } => expected_catalog_publication_attestation_hash
            .as_ref()
            .is_none_or(|expected| expected == &stage.catalog_publication_attestation_hash),
    }
}

/// The stage this request was made for, or the code and detail of why it
/// cannot be used. `Err` in `found` is a record that did not verify.
fn check_stage(
    arguments: &BundleSetUpdateArguments,
    found: Result<Option<BundleSetUpdateStage>, ()>,
) -> Result<BundleSetUpdateStage, (&'static str, &'static str)> {
    let Ok(found) = found else {
        return Err((
            BUNDLE_SET_UPDATE_STAGE_UNVERIFIED,
            "the stage record does not verify under this node's key",
        ));
    };
    let Some(stage) = found else {
        return Err((
            BUNDLE_SET_UPDATE_UNSTAGED,
            "no staged material exists for this request",
        ));
    };
    if stage.catalog_remote != arguments.catalog_remote
        || stage.catalog_namespace != arguments.catalog_namespace
        || stage.expected_bundle_set != arguments.expected_bundle_set
        || stage.allow_catalog_rollback != arguments.allow_catalog_rollback
        || !coordinate_matches(arguments, &stage)
    {
        return Err((
            BUNDLE_SET_UPDATE_STAGE_MISMATCH,
            "the stage was made for a different remote, namespace, set, expected set or rollback permission",
        ));
    }
    Ok(stage)
}

/// Drop what a refused request leaves: its stage and any prepared record.
fn clean(app_root: &std::path::Path, request_digest: &str) -> Result<()> {
    bundle_set_update_stage::remove(app_root, request_digest)?;
    bundle_set_update_prepared::remove(app_root, request_digest)
}

/// Where in the authority log the signer's grant digest stands, found from
/// the live entries or, once they are trimmed, from the checkpoint.
fn grant_position(
    app_root: &std::path::Path,
    node_key: &lillux::crypto::PublicKey,
    grant_digest: &str,
) -> Result<Option<GrantPosition>> {
    let log = ryeos_node_runtime::authority_log::AuthorityLog::open_read(app_root, node_key)
        .context("read the authority log")?;
    Ok(log
        .grant_position(grant_digest)?
        .map(|(seq, envelope_hash)| GrantPosition { seq, envelope_hash }))
}

/// The signer's key and where the authority log records their grant, for a
/// proof the node writes into a successor completion. Plain errors: the
/// request was already admitted by the one check.
pub(crate) fn signer_proof(
    ctx: &HandlerContext<'_>,
) -> Result<crate::init::reissue_completion::SignerProof> {
    let node_key = ctx.node.signing_key().public_key();
    let body = ctx.request;
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        &body.signer_fingerprint,
        &super::envelope::authorized_keys_dir(ctx.app_root),
        ctx.node,
    )?
    .context("the signer holds no grant")?;
    ctx.signed
        .verify_signature(&grant.public_key)
        .context("the request does not verify under the signer's grant key")?;
    let grant_digest = body.signer_grant_digest.as_deref().ok_or_else(|| {
        HandlerRefusal::error(
            SIGNER_GRANT_DIGEST_MISSING,
            "the request names no grant digest",
        )
    })?;
    let Some(grant_position) = grant_position(ctx.app_root, &node_key, grant_digest)? else {
        return Err(HandlerRefusal::error(
            SIGNER_GRANT_UNRECORDED,
            "the signer's grant digest is not in the authority log, so the completion the \
             operation writes could not name where it stood. A grant issued while the node was \
             running is not logged and cannot sign this yet; sign the request with a key whose \
             grant `ryeos init` or an offline grant operation issued, or, for the first \
             holder, add the missing capabilities first with `ryeos init \
             --confirm-first-holder-scope-additions <digest>`, which writes the grant again \
             and logs it",
        ));
    };
    Ok(crate::init::reissue_completion::SignerProof {
        public_key: grant.public_key.to_tagged_string(),
        grant_position,
    })
}

/// The stable code of an operation that writes a completion successor for a
/// signer whose grant the authority log does not hold.
pub const SIGNER_GRANT_UNRECORDED: &str = "completion_signer_grant_unrecorded";

/// The stable code of such an operation whose request names no grant digest.
pub const SIGNER_GRANT_DIGEST_MISSING: &str = "completion_signer_grant_digest_missing";

fn require_grant_digest(body: &super::contract::RequestBody) -> Result<&str> {
    body.signer_grant_digest.as_deref().ok_or_else(|| {
        HandlerRefusal::error(
            BUNDLE_SET_UPDATE_GRANT_DIGEST_MISSING,
            "the request names no grant digest",
        )
    })
}

/// Everything that can refuse, before any receipt. A typed refusal from here
/// leaves nothing recorded as applied and is not retried; a read fault is a
/// plain error and the next start tries again.
pub(super) fn bundle_set_update_prepare(ctx: &HandlerContext<'_>) -> Result<Prepared> {
    let arguments: BundleSetUpdateArguments = ctx.arguments()?;
    if let Err(error) = arguments.validate() {
        clean(ctx.app_root, ctx.request_digest)?;
        return Err(HandlerRefusal::error(
            BUNDLE_SET_UPDATE_ARGUMENTS_INVALID,
            format!("{error:#}"),
        ));
    }
    let node_key = ctx.node.signing_key().public_key();
    let found = match bundle_set_update_stage::read(ctx.app_root, ctx.request_digest, &node_key) {
        Ok(found) => Ok(found),
        Err(StageReadError::Unverified(_)) => Err(()),
        Err(StageReadError::Io(error)) => return Err(error),
    };
    let stage = match check_stage(&arguments, found) {
        Ok(stage) => stage,
        Err((code, detail)) => {
            clean(ctx.app_root, ctx.request_digest)?;
            return Err(HandlerRefusal::error(code, detail));
        }
    };
    let body = &ctx.request;
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        &body.signer_fingerprint,
        &super::envelope::authorized_keys_dir(ctx.app_root),
        ctx.node,
    )?
    .context("the signer holds no grant")?;
    ctx.signed
        .verify_signature(&grant.public_key)
        .context("the request does not verify under the signer's grant key")?;
    let grant_digest = match require_grant_digest(body) {
        Ok(digest) => digest,
        Err(refusal) => {
            clean(ctx.app_root, ctx.request_digest)?;
            return Err(refusal);
        }
    };
    let Some(position) = grant_position(ctx.app_root, &node_key, grant_digest)? else {
        clean(ctx.app_root, ctx.request_digest)?;
        return Err(HandlerRefusal::error(
            BUNDLE_SET_UPDATE_GRANT_UNRECORDED,
            "the signer's grant digest is not in the authority log",
        ));
    };
    let signer_public_key = grant.public_key.to_tagged_string();
    let apply = ctx
        .host
        .prepare_bundle_set_update(BundleSetUpdatePrepare {
            app_root: ctx.app_root,
            state_lock: ctx.state_lock,
            node: ctx.node,
            request: ctx.signed,
            request_digest: ctx.request_digest,
            signer_public_key: &signer_public_key,
            grant_position: position,
            arguments: &arguments,
            stage: &stage,
        })
        .inspect_err(|error| {
            // A refusal made by the host's checks ends the request like any
            // other; its stage goes with it.
            if error.downcast_ref::<HandlerRefusal>().is_some() {
                let _ = clean(ctx.app_root, ctx.request_digest);
            }
        })?;
    let prepared = BundleSetUpdatePrepared {
        schema: PREPARED_SCHEMA.to_owned(),
        request_digest: ctx.request_digest.to_owned(),
        signer_fingerprint: body.signer_fingerprint.clone(),
        apply,
    };
    let prepared_digest =
        bundle_set_update_prepared::write(ctx.app_root, ctx.node.signing_key(), &prepared)?;
    Ok(Prepared {
        discarded_grant_digests: Vec::new(),
        receipt_result: Some(applied_update::prepared_result(
            prepared.successor_completion_digest(),
            &prepared_digest,
            &arguments.expected_bundle_set,
        )),
        signer_public_key: Some(signer_public_key),
    })
}

/// The journal is the one the prepared record asked for.
fn journal_matches(
    journal: &ryeos_app::bundle_set_transaction::BundleSetJournal,
    apply: &ryeos_app::bundle_set_transaction::StoppedBundleSetApplyRequest,
) -> Result<()> {
    ensure!(
        journal.selection_hash == apply.selection_hash
            && journal.new_installed_set_digest == apply.new_installed_set_digest
            && journal.old_catalog_high_water == apply.old_catalog_high_water
            && journal.new_catalog_high_water == apply.new_catalog_high_water
            && journal.catalog_rollback == apply.catalog_rollback
            && journal.actions.len() == apply.actions.len(),
        "the transaction journal differs from the prepared record"
    );
    for (journal_action, admitted) in journal.actions.iter().zip(&apply.actions) {
        ensure!(
            journal_action.bundle_name == admitted.bundle_name
                && journal_action.kind == admitted.kind
                && journal_action.old_tree_digest == admitted.old_tree_digest
                && journal_action.new_tree_digest == admitted.new_tree_digest
                && journal_action.old_registration_digest == admitted.old_registration_digest
                && journal_action.new_registration_digest == admitted.new_registration_digest,
            "the transaction journal's action differs from the prepared record"
        );
    }
    Ok(())
}

/// What the effect does about the record on disk, given the completion that
/// is the head now. A start that died after the completion was written finds
/// the head already the successor: the journal's own recovery finished the
/// transaction before the effect ran, so the effect applies nothing and only
/// cleans up.
#[derive(Debug, PartialEq, Eq)]
enum EffectStep {
    Apply,
    AlreadyApplied,
}

fn effect_step(
    head: Option<&str>,
    named_prepared: &str,
    named_successor: &str,
    on_disk: Option<(Result<String>, &str)>,
) -> Result<EffectStep> {
    let landed = head == Some(named_successor);
    let Some((digest, successor)) = on_disk else {
        // The record was removed by an earlier run that finished the update.
        ensure!(
            landed,
            "the prepared record is gone and the completion the receipt names is not the head"
        );
        return Ok(EffectStep::AlreadyApplied);
    };
    ensure!(
        digest? == named_prepared,
        "the prepared record on disk is not the one the receipt names"
    );
    ensure!(
        successor == named_successor,
        "the prepared record's successor is not the one the receipt names"
    );
    Ok(if landed {
        EffectStep::AlreadyApplied
    } else {
        EffectStep::Apply
    })
}

/// Why an update ends `abandoned`. Closed: a new cause is a new variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AbandonReason {
    PreparedSourcesMissing,
    PreparedSourcesDigestMismatch,
}

impl AbandonReason {
    fn code(self) -> &'static str {
        match self {
            Self::PreparedSourcesMissing => "prepared_sources_missing",
            Self::PreparedSourcesDigestMismatch => "prepared_sources_digest_mismatch",
        }
    }
}

/// Most paths an abandoned outcome lists.
const MAX_ABANDONED_PATHS: usize = 64;

/// The prepared sources the record names, checked before an apply that needs
/// them: each is present and has the digest the record's action committed to.
/// On failure, the reason and the offending paths relative to the app root.
fn check_prepared_sources(
    app_root: &std::path::Path,
    apply: &ryeos_app::bundle_set_transaction::StoppedBundleSetApplyRequest,
) -> std::result::Result<(), (AbandonReason, Vec<String>)> {
    let relative = |path: &std::path::Path| {
        path.strip_prefix(app_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/")
    };
    let mut missing = Vec::new();
    let mut wrong = Vec::new();
    for action in &apply.actions {
        if let Some(path) = &action.new_tree_source {
            match ryeos_app::bundle_transaction::tree_digest(path) {
                Ok(digest) if Some(&digest) == action.new_tree_digest.as_ref() => {}
                _ if !path.exists() => missing.push(relative(path)),
                _ => wrong.push(relative(path)),
            }
        }
        if let Some(path) = &action.new_registration_source {
            match lillux::read_regular_file_bounded_no_follow(path, 256 * 1024) {
                Ok(bytes)
                    if Some(&lillux::sha256_hex(&bytes))
                        == action.new_registration_digest.as_ref() => {}
                _ if !path.exists() => missing.push(relative(path)),
                _ => wrong.push(relative(path)),
            }
        }
    }
    if !missing.is_empty() {
        return Err((AbandonReason::PreparedSourcesMissing, missing));
    }
    if !wrong.is_empty() {
        return Err((AbandonReason::PreparedSourcesDigestMismatch, wrong));
    }
    Ok(())
}

/// The update's terminal outcome when its prepared sources are gone or wrong:
/// the old set is live, nothing is retried, and a new request is needed.
fn abandoned(
    ctx: &HandlerContext<'_>,
    reason: AbandonReason,
    mut paths: Vec<String>,
    named_prepared: &str,
    named_successor: &str,
    live_set: &str,
    head: Option<&str>,
) -> Result<Value> {
    let truncated = paths.len() > MAX_ABANDONED_PATHS;
    paths.truncate(MAX_ABANDONED_PATHS);
    let record = BundleSetUpdateOutcome {
        schema: OUTCOME_SCHEMA.to_owned(),
        request_digest: ctx.request_digest.to_owned(),
        outcome: "abandoned".to_owned(),
        reason: reason.code().to_owned(),
        prepared_digest: named_prepared.to_owned(),
        successor_completion_digest: named_successor.to_owned(),
        restored_completion_digest: head.map(str::to_owned),
        live_bundle_set_digest: live_set.to_owned(),
        missing: paths,
        missing_truncated: truncated,
    };
    bundle_set_update_outcome::write(ctx.app_root, ctx.node.signing_key(), &record)?;
    finish_abandoned(ctx, &record)
}

/// Report an abandoned update and clean up its stage and prepared record.
/// Run by the effect that decided it and again by any later start that finds
/// the record, so it is the same each time and applies nothing.
fn finish_abandoned(ctx: &HandlerContext<'_>, record: &BundleSetUpdateOutcome) -> Result<Value> {
    eprintln!(
        "bundle-set update {} abandoned: {}; old set {} is live; send a new update to apply it",
        ctx.request_digest, record.reason, record.live_bundle_set_digest
    );
    clean(ctx.app_root, ctx.request_digest)?;
    Ok(record.result())
}

/// The outcome record a start already wrote for this request, if any. One
/// that names another prepared record than the receipt's is refused, never
/// overwritten.
fn recorded_outcome(
    ctx: &HandlerContext<'_>,
    named_prepared: &str,
) -> Result<Option<BundleSetUpdateOutcome>> {
    let node_key = ctx.node.signing_key().public_key();
    let Some(record) =
        bundle_set_update_outcome::read(ctx.app_root, ctx.request_digest, &node_key)?
    else {
        return Ok(None);
    };
    outcome_matches_receipt(&record, named_prepared)?;
    Ok(Some(record))
}

/// An outcome record stands for the receipt only when it names the prepared
/// record that receipt names; any other is refused, never overwritten.
fn outcome_matches_receipt(record: &BundleSetUpdateOutcome, named_prepared: &str) -> Result<()> {
    ensure!(
        record.prepared_digest == named_prepared,
        "the outcome record names prepared record {}, not {named_prepared}, which the receipt names",
        record.prepared_digest
    );
    Ok(())
}

/// Apply the prepared record the receipt names, and nothing else. The record
/// is the one `prepare` signed; one that no longer matches the receipt is
/// refused, never overwritten.
pub(super) fn bundle_set_update_effect(ctx: &HandlerContext<'_>) -> Result<Value> {
    let receipt = ctx
        .receipt
        .context("a receipt-first effect runs after its receipt")?;
    let text = |key: &str| {
        receipt
            .body
            .result
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .with_context(|| format!("the receipt does not record `{key}`"))
    };
    let named_prepared = text("prepared_digest")?;
    let named_successor = text("successor_completion_digest")?;
    if let Some(record) = recorded_outcome(ctx, &named_prepared)? {
        return finish_abandoned(ctx, &record);
    }
    let node_key = ctx.node.signing_key().public_key();
    let on_disk_first =
        bundle_set_update_prepared::read(ctx.app_root, ctx.request_digest, &node_key)?;
    if let Some(record) = &on_disk_first {
        // After its own restore the update applies again below from the same
        // record and sources, which stay until the journal closes.
        ryeos_app::bundle_set_transaction::recover_own_transaction(
            ctx.app_root,
            &record.apply.new_completion_hash,
            &crate::init::ChainCompletionPublisher,
        )?;
    }
    let completion_path = ryeos_app::bundle_set_transaction::init_completion_path(ctx.app_root);
    let head =
        lillux::read_optional_regular_file_bounded_no_follow(&completion_path, 8 * 1024 * 1024)?
            .map(|bytes| lillux::sha256_hex(&bytes));
    let on_disk = bundle_set_update_prepared::read(ctx.app_root, ctx.request_digest, &node_key)?;
    let step = effect_step(
        head.as_deref(),
        &named_prepared,
        &named_successor,
        on_disk
            .as_ref()
            .map(|record| (record.digest(), record.successor_completion_digest())),
    )?;
    let Some(prepared) = on_disk else {
        bundle_set_update_stage::remove(ctx.app_root, ctx.request_digest)?;
        bundle_set_update_outcome::remove_all(ctx.app_root)?;
        return Ok(json!({ "outcome": "applied", "note": "an earlier run finished this update" }));
    };
    if step == EffectStep::Apply {
        if let Err((reason, paths)) = check_prepared_sources(ctx.app_root, &prepared.apply) {
            return abandoned(
                ctx,
                reason,
                paths,
                &named_prepared,
                &named_successor,
                &prepared.apply.old_installed_set_digest,
                head.as_deref(),
            );
        }
        crate::bundle_set_apply::apply_stopped_bundle_set_under(
            ctx.app_root,
            ctx.state_lock,
            prepared.apply.clone(),
            |journal| journal_matches(journal, &prepared.apply),
        )?;
    }
    clean(ctx.app_root, ctx.request_digest)?;
    // The applied set makes every abandoned-update record moot.
    bundle_set_update_outcome::remove_all(ctx.app_root)?;
    Ok(json!({
        "outcome": "applied",
        "successor_completion_digest": named_successor,
        "expected_bundle_set": prepared.apply.new_installed_set_digest,
    }))
}

#[cfg(test)]
#[path = "bundle_set_update_op_tests.rs"]
mod tests;
