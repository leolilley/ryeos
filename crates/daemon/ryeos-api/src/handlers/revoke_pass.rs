//! A live revoke's withdrawals, planned and applied until nothing is left.
//!
//! The plan reads the grant files, and a grant, enrolment or renewal can land
//! between the plan and the apply. So a pass that writes is followed by
//! another plan: once the key's tombstone and removal are written, no new
//! grant can be judged under it, and a plan that finds nothing to write is
//! the end. A pass whose file changed under it (`authority_act_stale`) is
//! planned again, so a call that raced a renewal converges instead of
//! failing halfway.

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::{AuthorizedKeyRevokeError, RevokedAuthorizedKey};
use serde_json::Value;

use super::grant_acts::{WithdrawalWrite, apply_withdrawals};
use crate::handler_error::HandlerError;

/// The most passes one revoke makes. Each pass that writes withdraws at
/// least one grant, so a node that keeps admitting grants under a key whose
/// tombstone is written never ends here, and one that does is refused.
const MAX_PASSES: usize = 16;

/// What a revoke withdraws.
pub(super) struct Revocation<'a> {
    pub fingerprint: &'a str,
    pub reason: &'a str,
    pub revoked_by: &'a str,
    pub keep_delegates: bool,
    pub protected: &'a [String],
    /// The caller asks to seal the node: the named grant's act carries
    /// `seal: true`, and is admitted if it leaves a power with no holder on a
    /// node whose policy allows that.
    pub seal: bool,
}

/// Withdraw `revocation` and everything that depends on it, as the caller's
/// acts. `after_plan` is told the pass number after each plan and before its
/// apply.
pub(super) fn withdraw_all(
    state: &AppState,
    ctx: &HandlerContext,
    revocation: &Revocation<'_>,
    mut after_plan: impl FnMut(usize),
) -> Result<Vec<RevokedAuthorizedKey>, HandlerError> {
    let mut receipts: Vec<RevokedAuthorizedKey> = Vec::new();
    for pass in 0..MAX_PASSES {
        let planned = ryeos_node_runtime::identity::plan_revocation_withdrawals(
            &state.config.authorized_keys_dir,
            revocation.fingerprint,
            revocation.reason,
            revocation.revoked_by,
            revocation.keep_delegates,
            revocation.protected,
            &state.identity,
        )
        .map_err(
            |error| match error.downcast_ref::<AuthorizedKeyRevokeError>() {
                Some(refusal) => super::grant_terms::revocation_refusal(refusal),
                None => HandlerError::Internal(format!("{error:#}")),
            },
        )?;
        let writes = planned
            .iter()
            .any(|withdrawal| withdrawal.tombstone.is_some() || withdrawal.grant_file.is_some());
        for withdrawal in &planned {
            let receipt = &withdrawal.receipt;
            match receipts
                .iter_mut()
                .find(|known| known.fingerprint == receipt.fingerprint)
            {
                // What this call withdrew is not "already revoked" because a
                // later pass found it done.
                Some(known) if known.already_revoked && !receipt.already_revoked => {
                    *known = receipt.clone();
                }
                Some(_) => {}
                None => receipts.push(receipt.clone()),
            }
        }
        after_plan(pass);
        if !writes {
            return Ok(receipts);
        }
        let withdrawals = planned
            .iter()
            .map(|withdrawal| {
                let receipt = &withdrawal.receipt;
                let mut act = serde_json::json!({
                    "service": "identity/revoke-key",
                    "key": format!("fp:{}", receipt.fingerprint),
                    "grant_digest": receipt.grant_digest,
                    "cascaded_from": receipt
                        .cascaded_from
                        .as_ref()
                        .map(|fp| format!("fp:{fp}")),
                });
                if revocation.seal && receipt.cascaded_from.is_none() {
                    act[ryeos_node_runtime::act_applier::SEAL_FIELD] = Value::Bool(true);
                }
                WithdrawalWrite {
                    subject: super::grant_terms::identity_of(state, &receipt.fingerprint).ok(),
                    act,
                    ledger: withdrawal
                        .tombstone
                        .as_ref()
                        .map(ryeos_node_runtime::grant_revocation::PlannedTombstone::puts)
                        .unwrap_or_default(),
                    grant_file: withdrawal.grant_file.clone(),
                }
            })
            .collect();
        match apply_withdrawals(state, ctx, withdrawals) {
            Ok(_) => {}
            // A file changed after it was planned: plan again.
            Err(HandlerError::Conflict(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Err(HandlerError::Internal(format!(
        "the revocation of {} did not settle in {MAX_PASSES} passes; grants kept arriving under \
         it. Run it again",
        revocation.fingerprint
    )))
}
