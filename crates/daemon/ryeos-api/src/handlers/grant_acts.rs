//! A live grant act: the grant file a handler worked out, written with its
//! authority log entry by the act applier, admitted as the caller the
//! service gate judged. The applier judges the call again before anything
//! is written, so a refusal there leaves the file and the log as they were.

use std::sync::Arc;

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::act_applier::{
    Act, ActRefusal, Admission, Applier, FileWrite, LiveHolding, LiveHoldings,
};
use ryeos_node_runtime::authority_log::Envelope;
use ryeos_node_runtime::identity::{GrantExpiry, PrincipalId};
use ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy;
use serde_json::Value;

use crate::handler_error::HandlerError;

/// What the caller holds now, read when the applier judges the act: its
/// identity's live holdings, and its own grant's expiry.
struct CallerHoldings<'a> {
    state: &'a AppState,
    key: &'a str,
}

impl LiveHoldings for CallerHoldings<'_> {
    fn read(&self) -> Result<LiveHolding, String> {
        let (identity, holdings) = super::grant_terms::key_live_holdings(self.state, self.key)
            .map_err(|error| format!("{error:?}"))?;
        let key = self.key.strip_prefix("fp:").unwrap_or(self.key);
        let own = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
            key,
            &self.state.config.authorized_keys_dir,
            &self.state.identity,
        )
        .map_err(|error| format!("{error:#}"))?;
        Ok(LiveHolding {
            identity,
            holdings,
            expires_at: own.and_then(|grant| match grant.expires_at {
                GrantExpiry::At(at) => Some(at),
                GrantExpiry::None => None,
            }),
        })
    }
}

/// One grant file a live act writes: the grant of `fingerprint`, its new
/// bytes, and the digest the file holds now (none: it must not exist).
pub(crate) struct GrantWrite {
    pub fingerprint: String,
    pub bytes: Vec<u8>,
    pub replaces: Option<String>,
}

/// A grant's expiry as an act records it: the Unix second it lapses, or
/// null when it does not.
pub(crate) fn expiry_value(expiry: GrantExpiry) -> Value {
    match expiry {
        GrantExpiry::At(at) => Value::from(at),
        GrantExpiry::None => Value::Null,
    }
}

/// Apply the live act of `kind` by the caller of `ctx`: `act` is what it did
/// as the entry records it, and `write` the grant file it changes. The
/// applier adds the call's request digest and `via`.
pub(crate) async fn apply(
    state: &Arc<AppState>,
    ctx: &HandlerContext,
    kind: &'static str,
    subject: Option<PrincipalId>,
    act: Value,
    write: GrantWrite,
) -> Result<Envelope, HandlerError> {
    // The act takes the node's authority-act lock and syncs the log, both
    // blocking, so it runs on a blocking thread, not an async worker.
    let state = Arc::clone(state);
    let ctx = ctx.clone();
    tokio::task::spawn_blocking(move || apply_blocking(&state, &ctx, kind, subject, act, write))
        .await
        .map_err(|error| HandlerError::Internal(format!("the grant act task panicked: {error}")))?
}

fn apply_blocking(
    state: &AppState,
    ctx: &HandlerContext,
    kind: &str,
    subject: Option<PrincipalId>,
    act: Value,
    write: GrantWrite,
) -> Result<Envelope, HandlerError> {
    let target = grant_target(state, &write.fingerprint)?;
    let actor = actor_of(ctx)?;
    let mut envelopes = apply_acts(
        state,
        ctx,
        vec![Act {
            kind: kind.to_owned(),
            actor,
            subject,
            act,
            writes: vec![FileWrite::put(target, write.bytes, write.replaces)],
        }],
    )?;
    Ok(envelopes.remove(0))
}

/// One withdrawal of a live revoke: what the entry records, and the files it
/// changes (the tombstone first, then the grant file's removal), as planned.
pub(crate) struct WithdrawalWrite {
    pub subject: Option<PrincipalId>,
    pub act: Value,
    /// The ledger files the withdrawal puts (the tombstone, then the key's
    /// index entry), each with the digest there now.
    pub ledger: Vec<(std::path::PathBuf, Vec<u8>, Option<String>)>,
    pub grant_file: Option<(std::path::PathBuf, String)>,
}

/// Apply a revoke's withdrawals by the caller of `ctx`, each its own
/// `grant_withdraw` act, judged once. A withdrawal that was finished already
/// writes nothing.
pub(crate) fn apply_withdrawals(
    state: &AppState,
    ctx: &HandlerContext,
    withdrawals: Vec<WithdrawalWrite>,
) -> Result<Vec<Envelope>, HandlerError> {
    let actor = actor_of(ctx)?;
    let relative = |path: &std::path::Path| {
        path.strip_prefix(&state.config.app_root)
            .map(std::path::Path::to_path_buf)
            .map_err(|_| {
                HandlerError::Internal(format!(
                    "{} is not under the app root, so it cannot be written as an authority act",
                    path.display()
                ))
            })
    };
    let mut acts = Vec::new();
    for withdrawal in withdrawals {
        let mut writes = Vec::new();
        for (path, signed, replaces) in withdrawal.ledger {
            writes.push(FileWrite::put(relative(&path)?, signed, replaces));
        }
        if let Some((path, digest)) = withdrawal.grant_file {
            writes.push(FileWrite::remove(relative(&path)?, digest));
        }
        if writes.is_empty() {
            continue;
        }
        acts.push(Act {
            kind: ryeos_node_runtime::act_applier::GRANT_WITHDRAW_KIND.to_owned(),
            actor: actor.clone(),
            subject: withdrawal.subject,
            act: withdrawal.act,
            writes,
        });
    }
    apply_acts(state, ctx, acts)
}

/// The path a grant file is written at, relative to the app root.
pub(super) fn grant_target(
    state: &AppState,
    fingerprint: &str,
) -> Result<std::path::PathBuf, HandlerError> {
    let app_root = &state.config.app_root;
    let auth_dir = &state.config.authorized_keys_dir;
    auth_dir
        .strip_prefix(app_root)
        .map(|relative| relative.join(format!("{fingerprint}.toml")))
        .map_err(|_| {
            HandlerError::Internal(format!(
                "the authorized keys directory {} is not under the app root, so its grants \
                 cannot be written as authority acts",
                auth_dir.display()
            ))
        })
}

/// The identity the gate judged the call as.
fn actor_of(ctx: &HandlerContext) -> Result<PrincipalId, HandlerError> {
    ctx.grant_at_gate()
        .identity
        .ok_or_else(|| HandlerError::Structured {
            code: "capability_missing".to_owned(),
            status: 403,
            body: serde_json::json!({
                "error": "the caller has no identity to act as",
                "error_code": "capability_missing",
            }),
        })
}

/// Judge the caller once, then apply `acts` in order.
pub(super) fn apply_acts(
    state: &AppState,
    ctx: &HandlerContext,
    acts: Vec<Act>,
) -> Result<Vec<Envelope>, HandlerError> {
    let holdings = CallerHoldings {
        state,
        key: &ctx.fingerprint,
    };
    let admission = Admission::Live(ryeos_app::live_act::live_act(
        ctx,
        &state.config.authorized_keys_dir,
        &holdings,
    ));
    run(state, admission, acts)
}

/// Apply `acts` under `admission` with the node's own write context.
pub(super) fn run(
    state: &AppState,
    admission: Admission<'_>,
    acts: Vec<Act>,
) -> Result<Vec<Envelope>, HandlerError> {
    // An act carries the window the log's head already states, so it needs
    // the node's retention only to start a log.
    let retention = state
        .node_policy
        .require::<AuthorityLogPolicy>()
        .ok()
        .map(AuthorityLogPolicy::retention);
    Applier {
        authorized_keys_dir: Some(&state.config.authorized_keys_dir),
        app_root: &state.config.app_root,
        held: state.controller_lifetime.as_ref(),
        node_key: state.identity.signing_key(),
        retention: retention.as_ref(),
        now: lillux::time::unix_secs_now(),
    }
    .apply_each(admission, acts)
    .map_err(refusal)
    .inspect(|_| {
        // A committed act may narrow or restore what running owners hold:
        // the recovery pass judges every running thread again (stopping it
        // at once under `at_once`) and every parked run (resuming it once
        // its owner holds its step).
        ryeos_app::recovery_nudge::nudge();
    })
}

/// A refusal of the applier, as the handler answers it.
fn refusal(refusal: ActRefusal) -> HandlerError {
    match refusal {
        ActRefusal::Refused {
            code: ryeos_node_runtime::act_applier::TOKEN_INVALID_CODE,
            ..
        } => super::admission_claim::invalid_token_refusal(),
        ActRefusal::Refused { code, detail } => {
            let status = match code {
                "grant_changed_since_gate"
                | "admission_claim_minter_changed"
                | ryeos_node_runtime::act_applier::LAST_HOLDER_CODE
                | ryeos_node_runtime::act_applier::SEAL_NOT_NEEDED_CODE => 409,
                "authority_unavailable"
                | ryeos_node_runtime::act_applier::POLICY_UNAVAILABLE_CODE
                | ryeos_node_runtime::act_applier::HOLDERS_UNAVAILABLE_CODE => 503,
                _ => 403,
            };
            HandlerError::Structured {
                code: code.to_owned(),
                status,
                body: serde_json::json!({ "error": detail, "error_code": code }),
            }
        }
        ActRefusal::Failed(error) if format!("{error:#}").contains("authority_act_stale") => {
            HandlerError::Conflict(format!(
                "the grant changed while the act was worked out; nothing was written: {error:#}"
            ))
        }
        other => HandlerError::Internal(format!("{other}")),
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::*;

    fn answered(code: &'static str) -> (String, u16) {
        match refusal(ActRefusal::Refused {
            code,
            detail: "cause".to_owned(),
        }) {
            HandlerError::Structured { code, status, .. } => (code, status),
            other => panic!("expected a typed refusal, got {other:?}"),
        }
    }

    #[test]
    fn an_unreadable_minter_answers_the_typed_503() {
        assert_eq!(
            answered("authority_unavailable"),
            ("authority_unavailable".to_owned(), 503)
        );
    }

    #[test]
    fn a_minter_that_changed_while_the_claim_was_worked_out_answers_409() {
        assert_eq!(
            answered("admission_claim_minter_changed"),
            ("admission_claim_minter_changed".to_owned(), 409)
        );
    }
}
