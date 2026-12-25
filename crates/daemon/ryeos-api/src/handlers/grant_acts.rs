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
    let app_root = &state.config.app_root;
    let auth_dir = &state.config.authorized_keys_dir;
    let target = auth_dir
        .strip_prefix(app_root)
        .map(|relative| relative.join(format!("{}.toml", write.fingerprint)))
        .map_err(|_| {
            HandlerError::Internal(format!(
                "the authorized keys directory {} is not under the app root, so its grants \
                 cannot be written as authority acts",
                auth_dir.display()
            ))
        })?;
    let actor = ctx
        .grant_at_gate()
        .identity
        .ok_or_else(|| HandlerError::Structured {
            code: "capability_missing".to_owned(),
            status: 403,
            body: serde_json::json!({
                "error": "the caller has no identity to act as",
                "error_code": "capability_missing",
            }),
        })?;
    // An act carries the window the log's head already states, so it needs
    // the node's retention only to start a log.
    let retention = state
        .node_policy
        .require::<AuthorityLogPolicy>()
        .ok()
        .map(AuthorityLogPolicy::retention);
    let holdings = CallerHoldings {
        state,
        key: &ctx.fingerprint,
    };
    let admission = Admission::Live(ryeos_app::live_act::live_act(ctx, auth_dir, &holdings));
    Applier {
        app_root,
        held: state.controller_lifetime.as_ref(),
        node_key: state.identity.signing_key(),
        retention: retention.as_ref(),
        now: lillux::time::unix_secs_now(),
    }
    .apply(
        admission,
        Act {
            kind: kind.to_owned(),
            actor,
            subject,
            act,
            writes: vec![FileWrite::put(target, write.bytes, write.replaces)],
        },
    )
    .map_err(refusal)
}

/// A refusal of the applier, as the handler answers it.
fn refusal(refusal: ActRefusal) -> HandlerError {
    match refusal {
        ActRefusal::Refused { code, detail } => {
            let status = match code {
                "grant_changed_since_gate" => 409,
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
