//! The open path of `identity/self-enrol`: a key whose owner the node does not
//! list gets a grant of the role `caller_roles.unknown_key.open` names, when
//! it names one.
//!
//! The grant is written through the act applier, so the authority log holds
//! one [`OPEN_GRANT_KIND`] entry for each. Before writing, the open path
//! counts those entries back from the log's end over the role's window, and
//! once the role's bound is reached it refuses
//! [`OPEN_LIMIT_EXCEEDED`](super::self_enrol::OPEN_LIMIT_EXCEEDED) and writes
//! nothing. The count is read from the log, not kept in memory, so a restart
//! keeps it. The grant expires after the role's lifetime and never renews; a
//! revoked one leaves the key with no grant: its holder is refused
//! `grant_revoked`, and anyone else as a key with no grant is.

use std::sync::Mutex;

use serde_json::Value;

use super::self_enrol::{
    OPEN_EVIDENCE_PREFIX, OPEN_GRANT_KIND, OPEN_LABEL, OPEN_LIMIT_EXCEEDED, Presented, Response,
    not_eligible, recheck_role, refuse, role_content,
};
use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::{AuthorizedBy, GrantExpiry, GrantTerms, WildcardPolicy};
use ryeos_node_runtime::node_policy::sections::self_enrolment::AdmittedRole;
use ryeos_node_runtime::role_gate::OpenGrantBound;

/// The open role, admitted at load, with the bound it states.
#[derive(Debug, Clone)]
pub struct AdmittedOpenRole {
    role: AdmittedRole,
    bound: OpenGrantBound,
}

impl AdmittedOpenRole {
    pub fn new(role: AdmittedRole, bound: OpenGrantBound) -> Self {
        Self { role, bound }
    }

    pub fn role(&self) -> &AdmittedRole {
        &self.role
    }

    pub fn bound(&self) -> OpenGrantBound {
        self.bound
    }
}

/// One open-path grant at a time: the count and the write it permits are one
/// step, so two first contacts never both take the window's last place.
static OPEN_PATH: Mutex<()> = Mutex::new(());

/// How many open-path grants the log holds inside the window that ends at
/// `now`, read back from the log's end and stopping at the first entry older
/// than the window.
pub(crate) fn open_grants_in_window(
    entries: &[ryeos_node_runtime::authority_log::Entry],
    now: u64,
    window_secs: u64,
) -> u64 {
    let since = now.saturating_sub(window_secs);
    entries
        .iter()
        .rev()
        .take_while(|entry| entry.envelope.time > since)
        .filter(|entry| entry.envelope.kind == OPEN_GRANT_KIND)
        .count() as u64
}

fn limit_exceeded(bound: OpenGrantBound) -> HandlerError {
    HandlerError::Structured {
        code: OPEN_LIMIT_EXCEEDED.to_owned(),
        status: 429,
        body: serde_json::json!({
            "error": "this node has given as many first-contact grants as its open role allows in \
                      this window; wait and try again",
            "error_code": OPEN_LIMIT_EXCEEDED,
            "open_grants_per_window": bound.per_window,
            "open_grants_window_secs": bound.window_secs,
        }),
    }
}

/// Write the open role's grant for the presented key, or refuse.
pub(crate) fn grant(
    state: &AppState,
    ctx: &HandlerContext,
    presented: Presented,
    open: &AdmittedOpenRole,
) -> HandlerResult<Value> {
    let now = lillux::time::unix_secs_now();
    recheck_role(state, open.role(), now)?;
    let bound = open.bound();
    let auth_dir = &state.config.authorized_keys_dir;
    let path = auth_dir.join(format!("{}.toml", presented.fingerprint));
    let target = path
        .strip_prefix(&state.config.app_root)
        .map_err(|_| HandlerError::Internal("the grant directory is under the app root".into()))?
        .to_path_buf();

    let _one = OPEN_PATH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // A key that already holds a grant, open or not, gets no second one;
    // saying so would tell a caller which keys hold one.
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err(refuse("the key already holds a grant"));
    }
    let retention = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy>()
        .ok()
        .map(|policy| policy.retention());
    let applier = ryeos_node_runtime::act_applier::Applier {
        authorized_keys_dir: Some(&state.config.authorized_keys_dir),
        app_root: &state.config.app_root,
        held: state.controller_lifetime.as_ref(),
        node_key: state.identity.signing_key(),
        retention: retention.as_ref(),
        now,
    };
    // OPEN_PATH, not the act lock, keeps this count true up to the write:
    // only this path writes open grants, and a trim between the read and
    // the write only drops old entries.
    let entries = applier
        .entries()
        .map_err(|error| HandlerError::Internal(format!("read the authority log: {error:#}")))?;
    if open_grants_in_window(&entries, now, bound.window_secs) >= bound.per_window {
        return Err(limit_exceeded(bound));
    }

    let node = super::grant_terms::node_identity(state)?;
    let generation = state.node_policy.generation_digest().to_owned();
    let terms = GrantTerms {
        expires_at: GrantExpiry::At(now + bound.lifetime_secs),
        authorized_by: AuthorizedBy::principal_request(
            &ctx.fingerprint,
            ctx.signed_request_digest.clone(),
        ),
        issued: ryeos_node_runtime::identity::Issuance::admission(
            node.clone(),
            format!("{OPEN_EVIDENCE_PREFIX}{generation}"),
        ),
    };
    let holder = presented.owner.principal.clone();
    let content = role_content(holder.clone(), OPEN_LABEL, open.role().role());
    let plan = ryeos_node_runtime::identity::plan_authorized_key_reconcile_for_subject(
        auth_dir,
        &presented.fingerprint,
        &presented.public_key_b64,
        &content,
        &lillux::time::iso8601_from_unix_secs(now),
        &terms,
        &state.identity,
        WildcardPolicy::Reject,
        false,
        ryeos_node_runtime::identity::AuthorizedKeySubject::LocalClient,
        false,
    )
    .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    if plan.expected_hash.is_some() {
        return Err(not_eligible());
    }
    applier
        .apply(
            ryeos_node_runtime::act_applier::Admission::OpenContact,
            ryeos_node_runtime::act_applier::Act {
                kind: OPEN_GRANT_KIND.to_owned(),
                actor: node,
                subject: Some(holder.clone()),
                act: serde_json::json!({
                    "path": "unknown_key.open",
                    "role": open.role().role(),
                    "key": format!("fp:{}", presented.fingerprint),
                    "request_digest": ctx.signed_request_digest,
                    "policy_generation": generation,
                }),
                writes: vec![ryeos_node_runtime::act_applier::FileWrite::put(
                    target,
                    plan.signed,
                    None,
                )],
            },
        )
        .map_err(|error| HandlerError::Internal(format!("write the open-path grant: {error}")))?;

    serde_json::to_value(Response {
        fingerprint: presented.fingerprint,
        path: "open",
        role: open.role().role().to_owned(),
        scopes: open.role().capabilities().to_vec(),
        expires_at: terms.expires_at.to_grant_text(),
        owner: holder.to_string(),
        policy_generation: generation,
    })
    .map_err(|error| HandlerError::Internal(error.to_string()))
}

#[cfg(test)]
#[path = "self_enrol_open_tests.rs"]
mod tests;
