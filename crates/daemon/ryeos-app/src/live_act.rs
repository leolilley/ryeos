//! A live authority act's admission, made from the record the service gate
//! left on the call's context: the grant it judged, its proof, whether the
//! call is a fresh act, the signed request's digest and the digest of the
//! caller's grant file the gate read. Handlers take the admission from here,
//! so none states those facts itself.

use std::path::Path;

use ryeos_node_runtime::act_applier::{EnrolmentAct, EnrolmentJudge, LiveAct, LiveHoldings};

use crate::handler_context::HandlerContext;

/// The admission of a live act by the caller of `context`, whose grant
/// files are under `authorized_keys_dir`; `holdings` reads what the caller
/// holds now when the applier judges the act.
pub fn live_act<'a>(
    context: &HandlerContext,
    authorized_keys_dir: &Path,
    holdings: &'a dyn LiveHoldings,
) -> LiveAct<'a> {
    let key = context
        .fingerprint
        .strip_prefix("fp:")
        .unwrap_or(&context.fingerprint);
    let grant_file = context
        .authenticated_grant_authority
        .as_ref()
        .filter(|_| !key.is_empty())
        .map(|authority| {
            (
                authorized_keys_dir.join(format!("{key}.toml")),
                authority.principal_grant_hash.clone(),
            )
        });
    LiveAct::from_gate(
        context.grant_at_gate(),
        context.gate_proof.as_ref(),
        context.fresh_act,
        context.signed_request_digest.clone(),
        grant_file,
        holdings,
    )
}

/// The admission of a self-enrolment by the key that signed the call of
/// `context`; `judge` reads what the node holds about it when the applier
/// judges the act.
pub fn enrolment_act<'a>(
    context: &HandlerContext,
    judge: &'a dyn EnrolmentJudge,
) -> EnrolmentAct<'a> {
    EnrolmentAct::from_gate(
        context.fresh_act,
        context.signed_request_digest.clone(),
        context
            .fingerprint
            .strip_prefix("fp:")
            .unwrap_or(&context.fingerprint)
            .to_owned(),
        judge,
    )
}
