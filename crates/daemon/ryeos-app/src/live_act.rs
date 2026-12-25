//! A live authority act's admission, made from the record the service gate
//! left on the call's context: the grant it judged, its proof, whether the
//! call is a fresh act, the signed request's digest and the digest of the
//! caller's grant file the gate read. Handlers take the admission from here,
//! so none states those facts itself.

use std::path::Path;

use ryeos_node_runtime::act_applier::{LiveAct, LiveHoldings};

use crate::handler_context::HandlerContext;

/// The admission of a live act by the caller of `context`, whose grant
/// files are under `authorized_keys_dir`; `holdings` reads what the caller
/// holds now when the applier judges the act.
pub fn live_act<'a>(
    context: &HandlerContext,
    authorized_keys_dir: &Path,
    holdings: &'a dyn LiveHoldings,
) -> LiveAct<'a> {
    // Only a caller named by a canonical key fingerprint has a grant file;
    // any other spelling has none, and the act is refused for it.
    let key = crate::operator_authority::canonical_key_fingerprint(&context.fingerprint).ok();
    let grant_file =
        key.zip(context.authenticated_grant_authority.as_ref())
            .map(|(key, authority)| {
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
