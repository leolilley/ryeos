//! The daemon's side of the known-public admission judgement: the node's app
//! root, its loaded trust and its policy generation, and the typed refusal a
//! handler returns.
//!
//! The judgement itself lives in `ryeos_node_runtime::known_public_admission`,
//! shared with the offline operations and the CLI.

use ryeos_node_runtime::known_public_admission::{self as judgement, AdmissionSubject};
use ryeos_node_runtime::node_policy::sections::known_public_trust::KnownPublicTrust;

use crate::handler_error::{HandlerError, typed_refusal};
use crate::state::AppState;

/// Refuse admitting `subject` on a node that trusts an Active known-public key
/// and is not a rehearsal node: a 403 carrying
/// `known_public_trust_with_admitted_person`.
pub fn refuse_unless_admissible(
    state: &AppState,
    subject: AdmissionSubject<'_>,
) -> Result<(), HandlerError> {
    judgement::judge(
        &state.config.app_root,
        &state.engine.trust_store,
        KnownPublicTrust::of(&state.node_policy),
        subject,
    )
    .map_err(|refused| typed_refusal(refused.code(), 403, refused.to_string()))
}

/// The line every principal is shown at sign-in and sign-up while the node
/// trusts an Active known-public key.
pub fn trust_notice(state: &AppState) -> Option<&'static str> {
    judgement::trust_notice(&state.engine.trust_store)
}
