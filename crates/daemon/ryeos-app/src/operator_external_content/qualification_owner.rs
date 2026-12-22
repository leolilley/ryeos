//! The key that owns a published qualification, read from the qualification's
//! own node-signed attestation. The service gate judges a call that names the
//! qualification at the identity this key acts for, and the handler loads the
//! qualification under the same key, so no request field chooses whose
//! qualification is read.

use ryeos_state::external_content::products::qualification::ProductQualificationEvidence;
use ryeos_state::external_content::qualification_evidence::ContentQualificationEvidence;

use crate::state::AppState;
use ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy;

/// The owner key of the content or product qualification `hash` names, as
/// `fp:`+hex, or `None` when the hash names no qualification this node signed.
pub fn qualification_owner_key(state: &AppState, hash: &str) -> anyhow::Result<Option<String>> {
    if !lillux::valid_hash(hash) {
        return Ok(None);
    }
    let limits = state
        .node_policy
        .require::<NodeObjectClosurePolicy>()?
        .closure_limits()?;
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let Some(value) =
        ryeos_state::external_content::products::publication::load_product_attestation_value(
            &authority, hash, limits, &guard,
        )?
    else {
        return Ok(None);
    };
    let Ok(attestation) = ryeos_state::Attestation::from_value(&value) else {
        return Ok(None);
    };
    // A qualification another node signed is not a record of this node's;
    // its owner comes from the testimony this node accepted.
    if attestation
        .verify_with_key(state.identity.verifying_key())
        .is_err()
    {
        return Ok(None);
    }
    if let Ok(evidence) = ProductQualificationEvidence::from_attestation(&attestation) {
        return Ok(Some(evidence.product_coordinate.owner_principal));
    }
    if let Ok(evidence) = ContentQualificationEvidence::from_attestation(&attestation) {
        let owner = evidence.purpose.owner_fingerprint;
        return Ok(Some(match owner.strip_prefix("fp:") {
            Some(_) => owner,
            None => format!("fp:{owner}"),
        }));
    }
    Ok(None)
}
