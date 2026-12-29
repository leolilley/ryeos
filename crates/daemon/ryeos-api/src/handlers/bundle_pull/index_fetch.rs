//! The registry's signed index, fetched and verified: the steps the pull's
//! registry form and the read of the index share, up to but not including the
//! high-water comparison, which the pull advances and the read only checks.

use ryeos_engine::trust::ServedIndex;

use super::{
    MAX_INDEX_BYTES, PublicHttp, PublicKeyDoc, PullRefusal, coded, fetch_node_key, index_refusal,
    parse_origin, registry_refusal,
};
use crate::handler_error::{HandlerError, HandlerResult};
use crate::registry_pin::RegistryPin;
use ryeos_app::state::AppState;

/// The one code for "the registry did not answer": the node, its key or its
/// index could not be fetched. Anything the registry did answer is judged
/// under the code of what was wrong with it.
pub(crate) const REGISTRY_NOT_REACHED: &str = "registry_not_reached";

/// A pulled index whose signature, freshness and key the pin vouches for.
pub(crate) struct VerifiedIndex {
    pub pin: RegistryPin,
    /// `scheme://host[:port]` of the pinned registry.
    pub origin: String,
    pub key_doc: PublicKeyDoc,
    pub index: ServedIndex,
    /// Digest of the index's entries, which the high-water compares.
    pub digest: String,
}

/// A fetch the registry did not answer names the registry; any other
/// refusal keeps its own code.
fn not_reached(registry: &str, refusal: PullRefusal) -> HandlerError {
    match refusal {
        PullRefusal::FetchFailed(text) => coded(
            REGISTRY_NOT_REACHED,
            502,
            format!("the registry `{registry}` did not answer: {text}"),
        ),
        other => other.into_handler_error(),
    }
}

/// Load the pin of `registry`, fetch its node key and its signed index, and
/// verify the index under the pinned key and its own signed times. Nothing
/// is written.
pub(crate) async fn fetch_verified_index(
    http: &PublicHttp,
    state: &AppState,
    registry: &str,
    allow_internal: bool,
) -> HandlerResult<VerifiedIndex> {
    let refuse = PullRefusal::into_handler_error;
    let app_root = &state.config.app_root;
    let pin =
        crate::registry_pin::load_registry_pin(app_root, registry).map_err(registry_refusal)?;
    let origin = parse_origin(&pin.url, allow_internal)
        .map_err(refuse)?
        .origin()
        .ascii_serialization();

    // The pinned fingerprint decides which key the index must verify under.
    let (key_doc, node_key) = fetch_node_key(http, &origin, &pin.node_fingerprint)
        .await
        .map_err(|refusal| not_reached(registry, refusal))?;
    let index_url = format!("{origin}/published/index");
    let bytes = http
        .get_bounded(&index_url, MAX_INDEX_BYTES)
        .await
        .map_err(|refusal| not_reached(registry, refusal))?
        .ok_or_else(|| {
            not_reached(
                registry,
                PullRefusal::FetchFailed(format!(
                    "GET {index_url} answered more than {MAX_INDEX_BYTES} bytes"
                )),
            )
        })?;
    let index: ServedIndex = serde_json::from_slice(&bytes).map_err(|error| {
        index_refusal(ryeos_engine::trust::IndexRefusal::Malformed(format!(
            "the index does not parse: {error}"
        )))
    })?;
    // Staleness comes only from the index's own signed times, never from an
    // HTTP header.
    index
        .verify(&node_key, lillux::time::unix_secs_now())
        .map_err(index_refusal)?;
    let digest = index.body.entries_digest().map_err(index_refusal)?;
    Ok(VerifiedIndex {
        pin,
        origin,
        key_doc,
        index,
        digest,
    })
}
