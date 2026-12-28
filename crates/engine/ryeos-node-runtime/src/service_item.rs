//! A service item's declared capabilities, read from the node's installed
//! bundles the way the role reader reads a role: resolved over the
//! node-config root and the registered bundles, its signer judged against
//! the node's registry. Only a bundle's item counts; one in the node's own
//! space or a project is refused, and a service no installed bundle
//! provides declares nothing.

use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::contracts::{ItemSpace, TrustClass};
use ryeos_engine::item_resolution::{ResolutionRoots, resolve_item_full};
use ryeos_engine::kind_registry::KindRegistry;
use ryeos_engine::trust::{SignerContext, TrustStore, verify_item_signature};

const SERVICE_KIND: &str = "service";

/// The `required_caps` of the signed service item `service_ref`.
pub(crate) fn bundle_required_caps(
    kinds: &KindRegistry,
    roots: &ResolutionRoots,
    trust: &TrustStore,
    service_ref: &str,
) -> Result<Vec<String>, String> {
    let fail = |reason: String| format!("{service_ref}: {reason}");
    let schema = kinds
        .get(SERVICE_KIND)
        .ok_or_else(|| fail("the service kind is not registered".to_owned()))?;
    let reference = CanonicalRef::parse(service_ref).map_err(|error| fail(error.to_string()))?;
    let resolved = match resolve_item_full(roots, schema, &reference) {
        Ok(resolved) => resolved,
        // No installed bundle provides the service, so no call can reach it.
        Err(ryeos_engine::error::EngineError::ItemNotFound { .. }) => return Ok(Vec::new()),
        Err(error) => return Err(fail(error.to_string())),
    };
    if resolved.winner_space != ItemSpace::Bundle {
        return Err(fail(format!(
            "resolves to {}, outside the installed bundles",
            resolved.winner_path.display()
        )));
    }
    let bytes = lillux::read_regular_file_bounded_no_follow(
        &resolved.winner_path,
        ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
    )
    .map_err(|error| fail(format!("{error:#}")))?;
    let content = String::from_utf8(bytes).map_err(|error| fail(format!("not UTF-8: {error}")))?;
    let envelope = schema
        .spec_for(&resolved.matched_ext)
        .map(|spec| spec.signature.clone())
        .ok_or_else(|| fail(format!("no format for {}", resolved.matched_ext)))?;
    let header = ryeos_engine::item_resolution::parse_signature_header(&content, &envelope)
        .ok_or_else(|| fail("it is not signed".to_owned()))?;
    let context = SignerContext::new(resolved.winner_space, SERVICE_KIND, roots.signer_project());
    let (class, _) = verify_item_signature(&content, &header, &envelope, trust, &context)
        .map_err(|error| fail(error.to_string()))?;
    if class != TrustClass::Trusted {
        return Err(fail(format!(
            "its signer is {class:?} for kind service here"
        )));
    }
    let body = lillux::signature::strip_signature_lines_with_envelope(
        &content,
        &envelope.prefix,
        envelope.suffix.as_deref(),
    );
    let body: serde_yaml::Value =
        serde_yaml::from_str(&body).map_err(|error| fail(error.to_string()))?;
    let caps = body
        .get("required_caps")
        .and_then(serde_yaml::Value::as_sequence)
        .ok_or_else(|| fail("it declares no required_caps".to_owned()))?;
    caps.iter()
        .map(|cap| {
            cap.as_str()
                .map(str::to_owned)
                .ok_or_else(|| fail("a required capability is not a string".to_owned()))
        })
        .collect()
}
