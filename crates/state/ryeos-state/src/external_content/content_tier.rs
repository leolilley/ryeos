//! The ordinary tier's typed refusal. A node's policy holds an ordinary file,
//! aggregate and manifest to `content_tier` where content first arrives;
//! a re-read judges only the format's ceiling, so a manifest stored under a
//! figure the owner later lowers still reads.

use crate::objects::ExternalContentManifestObject;

/// The policy field the manifest refusal names.
pub const CONTENT_TIER_MAX_MANIFEST_BYTES_FIELD: &str = "content_tier.max_manifest_bytes";
pub const CONTENT_TIER_MAX_FILE_BYTES_FIELD: &str = "content_tier.max_file_bytes";
pub const CONTENT_TIER_MAX_TOTAL_BYTES_FIELD: &str = "content_tier.max_total_bytes";

/// A file, an aggregate or a manifest over the ordinary-tier figure the node
/// admitted, naming the policy field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentTierBoundExceeded {
    pub field: &'static str,
    pub observed: u64,
    pub bound: u64,
}

impl ContentTierBoundExceeded {
    pub fn in_chain(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for ContentTierBoundExceeded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let subject = match self.field {
            CONTENT_TIER_MAX_MANIFEST_BYTES_FIELD => "external content manifest is",
            CONTENT_TIER_MAX_TOTAL_BYTES_FIELD => "external content reaches",
            _ => "external content file is",
        };
        write!(
            formatter,
            "{subject} {} bytes; the admitted bound is {} ({})",
            self.observed, self.bound, self.field
        )
    }
}

impl std::error::Error for ContentTierBoundExceeded {}

/// Refuse an ordinary manifest whose canonical bytes, the bytes the CAS
/// stores, are over `max_manifest_bytes`.
pub fn ensure_manifest_within(
    manifest: &ExternalContentManifestObject,
    max_manifest_bytes: u64,
) -> anyhow::Result<()> {
    let observed = lillux::canonical_json(&serde_json::to_value(manifest)?)?.len() as u64;
    if observed > max_manifest_bytes {
        return Err(ContentTierBoundExceeded {
            field: CONTENT_TIER_MAX_MANIFEST_BYTES_FIELD,
            observed,
            bound: max_manifest_bytes,
        }
        .into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "content_tier_tests.rs"]
mod tests;
