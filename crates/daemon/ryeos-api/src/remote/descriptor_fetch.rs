//! Fetch a node's issued descriptor from its keyless `/published/node` route
//! and verify it against a fingerprint pinned out of band.
//!
//! The fetch carries no identity and keeps nothing: it writes no pin and
//! changes no trust record. A descriptor read this way is advice until the
//! operator pins it with `remote pin`.

use super::descriptor::{RemoteDescriptor, RemoteDescriptorError, descriptor_id};
use crate::handlers::bundle_pull::{PublicHttp, PullRefusal, parse_target};

/// Most bytes a descriptor document may have.
const MAX_DESCRIPTOR_BYTES: u64 = 64 * 1024;

/// A placeholder publication id, used only so the shared origin check (https,
/// or http to loopback; no credentials, query or fragment; the egress rules)
/// judges the URL exactly as a publication pull does.
const ORIGIN_CHECK_ID: &str = "00000000000000000000000000000000";

/// What a fetch returned: the verified descriptor, its signed text and its
/// content-hash identity.
#[derive(Debug)]
pub struct FetchedDescriptor {
    pub descriptor: RemoteDescriptor,
    pub yaml: String,
    pub descriptor_id: String,
}

/// Why a fetch was refused.
#[derive(Debug)]
pub enum DescriptorFetchError {
    /// The URL, the network or the answer was refused before a document was read.
    Fetch(PullRefusal),
    /// The document did not verify, or is not the pinned node's.
    Descriptor(RemoteDescriptorError),
}

/// The node origin a URL names, judged by the publication pull's origin rules.
/// The URL must be the origin alone (no path).
pub fn node_origin(raw: &str, allow_internal: bool) -> Result<String, PullRefusal> {
    let trimmed = raw.trim_end_matches('/');
    let target = parse_target(
        &format!("{trimmed}/published/{ORIGIN_CHECK_ID}"),
        allow_internal,
    )?;
    if target.origin != trimmed {
        return Err(PullRefusal::Malformed(
            "the URL must be a node origin such as https://host, with no path".into(),
        ));
    }
    Ok(target.origin)
}

/// GET `<origin>/published/node`, verify its signature under the node key it
/// pins, and require that key's fingerprint to be `expected`. Nothing is kept.
pub async fn fetch_descriptor(
    url: &str,
    expected_fingerprint: &str,
    allow_internal: bool,
) -> Result<FetchedDescriptor, DescriptorFetchError> {
    let origin = node_origin(url, allow_internal).map_err(DescriptorFetchError::Fetch)?;
    let http = PublicHttp::new(allow_internal).map_err(DescriptorFetchError::Fetch)?;
    let route = format!("{origin}/published/node");
    let bytes = http
        .get_bounded(&route, MAX_DESCRIPTOR_BYTES)
        .await
        .map_err(DescriptorFetchError::Fetch)?
        .ok_or_else(|| {
            DescriptorFetchError::Fetch(PullRefusal::FetchFailed(format!(
                "GET {route} answered more than {MAX_DESCRIPTOR_BYTES} bytes"
            )))
        })?;
    let yaml = String::from_utf8(bytes).map_err(|_| {
        DescriptorFetchError::Descriptor(RemoteDescriptorError::Malformed(
            "the document is not UTF-8".into(),
        ))
    })?;
    let descriptor = RemoteDescriptor::parse_signed_pinned(&yaml, expected_fingerprint)
        .map_err(DescriptorFetchError::Descriptor)?;
    Ok(FetchedDescriptor {
        descriptor_id: descriptor_id(&yaml),
        descriptor,
        yaml,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_bare_origin_is_a_node_url() {
        assert_eq!(
            node_origin("https://node.example.com/", false).unwrap(),
            "https://node.example.com"
        );
        assert_eq!(
            node_origin("http://127.0.0.1:8080", true).unwrap(),
            "http://127.0.0.1:8080"
        );
        for refused in [
            "https://node.example.com/published/node",
            "https://node.example.com/some/path",
            "http://node.example.com",
            "https://user:pw@node.example.com",
            "https://node.example.com?x=1",
        ] {
            assert!(node_origin(refused, false).is_err(), "{refused}");
        }
    }
}
