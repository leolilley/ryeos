//! `bundle/pull` — fetch and stage a published bundle from a link and two pins.
//!
//! The operator gives a `/published/<id>` URL, the node key fingerprint they
//! trust (`--node`) and the publication record hash they expect (`--expect`).
//! The local daemon fetches, verifies and stages the bundle, exactly as for
//! `remote/bundle-install`. Nothing is installed or registered: a stage takes
//! effect at the next start by a signed operation.
//!
//! The node verified that its active operator signed; the puller verifies the
//! node. Checks run in this order, each with a typed refusal, and no blob is
//! fetched before the last of them passes:
//!
//! 1. the node's `/public-key` answers with the pinned fingerprint, a key that
//!    hashes to it;
//! 2. the served record hashes to `--expect` (and that hash is the recomputed
//!    canonical body hash), names the pinned node, carries a countersignature
//!    that verifies under the node key, and has not passed `not_after`;
//! 3. the served manifest hashes to the record's `manifest_hash` and names the
//!    record's bundle; the record and the manifest each carry a schema this
//!    build knows (an unknown one is `publication_format_unsupported`), and the
//!    countersignature's format is fixed by the domain it is signed under;
//! 4. the manifest's publisher is a signer this node trusts.
//!
//! Then every blob is fetched with one GET, hashed against its manifest entry
//! and materialised into the node's staging area, with a node-signed staging
//! record that names the record hash and pins it was verified against and
//! keeps the verified publication record and manifest beside the tree. The
//! pull never carries, offers
//! or adds trust: an unpinned publisher is refused with the command that pins
//! one.
//!
//! The fetch is public. It uses a plain HTTP client: https only (plain http
//! only to a loopback address), no redirects, connect and total timeouts, a
//! response size bound on every read, and no identity of any kind on the
//! request: no signed-request headers, cookies or key material.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use ryeos_bundle::update::{
    LaneCoordinate, UpdateVerdict, judge_update, refuse_stranding_dependents,
};
use ryeos_engine::trust::{
    IndexEntry, IndexLane, MAX_INDEX_BYTES, MAX_PUBLICATION_MANIFEST_BYTES, NODE_DOMAIN,
    PublicationManifest, PublicationRefusal, PublicationRootKind, ServedIndex, ServedPublication,
    TrustStore, compute_fingerprint, is_publication_id,
};
use ryeos_executor::executor::ServiceAvailability;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::lane_update::{self, Held};
use super::remote_bundle_install::{
    BlobMismatch, BlobSource, BundleExportEntry, BundleExportResponse, StageOrigin,
    precheck_install, stage_entries, validate_export_response,
};
use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// Largest `/public-key` answer read.
const PUBLIC_KEY_MAX_BYTES: u64 = 64 * 1024;
/// Largest refusal body read from a failing answer.
const ERROR_BODY_MAX_BYTES: u64 = 16 * 1024;
/// Largest describe answer read: the manifest's own bound plus the record,
/// countersignature and framing around it.
const DESCRIBE_MAX_BYTES: u64 = MAX_PUBLICATION_MANIFEST_BYTES + 256 * 1024;

// ── Typed refusals ──────────────────────────────────────────────────

/// Why a pull was refused. Every refusal has a stable `publication_*` code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PullRefusal {
    #[error("publication_malformed: {0}")]
    Malformed(String),
    #[error("publication_request_form_invalid: {0}")]
    RequestForm(String),
    #[error(
        "index_entry_differs_from_manifest: {0}. The registry's index is a hint; the fetched \
         and verified documents are the authority, and they disagree with the entry. Nothing \
         was staged"
    )]
    IndexEntryDiffers(String),
    #[error(
        "index_lane_unsupported: the index lists `{name}@{version}` in the {lane} lane; this \
         pull reads only publication entries"
    )]
    IndexLaneUnsupported {
        name: String,
        version: String,
        lane: &'static str,
    },
    #[error("publication_insecure_url: {0}")]
    InsecureUrl(String),
    #[error("publication_fetch_failed: {0}")]
    FetchFailed(String),
    #[error(
        "publication_host_internal: {host} resolves to {address}, an address in a loopback, \
         private, link-local, unique-local, unspecified or metadata range. Nothing was sent. A \
         publication is pulled from a public host; if this node is meant to pull from inside \
         its own network, repeat the pull with allow_internal=true"
    )]
    HostInternal { host: String, address: IpAddr },
    #[error(
        "publication_proxy_unchecked: the request to {host} would go through the proxy \
         {proxy}, which resolves and dials the name itself, so the address it reaches cannot be \
         checked from this node. Nothing was sent. List the host in NO_PROXY to pull directly, \
         or repeat the pull with allow_internal=true to accept an unchecked network position"
    )]
    ProxyUnchecked { host: String, proxy: String },
    #[error("publication_node_mismatch: {0}")]
    NodeMismatch(String),
    #[error("publication_hash_mismatch: {0}")]
    HashMismatch(String),
    #[error(
        "publication_signature_invalid: the node countersignature does not verify under the \
         pinned node key and the domain {}",
        NODE_DOMAIN
    )]
    SignatureInvalid,
    #[error("publication_expired: the publication's not_after has passed")]
    Expired,
    #[error("publication_manifest_mismatch: {0}")]
    ManifestMismatch(String),
    #[error(
        "publication_format_unsupported: the {document} is format {found}; this node reads only \
         {supported}"
    )]
    FormatUnsupported {
        document: &'static str,
        found: String,
        supported: String,
    },
    #[error("publication_blob_mismatch: {0}")]
    BlobMismatch(String),
    #[error(
        "publication_root_kind_unsupported: the publication's root is a {found}; a pull reads \
         only a {supported}"
    )]
    RootKindUnsupported {
        found: PublicationRootKind,
        supported: PublicationRootKind,
    },
    #[error(
        "publication_publisher_unpinned: the bundle is signed by a publisher this node does not \
         trust. The pull never adds trust. The publication delivered this publisher fingerprint \
         (data, not a promise): fp:{fingerprint}, and this public key (data): {public_key}. \
         Neither proves who the publisher is. Obtain the publisher's fingerprint from the \
         publisher, out of band, then run `ryeos trust pin --role publisher --key {public_key} \
         --publisher <fingerprint you obtained from the publisher, out of band> --namespace \
         <segment> [--runtime-authority <namespace>:<kind>]`, giving the bundle-id first segments you decide \
         this publisher may supply on this node and, only if you decide so, the runtime \
         authority it may declare. Nothing in the publication fills those flags. The pin is \
         refused unless that fingerprint is the key's. On a running node the pin is queued and \
         applies at the next restart. Then pull again"
    )]
    PublisherUnpinned {
        fingerprint: String,
        public_key: String,
    },
    #[error("publication_publisher_key_mismatch: {0}")]
    PublisherKeyMismatch(String),
    #[error("{0}")]
    NamespaceNotClaimed(String),
    /// The one answer for a channel this node cannot use: the registry lists
    /// no such channel, or what it lists is not signed by the catalog
    /// publisher this node's policy names. Nothing in the text says which.
    #[error(
        "catalog_channel_unknown: this registry publishes no channel `{name}@{version}` that this node can rely on. Nothing was staged"
    )]
    ChannelUnknown { name: String, version: String },
    #[error(
        "catalog_channel_expired: the channel pointer's not_after has passed. Nothing was staged"
    )]
    ChannelExpired,
    #[error(
        "catalog_channel_rollback_refused: registry node fp:{registry_node} served the pointer for `{set_name}@{channel}` in catalog `{namespace}` at sequence {served}, below the {seen} this node has already seen for it. Nothing was staged"
    )]
    ChannelRollback {
        registry_node: String,
        namespace: String,
        set_name: String,
        channel: String,
        served: u64,
        seen: u64,
    },
    #[error(
        "index_name_ambiguous: the index lists both a bundle export and a catalog channel pointer for `{name}@{version}`; the pull does not choose between them. Nothing was staged"
    )]
    NameAmbiguous { name: String, version: String },
    /// The channel's closure did not verify as the exact coordinate the
    /// pointer names, or does not fit the bounds a closure may have.
    #[error("{code}: {detail}")]
    Coordinate { code: &'static str, detail: String },
    #[error("catalog_channel_high_water_unusable: {0}")]
    ChannelHighWater(String),
    #[error("catalog_channel_stage_failed: {0}")]
    ChannelStage(String),
    #[error(
        "publication_publisher_unpinned: the bundle manifest is signed by key fp:{fingerprint}, \
         which this node does not admit for bundle manifests. The pull never adds trust. Obtain \
         the publisher's key and fingerprint from the publisher, out of band, then run `ryeos \
         trust pin --role publisher --key <key> --publisher <fingerprint you obtained from the \
         publisher, out of band>`, and pull again"
    )]
    ManifestSignerUnpinned { fingerprint: String },
    #[error(
        "publication_publisher_unpinned: the channel pointer is signed by fp:{fingerprint}, the \
         catalog publisher this node's policy names, which this node does not hold as an active \
         publisher admitted for bundle manifests (it is not pinned, or is pinned in another \
         role). The pull never adds trust. Obtain the catalog publisher's key from the \
         publisher, out of band, pin it with `ryeos trust pin --role publisher --key <key> \
         --publisher <fingerprint> --namespace <segment>`, and pull again. Nothing was staged"
    )]
    CatalogPublisherUnpinned { fingerprint: String },
    #[error(
        "trust_signer_retired: the bundle is signed by publisher fp:{fingerprint}, which this \
         node has retired. A retired signer still verifies what this node already holds but \
         admits nothing new. Ask the publisher for a publication signed by its active key, or \
         pin that key with `ryeos trust pin --role publisher --key <key> --publisher <fingerprint>`"
    )]
    PublisherRetired { fingerprint: String },
    #[error(
        "publication_publisher_revoked: the bundle is signed by publisher fp:{fingerprint}, \
         which this node revoked. A revoked key verifies nothing, so nothing it signed is \
         pulled. Nothing was staged"
    )]
    PublisherRevoked { fingerprint: String },
    /// A signer in the publication has no standing for what it signed. The
    /// code is the standing refusal's own; `what` names the signed statement.
    #[error("{refusal} (signed {what}). Nothing was staged")]
    SignerStanding {
        refusal: ryeos_engine::trust::SignerStandingRefusal,
        what: String,
    },
}

impl PullRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "publication_malformed",
            Self::RequestForm(_) => "publication_request_form_invalid",
            Self::IndexEntryDiffers(_) => "index_entry_differs_from_manifest",
            Self::IndexLaneUnsupported { .. } => "index_lane_unsupported",
            Self::InsecureUrl(_) => "publication_insecure_url",
            Self::FetchFailed(_) => "publication_fetch_failed",
            Self::HostInternal { .. } => "publication_host_internal",
            Self::ProxyUnchecked { .. } => "publication_proxy_unchecked",
            Self::NodeMismatch(_) => "publication_node_mismatch",
            Self::HashMismatch(_) => "publication_hash_mismatch",
            Self::SignatureInvalid => "publication_signature_invalid",
            Self::Expired => "publication_expired",
            Self::ManifestMismatch(_) => "publication_manifest_mismatch",
            Self::FormatUnsupported { .. } => "publication_format_unsupported",
            Self::BlobMismatch(_) => "publication_blob_mismatch",
            Self::RootKindUnsupported { .. } => "publication_root_kind_unsupported",
            Self::PublisherUnpinned { .. }
            | Self::ManifestSignerUnpinned { .. }
            | Self::CatalogPublisherUnpinned { .. } => "publication_publisher_unpinned",
            Self::PublisherKeyMismatch(_) => "publication_publisher_key_mismatch",
            Self::NamespaceNotClaimed(_) => "bundle_namespace_not_claimed",
            Self::ChannelUnknown { .. } => "catalog_channel_unknown",
            Self::ChannelExpired => "catalog_channel_expired",
            Self::ChannelRollback { .. } => "catalog_channel_rollback_refused",
            Self::NameAmbiguous { .. } => "index_name_ambiguous",
            Self::Coordinate { code, .. } => code,
            Self::ChannelHighWater(_) => "catalog_channel_high_water_unusable",
            Self::ChannelStage(_) => "catalog_channel_stage_failed",
            Self::PublisherRetired { .. } => "trust_signer_retired",
            Self::PublisherRevoked { .. } => "publication_publisher_revoked",
            Self::SignerStanding { refusal, .. } => refusal.code(),
        }
    }

    fn status(&self) -> u16 {
        match self {
            Self::Malformed(_) | Self::InsecureUrl(_) | Self::RequestForm(_) => 400,
            Self::FetchFailed(_) => 502,
            Self::ChannelHighWater(_) | Self::ChannelStage(_) => 500,
            _ => 422,
        }
    }

    pub(crate) fn into_handler_error(self) -> HandlerError {
        HandlerError::Structured {
            code: self.code().to_owned(),
            status: self.status(),
            body: json!({ "code": self.code(), "error": self.to_string() }),
        }
    }
}

/// Map an install-path error onto the pull's typed refusals. Anything else is
/// the install's own failure (admission, activation) and keeps its message.
fn classify(error: anyhow::Error) -> HandlerError {
    // A refused stage already carries its typed code and status.
    let error = match error.downcast::<HandlerError>() {
        Ok(typed) => return typed,
        Err(error) => error,
    };
    if let Some(refusal) = error.downcast_ref::<PullRefusal>() {
        return refusal.clone().into_handler_error();
    }
    if let Some(mismatch) = error.downcast_ref::<BlobMismatch>() {
        return PullRefusal::BlobMismatch(mismatch.0.clone()).into_handler_error();
    }
    if let Some(typed) = crate::handler_error::extract_handler_error(&error) {
        return typed;
    }
    HandlerError::Structured {
        code: "publication_install_failed".to_owned(),
        status: 422,
        body: json!({
            "code": "publication_install_failed",
            "error": format!("publication_install_failed: {error:#}"),
        }),
    }
}

// ── The pins and the URL ────────────────────────────────────────────

/// What the operator pinned on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pins {
    /// The node key fingerprint, without the `fp:` prefix.
    pub node: String,
    /// The publication record body hash.
    pub expect: String,
}

impl Pins {
    pub(crate) fn parse(node: &str, expect: &str) -> Result<Self, PullRefusal> {
        let node = node.strip_prefix("fp:").unwrap_or(node);
        if let Some(reason) = crate::read_envelope::typed_fingerprint_refusal(node, "fp:") {
            return Err(PullRefusal::Malformed(format!(
                "--node must be fp:<64 lowercase hex digits>: {reason}"
            )));
        }
        if !lillux::valid_hash(expect) {
            return Err(PullRefusal::Malformed(
                "--expect must be a 64 lowercase hex digit record hash".into(),
            ));
        }
        Ok(Self {
            node: node.to_owned(),
            expect: expect.to_owned(),
        })
    }
}

/// Where to fetch from: the origin, and the publication id in the path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PullTarget {
    pub origin: String,
    pub id: String,
}

fn is_loopback(host: Option<url::Host<&str>>) -> bool {
    match host {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// An IP-literal host in a range a public publication never lives in: private,
/// link-local, unique-local, unspecified or cloud-metadata. Loopback is not
/// here (plain http to loopback is allowed). A hostname is checked after it
/// resolves, by [`CheckedResolver`].
fn is_internal_literal(host: Option<url::Host<&str>>) -> bool {
    match host {
        Some(url::Host::Ipv4(ip)) => {
            ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.octets() == [100, 100, 100, 200]
                || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64)
        }
        Some(url::Host::Ipv6(ip)) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return is_internal_literal(Some(url::Host::Ipv4(v4)));
            }
            let first = ip.segments()[0];
            ip.is_unspecified() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
        _ => false,
    }
}

/// An address a name must not resolve to unless the operator allowed it:
/// everything [`is_internal_literal`] names, plus loopback and `0.0.0.0/8`.
fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.octets()[0] == 0
                || is_internal_literal(Some(url::Host::Ipv4(v4)))
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_internal_ip(IpAddr::V4(v4)),
            None => v6.is_loopback() || is_internal_literal(Some(url::Host::Ipv6(v6))),
        },
    }
}

/// A remote's error code is carried into the operator's message only when it
/// is a plain token; anything else is dropped.
fn is_plain_code(code: &str) -> bool {
    (1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Parse a URL a publication is fetched from and apply the egress rules that
/// do not depend on its path. Plain http is accepted only for a loopback
/// address; credentials, a query and a fragment are refused.
fn parse_origin(raw: &str, allow_internal: bool) -> Result<url::Url, PullRefusal> {
    let url = url::Url::parse(raw)
        .map_err(|error| PullRefusal::Malformed(format!("the URL does not parse: {error}")))?;
    match url.scheme() {
        "https" => {}
        "http" if is_loopback(url.host()) => {}
        _ => {
            return Err(PullRefusal::InsecureUrl(
                "a publication is pulled over https; plain http is accepted only for a loopback \
                 address"
                    .into(),
            ));
        }
    }
    if !allow_internal && is_internal_literal(url.host()) {
        return Err(PullRefusal::Malformed(
            "the host is an IP address in a private, link-local, unique-local, unspecified or \
             metadata range; a publication is pulled from a public host (allow_internal=true \
             lifts this for a node pulling from inside its own network)"
                .into(),
        ));
    }
    if url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(PullRefusal::Malformed(
            "the URL must be https://<host>/published/<id> with no credentials, query or fragment"
                .into(),
        ));
    }
    Ok(url)
}

/// Parse `https://<host>/published/<id>` under the egress rules of
/// [`parse_origin`].
pub(crate) fn parse_target(raw: &str, allow_internal: bool) -> Result<PullTarget, PullRefusal> {
    let url = parse_origin(raw, allow_internal)?;
    let id = url
        .path()
        .trim_end_matches('/')
        .strip_prefix("/published/")
        .filter(|id| ryeos_engine::trust::is_publication_id(id))
        .ok_or_else(|| {
            PullRefusal::Malformed(
                "the URL path must be /published/<32 lowercase hex digit id>".into(),
            )
        })?;
    Ok(PullTarget {
        origin: url.origin().ascii_serialization(),
        id: id.to_owned(),
    })
}

// ── Verification ────────────────────────────────────────────────────

/// The parts of the node's `/public-key` answer the pull reads.
#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct PublicKeyDoc {
    pub fingerprint: String,
    pub signing_key: String,
}

/// Step 1: the node at the URL is the pinned node. Returns the key its countersignature must verify under.
pub(crate) fn check_public_key(
    doc: &PublicKeyDoc,
    pinned_node: &str,
) -> Result<lillux::crypto::VerifyingKey, PullRefusal> {
    let reported = doc
        .fingerprint
        .strip_prefix("fp:")
        .unwrap_or(&doc.fingerprint);
    if reported != pinned_node {
        return Err(PullRefusal::NodeMismatch(format!(
            "the node at this URL has key fp:{reported}, not the pinned fp:{pinned_node}"
        )));
    }
    let key = crate::remote::config::decode_signing_key(&doc.signing_key)
        .map_err(|error| PullRefusal::Malformed(format!("the node's signing_key: {error:#}")))?;
    if compute_fingerprint(&key) != pinned_node {
        return Err(PullRefusal::NodeMismatch(
            "the node's signing_key does not hash to its fingerprint".into(),
        ));
    }
    Ok(key)
}

/// A publication whose record, countersignature and manifest all verified.
#[derive(Debug)]
pub(crate) struct VerifiedPublication {
    pub served: ServedPublication,
    pub manifest: PublicationManifest,
}

/// A record shape refusal as the pull reports it: an unreadable format keeps
/// its typed code, anything else is a malformed document.
fn shape_refusal(what: &str, error: PublicationRefusal) -> PullRefusal {
    match error {
        PublicationRefusal::FormatUnsupported {
            document,
            found,
            supported,
        } => PullRefusal::FormatUnsupported {
            document,
            found,
            supported,
        },
        PublicationRefusal::RootKindUnsupported { found, supported } => {
            PullRefusal::RootKindUnsupported { found, supported }
        }
        other => PullRefusal::Malformed(format!("{what}: {other}")),
    }
}

/// The checks every served record passes, whatever its root kind: the record
/// hashes to the pinned hash, names the pinned node, carries a node
/// countersignature that verifies under the node key, and, when `now_secs` is
/// given, has not passed `not_after`.
pub(crate) fn verify_served_record(
    served: &ServedPublication,
    node_key: &lillux::crypto::VerifyingKey,
    pins: &Pins,
    now_secs: Option<u64>,
) -> Result<(), PullRefusal> {
    let record = &served.record;
    let recomputed = record
        .body_hash()
        .map_err(|error| PullRefusal::Malformed(format!("the record: {error}")))?;
    if served.record_hash != pins.expect || recomputed != pins.expect {
        return Err(PullRefusal::HashMismatch(format!(
            "the record hashes to {recomputed} and the node calls it {}; --expect is {}",
            served.record_hash, pins.expect
        )));
    }
    if record.node_fingerprint != pins.node {
        return Err(PullRefusal::NodeMismatch(format!(
            "the record is for node fp:{}, not the pinned fp:{}",
            record.node_fingerprint, pins.node
        )));
    }
    served
        .verify(node_key)
        .map_err(|_| PullRefusal::SignatureInvalid)?;
    if now_secs.is_some_and(|now| record.not_after_secs() <= now) {
        return Err(PullRefusal::Expired);
    }
    Ok(())
}

/// Steps 2 and 3: the describe answer against the pins and the node key.
pub(crate) fn verify_publication(
    body: &Value,
    node_key: &lillux::crypto::VerifyingKey,
    pins: &Pins,
    now_secs: u64,
) -> Result<VerifiedPublication, PullRefusal> {
    verify_publication_at(body, node_key, pins, Some(now_secs))
}

/// [`verify_publication`], with the offer window checked only when `now_secs`
/// is given. A stage's evidence is verified again at apply without it; apply
/// then judges the window itself, with its own typed refusal.
pub(crate) fn verify_publication_at(
    body: &Value,
    node_key: &lillux::crypto::VerifyingKey,
    pins: &Pins,
    now_secs: Option<u64>,
) -> Result<VerifiedPublication, PullRefusal> {
    let malformed = |what: &str, error: &dyn std::fmt::Display| {
        PullRefusal::Malformed(format!("{what}: {error}"))
    };
    let mut object = body
        .as_object()
        .cloned()
        .ok_or_else(|| PullRefusal::Malformed("the publication answer is not an object".into()))?;
    let manifest_value = object
        .remove("manifest")
        .ok_or_else(|| PullRefusal::Malformed("the publication answer has no manifest".into()))?;
    let served: ServedPublication = serde_json::from_value(Value::Object(object))
        .map_err(|error| malformed("the publication answer", &error))?;
    let manifest: PublicationManifest = serde_json::from_value(manifest_value)
        .map_err(|error| malformed("the manifest", &error))?;
    let record = &served.record;
    record
        .validate_shape()
        .map_err(|error| shape_refusal("the record", error))?;
    // A pull installs a bundle export; any other root kind is refused here,
    // before any of its fields is read as a bundle's.
    let manifest_hash = record
        .bundle_export_manifest_hash()
        .map_err(|error| shape_refusal("the record", error))?;

    verify_served_record(&served, node_key, pins, now_secs)?;

    let canonical = lillux::canonical_json(
        &serde_json::to_value(&manifest).map_err(|error| malformed("the manifest", &error))?,
    )
    .map_err(|_| PullRefusal::ManifestMismatch("the manifest is not canonicalizable".into()))?;
    if canonical.len() as u64 > MAX_PUBLICATION_MANIFEST_BYTES {
        return Err(PullRefusal::ManifestMismatch(
            "the manifest exceeds its size bound".into(),
        ));
    }
    if lillux::sha256_hex(canonical.as_bytes()) != manifest_hash {
        return Err(PullRefusal::ManifestMismatch(
            "the manifest does not hash to the record's manifest_hash".into(),
        ));
    }
    if manifest.schema != ryeos_engine::trust::PUBLICATION_MANIFEST_SCHEMA {
        // The first format recorded the publishing host's raw file modes; say
        // so, since that is why it is not read.
        let found =
            if manifest.schema == ryeos_engine::trust::PUBLICATION_MANIFEST_SCHEMA_V1_REFUSED {
                format!(
                    "{} (it recorded the host's raw file modes; publish again from a node on this \
                 release)",
                    manifest.schema
                )
            } else {
                manifest.schema.clone()
            };
        return Err(PullRefusal::FormatUnsupported {
            document: "publication manifest",
            found,
            supported: ryeos_engine::trust::PUBLICATION_MANIFEST_SCHEMA.to_owned(),
        });
    }
    manifest.validate_shape().map_err(|error| match error {
        PublicationRefusal::FormatUnsupported {
            document,
            found,
            supported,
        } => PullRefusal::FormatUnsupported {
            document,
            found,
            supported,
        },
        other => PullRefusal::ManifestMismatch(other.to_string()),
    })?;
    if manifest.bundle_name != record.bundle_name {
        return Err(PullRefusal::ManifestMismatch(
            "the manifest is for another bundle than the record names".into(),
        ));
    }
    if manifest.bundle_version != record.version {
        return Err(PullRefusal::ManifestMismatch(
            "the manifest is for another bundle version than the record names".into(),
        ));
    }
    // The record's publisher key must be the key the frozen manifest's
    // publisher fingerprint names. A mismatch is refused here, before the
    // publisher pin is consulted and before any blob moves.
    record
        .check_publisher_key(&manifest.publisher_fingerprint)
        .map_err(|error| PullRefusal::PublisherKeyMismatch(error.to_string()))?;
    Ok(VerifiedPublication { served, manifest })
}

/// Step 4: the manifest's publisher is a signer this node already trusts and
/// has not retired. Scope and the rest of admission are left to the install's
/// own preflight.
/// The publisher's fingerprint as 64 hex digits, without any `fp:` prefix.
pub(crate) fn publisher_fingerprint(manifest: &PublicationManifest) -> &str {
    manifest
        .publisher_fingerprint
        .strip_prefix("fp:")
        .unwrap_or(&manifest.publisher_fingerprint)
}

/// What this node's `publication_lane` policy admits for `bundle_name`.
fn lane_grants_for(
    bundle_name: &str,
    state: &AppState,
) -> HandlerResult<ryeos_bundle::lane::LaneGrants> {
    let policy = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::publication_lane::PublicationLanePolicy>()
        .map_err(|error| {
            HandlerError::Internal(format!("this node's publication_lane policy: {error:#}"))
        })?;
    Ok(policy.grants_for(bundle_name))
}

/// A refusal of the lane check, or a pull refusal met while reading the
/// manifest.
enum LaneCheckError {
    Lane(ryeos_bundle::lane::LaneRefusal),
    Unmet(ryeos_bundle::requirements::UnmetRequirement),
    LaneRequirement(ryeos_bundle::requirements::LaneRequirementRefusal),
    Pull(PullRefusal),
}

fn lane_error(error: LaneCheckError, refuse: fn(PullRefusal) -> HandlerError) -> HandlerError {
    match error {
        LaneCheckError::Lane(refusal) => {
            ryeos_app::handler_error::typed_refusal(refusal.code(), 422, refusal.to_string())
        }
        LaneCheckError::Unmet(refusal) => {
            ryeos_app::handler_error::typed_refusal(refusal.code(), 422, refusal.to_string())
        }
        LaneCheckError::LaneRequirement(refusal) => ryeos_app::handler_error::typed_refusal(
            ryeos_bundle::requirements::NATIVE_REQUIRES_PUBLICATION_BUNDLE,
            422,
            refusal.to_string(),
        ),
        LaneCheckError::Pull(refusal) => refuse(refusal),
    }
}

/// Fetch and check the bundle's own manifest, then refuse the publication's
/// file list if the lane rules do: provided kinds, authority this node does
/// not admit, undeclared or node-loaded kinds, stray files, executables. Then
/// refuse a bundle whose required bundles are not installed at a satisfying
/// version, or whose required or used kinds this node does not know. All of
/// it before any other blob is fetched. For an update, the manifest's own
/// signer must also be one this node admits for bundle manifests.
async fn check_lane_before_fetch(
    source: &PublicBlobSource,
    entries: &[BundleExportEntry],
    bundle_name: &str,
    grants: &ryeos_bundle::lane::LaneGrants,
    earlier: &[Earlier],
    updating: bool,
    state: &AppState,
) -> Result<ryeos_bundle::manifest::BundleManifest, LaneCheckError> {
    const MANIFEST_PATH: &str = ".ryeos/manifest.yaml";
    let entry = entries
        .iter()
        .find(|entry| entry.path == MANIFEST_PATH)
        .ok_or_else(|| {
            LaneCheckError::Pull(PullRefusal::ManifestMismatch(
                "the publication has no .ryeos/manifest.yaml".into(),
            ))
        })?;
    let mut blobs = source
        .fetch_batch(std::slice::from_ref(&entry.hash))
        .await
        .map_err(|error| {
            LaneCheckError::Pull(PullRefusal::FetchFailed(format!(
                "read the bundle manifest: {error:#}"
            )))
        })?;
    let bytes = blobs.remove(&entry.hash).ok_or_else(|| {
        LaneCheckError::Pull(PullRefusal::BlobMismatch(
            "the bundle manifest blob was not returned".into(),
        ))
    })?;
    if lillux::sha256_hex(&bytes) != entry.hash {
        return Err(LaneCheckError::Pull(PullRefusal::BlobMismatch(
            "the bundle manifest does not hash to its manifest entry".into(),
        )));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        LaneCheckError::Pull(PullRefusal::Malformed(
            "the bundle manifest is not UTF-8".into(),
        ))
    })?;
    if updating {
        refuse_unadmitted_manifest_signer(text, &state.engine.node_trust_store)
            .map_err(LaneCheckError::Pull)?;
    }
    let manifest = ryeos_bundle::manifest::parse_manifest_text(
        text,
        std::path::Path::new(MANIFEST_PATH),
        bundle_name,
    )
    .map_err(|error| {
        LaneCheckError::Pull(PullRefusal::Malformed(format!(
            "the bundle manifest: {error:#}"
        )))
    })?;
    ryeos_bundle::lane::refuse_lane_manifest(&manifest, grants).map_err(LaneCheckError::Lane)?;
    let lookup = |directory: &str| {
        state
            .engine
            .kinds
            .kind_in_directory(directory)
            .map(|(kind, activation)| (kind.to_string(), activation))
    };
    ryeos_bundle::lane::refuse_lane_paths(
        entries.iter().map(|entry| entry.path.as_str()),
        &ryeos_bundle::lane::LaneContext {
            kind_in_directory: &lookup,
            manifest: &manifest,
            grants,
        },
    )
    .map_err(LaneCheckError::Lane)?;
    let (installed, registered) = installed_bundles(state).map_err(|error| {
        LaneCheckError::Pull(PullRefusal::Malformed(format!(
            "read this node's installed bundles: {error:#}"
        )))
    })?;
    refuse_unmet_for_pull(&manifest, installed, earlier, &|kind| {
        node_kind(&state.engine.kinds, kind)
    })
    .map_err(LaneCheckError::Unmet)?;
    // A publication-lane bundle never takes a name a native bundle requires.
    // The install at apply checks again under the registry lock.
    ryeos_bundle::requirements::refuse_native_requiring_laned(
        &manifest.name,
        &[],
        true,
        &registered,
    )
    .map_err(LaneCheckError::LaneRequirement)?;
    Ok(manifest)
}

/// The bundle's required bundles and kinds against what this node has. A
/// bundle staged earlier in the same plan is applied before this one, so it
/// counts as present at the version and with the kinds its manifest gave.
/// `node_kind` answers for the node's own kind registry; a kind only a bundle
/// staged earlier provides is present without a known version, so it meets a
/// bare-name requirement and no versioned one. The pull of an update
/// runs the same check as a first pull: the node's own copy of the bundle is
/// among `installed` at its old version, and the target's requirements are met
/// by the other bundles.
fn refuse_unmet_for_pull(
    manifest: &ryeos_bundle::manifest::BundleManifest,
    mut installed: std::collections::BTreeMap<String, ryeos_bundle::requirements::Installed>,
    earlier: &[Earlier],
    node_kind: &dyn Fn(&str) -> ryeos_bundle::requirements::NodeKind,
) -> Result<(), ryeos_bundle::requirements::UnmetRequirement> {
    for staged in earlier {
        installed.insert(
            staged.name.clone(),
            ryeos_bundle::requirements::Installed::Admitted {
                version: staged.version.clone(),
            },
        );
    }
    ryeos_bundle::requirements::refuse_unmet_requirements(manifest, &installed, &|kind| {
        match node_kind(kind) {
            ryeos_bundle::requirements::NodeKind::Unknown
                if earlier.iter().any(|staged| {
                    staged
                        .provides_kinds
                        .iter()
                        .any(|provided| provided == kind)
                }) =>
            {
                ryeos_bundle::requirements::NodeKind::Known { version: None }
            }
            found => found,
        }
    })
}

/// The signer of the bundle manifest's signature line must be a key this node
/// admits for bundle manifests, the predicate the manifest's verification uses.
fn refuse_unadmitted_manifest_signer(
    manifest_text: &str,
    trust: &TrustStore,
) -> Result<(), PullRefusal> {
    let envelope = ryeos_engine::contracts::SignatureEnvelope {
        prefix: "#".into(),
        suffix: None,
        after_shebang: false,
    };
    let header = ryeos_engine::item_resolution::parse_signature_header(manifest_text, &envelope)
        .ok_or_else(|| {
            PullRefusal::Malformed("the bundle manifest has no signature header".into())
        })?;
    if publisher_admitted(trust, &header.signer_fingerprint) {
        Ok(())
    } else {
        Err(PullRefusal::ManifestSignerUnpinned {
            fingerprint: header.signer_fingerprint,
        })
    }
}

/// What this node's kind registry has for `kind`: unknown, or known with the
/// version its kind schema declares.
fn node_kind(
    kinds: &ryeos_engine::kind_registry::KindRegistry,
    kind: &str,
) -> ryeos_bundle::requirements::NodeKind {
    match kinds.get(kind) {
        Some(schema) => ryeos_bundle::requirements::NodeKind::Known {
            version: schema.version.clone(),
        },
        None => ryeos_bundle::requirements::NodeKind::Unknown,
    }
}

/// What this node has under each registered bundle's name. A bundle the boot
/// loader loads is admitted at the version its verified manifest declares. A
/// laned bundle it leaves out, or one whose manifest does not verify, is
/// registered but not admitted: it is not running, so it satisfies no
/// requirement, and it holds back only a pull that requires it. Beside the
/// map, each registration as the lane rule on requirements reads it.
fn installed_bundles(
    state: &AppState,
) -> anyhow::Result<(
    std::collections::BTreeMap<String, ryeos_bundle::requirements::Installed>,
    Vec<ryeos_bundle::requirements::Registered>,
)> {
    use ryeos_bundle::requirements::{Installed, Registered};
    let trust_store = &state.engine.node_trust_store;
    let (loaded, skipped) = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root: &state.config.app_root,
        trust_store,
    }
    .load_bundle_section_reporting_skipped()?;
    let mut installed = std::collections::BTreeMap::new();
    let mut registered = Vec::new();
    for record in loaded {
        let (held, requires) = match ryeos_bundle::manifest::load_verified_manifest(
            &record.path.join(ryeos_engine::AI_DIR),
            &record.name,
            trust_store,
        ) {
            Ok(verified) => (
                Installed::Admitted {
                    version: verified.manifest.version,
                },
                verified
                    .manifest
                    .requires_bundles
                    .into_iter()
                    .map(|requirement| requirement.name)
                    .collect(),
            ),
            Err(error) => (
                Installed::NotAdmitted {
                    reason: format!("its manifest does not verify: {error:#}"),
                },
                Vec::new(),
            ),
        };
        registered.push(Registered {
            name: record.name.clone(),
            laned: record.lane.is_some(),
            requires,
        });
        installed.insert(record.name, held);
    }
    for left_out in skipped {
        registered.push(Registered {
            name: left_out.name.clone(),
            laned: true,
            requires: Vec::new(),
        });
        installed.insert(
            left_out.name,
            Installed::NotAdmitted {
                reason: format!("the boot loader leaves it out: {}", left_out.code),
            },
        );
    }
    Ok((installed, registered))
}

/// What an update pull found against the installed bundle of the name.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PullUpdate {
    /// Stage the target; the installed bundle is replaced at apply.
    Replace { installed_version: String },
    /// The target is the installed bundle's own publication record.
    AlreadyCurrent { version: String },
}

/// Judge an update from what the node holds: the registration of the name,
/// the update rules against its lane marker, and the requirements of every
/// other installed bundle. Pure over its inputs, so every refusal is the
/// same before any blob is fetched. A native or absent name is refused; the
/// update rules' own refusals keep their codes.
fn judge_update_held(
    held: Held,
    name: &str,
    target: &LaneCoordinate,
    dependents: &[(
        String,
        Vec<ryeos_engine::bundle_requirement::BundleRequirement>,
    )],
    update: Update,
) -> HandlerResult<PullUpdate> {
    let installed = match held {
        Held::Absent => {
            return Err(ryeos_app::handler_error::typed_refusal(
                "bundle_not_installed",
                409,
                format!("`{name}` is not installed on this node, so there is nothing to update"),
            ));
        }
        Held::Native => {
            return Err(ryeos_app::handler_error::typed_refusal(
                "bundle_name_held_by_native_lane",
                409,
                format!(
                    "bundle '{name}' is installed on this node by a native install; \
                     a publication pull never takes or replaces a natively installed name"
                ),
            ));
        }
        Held::Laned(marker) => marker,
    };
    let refused = |refusal: ryeos_bundle::update::UpdateRefusal| {
        ryeos_app::handler_error::typed_refusal(refusal.code(), 409, refusal.to_string())
    };
    match judge_update(
        name,
        &lane_update::coordinate(&installed),
        target,
        update.allow_rollback,
    ) {
        Err(refusal) => Err(refused(refusal)),
        Ok(UpdateVerdict::AlreadyCurrent) => Ok(PullUpdate::AlreadyCurrent {
            version: installed.bundle_version,
        }),
        Ok(UpdateVerdict::Replace) => {
            refuse_stranding_dependents(
                name,
                &target.version,
                dependents
                    .iter()
                    .map(|(dependent, requires)| (dependent.as_str(), requires.as_slice())),
            )
            .map_err(refused)?;
            Ok(PullUpdate::Replace {
                installed_version: installed.bundle_version,
            })
        }
    }
}

/// [`judge_update_held`] on this node's own registrations and installed
/// manifests.
fn judge_update_on_node(
    state: &AppState,
    name: &str,
    target: &LaneCoordinate,
    update: Update,
) -> HandlerResult<PullUpdate> {
    let trust = &state.engine.node_trust_store;
    let app_root = &state.config.app_root;
    refuse_core_name(name)?;
    let held = lane_update::held_registration(app_root, trust, name).map_err(classify)?;
    let dependents = lane_update::installed_dependents(app_root, trust, name).map_err(classify)?;
    judge_update_held(held, name, target, &dependents, update)
}

/// Refuse an update whose version, read from the target's own manifest, would
/// leave another installed bundle's requirement unmet.
fn refuse_stranding_on_node(state: &AppState, name: &str, version: &str) -> HandlerResult<()> {
    let dependents = lane_update::installed_dependents(
        &state.config.app_root,
        &state.engine.node_trust_store,
        name,
    )
    .map_err(classify)?;
    refuse_stranding_dependents(
        name,
        version,
        dependents
            .iter()
            .map(|(dependent, requires)| (dependent.as_str(), requires.as_slice())),
    )
    .map_err(|refusal| {
        ryeos_app::handler_error::typed_refusal(refusal.code(), 409, refusal.to_string())
    })
}

/// The answer of an update whose target is the installed bundle's own record.
fn already_current_answer(name: &str, version: &str, record_hash: &str) -> Value {
    json!({
        "bundle_name": name,
        "status": "already_current",
        "staged": false,
        "version": version,
        "record_hash": record_hash,
        "receipt": format!(
            "`{name}` {version} is installed from this publication record; nothing was fetched or staged"
        ),
    })
}

/// What the stage of an update says it is, and the only way it takes effect.
fn update_receipt(name: &str, from: &str, to: &str, allow_rollback: bool) -> String {
    let rollback = if allow_rollback {
        " and allow_rollback"
    } else {
        ""
    };
    format!(
        "fetched and verified; staged as an update of `{name}` from {from} to {to}; the installed \
         bundle is unchanged. It takes effect only through a signed apply-plan stage with replace{rollback} \
         (`ryeos node bundle-staging apply-plan`), applied at the next start"
    )
}

/// The statement the stage and the apply return about a publication-lane
/// bundle. It states the assurance the bundle does not have, and says only
/// what this node enforces.
pub(crate) fn lane_receipt(
    publisher: &str,
    node: &str,
    grants: &ryeos_bundle::lane::LaneGrants,
) -> String {
    let mut receipt = format!(
        "From a publication, not a release. Publisher fp:{publisher} signed these \
         bytes and this node pinned that key; node fp:{node} served them. No release evidence \
         chain exists for this bundle: it was not built, qualified or attested by a release \
         node. This node admits it under its publication_lane policy: items that act only \
         when invoked, under the caller's own grants"
    );
    if !grants.kinds.is_empty() || !grants.facets.is_empty() {
        let facets: Vec<&str> = grants.facets.iter().map(|facet| facet.name()).collect();
        receipt.push_str(&format!(
            ", and what the policy names for this bundle: kinds [{}], facets [{}]",
            grants.kinds.join(", "),
            facets.join(", ")
        ));
    }
    receipt.push_str(
        ". The publisher signed these bytes; nothing authorizes an exact set. The offer \
         window holds at apply: a stage applied once the record's not_after has passed is \
         refused (publication_offer_expired), and the bundle is pulled again.",
    );
    receipt
}

/// `core` is never installed through a publication pull.
fn refuse_core_name(bundle_name: &str) -> HandlerResult<()> {
    ryeos_app::admission_events::refuse_reserved_bundle_id(bundle_name)?;
    if bundle_name == "core" {
        return Err(ryeos_app::handler_error::typed_refusal(
            "bundle_core_never_pulled",
            422,
            "the `core` bundle is never installed through a publication pull",
        ));
    }
    Ok(())
}

/// Refuse, before any blob moves, a name a pull may not take: `core`, and a
/// name this node already holds as a natively installed bundle. A name held by
/// a laned bundle falls through to the install precheck's own refusal.
fn precheck_pull_name(
    bundle_name: &str,
    registered: &[ryeos_node_runtime::node_config_source::BundleRecord],
) -> HandlerResult<()> {
    refuse_core_name(bundle_name)?;
    if registered
        .iter()
        .any(|record| record.name == bundle_name && record.lane.is_none())
    {
        return Err(ryeos_app::handler_error::typed_refusal(
            "bundle_name_held_by_native_lane",
            409,
            format!(
                "bundle '{bundle_name}' is already installed on this node by a native install; \
                 a publication pull never takes or replaces a natively installed name"
            ),
        ));
    }
    Ok(())
}

/// Refuse, before any blob moves, a bundle whose first id segment the
/// publisher's pin does not claim. The runtime-authority kinds a bundle
/// declares live in its signed manifest and are judged at install.
pub(crate) fn check_publisher_namespace(
    trust: &TrustStore,
    manifest: &PublicationManifest,
) -> Result<(), PullRefusal> {
    let fingerprint = publisher_fingerprint(manifest);
    let admitted = match trust.signer(fingerprint) {
        Some(record) => {
            ryeos_engine::trust::admit_bundle_under_pin(&record.scope, &manifest.bundle_name, &[])
        }
        None => Err(
            ryeos_engine::trust::BundleAdmissionRefusal::NamespaceNotClaimed {
                segment: ryeos_engine::trust::bundle_first_segment(&manifest.bundle_name)
                    .to_owned(),
            },
        ),
    };
    admitted.map_err(|refusal| {
        PullRefusal::NamespaceNotClaimed(refusal.message(&manifest.bundle_name, fingerprint))
    })
}

/// Whether this node would admit a bundle manifest `fingerprint` signed as a
/// new registration: a signer pinned in the publisher role, trusted for
/// bundle manifests, and not retired (a retired key verifies only what the
/// node already held). A key in any other role supplies no bundle, whatever
/// its scope. The plan, the pull and an update's apply all ask this, so none
/// of them picks a bundle that a new registration then refuses.
pub(crate) fn publisher_admitted(trust: &TrustStore, fingerprint: &str) -> bool {
    !trust.is_retired(fingerprint)
        && trust
            .signer(fingerprint)
            .is_some_and(|record| record.role == ryeos_engine::trust::SignerRole::Publisher)
        && trust.admits_bundle_signer(fingerprint, "bundle_manifest")
}

/// The publisher's key is one this node pins and has not revoked. A key the
/// registry revoked is refused first, as revoked: its record is kept but it
/// is no longer a signer, so the unpinned refusal (which names a pin command)
/// would send the operator the wrong way.
pub(crate) fn check_publisher_pinned(
    trust: &TrustStore,
    manifest: &PublicationManifest,
    publisher_public: &str,
) -> Result<(), PullRefusal> {
    let fingerprint = publisher_fingerprint(manifest);
    if trust
        .signer(fingerprint)
        .is_some_and(|record| record.status == ryeos_engine::trust::SignerStatus::Revoked)
    {
        return Err(PullRefusal::PublisherRevoked {
            fingerprint: fingerprint.to_owned(),
        });
    }
    // A pull is a new registration: a retired publisher verifies what the
    // node already holds, but nothing it signs is admitted afresh.
    if trust.is_retired(fingerprint) {
        return Err(PullRefusal::PublisherRetired {
            fingerprint: fingerprint.to_owned(),
        });
    }
    if publisher_admitted(trust, fingerprint) {
        Ok(())
    } else {
        Err(PullRefusal::PublisherUnpinned {
            fingerprint: fingerprint.to_owned(),
            public_key: publisher_public.to_owned(),
        })
    }
}

/// The publisher may stand behind the bundle manifest's exact content: not
/// revoked, and not revoked in a pinned principal record without a vouch for
/// this digest.
pub(crate) fn check_manifest_standing(
    trust: &TrustStore,
    manifest: &PublicationManifest,
) -> Result<(), PullRefusal> {
    trust
        .signer_standing(
            publisher_fingerprint(manifest),
            &manifest.bundle_manifest_digest,
        )
        .map_err(|refusal| PullRefusal::SignerStanding {
            refusal,
            what: "the bundle manifest".to_owned(),
        })
}

/// Every signer in a verified tree may stand behind what it signed: the
/// bundle manifest and each item are judged by their own content hash, so a
/// vouch for one covers no other.
pub(crate) fn check_tree_standing(
    tree: &std::path::Path,
    trust: &TrustStore,
) -> Result<(), PullRefusal> {
    ryeos_bundle::signer_standing::audit_tree_signers(tree, trust).map_err(|refusal| {
        PullRefusal::SignerStanding {
            what: format!(
                "{} with content hash {}",
                refusal.path, refusal.content_hash
            ),
            refusal: refusal.refusal,
        }
    })
}

/// The manifest as the export shape the shared limits and materialisation
/// helpers take.
pub(crate) fn export_response(manifest: &PublicationManifest) -> BundleExportResponse {
    BundleExportResponse {
        format: super::bundle_export::BUNDLE_EXPORT_FORMAT.to_owned(),
        bundle_name: manifest.bundle_name.clone(),
        file_count: manifest.entries.len(),
        total_bytes: manifest.total_bytes,
        entries: manifest
            .entries
            .iter()
            .map(|entry| BundleExportEntry {
                kind: super::bundle_export::EXPORTED_BUNDLE_ENTRY_KIND_FILE.to_owned(),
                path: entry.path.clone(),
                hash: entry.hash.clone(),
                size: entry.size,
                mode: entry.mode,
            })
            .collect(),
    }
}

// ── The public fetch ────────────────────────────────────────────────

/// Resolves a name to socket addresses.
pub(crate) type Lookup = Arc<
    dyn Fn(String) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>
        + Send
        + Sync,
>;

fn system_lookup() -> Lookup {
    Arc::new(
        |host: String| -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>> {
            Box::pin(
                async move { Ok(tokio::net::lookup_host((host.as_str(), 0)).await?.collect()) },
            )
        },
    )
}

/// The error a [`CheckedResolver`] hands the HTTP client, recovered from the
/// client's error chain as a typed refusal.
#[derive(Debug)]
struct ResolvedInternal {
    host: String,
    address: IpAddr,
}

impl std::fmt::Display for ResolvedInternal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} resolves to internal address {}",
            self.host, self.address
        )
    }
}

impl std::error::Error for ResolvedInternal {}

/// The only name resolver the pull's client has. It resolves once per
/// connection and returns the addresses it checked, and the client connects to
/// exactly those, so DNS answering differently a moment later changes nothing:
/// there is no second lookup to race. A name with any internal address among
/// its answers is refused whole, since a name mixing a public and a private
/// address is how a rebind is staged. The one carve-out is `localhost`
/// resolving only to loopback, matching the plain-http-to-loopback rule.
struct CheckedResolver {
    lookup: Lookup,
    allow_internal: bool,
}

impl reqwest::dns::Resolve for CheckedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let lookup = self.lookup.clone();
        let allow_internal = self.allow_internal;
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let addrs = lookup(host.clone()).await?;
            if addrs.is_empty() {
                return Err(format!("{host} resolved to no address").into());
            }
            let loopback_name = host.eq_ignore_ascii_case("localhost")
                && addrs.iter().all(|addr| addr.ip().is_loopback());
            if !allow_internal
                && !loopback_name
                && let Some(bad) = addrs.iter().find(|addr| is_internal_ip(addr.ip()))
            {
                return Err(Box::new(ResolvedInternal {
                    host,
                    address: bad.ip(),
                })
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// The typed refusal for a failed request: a resolver refusal anywhere in the
/// error chain keeps its code, anything else is a plain fetch failure.
fn fetch_refusal(url: &str, error: &reqwest::Error) -> PullRefusal {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if let Some(refused) = current.downcast_ref::<ResolvedInternal>() {
            return PullRefusal::HostInternal {
                host: refused.host.clone(),
                address: refused.address,
            };
        }
        source = current.source();
    }
    PullRefusal::FetchFailed(format!("GET {url}: {error}"))
}

/// A plain HTTP client for public reads. It carries no identity: nothing here
/// signs a request, stores a cookie or attaches a key, and a redirect is an
/// error rather than a second request, so a redirect to a private address is
/// never followed or resolved.
#[derive(Clone)]
pub(crate) struct PublicHttp {
    client: reqwest::Client,
    allow_internal: bool,
    /// Reads the environment variables that choose a proxy.
    env: EnvLookup,
}

/// Reads one environment variable.
pub(crate) type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

impl PublicHttp {
    pub(crate) fn new(allow_internal: bool) -> Result<Self, PullRefusal> {
        Self::with_env(
            allow_internal,
            system_lookup(),
            Arc::new(|name: &str| std::env::var(name).ok()),
        )
    }

    #[cfg(test)]
    pub(crate) fn with_lookup(allow_internal: bool, lookup: Lookup) -> Result<Self, PullRefusal> {
        Self::with_env(allow_internal, lookup, Arc::new(|_: &str| None))
    }

    pub(crate) fn with_env(
        allow_internal: bool,
        lookup: Lookup,
        env: EnvLookup,
    ) -> Result<Self, PullRefusal> {
        let client = ryeos_http_egress::client_builder_from(&*env)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(CheckedResolver {
                lookup,
                allow_internal,
            }))
            .build()
            .map_err(|error| PullRefusal::FetchFailed(format!("build the HTTP client: {error}")))?;
        Ok(Self {
            client,
            allow_internal,
            env,
        })
    }

    /// A hostname that a proxy would carry cannot be checked: the proxy
    /// resolves and dials it. Refused unless the operator allowed internal
    /// hosts, which is the existing way to accept an unchecked position. An IP
    /// literal was already checked from its text.
    fn check_not_proxied(&self, url: &str) -> Result<(), PullRefusal> {
        if self.allow_internal {
            return Ok(());
        }
        let Ok(parsed) = url::Url::parse(url) else {
            return Ok(());
        };
        let Some(url::Host::Domain(host)) = parsed.host() else {
            return Ok(());
        };
        match ryeos_http_egress::proxy_for(&parsed, &*self.env) {
            Some(proxy) => Err(PullRefusal::ProxyUnchecked {
                host: host.to_owned(),
                proxy,
            }),
            None => Ok(()),
        }
    }

    async fn send(&self, url: &str) -> Result<reqwest::Response, PullRefusal> {
        self.check_not_proxied(url)?;
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|error| fetch_refusal(url, &error))?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        // The node answers refusals as typed JSON; carry its code, not its text.
        let code = match read_bounded(response, ERROR_BODY_MAX_BYTES).await {
            Ok(Some(bytes)) => serde_json::from_slice::<Value>(&bytes)
                .ok()
                .and_then(|value| {
                    value["error"]["code"]
                        .as_str()
                        .filter(|code| is_plain_code(code))
                        .map(str::to_owned)
                }),
            _ => None,
        };
        Err(PullRefusal::FetchFailed(format!(
            "GET {url} answered {}{}",
            status.as_u16(),
            code.map(|code| format!(" ({code})")).unwrap_or_default()
        )))
    }

    /// GET `url` and return its body, or `None` when it is longer than
    /// `max_bytes`.
    pub(crate) async fn get_bounded(
        &self,
        url: &str,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, PullRefusal> {
        let response = self.send(url).await?;
        read_bounded(response, max_bytes)
            .await
            .map_err(|error| PullRefusal::FetchFailed(format!("GET {url}: {error}")))
    }

    async fn get_json(&self, url: &str, max_bytes: u64) -> Result<Value, PullRefusal> {
        let bytes = self.get_bounded(url, max_bytes).await?.ok_or_else(|| {
            PullRefusal::FetchFailed(format!("GET {url} answered more than {max_bytes} bytes"))
        })?;
        serde_json::from_slice(&bytes).map_err(|error| {
            PullRefusal::Malformed(format!("GET {url} answered non-JSON: {error}"))
        })
    }
}

/// Read a response body, stopping with `None` once it exceeds `max_bytes`.
async fn read_bounded(
    mut response: reqwest::Response,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, reqwest::Error> {
    if response.content_length().is_some_and(|len| len > max_bytes) {
        return Ok(None);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if (body.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// A published bundle's blobs, one GET each, every read bounded by the size
/// the verified manifest declares for it.
struct PublicBlobSource {
    http: PublicHttp,
    origin: String,
    id: String,
    sizes: HashMap<String, u64>,
}

impl PublicBlobSource {
    fn blob_url(&self, hash: &str) -> Result<(String, u64), PullRefusal> {
        let size = *self.sizes.get(hash).ok_or_else(|| {
            PullRefusal::BlobMismatch(format!("blob {hash} is not in the manifest"))
        })?;
        Ok((
            format!("{}/published/{}/blob/{hash}", self.origin, self.id),
            size,
        ))
    }
}

impl BlobSource for PublicBlobSource {
    async fn fetch_batch(&self, hashes: &[String]) -> anyhow::Result<HashMap<String, Vec<u8>>> {
        let mut blobs = HashMap::with_capacity(hashes.len());
        for hash in hashes {
            let (url, size) = self.blob_url(hash)?;
            let bytes = self.http.get_bounded(&url, size).await?.ok_or_else(|| {
                PullRefusal::BlobMismatch(format!(
                    "blob {hash} is longer than the {size} bytes its manifest entry declares"
                ))
            })?;
            blobs.insert(hash.clone(), bytes);
        }
        Ok(blobs)
    }

    async fn stream_blob(&self, hash: &str, sink: &mut std::fs::File) -> anyhow::Result<u64> {
        use std::io::Write as _;
        let (url, size) = self.blob_url(hash)?;
        let mut response = self.http.send(&url).await?;
        let mut hasher = Sha256::new();
        let mut written = 0_u64;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| PullRefusal::FetchFailed(format!("GET {url}: {error}")))?
        {
            written = written.saturating_add(chunk.len() as u64);
            if written > size {
                return Err(PullRefusal::BlobMismatch(format!(
                    "blob {hash} is longer than the {size} bytes its manifest entry declares"
                ))
                .into());
            }
            hasher.update(&chunk);
            sink.write_all(&chunk).context("write the streamed blob")?;
        }
        let actual: String = hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        if actual != hash {
            return Err(PullRefusal::BlobMismatch(format!(
                "blob content hash mismatch: expected {hash}, found {actual}"
            ))
            .into());
        }
        Ok(written)
    }
}

// ── The service ─────────────────────────────────────────────────────

/// A pull names its source in one of two forms, told apart by `source`: a
/// link (`https://<host>/published/<id>`) with the two pins `node` and
/// `expect`, or `<bundle>@<version>` resolved through a pinned registry, named
/// by `from` or, when `from` is absent, the only registry this node pins.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// A `/published/<id>` link, or `<bundle>@<version>`.
    pub source: String,
    /// Link form: the node key fingerprint to trust, `fp:<hex>`.
    #[serde(default)]
    pub node: Option<String>,
    /// Link form: the publication record hash to expect.
    #[serde(default)]
    pub expect: Option<String>,
    /// Name form: the pinned registry to resolve through.
    #[serde(default)]
    pub from: Option<String>,
    /// Lift the refusal of hosts that are, or resolve to, loopback, private,
    /// link-local or metadata addresses, for a node pulling from inside its
    /// own network.
    #[serde(default)]
    pub allow_internal: bool,
    /// Name form, for a channel: run the resolution and print the exact
    /// coordinate, and write nothing (no object into the content store, no
    /// high-water). A bundle pull and a link pull refuse it.
    #[serde(default)]
    pub resolve_only: bool,
    /// Name form: the name is an update of the installed publication-lane
    /// bundle of that name rather than a new install.
    #[serde(default)]
    pub replace: bool,
    /// With `replace`: let a version that does not order above the installed
    /// one through. It lifts that one rule only.
    #[serde(default)]
    pub allow_rollback: bool,
}

/// A pull that updates the installed bundle of the name it pulls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Update {
    allow_rollback: bool,
}

enum Form<'a> {
    Link {
        url: &'a str,
        node: &'a str,
        expect: &'a str,
    },
    Registry {
        from: Option<&'a str>,
        bundle: &'a str,
        version: &'a str,
        update: Option<Update>,
    },
}

impl Request {
    /// Which of the two forms the request is. A source with a URL scheme is a
    /// link; anything else must be `<bundle>@<version>`, since a version is
    /// required. The link form takes no `from`; the name form takes no pins.
    fn form(&self) -> Result<Form<'_>, PullRefusal> {
        let invalid = |text: &str| Err(PullRefusal::RequestForm(text.to_owned()));
        if self.allow_rollback && !self.replace {
            return invalid(
                "allow_rollback lifts the version order of an update, so it needs replace",
            );
        }
        if self.source.contains("://") {
            if self.replace {
                return invalid(
                    "replace updates an installed bundle through a registry's index: pull <bundle>@<version>, not a link",
                );
            }
            if self.from.is_some() {
                return invalid(
                    "a link pull names no registry: give a link with node and expect, or <bundle>@<version> with from, not both",
                );
            }
            return match (&self.node, &self.expect) {
                (Some(node), Some(expect)) => Ok(Form::Link {
                    url: &self.source,
                    node,
                    expect,
                }),
                _ => invalid("a link pull needs both node and expect"),
            };
        }
        if self.node.is_some() || self.expect.is_some() {
            return invalid(
                "a pull by name takes no node or expect: the registry's pin supplies the node key and its index the record hash",
            );
        }
        match self.source.split_once('@') {
            Some((bundle, version)) if !bundle.is_empty() && !version.is_empty() => {
                Ok(Form::Registry {
                    from: self.from.as_deref(),
                    bundle,
                    version,
                    update: self.replace.then_some(Update {
                        allow_rollback: self.allow_rollback,
                    }),
                })
            }
            _ => invalid(
                "name the bundle as <bundle>@<version>: a version is required, or give a /published/<id> link",
            ),
        }
    }
}

/// What a registry's index said about the bundle being pulled.
struct IndexedPull {
    registry: String,
    sequence: u64,
    entry: IndexEntry,
}

/// A refusal carrying a code of its own (an index or registry refusal).
fn coded(code: &str, status: u16, text: String) -> HandlerError {
    HandlerError::Structured {
        code: code.to_owned(),
        status,
        body: json!({ "code": code, "error": text }),
    }
}

fn registry_refusal(error: crate::registry_pin::RegistryError) -> HandlerError {
    coded(error.code(), error.status(), error.to_string())
}

fn index_refusal(error: ryeos_engine::trust::IndexRefusal) -> HandlerError {
    coded(error.code(), 422, error.to_string())
}

/// Step 1: the node at `origin` is the pinned node. Returns its `/public-key`
/// answer and the key it names.
async fn fetch_node_key(
    http: &PublicHttp,
    origin: &str,
    pinned_node: &str,
) -> Result<(PublicKeyDoc, lillux::crypto::VerifyingKey), PullRefusal> {
    let key_doc: PublicKeyDoc = serde_json::from_value(
        http.get_json(&format!("{origin}/public-key"), PUBLIC_KEY_MAX_BYTES)
            .await?,
    )
    .map_err(|error| PullRefusal::Malformed(format!("the node's /public-key answer: {error}")))?;
    let node_key = check_public_key(&key_doc, pinned_node)?;
    Ok((key_doc, node_key))
}

/// The registry's index entry must say what the verified record and
/// publication manifest say. The index is a hint; these are the authority.
fn check_entry_against_publication(
    entry: &IndexEntry,
    verified: &VerifiedPublication,
) -> Result<(), PullRefusal> {
    let record = &verified.served.record;
    let differs = |what: &str| {
        Err(PullRefusal::IndexEntryDiffers(format!(
            "the index entry's {what} is not the verified publication's"
        )))
    };
    if entry.root_kind != record.root_kind() {
        return differs("root_kind");
    }
    if entry.id != record.id {
        return differs("id");
    }
    if entry.publisher != publisher_fingerprint(&verified.manifest) {
        return differs("publisher");
    }
    if entry.not_after != record.not_after {
        return differs("not_after");
    }
    if entry.name != record.bundle_name || entry.name != verified.manifest.bundle_name {
        return differs("name");
    }
    if entry.version != record.version || entry.version != verified.manifest.bundle_version {
        return differs("version");
    }
    Ok(())
}

/// The entry's name, version and requirements against the bundle's own
/// manifest, the one the publication's file list carries.
fn check_entry_against_bundle_manifest(
    entry: &IndexEntry,
    manifest: &ryeos_bundle::manifest::BundleManifest,
) -> Result<(), PullRefusal> {
    let differs = |what: &str| {
        Err(PullRefusal::IndexEntryDiffers(format!(
            "the index entry's {what} is not the bundle manifest's"
        )))
    };
    if entry.name != manifest.name {
        return differs("name");
    }
    if entry.version != manifest.version {
        return differs("version");
    }
    if entry.requires != manifest.requires_bundles {
        return differs("requires");
    }
    Ok(())
}

/// Where an index entry's publication is fetched from. `ServedIndex::verify`
/// runs `validate_shape`, which already checks every entry id; this is the
/// same check at the point the id enters a URL, before any URL is formed.
fn entry_target(
    origin: &str,
    entry: &IndexEntry,
    allow_internal: bool,
) -> HandlerResult<PullTarget> {
    if !is_publication_id(&entry.id) {
        return Err(index_refusal(ryeos_engine::trust::IndexRefusal::Malformed(
            "the entry id is not 32 lowercase hex digits".into(),
        )));
    }
    parse_target(&format!("{origin}/published/{}", entry.id), allow_internal)
        .map_err(PullRefusal::into_handler_error)
}

/// One bundle of a plan, ready for the shared pull.
struct PlannedPull {
    target: PullTarget,
    pins: Pins,
    indexed: IndexedPull,
}

/// What the registry form resolves to: the plan, dependencies first and the
/// named bundle last, and the requirements this node's installed bundles meet.
struct RegistryResolved {
    key_doc: PublicKeyDoc,
    plan: Vec<PlannedPull>,
    met_by_installed: Vec<(ryeos_engine::bundle_requirement::BundleRequirement, String)>,
}

/// An index entry as the planner reads it.
fn plan_entry(entry: &IndexEntry) -> ryeos_bundle::dependency_plan::PlanEntry {
    use ryeos_bundle::dependency_plan::{PlanEntry, PlanLane};
    PlanEntry {
        lane: match entry.lane {
            IndexLane::Publication => PlanLane::Publication,
            IndexLane::Native => PlanLane::Native,
        },
        name: entry.name.clone(),
        version: entry.version.clone(),
        record_hash: entry.record_hash.clone(),
        publisher: entry.publisher.clone(),
        requires: entry.requires.clone(),
    }
}

/// The registry form: load the pin, fetch and verify the registry's index,
/// apply the high-water, resolve `bundle@version` to one publication entry,
/// and plan its requirements from this node's installed bundles and the
/// index, all before any publication is fetched.
async fn resolve_through_registry(
    http: &PublicHttp,
    state: &AppState,
    registry: &str,
    bundle: &str,
    version: &str,
    allow_internal: bool,
    admit: bool,
) -> HandlerResult<RegistryResolved> {
    let refuse = PullRefusal::into_handler_error;
    if !(1..=64).contains(&bundle.len()) || !(1..=64).contains(&version.len()) {
        return Err(refuse(PullRefusal::Malformed(
            "bundle and version are each 1 to 64 bytes".into(),
        )));
    }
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
        .map_err(refuse)?;
    let index_url = format!("{origin}/published/index");
    let bytes = http
        .get_bounded(&index_url, MAX_INDEX_BYTES)
        .await
        .map_err(refuse)?
        .ok_or_else(|| {
            refuse(PullRefusal::FetchFailed(format!(
                "GET {index_url} answered more than {MAX_INDEX_BYTES} bytes"
            )))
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
    // The index's sequence is judged against the registry's high-water and
    // admitted, unless the caller writes nothing (a resolve-only pull), which
    // gets the same refusals and changes nothing.
    let digest = index.body.entries_digest().map_err(index_refusal)?;
    let judge = if admit {
        crate::registry_pin::admit_index
    } else {
        crate::registry_pin::check_index
    };
    judge(app_root, registry, index.body.sequence, &digest).map_err(registry_refusal)?;

    let entry = select_entry(&index, bundle, version)?;
    if entry.root_kind == PublicationRootKind::CatalogChannelPointer {
        // A catalog channel pointer names one exact coordinate, not a bundle
        // with requirements, so nothing is planned: the single pull is the
        // pointer itself.
        let target = entry_target(&origin, &entry, allow_internal)?;
        let pins = Pins::parse(&pin.node_fingerprint, &entry.record_hash).map_err(refuse)?;
        return Ok(RegistryResolved {
            key_doc,
            plan: vec![PlannedPull {
                target,
                pins,
                indexed: IndexedPull {
                    registry: registry.to_owned(),
                    sequence: index.body.sequence,
                    entry,
                },
            }],
            met_by_installed: Vec::new(),
        });
    }

    let (installed, _) = installed_bundles(state).map_err(|error| {
        refuse(PullRefusal::Malformed(format!(
            "read this node's installed bundles: {error:#}"
        )))
    })?;
    let candidates: Vec<_> = index.body.entries.iter().map(plan_entry).collect();
    let trust = &state.engine.node_trust_store;
    let is_pinned = |publisher: &str| publisher_admitted(trust, publisher);
    let plan = ryeos_bundle::dependency_plan::plan_pull(
        &plan_entry(&entry),
        &candidates,
        &installed,
        &is_pinned,
    )
    .map_err(|refusal| coded(refusal.code(), 422, refusal.to_string()))?;

    let mut planned = Vec::with_capacity(plan.fetch.len());
    for chosen in &plan.fetch {
        let entry = index
            .body
            .entries
            .iter()
            .find(|listed| listed.name == chosen.name && listed.version == chosen.version)
            .cloned()
            .ok_or_else(|| {
                refuse(PullRefusal::Malformed(format!(
                    "the plan chose `{}` {}, which the index does not list",
                    chosen.name, chosen.version
                )))
            })?;
        let target = entry_target(&origin, &entry, allow_internal)?;
        let pins = Pins::parse(&pin.node_fingerprint, &entry.record_hash).map_err(refuse)?;
        planned.push(PlannedPull {
            target,
            pins,
            indexed: IndexedPull {
                registry: registry.to_owned(),
                sequence: index.body.sequence,
                entry,
            },
        });
    }
    Ok(RegistryResolved {
        key_doc,
        plan: planned,
        met_by_installed: plan.met_by_installed,
    })
}

/// The one entry `name@version` names in a verified index: a bundle export,
/// or a catalog channel pointer for the set `name` and its `channel`. An index
/// that lists both for one name and label is refused rather than guessed at.
/// A name that matches neither answers the one channel refusal, so an unknown
/// set and an unpublished channel read alike; a bundle that exists under other
/// versions keeps its own refusal naming them.
fn select_entry(index: &ServedIndex, name: &str, version: &str) -> HandlerResult<IndexEntry> {
    // A root kind this pull does not fetch is refused by name, before any
    // other answer could stand in for it.
    if let Some(entry) = index.body.entries.iter().find(|entry| {
        entry.name == name
            && entry.version == version
            && entry.root_kind == PublicationRootKind::QualifiedProduct
    }) {
        return Err(PullRefusal::RootKindUnsupported {
            found: entry.root_kind,
            supported: PublicationRootKind::BundleExport,
        }
        .into_handler_error());
    }
    let pointer = index.resolve_channel_pointer(name, version);
    match (index.resolve(name, version), pointer) {
        (Ok(_), Some(_)) => Err(PullRefusal::NameAmbiguous {
            name: name.to_owned(),
            version: version.to_owned(),
        }
        .into_handler_error()),
        (Ok(_), None) => resolve_bundle_entry(index, name, version),
        (Err(_), Some(entry)) => Ok(entry.clone()),
        (Err(ryeos_engine::trust::ResolveRefusal::UnknownName(_)), None) => {
            Err(PullRefusal::ChannelUnknown {
                name: name.to_owned(),
                version: version.to_owned(),
            }
            .into_handler_error())
        }
        (Err(error), None) => Err(coded(error.code(), 422, error.to_string())),
    }
}

/// The one bundle-export entry `bundle@version` names in a verified index.
/// The index's own resolve considers bundle-export entries only, so a catalog
/// channel pointer's set name never comes back as a bundle name and never
/// reaches a bundle-name guard. An entry in any lane but the publication lane
/// is refused.
fn resolve_bundle_entry(
    index: &ServedIndex,
    bundle: &str,
    version: &str,
) -> HandlerResult<IndexEntry> {
    let entry = index
        .resolve(bundle, version)
        .map_err(|error| coded(error.code(), 422, error.to_string()))?
        .clone();
    if entry.root_kind != PublicationRootKind::BundleExport {
        return Err(PullRefusal::RootKindUnsupported {
            found: entry.root_kind,
            supported: PublicationRootKind::BundleExport,
        }
        .into_handler_error());
    }
    if entry.lane != IndexLane::Publication {
        return Err(PullRefusal::IndexLaneUnsupported {
            name: entry.name.clone(),
            version: entry.version.clone(),
            lane: "native",
        }
        .into_handler_error());
    }
    Ok(entry)
}

/// A refusal after earlier bundles of the plan were staged names those
/// stages: they stay staged until applied or cleared with
/// `ryeos bundle stage-clear`.
fn stopped_part_way(error: HandlerError, stages: &[Value]) -> HandlerError {
    if stages.is_empty() {
        return error;
    }
    let made: Vec<Value> = stages
        .iter()
        .map(|stage| {
            json!({
                "bundle_name": stage["bundle_name"],
                "tree_digest": stage["tree_digest"],
            })
        })
        .collect();
    let names = made
        .iter()
        .filter_map(|stage| stage["bundle_name"].as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let note = format!("staged before the refusal, and still staged: {names}");
    match error {
        HandlerError::Structured {
            code,
            status,
            mut body,
        } => {
            if let Some(object) = body.as_object_mut() {
                object.insert("staged_before_refusal".to_owned(), json!(made));
            }
            HandlerError::Structured { code, status, body }
        }
        HandlerError::Forbidden(text) => HandlerError::Forbidden(format!("{text}; {note}")),
        HandlerError::BadRequest(text) => HandlerError::BadRequest(format!("{text}; {note}")),
        HandlerError::Conflict(text) => HandlerError::Conflict(format!("{text}; {note}")),
        HandlerError::Internal(text) => HandlerError::Internal(format!("{text}; {note}")),
        HandlerError::NotFound => HandlerError::NotFound,
    }
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    // The URL is fetched by the node, so the service is the operator's alone,
    // judged before anything is fetched; `operator_caller` then also refuses a
    // forwarded request, which a publication pull never accepts.
    ryeos_app::operator_authority::require_admitted_operator(&state, &ctx)
        .map_err(|error| HandlerError::Forbidden(format!("{error:#}")))?;
    super::publication::operator_caller(&ctx, &state)?;
    let refuse = PullRefusal::into_handler_error;

    match req.form().map_err(refuse)? {
        Form::Link { url, node, expect } => {
            if req.resolve_only {
                return Err(refuse(PullRefusal::RequestForm(
                    "resolve_only applies to a <set>@<channel> pull by name, not to a link".into(),
                )));
            }
            let pins = Pins::parse(node, expect).map_err(refuse)?;
            let target = parse_target(url, req.allow_internal).map_err(refuse)?;
            let http = PublicHttp::new(req.allow_internal).map_err(refuse)?;
            let (key_doc, _) = fetch_node_key(&http, &target.origin, &pins.node)
                .await
                .map_err(refuse)?;
            pull_publication(http, key_doc, pins, target, None, None, &[], &ctx, &state)
                .await
                .map(|pulled| pulled.answer)
        }
        Form::Registry {
            from,
            bundle,
            version,
            update,
        } => {
            let registry = crate::registry_pin::choose_registry(&state.config.app_root, from)
                .map_err(registry_refusal)?;
            let http = PublicHttp::new(req.allow_internal).map_err(refuse)?;
            let RegistryResolved {
                key_doc,
                plan,
                met_by_installed,
            } = resolve_through_registry(
                &http,
                &state,
                &registry,
                bundle,
                version,
                req.allow_internal,
                !req.resolve_only,
            )
            .await?;
            let is_channel = plan.last().is_some_and(|planned| {
                planned.indexed.entry.root_kind == PublicationRootKind::CatalogChannelPointer
            });
            if is_channel {
                if update.is_some() {
                    return Err(refuse(PullRefusal::RequestForm(
                        "replace applies to a bundle; a catalog channel is never installed in place"
                            .into(),
                    )));
                }
                let planned = plan.into_iter().next().ok_or_else(|| {
                    refuse(PullRefusal::Malformed(
                        "the pull plan names no catalog channel".into(),
                    ))
                })?;
                return channel::pull_channel(
                    http,
                    key_doc,
                    planned.pins,
                    planned.target,
                    planned.indexed,
                    req.resolve_only,
                    &state,
                )
                .await;
            }
            if req.resolve_only {
                return Err(refuse(PullRefusal::RequestForm(
                    "resolve_only applies to a catalog channel; this name is a bundle".into(),
                )));
            }
            let plan_answer: Vec<Value> = plan
                .iter()
                .map(|planned| {
                    let entry = &planned.indexed.entry;
                    json!({
                        "name": entry.name,
                        "version": entry.version,
                        "record_hash": entry.record_hash,
                        "publication_id": entry.id,
                    })
                })
                .collect();
            let met_answer: Vec<Value> = met_by_installed
                .iter()
                .map(|(requirement, installed)| {
                    json!({
                        "name": requirement.name,
                        "requires": requirement.version,
                        "installed_version": installed,
                    })
                })
                .collect();
            // An update is judged from the index entry before anything is
            // staged, so a refusal or an already-current answer leaves nothing
            // staged. The pull of the named bundle judges it again from the
            // verified record.
            if let Some(update) = update {
                let root = plan.last().ok_or_else(|| {
                    refuse(PullRefusal::Malformed(
                        "the pull plan names no bundle".into(),
                    ))
                })?;
                let entry = &root.indexed.entry;
                let target = LaneCoordinate {
                    publisher_fingerprint: entry.publisher.clone(),
                    node_fingerprint: root.pins.node.clone(),
                    index_sequence: Some(root.indexed.sequence),
                    version: entry.version.clone(),
                    record_hash: entry.record_hash.clone(),
                };
                if let PullUpdate::AlreadyCurrent { version } =
                    judge_update_on_node(&state, &entry.name, &target, update)?
                {
                    return Ok(json!({
                        "registry": registry,
                        "plan": plan_answer,
                        "met_by_installed": met_answer,
                        "stages": [],
                        "update": already_current_answer(&entry.name, &version, &entry.record_hash),
                    }));
                }
            }
            // Each planned bundle is staged in order; a later one counts the
            // earlier ones as present, since the plan applies them first.
            let mut stages: Vec<Value> = Vec::with_capacity(plan.len());
            let mut earlier: Vec<Earlier> = Vec::with_capacity(plan.len());
            let last = plan.len().saturating_sub(1);
            for (position, planned) in plan.into_iter().enumerate() {
                let pulled = pull_publication(
                    http.clone(),
                    key_doc.clone(),
                    planned.pins,
                    planned.target,
                    Some(planned.indexed),
                    // The named bundle is the last of the plan; its
                    // dependencies are new installs.
                    update.filter(|_| position == last),
                    &earlier,
                    &ctx,
                    &state,
                )
                .await
                .map_err(|error| stopped_part_way(error, &stages))?;
                earlier.extend(pulled.staged);
                stages.push(pulled.answer);
            }
            Ok(json!({
                "registry": registry,
                "plan": plan_answer,
                "met_by_installed": met_answer,
                "stages": stages,
            }))
        }
    }
}

/// A bundle staged earlier in the same plan: what a later bundle's
/// requirements may count on.
#[derive(Debug, Clone)]
struct Earlier {
    name: String,
    version: String,
    provides_kinds: Vec<String>,
}

/// What one pull answered, and the bundle it staged (`None` when it answered
/// with the repair of an earlier interrupted install and staged nothing).
struct Pulled {
    answer: Value,
    staged: Option<Earlier>,
}

/// The pull both forms run once the node key is checked: the record, its
/// countersignature and manifest, the publisher pin, the lane rules, then
/// every blob. `indexed` carries the registry entry the pull was resolved
/// from; it is compared with what was verified before anything is staged.
/// `update` makes the pull an update of the installed bundle of the name,
/// which is judged on the verified record before any blob is fetched.
/// `earlier` are the bundles of the same plan already staged.
#[allow(clippy::too_many_arguments)]
async fn pull_publication(
    http: PublicHttp,
    key_doc: PublicKeyDoc,
    pins: Pins,
    target: PullTarget,
    indexed: Option<IndexedPull>,
    update: Option<Update>,
    earlier: &[Earlier],
    ctx: &HandlerContext,
    state: &Arc<AppState>,
) -> HandlerResult<Pulled> {
    let refuse = PullRefusal::into_handler_error;
    let node_key = check_public_key(&key_doc, &pins.node).map_err(refuse)?;

    // 2 and 3. The record, its countersignature and its manifest.
    let described = http
        .get_json(
            &format!("{}/published/{}", target.origin, target.id),
            DESCRIBE_MAX_BYTES,
        )
        .await
        .map_err(refuse)?;
    let verified = verify_publication(&described, &node_key, &pins, lillux::time::unix_secs_now())
        .map_err(refuse)?;
    if verified.served.record.id != target.id {
        return Err(refuse(PullRefusal::Malformed(
            "the record's id is not the id in the URL".into(),
        )));
    }
    if let Some(indexed) = &indexed {
        check_entry_against_publication(&indexed.entry, &verified).map_err(refuse)?;
    }
    let bundle_name = verified.manifest.bundle_name.clone();
    super::bundle_install::validate_name(&bundle_name)
        .map_err(|error| refuse(PullRefusal::Malformed(format!("{error:#}"))))?;

    // 4. Trust is the node's own: refuse before any blob moves.
    check_publisher_pinned(
        &state.engine.node_trust_store,
        &verified.manifest,
        &verified.served.record.publisher_public,
    )
    .map_err(refuse)?;
    check_manifest_standing(&state.engine.node_trust_store, &verified.manifest).map_err(refuse)?;
    check_publisher_namespace(&state.engine.node_trust_store, &verified.manifest)
        .map_err(refuse)?;
    let response = export_response(&verified.manifest);
    validate_export_response(&response, &bundle_name)
        .map_err(|error| refuse(PullRefusal::BlobMismatch(format!("{error:#}"))))?;
    if response.entries.is_empty() {
        return Err(refuse(PullRefusal::ManifestMismatch(
            "the manifest has no files".into(),
        )));
    }
    let replaced_version = match (update, &indexed) {
        (None, _) => {
            precheck_pull_name(&bundle_name, &state.node_config.bundles)?;
            None
        }
        (Some(_), None) => {
            return Err(refuse(PullRefusal::RequestForm(
                "an update is a pull by name through a registry".into(),
            )));
        }
        (Some(update), Some(indexed)) => {
            let target_coordinate = LaneCoordinate {
                publisher_fingerprint: publisher_fingerprint(&verified.manifest).to_owned(),
                node_fingerprint: pins.node.clone(),
                index_sequence: Some(indexed.sequence),
                version: verified.manifest.bundle_version.clone(),
                record_hash: pins.expect.clone(),
            };
            match judge_update_on_node(state, &bundle_name, &target_coordinate, update)? {
                PullUpdate::AlreadyCurrent { version } => {
                    return Ok(Pulled {
                        answer: already_current_answer(&bundle_name, &version, &pins.expect),
                        staged: None,
                    });
                }
                PullUpdate::Replace { installed_version } => Some(installed_version),
            }
        }
    };
    if let Some(report) =
        precheck_install(&bundle_name, state, replaced_version.is_some()).map_err(classify)?
    {
        // That report is a repair of an earlier interrupted install, not this
        // pull. A pull by name answers only for the entry it resolved, so it
        // refuses here and the operator pulls again.
        if indexed.is_some() {
            return Err(coded(
                "bundle_install_reconciled",
                409,
                format!(
                    "an earlier interrupted install of `{bundle_name}` was reconciled \
                     ({report}); the requested pull did not run and nothing was staged: \
                     pull again"
                ),
            ));
        }
        return Ok(Pulled {
            answer: report,
            staged: None,
        });
    }

    // Fetch every blob, hash it against its manifest entry, and stage the
    // tree. Nothing is registered: a live install cannot change the
    // registrations the signed completion record pins.
    let source = PublicBlobSource {
        http,
        origin: target.origin.clone(),
        id: target.id.clone(),
        sizes: response
            .entries
            .iter()
            .map(|entry| (entry.hash.clone(), entry.size))
            .collect(),
    };
    // The lane's rules run on the publication's own manifest and file list
    // before any other blob is fetched: the manifest is the one blob read
    // first, hashed against its entry, and the paths are compared with it.
    let grants = lane_grants_for(&bundle_name, state)?;
    let bundle_manifest = check_lane_before_fetch(
        &source,
        &response.entries,
        &bundle_name,
        &grants,
        earlier,
        replaced_version.is_some(),
        state,
    )
    .await
    .map_err(|error| lane_error(error, refuse))?;
    if replaced_version.is_some() {
        // The target's own version, now read from its manifest, must not
        // leave another installed bundle's requirements unmet.
        refuse_stranding_on_node(state, &bundle_name, &bundle_manifest.version)?;
    }
    if let Some(indexed) = &indexed {
        check_entry_against_bundle_manifest(&indexed.entry, &bundle_manifest).map_err(refuse)?;
    }
    let canonical_manifest = lillux::canonical_json(
        &serde_json::to_value(&verified.manifest)
            .map_err(|error| refuse(PullRefusal::Malformed(format!("the manifest: {error}"))))?,
    )
    .map_err(|_| {
        refuse(PullRefusal::ManifestMismatch(
            "the manifest is not canonicalizable".into(),
        ))
    })?;
    let evidence = vec![
        (
            "publication.json".to_owned(),
            serde_json::to_vec(&verified.served)
                .map_err(|error| refuse(PullRefusal::Malformed(format!("the record: {error}"))))?,
        ),
        ("manifest.json".to_owned(), canonical_manifest.into_bytes()),
        (
            "origin-public-key.json".to_owned(),
            serde_json::to_vec(&json!({
                "fingerprint": key_doc.fingerprint,
                "signing_key": key_doc.signing_key,
            }))
            .map_err(|error| {
                refuse(PullRefusal::Malformed(format!("the key document: {error}")))
            })?,
        ),
    ];
    let mut staged = stage_entries(
        state,
        &ctx.fingerprint,
        &bundle_name,
        &source,
        &response.entries,
        StageOrigin {
            source: ryeos_node::bundle_staging::StagedSource {
                kind: ryeos_node::bundle_staging::SOURCE_PUBLICATION.to_owned(),
                origin: format!("publication:{}", target.id),
                publication_record_hash: Some(pins.expect.clone()),
                pinned_node: Some(pins.node.clone()),
                manifest_hash: Some(
                    verified
                        .served
                        .record
                        .bundle_export_manifest_hash()
                        .map_err(|error| refuse(shape_refusal("the record", error)))?
                        .to_owned(),
                ),
                index_sequence: indexed.as_ref().map(|indexed| indexed.sequence),
            },
            evidence,
        },
    )
    .await
    .map_err(classify)?;
    if let Some(object) = staged.as_object_mut() {
        object.insert("publication_id".to_owned(), json!(target.id));
        object.insert("record_hash".to_owned(), json!(pins.expect));
        object.insert("node_fingerprint".to_owned(), json!(pins.node));
        if let Some(indexed) = &indexed {
            object.insert("registry".to_owned(), json!(indexed.registry));
            object.insert("index_sequence".to_owned(), json!(indexed.sequence));
            object.insert("index_entry_id".to_owned(), json!(indexed.entry.id));
        }
        if let (Some(from_version), Some(update)) = (&replaced_version, update) {
            let to_version = &bundle_manifest.version;
            object.insert(
                "update".to_owned(),
                json!({
                    "replaces": true,
                    "from_version": from_version,
                    "to_version": to_version,
                    "allow_rollback": update.allow_rollback,
                }),
            );
            object.insert(
                "receipt".to_owned(),
                json!(update_receipt(
                    &bundle_name,
                    from_version,
                    to_version,
                    update.allow_rollback
                )),
            );
        }
    }
    Ok(Pulled {
        answer: staged,
        staged: Some(Earlier {
            name: bundle_name,
            version: bundle_manifest.version,
            provides_kinds: bundle_manifest.provides_kinds,
        }),
    })
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:bundle/pull",
    endpoint: "bundle.pull",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.bundle/pull"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

mod channel;
pub(crate) use channel::staged_channel_roots;

#[cfg(test)]
mod tests;
