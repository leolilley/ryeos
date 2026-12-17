//! Remote descriptor v3: a node-signed trust pin a remote operator hands to
//! other operators, and the in-daemon builder that produces it.
//!
//! The descriptor binds the remote's name, URL, site identity, vault
//! fingerprint and node key together, and is signed by that node key. The
//! signature is a self-signature: it proves the producer held the key it
//! pins and makes the bound fields tamper-evident. The out-of-band check
//! that the key is the right one remains the fingerprint. The node key never
//! leaves the daemon: only the daemon builds and signs descriptors.

use anyhow::{Context, Result, bail};
use base64::Engine;
use lillux::crypto::{Ed25519SigningKey, PublicKey};
use ryeos_core_tools::actions::hosted_policy::LoadedHostedNodePolicy;
use ryeos_node_runtime::identity::NodeIdentity;
use serde::{Deserialize, Serialize};

/// The only descriptor version this build reads and writes.
pub const REMOTE_DESCRIPTOR_VERSION: u32 = 3;

/// The keyless lanes a descriptor may say the node serves. A name outside
/// this list is refused when a descriptor is built.
pub const KNOWN_SERVED_LANES: &[&str] = &["publication"];

/// The one descriptor type, read and written by every party.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RemoteDescriptor {
    pub version: u32,
    pub name: String,
    /// Public URL callers dial. Signed when present. A descriptor without
    /// one describes an inbound-only node, one behind NAT that only calls in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The remote node's site identity (`site:<fingerprint>`).
    pub site_id: String,
    /// Fingerprint of the remote node's vault public key.
    pub vault_fingerprint: String,
    pub node: RemoteDescriptorNode,
    /// The rules a remote applies before it pushes to this node. A pin made
    /// from a descriptor without them pushes nothing to the remote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_ignore: Option<ryeos_app::ignore::IgnoreConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<AdmissionDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderDescriptor>,
    /// When the operator issued this descriptor, in unix seconds. Advice
    /// for a reader; no pin expires by it.
    pub issued_at: u64,
    /// The distributed-substrate protocol versions this node speaks.
    pub protocol_versions: Vec<u64>,
    /// The keyless lanes this node serves (`publication`: the `/published`
    /// reads). Advice only: a reader still verifies every signature itself,
    /// and the live list is read from the lane, not from here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub serves: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RemoteDescriptorNode {
    /// Remote node Ed25519 public key in `ed25519:<base64>` form.
    pub public_key: String,
    /// Fingerprint of `public_key`.
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdmissionDescriptor {
    pub mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProviderDescriptor {
    pub name: String,
}

/// Why a descriptor document was refused. Each variant has a stable code and
/// names the cure.
#[derive(Debug)]
pub enum RemoteDescriptorError {
    /// No signature line: a version 1 descriptor or a hand-written file.
    Unsigned,
    /// The document is not a version 2 descriptor.
    Malformed(String),
    /// Signed by a key other than the node key the descriptor pins.
    WrongSigner { signer: String, pinned: String },
    /// The content or signature does not verify under the pinned key.
    Tampered(String),
    /// A valid descriptor of a node other than the one the reader pinned.
    FingerprintUnpinned { found: String, expected: String },
}

impl RemoteDescriptorError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unsigned => "remote_descriptor_unsigned",
            Self::Malformed(_) => "remote_descriptor_malformed",
            Self::WrongSigner { .. } => "remote_descriptor_wrong_signer",
            Self::Tampered(_) => "remote_descriptor_tampered",
            Self::FingerprintUnpinned { .. } => "remote_descriptor_fingerprint_unpinned",
        }
    }
}

impl std::fmt::Display for RemoteDescriptorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const CURE: &str = "Ask the remote operator to re-export it with \
            `ryeos remote-descriptor` on the remote node";
        match self {
            Self::Unsigned => write!(
                f,
                "remote_descriptor_unsigned: the descriptor carries no `# ryeos:signed:` line; \
                 only signed version {REMOTE_DESCRIPTOR_VERSION} descriptors are accepted. {CURE}"
            ),
            Self::Malformed(reason) => write!(
                f,
                "remote_descriptor_malformed: the descriptor is not a valid version \
                 {REMOTE_DESCRIPTOR_VERSION} descriptor: {reason}. {CURE}"
            ),
            Self::WrongSigner { signer, pinned } => write!(
                f,
                "remote_descriptor_wrong_signer: the descriptor pins node key {pinned} but is \
                 signed by {signer}. A descriptor must be signed by the node key it pins. {CURE}"
            ),
            Self::Tampered(reason) => write!(
                f,
                "remote_descriptor_tampered: the descriptor {reason}. It was edited after \
                 signing or is damaged. {CURE}"
            ),
            Self::FingerprintUnpinned { found, expected } => write!(
                f,
                "remote_descriptor_fingerprint_unpinned: the descriptor is a valid one for node \
                 key {found}, not the pinned {expected}. Nothing was kept. Check the URL and the \
                 fingerprint with the remote operator"
            ),
        }
    }
}

impl std::error::Error for RemoteDescriptorError {}

/// Where the descriptor the operator last issued is kept: node state, read by
/// the keyless `/published/node` route.
pub fn issued_descriptor_path(app_root: &std::path::Path) -> std::path::PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf())
        .state()
        .join("issued-remote-descriptor.yaml")
}

/// File mode of the issued descriptor: it is public, and the mode is set
/// when the file is published, never left to the umask.
const ISSUED_DESCRIPTOR_MODE: u32 = 0o644;

/// Keep `signed_text` as this node's issued descriptor, replacing the last.
pub fn store_issued_descriptor(app_root: &std::path::Path, signed_text: &str) -> Result<()> {
    lillux::atomic_fs::atomic_write_with_mode(
        &issued_descriptor_path(app_root),
        signed_text.as_bytes(),
        ISSUED_DESCRIPTOR_MODE,
    )
    .map_err(|e| anyhow::anyhow!("failed to store the issued descriptor: {e}"))
}

/// The issued descriptor text, `None` when the operator has issued none.
pub fn read_issued_descriptor(app_root: &std::path::Path) -> std::io::Result<Option<String>> {
    match std::fs::read_to_string(issued_descriptor_path(app_root)) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

const VAULT_FINGERPRINT_TAG: &str = "sha256:";

/// The one wire form of a vault fingerprint, `sha256:<hex>` (decision 101):
/// what a v3 descriptor carries and what the live `/public-key` answer
/// reports. The node's own state holds the bare hex; this is the only place
/// it is tagged, and nothing reads the bare form off the wire.
pub fn tagged_vault_fingerprint(bare_hex: &str) -> String {
    format!("{VAULT_FINGERPRINT_TAG}{bare_hex}")
}

/// Whether a stored or wire vault fingerprint is written `sha256:<hex>`:
/// the tag and at least one character after it.
pub fn is_tagged_vault_fingerprint(value: &str) -> bool {
    value
        .strip_prefix(VAULT_FINGERPRINT_TAG)
        .is_some_and(|rest| !rest.is_empty())
}

/// Whether two wire vault fingerprints are the same value. Both sides are
/// the tagged form; a bare value never equals a tagged one, so a peer that
/// still answers bare is a mismatch, not a second accepted shape.
pub fn vault_fingerprints_match(a: &str, b: &str) -> bool {
    a == b
}

/// The content-hash identity of a signed descriptor document: the tagged
/// SHA-256 of its exact text.
pub fn descriptor_id(signed_text: &str) -> String {
    format!("sha256:{}", lillux::sha256_hex(signed_text.as_bytes()))
}

impl RemoteDescriptor {
    /// Render the signed document.
    pub fn render_signed(&self, node_key: &Ed25519SigningKey) -> Result<String> {
        let body = serde_yaml::to_string(self).context("failed to serialize descriptor YAML")?;
        Ok(lillux::signature::sign_content(&body, node_key, "#", None))
    }

    /// Parse a signed descriptor and verify its signature under the node key
    /// the descriptor itself pins.
    pub fn parse_signed(text: &str) -> Result<Self, RemoteDescriptorError> {
        if !text.lines().any(|line| line.contains("ryeos:signed:")) {
            return Err(RemoteDescriptorError::Unsigned);
        }
        let descriptor: RemoteDescriptor = serde_yaml::from_str(text)
            .map_err(|e| RemoteDescriptorError::Malformed(e.to_string()))?;
        if descriptor.version != REMOTE_DESCRIPTOR_VERSION {
            return Err(RemoteDescriptorError::Malformed(format!(
                "version {} is not supported",
                descriptor.version
            )));
        }
        if !is_tagged_vault_fingerprint(&descriptor.vault_fingerprint) {
            return Err(RemoteDescriptorError::Malformed(
                "vault_fingerprint must be written sha256:<hex>".to_owned(),
            ));
        }
        let key = decode_node_key(&descriptor.node.public_key)
            .map_err(|e| RemoteDescriptorError::Malformed(format!("node.public_key: {e}")))?;
        let actual = lillux::crypto::fingerprint(&key);
        if actual != descriptor.node.fingerprint {
            return Err(RemoteDescriptorError::Malformed(format!(
                "node.fingerprint {} does not match node.public_key (fingerprint {actual})",
                descriptor.node.fingerprint
            )));
        }
        match ryeos_engine::trust::verify_node_signed_text(
            std::path::Path::new("remote-descriptor"),
            text.as_bytes(),
            &key,
        ) {
            Ok(_) => Ok(descriptor),
            Err(ryeos_engine::trust::TrustError::RecordUnsigned { .. }) => {
                Err(RemoteDescriptorError::Unsigned)
            }
            Err(ryeos_engine::trust::TrustError::RecordWrongSigner { signer, node, .. }) => {
                Err(RemoteDescriptorError::WrongSigner {
                    signer,
                    pinned: node,
                })
            }
            Err(other) => Err(RemoteDescriptorError::Tampered(
                tamper_reason(&other).to_string(),
            )),
        }
    }
}

impl RemoteDescriptor {
    /// Parse a signed descriptor and require that its node key is the one the
    /// reader pinned out of band (`expected` is a fingerprint, with or without
    /// a `fp:` prefix). The fingerprint is compared after the signature
    /// verifies, so a forged document is told apart from a genuine one of
    /// another node.
    pub fn parse_signed_pinned(text: &str, expected: &str) -> Result<Self, RemoteDescriptorError> {
        let descriptor = Self::parse_signed(text)?;
        // The body names the node it describes: its site is the site of the
        // key that signed it, so one node cannot serve another's descriptor
        // as its own.
        if descriptor.site_id != format!("site:{}", descriptor.node.fingerprint) {
            return Err(RemoteDescriptorError::Malformed(format!(
                "site_id {} is not the site of node {}",
                descriptor.site_id, descriptor.node.fingerprint
            )));
        }
        let expected = expected.strip_prefix("fp:").unwrap_or(expected);
        if descriptor.node.fingerprint != expected {
            return Err(RemoteDescriptorError::FingerprintUnpinned {
                found: descriptor.node.fingerprint,
                expected: expected.to_owned(),
            });
        }
        Ok(descriptor)
    }
}

fn tamper_reason(error: &ryeos_engine::trust::TrustError) -> &str {
    match error {
        ryeos_engine::trust::TrustError::RecordTampered { reason, .. } => reason.as_str(),
        _ => "does not verify under its pinned node key",
    }
}

fn decode_node_key(input: &str) -> Result<PublicKey> {
    use crate::signature_check::KeyRefusal;
    let key = crate::signature_check::role_key(input, lillux::crypto::role::REMOTE_NODE).map_err(
        |refusal| match refusal {
            KeyRefusal::NotAdmitted(typed) => anyhow::Error::new(
                crate::signature_check::not_admitted_refusal("node.public_key", &typed),
            ),
            KeyRefusal::Untagged(detail) => {
                anyhow::anyhow!(
                    "node.public_key must be a tagged <algorithm>:<base64> key: {detail}"
                )
            }
            KeyRefusal::Base64 => anyhow::anyhow!("invalid base64 ed25519 public key"),
            KeyRefusal::Length => anyhow::anyhow!("ed25519 public key must be 32 bytes"),
            KeyRefusal::Invalid(detail) => anyhow::anyhow!("invalid ed25519 public key: {detail}"),
        },
    )?;
    key.as_ed25519()
        .copied()
        .ok_or_else(|| anyhow::anyhow!("must start with ed25519:"))
}

/// What the operator asks a descriptor to say.
#[derive(Debug, Default)]
pub struct DescriptorRequest {
    pub name: String,
    /// `None` exports an inbound-only descriptor.
    pub url: Option<String>,
    pub capabilities: Vec<String>,
    pub admission_mode: Option<String>,
    pub provider_name: Option<String>,
    /// Keyless lanes to say this node serves; each must be in
    /// `KNOWN_SERVED_LANES`.
    pub serves: Vec<String>,
}

/// Build and sign the descriptor of this node. The hosted-node policy decides
/// which URLs and admission modes may be advertised.
pub fn build_signed_descriptor(
    request: DescriptorRequest,
    identity: &NodeIdentity,
    vault_fingerprint: &str,
    hosted_policy: &LoadedHostedNodePolicy,
) -> Result<(RemoteDescriptor, String)> {
    let name = request.name.trim();
    if name.is_empty() {
        bail!("name must not be empty");
    }
    let url = match request.url.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(url) => {
            let url = url.trim_end_matches('/').to_string();
            enforce_hosted_transport_policy(&url, hosted_policy)?;
            Some(url)
        }
    };
    if vault_fingerprint.trim().is_empty() {
        bail!("this node has no vault public key; run `ryeos init` first");
    }

    let requested_admission_mode = request
        .admission_mode
        .as_deref()
        .map(str::trim)
        .filter(|mode| !mode.is_empty())
        .map(String::from);
    let mut capabilities = request
        .capabilities
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    capabilities.sort();
    capabilities.dedup();

    let admission = match (
        hosted_policy.admission_enabled,
        requested_admission_mode.as_deref(),
    ) {
        (true, None | Some("one_time_token")) => Some(AdmissionDescriptor {
            mode: "one_time_token".to_string(),
        }),
        (true, Some(_)) => bail!(
            "hosted-node policy from {} supports only one_time_token admission",
            hosted_policy.source_file.display()
        ),
        (false, None) => None,
        (false, Some(_)) => {
            bail!("admission_mode cannot be advertised while hosted-node admission is disabled")
        }
    };
    let mut serves = request
        .serves
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    serves.sort();
    serves.dedup();
    if let Some(unknown) = serves
        .iter()
        .find(|lane| !KNOWN_SERVED_LANES.contains(&lane.as_str()))
    {
        bail!(
            "serves lane `{unknown}` is not one this node knows (known: {})",
            KNOWN_SERVED_LANES.join(", ")
        );
    }
    let provider = request.provider_name.and_then(|name| {
        let name = name.trim().to_string();
        (!name.is_empty()).then_some(ProviderDescriptor { name })
    });
    let descriptor = RemoteDescriptor {
        version: REMOTE_DESCRIPTOR_VERSION,
        name: name.to_string(),
        url,
        site_id: identity.site_id(),
        vault_fingerprint: tagged_vault_fingerprint(vault_fingerprint),
        ingest_ignore: Some(ryeos_app::ignore::IgnoreConfig {
            patterns: hosted_policy.ingest_ignore_patterns.clone(),
        }),
        node: RemoteDescriptorNode {
            public_key: format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD
                    .encode(identity.verifying_key().as_bytes())
            ),
            fingerprint: identity.fingerprint().to_string(),
        },
        capabilities,
        admission,
        provider,
        issued_at: lillux::time::unix_secs_now(),
        protocol_versions: vec![crate::remote::client::DISTRIBUTED_SUBSTRATE_PROTOCOL_VERSION],
        serves,
    };
    let yaml = descriptor.render_signed(identity.signing_key())?;
    Ok((descriptor, yaml))
}

fn enforce_hosted_transport_policy(url: &str, policy: &LoadedHostedNodePolicy) -> Result<()> {
    if url.starts_with("https://") {
        return Ok(());
    }
    if policy.allow_loopback_http && is_loopback_http_url(url) {
        return Ok(());
    }
    bail!(
        "hosted-node policy requires HTTPS descriptor URLs except for explicitly allowed loopback HTTP; policy source {}",
        policy.source_file.display()
    )
}

fn is_loopback_http_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .rsplit_once('@')
        .map(|(_, authority)| authority)
        .unwrap_or(rest);
    let host = authority
        .strip_prefix('[')
        .and_then(|authority| authority.split_once(']').map(|(host, _)| host))
        .unwrap_or_else(|| authority.split(':').next().unwrap_or(authority));
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }

    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    fn identity() -> (tempfile::TempDir, NodeIdentity) {
        let dir = tempfile::tempdir().unwrap();
        let identity = NodeIdentity::create(&dir.path().join("node-key.pem")).unwrap();
        (dir, identity)
    }

    fn policy(admission: bool, loopback: bool) -> LoadedHostedNodePolicy {
        LoadedHostedNodePolicy {
            policy: serde_json::from_value(serde_json::json!({
                "schema": 1,
                "admission_enabled": admission,
                "admission_token_ttl_secs": if admission { Some(600) } else { None },
                "allow_loopback_http": loopback,
            }))
            .expect("hosted policy shape"),
            ingest_ignore_patterns: vec!["target/".into()],
            source_file: std::path::PathBuf::from("hosted.yaml"),
        }
    }

    fn request(url: &str) -> DescriptorRequest {
        DescriptorRequest {
            name: "hosted-prod".into(),
            url: Some(url.into()),
            ..Default::default()
        }
    }

    fn build(url: &str, identity: &NodeIdentity) -> (RemoteDescriptor, String) {
        build_signed_descriptor(request(url), identity, "sha256:vault", &policy(true, true))
            .unwrap()
    }

    #[test]
    fn built_descriptor_is_signed_by_the_node_key_and_verifies() {
        let (_dir, identity) = identity();
        let (descriptor, yaml) = build("https://node.example.com/", &identity);
        assert_eq!(RemoteDescriptor::parse_signed(&yaml).unwrap(), descriptor);
        assert_eq!(descriptor.url.as_deref(), Some("https://node.example.com"));
        assert_eq!(descriptor.ingest_ignore.unwrap().patterns, ["target/"]);
        assert_eq!(descriptor.site_id, identity.site_id());
        assert_eq!(descriptor.admission.unwrap().mode, "one_time_token");
    }

    #[test]
    fn admission_is_omitted_when_the_policy_disables_it() {
        let (_dir, identity) = identity();
        let (descriptor, _) = build_signed_descriptor(
            request("https://node.example.com"),
            &identity,
            "sha256:vault",
            &policy(false, true),
        )
        .unwrap();
        assert!(descriptor.admission.is_none());
    }

    #[test]
    fn hosted_policy_gates_urls_and_admission_modes() {
        let (_dir, identity) = identity();
        let refuse = |request: DescriptorRequest, policy: LoadedHostedNodePolicy| {
            build_signed_descriptor(request, &identity, "sha256:vault", &policy)
                .unwrap_err()
                .to_string()
        };
        for (url, policy) in [
            ("http://node.example.com", policy(true, true)),
            ("http://127.example.com", policy(true, true)),
            ("http://127.0.0.1:8000", policy(true, false)),
        ] {
            assert!(refuse(request(url), policy).contains("requires HTTPS descriptor URLs"));
        }
        for url in ["http://127.0.0.1:8000", "http://[::1]:8000"] {
            build(url, &identity);
        }
        let mut other_mode = request("https://node.example.com");
        other_mode.admission_mode = Some("provider_session".into());
        assert!(refuse(other_mode, policy(true, true)).contains("supports only one_time_token"));
    }

    #[test]
    fn built_descriptor_states_its_protocol_lanes_and_issue_time() {
        let (_dir, identity) = identity();
        let mut asked = request("https://node.example.com");
        asked.serves = vec![" publication ".into(), "publication".into()];
        let before = lillux::time::unix_secs_now();
        let (descriptor, yaml) =
            build_signed_descriptor(asked, &identity, "sha256:vault", &policy(true, true)).unwrap();
        assert_eq!(descriptor.version, 3);
        assert_eq!(
            descriptor.protocol_versions,
            [crate::remote::client::DISTRIBUTED_SUBSTRATE_PROTOCOL_VERSION]
        );
        assert_eq!(descriptor.serves, ["publication"]);
        assert!(descriptor.issued_at >= before);
        assert_eq!(RemoteDescriptor::parse_signed(&yaml).unwrap(), descriptor);
    }

    #[test]
    fn an_unknown_served_lane_is_refused() {
        let (_dir, identity) = identity();
        let mut asked = request("https://node.example.com");
        asked.serves = vec!["telemetry".into()];
        let err = build_signed_descriptor(asked, &identity, "sha256:vault", &policy(true, true))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("`telemetry` is not one this node knows"),
            "{err}"
        );
    }

    #[test]
    fn descriptor_id_is_the_tagged_hash_of_the_exact_text() {
        let (_dir, identity) = identity();
        let (_, yaml) = build("https://node.example.com", &identity);
        let id = descriptor_id(&yaml);
        assert!(id.starts_with("sha256:"));
        assert_eq!(id, descriptor_id(&yaml));
        assert_eq!(
            id,
            format!("sha256:{}", lillux::sha256_hex(yaml.as_bytes()))
        );
        assert_ne!(id, descriptor_id(&format!("{yaml}\n")));
    }

    #[test]
    fn a_version_2_descriptor_is_refused_with_the_re_export_cure() {
        let (_dir, identity) = identity();
        let (mut descriptor, _) = build("https://node.example.com", &identity);
        descriptor.version = 2;
        let v2 = descriptor.render_signed(identity.signing_key()).unwrap();
        let err = RemoteDescriptor::parse_signed(&v2).unwrap_err();
        assert_eq!(err.code(), "remote_descriptor_malformed");
        assert!(err.to_string().contains("ryeos remote-descriptor"));
    }

    #[test]
    fn a_descriptor_with_a_bare_vault_fingerprint_is_refused_at_parse() {
        let (_dir, identity) = identity();
        let (mut descriptor, _) = build("https://node.example.com", &identity);
        descriptor.vault_fingerprint = "a".repeat(64);
        let bare = descriptor.render_signed(identity.signing_key()).unwrap();
        let err = RemoteDescriptor::parse_signed(&bare).unwrap_err();
        assert_eq!(err.code(), "remote_descriptor_malformed");
        assert!(err.to_string().contains("sha256:<hex>"), "{err}");
    }

    #[test]
    fn the_issued_descriptor_is_kept_and_read_back_whole() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_issued_descriptor(dir.path()).unwrap(), None);
        std::fs::create_dir_all(issued_descriptor_path(dir.path()).parent().unwrap()).unwrap();
        store_issued_descriptor(dir.path(), "first").unwrap();
        store_issued_descriptor(dir.path(), "second").unwrap();
        assert_eq!(
            read_issued_descriptor(dir.path()).unwrap().as_deref(),
            Some("second")
        );
    }

    #[test]
    fn a_descriptor_of_another_node_is_refused_against_the_pinned_fingerprint() {
        let (_dir, identity) = identity();
        let (descriptor, yaml) = build("https://node.example.com", &identity);
        let fp = descriptor.node.fingerprint.clone();
        assert_eq!(
            RemoteDescriptor::parse_signed_pinned(&yaml, &fp).unwrap(),
            descriptor
        );
        assert!(RemoteDescriptor::parse_signed_pinned(&yaml, &format!("fp:{fp}")).is_ok());
        let err = RemoteDescriptor::parse_signed_pinned(&yaml, &"0".repeat(64)).unwrap_err();
        assert_eq!(err.code(), "remote_descriptor_fingerprint_unpinned");
        // An edited document is still told apart from a genuine other node's.
        let edited = yaml.replace("https://node.example.com", "https://evil.example.com");
        let err = RemoteDescriptor::parse_signed_pinned(&edited, &"0".repeat(64)).unwrap_err();
        assert_eq!(err.code(), "remote_descriptor_tampered");
    }

    #[test]
    fn a_descriptor_whose_site_is_another_nodes_is_refused() {
        let (_dir, identity) = identity();
        let (mut descriptor, _) = build("https://node.example.com", &identity);
        descriptor.site_id = format!("site:{}", "0".repeat(64));
        let forged = descriptor.render_signed(identity.signing_key()).unwrap();
        let fp = descriptor.node.fingerprint.clone();
        let err = RemoteDescriptor::parse_signed_pinned(&forged, &fp).unwrap_err();
        assert_eq!(err.code(), "remote_descriptor_malformed");
        assert!(err.to_string().contains("is not the site of node"), "{err}");
    }

    #[test]
    fn the_vault_fingerprint_has_one_tagged_wire_form() {
        assert_eq!(tagged_vault_fingerprint("abc"), "sha256:abc");
        assert!(vault_fingerprints_match("sha256:abc", "sha256:abc"));
        // One form only: a bare value is not the tagged one.
        assert!(!vault_fingerprints_match("abc", "sha256:abc"));
        assert!(!vault_fingerprints_match("sha256:abc", "sha256:abd"));
        let (_dir, identity) = identity();
        let (descriptor, _) = build_signed_descriptor(
            request("https://node.example.com"),
            &identity,
            &"a".repeat(64),
            &policy(true, true),
        )
        .unwrap();
        assert_eq!(
            descriptor.vault_fingerprint,
            format!("sha256:{}", "a".repeat(64))
        );
    }

    #[test]
    fn descriptor_v1_is_refused() {
        let v1 = "version: 1\nname: x\nurl: https://node.example.com\nnode:\n  public_key: a\n  fingerprint: b\n";
        let err = RemoteDescriptor::parse_signed(v1).unwrap_err();
        assert_eq!(err.code(), "remote_descriptor_unsigned");
        assert!(err.to_string().contains("ryeos remote-descriptor"));
    }

    #[test]
    fn descriptor_signed_by_other_key_is_refused() {
        let (_dir, identity) = identity();
        let (descriptor, _) = build("https://node.example.com", &identity);
        let forged = descriptor
            .render_signed(&Ed25519SigningKey::generate(&mut OsRng))
            .unwrap();
        let err = RemoteDescriptor::parse_signed(&forged).unwrap_err();
        assert_eq!(err.code(), "remote_descriptor_wrong_signer");
    }

    #[test]
    fn edited_descriptor_is_detected() {
        let (_dir, identity) = identity();
        let (_, yaml) = build("https://node.example.com", &identity);
        let edited = yaml.replace("https://node.example.com", "https://evil.example.com");
        let err = RemoteDescriptor::parse_signed(&edited).unwrap_err();
        assert_eq!(err.code(), "remote_descriptor_tampered");
    }
}
