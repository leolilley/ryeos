//! How a document the node writes proves who authorized it.
//!
//! A key's private half lives where its holder works. A document the daemon
//! writes while applying a queued offline operation is therefore signed by
//! the node key, and carries the digest of the signed request that authorized
//! it together with that request. A verifier accepts the document only
//! through that request: the node signature proves who wrote the bytes, the
//! request's signature proves its signer asked for the change.
//!
//! Three forms exist, named by [`Authority`]:
//!
//! - `key`: signed by a holder's own key, in the holder's own process (the
//!   initialization ceremony, the command-line tool). It names the key's
//!   fingerprint.
//! - `node_under_request`: signed by the node key, authorized by a signed
//!   request embedded beside the body.
//! - `node`: signed by the node key alone, for a node's own reseal after a
//!   change an authenticated live caller made; it names no request. Only
//!   documents that say so accept it.
//!
//! A document stored before the `key` form existed says `signed_by:
//! operator`. It is refused while it decodes, typed
//! [`OLD_SIGNER_FORM`], and nothing reads it further: such a node is set up
//! again on a fresh app root.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail, ensure};
use lillux::crypto::{Ed25519SigningKey, PublicKey};
use ryeos_node_runtime::startup_refusal::StartupRefused;
use serde::{Deserialize, Serialize};

use crate::offline_operation::contract::{SignedRequest, decode_signature, encode_signature};

/// The code of the refusal of a document stored in the old signer form.
pub const OLD_SIGNER_FORM: &str = "apply_document_old_signer_form";

/// Which key signed a document and what vouches for the consent it records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "signed_by", rename_all = "snake_case")]
pub enum Authority {
    /// Signed by the key `key_fingerprint`, whose grant was judged when the
    /// document was applied; `grant_digest` is that grant's digest.
    Key {
        key_fingerprint: String,
        grant_digest: String,
    },
    NodeUnderRequest {
        request_digest: String,
        /// The digest of the update proof the document carries beside its
        /// request, set only by a successor of a bundle-set update. It sits in
        /// the body, so the node's signature covers the proof. Absent (not
        /// null) on every other document, which keeps its bytes. `verify`
        /// refuses a document that carries it; only the update check reads it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proof_digest: Option<String>,
    },
    Node,
}

impl<'de> Deserialize<'de> for Authority {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // The wire form, with the old tag named only so that it is refused
        // with its own code rather than as an unknown variant.
        #[derive(Deserialize)]
        #[serde(tag = "signed_by", rename_all = "snake_case", deny_unknown_fields)]
        enum Wire {
            Key {
                key_fingerprint: String,
                grant_digest: String,
            },
            NodeUnderRequest {
                request_digest: String,
                #[serde(default)]
                proof_digest: Option<String>,
            },
            Node,
            Operator,
        }
        match Wire::deserialize(deserializer)? {
            Wire::Key {
                key_fingerprint,
                grant_digest,
            } => Ok(Self::Key {
                key_fingerprint,
                grant_digest,
            }),
            Wire::NodeUnderRequest {
                request_digest,
                proof_digest,
            } => Ok(Self::NodeUnderRequest {
                request_digest,
                proof_digest,
            }),
            Wire::Node => Ok(Self::Node),
            Wire::Operator => Err(serde::de::Error::custom(old_signer_form())),
        }
    }
}

/// The text of the old-form refusal: what it is and the one step that cures
/// it.
pub fn old_signer_form() -> String {
    format!(
        "{OLD_SIGNER_FORM}: this document says `signed_by: operator`, the form used before a \
         key carried its own authority, and this release does not read it. Set the node up \
         again on a fresh app root with `ryeos init`; the release note lists what a fresh app \
         root does not keep"
    )
}

/// The key a producer signs a document with.
#[derive(Clone, Copy)]
pub enum DocumentSigner<'a> {
    /// A holder's own key, in the holder's own process, judged by
    /// [`judge_key`] for the operation the document records.
    Key(&'a JudgedKey<'a>),
    /// The node key, under the operator-signed request that authorized the
    /// change.
    Request {
        node: &'a Ed25519SigningKey,
        request: &'a SignedRequest,
    },
    /// The node key alone.
    Node(&'a Ed25519SigningKey),
}

impl DocumentSigner<'_> {
    /// The authority a body signed this way must carry.
    pub fn authority(&self) -> Result<Authority> {
        Ok(match self {
            Self::Key(judged) => Authority::Key {
                key_fingerprint: ryeos_engine::trust::compute_fingerprint(&judged.key.public_key()),
                grant_digest: judged.grant_digest.clone(),
            },
            Self::Request { request, .. } => Authority::NodeUnderRequest {
                request_digest: request.digest()?,
                proof_digest: None,
            },
            Self::Node(_) => Authority::Node,
        })
    }

    /// The request to embed beside the body, when there is one.
    pub fn request(&self) -> Option<SignedRequest> {
        match self {
            Self::Request { request, .. } => Some((*request).clone()),
            _ => None,
        }
    }

    /// `ed25519:<base64>` over `canonical`.
    pub fn sign(&self, canonical: &[u8]) -> String {
        let key = match self {
            Self::Key(JudgedKey { key, .. }) | Self::Node(key) => key,
            Self::Request { node, .. } => node,
        };
        encode_signature(&key.sign(canonical))
    }

    /// The node's seal over `canonical`, for a document a key signed: the
    /// node's own signature, made as it installs the document, so start can
    /// tell a document this node installed from one a key signed and someone
    /// placed on the volume. A node-signed document needs none.
    pub fn node_seal(&self, canonical: &[u8]) -> Option<String> {
        match self {
            Self::Key(judged) => Some(encode_signature(&judged.node_key.sign(canonical))),
            _ => None,
        }
    }

    /// The fingerprint of the operator whose consent this document records:
    /// the operator key's own, or the request signer's. A node-alone
    /// signature records none.
    pub fn operator_fingerprint(&self) -> Option<String> {
        match self {
            Self::Key(judged) => Some(ryeos_engine::trust::compute_fingerprint(
                &judged.key.public_key(),
            )),
            Self::Request { request, .. } => Some(request.body.signer_fingerprint.clone()),
            Self::Node(_) => None,
        }
    }
}

/// Refuse a key-signed document the node did not seal: one a key signed and
/// someone placed on the volume without this node installing it. `code`
/// names the refusal and `what` the document. A node-signed document needs
/// no seal.
pub fn require_node_seal(
    authority: &Authority,
    node_seal: Option<&str>,
    node_key: &lillux::crypto::PublicKey,
    canonical: &[u8],
    code: &str,
    what: &str,
) -> Result<()> {
    if !matches!(authority, Authority::Key { .. }) {
        return Ok(());
    }
    // What the document carries is what is judged: a missing or wrong seal is
    // a fact about the file, and the same file is refused again until a person
    // sets the node up again.
    let refuse =
        |text: String| anyhow::Error::new(StartupRefused::new(code, format!("{code}: {text}")));
    let seal = node_seal.ok_or_else(|| {
        refuse(format!(
            "{what} is signed by a key and carries no node seal, so this node never installed it"
        ))
    })?;
    let seal = crate::offline_operation::contract::decode_signature(seal).map_err(|error| {
        refuse(format!(
            "the node seal on {what} is not readable: {error:#}"
        ))
    })?;
    node_key.verify(canonical, &seal).map_err(|error| {
        refuse(format!(
            "the node seal on {what} does not verify under this node's key, so this node never \
             installed it: {error:#}"
        ))
    })
}

/// The code of the refusal of a key whose grant does not hold the scope of
/// the operation a document records.
pub const CAPABILITY_MISSING: &str = "apply_authority_capability_missing";

/// The key signing is not a current recorded signer of this node.
pub const SIGNER_UNKNOWN: &str = "apply_authority_signer_unknown";

/// A key whose grant held an operation's scope when it was judged, with that
/// grant's digest. Only [`judge_key`] makes one, so a key-signed document
/// cannot be made without the judgement.
pub struct JudgedKey<'a> {
    key: &'a Ed25519SigningKey,
    grant_digest: String,
    /// The node's own key, read when the grant was judged on this node: it
    /// seals each document the key signs, as the node installing it.
    node_key: Ed25519SigningKey,
}

impl<'a> JudgedKey<'a> {
    /// The signing key.
    pub fn key(&self) -> &'a Ed25519SigningKey {
        self.key
    }

    /// The digest of the grant the key was judged under.
    pub fn grant_digest(&self) -> &str {
        &self.grant_digest
    }

    /// A key unit controls sign with on no node: nothing is judged, and it
    /// records [`TEST_GRANT_DIGEST`].
    #[cfg(test)]
    pub(crate) fn unjudged_for_tests(key: &'a Ed25519SigningKey) -> Self {
        Self {
            key,
            grant_digest: TEST_GRANT_DIGEST.to_owned(),
            node_key: Ed25519SigningKey::from_seed(&TEST_NODE_SEED),
        }
    }
}

/// The seed of the node key [`JudgedKey::unjudged_for_tests`] seals with.
#[cfg(test)]
pub(crate) const TEST_NODE_SEED: [u8; 32] = [8; 32];

/// Judge, now, whether `key`'s stored grant on the node at `app_root` holds
/// the exact offline scope of `operation`, through the one check offline
/// operations use. The judged key carries the grant's digest, which the
/// document records.
pub fn judge_key<'a>(
    app_root: &Path,
    key: &'a Ed25519SigningKey,
    operation: &str,
) -> Result<JudgedKey<'a>> {
    let fingerprint = ryeos_engine::trust::compute_fingerprint(&key.public_key());
    let spec = crate::offline_operation::table::lookup(operation).with_context(|| {
        format!("apply_authority_unknown_operation: no offline operation `{operation}`")
    })?;
    let scope = spec.scope();
    let missing = |why: String| {
        anyhow!(
            "{CAPABILITY_MISSING}: key {fingerprint} does not hold `{scope}` (operation \
             `{operation}`) on this node: {why}"
        )
    };
    let node = crate::offline_operation::apply::node_identity(app_root)
        .map_err(|error| anyhow!("read the node identity to judge key {fingerprint}: {error}"))?
        .context("the node has no identity yet, so no grant can be judged")?;
    let directory = crate::offline_operation::authorized_keys_dir(app_root);
    let grant =
        ryeos_node_runtime::identity::load_verified_authorized_key(&fingerprint, &directory, &node)
            .map_err(|error| missing(format!("its grant does not verify ({error:#})")))?
            .ok_or_else(|| missing("it holds no grant".to_owned()))?;
    ryeos_node_runtime::offline_admission::judge_offline_signer(
        app_root,
        &directory,
        &node,
        lillux::time::unix_secs_now(),
        &grant,
        &scope,
        // A key-signed document is made in its holder's own process on this
        // node's machine.
        true,
    )
    .map_err(|refusal| {
        use ryeos_node_runtime::offline_admission::OfflineRefusal;
        missing(match refusal {
            OfflineRefusal::Condition(unmet) => format!("{}: {unmet}", unmet.code()),
            OfflineRefusal::Refused { code, detail } => format!("{code}: {detail}"),
            OfflineRefusal::Unavailable(cause) => format!("the grant cannot be judged: {cause}"),
        })
    })?;
    require_active_signer(app_root, &fingerprint)?;
    Ok(JudgedKey {
        key,
        grant_digest: grant.source_file_hash,
        node_key: node.signing_key().clone(),
    })
}

/// The grant says what a key may do; the signer registry says whose
/// signatures the node trusts. A document a key signs is read back through the
/// registry by every later reader, so the key must be a current, recorded
/// signer when it is judged: a key with no record, or one the registry has
/// retired or revoked, is refused before anything is fetched or signed.
pub(crate) fn require_active_signer(app_root: &Path, fingerprint: &str) -> Result<()> {
    let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)
        .context("load the node key to read the signer registry")?;
    let records = ryeos_engine::trust::load_signer_records(
        &ryeos_engine::trust::signers_dir(app_root),
        &node_key,
    )
    .context("read the node signer registry")?;
    let status = records
        .iter()
        .find(|record| record.fingerprint == fingerprint)
        .map(|record| record.status);
    match status {
        Some(ryeos_engine::trust::SignerStatus::Active) => Ok(()),
        None => Err(anyhow!(
            "{SIGNER_UNKNOWN}: key {fingerprint} holds the grant but is not recorded as a signer \
             on this node; record it with `ryeos trust pin --role operator`, as someone who may \
             change trust, and run the update again"
        )),
        Some(status) => Err(anyhow!(
            "{SIGNER_UNKNOWN}: key {fingerprint} is recorded as a signer on this node but is {}, \
             so it cannot sign this document; record a current key with `ryeos trust pin --role \
             operator`",
            status.as_str()
        )),
    }
}

/// Every key the node's signer registry records, whatever its status now:
/// active, retired or revoked. A document is judged once, when it is made,
/// so a later verification only asks which key signed it; a key retired by a
/// rotation or revoked since still verifies what it signed while it held its
/// grant.
pub struct RegistryKeys {
    keys: Vec<(String, PublicKey)>,
}

impl RegistryKeys {
    /// The registry of the node at `app_root`, its records verified under
    /// the node key.
    pub fn load(app_root: &Path) -> Result<Self> {
        let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)
            .context("load the node key to read the signer registry")?;
        let records = ryeos_engine::trust::load_signer_records(
            &ryeos_engine::trust::signers_dir(app_root),
            &node_key,
        )
        .context("read the node signer registry")?;
        let mut keys = Vec::with_capacity(records.len());
        for record in records {
            let key = record.verifying_key().map_err(|error| {
                anyhow!(
                    "signer record {} has no usable key: {error}",
                    record.fingerprint
                )
            })?;
            keys.push((record.fingerprint, key));
        }
        Ok(Self { keys })
    }

    /// The key recorded under `fingerprint`.
    pub fn resolve(&self, fingerprint: &str) -> Result<PublicKey> {
        self.keys
            .iter()
            .find(|(recorded, _)| recorded == fingerprint)
            .map(|(_, key)| key.clone())
            .with_context(|| {
                format!(
                    "apply_authority_signer_unknown: no key {fingerprint} is recorded in this \
                     node's signer registry"
                )
            })
    }
}

/// What a verifier knows: who the node is, how to find an operator's public
/// key, and which operations a request may name for this kind of document.
pub struct Acceptance<'a> {
    pub node_key: &'a PublicKey,
    /// The operator key for a fingerprint, or why that operator is refused.
    pub operator_key: &'a dyn Fn(&str) -> Result<PublicKey>,
    /// Operations a request authorizing this document may name.
    pub operations: &'a [&'a str],
    /// Whether the node-alone form is accepted for this document.
    pub allow_node_alone: bool,
    /// The operator fingerprint the body names; an operator-signed document
    /// must verify under that operator.
    pub claimed_operator: &'a str,
}

/// What a verified document's authority established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Established {
    /// The operator whose consent the document records; absent for the
    /// node-alone form.
    pub operator_fingerprint: Option<String>,
}

/// Verify `signature` over `canonical` and the authority the body names.
/// Every refusal carries a stable code.
pub fn verify(
    canonical: &[u8],
    signature: &str,
    authority: &Authority,
    request: Option<&SignedRequest>,
    accept: &Acceptance<'_>,
) -> Result<Established> {
    let signature = decode_signature(signature)
        .context("apply_authority_signature_invalid: the document signature is not readable")?;
    match authority {
        Authority::Key {
            key_fingerprint, ..
        } => {
            ensure!(
                request.is_none(),
                "apply_authority_unexpected_request: a key-signed document carries no request"
            );
            ensure!(
                key_fingerprint == accept.claimed_operator,
                "apply_authority_signer_mismatch: the document is signed by key \
                 {key_fingerprint} and its body names {}",
                accept.claimed_operator
            );
            let key = (accept.operator_key)(key_fingerprint)?;
            key.verify(canonical, &signature)
                .context("apply_authority_signature_invalid: the key signature does not verify")?;
            Ok(Established {
                operator_fingerprint: Some(accept.claimed_operator.to_owned()),
            })
        }
        Authority::Node => {
            ensure!(
                accept.allow_node_alone,
                "apply_authority_request_required: this document must be signed by the operator \
                 or by the node under an operator-signed request, and it is signed by the node \
                 alone"
            );
            ensure!(
                request.is_none(),
                "apply_authority_unexpected_request: a node-signed document that names no \
                 request carries none"
            );
            accept
                .node_key
                .verify(canonical, &signature)
                .context("apply_authority_signature_invalid: the node signature does not verify")?;
            Ok(Established {
                operator_fingerprint: None,
            })
        }
        Authority::NodeUnderRequest {
            request_digest,
            proof_digest,
        } => {
            ensure!(
                proof_digest.is_none(),
                "apply_authority_proof_unexpected: this document carries an update proof, which \
                 only a bundle-set update successor may"
            );
            let request = request.context(
                "apply_authority_request_missing: the document names an authorizing request and \
                 carries none",
            )?;
            accept
                .node_key
                .verify(canonical, &signature)
                .context("apply_authority_signature_invalid: the node signature does not verify")?;
            ensure!(
                request.digest()? == *request_digest,
                "apply_authority_request_digest: the embedded request is not the one the \
                 document names"
            );
            ensure!(
                request.body.node_fingerprint
                    == ryeos_engine::trust::compute_fingerprint(accept.node_key),
                "apply_authority_request_node: the authorizing request is for another node"
            );
            if !accept.operations.contains(&request.body.operation.as_str()) {
                bail!(
                    "apply_authority_request_operation: the authorizing request names operation \
                     `{}`, which does not authorize this document",
                    request.body.operation
                );
            }
            let signer = &request.body.signer_fingerprint;
            let key = (accept.operator_key)(signer).with_context(|| {
                format!(
                    "apply_authority_request_not_operator: the authorizing request is signed by \
                     {signer}, which is not this node's operator"
                )
            })?;
            request.verify_signature(&key).context(
                "apply_authority_request_not_operator: the authorizing request is not signed by \
                 the operator it names",
            )?;
            Ok(Established {
                operator_fingerprint: Some(signer.clone()),
            })
        }
    }
}

/// The grant digest unit controls record for a key they sign with: they
/// make no node, so nothing is judged.
#[cfg(test)]
pub(crate) const TEST_GRANT_DIGEST: &str =
    "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

/// Verify a document the node signed under a request that another check has
/// judged (the shared applied-update check): the node's signature over the
/// document, the request it embeds being the one it names, and the request
/// being for this node. It decides nothing about who signed the request, so
/// it is never the whole judgement of a document.
pub fn verify_node_signature_under_request(
    canonical: &[u8],
    signature: &str,
    authority: &Authority,
    request: &SignedRequest,
    node_key: &PublicKey,
) -> Result<()> {
    let Authority::NodeUnderRequest { request_digest, .. } = authority else {
        bail!("apply_authority_request_missing: the document does not name an authorizing request");
    };
    let signature = decode_signature(signature)
        .context("apply_authority_signature_invalid: the document signature is not readable")?;
    node_key
        .verify(canonical, &signature)
        .context("apply_authority_signature_invalid: the node signature does not verify")?;
    ensure!(
        request.digest()? == *request_digest,
        "apply_authority_request_digest: the embedded request is not the one the document names"
    );
    ensure!(
        request.body.node_fingerprint == ryeos_engine::trust::compute_fingerprint(node_key),
        "apply_authority_request_node: the authorizing request is for another node"
    );
    Ok(())
}

/// A request for `node`, signed by `signer`, as unit controls need one.
#[cfg(test)]
pub(crate) fn test_request(
    node: &Ed25519SigningKey,
    signer: &Ed25519SigningKey,
    operation: &str,
) -> SignedRequest {
    use crate::offline_operation::contract::{REQUEST_SCHEMA, RequestBody};
    SignedRequest::sign(
        RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: ryeos_engine::trust::compute_fingerprint(&node.public_key()),
            signer_fingerprint: ryeos_engine::trust::compute_fingerprint(&signer.public_key()),
            signer_grant_digest: None,
            signer_origin_site_id: None,
            operation: operation.to_owned(),
            arguments: serde_json::json!({}),
            inputs: std::collections::BTreeMap::new(),
            expected_result: std::collections::BTreeMap::new(),
            precondition: std::collections::BTreeMap::new(),
            issued_at: "2026-01-01T00:00:00Z".to_owned(),
            not_after: "2026-01-01T01:00:00Z".to_owned(),
        },
        signer,
    )
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(seed: u8) -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed(&[seed; 32])
    }

    fn fp(key: &Ed25519SigningKey) -> String {
        ryeos_engine::trust::compute_fingerprint(&key.public_key())
    }

    fn request(
        node: &Ed25519SigningKey,
        signer: &Ed25519SigningKey,
        operation: &str,
    ) -> SignedRequest {
        super::test_request(node, signer, operation)
    }

    fn acceptance<'a>(
        node: &'a PublicKey,
        operator: &'a dyn Fn(&str) -> Result<PublicKey>,
        claimed: &'a str,
    ) -> Acceptance<'a> {
        Acceptance {
            node_key: node,
            operator_key: operator,
            operations: &["node.capacity.reissue"],
            allow_node_alone: false,
            claimed_operator: claimed,
        }
    }

    fn sign_under(
        node: &Ed25519SigningKey,
        request: &SignedRequest,
    ) -> (Vec<u8>, String, Authority, Option<SignedRequest>) {
        let signer = DocumentSigner::Request { node, request };
        let canonical = b"body".to_vec();
        let signature = signer.sign(&canonical);
        (
            canonical,
            signature,
            signer.authority().unwrap(),
            signer.request(),
        )
    }

    #[test]
    fn a_document_in_the_old_signer_form_is_refused_while_it_decodes() {
        let refused =
            serde_json::from_value::<Authority>(serde_json::json!({ "signed_by": "operator" }))
                .unwrap_err()
                .to_string();
        assert!(refused.starts_with(OLD_SIGNER_FORM), "{refused}");
        assert!(refused.contains("ryeos init"), "{refused}");
        // The key form names its key and round-trips.
        let signer = key(2);
        let authority = DocumentSigner::Key(
            &crate::apply_authority::JudgedKey::unjudged_for_tests(&signer),
        )
        .authority()
        .unwrap();
        let wire = serde_json::to_value(&authority).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({
                "signed_by": "key",
                "key_fingerprint": fp(&signer),
                "grant_digest": TEST_GRANT_DIGEST,
            })
        );
        assert_eq!(
            serde_json::from_value::<Authority>(wire).unwrap(),
            authority
        );
    }

    #[test]
    fn a_key_signed_document_verifies_only_under_the_key_its_body_names() {
        let (node, signer, other) = (key(1), key(2), key(3));
        let lookup = |f: &str| -> Result<PublicKey> {
            if f == fp(&signer) {
                Ok(signer.public_key())
            } else {
                bail!("unknown key")
            }
        };
        let document = DocumentSigner::Key(&crate::apply_authority::JudgedKey::unjudged_for_tests(
            &signer,
        ));
        let canonical = b"body".to_vec();
        let signature = document.sign(&canonical);
        let authority = document.authority().unwrap();
        let node_public = node.public_key();
        let claimed = fp(&signer);
        verify(
            &canonical,
            &signature,
            &authority,
            None,
            &acceptance(&node_public, &lookup, &claimed),
        )
        .unwrap();
        let elsewhere = fp(&other);
        let refused = verify(
            &canonical,
            &signature,
            &authority,
            None,
            &acceptance(&node_public, &lookup, &elsewhere),
        )
        .unwrap_err()
        .to_string();
        assert!(
            refused.starts_with("apply_authority_signer_mismatch"),
            "{refused}"
        );
    }

    #[test]
    fn a_node_signed_document_under_an_operator_request_verifies() {
        let (node, operator) = (key(1), key(2));
        let lookup = |f: &str| -> Result<PublicKey> {
            if f == fp(&operator) {
                Ok(operator.public_key())
            } else {
                bail!("unknown operator")
            }
        };
        let request = request(&node, &operator, "node.capacity.reissue");
        let (canonical, signature, authority, embedded) = sign_under(&node, &request);
        assert_eq!(
            authority,
            Authority::NodeUnderRequest {
                request_digest: request.digest().unwrap(),
                proof_digest: None,
            }
        );
        let node_public = node.public_key();
        let claimed = fp(&operator);
        let established = verify(
            &canonical,
            &signature,
            &authority,
            embedded.as_ref(),
            &acceptance(&node_public, &lookup, &claimed),
        )
        .unwrap();
        assert_eq!(established.operator_fingerprint, Some(claimed));
    }

    #[test]
    fn a_request_that_the_operator_did_not_sign_is_refused() {
        let (node, operator, stranger) = (key(1), key(2), key(3));
        let lookup = |f: &str| -> Result<PublicKey> {
            if f == fp(&operator) {
                Ok(operator.public_key())
            } else {
                bail!("unknown operator")
            }
        };
        let node_public = node.public_key();
        let claimed = fp(&operator);
        // Signed by a key the node does not know as its operator.
        let by_stranger = request(&node, &stranger, "node.capacity.reissue");
        let (canonical, signature, authority, embedded) = sign_under(&node, &by_stranger);
        let error = verify(
            &canonical,
            &signature,
            &authority,
            embedded.as_ref(),
            &acceptance(&node_public, &lookup, &claimed),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("apply_authority_request_not_operator"));
        // Names the operator but carries another key's signature.
        let mut forged = request(&node, &operator, "node.capacity.reissue");
        forged.signature = request(&node, &stranger, "node.capacity.reissue").signature;
        let (canonical, signature, authority, embedded) = sign_under(&node, &forged);
        let error = verify(
            &canonical,
            &signature,
            &authority,
            embedded.as_ref(),
            &acceptance(&node_public, &lookup, &claimed),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("apply_authority_request_not_operator"));
    }

    #[test]
    fn the_request_must_be_present_name_this_node_and_this_operation() {
        let (node, operator, other_node) = (key(1), key(2), key(4));
        let lookup = |f: &str| -> Result<PublicKey> {
            assert_eq!(f, fp(&operator));
            Ok(operator.public_key())
        };
        let node_public = node.public_key();
        let claimed = fp(&operator);
        let good = request(&node, &operator, "node.capacity.reissue");
        let (canonical, signature, authority, _) = sign_under(&node, &good);
        let missing = verify(
            &canonical,
            &signature,
            &authority,
            None,
            &acceptance(&node_public, &lookup, &claimed),
        )
        .unwrap_err();
        assert!(format!("{missing:#}").contains("apply_authority_request_missing"));
        for (request, code) in [
            (
                request(&other_node, &operator, "node.capacity.reissue"),
                "apply_authority_request_node",
            ),
            (
                request(&node, &operator, "node.allow-restart"),
                "apply_authority_request_operation",
            ),
        ] {
            let (canonical, signature, authority, embedded) = sign_under(&node, &request);
            let error = verify(
                &canonical,
                &signature,
                &authority,
                embedded.as_ref(),
                &acceptance(&node_public, &lookup, &claimed),
            )
            .unwrap_err();
            assert!(format!("{error:#}").contains(code), "{code}: {error:#}");
        }
        // A request carried over from another document does not match the
        // digest the body names.
        let other = request(&node, &operator, "node.capacity.reissue");
        let (canonical, signature, authority, _) = sign_under(&node, &good);
        let mut swapped = other;
        swapped.body.expected_result.insert("x".into(), "y".into());
        let error = verify(
            &canonical,
            &signature,
            &authority,
            Some(&swapped),
            &acceptance(&node_public, &lookup, &claimed),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("apply_authority_request_digest"));
    }

    #[test]
    fn the_node_alone_form_is_refused_unless_the_document_accepts_it() {
        let node = key(1);
        let lookup = |_: &str| -> Result<PublicKey> { bail!("no operators") };
        let node_public = node.public_key();
        let signer = DocumentSigner::Node(&node);
        let signature = signer.sign(b"body");
        let authority = signer.authority().unwrap();
        let mut accept = acceptance(&node_public, &lookup, "x");
        assert!(
            verify(b"body", &signature, &authority, None, &accept)
                .unwrap_err()
                .to_string()
                .contains("apply_authority_request_required")
        );
        accept.allow_node_alone = true;
        assert_eq!(
            verify(b"body", &signature, &authority, None, &accept)
                .unwrap()
                .operator_fingerprint,
            None
        );
    }

    /// The bytes a root or an apply-staged link was always signed over: with
    /// no proof the field is absent, not null, so an older reader and every
    /// stored signature see the same text.
    #[test]
    fn an_authority_with_no_proof_keeps_its_old_bytes() {
        let old = Authority::NodeUnderRequest {
            request_digest: "d".repeat(64),
            proof_digest: None,
        };
        assert_eq!(
            serde_json::to_string(&old).unwrap(),
            format!(
                r#"{{"signed_by":"node_under_request","request_digest":"{}"}}"#,
                "d".repeat(64)
            )
        );
        let key = Authority::Key {
            key_fingerprint: "k".repeat(64),
            grant_digest: "g".repeat(64),
        };
        assert!(
            !serde_json::to_string(&key)
                .unwrap()
                .contains("proof_digest")
        );
        let with = Authority::NodeUnderRequest {
            request_digest: "d".repeat(64),
            proof_digest: Some("p".repeat(64)),
        };
        let text = serde_json::to_string(&with).unwrap();
        assert!(text.contains("proof_digest"));
        assert_eq!(serde_json::from_str::<Authority>(&text).unwrap(), with);
    }
}
