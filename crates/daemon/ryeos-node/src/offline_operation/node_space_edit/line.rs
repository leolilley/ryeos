//! The line a holder puts on a node-space file it edited by hand: who signed
//! the edit, the content it signed, and the authority log head it was made
//! against. The line takes the place of the node's own signature line; the
//! node replaces it with its own once it accepts the edit.
//!
//! `# ryeos:edit-signed:<time>:<head>:<content digest>:<signature>:<fp>`
//!
//! An edit that asks to seal the node (to leave no live grant able to change
//! roles, where the node's policy allows it) carries the mark
//! `ryeos:edit-signed-seal:` instead, and its signature covers a last `seal`
//! field, so the ask cannot be added to or taken off a signed edit.
//!
//! The signature covers the edit domain, the time, the head, the content
//! digest and the signer's fingerprint. `<head>` is `<seq>-<envelope hash>`
//! of the log's node-signed head, so an edit is valid only while the log stands where it stood when the edit was
//! signed: accepting it appends an entry, and a copy restored later names a
//! head the log has moved past.

use base64::Engine as _;
use lillux::crypto::{Ed25519SigningKey, PublicKey};
use ryeos_node_runtime::authority_log::SignedHead;

/// The comment prefix role and policy files carry their signature lines
/// behind.
pub const COMMENT_PREFIX: &str = "#";

/// The marker after the comment prefix.
pub const EDIT_MARK: &str = "ryeos:edit-signed:";

/// The marker of an edit line that asks to seal the node.
pub const SEALING_EDIT_MARK: &str = "ryeos:edit-signed-seal:";

/// The last field a sealing edit line's signature covers.
const SEAL_FIELD: &str = "seal";

/// The signature field's algorithm tag, written `<tag>.<base64>` so the
/// field holds no `:`.
const ED25519_TAG: &str = "ed25519";

/// One parsed edit line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditLine {
    pub time: String,
    pub head: String,
    pub content: String,
    pub signature: String,
    pub fingerprint: String,
    /// The edit asks to seal the node.
    pub seal: bool,
}

/// The head token of `head`, as an edit line names it.
pub fn head_token(head: &SignedHead) -> String {
    format!("{}-{}", head.body.seq, head.body.envelope_hash)
}

/// The digest an edit line states for `body`.
pub fn content_digest(body: &str) -> String {
    lillux::signature::content_hash(body)
}

fn message(time: &str, head: &str, content: &str, fingerprint: &str, seal: bool) -> Vec<u8> {
    let mut message = lillux::signature::domains::NODE_SPACE_EDIT_DOMAIN
        .as_bytes()
        .to_vec();
    let fields = [time, head, content, fingerprint];
    let seal_field = seal.then_some(SEAL_FIELD);
    for field in fields.into_iter().chain(seal_field) {
        message.push(b'\n');
        message.extend_from_slice(field.as_bytes());
    }
    message
}

/// `body` with an edit line signed by `key` at `time` against `head`.
pub fn sign(body: &str, key: &Ed25519SigningKey, head: &str, time: &str) -> String {
    sign_with(body, key, head, time, false)
}

/// `body` with an edit line signed by `key` at `time` against `head`, one
/// that asks to seal the node when `seal` is set.
pub fn sign_with(
    body: &str,
    key: &Ed25519SigningKey,
    head: &str,
    time: &str,
    seal: bool,
) -> String {
    let content = content_digest(body);
    let fingerprint = lillux::signature::compute_fingerprint(&key.public_key());
    let signature = key.sign(&message(time, head, &content, &fingerprint, seal));
    let field = format!(
        "{ED25519_TAG}.{}",
        base64::engine::general_purpose::STANDARD.encode(signature.as_bytes())
    );
    let mark = if seal { SEALING_EDIT_MARK } else { EDIT_MARK };
    format!("{COMMENT_PREFIX} {mark}{time}:{head}:{content}:{field}:{fingerprint}\n{body}")
}

/// The edit line `text` starts with and the body after it; `None` when the
/// first line is not an edit line.
pub fn split(text: &str) -> Option<(EditLine, &str)> {
    let (first, body) = text.split_once('\n')?;
    let marked = first
        .trim_end_matches('\r')
        .strip_prefix(COMMENT_PREFIX)?
        .trim_start();
    let (payload, seal) = match marked.strip_prefix(SEALING_EDIT_MARK) {
        Some(payload) => (payload, true),
        None => (marked.strip_prefix(EDIT_MARK)?, false),
    };
    let parts: Vec<&str> = payload.rsplitn(5, ':').collect();
    let [fingerprint, signature, content, head, time] = parts.as_slice() else {
        return None;
    };
    Some((
        EditLine {
            time: (*time).to_owned(),
            head: (*head).to_owned(),
            content: (*content).to_owned(),
            signature: (*signature).to_owned(),
            fingerprint: (*fingerprint).to_owned(),
            seal,
        },
        body,
    ))
}

impl EditLine {
    /// Check the line against `body` and the signer's `key`: the content
    /// digest is the body's and the signature is the key's over the line.
    pub fn verify(&self, body: &str, key: &PublicKey) -> Result<(), String> {
        if lillux::signature::compute_fingerprint(key) != self.fingerprint {
            return Err("the signing key is not the one the line names".to_owned());
        }
        if content_digest(body) != self.content {
            return Err("the file's content is not the content the line signed".to_owned());
        }
        let encoded = self
            .signature
            .strip_prefix(ED25519_TAG)
            .and_then(|rest| rest.strip_prefix('.'))
            .ok_or_else(|| "the signature is not `ed25519.<base64>`".to_owned())?;
        let signature =
            lillux::crypto::TaggedSignature::parse_ed25519(&format!("{ED25519_TAG}:{encoded}"))
                .map_err(|error| format!("the signature does not parse: {error}"))?;
        key.verify(
            &message(
                &self.time,
                &self.head,
                &self.content,
                &self.fingerprint,
                self.seal,
            ),
            &signature,
        )
        .map_err(|_| "the signature does not verify".to_owned())
    }
}
