//! The CLI's one door to a person key.
//!
//! Every CLI site that signs with a person key (the operator key, or the key
//! `RYEOS_CLIENT_KEY` selects) comes through here, or through the transport's
//! `Signer`, which uses the same resolver. A site that needs only the key's
//! public half reads the key file's header and never unlocks anything.
//!
//! - [`resolve`]: sign by domain, through the agent when it holds the key,
//!   otherwise after a terminal password prompt, in this process.
//! - [`public_of`]: fingerprint and public key from the header.
//! - [`consented_item_signing_key`]: item signing happens in this process with
//!   a key opened after one consent that names the exact targets and count,
//!   given at the controlling terminal and never read from standard input. The
//!   agent never signs items.
//!
//! A guard test pins the files that may name these functions.

use std::path::Path;

use anyhow::Result;
use ryeos_client_transport::wallet::prompt::{PasswordPrompt, TerminalPrompt};
use ryeos_client_transport::wallet::resolver::{KeyFilePublic, PersonSigner, read_public};

/// Resolve `path` for domain signing.
pub fn resolve(path: &Path) -> Result<PersonSigner> {
    PersonSigner::resolve(path, Box::new(TerminalPrompt)).map_err(anyhow::Error::from)
}

/// [`resolve`] with a caller's own password prompt, for a signing whose
/// prompt must say what is being signed.
pub fn resolve_with_prompt(path: &Path, prompt: Box<dyn PasswordPrompt>) -> Result<PersonSigner> {
    PersonSigner::resolve(path, prompt).map_err(anyhow::Error::from)
}

/// The key file's fingerprint and public key, from its header.
pub fn public_of(path: &Path) -> Result<KeyFilePublic> {
    read_public(path).map_err(anyhow::Error::from)
}

/// The signing key for an item-signing invocation, after one consent that
/// names the count and the targets: the password typed at the controlling
/// terminal, or with none, `consent_count` equal to `targets.len()`. The key is
/// bound to a consent of `targets.len()` signatures: each is journalled and
/// synced before it is made, and the one after is refused
/// `item_signing_over_consented_count`. Keep the guard alive while the key
/// signs.
pub fn consented_item_signing_key(
    path: &Path,
    targets: &[String],
    consent_count: Option<usize>,
) -> Result<(
    lillux::crypto::SigningKey,
    lillux::item_signing::ConsentGuard,
)> {
    if ryeos_client_transport::signing::agent_only_requested() {
        anyhow::bail!(
            "wallet_agent_required: item signing asks for the password itself and cannot run in an agent-only mode"
        );
    }
    lillux::item_signing::consented_item_signing_key_at_terminal(path, targets, consent_count)
}

/// A person key as an offline-operation request signer.
pub struct PersonRequestSigner(pub PersonSigner);

impl ryeos_node::offline_operation::sign::RequestSigner for PersonRequestSigner {
    fn fingerprint(&self) -> String {
        self.0.fingerprint().to_owned()
    }

    fn sign_request_bytes(
        &self,
        domain: &str,
        payload: &[u8],
    ) -> Result<lillux::crypto::Signature> {
        self.0
            .sign_in_domain(domain, payload)
            .map_err(anyhow::Error::from)
    }
}
