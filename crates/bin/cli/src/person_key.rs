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
//! - [`unlock_for_process`]: for the few sites that hand a whole signing key to
//!   code that signs in this process, ask for the password and let the
//!   ordinary loaders open the key. The agent never lends a key to these.
//!
//! A guard test pins the files that may name these functions.

use std::path::Path;

use anyhow::Result;
use ryeos_client_transport::wallet::prompt::{self, TerminalPrompt};
use ryeos_client_transport::wallet::resolver::{KeyFilePublic, PersonSigner, read_public};

/// Resolve `path` for domain signing.
pub fn resolve(path: &Path) -> Result<PersonSigner> {
    PersonSigner::resolve(path, Box::new(TerminalPrompt)).map_err(anyhow::Error::from)
}

/// The key file's fingerprint and public key, from its header.
pub fn public_of(path: &Path) -> Result<KeyFilePublic> {
    read_public(path).map_err(anyhow::Error::from)
}

/// Make this process able to open the key file at `path` with the ordinary
/// key loaders, asking for the password once if it needs one.
pub fn unlock_for_process(path: &Path) -> Result<()> {
    prompt::unlock_process_for(path, &TerminalPrompt).map_err(anyhow::Error::from)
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
