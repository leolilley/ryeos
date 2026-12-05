//! The one resolver every person-key signing site goes through.
//!
//! `PersonSigner::resolve` reads the key file's public header (no unlocking),
//! then:
//!
//! 1. with an agent listening, signs through it (the key must be unlocked
//!    there, or the refusal is `wallet_locked`);
//! 2. with no agent, asks for the password at the terminal (unless this
//!    process already carries unlock material that opens the file), opens the
//!    key in this process, and signs with it until the signer is dropped.
//!
//! Signing is by domain. The signed bytes are built from the domain and the
//! payload by [`super::domains::frame`], here or in the agent.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use lillux::crypto::key_file::{self, KeyFileAlgorithm, Unlock};
use lillux::crypto::{Signature, Signer as _, SigningKey, VerifyingKey};

use super::client;
use super::domains::{frame, requires_step_up};
use super::prompt::{PasswordPrompt, refusal_of};
use super::{WALLET_KEY_UNUSABLE, WALLET_LOCKED, WALLET_STEP_UP_REQUIRED, WalletRefusal};

enum Backend {
    Agent { socket: PathBuf },
    Process { key: SigningKey },
}

/// A person key ready to sign, through the agent or in this process.
pub struct PersonSigner {
    path: PathBuf,
    fingerprint: String,
    verifying_key: VerifyingKey,
    backend: Backend,
    prompt: Box<dyn PasswordPrompt>,
}

/// A prompt that never asks: long-running modes use the agent or refuse.
struct RefusingPrompt;

impl PasswordPrompt for RefusingPrompt {
    fn password(
        &self,
        _purpose: &str,
    ) -> Result<lillux::wallet_host::Zeroizing<Vec<u8>>, WalletRefusal> {
        Err(WalletRefusal::new(
            super::WALLET_AGENT_REQUIRED,
            "this mode never asks for a password; unlock the key in the agent",
        ))
    }
}

/// The public half of a key file, read without unlocking it.
pub struct KeyFilePublic {
    pub fingerprint: String,
    pub verifying_key: VerifyingKey,
    pub role: String,
}

/// Read the fingerprint, public key and role from a key file's header. No
/// password is needed and nothing is unlocked.
pub fn read_public(path: &Path) -> Result<KeyFilePublic, WalletRefusal> {
    let unusable = |detail: String| WalletRefusal::new(WALLET_KEY_UNUSABLE, detail);
    let bytes = lillux::read_regular_file_bounded_no_follow(path, key_file::MAX_KEY_FILE_BYTES)
        .map_err(|error| unusable(format!("read key file {}: {error:#}", path.display())))?;
    let header = key_file::read_header(&bytes)
        .map_err(|error| unusable(format!("key file {}: {error}", path.display())))?;
    if header.algorithm != KeyFileAlgorithm::Ed25519 {
        return Err(unusable(format!(
            "key file {} does not hold an Ed25519 key",
            path.display()
        )));
    }
    let fingerprint = header
        .fingerprint_hex()
        .map_err(|error| unusable(error.to_string()))?;
    let encoded = header
        .public
        .strip_prefix("ed25519:")
        .ok_or_else(|| unusable("the public key is not tagged ed25519".to_owned()))?;
    let raw: [u8; 32] = B64
        .decode(encoded)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| unusable("the public key is not 32 base64 bytes".to_owned()))?;
    let verifying_key = VerifyingKey::from_bytes(&raw)
        .map_err(|error| unusable(format!("the public key is invalid: {error}")))?;
    Ok(KeyFilePublic {
        fingerprint,
        verifying_key,
        role: header.role,
    })
}

impl PersonSigner {
    /// Resolve `path` for a long-running mode: the key must be held by a
    /// running agent. Such a mode never prompts for a password and never keeps
    /// one; with no agent holding the key it is refused.
    pub fn resolve_agent_only(path: &Path) -> Result<Self, WalletRefusal> {
        let signer = Self::resolve(path, Box::new(RefusingPrompt))?;
        if !signer.uses_agent() {
            return Err(WalletRefusal::new(
                super::WALLET_AGENT_REQUIRED,
                "this mode needs a running agent that holds the key",
            ));
        }
        Ok(signer)
    }

    /// Resolve `path` for signing, using the default agent endpoint.
    pub fn resolve(path: &Path, prompt: Box<dyn PasswordPrompt>) -> Result<Self, WalletRefusal> {
        let socket = lillux::wallet_host::default_agent_socket_path().ok();
        Self::resolve_with_socket(path, prompt, socket.as_deref())
    }

    /// [`Self::resolve`] with an explicit agent endpoint, or none.
    pub fn resolve_with_socket(
        path: &Path,
        prompt: Box<dyn PasswordPrompt>,
        socket: Option<&Path>,
    ) -> Result<Self, WalletRefusal> {
        let public = read_public(path)?;
        if let Some(socket) = socket
            && client::agent_listens(socket)?
        {
            let held = client::list(socket)?;
            if !held
                .iter()
                .any(|(fingerprint, _)| *fingerprint == public.fingerprint)
            {
                return Err(WalletRefusal::new(
                    WALLET_LOCKED,
                    format!(
                        "the agent does not hold key {}; run `ryeos unlock`",
                        public.fingerprint
                    ),
                ));
            }
            return Ok(Self {
                path: path.to_path_buf(),
                fingerprint: public.fingerprint,
                verifying_key: public.verifying_key,
                backend: Backend::Agent {
                    socket: socket.to_path_buf(),
                },
                prompt,
            });
        }
        let key = open_in_process(path, prompt.as_ref(), &public.fingerprint)?;
        Ok(Self {
            path: path.to_path_buf(),
            fingerprint: public.fingerprint,
            verifying_key: public.verifying_key,
            backend: Backend::Process { key },
            prompt,
        })
    }

    /// A signer over a key this process already holds, for tests.
    #[cfg(test)]
    pub(crate) fn from_process_key(key: SigningKey, prompt: Box<dyn PasswordPrompt>) -> Self {
        Self {
            path: PathBuf::new(),
            fingerprint: lillux::crypto::fingerprint(&key.verifying_key()),
            verifying_key: key.verifying_key(),
            backend: Backend::Process { key },
            prompt,
        }
    }

    /// The key's fingerprint (sha256 hex of the raw public key).
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The key's public half.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    /// Whether signatures come from a running agent.
    pub fn uses_agent(&self) -> bool {
        matches!(self.backend, Backend::Agent { .. })
    }

    /// Sign bytes of a document format that carries no signing domain (an
    /// attestation or an admission claim), in this process. The agent never
    /// signs these: with an agent holding the key, this asks for the password
    /// at the terminal and opens the key here for this one signature.
    pub fn sign_undomained_in_process(&self, bytes: &[u8]) -> Result<Signature, WalletRefusal> {
        match &self.backend {
            Backend::Process { key } => Ok(key.sign(bytes)),
            Backend::Agent { .. } => {
                let key = open_in_process(&self.path, self.prompt.as_ref(), &self.fingerprint)?;
                Ok(key.sign(bytes))
            }
        }
    }

    /// Sign many item content hashes (each exactly 64 lowercase hex characters)
    /// under the item domain. Through the agent the whole batch takes one
    /// step-up per invocation; the prompt names the count and the first and
    /// last digests. Each signature is over the digest text, as an item
    /// envelope signs it.
    pub fn sign_items(&self, digests: &[String]) -> Result<Vec<Signature>, WalletRefusal> {
        use super::domains::{ITEM_DOMAIN, frame};
        let framed = digests
            .iter()
            .map(|digest| frame(ITEM_DOMAIN, digest.as_bytes()))
            .collect::<Result<Vec<_>, _>>()?;
        match &self.backend {
            Backend::Process { key } => Ok(framed.iter().map(|bytes| key.sign(bytes)).collect()),
            Backend::Agent { socket } => {
                let signatures = match client::sign_items(socket, digests, &self.fingerprint, None)
                {
                    Err(refusal) if refusal.code() == WALLET_STEP_UP_REQUIRED => {
                        let (Some(first), Some(last)) = (digests.first(), digests.last()) else {
                            return Ok(Vec::new());
                        };
                        let purpose = format!(
                            "{} items ({}..{}) with key {}",
                            digests.len(),
                            first,
                            last,
                            self.fingerprint
                        );
                        let password = self.prompt.password(&purpose).map_err(|error| {
                            WalletRefusal::new(
                                WALLET_STEP_UP_REQUIRED,
                                format!("this signing needs the password again: {error}"),
                            )
                        })?;
                        client::sign_items(
                            socket,
                            digests,
                            &self.fingerprint,
                            Some(password.as_slice()),
                        )?
                    }
                    other => other?,
                };
                for (signature, bytes) in signatures.iter().zip(&framed) {
                    lillux::crypto::verify_ed25519(&self.verifying_key, bytes, signature).map_err(
                        |_| {
                            WalletRefusal::new(
                                WALLET_KEY_UNUSABLE,
                                "the agent returned a signature that does not verify",
                            )
                        },
                    )?;
                }
                Ok(signatures)
            }
        }
    }

    /// Sign `payload` under `domain`. A step-up domain asks the password again
    /// when signing through the agent.
    pub fn sign_in_domain(&self, domain: &str, payload: &[u8]) -> Result<Signature, WalletRefusal> {
        match &self.backend {
            Backend::Process { key } => Ok(key.sign(&frame(domain, payload)?)),
            Backend::Agent { socket } => {
                let framed = frame(domain, payload)?;
                let signature = match client::sign(socket, domain, payload, &self.fingerprint, None)
                {
                    Err(refusal)
                        if refusal.code() == WALLET_STEP_UP_REQUIRED
                            && requires_step_up(domain) =>
                    {
                        let password =
                            self.prompt.password(&self.fingerprint).map_err(|error| {
                                WalletRefusal::new(
                                    WALLET_STEP_UP_REQUIRED,
                                    format!("this signing needs the password again: {error}"),
                                )
                            })?;
                        client::sign(
                            socket,
                            domain,
                            payload,
                            &self.fingerprint,
                            Some(password.as_slice()),
                        )?
                    }
                    other => other?,
                };
                lillux::crypto::verify_ed25519(&self.verifying_key, &framed, &signature).map_err(
                    |_| {
                        WalletRefusal::new(
                            WALLET_KEY_UNUSABLE,
                            "the agent returned a signature that does not verify",
                        )
                    },
                )?;
                Ok(signature)
            }
        }
    }
}

/// Whether the process's own unlock material left the file closed, so the
/// person should be asked.
pub(super) fn needs_password(error: &anyhow::Error) -> bool {
    matches!(
        key_file::refusal_code(error),
        Some("key_file_locked" | "key_file_no_slot_opens")
    )
}

/// Open the key in this process: with the process's own unlock material when
/// it opens the file, otherwise with a password asked at the terminal.
fn open_in_process(
    path: &Path,
    prompt: &dyn PasswordPrompt,
    fingerprint: &str,
) -> Result<SigningKey, WalletRefusal> {
    let opened = match key_file::open_path(path, &key_file::process_unlock()) {
        Ok(opened) => opened,
        Err(error) if needs_password(&error) => {
            let password = prompt.password(fingerprint)?;
            let opened = key_file::open_path(path, &Unlock::none().with_password(&password))
                .map_err(|error| refusal_of(&error))?;
            super::prompt::remember_for_process(&password);
            opened
        }
        Err(error) => return Err(refusal_of(&error)),
    };
    Ok(lillux::crypto::signing_key_from_seed(opened.seed()))
}

#[cfg(test)]
mod tests {
    use lillux::crypto::key_file::SlotSpec;
    use lillux::wallet_host::Zeroizing;

    use super::super::domains::{KEY_LINK_DOMAIN, frame};
    use super::super::{WALLET_NO_TERMINAL, WALLET_PASSWORD_WRONG};
    use super::*;

    struct NoPrompt;
    impl PasswordPrompt for NoPrompt {
        fn password(&self, _purpose: &str) -> Result<Zeroizing<Vec<u8>>, WalletRefusal> {
            Err(WalletRefusal::new(
                WALLET_NO_TERMINAL,
                "no prompt in this test",
            ))
        }
    }

    struct Typed(&'static [u8]);
    impl PasswordPrompt for Typed {
        fn password(&self, _purpose: &str) -> Result<Zeroizing<Vec<u8>>, WalletRefusal> {
            Ok(Zeroizing::new(self.0.to_vec()))
        }
    }

    fn password_key(dir: &Path, password: &[u8]) -> (PathBuf, SigningKey) {
        let key = lillux::crypto::generate_signing_key();
        let path = dir.join("person.key");
        key_file::create_path(
            &path,
            KeyFileAlgorithm::Ed25519,
            &key.to_bytes(),
            "operator",
            &[SlotSpec::password(password)],
        )
        .unwrap();
        (path, key)
    }

    #[test]
    fn the_public_half_is_read_without_unlocking() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = password_key(dir.path(), b"pw");
        let public = read_public(&path).unwrap();
        assert_eq!(
            public.fingerprint,
            lillux::crypto::fingerprint(&key.verifying_key())
        );
        assert_eq!(public.verifying_key, key.verifying_key());
        assert_eq!(public.role, "operator");
    }

    #[test]
    fn with_no_agent_the_password_is_asked_and_the_signature_is_domain_framed() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = password_key(dir.path(), b"pw");
        let signer =
            PersonSigner::resolve_with_socket(&path, Box::new(Typed(b"pw")), None).unwrap();
        assert!(!signer.uses_agent());
        let signature = signer.sign_in_domain(KEY_LINK_DOMAIN, b"body").unwrap();
        lillux::crypto::verify_ed25519(
            &key.verifying_key(),
            &frame(KEY_LINK_DOMAIN, b"body").unwrap(),
            &signature,
        )
        .unwrap();
        // Another domain over the same payload signs different bytes.
        let other = signer
            .sign_in_domain(super::super::domains::OFFLINE_OPERATION_DOMAIN, b"body")
            .unwrap();
        assert_ne!(signature.to_bytes(), other.to_bytes());
        assert_eq!(
            signer
                .sign_in_domain("not-a-domain", b"body")
                .unwrap_err()
                .code(),
            super::super::WALLET_DOMAIN_UNKNOWN
        );
    }

    #[test]
    fn a_wrong_password_is_typed_and_no_terminal_is_typed() {
        let dir = tempfile::tempdir().unwrap();
        let (path, _key) = password_key(dir.path(), b"pw");
        let wrong = PersonSigner::resolve_with_socket(&path, Box::new(Typed(b"nope")), None)
            .err()
            .unwrap();
        assert_eq!(wrong.code(), WALLET_PASSWORD_WRONG);
        let none = PersonSigner::resolve_with_socket(&path, Box::new(NoPrompt), None)
            .err()
            .unwrap();
        assert_eq!(none.code(), WALLET_NO_TERMINAL);
    }
}
