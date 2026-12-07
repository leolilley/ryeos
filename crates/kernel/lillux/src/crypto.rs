//! Crypto re-exports. All crates use these instead of importing ed25519_dalek directly.

use anyhow::Context;
use rand::RngCore as _;
pub mod agreement;
pub mod key;
pub mod key_file;
pub mod platform_unlock;
pub mod recovery_words;
pub mod roles;
mod signing;
#[cfg(any(test, feature = "test-support"))]
pub mod test_unlock;

/// Adopt an unlock a test harness handed this process through an inherited
/// descriptor. Call first thing in `main`, before any thread starts. It does
/// nothing unless Lillux is built with `test-support`; a production build
/// carries no adoption code.
#[cfg(feature = "test-support")]
pub fn adopt_test_unlock_at_start() {
    test_unlock::adopt_at_start();
}

/// See the `test-support` build of this function.
#[cfg(not(feature = "test-support"))]
pub fn adopt_test_unlock_at_start() {}

/// Hand an unlock this process adopted from its parent on to a child it
/// spawns itself. With `test-support` off this does nothing.
#[cfg(feature = "test-support")]
pub fn forward_test_unlock_to_command(command: &mut std::process::Command) {
    test_unlock::forward_adopted_to_command(command);
}

/// See the `test-support` build of this function.
#[cfg(not(feature = "test-support"))]
pub fn forward_test_unlock_to_command(_command: &mut std::process::Command) {}

pub use key::{Fingerprint, KeyAlgorithm, KeySignature, PublicKey, TaggedSignature};
pub use roles::{
    KEY_ROLES, KeyRoleEntry, RoleKeyRefusal, admit_key, admit_key_in, admit_tagged,
    admit_tagged_in, admitted_algorithms, admitted_algorithms_in, require_role, role,
};
pub use signing::Ed25519SigningKey;

/// Verify a library Ed25519 signature with a library key through the one
/// strict path, [`PublicKey::verify`]: a small-order key, a small-order or
/// non-canonical R and a non-canonical s are refused, and a signature only
/// the non-strict rules accept is refused `ed25519_signature_not_strict`.
pub fn verify_ed25519(
    verifying_key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), key::VerifyError> {
    let public = PublicKey::from_ed25519(*verifying_key).map_err(|_| key::VerifyError::Invalid)?;
    let signature = KeySignature::from_bytes(&signature.to_bytes()).map_err(|_| {
        key::VerifyError::Malformed {
            algorithm: KeyAlgorithm::Ed25519,
            expected: 64,
            found: 64,
        }
    })?;
    public.verify(message, &signature)
}

/// Fallible entropy acquisition for protocol-library integrations.
pub fn fill_random_bytes(bytes: &mut [u8]) -> anyhow::Result<()> {
    rand::rngs::OsRng
        .try_fill_bytes(bytes)
        .map_err(|_| anyhow::anyhow!("host entropy acquisition failed"))
}

use ed25519_dalek::pkcs8::DecodePrivateKey as _;
pub use ed25519_dalek::pkcs8::{DecodePublicKey, EncodePublicKey};
pub use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// Generate an Ed25519 signing key from the platform CSPRNG. Entropy source
/// selection stays inside Lillux rather than leaking OS mechanics to callers.
pub fn generate_signing_key() -> SigningKey {
    SigningKey::generate(&mut rand::rngs::OsRng)
}

/// The Ed25519 signing key a stored 32-byte seed names.
pub fn signing_key_from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

/// Fill a fixed-size value from the platform CSPRNG.
///
/// Callers consume typed random material without selecting an operating-
/// system entropy source or importing a platform RNG directly. This is for
/// unguessable nonces and local endpoint names; protocols remain responsible
/// for domain-separating or hashing the returned bytes before publication.
pub fn generate_random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Owner token for the temporary behind a signing-key publication.
pub const SIGNING_KEY_TEMP_PURPOSE: crate::TempPurpose = crate::TempPurpose::new("signing-key");

/// The role label a key file carries when its creator names none.
pub const DEFAULT_KEY_ROLE: &str = "key";

/// Generate and create one private signing-key file (a `ryeos/key-file/v1`
/// file) without following links or replacing an incumbent pathname. The
/// slots come from the process's unlock material
/// ([`key_file::process_unlock`]); with none, creation is refused
/// `key_file_unlock_unavailable`.
pub fn create_signing_key(path: &std::path::Path) -> anyhow::Result<SigningKey> {
    create_signing_key_with_role(path, DEFAULT_KEY_ROLE)
}

/// [`create_signing_key`] with an opaque role label in the header.
pub fn create_signing_key_with_role(
    path: &std::path::Path,
    role: &str,
) -> anyhow::Result<SigningKey> {
    let slots = key_file::process_slots().map_err(anyhow::Error::new)?;
    create_signing_key_with_slots(path, role, &slots)
}

/// Create a signing-key file with the given unlock slots.
pub fn create_signing_key_with_slots(
    path: &std::path::Path,
    role: &str,
    slots: &[key_file::SlotSpec],
) -> anyhow::Result<SigningKey> {
    let signing_key = generate_signing_key();
    let seed = zeroize::Zeroizing::new(signing_key.to_bytes());
    key_file::create_path(
        path,
        key_file::KeyFileAlgorithm::Ed25519,
        &seed,
        role,
        slots,
    )?;
    Ok(signing_key)
}

/// Write an existing signing key as a key file with the process's unlock
/// slots (a key whose seed the caller derived itself), replacing any file at
/// `path` in one atomic private write.
pub fn create_signing_key_file_from(
    path: &std::path::Path,
    role: &str,
    key: &SigningKey,
) -> anyhow::Result<()> {
    let slots = key_file::process_slots().map_err(anyhow::Error::new)?;
    let seed = zeroize::Zeroizing::new(key.to_bytes());
    let bytes = key_file::seal(key_file::KeyFileAlgorithm::Ed25519, &seed, role, &slots)
        .map_err(anyhow::Error::new)?;
    crate::atomic_write_private(path, &bytes)
        .with_context(|| format!("write key file {}", path.display()))
}

/// Write an existing signing key as a key file with exactly `slots` (not the
/// process unlock), replacing any file at `path` in one atomic private write.
/// A key whose slot kind differs from the rest of the node's keys, such as the
/// operator key's password slot, is written this way.
pub fn create_signing_key_file_with_slots(
    path: &std::path::Path,
    role: &str,
    key: &SigningKey,
    slots: &[key_file::SlotSpec],
) -> anyhow::Result<()> {
    let seed = zeroize::Zeroizing::new(key.to_bytes());
    let bytes = key_file::seal(key_file::KeyFileAlgorithm::Ed25519, &seed, role, slots)
        .map_err(anyhow::Error::new)?;
    crate::atomic_write_private(path, &bytes)
        .with_context(|| format!("write key file {}", path.display()))
}

/// The fingerprint of the key a pinned key file holds, read from its header.
/// Nothing is unsealed: no unlock material is needed and none is used.
pub fn key_file_fingerprint_from_pinned_file(
    file: &crate::PinnedRegularFile,
) -> anyhow::Result<String> {
    let observation = file.observation().context("observe key-file descriptor")?;
    let bytes = file
        .read_stable_bounded(&observation, key_file::MAX_KEY_FILE_BYTES)
        .context("read stable key-file descriptor")?;
    let header = key_file::read_header(&bytes).map_err(anyhow::Error::new)?;
    header.fingerprint_hex().map_err(anyhow::Error::new)
}

/// The fingerprint of the Ed25519 signing key the key file at `path` holds,
/// read from its clear header with one bounded read that does not follow a
/// final symlink. Nothing is unsealed, so a key whose unlock material is
/// withheld still names its fingerprint. The header's public key is decoded
/// as an Ed25519 verifying key and fingerprinted exactly as [`fingerprint`]
/// fingerprints one, so the value equals the one a loaded key gives. A file
/// that is not a key file is refused with the header reader's typed code
/// (`key_file_plain_refused` for a plain private key); a key file holding
/// another algorithm is refused `key_file_not_signing_key`.
pub fn signing_key_file_fingerprint(path: &std::path::Path) -> anyhow::Result<String> {
    let bytes = crate::read_regular_file_bounded_no_follow(path, key_file::MAX_KEY_FILE_BYTES)
        .with_context(|| format!("failed to read key file: {}", path.display()))?;
    signing_key_file_fingerprint_from_bytes(&bytes)
        .with_context(|| format!("key file {}", path.display()))
}

fn signing_key_file_fingerprint_from_bytes(bytes: &[u8]) -> anyhow::Result<String> {
    use base64::Engine as _;
    let header = key_file::read_header(bytes).map_err(anyhow::Error::new)?;
    if header.algorithm != key_file::KeyFileAlgorithm::Ed25519 {
        return Err(anyhow::Error::new(key_file::KeyFileError::new_public(
            "key_file_not_signing_key",
            format!(
                "the key file holds a {:?} key, not Ed25519",
                header.algorithm
            ),
        )));
    }
    let malformed = || {
        anyhow::Error::new(key_file::KeyFileError::new_public(
            "key_file_malformed",
            "the header's public key is not an Ed25519 verifying key",
        ))
    };
    let encoded = header
        .public
        .strip_prefix("ed25519:")
        .ok_or_else(malformed)?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| malformed())?;
    let raw: [u8; 32] = raw.as_slice().try_into().map_err(|_| malformed())?;
    let verifying = VerifyingKey::from_bytes(&raw).map_err(|_| malformed())?;
    Ok(fingerprint(&verifying))
}

/// Write `key` as a key file at `path` under a fresh random supplied secret
/// and return the explicit unlock that opens it. Fixtures pass the unlock to
/// [`load_signing_key_with`]; the secret exists nowhere else.
pub fn write_test_key_file(
    path: &std::path::Path,
    key: &SigningKey,
    role: &str,
) -> anyhow::Result<key_file::Unlock> {
    let secret = generate_random_bytes::<32>();
    let seed = zeroize::Zeroizing::new(key.to_bytes());
    let bytes = key_file::seal(
        key_file::KeyFileAlgorithm::Ed25519,
        &seed,
        role,
        &[key_file::SlotSpec::supplied_secret(secret)],
    )
    .map_err(anyhow::Error::new)?;
    crate::atomic_write_private(path, &bytes)
        .with_context(|| format!("write key file {}", path.display()))?;
    Ok(key_file::Unlock::none().with_supplied_secret(secret))
}

fn signing_key_of(opened: key_file::OpenedKeyFile) -> anyhow::Result<SigningKey> {
    if opened.algorithm != key_file::KeyFileAlgorithm::Ed25519 {
        anyhow::bail!("key file holds a {:?} key, not Ed25519", opened.algorithm);
    }
    Ok(signing_key_from_seed(opened.seed()))
}

/// Load a signing key from a key file, unlocked with the process's unlock
/// material. This is the one way a private key is read. A plain PEM at the
/// path is refused `key_file_plain_refused`.
pub fn load_signing_key(path: &std::path::Path) -> anyhow::Result<SigningKey> {
    load_signing_key_with(path, &key_file::process_unlock())
}

/// Open a signing key from key-file bytes a caller already read, so a caller
/// that inspected the file once does not open it a second time. The bytes are
/// unlocked with the process's unlock material; a plain PEM is refused.
pub fn signing_key_from_key_file_bytes(bytes: &[u8]) -> anyhow::Result<SigningKey> {
    signing_key_of(key_file::open(bytes, &key_file::process_unlock()).map_err(anyhow::Error::new)?)
}

/// [`load_signing_key`] with explicit unlock material.
pub fn load_signing_key_with(
    path: &std::path::Path,
    unlock: &key_file::Unlock,
) -> anyhow::Result<SigningKey> {
    signing_key_of(key_file::open_path(path, unlock)?)
}

/// Load a signing key from one exact pinned regular-file authority.
pub fn load_signing_key_from_pinned_file(
    file: &crate::PinnedRegularFile,
) -> anyhow::Result<SigningKey> {
    let observation = file
        .observation()
        .context("observe signing-key descriptor")?;
    let bytes = file
        .read_stable_bounded(&observation, key_file::MAX_KEY_FILE_BYTES)
        .context("read stable signing-key descriptor")?;
    let opened = key_file::open(&bytes, &key_file::process_unlock()).map_err(anyhow::Error::new)?;
    signing_key_of(opened)
}

/// The refusal code for a plain PEM private key at a key path.
pub const KEY_FILE_PLAIN_REFUSED: &str = "key_file_plain_refused";

/// The one remaining PEM reader, for a development key that is public by
/// design. It reads the PEM at `path` only when the key's fingerprint (the
/// sha256 hex of the raw public key) satisfies `is_known_public`; any other
/// PEM is refused `key_file_plain_refused`.
pub fn load_known_public_signing_key_pem(
    path: &std::path::Path,
    is_known_public: impl Fn(&str) -> bool,
) -> anyhow::Result<SigningKey> {
    let bytes = crate::read_regular_file_bounded_no_follow(path, 64 * 1024)
        .with_context(|| format!("failed to read signing key: {}", path.display()))?;
    let refused = || {
        anyhow::Error::new(key_file::KeyFileError::new_public(
            KEY_FILE_PLAIN_REFUSED,
            "a plain private key is admitted only when it is a known-public development key",
        ))
    };
    let pem = std::str::from_utf8(&bytes).map_err(|_| refused())?;
    let key = SigningKey::from_pkcs8_pem(pem).map_err(|_| refused())?;
    if !is_known_public(&fingerprint(&key.verifying_key())) {
        return Err(refused());
    }
    Ok(key)
}

/// Read a plain Ed25519 PKCS#8 PEM private key a caller names, to seal it into
/// a node (`ryeos init --operator-key`). One bounded, no-follow read; the text
/// is held in zeroizing memory and dropped here, and nothing is written: the
/// caller seals the returned key itself and leaves the file untouched. A
/// vault key line or any other text is refused.
pub fn read_plain_pem_signing_key_for_import(
    source: &std::path::Path,
) -> anyhow::Result<SigningKey> {
    let bytes = zeroize::Zeroizing::new(
        crate::read_regular_file_bounded_no_follow(source, key_file::MAX_KEY_FILE_BYTES)
            .with_context(|| format!("failed to read key to import: {}", source.display()))?,
    );
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("key to import is not UTF-8: {}", source.display()))?;
    SigningKey::from_pkcs8_pem(text).with_context(|| {
        format!(
            "key to import is not a PKCS#8 Ed25519 PEM: {}",
            source.display()
        )
    })
}

/// What a key import produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedKey {
    pub algorithm: key_file::KeyFileAlgorithm,
    /// The tagged public key, as the key file's header carries it.
    pub public: String,
    /// The fingerprint (sha256 hex of the raw public key).
    pub fingerprint: String,
}

/// Turn a plain private-key file into a key file with the given slots, keeping
/// the key (its fingerprint and every identifier derived from it) unchanged.
/// The plain file is an Ed25519 PKCS#8 PEM or a vault `x25519-secret:` line.
///
/// With `target` the key file is created there (an existing file is never
/// replaced); without it the plain file is replaced in place by one atomic
/// private write. This is the only reader of a named plain file; it is for
/// `ryeos key import`, run with the node stopped. A copy of the plain key
/// that already lies in a backup or a snapshot is not touched.
pub fn import_plain_key(
    source: &std::path::Path,
    target: Option<&std::path::Path>,
    role: &str,
    slots: &[key_file::SlotSpec],
) -> anyhow::Result<ImportedKey> {
    let bytes = zeroize::Zeroizing::new(
        crate::read_regular_file_bounded_no_follow(source, key_file::MAX_KEY_FILE_BYTES)
            .with_context(|| format!("failed to read key to import: {}", source.display()))?,
    );
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("key to import is not UTF-8: {}", source.display()))?;
    let (algorithm, seed) = if text.trim_start().starts_with("x25519-secret:") {
        let secret = crate::vault::decode_secret_key(text)
            .with_context(|| format!("key to import is not a vault key: {}", source.display()))?;
        (
            key_file::KeyFileAlgorithm::X25519,
            zeroize::Zeroizing::new(secret.to_bytes()),
        )
    } else {
        let key = SigningKey::from_pkcs8_pem(text).with_context(|| {
            format!(
                "key to import is not a PKCS#8 Ed25519 PEM: {}",
                source.display()
            )
        })?;
        (
            key_file::KeyFileAlgorithm::Ed25519,
            zeroize::Zeroizing::new(key.to_bytes()),
        )
    };
    let sealed = key_file::seal(algorithm, &seed, role, slots).map_err(anyhow::Error::new)?;
    let header = key_file::read_header(&sealed).map_err(anyhow::Error::new)?;
    let fingerprint = header.fingerprint_hex().map_err(anyhow::Error::new)?;
    match target {
        Some(target) => {
            key_file::write_new_bytes(target, &sealed)?;
        }
        None => {
            crate::atomic_write_private(source, &sealed)
                .with_context(|| format!("replace {} with a key file", source.display()))?;
        }
    }
    Ok(ImportedKey {
        algorithm,
        public: header.public,
        fingerprint,
    })
}

/// Compute the fingerprint (SHA256 hex) of a verifying key.
pub fn fingerprint(key: &VerifyingKey) -> String {
    crate::sha256_hex(key.as_bytes())
}

/// HMAC-SHA256 of `message` under `key`, rendered as lowercase hex.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    let mut mac =
        <Hmac<sha2::Sha256>>::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(message);
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::key::tests::non_strict_only_signature;
    use super::*;

    #[test]
    fn verify_ed25519_refuses_a_small_order_key() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let small = VerifyingKey::from_bytes(&identity).expect("the identity point decodes");
        let signature = Signature::from_bytes(&[0u8; 64]);
        assert!(verify_ed25519(&small, b"message", &signature).is_err());
    }

    #[test]
    fn verify_ed25519_refuses_a_non_strict_only_signature_typed() {
        let (public, bytes) = non_strict_only_signature(b"message");
        let library = public.as_ed25519().copied().unwrap();
        let refused =
            verify_ed25519(&library, b"message", &Signature::from_bytes(&bytes)).unwrap_err();
        assert_eq!(refused.code(), "ed25519_signature_not_strict");
    }

    #[test]
    fn verify_ed25519_refuses_a_non_canonical_r() {
        // R as y = p + 1, the non-canonical encoding of y = 1 (the identity).
        let (public, mut bytes) = non_strict_only_signature(b"message");
        bytes[0] = 0xee;
        for byte in &mut bytes[1..31] {
            *byte = 0xff;
        }
        bytes[31] = 0x7f;
        let library = public.as_ed25519().copied().unwrap();
        assert!(verify_ed25519(&library, b"message", &Signature::from_bytes(&bytes)).is_err());
    }

    #[test]
    fn verify_ed25519_accepts_an_honest_signature() {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let signature = signing.sign(b"message");
        assert_eq!(
            verify_ed25519(&signing.verifying_key(), b"message", &signature),
            Ok(())
        );
    }
    fn plain_pem_of(key: &SigningKey) -> String {
        use ed25519_dalek::pkcs8::EncodePrivateKey as _;
        key.to_pkcs8_pem(Default::default())
            .expect("encode test key")
            .to_string()
    }

    #[test]
    fn created_signing_key_files_load_through_the_one_loader() {
        key_file::ensure_process_random_supplied_secret();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private_key.pem");
        let created = create_signing_key(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.starts_with(b"-----BEGIN"));
        let loaded = load_signing_key(&path).unwrap();
        assert_eq!(loaded.to_bytes(), created.to_bytes());
    }

    #[test]
    fn a_key_file_is_locked_without_an_unlock_and_opens_with_the_returned_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private_key.pem");
        let key = SigningKey::from_bytes(&[21u8; 32]);
        let unlock = write_test_key_file(&path, &key, "node").unwrap();
        let locked = load_signing_key_with(&path, &key_file::Unlock::none()).unwrap_err();
        assert_eq!(key_file::refusal_code(&locked), Some("key_file_locked"));
        let loaded = load_signing_key_with(&path, &unlock).unwrap();
        assert_eq!(loaded.to_bytes(), key.to_bytes());
    }

    #[test]
    fn a_plain_pem_at_a_key_path_is_refused_by_the_loader() {
        key_file::ensure_process_random_supplied_secret();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private_key.pem");
        std::fs::write(&path, plain_pem_of(&SigningKey::from_bytes(&[5u8; 32]))).unwrap();
        let error = load_signing_key(&path).unwrap_err();
        assert_eq!(key_file::refusal_code(&error), Some(KEY_FILE_PLAIN_REFUSED));
        let rendered = format!("{error:#}");
        assert!(!rendered.contains("PRIVATE KEY"), "{rendered}");
    }

    #[test]
    fn the_known_public_reader_refuses_any_other_pem() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dev.pem");
        let key = SigningKey::from_bytes(&[6u8; 32]);
        std::fs::write(&path, plain_pem_of(&key)).unwrap();
        let known = fingerprint(&key.verifying_key());
        let admitted = load_known_public_signing_key_pem(&path, |fp| fp == known).unwrap();
        assert_eq!(admitted.to_bytes(), key.to_bytes());
        let error = load_known_public_signing_key_pem(&path, |_| false).unwrap_err();
        assert_eq!(key_file::refusal_code(&error), Some(KEY_FILE_PLAIN_REFUSED));
        // A key file at that path is not a PEM, so the PEM reader refuses it too.
        key_file::ensure_process_random_supplied_secret();
        let sealed = dir.path().join("sealed");
        create_signing_key(&sealed).unwrap();
        let error = load_known_public_signing_key_pem(&sealed, |_| true).unwrap_err();
        assert_eq!(key_file::refusal_code(&error), Some(KEY_FILE_PLAIN_REFUSED));
    }

    #[test]
    fn import_keeps_the_fingerprint_and_the_key() {
        key_file::ensure_process_random_supplied_secret();
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("plain.pem");
        let key = SigningKey::from_bytes(&[8u8; 32]);
        std::fs::write(&source, plain_pem_of(&key)).unwrap();
        let target = dir.path().join("imported");
        let slots = key_file::slots_for_unlock(&key_file::process_unlock());
        let imported = import_plain_key(&source, Some(&target), "operator", &slots).unwrap();
        assert_eq!(imported.fingerprint, fingerprint(&key.verifying_key()));
        let loaded = load_signing_key(&target).unwrap();
        assert_eq!(loaded.to_bytes(), key.to_bytes());
        let header = key_file::read_header(&std::fs::read(&target).unwrap()).unwrap();
        assert_eq!(header.role, "operator");
        // The source is untouched when a target is named, and an existing
        // target is never replaced.
        assert!(std::fs::read(&source).unwrap().starts_with(b"-----BEGIN"));
        assert!(import_plain_key(&source, Some(&target), "operator", &slots).is_err());
    }

    #[test]
    fn import_in_place_replaces_the_plain_file_and_keeps_the_key() {
        key_file::ensure_process_random_supplied_secret();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private_key.pem");
        let key = SigningKey::from_bytes(&[12u8; 32]);
        std::fs::write(&path, plain_pem_of(&key)).unwrap();
        let slots = key_file::slots_for_unlock(&key_file::process_unlock());
        let imported = import_plain_key(&path, None, "node", &slots).unwrap();
        assert_eq!(imported.fingerprint, fingerprint(&key.verifying_key()));
        assert!(!std::fs::read(&path).unwrap().starts_with(b"-----BEGIN"));
        assert_eq!(load_signing_key(&path).unwrap().to_bytes(), key.to_bytes());
    }

    #[test]
    fn import_turns_a_plain_vault_key_into_a_key_file() {
        key_file::ensure_process_random_supplied_secret();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault_private_key.pem");
        let secret = crate::vault::VaultSecretKey::generate();
        std::fs::write(&path, crate::vault::encode_secret_key(&secret).as_bytes()).unwrap();
        let slots = key_file::slots_for_unlock(&key_file::process_unlock());
        let imported = import_plain_key(&path, None, "vault-box", &slots).unwrap();
        assert_eq!(imported.algorithm, key_file::KeyFileAlgorithm::X25519);
        assert_eq!(imported.fingerprint, secret.public_key().fingerprint());
        let loaded = crate::vault::read_secret_key(&path).unwrap();
        assert_eq!(loaded.to_bytes(), secret.to_bytes());
    }

    #[test]
    fn a_locked_key_file_names_its_fingerprint_from_the_header() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private_key.pem");
        let key = SigningKey::from_bytes(&[23u8; 32]);
        let unlock = write_test_key_file(&path, &key, "node").unwrap();
        // Without unlock material the key cannot be opened ...
        let locked = load_signing_key_with(&path, &key_file::Unlock::none()).unwrap_err();
        assert_eq!(key_file::refusal_code(&locked), Some("key_file_locked"));
        // ... yet its fingerprint reads, equal to the loaded key's.
        let expected = fingerprint(&key.verifying_key());
        assert_eq!(signing_key_file_fingerprint(&path).unwrap(), expected);
        let loaded = load_signing_key_with(&path, &unlock).unwrap();
        assert_eq!(fingerprint(&loaded.verifying_key()), expected);
        assert_eq!(
            crate::sha256_hex(loaded.verifying_key().as_bytes()),
            expected
        );
    }

    #[test]
    fn the_header_fingerprint_refuses_what_is_not_an_ed25519_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private_key.pem");

        std::fs::write(&path, plain_pem_of(&SigningKey::from_bytes(&[5u8; 32]))).unwrap();
        let error = signing_key_file_fingerprint(&path).unwrap_err();
        assert_eq!(key_file::refusal_code(&error), Some(KEY_FILE_PLAIN_REFUSED));
        assert!(!format!("{error:#}").contains("PRIVATE KEY"));

        std::fs::write(&path, b"not a key at all").unwrap();
        let error = signing_key_file_fingerprint(&path).unwrap_err();
        assert_eq!(key_file::refusal_code(&error), Some("key_file_malformed"));

        let x25519 = key_file::seal(
            key_file::KeyFileAlgorithm::X25519,
            &[9u8; 32],
            "vault-box",
            &[key_file::SlotSpec::supplied_secret([1u8; 32])],
        )
        .unwrap();
        std::fs::write(&path, &x25519).unwrap();
        let error = signing_key_file_fingerprint(&path).unwrap_err();
        assert_eq!(
            key_file::refusal_code(&error),
            Some("key_file_not_signing_key")
        );

        // A header whose public key is not 32 bytes is refused, not hashed.
        let sealed = key_file::seal(
            key_file::KeyFileAlgorithm::Ed25519,
            &[3u8; 32],
            "node",
            &[key_file::SlotSpec::supplied_secret([1u8; 32])],
        )
        .unwrap();
        let mut document: serde_json::Value = serde_json::from_slice(&sealed).unwrap();
        document["public"] = serde_json::Value::String("ed25519:AAAA".to_owned());
        std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
        let error = signing_key_file_fingerprint(&path).unwrap_err();
        assert_eq!(key_file::refusal_code(&error), Some("key_file_malformed"));
    }

    #[test]
    fn hmac_sha256_hex_matches_rfc_4231_test_case_2() {
        assert_eq!(
            super::hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
