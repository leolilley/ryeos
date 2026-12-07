//! `ryeos/key-file/v1`: the one on-disk form of a private key.
//!
//! A key file is a JSON document:
//!
//! ```text
//! format      "ryeos/key-file/v1"
//! file_id     16 random bytes (base64); binds every slot to this file
//! algorithm   "ed25519" | "x25519"
//! public      the public key in tagged form, "<algorithm>:<base64>"
//! role        an opaque label; Lillux never branches on it
//! slots       unlock slots, each wrapping the one data key
//! body        { nonce, ciphertext }: the 32-byte seed under the data key
//! ```
//!
//! The seed is encrypted once with XChaCha20-Poly1305 under a random 256-bit
//! data key. The body's associated data is the canonical header (every field
//! above except `body`, slots included), so a header, a slot parameter or the
//! slot list cannot be changed without the body failing to open. Each slot
//! wraps the same data key under its own key-encryption key, with associated
//! data naming the format, the file id, the public key, the slot kind and the
//! slot's parameters. Every write draws fresh nonces and a fresh file id.
//!
//! Slot kinds:
//!
//! - `password`: Argon2id (version 0x13) over the password with a 16-byte
//!   salt, the kdf named by an id the slot carries. The slot carries the full
//!   parameter set (version, memory, passes, lanes, salt); each parameter has a
//!   floor ([`ARGON2_MEMORY_KIB_FLOOR`], [`ARGON2_PASSES_FLOOR`],
//!   [`ARGON2_LANES_FLOOR`]) and a ceiling, both enforced on every read, the
//!   ceiling before any memory is allocated.
//! - `supplied_secret`: a random 256-bit secret; the key-encryption key is
//!   HKDF-SHA256 of the secret with the file id as salt (no slow kdf). The slot
//!   carries its kdf id ([`KDF_HKDF_SHA256_V1`]) in its authenticated data.
//!
//! The unlock is an explicit value ([`Unlock`]): password bytes, a supplied
//! secret, or nothing (locked). Nothing in this module reads the environment.
//!
//! A slot kind this build cannot use is skipped and reported; the file is
//! refused only when no slot opens it. Plain PEM text at a key path is refused
//! `key_file_plain_refused` and never parsed.

use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

use anyhow::Context as _;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use zeroize::Zeroizing;

/// The format string of the one key-file version.
pub const KEY_FILE_FORMAT: &str = "ryeos/key-file/v1";
/// The kdf id of Argon2id, version 0x13. A later method takes a new id.
pub const KDF_ARGON2ID_V19: &str = "argon2id-v19";
/// The Argon2 version number the id names.
const ARGON2_VERSION_NUMBER: u64 = 0x13;
/// Argon2 memory floor and default, in KiB (64 MiB).
pub const ARGON2_MEMORY_KIB_FLOOR: u32 = 64 * 1024;
/// Argon2 passes floor and default.
pub const ARGON2_PASSES_FLOOR: u32 = 3;
/// Argon2 lanes floor and default.
pub const ARGON2_LANES_FLOOR: u32 = 4;
/// Argon2 memory ceiling, in KiB (4 GiB).
pub const ARGON2_MEMORY_KIB_CEILING: u32 = 4 * 1024 * 1024;
/// Argon2 passes ceiling.
pub const ARGON2_PASSES_CEILING: u32 = 64;
/// Argon2 lanes ceiling.
pub const ARGON2_LANES_CEILING: u32 = 64;
/// Key files are small; a larger file is refused unread.
pub const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

const SLOT_PASSWORD: &str = "password";
const SLOT_SUPPLIED_SECRET: &str = "supplied_secret";
/// The kdf id a `supplied_secret` slot carries: HKDF-SHA256 of the secret with
/// the file id as salt. The id is part of the slot's authenticated data, so a
/// later method takes a new id and the slot cannot be re-labelled.
pub const KDF_HKDF_SHA256_V1: &str = "hkdf-sha256-v1";
const SUPPLIED_SECRET_INFO: &[u8] = b"ryeos/key-file/v1/supplied_secret";
const SALT_LEN: usize = 16;
const FILE_ID_LEN: usize = 16;
const NONCE_LEN: usize = 24;

/// A typed key-file refusal. `code()` is the stable refusal code; the detail
/// never carries a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFileError {
    code: &'static str,
    detail: String,
}

impl KeyFileError {
    /// A refusal built by the readers that sit beside this module.
    pub(super) fn new_public(code: &'static str, detail: impl Into<String>) -> Self {
        Self::new(code, detail)
    }

    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    /// The stable refusal code.
    pub fn code(&self) -> &'static str {
        self.code
    }
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for KeyFileError {}

/// The error every key-file operation returns; its chain carries a
/// [`KeyFileError`] when the refusal is the key file's own.
pub type Error = anyhow::Error;

/// The refusal code carried anywhere in an error chain, if any.
pub fn refusal_code(error: &anyhow::Error) -> Option<&'static str> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<KeyFileError>())
        .map(KeyFileError::code)
}

/// The algorithm a key file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFileAlgorithm {
    Ed25519,
    X25519,
}

impl KeyFileAlgorithm {
    fn tag(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::X25519 => "x25519",
        }
    }

    fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "ed25519" => Some(Self::Ed25519),
            "x25519" => Some(Self::X25519),
            _ => None,
        }
    }

    /// The tagged public key a seed of this algorithm names.
    fn public_of(self, seed: &[u8; 32]) -> String {
        match self {
            Self::Ed25519 => {
                let signing = ed25519_dalek::SigningKey::from_bytes(seed);
                format!("ed25519:{}", B64.encode(signing.verifying_key().as_bytes()))
            }
            Self::X25519 => {
                let secret = x25519_dalek::StaticSecret::from(*seed);
                format!(
                    "x25519:{}",
                    B64.encode(x25519_dalek::PublicKey::from(&secret).as_bytes())
                )
            }
        }
    }
}

/// Unlock material a caller holds. Both fields are optional; a slot is tried
/// only when the material it needs is present.
#[derive(Default)]
pub struct Unlock {
    password: Option<Zeroizing<Vec<u8>>>,
    supplied_secret: Option<Zeroizing<[u8; 32]>>,
}

impl Unlock {
    /// No material.
    pub fn none() -> Self {
        Self::default()
    }

    /// Material for `password` slots.
    pub fn with_password(mut self, password: &[u8]) -> Self {
        self.password = Some(Zeroizing::new(password.to_vec()));
        self
    }

    /// Material for `supplied_secret` slots.
    pub fn with_supplied_secret(mut self, secret: [u8; 32]) -> Self {
        self.supplied_secret = Some(Zeroizing::new(secret));
        self
    }

    /// A fresh random supplied secret.
    pub fn random_supplied_secret() -> Self {
        Self::none().with_supplied_secret(super::generate_random_bytes::<32>())
    }

    /// Whether this unlock carries the material a slot of `kind` opens with.
    fn has_material_for(&self, kind: &str) -> bool {
        match kind {
            SLOT_PASSWORD => self.password.is_some(),
            SLOT_SUPPLIED_SECRET => self.supplied_secret.is_some(),
            _ => false,
        }
    }

    fn is_empty(&self) -> bool {
        self.password.is_none() && self.supplied_secret.is_none()
    }

    fn duplicate(&self) -> Self {
        Self {
            password: self.password.clone(),
            supplied_secret: self.supplied_secret.clone(),
        }
    }
}

static PROCESS_UNLOCK: OnceLock<Unlock> = OnceLock::new();

type UnlockProvider = Box<dyn Fn() + Send + Sync>;
static UNLOCK_PROVIDER: OnceLock<UnlockProvider> = OnceLock::new();
static PROVIDER_ONCE: std::sync::Once = std::sync::Once::new();

fn run_provider_once(once: &std::sync::Once, provider: Option<&UnlockProvider>) {
    once.call_once(|| {
        if let Some(provider) = provider {
            provider();
        }
    });
}

/// Register the one provider that installs this process's unlock at the first
/// key-file open (see [`process_unlock`]). The provider installs through a
/// named unlock source; it cannot return material. Registered once per
/// process, before any key is opened.
pub fn register_unlock_provider(provider: UnlockProvider) -> Result<(), KeyFileError> {
    UNLOCK_PROVIDER.set(provider).map_err(|_| {
        KeyFileError::new(
            "key_file_unlock_provider_already_registered",
            "this process already has an unlock provider",
        )
    })
}

/// Install the unlock material every in-process key load and key creation
/// uses. It can be installed once per process; a second install is refused
/// `key_file_unlock_already_installed`. The material is held in `Zeroizing`
/// buffers, no accessor returns its bytes, and it never crosses exec in a
/// production build. Only the unlock sources (the node unlock holder, the
/// platform-held source, the agent and the prompt) may call this; a guard test
/// pins every caller.
pub fn install_process_unlock(unlock: Unlock) -> Result<(), KeyFileError> {
    PROCESS_UNLOCK.set(unlock).map_err(|_| {
        KeyFileError::new(
            "key_file_unlock_already_installed",
            "this process already carries unlock material",
        )
    })
}

/// The installed supplied secret, for the test-only hand-off to a child.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn installed_supplied_secret() -> Option<Zeroizing<[u8; 32]>> {
    PROCESS_UNLOCK.get()?.supplied_secret.clone()
}

/// The random platform-source content the test unlock was derived from, kept
/// so a harness can hand the same unlock to a child as a platform unlock file.
#[cfg(any(test, feature = "test-support"))]
static TEST_PLATFORM_CONTENT: OnceLock<Zeroizing<Vec<u8>>> = OnceLock::new();

/// The platform-source content whose derivation is this process's installed
/// supplied secret, when the test unlock below installed it. None for any
/// other unlock material.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn test_platform_source_content() -> Option<Zeroizing<Vec<u8>>> {
    let content = TEST_PLATFORM_CONTENT.get()?.clone();
    let installed = installed_supplied_secret()?;
    let derived = super::platform_unlock::PlatformSecret::from_content(content.clone())
        .ok()?
        .supplied_secret();
    (derived.as_slice() == installed.as_slice()).then_some(content)
}

/// Install a fresh random supplied secret as the process's unlock material
/// unless material is already installed. A process that does this can open
/// only key files it wrote itself; fixtures use it. The secret is derived
/// from random platform-source content exactly as a platform unlock file's
/// content is, so the same unlock can also be handed to a child as a file.
#[cfg(any(test, feature = "test-support"))]
pub fn ensure_process_random_supplied_secret() {
    if PROCESS_UNLOCK.get().is_some() {
        return;
    }
    let random = super::generate_random_bytes::<32>();
    let content: Zeroizing<Vec<u8>> = Zeroizing::new(
        random
            .iter()
            .flat_map(|byte| format!("{byte:02x}").into_bytes())
            .collect(),
    );
    let Ok(secret) = super::platform_unlock::PlatformSecret::from_content(content.clone()) else {
        return;
    };
    if PROCESS_UNLOCK
        .set(Unlock::none().with_supplied_secret(*secret.supplied_secret()))
        .is_ok()
    {
        let _ = TEST_PLATFORM_CONTENT.set(content);
    }
}

/// The unlock material installed for this process with
/// [`install_process_unlock`], or none (locked). Nothing here reads the
/// environment.
///
/// Under `cfg(test)` and the `test-support` feature a process that installed
/// nothing gets a fresh random supplied secret of its own on first use, so a
/// test's fixtures and the code under test share one unlock. A production
/// build never does this.
pub fn process_unlock() -> Unlock {
    if PROCESS_UNLOCK.get().is_none() {
        // The registered provider, if any, gets one chance to install the
        // unlock, at the first read that wants it: a process that never
        // opens a key never runs it.
        run_provider_once(&PROVIDER_ONCE, UNLOCK_PROVIDER.get());
    }
    #[cfg(any(test, feature = "test-support"))]
    ensure_process_random_supplied_secret();
    match PROCESS_UNLOCK.get() {
        Some(installed) => installed.duplicate(),
        None => Unlock::none(),
    }
}

/// The Argon2id parameters of a password slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory in KiB.
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

impl Argon2Params {
    /// The default (and floor): 64 MiB, 3 passes, 4 lanes.
    pub const DEFAULT: Self = Self {
        memory_kib: ARGON2_MEMORY_KIB_FLOOR,
        passes: ARGON2_PASSES_FLOOR,
        lanes: ARGON2_LANES_FLOOR,
    };

    /// Refuse a set below the floor or above the ceiling in any parameter.
    /// This allocates nothing.
    pub fn check(&self) -> Result<(), KeyFileError> {
        if self.memory_kib < ARGON2_MEMORY_KIB_FLOOR
            || self.passes < ARGON2_PASSES_FLOOR
            || self.lanes < ARGON2_LANES_FLOOR
        {
            return Err(KeyFileError::new(
                "key_file_kdf_below_floor",
                format!(
                    "argon2id needs at least {ARGON2_MEMORY_KIB_FLOOR} KiB, {ARGON2_PASSES_FLOOR} passes and {ARGON2_LANES_FLOOR} lanes"
                ),
            ));
        }
        if self.memory_kib > ARGON2_MEMORY_KIB_CEILING
            || self.passes > ARGON2_PASSES_CEILING
            || self.lanes > ARGON2_LANES_CEILING
        {
            return Err(KeyFileError::new(
                "key_file_kdf_above_ceiling",
                format!(
                    "argon2id allows at most {ARGON2_MEMORY_KIB_CEILING} KiB, {ARGON2_PASSES_CEILING} passes and {ARGON2_LANES_CEILING} lanes"
                ),
            ));
        }
        Ok(())
    }
}

/// Calibration never raises memory above this (1 GiB, in KiB).
pub const ARGON2_CALIBRATION_MEMORY_KIB_CAP: u32 = 1024 * 1024;
/// Calibration never raises passes above this.
pub const ARGON2_CALIBRATION_PASSES_CAP: u32 = 12;
/// Calibration stops raising once one derivation takes at least this long.
pub const ARGON2_CALIBRATION_TARGET_MIN: std::time::Duration =
    std::time::Duration::from_millis(500);
/// A raise that makes one derivation take longer than this is not taken.
pub const ARGON2_CALIBRATION_TARGET_MAX: std::time::Duration = std::time::Duration::from_secs(1);

/// Choose Argon2id parameters for a new password slot: start at the floor and
/// raise memory (doubling, up to the calibration cap), then passes, until one
/// derivation takes at least the target minimum or a cap is hit. A raise that
/// would take longer than the target maximum is not taken. `measure` times one
/// derivation at the given parameters, so a test can feed fixed durations.
/// The result is never below the floor and never above the calibration caps,
/// which sit under the ceilings.
pub fn calibrate_argon2(
    measure: &mut dyn FnMut(Argon2Params) -> std::time::Duration,
) -> Argon2Params {
    let mut chosen = Argon2Params::DEFAULT;
    let mut elapsed = measure(chosen);
    while elapsed < ARGON2_CALIBRATION_TARGET_MIN {
        let mut next = chosen;
        if chosen.memory_kib.saturating_mul(2) <= ARGON2_CALIBRATION_MEMORY_KIB_CAP {
            next.memory_kib = chosen.memory_kib * 2;
        } else if chosen.passes < ARGON2_CALIBRATION_PASSES_CAP {
            next.passes = chosen.passes + 1;
        } else {
            break;
        }
        let next_elapsed = measure(next);
        if next_elapsed > ARGON2_CALIBRATION_TARGET_MAX {
            break;
        }
        chosen = next;
        elapsed = next_elapsed;
    }
    chosen
}

/// Calibrate against this machine: time real derivations. Used only when a
/// password slot is created, never when a file is opened.
pub fn calibrate_argon2_on_this_machine() -> Argon2Params {
    calibrate_argon2(&mut |params| {
        let started = std::time::Instant::now();
        let _ = argon2id_32(b"calibration", &[0u8; SALT_LEN], params);
        started.elapsed()
    })
}

/// A slot to write.
pub enum SlotSpec {
    /// A password slot with the given Argon2id parameters.
    Password {
        password: Zeroizing<Vec<u8>>,
        params: Argon2Params,
    },
    /// A supplied-secret slot.
    SuppliedSecret(Zeroizing<[u8; 32]>),
}

impl SlotSpec {
    /// A password slot at the default Argon2id parameters.
    pub fn password(password: &[u8]) -> Self {
        Self::Password {
            password: Zeroizing::new(password.to_vec()),
            params: Argon2Params::DEFAULT,
        }
    }

    /// A password slot whose Argon2id parameters are calibrated to this
    /// machine at creation (see [`calibrate_argon2`]).
    pub fn password_calibrated(password: &[u8]) -> Self {
        Self::Password {
            password: Zeroizing::new(password.to_vec()),
            params: calibrate_argon2_on_this_machine(),
        }
    }

    /// A supplied-secret slot.
    pub fn supplied_secret(secret: [u8; 32]) -> Self {
        Self::SuppliedSecret(Zeroizing::new(secret))
    }
}

/// The slot specs an unlock carries: one per kind it has material for.
pub fn slots_for_unlock(unlock: &Unlock) -> Vec<SlotSpec> {
    let mut slots = Vec::new();
    if let Some(password) = &unlock.password {
        slots.push(SlotSpec::Password {
            password: password.clone(),
            params: Argon2Params::DEFAULT,
        });
    }
    if let Some(secret) = &unlock.supplied_secret {
        slots.push(SlotSpec::SuppliedSecret(secret.clone()));
    }
    slots
}

/// What opening a key file reports besides the key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenReport {
    /// The kind of the slot that opened the file.
    pub opened_with: String,
    /// Slots skipped because this build or this unlock could not use them,
    /// as `(kind, reason)`.
    pub skipped: Vec<(String, &'static str)>,
}

/// A key file opened: the seed and what the header says.
pub struct OpenedKeyFile {
    pub algorithm: KeyFileAlgorithm,
    /// The tagged public key from the header (verified against the seed).
    pub public: String,
    /// The opaque role label.
    pub role: String,
    seed: Zeroizing<[u8; 32]>,
    pub report: OpenReport,
}

impl OpenedKeyFile {
    /// The 32-byte private seed.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }
}

/// The header fields readable without unlocking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyFileHeader {
    pub algorithm: KeyFileAlgorithm,
    pub public: String,
    pub role: String,
    /// The slot kinds present, in file order.
    pub slot_kinds: Vec<String>,
}

impl KeyFileHeader {
    /// The fingerprint of the public key (sha256 hex of the raw key bytes),
    /// the same value [`crate::crypto::fingerprint`] gives a verifying key.
    pub fn fingerprint_hex(&self) -> Result<String, KeyFileError> {
        let encoded = self
            .public
            .split_once(':')
            .map(|(_, encoded)| encoded)
            .ok_or_else(|| KeyFileError::new("key_file_malformed", "the public key is untagged"))?;
        let raw = B64
            .decode(encoded)
            .map_err(|_| KeyFileError::new("key_file_malformed", "the public key is not base64"))?;
        Ok(crate::sha256_hex(&raw))
    }
}

// ---------------------------------------------------------------------------
// Primitives built from the locked hmac and sha2 crates.

type HmacSha256 = Hmac<Sha256>;

/// Argon2id (version 0x13) producing 32 bytes. The parameters are checked
/// against the floor and the ceiling before any memory is allocated.
pub fn argon2id_32(
    password: &[u8],
    salt: &[u8],
    params: Argon2Params,
) -> Result<Zeroizing<[u8; 32]>, KeyFileError> {
    params.check()?;
    let library =
        Params::new(params.memory_kib, params.passes, params.lanes, Some(32)).map_err(|_| {
            KeyFileError::new("key_file_malformed", "the argon2 parameters are invalid")
        })?;
    let mut blocks = vec![Block::default(); library.block_count()];
    let mut out = Zeroizing::new([0u8; 32]);
    let result = Argon2::new(Algorithm::Argon2id, Version::V0x13, library)
        .hash_password_into_with_memory(password, salt, out.as_mut_slice(), &mut blocks);
    // The working memory held password-derived state: overwrite it, since the
    // crate's own zeroizing is not enabled.
    for block in blocks.iter_mut() {
        zeroize::Zeroize::zeroize(AsMut::<[u64]>::as_mut(block));
    }
    drop(blocks);
    result.map_err(|_| KeyFileError::new("key_file_malformed", "argon2id failed"))?;
    Ok(out)
}

/// HKDF-SHA256 (RFC 5869), the first 32 bytes of output.
pub fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut extract =
        <HmacSha256 as Mac>::new_from_slice(salt).expect("HMAC-SHA256 accepts keys of any length");
    extract.update(ikm);
    let prk = Zeroizing::new(<[u8; 32]>::from(extract.finalize().into_bytes()));
    let mut expand = <HmacSha256 as Mac>::new_from_slice(prk.as_slice())
        .expect("HMAC-SHA256 accepts keys of any length");
    expand.update(info);
    expand.update(&[1u8]);
    Zeroizing::new(expand.finalize().into_bytes().into())
}

fn aead_seal(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("XChaCha20-Poly1305 encryption of a short message cannot fail")
}

fn aead_open(
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    if nonce.len() != NONCE_LEN {
        return None;
    }
    XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

// ---------------------------------------------------------------------------
// Writing.

fn slot_aad(file_id: &str, public: &str, kind: &str, kdf: Option<&Value>) -> Vec<u8> {
    let mut aad = json!({
        "format": KEY_FILE_FORMAT,
        "file_id": file_id,
        "public": public,
        "slot": kind,
    });
    if let Some(kdf) = kdf {
        aad["kdf"] = kdf.clone();
    }
    serde_json::to_vec(&aad).expect("slot AAD serializes")
}

fn canonical_header(document: &Value) -> Vec<u8> {
    let mut header = document.clone();
    if let Some(object) = header.as_object_mut() {
        object.remove("body");
    }
    serde_json::to_vec(&header).expect("header serializes")
}

/// Seal `seed` into key-file bytes with the given slots. Every call draws a
/// fresh file id, data key and nonces.
pub fn seal(
    algorithm: KeyFileAlgorithm,
    seed: &[u8; 32],
    role: &str,
    slots: &[SlotSpec],
) -> Result<Vec<u8>, KeyFileError> {
    if slots.is_empty() {
        return Err(KeyFileError::new(
            "key_file_no_slot",
            "a key file needs at least one unlock slot",
        ));
    }
    let public = algorithm.public_of(seed);
    let file_id = B64.encode(super::generate_random_bytes::<FILE_ID_LEN>());
    let data_key = Zeroizing::new(super::generate_random_bytes::<32>());

    let mut slot_values = Vec::with_capacity(slots.len());
    for slot in slots {
        let value = match slot {
            SlotSpec::Password { password, params } => {
                params.check()?;
                let salt = super::generate_random_bytes::<SALT_LEN>();
                let kdf = json!({
                    "id": KDF_ARGON2ID_V19,
                    "version": ARGON2_VERSION_NUMBER,
                    "memory_kib": params.memory_kib,
                    "passes": params.passes,
                    "lanes": params.lanes,
                    "salt": B64.encode(salt),
                });
                let kek = argon2id_32(password, &salt, *params)?;
                let nonce = super::generate_random_bytes::<NONCE_LEN>();
                let aad = slot_aad(&file_id, &public, SLOT_PASSWORD, Some(&kdf));
                let wrapped = aead_seal(&kek, &nonce, &aad, data_key.as_slice());
                json!({
                    "kind": SLOT_PASSWORD,
                    "kdf": kdf,
                    "nonce": B64.encode(nonce),
                    "wrapped": B64.encode(wrapped),
                })
            }
            SlotSpec::SuppliedSecret(secret) => {
                let id_bytes = B64.decode(&file_id).expect("file id is base64");
                let kek = hkdf_sha256_32(secret.as_slice(), &id_bytes, SUPPLIED_SECRET_INFO);
                let nonce = super::generate_random_bytes::<NONCE_LEN>();
                let kdf = json!({ "id": KDF_HKDF_SHA256_V1 });
                let aad = slot_aad(&file_id, &public, SLOT_SUPPLIED_SECRET, Some(&kdf));
                let wrapped = aead_seal(&kek, &nonce, &aad, data_key.as_slice());
                json!({
                    "kind": SLOT_SUPPLIED_SECRET,
                    "kdf": kdf,
                    "nonce": B64.encode(nonce),
                    "wrapped": B64.encode(wrapped),
                })
            }
        };
        slot_values.push(value);
    }

    let mut document = json!({
        "format": KEY_FILE_FORMAT,
        "file_id": file_id,
        "algorithm": algorithm.tag(),
        "public": public,
        "role": role,
        "slots": slot_values,
    });
    let body_nonce = super::generate_random_bytes::<NONCE_LEN>();
    let body = aead_seal(&data_key, &body_nonce, &canonical_header(&document), seed);
    document["body"] = json!({
        "nonce": B64.encode(body_nonce),
        "ciphertext": B64.encode(body),
    });
    let mut bytes = serde_json::to_vec_pretty(&document).expect("key file serializes");
    bytes.push(b'\n');
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Reading.

/// Whether `bytes` start, after leading whitespace, the way a plain private
/// key does: PEM armour or a plain vault or signing key line. Only the first
/// bytes are looked at; no key material is parsed.
fn starts_like_a_plain_private_key(bytes: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(64)]);
    let trimmed = head.trim_start();
    trimmed.starts_with("-----BEGIN")
        || trimmed.starts_with("x25519-secret:")
        || trimmed.starts_with("ed25519-secret:")
}

fn refuse_plain_or_malformed(bytes: &[u8]) -> KeyFileError {
    if starts_like_a_plain_private_key(bytes) {
        KeyFileError::new(
            "key_file_plain_refused",
            "a plain private key is never read; turn it into a key file with `ryeos key import` while the node is stopped",
        )
    } else {
        KeyFileError::new("key_file_malformed", "not a ryeos key file")
    }
}

/// What the bytes at a key path are, judged without parsing key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyPathContent {
    /// A `ryeos/key-file/v1` file: its clear header reads.
    KeyFile,
    /// A plain private key (PEM armour or a plain key line): the older shape,
    /// refused by every loader and cured by `ryeos key import`.
    PlainPrivateKey,
    /// Neither: damaged, or a format this build does not read. The text names
    /// why.
    Unreadable(String),
}

/// Classify the bytes found at a key path. A plain private key is recognised
/// by its armour or line prefix alone and is never parsed; a key file is
/// recognised by its clear header, which holds no secret. Nothing is unsealed.
pub fn classify_key_path_bytes(bytes: &[u8]) -> KeyPathContent {
    if starts_like_a_plain_private_key(bytes) {
        return KeyPathContent::PlainPrivateKey;
    }
    match read_header(bytes) {
        Ok(_) => KeyPathContent::KeyFile,
        Err(error) => KeyPathContent::Unreadable(error.to_string()),
    }
}

fn parse_document(bytes: &[u8]) -> Result<Value, KeyFileError> {
    let document: Value =
        serde_json::from_slice(bytes).map_err(|_| refuse_plain_or_malformed(bytes))?;
    if !document.is_object() {
        return Err(refuse_plain_or_malformed(bytes));
    }
    match document.get("format").and_then(Value::as_str) {
        Some(KEY_FILE_FORMAT) => Ok(document),
        Some(other) => Err(KeyFileError::new(
            "key_file_format_unknown",
            format!("format `{other}` is not one this build reads"),
        )),
        None => Err(KeyFileError::new(
            "key_file_malformed",
            "the format field is missing",
        )),
    }
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, KeyFileError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| KeyFileError::new("key_file_malformed", format!("`{field}` is missing")))
}

fn header_of(document: &Value) -> Result<(KeyFileAlgorithm, KeyFileHeader), KeyFileError> {
    let algorithm_tag = text(document, "algorithm")?;
    let algorithm = KeyFileAlgorithm::from_tag(algorithm_tag).ok_or_else(|| {
        KeyFileError::new(
            "key_file_algorithm_unknown",
            format!("algorithm `{algorithm_tag}` is not one this build reads"),
        )
    })?;
    let public = text(document, "public")?.to_owned();
    if !public.starts_with(&format!("{}:", algorithm.tag())) {
        return Err(KeyFileError::new(
            "key_file_malformed",
            "the public key tag does not match the algorithm",
        ));
    }
    let role = text(document, "role")?.to_owned();
    let slots = document
        .get("slots")
        .and_then(Value::as_array)
        .ok_or_else(|| KeyFileError::new("key_file_malformed", "`slots` is missing"))?;
    let slot_kinds = slots
        .iter()
        .map(|slot| text(slot, "kind").map(str::to_owned))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((
        algorithm,
        KeyFileHeader {
            algorithm,
            public,
            role,
            slot_kinds,
        },
    ))
}

/// Read the header of key-file bytes without unlocking.
pub fn read_header(bytes: &[u8]) -> Result<KeyFileHeader, KeyFileError> {
    let document = parse_document(bytes)?;
    header_of(&document).map(|(_, header)| header)
}

fn unwrap_slot(
    slot: &Value,
    kind: &str,
    file_id: &str,
    public: &str,
    unlock: &Unlock,
) -> Result<Option<Zeroizing<[u8; 32]>>, KeyFileError> {
    let malformed = |what: &str| KeyFileError::new("key_file_malformed", what.to_owned());
    if kind != SLOT_PASSWORD && kind != SLOT_SUPPLIED_SECRET {
        return Ok(None);
    }
    let nonce = B64
        .decode(text(slot, "nonce")?)
        .map_err(|_| malformed("slot nonce is not base64"))?;
    let wrapped = B64
        .decode(text(slot, "wrapped")?)
        .map_err(|_| malformed("slot wrapping is not base64"))?;
    match kind {
        SLOT_PASSWORD => {
            let kdf = slot
                .get("kdf")
                .ok_or_else(|| malformed("a password slot names no kdf"))?;
            let id = text(kdf, "id")?;
            if id != KDF_ARGON2ID_V19 {
                return Err(KeyFileError::new(
                    "key_file_kdf_unknown",
                    format!("kdf `{id}` is not one this build reads"),
                ));
            }
            if kdf.get("version").and_then(Value::as_u64) != Some(ARGON2_VERSION_NUMBER) {
                return Err(KeyFileError::new(
                    "key_file_kdf_unknown",
                    "the argon2 version is not 0x13",
                ));
            }
            let number = |field: &str| -> Result<u32, KeyFileError> {
                kdf.get(field)
                    .and_then(Value::as_u64)
                    .map(|value| u32::try_from(value).unwrap_or(u32::MAX))
                    .ok_or_else(|| malformed("the kdf is missing a cost parameter"))
            };
            let params = Argon2Params {
                memory_kib: number("memory_kib")?,
                passes: number("passes")?,
                lanes: number("lanes")?,
            };
            // Floor and ceiling refuse the whole file before any memory is
            // allocated, whether or not another slot would open it.
            params.check()?;
            let Some(password) = &unlock.password else {
                return Ok(None);
            };
            let salt = B64
                .decode(text(kdf, "salt")?)
                .map_err(|_| malformed("the kdf salt is not base64"))?;
            if salt.len() < SALT_LEN {
                return Err(malformed("the kdf salt is shorter than 16 bytes"));
            }
            let aad = slot_aad(file_id, public, kind, Some(kdf));
            let kek = argon2id_32(password, &salt, params)?;
            Ok(aead_open(&kek, &nonce, &aad, &wrapped).and_then(into_key))
        }
        SLOT_SUPPLIED_SECRET => {
            let kdf = slot
                .get("kdf")
                .ok_or_else(|| malformed("a supplied_secret slot names no kdf"))?;
            let id = text(kdf, "id")?;
            if id != KDF_HKDF_SHA256_V1 {
                return Err(KeyFileError::new(
                    "key_file_kdf_unknown",
                    format!("kdf `{id}` is not one this build reads"),
                ));
            }
            let Some(secret) = &unlock.supplied_secret else {
                return Ok(None);
            };
            let id_bytes = B64
                .decode(file_id)
                .map_err(|_| malformed("the file id is not base64"))?;
            let kek = hkdf_sha256_32(secret.as_slice(), &id_bytes, SUPPLIED_SECRET_INFO);
            let aad = slot_aad(file_id, public, kind, Some(kdf));
            Ok(aead_open(&kek, &nonce, &aad, &wrapped).and_then(into_key))
        }
        _ => Ok(None),
    }
}

fn into_key(bytes: Zeroizing<Vec<u8>>) -> Option<Zeroizing<[u8; 32]>> {
    let array: [u8; 32] = bytes.as_slice().try_into().ok()?;
    Some(Zeroizing::new(array))
}

/// Open key-file bytes with `unlock`.
pub fn open(bytes: &[u8], unlock: &Unlock) -> Result<OpenedKeyFile, KeyFileError> {
    let document = parse_document(bytes)?;
    let (algorithm, header) = header_of(&document)?;
    let file_id = text(&document, "file_id")?.to_owned();
    let slots = document
        .get("slots")
        .and_then(Value::as_array)
        .ok_or_else(|| KeyFileError::new("key_file_malformed", "`slots` is missing"))?;

    let mut skipped = Vec::new();
    let mut opened: Option<(String, Zeroizing<[u8; 32]>)> = None;
    for (slot, kind) in slots.iter().zip(&header.slot_kinds) {
        let is_known = kind == SLOT_PASSWORD || kind == SLOT_SUPPLIED_SECRET;
        // A kdf below the floor or unknown refuses the whole file, whether or
        // not another slot would open it.
        let attempt = unwrap_slot(slot, kind, &file_id, &header.public, unlock)?;
        match attempt {
            Some(data_key) if opened.is_none() => opened = Some((kind.clone(), data_key)),
            Some(_) => {}
            None if !is_known => skipped.push((kind.clone(), "slot_kind_unsupported")),
            None if !unlock.has_material_for(kind) => {
                skipped.push((kind.clone(), "no_unlock_material"))
            }
            None => skipped.push((kind.clone(), "slot_did_not_open")),
        }
    }
    let Some((opened_with, data_key)) = opened else {
        if unlock.is_empty() {
            let platform_held = header
                .slot_kinds
                .iter()
                .any(|kind| kind == SLOT_SUPPLIED_SECRET);
            return Err(KeyFileError::new(
                "key_file_locked",
                if platform_held {
                    "no unlock material was supplied for this platform_held key file: \
                     start with the platform unlock source it was sealed under \
                     (--platform-unlock-file <path> or --platform-unlock-fd <n>); \
                     a daemon without it starts locked"
                } else {
                    "no unlock material was supplied for this key file"
                },
            ));
        }
        return Err(KeyFileError::new(
            "key_file_no_slot_opens",
            format!(
                "no unlock slot opens this file (slots: {})",
                slots_summary(&header.slot_kinds, &skipped)
            ),
        ));
    };

    let body = document
        .get("body")
        .ok_or_else(|| KeyFileError::new("key_file_malformed", "`body` is missing"))?;
    let body_nonce = B64
        .decode(text(body, "nonce")?)
        .map_err(|_| KeyFileError::new("key_file_malformed", "body nonce is not base64"))?;
    let ciphertext = B64
        .decode(text(body, "ciphertext")?)
        .map_err(|_| KeyFileError::new("key_file_malformed", "body is not base64"))?;
    let seed = aead_open(
        &data_key,
        &body_nonce,
        &canonical_header(&document),
        &ciphertext,
    )
    .and_then(into_key)
    .ok_or_else(|| {
        KeyFileError::new(
            "key_file_body_invalid",
            "the header, the slot list or the body does not authenticate",
        )
    })?;
    if algorithm.public_of(&seed) != header.public {
        return Err(KeyFileError::new(
            "key_file_public_mismatch",
            "the decrypted seed does not match the header's public key",
        ));
    }
    Ok(OpenedKeyFile {
        algorithm,
        public: header.public,
        role: header.role,
        seed,
        report: OpenReport {
            opened_with,
            skipped,
        },
    })
}

fn slots_summary(kinds: &[String], skipped: &[(String, &'static str)]) -> String {
    kinds
        .iter()
        .map(|kind| {
            let reason = skipped
                .iter()
                .find(|(skipped_kind, _)| skipped_kind == kind)
                .map_or("did_not_open", |(_, reason)| reason);
            format!("{kind}={reason}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

// ---------------------------------------------------------------------------
// Files.

/// Read and open the key file at `path` with `unlock`.
pub fn open_path(path: &Path, unlock: &Unlock) -> anyhow::Result<OpenedKeyFile> {
    let bytes = crate::read_regular_file_bounded_no_follow(path, MAX_KEY_FILE_BYTES)
        .with_context(|| format!("failed to read key file: {}", path.display()))?;
    open(&bytes, unlock)
        .map_err(anyhow::Error::new)
        .with_context(|| format!("key file {}", path.display()))
}

/// Create a key file at `path`, mode 0600, without following links or
/// replacing an existing file.
pub fn create_path(
    path: &Path,
    algorithm: KeyFileAlgorithm,
    seed: &[u8; 32],
    role: &str,
    slots: &[SlotSpec],
) -> anyhow::Result<()> {
    let bytes = seal(algorithm, seed, role, slots).map_err(anyhow::Error::new)?;
    write_new_bytes(path, &bytes)
}

/// Write finished key-file bytes to a new path, mode 0600, without following
/// links or replacing an existing file.
pub fn write_new_bytes(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    write_new_bytes_identified(path, bytes).map(|_| ())
}

/// [`write_new_bytes`], returning the created file's device and inode as the
/// creating descriptor saw them.
pub fn write_new_bytes_identified(path: &Path, bytes: &[u8]) -> anyhow::Result<(u64, u64)> {
    let parent_path = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("key file path has no parent: {}", path.display()))?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("key file path has no filename: {}", path.display()))?;
    let parent = crate::PinnedDirectory::open_or_create(parent_path)
        .with_context(|| format!("pin key file parent {}", parent_path.display()))?;
    parent
        .atomic_write_if_same_identified(name, None, bytes, 0o600, super::SIGNING_KEY_TEMP_PURPOSE)
        .with_context(|| format!("create key file {}", path.display()))
}

/// The slots a process-unlock creation uses, or `key_file_locked` when the
/// process carries no unlock material.
pub fn process_slots() -> Result<Vec<SlotSpec>, KeyFileError> {
    let slots = slots_for_unlock(&process_unlock());
    if slots.is_empty() {
        return Err(KeyFileError::new(
            "key_file_locked",
            "this process holds no unlock material for key files",
        ));
    }
    Ok(slots)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret_unlock(byte: u8) -> Unlock {
        Unlock::none().with_supplied_secret([byte; 32])
    }

    fn supplied_file(seed: &[u8; 32], secret: u8) -> Vec<u8> {
        seal(
            KeyFileAlgorithm::Ed25519,
            seed,
            "role-a",
            &[SlotSpec::supplied_secret([secret; 32])],
        )
        .unwrap()
    }

    fn code<T>(result: Result<T, KeyFileError>) -> &'static str {
        match result {
            Ok(_) => panic!("expected a refusal"),
            Err(error) => error.code(),
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // Published vector: RFC 9106 section 5.3, the Argon2id test vector
    // (version 0x13; password 32 x 0x01, salt 16 x 0x02, secret 8 x 0x03,
    // associated data 12 x 0x04, 3 passes, 32 KiB, 4 lanes, 32-byte tag). The
    // expected tag was also reproduced independently with OpenSSL's ARGON2ID
    // KDF. It exercises the crate with the exact algorithm and version this
    // module selects.
    #[test]
    fn argon2id_matches_rfc_9106_section_5_3() {
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(argon2::AssociatedData::new(&[4u8; 12]).unwrap())
            .build()
            .unwrap();
        let secret = [3u8; 8];
        let mut blocks = vec![Block::default(); params.block_count()];
        let argon =
            Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
        let mut out = [0u8; 32];
        argon
            .hash_password_into_with_memory(&[1u8; 32], &[2u8; 16], &mut out, &mut blocks)
            .unwrap();
        assert_eq!(
            hex(&out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    // The wiring of `argon2id_32`: the default parameters (64 MiB, 3 passes,
    // 4 lanes), a 16-byte salt of 0x02 and the password "correct horse". The
    // expected bytes come from `openssl kdf ... ARGON2ID` (memcost 65536,
    // iter 3, lanes 4, version 19), not from this crate.
    #[test]
    fn argon2id_32_is_wired_to_argon2id_v13_with_the_slot_parameters() {
        let out = argon2id_32(b"correct horse", &[2u8; 16], Argon2Params::DEFAULT).unwrap();
        assert_eq!(
            hex(out.as_slice()),
            "a621651423a735add22ff0be77561a592a84b374f0065afe6d623bd3d6f3062c"
        );
    }

    // Published vectors: RFC 5869 appendix A, test cases 1 to 3 (SHA-256).
    // Only the first 32 bytes of each output keying material are compared.
    #[test]
    fn hkdf_sha256_matches_rfc_5869_appendix_a_cases_1_to_3() {
        // A.1
        let salt: Vec<u8> = (0u8..=0x0c).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        assert_eq!(
            hex(hkdf_sha256_32(&[0x0b; 22], &salt, &info).as_slice()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
        // A.2
        let ikm: Vec<u8> = (0u8..=0x4f).collect();
        let salt: Vec<u8> = (0x60u8..=0xaf).collect();
        let info: Vec<u8> = (0xb0u8..=0xff).collect();
        assert_eq!(
            hex(hkdf_sha256_32(&ikm, &salt, &info).as_slice()),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        );
        // A.3: empty salt and info.
        assert_eq!(
            hex(hkdf_sha256_32(&[0x0b; 22], &[], &[]).as_slice()),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
        );
    }

    #[test]
    fn supplied_secret_slot_round_trips() {
        let seed = [7u8; 32];
        let bytes = supplied_file(&seed, 1);
        let opened = open(&bytes, &secret_unlock(1)).unwrap();
        assert_eq!(opened.seed(), &seed);
        assert_eq!(opened.role, "role-a");
        assert_eq!(opened.report.opened_with, "supplied_secret");
        let public = KeyFileAlgorithm::Ed25519.public_of(&seed);
        assert_eq!(opened.public, public);
    }

    #[test]
    fn password_slot_round_trips_at_the_real_floor() {
        let seed = [9u8; 32];
        let bytes = seal(
            KeyFileAlgorithm::Ed25519,
            &seed,
            "r",
            &[SlotSpec::password(b"correct horse")],
        )
        .unwrap();
        let opened = open(&bytes, &Unlock::none().with_password(b"correct horse")).unwrap();
        assert_eq!(opened.seed(), &seed);
        assert_eq!(opened.report.opened_with, "password");
        let wrong = open(&bytes, &Unlock::none().with_password(b"wrong horse"));
        assert_eq!(code(wrong), "key_file_no_slot_opens");
    }

    #[test]
    fn a_file_with_both_slots_opens_with_either() {
        let seed = [3u8; 32];
        let bytes = seal(
            KeyFileAlgorithm::Ed25519,
            &seed,
            "r",
            &[
                SlotSpec::password(b"pw"),
                SlotSpec::supplied_secret([5u8; 32]),
            ],
        )
        .unwrap();
        assert_eq!(open(&bytes, &secret_unlock(5)).unwrap().seed(), &seed);
        let skipped = open(&bytes, &secret_unlock(5)).unwrap().report.skipped;
        assert_eq!(skipped, vec![("password".to_owned(), "no_unlock_material")]);
        assert_eq!(
            open(&bytes, &Unlock::none().with_password(b"pw"))
                .unwrap()
                .seed(),
            &seed
        );
    }

    #[test]
    fn x25519_key_round_trips() {
        let seed = [11u8; 32];
        let bytes = seal(
            KeyFileAlgorithm::X25519,
            &seed,
            "vault",
            &[SlotSpec::supplied_secret([2u8; 32])],
        )
        .unwrap();
        let opened = open(&bytes, &secret_unlock(2)).unwrap();
        assert_eq!(opened.algorithm, KeyFileAlgorithm::X25519);
        assert_eq!(opened.seed(), &seed);
        assert!(opened.public.starts_with("x25519:"));
    }

    #[test]
    fn a_foreign_secret_opens_nothing() {
        let bytes = supplied_file(&[7u8; 32], 1);
        assert_eq!(
            code(open(&bytes, &secret_unlock(2))),
            "key_file_no_slot_opens"
        );
        assert_eq!(code(open(&bytes, &Unlock::none())), "key_file_locked");
    }

    fn edit(bytes: &[u8], change: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut document: Value = serde_json::from_slice(bytes).unwrap();
        change(&mut document);
        serde_json::to_vec(&document).unwrap()
    }

    #[test]
    fn a_header_swap_is_refused() {
        let a = supplied_file(&[7u8; 32], 1);
        let b = supplied_file(&[8u8; 32], 1);
        let b_doc: Value = serde_json::from_slice(&b).unwrap();
        // Another key's public key and role on this key's body.
        let swapped = edit(&a, |doc| {
            doc["public"] = b_doc["public"].clone();
        });
        let refused = open(&swapped, &secret_unlock(1));
        assert_eq!(code(refused), "key_file_no_slot_opens");
        let role_swap = edit(&a, |doc| doc["role"] = json!("role-b"));
        assert_eq!(
            code(open(&role_swap, &secret_unlock(1))),
            "key_file_body_invalid"
        );
    }

    #[test]
    fn a_body_moved_onto_another_file_is_refused() {
        let a = supplied_file(&[7u8; 32], 1);
        let b = supplied_file(&[8u8; 32], 1);
        let b_doc: Value = serde_json::from_slice(&b).unwrap();
        let moved = edit(&a, |doc| doc["body"] = b_doc["body"].clone());
        assert_eq!(
            code(open(&moved, &secret_unlock(1))),
            "key_file_body_invalid"
        );
    }

    #[test]
    fn a_stripped_slot_is_refused() {
        let seed = [3u8; 32];
        let bytes = seal(
            KeyFileAlgorithm::Ed25519,
            &seed,
            "r",
            &[
                SlotSpec::password(b"pw"),
                SlotSpec::supplied_secret([5u8; 32]),
            ],
        )
        .unwrap();
        let stripped = edit(&bytes, |doc| {
            doc["slots"].as_array_mut().unwrap().remove(0);
        });
        assert_eq!(
            code(open(&stripped, &secret_unlock(5))),
            "key_file_body_invalid"
        );
    }

    #[test]
    fn a_slot_whose_parameters_were_edited_is_refused() {
        let bytes = seal(
            KeyFileAlgorithm::Ed25519,
            &[3u8; 32],
            "r",
            &[SlotSpec::password(b"pw")],
        )
        .unwrap();
        // Raising a parameter is accepted by the floor but fails
        // authentication, as does any other edit of the slot's kdf block.
        let raised = edit(&bytes, |doc| {
            doc["slots"][0]["kdf"]["passes"] = json!(4);
        });
        assert_eq!(
            code(open(&raised, &Unlock::none().with_password(b"pw"))),
            "key_file_no_slot_opens"
        );
        let wider = edit(&bytes, |doc| {
            doc["slots"][0]["kdf"]["lanes"] = json!(5);
        });
        assert_eq!(
            code(open(&wider, &Unlock::none().with_password(b"pw"))),
            "key_file_no_slot_opens"
        );
        let salted = edit(&bytes, |doc| {
            doc["slots"][0]["kdf"]["salt"] = json!(B64.encode([1u8; 16]));
        });
        assert_eq!(
            code(open(&salted, &Unlock::none().with_password(b"pw"))),
            "key_file_no_slot_opens"
        );
    }

    fn password_file() -> Vec<u8> {
        seal(
            KeyFileAlgorithm::Ed25519,
            &[3u8; 32],
            "r",
            &[SlotSpec::password(b"pw")],
        )
        .unwrap()
    }

    #[test]
    fn a_slot_below_the_kdf_floor_in_any_parameter_is_refused() {
        let bytes = password_file();
        for (field, low) in [("memory_kib", 32 * 1024), ("passes", 2), ("lanes", 3)] {
            let lowered = edit(&bytes, |doc| {
                doc["slots"][0]["kdf"][field] = json!(low);
            });
            assert_eq!(
                code(open(&lowered, &Unlock::none().with_password(b"pw"))),
                "key_file_kdf_below_floor",
                "{field}"
            );
            // Even when no password is supplied, the weak file is refused.
            assert_eq!(
                code(open(&lowered, &Unlock::none())),
                "key_file_kdf_below_floor",
                "{field}"
            );
        }
        for params in [
            Argon2Params {
                memory_kib: 1024,
                ..Argon2Params::DEFAULT
            },
            Argon2Params {
                passes: 2,
                ..Argon2Params::DEFAULT
            },
            Argon2Params {
                lanes: 1,
                ..Argon2Params::DEFAULT
            },
        ] {
            let refused_write = seal(
                KeyFileAlgorithm::Ed25519,
                &[3u8; 32],
                "r",
                &[SlotSpec::Password {
                    password: Zeroizing::new(b"pw".to_vec()),
                    params,
                }],
            );
            assert_eq!(code(refused_write), "key_file_kdf_below_floor");
        }
    }

    #[test]
    fn a_slot_above_the_kdf_ceiling_is_refused_before_any_allocation() {
        let bytes = password_file();
        // The memory values would need terabytes if they were allocated; the
        // refusal comes first. Each parameter has its own ceiling.
        for (field, high) in [
            ("memory_kib", u64::from(ARGON2_MEMORY_KIB_CEILING) + 1),
            ("memory_kib", u64::from(u32::MAX)),
            ("passes", u64::from(ARGON2_PASSES_CEILING) + 1),
            ("lanes", u64::from(ARGON2_LANES_CEILING) + 1),
        ] {
            let raised = edit(&bytes, |doc| {
                doc["slots"][0]["kdf"][field] = json!(high);
            });
            assert_eq!(
                code(open(&raised, &Unlock::none().with_password(b"pw"))),
                "key_file_kdf_above_ceiling",
                "{field}"
            );
        }
        assert_eq!(
            argon2id_32(
                b"pw",
                &[0u8; 16],
                Argon2Params {
                    memory_kib: u32::MAX,
                    ..Argon2Params::DEFAULT
                }
            )
            .map(|_| ())
            .unwrap_err()
            .code(),
            "key_file_kdf_above_ceiling"
        );
        let refused_write = seal(
            KeyFileAlgorithm::Ed25519,
            &[3u8; 32],
            "r",
            &[SlotSpec::Password {
                password: Zeroizing::new(b"pw".to_vec()),
                params: Argon2Params {
                    passes: ARGON2_PASSES_CEILING + 1,
                    ..Argon2Params::DEFAULT
                },
            }],
        );
        assert_eq!(code(refused_write), "key_file_kdf_above_ceiling");
    }

    #[test]
    fn calibration_raises_memory_then_passes_keeps_the_floor_and_respects_the_caps() {
        use std::time::Duration;
        let ms = Duration::from_millis;
        // A fast machine: every derivation is quick, so calibration climbs to
        // the caps and stops there.
        let mut calls = 0;
        let fast = calibrate_argon2(&mut |_| {
            calls += 1;
            ms(1)
        });
        assert_eq!(fast.memory_kib, ARGON2_CALIBRATION_MEMORY_KIB_CAP);
        assert_eq!(fast.passes, ARGON2_CALIBRATION_PASSES_CAP);
        assert_eq!(fast.lanes, ARGON2_LANES_FLOOR);
        assert!(fast.check().is_ok());
        // A slow machine: the floor already takes long enough.
        let slow = calibrate_argon2(&mut |_| ms(900));
        assert_eq!(slow, Argon2Params::DEFAULT);
        // Time grows with memory: 100 ms at 64 MiB, so doubling to 256 MiB
        // reaches 400 ms and 512 MiB reaches 800 ms, which is taken.
        let scaled = calibrate_argon2(&mut |params| {
            ms(100 * u64::from(params.memory_kib / ARGON2_MEMORY_KIB_FLOOR))
        });
        assert_eq!(scaled.memory_kib, 8 * ARGON2_MEMORY_KIB_FLOOR);
        assert_eq!(scaled.passes, ARGON2_PASSES_FLOOR);
        // A raise past the target maximum is not taken: 400 ms at 64 MiB
        // would become 800 ms (taken), then 1.6 s (refused).
        let overshoot = calibrate_argon2(&mut |params| {
            ms(400 * u64::from(params.memory_kib / ARGON2_MEMORY_KIB_FLOOR))
        });
        assert_eq!(overshoot.memory_kib, 2 * ARGON2_MEMORY_KIB_FLOOR);
    }

    #[test]
    fn the_password_slot_carries_the_full_argon2_parameter_set() {
        let document: Value = serde_json::from_slice(&password_file()).unwrap();
        let kdf = &document["slots"][0]["kdf"];
        assert_eq!(kdf["id"], KDF_ARGON2ID_V19);
        assert_eq!(kdf["version"], 0x13);
        assert_eq!(kdf["memory_kib"], ARGON2_MEMORY_KIB_FLOOR);
        assert_eq!(kdf["passes"], ARGON2_PASSES_FLOOR);
        assert_eq!(kdf["lanes"], ARGON2_LANES_FLOOR);
        assert!(kdf["salt"].is_string());
    }

    #[test]
    fn an_unknown_kdf_id_is_refused() {
        let bytes = seal(
            KeyFileAlgorithm::Ed25519,
            &[3u8; 32],
            "r",
            &[SlotSpec::password(b"pw")],
        )
        .unwrap();
        let unknown = edit(&bytes, |doc| {
            doc["slots"][0]["kdf"]["id"] = json!("pbkdf2-hmac-sha256");
        });
        assert_eq!(
            code(open(&unknown, &Unlock::none().with_password(b"pw"))),
            "key_file_kdf_unknown"
        );
    }

    #[test]
    fn an_unknown_format_version_is_refused() {
        let bytes = supplied_file(&[7u8; 32], 1);
        let future = edit(&bytes, |doc| doc["format"] = json!("ryeos/key-file/v2"));
        assert_eq!(
            code(open(&future, &secret_unlock(1))),
            "key_file_format_unknown"
        );
    }

    #[test]
    fn an_unknown_slot_kind_is_skipped_and_reported() {
        let seed = [7u8; 32];
        let bytes = supplied_file(&seed, 1);
        // A writer that added a slot kind this build cannot use: it is part of
        // the canonical header, so the file is re-sealed by hand here.
        let mut document: Value = serde_json::from_slice(&bytes).unwrap();
        let data_key = {
            let id = B64.decode(document["file_id"].as_str().unwrap()).unwrap();
            let kek = hkdf_sha256_32(&[1u8; 32], &id, SUPPLIED_SECRET_INFO);
            let slot = &document["slots"][0];
            let aad = slot_aad(
                document["file_id"].as_str().unwrap(),
                document["public"].as_str().unwrap(),
                SLOT_SUPPLIED_SECRET,
                None,
            );
            aead_open(
                &kek,
                &B64.decode(slot["nonce"].as_str().unwrap()).unwrap(),
                &aad,
                &B64.decode(slot["wrapped"].as_str().unwrap()).unwrap(),
            )
            .and_then(into_key)
            .unwrap()
        };
        document["slots"].as_array_mut().unwrap().insert(
            0,
            json!({"kind": "tpm2", "nonce": B64.encode([0u8; 24]), "wrapped": B64.encode([0u8; 48])}),
        );
        let nonce = super::super::generate_random_bytes::<NONCE_LEN>();
        let body = aead_seal(&data_key, &nonce, &canonical_header(&document), &seed);
        document["body"] = json!({"nonce": B64.encode(nonce), "ciphertext": B64.encode(body)});
        let bytes = serde_json::to_vec(&document).unwrap();
        let opened = open(&bytes, &secret_unlock(1)).unwrap();
        assert_eq!(
            opened.report.skipped,
            vec![("tpm2".to_owned(), "slot_kind_unsupported")]
        );
        // With no usable slot the file refuses.
        assert_eq!(
            code(open(&bytes, &secret_unlock(9))),
            "key_file_no_slot_opens"
        );
    }

    #[test]
    fn a_public_key_mismatch_is_refused() {
        // A file whose header names one key and whose body holds another seed,
        // authenticated end to end by an honest-looking writer.
        let seed = [7u8; 32];
        let other_public = KeyFileAlgorithm::Ed25519.public_of(&[8u8; 32]);
        let file_id = B64.encode([4u8; FILE_ID_LEN]);
        let data_key = Zeroizing::new([6u8; 32]);
        let id_bytes = B64.decode(&file_id).unwrap();
        let kek = hkdf_sha256_32(&[1u8; 32], &id_bytes, SUPPLIED_SECRET_INFO);
        let nonce = [1u8; NONCE_LEN];
        let aad = slot_aad(&file_id, &other_public, SLOT_SUPPLIED_SECRET, None);
        let wrapped = aead_seal(&kek, &nonce, &aad, data_key.as_slice());
        let mut document = json!({
            "format": KEY_FILE_FORMAT,
            "file_id": file_id,
            "algorithm": "ed25519",
            "public": other_public,
            "role": "r",
            "slots": [{"kind": SLOT_SUPPLIED_SECRET, "nonce": B64.encode(nonce), "wrapped": B64.encode(wrapped)}],
        });
        let body_nonce = [2u8; NONCE_LEN];
        let body = aead_seal(&data_key, &body_nonce, &canonical_header(&document), &seed);
        document["body"] = json!({"nonce": B64.encode(body_nonce), "ciphertext": B64.encode(body)});
        let bytes = serde_json::to_vec(&document).unwrap();
        assert_eq!(
            code(open(&bytes, &secret_unlock(1))),
            "key_file_public_mismatch"
        );
    }

    #[test]
    fn nonces_and_file_ids_are_fresh_on_every_write() {
        let seed = [7u8; 32];
        let a: Value = serde_json::from_slice(&supplied_file(&seed, 1)).unwrap();
        let b: Value = serde_json::from_slice(&supplied_file(&seed, 1)).unwrap();
        assert_ne!(a["file_id"], b["file_id"]);
        assert_ne!(a["slots"][0]["nonce"], b["slots"][0]["nonce"]);
        assert_ne!(a["slots"][0]["wrapped"], b["slots"][0]["wrapped"]);
        assert_ne!(a["body"]["nonce"], b["body"]["nonce"]);
        assert_ne!(a["body"]["ciphertext"], b["body"]["ciphertext"]);
    }

    /// The PEM armour line for a private key, built from pieces so this file
    /// holds no literal that a secret scanner reads as a key.
    fn pem_begin() -> String {
        let label = ["PRIVATE", "KEY"].join(" ");
        format!("{dash}BEGIN {label}{dash}", dash = "-".repeat(5))
    }

    /// A PEM-armoured private-key block around `body`; only the armour
    /// matters to these tests, never the body.
    fn pem_armour(body: &str) -> Vec<u8> {
        let label = ["PRIVATE", "KEY"].join(" ");
        let dash = "-".repeat(5);
        format!("{}\n{body}\n{dash}END {label}{dash}\n", pem_begin()).into_bytes()
    }

    #[test]
    fn a_key_path_is_classified_without_parsing_key_material() {
        let sealed = seal(
            KeyFileAlgorithm::Ed25519,
            &[7u8; 32],
            "operator",
            &[SlotSpec::supplied_secret([1u8; 32])],
        )
        .unwrap();
        assert_eq!(classify_key_path_bytes(&sealed), KeyPathContent::KeyFile);
        for plain in [
            &pem_armour("not even base64 !!")[..],
            &[b"  \n".as_slice(), pem_begin().as_bytes()].concat()[..],
            b"x25519-secret:AAAA",
            b"ed25519-secret:AAAA",
        ] {
            assert_eq!(
                classify_key_path_bytes(plain),
                KeyPathContent::PlainPrivateKey
            );
        }
        for damaged in [
            &b""[..],
            b"{",
            b"not a key",
            b"{\"format\":\"ryeos/key-file/v9\"}",
        ] {
            assert!(
                matches!(
                    classify_key_path_bytes(damaged),
                    KeyPathContent::Unreadable(_)
                ),
                "{damaged:?}"
            );
        }
    }

    #[test]
    fn a_plain_pem_is_refused_and_never_parsed() {
        let pem = pem_armour("AAAA");
        assert_eq!(
            code(open(&pem, &secret_unlock(1))),
            "key_file_plain_refused"
        );
        assert_eq!(
            code(open(b"x25519-secret:AAAA\n", &secret_unlock(1))),
            "key_file_plain_refused"
        );
        assert_eq!(
            code(open(b"nonsense", &secret_unlock(1))),
            "key_file_malformed"
        );
    }

    #[test]
    fn the_header_reads_without_unlocking() {
        let bytes = supplied_file(&[7u8; 32], 1);
        let header = read_header(&bytes).unwrap();
        assert_eq!(header.role, "role-a");
        assert_eq!(header.slot_kinds, vec!["supplied_secret".to_owned()]);
    }

    #[test]
    fn the_header_fingerprint_matches_the_key_fingerprint() {
        let seed = [7u8; 32];
        let header = read_header(&supplied_file(&seed, 1)).unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        assert_eq!(
            header.fingerprint_hex().unwrap(),
            crate::crypto::fingerprint(&key.verifying_key())
        );
    }

    #[test]
    fn a_supplied_secret_slot_carries_its_kdf_id_in_its_authenticated_data() {
        let bytes = supplied_file(&[5u8; 32], 7);
        let document: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(document["slots"][0]["kdf"]["id"], KDF_HKDF_SHA256_V1);
        assert!(open(&bytes, &secret_unlock(7)).is_ok());

        let mut renamed = document.clone();
        renamed["slots"][0]["kdf"]["id"] = json!("hkdf-sha256-v2");
        let renamed = serde_json::to_vec(&renamed).unwrap();
        assert_eq!(
            code(open(&renamed, &secret_unlock(7))),
            "key_file_kdf_unknown"
        );

        let mut absent = document.clone();
        absent["slots"][0].as_object_mut().unwrap().remove("kdf");
        let absent = serde_json::to_vec(&absent).unwrap();
        assert_eq!(code(open(&absent, &secret_unlock(7))), "key_file_malformed");

        let mut extended = document;
        extended["slots"][0]["kdf"]["extra"] = json!(1);
        let extended = serde_json::to_vec(&extended).unwrap();
        assert_eq!(
            code(open(&extended, &secret_unlock(7))),
            "key_file_no_slot_opens"
        );
    }

    #[test]
    fn a_platform_held_file_with_no_unlock_is_locked_and_names_the_source() {
        let bytes = supplied_file(&[5u8; 32], 7);
        let error = open(&bytes, &Unlock::none()).err().expect("locked");
        assert_eq!(error.code(), "key_file_locked");
        assert!(
            error.to_string().contains("--platform-unlock-file"),
            "{error}"
        );
    }

    #[test]
    fn a_provider_runs_once_at_the_first_read_and_not_before() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let provider: UnlockProvider = Box::new(move || {
            seen.fetch_add(1, Ordering::SeqCst);
        });
        let once = std::sync::Once::new();
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        run_provider_once(&once, Some(&provider));
        run_provider_once(&once, Some(&provider));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
