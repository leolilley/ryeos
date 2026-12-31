//! The installed build's own record of the `ryeosd` it shipped with, and the
//! one resolver that turns it into a program a start may run.
//!
//! The record is a signed item beside the bundle trees,
//! `<prefix>/share/ryeos/binaries.yaml`, signed by the key that signs the
//! install's bundles and checked under the trust the node already holds. The
//! resolver opens the sibling `ryeosd` once, hashes that held handle, and
//! returns the handle only when the digest equals the recorded one, so the
//! file a start runs is the file that was checked.

use std::path::{Path, PathBuf};

use lillux::PinnedRegularFile;
use ryeos_engine::contracts::{SignatureEnvelope, TrustClass};
use ryeos_engine::trust::{SignerContext, SignerScope, TrustStore, TrustedSignerEntry};

/// The record's place under an install prefix.
pub const RECORD_RELATIVE: &str = "share/ryeos/binaries.yaml";
/// The program the record names.
pub const DAEMON_BINARY: &str = "ryeosd";
const RECORD_SCHEMA: u64 = 1;
const MAX_RECORD_BYTES: u64 = 4096;
const SIGNER_KIND: &str = "installed_binaries_record";
const DIGEST_PREFIX: &str = "sha256:";

/// Why no `ryeosd` may be started. None of these is "absent, so look on
/// `PATH`": a start with no verified program does not happen.
#[derive(Debug)]
pub enum RyeosdRefusal {
    Missing {
        path: PathBuf,
    },
    RecordMissing {
        path: PathBuf,
    },
    RecordUnverified {
        path: PathBuf,
        reason: String,
    },
    DigestMismatch {
        path: PathBuf,
        recorded: String,
        found: String,
    },
    Unreadable {
        reason: String,
    },
}

impl std::fmt::Display for RyeosdRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let code = self.code();
        match self {
            Self::Missing { path } => write!(
                f,
                "{code}: there is no `ryeosd` beside the running binary at {}",
                path.display()
            ),
            Self::RecordMissing { path } => write!(
                f,
                "{code}: the install records no `ryeosd` at {}; reinstall or upgrade",
                path.display()
            ),
            Self::RecordUnverified { path, reason } => write!(
                f,
                "{code}: the record at {} cannot be trusted: {reason}",
                path.display()
            ),
            Self::DigestMismatch {
                path,
                recorded,
                found,
            } => write!(
                f,
                "{code}: `ryeosd` at {} is {found}, the install recorded {recorded}",
                path.display()
            ),
            Self::Unreadable { reason } => write!(f, "{code}: {reason}"),
        }
    }
}

impl std::error::Error for RyeosdRefusal {}

impl RyeosdRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing { .. } => "ryeosd_missing",
            Self::RecordMissing { .. } => "ryeosd_record_missing",
            Self::RecordUnverified { .. } => "ryeosd_record_unverified",
            Self::DigestMismatch { .. } => "ryeosd_digest_mismatch",
            Self::Unreadable { .. } => "ryeosd_unreadable",
        }
    }
}

/// A `ryeosd` held open and checked against the record.
#[derive(Debug)]
pub struct VerifiedRyeosd {
    /// The held file: start it with `lillux::spawn_pinned_detached`.
    pub file: PinnedRegularFile,
    /// The digest the file has and the record states, `sha256:<hex>`.
    pub digest: String,
}

fn is_absent(path: &Path) -> bool {
    matches!(
        std::fs::symlink_metadata(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

/// The record's path for the install whose binaries are in `bin_dir`
/// (`<prefix>/bin`).
pub fn record_path(bin_dir: &Path) -> PathBuf {
    bin_dir.parent().unwrap_or(bin_dir).join(RECORD_RELATIVE)
}

fn envelope() -> SignatureEnvelope {
    SignatureEnvelope {
        prefix: "#".to_owned(),
        suffix: None,
        after_shebang: false,
    }
}

/// The record's text for `ryeosd_digest` (`sha256:<hex>`), signed by `key`.
pub fn signed_record(key: &lillux::crypto::Ed25519SigningKey, ryeosd_digest: &str) -> String {
    let body = format!("schema: {RECORD_SCHEMA}\nryeosd: {ryeosd_digest}\n");
    lillux::signature::sign_content(&body, key, "#", None)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema: u64,
    ryeosd: String,
}

/// The digest a verified record states.
fn recorded_digest(record_path: &Path, trust: &TrustStore) -> Result<String, RyeosdRefusal> {
    let unverified = |reason: String| RyeosdRefusal::RecordUnverified {
        path: record_path.to_owned(),
        reason,
    };
    let bytes = match lillux::read_regular_file_bounded_no_follow(record_path, MAX_RECORD_BYTES) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Err(if is_absent(record_path) {
                RyeosdRefusal::RecordMissing {
                    path: record_path.to_owned(),
                }
            } else {
                unverified(format!("it cannot be read: {error:#}"))
            });
        }
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| unverified("it is not UTF-8".into()))?;
    let header = ryeos_engine::item_resolution::parse_signature_header(text, &envelope())
        .ok_or_else(|| unverified("it is unsigned".into()))?;
    let (class, _) = ryeos_engine::trust::verify_item_signature(
        text,
        &header,
        &envelope(),
        trust,
        &SignerContext::bundle(SIGNER_KIND),
    )
    .map_err(|error| unverified(error.to_string()))?;
    if class != TrustClass::Trusted {
        return Err(unverified(format!(
            "its signer {} is not trusted by this node",
            header.signer_fingerprint
        )));
    }
    let (body, _) =
        lillux::signature::strip_canonical_signature_with_envelope(text, "#", None, false)
            .map_err(|error| {
                unverified(format!("its signature envelope is not canonical: {error}"))
            })?;
    let record: Record = serde_yaml::from_str(&body)
        .map_err(|error| unverified(format!("its body does not parse: {error}")))?;
    if record.schema != RECORD_SCHEMA {
        return Err(unverified(format!(
            "its schema {} is not {RECORD_SCHEMA}",
            record.schema
        )));
    }
    if !record.ryeosd.starts_with(DIGEST_PREFIX) {
        return Err(unverified("its `ryeosd` is not a `sha256:` digest".into()));
    }
    Ok(record.ryeosd)
}

/// The `sha256:<hex>` digest of the held file, read from the handle itself.
pub fn held_digest(file: &PinnedRegularFile) -> Result<String, RyeosdRefusal> {
    let unreadable = |error: anyhow::Error| RyeosdRefusal::Unreadable {
        reason: format!("{}: {error:#}", file.path().display()),
    };
    let observation = file.observation().map_err(unreadable)?;
    let digest = file.digest_stable_exact(&observation).map_err(unreadable)?;
    Ok(format!("{DIGEST_PREFIX}{digest}"))
}

/// The trust a check of a released record holds: the official publisher alone,
/// the key compiled into this binary.
pub fn official_trust() -> anyhow::Result<TrustStore> {
    let key = crate::init::decode_official_publisher_pubkey()?;
    TrustStore::from_signer_entries(&[TrustedSignerEntry {
        fingerprint: crate::init::OFFICIAL_PUBLISHER_FP.to_owned(),
        public_key: format!(
            "ed25519:{}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key.raw_bytes())
        ),
        label: "official publisher".to_owned(),
        scope: SignerScope::everywhere(),
        endorsements: None,
        retired: None,
    }])
    .map_err(|error| anyhow::anyhow!("the official publisher's trust: {error:#}"))
}

/// Open the `ryeosd` beside the running binary (in `bin_dir`), hash the held
/// handle, and return it when the verified record states the same digest.
pub fn resolve(bin_dir: &Path, trust: &TrustStore) -> Result<VerifiedRyeosd, RyeosdRefusal> {
    let program = bin_dir.join(DAEMON_BINARY);
    let file = match lillux::open_pinned_regular_file_no_follow(&program) {
        Ok(file) => file,
        Err(_) if is_absent(&program) => {
            return Err(RyeosdRefusal::Missing { path: program });
        }
        Err(error) => {
            return Err(RyeosdRefusal::Unreadable {
                reason: format!("{}: {error:#}", program.display()),
            });
        }
    };
    let recorded = recorded_digest(&record_path(bin_dir), trust)?;
    let found = held_digest(&file)?;
    if found != recorded {
        return Err(RyeosdRefusal::DigestMismatch {
            path: program,
            recorded,
            found,
        });
    }
    Ok(VerifiedRyeosd {
        file,
        digest: found,
    })
}

#[cfg(test)]
#[path = "ryeosd_record_tests.rs"]
mod tests;
