//! The signed release manifest an installer verifies before it writes
//! anything.
//!
//! A release carries one manifest (`ryeos-release-V.manifest.json`) naming each
//! archive's name, byte count and SHA-256, and a detached signature over a
//! fixed context prefix followed by the manifest's exact bytes. A verifier
//! never takes the key from the download: it checks the signature against the
//! binary's own pinned key set, and a signer that set has retired or revoked
//! signs no new install. Every refusal is typed, names the archive and field
//! it concerns, and happens before any file is written.
//!
//! This module judges bytes it is handed; reading files and fetching archives
//! belong to the caller.

use std::collections::BTreeSet;
use std::fmt;

use lillux::Sha256Digest;
use lillux::crypto::{Fingerprint, PublicKey, TaggedSignature};
use serde::Deserialize;

mod official;
mod version;

pub use official::{OFFICIAL_PUBLIC_KEY, official_pinned_keys};

pub use version::Version;

/// The manifest's `schema` value, and, followed by a newline, the context
/// prefix the signature covers. The prefix keeps a signature made for any other
/// use of the publisher key from verifying as a manifest.
pub const MANIFEST_SCHEMA: &str = "ryeos-release-manifest/1";

/// The signed bytes: the context prefix, then the manifest file's bytes.
pub fn signed_bytes(manifest: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MANIFEST_SCHEMA.len() + 1 + manifest.len());
    out.extend_from_slice(MANIFEST_SCHEMA.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(manifest);
    out
}

/// What the verifying binary's pinned key set says about one key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerStanding {
    /// May sign a new install.
    Active,
    /// Signed what is already held; signs nothing new.
    Retired,
    /// Verifies nothing.
    Revoked,
}

/// One key of the verifying binary's pinned set.
#[derive(Clone, Debug)]
pub struct PinnedKey {
    pub key: PublicKey,
    pub standing: SignerStanding,
}

/// A release manifest, read only after its signature verified.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub schema: String,
    pub version: String,
    pub tag: String,
    pub source_sha: String,
    pub source_date_epoch: u64,
    pub build_run: String,
    pub publisher_fp: String,
    pub archives: Vec<ManifestArchive>,
}

/// One archive the manifest names.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestArchive {
    pub name: String,
    pub bytes: u64,
    /// `sha256:<64 lowercase hex>`.
    pub sha256: String,
}

/// What the caller asked for and what it already has installed.
#[derive(Clone, Copy, Debug)]
pub struct Expect<'a> {
    /// The version requested; the manifest must name exactly this one.
    pub version: &'a str,
    /// The tag requested; the manifest must name exactly this one.
    pub tag: &'a str,
    /// The version installed now, if any.
    pub installed_version: Option<&'a str>,
    /// The exact target version a downgrade was allowed for, if any.
    pub allow_downgrade: Option<&'a str>,
}

/// An archive as downloaded, for comparison with the manifest.
#[derive(Clone, Debug)]
pub struct ArchiveFact<'a> {
    pub name: &'a str,
    pub bytes: u64,
    pub sha256: Sha256Digest,
}

/// A typed refusal. `field` names what in the release was wrong, and `archive`
/// the archive it concerns, when one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseRefusal {
    pub code: &'static str,
    pub archive: Option<String>,
    pub field: &'static str,
    pub detail: String,
}

impl ReleaseRefusal {
    fn new(code: &'static str, field: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            archive: None,
            field,
            detail: detail.into(),
        }
    }

    fn for_archive(mut self, archive: &str) -> Self {
        self.archive = Some(archive.to_string());
        self
    }
}

impl fmt::Display for ReleaseRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let archive = match &self.archive {
            Some(archive) => format!("archive `{archive}`, "),
            None => String::new(),
        };
        f.write_str(&format!(
            "{}: {archive}field `{}`: {}",
            self.code, self.field, self.detail
        ))
    }
}

impl std::error::Error for ReleaseRefusal {}

/// A release that verified.
#[derive(Clone, Debug)]
pub struct VerifiedRelease {
    pub manifest: ReleaseManifest,
    /// The pinned key that signed it.
    pub signer: Fingerprint,
}

/// Verify a release's manifest, its signature and the archives as downloaded.
///
/// `manifest` and `signature` are the two files' contents, `None` when the
/// release lacks one. `signature` is the detached signature text,
/// `<algorithm>:<base64>`. Nothing is read from the manifest until its
/// signature has verified under a pinned, active key.
pub fn verify_release(
    manifest: Option<&[u8]>,
    signature: Option<&str>,
    pinned: &[PinnedKey],
    expect: &Expect<'_>,
    archives: &[ArchiveFact<'_>],
) -> Result<VerifiedRelease, ReleaseRefusal> {
    let manifest = manifest.ok_or_else(|| {
        ReleaseRefusal::new(
            "release_manifest_missing",
            "manifest",
            "the release has no manifest",
        )
    })?;
    let signature = signature.ok_or_else(|| {
        ReleaseRefusal::new(
            "release_signature_missing",
            "signature",
            "the release has no signature over its manifest",
        )
    })?;
    let signature = TaggedSignature::parse(signature.trim()).map_err(|error| {
        ReleaseRefusal::new(
            "release_signature_malformed",
            "signature",
            error.to_string(),
        )
    })?;

    let message = signed_bytes(manifest);
    let signer = pinned
        .iter()
        .find(|pinned| pinned.key.verify_tagged(&message, &signature).is_ok())
        .ok_or_else(|| {
            ReleaseRefusal::new(
                "release_signature_invalid",
                "signature",
                "the signature does not verify under any key this binary pins",
            )
        })?;
    match signer.standing {
        SignerStanding::Active => {}
        SignerStanding::Retired => {
            return Err(ReleaseRefusal::new(
                "release_signer_retired",
                "signature",
                format!(
                    "signer {} is retired and signs no new install",
                    signer.key.fingerprint()
                ),
            ));
        }
        SignerStanding::Revoked => {
            return Err(ReleaseRefusal::new(
                "release_signer_revoked",
                "signature",
                format!("signer {} is revoked", signer.key.fingerprint()),
            ));
        }
    }
    let signer = signer.key.fingerprint();

    let parsed: ReleaseManifest = serde_json::from_slice(manifest).map_err(|error| {
        ReleaseRefusal::new("release_manifest_malformed", "manifest", error.to_string())
    })?;
    if parsed.schema != MANIFEST_SCHEMA {
        return Err(ReleaseRefusal::new(
            "release_manifest_schema_unknown",
            "schema",
            format!("`{}` is not `{MANIFEST_SCHEMA}`", parsed.schema),
        ));
    }
    match Fingerprint::parse(&parsed.publisher_fp) {
        Ok(named) if named == signer => {}
        _ => {
            return Err(ReleaseRefusal::new(
                "release_publisher_mismatch",
                "publisher_fp",
                "the manifest names a publisher other than the key that signed it",
            ));
        }
    }
    if parsed.version != expect.version {
        return Err(ReleaseRefusal::new(
            "release_version_mismatch",
            "version",
            format!(
                "the manifest names {}, the request was for {}",
                parsed.version, expect.version
            ),
        ));
    }
    if parsed.tag != expect.tag {
        return Err(ReleaseRefusal::new(
            "release_tag_mismatch",
            "tag",
            format!(
                "the manifest names {}, the request was for {}",
                parsed.tag, expect.tag
            ),
        ));
    }
    refuse_downgrade(&parsed.version, expect)?;
    check_archives(&parsed, archives)?;
    Ok(VerifiedRelease {
        manifest: parsed,
        signer,
    })
}

fn refuse_downgrade(target: &str, expect: &Expect<'_>) -> Result<(), ReleaseRefusal> {
    let Some(installed) = expect.installed_version else {
        return Ok(());
    };
    let malformed = |which: &str, text: &str| {
        ReleaseRefusal::new(
            "release_version_malformed",
            "version",
            format!(
                "{which} version `{text}` is not MAJOR.MINOR.PATCH with an optional pre-release"
            ),
        )
    };
    let target_version = Version::parse(target).ok_or_else(|| malformed("the release", target))?;
    let installed_version =
        Version::parse(installed).ok_or_else(|| malformed("the installed", installed))?;
    if target_version < installed_version && expect.allow_downgrade != Some(target) {
        return Err(ReleaseRefusal::new(
            "release_downgrade_refused",
            "version",
            format!(
                "{target} is lower than the installed {installed}; \
                 `--allow-downgrade {target}` allows exactly this target"
            ),
        ));
    }
    Ok(())
}

fn check_archives(
    manifest: &ReleaseManifest,
    archives: &[ArchiveFact<'_>],
) -> Result<(), ReleaseRefusal> {
    let mut seen = BTreeSet::new();
    for named in &manifest.archives {
        if !seen.insert(named.name.as_str()) {
            return Err(ReleaseRefusal::new(
                "release_archive_duplicate",
                "archives",
                "the manifest names this archive twice",
            )
            .for_archive(&named.name));
        }
    }
    for fact in archives {
        let named = manifest
            .archives
            .iter()
            .find(|named| named.name == fact.name)
            .ok_or_else(|| {
                ReleaseRefusal::new(
                    "release_archive_unnamed",
                    "name",
                    "the manifest does not name this archive",
                )
                .for_archive(fact.name)
            })?;
        if named.bytes != fact.bytes {
            return Err(ReleaseRefusal::new(
                "release_archive_size_mismatch",
                "bytes",
                format!(
                    "the manifest names {} bytes, the archive has {}",
                    named.bytes, fact.bytes
                ),
            )
            .for_archive(fact.name));
        }
        let expected = Sha256Digest::parse(&named.sha256).map_err(|error| {
            ReleaseRefusal::new("release_manifest_malformed", "sha256", error.to_string())
                .for_archive(fact.name)
        })?;
        if expected != fact.sha256 {
            return Err(ReleaseRefusal::new(
                "release_archive_digest_mismatch",
                "sha256",
                format!(
                    "the manifest names {expected}, the archive hashes to {}",
                    fact.sha256
                ),
            )
            .for_archive(fact.name));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
