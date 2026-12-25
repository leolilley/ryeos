//! `ryeos bundle seal`: sign a bundle source tree and one init profile with a
//! publisher key that exists only for this command, and write the public trust
//! document for it.
//!
//! The key is generated in memory, used by the same bundle signer and profile
//! signer every other signing verb uses, and dropped when the command returns
//! (ed25519-dalek zeroizes a signing key on drop). It is never written to a
//! file, an environment variable, a log or the command's output. What the
//! command leaves is public: the signed tree, the signed profile and a
//! `PUBLISHER_TRUST.toml` for the throwaway key. Nothing can sign for that
//! publisher afterwards, so a changed byte in the sealed tree fails
//! verification for good; a rebuild seals again under a new key.
//!
//! Like `bundle resign`, the verb reads no node: dependency trust comes only
//! from the named `--registry-root`s, each bound to a publisher the caller
//! names with `--registry-publisher`, and a source inside a node's state or
//! installed bundles is refused.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use base64::Engine as _;
use clap::Parser;
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

use crate::lifecycle_bundle_resign::{
    ResignError, bind_registry_publishers, refuse_node_state_source, registry_trust,
    verify_manifest_signer,
};
use crate::lifecycle_commands::parse_or_render_help;

/// A refusal or failure of `bundle seal`, with a stable code.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SealError {
    /// A registry or source refusal, with its own code.
    #[error("{0}")]
    Refused(#[from] ResignError),
    #[error(
        "bundle_seal_owner_invalid: --owner must be a non-empty label without quotes or line breaks, got `{0}`"
    )]
    OwnerInvalid(String),
    #[error("bundle_seal_trust_out_exists: {0} already exists; nothing was written")]
    TrustOutExists(PathBuf),
    #[error("bundle_seal_failed: {0:#}")]
    Failed(anyhow::Error),
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos bundle seal",
    about = "Sign a bundle source tree and an init profile with a throwaway publisher key that is destroyed when the command ends, and write its public trust document",
    long_about = "Generates a publisher key in memory, signs the bundle source tree at --source (and rebuilds its binary manifest) and the init profile at --profile with it, writes the matching PUBLISHER_TRUST.toml to --trust-out, and discards the key. The key is never written anywhere, so no one can sign for this publisher again: a changed byte in the sealed tree fails verification, and a rebuild seals under a new key. Put --trust-out inside the seed the node is born from; `ryeos init --trust-file` then pins it, and the seed's digest is what vouches for it. The verb reads no node: each --registry-root supplies kind schemas and parsers and its own PUBLISHER_TRUST.toml is the trust for them, and every root's publisher must be named with --registry-publisher fp:<hex> (the official publisher's needs no flag), exactly as for `ryeos bundle resign`. A source inside a node's state or installed bundles is refused.",
    no_binary_name = true,
    disable_help_flag = true
)]
pub(crate) struct SealArgs {
    /// The bundle source tree to seal.
    #[arg(long)]
    source: PathBuf,

    /// The init profile to sign with the same key, in place.
    #[arg(long)]
    profile: PathBuf,

    /// Where to write the public trust document (`PUBLISHER_TRUST.toml`); must
    /// not exist.
    #[arg(long)]
    trust_out: PathBuf,

    /// The owner label written into the trust document. Without it, the
    /// seal item's `owner` setting.
    #[arg(long)]
    owner: String,

    /// A dependency bundle root that supplies kind schemas and parsers, with
    /// its publisher's `PUBLISHER_TRUST.toml` at the root; repeat for each.
    #[arg(long = "registry-root")]
    registry_roots: Vec<PathBuf>,

    /// The fingerprint (`fp:<64 hex>`) of the publisher of a registry root;
    /// repeat for each. The official publisher's needs no flag.
    #[arg(long = "registry-publisher")]
    registry_publishers: Vec<String>,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

/// What a seal did. Public facts only.
#[derive(Debug)]
pub(crate) struct SealOutcome {
    pub fingerprint: String,
    pub signed: usize,
    pub profile: PathBuf,
    pub trust_out: PathBuf,
}

impl SealOutcome {
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "signer_fingerprint": self.fingerprint,
            "signed": self.signed,
            "profile": self.profile,
            "trust_document": self.trust_out,
        })
    }
}

/// Seal `source` and `profile` under a freshly generated key.
pub(crate) fn seal(
    source: &Path,
    profile: &Path,
    trust_out: &Path,
    owner: &str,
    registry_roots: Vec<PathBuf>,
    registry_publishers: &[String],
) -> Result<SealOutcome, SealError> {
    seal_with_key(
        lillux::crypto::generate_signing_key(),
        source,
        profile,
        trust_out,
        owner,
        registry_roots,
        registry_publishers,
    )
}

/// The sealing steps for a given key, which are dropped on return. The caller
/// of [`seal`] cannot choose the key; this seam exists so a test can know the
/// bytes it must not find in any output.
pub(crate) fn seal_with_key(
    key: Ed25519SigningKey,
    source: &Path,
    profile: &Path,
    trust_out: &Path,
    owner: &str,
    registry_roots: Vec<PathBuf>,
    registry_publishers: &[String],
) -> Result<SealOutcome, SealError> {
    if owner.trim().is_empty() || owner.contains(['"', '\n', '\r', '\\']) {
        return Err(SealError::OwnerInvalid(owner.to_owned()));
    }
    if trust_out.exists() {
        return Err(SealError::TrustOutExists(trust_out.to_path_buf()));
    }
    let bound = bind_registry_publishers(
        &registry_roots,
        registry_publishers,
        ryeos_node::init::OFFICIAL_PUBLISHER_FP,
    )?;
    refuse_node_state_source(source)?;
    let base_trust = registry_trust(&bound)?;
    let verifying = key.public_key();
    let fingerprint = lillux::signature::compute_fingerprint(&verifying);

    let report = ryeos_core_tools::actions::sign_bundle::run_bundle_sign_with_trust(
        source,
        source,
        registry_roots,
        &key,
        &base_trust,
    )
    .map_err(SealError::Failed)?;
    if !report.is_total_success() {
        return Err(SealError::Failed(anyhow::anyhow!(
            "{} of {} item(s) failed",
            report.failed.len(),
            report.total()
        )));
    }
    verify_manifest_signer(source, &key, &fingerprint).map_err(SealError::Failed)?;
    ryeos_core_tools::actions::profile_sign::profile_sign(profile, &key)
        .map_err(SealError::Failed)?;

    let doc = ryeos_engine::trust::PublisherTrustDoc {
        public_key: format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(verifying.raw_bytes())
        ),
        fingerprint: fingerprint.clone(),
        owner: owner.to_owned(),
    };
    lillux::atomic_write(trust_out, doc.to_toml().as_bytes())
        .with_context(|| format!("write trust document {}", trust_out.display()))
        .map_err(SealError::Failed)?;
    drop(key);
    Ok(SealOutcome {
        fingerprint,
        signed: report.signed.len(),
        profile: profile.to_path_buf(),
        trust_out: trust_out.to_path_buf(),
    })
}

pub fn run(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<SealArgs>(argv, console)? else {
        return Ok(());
    };
    let outcome = seal(
        &args.source,
        &args.profile,
        &args.trust_out,
        &args.owner,
        args.registry_roots,
        &args.registry_publishers,
    )?;
    if args.json {
        console.text(&format!("{}\n", outcome.to_json()))?;
    } else {
        console.text(&format!(
            "sealed {} item(s) and the profile under {}; wrote {}; the key no longer exists\n",
            outcome.signed,
            outcome.fingerprint,
            outcome.trust_out.display()
        ))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
