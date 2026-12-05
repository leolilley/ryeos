//! `ryeos bundle resign`: re-sign every signed item of a bundle source tree
//! under a replacement publisher key.
//!
//! This is the bulk step after a publisher key rotation: the tree is signed
//! again, as one atomic generation, by the same bundle signer a fresh build
//! uses, with the new key. The key comes only from the explicit
//! `--signing-key` path, under the rules a selected client key meets (an
//! absolute path to a regular file readable by its owner only, outside every
//! node's state). It is not the operator key, is never chosen by the client
//! key selector, and no node key file is read. The fingerprint the caller
//! names must be the key's own, or nothing is written.
//!
//! The verb reads no node at all. Dependency trust comes only from the
//! `.ryeos/PUBLISHER_TRUST.toml` of each `--registry-root` the caller names.
//! It writes the source tree, and beside it, in the source's parent directory,
//! the signer's staging directory and its `.publisher-locks/` namespace. A
//! source that is, holds or sits inside a node's state or installed bundles is
//! refused.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Parser;
use ryeos_engine::trust::{SignerScope, TrustStore, TrustedSignerEntry};
use serde_json::json;

use crate::error::CliTransportError;
use crate::lifecycle_commands::parse_or_render_help;

/// A refusal or failure of `bundle resign`, with a stable code.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ResignError {
    #[error(
        "bundle_resign_registry_root_required: name at least one --registry-root that supplies \
         kind schemas and parsers and carries its publisher's .ryeos/PUBLISHER_TRUST.toml"
    )]
    RegistryRootRequired,
    #[error("bundle_resign_registry_trust_unreadable: {root}: {detail}")]
    RegistryTrustUnreadable { root: PathBuf, detail: String },
    #[error(
        "bundle_resign_source_in_node_state: --source {source_path} is, holds or sits inside a \
         node's state or installed bundles; nothing was written"
    )]
    SourceInNodeState { source_path: PathBuf },
    #[error("signing_key_fingerprint_invalid: --fingerprint must be 64 hex characters, got `{0}`")]
    FingerprintInvalid(String),
    /// The key path broke the client key rules; keeps the transport's own
    /// `client_key_unreadable` text and type.
    #[error("{0}")]
    KeyPath(#[from] CliTransportError),
    #[error("signing_key_unreadable: the key {path} cannot be loaded: {detail}")]
    KeyUnreadable { path: PathBuf, detail: String },
    #[error(
        "signing_key_fingerprint_mismatch: the key {path} has fingerprint {actual}, not the \
         {named} named by --fingerprint; nothing was written"
    )]
    FingerprintMismatch {
        path: PathBuf,
        actual: String,
        named: String,
    },
    #[error("bundle_resign_failed: {0:#}")]
    Failed(anyhow::Error),
}

impl ResignError {
    /// The stable code at the head of the message.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::RegistryRootRequired => "bundle_resign_registry_root_required",
            Self::RegistryTrustUnreadable { .. } => "bundle_resign_registry_trust_unreadable",
            Self::SourceInNodeState { .. } => "bundle_resign_source_in_node_state",
            Self::FingerprintInvalid(_) => "signing_key_fingerprint_invalid",
            Self::KeyPath(_) => "client_key_unreadable",
            Self::KeyUnreadable { .. } => "signing_key_unreadable",
            Self::FingerprintMismatch { .. } => "signing_key_fingerprint_mismatch",
            Self::Failed(_) => "bundle_resign_failed",
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "ryeos bundle resign",
    about = "Re-sign every signed item of a bundle source tree under a replacement publisher key",
    long_about = "Signs the bundle source tree again with the key at --signing-key and rebuilds its binary manifest, as one atomic generation, exactly as a fresh bundle build does. Every item the old key signed is signed by the new key, and the manifest's signer is the new key. --fingerprint names the key you mean: if the key file's fingerprint is not that one, the command is refused and nothing is written. The key file must be an absolute path, readable by its owner only, outside every node's state; it is never taken from the operator key or RYEOS_CLIENT_KEY. The verb reads no node: each --registry-root supplies kind schemas and parsers and its own .ryeos/PUBLISHER_TRUST.toml is the trust for them. It writes the source tree and, beside it, a staging directory and a .publisher-locks/ directory. A source inside a node's state or installed bundles is refused.",
    no_binary_name = true
)]
struct ResignArgs {
    /// The bundle source tree to re-sign.
    #[arg(long)]
    source: PathBuf,

    /// The replacement publisher's private key (PKCS#8 PEM), as an absolute
    /// path to a file readable by its owner only.
    #[arg(long)]
    signing_key: PathBuf,

    /// The fingerprint (64 hex characters) of the key at --signing-key.
    #[arg(long)]
    fingerprint: String,

    /// A dependency bundle root that supplies kind schemas and parsers, with
    /// its publisher's `.ryeos/PUBLISHER_TRUST.toml`; repeat for each, at
    /// least one.
    #[arg(long = "registry-root")]
    registry_roots: Vec<PathBuf>,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

/// What a re-sign did.
#[derive(Debug)]
pub(crate) struct ResignOutcome {
    pub fingerprint: String,
    pub signed: usize,
    pub validated: usize,
}

/// The fingerprint a caller names: 64 hex characters, with an optional `fp:`
/// prefix, lowercased.
fn named_fingerprint(named: &str) -> Result<String, ResignError> {
    let hex = named.strip_prefix("fp:").unwrap_or(named).to_lowercase();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ResignError::FingerprintInvalid(named.to_owned()));
    }
    Ok(hex)
}

/// Load the replacement key from its explicit path and check it is the key the
/// caller named. Nothing is written before this returns.
fn load_named_key(key_path: &Path, named: &str) -> Result<lillux::crypto::SigningKey, ResignError> {
    let named = named_fingerprint(named)?;
    let path = crate::transport::signing::explicit_signing_key_path(key_path)?;
    let key =
        lillux::crypto::load_signing_key(&path).map_err(|error| ResignError::KeyUnreadable {
            path: path.clone(),
            detail: format!("{error:#}"),
        })?;
    let actual = lillux::signature::compute_fingerprint(&key.verifying_key());
    if actual != named {
        return Err(ResignError::FingerprintMismatch {
            path,
            actual,
            named,
        });
    }
    Ok(key)
}

/// Whether `dir` is a node's app root: it holds the node's public identity.
fn is_node_root(dir: &Path) -> bool {
    ryeos_engine::trust::node_public_identity_path(dir).exists()
}

/// Refuse a source that is, holds, or sits inside a node's state or installed
/// bundles, whichever app root the caller named.
///
/// The signer stages its generation, and keeps its lock and recovery marker,
/// in the source's parent directory, and signs the items under the source's
/// own `.ryeos`. A source under a node's `.ryeos/node` or `.ryeos/bundles`
/// would put those files and signatures there; a source that is an app root
/// (or a node's `.ryeos` directory) would re-sign the node's own items.
fn refuse_node_state_source(source: &Path) -> Result<(), ResignError> {
    let Ok(real) = std::fs::canonicalize(source) else {
        return Ok(());
    };
    let is_ai_dir = real
        .file_name()
        .is_some_and(|name| name == ryeos_engine::AI_DIR);
    let holds_node = is_node_root(&real) || (is_ai_dir && real.parent().is_some_and(is_node_root));
    if crate::transport::signing::names_node_zone(&real) || holds_node {
        return Err(ResignError::SourceInNodeState { source_path: real });
    }
    Ok(())
}

/// Dependency trust from the registry roots alone: each root's own
/// `.ryeos/PUBLISHER_TRUST.toml`, which the caller names by naming the root.
/// No node registry, ledger or pin is read.
fn registry_trust(registry_roots: &[PathBuf]) -> Result<TrustStore, ResignError> {
    if registry_roots.is_empty() {
        return Err(ResignError::RegistryRootRequired);
    }
    let mut entries: Vec<TrustedSignerEntry> = Vec::new();
    for root in registry_roots {
        let unreadable = |detail: String| ResignError::RegistryTrustUnreadable {
            root: root.clone(),
            detail,
        };
        let path = root.join(ryeos_engine::AI_DIR).join("PUBLISHER_TRUST.toml");
        let bytes = lillux::read_regular_file_bounded_no_follow(&path, 16 * 1024)
            .map_err(|error| unreadable(format!("{}: {error:#}", path.display())))?;
        let text = String::from_utf8(bytes)
            .map_err(|_| unreadable(format!("{} is not UTF-8", path.display())))?;
        let doc = ryeos_engine::trust::PublisherTrustDoc::parse(&text)
            .map_err(|error| unreadable(format!("{error}")))?;
        if entries
            .iter()
            .any(|entry| entry.fingerprint == doc.fingerprint)
        {
            continue;
        }
        entries.push(TrustedSignerEntry {
            fingerprint: doc.fingerprint,
            public_key: doc.public_key,
            label: doc.owner,
            scope: SignerScope::everywhere(),
            endorsements: None,
        });
    }
    TrustStore::from_signer_entries(&entries).map_err(|error| {
        ResignError::RegistryTrustUnreadable {
            root: registry_roots[0].clone(),
            detail: format!("{error}"),
        }
    })
}

/// Re-sign the tree at `source` with the key at `key_path` after checking it
/// against `named`, trusting each registry root's own publisher.
pub(crate) fn resign(
    source: &Path,
    registry_roots: Vec<PathBuf>,
    key_path: &Path,
    named: &str,
) -> Result<ResignOutcome, ResignError> {
    refuse_node_state_source(source)?;
    let key = load_named_key(key_path, named)?;
    let base_trust = registry_trust(&registry_roots)?;
    let fingerprint = lillux::signature::compute_fingerprint(&key.verifying_key());
    // With registry roots named the signer never looks at an app root, so the
    // source stands in for it.
    let report = ryeos_core_tools::actions::sign_bundle::run_bundle_sign_with_trust(
        source,
        source,
        registry_roots,
        &key,
        &base_trust,
    )
    .map_err(ResignError::Failed)?;
    if !report.is_total_success() {
        return Err(ResignError::Failed(anyhow::anyhow!(
            "{} of {} item(s) failed",
            report.failed.len(),
            report.total()
        )));
    }
    verify_manifest_signer(source, &key, &fingerprint).map_err(ResignError::Failed)?;
    Ok(ResignOutcome {
        fingerprint,
        signed: report.signed.len(),
        validated: report.validated.len(),
    })
}

/// A bundle with binaries carries a signed executor manifest ref; after a
/// re-sign it must verify with the new key as its signer.
fn verify_manifest_signer(
    source: &Path,
    key: &lillux::crypto::SigningKey,
    fingerprint: &str,
) -> Result<()> {
    let manifest_ref = source
        .join(ryeos_engine::AI_DIR)
        .join("refs")
        .join("bundles")
        .join("manifest");
    let text = match std::fs::read_to_string(&manifest_ref) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", manifest_ref.display()));
        }
    };
    let verifying = key.verifying_key();
    let verified = ryeos_engine::executor_resolution::verify_signed_executor_manifest_ref(
        &text,
        |candidate| (candidate == fingerprint).then_some(verifying),
        ryeos_engine::resolution::TrustClass::TrustedBundle,
    )
    .map_err(|error| {
        anyhow::anyhow!("the re-signed manifest does not verify under {fingerprint}: {error:?}")
    })?;
    anyhow::ensure!(
        verified.signer_fingerprint == fingerprint,
        "the re-signed manifest is signed by {}",
        verified.signer_fingerprint
    );
    Ok(())
}

pub fn run(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<ResignArgs>(argv, console)? else {
        return Ok(());
    };
    let outcome = resign(
        &args.source,
        args.registry_roots,
        &args.signing_key,
        &args.fingerprint,
    )?;
    if args.json {
        console.text(&format!(
            "{}\n",
            json!({
                "signer_fingerprint": outcome.fingerprint,
                "signed": outcome.signed,
                "validated": outcome.validated,
            })
        ))?;
    } else {
        console.text(&format!(
            "re-signed {} item(s) under {} ({} already carried it)\n",
            outcome.signed, outcome.fingerprint, outcome.validated
        ))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A throwaway key file under `dir`, mode 0600, and its key.
    fn throwaway_key(dir: &Path, name: &str) -> (PathBuf, lillux::crypto::SigningKey) {
        let path = dir.join(name);
        let key = lillux::crypto::create_signing_key(&path).unwrap();
        (path, key)
    }

    fn fingerprint_of(key: &lillux::crypto::SigningKey) -> String {
        lillux::signature::compute_fingerprint(&key.verifying_key())
    }

    /// Every file under `root` with its bytes, for before/after comparison.
    fn snapshot(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut found = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    let bytes = std::fs::read(&path).unwrap();
                    found.push((path, bytes));
                }
            }
        }
        found.sort();
        found
    }

    fn source_tree(dir: &Path) -> PathBuf {
        let source = dir.join("source");
        let ai = source.join(ryeos_engine::AI_DIR);
        std::fs::create_dir_all(ai.join("node/schedules")).unwrap();
        std::fs::write(
            ai.join("manifest.source.yaml"),
            "name: fixture\nversion: \"0.1.0\"\ndescription: \"fixture\"\nrequires_kinds: []\n",
        )
        .unwrap();
        std::fs::write(ai.join("node/schedules/nightly.yaml"), "version: \"1\"\n").unwrap();
        source
    }

    /// An app root with a node identity, an installed bundle and node state.
    fn node_root(dir: &Path) -> PathBuf {
        let app_root = dir.join("node-app");
        let identity = ryeos_engine::trust::node_public_identity_path(&app_root);
        std::fs::create_dir_all(identity.parent().unwrap()).unwrap();
        std::fs::write(&identity, b"{}").unwrap();
        let installed = app_root.join(".ryeos/bundles/core/.ryeos");
        std::fs::create_dir_all(&installed).unwrap();
        std::fs::write(installed.join("manifest.source.yaml"), b"name: core\n").unwrap();
        app_root
    }

    #[test]
    fn a_key_whose_fingerprint_is_not_the_named_one_is_refused_and_nothing_is_written() {
        let keys = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let (path_b, key_b) = throwaway_key(keys.path(), "b.pem");
        let (_path_c, key_c) = throwaway_key(keys.path(), "c.pem");
        let source = source_tree(work.path());
        let before = snapshot(work.path());

        let error = resign(&source, Vec::new(), &path_b, &fingerprint_of(&key_c)).unwrap_err();

        assert_eq!(error.code(), "signing_key_fingerprint_mismatch");
        assert!(error.to_string().contains(&fingerprint_of(&key_b)));
        assert_eq!(snapshot(work.path()), before, "nothing may be written");
    }

    #[test]
    fn the_key_path_meets_the_client_key_rules_by_path_alone() {
        let keys = tempfile::tempdir().unwrap();
        let (path, key) = throwaway_key(keys.path(), "b.pem");
        let named = fingerprint_of(&key);
        let code =
            |result: Result<lillux::crypto::SigningKey, ResignError>| result.unwrap_err().code();

        // A relative path is refused.
        assert_eq!(
            code(load_named_key(Path::new("b.pem"), &named)),
            "client_key_unreadable"
        );

        // A key inside any node's state or installed bundles is refused,
        // with no app root to compare against.
        for zone in [".ryeos/node/operator/signing", ".ryeos/bundles/core"] {
            let directory = keys.path().join(zone);
            std::fs::create_dir_all(&directory).unwrap();
            let inside = directory.join("b.pem");
            std::fs::copy(&path, &inside).unwrap();
            assert_eq!(
                code(load_named_key(&inside, &named)),
                "client_key_unreadable",
                "{zone}"
            );
        }

        // A group-readable key is refused.
        let open = keys.path().join("open.pem");
        lillux::atomic_write_with_mode(&open, &std::fs::read(&path).unwrap(), 0o640).unwrap();
        assert_eq!(code(load_named_key(&open, &named)), "client_key_unreadable");

        // A missing key is refused with no fallback to another key.
        assert_eq!(
            code(load_named_key(&keys.path().join("none.pem"), &named)),
            "client_key_unreadable"
        );
    }

    #[test]
    fn a_source_in_around_or_holding_a_nodes_state_is_refused_and_nothing_changes() {
        let keys = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let app_root = node_root(work.path());
        let node_state = app_root.join(".ryeos").join("node");
        let (path, key) = throwaway_key(keys.path(), "b.pem");
        let inside = source_tree(&node_state);
        let beside = node_state.join("beside");
        std::fs::create_dir_all(beside.join(ryeos_engine::AI_DIR)).unwrap();
        let before = snapshot(work.path());

        for source in [
            inside,
            beside,
            node_state.clone(),
            app_root.join(".ryeos/bundles/core"),
            app_root.join(".ryeos/bundles"),
            app_root.join(".ryeos"),
            app_root.clone(),
        ] {
            let error = resign(&source, Vec::new(), &path, &fingerprint_of(&key)).unwrap_err();
            assert_eq!(
                error.code(),
                "bundle_resign_source_in_node_state",
                "{}",
                source.display()
            );
        }
        assert_eq!(snapshot(work.path()), before, "the node must not change");
    }

    #[test]
    fn registry_roots_are_required_and_must_carry_their_publisher_trust() {
        let keys = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let (path, key) = throwaway_key(keys.path(), "b.pem");
        let source = source_tree(work.path());
        let bare_root = work.path().join("registry");
        std::fs::create_dir_all(bare_root.join(ryeos_engine::AI_DIR)).unwrap();
        let before = snapshot(work.path());

        let none = resign(&source, Vec::new(), &path, &fingerprint_of(&key)).unwrap_err();
        assert_eq!(none.code(), "bundle_resign_registry_root_required");
        let bare = resign(&source, vec![bare_root], &path, &fingerprint_of(&key)).unwrap_err();
        assert_eq!(bare.code(), "bundle_resign_registry_trust_unreadable");
        assert_eq!(snapshot(work.path()), before, "nothing may be written");
    }

    #[test]
    fn a_malformed_fingerprint_is_refused() {
        let error = named_fingerprint("abc").unwrap_err();
        assert_eq!(error.code(), "signing_key_fingerprint_invalid");
        let hex = "a".repeat(64);
        assert_eq!(named_fingerprint(&format!("fp:{hex}")).unwrap(), hex);
    }
}
