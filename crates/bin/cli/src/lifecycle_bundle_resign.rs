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
//! `PUBLISHER_TRUST.toml` at the root of each `--registry-root` the caller
//! names, as the publish pipeline writes it. Naming a registry root trusts the publisher in its own
//! PUBLISHER_TRUST.toml for this signing only, and runs that root's
//! signed parsers as you. So every root's publisher must be named with
//! `--registry-publisher fp:<hex>` (the official publisher needs no
//! flag); the binding is checked before the signing key is loaded and
//! before any parser can start.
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
         kind schemas and parsers and carries its publisher's PUBLISHER_TRUST.toml at its root"
    )]
    RegistryRootRequired,
    #[error("bundle_resign_registry_trust_unreadable: {root}: {detail}")]
    RegistryTrustUnreadable { root: PathBuf, detail: String },
    #[error(
        "bundle_resign_registry_publisher_unbound: the registry root {root} is published by \
         {found}, which no --registry-publisher names (named: [{}]) and is not the official \
         publisher; nothing was read or started",
        named.join(", ")
    )]
    RegistryPublisherUnbound {
        root: PathBuf,
        found: String,
        named: Vec<String>,
    },
    #[error(
        "bundle_resign_registry_publisher_matches_no_root: --registry-publisher {named} is the \
         publisher of none of the named registry roots; nothing was read or started"
    )]
    RegistryPublisherMatchesNoRoot { named: String },
    #[error(
        "bundle_resign_registry_publisher_key_mismatch: the PUBLISHER_TRUST.toml of {root} \
         declares fingerprint {declared}, but its public_key hashes to {computed}; nothing was \
         read or started"
    )]
    RegistryPublisherKeyMismatch {
        root: PathBuf,
        declared: String,
        computed: String,
    },
    #[error(
        "bundle_resign_registry_publisher_invalid: --registry-publisher must be 64 hex \
         characters, optionally prefixed `fp:`, got `{named}`: {reason}"
    )]
    RegistryPublisherInvalid { named: String, reason: String },
    #[error(
        "bundle_resign_source_in_node_state: --source {source_path} is, holds or sits inside a \
         node's state or installed bundles; nothing was written"
    )]
    SourceInNodeState { source_path: PathBuf },
    #[error(
        "signing_key_fingerprint_invalid: --fingerprint must be 64 lowercase hex characters, got \
         `{named}`: {reason}"
    )]
    FingerprintInvalid { named: String, reason: String },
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
    #[cfg(test)]
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::RegistryRootRequired => "bundle_resign_registry_root_required",
            Self::RegistryTrustUnreadable { .. } => "bundle_resign_registry_trust_unreadable",
            Self::RegistryPublisherUnbound { .. } => "bundle_resign_registry_publisher_unbound",
            Self::RegistryPublisherMatchesNoRoot { .. } => {
                "bundle_resign_registry_publisher_matches_no_root"
            }
            Self::RegistryPublisherKeyMismatch { .. } => {
                "bundle_resign_registry_publisher_key_mismatch"
            }
            Self::RegistryPublisherInvalid { .. } => "bundle_resign_registry_publisher_invalid",
            Self::SourceInNodeState { .. } => "bundle_resign_source_in_node_state",
            Self::FingerprintInvalid { .. } => "signing_key_fingerprint_invalid",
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
    long_about = "Signs the bundle source tree again with the key at --signing-key and rebuilds its binary manifest, as one atomic generation, exactly as a fresh bundle build does. Every item the old key signed is signed by the new key, and the manifest's signer is the new key. --fingerprint names the key you mean: if the key file's fingerprint is not that one, the command is refused and nothing is written. The key file must be an absolute path, readable by its owner only, outside every node's state; it is never taken from the operator key or RYEOS_CLIENT_KEY. The verb reads no node: each --registry-root supplies kind schemas and parsers and its own PUBLISHER_TRUST.toml (at the root, as publish writes it) is the trust for them: naming a registry root trusts the publisher in its own PUBLISHER_TRUST.toml for this signing only, and runs the named roots' signed parsers as you. --registry-publisher fp:<hex> (repeatable) names the publisher of each --registry-root; every root's publisher must be named, except the official publisher's, which needs no flag. A root whose publisher is not named, a named publisher that is the publisher of no root, or a PUBLISHER_TRUST.toml whose public_key does not hash to its fingerprint is refused before the signing key is loaded or any parser starts. It writes the source tree and, beside it, a staging directory and a .publisher-locks/ directory. A source inside a node's state or installed bundles is refused.",
    no_binary_name = true
)]
struct ResignArgs {
    /// The bundle source tree to re-sign.
    #[arg(long)]
    source: PathBuf,

    /// The replacement publisher's private key file, as an absolute
    /// path to a file readable by its owner only.
    #[arg(long)]
    signing_key: PathBuf,

    /// The fingerprint (64 hex characters) of the key at --signing-key.
    #[arg(long)]
    fingerprint: String,

    /// A dependency bundle root that supplies kind schemas and parsers, with
    /// its publisher's `PUBLISHER_TRUST.toml` at the root; repeat for each,
    /// at least one.
    #[arg(long = "registry-root")]
    registry_roots: Vec<PathBuf>,

    /// With no controlling terminal, consent to signing exactly this many
    /// items; at a terminal the key's password is the consent.
    #[arg(long = "consent-count")]
    consent_count: Option<usize>,

    /// The fingerprint (`fp:<64 hex>`) of the publisher of a registry root;
    /// repeat for each. Every root's publisher must be named, except the
    /// official publisher's.
    #[arg(long = "registry-publisher")]
    registry_publishers: Vec<String>,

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

/// The fingerprint a caller names: 64 lowercase hex characters, with an
/// optional `fp:` prefix. Uppercase is refused, not folded.
fn named_fingerprint(named: &str) -> Result<String, ResignError> {
    let (prefix, hex) = match named.strip_prefix("fp:") {
        Some(hex) => ("fp:", hex),
        None => ("", named),
    };
    if let Some(reason) = crate::error::typed_fingerprint_refusal(hex, prefix) {
        return Err(ResignError::FingerprintInvalid {
            named: named.to_owned(),
            reason,
        });
    }
    Ok(hex.to_owned())
}

/// Bind each registry root's publisher to the caller's explicit naming,
/// before the signing key is loaded or any parser can start. Each root's
/// `PUBLISHER_TRUST.toml` must hash its key to its fingerprint, and that
/// fingerprint must be one of `publishers` or `official`; every named
/// publisher must be the publisher of at least one root. Reads only the trust
/// files, each once: the checked documents are returned and are the only trust
/// the signing step is built from, so a file swapped after the check is never
/// read.
fn bind_registry_publishers(
    registry_roots: &[PathBuf],
    publishers: &[String],
    official: &str,
) -> Result<Vec<BoundRegistryRoot>, ResignError> {
    if registry_roots.is_empty() {
        return Err(ResignError::RegistryRootRequired);
    }
    let named = publishers
        .iter()
        .map(|publisher| {
            let (prefix, hex) = match publisher.strip_prefix("fp:") {
                Some(hex) => ("fp:", hex),
                None => ("", publisher.as_str()),
            };
            match crate::error::typed_fingerprint_refusal(hex, prefix) {
                None => Ok(hex.to_owned()),
                Some(reason) => Err(ResignError::RegistryPublisherInvalid {
                    named: publisher.clone(),
                    reason,
                }),
            }
        })
        .collect::<Result<Vec<String>, ResignError>>()?;
    let mut found_fingerprints: Vec<String> = Vec::new();
    let mut bound: Vec<BoundRegistryRoot> = Vec::with_capacity(registry_roots.len());
    for root in registry_roots {
        let unreadable = |detail: String| ResignError::RegistryTrustUnreadable {
            root: root.clone(),
            detail,
        };
        let path = root.join("PUBLISHER_TRUST.toml");
        let bytes = lillux::read_regular_file_bounded_no_follow(&path, 16 * 1024)
            .map_err(|error| unreadable(format!("{}: {error:#}", path.display())))?;
        let text = String::from_utf8(bytes)
            .map_err(|_| unreadable(format!("{} is not UTF-8", path.display())))?;
        let doc = ryeos_engine::trust::PublisherTrustDoc::parse_unchecked(&text)
            .map_err(|error| unreadable(format!("{error}")))?;
        let verifying = doc
            .decode_verifying_key()
            .map_err(|error| unreadable(format!("{error}")))?;
        let computed = lillux::signature::compute_fingerprint(&verifying);
        if computed != doc.fingerprint {
            return Err(ResignError::RegistryPublisherKeyMismatch {
                root: root.clone(),
                declared: doc.fingerprint,
                computed,
            });
        }
        if computed != official && !named.contains(&computed) {
            return Err(ResignError::RegistryPublisherUnbound {
                root: root.clone(),
                found: computed,
                named,
            });
        }
        found_fingerprints.push(computed);
        bound.push(BoundRegistryRoot {
            root: root.clone(),
            doc,
        });
    }
    if let Some(unmatched) = named
        .iter()
        .find(|publisher| !found_fingerprints.contains(publisher))
    {
        return Err(ResignError::RegistryPublisherMatchesNoRoot {
            named: unmatched.clone(),
        });
    }
    Ok(bound)
}

/// A registry root whose `PUBLISHER_TRUST.toml` passed the publisher binding,
/// with the document exactly as it was checked.
#[derive(Debug)]
struct BoundRegistryRoot {
    root: PathBuf,
    doc: ryeos_engine::trust::PublisherTrustDoc,
}

/// The replacement key's path after the client key rules, checked against the
/// fingerprint the caller named by reading the key file's header: no password
/// is asked for and nothing is opened. Nothing is written before this returns.
fn named_key_path(key_path: &Path, named: &str) -> Result<(PathBuf, String), ResignError> {
    let named = named_fingerprint(named)?;
    let path = crate::transport::signing::explicit_signing_key_path(key_path)?;
    let public =
        crate::person_key::public_of(&path).map_err(|error| ResignError::KeyUnreadable {
            path: path.clone(),
            detail: format!("{error:#}"),
        })?;
    if public.fingerprint != named {
        return Err(ResignError::FingerprintMismatch {
            path,
            actual: public.fingerprint,
            named,
        });
    }
    Ok((path, named))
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
    // Any `.ryeos` directory of a node root on the way up: state, config and
    // the rest of the node's tree, not only node/ and bundles/.
    let under_node_ai_dir = real.ancestors().any(|ancestor| {
        ancestor
            .file_name()
            .is_some_and(|name| name == ryeos_engine::AI_DIR)
            && ancestor.parent().is_some_and(is_node_root)
    });
    if crate::transport::signing::names_node_zone(&real) || is_node_root(&real) || under_node_ai_dir
    {
        return Err(ResignError::SourceInNodeState { source_path: real });
    }
    Ok(())
}

/// Dependency trust from the registry roots alone: the `PUBLISHER_TRUST.toml`
/// each root carries at its bundle root, as the publisher binding checked it.
/// Nothing is read again here. No node registry, ledger or pin is read.
fn registry_trust(bound: &[BoundRegistryRoot]) -> Result<TrustStore, ResignError> {
    let Some(first) = bound.first() else {
        return Err(ResignError::RegistryRootRequired);
    };
    let mut entries: Vec<TrustedSignerEntry> = Vec::new();
    for BoundRegistryRoot { doc, .. } in bound {
        if entries
            .iter()
            .any(|entry| entry.fingerprint == doc.fingerprint)
        {
            continue;
        }
        entries.push(TrustedSignerEntry {
            fingerprint: doc.fingerprint.clone(),
            public_key: doc.public_key.clone(),
            label: doc.owner.clone(),
            scope: SignerScope::everywhere(),
            endorsements: None,
            retired: None,
        });
    }
    TrustStore::from_signer_entries(&entries).map_err(|error| {
        ResignError::RegistryTrustUnreadable {
            root: first.root.clone(),
            detail: format!("{error}"),
        }
    })
}

/// Re-sign the tree at `source` with the key at `key_path` after checking it
/// against `named`, trusting each registry root's own publisher. The person
/// consents to the exact list of items the tree enumerates to: the key's
/// password at the controlling terminal, or `consent_count` equal to that
/// list's length when there is none.
pub(crate) fn resign(
    source: &Path,
    registry_roots: Vec<PathBuf>,
    registry_publishers: &[String],
    key_path: &Path,
    named: &str,
    consent_count: Option<usize>,
) -> Result<ResignOutcome, ResignError> {
    let bound = bind_registry_publishers(
        &registry_roots,
        registry_publishers,
        ryeos_node::init::OFFICIAL_PUBLISHER_FP,
    )?;
    refuse_node_state_source(source)?;
    let (path, _) = named_key_path(key_path, named)?;
    let base_trust = registry_trust(&bound)?;
    let targets = ryeos_core_tools::actions::sign_bundle::canonical_bundle_source(source)
        .and_then(|canonical| {
            ryeos_core_tools::actions::sign_bundle::bundle_signing_targets(&canonical, &[])
        })
        .map_err(ResignError::Failed)?;
    let (key, _consent) =
        crate::person_key::consented_item_signing_key(&path, &targets, consent_count).map_err(
            |error| ResignError::KeyUnreadable {
                path: path.clone(),
                detail: format!("{error:#}"),
            },
        )?;
    sign_tree(source, registry_roots, &key, &base_trust, &targets)
}

/// Sign the tree at `source` with an already opened `key` under a consent to
/// `targets`, and check the result.
fn sign_tree(
    source: &Path,
    registry_roots: Vec<PathBuf>,
    key: &lillux::crypto::SigningKey,
    base_trust: &TrustStore,
    targets: &[String],
) -> Result<ResignOutcome, ResignError> {
    let fingerprint = lillux::signature::compute_fingerprint(&key.verifying_key());
    // With registry roots named the signer never looks at an app root, so the
    // source stands in for it.
    let report = ryeos_core_tools::actions::sign_bundle::run_bundle_sign_consented_with_trust(
        source,
        source,
        registry_roots,
        key,
        targets,
        base_trust,
    )
    .map_err(ResignError::Failed)?;
    if !report.is_total_success() {
        return Err(ResignError::Failed(anyhow::anyhow!(
            "{} of {} item(s) failed",
            report.failed.len(),
            report.total()
        )));
    }
    verify_manifest_signer(source, key, &fingerprint).map_err(ResignError::Failed)?;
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
        &args.registry_publishers,
        &args.signing_key,
        &args.fingerprint,
        args.consent_count,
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

    /// Sign `source` with an opened `key` under a consent to the tree's own
    /// item list, as `resign` does once the key is open. The consent journal
    /// lives under `journal_dir`.
    fn sign_consented(
        source: &Path,
        registry: &Path,
        publishers: &[String],
        key: &lillux::crypto::SigningKey,
        journal_dir: &Path,
    ) -> Result<ResignOutcome, ResignError> {
        let roots = vec![registry.to_path_buf()];
        let bound =
            bind_registry_publishers(&roots, publishers, ryeos_node::init::OFFICIAL_PUBLISHER_FP)?;
        let base_trust = registry_trust(&bound)?;
        let canonical =
            ryeos_core_tools::actions::sign_bundle::canonical_bundle_source(source).unwrap();
        let targets =
            ryeos_core_tools::actions::sign_bundle::bundle_signing_targets(&canonical, &[])
                .unwrap();
        let _consent = lillux::item_signing::consent_for_test(
            key,
            targets.len(),
            &journal_dir.join("consent-journal"),
        )
        .unwrap();
        sign_tree(source, roots, key, &base_trust, &targets)
    }

    fn fingerprint_of(key: &lillux::crypto::SigningKey) -> String {
        lillux::signature::compute_fingerprint(&key.verifying_key())
    }

    /// A registry root that holds only the `PUBLISHER_TRUST.toml` of `key`,
    /// and the `fp:` form that names that publisher.
    fn trust_only_root(
        dir: &Path,
        name: &str,
        key: &lillux::crypto::SigningKey,
    ) -> (PathBuf, String) {
        let root = dir.join(name);
        std::fs::create_dir_all(&root).unwrap();
        let entry = trusted_entry(key, "test publisher");
        let doc = ryeos_engine::trust::PublisherTrustDoc {
            public_key: entry.public_key,
            fingerprint: entry.fingerprint,
            owner: entry.label,
        };
        std::fs::write(root.join("PUBLISHER_TRUST.toml"), doc.to_toml()).unwrap();
        (root, format!("fp:{}", fingerprint_of(key)))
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
        std::fs::create_dir_all(app_root.join(".ryeos/state/x")).unwrap();
        std::fs::create_dir_all(app_root.join(".ryeos/config/x")).unwrap();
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
        let (root, publisher) = trust_only_root(work.path(), "reg", &key_b);
        let before = snapshot(work.path());

        let error = resign(
            &source,
            vec![root],
            &[publisher],
            &path_b,
            &fingerprint_of(&key_c),
            None,
        )
        .unwrap_err();

        assert_eq!(error.code(), "signing_key_fingerprint_mismatch");
        assert!(error.to_string().contains(&fingerprint_of(&key_b)));
        assert_eq!(snapshot(work.path()), before, "nothing may be written");
    }

    #[test]
    fn the_key_path_meets_the_client_key_rules_by_path_alone() {
        let keys = tempfile::tempdir().unwrap();
        let (path, key) = throwaway_key(keys.path(), "b.pem");
        let named = fingerprint_of(&key);
        let code = |result: Result<(PathBuf, String), ResignError>| result.unwrap_err().code();

        // A relative path is refused.
        assert_eq!(
            code(named_key_path(Path::new("b.pem"), &named)),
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
                code(named_key_path(&inside, &named)),
                "client_key_unreadable",
                "{zone}"
            );
        }

        // A group-readable key is refused.
        let open = keys.path().join("open.pem");
        lillux::atomic_write_with_mode(&open, &std::fs::read(&path).unwrap(), 0o640).unwrap();
        assert_eq!(code(named_key_path(&open, &named)), "client_key_unreadable");

        // A missing key is refused with no fallback to another key.
        assert_eq!(
            code(named_key_path(&keys.path().join("none.pem"), &named)),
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
        let (root, publisher) = trust_only_root(work.path(), "reg", &key);
        let before = snapshot(work.path());

        for source in [
            inside,
            beside,
            node_state.clone(),
            app_root.join(".ryeos/bundles/core"),
            app_root.join(".ryeos/bundles"),
            app_root.join(".ryeos"),
            app_root.join(".ryeos/state/x"),
            app_root.join(".ryeos/config/x"),
            app_root.clone(),
        ] {
            let error = resign(
                &source,
                vec![root.clone()],
                std::slice::from_ref(&publisher),
                &path,
                &fingerprint_of(&key),
                None,
            )
            .unwrap_err();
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

        let none =
            resign(&source, Vec::new(), &[], &path, &fingerprint_of(&key), None).unwrap_err();
        assert_eq!(none.code(), "bundle_resign_registry_root_required");
        let bare = resign(
            &source,
            vec![bare_root],
            &[],
            &path,
            &fingerprint_of(&key),
            None,
        )
        .unwrap_err();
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

    #[test]
    fn an_uppercase_fingerprint_is_refused_with_the_lowercased_fix() {
        let upper = "AB".repeat(32);
        let lower = upper.to_ascii_lowercase();
        let error = named_fingerprint(&format!("fp:{upper}")).unwrap_err();
        assert_eq!(error.code(), "signing_key_fingerprint_invalid");
        let text = error.to_string();
        assert!(text.contains("64 lowercase hex"), "{text}");
        assert!(
            text.contains(&format!("did you mean `fp:{lower}`?")),
            "{text}"
        );
        assert_eq!(
            named_fingerprint(&upper).unwrap_err().code(),
            "signing_key_fingerprint_invalid"
        );
    }

    fn host_triple() -> String {
        let output = std::process::Command::new("rustc")
            .args(["-vV"])
            .output()
            .expect("rustc -vV");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .find_map(|line| line.strip_prefix("host:"))
            .expect("host triple in rustc -vV")
            .trim()
            .to_string()
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) {
        std::fs::create_dir_all(dst).unwrap();
        for entry in std::fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let (from, to) = (entry.path(), dst.join(entry.file_name()));
            if from.is_dir() {
                copy_dir_recursive(&from, &to);
            } else {
                std::fs::copy(&from, &to).unwrap();
            }
        }
    }

    /// The stand-in for the YAML parser binary. It answers every request with
    /// the protocol version the request itself carries.
    const PARSER_STAND_IN: &str = r##"#!/bin/sh
request="$(cat)"
v="$(printf '%s' "$request" | sed -n 's/^{"schema_version":\([0-9]*\),.*/\1/p')"
case "$request" in
  *'"command":"validate_parser_config"'*)
    response="{\"schema_version\":$v,\"response\":{\"result\":\"validate_ok\"}}"
    ;;
  *)
    response="{\"schema_version\":$v,\"response\":{\"result\":\"parse_ok\",\"value\":{\"version\":\"1\"}}}"
    ;;
esac
printf '%s\n' "$response"
"##;

    /// A publish-shaped dependency root: a copy of the core bundle whose
    /// manifest is signed by `publisher`, with the publisher's
    /// `PUBLISHER_TRUST.toml` at its root as the publish pipeline writes it.
    fn publish_shaped_registry(dir: &Path, publisher: &lillux::crypto::SigningKey) -> PathBuf {
        let registry = dir.join("core");
        copy_dir_recursive(
            &ryeos_engine::test_support::workspace_root().join("bundles/core"),
            &registry,
        );
        let bin_dir = registry
            .join(ryeos_engine::AI_DIR)
            .join("bin")
            .join(host_triple());
        std::fs::create_dir_all(&bin_dir).unwrap();
        for name in [
            "rye-parser-yaml-document",
            "rye-parser-yaml-header-document",
            "rye-parser-regex-kv",
            "rye-composer-identity",
            "ryeos-core-tools",
        ] {
            let script = if name == "rye-parser-yaml-document" {
                PARSER_STAND_IN.to_owned()
            } else {
                format!("#!/bin/sh\necho test {name}\n")
            };
            lillux::atomic_fs::atomic_write_with_mode(
                &bin_dir.join(name),
                script.as_bytes(),
                0o755,
            )
            .unwrap();
        }
        ryeos_core_tools::actions::build_bundle::rebuild_bundle_manifest(&registry, publisher)
            .unwrap();
        let entry = trusted_entry(publisher, "test publisher");
        let doc = ryeos_engine::trust::PublisherTrustDoc {
            public_key: entry.public_key,
            fingerprint: entry.fingerprint,
            owner: entry.label,
        };
        std::fs::write(registry.join("PUBLISHER_TRUST.toml"), doc.to_toml()).unwrap();
        registry
    }

    fn trusted_entry(key: &lillux::crypto::SigningKey, label: &str) -> TrustedSignerEntry {
        TrustedSignerEntry {
            fingerprint: fingerprint_of(key),
            public_key: format!(
                "ed25519:{}",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    key.verifying_key().as_bytes()
                )
            ),
            label: label.to_owned(),
            scope: SignerScope::everywhere(),
            endorsements: None,
            retired: None,
        }
    }

    #[test]
    fn a_root_whose_publisher_is_not_named_is_refused_and_its_parser_never_starts() {
        let workspace = ryeos_engine::test_support::workspace_root();
        let dev = ryeos_engine::trust::load_known_public_signing_key(
            &workspace.join(".dev-keys/PUBLISHER_DEV.pem"),
        )
        .expect("development publisher key");
        let keys = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let (path_a, key_a) = throwaway_key(keys.path(), "a.pem");
        let (_path_x, key_x) = throwaway_key(keys.path(), "x.pem");
        let registry = publish_shaped_registry(work.path(), &dev);
        let marker = work.path().join("parser-started");
        let parser = registry
            .join(ryeos_engine::AI_DIR)
            .join("bin")
            .join(host_triple())
            .join("rye-parser-yaml-document");
        let script = format!("#!/bin/sh\ntouch '{}'\n", marker.display());
        lillux::atomic_fs::atomic_write_with_mode(&parser, script.as_bytes(), 0o755).unwrap();
        let source = source_tree(work.path());
        let before = snapshot(&source);

        // The root's publisher is the development key; only another is named.
        let error = resign(
            &source,
            vec![registry.clone()],
            &[format!("fp:{}", fingerprint_of(&key_x))],
            &path_a,
            &fingerprint_of(&key_a),
            None,
        )
        .unwrap_err();
        assert_eq!(error.code(), "bundle_resign_registry_publisher_unbound");
        let message = error.to_string();
        assert!(message.contains(&fingerprint_of(&dev)), "{message}");
        assert!(message.contains(&fingerprint_of(&key_x)), "{message}");
        assert!(!marker.exists(), "the root's parser must never start");
        assert_eq!(snapshot(&source), before, "nothing may be written");

        // No publisher named at all is the same refusal.
        let error = resign(
            &source,
            vec![registry],
            &[],
            &path_a,
            &fingerprint_of(&key_a),
            None,
        )
        .unwrap_err();
        assert_eq!(error.code(), "bundle_resign_registry_publisher_unbound");
        assert!(!marker.exists(), "the root's parser must never start");
    }

    #[test]
    fn the_official_publishers_root_needs_no_flag() {
        use ryeos_node::init::{OFFICIAL_PUBLISHER_FP, OFFICIAL_PUBLISHER_PUBKEY};
        let work = tempfile::tempdir().unwrap();
        let root = work.path().join("official");
        std::fs::create_dir_all(&root).unwrap();
        let doc = ryeos_engine::trust::PublisherTrustDoc {
            public_key: format!(
                "ed25519:{}",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    OFFICIAL_PUBLISHER_PUBKEY
                )
            ),
            fingerprint: OFFICIAL_PUBLISHER_FP.to_owned(),
            owner: "official".to_owned(),
        };
        std::fs::write(root.join("PUBLISHER_TRUST.toml"), doc.to_toml()).unwrap();
        bind_registry_publishers(std::slice::from_ref(&root), &[], OFFICIAL_PUBLISHER_FP).unwrap();

        // The same root is refused when the official fingerprint is another.
        let error = bind_registry_publishers(std::slice::from_ref(&root), &[], &"0".repeat(64))
            .unwrap_err();
        assert_eq!(error.code(), "bundle_resign_registry_publisher_unbound");
    }

    #[test]
    fn a_named_publisher_that_matches_no_root_is_refused() {
        let keys = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let (_p, key_a) = throwaway_key(keys.path(), "a.pem");
        let (_q, key_x) = throwaway_key(keys.path(), "x.pem");
        let (root, publisher) = trust_only_root(work.path(), "reg", &key_a);
        let stray = format!("fp:{}", fingerprint_of(&key_x));

        let error = bind_registry_publishers(
            std::slice::from_ref(&root),
            &[publisher.clone(), stray],
            &"0".repeat(64),
        )
        .unwrap_err();
        assert_eq!(
            error.code(),
            "bundle_resign_registry_publisher_matches_no_root"
        );
        let invalid = bind_registry_publishers(
            std::slice::from_ref(&root),
            &["fp:not-a-fingerprint".to_owned()],
            &"0".repeat(64),
        )
        .unwrap_err();
        assert_eq!(invalid.code(), "bundle_resign_registry_publisher_invalid");
        let uppercase = bind_registry_publishers(
            std::slice::from_ref(&root),
            &[format!("fp:{}", "AB".repeat(32))],
            &"0".repeat(64),
        )
        .unwrap_err();
        assert_eq!(uppercase.code(), "bundle_resign_registry_publisher_invalid");
        assert!(
            uppercase.to_string().contains("64 lowercase hex"),
            "{uppercase}"
        );

        let bound = bind_registry_publishers(&[root], &[publisher], &"0".repeat(64)).unwrap();
        assert_eq!(bound.len(), 1);

        let no_root = bind_registry_publishers(&[], &[], &"0".repeat(64)).unwrap_err();
        assert_eq!(no_root.code(), "bundle_resign_registry_root_required");
    }

    #[test]
    fn a_trust_file_whose_key_does_not_hash_to_its_fingerprint_is_refused() {
        let keys = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let (_p, key_a) = throwaway_key(keys.path(), "a.pem");
        let (_q, key_b) = throwaway_key(keys.path(), "b.pem");
        let root = work.path().join("reg");
        std::fs::create_dir_all(&root).unwrap();
        let doc = ryeos_engine::trust::PublisherTrustDoc {
            public_key: trusted_entry(&key_a, "a").public_key,
            fingerprint: fingerprint_of(&key_b),
            owner: "liar".to_owned(),
        };
        std::fs::write(root.join("PUBLISHER_TRUST.toml"), doc.to_toml()).unwrap();

        // Naming the declared fingerprint does not help.
        let error = bind_registry_publishers(
            &[root],
            &[format!("fp:{}", fingerprint_of(&key_b))],
            &"0".repeat(64),
        )
        .unwrap_err();
        assert_eq!(
            error.code(),
            "bundle_resign_registry_publisher_key_mismatch"
        );
    }

    #[test]
    fn resign_succeeds_against_a_publish_shaped_registry_and_every_item_verifies_under_the_new_key()
    {
        let workspace = ryeos_engine::test_support::workspace_root();
        if !workspace
            .join("bundles/core")
            .join(ryeos_engine::AI_DIR)
            .is_dir()
        {
            panic!("the success test needs the repository's bundles/core tree");
        }
        let dev = ryeos_engine::trust::load_known_public_signing_key(
            &workspace.join(".dev-keys/PUBLISHER_DEV.pem"),
        )
        .expect("development publisher key");
        let keys = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let (_path_a, key_a) = throwaway_key(keys.path(), "a.pem");
        let (_path_b, key_b) = throwaway_key(keys.path(), "b.pem");
        let (fp_a, fp_b) = (fingerprint_of(&key_a), fingerprint_of(&key_b));
        let registry = publish_shaped_registry(work.path(), &dev);

        let source = source_tree(work.path());
        let tool_dir = source
            .join(ryeos_engine::AI_DIR)
            .join("bin")
            .join(host_triple());
        std::fs::create_dir_all(&tool_dir).unwrap();
        lillux::atomic_fs::atomic_write_with_mode(
            &tool_dir.join("fixture-tool"),
            b"#!/bin/sh\necho fixture\n",
            0o755,
        )
        .unwrap();

        let publisher = [format!("fp:{}", fingerprint_of(&dev))];
        let first = sign_consented(&source, &registry, &publisher, &key_a, work.path())
            .unwrap_or_else(|e| panic!("first sign failed: {e}"));
        assert_eq!(first.validated, 0);
        let registry_before = snapshot(&registry);

        let second = sign_consented(&source, &registry, &publisher, &key_b, work.path())
            .unwrap_or_else(|e| panic!("re-sign failed: {e}"));
        assert_eq!(second.fingerprint, fp_b);
        assert_eq!(second.validated, 0, "every item must be re-signed");
        assert_eq!(second.signed, first.signed);
        assert_eq!(
            snapshot(&registry),
            registry_before,
            "the registry is read only"
        );

        // Every signed file of the tree verifies through the engine's item
        // verifier, trusting the new key and the registry's publisher only.
        let trust = TrustStore::from_signer_entries(&[
            trusted_entry(&key_b, "new"),
            trusted_entry(&dev, "dependency publisher"),
        ])
        .unwrap();
        let envelope = ryeos_engine::contracts::SignatureEnvelope {
            prefix: "#".to_owned(),
            suffix: None,
            after_shebang: false,
        };
        let context = ryeos_engine::trust::SignerContext::bundle("node");
        let mut verified = 0;
        for (path, bytes) in snapshot(&source) {
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                !text.contains(&fp_a),
                "{} names the old key",
                path.display()
            );
            let Some(header) =
                ryeos_engine::item_resolution::parse_signature_header(&text, &envelope)
            else {
                continue;
            };
            ryeos_engine::trust::verify_item_signature(&text, &header, &envelope, &trust, &context)
                .unwrap_or_else(|e| panic!("{} does not verify: {e:?}", path.display()));
            assert_eq!(header.signer_fingerprint, fp_b, "{}", path.display());
            verified += 1;
        }
        // The item, the binary's sidecar and the executor manifest ref.
        assert!(verified >= 3, "only {verified} signed files verified");
    }
}
