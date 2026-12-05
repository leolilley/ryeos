//! `ryeos bundle resign`: re-sign every signed item of a bundle source tree
//! under a replacement publisher key.
//!
//! This is the bulk step after a publisher key rotation: the tree is signed
//! again, as one atomic generation, by the same bundle signer a fresh build
//! uses, with the new key. The key comes only from the explicit
//! `--signing-key` path, under the rules a selected client key meets (an
//! absolute path to a regular file readable by its owner only, outside the
//! node's own state). It is not the operator key, is never chosen by the
//! client key selector, and no node key file is read. The fingerprint the
//! caller names must be the key's own, or nothing is written.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Parser;
use ryeos_engine::trust::TrustStore;
use serde_json::json;

use crate::lifecycle_commands::parse_or_render_help;

#[derive(Parser, Debug)]
#[command(
    name = "ryeos bundle resign",
    about = "Re-sign every signed item of a bundle source tree under a replacement publisher key",
    long_about = "Signs the bundle source tree again with the key at --signing-key and rebuilds its binary manifest, as one atomic generation, exactly as a fresh bundle build does. Every item the old key signed is signed by the new key, and the manifest's signer is the new key. --fingerprint names the key you mean: if the key file's fingerprint is not that one, the command is refused and nothing is written. The key file must be an absolute path, readable by its owner only, outside the node's own state; it is never taken from the operator key or RYEOS_CLIENT_KEY.",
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

    /// A dependency bundle root that supplies kind schemas and parsers; repeat
    /// for each. With none, the node's installed bundles are used.
    #[arg(long = "registry-root")]
    registry_roots: Vec<PathBuf>,

    #[arg(long)]
    app_root: Option<PathBuf>,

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
/// optional `fp:` prefix.
fn named_fingerprint(named: &str) -> Result<String> {
    let hex = named.strip_prefix("fp:").unwrap_or(named).to_lowercase();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!(
            "signing_key_fingerprint_invalid: --fingerprint must be 64 hex characters, got \
             `{named}`"
        );
    }
    Ok(hex)
}

/// Load the replacement key from its explicit path and check it is the key the
/// caller named. Nothing is written before this returns.
fn load_named_key(
    app_root: &Path,
    key_path: &Path,
    named: &str,
) -> Result<lillux::crypto::SigningKey> {
    let named = named_fingerprint(named)?;
    let path = crate::transport::signing::explicit_signing_key_path(key_path, app_root)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let key = lillux::crypto::load_signing_key(&path).map_err(|error| {
        anyhow::anyhow!(
            "signing_key_unreadable: the key {} cannot be loaded: {error:#}",
            path.display()
        )
    })?;
    let actual = lillux::signature::compute_fingerprint(&key.verifying_key());
    if actual != named {
        bail!(
            "signing_key_fingerprint_mismatch: the key {} has fingerprint {actual}, not the \
             {named} named by --fingerprint; nothing was written",
            path.display()
        );
    }
    Ok(key)
}

/// Refuse a source that is, holds, or sits beside the node's own state.
///
/// The signer stages its generation, and keeps its lock and recovery marker,
/// in the source's parent directory. A source inside the node's state (or one
/// whose parent is) would put those files there, and a source that contains
/// the node's state would re-sign the node's own files.
fn refuse_node_state_source(app_root: &Path, source: &Path) -> Result<()> {
    let Ok(node_state) = std::fs::canonicalize(app_root.join(ryeos_engine::AI_DIR).join("node"))
    else {
        return Ok(());
    };
    let Ok(real) = std::fs::canonicalize(source) else {
        return Ok(());
    };
    let parent_inside = real
        .parent()
        .is_some_and(|parent| parent.starts_with(&node_state));
    if real.starts_with(&node_state) || parent_inside || node_state.starts_with(&real) {
        bail!(
            "bundle_resign_source_in_node_state: --source {} is, contains or sits inside the \
             node's own state {}; nothing was written",
            real.display(),
            node_state.display()
        );
    }
    Ok(())
}

/// Re-sign the tree at `source` with the key at `key_path` after checking it
/// against `named`, trusting `base_trust` for the dependency roots.
pub(crate) fn resign_with_trust(
    app_root: &Path,
    source: &Path,
    registry_roots: Vec<PathBuf>,
    key_path: &Path,
    named: &str,
    base_trust: &TrustStore,
) -> Result<ResignOutcome> {
    refuse_node_state_source(app_root, source)?;
    let key = load_named_key(app_root, key_path, named)?;
    let fingerprint = lillux::signature::compute_fingerprint(&key.verifying_key());
    let report = ryeos_core_tools::actions::sign_bundle::run_bundle_sign_with_trust(
        app_root,
        source,
        registry_roots,
        &key,
        base_trust,
    )?;
    if !report.is_total_success() {
        bail!(
            "bundle resign failed for {} of {} item(s)",
            report.failed.len(),
            report.total()
        );
    }
    verify_manifest_signer(source, &key, &fingerprint)?;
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
    if verified.signer_fingerprint != fingerprint {
        bail!(
            "the re-signed manifest is signed by {}",
            verified.signer_fingerprint
        );
    }
    Ok(())
}

pub fn run(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<ResignArgs>(argv, console)? else {
        return Ok(());
    };
    let app_root = ryeos_node::NodeConfig::load_local(args.app_root)?.app_root;
    // Check the source and the key first, so a refusal never reads the node's
    // registry.
    refuse_node_state_source(&app_root, &args.source)?;
    load_named_key(&app_root, &args.signing_key, &args.fingerprint)?;
    let base_trust = ryeos_core_tools::actions::sign_bundle::registry_root_trust(&app_root)?;
    let outcome = resign_with_trust(
        &app_root,
        &args.source,
        args.registry_roots,
        &args.signing_key,
        &args.fingerprint,
        &base_trust,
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

    #[test]
    fn a_key_whose_fingerprint_is_not_the_named_one_is_refused_and_nothing_is_written() {
        let keys = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let app_root = work.path().join("app");
        std::fs::create_dir_all(&app_root).unwrap();
        let (path_b, key_b) = throwaway_key(keys.path(), "b.pem");
        let (_path_c, key_c) = throwaway_key(keys.path(), "c.pem");
        let source = source_tree(work.path());
        let before = snapshot(work.path());

        let error = resign_with_trust(
            &app_root,
            &source,
            Vec::new(),
            &path_b,
            &fingerprint_of(&key_c),
            &TrustStore::empty(),
        )
        .unwrap_err()
        .to_string();

        assert!(
            error.starts_with("signing_key_fingerprint_mismatch"),
            "{error}"
        );
        assert!(error.contains(&fingerprint_of(&key_b)), "{error}");
        assert_eq!(snapshot(work.path()), before, "nothing may be written");
    }

    #[test]
    fn a_source_in_the_nodes_state_is_refused_and_the_app_root_is_unchanged() {
        let keys = tempfile::tempdir().unwrap();
        let app = tempfile::tempdir().unwrap();
        let app_root = app.path().to_path_buf();
        let node_state = app_root.join(".ryeos").join("node");
        std::fs::create_dir_all(node_state.join("identity")).unwrap();
        std::fs::write(node_state.join("identity/public.txt"), b"node").unwrap();
        let (path, key) = throwaway_key(keys.path(), "b.pem");
        let inside = source_tree(&node_state);
        let beside = node_state.join("beside");
        std::fs::create_dir_all(beside.join(ryeos_engine::AI_DIR)).unwrap();
        let before = snapshot(&app_root);

        for source in [inside, beside, node_state.clone(), app_root.clone()] {
            let error = resign_with_trust(
                &app_root,
                &source,
                Vec::new(),
                &path,
                &fingerprint_of(&key),
                &TrustStore::empty(),
            )
            .unwrap_err()
            .to_string();
            assert!(
                error.starts_with("bundle_resign_source_in_node_state"),
                "{}: {error}",
                source.display()
            );
        }
        assert_eq!(snapshot(&app_root), before, "the app root must not change");
    }

    #[test]
    fn the_key_path_meets_the_selected_client_key_rules() {
        let keys = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let app_root = work.path().join("app");
        std::fs::create_dir_all(&app_root).unwrap();
        let (path, key) = throwaway_key(keys.path(), "b.pem");
        let named = fingerprint_of(&key);

        // A relative path is refused.
        let relative = load_named_key(&app_root, Path::new("b.pem"), &named)
            .unwrap_err()
            .to_string();
        assert!(relative.starts_with("client_key_unreadable"), "{relative}");

        // A key inside the node's own state is refused.
        let node_state = app_root.join(".ryeos").join("node");
        std::fs::create_dir_all(&node_state).unwrap();
        let inside = node_state.join("b.pem");
        std::fs::copy(&path, &inside).unwrap();
        let refused = load_named_key(&app_root, &inside, &named)
            .unwrap_err()
            .to_string();
        assert!(refused.starts_with("client_key_unreadable"), "{refused}");

        // A group-readable key is refused.
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        }
        let open = load_named_key(&app_root, &path, &named)
            .unwrap_err()
            .to_string();
        assert!(open.starts_with("client_key_unreadable"), "{open}");

        // A missing key is refused with no fallback to another key.
        let missing = load_named_key(&app_root, &keys.path().join("none.pem"), &named)
            .unwrap_err()
            .to_string();
        assert!(missing.starts_with("client_key_unreadable"), "{missing}");
    }

    #[test]
    fn a_malformed_fingerprint_is_refused() {
        let error = named_fingerprint("abc").unwrap_err().to_string();
        assert!(
            error.starts_with("signing_key_fingerprint_invalid"),
            "{error}"
        );
        let hex = "a".repeat(64);
        assert_eq!(named_fingerprint(&format!("fp:{hex}")).unwrap(), hex);
    }
}
