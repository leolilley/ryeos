//! Re-issue a node's bundle registrations at the `.ryeos` root.
//!
//! A node whose control directory was renamed from `.ai` to `.ryeos` by hand
//! still holds node-signed registrations whose `path` points into the old
//! directory, so it does not boot. This re-signs each registration with the
//! node's own key and changes one thing: the leading `<app root>/.ai/` of its
//! `path` becomes `<app root>/.ryeos/`. Every other field is copied as it was,
//! so a field a later row adds survives. It admits nothing: the bundle at the
//! new path is judged at load by the shared admission scan, exactly as before.
//! Nothing outside the registration files is written, so no object, chain,
//! projection or history changes.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ryeos_engine::control_directory::{ControlDirectories, SUPERSEDED_CONTROL_DIR};
use ryeos_engine::trust::TrustStore;
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_node_runtime::node_config_source::{scan_yaml_files, verify_and_parse};
use serde::Serialize;
use serde_json::Value;

use crate::init::reissue_completion::RECEIPT_SUCCESSOR_KEY;
use crate::offline_operation::table::{HandlerContext, Prepared};

/// The `.ai` directory is still the only control directory.
pub const CONTROL_DIRECTORY_NOT_RENAMED: &str = "control_directory_not_renamed";
/// A registration's `path` is not under the node's old control directory.
pub const REGISTRATION_PATH_NOT_UNDER_OLD_ROOT: &str = "registration_path_not_under_old_root";
/// A registration is not signed by the node's own key.
pub const REGISTRATION_NOT_NODE_SIGNED: &str = "registration_not_node_signed";
/// The re-issued path does not name a directory.
pub const REGISTRATION_NEW_PATH_MISSING: &str = "registration_new_path_missing";

/// What a run did (or, for a plan, would do).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RegistrationReissue {
    /// Registrations re-issued, by bundle file name.
    pub reissued: Vec<String>,
    /// Registrations whose path was already under the new root.
    pub already_current: Vec<String>,
}

fn refusal(code: &str, detail: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("{code}: {detail}")
}

struct Planned {
    file: PathBuf,
    name: String,
    signed: Option<String>,
}

/// Plan, and unless `dry_run` write, the re-issue. Every registration is
/// checked before any is written, so a refusal changes nothing. This is the
/// form for a node with no init completion; an initialized node's operation
/// goes through [`prepare`] and [`effect`], which also advance the completion.
pub fn reissue_bundle_registrations(
    app_root: &Path,
    node: &NodeIdentity,
    dry_run: bool,
) -> Result<RegistrationReissue> {
    let trust = TrustStore::load_node_registry(app_root)
        .context("load the node's trust registry to read its registrations")?;
    reissue_with_trust(app_root, node, &trust, dry_run)
}

fn reissue_with_trust(
    app_root: &Path,
    node: &NodeIdentity,
    trust: &TrustStore,
    dry_run: bool,
) -> Result<RegistrationReissue> {
    let planned = plan(app_root, node, trust, &lillux::time::iso8601_now())?;
    if !dry_run {
        write_planned(&planned)?;
    }
    Ok(report_of(&planned))
}

/// Verify every registration and decide what each becomes. `signed_at` is the
/// time the new signatures carry: the operation passes its request's issue
/// time, so the same request always plans the same bytes.
fn plan(
    app_root: &Path,
    node: &NodeIdentity,
    trust: &TrustStore,
    signed_at: &str,
) -> Result<Vec<Planned>> {
    let observed = ControlDirectories::observe(app_root);
    if observed.superseded && !observed.current {
        return Err(refusal(
            CONTROL_DIRECTORY_NOT_RENAMED,
            format!(
                "{} holds {SUPERSEDED_CONTROL_DIR}/ and no {}/; rename {SUPERSEDED_CONTROL_DIR}/ to {}/ first",
                app_root.display(),
                ryeos_engine::AI_DIR,
                ryeos_engine::AI_DIR,
            ),
        ));
    }
    let node_dir = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("bundles");
    let root = std::fs::canonicalize(app_root)
        .with_context(|| format!("resolve the app root {}", app_root.display()))?;
    let old_roots = [
        app_root.join(SUPERSEDED_CONTROL_DIR),
        root.join(SUPERSEDED_CONTROL_DIR),
    ];
    let new_root = root.join(ryeos_engine::AI_DIR);
    let files = scan_yaml_files(&node_dir, false)
        .with_context(|| format!("read the registrations under {}", node_dir.display()))?;
    let mut planned = Vec::new();
    for file in files {
        let path = file.path().to_path_buf();
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let verified = verify_and_parse(&file, &node_dir, "bundles", trust)
            .with_context(|| format!("verify the registration {name}"))?;
        ryeos_engine::trust::require_document_signer(
            verified.path(),
            verified.signer_fingerprint(),
            node.fingerprint(),
            "node",
            "re-issue is for the node's own registrations only",
        )
        .map_err(|error| refusal(REGISTRATION_NOT_NODE_SIGNED, format!("{error:#}")))?;
        let mut body: Value = verified.body().clone();
        let current = body
            .get("path")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .ok_or_else(|| {
                refusal(
                    REGISTRATION_PATH_NOT_UNDER_OLD_ROOT,
                    format!("{name} has no path"),
                )
            })?;
        if current.starts_with(&new_root) {
            planned.push(Planned {
                file: path,
                name,
                signed: None,
            });
            continue;
        }
        let relative = old_roots
            .iter()
            .find_map(|old| current.strip_prefix(old).ok())
            .ok_or_else(|| {
                refusal(
                    REGISTRATION_PATH_NOT_UNDER_OLD_ROOT,
                    format!(
                        "{name} names {}, which is not under {}",
                        current.display(),
                        old_roots[0].display()
                    ),
                )
            })?;
        let moved = new_root.join(relative);
        // A shape check only: the bundle is judged at load, not here.
        if !moved.is_dir() {
            return Err(refusal(
                REGISTRATION_NEW_PATH_MISSING,
                format!("{name}: {} is not a directory", moved.display()),
            ));
        }
        let moved_text = moved.to_str().ok_or_else(|| {
            refusal(
                REGISTRATION_NEW_PATH_MISSING,
                format!("{name}: path is not UTF-8"),
            )
        })?;
        body["path"] = Value::String(moved_text.to_owned());
        let yaml = serde_yaml::to_string(&body)?;
        let signed =
            lillux::signature::sign_content_at(&yaml, node.signing_key(), "#", None, signed_at);
        planned.push(Planned {
            file: path,
            name,
            signed: Some(signed),
        });
    }
    Ok(planned)
}

fn report_of(planned: &[Planned]) -> RegistrationReissue {
    let mut report = RegistrationReissue::default();
    for item in planned {
        match item.signed {
            Some(_) => report.reissued.push(item.name.clone()),
            None => report.already_current.push(item.name.clone()),
        }
    }
    report
}

fn write_planned(planned: &[Planned]) -> Result<()> {
    for item in planned {
        if let Some(signed) = &item.signed {
            lillux::atomic_write_private(&item.file, signed.as_bytes())
                .with_context(|| format!("write the registration {}", item.name))?;
        }
    }
    Ok(())
}

fn plan_for(ctx: &HandlerContext<'_>) -> Result<Vec<Planned>> {
    let trust = TrustStore::load_node_registry(ctx.app_root)
        .context("load the node's trust registry to read its registrations")?;
    plan(ctx.app_root, ctx.node, &trust, &ctx.request.issued_at)
}

/// The registration digests once the plan is written: the files as they are,
/// with each planned file as it will be.
fn digests_after(
    app_root: &Path,
    planned: &[Planned],
) -> Result<std::collections::BTreeMap<String, String>> {
    let mut digests = crate::init::registration_digests(app_root)?;
    for item in planned {
        if let Some(signed) = &item.signed {
            let name = item
                .file
                .file_stem()
                .and_then(|stem| stem.to_str())
                .context("a registration file name is not UTF-8")?;
            digests.insert(name.to_owned(), lillux::sha256_hex(signed.as_bytes()));
        }
    }
    Ok(digests)
}

/// The successor completion this request would write, or none when the node
/// has no completion or the registrations already are what its head pins.
fn successor_of(
    ctx: &HandlerContext<'_>,
    planned: &[Planned],
) -> Result<Option<crate::init::ProspectiveInitCompletion>> {
    let digests = digests_after(ctx.app_root, planned)?;
    let signer = crate::offline_operation::bundle_set_update_op::signer_proof(ctx)?;
    crate::init::reissue_completion::prepare_reissue_completion(
        ctx.app_root,
        ctx.node.signing_key(),
        ctx.signed,
        digests,
        signer,
    )
}

/// The receipt-first half: verify every registration, build the successor
/// completion the re-issue leaves, and name its digest in the receipt.
pub(crate) fn prepare(ctx: &HandlerContext<'_>) -> Result<Prepared> {
    let planned = plan_for(ctx)?;
    // The receipt carries what the run will report, so a caller that reads
    // the receipt's result sees the same answer the effect returns.
    let mut result = serde_json::to_value(report_of(&planned))?;
    let signer_public_key = match successor_of(ctx, &planned)? {
        Some(successor) => {
            result[RECEIPT_SUCCESSOR_KEY] = Value::String(successor.document_hash);
            // A receipt that names a successor records the signer's key, so a
            // reader verifies the request without the signer's grant.
            Some(crate::offline_operation::bundle_set_update_op::signer_proof(ctx)?.public_key)
        }
        None => None,
    };
    Ok(Prepared {
        discarded_grant_digests: Vec::new(),
        receipt_result: Some(result),
        signer_public_key,
    })
}

/// The effect: stage the successor as an unpublished link, re-sign the
/// registrations, then publish the link as the head. A kill at any step is
/// finished by a rerun, which plans the same bytes and finds the same
/// successor.
pub(crate) fn effect(ctx: &HandlerContext<'_>) -> Result<Value> {
    let receipt = ctx
        .receipt
        .context("a receipt-first effect runs after its receipt")?;
    let named = receipt
        .body
        .result
        .get(RECEIPT_SUCCESSOR_KEY)
        .and_then(Value::as_str)
        .map(str::to_owned);
    let planned = plan_for(ctx)?;
    let report = report_of(&planned);
    if let Some(named) = &named {
        if crate::init::reissue_completion::head_digest(ctx.app_root)?.as_deref()
            != Some(named.as_str())
        {
            let successor = successor_of(ctx, &planned)?
                .context("the registrations already match the completion the receipt succeeds")?;
            anyhow::ensure!(
                &successor.document_hash == named,
                "the successor this re-issue builds is not the one its receipt names"
            );
            crate::init::reissue_completion::stage_reissue_successor(ctx.app_root, &successor)?;
            write_planned(&planned)?;
            crate::init::reissue_completion::publish_reissue_successor(ctx.app_root, &successor)?;
        }
    } else {
        write_planned(&planned)?;
    }
    let mut result = serde_json::to_value(report)?;
    if let Some(named) = named {
        result[RECEIPT_SUCCESSOR_KEY] = Value::String(named);
    }
    Ok(result)
}

#[cfg(test)]
#[path = "registrations_reissue_tests.rs"]
mod tests;
