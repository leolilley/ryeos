//! Bundle batch signer — maintainer-only, explicit roots, no ambient state.
//!
//! Signs every signable item in a bundle source tree using the provided
//! author key. Validates metadata anchoring for every item before signing.
//!
//! This is NOT the operator-side `ryeos-core-tools` (which uses the user key and
//! resolves through the engine space). This is the bundle
//! authoring path: explicit `--source`, explicit `--registry-root`,
//! explicit `--key`. No ambient machine state.
//!
//! Usage:
//! ```text
//! ryeos publish sign-items \
//!     --source <bundle-root>        \
//!     --registry-root <signed-core> \
//!     --key <author.pem>
//! ```

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use ryeos_engine::kind_registry::{KindRegistry, validate_metadata_anchoring};
use std::sync::Arc;

use ryeos_engine::AI_DIR;
use ryeos_engine::handlers::HandlerRegistry;
use ryeos_engine::parsers::{ParserDispatcher, ParserRegistry};
use ryeos_engine::trust::{SignerScope, TrustStore};

/// Report returned by [`sign_bundle_items`].
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignBundleReport {
    /// Items already valid and left untouched.
    pub validated: Vec<ItemOutcome>,
    /// Items (re-)signed because unsigned, invalid, wrong signer, or content changed.
    pub signed: Vec<ItemOutcome>,
    pub failed: Vec<ItemOutcome>,
    /// Authoring warnings that require action (e.g. a cap-minting item whose
    /// effective bundle id diverges from the bundle's, which the daemon would
    /// reject at runtime). Empty on a clean tree. Populated by the publish
    /// path, not the signer loop itself.
    #[serde(default)]
    pub warnings: Vec<ItemWarning>,
    /// Informational notes that need no action (e.g. an inert cross-namespace
    /// item such as a project-first config shadow). Surfaced, never
    /// error-escalated. Populated by the publish path.
    #[serde(default)]
    pub notes: Vec<ItemWarning>,
}

impl SignBundleReport {
    pub fn is_total_success(&self) -> bool {
        self.failed.is_empty()
    }

    pub fn total(&self) -> usize {
        self.validated.len() + self.signed.len() + self.failed.len()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemOutcome {
    pub item_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// True when the item declares manifest-backed runtime-authority
    /// requirements (`requires.capabilities.manifest.runtime_authority`) and so
    /// participates in daemon cap minting. Drives namespace-lint precision:
    /// only such items make a namespace divergence actionable, because only
    /// they can mint caps under the wrong effective bundle id.
    #[serde(default)]
    pub declares_runtime_authority: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemWarning {
    pub item_ref: String,
    pub message: String,
}

/// Sign every signable item in the bundle at `source` using `signing_key`.
///
/// `registry_roots` provide the kind schemas and parser tools for validation.
/// When signing core's own items, pass the core bundle itself (after its kind
/// schemas are bootstrap-signed). For bundles with transitive dependencies,
/// pass every dependency root in dependency order.
pub fn sign_bundle_items(
    source: &Path,
    registry_roots: &[PathBuf],
    signing_key: &lillux::crypto::SigningKey,
) -> Result<SignBundleReport> {
    sign_bundle_items_with_trust(source, registry_roots, signing_key, None)
}

/// Sign every signable item in the bundle at `source` using `signing_key`,
/// while also trusting registry/dependency signer keys from `base_trust_store`.
///
/// This is intended for descriptor-driven offline authoring services, where
/// kind schemas and parser descriptors come from already-installed bundles
/// signed by the platform publisher, while source items are signed by the
/// current user key.
pub fn sign_bundle_items_with_trust(
    source: &Path,
    registry_roots: &[PathBuf],
    signing_key: &lillux::crypto::SigningKey,
    base_trust_store: Option<&TrustStore>,
) -> Result<SignBundleReport> {
    sign_bundle_generation(
        source,
        registry_roots,
        signing_key,
        base_trust_store,
        false,
        None,
    )
}

/// Rebuild binary CAS metadata and sign every item as one atomic bundle
/// generation. This is the public `bundle sign` workflow: neither the rebuilt
/// refs nor a subset of new signatures becomes visible if any signing step
/// fails.
pub fn rebuild_and_sign_bundle_items_with_trust(
    source: &Path,
    registry_roots: &[PathBuf],
    signing_key: &lillux::crypto::SigningKey,
    base_trust_store: Option<&TrustStore>,
) -> Result<SignBundleReport> {
    sign_bundle_generation(
        source,
        registry_roots,
        signing_key,
        base_trust_store,
        true,
        None,
    )
}

/// Every signature a bundle-signing invocation can make with the publisher or
/// operator key, enumerated from the tree before anything is signed: each
/// regular file under `.ryeos` (kind items, schemas, manifests and the files
/// of source units), a sidecar for every binary under `bin/<triple>/`, the
/// executor manifest ref, the picture manifest ref when the bundle has
/// pictures, and the `extra` names the caller adds (a generated manifest, a
/// trust document). The binaries, the CAS (`objects`), the picture blobs and
/// the ref outputs are not themselves signed items and are not listed. A file
/// that is already validly signed is not signed again, so this is the most the
/// invocation can sign, never fewer than it does.
pub fn bundle_signing_targets(source: &Path, extra: &[&str]) -> Result<Vec<String>> {
    let ai_root = source.join(AI_DIR);
    let mut targets = std::collections::BTreeSet::new();
    collect_bundle_targets(&ai_root, Path::new(""), &mut targets)?;
    targets.insert("refs/bundles/manifest".to_owned());
    if ai_root.join("pictures").is_dir() {
        targets.insert("refs/bundles/pictures".to_owned());
    }
    targets.extend(extra.iter().map(|name| (*name).to_owned()));
    Ok(targets.into_iter().collect())
}

fn collect_bundle_targets(
    ai_root: &Path,
    relative: &Path,
    out: &mut std::collections::BTreeSet<String>,
) -> Result<()> {
    let directory = ai_root.join(relative);
    for entry in
        std::fs::read_dir(&directory).with_context(|| format!("list {}", directory.display()))?
    {
        let entry = entry.with_context(|| format!("list {}", directory.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let child = relative.join(&name);
        let file_type = entry
            .file_type()
            .with_context(|| format!("inspect {}", entry.path().display()))?;
        if file_type.is_dir() {
            if relative.as_os_str().is_empty()
                && matches!(name.as_str(), "objects" | "refs" | "pictures")
            {
                continue;
            }
            collect_bundle_targets(ai_root, &child, out)?;
        } else if file_type.is_file() {
            let in_bin = child.starts_with("bin") && child.components().count() == 3;
            if in_bin {
                if !name.ends_with(".item_source.json") {
                    out.insert(format!("{}.item_source.json", child.to_string_lossy()));
                }
            } else {
                out.insert(child.to_string_lossy().into_owned());
            }
        }
    }
    Ok(())
}

/// Base trust for verifying a bundle's registry dependency roots.
///
/// Publishing and signing also run outside any node (a build host, CI): a root
/// with no node public identity at all is not a node, so it contributes no
/// signers and only the publishing key itself is trusted. A root that is a
/// node must load its signer registry, and any failure there is an error.
pub fn registry_root_trust(app_root: &Path) -> anyhow::Result<ryeos_engine::trust::TrustStore> {
    let identity = ryeos_engine::trust::node_public_identity_path(app_root);
    match std::fs::symlink_metadata(&identity) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(ryeos_engine::trust::TrustStore::empty())
        }
        _ => ryeos_engine::trust::TrustStore::load_node_registry(app_root)
            .context("load trust store for registry roots"),
    }
}

/// Registry roots a bundle operation resolves against: the explicit roots when
/// given, else the node's installed bundle graph.
pub fn bundle_verify_dependency_roots(
    source_path: &Path,
    registry_roots: Vec<PathBuf>,
    app_root: &Path,
) -> anyhow::Result<Vec<PathBuf>> {
    let mut dependency_roots: Vec<PathBuf> = Vec::new();
    if !registry_roots.is_empty() {
        for root in registry_roots {
            let root = std::fs::canonicalize(&root)
                .with_context(|| format!("resolve registry root {}", root.display()))?;
            if root != source_path && !dependency_roots.iter().any(|seen| seen == &root) {
                dependency_roots.push(root);
            }
        }
    } else {
        // Only the installed-bundle fallback needs the source's name. Reading
        // it here, not up front, lets a caller that names its registry roots
        // reach its own manifest check, which reports an unparseable source
        // manifest as a finding instead of this resolver aborting first.
        let source_name = source_bundle_name(source_path)?;
        let trust_store = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
            .context("bundle verify: load node trust store")?;
        let (registrations, _skipped) =
            ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
                app_root,
                trust_store: &trust_store,
            }
            .load_bundle_section_reporting_skipped()
            .context("bundle verify: load installed bundle registrations")?;
        // The dependency set install would plan with: the audited
        // registrations, each bundle's manifest checked by the same planner
        // step, so verify answers what install would.
        let registrations: Vec<_> = registrations
            .into_iter()
            .filter(|r| r.path != source_path && Some(&r.name) != source_name.as_ref())
            .map(|r| ryeos_bundle::installed::RegisteredBundle {
                name: r.name,
                registration_path: r.source_file,
                bundle_root: r.path,
            })
            .collect();
        let installed =
            ryeos_bundle::installed::plan_inputs_from_registrations(&registrations, &trust_store)
                .context("bundle verify: load verified installed bundle graph")?;
        dependency_roots.extend(
            installed
                .into_iter()
                .map(|input| input.source.root_path().clone()),
        );
    }
    Ok(dependency_roots)
}

pub fn canonical_bundle_source(root: &Path) -> anyhow::Result<PathBuf> {
    let canonical = std::fs::canonicalize(root)
        .with_context(|| format!("resolve bundle source path {}", root.display()))?;
    let ai_dir = canonical.join(ryeos_engine::AI_DIR);
    if !ai_dir.is_dir() {
        anyhow::bail!(
            "bundle source {} has no {} directory",
            canonical.display(),
            ryeos_engine::AI_DIR
        );
    }
    Ok(canonical)
}

/// [`run_bundle_sign`] over a tree the person consented to as
/// `consented` ([`bundle_signing_targets`]): the generation is refused before
/// anything is signed when the tree no longer enumerates to that list.
pub fn run_bundle_sign_consented(
    app_root: &Path,
    source: &Path,
    registry_roots: Vec<PathBuf>,
    signing_key: &lillux::crypto::SigningKey,
    consented: &[String],
) -> Result<SignBundleReport> {
    let trust_store = registry_root_trust(app_root)?;
    run_bundle_sign_consented_with_trust(
        app_root,
        source,
        registry_roots,
        signing_key,
        consented,
        &trust_store,
    )
}

/// [`run_bundle_sign_consented`] with the dependency trust given by the caller
/// instead of read from the app root.
pub fn run_bundle_sign_consented_with_trust(
    app_root: &Path,
    source: &Path,
    registry_roots: Vec<PathBuf>,
    signing_key: &lillux::crypto::SigningKey,
    consented: &[String],
    base_trust: &TrustStore,
) -> Result<SignBundleReport> {
    let source_path = canonical_bundle_source(source)?;
    let dependency_roots = bundle_verify_dependency_roots(&source_path, registry_roots, app_root)?;
    sign_bundle_generation(
        &source_path,
        &dependency_roots,
        signing_key,
        Some(base_trust),
        true,
        Some(consented),
    )
    .context("bundle sign failed")
}

/// The `bundle sign` workflow, run by the operator's own CLI process with the
/// key that process selected: rebuild binary manifests and sign every item of
/// the bundle at `source` as one atomic generation. The key is a parameter and
/// is never read from a path here.
pub fn run_bundle_sign(
    app_root: &Path,
    source: &Path,
    registry_roots: Vec<PathBuf>,
    signing_key: &lillux::crypto::SigningKey,
) -> Result<SignBundleReport> {
    let trust_store = registry_root_trust(app_root)?;
    run_bundle_sign_with_trust(app_root, source, registry_roots, signing_key, &trust_store)
}

/// [`run_bundle_sign`] with the dependency trust given by the caller instead of
/// read from the app root. Everything else, including that the key is a
/// parameter, is the same.
pub fn run_bundle_sign_with_trust(
    app_root: &Path,
    source: &Path,
    registry_roots: Vec<PathBuf>,
    signing_key: &lillux::crypto::SigningKey,
    base_trust: &TrustStore,
) -> Result<SignBundleReport> {
    let source_path = canonical_bundle_source(source)?;
    let dependency_roots = bundle_verify_dependency_roots(&source_path, registry_roots, app_root)?;
    rebuild_and_sign_bundle_items_with_trust(
        &source_path,
        &dependency_roots,
        signing_key,
        Some(base_trust),
    )
    .context("bundle sign failed")
}

fn sign_bundle_generation(
    source: &Path,
    registry_roots: &[PathBuf],
    signing_key: &lillux::crypto::SigningKey,
    base_trust_store: Option<&TrustStore>,
    rebuild_binary_manifest: bool,
    consented: Option<&[String]>,
) -> Result<SignBundleReport> {
    let live_root = source.to_path_buf();
    super::publisher_transaction::with_staged_bundle_generation(source, |staging| {
        if let Some(consented) = consented {
            // The person consented to this exact list; a file added or
            // removed since then changes what would be signed, so nothing is.
            let current = bundle_signing_targets(staging, &[])?;
            if current != consented {
                bail!(
                    "item_signing_tree_changed: the bundle changed after the signing consent \
                     ({} item(s) consented, {} now); nothing was signed",
                    consented.len(),
                    current.len()
                );
            }
        }
        let staged_registry_roots = super::publisher_transaction::roots_for_staged_generation(
            &live_root,
            staging,
            registry_roots,
        );
        if rebuild_binary_manifest && staging.join(AI_DIR).join("bin").is_dir() {
            super::build_bundle::rebuild_bundle_manifest_in_place(staging, signing_key)
                .context("rebuild source bundle binary manifest")?;
        }

        let mut report = sign_bundle_items_with_trust_in_place(
            staging,
            &staged_registry_roots,
            signing_key,
            base_trust_store,
        )?;
        remap_report_errors(&mut report, staging, &live_root);
        if !report.is_total_success() {
            let failures = report
                .failed
                .iter()
                .map(|outcome| match &outcome.error {
                    Some(error) => format!("{}: {error}", outcome.item_ref),
                    None => outcome.item_ref.clone(),
                })
                .collect::<Vec<_>>()
                .join("; ");
            bail!(
                "bundle sign failed for {} of {} item(s): {}",
                report.failed.len(),
                report.total(),
                failures
            );
        }
        Ok(report)
    })
}

fn remap_report_errors(report: &mut SignBundleReport, staging: &Path, live_root: &Path) {
    let staged = staging.to_string_lossy();
    let live = live_root.to_string_lossy();
    for outcome in report
        .validated
        .iter_mut()
        .chain(report.signed.iter_mut())
        .chain(report.failed.iter_mut())
    {
        if let Some(error) = &mut outcome.error {
            *error = error.replace(staged.as_ref(), live.as_ref());
        }
    }
}

/// Sign items directly in a caller-owned private generation.
pub(super) fn sign_bundle_items_with_trust_in_place(
    source: &Path,
    registry_roots: &[PathBuf],
    signing_key: &lillux::crypto::SigningKey,
    base_trust_store: Option<&TrustStore>,
) -> Result<SignBundleReport> {
    let bundle_name = read_bundle_source_name(source)?;
    let verifying_key = signing_key.verifying_key();

    // 1. Build a TrustStore seeded with the author's key plus any
    //    caller-provided registry/dependency trust.
    let trust_store = base_trust_store
        .cloned()
        .unwrap_or_else(TrustStore::empty)
        .with_added_signer(&verifying_key, "author", SignerScope::everywhere())
        .context("build signing trust store")?;

    // 2. Load KindRegistry from registry_roots AND source bundle's own kind
    //    schemas. Registry roots provide base/dependency kinds (core, standard,
    //    etc.); the source bundle may provide additional kinds.
    let mut schema_roots = Vec::new();
    for registry_root in registry_roots {
        let registry_schema_root = registry_root
            .join(AI_DIR)
            .join(ryeos_engine::KIND_SCHEMAS_DIR);
        if registry_schema_root.is_dir() {
            schema_roots.push(registry_schema_root);
        }
    }
    let source_schema_root = source.join(AI_DIR).join(ryeos_engine::KIND_SCHEMAS_DIR);
    if source_schema_root.is_dir() {
        schema_roots.push(source_schema_root);
    }
    if schema_roots.is_empty() {
        bail!("no kind schemas found in registry root or source bundle");
    }
    let kinds =
        KindRegistry::load_base(&schema_roots, &trust_store).context("load kind schemas")?;

    // 3. Build ParserDispatcher from registry_roots AND source bundle.
    //    Requires: kind schemas AND parser tool YAMLs must already be signed
    //    (done by the bootstrap_sign_core_kind_schemas example, which signs
    //    both kind schemas and parser descriptors in one pass).
    let mut parser_roots = registry_roots.to_vec();
    if !parser_roots.iter().any(|root| root == source) {
        parser_roots.push(source.to_path_buf());
    }
    let (parser_tools, _dups) = ParserRegistry::load_base(&parser_roots, &trust_store, &kinds)
        .context("load parser tools")?;
    let mut handler_roots: Vec<(PathBuf, ryeos_engine::resolution::TrustClass)> = registry_roots
        .iter()
        .cloned()
        .map(|root| (root, ryeos_engine::resolution::TrustClass::TrustedBundle))
        .collect();
    if !registry_roots.iter().any(|root| root == source) {
        handler_roots.push((
            source.to_path_buf(),
            ryeos_engine::resolution::TrustClass::TrustedBundle,
        ));
    }
    let handlers = HandlerRegistry::load_base_for_authoring(&handler_roots, &trust_store)
        .context("load handler descriptors")?;
    let parser_dispatcher = ParserDispatcher::new(parser_tools, Arc::new(handlers));

    // 4. Walk every kind's directory under source/.ryeos/<kind_dir>/
    let ai_dir = source.join(AI_DIR);
    if !ai_dir.is_dir() {
        bail!("source has no .ryeos/ directory at {}", ai_dir.display());
    }

    let mut report = SignBundleReport {
        validated: Vec::new(),
        signed: Vec::new(),
        failed: Vec::new(),
        warnings: Vec::new(),
        notes: Vec::new(),
    };
    let mut pending_source_units = Vec::new();

    let mut kind_names: Vec<String> = kinds.kinds().map(str::to_owned).collect();
    kind_names.sort();

    for kind_name in kind_names {
        let kind_schema = match kinds.get(&kind_name) {
            Some(s) => s,
            None => continue,
        };
        let kind_dir = ai_dir.join(&kind_schema.directory);
        if !kind_dir.is_dir() {
            continue;
        }

        let kind_authority = lillux::PinnedDirectory::open(&kind_dir)?
            .ok_or_else(|| anyhow::anyhow!("bundle kind directory disappeared"))?;
        let mut files: Vec<PathBuf> = Vec::new();
        kind_authority.visit_regular_files_bounded(
            lillux::DirectoryTraversalBudget::new(1_000_000, 128),
            |_relative, _is_directory| Ok(false),
            |relative, _file| {
                files.push(kind_dir.join(relative));
                Ok(())
            },
        )?;
        files.sort();

        for file_path in files {
            // Bundle-owned declarative node configuration is authoring source
            // and must be signed by this publisher. Only secret key material is
            // excluded here; project/operator signing applies the broader
            // node-runtime ownership policy at its separate boundary.
            if crate::actions::runtime_owned::is_never_signable_secret_file(&file_path, &ai_dir) {
                continue;
            }

            let ext = file_path.extension().and_then(|e| e.to_str()).unwrap_or("");

            if kind_schema.spec_for(&format!(".{ext}")).is_none() {
                continue;
            }
            if file_path
                .strip_prefix(&kind_dir)
                .is_ok_and(|relative| kind_schema.excludes_relative_path(relative))
            {
                continue;
            }

            let bare_id = derive_bare_id(&file_path, &kind_dir, kind_schema);
            let display_ref = format!("{}:{bare_id}", kind_name);

            match sign_one_item(
                &file_path,
                kind_schema,
                &ai_dir,
                &parser_dispatcher,
                signing_key,
                &bundle_name,
            ) {
                Ok(info) => {
                    let outcome = ItemOutcome {
                        item_ref: display_ref,
                        error: None,
                        declares_runtime_authority: info.declares_runtime_authority,
                    };
                    if let Some(executor_id) = info.executor_id {
                        pending_source_units.push(PendingSourceUnit {
                            item_ref: outcome.item_ref.clone(),
                            file_path: file_path.clone(),
                            kind_name: kind_name.clone(),
                            executor_id,
                            expected_source_digest: info.resulting_content_digest.clone(),
                        });
                    }
                    match info.result {
                        SignResult::Unchanged => report.validated.push(outcome),
                        SignResult::Signed => report.signed.push(outcome),
                    }
                }
                Err(e) => report.failed.push(ItemOutcome {
                    item_ref: display_ref,
                    error: Some(format!("{e:#}")),
                    declares_runtime_authority: false,
                }),
            }
        }
    }

    sign_bundle_source_units(
        source,
        registry_roots,
        &kinds,
        &parser_dispatcher,
        &trust_store,
        signing_key,
        &pending_source_units,
        &mut report,
    )?;

    // Loud pipeline: a populated item directory with no registered kind would
    // otherwise be skipped above with only a TRACE line. Fail before returning
    // an incomplete report.
    check_all_item_dirs_covered(&ai_dir, &kinds)?;

    report.validated.sort_by(|a, b| a.item_ref.cmp(&b.item_ref));
    report.signed.sort_by(|a, b| a.item_ref.cmp(&b.item_ref));
    report.failed.sort_by(|a, b| a.item_ref.cmp(&b.item_ref));

    Ok(report)
}

/// The bundle name a source tree's manifest declares, or `None` when the
/// tree has no source manifest.
pub fn source_bundle_name(source_path: &Path) -> anyhow::Result<Option<String>> {
    let source_manifest = source_path
        .join(ryeos_engine::AI_DIR)
        .join("manifest.source.yaml");
    if !source_manifest.exists() {
        return Ok(None);
    }

    let raw = std::fs::read_to_string(&source_manifest)
        .with_context(|| format!("read manifest source {}", source_manifest.display()))?;
    let source: ryeos_bundle::manifest::BundleManifestSource = serde_yaml::from_str(&raw)
        .with_context(|| format!("parse manifest source {}", source_manifest.display()))?;
    Ok(Some(source.name))
}

fn read_bundle_source_name(source: &Path) -> Result<String> {
    let path = source.join(AI_DIR).join("manifest.source.yaml");
    let bytes = lillux::read_regular_file_bounded_no_follow(&path, 1024 * 1024)
        .with_context(|| format!("read {}", path.display()))?;
    let manifest: ryeos_bundle::manifest::BundleManifestSource =
        serde_yaml::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
    ryeos_engine::protocol_vocabulary::validate_bundle_name(&manifest.name)?;
    Ok(manifest.name)
}

fn sign_bundle_source_units(
    source: &Path,
    registry_roots: &[PathBuf],
    kinds: &KindRegistry,
    parsers: &ParserDispatcher,
    trust_store: &TrustStore,
    signing_key: &lillux::crypto::SigningKey,
    pending: &[PendingSourceUnit],
    report: &mut SignBundleReport,
) -> Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let roots = bundle_authoring_resolution_roots(source, registry_roots)?;
    let configured_ignore =
        ryeos_state::ignore::IgnoreMatcher::from_config(&ryeos_state::ignore::IgnoreConfig {
            // Bundle authoring is node-independent. Signing the complete
            // durable-capture-safe unit covers every configured ignored
            // subset a consuming node may later admit.
            patterns: Vec::new(),
        })?;

    for unit in pending {
        let kind_schema = kinds
            .get(&unit.kind_name)
            .ok_or_else(|| anyhow::anyhow!("source-unit kind disappeared after signing"))?;
        let is_owner_signed_namespace = kind_schema
            .execution()
            .and_then(|execution| execution.source_closure.as_ref())
            .is_some_and(|contract| {
                matches!(
                    (&contract.location, contract.testimony),
                    (
                        ryeos_engine::kind_registry::SourceClosureLocationDecl::ItemNamespace,
                        ryeos_engine::kind_registry::SourceClosureTestimonyDecl::OwnerSignedFiles
                    )
                )
            });
        if !is_owner_signed_namespace {
            continue;
        }

        let result = (|| -> Result<Option<super::source_unit_sign::SourceUnitSignResult>> {
            super::sign::require_exact_signed_source_owner(
                &unit.file_path,
                &unit.expected_source_digest,
            )?;
            let policy = ryeos_engine::launch::plan_builder::resolve_executor_source_policy(
                &unit.executor_id,
                &unit.file_path,
                &unit.kind_name,
                kinds,
                parsers,
                &roots,
                trust_store,
                trust_store,
                None,
            )?;
            let signed = super::source_unit_sign::sign_owner_signed_source_unit(
                source,
                &unit.item_ref,
                &unit.kind_name,
                kind_schema,
                &unit.expected_source_digest,
                &configured_ignore,
                policy.as_ref().map(|projection| &projection.policy),
                signing_key,
            )?;
            let current = ryeos_engine::launch::plan_builder::resolve_executor_source_policy(
                &unit.executor_id,
                &unit.file_path,
                &unit.kind_name,
                kinds,
                parsers,
                &roots,
                trust_store,
                trust_store,
                None,
            )?;
            if current != policy {
                bail!("executor source authority changed during source unit publication");
            }
            Ok(signed)
        })();

        match result {
            Ok(Some(source_unit)) if source_unit.changed_files != 0 => {
                mark_bundle_item_source_signed(report, &unit.item_ref)?;
            }
            Ok(_) => {}
            Err(error) => mark_bundle_item_source_failed(report, &unit.item_ref, error)?,
        }
    }
    Ok(())
}

fn bundle_authoring_resolution_roots(
    source: &Path,
    registry_roots: &[PathBuf],
) -> Result<ryeos_engine::item_resolution::ResolutionRoots> {
    let mut registered = Vec::new();
    let mut names = std::collections::BTreeMap::new();
    for root in std::iter::once(source).chain(registry_roots.iter().map(PathBuf::as_path)) {
        let canonical_root = std::fs::canonicalize(root)
            .with_context(|| format!("resolve bundle authoring root {}", root.display()))?;
        if registered.iter().any(
            |entry: &ryeos_engine::item_resolution::RegisteredBundleRoot| {
                entry.canonical_root == canonical_root
            },
        ) {
            continue;
        }
        let name = read_bundle_source_name(&canonical_root)?;
        if let Some(existing) = names.insert(name.clone(), canonical_root.clone()) {
            bail!(
                "bundle authoring roots contain duplicate identity `{name}` at {} and {}",
                existing.display(),
                canonical_root.display()
            );
        }
        registered.push(ryeos_engine::item_resolution::RegisteredBundleRoot {
            owned_namespaces: Vec::new(),
            name,
            canonical_root,
        });
    }
    Ok(
        ryeos_engine::item_resolution::ResolutionRoots::from_registered(
            None,
            &registered,
            ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
            ),
        ),
    )
}

fn mark_bundle_item_source_signed(report: &mut SignBundleReport, item_ref: &str) -> Result<()> {
    if report
        .signed
        .iter()
        .any(|outcome| outcome.item_ref == item_ref)
    {
        return Ok(());
    }
    let position = report
        .validated
        .iter()
        .position(|outcome| outcome.item_ref == item_ref)
        .ok_or_else(|| anyhow::anyhow!("source-unit owner is absent from its signing report"))?;
    report.signed.push(report.validated.remove(position));
    Ok(())
}

fn mark_bundle_item_source_failed(
    report: &mut SignBundleReport,
    item_ref: &str,
    error: anyhow::Error,
) -> Result<()> {
    let outcome = if let Some(position) = report
        .signed
        .iter()
        .position(|outcome| outcome.item_ref == item_ref)
    {
        report.signed.remove(position)
    } else if let Some(position) = report
        .validated
        .iter()
        .position(|outcome| outcome.item_ref == item_ref)
    {
        report.validated.remove(position)
    } else {
        return Err(anyhow::anyhow!(
            "source-unit owner is absent from its signing report"
        ));
    };
    report.failed.push(ItemOutcome {
        item_ref: outcome.item_ref,
        error: Some(format!("owner-signed source unit refused: {error:#}")),
        declares_runtime_authority: outcome.declares_runtime_authority,
    });
    Ok(())
}

/// Fail loudly when a populated `.ryeos/<dir>` is not covered by any registered
/// kind. The kind loop only visits directories for kinds present in the loaded
/// registry; an item directory whose kind lives in a bundle that was neither
/// passed as a registry root nor defined by the source would otherwise be
/// skipped with only a TRACE line, silently dropping those items from the
/// signed bundle. This makes the "publish with the right registry roots"
/// ordering enforced instead of advisory.
fn check_all_item_dirs_covered(ai_dir: &Path, kinds: &KindRegistry) -> Result<()> {
    // Top-level `.ryeos/` directory each registered kind owns.
    let mut covered: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for kind_name in kinds.kinds() {
        if let Some(schema) = kinds.get(kind_name)
            && let Some(top) = schema.directory.split('/').next()
            && !top.is_empty()
        {
            covered.insert(top.to_string());
        }
    }

    let Some(ai_authority) = lillux::PinnedDirectory::open(ai_dir)? else {
        return Ok(());
    };
    for entry in ai_authority.entries_no_follow_bounded(1_000_000)? {
        if entry.entry_type != lillux::PinnedEntryType::Directory {
            continue;
        }
        let Some(name) = entry.name.to_str() else {
            continue;
        };
        // Derived CAS + binary artifacts are never item directories.
        if matches!(name, "objects" | "refs" | "bin") {
            continue;
        }
        // A directory some registered kind already walks.
        if covered.contains(name) {
            continue;
        }
        // Node runtime state / signing secrets are not signable source.
        if crate::actions::runtime_owned::is_runtime_owned_ai_path(&format!("{AI_DIR}/{name}")) {
            continue;
        }
        // Empty directories sign nothing — only populated ones are a problem.
        let directory = ai_authority
            .open_child_directory(&entry.name)?
            .ok_or_else(|| anyhow::anyhow!("bundle item directory disappeared"))?;
        if !dir_contains_file(&directory)? {
            continue;
        }
        bail!(
            "bundle has items under `{name}/`, but no registered kind covers that directory \
             (the `{name}` kind is absent from the loaded registry roots and the bundle's own \
             kind schemas). Those items would be silently skipped. Pass the registry root of the \
             bundle that defines the `{name}` kind (for example --registry-root <standard> for \
             the `knowledge` kind), or add its kind schema to this bundle."
        );
    }
    Ok(())
}

/// True when `dir` contains at least one regular file anywhere below it.
fn dir_contains_file(directory: &lillux::PinnedDirectory) -> Result<bool> {
    let mut present = false;
    directory.visit_regular_files_bounded(
        lillux::DirectoryTraversalBudget::new(1_000_000, 128),
        |_relative, _is_directory| Ok(false),
        |_relative, _file| {
            present = true;
            Ok(())
        },
    )?;
    Ok(present)
}

/// Outcome of signing a single item.
enum SignResult {
    /// Already valid, left untouched.
    Unchanged,
    /// (Re-)signed in place.
    Signed,
}

/// Signing result plus the runtime-authority fact the namespace lint needs.
struct SignItemInfo {
    result: SignResult,
    /// Whether the parsed item declares manifest-backed runtime-authority
    /// requirements (`requires.capabilities.manifest.runtime_authority`).
    declares_runtime_authority: bool,
    executor_id: Option<String>,
    resulting_content_digest: String,
}

struct PendingSourceUnit {
    item_ref: String,
    file_path: PathBuf,
    kind_name: String,
    executor_id: String,
    expected_source_digest: String,
}

fn sign_one_item(
    file_path: &Path,
    kind_schema: &ryeos_engine::kind_registry::KindSchema,
    ai_root: &Path,
    parsers: &ParserDispatcher,
    signing_key: &lillux::crypto::SigningKey,
    bundle_name: &str,
) -> Result<SignItemInfo> {
    let content = lillux::read_regular_file_bounded_no_follow(
        file_path,
        ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
    )
    .with_context(|| format!("read {}", file_path.display()))?;
    let content = std::str::from_utf8(&content)
        .with_context(|| format!("{} is not UTF-8", file_path.display()))?;

    let ext = file_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{e}"))
        .ok_or_else(|| anyhow::anyhow!("file has no extension: {}", file_path.display()))?;

    let source_format = kind_schema.resolved_format_for(&ext).ok_or_else(|| {
        anyhow::anyhow!(
            "extension `{ext}` not registered for kind `{}`",
            kind_schema.directory
        )
    })?;

    // Parse
    let parsed = parsers
        .dispatch(
            &source_format.parser,
            content,
            Some(file_path),
            &source_format.signature,
        )
        .with_context(|| format!("parse {}", file_path.display()))?;

    // Validate metadata anchoring — ALWAYS on, no skip
    validate_metadata_anchoring(
        &parsed,
        &kind_schema.extraction_rules,
        &kind_schema.directory,
        ai_root,
        file_path,
    )
    .map_err(|e| {
        anyhow::anyhow!(
            "path-anchoring validator refused {}: {e}",
            file_path.display()
        )
    })?;

    super::sign::validate_authored_external_content(
        &parsed,
        kind_schema,
        ryeos_engine::external_content::DeclaringAuthority::Bundle(bundle_name),
    )
    .with_context(|| {
        format!(
            "strict external-content validation refused {}",
            file_path.display()
        )
    })?;

    // Does this item participate in daemon cap minting? Only items whose
    // `requires.capabilities.manifest.runtime_authority` is non-empty do; the
    // namespace lint uses this to distinguish a cap-minting item (actionable
    // namespace divergence) from an inert cross-namespace item (a note).
    let declares_runtime_authority = declares_manifest_runtime_authority(&parsed);
    let executor_id = ryeos_engine::kind_registry::apply_extraction_rules(
        &parsed,
        &kind_schema.extraction_rules,
        file_path,
        &kind_schema.directory,
    )
    .executor_id;

    // Strip existing signature to get the canonical body
    let envelope = ryeos_engine::contracts::SignatureEnvelope {
        prefix: source_format.signature.prefix.clone(),
        suffix: source_format.signature.suffix.clone(),
        after_shebang: source_format.signature.after_shebang,
    };
    let outcome = super::sign::sign_validated_in_place_with_key_outcome(
        file_path,
        content,
        &envelope,
        signing_key,
    )?;
    let changed = matches!(outcome, super::sign::SignOutcome::Signed { .. });
    let resulting_content_digest = outcome.content_digest().to_owned();

    Ok(SignItemInfo {
        result: if changed {
            SignResult::Signed
        } else {
            SignResult::Unchanged
        },
        declares_runtime_authority,
        executor_id,
        resulting_content_digest,
    })
}

/// True when a parsed item declares manifest-backed runtime-authority
/// requirements — a non-empty `requires.capabilities.manifest.runtime_authority`
/// block. Mirrors the daemon mint predicate: the same
/// [`ryeos_bundle::runtime_authority::parse_runtime_requires`] the launch path
/// uses, so lint precision tracks the actual cap-minting boundary. A missing or
/// malformed `requires` block declares no runtime authority.
fn declares_manifest_runtime_authority(parsed: &serde_json::Value) -> bool {
    parsed
        .get("requires")
        .and_then(|rv| ryeos_bundle::runtime_authority::parse_runtime_requires(rv).ok())
        .map(|reqs| reqs.manifest.runtime_authority.declares_runtime_authority())
        .unwrap_or(false)
}

/// Derive a bare-id from a file path relative to its kind directory,
/// stripping the extension.
fn derive_bare_id(
    file_path: &Path,
    kind_dir: &Path,
    kind_schema: &ryeos_engine::kind_registry::KindSchema,
) -> String {
    if let Ok(rel) = file_path.strip_prefix(kind_dir) {
        let s = rel.to_string_lossy().to_string();
        for spec in &kind_schema.extensions {
            if let Some(stripped) = s.strip_suffix(&spec.ext) {
                return stripped.to_string();
            }
        }
        s
    } else {
        file_path.display().to_string()
    }
}

#[cfg(test)]
mod signing_target_tests {
    use super::*;

    fn write(root: &Path, relative: &str, text: &str) {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn the_enumeration_counts_items_sidecars_and_manifest_refs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, ".ryeos/manifest.source.yaml", "name: demo\n");
        write(root, ".ryeos/tools/a.yaml", "a: 1\n");
        write(root, ".ryeos/tools/deeper/b.yaml", "b: 1\n");
        write(root, ".ryeos/bin/x86_64-unknown-linux-gnu/demo", "binary");
        write(root, ".ryeos/bin/x86_64-unknown-linux-gnu/other", "binary");
        write(
            root,
            ".ryeos/bin/x86_64-unknown-linux-gnu/other.item_source.json",
            "{}",
        );
        write(root, ".ryeos/objects/ab/cdef", "blob");
        write(root, ".ryeos/refs/bundles/manifest", "old ref");
        write(root, ".ryeos/pictures/blobs/p", "picture");
        let targets = bundle_signing_targets(root, &["manifest.yaml"]).unwrap();
        assert_eq!(
            targets,
            [
                "bin/x86_64-unknown-linux-gnu/demo.item_source.json",
                "bin/x86_64-unknown-linux-gnu/other.item_source.json",
                "manifest.source.yaml",
                "manifest.yaml",
                "refs/bundles/manifest",
                "refs/bundles/pictures",
                "tools/a.yaml",
                "tools/deeper/b.yaml",
            ]
        );
    }

    #[test]
    fn a_file_added_after_the_enumeration_changes_the_list() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, ".ryeos/tools/a.yaml", "a: 1\n");
        let before = bundle_signing_targets(root, &[]).unwrap();
        write(root, ".ryeos/tools/late.yaml", "late: 1\n");
        let after = bundle_signing_targets(root, &[]).unwrap();
        assert_ne!(before, after);
        assert_eq!(after.len(), before.len() + 1);
    }
}
