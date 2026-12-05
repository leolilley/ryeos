//! Operator-key signing — validated local sign.
//!
//! Used by:
//! - `ryeos sign <ref>` (CLI local handler, in the operator's own process)
//! - `ryeos dev resign <ref>` (dev convenience)
//! - `ryeos dev build-bundle` (re-signs every YAML it touches)
//!
//! The flow:
//!   1. Parse the canonical ref (`<kind>:<bare-id>`).
//!   2. Build the engine's `TrustStore` and `KindRegistry`.
//!   3. Resolve the ref to a single file within the project source.
//!   4. Parse the file via the kind's parser.
//!   5. Apply the kind schema's `metadata.rules` and run
//!      `validate_metadata_anchoring` — refuses on failure with the
//!      typed error.
//!   6. Sign in place (atomic rename) using the operator signing key.
//!
//! Does NOT hardcode kinds. Adding a new kind = adding a new
//! `kind-schema.yaml`; this code picks it up automatically.
//!
//! Nothing here reads a key file: every entry point takes the signing key from
//! its caller, and the operator's CLI is the only process that selects it. This
//! keeps signing out of tool items, threads and subprocesses; it does not hide
//! a readable key file from a process that shares the operator's OS user on a
//! host whose jobs are not enclosed.
//!
//! System-source signing is intentionally rejected: bundle items are
//! signed by the bundle author's key during bundle authoring, never
//! re-signed in place by an operator.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use lillux::crypto::SigningKey;
use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::contracts::SignatureEnvelope;
use ryeos_engine::kind_registry::{KindRegistry, KindSchema, validate_metadata_anchoring};
use std::sync::Arc;

use ryeos_engine::handlers::HandlerRegistry;
use ryeos_engine::parsers::{ParserDispatcher, ParserRegistry};
use ryeos_engine::trust::TrustStore;

/// Where to look for the item to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignSource {
    Project,
}

impl SignSource {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "project" => Ok(Self::Project),
            "system" => bail!(
                "source `system` is rejected — bundle items are signed by their \
                 author key during bundle authoring, not re-signed in place"
            ),
            "operator" => {
                bail!("source `operator` is rejected — app-root config is not an item source")
            }
            other => bail!("unknown source `{other}` (expected: project)"),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Project => "project",
        }
    }
}

/// Sign (or re-sign) an item in place after enforcing the kind
/// schema's path-anchoring validator.
///
/// `item_ref` may be a single canonical ref OR a glob pattern in the
/// bare-id position. Examples:
///   * `directive:hello`             — single item
///   * `tool:ryeos/core/fetch`         — single item
///   * `tool:ryeos/core/*`             — all tools at one path level
///   * `tool:*`                      — every tool recursively
///   * `directive:agent/**/*`        — every directive under `agent/`
///
/// `project_path` is required when `source = Project`; ignored
/// otherwise. `signing_key` is the key the caller selected; it must be a
/// trusted signer of the node's registered generation.
///
/// Returns a `BatchReport` always — single-item refs produce a one-
/// element vec. Per-item failures are collected; a failed validator
/// or sign on one item does NOT stop the batch.
pub fn run_sign(
    app_root: &Path,
    item_ref: &str,
    project_path: Option<&Path>,
    source: SignSource,
    signing_key: &SigningKey,
) -> Result<BatchReport> {
    run_sign_batch(
        app_root,
        &[item_ref.to_owned()],
        project_path,
        source,
        signing_key,
    )
}

/// Everything an offline authoring run needs from the node at `app_root`: the
/// retained registered generation's kinds, parsers and trust, and the
/// signing key the caller selected.
pub(crate) struct OfflineAuthoring {
    pub(crate) isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
    pub(crate) kinds: KindRegistry,
    pub(crate) parsers: ParserDispatcher,
    pub(crate) node_trust_store: TrustStore,
    pub(crate) signing_key: SigningKey,
}

/// What an offline run reads from the node, without a key.
pub(crate) struct OfflineView {
    pub(crate) isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
    pub(crate) kinds: KindRegistry,
    pub(crate) parsers: ParserDispatcher,
    pub(crate) node_trust_store: TrustStore,
}

pub(crate) fn load_offline_view(app_root: &Path) -> Result<OfflineView> {
    let isolation = ryeos_node_runtime::engine_init::load_locked_registered_isolation(app_root)
        .context("load retained node isolation generation")?;
    let bundle_roots = isolation
        .registered_generation_bundle_roots()
        .context("retained isolation generation omitted bundle roots")?
        .to_vec();
    let node_trust_store = isolation
        .registered_generation_node_trust()
        .context("retained isolation generation omitted node trust")?
        .clone();
    let kinds = build_kind_registry(&bundle_roots, &node_trust_store)?;
    let parsers = build_parser_dispatcher(
        &bundle_roots,
        &kinds,
        &node_trust_store,
        Arc::clone(&isolation),
    )?;
    Ok(OfflineView {
        isolation,
        kinds,
        parsers,
        node_trust_store,
    })
}

/// The retained registered generation's kinds and node trust, without a key.
pub(crate) fn load_offline_kinds(
    app_root: &Path,
) -> Result<(
    Arc<ryeos_engine::isolation::IsolationRuntime>,
    KindRegistry,
    TrustStore,
)> {
    let isolation = ryeos_node_runtime::engine_init::load_locked_registered_isolation(app_root)
        .context("load retained node isolation generation")?;
    let bundle_roots = isolation
        .registered_generation_bundle_roots()
        .context("retained isolation generation omitted bundle roots")?
        .to_vec();
    let node_trust_store = isolation
        .registered_generation_node_trust()
        .context("retained isolation generation omitted node trust")?
        .clone();
    let kinds = build_kind_registry(&bundle_roots, &node_trust_store)?;
    Ok((isolation, kinds, node_trust_store))
}

pub(crate) fn load_offline_authoring(
    app_root: &Path,
    signing_key: &SigningKey,
) -> Result<OfflineAuthoring> {
    let isolation = ryeos_node_runtime::engine_init::load_locked_registered_isolation(app_root)
        .context("load retained node isolation generation")?;
    let bundle_roots = isolation
        .registered_generation_bundle_roots()
        .context("retained isolation generation omitted bundle roots")?
        .to_vec();
    let node_trust_store = isolation
        .registered_generation_node_trust()
        .context("retained isolation generation omitted node trust")?
        .clone();
    let kinds = build_kind_registry(&bundle_roots, &node_trust_store)?;
    let parsers = build_parser_dispatcher(
        &bundle_roots,
        &kinds,
        &node_trust_store,
        Arc::clone(&isolation),
    )?;
    ensure_operator_key_is_trusted(&node_trust_store, signing_key)?;
    let signing_key = SigningKey::from_bytes(&signing_key.to_bytes());
    Ok(OfflineAuthoring {
        isolation,
        kinds,
        parsers,
        node_trust_store,
        signing_key,
    })
}

/// Offline batch form of [`run_sign`], retaining one admitted engine
/// generation and one project mutation lock for both signing phases.
pub fn run_sign_batch(
    app_root: &Path,
    item_refs: &[String],
    project_path: Option<&Path>,
    source: SignSource,
    signing_key: &SigningKey,
) -> Result<BatchReport> {
    run_sign_batch_inner(
        app_root,
        item_refs,
        project_path,
        source,
        signing_key,
        None,
        None,
    )
}

/// [`run_sign_batch`] over what [`enumerate_sign_targets`] returned: only the
/// enumerated files are signed, so an item created after the consent is not.
pub fn run_sign_batch_approved(
    app_root: &Path,
    item_refs: &[String],
    project_path: Option<&Path>,
    source: SignSource,
    signing_key: &SigningKey,
    approved: &SignEnumeration,
) -> Result<BatchReport> {
    run_sign_batch_inner(
        app_root,
        item_refs,
        project_path,
        source,
        signing_key,
        Some(&approved.files),
        Some(&approved.auxiliary_files),
    )
}

fn run_sign_batch_inner(
    app_root: &Path,
    item_refs: &[String],
    project_path: Option<&Path>,
    source: SignSource,
    signing_key: &SigningKey,
    approved: Option<&std::collections::BTreeSet<PathBuf>>,
    approved_aux: Option<&std::collections::BTreeSet<PathBuf>>,
) -> Result<BatchReport> {
    if item_refs.is_empty() {
        bail!("sign requires at least one item ref");
    }
    for item_ref in item_refs {
        let parsed_target = parse_sign_target(item_ref);
        if parsed_target.is_err() && !looks_path_arg(item_ref) {
            return parsed_target.map(|_| unreachable!());
        }
    }
    let authoring = load_offline_authoring(app_root, signing_key)?;
    let resolution_roots = ryeos_engine::item_resolution::ResolutionRoots::from_registered(
        project_path.map(Path::to_path_buf),
        authoring
            .isolation
            .registered_generation_roots()
            .context("retained isolation generation omitted typed bundle roots")?,
        ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
        ),
    );
    let configured_ignore =
        ryeos_state::ignore::IgnoreMatcher::from_config(&ryeos_state::ignore::IgnoreConfig {
            // The offline path has no admitted node-policy snapshot. Signing
            // the complete durable-capture-safe unit is the conservative
            // superset of every node-specific ignored view.
            patterns: Vec::new(),
        })?;
    run_sign_prepared_batch(
        item_refs,
        project_path,
        source,
        &authoring.kinds,
        &authoring.parsers,
        &resolution_roots,
        &authoring.node_trust_store,
        &authoring.node_trust_store,
        &configured_ignore,
        &authoring.signing_key,
        approved,
        approved_aux,
    )
}

/// Sign project items through an already-admitted engine generation and the
/// operator key the caller holds. This function publishes only the selected
/// project item bytes; it never takes the node-wide state lock or writes
/// runtime/CAS state.
pub fn run_sign_online(
    item_ref: &str,
    project_path: &Path,
    engine: &ryeos_engine::engine::Engine,
    configured_ignore: &ryeos_state::ignore::IgnoreMatcher,
    signing_key: &SigningKey,
) -> Result<BatchReport> {
    run_sign_online_batch(
        &[item_ref.to_owned()],
        project_path,
        engine,
        configured_ignore,
        signing_key,
    )
}

/// Sign one explicit project batch through an already-admitted daemon engine
/// generation. All descriptors finish validation/signing before any selected
/// source unit resolves its executor authority.
pub fn run_sign_online_batch(
    item_refs: &[String],
    project_path: &Path,
    engine: &ryeos_engine::engine::Engine,
    configured_ignore: &ryeos_state::ignore::IgnoreMatcher,
    signing_key: &SigningKey,
) -> Result<BatchReport> {
    let trust_store = engine.node_trust_store.clone();
    ensure_operator_key_is_trusted(&trust_store, signing_key)?;
    let resolution_roots = engine.resolution_roots(
        Some(project_path.to_path_buf()),
        ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
        ),
    );
    run_sign_prepared_batch(
        item_refs,
        Some(project_path),
        SignSource::Project,
        &engine.kinds,
        &engine.parser_dispatcher,
        &resolution_roots,
        &trust_store,
        &engine.node_trust_store,
        configured_ignore,
        signing_key,
        None,
        None,
    )
}

fn ensure_operator_key_is_trusted(
    trust_store: &TrustStore,
    signing_key: &SigningKey,
) -> Result<()> {
    let fingerprint = lillux::signature::compute_fingerprint(&signing_key.verifying_key());
    if !trust_store.is_trusted(&fingerprint) {
        bail!("operator signing key is not trusted for this project");
    }
    Ok(())
}

fn run_sign_prepared_batch(
    item_refs: &[String],
    project_path: Option<&Path>,
    source: SignSource,
    kinds: &KindRegistry,
    parsers: &ParserDispatcher,
    resolution_roots: &ryeos_engine::item_resolution::ResolutionRoots,
    trust_store: &TrustStore,
    node_trust_store: &TrustStore,
    configured_ignore: &ryeos_state::ignore::IgnoreMatcher,
    signing_key: &SigningKey,
    approved: Option<&std::collections::BTreeSet<PathBuf>>,
    approved_aux: Option<&std::collections::BTreeSet<PathBuf>>,
) -> Result<BatchReport> {
    if item_refs.is_empty() {
        bail!("sign requires at least one item ref");
    }
    let source_root =
        project_path.ok_or_else(|| anyhow!("project source has no authoritative root"))?;
    let source_authority = lillux::PinnedDirectory::open(source_root)?
        .ok_or_else(|| anyhow!("project source root is unavailable"))?;
    let _source_lock = source_authority.lock_exclusive()?;
    if let Some(approved) = approved {
        refuse_unconsented_targets(item_refs, project_path, source, kinds, approved)?;
    }
    let mut report = BatchReport::default();
    let mut pending_source_units = Vec::new();
    let batch_mode = item_refs.len() > 1;
    for item_ref in item_refs {
        let prepared = sign_target_descriptors(
            item_ref,
            project_path,
            source,
            kinds,
            parsers,
            signing_key,
            approved,
        );
        match prepared {
            Ok(prepared) => {
                report.extend(prepared.report);
                pending_source_units.extend(prepared.pending_source_units);
            }
            Err(error) if batch_mode => report.failed.push(ItemOutcome {
                item_ref: item_ref.clone(),
                signature: None,
                error: Some(format!("{error:#}")),
                warnings: Vec::new(),
                source_unit_files_signed: 0,
            }),
            Err(error) => return Err(error),
        }
    }
    sign_project_source_units(
        source_root,
        kinds,
        parsers,
        resolution_roots,
        trust_store,
        node_trust_store,
        configured_ignore,
        signing_key,
        &pending_source_units,
        approved_aux,
        &mut report,
    )?;
    Ok(report)
}

/// The item a sign argument names now: its parsed target and the files it
/// resolves to, sorted. A glob expands here; nothing is signed.
/// Before an enumerated invocation's first signature: every file its refs now
/// resolve to must be one the consent named. A file that appeared after the
/// prompt refuses the run instead of being signed or silently left out.
fn refuse_unconsented_targets(
    item_refs: &[String],
    project_path: Option<&Path>,
    source: SignSource,
    kinds: &KindRegistry,
    approved: &std::collections::BTreeSet<PathBuf>,
) -> Result<()> {
    for item_ref in item_refs {
        let Ok((_, files)) = resolve_sign_targets(item_ref, project_path, source, kinds) else {
            continue;
        };
        if let Some(extra) = files.iter().find(|file| !approved.contains(*file)) {
            bail!(
                "item_signing_tree_changed: `{item_ref}` now resolves to {}, which the \
                 signing consent did not name; nothing was signed, run the command again",
                extra.display()
            );
        }
    }
    Ok(())
}

fn resolve_sign_targets(
    item_ref: &str,
    project_path: Option<&Path>,
    source: SignSource,
    kinds: &KindRegistry,
) -> Result<(SignTarget, Vec<PathBuf>)> {
    let parsed_target = parse_sign_target(item_ref);
    if parsed_target.is_err() && !looks_path_arg(item_ref) {
        return parsed_target.map(|_| unreachable!());
    }

    // `sign` canonically takes a ref (`graph:foo/bar`), but operators and LLMs
    // routinely pass the file path they just edited. A path under the project's
    // `.ryeos/` maps to exactly one canonical ref, so resolve it and sign that —
    // no reason to make the caller retype what we already resolved.
    let target = match parsed_target {
        Ok(t) => t,
        Err(e) => match resolve_path_to_ref(item_ref, source, project_path, kinds) {
            Some(resolved) => {
                tracing::info!(
                    path = %item_ref,
                    canonical_ref = %resolved,
                    "resolved file path to canonical ref for signing"
                );
                parse_sign_target(&resolved)?
            }
            None => return Err(e),
        },
    };

    let kind_schema = kinds
        .get(&target.kind)
        .ok_or_else(|| anyhow!("unknown kind `{}` — no kind schema registered", target.kind))?;
    crate::actions::revision::refuse_revision_kind(&target.kind)?;

    let kind_dir = source_kind_dir(kind_schema, source, project_path)?;
    let ai_root = source_ai_root(source, project_path)?;
    let targets = if is_glob(&target.bare_id) {
        // Glob expansion silently skips runtime-owned paths (node runtime
        // state, signing secrets): a broad glob must never sweep daemon-written
        // files into a sign batch. A direct ref into one (below) still errors.
        glob_match_items(&kind_dir, kind_schema, &target.bare_id)?
            .into_iter()
            .filter(|f| !crate::actions::runtime_owned::is_runtime_owned_file(f, &ai_root))
            .filter(|file| {
                file.strip_prefix(&kind_dir)
                    .is_ok_and(|relative| !kind_schema.excludes_relative_path(relative))
            })
            .collect()
    } else {
        // Single-item: the bare_id resolves to exactly one file (or
        // nothing). Mirror Python: try each declared extension in
        // order, first match wins.
        let mut found = None;
        for spec in &kind_schema.extensions {
            let candidate = kind_dir.join(format!("{}{}", target.bare_id, spec.ext));
            if candidate.is_file() {
                found = Some(candidate);
                break;
            }
        }
        match found {
            Some(p) => {
                // A direct ref/path into a runtime-owned path is an explicit
                // mistake — fail loudly rather than silently sign daemon state.
                if crate::actions::runtime_owned::is_runtime_owned_file(&p, &ai_root) {
                    bail!(
                        "runtime-owned path is not signable source: {} — node \
                         runtime state and signing secrets are written by the \
                         daemon, never authored",
                        p.display()
                    );
                }
                if p.strip_prefix(&kind_dir)
                    .is_ok_and(|relative| kind_schema.excludes_relative_path(relative))
                {
                    bail!(
                        "excluded auxiliary source is not an independently signable item: {}",
                        p.display()
                    );
                }
                vec![p]
            }
            None => bail!(
                "item `{}:{}` not found in {} (searched {} with extensions {:?})",
                target.kind,
                target.bare_id,
                source.label(),
                kind_dir.display(),
                kind_schema.extension_strs()
            ),
        }
    };

    if targets.is_empty() {
        bail!(
            "no items matched `{}:{}` in {} (searched {})",
            target.kind,
            target.bare_id,
            source.label(),
            kind_dir.display()
        );
    }

    // Determinism: sort so the report ordering is stable across runs.
    let mut targets = targets;
    targets.sort();
    Ok((target, targets))
}

/// What a sign invocation will sign, enumerated before anything is signed: the
/// canonical ref of every item, and the exact files they are.
#[derive(Debug, Default)]
pub struct SignEnumeration {
    /// One `kind:bare_id` per item, in signing order.
    pub item_refs: Vec<String>,
    /// The files those refs are; a file outside this set is never signed.
    pub files: std::collections::BTreeSet<PathBuf>,
    /// The auxiliary files of each enumerated source unit that signing would
    /// sign besides the item itself. Each is also named in `item_refs`.
    pub auxiliary_files: std::collections::BTreeSet<PathBuf>,
    /// Each enumerated item's file, kind and ref, in signing order.
    units: Vec<(PathBuf, String, String)>,
}

/// Expand every ref, glob and path in `item_refs` against the project and the
/// node's registered kinds, without a key and without signing. The result is
/// what the person consents to and what [`run_sign_batch_approved`] then signs.
pub fn enumerate_sign_targets(
    app_root: &Path,
    item_refs: &[String],
    project_path: &Path,
    source: SignSource,
) -> Result<SignEnumeration> {
    if item_refs.is_empty() {
        bail!("sign requires at least one item ref");
    }
    let view = load_offline_view(app_root)?;
    let mut enumeration = enumerate_with(&view.kinds, item_refs, project_path, source)?;
    let resolution_roots = ryeos_engine::item_resolution::ResolutionRoots::from_registered(
        Some(project_path.to_path_buf()),
        view.isolation
            .registered_generation_roots()
            .context("retained isolation generation omitted typed bundle roots")?,
        ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
        ),
    );
    let configured_ignore =
        ryeos_state::ignore::IgnoreMatcher::from_config(&ryeos_state::ignore::IgnoreConfig {
            patterns: Vec::new(),
        })?;
    add_source_unit_files(
        &mut enumeration,
        &view.kinds,
        &view.parsers,
        &resolution_roots,
        &view.node_trust_store,
        &configured_ignore,
        project_path,
    );
    Ok(enumeration)
}

/// Add to `enumeration` the auxiliary files that signing each enumerated
/// owner-signed source unit will sign, by the signer's own capture. A unit
/// whose executor chain cannot be resolved yet (its dependencies are not
/// signed) cannot be captured exactly; every excluded file of its kind
/// directory is named instead, which contains whatever the capture will hold.
pub fn add_source_unit_files(
    enumeration: &mut SignEnumeration,
    kinds: &KindRegistry,
    parsers: &ParserDispatcher,
    resolution_roots: &ryeos_engine::item_resolution::ResolutionRoots,
    node_trust_store: &TrustStore,
    configured_ignore: &ryeos_state::ignore::IgnoreMatcher,
    project_path: &Path,
) {
    let units = enumeration.units.clone();
    for (file, kind_name, item_ref) in units {
        let Some(kind_schema) = kinds.get(&kind_name) else {
            continue;
        };
        let owner_signed = kind_schema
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
        if !owner_signed {
            continue;
        }
        let Ok(Some(executor_id)) = item_executor_id(&file, &kind_name, kind_schema, parsers)
        else {
            continue;
        };
        let Ok(owner_bytes) = lillux::read_regular_file_bounded_no_follow(
            &file,
            ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
        ) else {
            continue;
        };
        let owner_digest = lillux::sha256_hex(&owner_bytes);
        let exact = ryeos_engine::launch::plan_builder::resolve_executor_source_policy(
            &executor_id,
            &file,
            &kind_name,
            kinds,
            parsers,
            resolution_roots,
            node_trust_store,
            node_trust_store,
            None,
        )
        .map_err(anyhow::Error::from)
        .and_then(|policy| match policy {
            None => Ok(Vec::new()),
            Some(projection) => super::source_unit_sign::owner_signed_source_unit_auxiliary_files(
                project_path,
                &item_ref,
                &kind_name,
                kind_schema,
                &owner_digest,
                configured_ignore,
                &projection.policy,
            ),
        });
        let auxiliary = exact.unwrap_or_else(|_| {
            let mut found = Vec::new();
            let kind_dir = project_path
                .join(ryeos_engine::AI_DIR)
                .join(&kind_schema.directory);
            collect_excluded_files(&kind_dir, &kind_dir, kind_schema, &mut found);
            found
        });
        for path in auxiliary {
            if path != file && enumeration.auxiliary_files.insert(path.clone()) {
                let shown = path
                    .strip_prefix(project_path)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                enumeration
                    .item_refs
                    .push(format!("{item_ref} source file {shown}"));
            }
        }
    }
}

fn collect_excluded_files(
    kind_dir: &Path,
    directory: &Path,
    kind_schema: &KindSchema,
    out: &mut Vec<PathBuf>,
) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let mut paths: Vec<_> = entries.flatten().collect();
    paths.sort_by_key(|entry| entry.file_name());
    for entry in paths {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if file_type.is_dir() {
            collect_excluded_files(kind_dir, &path, kind_schema, out);
        } else if file_type.is_file()
            && path
                .strip_prefix(kind_dir)
                .is_ok_and(|relative| kind_schema.excludes_relative_path(relative))
        {
            out.push(path);
        }
    }
}

/// The executor an item's descriptor names, parsed without signing it.
fn item_executor_id(
    file_path: &Path,
    kind_name: &str,
    kind_schema: &KindSchema,
    parsers: &ParserDispatcher,
) -> Result<Option<String>> {
    let content = lillux::read_regular_file_bounded_no_follow(
        file_path,
        ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
    )
    .with_context(|| format!("read {}", file_path.display()))?;
    let content = String::from_utf8(content).context("item source is not UTF-8")?;
    let matched_ext = file_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{e}"))
        .ok_or_else(|| anyhow!("file {} has no extension", file_path.display()))?;
    let source_format = kind_schema
        .resolved_format_for(&matched_ext)
        .ok_or_else(|| anyhow!("extension `{matched_ext}` not registered for `{kind_name}`"))?;
    let parsed = parsers
        .dispatch(
            &source_format.parser,
            &content,
            Some(file_path),
            &source_format.signature,
        )
        .with_context(|| format!("parse {}", file_path.display()))?;
    let metadata = ryeos_engine::kind_registry::apply_extraction_rules(
        &parsed,
        &kind_schema.extraction_rules,
        file_path,
        &kind_schema.directory,
    );
    Ok(metadata.executor_id)
}

/// [`enumerate_sign_targets`] against an already-loaded kind registry.
pub fn enumerate_with(
    kinds: &KindRegistry,
    item_refs: &[String],
    project_path: &Path,
    source: SignSource,
) -> Result<SignEnumeration> {
    let mut enumeration = SignEnumeration::default();
    let batch_mode = item_refs.len() > 1;
    for item_ref in item_refs {
        match resolve_sign_targets(item_ref, Some(project_path), source, kinds) {
            Ok((target, files)) => {
                let kind_schema = kinds.get(&target.kind).ok_or_else(|| {
                    anyhow!("unknown kind `{}` — no kind schema registered", target.kind)
                })?;
                let kind_dir = source_kind_dir(kind_schema, source, Some(project_path))?;
                for file in files {
                    let bare_id = derive_bare_id(&file, &kind_dir, kind_schema)
                        .unwrap_or_else(|| file.display().to_string());
                    let display_ref = format!("{}:{bare_id}", target.kind);
                    if enumeration.files.insert(file.clone()) {
                        enumeration
                            .units
                            .push((file, target.kind.clone(), display_ref.clone()));
                        enumeration.item_refs.push(display_ref.clone());
                        // A re-signed item also gets a revision record signed
                        // by the same key: one more signature to consent to.
                        enumeration
                            .item_refs
                            .push(format!("{display_ref} revision record"));
                    }
                }
            }
            // A ref that resolves to nothing is reported by the signing step
            // as that ref's failure; it adds no signature to consent to.
            Err(_) if batch_mode => {}
            Err(error) => return Err(error),
        }
    }
    Ok(enumeration)
}

fn sign_target_descriptors(
    item_ref: &str,
    project_path: Option<&Path>,
    source: SignSource,
    kinds: &KindRegistry,
    parsers: &ParserDispatcher,
    signing_key: &SigningKey,
    approved: Option<&std::collections::BTreeSet<PathBuf>>,
) -> Result<PreparedSignTarget> {
    let (target, targets) = resolve_sign_targets(item_ref, project_path, source, kinds)?;
    let kind_schema = kinds
        .get(&target.kind)
        .ok_or_else(|| anyhow!("unknown kind `{}` — no kind schema registered", target.kind))?;
    let kind_dir = source_kind_dir(kind_schema, source, project_path)?;
    let ai_root = source_ai_root(source, project_path)?;
    // An enumerated invocation signs only the files it enumerated: a file
    // that appeared after the consent is left alone.
    let targets: Vec<PathBuf> = match approved {
        Some(approved) => targets
            .into_iter()
            .filter(|file| approved.contains(file))
            .collect(),
        None => targets,
    };
    if targets.is_empty() {
        bail!(
            "no approved items matched `{}:{}` in {}",
            target.kind,
            target.bare_id,
            source.label()
        );
    }

    let mut report = BatchReport::default();
    let mut pending_source_units = Vec::new();

    for file_path in targets {
        let bare_id = derive_bare_id(&file_path, &kind_dir, kind_schema)
            .unwrap_or_else(|| file_path.display().to_string());
        let display_ref = format!("{}:{}", target.kind, bare_id);

        match sign_one(
            &file_path,
            &target.kind,
            kind_schema,
            &ai_root,
            parsers,
            signing_key,
        ) {
            Ok(SignOneResult {
                outcome,
                warnings,
                executor_id,
                resulting_content_digest,
                content_before,
            }) => {
                if let Some(executor_id) = executor_id {
                    pending_source_units.push(PendingProjectSourceUnit {
                        item_ref: display_ref.clone(),
                        file_path: file_path.clone(),
                        kind_name: target.kind.clone(),
                        executor_id,
                        expected_source_digest: resulting_content_digest,
                    });
                }
                let item_was_signed = matches!(outcome, SignOutcome::Signed { .. });
                if item_was_signed
                    && let Err(error) = record_signed_revision(
                        project_path,
                        signing_key,
                        &display_ref,
                        &file_path,
                        &content_before,
                    )
                {
                    report.failed.push(ItemOutcome {
                        item_ref: display_ref,
                        signature: None,
                        error: Some(format!("{error:#}")),
                        warnings,
                        source_unit_files_signed: 0,
                    });
                    continue;
                }
                let signature = match outcome {
                    SignOutcome::Signed { report, .. } => report,
                    SignOutcome::Unchanged {
                        file,
                        signer_fingerprint,
                        ..
                    } => SignatureReport {
                        file,
                        signer_fingerprint,
                        signature_line: "unchanged — already validly signed".to_string(),
                        updated_at: String::new(),
                        durability_uncertain: false,
                    },
                };
                let outcome = ItemOutcome {
                    item_ref: display_ref,
                    signature: Some(signature),
                    error: None,
                    warnings,
                    source_unit_files_signed: 0,
                };
                if item_was_signed {
                    report.signed.push(outcome);
                } else {
                    report.validated.push(outcome);
                }
            }
            Err(e) => report.failed.push(ItemOutcome {
                item_ref: display_ref,
                signature: None,
                error: Some(format!("{e:#}")),
                warnings: Vec::new(),
                source_unit_files_signed: 0,
            }),
        }
    }

    Ok(PreparedSignTarget {
        report,
        pending_source_units,
    })
}

struct PreparedSignTarget {
    report: BatchReport,
    pending_source_units: Vec<PendingProjectSourceUnit>,
}

pub(crate) fn looks_path_arg(arg: &str) -> bool {
    arg.contains('/') && (Path::new(arg).exists() || Path::new(arg).extension().is_some())
}

/// Sign a single resolved file: parse, validate, then sign in place.
/// Returns `SignOutcome::Unchanged` if the file was already validly signed.
fn sign_one(
    file_path: &Path,
    kind_name: &str,
    kind_schema: &KindSchema,
    ai_root: &Path,
    parsers: &ParserDispatcher,
    signing_key: &SigningKey,
) -> Result<SignOneResult> {
    let content = lillux::read_regular_file_bounded_no_follow(
        file_path,
        ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
    )
    .with_context(|| format!("read {}", file_path.display()))?;
    let content = String::from_utf8(content).context("item source is not UTF-8")?;
    let matched_ext = file_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{e}"))
        .ok_or_else(|| anyhow!("file {} has no extension", file_path.display()))?;
    let source_format = kind_schema
        .resolved_format_for(&matched_ext)
        .ok_or_else(|| {
            anyhow!(
                "extension `{}` not registered for kind — kind schema declares: {:?}",
                matched_ext,
                kind_schema.extension_strs()
            )
        })?;

    let parsed = parsers
        .dispatch(
            &source_format.parser,
            &content,
            Some(file_path),
            &source_format.signature,
        )
        .with_context(|| format!("parse {}", file_path.display()))?;

    validate_metadata_anchoring(
        &parsed,
        &kind_schema.extraction_rules,
        &kind_schema.directory,
        ai_root,
        file_path,
    )
    .map_err(|e| {
        anyhow!(
            "path-anchoring validator refused {}: {e}",
            file_path.display()
        )
    })?;

    validate_authored_external_content(
        &parsed,
        kind_schema,
        ryeos_engine::external_content::DeclaringAuthority::Project,
    )
    .with_context(|| {
        format!(
            "strict external-content validation refused {}",
            file_path.display()
        )
    })?;

    let warnings = sign_warnings(kind_name, &parsed);
    let bare_id = derive_bare_id(
        file_path,
        &ai_root.join(&kind_schema.directory),
        kind_schema,
    )
    .ok_or_else(|| anyhow!("cannot derive canonical item id before signing"))?;
    let metadata = ryeos_engine::kind_registry::apply_extraction_rules(
        &parsed,
        &kind_schema.extraction_rules,
        file_path,
        &kind_schema.directory,
    );
    let outcome = sign_in_place_with_key(
        file_path,
        &content,
        &source_format.signature,
        signing_key,
        Some((kind_schema, &bare_id)),
    )?;
    let resulting_content_digest = outcome.content_digest().to_owned();
    Ok(SignOneResult {
        outcome,
        warnings,
        executor_id: metadata.executor_id,
        resulting_content_digest,
        content_before: content,
    })
}

struct PendingProjectSourceUnit {
    item_ref: String,
    file_path: PathBuf,
    kind_name: String,
    executor_id: String,
    expected_source_digest: String,
}

fn sign_project_source_units(
    source_root: &Path,
    kinds: &KindRegistry,
    parsers: &ParserDispatcher,
    resolution_roots: &ryeos_engine::item_resolution::ResolutionRoots,
    trust_store: &TrustStore,
    node_trust_store: &TrustStore,
    configured_ignore: &ryeos_state::ignore::IgnoreMatcher,
    signing_key: &SigningKey,
    pending: &[PendingProjectSourceUnit],
    approved_aux: Option<&std::collections::BTreeSet<PathBuf>>,
    report: &mut BatchReport,
) -> Result<()> {
    for unit in pending {
        let kind_schema = kinds
            .get(&unit.kind_name)
            .ok_or_else(|| anyhow!("source-unit kind disappeared after descriptor signing"))?;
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
            require_exact_signed_source_owner(&unit.file_path, &unit.expected_source_digest)?;
            let policy = ryeos_engine::launch::plan_builder::resolve_executor_source_policy(
                &unit.executor_id,
                &unit.file_path,
                &unit.kind_name,
                kinds,
                parsers,
                resolution_roots,
                trust_store,
                node_trust_store,
                None,
            )?;
            let signed = super::source_unit_sign::sign_owner_signed_source_unit_approved(
                source_root,
                &unit.item_ref,
                &unit.kind_name,
                kind_schema,
                &unit.expected_source_digest,
                configured_ignore,
                policy.as_ref().map(|projection| &projection.policy),
                signing_key,
                approved_aux,
            )?;
            let current = ryeos_engine::launch::plan_builder::resolve_executor_source_policy(
                &unit.executor_id,
                &unit.file_path,
                &unit.kind_name,
                kinds,
                parsers,
                resolution_roots,
                trust_store,
                node_trust_store,
                None,
            )?;
            if current != policy {
                bail!("executor source authority changed during source unit publication");
            }
            Ok(signed)
        })();

        match result {
            Ok(Some(source_unit)) => {
                mark_project_item_source_signed(
                    report,
                    &unit.item_ref,
                    source_unit.changed_files,
                    source_unit.durability_uncertain,
                )?;
            }
            Ok(None) => {}
            Err(error) => mark_project_item_source_failed(report, &unit.item_ref, error)?,
        }
    }
    Ok(())
}

pub(super) fn require_exact_signed_source_owner(
    source_owner: &Path,
    expected_source_digest: &str,
) -> Result<()> {
    let source_bytes = lillux::read_regular_file_bounded_no_follow(
        source_owner,
        ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
    )
    .with_context(|| format!("read signed source owner {}", source_owner.display()))?;
    if lillux::sha256_hex(&source_bytes) != expected_source_digest {
        bail!("source owner changed after descriptor validation and signing");
    }
    Ok(())
}

fn mark_project_item_source_signed(
    report: &mut BatchReport,
    item_ref: &str,
    changed_files: usize,
    durability_uncertain: bool,
) -> Result<()> {
    if let Some(outcome) = report
        .signed
        .iter_mut()
        .find(|outcome| outcome.item_ref == item_ref)
    {
        outcome.source_unit_files_signed = changed_files;
        propagate_source_unit_durability(outcome, durability_uncertain);
        return Ok(());
    }
    let position = report
        .validated
        .iter()
        .position(|outcome| outcome.item_ref == item_ref)
        .ok_or_else(|| anyhow!("source-unit owner is absent from its signing report"))?;
    let mut outcome = report.validated.remove(position);
    outcome.source_unit_files_signed = changed_files;
    propagate_source_unit_durability(&mut outcome, durability_uncertain);
    if changed_files == 0 {
        report.validated.push(outcome);
    } else {
        report.signed.push(outcome);
    }
    Ok(())
}

fn propagate_source_unit_durability(outcome: &mut ItemOutcome, durability_uncertain: bool) {
    if !durability_uncertain {
        return;
    }
    if let Some(signature) = outcome.signature.as_mut() {
        signature.durability_uncertain = true;
    } else {
        outcome.warnings.push(
            "source-unit signatures committed but directory durability could not be re-established"
                .to_owned(),
        );
    }
}

fn mark_project_item_source_failed(
    report: &mut BatchReport,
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
        return Err(anyhow!(
            "source-unit owner is absent from its signing report"
        ));
    };
    report.failed.push(ItemOutcome {
        item_ref: outcome.item_ref,
        signature: None,
        error: Some(format!(
            "owner-signed source unit refused after per-file conditional publication; no complete source authority was established: {error:#}"
        )),
        warnings: outcome.warnings,
        source_unit_files_signed: 0,
    });
    Ok(())
}

pub(crate) fn validate_authored_external_content(
    parsed: &serde_json::Value,
    kind_schema: &KindSchema,
    declarer: ryeos_engine::external_content::DeclaringAuthority<'_>,
) -> Result<()> {
    let contract = kind_schema.external_content_contract();
    ryeos_engine::external_content::declarations_from_composed(parsed, contract, declarer)?;
    Ok(())
}

fn sign_warnings(kind_name: &str, parsed: &serde_json::Value) -> Vec<String> {
    let mut warnings = Vec::new();

    if kind_name == "tool"
        && parsed
            .get("executor_id")
            .is_some_and(serde_json::Value::is_null)
    {
        warnings.push(
            "tool declares `executor_id: null`; this is valid for terminal executor-chain endpoints, but the tool is not directly invokable as a requested item"
                .to_string(),
        );
    }

    // A graph-shaped YAML placed under `.ryeos/tools/**/graphs/` resolves as a
    // `tool:` (resolution keys off the directory, not `tool_type`), never as a
    // `graph:`. This is a common trap — flag it at sign time, pointing at the
    // canonical location.
    if kind_name == "tool" && looks_graph_shaped(parsed) {
        warnings.push(
            "this item looks like a graph (graph-shaped body) but is being signed as a `tool:`. \
             Graphs only resolve from `.ryeos/graphs/<id>/`; a file under `.ryeos/tools/**/graphs/` \
             resolves as `tool:...`, not `graph:...`. Move it to `.ryeos/graphs/` and sign \
             `graph:<id>` if you intended a graph."
                .to_string(),
        );
    }

    warnings
}

/// Heuristic: does this parsed item body look like a graph definition?
/// True when it declares `tool_type: graph`, sits in a `*/graphs` category,
/// or carries the graph control structure (`config.start` + `config.nodes`).
fn looks_graph_shaped(parsed: &serde_json::Value) -> bool {
    if parsed.get("tool_type").and_then(|v| v.as_str()) == Some("graph") {
        return true;
    }
    if parsed
        .get("category")
        .and_then(|v| v.as_str())
        .is_some_and(|c| c == "graphs" || c.ends_with("/graphs"))
    {
        return true;
    }
    parsed
        .get("config")
        .map(|cfg| cfg.get("nodes").is_some() && cfg.get("start").is_some())
        .unwrap_or(false)
}

#[derive(Debug)]
pub(crate) struct SignTarget {
    pub(crate) kind: String,
    pub(crate) bare_id: String,
}

pub(crate) fn parse_sign_target(item_ref: &str) -> Result<SignTarget> {
    if !is_glob_ref(item_ref) {
        let canonical = CanonicalRef::parse(item_ref)
            .map_err(|e| anyhow!("malformed canonical ref `{item_ref}`: {e}"))?;
        if canonical.suffix.is_some() {
            bail!("malformed canonical ref `{item_ref}`: sign refs do not support suffixes");
        }
        return Ok(SignTarget {
            kind: canonical.kind,
            bare_id: canonical.bare_id,
        });
    }

    let colon_pos = item_ref
        .find(':')
        .ok_or_else(|| anyhow!("malformed canonical ref `{item_ref}`: bare refs are rejected"))?;
    let kind = &item_ref[..colon_pos];
    let bare_id = &item_ref[colon_pos + 1..];

    if kind.is_empty()
        || !kind
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        bail!("malformed canonical ref `{item_ref}`: invalid kind `{kind}`");
    }
    if bare_id.is_empty() {
        bail!("malformed canonical ref `{item_ref}`: empty bare_id after kind");
    }
    if bare_id.contains('@') {
        bail!("malformed canonical ref `{item_ref}`: glob refs do not support suffixes");
    }
    if bare_id.starts_with('/')
        || bare_id.ends_with('/')
        || bare_id.contains("//")
        || bare_id
            .split('/')
            .any(|segment| segment == "." || segment == "..")
    {
        bail!("malformed canonical ref `{item_ref}`: unsafe glob bare_id `{bare_id}`");
    }
    if !bare_id
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '*' | '?'))
    {
        bail!(
            "malformed canonical ref `{item_ref}`: glob bare_id contains invalid characters: {bare_id}"
        );
    }

    Ok(SignTarget {
        kind: kind.to_string(),
        bare_id: bare_id.to_string(),
    })
}

/// Reverse-map a path-shaped argument to the canonical ref `sign` expects.
///
/// Returns e.g. `graph:snap-track/daily_profile_pipeline` for
/// `.ryeos/graphs/snap-track/daily_profile_pipeline.yaml`. `None` if the arg
/// doesn't look like a path, isn't under the source `.ryeos/` root, or doesn't
/// match a known kind directory + extension. A path under the project `.ryeos/`
/// maps to exactly one ref, so the caller signs the resolved ref directly.
pub(crate) fn resolve_path_to_ref(
    arg: &str,
    source: SignSource,
    project_path: Option<&Path>,
    kinds: &KindRegistry,
) -> Option<String> {
    // Only attempt for path-shaped args (avoid hijacking refs/globs).
    if !looks_path_arg(arg) {
        return None;
    }

    let ai_root = source_ai_root(source, project_path).ok()?;
    // Canonicalize both sides so a relative arg resolves against cwd and the
    // `.ryeos/` prefix strip works regardless of how either was spelled.
    let abs = std::fs::canonicalize(arg).ok()?;
    let ai_abs = std::fs::canonicalize(&ai_root).ok()?;
    let rel = abs.strip_prefix(&ai_abs).ok()?;
    let rel_str = rel.to_string_lossy().replace('\\', "/");

    for kind in kinds.kinds() {
        let Some(dir) = kinds.directory(kind) else {
            continue;
        };
        let Some(rest) = rel_str.strip_prefix(&format!("{dir}/")) else {
            continue;
        };
        for ext in kinds.extension_strs(kind).unwrap_or_default() {
            if let Some(bare) = rest.strip_suffix(ext) {
                return Some(format!("{kind}:{bare}"));
            }
        }
    }
    None
}

fn is_glob_ref(s: &str) -> bool {
    s.contains('*') || s.contains('?')
}

pub(crate) fn is_glob(s: &str) -> bool {
    s.contains('*') || s.contains('?')
}

/// Expand a glob pattern in the bare-id position to all matching
/// item files inside `kind_dir`. Mirrors the Python sign tool:
///   * pattern with `/` → `{pattern}{ext}` (interpreted from
///     `kind_dir`)
///   * pattern without `/` → `**/{pattern}{ext}` (recursive)
///   * literal `*` → `**/*{ext}` (every item)
pub(crate) fn glob_match_items(
    kind_dir: &Path,
    kind_schema: &KindSchema,
    pattern: &str,
) -> Result<Vec<PathBuf>> {
    use glob::MatchOptions;
    use glob::glob_with;

    if !kind_dir.is_dir() {
        return Ok(Vec::new());
    }

    let opts = MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    };

    let mut matches: Vec<PathBuf> = Vec::new();
    for spec in &kind_schema.extensions {
        let ext = &spec.ext;
        let pat_with_ext = if pattern == "*" {
            format!("**/*{ext}")
        } else if pattern.contains('/') {
            if pattern.ends_with(ext) {
                pattern.to_string()
            } else {
                format!("{pattern}{ext}")
            }
        } else {
            format!("**/{pattern}{ext}")
        };

        let full_pattern = format!("{}/{}", kind_dir.display(), pat_with_ext);
        let entries = glob_with(&full_pattern, opts)
            .with_context(|| format!("invalid glob pattern: {full_pattern}"))?;
        for entry in entries.flatten() {
            if entry.is_file() {
                matches.push(entry);
            }
        }
    }

    matches.sort();
    matches.dedup();
    Ok(matches)
}

/// Reverse the file's path back to a `bare_id` for reporting.
/// `<kind_dir>/<bare_id><ext>` → `<bare_id>`.
pub(crate) fn derive_bare_id(
    file_path: &Path,
    kind_dir: &Path,
    kind_schema: &KindSchema,
) -> Option<String> {
    let rel = file_path.strip_prefix(kind_dir).ok()?;
    let s = rel.to_string_lossy().to_string();
    for spec in &kind_schema.extensions {
        if let Some(stripped) = s.strip_suffix(&spec.ext) {
            return Some(stripped.to_string());
        }
    }
    None
}

pub(crate) fn source_kind_dir(
    kind_schema: &KindSchema,
    source: SignSource,
    project_path: Option<&Path>,
) -> Result<PathBuf> {
    let ai_root = source_ai_root(source, project_path)?;
    Ok(ai_root.join(&kind_schema.directory))
}

pub(crate) fn source_ai_root(source: SignSource, project_path: Option<&Path>) -> Result<PathBuf> {
    match source {
        SignSource::Project => {
            let p =
                project_path.ok_or_else(|| anyhow!("source=project requires --project path"))?;
            Ok(p.join(ryeos_engine::AI_DIR))
        }
    }
}

/// Result of a batch sign call. Always populated, even for
/// single-item refs (vec of length 1).
///
/// `validated` contains items that were already validly signed and left
/// untouched. `signed` contains items that were (re-)signed. `failed`
/// collects per-item errors. The vectors are ordered by on-disk path.
#[derive(Debug, Default, serde::Serialize)]
pub struct BatchReport {
    /// Items already validly signed, left untouched.
    pub validated: Vec<ItemOutcome>,
    /// Items (re-)signed because unsigned, invalid, wrong signer, or content changed.
    pub signed: Vec<ItemOutcome>,
    pub failed: Vec<ItemOutcome>,
}

impl BatchReport {
    pub fn is_total_success(&self) -> bool {
        self.failed.is_empty()
    }

    pub fn total(&self) -> usize {
        self.validated.len() + self.signed.len() + self.failed.len()
    }

    pub fn extend(&mut self, other: Self) {
        self.validated.extend(other.validated);
        self.signed.extend(other.signed);
        self.failed.extend(other.failed);
    }
}

/// One per-item outcome inside a `BatchReport`.
///
/// Exactly one of `signature` or `error` is `Some`; the
/// `BatchReport.signed` / `BatchReport.failed` partition makes the
/// invariant structural even though serde sees both fields.
#[derive(Debug, serde::Serialize)]
pub struct ItemOutcome {
    pub item_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Number of files in this item's admitted owner-signed source unit that
    /// were conditionally updated. The item descriptor is included when it
    /// changed; zero means every selected source file was already valid.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub source_unit_files_signed: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

pub(crate) fn build_kind_registry(
    bundle_roots: &[PathBuf],
    trust_store: &TrustStore,
) -> Result<KindRegistry> {
    // Kind schemas are node-tier items: they live exclusively under
    // `<bundle-root>/.ryeos/node/engine/kinds/` in node bundles laid down
    // at the bundle roots. They do NOT participate in the
    // project + bundle resolution that operator-edited
    // items use, so this loader scans only bundle roots.
    let mut search = Vec::new();
    for r in bundle_roots {
        let p = r.join(ryeos_engine::AI_DIR).join("node/engine/kinds");
        if p.exists() {
            search.push(p);
        }
    }

    KindRegistry::load_base(&search, trust_store).with_context(|| "load kind registry")
}

/// Build a `ParserDispatcher` mirroring the daemon's bootstrap.
///
/// Loads `parser:` tool descriptors from every signed
/// `parsers/**/*.kind-schema.yaml`-referenced parser tool the
/// kind registry knows about. The native handler registry provides
/// the in-process parsers (`yaml/yaml`, `markdown/frontmatter`, etc.)
/// that the descriptors point at.
pub(crate) fn build_parser_dispatcher(
    bundle_roots: &[PathBuf],
    kinds: &KindRegistry,
    trust_store: &TrustStore,
    isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
) -> Result<ParserDispatcher> {
    let search: Vec<PathBuf> = bundle_roots.to_vec();
    let tagged_search: Vec<(PathBuf, ryeos_engine::resolution::TrustClass)> = bundle_roots
        .iter()
        .map(|r| {
            (
                r.clone(),
                ryeos_engine::resolution::TrustClass::TrustedBundle,
            )
        })
        .collect();
    let (parser_tools, _duplicates) = ParserRegistry::load_base(&search, trust_store, kinds)
        .with_context(|| "load parser tool descriptors")?;
    let handlers = HandlerRegistry::load_base(&tagged_search, trust_store, isolation)
        .with_context(|| "load handler descriptors")?;
    Ok(ParserDispatcher::new(parser_tools, Arc::new(handlers)))
}

/// Sign a file in place using the kind's signature envelope.
///
/// Idempotent: if the file already carries a valid signature (matching body
/// hash, signer fingerprint, and cryptographic verification) for the current
/// user key, the file is left untouched and `SignOutcome::Unchanged` is
/// returned. Otherwise the file is (re-)signed atomically.
///
pub(super) fn sign_in_place_with_key(
    input: &Path,
    validated_content: &str,
    envelope: &SignatureEnvelope,
    signing_key: &SigningKey,
    source_selection: Option<(&KindSchema, &str)>,
) -> Result<SignOutcome> {
    let parent_path = input
        .parent()
        .ok_or_else(|| anyhow!("sign target has no parent directory"))?;
    let name = input
        .file_name()
        .ok_or_else(|| anyhow!("sign target has no file name"))?;
    let parent = lillux::PinnedDirectory::open(parent_path)?
        .ok_or_else(|| anyhow!("sign target parent is unavailable"))?;
    let _lock = parent.lock_exclusive()?;
    let incumbent = parent
        .open_regular(name, false)?
        .ok_or_else(|| anyhow!("sign target is not a regular file"))?;
    let observation = lillux::observe_open_regular_file(&incumbent)?;
    let incumbent_bytes = lillux::read_open_regular_file_stable_bounded(
        &incumbent,
        &observation,
        ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
    )?;
    if incumbent_bytes != validated_content.as_bytes() {
        bail!("sign target changed after validation; no bytes were modified");
    }
    let incumbent_full_mode = observation.full_permission_mode()?;
    if incumbent_full_mode & 0o7000 != 0 {
        bail!("sign refuses a source item with set-id or sticky permission bits");
    }
    let incumbent_mode = observation.permission_mode()?;
    let verifying_key = signing_key.verifying_key();
    let fingerprint = lillux::signature::compute_fingerprint(&verifying_key);

    let (stripped, _) = lillux::signature::strip_canonical_signature_with_envelope(
        validated_content,
        &envelope.prefix,
        envelope.suffix.as_deref(),
        envelope.after_shebang,
    )?;

    // Check if already validly signed: hash + fingerprint + sig verification
    if is_already_validly_signed_operator(
        validated_content,
        &stripped,
        &verifying_key,
        &fingerprint,
        envelope,
    ) {
        ensure_sign_source_selection(&parent, name, source_selection, true)?;
        parent.ensure_regular_entry_matches(name, Some(&incumbent))?;
        parent.ensure_path_binding()?;
        return Ok(SignOutcome::Unchanged {
            file: input.display().to_string(),
            signer_fingerprint: fingerprint,
            content_digest: lillux::sha256_hex(&incumbent_bytes),
        });
    }

    let signed = lillux::signature::try_sign_content_with_options(
        &stripped,
        signing_key,
        &envelope.prefix,
        envelope.suffix.as_deref(),
        envelope.after_shebang,
    )?;
    if signed.len() as u64 > ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES {
        bail!("signed item exceeds the item source byte limit");
    }

    let expected = incumbent_bytes;
    let expected_observation = observation.clone();
    let mut durability_uncertain = false;
    parent.ensure_path_binding()?;
    ensure_sign_source_selection(&parent, name, source_selection, true)?;
    let selection_parent = parent.try_clone()?;
    let selection_name = name.to_owned();
    if let Err(error) = parent.replace_bytes_if_matches_atomic(
        name,
        Some(&incumbent),
        move |current| {
            // The atomic replacement has moved the exact incumbent to its
            // private quarantine before invoking this callback. Re-prove the
            // extension-priority negatives here, but let the selected live
            // name be absent; the quarantined descriptor below is the
            // positive identity proof at this linearization point.
            ensure_sign_source_selection(
                &selection_parent,
                &selection_name,
                source_selection,
                false,
            )?;
            let observed = lillux::observe_open_regular_file(current)?;
            if !observed.matches_quarantined_incumbent(&expected_observation) {
                bail!("sign target metadata changed before publication");
            }
            let current = current.try_clone()?;
            let current = lillux::read_open_regular_file_stable_bounded(
                &current,
                &observed,
                ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
            )?;
            if current != expected {
                bail!("sign target bytes changed before publication");
            }
            Ok(())
        },
        signed.as_bytes(),
        incumbent_mode,
    ) {
        if error.namespace_committed() {
            if let Err(sync_error) = parent.sync() {
                durability_uncertain = true;
                tracing::warn!(
                    error = %error,
                    sync_error = %sync_error,
                    "item signature committed but parent durability could not be re-established"
                );
            }
        } else {
            return Err(anyhow!(error));
        }
    }
    let signature_line = extract_signature_line(&signed, &envelope.prefix)
        .unwrap_or_else(|| "signature applied".to_string());

    Ok(SignOutcome::Signed {
        content_digest: lillux::sha256_hex(signed.as_bytes()),
        report: SignatureReport {
            file: input.display().to_string(),
            signer_fingerprint: fingerprint,
            signature_line,
            updated_at: lillux::time::iso8601_now(),
            durability_uncertain,
        },
    })
}

fn ensure_sign_source_selection(
    parent: &lillux::PinnedDirectory,
    selected_name: &std::ffi::OsStr,
    source_selection: Option<(&KindSchema, &str)>,
    selected_must_be_live: bool,
) -> Result<()> {
    let Some((schema, bare_id)) = source_selection else {
        return Ok(());
    };
    let selected_name = selected_name
        .to_str()
        .ok_or_else(|| anyhow!("sign target name is not UTF-8"))?;
    let stem = bare_id.rsplit_once('/').map_or(bare_id, |(_, stem)| stem);
    for extension in &schema.extensions {
        let candidate = format!("{stem}{}", extension.ext);
        let entry = parent.entry_no_follow(std::ffi::OsStr::new(&candidate))?;
        if candidate == selected_name {
            return if selected_must_be_live {
                match entry {
                    Some(entry) if entry.entry_type == lillux::PinnedEntryType::Regular => Ok(()),
                    _ => bail!("canonical sign source changed before publication"),
                }
            } else if entry.is_none() {
                Ok(())
            } else {
                bail!("canonical sign source was replaced during publication")
            };
        }
        if entry.is_some_and(|entry| entry.entry_type == lillux::PinnedEntryType::Regular) {
            bail!("a higher-priority item source appeared before signature publication");
        }
    }
    bail!("selected sign source extension is no longer registered")
}

/// Publish an already parser- and kind-validated item through the same
/// descriptor-pinned conditional authoring boundary used by operator sign.
/// Bundle authoring runs inside a private staged generation, but still must
/// not grow a second raw temp-file/rename implementation.
pub(super) fn sign_validated_in_place_with_key(
    input: &Path,
    validated_content: &str,
    envelope: &SignatureEnvelope,
    signing_key: &SigningKey,
) -> Result<bool> {
    Ok(matches!(
        sign_validated_in_place_with_key_outcome(input, validated_content, envelope, signing_key)?,
        SignOutcome::Signed { .. }
    ))
}

pub(super) fn sign_validated_in_place_with_key_outcome(
    input: &Path,
    validated_content: &str,
    envelope: &SignatureEnvelope,
    signing_key: &SigningKey,
) -> Result<SignOutcome> {
    sign_in_place_with_key(input, validated_content, envelope, signing_key, None)
}

/// Check whether `existing` (full file content) already carries a valid
/// signature for `body` (stripped content) signed by `signing_key`.
///
/// Returns true only when all three conditions hold:
///   1. the parsed header's content hash matches the body,
///   2. the signer fingerprint matches the current key, and
///   3. the signature verifies against the hash.
fn is_already_validly_signed_operator(
    existing: &str,
    body: &str,
    verifying_key: &lillux::crypto::VerifyingKey,
    fingerprint: &str,
    envelope: &SignatureEnvelope,
) -> bool {
    let Some(header) = ryeos_engine::item_resolution::parse_signature_header(existing, envelope)
    else {
        return false;
    };

    lillux::signature::is_valid_signature_for(
        &header.content_hash,
        &header.signature_b64,
        &header.signer_fingerprint,
        body,
        verifying_key,
        fingerprint,
    )
}

/// Outcome of signing a single item via `sign_in_place`.
struct SignOneResult {
    outcome: SignOutcome,
    warnings: Vec<String>,
    executor_id: Option<String>,
    resulting_content_digest: String,
    /// The item file as it stood before it was signed.
    content_before: String,
}

/// Record the signature just written as a revision of the item, signed by the
/// operator's key.
fn record_signed_revision(
    project_path: Option<&Path>,
    signing_key: &SigningKey,
    item_ref: &str,
    file_path: &Path,
    content_before: &str,
) -> Result<()> {
    let project_root =
        project_path.ok_or_else(|| anyhow!("project source has no authoritative root"))?;
    let after = lillux::read_regular_file_bounded_no_follow(
        file_path,
        ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
    )
    .with_context(|| format!("read signed {}", file_path.display()))?;
    crate::actions::revision::record_operator_change(
        project_root,
        signing_key,
        item_ref,
        file_path,
        Some(content_before.as_bytes()),
        Some(after.as_slice()),
        "sign",
    )
    .map(|_| ())
}

pub(super) enum SignOutcome {
    /// Already valid, left untouched.
    Unchanged {
        file: String,
        signer_fingerprint: String,
        content_digest: String,
    },
    /// (Re-)signed in place.
    Signed {
        report: SignatureReport,
        content_digest: String,
    },
}

impl SignOutcome {
    pub(super) fn content_digest(&self) -> &str {
        match self {
            Self::Unchanged { content_digest, .. } | Self::Signed { content_digest, .. } => {
                content_digest
            }
        }
    }

    pub(super) fn durability_uncertain(&self) -> bool {
        match self {
            Self::Unchanged { .. } => false,
            Self::Signed { report, .. } => report.durability_uncertain,
        }
    }
}

#[derive(Debug, serde::Serialize)]
pub struct SignatureReport {
    pub file: String,
    pub signer_fingerprint: String,
    pub signature_line: String,
    pub updated_at: String,
    pub durability_uncertain: bool,
}

fn extract_signature_line(content: &str, prefix: &str) -> Option<String> {
    let needle = format!("{prefix} ryeos:signed:");
    content
        .lines()
        .find(|l| l.starts_with(&needle))
        .map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lillux::crypto::SigningKey;
    use rand::rngs::OsRng;

    fn live_bundle_engine(operator: &SigningKey) -> ryeos_engine::engine::Engine {
        let operator_vk = operator.verifying_key();
        let trust_store = ryeos_engine::trust::TrustStore::from_signers(vec![
            ryeos_engine::trust::TrustedSigner {
                fingerprint: lillux::signature::compute_fingerprint(
                    &ryeos_engine::test_support::platform_author_verifying_key(),
                ),
                verifying_key: ryeos_engine::test_support::platform_author_verifying_key(),
                label: Some("test-support: platform author".into()),
            },
            ryeos_engine::trust::TrustedSigner {
                fingerprint: lillux::signature::compute_fingerprint(
                    &ryeos_engine::test_support::dev_publisher_verifying_key(),
                ),
                verifying_key: ryeos_engine::test_support::dev_publisher_verifying_key(),
                label: Some("test-support: dev publisher".into()),
            },
            ryeos_engine::trust::TrustedSigner {
                fingerprint: lillux::signature::compute_fingerprint(&operator_vk),
                verifying_key: operator_vk,
                label: Some("source-unit-sign-test".into()),
            },
        ]);
        let core = ryeos_engine::test_support::core_bundle_root();
        let workflow = ryeos_engine::test_support::workflow_bundle_roots();
        let kind_roots: Vec<_> = std::iter::once(&core)
            .chain(workflow.iter())
            .map(|root| {
                root.join(ryeos_engine::AI_DIR)
                    .join(ryeos_engine::KIND_SCHEMAS_DIR)
            })
            .collect();
        let kinds = KindRegistry::load_base(&kind_roots, &trust_store).unwrap();
        let mut roots = vec![core];
        roots.extend(workflow);
        let registered_roots = roots
            .iter()
            .zip(["core", "knowledge", "directive", "graph"])
            .map(
                |(root, name)| ryeos_engine::item_resolution::RegisteredBundleRoot {
                    owned_namespaces: Vec::new(),
                    name: name.to_owned(),
                    canonical_root: root.clone(),
                },
            )
            .collect();
        let (parser_tools, _) = ParserRegistry::load_base(&roots, &trust_store, &kinds).unwrap();
        let handlers = ryeos_engine::test_support::load_live_handler_registry();
        let parsers = ParserDispatcher::new(parser_tools, Arc::clone(&handlers));
        let composers =
            ryeos_engine::composers::ComposerRegistry::from_kinds(&kinds, &handlers).unwrap();
        ryeos_engine::engine::Engine::new(kinds, parsers, roots)
            .with_trust_store(trust_store.clone())
            .with_node_trust_store(trust_store)
            .with_composers(composers)
            .with_registered_bundle_roots(registered_roots)
    }

    fn revision_bodies(
        project: &Path,
        kind: &str,
        bare_id: &str,
    ) -> Vec<ryeos_node_runtime::item_revision::RevisionBody> {
        let directory = project.join(".ryeos/revisions").join(kind).join(bare_id);
        let mut names: Vec<_> = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
            .iter()
            .map(|name| {
                let text = std::fs::read_to_string(directory.join(name)).unwrap();
                let (_, body) = text.split_once('\n').unwrap();
                serde_yaml::from_str(body).unwrap()
            })
            .collect()
    }

    fn no_ignore() -> ryeos_state::ignore::IgnoreMatcher {
        ryeos_state::ignore::IgnoreMatcher::from_config(&ryeos_state::ignore::IgnoreConfig {
            patterns: Vec::new(),
        })
        .unwrap()
    }

    #[test]
    fn operator_sign_and_remove_are_recorded_as_operator_signed_revisions() {
        let project_dir = tempfile::tempdir().unwrap();
        let project = project_dir.path();
        let item = project.join(".ryeos/knowledge/notes/a.yaml");
        std::fs::create_dir_all(item.parent().unwrap()).unwrap();
        std::fs::write(&item, "title: first\n").unwrap();
        let key = SigningKey::generate(&mut OsRng);
        let engine = live_bundle_engine(&key);
        let ignore = no_ignore();
        let sign = || {
            let report =
                run_sign_online("knowledge:notes/a", project, &engine, &ignore, &key).unwrap();
            assert!(report.is_total_success(), "{report:?}");
        };

        sign();
        let signed_once = std::fs::read(&item).unwrap();
        std::fs::write(&item, "title: second\n").unwrap();
        sign();
        let signed_twice = std::fs::read(&item).unwrap();
        // Signing an already-signed item changes nothing and records nothing.
        sign();

        let removed = crate::actions::revision::remove_item(
            &engine.kinds,
            &key,
            "knowledge:notes/a",
            project,
        )
        .unwrap();
        assert_eq!(removed.revision, 3);
        assert!(!item.exists());

        let bodies = revision_bodies(project, "knowledge", "notes/a");
        assert_eq!(bodies.len(), 3);
        let fingerprint = format!(
            "fp:{}",
            lillux::signature::compute_fingerprint(&key.verifying_key())
        );
        assert!(bodies.iter().all(|body| {
            body.actor.fingerprint == fingerprint
                && body.actor.role == ryeos_node_runtime::item_revision::ActorRole::Operator
        }));
        assert_eq!(
            bodies[0].before_digest,
            Some(lillux::sha256_hex(b"title: first\n"))
        );
        assert_eq!(
            bodies[0].after_digest,
            Some(lillux::sha256_hex(&signed_once))
        );
        assert_eq!(
            bodies[1].before_digest,
            Some(lillux::sha256_hex(b"title: second\n"))
        );
        assert_eq!(
            bodies[1].after_digest,
            Some(lillux::sha256_hex(&signed_twice))
        );
        assert_eq!(bodies[2].before_digest, bodies[1].after_digest);
        assert!(bodies[2].is_tombstone());
        assert_eq!(bodies[2].provenance["action"], "remove");
        assert_eq!(bodies[0].provenance["action"], "sign");
    }

    #[test]
    fn revision_records_cannot_be_signed_or_removed_by_hand() {
        let project_dir = tempfile::tempdir().unwrap();
        let key = SigningKey::generate(&mut OsRng);
        let engine = live_bundle_engine(&key);
        let ignore = no_ignore();
        let error = run_sign_online(
            "revision:knowledge/notes/a/00000001",
            project_dir.path(),
            &engine,
            &ignore,
            &key,
        )
        .unwrap_err();
        assert!(error.to_string().contains("revision records"), "{error:#}");
        let error = crate::actions::revision::remove_item(
            &engine.kinds,
            &key,
            "revision:knowledge/notes/a/00000001",
            project_dir.path(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("revision records"), "{error:#}");
    }

    #[test]
    fn sign_source_parses_project() {
        assert_eq!(SignSource::parse("project").unwrap(), SignSource::Project);
    }

    #[test]
    fn sign_source_rejects_operator() {
        let err = SignSource::parse("operator").unwrap_err();
        assert!(
            err.to_string().contains("operator") && err.to_string().contains("rejected"),
            "expected operator-rejected error, got: {err}"
        );
    }

    #[test]
    fn sign_source_rejects_system() {
        let err = SignSource::parse("system").unwrap_err();
        assert!(
            err.to_string().contains("system") && err.to_string().contains("rejected"),
            "expected system-rejected error, got: {err}"
        );
    }

    #[test]
    fn sign_source_rejects_unknown() {
        let err = SignSource::parse("network").unwrap_err();
        assert!(
            err.to_string().contains("unknown source"),
            "expected unknown-source error, got: {err}"
        );
    }

    #[test]
    fn run_sign_rejects_malformed_canonical_ref() {
        // `not-a-ref` has no `:` — CanonicalRef::parse fails. We
        // never reach trust-store / kind-registry loading.
        let err = run_sign(
            Path::new("/nonexistent"),
            "not-a-ref",
            None,
            SignSource::Project,
            &SigningKey::generate(&mut OsRng),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("malformed canonical ref"),
            "expected malformed-ref error, got: {err}"
        );
    }

    #[test]
    fn parse_sign_target_accepts_globs() {
        let target = parse_sign_target("knowledge:smoke/*").unwrap();
        assert_eq!(target.kind, "knowledge");
        assert_eq!(target.bare_id, "smoke/*");

        let target = parse_sign_target("directive:agent/**/*").unwrap();
        assert_eq!(target.kind, "directive");
        assert_eq!(target.bare_id, "agent/**/*");
    }

    #[test]
    fn parse_sign_target_rejects_suffixes() {
        let err = parse_sign_target("knowledge:smoke/entry@t:2026-06-07T00:00:00Z").unwrap_err();
        assert!(err.to_string().contains("do not support suffixes"));

        let err = parse_sign_target("knowledge:smoke/*@t:2026-06-07T00:00:00Z").unwrap_err();
        assert!(err.to_string().contains("do not support suffixes"));
    }

    #[test]
    fn parse_sign_target_rejects_unsafe_globs() {
        let err = parse_sign_target("knowledge:../*").unwrap_err();
        assert!(err.to_string().contains("unsafe glob bare_id"));

        let err = parse_sign_target("knowledge:smoke/[abc]").unwrap_err();
        assert!(err.to_string().contains("invalid characters"));
    }

    #[test]
    fn sign_in_place_refuses_bytes_that_moved_after_validation() {
        let tmp = tempfile::tempdir().unwrap();
        let key = SigningKey::generate(&mut OsRng);

        let item_path = tmp.path().join("item.yaml");
        std::fs::write(&item_path, "name: unvalidated\n").unwrap();
        let envelope = SignatureEnvelope {
            prefix: "#".to_string(),
            suffix: None,
            after_shebang: false,
        };

        let validated = "name: validated\n";
        let error = sign_in_place_with_key(&item_path, validated, &envelope, &key, None)
            .err()
            .expect("changed bytes must be refused");
        assert!(error.to_string().contains("changed after validation"));
        assert_eq!(
            std::fs::read_to_string(&item_path).unwrap(),
            "name: unvalidated\n"
        );
    }

    #[test]
    fn sign_in_place_preserves_crlf_and_verifies_the_exact_resolution_body() {
        let tmp = tempfile::tempdir().unwrap();
        let key = SigningKey::generate(&mut OsRng);
        let item_path = tmp.path().join("item.yaml");
        let body = "version: \"1.0.0\"\r\nname: fixture\r\n";
        std::fs::write(&item_path, body.as_bytes()).unwrap();
        let envelope = SignatureEnvelope {
            prefix: "#".to_owned(),
            suffix: None,
            after_shebang: false,
        };

        assert!(matches!(
            sign_in_place_with_key(&item_path, body, &envelope, &key, None).unwrap(),
            SignOutcome::Signed { .. }
        ));
        let signed = std::fs::read_to_string(&item_path).unwrap();
        let (stripped, header) =
            lillux::signature::strip_canonical_signature_with_envelope(&signed, "#", None, false)
                .unwrap();
        assert_eq!(stripped, body);
        let header = header.unwrap();
        let fingerprint = lillux::signature::compute_fingerprint(&key.verifying_key());
        assert!(lillux::signature::is_valid_signature_for(
            &header.content_hash,
            &header.signature_b64,
            &header.signer_fingerprint,
            &stripped,
            &key.verifying_key(),
            &fingerprint,
        ));
        assert!(signed.contains("\r\nversion: \"1.0.0\"\r\n"));
    }

    #[test]
    fn phase_two_refuses_a_source_owner_replaced_after_phase_one() {
        let tmp = tempfile::tempdir().unwrap();
        let key = SigningKey::generate(&mut OsRng);
        let item_path = tmp.path().join("item.yaml");
        let body = "version: \"1.0.0\"\nname: fixture\n";
        std::fs::write(&item_path, body).unwrap();
        let envelope = SignatureEnvelope {
            prefix: "#".to_owned(),
            suffix: None,
            after_shebang: false,
        };

        let outcome = sign_in_place_with_key(&item_path, body, &envelope, &key, None).unwrap();
        let phase_one_digest = outcome.content_digest().to_owned();
        assert_eq!(
            phase_one_digest,
            lillux::sha256_hex(&std::fs::read(&item_path).unwrap())
        );

        let replacement = lillux::signature::sign_content_with_options(
            "version: \"1.0.0\"\nname: replacement\n",
            &key,
            &envelope.prefix,
            envelope.suffix.as_deref(),
            envelope.after_shebang,
        );
        std::fs::write(&item_path, replacement).unwrap();

        let error = require_exact_signed_source_owner(&item_path, &phase_one_digest).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("changed after descriptor validation")
        );
    }

    #[test]
    fn batch_signs_dependency_before_source_admission_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path();
        let namespace = project.join(".ryeos/tools/example");
        std::fs::create_dir_all(namespace.join("lib")).unwrap();
        std::fs::write(
            namespace.join("runtime.yaml"),
            r#"category: example
name: runtime
version: "1.0.0"
executor_id: "@subprocess"
execution_protocol: protocol:ryeos/core/opaque
effects: live
filesystem_authority: captured_execution
network_authority: isolated
source_scope:
  location: item_namespace
  load_roots: [item_directory, namespace_root, namespace_lib]
  materialization: read_only
config:
  command: /bin/false
  args: []
  input_data: "${params_json}"
  timeout_secs: 10
"#,
        )
        .unwrap();
        std::fs::write(
            namespace.join("program.py"),
            r#"# ryeos-tool:
#   category: example
#   name: program
#   version: "1.0.0"
#   executor_id: tool:example/runtime
#   execution_protocol: protocol:ryeos/core/opaque
#   effects: live
#   filesystem_authority: captured_execution
#   network_authority: isolated

print("fixture")
"#,
        )
        .unwrap();
        let shell_tool = namespace.join("shell-program.sh");
        std::fs::write(
            &shell_tool,
            r#"#!/usr/bin/env bash
# ryeos-tool:
#   category: example
#   name: shell-program
#   version: "1.0.0"
#   executor_id: tool:ryeos/core/runtimes/bash/script
#   execution_protocol: protocol:ryeos/core/tool_callback
#   effects: live
#   filesystem_authority: captured_execution
#   network_authority: isolated

printf '%s\n' fixture
"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&shell_tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let helper = namespace.join("lib/helper.py");
        std::fs::write(&helper, "VALUE = 1\n").unwrap();
        let shell_helper = namespace.join("lib/helper.sh");
        std::fs::write(
            &shell_helper,
            "#!/usr/bin/env bash\nprintf '%s\\n' fixture\n",
        )
        .unwrap();
        let key = SigningKey::generate(&mut OsRng);
        let engine = live_bundle_engine(&key);
        let ignore =
            ryeos_state::ignore::IgnoreMatcher::from_config(&ryeos_state::ignore::IgnoreConfig {
                patterns: Vec::new(),
            })
            .unwrap();
        // `program.py` sorts before the runtime it names. The batch must sign
        // every selected descriptor before resolving either source policy,
        // and must leave the excluded `lib/` helper for phase two.
        let refs = vec!["tool:*".to_owned()];

        let first = run_sign_online_batch(&refs, project, &engine, &ignore, &key).unwrap();
        assert!(first.failed.is_empty(), "{:#?}", first.failed);
        assert_eq!(first.total(), 3);
        assert_eq!(first.signed.len(), 3);
        assert!(
            first
                .signed
                .iter()
                .any(|entry| entry.source_unit_files_signed != 0)
        );
        assert!(
            std::fs::read_to_string(&helper)
                .unwrap()
                .contains("ryeos:signed:")
        );
        let signed_shell = std::fs::read_to_string(&shell_helper).unwrap();
        assert!(signed_shell.starts_with("#!/usr/bin/env bash\n# ryeos:signed:"));
        let signed_shell_tool = std::fs::read_to_string(&shell_tool).unwrap();
        assert!(signed_shell_tool.starts_with("#!/usr/bin/env bash\n# ryeos:signed:"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_ne!(
                std::fs::metadata(&shell_tool).unwrap().permissions().mode() & 0o111,
                0
            );
        }

        let second = run_sign_online_batch(&refs, project, &engine, &ignore, &key).unwrap();
        assert!(second.failed.is_empty(), "{:#?}", second.failed);
        assert!(second.signed.is_empty(), "{:#?}", second.signed);
        assert_eq!(second.validated.len(), 3);
        assert!(
            second
                .validated
                .iter()
                .all(|entry| entry.source_unit_files_signed == 0)
        );
    }

    #[test]
    fn sign_in_place_keeps_canonical_source_authority_during_quarantine() {
        let tmp = tempfile::tempdir().unwrap();
        let key = SigningKey::generate(&mut OsRng);
        let item_path = tmp.path().join("item.yaml");
        let body = "version: \"1.0.0\"\nname: fixture\n";
        std::fs::write(&item_path, body).unwrap();
        let envelope = SignatureEnvelope {
            prefix: "#".to_owned(),
            suffix: None,
            after_shebang: false,
        };
        let schema = KindSchema {
            directory: "items".to_owned(),
            excluded_directories: Vec::new(),
            extensions: vec![ryeos_engine::kind_registry::ExtensionSpec {
                ext: ".yaml".to_owned(),
                parser: "parser:ryeos/core/yaml".to_owned(),
                signature: envelope.clone(),
            }],
            extraction_rules: Default::default(),
            resolution: Vec::new(),
            effective_trust: Default::default(),
            content: None,
            execution: None,
            thread_profile: None,
            composed_value_contract: ryeos_engine::contracts::ValueShape::any_mapping(),
            composer: "handler:ryeos/core/identity".to_owned(),
            composer_config: serde_json::Value::Null,
            runtime: None,
            inventory_kinds: Vec::new(),
            inventory_schema_keys: Vec::new(),
            inventory_policy: Default::default(),
            launch_trust: None,
            project_shadowing: Default::default(),
            runtime_authoring: Default::default(),
            standing_endorsement: Default::default(),
            activation: Default::default(),
            version: None,
            display_name: None,
        };

        assert!(matches!(
            sign_in_place_with_key(&item_path, body, &envelope, &key, Some((&schema, "item")),)
                .unwrap(),
            SignOutcome::Signed { .. }
        ));
        assert!(
            std::fs::read_to_string(&item_path)
                .unwrap()
                .starts_with("# ryeos:signed:")
        );

        let content_schema = KindSchema {
            content: Some(ryeos_engine::kind_registry::KindContentSchema {
                external_content: ryeos_engine::kind_registry::KindExternalContentDecl {
                    realization_derived: ryeos_state::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY
                        .to_owned(),
                    allowed_roots: Vec::new(),
                    allowed_mount_roots: vec![
                        ryeos_engine::external_content::ExternalContentMountRoot::Project,
                    ],
                    max_declarations: 1,
                    large_content: None,
                },
            }),
            ..schema.clone()
        };
        validate_authored_external_content(
            &serde_json::json!({
                "external_content": [{
                    "id": "runtime",
                    "kind": "file",
                    "mode": "pinned",
                    "digest": "a".repeat(64),
                    "mount_root": "project",
                    "mount": "runtime"
                }]
            }),
            &content_schema,
            ryeos_engine::external_content::DeclaringAuthority::Project,
        )
        .expect("signing honors a non-executable kind-owned content contract");
    }

    #[test]
    fn sign_warnings_flags_tool_with_null_executor_id() {
        let parsed = serde_json::json!({"executor_id": null});
        let warnings = sign_warnings("tool", &parsed);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("executor_id: null"));

        assert!(
            sign_warnings("tool", &serde_json::json!({"executor_id": "@subprocess"})).is_empty()
        );
        assert!(sign_warnings("knowledge", &parsed).is_empty());
    }

    #[test]
    fn a_glob_expands_before_signing_and_a_file_created_afterwards_is_not_signed() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path();
        let notes = project.join(".ryeos/knowledge/notes");
        std::fs::create_dir_all(&notes).unwrap();
        std::fs::write(notes.join("a.yaml"), "title: a\n").unwrap();
        std::fs::write(notes.join("b.yaml"), "title: b\n").unwrap();
        let key = SigningKey::generate(&mut OsRng);
        let engine = live_bundle_engine(&key);
        let refs = vec!["knowledge:notes/*".to_owned()];

        let enumerated =
            enumerate_with(&engine.kinds, &refs, project, SignSource::Project).unwrap();
        // Each re-signed item also signs its revision record with the same
        // key, so the consent names both.
        assert_eq!(
            enumerated.item_refs,
            [
                "knowledge:notes/a",
                "knowledge:notes/a revision record",
                "knowledge:notes/b",
                "knowledge:notes/b revision record"
            ]
        );

        // The consent was given for those two; this one appears afterwards.
        std::fs::write(notes.join("late.yaml"), "title: late\n").unwrap();
        let prepared = sign_target_descriptors(
            "knowledge:notes/*",
            Some(project),
            SignSource::Project,
            &engine.kinds,
            &engine.parser_dispatcher,
            &key,
            Some(&enumerated.files),
        )
        .unwrap();
        assert_eq!(prepared.report.signed.len(), 2, "{:?}", prepared.report);
        assert!(
            std::fs::read_to_string(notes.join("a.yaml"))
                .unwrap()
                .contains("ryeos:signed:")
        );
        assert_eq!(
            std::fs::read_to_string(notes.join("late.yaml")).unwrap(),
            "title: late\n"
        );
    }

    #[test]
    fn a_file_created_after_the_consent_refuses_the_batch_before_any_signature() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path();
        let notes = project.join(".ryeos/knowledge/notes");
        std::fs::create_dir_all(&notes).unwrap();
        std::fs::write(notes.join("a.yaml"), "title: a\n").unwrap();
        let key = SigningKey::generate(&mut OsRng);
        let engine = live_bundle_engine(&key);
        let refs = vec!["knowledge:notes/*".to_owned()];
        let enumerated =
            enumerate_with(&engine.kinds, &refs, project, SignSource::Project).unwrap();
        refuse_unconsented_targets(
            &refs,
            Some(project),
            SignSource::Project,
            &engine.kinds,
            &enumerated.files,
        )
        .unwrap();

        std::fs::write(notes.join("late.yaml"), "title: late\n").unwrap();
        let refused = refuse_unconsented_targets(
            &refs,
            Some(project),
            SignSource::Project,
            &engine.kinds,
            &enumerated.files,
        )
        .unwrap_err();
        assert!(
            format!("{refused:#}").contains("item_signing_tree_changed"),
            "{refused:#}"
        );
        assert_eq!(
            std::fs::read_to_string(notes.join("a.yaml")).unwrap(),
            "title: a\n"
        );
    }

    fn source_unit_project(project: &Path) -> PathBuf {
        let namespace = project.join(".ryeos/tools/example");
        std::fs::create_dir_all(namespace.join("lib")).unwrap();
        std::fs::write(
            namespace.join("runtime.yaml"),
            r#"category: example
name: runtime
version: "1.0.0"
executor_id: "@subprocess"
execution_protocol: protocol:ryeos/core/opaque
effects: live
filesystem_authority: captured_execution
network_authority: isolated
source_scope:
  location: item_namespace
  load_roots: [item_directory, namespace_root, namespace_lib]
  materialization: read_only
config:
  command: /bin/false
  args: []
  input_data: "${params_json}"
  timeout_secs: 10
"#,
        )
        .unwrap();
        std::fs::write(
            namespace.join("program.py"),
            r#"# ryeos-tool:
#   category: example
#   name: program
#   version: "1.0.0"
#   executor_id: tool:example/runtime
#   execution_protocol: protocol:ryeos/core/opaque
#   effects: live
#   filesystem_authority: captured_execution
#   network_authority: isolated

print("fixture")
"#,
        )
        .unwrap();
        let helper = namespace.join("lib/helper.py");
        std::fs::write(&helper, "VALUE = 1\n").unwrap();
        helper
    }

    #[test]
    fn a_source_unit_signs_under_a_consent_of_items_plus_auxiliary_files_and_not_one_less() {
        let key = SigningKey::generate(&mut OsRng);
        let engine = live_bundle_engine(&key);
        let ignore =
            ryeos_state::ignore::IgnoreMatcher::from_config(&ryeos_state::ignore::IgnoreConfig {
                patterns: Vec::new(),
            })
            .unwrap();
        let refs = vec!["tool:*".to_owned()];

        let enumerate = |project: &Path| {
            let mut enumerated =
                enumerate_with(&engine.kinds, &refs, project, SignSource::Project).unwrap();
            let roots = engine.resolution_roots(
                Some(project.to_path_buf()),
                ryeos_engine::contracts::LogicalProject::Absent(
                    ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
                ),
            );
            add_source_unit_files(
                &mut enumerated,
                &engine.kinds,
                &engine.parser_dispatcher,
                &roots,
                &engine.node_trust_store,
                &ignore,
                project,
            );
            enumerated
        };

        let exact_dir = tempfile::tempdir().unwrap();
        let helper = source_unit_project(exact_dir.path());
        let enumerated = enumerate(exact_dir.path());
        // Two descriptors (each with its revision record) and the one
        // auxiliary file, all named.
        assert_eq!(enumerated.files.len(), 2, "{:?}", enumerated.item_refs);
        assert_eq!(
            enumerated.auxiliary_files,
            std::collections::BTreeSet::from([helper.clone()])
        );
        assert_eq!(enumerated.item_refs.len(), 5, "{:?}", enumerated.item_refs);
        let consented = enumerated.item_refs.len();

        let journals = tempfile::tempdir().unwrap();
        {
            let _consent = lillux::item_signing::consent_for_test(
                &key,
                consented,
                &journals.path().join("exact"),
            )
            .unwrap();
            let report =
                run_sign_online_batch(&refs, exact_dir.path(), &engine, &ignore, &key).unwrap();
            assert!(report.failed.is_empty(), "{:#?}", report.failed);
            assert_eq!(report.signed.len(), 2);
        }
        assert!(
            std::fs::read_to_string(&helper)
                .unwrap()
                .contains("ryeos:signed:")
        );

        let short_dir = tempfile::tempdir().unwrap();
        let short_helper = source_unit_project(short_dir.path());
        let short = enumerate(short_dir.path());
        assert_eq!(short.item_refs.len(), consented);
        {
            let _consent = lillux::item_signing::consent_for_test(
                &key,
                consented - 1,
                &journals.path().join("short"),
            )
            .unwrap();
            let report =
                run_sign_online_batch(&refs, short_dir.path(), &engine, &ignore, &key).unwrap();
            assert!(
                report.failed.iter().any(|outcome| outcome
                    .error
                    .as_deref()
                    .is_some_and(|error| error.contains("item_signing_over_consented_count"))),
                "{report:#?}"
            );
        }
        assert!(
            !std::fs::read_to_string(&short_helper)
                .unwrap()
                .contains("ryeos:signed:")
        );
    }
}
