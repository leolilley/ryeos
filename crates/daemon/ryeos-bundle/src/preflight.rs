use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::sync::Arc;

use ryeos_engine::contracts::{InstanceViolationCode, SignatureEnvelope};
use ryeos_engine::handlers::HandlerRegistry;
use ryeos_engine::item_resolution::parse_signature_header;
use ryeos_engine::kind_registry::KindRegistry;
use ryeos_engine::parsers::{ParseResultCache, ParserDispatcher, ParserRegistry};
use ryeos_engine::trust::TrustStore;

use crate::manifest::{
    BundleManifestSource, MAX_BUNDLE_ITEM_FILE_BYTES, MAX_BUNDLE_MANIFEST_BYTES,
    bundle_file_refusal, derive_provides_kinds, materialize_manifest, parse_current_manifest_body,
    read_bundle_file_bounded, read_bundle_text_bounded, yaml_signature_envelope,
};

mod structure;

use structure::{collect_files_recursive, is_runtime_support_file, validate_regular_tree};

const IDENTITY_COMPOSER: &str = "handler:ryeos/core/identity";

/// The manifest's path as a preflight issue names it.
const MANIFEST_ITEM_PATH: &str = "manifest.yaml";

/// Severity of a preflight validation issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreflightIssueSeverity {
    /// Blocking — bundle verification fails.
    Error,
    /// Non-blocking — informational for authors.
    Warning,
}

/// What a preflight issue is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreflightIssueCode {
    /// An item value breaks its kind's composed-value contract.
    Contract(InstanceViolationCode),
    /// An item's parsed source value breaks its kind's source-value
    /// contract, before any composition.
    SourceContract(InstanceViolationCode),
    /// The manifest or an item is signed by a retired signer. A retired
    /// signer verifies what the node already holds but admits nothing new:
    /// install entry points refuse it, report entry points surface it as a
    /// warning.
    SignerRetired,
    /// The manifest or an item is signed by a retired signer and is not
    /// content the node held when it retired that signer. Every entry point
    /// fails on it.
    SignerRetiredUnheld,
}

impl std::fmt::Display for PreflightIssueCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Contract(code) | Self::SourceContract(code) => std::fmt::Display::fmt(code, f),
            Self::SignerRetired => f.write_str("trust_signer_retired"),
            Self::SignerRetiredUnheld => f.write_str("trust_signer_retired_unheld"),
        }
    }
}

/// A single validation issue found during bundle preflight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightIssue {
    /// Relative path of the item within the bundle (e.g. `tools/my_tool.py`).
    pub item_path: String,
    /// Whether this blocks verification.
    pub severity: PreflightIssueSeverity,
    /// Machine-readable issue code.
    pub code: PreflightIssueCode,
    /// Dot-separated path within the item value (e.g. `launch.mode`).
    pub path: String,
    /// Human-readable description of what was expected.
    pub expected: String,
    /// Human-readable description of what was found.
    pub found: String,
}

/// Warnings collected during a successful preflight verification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreflightReport {
    /// Non-blocking issues (e.g. unknown fields with strict_fields: warn).
    pub warnings: Vec<PreflightIssue>,
}

impl PreflightReport {
    /// Returns true if there are no warnings.
    pub fn is_clean(&self) -> bool {
        self.warnings.is_empty()
    }
}

/// Collect instance validation issues for identity-composed kinds.
///
/// Returns an empty vec for non-identity composers (extends-based kinds
/// are validated post-composition in the resolution pipeline).
fn collect_identity_contract_issues(
    item_rel: &Path,
    kind_schema: &ryeos_engine::kind_registry::KindSchema,
    parsed: &serde_json::Value,
) -> Vec<PreflightIssue> {
    if kind_schema.composer != IDENTITY_COMPOSER {
        return Vec::new();
    }

    let item_path = item_rel.to_string_lossy().to_string();

    let report = kind_schema
        .composed_value_contract
        .validate_instance(parsed);

    let mut issues = Vec::with_capacity(report.errors.len() + report.warnings.len());
    for v in &report.errors {
        issues.push(PreflightIssue {
            item_path: item_path.clone(),
            severity: PreflightIssueSeverity::Error,
            code: PreflightIssueCode::Contract(v.code.clone()),
            path: v.path.clone(),
            expected: v.expected.clone(),
            found: v.found.clone(),
        });
    }
    for v in &report.warnings {
        issues.push(PreflightIssue {
            item_path: item_path.clone(),
            severity: PreflightIssueSeverity::Warning,
            code: PreflightIssueCode::Contract(v.code.clone()),
            path: v.path.clone(),
            expected: v.expected.clone(),
            found: v.found.clone(),
        });
    }
    issues
}

/// Collect source-contract issues for any kind that declares a
/// `source_value_contract`, whatever its composer: the parsed value is checked
/// before composition, so an extends-chain kind is covered too.
fn collect_source_contract_issues(
    item_rel: &Path,
    kind_schema: &ryeos_engine::kind_registry::KindSchema,
    parsed: &serde_json::Value,
) -> Vec<PreflightIssue> {
    let Some(contract) = &kind_schema.source_value_contract else {
        return Vec::new();
    };
    let item_path = item_rel.to_string_lossy().to_string();
    let report = contract.validate_instance(parsed);
    let issue = |severity, v: &ryeos_engine::contracts::InstanceViolation| PreflightIssue {
        item_path: item_path.clone(),
        severity,
        code: PreflightIssueCode::SourceContract(v.code.clone()),
        path: v.path.clone(),
        expected: v.expected.clone(),
        found: v.found.clone(),
    };
    report
        .errors
        .iter()
        .map(|v| issue(PreflightIssueSeverity::Error, v))
        .chain(
            report
                .warnings
                .iter()
                .map(|v| issue(PreflightIssueSeverity::Warning, v)),
        )
        .collect()
}

/// Format a preflight issue as a human-readable string.
fn format_preflight_issue(issue: &PreflightIssue) -> String {
    let label = match (&issue.code, &issue.severity) {
        (PreflightIssueCode::SourceContract(_), PreflightIssueSeverity::Error) => {
            "source contract violation"
        }
        (PreflightIssueCode::SourceContract(_), PreflightIssueSeverity::Warning) => {
            "source contract warning"
        }
        (_, PreflightIssueSeverity::Error) => "contract violation",
        (_, PreflightIssueSeverity::Warning) => "contract warning",
    };
    format!(
        "{}: {} [{}] {}: expected {}, found {}",
        issue.item_path, label, issue.code, issue.path, issue.expected, issue.found,
    )
}

/// The issues for `item_path` (whole-file SHA-256 `content_digest`) when
/// `fingerprint`, which signed it, is retired: always a `SignerRetired`
/// warning, and also a `SignerRetiredUnheld` error when the node did not hold
/// that content when it retired the signer. Empty for any other signer.
fn retired_signer_issues(
    trust_store: &TrustStore,
    fingerprint: &str,
    content_digest: &str,
    item_path: &str,
) -> Vec<PreflightIssue> {
    let Err(refusal) = trust_store.refuse_retired_for_new_registration(fingerprint, item_path)
    else {
        return Vec::new();
    };
    let mut issues = vec![PreflightIssue {
        item_path: item_path.to_string(),
        severity: PreflightIssueSeverity::Warning,
        code: PreflightIssueCode::SignerRetired,
        path: String::new(),
        expected: "an active signer for a new registration".to_string(),
        found: refusal.to_string(),
    }];
    if let Err(unheld) = trust_store.refuse_retired_unheld(fingerprint, content_digest, item_path) {
        issues.push(PreflightIssue {
            item_path: item_path.to_string(),
            severity: PreflightIssueSeverity::Error,
            code: PreflightIssueCode::SignerRetiredUnheld,
            path: String::new(),
            expected: "content the node held when it retired the signer".to_string(),
            found: unheld.to_string(),
        });
    }
    issues
}

/// Report entry points verify what the node holds, so content a retired
/// signer signed that the node did not hold at retirement fails verification.
/// The error text is the typed `trust_signer_retired_unheld:` refusal.
fn fail_retired_unheld(report: PreflightReport) -> Result<PreflightReport> {
    let refusals: Vec<&str> = report
        .warnings
        .iter()
        .filter(|issue| issue.code == PreflightIssueCode::SignerRetiredUnheld)
        .map(|issue| issue.found.as_str())
        .collect();
    if !refusals.is_empty() {
        bail!("{}", refusals.join("\n"));
    }
    Ok(report)
}

/// Install entry points admit content into a new registration, so a retired
/// signer recorded in `report` refuses the whole bundle. The error text is the
/// typed `trust_signer_retired:` refusal, naming the signer and the path.
fn refuse_retired_signers(report: PreflightReport) -> Result<PreflightReport> {
    let refusals: Vec<&str> = report
        .warnings
        .iter()
        .filter(|issue| issue.code == PreflightIssueCode::SignerRetired)
        .map(|issue| issue.found.as_str())
        .collect();
    if !refusals.is_empty() {
        bail!("{}", refusals.join("\n"));
    }
    Ok(report)
}

/// The digests of every file in the bundle at `bundle_root` that
/// `fingerprint` signed, found the way preflight finds them: the manifest,
/// each kind schema, each kind item (read with its kind's signature envelope
/// from `kinds`), and each node route and command. Each such file contributes
/// the digests [`ryeos_engine::trust::held_content_digests`] names it by. Only
/// this bundle's own `.ryeos` tree is read; runtime support files are skipped as
/// preflight skips them.
pub fn signed_file_digests(
    bundle_root: &Path,
    kinds: &KindRegistry,
    fingerprint: &str,
) -> Result<BTreeSet<String>> {
    let ai_dir = bundle_root.join(ryeos_engine::AI_DIR);
    let yaml = yaml_signature_envelope();
    let mut held = BTreeSet::new();

    let manifest = ai_dir.join("manifest.yaml");
    if fs::symlink_metadata(&manifest).is_ok_and(|metadata| metadata.file_type().is_file()) {
        take_signed_file(&manifest, &yaml, fingerprint, &mut held)?;
    }

    let present = |dir: &Path| fs::symlink_metadata(dir).is_ok();
    let mut schemas = Vec::new();
    let schema_dir = ai_dir.join(ryeos_engine::KIND_SCHEMAS_DIR);
    if present(&schema_dir) {
        collect_files_recursive(&schema_dir, &mut schemas)?;
    }
    for schema in schemas {
        let is_schema = schema
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".kind-schema.yaml"));
        if is_schema {
            take_signed_file(&schema, &yaml, fingerprint, &mut held)?;
        }
    }

    for kind_name in kinds.kinds() {
        let Some(kind_schema) = kinds.get(kind_name) else {
            continue;
        };
        let kind_dir = ai_dir.join(&kind_schema.directory);
        if !kind_dir.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        collect_files_recursive(&kind_dir, &mut files)?;
        for file_path in files {
            let ext = file_path.extension().and_then(|e| e.to_str()).unwrap_or("");
            let Some(source_format) = kind_schema.resolved_format_for(&format!(".{ext}")) else {
                continue;
            };
            let rel = file_path.strip_prefix(&ai_dir).unwrap_or(&file_path);
            if is_runtime_support_file(kind_schema.directory.as_str(), rel) {
                continue;
            }
            take_signed_file(&file_path, &source_format.signature, fingerprint, &mut held)?;
        }
    }

    for section in ["routes", "commands"] {
        let section_dir = ai_dir.join("node").join(section);
        if !present(&section_dir) {
            continue;
        }
        let mut files = Vec::new();
        collect_node_config_files_recursive(&section_dir, &mut files)?;
        for file_path in files {
            let ext = file_path.extension().and_then(|ext| ext.to_str());
            if matches!(ext, Some("yaml") | Some("yml")) {
                take_signed_file(&file_path, &yaml, fingerprint, &mut held)?;
            }
        }
    }
    Ok(held)
}

/// Add the digests of `path` to `held` when its signature line, read with
/// `envelope`, names `fingerprint`. A file that is not UTF-8 carries no
/// signature line and is skipped.
fn take_signed_file(
    path: &Path,
    envelope: &SignatureEnvelope,
    fingerprint: &str,
    held: &mut BTreeSet<String>,
) -> Result<()> {
    let bytes = read_bundle_file_bounded(path, MAX_BUNDLE_ITEM_FILE_BYTES)?;
    let Ok(content) = String::from_utf8(bytes) else {
        return Ok(());
    };
    if parse_signature_header(&content, envelope)
        .is_some_and(|header| header.signer_fingerprint == fingerprint)
    {
        held.extend(ryeos_engine::trust::held_content_digests(
            &content, envelope,
        ));
    }
    Ok(())
}

pub fn preflight_verify_bundle_in_context(
    source_path: &Path,
    dependency_bundle_roots: &[PathBuf],
    app_root: &Path,
    isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
) -> Result<()> {
    refuse_retired_manifest_signer(
        &source_path.join(ryeos_engine::AI_DIR),
        app_root,
        ManifestCheck::NewRegistration,
    )?;
    refuse_retired_signers(preflight_verify_bundle_in_context_inner(
        source_path,
        dependency_bundle_roots,
        app_root,
        None,
        isolation,
        None,
    )?)?;
    Ok(())
}

/// Verify a candidate bundle whose prospective installed name may differ from
/// its source directory name.
///
/// Install planning supplies the name explicitly so manifest identity is
/// checked against the requested registration name while retaining the source
/// freshness check used for author trees.
pub fn preflight_verify_named_bundle_in_context(
    source_path: &Path,
    expected_bundle_name: &str,
    dependency_bundle_roots: &[PathBuf],
    app_root: &Path,
    isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
) -> Result<()> {
    refuse_retired_manifest_signer(
        &source_path.join(ryeos_engine::AI_DIR),
        app_root,
        ManifestCheck::NewRegistration,
    )?;
    refuse_retired_signers(preflight_verify_bundle_in_context_inner(
        source_path,
        dependency_bundle_roots,
        app_root,
        Some(expected_bundle_name),
        isolation,
        None,
    )?)?;
    Ok(())
}

/// Verify an author tree against its declared effective bundle id while also
/// returning non-blocking contract warnings. This is the authoring/doctor
/// counterpart to install planning: a checkout directory may be named
/// differently from the bundle it publishes.
pub fn preflight_verify_named_bundle_report_in_context(
    source_path: &Path,
    expected_bundle_name: &str,
    dependency_bundle_roots: &[PathBuf],
    app_root: &Path,
    isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
) -> Result<PreflightReport> {
    refuse_retired_manifest_signer(
        &source_path.join(ryeos_engine::AI_DIR),
        app_root,
        ManifestCheck::Report,
    )?;
    fail_retired_unheld(preflight_verify_bundle_in_context_inner(
        source_path,
        dependency_bundle_roots,
        app_root,
        Some(expected_bundle_name),
        isolation,
        None,
    )?)
}

/// Re-verify a completed install staging tree using the final bundle identity.
///
/// Staging directories deliberately have temporary filesystem names, so the
/// expected bundle name is supplied separately for manifest identity checks.
/// All other verification reads exclusively from the completed staging tree.
pub fn preflight_verify_bundle_staging_in_context(
    staging_path: &Path,
    expected_bundle_name: &str,
    dependency_bundle_roots: &[PathBuf],
    app_root: &Path,
    isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
) -> Result<()> {
    refuse_retired_manifest_signer(
        &staging_path.join(ryeos_engine::AI_DIR),
        app_root,
        ManifestCheck::NewRegistration,
    )?;
    refuse_retired_signers(preflight_verify_bundle_in_context_inner(
        staging_path,
        dependency_bundle_roots,
        app_root,
        Some(expected_bundle_name),
        isolation,
        None,
    )?)?;
    Ok(())
}

/// [`preflight_verify_bundle_in_context`] reading and filling `parse_results`.
///
/// One cache shared by the source pass and the later staging pass means a
/// staged file whose bytes match a file already parsed under the same parser
/// set is not parsed again. Trust, anchoring and contract checks still run on
/// every file; only the parse is skipped, and a changed file is parsed.
pub fn preflight_verify_bundle_in_context_with_parse_results(
    source_path: &Path,
    dependency_bundle_roots: &[PathBuf],
    app_root: &Path,
    isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
    parse_results: &Arc<ParseResultCache>,
) -> Result<()> {
    refuse_retired_manifest_signer(
        &source_path.join(ryeos_engine::AI_DIR),
        app_root,
        ManifestCheck::NewRegistration,
    )?;
    refuse_retired_signers(preflight_verify_bundle_in_context_inner(
        source_path,
        dependency_bundle_roots,
        app_root,
        None,
        isolation,
        Some(parse_results),
    )?)?;
    Ok(())
}

/// [`preflight_verify_bundle_staging_in_context`] reading and filling
/// `parse_results`; see [`preflight_verify_bundle_in_context_with_parse_results`].
pub fn preflight_verify_bundle_staging_in_context_with_parse_results(
    staging_path: &Path,
    expected_bundle_name: &str,
    dependency_bundle_roots: &[PathBuf],
    app_root: &Path,
    isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
    parse_results: &Arc<ParseResultCache>,
) -> Result<()> {
    refuse_retired_manifest_signer(
        &staging_path.join(ryeos_engine::AI_DIR),
        app_root,
        ManifestCheck::NewRegistration,
    )?;
    refuse_retired_signers(preflight_verify_bundle_in_context_inner(
        staging_path,
        dependency_bundle_roots,
        app_root,
        Some(expected_bundle_name),
        isolation,
        Some(parse_results),
    )?)?;
    Ok(())
}

/// Like [`preflight_verify_bundle_in_context`] but returns a
/// [`PreflightReport`] containing non-blocking warnings on success.
///
/// CLI callers should use this to surface contract warnings to the user
/// without failing verification. A retired manifest or item signer is a
/// warning here when the node held that content when it retired the signer,
/// and a failure otherwise; the install entry points refuse it either way.
pub fn preflight_verify_bundle_report_in_context(
    source_path: &Path,
    dependency_bundle_roots: &[PathBuf],
    app_root: &Path,
    isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
) -> Result<PreflightReport> {
    // The core logic below populates `failures` (blocking) and
    // `warnings` (non-blocking). We lift the loop into this function
    // so both public APIs share a single implementation.
    refuse_retired_manifest_signer(
        &source_path.join(ryeos_engine::AI_DIR),
        app_root,
        ManifestCheck::Report,
    )?;
    fail_retired_unheld(preflight_verify_bundle_in_context_inner(
        source_path,
        dependency_bundle_roots,
        app_root,
        None,
        isolation,
        None,
    )?)
}

/// What a preflight entry point asks of a retired manifest signer.
#[derive(Clone, Copy)]
enum ManifestCheck {
    /// An install or stage is a new registration, which a retired signer
    /// never makes.
    NewRegistration,
    /// A report verifies what is there: a retired signer's manifest passes
    /// only when the node held it at retirement.
    Report,
}

/// When the candidate's manifest is signed by a key this node has retired,
/// refuse it before any part of the bundle is read or verified: as a new
/// registration, or for a report as content the node did not hold. A
/// manifest that is missing or unsigned is left for the verification below.
fn refuse_retired_manifest_signer(
    ai_dir: &Path,
    app_root: &Path,
    check: ManifestCheck,
) -> Result<()> {
    let Ok(raw) =
        read_bundle_text_bounded(&ai_dir.join("manifest.yaml"), MAX_BUNDLE_MANIFEST_BYTES)
    else {
        return Ok(());
    };
    let envelope = SignatureEnvelope {
        prefix: "#".to_string(),
        suffix: None,
        after_shebang: false,
    };
    let Some(header) = parse_signature_header(&raw, &envelope) else {
        return Ok(());
    };
    let trust_store =
        TrustStore::load_node_registry(app_root).context("preflight: load node trust store")?;
    match check {
        ManifestCheck::NewRegistration => trust_store
            .refuse_retired_for_new_registration(&header.signer_fingerprint, MANIFEST_ITEM_PATH)?,
        ManifestCheck::Report => trust_store.refuse_retired_unheld(
            &header.signer_fingerprint,
            &lillux::sha256_hex(raw.as_bytes()),
            MANIFEST_ITEM_PATH,
        )?,
    }
    Ok(())
}

/// Core preflight logic shared by both public entry points.
fn preflight_verify_bundle_in_context_inner(
    source_path: &Path,
    dependency_bundle_roots: &[PathBuf],
    app_root: &Path,
    expected_bundle_name: Option<&str>,
    isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
    parse_results: Option<&Arc<ParseResultCache>>,
) -> Result<PreflightReport> {
    let ai_dir = source_path.join(ryeos_engine::AI_DIR);
    validate_regular_tree(&ai_dir).with_context(|| {
        format!(
            "preflight: source has an invalid .ryeos control tree at {}",
            source_path.display()
        )
    })?;

    let mut schema_roots = Vec::new();
    for root in dependency_bundle_roots {
        let kinds_dir = root
            .join(ryeos_engine::AI_DIR)
            .join(ryeos_engine::KIND_SCHEMAS_DIR);
        if kinds_dir.is_dir() {
            schema_roots.push(kinds_dir);
        }
    }
    let bundle_kinds = ai_dir.join(ryeos_engine::KIND_SCHEMAS_DIR);
    if bundle_kinds.is_dir() {
        schema_roots.push(bundle_kinds.clone());
    }
    if schema_roots.is_empty() {
        // A bundle may be purely mechanical: a signed executable payload and
        // a manifest-owned declaration such as an isolation backend. It has
        // no authored items and therefore no honest kind dependency merely
        // to make preflight boot. Verify the complete signed manifest first,
        // then admit only the closed manifest/payload layout. Any authored
        // item namespace still requires an explicit kind dependency and is
        // refused here rather than being silently ignored.
        let trust_store =
            TrustStore::load_node_registry(app_root).context("preflight: load node trust store")?;
        if trust_store.is_empty() {
            bail!(
                "preflight: node trust registry is empty — run `ryeos init` to \
                 establish the node trust registry"
            );
        }
        ryeos_engine::binary_resolver::verify_bundle_executor_manifest(source_path, &trust_store)
            .context("preflight: verify node-authorized bundle executables")?;
        let (manifest_signer, manifest_digest) = match expected_bundle_name {
            Some(expected_bundle_name) => verify_manifest_signature_for_bundle_name(
                &ai_dir,
                source_path,
                expected_bundle_name,
                &trust_store,
            ),
            None => verify_manifest_signature_inner(&ai_dir, source_path, None, &trust_store),
        }
        .context("preflight: bundle manifest verification")?;
        refuse_overlapping_owned_namespaces(source_path, dependency_bundle_roots, &trust_store)?;
        refuse_service_namespace_violations(source_path, dependency_bundle_roots, &trust_store)?;
        // No kind schema is in scope, so a `{kind}` declaration cannot resolve
        // and is refused as an unknown kind; explicit roots are still checked.
        refuse_invalid_sync_include(source_path, dependency_bundle_roots, &trust_store, &|_| {
            None
        })?;
        validate_manifest_only_control_tree(&ai_dir)?;
        let warnings = retired_signer_issues(
            &trust_store,
            &manifest_signer,
            &manifest_digest,
            MANIFEST_ITEM_PATH,
        );
        return Ok(PreflightReport { warnings });
    }

    let trust_store =
        TrustStore::load_node_registry(app_root).context("preflight: load node trust store")?;
    if trust_store.is_empty() {
        bail!(
            "preflight: node trust registry is empty — run `ryeos init` to \
             establish the node trust registry"
        );
    }

    ryeos_engine::binary_resolver::verify_bundle_executor_manifest(source_path, &trust_store)
        .context("preflight: verify node-authorized bundle executables")?;
    crate::pictures::verify_bundle_pictures(source_path, &trust_store, true)
        .context("preflight: verify signed bundle pictures")?;

    let kinds = KindRegistry::load_base(&schema_roots, &trust_store)
        .context("preflight: load kind schemas")?;

    let mut parser_search_roots: Vec<(PathBuf, ryeos_engine::resolution::TrustClass)> = Vec::new();
    let mut seen_roots: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let push_unique = |path: PathBuf,
                       trust: ryeos_engine::resolution::TrustClass,
                       roots: &mut Vec<(PathBuf, ryeos_engine::resolution::TrustClass)>,
                       seen: &mut std::collections::HashSet<PathBuf>| {
        let key = path.canonicalize().unwrap_or_else(|_| path.clone());
        if seen.insert(key) {
            roots.push((path, trust));
        }
    };
    // Dependency bundles are trusted bundle roots selected by the caller's
    // verification plan. `init --source` passes source-bundle dependency
    // roots; generic install passes currently installed bundle roots.
    for root in dependency_bundle_roots {
        push_unique(
            root.clone(),
            ryeos_engine::resolution::TrustClass::TrustedBundle,
            &mut parser_search_roots,
            &mut seen_roots,
        );
    }
    // The candidate is a prospective installed bundle and therefore receives
    // bundle trust semantics during admission. It is last so dependency
    // content retains the same deterministic precedence as boot.
    push_unique(
        source_path.to_path_buf(),
        ryeos_engine::resolution::TrustClass::TrustedBundle,
        &mut parser_search_roots,
        &mut seen_roots,
    );

    let (parser_tools, _dups) = ParserRegistry::load_base(
        &parser_search_roots
            .iter()
            .map(|(p, _)| p.clone())
            .collect::<Vec<_>>(),
        &trust_store,
        &kinds,
    )
    .context("preflight: load parser tools")?;
    let handler_registry =
        HandlerRegistry::load_base(&parser_search_roots, &trust_store, isolation, &kinds)
            .context("preflight: load handler descriptors")?;
    let mut parser_dispatcher = ParserDispatcher::new(parser_tools, Arc::new(handler_registry));
    if let Some(results) = parse_results {
        parser_dispatcher = parser_dispatcher.with_parse_results(Arc::clone(results));
    }

    let mut failures: Vec<String> = Vec::new();
    let mut warnings: Vec<PreflightIssue> = Vec::new();
    // A kind a command names must be one this bundle can see: its own, or one
    // from the dependency bundles whose schemas were loaded above.
    let known_kind = |kind: &str| kinds.contains(kind);
    for failure in collect_node_config_failures(&ai_dir, &trust_store, &known_kind, &mut warnings) {
        failures.push(failure);
    }
    for kind_name in kinds.kinds() {
        let kind_schema = match kinds.get(kind_name) {
            Some(s) => s,
            None => continue,
        };
        let kind_dir = ai_dir.join(&kind_schema.directory);
        if !kind_dir.is_dir() {
            continue;
        }

        let mut files: Vec<PathBuf> = Vec::new();
        if let Err(e) = collect_files_recursive(&kind_dir, &mut files) {
            failures.push(format!(
                "{}: scan failed: {e:#}",
                kind_dir
                    .strip_prefix(&ai_dir)
                    .unwrap_or(&kind_dir)
                    .display()
            ));
            continue;
        }

        for file_path in files {
            let ext = file_path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if kind_schema.spec_for(&format!(".{ext}")).is_none() {
                continue;
            }

            let rel = file_path.strip_prefix(&ai_dir).unwrap_or(&file_path);
            if is_runtime_support_file(kind_schema.directory.as_str(), rel) {
                continue;
            }

            let content = match read_bundle_text_bounded(&file_path, MAX_BUNDLE_ITEM_FILE_BYTES) {
                Ok(c) => c,
                Err(e) => {
                    // An oversized item is fatal: return the typed refusal so
                    // its code, path and limit reach the caller as fields
                    // instead of being flattened into the failure text.
                    if bundle_file_refusal(&e).is_some() {
                        return Err(e);
                    }
                    failures.push(format!("{}: read failed: {e:#}", rel.display()));
                    continue;
                }
            };

            let source_format = match kind_schema.resolved_format_for(&format!(".{ext}")) {
                Some(f) => f,
                None => {
                    failures.push(format!(
                        "{}: no source format for extension .{ext}",
                        rel.display()
                    ));
                    continue;
                }
            };

            let parsed = match parser_dispatcher.dispatch(
                &source_format.parser,
                &content,
                Some(&file_path),
                &source_format.signature,
            ) {
                Ok(v) => v,
                Err(e) => {
                    failures.push(format!("{}: parse failed: {e}", rel.display()));
                    continue;
                }
            };

            if let Err(e) = ryeos_engine::kind_registry::validate_metadata_anchoring(
                &parsed,
                &kind_schema.extraction_rules,
                &kind_schema.directory,
                &ai_dir,
                &file_path,
            ) {
                failures.push(format!("{}: {e}", rel.display()));
                continue;
            }

            if let (Some(runtime), Some(item)) = (kind_schema.runtime(), parsed.as_object())
                && let Some(key) = runtime.unclaimed_key(item)
            {
                failures.push(format!(
                    "{}: {}",
                    rel.display(),
                    ryeos_engine::error::EngineError::UnknownRuntimeBlock {
                        key: key.to_owned(),
                        kind: kind_name.to_owned(),
                        source_path: file_path.clone(),
                    }
                ));
                continue;
            }

            let sig_header = ryeos_engine::item_resolution::parse_signature_header(
                &content,
                &source_format.signature,
            );
            match sig_header {
                Some(header) => {
                    if !trust_store.is_trusted(&header.signer_fingerprint) {
                        failures.push(format!(
                            "{}: signer {} not in node trust store",
                            rel.display(),
                            header.signer_fingerprint,
                        ));
                        continue;
                    }
                    let retired = || {
                        retired_signer_issues(
                            &trust_store,
                            &header.signer_fingerprint,
                            &lillux::sha256_hex(content.as_bytes()),
                            &rel.to_string_lossy(),
                        )
                    };
                    match ryeos_engine::trust::verify_item_signature(
                        &content,
                        &header,
                        &source_format.signature,
                        &trust_store,
                        &ryeos_engine::trust::SignerContext::bundle(kind_name),
                    ) {
                        Ok(_) => warnings.extend(retired()),
                        // A retired signer's content the node did not hold:
                        // reported as the retired-signer issues, so the
                        // new-registration refusal names it.
                        Err(ryeos_engine::error::EngineError::Trust(
                            ryeos_engine::trust::TrustError::SignerRetiredUnheld { .. },
                        )) => {
                            warnings.extend(retired());
                            continue;
                        }
                        Err(e) => {
                            failures.push(format!(
                                "{}: signature verification failed: {e}",
                                rel.display()
                            ));
                            continue;
                        }
                    }
                }
                None => {
                    failures.push(format!(
                        "{}: unsigned — all bundle items must be signed",
                        rel.display()
                    ));
                    continue;
                }
            }

            // ── Instance validation (identity-composed kinds only) ──
            // For kinds using the identity composer, the parsed value IS
            // the composed value, so we can validate it directly against
            // the kind's `composed_value_contract`. Extends-based kinds
            // are validated post-composition in the resolution pipeline
            // (Slice 2), so we skip them here.
            // The source contract is checked first, on the parsed value, for
            // every composer.
            for issue in collect_source_contract_issues(rel, kind_schema, &parsed)
                .into_iter()
                .chain(collect_identity_contract_issues(rel, kind_schema, &parsed))
            {
                match issue.severity {
                    PreflightIssueSeverity::Error => {
                        failures.push(format_preflight_issue(&issue));
                    }
                    PreflightIssueSeverity::Warning => {
                        warnings.push(issue);
                    }
                }
            }
        }
    }

    if !failures.is_empty() {
        let mut msg = format!(
            "preflight verification failed for {} item(s):\n",
            failures.len()
        );
        for f in &failures {
            msg.push_str(&format!("  - {f}\n"));
        }
        bail!("{msg}");
    }

    let (manifest_signer, manifest_digest) = match expected_bundle_name {
        Some(expected_bundle_name) => verify_manifest_signature_for_bundle_name(
            &ai_dir,
            source_path,
            expected_bundle_name,
            &trust_store,
        ),
        None => verify_manifest_signature_inner(&ai_dir, source_path, None, &trust_store),
    }
    .context("preflight: bundle manifest verification")?;
    warnings.extend(retired_signer_issues(
        &trust_store,
        &manifest_signer,
        &manifest_digest,
        MANIFEST_ITEM_PATH,
    ));
    refuse_overlapping_owned_namespaces(source_path, dependency_bundle_roots, &trust_store)?;
    refuse_invalid_sync_include(
        source_path,
        dependency_bundle_roots,
        &trust_store,
        &|kind| kinds.directory(kind).map(str::to_owned),
    )?;

    if !warnings.is_empty() {
        tracing::info!(
            source = %source_path.display(),
            warnings_count = warnings.len(),
            "preflight verification passed with warnings"
        );
    } else {
        tracing::info!(
            source = %source_path.display(),
            "preflight verification passed"
        );
    }
    Ok(PreflightReport { warnings })
}

/// Refuse an item namespace when no kind schema is in the exact dependency
/// closure. Manifest-only bundles may contain only their signed manifest and
/// content-addressed executable payload machinery.
/// Refuse a candidate bundle whose signed manifest claims a namespace that an
/// installed bundle (one of `dependency_bundle_roots`) already owns, or sits
/// inside. A dependency root without a manifest is not an installed bundle
/// and claims nothing.
fn refuse_overlapping_owned_namespaces(
    candidate_root: &Path,
    dependency_bundle_roots: &[PathBuf],
    trust_store: &TrustStore,
) -> Result<()> {
    let (candidate, candidate_claims) =
        crate::manifest::verified_owned_namespaces(candidate_root, trust_store)
            .context("preflight: read candidate owned namespaces")?;
    crate::refuse_reserved_release_execution_namespace(&candidate, &candidate_claims)
        .map_err(anyhow::Error::new)?;
    if candidate_claims.is_empty() {
        return Ok(());
    }
    let mut claims = vec![(candidate, candidate_claims)];
    for root in dependency_bundle_roots {
        let manifest = root.join(ryeos_engine::AI_DIR).join("manifest.yaml");
        if !manifest.is_file() {
            continue;
        }
        let installed = crate::manifest::verified_owned_namespaces(root, trust_store)
            .with_context(|| {
                format!(
                    "preflight: read owned namespaces of installed bundle at {}",
                    root.display()
                )
            })?;
        claims.push(installed);
    }
    ryeos_engine::item_resolution::check_owned_namespace_claims(&claims)
        .map_err(|error| anyhow::anyhow!("preflight: {error}"))
}

/// Refuse a candidate bundle that holds a service namespace an installed
/// bundle already holds, or that carries a service item whose capabilities
/// name nothing inside the candidate's own service namespaces.
fn refuse_service_namespace_violations(
    candidate_root: &Path,
    dependency_bundle_roots: &[PathBuf],
    trust_store: &TrustStore,
) -> Result<()> {
    use crate::service_namespaces::{
        check_service_capabilities, refuse_taken_service_namespaces, service_item_files,
        service_namespaces,
    };
    let (candidate, _) = crate::manifest::verified_owned_namespaces(candidate_root, trust_store)
        .context("preflight: read candidate bundle name")?;
    let held = service_namespaces(candidate_root)
        .context("preflight: read candidate service namespaces")?;
    for (item, file) in service_item_files(candidate_root)? {
        let text = crate::manifest::read_bundle_text_bounded(
            &file,
            crate::manifest::MAX_BUNDLE_ITEM_FILE_BYTES,
        )?;
        let body = lillux::signature::strip_signature_lines(&text);
        let value: serde_yaml::Value = serde_yaml::from_str(&body)
            .with_context(|| format!("preflight: parse service item `{item}`"))?;
        // Preflight only refuses early; the daemon's loader reads the list
        // with `extract_required_caps` and is the authority.
        let capabilities: Vec<String> = value
            .get("required_caps")
            .and_then(serde_yaml::Value::as_sequence)
            .map(|list| {
                list.iter()
                    .filter_map(|entry| entry.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        check_service_capabilities(&format!("service:{item}"), &capabilities, &held)
            .map_err(anyhow::Error::new)?;
    }
    let mut bundles = vec![(candidate.clone(), held)];
    for root in dependency_bundle_roots {
        if !root
            .join(ryeos_engine::AI_DIR)
            .join("manifest.yaml")
            .is_file()
        {
            continue;
        }
        let (name, _) = crate::manifest::verified_owned_namespaces(root, trust_store)
            .with_context(|| {
                format!(
                    "preflight: read the name of installed bundle at {}",
                    root.display()
                )
            })?;
        if name != candidate {
            bundles.push((name, service_namespaces(root)?));
        }
    }
    refuse_taken_service_namespaces(&bundles).map_err(anyhow::Error::new)
}

/// Refuse a candidate bundle whose signed `sync_include` declarations are not
/// legal against the floors, name an unknown kind, or overlap a declaration of
/// an installed bundle (one of `dependency_bundle_roots`). The candidate's own
/// earlier version, if installed, is replaced rather than conflicted with.
fn refuse_invalid_sync_include(
    candidate_root: &Path,
    dependency_bundle_roots: &[PathBuf],
    trust_store: &TrustStore,
    kind_directory: &dyn Fn(&str) -> Option<String>,
) -> Result<()> {
    let (candidate, decls) = crate::manifest::verified_sync_include(candidate_root, trust_store)
        .context("preflight: read candidate sync_include")?;
    if decls.is_empty() {
        return Ok(());
    }
    let mut bundles = vec![(candidate.clone(), decls)];
    for root in dependency_bundle_roots {
        if !root
            .join(ryeos_engine::AI_DIR)
            .join("manifest.yaml")
            .is_file()
        {
            continue;
        }
        let (name, decls) = crate::manifest::verified_sync_include(root, trust_store)
            .with_context(|| {
                format!(
                    "preflight: read sync_include of installed bundle at {}",
                    root.display()
                )
            })?;
        if name != candidate {
            bundles.push((name, decls));
        }
    }
    ryeos_state::project_sync::SyncInclude::compose(&bundles, kind_directory)
        .map(|_| ())
        .map_err(|error| anyhow::anyhow!("preflight: {error:#}"))
}

fn validate_manifest_only_control_tree(ai_dir: &Path) -> Result<()> {
    const ALLOWED: &[&str] = &[
        "bin",
        "manifest.source.yaml",
        "manifest.yaml",
        "objects",
        "refs",
    ];
    for entry in
        fs::read_dir(ai_dir).with_context(|| format!("read control tree {}", ai_dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(|| {
            anyhow::anyhow!(
                "preflight: manifest-only bundle contains a non-UTF-8 control-tree entry"
            )
        })?;
        if !ALLOWED.contains(&name) {
            bail!(
                "preflight: manifest-only bundle contains undeclared item namespace `{name}`; \
                 declare the owning kind in requires_kinds or uses_kinds"
            );
        }
    }
    Ok(())
}

pub fn verify_manifest_signature(
    ai_dir: &Path,
    source_path: &Path,
    trust_store: &TrustStore,
) -> Result<()> {
    verify_manifest_signature_inner(ai_dir, source_path, None, trust_store).map(|_| ())
}

fn verify_manifest_signature_for_bundle_name(
    ai_dir: &Path,
    source_path: &Path,
    expected_bundle_name: &str,
    trust_store: &TrustStore,
) -> Result<(String, String)> {
    verify_manifest_signature_inner(ai_dir, source_path, Some(expected_bundle_name), trust_store)
}

/// Verify the manifest and return its signer's fingerprint and the SHA-256 of
/// the whole signed manifest file.
fn verify_manifest_signature_inner(
    ai_dir: &Path,
    source_path: &Path,
    expected_bundle_name: Option<&str>,
    trust_store: &TrustStore,
) -> Result<(String, String)> {
    let manifest_path = ai_dir.join("manifest.yaml");
    let manifest_meta = match fs::symlink_metadata(&manifest_path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "bundle '{}' has no regular signed .ryeos/manifest.yaml; installable bundles require a published manifest",
                expected_bundle_name.unwrap_or("<declared>")
            )
        }
        Err(e) => {
            return Err(e).with_context(|| format!("stat manifest {}", manifest_path.display()));
        }
    };
    if !manifest_meta.file_type().is_file() {
        bail!("manifest.yaml must be a regular file, not a symlink or directory");
    }

    let raw = read_bundle_text_bounded(&manifest_path, MAX_BUNDLE_MANIFEST_BYTES)?;

    let envelope = SignatureEnvelope {
        prefix: "#".to_string(),
        suffix: None,
        after_shebang: false,
    };

    let sig_header = parse_signature_header(&raw, &envelope).ok_or_else(|| {
        anyhow::anyhow!(
            "manifest.yaml has no valid signature header — \
             it must be generated by the publish pipeline"
        )
    })?;

    if !trust_store.is_trusted(&sig_header.signer_fingerprint) {
        bail!(
            "manifest.yaml: signer {} not in node trust store",
            sig_header.signer_fingerprint,
        );
    }
    let publisher_trust_path = source_path.join("PUBLISHER_TRUST.toml");
    if publisher_trust_path.is_file() {
        let raw_trust_doc =
            read_bundle_text_bounded(&publisher_trust_path, MAX_BUNDLE_MANIFEST_BYTES)?;
        let trust_doc = ryeos_engine::trust::PublisherTrustDoc::parse(&raw_trust_doc)
            .map_err(|err| anyhow::anyhow!("invalid {}: {err}", publisher_trust_path.display()))?;
        if trust_doc.fingerprint == sig_header.signer_fingerprint
            && let Some(store_owner) = trust_store
                .get(&sig_header.signer_fingerprint)
                .and_then(|signer| signer.label.as_deref())
            && store_owner != trust_doc.owner
        {
            // The owner label is informational — the trust anchor is the
            // fingerprint, which is already verified as trusted above and
            // checked cryptographically below. A label rename (e.g.
            // `official-publisher` -> `ryeos-official`) must not brick a
            // node whose pinned key still matches. Warn, don't fail.
            tracing::warn!(
                fingerprint = %sig_header.signer_fingerprint,
                bundle_owner = %trust_doc.owner,
                store_owner = %store_owner,
                "publisher trust owner label differs from the pinned trust doc \
                 (informational only — the key fingerprint is what's trusted)"
            );
        }
    }

    ryeos_engine::trust::verify_item_signature(
        &raw,
        &sig_header,
        &envelope,
        trust_store,
        &ryeos_engine::trust::SignerContext::bundle("bundle_manifest"),
    )
    .map_err(|e| anyhow::anyhow!("manifest.yaml signature verification failed: {e}"))?;

    let body = lillux::signature::strip_signature_lines(&raw);
    let manifest = parse_current_manifest_body(&body, &manifest_path)?;
    manifest.runtime_authority.validate().map_err(|e| {
        anyhow::anyhow!(
            "invalid `runtime_authority` declaration in {}: {e}",
            manifest_path.display()
        )
    })?;

    if let Some(expected_bundle_name) = expected_bundle_name
        && manifest.name != expected_bundle_name
    {
        bail!(
            "manifest identity mismatch: manifest.yaml name is '{}' but \
             expected bundle identity is '{}' — the manifest must be regenerated",
            manifest.name,
            expected_bundle_name
        );
    }
    let effective_bundle_name = expected_bundle_name.unwrap_or(&manifest.name);

    let actual_kinds =
        derive_provides_kinds(ai_dir).context("derive actual provides_kinds from kind schemas")?;
    let mut claimed = manifest.provides_kinds.clone();
    claimed.sort();
    claimed.dedup();
    let mut actual_normalized = actual_kinds.clone();
    actual_normalized.sort();
    actual_normalized.dedup();
    if claimed != actual_normalized {
        bail!(
            "manifest provides_kinds mismatch: manifest claims {:?} but \
             actual kind schemas on disk provide {:?} — regenerate the manifest \
             with the publish pipeline",
            manifest.provides_kinds,
            actual_kinds
        );
    }

    let source_manifest_path = ai_dir.join("manifest.source.yaml");
    let source_meta = match fs::symlink_metadata(&source_manifest_path) {
        Ok(meta) => Some(meta),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(e).with_context(|| {
                format!("stat manifest source {}", source_manifest_path.display())
            });
        }
    };
    if let Some(source_meta) = source_meta {
        if !source_meta.file_type().is_file() {
            bail!("manifest.source.yaml must be a regular file, not a symlink or directory");
        }
        // Freshness is a content property: the signed manifest must equal
        // the manifest materialized from manifest.source.yaml. File mtimes
        // are never consulted (git checkout and copies make them arbitrary),
        // so install preflight and `node doctor` cannot disagree.
        let source_raw =
            read_bundle_text_bounded(&source_manifest_path, MAX_BUNDLE_MANIFEST_BYTES)?;
        let source_body = lillux::signature::strip_signature_lines(&source_raw);
        let source_manifest: BundleManifestSource = serde_yaml::from_str(&source_body)
            .with_context(|| format!("parse manifest source {}", source_manifest_path.display()))?;
        let expected_manifest =
            materialize_manifest(source_manifest, ai_dir, effective_bundle_name)
                .context("materialize manifest.source.yaml for staleness check")?;
        if manifest != expected_manifest {
            bail!(
                "manifest.yaml is stale relative to manifest.source.yaml — regenerate and re-sign it with `ryeos bundle manifest-sign`"
            );
        }
    }

    tracing::info!(
        name = %manifest.name,
        provides_kinds = ?manifest.provides_kinds,
        "manifest verification passed"
    );
    Ok((
        sig_header.signer_fingerprint,
        lillux::sha256_hex(raw.as_bytes()),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreflightNodeBundleRecord {
    #[serde(rename = "kind")]
    _kind: Option<String>,
    path: PathBuf,
    #[serde(default)]
    lane: Option<ryeos_engine::trust::BundleLane>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreflightCommandRecord {
    tokens: Vec<String>,
    description: String,
    #[serde(default)]
    aliases: Vec<PreflightCommandAliasRecord>,
    #[serde(default)]
    #[serde(rename = "help")]
    _help: Option<PreflightCommandHelp>,
    #[serde(default)]
    arguments: Vec<PreflightCommandArgument>,
    #[serde(default)]
    forms: Vec<PreflightCommandForm>,
    #[serde(default)]
    #[serde(rename = "sensitive_fields")]
    _sensitive_fields: Vec<String>,
    #[serde(default)]
    #[serde(rename = "defaults")]
    _defaults: std::collections::BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    #[serde(rename = "parameter_binding")]
    _parameter_binding: Option<PreflightCommandParameterBinding>,
    #[serde(default)]
    // Project selection has one closed wire owner. Do not copy its fields here:
    // a stale preflight mirror can reject descriptors accepted by the actual
    // runtime and prevent the install needed to activate that same contract.
    #[serde(rename = "project")]
    _project: Option<ryeos_runtime::CommandProjectPolicy>,
    #[serde(default)]
    #[serde(rename = "control_flags")]
    _control_flags: Vec<PreflightCommandControlFlag>,
    dispatch: PreflightCommandDispatch,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreflightCommandControlFlag {
    #[serde(rename = "flag")]
    _flag: String,
    #[serde(rename = "help")]
    _help: String,
    // Routing destination — validated against the real `ControlFlagBinding`
    // enum by the command model at load; preflight only checks structure.
    #[serde(rename = "binding")]
    _binding: String,
    #[serde(default)]
    #[serde(rename = "ref_binding_name")]
    _ref_binding_name: Option<String>,
    #[serde(default)]
    #[serde(rename = "aliases")]
    _aliases: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreflightCommandAliasRecord {
    tokens: Vec<String>,
    #[serde(default)]
    #[serde(rename = "description")]
    _description: Option<String>,
    #[serde(default)]
    #[serde(rename = "deprecated")]
    _deprecated: Option<bool>,
    #[serde(default)]
    #[serde(rename = "replacement_tokens")]
    _replacement_tokens: Option<Vec<String>>,
    #[serde(default)]
    #[serde(rename = "removed_in")]
    _removed_in: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreflightCommandHelp {
    #[serde(default)]
    #[serde(rename = "usage")]
    _usage: Option<String>,
    #[serde(default)]
    #[serde(rename = "examples")]
    _examples: Vec<String>,
    #[serde(default)]
    #[serde(rename = "options")]
    _options: Vec<PreflightCommandHelpOption>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreflightCommandHelpOption {
    #[serde(rename = "flag")]
    _flag: String,
    #[serde(rename = "summary")]
    _summary: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreflightCommandArgument {
    name: String,
    #[serde(default)]
    #[serde(rename = "kind")]
    _kind: PreflightCommandArgumentKind,
    positional: usize,
    #[serde(default)]
    #[serde(rename = "required")]
    _required: bool,
    #[serde(default)]
    #[serde(rename = "arity")]
    _arity: PreflightCommandArgumentArity,
    #[serde(default)]
    #[serde(rename = "description")]
    _description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreflightCommandForm {
    #[serde(default)]
    slots: Vec<PreflightCommandSlot>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreflightCommandSlot {
    field: String,
    #[serde(default)]
    #[serde(rename = "matcher")]
    _matcher: PreflightCommandArgumentKind,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum PreflightCommandArgumentKind {
    #[default]
    String,
    CanonicalRef,
    Path,
    Json,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum PreflightCommandArgumentArity {
    #[default]
    One,
    Optional,
    Variadic,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreflightCommandParameterBinding {
    #[serde(rename = "mode")]
    _mode: PreflightCommandParameterBindingMode,
    #[serde(default)]
    #[serde(rename = "input_flag")]
    _input_flag: Option<String>,
    #[serde(default)]
    #[serde(rename = "single_json_object_arg")]
    _single_json_object_arg: bool,
    #[serde(default)]
    #[serde(rename = "flag_key_normalization")]
    _flag_key_normalization: PreflightFlagKeyNormalization,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum PreflightCommandParameterBindingMode {
    #[default]
    None,
    TailObject,
    SchemaObject,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum PreflightFlagKeyNormalization {
    #[default]
    HyphenToUnderscore,
    Preserve,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PreflightCommandResolve {
    Node,
    Package,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PreflightNodeAvailability {
    Node,
    Any,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum PreflightCommandDispatch {
    Group,
    LocalHandler {
        handler: String,
        #[serde(default)]
        #[serde(rename = "resolve")]
        _resolve: Option<PreflightCommandResolve>,
        #[serde(default)]
        #[serde(rename = "availability")]
        _availability: Option<PreflightNodeAvailability>,
        #[serde(default)]
        #[serde(rename = "settings")]
        _settings: Option<serde_json::Value>,
        #[serde(default)]
        #[serde(rename = "no_node_tokens")]
        _no_node_tokens: Vec<Vec<String>>,
    },
    DirectExecuteItemRef {
        item_ref_arg: String,
        #[serde(default)]
        item_kinds: Option<Vec<String>>,
        #[serde(rename = "validate_only")]
        _validate_only: bool,
        #[serde(default)]
        #[serde(rename = "availability")]
        _availability: PreflightCommandAvailability,
    },
    ExecuteRef {
        execute: String,
        #[serde(default)]
        #[serde(rename = "availability")]
        _availability: PreflightCommandAvailability,
    },
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum PreflightCommandAvailability {
    #[default]
    Auto,
    Daemon,
    Local,
    StoppedNode,
    Both,
}

fn collect_node_config_failures(
    ai_dir: &Path,
    trust_store: &TrustStore,
    known_kind: &dyn Fn(&str) -> bool,
    warnings: &mut Vec<PreflightIssue>,
) -> Vec<String> {
    let node_dir = ai_dir.join("node");
    let mut failures = Vec::new();
    let metadata = match fs::symlink_metadata(&node_dir) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return failures,
        Err(err) => {
            failures.push(format!(
                "node: node config scan failed: failed to stat {}: {err}",
                node_dir.display()
            ));
            return failures;
        }
    };
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        failures.push(format!(
            "node: node config scan failed: node config scan encountered symlink at {}",
            node_dir.display()
        ));
        return failures;
    }
    if !file_type.is_dir() {
        return failures;
    }

    let mut files = Vec::new();
    if let Err(e) = collect_node_config_files_recursive(&node_dir, &mut files) {
        failures.push(format!("node: node config scan failed: {e:#}"));
        return failures;
    }

    for file_path in files {
        let rel = file_path.strip_prefix(ai_dir).unwrap_or(&file_path);
        let rel_str = rel.to_string_lossy();
        if rel_str.starts_with("node/engine/kinds/") {
            continue;
        }

        let Some(section) = file_path
            .strip_prefix(&node_dir)
            .ok()
            .and_then(|path| path.components().next())
            .and_then(|component| component.as_os_str().to_str())
        else {
            continue;
        };

        if !matches!(section, "routes" | "commands" | "roles") {
            failures.push(format!(
                "{}: bundles may contribute only '.ryeos/node/engine/kinds', '.ryeos/node/routes', '.ryeos/node/commands', or '.ryeos/node/roles'; namespace '.ryeos/node/{}' is node-owned or unsupported",
                rel.display(),
                section
            ));
            continue;
        }

        match validate_node_config_item(
            &file_path,
            &node_dir.join(section),
            section,
            trust_store,
            known_kind,
        ) {
            Ok((signer, content_digest)) => {
                warnings.extend(retired_signer_issues(
                    trust_store,
                    &signer,
                    &content_digest,
                    &rel.to_string_lossy(),
                ));
            }
            Err(e) => failures.push(format!(
                "{}: node config validation failed: {e}",
                rel.display()
            )),
        }
    }

    failures
}

fn collect_node_config_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let metadata = fs::symlink_metadata(dir)
        .with_context(|| format!("failed to stat node config path {}", dir.display()))?;
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        bail!("node config scan encountered symlink at {}", dir.display());
    }
    if !file_type.is_dir() {
        return Ok(());
    }

    let mut entries: Vec<fs::DirEntry> = fs::read_dir(dir)
        .with_context(|| format!("failed to read node config dir {}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to stat node config path {}", path.display()))?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            bail!("node config scan encountered symlink at {}", path.display());
        }
        if file_type.is_dir() {
            collect_node_config_files_recursive(&path, out)?;
        } else if file_type.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

/// Verify one bundle node config item and return its signer and the SHA-256
/// of the whole signed file.
fn validate_node_config_item(
    file_path: &Path,
    section_root: &Path,
    expected_section: &str,
    trust_store: &TrustStore,
    known_kind: &dyn Fn(&str) -> bool,
) -> Result<(String, String)> {
    if !file_path.is_file() || file_path.is_symlink() {
        bail!("not a regular file (symlinks rejected)");
    }
    let ext = file_path.extension().and_then(|ext| ext.to_str());
    if ext != Some("yaml") && ext != Some("yml") {
        bail!("not a .yaml or .yml node config item");
    }

    let content = read_bundle_text_bounded(file_path, MAX_BUNDLE_ITEM_FILE_BYTES)?;
    let envelope = SignatureEnvelope {
        prefix: "#".into(),
        suffix: None,
        after_shebang: false,
    };
    let header = parse_signature_header(&content, &envelope)
        .context("node config item has no valid signature line")?;
    if !trust_store.is_trusted(&header.signer_fingerprint) {
        bail!(
            "signer {} not in node trust store",
            header.signer_fingerprint
        );
    }
    ryeos_engine::trust::verify_item_signature(
        &content,
        &header,
        &envelope,
        trust_store,
        &ryeos_engine::trust::SignerContext::bundle("node_config"),
    )
    .context("signature verification failed")?;

    if !file_path.starts_with(section_root) {
        bail!("not under expected node config section directory");
    }

    let body_str = lillux::signature::strip_signature_lines(&content);
    let body: serde_json::Value =
        serde_yaml::from_str(&body_str).context("failed to parse YAML body")?;
    for forbidden in ["category", "section"] {
        if body.get(forbidden).is_some() {
            bail!(
                "declares legacy structural field '{}' (section/category are derived from path and must not be in node YAML)",
                forbidden
            );
        }
    }

    let validated = match expected_section {
        "bundles" => validate_node_bundle_record(file_path, &body),
        "routes" => validate_node_route_record(&body),
        "commands" => validate_node_command_record(file_path, section_root, &body, known_kind),
        _ => Ok(()),
    };
    validated?;
    Ok((
        header.signer_fingerprint,
        lillux::sha256_hex(content.as_bytes()),
    ))
}

fn validate_node_bundle_record(file_path: &Path, body: &serde_json::Value) -> Result<()> {
    let record: PreflightNodeBundleRecord = serde_json::from_value(body.clone())
        .context("failed to parse bundle node-config record")?;
    if !record.path.is_absolute() {
        bail!("bundle record missing absolute 'path' field");
    }
    if let Some(lane) = &record.lane {
        lane.validate_shape()
            .map_err(|error| anyhow::anyhow!("bundle record has an invalid lane: {error}"))?;
    }
    if file_path
        .parent()
        .and_then(|parent| parent.file_name())
        .and_then(|name| name.to_str())
        != Some("bundles")
    {
        bail!("bundle records must be flat under node/bundles");
    }
    Ok(())
}

fn validate_node_route_record(body: &serde_json::Value) -> Result<()> {
    // The node's own route item type: every route the node can load passes
    // here, and a field the node reads cannot be refused by a second reader.
    let record: ryeos_engine::route_raw::RawRouteSpec =
        serde_json::from_value(body.clone()).context("failed to parse route node-config record")?;
    if record.id.is_empty() {
        bail!("route record missing non-empty 'id'");
    }
    if record.path.is_empty() {
        bail!("route record missing non-empty 'path'");
    }
    if record.methods.is_empty() {
        bail!("route record has empty or missing 'methods' list");
    }
    if record.auth.is_empty() {
        bail!("route record missing non-empty 'auth'");
    }
    if record.response.mode.is_empty() {
        bail!("route response missing non-empty 'mode'");
    }
    // `response.source` is mode-specific: some modes (e.g. `handler`) use
    // canonical refs while others (e.g. `event_stream`) use registry source
    // names such as `dispatch_launch`/`thread_events`. The owning subsystem is
    // the route compiler / `ResponseModeRegistry`, so preflight only performs
    // mode-independent structural validation here and must not parse the value
    // as a canonical ref.
    if let Some(source) = record.response.source.as_deref()
        && source.trim().is_empty()
    {
        bail!("route response source must be non-empty when present");
    }
    if let Some(execute) = &record.execute {
        ryeos_engine::canonical_ref::CanonicalRef::parse(&execute.item_ref)
            .with_context(|| format!("invalid route execute item_ref '{}'", execute.item_ref))?;
    }
    Ok(())
}

fn validate_node_command_record(
    file_path: &Path,
    section_root: &Path,
    body: &serde_json::Value,
    known_kind: &dyn Fn(&str) -> bool,
) -> Result<()> {
    let record: PreflightCommandRecord = serde_json::from_value(body.clone())
        .context("failed to parse command node-config record")?;
    if body.get("name").is_some() {
        bail!("command record declares legacy structural field 'name'");
    }
    let command_id = file_path
        .strip_prefix(section_root)
        .context("failed to derive command id from path")?;
    let mut command_id_path = command_id.to_path_buf();
    command_id_path.set_extension("");
    let command_name = command_id_path
        .components()
        .map(|component| match component {
            std::path::Component::Normal(part) => part
                .to_str()
                .map(|s| s.to_string())
                .context("command path contains non-UTF-8 segment"),
            _ => bail!("command path contains non-normal segment"),
        })
        .collect::<Result<Vec<_>>>()?
        .join("/");
    if command_name.is_empty() {
        bail!("command record has empty path-derived id");
    }
    let stem = file_path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .context("command record has no filename stem")?;
    for segment in command_name.split('/') {
        if !is_valid_command_name(segment) {
            bail!(
                "invalid command path segment '{}': must match ^[a-z][a-z0-9-]*$",
                segment
            );
        }
    }
    if !is_valid_command_name(stem) {
        bail!(
            "invalid command name '{}': must match ^[a-z][a-z0-9-]*$",
            stem
        );
    }
    if record.description.is_empty() {
        bail!("command record missing non-empty 'description'");
    }
    validate_preflight_command_tokens(&command_name, &record.tokens)?;
    validate_preflight_command_dispatch(&command_name, &record.dispatch, known_kind)?;
    for (arg_idx, argument) in record.arguments.iter().enumerate() {
        if argument.name.is_empty() {
            bail!("{} arguments[{arg_idx}] has empty name", command_name);
        }
        if argument.positional == 0 {
            bail!(
                "{} arguments[{arg_idx}] positional must be greater than zero",
                command_name
            );
        }
    }
    for (form_idx, form) in record.forms.iter().enumerate() {
        for (slot_idx, slot) in form.slots.iter().enumerate() {
            if slot.field.is_empty() {
                bail!(
                    "{} forms[{form_idx}].slots[{slot_idx}] has empty field",
                    command_name
                );
            }
        }
    }
    for (idx, alias) in record.aliases.iter().enumerate() {
        validate_preflight_command_tokens(
            &format!("{} aliases[{idx}]", command_name),
            &alias.tokens,
        )?;
    }
    Ok(())
}

fn validate_preflight_command_tokens(name: &str, tokens: &[String]) -> Result<()> {
    if tokens.is_empty() {
        bail!("command '{}' has empty tokens list", name);
    }
    for token in tokens {
        if token.is_empty() {
            bail!("command '{}' has empty token in tokens list", name);
        }
        if token.starts_with('-') {
            bail!("command '{}' has dash-prefixed token '{}'", name, token);
        }
    }
    Ok(())
}

fn validate_preflight_command_dispatch(
    name: &str,
    dispatch: &PreflightCommandDispatch,
    known_kind: &dyn Fn(&str) -> bool,
) -> Result<()> {
    match dispatch {
        PreflightCommandDispatch::Group => {}
        PreflightCommandDispatch::LocalHandler { handler, .. } if handler.is_empty() => {
            bail!("command '{}' has empty local handler", name);
        }
        PreflightCommandDispatch::LocalHandler { .. } => {}
        PreflightCommandDispatch::DirectExecuteItemRef { item_ref_arg, .. }
            if item_ref_arg.is_empty() =>
        {
            bail!("command '{}' has empty item_ref_arg", name);
        }
        PreflightCommandDispatch::DirectExecuteItemRef {
            item_kinds: Some(kinds),
            ..
        } if kinds.is_empty() || kinds.iter().any(|kind| kind.trim().is_empty()) => {
            bail!(
                "command '{}' declares item_kinds that is empty or names an empty kind; omit the field to accept any kind",
                name
            );
        }
        PreflightCommandDispatch::DirectExecuteItemRef {
            item_kinds: Some(kinds),
            ..
        } if kinds.iter().any(|kind| !known_kind(kind)) => {
            let unknown = kinds
                .iter()
                .filter(|kind| !known_kind(kind))
                .cloned()
                .collect::<Vec<_>>();
            bail!(
                "command_item_kind_unknown: command '{}' names item_kinds {:?} that no kind schema in scope declares; a bundle sees its own kinds and those of its dependency bundles",
                name,
                unknown
            );
        }
        PreflightCommandDispatch::DirectExecuteItemRef { .. } => {}
        PreflightCommandDispatch::ExecuteRef { execute, .. } => {
            ryeos_engine::canonical_ref::CanonicalRef::parse(execute).with_context(|| {
                format!("invalid execute ref '{execute}' in command record '{name}'")
            })?;
        }
    }
    Ok(())
}

fn is_valid_command_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use lillux::crypto::Ed25519SigningKey;

    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn preflight_accepts_shipped_core_command_contracts() {
        let root =
            ryeos_engine::test_support::workspace_root().join("bundles/core/.ryeos/node/commands");
        let mut checked = 0;
        for entry in std::fs::read_dir(&root).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("yaml") {
                continue;
            }
            let body: serde_json::Value =
                serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            validate_node_command_record(&path, &root, &body, &|_| true)
                .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
            checked += 1;
        }
        assert!(checked > 0, "no shipped command descriptors were checked");
    }

    #[test]
    fn preflight_uses_current_project_contract_for_shipped_remote_commands() {
        let root =
            ryeos_engine::test_support::workspace_root().join("bundles/core/.ryeos/node/commands");
        for name in ["remote-execute", "remote-doctor"] {
            let path = root.join(format!("{name}.yaml"));
            let body: serde_json::Value =
                serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            validate_node_command_record(&path, &root, &body, &|_| true).unwrap();
            let record: PreflightCommandRecord = serde_json::from_value(body.clone()).unwrap();
            let policy = record._project.unwrap();
            assert_eq!(
                policy.bind_no_project_parameter.as_deref(),
                (name != "remote-doctor").then_some("no_project")
            );
            let mut unknown = body;
            unknown["project"]["undeclared_projection"] = serde_json::json!(true);
            assert!(validate_node_command_record(&path, &root, &unknown, &|_| true).is_err());
        }
    }

    /// Regression: the shipped execute command declares `control_flags`; the
    /// preflight command-record schema must accept it (it previously rejected
    /// the unknown field, breaking `ryeos init`).
    #[test]
    fn preflight_accepts_execute_control_flags() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .find(|p| {
                p.join("bundles/core/.ryeos/node/commands/execute.yaml")
                    .is_file()
            })
            .expect("workspace root")
            .join("bundles/core/.ryeos/node/commands/execute.yaml");
        let raw = std::fs::read_to_string(&path).expect("read execute.yaml");
        let body: String = raw
            .lines()
            .filter(|l| !l.starts_with("# ryeos:signed:"))
            .collect::<Vec<_>>()
            .join("\n");
        let value: serde_json::Value = serde_yaml::from_str(&body).expect("yaml parse");
        let record: PreflightCommandRecord =
            serde_json::from_value(value).expect("preflight command record parse");
        let flags: Vec<&str> = record
            ._control_flags
            .iter()
            .map(|f| f._flag.as_str())
            .collect();
        assert_eq!(
            flags,
            [
                "async",
                "stream",
                "no-stream",
                "debug-raw",
                "pin-project",
                "current-head",
                "project-snapshot",
                "live-project",
                "retain-child-results",
                "no-operator-vault",
                "method",
                "args",
                "state-root",
                "ref-binding",
                "product-selections",
            ]
        );
    }

    /// Command preflight must recognize the same sensitive-field metadata as
    /// the runtime command model, or valid vault commands break `ryeos init`.
    #[test]
    fn preflight_accepts_vault_sensitive_fields() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .find(|p| {
                p.join("bundles/core/.ryeos/node/commands/vault-set.yaml")
                    .is_file()
            })
            .expect("workspace root")
            .join("bundles/core/.ryeos/node/commands/vault-set.yaml");
        let raw = std::fs::read_to_string(&path).expect("read vault-set.yaml");
        let body: String = raw
            .lines()
            .filter(|l| !l.starts_with("# ryeos:signed:"))
            .collect::<Vec<_>>()
            .join("\n");
        let value: serde_json::Value = serde_yaml::from_str(&body).expect("yaml parse");
        let record: PreflightCommandRecord =
            serde_json::from_value(value).expect("preflight command record parse");
        assert_eq!(record._sensitive_fields, ["value"]);
    }

    struct BundleLayout {
        _tmp: tempfile::TempDir,
        source: PathBuf,
        ai_dir: PathBuf,
        signing_key: Ed25519SigningKey,
        app_root: PathBuf,
    }

    impl BundleLayout {
        fn new(name: &str) -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let source = tmp.path().join(name);
            let ai_dir = source.join(".ryeos");
            fs::create_dir_all(&ai_dir).unwrap();
            let signing_key = Ed25519SigningKey::generate();

            let app_root = tmp.path().join("app");
            fs::create_dir_all(&app_root).unwrap();

            ryeos_engine::test_support::pin_signer(
                &app_root,
                &signing_key.public_key(),
                "test-publisher",
                ryeos_engine::trust::SignerRole::Publisher,
                ryeos_engine::trust::SignerScope::publisher_default(),
            );

            Self {
                _tmp: tmp,
                source,
                ai_dir,
                signing_key,
                app_root,
            }
        }

        fn trust_store(&self) -> TrustStore {
            TrustStore::load_node_registry(&self.app_root).unwrap()
        }

        fn add_kind_schema(&self, kind_name: &str) {
            let schema_dir = self.ai_dir.join("node/engine/kinds").join(kind_name);
            fs::create_dir_all(&schema_dir).unwrap();
            fs::write(
                schema_dir.join(format!("{kind_name}.kind-schema.yaml")),
                "kind: config\ndirectory: mykind\nextensions: []\n",
            )
            .unwrap();
        }

        fn write_signed_manifest(&self, body: &str) {
            let signed = lillux::signature::sign_content(body, &self.signing_key, "#", None);
            fs::write(self.ai_dir.join("manifest.yaml"), &signed).unwrap();
        }

        fn write_manifest_signed_by_other(&self, body: &str) {
            let other_key = Ed25519SigningKey::generate();
            let signed = lillux::signature::sign_content(body, &other_key, "#", None);
            fs::write(self.ai_dir.join("manifest.yaml"), &signed).unwrap();
        }

        fn write_unsigned_manifest(&self, body: &str) {
            fs::write(self.ai_dir.join("manifest.yaml"), body).unwrap();
        }

        fn write_publisher_trust_doc(&self, owner: &str) {
            let vk = self.signing_key.public_key();
            let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes());
            let doc = ryeos_engine::trust::PublisherTrustDoc {
                public_key: format!("ed25519:{key_b64}"),
                fingerprint: ryeos_engine::trust::compute_fingerprint(&vk),
                owner: owner.to_string(),
            };
            fs::write(self.source.join("PUBLISHER_TRUST.toml"), doc.to_toml()).unwrap();
        }

        fn write_tampered_manifest(&self, original_body: &str) {
            let signed =
                lillux::signature::sign_content(original_body, &self.signing_key, "#", None);
            let tampered = signed.replace("version: '1.0'", "version: '9.9'");
            fs::write(self.ai_dir.join("manifest.yaml"), &tampered).unwrap();
        }

        fn sign_and_write(&self, rel: &str, body: &str) {
            let path = self.ai_dir.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let signed = lillux::signature::sign_content(body, &self.signing_key, "#", None);
            fs::write(path, signed).unwrap();
        }

        fn add_signed_kind_schema(&self, kind_name: &str, body: &str) {
            self.sign_and_write(
                &format!("node/engine/kinds/{kind_name}/{kind_name}.kind-schema.yaml"),
                body,
            );
        }

        fn add_test_parser_kind_schema(&self) {
            // The handler registry reads its directory from the `handler`
            // kind's own schema, so a fixture that loads handlers declares
            // that kind too, read with the same fixed parser.
            self.add_signed_kind_schema(
                "handler",
                &format!(
                    r##"location:
  directory: handlers
formats:
  - extensions: [".yaml", ".yml"]
    parser: parser:test/fixed/fixed
    signature:
      prefix: "#"
effective_trust:
  include_references: false
resolution: []
composer: {IDENTITY_COMPOSER}
composed_value_contract:
  root_type: mapping
  required: {{}}
"##
                ),
            );
            self.add_signed_kind_schema(
                "parser",
                &format!(
                    r##"location:
  directory: parsers
formats:
  - extensions: [".yaml", ".yml"]
    parser: parser:test/fixed/fixed
    signature:
      prefix: "#"
effective_trust:
  include_references: false
resolution: []
composer: {IDENTITY_COMPOSER}
composed_value_contract:
  root_type: mapping
  required: {{}}
"##
                ),
            );
        }

        fn add_test_item_kind_schema(&self, composer: &str, contract: &str) {
            self.add_test_item_kind_schema_with(composer, contract, "");
        }

        fn add_test_item_kind_schema_with(&self, composer: &str, contract: &str, extra: &str) {
            self.add_signed_kind_schema(
                "mykind",
                &format!(
                    r##"location:
  directory: items
formats:
  - extensions: [".yaml", ".yml"]
    parser: parser:test/fixed/fixed
    signature:
      prefix: "#"
effective_trust:
  include_references: false
resolution: []
composer: {composer}
composed_value_contract:
{contract}
{extra}
"##
                ),
            );
        }

        fn add_fixed_parser_descriptor(&self) {
            self.sign_and_write(
                "parsers/test/fixed/fixed.yaml",
                r#"version: "1.0.0"
description: "fixed parser for preflight tests"
handler: "handler:test/fixed-parser"
parser_api_version: 1
parser_config: {}
output_schema:
  root_type: mapping
  required: {}
"#,
            );
        }

        fn add_fixed_parser_handler(&self, value: serde_json::Value) {
            let triple = host_triple();
            let name = "fixed-parser";
            let handler_abi = ryeos_engine::handlers::SUPPORTED_HANDLER_ABI_VERSION;
            let bin_rel = format!("bin/{triple}/{name}");
            let bin_path = self.ai_dir.join(&bin_rel);
            fs::create_dir_all(bin_path.parent().unwrap()).unwrap();

            // Handlers answer inside the mandatory versioned envelope.
            let response = serde_json::json!({
                "schema_version": ryeos_handler_protocol::HANDLER_PROTOCOL_SCHEMA_VERSION,
                "response": {
                    "result": "parse_ok",
                    "value": value,
                },
            })
            .to_string();
            let script = format!("#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{response}'\n");
            fs::write(&bin_path, script.as_bytes()).unwrap();
            let mut perms = fs::metadata(&bin_path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&bin_path, perms).unwrap();

            self.sign_and_write(
                "handlers/test/fixed-parser.yaml",
                &format!(
                    r#"category: test
name: fixed-parser
kind: handler
serves: parser
binary_ref: {bin_rel}
abi_version: "{handler_abi}"
required_caps: []
description: "fixed parser handler for preflight tests"
"#
                ),
            );
            self.write_binary_manifest(&bin_rel, &bin_path);
        }

        fn write_binary_manifest(&self, item_ref: &str, bin_path: &Path) {
            let cas = lillux::cas::CasStore::new(self.ai_dir.join("objects"));
            let bytes = fs::read(bin_path).unwrap();
            let blob_hash = cas.store_blob(&bytes).unwrap();
            let item_source = serde_json::json!({
                "kind": "item_source",
                "item_ref": item_ref,
                "content_blob_hash": blob_hash,
                "integrity": format!("sha256:{blob_hash}"),
                "signature_info": null,
                "mode": 0o755,
            });
            let sidecar_body = lillux::cas::canonical_json(&item_source).unwrap();
            let sidecar =
                lillux::signature::sign_content(&sidecar_body, &self.signing_key, "#", None);
            fs::write(
                bin_path.with_file_name(format!(
                    "{}.item_source.json",
                    bin_path.file_name().unwrap().to_string_lossy()
                )),
                sidecar,
            )
            .unwrap();
            let item_source_hash = cas.store_object(&item_source).unwrap();
            let manifest = serde_json::json!({
                "kind": "source_manifest",
                "item_source_hashes": {
                    item_ref: item_source_hash,
                }
            });
            let manifest_hash = cas.store_object(&manifest).unwrap();
            let manifest_ref = self.ai_dir.join("refs/bundles/manifest");
            fs::create_dir_all(manifest_ref.parent().unwrap()).unwrap();
            let signed_ref = lillux::signature::sign_content(
                &format!(
                    "{}\n{manifest_hash}\n",
                    ryeos_engine::executor_resolution::EXECUTOR_MANIFEST_REF_DOMAIN
                ),
                &self.signing_key,
                "#",
                None,
            );
            fs::write(manifest_ref, signed_ref).unwrap();
        }

        fn write_signed_item(&self, rel: &str, body: &str) {
            self.sign_and_write(rel, body);
        }
    }

    fn host_triple() -> String {
        let output = std::process::Command::new("rustc")
            .args(["-vV"])
            .output()
            .expect("rustc -vV");
        let stdout = String::from_utf8_lossy(&output.stdout);
        stdout
            .lines()
            .find(|l| l.starts_with("host:"))
            .expect("host triple in rustc -vV")
            .strip_prefix("host:")
            .unwrap()
            .trim()
            .to_string()
    }

    fn indented_contract(body: &str) -> String {
        body.lines()
            .map(|line| format!("  {line}\n"))
            .collect::<String>()
    }

    #[test]
    fn verify_manifest_accepts_valid_signed() {
        let layout = BundleLayout::new("test-bundle");
        layout.add_kind_schema("mykind");
        layout.write_signed_manifest(
            "name: test-bundle\nversion: '1.0'\nprovides_kinds:\n  - mykind\nrequires_kinds: []\n",
        );
        let ts = layout.trust_store();
        assert!(
            verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).is_ok(),
            "valid signed manifest should pass"
        );
    }

    #[test]
    fn verify_manifest_rejects_unsigned() {
        let layout = BundleLayout::new("test-bundle");
        layout.write_unsigned_manifest(
            "name: test-bundle\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\n",
        );
        let ts = layout.trust_store();
        let err = verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("no valid signature header"),
            "should reject unsigned: {msg}"
        );
    }

    #[test]
    fn verify_manifest_rejects_tampered() {
        let layout = BundleLayout::new("test-bundle");
        layout.add_kind_schema("mykind");
        layout.write_tampered_manifest(
            "name: test-bundle\nversion: '1.0'\nprovides_kinds:\n  - mykind\nrequires_kinds: []\n",
        );
        let ts = layout.trust_store();
        let err = verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("signature verification failed"),
            "should reject tampered: {msg}"
        );
    }

    #[test]
    fn verify_manifest_rejects_untrusted_signer() {
        let layout = BundleLayout::new("test-bundle");
        layout.add_kind_schema("mykind");
        layout.write_manifest_signed_by_other(
            "name: test-bundle\nversion: '1.0'\nprovides_kinds:\n  - mykind\nrequires_kinds: []\n",
        );
        let ts = layout.trust_store();
        let err = verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("not in node trust store"),
            "should reject untrusted signer: {msg}"
        );
    }

    #[test]
    fn verify_manifest_owner_label_mismatch_is_non_fatal() {
        // The owner label is informational; the trust anchor is the fingerprint
        // (verified trusted + cryptographically). A label mismatch for an
        // otherwise-trusted, validly-signed publisher key must NOT fail
        // verification — it logs a warning instead. Renaming the owner label
        // (e.g. official-publisher -> ryeos-official) must never brick a node.
        let layout = BundleLayout::new("test-bundle");
        layout.add_kind_schema("mykind");
        layout.write_signed_manifest(
            "name: test-bundle\nversion: '1.0'\nprovides_kinds:\n  - mykind\nrequires_kinds: []\n",
        );
        layout.write_publisher_trust_doc("local-dev"); // store owner is "test-publisher"
        let ts = layout.trust_store();

        verify_manifest_signature(&layout.ai_dir, &layout.source, &ts)
            .expect("owner-label mismatch should be a warning, not a verification failure");
    }

    #[test]
    fn verify_manifest_rejects_identity_mismatch() {
        let layout = BundleLayout::new("test-bundle");
        layout.add_kind_schema("mykind");
        layout.write_signed_manifest(
            "name: wrong-name\nversion: '1.0'\nprovides_kinds:\n  - mykind\nrequires_kinds: []\n",
        );
        let ts = layout.trust_store();
        let err = verify_manifest_signature_for_bundle_name(
            &layout.ai_dir,
            &layout.source,
            "test-bundle",
            &ts,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("identity mismatch"),
            "should reject name mismatch: {msg}"
        );
        assert!(
            msg.contains("test-bundle") && msg.contains("wrong-name"),
            "should name both sides: {msg}"
        );
    }

    #[test]
    fn verify_manifest_uses_declared_identity_not_checkout_directory() {
        let layout = BundleLayout::new("checkout-directory");
        fs::write(
            layout.ai_dir.join("manifest.source.yaml"),
            "name: published-bundle\nversion: '1.0'\n",
        )
        .unwrap();
        layout.write_signed_manifest(
            "name: published-bundle\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
        );
        let ts = layout.trust_store();

        verify_manifest_signature(&layout.ai_dir, &layout.source, &ts)
            .expect("authoring verification must use the signed declaration");
    }

    #[test]
    fn preflight_accepts_a_closed_manifest_only_bundle_without_kind_dependencies() {
        let layout = BundleLayout::new("mechanical-payload");
        layout.write_signed_manifest(
            "name: mechanical-payload\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
        );

        let report = preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .expect("a signed manifest-only bundle needs no synthetic kind dependency");

        assert!(report.is_clean());
    }

    #[test]
    fn preflight_refuses_a_bundle_with_no_kinds_that_carries_node_roles() {
        let layout = BundleLayout::new("kindless-roles");
        layout.write_signed_manifest(
            "name: kindless-roles\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
        );
        let roles = layout.ai_dir.join("node/roles");
        fs::create_dir_all(&roles).unwrap();
        fs::write(roles.join("front.yaml"), "name: front\n").unwrap();

        let error = preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .expect_err("a bundle that declares no kinds cannot carry node roles");
        let text = error.to_string();
        assert!(text.contains("undeclared item namespace `node`"), "{text}");
    }

    fn retired_publisher_layout(name: &str) -> (BundleLayout, String) {
        let layout = BundleLayout::new(name);
        layout.write_signed_manifest(&format!(
            "name: {name}\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n"
        ));
        let fingerprint =
            ryeos_engine::trust::compute_fingerprint(&layout.signing_key.public_key());
        ryeos_engine::test_support::set_signer_status(
            &layout.app_root,
            &fingerprint,
            ryeos_engine::trust::SignerStatus::Retired,
        );
        assert!(layout.trust_store().is_retired(&fingerprint));
        (layout, fingerprint)
    }

    #[test]
    fn install_preflight_refuses_a_bundle_whose_manifest_signer_is_retired() {
        let (layout, fingerprint) = retired_publisher_layout("retired-publisher");

        let error = preflight_verify_bundle_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .expect_err("a retired signer admits nothing new");
        let text = error.to_string();
        assert!(text.starts_with("trust_signer_retired:"), "{text}");
        assert!(text.contains(&fingerprint), "{text}");
        assert!(text.contains("manifest.yaml"), "{text}");

        let error = preflight_verify_bundle_staging_in_context(
            &layout.source,
            "retired-publisher",
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .expect_err("a staging re-verify refuses a retired signer too");
        assert!(
            error.to_string().starts_with("trust_signer_retired:"),
            "{error:#}"
        );
    }

    #[test]
    fn report_preflight_warns_on_a_retired_manifest_signer_without_failing() {
        let (layout, fingerprint) = retired_publisher_layout("retired-publisher");
        // The node held this manifest when it retired the signer.
        let manifest = fs::read_to_string(layout.ai_dir.join("manifest.yaml")).unwrap();
        ryeos_engine::test_support::write_retired_holdings(
            &layout.app_root,
            &fingerprint,
            ryeos_engine::trust::held_content_digests(&manifest, &yaml_signature_envelope()),
        );

        let report = preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .expect("the report path surfaces a retired signer without failing");

        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        let warning = &report.warnings[0];
        assert_eq!(warning.severity, PreflightIssueSeverity::Warning);
        assert_eq!(warning.code, PreflightIssueCode::SignerRetired);
        assert_eq!(warning.code.to_string(), "trust_signer_retired");
        assert_eq!(warning.item_path, "manifest.yaml");
        assert!(warning.found.contains(&fingerprint), "{}", warning.found);
    }

    #[test]
    fn report_preflight_fails_on_a_retired_manifest_the_node_did_not_hold() {
        let (layout, fingerprint) = retired_publisher_layout("retired-publisher");

        let error = preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .expect_err("a retired signer verifies only what the node held at retirement");
        let text = error.to_string();
        assert!(text.starts_with("trust_signer_retired_unheld:"), "{text}");
        assert!(text.contains(&fingerprint), "{text}");
        assert!(text.contains("manifest.yaml"), "{text}");
    }

    #[test]
    fn preflight_refuses_an_item_namespace_without_its_kind_dependency() {
        let layout = BundleLayout::new("undeclared-items");
        layout.write_signed_manifest(
            "name: undeclared-items\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
        );
        fs::create_dir_all(layout.ai_dir.join("workers")).unwrap();
        fs::write(layout.ai_dir.join("workers/demo.yaml"), "category: demo\n").unwrap();

        let error = preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .expect_err("an undeclared item namespace must not be silently ignored");

        assert!(
            error
                .to_string()
                .contains("undeclared item namespace `workers`"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn verify_manifest_rejects_provides_kinds_mismatch() {
        let layout = BundleLayout::new("test-bundle");
        layout.add_kind_schema("mykind");
        layout.write_signed_manifest(
            "name: test-bundle\nversion: '1.0'\nprovides_kinds:\n  - fake-kind\nrequires_kinds: []\n",
        );
        let ts = layout.trust_store();
        let err = verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("provides_kinds mismatch"),
            "should reject provides_kinds mismatch: {msg}"
        );
        assert!(
            msg.contains("fake-kind"),
            "should mention claimed kind: {msg}"
        );
    }

    #[test]
    fn verify_manifest_rejects_stale_manifest_source() {
        let layout = BundleLayout::new("test-bundle");
        fs::write(
            layout.ai_dir.join("manifest.source.yaml"),
            "name: test-bundle\nversion: '2.0'\ndescription: changed\n",
        )
        .unwrap();
        layout.write_signed_manifest(
            "name: test-bundle\nversion: '1.0'\ndescription: old\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
        );
        let ts = layout.trust_store();
        let err = verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("stale relative to manifest.source.yaml"),
            "should reject stale signed manifest: {msg}"
        );
    }

    #[test]
    fn verify_manifest_stale_error_names_manifest_sign_cure() {
        let layout = BundleLayout::new("test-bundle");
        fs::write(
            layout.ai_dir.join("manifest.source.yaml"),
            "name: test-bundle\nversion: '2.0'\ndescription: changed\n",
        )
        .unwrap();
        layout.write_signed_manifest(
            "name: test-bundle\nversion: '1.0'\ndescription: old\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
        );
        let ts = layout.trust_store();
        let msg = verify_manifest_signature(&layout.ai_dir, &layout.source, &ts)
            .unwrap_err()
            .to_string();
        assert!(msg.contains("ryeos bundle manifest-sign"), "{msg}");
    }

    #[test]
    fn verify_manifest_ignores_source_mtime_newer_than_manifest() {
        let layout = BundleLayout::new("test-bundle");
        layout.write_signed_manifest(
            "name: test-bundle\nversion: '1.0'\ndescription: same\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
        );
        let source = layout.ai_dir.join("manifest.source.yaml");
        fs::write(
            &source,
            "name: test-bundle\nversion: '1.0'\ndescription: same\n",
        )
        .unwrap();
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        fs::File::options()
            .write(true)
            .open(&source)
            .unwrap()
            .set_modified(future)
            .unwrap();
        let ts = layout.trust_store();
        assert!(verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).is_ok());
    }

    #[test]
    fn verify_manifest_accepts_manifest_matching_source() {
        let layout = BundleLayout::new("test-bundle");
        fs::write(
            layout.ai_dir.join("manifest.source.yaml"),
            "name: test-bundle\nversion: '1.0'\ndescription: same\n",
        )
        .unwrap();
        layout.write_signed_manifest(
            "name: test-bundle\nversion: '1.0'\ndescription: same\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
        );
        let ts = layout.trust_store();
        assert!(verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).is_ok());
    }

    #[test]
    fn verify_manifest_rejects_invalid_runtime_authority_declaration() {
        // A correctly signed manifest whose runtime-authority declaration is
        // structurally invalid (wildcard `event_kind`) must be rejected by
        // preflight — the same rule the runtime loader applies — not approved
        // just because the signature verifies.
        let layout = BundleLayout::new("test-bundle");
        layout.write_signed_manifest(
            "name: test-bundle\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\nruntime_authority:\n  bundle_events:\n    - event_kind: ev_*\n      operations: [append]\n",
        );
        let ts = layout.trust_store();
        let err = verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("runtime_authority") && msg.contains("wildcards"),
            "should reject invalid runtime-authority declaration: {msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_manifest_rejects_manifest_symlink() {
        let layout = BundleLayout::new("test-bundle");
        std::os::unix::fs::symlink(
            layout.ai_dir.join("missing-manifest.yaml"),
            layout.ai_dir.join("manifest.yaml"),
        )
        .unwrap();

        let ts = layout.trust_store();
        let err = verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("manifest.yaml must be a regular file"),
            "should reject manifest symlink: {msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_manifest_rejects_manifest_source_symlink() {
        let layout = BundleLayout::new("test-bundle");
        layout.write_signed_manifest(
            "name: test-bundle\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
        );
        std::os::unix::fs::symlink(
            layout.ai_dir.join("missing-manifest.source.yaml"),
            layout.ai_dir.join("manifest.source.yaml"),
        )
        .unwrap();

        let ts = layout.trust_store();
        let err = verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("manifest.source.yaml must be a regular file"),
            "should reject manifest source symlink: {msg}"
        );
    }

    #[test]
    fn validate_route_refuses_the_retired_public_marker() {
        // Every keyless route is held to the node's public_routes limits, so
        // the `public: true` marker that once chose which were is gone: a
        // route that still carries it is refused as an unknown field.
        let public_route = serde_json::json!({
            "id": "public/front",
            "path": "/",
            "methods": ["GET"],
            "auth": "none",
            "limits": { "body_bytes_max": 0 },
            "response": {
                "mode": "static",
                "status": 200,
                "content_type": "text/plain",
                "body_b64": "aGVsbG8="
            },
            "public": true
        });
        assert!(validate_node_route_record(&public_route).is_err());
    }

    #[test]
    fn validate_route_accepts_a_route_carrying_authority() {
        // Preflight reads routes with the node's own route item type, so a
        // field the node loads, such as the authority a keyless route lends
        // its launches, is not refused by preflight.
        let route = serde_json::json!({
            "id": "hook/deploy",
            "path": "/hook/deploy",
            "methods": ["POST"],
            "auth": "none",
            "response": {
                "mode": "launch",
                "source": "directive:deploy/run"
            },
            "authority": { "capabilities": ["ryeos.execute.directive.deploy/run"] }
        });
        validate_node_route_record(&route).expect("a route carrying authority passes preflight");

        // A field the node does not read is still refused.
        let mut unknown = route.clone();
        unknown["not_a_route_field"] = serde_json::Value::Bool(true);
        assert!(validate_node_route_record(&unknown).is_err());
    }

    #[test]
    fn validate_route_accepts_registry_source_names_without_canonical_ref() {
        // `response.source` semantics are owned by the route compiler /
        // ResponseModeRegistry, not by generic bundle preflight. Registry-backed
        // sources (e.g. the real core `event_stream` route\'s `dispatch_launch`)
        // are NOT canonical refs and must not be parsed as such here. This is the
        // exact case that broke `ryeos init` on the core bundle.
        let event_stream_route = serde_json::json!({
            "id": "execute/stream",
            "path": "/execute/stream",
            "methods": ["POST"],
            "auth": "ryeos_signed",
            "response": {
                "mode": "event_stream",
                "source": "dispatch_launch"
            }
        });
        assert!(
            validate_node_route_record(&event_stream_route).is_ok(),
            "registry source name `dispatch_launch` must pass generic preflight"
        );

        // A canonical-ref-shaped source (e.g. `handler` mode) is equally valid:
        // preflight does not care which form the owning mode uses.
        let handler_route = serde_json::json!({
            "id": "test-route",
            "path": "/test",
            "methods": ["GET"],
            "auth": "none",
            "response": {
                "mode": "handler",
                "source": "handler:test/route-handler"
            }
        });
        assert!(validate_node_route_record(&handler_route).is_ok());

        // The only mode-independent structural rule preflight enforces: when
        // `source` is present it must be non-empty.
        let mut empty_source = handler_route.clone();
        empty_source["response"]["source"] = serde_json::Value::String("   ".to_string());
        let err = validate_node_route_record(&empty_source).unwrap_err();
        assert!(
            err.to_string().contains("must be non-empty"),
            "should reject blank response source: {err}"
        );
    }

    #[test]
    fn node_config_preflight_accepts_signed_valid_command() {
        let layout = BundleLayout::new("test-bundle");
        layout.sign_and_write(
            "node/commands/demo.yaml",
            r#"tokens: ["demo"]
description: Demo command
dispatch:
  kind: execute_ref
  execute: tool:demo/run
  availability: local
aliases:
  - tokens: ["demo", "run"]
    description: Demo command alias
"#,
        );
        let trust_store = layout.trust_store();

        validate_node_config_item(
            &layout.ai_dir.join("node/commands/demo.yaml"),
            &layout.ai_dir.join("node/commands"),
            "commands",
            &trust_store,
            &|_| true,
        )
        .expect("signed valid command should pass node-config preflight");
    }

    #[test]
    fn command_preflight_accepts_every_current_availability() {
        for availability in ["auto", "daemon", "local", "stopped_node", "both"] {
            let value = serde_json::json!({
                "tokens": ["demo"],
                "description": "Demo command",
                "dispatch": {
                    "kind": "execute_ref",
                    "execute": "tool:demo/run",
                    "availability": availability,
                }
            });
            serde_json::from_value::<PreflightCommandRecord>(value).unwrap_or_else(|error| {
                panic!("current availability `{availability}` must pass preflight: {error}")
            });
        }
    }

    #[test]
    fn command_preflight_refuses_an_empty_item_kinds_list() {
        let dispatch = |kinds: serde_json::Value| -> PreflightCommandDispatch {
            serde_json::from_value(serde_json::json!({
                "kind": "direct_execute_item_ref",
                "item_ref_arg": "item_ref",
                "validate_only": false,
                "item_kinds": kinds,
            }))
            .unwrap()
        };
        for refused in [
            serde_json::json!([]),
            serde_json::json!(["worker_execution", " "]),
        ] {
            let error = validate_preflight_command_dispatch("demo", &dispatch(refused), &|_| true)
                .unwrap_err();
            assert!(format!("{error:#}").contains("item_kinds"), "{error:#}");
        }
        validate_preflight_command_dispatch(
            "demo",
            &dispatch(serde_json::json!(["tool"])),
            &|_| true,
        )
        .unwrap();
        let absent: PreflightCommandDispatch = serde_json::from_value(serde_json::json!({
            "kind": "direct_execute_item_ref",
            "item_ref_arg": "item_ref",
            "validate_only": false,
        }))
        .unwrap();
        validate_preflight_command_dispatch("demo", &absent, &|_| true).unwrap();
    }

    #[test]
    fn command_preflight_refuses_an_item_kind_no_schema_in_scope_declares() {
        let dispatch: PreflightCommandDispatch = serde_json::from_value(serde_json::json!({
            "kind": "direct_execute_item_ref",
            "item_ref_arg": "item_ref",
            "validate_only": false,
            "item_kinds": ["worker_execution", "worker_exection"],
        }))
        .unwrap();
        let known = |kind: &str| kind == "worker_execution";
        let error = validate_preflight_command_dispatch("demo", &dispatch, &known).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("command_item_kind_unknown"), "{text}");
        assert!(text.contains("worker_exection"), "{text}");
        assert!(!text.contains("\"worker_execution\""), "{text}");

        let fine: PreflightCommandDispatch = serde_json::from_value(serde_json::json!({
            "kind": "direct_execute_item_ref",
            "item_ref_arg": "item_ref",
            "validate_only": false,
            "item_kinds": ["worker_execution"],
        }))
        .unwrap();
        validate_preflight_command_dispatch("demo", &fine, &known).unwrap();
    }

    #[test]
    fn node_config_preflight_rejects_unsigned_command() {
        let layout = BundleLayout::new("test-bundle");
        let path = layout.ai_dir.join("node/commands/demo.yaml");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            r#"tokens: ["demo"]
description: Demo command
dispatch:
  kind: execute_ref
  execute: tool:demo/run
"#,
        )
        .unwrap();
        let trust_store = layout.trust_store();

        let err = validate_node_config_item(
            &path,
            &layout.ai_dir.join("node/commands"),
            "commands",
            &trust_store,
            &|_| true,
        )
        .unwrap_err();
        let msg = format!("{err:#}");

        assert!(
            msg.contains("no valid signature line"),
            "expected unsigned node-config rejection, got: {msg}"
        );
    }

    #[test]
    fn node_config_preflight_accepts_a_signed_bundle_role() {
        let layout = BundleLayout::new("test-bundle");
        layout.sign_and_write(
            "node/roles/full.yaml",
            "capabilities:\n  - name: \"*\"\n    scope: any\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
        );
        let failures = collect_node_config_failures(
            &layout.ai_dir,
            &layout.trust_store(),
            &|_| true,
            &mut Vec::new(),
        );
        assert!(
            failures.is_empty(),
            "a signed role is a bundle item: {failures:?}"
        );
    }

    #[test]
    fn node_config_preflight_rejects_unregistered_bundle_namespace() {
        let layout = BundleLayout::new("test-bundle");
        layout.sign_and_write(
            "node/arbitrary/demo.yaml",
            r#"value: unsupported
"#,
        );
        let trust_store = layout.trust_store();

        let failures =
            collect_node_config_failures(&layout.ai_dir, &trust_store, &|_| true, &mut Vec::new());

        assert!(
            failures
                .iter()
                .any(|failure| failure.contains("bundles may contribute only")),
            "expected unsupported node namespace rejection, got: {failures:?}"
        );
    }

    #[test]
    fn node_config_preflight_rejects_bundle_authored_policy_generation() {
        let layout = BundleLayout::new("test-bundle");
        layout.sign_and_write(
            "node/policies/hosted.yaml",
            r#"schema: 1
admission_enabled: true
admission_token_ttl_secs: 600
allow_loopback_http: true
"#,
        );
        let failures = collect_node_config_failures(
            &layout.ai_dir,
            &layout.trust_store(),
            &|_| true,
            &mut Vec::new(),
        );

        assert!(
            failures
                .iter()
                .any(|failure| failure.contains("bundles may contribute only")),
            "expected bundle policy-generation rejection, got: {failures:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn node_config_preflight_rejects_node_root_symlink() {
        let layout = BundleLayout::new("test-bundle");
        let target = layout._tmp.path().join("outside-node");
        fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, layout.ai_dir.join("node")).unwrap();
        let trust_store = layout.trust_store();

        let failures =
            collect_node_config_failures(&layout.ai_dir, &trust_store, &|_| true, &mut Vec::new());

        assert!(
            failures
                .iter()
                .any(|failure| failure.contains("node config scan encountered symlink")),
            "expected node root symlink rejection, got: {failures:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn node_config_preflight_rejects_nested_section_symlink() {
        let layout = BundleLayout::new("test-bundle");
        let target = layout._tmp.path().join("outside-commands");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(layout.ai_dir.join("node")).unwrap();
        std::os::unix::fs::symlink(&target, layout.ai_dir.join("node/commands")).unwrap();
        let trust_store = layout.trust_store();

        let failures =
            collect_node_config_failures(&layout.ai_dir, &trust_store, &|_| true, &mut Vec::new());

        assert!(
            failures
                .iter()
                .any(|failure| failure.contains("node config scan encountered symlink")),
            "expected nested section symlink rejection, got: {failures:?}"
        );
    }

    #[test]
    fn verify_manifest_rejects_missing_manifest() {
        let layout = BundleLayout::new("test-bundle");
        let ts = layout.trust_store();
        let error = verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).unwrap_err();
        assert!(error.to_string().contains("has no regular signed"));
    }

    /// A body of `size` bytes that no YAML or TOML parser accepts, so a parse
    /// would leave its own error text; the refusals below must carry only the
    /// byte limit.
    fn unparseable_body(size: u64) -> Vec<u8> {
        let mut body = b"not: [valid\n".to_vec();
        body.resize(usize::try_from(size).unwrap(), b'x');
        body
    }

    #[test]
    fn verify_manifest_refuses_an_oversized_manifest_before_any_parse() {
        let layout = BundleLayout::new("test-bundle");
        fs::write(
            layout.ai_dir.join("manifest.yaml"),
            unparseable_body(MAX_BUNDLE_MANIFEST_BYTES + 1),
        )
        .unwrap();
        let ts = layout.trust_store();
        let error = verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).unwrap_err();
        let typed = crate::manifest::bundle_file_refusal(&error).expect("typed refusal");
        assert_eq!(typed.code, "bundle_file_too_large");
        assert_eq!(typed.limit_bytes, MAX_BUNDLE_MANIFEST_BYTES);
        assert!(typed.path.ends_with("manifest.yaml"));
        let msg = format!("{error:#}");
        assert!(
            msg.contains(&format!("{MAX_BUNDLE_MANIFEST_BYTES}-byte limit")),
            "{msg}"
        );
        assert!(!msg.contains("signature header"), "{msg}");
        assert!(!msg.contains("did not find expected"), "{msg}");
    }

    #[test]
    fn verify_manifest_reads_a_manifest_exactly_at_the_limit() {
        let layout = BundleLayout::new("test-bundle");
        fs::write(
            layout.ai_dir.join("manifest.yaml"),
            unparseable_body(MAX_BUNDLE_MANIFEST_BYTES),
        )
        .unwrap();
        let ts = layout.trust_store();
        let error = verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).unwrap_err();
        let msg = format!("{error:#}");
        assert!(!msg.contains("-byte limit"), "{msg}");
        assert!(msg.contains("signature header"), "{msg}");
    }

    #[test]
    fn verify_manifest_refuses_an_oversized_publisher_trust_document() {
        let layout = BundleLayout::new("test-bundle");
        layout.write_signed_manifest(
            "name: test-bundle\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
        );
        fs::write(
            layout.source.join("PUBLISHER_TRUST.toml"),
            unparseable_body(MAX_BUNDLE_MANIFEST_BYTES + 1),
        )
        .unwrap();
        let ts = layout.trust_store();
        let error = verify_manifest_signature(&layout.ai_dir, &layout.source, &ts).unwrap_err();
        let typed = crate::manifest::bundle_file_refusal(&error).expect("typed refusal");
        assert_eq!(typed.code, "bundle_file_too_large");
        assert_eq!(typed.limit_bytes, MAX_BUNDLE_MANIFEST_BYTES);
        assert!(typed.path.ends_with("PUBLISHER_TRUST.toml"));
        let msg = format!("{error:#}");
        assert!(
            msg.contains(&format!("{MAX_BUNDLE_MANIFEST_BYTES}-byte limit")),
            "{msg}"
        );
        assert!(!msg.contains("invalid"), "{msg}");
    }

    #[test]
    fn signed_file_scan_refuses_an_oversized_item_file_and_reads_one_at_the_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let envelope = SignatureEnvelope {
            prefix: "#".to_string(),
            suffix: None,
            after_shebang: false,
        };
        let mut held = BTreeSet::new();
        let at_limit = tmp.path().join("at-limit.yaml");
        fs::write(&at_limit, unparseable_body(MAX_BUNDLE_ITEM_FILE_BYTES)).unwrap();
        take_signed_file(&at_limit, &envelope, "fingerprint", &mut held).unwrap();
        let over = tmp.path().join("over.yaml");
        fs::write(&over, unparseable_body(MAX_BUNDLE_ITEM_FILE_BYTES + 1)).unwrap();
        let error = take_signed_file(&over, &envelope, "fingerprint", &mut held).unwrap_err();
        let typed = crate::manifest::bundle_file_refusal(&error).expect("typed refusal");
        assert_eq!(typed.code, "bundle_file_too_large");
        assert_eq!(typed.limit_bytes, MAX_BUNDLE_ITEM_FILE_BYTES);
        assert!(typed.path.ends_with("over.yaml"));
        let msg = format!("{error:#}");
        assert!(
            msg.contains(&format!("{MAX_BUNDLE_ITEM_FILE_BYTES}-byte limit")),
            "{msg}"
        );
        assert!(held.is_empty());
    }

    fn add_real_preflight_fixture(
        layout: &BundleLayout,
        composer: &str,
        contract: &str,
        parsed_value: serde_json::Value,
    ) {
        layout.add_test_parser_kind_schema();
        layout.add_test_item_kind_schema(composer, &indented_contract(contract));
        layout.add_fixed_parser_descriptor();
        layout.add_fixed_parser_handler(parsed_value);
        layout.write_signed_item("items/demo.yaml", "name: demo\n");
        layout.write_signed_manifest(
            "name: test-bundle\nversion: '1.0'\nprovides_kinds:\n  - handler\n  - mykind\n  - parser\nrequires_kinds: []\nuses_kinds: []\n",
        );
    }

    #[test]
    fn preflight_report_real_wiring_rejects_identity_contract_error() {
        let layout = BundleLayout::new("test-bundle");
        add_real_preflight_fixture(
            &layout,
            IDENTITY_COMPOSER,
            r#"root_type: mapping
required:
  mode:
    type: single
    prim: string
    enum:
      - cli_exec
      - daemon_ui
optional: {}
"#,
            serde_json::json!({ "mode": "web_server" }),
        );

        let err = preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .unwrap_err();
        let msg = err.to_string();

        assert!(
            msg.contains("contract violation [enum_mismatch]"),
            "error: {msg}"
        );
        assert!(msg.contains("items/demo.yaml"), "item path: {msg}");
        assert!(msg.contains("mode"), "field path: {msg}");
    }

    /// The worker execution kind's own contract, as its signed schema writes
    /// it, and a shipped item's parsed value.
    fn worker_execution_contract_and_item() -> (String, serde_json::Value) {
        let root = ryeos_engine::test_support::workspace_root();
        let schema: serde_json::Value = serde_yaml::from_str(
            &fs::read_to_string(root.join(
                "bundles/core/.ryeos/node/engine/kinds/worker_execution/worker_execution.kind-schema.yaml",
            ))
            .unwrap(),
        )
        .unwrap();
        let contract = serde_yaml::to_string(&schema["composed_value_contract"]).unwrap();
        let item = serde_yaml::from_str(
            &fs::read_to_string(
                root.join("bundles/codex/.ryeos/worker-executions/codex/bounded-turn.yaml"),
            )
            .unwrap(),
        )
        .unwrap();
        (contract, item)
    }

    #[test]
    fn a_bundle_whose_worker_execution_item_declares_no_thread_acts_is_refused_at_admission() {
        let (contract, mut item) = worker_execution_contract_and_item();
        item["config"]
            .as_object_mut()
            .unwrap()
            .remove("thread_acts");
        let layout = BundleLayout::new("test-bundle");
        add_real_preflight_fixture(&layout, IDENTITY_COMPOSER, &contract, item);
        let err = preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("missing_required_field"), "{err}");
        assert!(err.contains("config.thread_acts"), "{err}");
    }

    #[test]
    fn a_bundle_whose_worker_execution_item_names_an_unknown_act_mode_is_refused_at_admission() {
        let (contract, mut item) = worker_execution_contract_and_item();
        item["config"]["thread_acts"]["interrupt"]["mode"] = serde_json::json!("whenever");
        let layout = BundleLayout::new("test-bundle");
        add_real_preflight_fixture(&layout, IDENTITY_COMPOSER, &contract, item);
        let err = preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("enum_mismatch"), "{err}");
        assert!(err.contains("thread_acts"), "{err}");
    }

    #[test]
    fn a_bundle_whose_worker_execution_item_declares_its_acts_is_admitted() {
        let (contract, item) = worker_execution_contract_and_item();
        let layout = BundleLayout::new("test-bundle");
        add_real_preflight_fixture(&layout, IDENTITY_COMPOSER, &contract, item);
        preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .expect("an item that declares its acts loads");
    }

    /// Admit the shipped codex item with its `decline` block replaced.
    fn admit_with_decline(decline: serde_json::Value) -> Result<(), String> {
        let (contract, mut item) = worker_execution_contract_and_item();
        item["config"]["thread_acts"]["decline"] = decline;
        let layout = BundleLayout::new("test-bundle");
        add_real_preflight_fixture(&layout, IDENTITY_COMPOSER, &contract, item);
        preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .map(|_| ())
        .map_err(|error| error.to_string())
    }

    #[test]
    fn a_decline_that_takes_a_reason_must_state_its_limit() {
        for reason in ["next_prompt", "in_reply"] {
            let err = admit_with_decline(serde_json::json!({"reason": reason}))
                .expect_err("an item that takes a reason and states no limit is refused");
            assert!(err.contains("missing_required_field"), "{reason}: {err}");
            assert!(err.contains("max_chars"), "{reason}: {err}");
        }
    }

    #[test]
    fn a_decline_that_takes_no_reason_may_not_carry_a_limit() {
        let err = admit_with_decline(serde_json::json!({"reason": "none", "max_chars": 100}))
            .expect_err("a limit on an item that takes no reason is refused");
        assert!(err.contains("forbidden_field"), "{err}");
        assert!(err.contains("max_chars"), "{err}");
        admit_with_decline(serde_json::json!({"reason": "none"}))
            .expect("an item that takes no reason and states no limit loads");
    }

    #[test]
    fn a_decline_limit_is_admitted_from_one_character_up_and_refused_below() {
        admit_with_decline(serde_json::json!({"reason": "next_prompt", "max_chars": 200}))
            .expect("a stated limit loads");
        for bad in [0, -1] {
            let err =
                admit_with_decline(serde_json::json!({"reason": "next_prompt", "max_chars": bad}))
                    .expect_err("a limit outside its range is refused");
            assert!(err.contains("out_of_range"), "{bad}: {err}");
        }
    }

    #[test]
    fn preflight_returns_the_typed_refusal_for_an_oversized_item_file() {
        let layout = BundleLayout::new("test-bundle");
        add_real_preflight_fixture(
            &layout,
            IDENTITY_COMPOSER,
            "root_type: mapping\nrequired: {}\noptional: {}\n",
            serde_json::json!({}),
        );
        fs::write(
            layout.ai_dir.join("items/demo.yaml"),
            unparseable_body(MAX_BUNDLE_ITEM_FILE_BYTES + 1),
        )
        .unwrap();

        let err = preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .unwrap_err();

        let typed = bundle_file_refusal(&err).expect("typed refusal reaches the caller");
        assert_eq!(typed.code, "bundle_file_too_large");
        assert_eq!(typed.limit_bytes, MAX_BUNDLE_ITEM_FILE_BYTES);
        assert!(typed.path.ends_with("items/demo.yaml"));
    }

    fn runtime_kind_fixture(layout: &BundleLayout, parsed_value: serde_json::Value) {
        layout.add_test_parser_kind_schema();
        layout.add_test_item_kind_schema_with(
            IDENTITY_COMPOSER,
            &indented_contract(
                "root_type: mapping\nrequired: {}\noptional: {}\nstrict_fields: warn\n",
            ),
            "runtime:\n  handlers: []\n  ignored_keys: [name, config_schema]\n",
        );
        layout.add_fixed_parser_descriptor();
        layout.add_fixed_parser_handler(parsed_value);
        layout.write_signed_item("items/demo.yaml", "name: demo\n");
        layout.write_signed_manifest(
            "name: test-bundle\nversion: '1.0'\nprovides_kinds:\n  - handler\n  - mykind\n  - parser\nrequires_kinds: []\nuses_kinds: []\n",
        );
    }

    #[test]
    fn an_item_carrying_a_key_its_kind_does_not_name_is_refused_at_load() {
        let layout = BundleLayout::new("test-bundle");
        runtime_kind_fixture(
            &layout,
            serde_json::json!({ "name": "demo", "input_schema": { "type": "object" } }),
        );
        let err = preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("unknown runtime block `input_schema`"),
            "{err}"
        );
        assert!(err.contains("items/demo.yaml"), "{err}");
    }

    #[test]
    fn an_item_carrying_only_keys_its_kind_names_loads() {
        let layout = BundleLayout::new("test-bundle");
        runtime_kind_fixture(
            &layout,
            serde_json::json!({ "name": "demo", "config_schema": { "type": "object" } }),
        );
        preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .expect("an item whose keys the kind names loads");
    }

    #[test]
    fn preflight_report_real_wiring_skips_non_identity_contract_error() {
        let layout = BundleLayout::new("test-bundle");
        add_real_preflight_fixture(
            &layout,
            "handler:ryeos/core/extends-chain",
            r#"root_type: mapping
required:
  mode:
    type: single
    prim: string
optional: {}
"#,
            serde_json::json!({ "other": "stuff" }),
        );

        let report = preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .expect("non-identity composer should skip pre-composition contract validation");

        assert!(report.is_clean(), "no warnings expected: {report:?}");
    }

    #[test]
    fn preflight_report_real_wiring_returns_contract_warnings() {
        let layout = BundleLayout::new("test-bundle");
        add_real_preflight_fixture(
            &layout,
            IDENTITY_COMPOSER,
            r#"root_type: mapping
required:
  body:
    type: single
    prim: string
optional: {}
strict_fields: warn
"#,
            serde_json::json!({ "body": "hello", "extra": "field" }),
        );

        let report = preflight_verify_bundle_report_in_context(
            &layout.source,
            &[],
            &layout.app_root,
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .expect("warnings should not fail preflight");

        assert_eq!(report.warnings.len(), 1);
        assert_eq!(report.warnings[0].severity, PreflightIssueSeverity::Warning);
        assert_eq!(
            report.warnings[0].code,
            PreflightIssueCode::Contract(InstanceViolationCode::UnexpectedField)
        );
        assert_eq!(report.warnings[0].item_path, "items/demo.yaml");
        assert_eq!(report.warnings[0].path, "extra");
    }

    // ── Slice 3 follow-up: Contract diagnostics wiring tests ──────

    /// Helper: build a minimal `ValueShape` from YAML for tests.
    fn shape_from_yaml(yaml: &str) -> ryeos_engine::contracts::ValueShape {
        serde_yaml::from_str(yaml).expect("test contract YAML must parse")
    }

    /// Helper: build a minimal KindSchema for identity-composer tests.
    fn identity_kind_schema(contract_yaml: &str) -> ryeos_engine::kind_registry::KindSchema {
        ryeos_engine::kind_registry::KindSchema {
            directory: "tools".to_string(),
            excluded_directories: vec![],
            extensions: vec![],
            extraction_rules: std::collections::HashMap::new(),
            resolution: vec![],
            effective_trust: ryeos_engine::kind_registry::EffectiveTrustPolicy {
                include_references: false,
            },
            content: None,
            execution: None,
            thread_profile: None,
            composed_value_contract: shape_from_yaml(contract_yaml),
            source_value_contract: None,
            composer: IDENTITY_COMPOSER.to_string(),
            composer_config: serde_json::Value::Null,
            runtime: None,
            inventory_kinds: vec![],
            inventory_schema_keys: vec![],
            inventory_policy: Default::default(),
            launch_trust: None,
            project_shadowing: Default::default(),
            runtime_authoring: Default::default(),
            standing_endorsement: Default::default(),
            activation: Default::default(),
            version: None,
            display_name: None,
            form: None,
        }
    }

    /// Helper: build a minimal KindSchema for non-identity (extends) composer.
    fn extends_kind_schema(contract_yaml: &str) -> ryeos_engine::kind_registry::KindSchema {
        let mut schema = identity_kind_schema(contract_yaml);
        schema.composer = "handler:ryeos/core/extends-chain".to_string();
        schema
    }

    // ── Tests for collect_identity_contract_issues ────────────────

    #[test]
    fn collect_issues_returns_errors_for_invalid_enum() {
        let kind_schema = identity_kind_schema(
            r#"root_type: mapping
required:
  mode:
    type: single
    prim: string
    enum:
      - cli_exec
      - daemon_ui
optional: {}
"#,
        );
        let value = serde_json::json!({ "mode": "web_server" });
        let issues = collect_identity_contract_issues(
            &PathBuf::from("tools/my_tool.py"),
            &kind_schema,
            &value,
        );

        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].severity, PreflightIssueSeverity::Error);
        assert_eq!(
            issues[0].code,
            PreflightIssueCode::Contract(InstanceViolationCode::EnumMismatch)
        );
        assert_eq!(issues[0].path, "mode");
        assert_eq!(issues[0].item_path, "tools/my_tool.py");
        assert!(issues[0].found.contains("web_server"));
    }

    #[test]
    fn collect_issues_returns_nested_dotted_path() {
        let kind_schema = identity_kind_schema(
            r#"root_type: mapping
required:
  launch:
    type: single
    prim: mapping
    contract:
      root_type: mapping
      required:
        mode:
          type: single
          prim: string
          enum:
            - cli_exec
            - daemon_ui
      optional: {}
optional: {}
"#,
        );
        let value = serde_json::json!({ "launch": {} });
        let issues = collect_identity_contract_issues(
            &PathBuf::from("tools/my_tool.py"),
            &kind_schema,
            &value,
        );

        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].severity, PreflightIssueSeverity::Error);
        assert_eq!(
            issues[0].code,
            PreflightIssueCode::Contract(InstanceViolationCode::MissingRequiredField)
        );
        assert_eq!(issues[0].path, "launch.mode");
    }

    #[test]
    fn a_source_contract_is_checked_for_an_extends_chain_kind_and_reported_under_its_own_code() {
        let mut kind_schema = extends_kind_schema("root_type: mapping\nrequired: {}\n");
        kind_schema.source_value_contract = Some(shape_from_yaml(
            "root_type: mapping\nrequired:\n  owner:\n    type: single\n    prim: string\n",
        ));
        let path = PathBuf::from("items/child.yaml");

        let issues = collect_source_contract_issues(&path, &kind_schema, &serde_json::json!({}));
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].severity, PreflightIssueSeverity::Error);
        assert_eq!(
            issues[0].code,
            PreflightIssueCode::SourceContract(InstanceViolationCode::MissingRequiredField)
        );
        assert_eq!(issues[0].path, "owner");
        assert!(
            format_preflight_issue(&issues[0])
                .starts_with("items/child.yaml: source contract violation"),
            "{}",
            format_preflight_issue(&issues[0])
        );

        let clean = collect_source_contract_issues(
            &path,
            &kind_schema,
            &serde_json::json!({"owner": "me"}),
        );
        assert!(clean.is_empty());

        kind_schema.source_value_contract = None;
        assert!(
            collect_source_contract_issues(&path, &kind_schema, &serde_json::json!({})).is_empty(),
            "a kind without a source contract has no source check"
        );
    }

    #[test]
    fn collect_issues_skips_non_identity_composer() {
        let kind_schema = extends_kind_schema(
            r#"root_type: mapping
required:
  mode:
    type: single
    prim: string
optional: {}
"#,
        );
        let value = serde_json::json!({ "other": "stuff" });
        let issues = collect_identity_contract_issues(
            &PathBuf::from("directives/my_directive.md"),
            &kind_schema,
            &value,
        );

        assert!(
            issues.is_empty(),
            "non-identity composer should produce no issues"
        );
    }

    #[test]
    fn collect_issues_returns_warnings_for_strict_fields() {
        let kind_schema = identity_kind_schema(
            r#"root_type: mapping
required:
  body:
    type: single
    prim: string
optional: {}
strict_fields: warn
"#,
        );
        let value = serde_json::json!({ "body": "hello", "extra": "field" });
        let issues = collect_identity_contract_issues(
            &PathBuf::from("tools/my_tool.py"),
            &kind_schema,
            &value,
        );

        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].severity, PreflightIssueSeverity::Warning);
        assert_eq!(
            issues[0].code,
            PreflightIssueCode::Contract(InstanceViolationCode::UnexpectedField)
        );
        assert_eq!(issues[0].path, "extra");
    }

    #[test]
    fn collect_issues_returns_nothing_for_valid_descriptor() {
        let kind_schema = identity_kind_schema(
            r#"root_type: mapping
required:
  mode:
    type: single
    prim: string
    enum:
      - cli_exec
      - daemon_ui
optional:
  timeout:
    type: single
    prim: integer
strict_fields: warn
"#,
        );
        let value = serde_json::json!({ "mode": "cli_exec", "timeout": 30 });
        let issues = collect_identity_contract_issues(
            &PathBuf::from("tools/my_tool.py"),
            &kind_schema,
            &value,
        );

        assert!(
            issues.is_empty(),
            "valid descriptor should produce no issues"
        );
    }

    // ── Tests for format_preflight_issue ─────────────────────────────

    #[test]
    fn format_issue_includes_all_fields() {
        let issue = PreflightIssue {
            item_path: "tools/my_tool.py".to_string(),
            severity: PreflightIssueSeverity::Error,
            code: PreflightIssueCode::Contract(InstanceViolationCode::EnumMismatch),
            path: "launch.mode".to_string(),
            expected: "cli_exec, daemon_ui".to_string(),
            found: "web_server".to_string(),
        };
        let formatted = format_preflight_issue(&issue);
        assert!(
            formatted.contains("tools/my_tool.py"),
            "item_path: {formatted}"
        );
        assert!(
            formatted.contains("contract violation"),
            "label: {formatted}"
        );
        assert!(formatted.contains("enum_mismatch"), "code: {formatted}");
        assert!(formatted.contains("launch.mode"), "path: {formatted}");
        assert!(formatted.contains("cli_exec"), "expected: {formatted}");
        assert!(formatted.contains("web_server"), "found: {formatted}");
    }

    #[test]
    fn format_issue_uses_warning_label_for_warnings() {
        let issue = PreflightIssue {
            item_path: "tools/my_tool.py".to_string(),
            severity: PreflightIssueSeverity::Warning,
            code: PreflightIssueCode::Contract(InstanceViolationCode::UnexpectedField),
            path: "extra".to_string(),
            expected: "known field".to_string(),
            found: "string".to_string(),
        };
        let formatted = format_preflight_issue(&issue);
        assert!(
            formatted.contains("contract warning"),
            "should use warning label: {formatted}"
        );
        assert!(
            !formatted.contains("contract violation"),
            "should not use error label: {formatted}"
        );
    }

    // ── Tests for PreflightReport ────────────────────────────────────

    #[test]
    fn preflight_report_is_clean_when_empty() {
        let report = PreflightReport::default();
        assert!(report.is_clean());
    }

    #[test]
    fn preflight_report_is_dirty_with_warnings() {
        let report = PreflightReport {
            warnings: vec![PreflightIssue {
                item_path: "tools/x.py".to_string(),
                severity: PreflightIssueSeverity::Warning,
                code: PreflightIssueCode::Contract(InstanceViolationCode::UnexpectedField),
                path: "extra".to_string(),
                expected: "known field".to_string(),
                found: "string".to_string(),
            }],
        };
        assert!(!report.is_clean());
        assert_eq!(report.warnings.len(), 1);
    }

    /// Source-local admission check for the populated core bundle. It is
    /// ignored by ordinary unit runs because fresh checkouts have no derived
    /// bundle binaries; invoke it after targeted bundle population.
    #[test]
    #[ignore = "requires populated source-local core bundle"]
    fn populated_core_bundle_admits_exact_signed_protocol_and_handler() {
        let repository = ryeos_engine::test_support::workspace_root();
        let core = repository.join("bundles/core");
        let trust_document = ryeos_engine::trust::PublisherTrustDoc::parse(
            &std::fs::read_to_string(core.join("PUBLISHER_TRUST.toml")).unwrap(),
        )
        .unwrap();
        let key = trust_document.decode_verifying_key().unwrap();
        let config = tempfile::tempdir().unwrap();
        ryeos_engine::test_support::pin_signer(
            config.path(),
            &key,
            "development-publisher",
            ryeos_engine::trust::SignerRole::Publisher,
            ryeos_engine::trust::SignerScope::publisher_default(),
        );
        let report = preflight_verify_bundle_report_in_context(
            &core,
            &[],
            config.path(),
            Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        )
        .expect("populated core bundle must pass exact signature and contract preflight");
        assert!(
            report.is_clean(),
            "core bundle has contract warnings: {report:?}"
        );
    }

    // NOTE: Real preflight wiring tests (calling
    // `preflight_verify_bundle_in_context` directly with temp bundle
    // fixtures) require parser binaries installed in the worktree.
    // These will be validated in CI. The tests above exercise the
    // production helper functions (`collect_identity_contract_issues`,
    // `format_preflight_issue`) and public types (`PreflightIssue`,
    // `PreflightReport`) that the real wiring calls.
}
