//! Complete signed external-content pins from current project bytes.
//!
//! The operator's own process is the only authoring transaction: the daemon
//! holds no operator key. It observes production manifests but owns no CAS,
//! thread, scheduler, or runtime handle.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::Path;

use anyhow::{Context as _, Result, anyhow, bail};
use ryeos_engine::external_content::{
    DeclaringAuthority, ExternalContentDeclaration, ExternalContentKind, ExternalContentMode,
    ExternalContentRoot,
};
use ryeos_engine::kind_registry::{KindRegistry, KindSchema, validate_metadata_anchoring};
use ryeos_engine::parsers::ParserDispatcher;
use ryeos_engine::trust::TrustStore;
use ryeos_state::{
    DigestOnlyExternalContentSink, ExternalCapturePolicy, ExternalContentCaptureKind,
    LaunchCaptureBudget,
};

use super::sign;

#[derive(Debug, Clone, Default)]
pub struct ContentPinOptions {
    pub ids: Vec<String>,
    pub all: bool,
    pub update: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ContentPinReport {
    pub item_ref: String,
    pub outcome: String,
    pub signer_fingerprint: String,
    pub durability_uncertain: bool,
    pub declarations: Vec<ContentPinDeclarationReport>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ContentPinDeclarationReport {
    pub id: String,
    pub previous_mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_digest: Option<String>,
    pub observed_digest: String,
    pub outcome: String,
}

struct AuthoringContext {
    kinds: KindRegistry,
    parsers: ParserDispatcher,
    trust_store: TrustStore,
    ignore_matcher: ryeos_state::ignore::IgnoreMatcher,
    signing_key: lillux::crypto::Ed25519SigningKey,
}

/// Run the content-pin transaction in the operator's own process.
///
/// It loads the node's registered engine generation from `app_root`, signs with
/// the key the caller selected, observes the project's production manifests and
/// rewrites the pinned item. It owns no CAS, thread, scheduler, or runtime
/// handle and never opens node state.
pub fn run_content_pin(
    app_root: &Path,
    item_ref: &str,
    project_path: &Path,
    options: &ContentPinOptions,
    signing_key: &lillux::crypto::Ed25519SigningKey,
) -> Result<ContentPinReport> {
    let project_root = lillux::PinnedDirectory::open(project_path)?
        .ok_or_else(|| anyhow!("project root is unavailable"))?;
    let _project_lock = project_root.lock_exclusive()?;
    let authoring = sign::load_offline_authoring(app_root, signing_key)?;
    let context = AuthoringContext {
        kinds: authoring.kinds,
        parsers: authoring.parsers,
        trust_store: authoring.node_trust_store,
        // The offline path has no admitted node-policy snapshot. Pinning the
        // complete durable-capture-safe unit is the conservative superset of
        // every node-specific ignored view.
        ignore_matcher: ryeos_state::ignore::IgnoreMatcher::from_config(
            &ryeos_state::ignore::IgnoreConfig {
                patterns: Vec::new(),
            },
        )?,
        signing_key: authoring.signing_key,
    };
    run_content_pin_prepared(item_ref, project_path, options, project_root, context)
}

fn run_content_pin_prepared(
    item_ref: &str,
    project_path: &Path,
    options: &ContentPinOptions,
    project_root: lillux::PinnedDirectory,
    context: AuthoringContext,
) -> Result<ContentPinReport> {
    if options.all && !options.ids.is_empty() {
        bail!("--all and --id are mutually exclusive");
    }
    let target = sign::parse_sign_target(item_ref)?;
    if item_ref.contains('*') || item_ref.contains('?') {
        bail!("content pin requires one exact canonical item ref");
    }
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(item_ref)
        .map_err(|error| anyhow!("malformed canonical ref `{item_ref}`: {error}"))?;
    if canonical.suffix.is_some() || canonical.to_string() != item_ref {
        bail!("content pin requires one exact canonical item ref");
    }

    let schema = context
        .kinds
        .get(&target.kind)
        .ok_or_else(|| anyhow!("unknown kind `{}`", target.kind))?;
    if schema.excludes_relative_path(Path::new(&target.bare_id)) {
        bail!("project item is beneath a kind-excluded auxiliary directory");
    }
    let (item_parent, item_name, item_relative, source_format, original_file) =
        open_item_source(&project_root, schema, &target.bare_id)?;
    let ai_root = project_path.join(ryeos_engine::AI_DIR);
    if crate::actions::runtime_owned::is_runtime_owned_file(
        &project_path.join(&item_relative),
        &ai_root,
    ) {
        bail!(
            "runtime-owned path is not authorable source: node runtime state and signing secrets are written by the daemon"
        );
    }
    let _authoring_lock = item_parent.lock_exclusive()?;
    ensure_exact_source_selection(&item_parent, schema, &target.bare_id, &item_name)?;
    item_parent.ensure_regular_entry_matches(OsStr::new(&item_name), Some(&original_file))?;
    let original_observation = lillux::observe_open_regular_file(&original_file)?;
    let original_full_mode = original_observation.full_permission_mode()?;
    if original_full_mode & 0o7000 != 0 {
        bail!("content pin refuses a source item with set-id or sticky permission bits");
    }
    let original_mode = original_observation.permission_mode()?;
    let original = lillux::read_open_regular_file_stable_bounded(
        &original_file,
        &original_observation,
        ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
    )
    .context("read stable project item")?;
    let original_text = std::str::from_utf8(&original).context("project item is not UTF-8")?;
    let envelope = &source_format.signature;
    let (body, existing_signature) = lillux::signature::strip_canonical_signature_with_envelope(
        original_text,
        &envelope.prefix,
        envelope.suffix.as_deref(),
        envelope.after_shebang,
    )?;

    let signing_key = context.signing_key.clone();
    let signer_fingerprint = lillux::signature::compute_fingerprint(&signing_key.public_key());
    if !context.trust_store.is_trusted(&signer_fingerprint) {
        bail!("operator signing key is not trusted for this project");
    }
    let parsed = context
        .parsers
        .dispatch(
            &source_format.parser,
            &body,
            Some(Path::new(&item_relative)),
            envelope,
        )
        .context("parse project item authoring draft")?;
    validate_metadata_anchoring(
        &parsed,
        &schema.extraction_rules,
        &schema.directory,
        &project_path.join(ryeos_engine::AI_DIR),
        &project_path.join(&item_relative),
    )
    .map_err(|error| anyhow!("path-anchoring validator refused item: {error}"))?;
    let contract = schema.external_content_contract();
    let declarations = ryeos_engine::external_content::declarations_from_authored_pin_draft(
        &parsed,
        contract,
        DeclaringAuthority::Project,
    )?;
    let selected = select_declarations(&declarations, options)?;

    let ignore = context.ignore_matcher.clone();

    let first = observe_all(
        &project_root,
        &declarations,
        &ignore,
        &item_relative,
        &selected,
    )?;
    let updates = build_updates(&declarations, &selected, &first, options)?;
    let edits = updates
        .iter()
        .flat_map(|(index, digest)| {
            let mode_pointer = format!("/external_content/{index}/mode");
            let digest_pointer = format!("/external_content/{index}/digest");
            [
                ryeos_handler_protocol::SourceScalarEdit {
                    expected: parsed.pointer(&mode_pointer).cloned(),
                    pointer: mode_pointer,
                    value: serde_json::json!("pinned"),
                },
                ryeos_handler_protocol::SourceScalarEdit {
                    expected: parsed.pointer(&digest_pointer).cloned(),
                    pointer: digest_pointer,
                    value: serde_json::json!(digest),
                },
            ]
        })
        .collect();
    let (edited_body, edited_value) = context
        .parsers
        .edit_source(
            &source_format.parser,
            &body,
            Some(Path::new(&item_relative)),
            edits,
        )
        .context("registered parser refused content-pin source editing")?;
    let parsed_final = context
        .parsers
        .dispatch(
            &source_format.parser,
            &edited_body,
            Some(Path::new(&item_relative)),
            envelope,
        )
        .context("registered parser refused the exact edited content-pin bytes")?;
    if parsed_final != edited_value {
        bail!(
            "registered parser returned an edited semantic value that disagrees with an independent parse of the exact bytes to be signed"
        );
    }
    validate_metadata_anchoring(
        &parsed_final,
        &schema.extraction_rules,
        &schema.directory,
        &project_path.join(ryeos_engine::AI_DIR),
        &project_path.join(&item_relative),
    )
    .map_err(|error| anyhow!("path-anchoring validator refused completed item: {error}"))?;
    sign::validate_authored_external_content(&parsed_final, schema, DeclaringAuthority::Project)?;

    let second = observe_all(
        &project_root,
        &declarations,
        &ignore,
        &item_relative,
        &selected,
    )?;
    if first != second {
        bail!("external content changed during pin authoring; item was not modified");
    }
    let current_original = lillux::read_open_regular_file_stable_bounded(
        &original_file,
        &original_observation,
        ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
    )?;
    if current_original != original {
        bail!("project item changed during pin authoring; item was not modified");
    }

    let signature_is_current = existing_signature.as_ref().is_some_and(|header| {
        lillux::signature::is_valid_signature_for(
            lillux::signature::envelope::LineDomain::Item,
            &header.timestamp,
            &header.content_hash,
            &header.signature_b64,
            &header.signer_fingerprint,
            &body,
            &signing_key.public_key(),
            &signer_fingerprint,
        )
    });
    let already_exact = edited_body == body && signature_is_current;
    let signed = if already_exact {
        original_text.to_owned()
    } else {
        lillux::signature::try_sign_content_with_options(
            &edited_body,
            &signing_key,
            &envelope.prefix,
            envelope.suffix.as_deref(),
            envelope.after_shebang,
        )?
    };
    if signed.len() as u64 > ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES {
        bail!("completed signed item exceeds the item source byte limit");
    }
    let mut durability_uncertain = false;
    if !already_exact {
        item_parent.ensure_path_binding()?;
        ensure_exact_source_selection(&item_parent, schema, &target.bare_id, &item_name)?;
        let expected_bytes = original.clone();
        let expected_observation = original_observation.clone();
        if let Err(error) = item_parent.replace_bytes_if_matches_atomic(
            OsStr::new(&item_name),
            Some(&original_file),
            move |incumbent| {
                let observed = lillux::observe_open_regular_file(incumbent)?;
                if !observed.matches_quarantined_incumbent(&expected_observation) {
                    bail!("project item metadata changed before publication");
                }
                let incumbent = incumbent.try_clone()?;
                let bytes = lillux::read_open_regular_file_stable_bounded(
                    &incumbent,
                    &observed,
                    ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
                )?;
                if bytes != expected_bytes {
                    bail!("project item bytes changed before publication");
                }
                Ok(())
            },
            signed.as_bytes(),
            original_mode,
        ) {
            if error.namespace_committed() {
                if let Err(sync_error) = item_parent.sync() {
                    durability_uncertain = true;
                    tracing::warn!(
                        error = %error,
                        sync_error = %sync_error,
                        "content pin committed but its parent durability could not be re-established"
                    );
                }
            } else {
                return Err(anyhow!(error));
            }
        }
    }
    if already_exact {
        item_parent.ensure_regular_entry_matches(OsStr::new(&item_name), Some(&original_file))?;
    }

    let declaration_reports = selected
        .iter()
        .map(|index| {
            let declaration = &declarations[*index];
            let observed = first
                .get(&declaration.id)
                .expect("selected locator was observed")
                .clone();
            ContentPinDeclarationReport {
                id: declaration.id.clone(),
                previous_mode: mode_label(declaration.mode).to_owned(),
                previous_digest: declaration.digest.clone(),
                observed_digest: observed.clone(),
                outcome: if already_exact {
                    "unchanged".to_owned()
                } else if declaration.mode == ExternalContentMode::Captured {
                    "pinned".to_owned()
                } else if declaration.digest.is_none() {
                    "completed".to_owned()
                } else if declaration.digest.as_deref() == Some(observed.as_str()) {
                    "resigned".to_owned()
                } else {
                    "updated".to_owned()
                },
            }
        })
        .collect();

    Ok(ContentPinReport {
        item_ref: item_ref.to_owned(),
        outcome: if already_exact { "unchanged" } else { "signed" }.to_owned(),
        signer_fingerprint,
        durability_uncertain,
        declarations: declaration_reports,
    })
}

fn open_item_source<'a>(
    project: &lillux::PinnedDirectory,
    schema: &'a KindSchema,
    bare_id: &str,
) -> Result<(
    lillux::PinnedDirectory,
    String,
    String,
    &'a ryeos_engine::kind_registry::ExtensionSpec,
    std::fs::File,
)> {
    let ai = project
        .open_child_directory(OsStr::new(ryeos_engine::AI_DIR))?
        .ok_or_else(|| anyhow!("project has no .ryeos directory"))?;
    let kind_root = open_directory_relative(&ai, &schema.directory)?;
    let (bare_parent, stem) = bare_id.rsplit_once('/').unwrap_or(("", bare_id));
    let parent = if bare_parent.is_empty() {
        kind_root
    } else {
        open_directory_relative(&kind_root, bare_parent)?
    };
    for spec in &schema.extensions {
        let name = format!("{stem}{}", spec.ext);
        let entry = parent.entry_no_follow(OsStr::new(&name))?;
        if !entry.is_some_and(|entry| entry.entry_type == lillux::PinnedEntryType::Regular) {
            continue;
        }
        if let Some(file) = parent.open_regular(OsStr::new(&name), false)? {
            let relative = format!(
                "{}/{}/{}{}",
                ryeos_engine::AI_DIR,
                schema.directory,
                bare_id,
                spec.ext
            );
            return Ok((parent, name, relative, spec, file));
        }
    }
    bail!("project item is unavailable")
}

fn ensure_exact_source_selection(
    parent: &lillux::PinnedDirectory,
    schema: &KindSchema,
    bare_id: &str,
    selected_name: &str,
) -> Result<()> {
    let stem = bare_id.rsplit_once('/').map_or(bare_id, |(_, stem)| stem);
    for spec in &schema.extensions {
        let name = format!("{stem}{}", spec.ext);
        let entry = parent.entry_no_follow(OsStr::new(&name))?;
        if name == selected_name {
            return match entry {
                Some(entry) if entry.entry_type == lillux::PinnedEntryType::Regular => Ok(()),
                _ => bail!("project item source selection changed during pin authoring"),
            };
        }
        if entry.is_some_and(|entry| entry.entry_type == lillux::PinnedEntryType::Regular) {
            bail!("a higher-priority project item source appeared during pin authoring");
        }
    }
    bail!("selected project item extension is no longer registered")
}

fn select_declarations(
    declarations: &[ExternalContentDeclaration],
    options: &ContentPinOptions,
) -> Result<BTreeSet<usize>> {
    if options.all && !options.ids.is_empty() {
        bail!("--all and --id are mutually exclusive");
    }
    let mut ids = BTreeSet::new();
    for id in &options.ids {
        if !ids.insert(id.as_str()) {
            bail!("external content id `{id}` was selected more than once");
        }
    }
    let eligible = declarations
        .iter()
        .enumerate()
        .filter(|(_, declaration)| declaration.locator.is_some())
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    if options.all {
        return Ok(eligible.into_iter().collect());
    }
    if !ids.is_empty() {
        let mut selected = BTreeSet::new();
        for id in ids {
            let (index, declaration) = declarations
                .iter()
                .enumerate()
                .find(|(_, declaration)| declaration.id == id)
                .ok_or_else(|| anyhow!("unknown external content id `{id}`"))?;
            if declaration.locator.is_none() {
                bail!("locator-free external content `{id}` cannot be learned");
            }
            selected.insert(index);
        }
        return Ok(selected);
    }
    match eligible.as_slice() {
        [only] => Ok(BTreeSet::from([*only])),
        [] => bail!("item has no locator-backed external content to pin"),
        _ => bail!("item has multiple locator-backed declarations; select --id or --all"),
    }
}

fn observe_all(
    project: &lillux::PinnedDirectory,
    declarations: &[ExternalContentDeclaration],
    ignore: &ryeos_state::ignore::IgnoreMatcher,
    item_relative: &str,
    selected: &BTreeSet<usize>,
) -> Result<BTreeMap<String, String>> {
    let mut budget = LaunchCaptureBudget::at_format_ceilings();
    observe_all_with_budget(
        project,
        declarations,
        ignore,
        item_relative,
        selected,
        &mut budget,
    )
}

fn observe_all_with_budget(
    project: &lillux::PinnedDirectory,
    declarations: &[ExternalContentDeclaration],
    ignore: &ryeos_state::ignore::IgnoreMatcher,
    item_relative: &str,
    selected: &BTreeSet<usize>,
    budget: &mut LaunchCaptureBudget,
) -> Result<BTreeMap<String, String>> {
    let mut result = BTreeMap::new();
    for (index, declaration) in declarations.iter().enumerate() {
        let Some(locator) = declaration.locator.as_ref() else {
            continue;
        };
        if locator.root != ExternalContentRoot::ProjectFiles {
            bail!("project content pin may only observe the project_files root");
        }
        let policy = ExternalCapturePolicy::new(locator.path.clone(), ignore)?;
        let mut sink = DigestOnlyExternalContentSink;
        let manifest = ryeos_state::capture_external_content_at(
            project,
            &locator.path,
            match declaration.kind {
                ExternalContentKind::Tree => ExternalContentCaptureKind::Tree,
                ExternalContentKind::File => ExternalContentCaptureKind::File,
            },
            &declaration.exclude,
            &policy,
            budget,
            &mut sink,
        )?;
        if captured_manifest_contains_item(declaration, &manifest, item_relative)?
            && (selected.contains(&index) || declaration.mode == ExternalContentMode::Pinned)
        {
            bail!(
                "external content `{}` contains the item being rewritten; a pin cannot commit to its own signed bytes",
                declaration.id
            );
        }
        result.insert(
            declaration.id.clone(),
            ryeos_state::external_content_manifest_digest(&manifest)?,
        );
    }
    project.ensure_path_binding()?;
    Ok(result)
}

fn captured_manifest_contains_item(
    declaration: &ExternalContentDeclaration,
    manifest: &ryeos_state::objects::ExternalContentManifestObject,
    item_relative: &str,
) -> Result<bool> {
    let locator = declaration.locator.as_ref().expect("observed declaration");
    match declaration.kind {
        ExternalContentKind::File => Ok(locator.path == item_relative),
        ExternalContentKind::Tree => {
            let relative = item_relative
                .strip_prefix(&format!("{}/", locator.path))
                .or_else(|| (locator.path == ".").then_some(item_relative));
            Ok(relative.is_some_and(|relative| {
                manifest.entries.iter().any(|entry| entry.path == relative)
            }))
        }
    }
}

fn build_updates(
    declarations: &[ExternalContentDeclaration],
    selected: &BTreeSet<usize>,
    observed: &BTreeMap<String, String>,
    options: &ContentPinOptions,
) -> Result<BTreeMap<usize, String>> {
    let mut updates = BTreeMap::new();
    for index in selected {
        let declaration = &declarations[*index];
        let digest = observed
            .get(&declaration.id)
            .ok_or_else(|| anyhow!("selected external content was not observed"))?;
        if declaration.mode == ExternalContentMode::Pinned
            && declaration
                .digest
                .as_deref()
                .is_some_and(|old| old != digest)
            && !options.update
        {
            bail!(
                "external content `{}` is pinned to a different digest; pass --update to move it",
                declaration.id
            );
        }
        updates.insert(*index, digest.clone());
    }
    Ok(updates)
}

fn open_directory_relative(
    base: &lillux::PinnedDirectory,
    relative: &str,
) -> Result<lillux::PinnedDirectory> {
    open_directory_relative_optional(base, relative)?
        .ok_or_else(|| anyhow!("directory is unavailable"))
}

fn open_directory_relative_optional(
    base: &lillux::PinnedDirectory,
    relative: &str,
) -> Result<Option<lillux::PinnedDirectory>> {
    let mut current = base.try_clone()?;
    for segment in relative.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            bail!("directory path is not canonical");
        }
        let Some(next) = current.open_child_directory(OsStr::new(segment))? else {
            return Ok(None);
        };
        current = next;
    }
    Ok(Some(current))
}

fn mode_label(mode: ExternalContentMode) -> &'static str {
    match mode {
        ExternalContentMode::Captured => "captured",
        ExternalContentMode::Pinned => "pinned",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn declaration(
        id: &str,
        mode: ExternalContentMode,
        digest: Option<&str>,
    ) -> ExternalContentDeclaration {
        ExternalContentDeclaration {
            id: id.to_owned(),
            kind: ExternalContentKind::Tree,
            locator: Some(ryeos_engine::external_content::ExternalContentLocator {
                root: ExternalContentRoot::ProjectFiles,
                path: format!("vendor/{id}"),
            }),
            bundle_binary: None,
            mode,
            digest: digest.map(str::to_owned),
            exclude: Vec::new(),
            metadata_hint: None,
            qualification_allowance: None,
            mount_root: ryeos_engine::external_content::ExternalContentMountRoot::Project,
            mount: format!("vendor/{id}"),
        }
    }

    #[test]
    fn selector_requires_intent_when_multiple_are_eligible() {
        let declarations = vec![
            declaration("one", ExternalContentMode::Captured, None),
            declaration("two", ExternalContentMode::Captured, None),
        ];
        assert!(select_declarations(&declarations, &ContentPinOptions::default()).is_err());
        let selected = select_declarations(
            &declarations,
            &ContentPinOptions {
                ids: vec!["two".to_owned()],
                ..ContentPinOptions::default()
            },
        )
        .unwrap();
        assert_eq!(selected, BTreeSet::from([1]));
    }

    #[test]
    fn selector_refuses_ambiguous_and_locator_free_requests() {
        let mut locator_free =
            declaration("banked", ExternalContentMode::Pinned, Some(&"a".repeat(64)));
        locator_free.locator = None;
        let declarations = vec![
            declaration("one", ExternalContentMode::Captured, None),
            locator_free,
        ];
        assert!(
            select_declarations(
                &declarations,
                &ContentPinOptions {
                    ids: vec!["missing".to_owned()],
                    ..ContentPinOptions::default()
                },
            )
            .is_err()
        );
        assert!(
            select_declarations(
                &declarations,
                &ContentPinOptions {
                    ids: vec!["one".to_owned(), "one".to_owned()],
                    ..ContentPinOptions::default()
                },
            )
            .is_err()
        );
        assert!(
            select_declarations(
                &declarations,
                &ContentPinOptions {
                    ids: vec!["banked".to_owned()],
                    ..ContentPinOptions::default()
                },
            )
            .is_err()
        );
        assert!(
            select_declarations(
                &declarations,
                &ContentPinOptions {
                    ids: vec!["one".to_owned()],
                    all: true,
                    update: false,
                },
            )
            .is_err()
        );
    }

    #[test]
    fn authoring_observation_uses_one_budget_across_unselected_declarations() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("vendor/one")).unwrap();
        std::fs::create_dir_all(root.path().join("vendor/two")).unwrap();
        std::fs::write(root.path().join("vendor/one/a"), b"a").unwrap();
        std::fs::write(root.path().join("vendor/two/b"), b"b").unwrap();
        let project = lillux::PinnedDirectory::open(root.path()).unwrap().unwrap();
        let ignore =
            ryeos_state::ignore::IgnoreMatcher::from_config(&ryeos_state::ignore::IgnoreConfig {
                patterns: vec![],
            })
            .unwrap();
        let declarations = vec![
            declaration("one", ExternalContentMode::Captured, None),
            declaration("two", ExternalContentMode::Captured, None),
        ];
        let mut budget = LaunchCaptureBudget::bounded(8, 1, 1024, 2048).unwrap();
        let error = observe_all_with_budget(
            &project,
            &declarations,
            &ignore,
            ".ryeos/graphs/subject.yaml",
            &BTreeSet::from([1]),
            &mut budget,
        )
        .unwrap_err();
        assert_eq!(
            ryeos_state::caller_refusal::CallerRefusal::in_chain(&error),
            Some(&ryeos_state::caller_refusal::EXTERNAL_CONTENT_ENTRY_LIMIT_EXCEEDED),
            "{error:#}"
        );
    }

    #[test]
    fn selected_self_containing_tree_is_refused_before_authoring() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".ryeos/graphs")).unwrap();
        std::fs::write(root.path().join(".ryeos/graphs/subject.yaml"), b"draft").unwrap();
        let project = lillux::PinnedDirectory::open(root.path()).unwrap().unwrap();
        let ignore =
            ryeos_state::ignore::IgnoreMatcher::from_config(&ryeos_state::ignore::IgnoreConfig {
                patterns: vec![],
            })
            .unwrap();
        let mut declaration = declaration("self", ExternalContentMode::Captured, None);
        declaration.locator.as_mut().unwrap().path = ".ryeos".to_owned();
        let error = observe_all(
            &project,
            &[declaration],
            &ignore,
            ".ryeos/graphs/subject.yaml",
            &BTreeSet::from([0]),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot commit to its own signed bytes"),
            "{error:#}"
        );
    }

    #[test]
    fn existing_pin_moves_only_with_explicit_update_authority() {
        let declarations = vec![declaration(
            "one",
            ExternalContentMode::Pinned,
            Some(&"a".repeat(64)),
        )];
        let observed = BTreeMap::from([("one".to_owned(), "b".repeat(64))]);
        assert!(
            build_updates(
                &declarations,
                &BTreeSet::from([0]),
                &observed,
                &ContentPinOptions::default(),
            )
            .is_err()
        );
        assert!(
            build_updates(
                &declarations,
                &BTreeSet::from([0]),
                &observed,
                &ContentPinOptions {
                    update: true,
                    ..ContentPinOptions::default()
                },
            )
            .is_ok()
        );
    }
}
