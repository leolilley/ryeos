//! Daemon-mediated runtime callback for signed project item authoring.
//!
//! Runtimes may propose bytes for a project item, but they never receive an
//! item-signing key. The daemon authenticates the runtime callback, authorizes
//! the target with `ryeos.author.<kind>.<bare_id>`, derives the path from the
//! kind schema, injects signed provenance, and signs with the node's authoring
//! key. That key is neither the node key nor the operator key, and it is
//! never trusted by its registry scope: authored items are untrusted machine
//! drafts unless an operator endorsement covers them. A per-change endorsement
//! names exact digests the operator reviewed; a standing endorsement covers a
//! whole kind and so is allowed only for kinds whose signed schema says
//! `standing_endorsement: allowed` (items that never run or invoke), for at most
//! 30 days. Ordinary execution writes its admitted live project root; an
//! explicitly sealed candidate-integration operation writes only its private
//! retained CoW workspace.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Seek};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use crate::item_revised::RevisedAt;
use anyhow::{Context, Result, anyhow, bail};
use ryeos_bundle::runtime_authority::{item_author_cap, validate_bare_id_pattern};
use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::identity::authored_provenance::PROVENANCE_MARKER;
use ryeos_engine::kind_registry::{RuntimeAuthoring, validate_metadata_anchoring};
use ryeos_node_runtime::item_revision::{self, ActorRole, ChainItem, ChainRefusal, RevisionHeads};
use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::callback_token::{CallbackCapability, ThreadAuthState};
use crate::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY;
use ryeos_node_runtime::identity::NodeIdentity;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeAuthorItemParams {
    pub thread_id: String,
    pub item_ref: String,
    /// The unsigned item body. Required for `create` and `upsert`; `remove`
    /// takes none.
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub mode: AuthorMode,
    #[serde(default)]
    pub format_ext: Option<String>,
    /// Compare-and-swap guard for `mode: upsert` and `mode: remove`. An upsert over an existing
    /// item requires it: the upsert commits only if the incumbent item's
    /// authored `content_digest` equals this value, and otherwise fails with a
    /// conflict carrying the incumbent's provenance. Absent is allowed only
    /// when no item exists yet (the upsert then creates it); over an existing
    /// item it is refused with [`AuthorItemRefusal::UpsertRequiresExpectedDigest`]
    /// or [`AuthorItemRefusal::UpsertOverUnauthoredItem`].
    #[serde(default)]
    pub expected_digest: Option<String>,
}

/// A typed refusal of `runtime.author_item`. The callback surface reports it
/// under [`AuthorItemRefusal::code`] rather than as a generic failure.
#[derive(Debug, thiserror::Error)]
pub enum AuthorItemRefusal {
    #[error(
        "author_item refused: upsert over the existing item `{item_ref}` at {path} requires \
         expected_digest; resend with expected_digest `{incumbent_digest}` (the incumbent's \
         content_digest) to replace it, or use mode `create` for a new item"
    )]
    UpsertRequiresExpectedDigest {
        item_ref: String,
        path: String,
        incumbent_digest: String,
    },
    #[error(
        "author_item refused: upsert over the existing item `{item_ref}` at {path} requires \
         expected_digest, and the incumbent has no runtime provenance (content_digest: none, not \
         runtime-authored), so author_item cannot replace it; change it by editing and signing \
         it as the operator"
    )]
    UpsertOverUnauthoredItem { item_ref: String, path: String },
    #[error(
        "author_item refused: the body for `{item_ref}` would carry the capability \
         `{capability}`, which the authoring run (thread `{thread_id}`) does not hold; the \
         authoring run must hold `{capability}`, or remove it from the body"
    )]
    AuthoredCapabilityNotCovered {
        capability: String,
        item_ref: String,
        thread_id: String,
    },
    #[error(
        "author_item refused: this node's authoring key at {path} cannot be loaded ({reason}); \
         run `ryeos init` on the stopped node to create and pin it"
    )]
    AuthoringKeyUnavailable { path: String, reason: String },
    #[error(
        "author_item refused: remove of the existing item `{item_ref}` at {path} requires \
         expected_digest; resend with expected_digest `{incumbent_digest}` (the incumbent's \
         content_digest) to remove it"
    )]
    RemoveRequiresExpectedDigest {
        item_ref: String,
        path: String,
        incumbent_digest: String,
    },
    #[error(
        "author_item refused: `{item_ref}` at {path} has no runtime provenance (content_digest: \
         none, not runtime-authored), so author_item cannot remove it; an operator-authored item \
         is removed with `ryeos item remove`"
    )]
    RemoveOverUnauthoredItem { item_ref: String, path: String },
    #[error(
        "author_item refused: items of kind `{kind}` are not written through the authoring \
         callback"
    )]
    KindNotRuntimeAuthorable { kind: String },
    #[error("author_item refused: {0}")]
    RevisionChain(#[source] ChainRefusal),
    #[error(
        "author_item refused: `{item_ref}` is {bytes} bytes signed; a revision record carries \
         at most {limit} bytes of item"
    )]
    ItemTooLargeForRevision {
        item_ref: String,
        bytes: usize,
        limit: usize,
    },
    #[error(
        "author_item refused: the authored item extends the aliased parent `{parent}`, whose \
         capabilities cannot be bounded; author the canonical ref (`kind:path`) of the parent \
         instead of an `@alias`"
    )]
    AliasedExtendsParent { parent: String },
    /// The body is a framed message of a registered signing domain; signing
    /// it as an item would mint a valid signature for that domain.
    #[error("author_item refused: {0}")]
    ItemContentFramed(#[source] lillux::signature::ItemContentFramed),
}

impl AuthorItemRefusal {
    /// Stable code for the callback error envelope.
    pub fn code(&self) -> &'static str {
        match self {
            Self::UpsertRequiresExpectedDigest { .. }
            | Self::UpsertOverUnauthoredItem { .. }
            | Self::RemoveRequiresExpectedDigest { .. } => "author_item_expected_digest_required",
            Self::RemoveOverUnauthoredItem { .. } => "author_item_remove_not_runtime_authored",
            Self::KindNotRuntimeAuthorable { .. } => "author_item_kind_not_authorable",
            Self::RevisionChain(refusal) => refusal.code(),
            Self::ItemTooLargeForRevision { .. } => "author_item_too_large",
            Self::AuthoredCapabilityNotCovered { .. } => "authored_capability_not_covered",
            Self::AuthoringKeyUnavailable { .. } => "author_item_authoring_key_unavailable",
            Self::AliasedExtendsParent { .. } => "author_item_aliased_extends_parent",
            Self::ItemContentFramed(refusal) => refusal.code(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthorMode {
    #[default]
    Create,
    Upsert,
    /// Remove a runtime-authored item, guarded by `expected_digest`.
    Remove,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeAuthorItemResponse {
    pub item_ref: String,
    pub path: String,
    pub mode: AuthorMode,
    pub signer_fingerprint: String,
    pub content_digest: String,
    pub required_capability: String,
    /// Position of this change in the item's revision chain.
    pub revision: u64,
    /// Digest of the revision record this change wrote.
    pub revision_digest: String,
    /// Digest of the record before it; absent for the first.
    pub previous_digest: Option<String>,
}

pub struct RuntimeItemAuthorService;

impl RuntimeItemAuthorService {
    /// Load the node's authoring key from its key home under `app_root`.
    pub fn load_authoring_identity(app_root: &Path) -> Result<NodeIdentity> {
        let path = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf())
            .authoring_signing_key_path();
        NodeIdentity::load(&path).map_err(|error| {
            anyhow::Error::new(AuthorItemRefusal::AuthoringKeyUnavailable {
                path: path.display().to_string(),
                reason: format!("{error:#}"),
            })
        })
    }

    /// Author one item, signed by `authoring`, the node's authoring key.
    pub fn author(
        authoring: &NodeIdentity,
        authorizer: &Authorizer,
        cap: &CallbackCapability,
        thread_auth: &ThreadAuthState,
        heads: &RevisionHeads,
        announce: &dyn Fn(RevisedAt),
        params: RuntimeAuthorItemParams,
    ) -> Result<RuntimeAuthorItemResponse> {
        // Candidate integration and live publication are separate authorities.
        // The former writes only the exact private COW workspace admitted and
        // capsule-sealed by the owner service; it never receives an ambient
        // live-tree path. Ordinary callbacks retain the existing independent
        // live-project write ceiling and durable publication-root check.
        let candidate_root = cap.provenance.candidate_item_authoring_root()?;
        let project_root = match candidate_root {
            Some(root) => root,
            None => {
                authorizer
                    .check_thread(
                        &ryeos_runtime::grant_check::ThreadCaps::from_minted(
                            cap.provenance.project_authority().capability_ceiling(),
                        ),
                        &AuthorizationPolicy::require(LIVE_PROJECT_WRITE_CAPABILITY),
                    )
                    .context(
                        "runtime item authoring requires admitted caller project-write authority",
                    )?;
                cap.provenance
                    .durable_item_publication_root("project")
                    .context(
                        "runtime item authoring requires durable project publication authority",
                    )?
            }
        };
        let content: &str = match (params.mode, params.content.as_deref()) {
            (AuthorMode::Remove, None) => "",
            (AuthorMode::Remove, Some(_)) => bail!("mode `remove` takes no content"),
            (_, Some(content)) => content,
            (_, None) => bail!("content is required for mode `create` and `upsert`"),
        };
        if content.contains(PROVENANCE_MARKER) {
            bail!("runtime-authored item content must not contain `{PROVENANCE_MARKER}`");
        }
        // Refused before parsing, so the caller gets the typed refusal rather
        // than a parse error, and before any signature or write.
        lillux::signature::refuse_framed_item_content(content)
            .map_err(AuthorItemRefusal::ItemContentFramed)?;

        let canonical = CanonicalRef::parse(&params.item_ref)
            .with_context(|| format!("invalid item_ref `{}`", params.item_ref))?;
        if canonical.suffix.is_some() {
            bail!("runtime item authoring target must not include a ref suffix");
        }
        validate_bare_id_pattern("item author target bare_id", &canonical.bare_id)
            .map_err(anyhow::Error::msg)?;

        if cap
            .provenance
            .request_engine()
            .kinds
            .get(&canonical.kind)
            .is_some_and(|schema| schema.runtime_authoring == RuntimeAuthoring::Refused)
        {
            return Err(AuthorItemRefusal::KindNotRuntimeAuthorable {
                kind: canonical.kind.clone(),
            }
            .into());
        }

        let required_cap = item_author_cap(&canonical.kind, &canonical.bare_id);
        authorizer
            .check_thread(
                &ryeos_runtime::grant_check::ThreadCaps::from_minted(&cap.effective_caps),
                &AuthorizationPolicy::require(&required_cap),
            )
            .with_context(|| {
                format!(
                    "missing required capability: {required_cap} — item authoring is daemon-mediated runtime authority"
                )
            })?;

        // Use the per-request engine captured on the callback capability. That
        // engine includes the exact project/bundle overlays used to launch this
        // runtime; the daemon's process-wide engine is not a safe fallback.
        let engine = cap.provenance.request_engine();
        let kind_schema = engine.kinds.get(&canonical.kind).ok_or_else(|| {
            anyhow!(
                "unknown kind `{}` — no kind schema registered for item authoring",
                canonical.kind
            )
        })?;
        let canonical_ai_root = open_author_ai_root(project_root)?;
        let canonical_kind_dir =
            ensure_relative_dir_no_symlinks(canonical_ai_root, Path::new(&kind_schema.directory))?;
        let bare_path = Path::new(&canonical.bare_id);
        let bare_parent = bare_path.parent().unwrap_or_else(|| Path::new(""));
        let canonical_parent = ensure_relative_dir_no_symlinks(canonical_kind_dir, bare_parent)?;
        let stem_name = bare_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                anyhow!(
                    "target filename is not valid unicode: {}",
                    canonical.bare_id
                )
            })?;
        // Lock the canonical ref, not the eventual extension-specific target.
        // Two concurrent creates choosing different declared extensions must
        // not both pass the duplicate-ref check.
        let author_lock_key = project_root
            .join(ryeos_engine::AI_DIR)
            .join(&kind_schema.directory)
            .join(&canonical.bare_id);
        let target_lock = author_target_lock(&author_lock_key);
        let _commit_guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());
        // The project's own lock orders this writer against the operator's
        // client-side signing and removal, which record revisions from their
        // own process.
        let _project_lock = lock_project_for_revision(project_root)?;

        let (ext, target_name, target) = resolve_author_target(
            kind_schema,
            &canonical,
            &canonical_parent,
            stem_name,
            params.format_ext.as_deref(),
            params.mode,
        )?;
        require_item_name_within_cap(&canonical, &target)?;
        let source_format = kind_schema.resolved_format_for(&ext).ok_or_else(|| {
            anyhow!(
                "kind `{}` does not declare extension `{ext}`",
                canonical.kind
            )
        })?;
        let revision_item = ChainItem::parse(&canonical.to_string())?;
        if params.mode == AuthorMode::Remove {
            return Self::remove(
                authoring,
                engine,
                heads,
                (candidate_root.is_none()).then_some(announce),
                RemovalTarget {
                    project_root,
                    canonical: &canonical,
                    item: &revision_item,
                    parent: &canonical_parent,
                    name: &target_name,
                    path: &target,
                    ext: &ext,
                    signature_prefix: &source_format.signature.prefix,
                    signature_suffix: source_format.signature.suffix.as_deref(),
                    required_cap,
                },
                cap,
                thread_auth,
                &params,
            );
        }
        if contains_signature_line(
            content,
            &source_format.signature.prefix,
            source_format.signature.suffix.as_deref(),
        ) {
            bail!(
                "runtime-authored item content must be unsigned; signature lines are daemon-owned"
            );
        }

        let parsed = engine
            .parser_dispatcher
            .dispatch(
                &source_format.parser,
                content,
                Some(&target),
                &source_format.signature,
            )
            .with_context(|| format!("parse authored item body for `{}`", canonical))?;
        validate_metadata_anchoring(
            &parsed,
            &kind_schema.extraction_rules,
            &kind_schema.directory,
            &canonical_parent.ai_root,
            &target,
        )
        .map_err(|e| {
            anyhow!("path-anchoring validator refused authored item `{canonical}`: {e}")
        })?;

        enforce_authored_capability_ceiling(
            engine,
            kind_schema,
            &parsed,
            cap,
            &canonical,
            &params.thread_id,
        )?;

        let content_digest = lillux::cas::sha256_hex(content.as_bytes());
        let provenance = json!({
            "authored_by": "runtime",
            "authored_at": lillux::time::iso8601_now(),
            "thread_id": params.thread_id.clone(),
            "invocation_id": cap.invocation_id.clone(),
            "parent_item_ref": cap.item_ref.clone(),
            "acting_principal": thread_auth.acting_principal.clone(),
            "effective_bundle_id": cap.effective_bundle_id.clone(),
            "target_ref": canonical.to_string(),
            "format_ext": ext.clone(),
            "path": target.display().to_string(),
            "authoring_capability": required_cap.clone(),
            "content_digest": content_digest.clone(),
        });
        let body = append_provenance_comment(
            content,
            &source_format.signature.prefix,
            source_format.signature.suffix.as_deref(),
            &serde_json::to_string(&provenance)?,
        );
        let signed = lillux::signature::try_sign_content_with_options(
            &body,
            authoring.signing_key(),
            &source_format.signature.prefix,
            source_format.signature.suffix.as_deref(),
            false,
        )
        .map_err(AuthorItemRefusal::ItemContentFramed)?;
        if signed.len() > item_revision::MAX_INLINE_CONTENT_BYTES {
            return Err(AuthorItemRefusal::ItemTooLargeForRevision {
                item_ref: canonical.to_string(),
                bytes: signed.len(),
                limit: item_revision::MAX_INLINE_CONTENT_BYTES,
            }
            .into());
        }
        let final_parsed = engine
            .parser_dispatcher
            .dispatch(
                &source_format.parser,
                &signed,
                Some(&target),
                &source_format.signature,
            )
            .with_context(|| format!("parse final signed authored item for `{}`", canonical))?;
        validate_metadata_anchoring(
            &final_parsed,
            &kind_schema.extraction_rules,
            &kind_schema.directory,
            &canonical_parent.ai_root,
            &target,
        )
        .map_err(|e| {
            anyhow!("path-anchoring validator refused final authored item `{canonical}`: {e}")
        })?;

        let mut incumbent = canonical_parent
            .directory
            .open_regular(&target_name, false)
            .with_context(|| format!("open incumbent authored item {}", target.display()))?;
        if params.mode == AuthorMode::Create && incumbent.is_some() {
            bail!(
                "item already exists for canonical ref {canonical}: {}",
                target.display()
            );
        }
        if params.mode == AuthorMode::Upsert {
            match params.expected_digest.as_deref() {
                Some(expected) => enforce_expected_digest_from_file(
                    incumbent.as_mut(),
                    &target,
                    expected,
                    &source_format.signature.prefix,
                    source_format.signature.suffix.as_deref(),
                )?,
                None => require_no_incumbent_for_unguarded_upsert(
                    incumbent.as_mut(),
                    &target,
                    &canonical.to_string(),
                    &source_format.signature.prefix,
                    source_format.signature.suffix.as_deref(),
                )?,
            }
        }

        let before = read_incumbent_bytes(incumbent.as_mut(), &target)?;
        check_revision_chain(project_root, &revision_item, engine, heads)?;
        write_atomic(
            &canonical_parent.directory,
            &target_name,
            &target,
            &signed,
            params.mode,
            incumbent.as_ref(),
        )?;
        let recorded = record_revision(
            authoring,
            heads,
            project_root,
            &revision_item,
            &ext,
            before.as_deref(),
            Some(signed.as_str()),
            revision_provenance(&provenance),
        )?;
        if candidate_root.is_none() {
            announce(revised_event(
                heads,
                project_root,
                &canonical.to_string(),
                Some(item_revision::file_digest(signed.as_bytes())),
                recorded.seq,
            ));
        }

        Ok(RuntimeAuthorItemResponse {
            item_ref: canonical.to_string(),
            path: target.display().to_string(),
            mode: params.mode,
            signer_fingerprint: authoring.fingerprint().to_string(),
            content_digest,
            required_capability: required_cap,
            revision: recorded.seq,
            revision_digest: recorded.digest,
            previous_digest: recorded.previous_digest,
        })
    }

    /// Remove one runtime-authored item: the file goes, and a tombstone
    /// revision is recorded. The removal obeys the upsert rule: it needs the
    /// incumbent's `content_digest` and refuses an incumbent that carries no
    /// runtime provenance.
    fn remove(
        authoring: &NodeIdentity,
        engine: &ryeos_engine::engine::Engine,
        heads: &RevisionHeads,
        announce: Option<&dyn Fn(RevisedAt)>,
        target: RemovalTarget<'_>,
        cap: &CallbackCapability,
        thread_auth: &ThreadAuthState,
        params: &RuntimeAuthorItemParams,
    ) -> Result<RuntimeAuthorItemResponse> {
        let item_ref = target.canonical.to_string();
        let mut incumbent = target
            .parent
            .directory
            .open_regular(target.name, false)
            .with_context(|| format!("open incumbent authored item {}", target.path.display()))?;
        let state = read_incumbent_state_from_file(
            incumbent.as_mut(),
            target.path,
            target.signature_prefix,
            target.signature_suffix,
        )?;
        let incumbent_digest = match state {
            IncumbentState::Missing => bail!(
                "author_item conflict: nothing to remove: no item exists at {}",
                target.path.display()
            ),
            IncumbentState::Present {
                content_digest: None,
                ..
            } => {
                return Err(AuthorItemRefusal::RemoveOverUnauthoredItem {
                    item_ref,
                    path: target.path.display().to_string(),
                }
                .into());
            }
            IncumbentState::Present {
                content_digest: Some(digest),
                ..
            } => digest,
        };
        match params.expected_digest.as_deref() {
            None => {
                return Err(AuthorItemRefusal::RemoveRequiresExpectedDigest {
                    item_ref,
                    path: target.path.display().to_string(),
                    incumbent_digest,
                }
                .into());
            }
            Some(expected) => enforce_expected_digest_from_file(
                incumbent.as_mut(),
                target.path,
                expected,
                target.signature_prefix,
                target.signature_suffix,
            )?,
        }
        let before = read_incumbent_bytes(incumbent.as_mut(), target.path)?
            .ok_or_else(|| anyhow!("incumbent {} vanished", target.path.display()))?;
        check_revision_chain(target.project_root, target.item, engine, heads)?;
        remove_atomic(
            &target.parent.directory,
            target.name,
            target.path,
            incumbent
                .as_ref()
                .ok_or_else(|| anyhow!("incumbent {} vanished", target.path.display()))?,
            &before,
        )?;
        let provenance = json!({
            "authored_by": "runtime",
            "thread_id": params.thread_id.clone(),
            "invocation_id": cap.invocation_id.clone(),
            "parent_item_ref": cap.item_ref.clone(),
            "acting_principal": thread_auth.acting_principal.clone(),
            "effective_bundle_id": cap.effective_bundle_id.clone(),
            "authoring_capability": target.required_cap.clone(),
            "action": "remove",
        });
        let recorded = record_revision(
            authoring,
            heads,
            target.project_root,
            target.item,
            target.ext,
            Some(before.as_slice()),
            None,
            revision_provenance(&provenance),
        )?;
        if let Some(announce) = announce {
            announce(revised_event(
                heads,
                target.project_root,
                &target.canonical.to_string(),
                None,
                recorded.seq,
            ));
        }
        Ok(RuntimeAuthorItemResponse {
            item_ref: target.canonical.to_string(),
            path: target.path.display().to_string(),
            mode: AuthorMode::Remove,
            signer_fingerprint: authoring.fingerprint().to_string(),
            content_digest: incumbent_digest,
            required_capability: target.required_cap,
            revision: recorded.seq,
            revision_digest: recorded.digest,
            previous_digest: recorded.previous_digest,
        })
    }
}

/// The announcement of a recorded change to the item at `item_ref` in
/// `project_root`. The checkout is named as the node's revision heads name it;
/// the identity the announcement carries is stamped by whoever announces it,
/// from the registration that admitted the checkout.
fn revised_event(
    heads: &RevisionHeads,
    project_root: &Path,
    item_ref: &str,
    digest: Option<String>,
    revision: u64,
) -> RevisedAt {
    let key = heads.key_for(project_root).map_or_else(
        |_| project_root.display().to_string(),
        |key| key.to_string(),
    );
    RevisedAt {
        key,
        root: project_root.to_path_buf(),
        item_ref: item_ref.to_owned(),
        digest,
        revision,
        change_set: None,
    }
}

/// What a removal acts on.
struct RemovalTarget<'a> {
    project_root: &'a Path,
    canonical: &'a CanonicalRef,
    item: &'a ChainItem,
    parent: &'a AuthorDirectory,
    name: &'a OsStr,
    path: &'a Path,
    ext: &'a str,
    signature_prefix: &'a str,
    signature_suffix: Option<&'a str>,
    required_cap: String,
}

/// How long a writer waits for the project's own lock.
const PROJECT_LOCK_WAIT: lillux::time::Duration = lillux::time::Duration::from_secs(30);

fn lock_project_for_revision(project_root: &Path) -> Result<lillux::PinnedDirectoryLock> {
    let project = lillux::PinnedDirectory::open(project_root)?.ok_or_else(|| {
        anyhow!(
            "authorized project root disappeared: {}",
            project_root.display()
        )
    })?;
    project
        .lock_exclusive_with_timeout(PROJECT_LOCK_WAIT)
        .with_context(|| {
            format!(
                "wait for the project lock before recording a revision in {}",
                project_root.display()
            )
        })
}

/// The incumbent file's bytes, bounded; `None` when there is no incumbent.
fn read_incumbent_bytes(
    incumbent: Option<&mut std::fs::File>,
    target: &Path,
) -> Result<Option<Vec<u8>>> {
    let Some(incumbent) = incumbent else {
        return Ok(None);
    };
    incumbent
        .rewind()
        .with_context(|| format!("seek incumbent item {}", target.display()))?;
    let mut bytes = Vec::new();
    incumbent
        .take(ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read incumbent item {}", target.display()))?;
    if bytes.len() as u64 > ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES {
        bail!(
            "incumbent item {} exceeds the item source byte limit",
            target.display()
        );
    }
    Ok(Some(bytes))
}

/// Refuse to extend a chain the project has damaged or truncated.
fn check_revision_chain(
    project_root: &Path,
    item: &ChainItem,
    engine: &ryeos_engine::engine::Engine,
    heads: &RevisionHeads,
) -> Result<()> {
    item_revision::check_before_append(project_root, item, &engine.node_trust_store, heads).map_err(
        |error| match error.downcast::<ChainRefusal>() {
            Ok(refusal) => anyhow::Error::new(AuthorItemRefusal::RevisionChain(refusal)),
            Err(other) => other.context("verify the item's revision chain before extending it"),
        },
    )
}

/// Record one change in the item's chain, signed by the authoring key, and
/// have the node attest the new head. The file already changed: a failure
/// here leaves an unrecorded change, which the chain's reader reports.
#[allow(clippy::too_many_arguments)]
fn record_revision(
    authoring: &NodeIdentity,
    heads: &RevisionHeads,
    project_root: &Path,
    item: &ChainItem,
    ext: &str,
    before: Option<&[u8]>,
    after: Option<&str>,
    provenance: std::collections::BTreeMap<String, String>,
) -> Result<item_revision::Recorded> {
    let recorded = item_revision::append(
        project_root,
        authoring.signing_key(),
        ActorRole::Authoring,
        item_revision::Change {
            item,
            file_ext: ext,
            before,
            after,
            provenance,
        },
    )
    .with_context(|| {
        format!(
            "the item `{}` changed but its revision could not be recorded; the change reads as \
             unrecorded until it is",
            item.item_ref()
        )
    })?;
    item_revision::attest(heads, project_root, item, &recorded).with_context(|| {
        format!(
            "revision {} of `{}` was recorded but the node could not attest it",
            recorded.seq,
            item.item_ref()
        )
    })?;
    Ok(recorded)
}

/// The string-valued entries of an authored-provenance object.
fn revision_provenance(
    provenance: &serde_json::Value,
) -> std::collections::BTreeMap<String, String> {
    provenance
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| value.as_str().map(|text| (key.clone(), text.to_owned())))
        .collect()
}

/// Remove the incumbent file if it is still exactly the bytes read.
fn remove_atomic(
    parent: &lillux::secure_fs::PinnedDirectory,
    target_name: &OsStr,
    target: &Path,
    incumbent: &std::fs::File,
    expected_bytes: &[u8],
) -> Result<()> {
    let observation = lillux::observe_open_regular_file(incumbent)?;
    let expected_bytes = expected_bytes.to_vec();
    parent.ensure_path_binding()?;
    let result = parent.remove_if_same_validated_atomic(target_name, incumbent, |current| {
        let current_observation = lillux::observe_open_regular_file(current)?;
        if !current_observation.matches_quarantined_incumbent(&observation) {
            bail!("runtime-authored item metadata changed before removal");
        }
        let current = current.try_clone()?;
        let bytes = lillux::read_open_regular_file_stable_bounded(
            &current,
            &current_observation,
            ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
        )?;
        if bytes != expected_bytes {
            bail!("runtime-authored item bytes changed before removal");
        }
        Ok(())
    });
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.namespace_committed() => parent.sync().map_err(|sync_error| {
            anyhow!(
                "runtime-authored item was removed, but durability remains uncertain after retrying the parent barrier; do not repeat the mutation blindly: {error}; {sync_error:#}"
            )
        }),
        Err(error) => Err(anyhow!(error))
            .with_context(|| format!("atomically remove authored item {}", target.display())),
    }
}

/// Walk `value` along `path`, returning the node it names.
fn value_at_path<'a>(
    value: &'a serde_json::Value,
    path: &[String],
) -> Option<&'a serde_json::Value> {
    path.iter()
        .try_fold(value, |current, segment| current.get(segment))
}

/// The value path of the policy fact `name` as the kind schema declares it in
/// its composer configuration. `None` when the kind declares no such fact.
fn policy_fact_path(composer_config: &serde_json::Value, name: &str) -> Option<Vec<String>> {
    composer_config
        .get("policy_facts")?
        .as_array()?
        .iter()
        .find(|fact| fact.get("name").and_then(|n| n.as_str()) == Some(name))?
        .get("path")?
        .as_array()?
        .iter()
        .map(|segment| segment.as_str().map(str::to_owned))
        .collect()
}

/// The field the kind schema walks as its `extends` chain, if it declares one.
fn extends_field(
    resolution: &[ryeos_engine::resolution::decl::ResolutionStepDecl],
) -> Option<&str> {
    resolution.iter().find_map(|step| match step {
        ryeos_engine::resolution::decl::ResolutionStepDecl::ResolveExtendsChain {
            field, ..
        } => Some(field.as_str()),
        _ => None,
    })
}

/// A string array, with an error naming `label` for any other shape.
fn string_seq(value: &serde_json::Value, label: &str) -> Result<Vec<String>> {
    value
        .as_array()
        .ok_or_else(|| anyhow!("`{label}` must be an array of strings"))?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("`{label}` must be an array of strings"))
        })
        .collect()
}

/// The capabilities an authored body would carry: its own `effective_caps`
/// policy fact when it declares one, otherwise the composed fact of the parent
/// it extends (the narrowing rule bounds the child by that parent). Kinds that
/// declare no such policy fact carry none. `parent_caps` resolves the composed
/// capabilities of the named parent.
fn authored_item_carried_caps(
    composer_config: &serde_json::Value,
    resolution: &[ryeos_engine::resolution::decl::ResolutionStepDecl],
    parsed: &serde_json::Value,
    parent_caps: impl FnOnce(&str) -> Result<Vec<String>>,
) -> Result<Vec<String>> {
    let Some(path) = policy_fact_path(composer_config, "effective_caps") else {
        return Ok(Vec::new());
    };
    if let Some(own) = value_at_path(parsed, &path).filter(|value| !value.is_null()) {
        return string_seq(own, &path.join("."));
    }
    let Some(field) = extends_field(resolution) else {
        return Ok(Vec::new());
    };
    match parsed.get(field).and_then(|value| value.as_str()) {
        Some(parent) => parent_caps(parent),
        None => Ok(Vec::new()),
    }
}

/// The first of `carried` that none of the `held` capabilities covers.
fn first_uncovered_cap<'a>(carried: &'a [String], held: &[String]) -> Option<&'a str> {
    carried
        .iter()
        .find(|wanted| {
            !held
                .iter()
                .any(|granted| ryeos_state::capability::pattern_covers(granted, wanted))
        })
        .map(String::as_str)
}

/// Refuse an authored body that declares more authority than the authoring run
/// holds: every capability the item would carry, and every manifest runtime
/// capability it requests, must be covered by the run's effective caps.
fn enforce_authored_capability_ceiling(
    engine: &ryeos_engine::engine::Engine,
    kind_schema: &ryeos_engine::kind_registry::KindSchema,
    parsed: &serde_json::Value,
    cap: &CallbackCapability,
    target: &CanonicalRef,
    thread_id: &str,
) -> Result<()> {
    let mut carried = authored_item_carried_caps(
        &kind_schema.composer_config,
        &kind_schema.resolution,
        parsed,
        |parent| {
            let parent_ref = authored_parent_ref(parent, &target.kind)?;
            let subject = cap.provenance.subject_resolution_authority();
            let project_root = match subject {
                ryeos_engine::contracts::SubjectResolutionAuthority::Projectless => None,
                _ => Some(cap.provenance.effective_path().to_path_buf()),
            };
            let effective = engine
                .effective_item(ryeos_engine::engine::EffectiveItemRequest {
                    logical_project: ryeos_engine::contracts::unestablished_project(&subject),
                    item_ref: parent_ref,
                    expected_kind: Some(target.kind.clone()),
                    project_root,
                    subject_resolution_authority: subject,
                })
                .with_context(|| format!("resolve extended parent `{parent}` of `{target}`"))?;
            match effective.policy_facts.get("effective_caps") {
                Some(value) => string_seq(value, "effective_caps"),
                None => Ok(Vec::new()),
            }
        },
    )?;

    if let Some(requires) = parsed.get("requires").filter(|value| !value.is_null()) {
        let requirements = ryeos_bundle::runtime_authority::parse_runtime_requires(requires)
            .map_err(|e| anyhow!("authored item `{target}` has a malformed `requires`: {e}"))?;
        let authority = &requirements.manifest.runtime_authority;
        let bundle_id = cap.effective_bundle_id.as_deref();
        if bundle_id.is_none()
            && (!authority.bundle_events.is_empty() || !authority.runtime_vault.is_empty())
        {
            bail!(
                "authored item `{target}` requests bundle-scoped runtime authority but the \
                 authoring run has no effective bundle"
            );
        }
        if authority.state_home.is_some() {
            bail!(
                "authored item `{target}` requests a bundle state home; a state home is opened \
                 only by items the bundle itself ships and signs"
            );
        }
        carried.extend(ryeos_bundle::runtime_authority::requested_runtime_caps(
            &requirements,
            bundle_id.unwrap_or_default(),
        ));
    }

    match first_uncovered_cap(&carried, &cap.effective_caps) {
        Some(uncovered) => Err(AuthorItemRefusal::AuthoredCapabilityNotCovered {
            capability: uncovered.to_owned(),
            item_ref: target.to_string(),
            thread_id: thread_id.to_owned(),
        }
        .into()),
        None => Ok(()),
    }
}

/// The canonical ref of an `extends` parent, promoting a bare id to the
/// child's kind the way the extends walk does.
fn authored_parent_ref(parent: &str, kind: &str) -> Result<CanonicalRef> {
    if parent.starts_with('@') {
        return Err(AuthorItemRefusal::AliasedExtendsParent {
            parent: parent.to_owned(),
        }
        .into());
    }
    let canonical = if parent.contains(':') {
        parent.to_owned()
    } else {
        format!("{kind}:{parent}")
    };
    CanonicalRef::parse(&canonical).with_context(|| format!("invalid extends ref `{parent}`"))
}

fn validate_extension(
    kind_schema: &ryeos_engine::kind_registry::KindSchema,
    ext: &str,
) -> Result<()> {
    if !ext.starts_with('.') {
        bail!("format_ext must include leading dot");
    }
    if kind_schema.spec_for(ext).is_none() {
        bail!(
            "format_ext `{}` is not declared for kind (declared: {:?})",
            ext,
            kind_schema.extension_strs()
        );
    }
    Ok(())
}

/// Refuse, before anything is written or removed, an item whose file name
/// (`<stem><ext>`) is longer than a quarantine name can record.
fn require_item_name_within_cap(canonical: &CanonicalRef, target: &Path) -> Result<()> {
    lillux::atomic_fs::require_name_within_quarantine_cap(target).with_context(|| {
        format!(
            "item `{canonical}` cannot be authored: its file name exceeds the {} byte cap",
            lillux::QUARANTINE_ORIGINAL_NAME_MAX
        )
    })
}

fn resolve_author_target(
    kind_schema: &ryeos_engine::kind_registry::KindSchema,
    canonical: &CanonicalRef,
    canonical_parent: &AuthorDirectory,
    stem_name: &str,
    requested_ext: Option<&str>,
    mode: AuthorMode,
) -> Result<(String, OsString, PathBuf)> {
    if let Some(ext) = requested_ext {
        validate_extension(kind_schema, ext)?;
    }

    let existing = existing_canonical_item_files(kind_schema, canonical_parent, stem_name)?;
    match mode {
        AuthorMode::Create => {
            if !existing.is_empty() {
                bail!(
                    "item already exists for canonical ref {}: {}",
                    canonical,
                    existing_paths(&existing)
                );
            }
            let ext = requested_ext.ok_or_else(|| {
                anyhow!(
                    "format_ext is required when creating new item {}; declared extensions: {:?}",
                    canonical,
                    kind_schema.extension_strs()
                )
            })?;
            let name = OsString::from(format!("{stem_name}{ext}"));
            Ok((
                ext.to_string(),
                name.clone(),
                canonical_parent.path.join(name),
            ))
        }
        AuthorMode::Remove => match (existing.as_slice(), requested_ext) {
            ([], _) => bail!(
                "nothing to remove: no item exists for canonical ref {}",
                canonical
            ),
            ([item], requested) => match requested {
                Some(ext) if item.ext != ext => bail!(
                    "refusing to remove: requested `{}` but the existing item uses `{}` at {}",
                    ext,
                    item.ext,
                    item.path.display()
                ),
                _ => Ok((item.ext.clone(), item.name.clone(), item.path.clone())),
            },
            (_, _) => bail!(
                "ambiguous duplicate files for canonical ref {}: {}",
                canonical,
                existing_paths(&existing)
            ),
        },
        AuthorMode::Upsert => match requested_ext {
            Some(ext) => {
                if let Some(other) = existing.iter().find(|item| item.ext != ext) {
                    bail!(
                        "refusing to create duplicate file for canonical ref {}: requested `{}` but existing item uses `{}` at {}",
                        canonical,
                        ext,
                        other.ext,
                        other.path.display()
                    );
                }
                let name = OsString::from(format!("{stem_name}{ext}"));
                Ok((
                    ext.to_string(),
                    name.clone(),
                    canonical_parent.path.join(name),
                ))
            }
            None => match existing.as_slice() {
                [item] => Ok((item.ext.clone(), item.name.clone(), item.path.clone())),
                [] => bail!(
                    "format_ext is required when upserting new item {}; declared extensions: {:?}",
                    canonical,
                    kind_schema.extension_strs()
                ),
                _ => bail!(
                    "ambiguous duplicate files for canonical ref {}: {}",
                    canonical,
                    existing_paths(&existing)
                ),
            },
        },
    }
}

#[derive(Debug)]
struct ExistingItemFile {
    ext: String,
    name: OsString,
    path: PathBuf,
}

struct AuthorDirectory {
    directory: lillux::secure_fs::PinnedDirectory,
    path: PathBuf,
    ai_root: PathBuf,
}

fn open_author_ai_root(project_root: &Path) -> Result<AuthorDirectory> {
    let project = lillux::secure_fs::PinnedDirectory::open(project_root)?.ok_or_else(|| {
        anyhow!(
            "authorized project root disappeared: {}",
            project_root.display()
        )
    })?;
    let ai_name = OsStr::new(ryeos_engine::AI_DIR);
    let directory = project.open_child_directory(ai_name)?.ok_or_else(|| {
        anyhow!(
            "authorized project has no {} directory",
            ryeos_engine::AI_DIR
        )
    })?;
    let ai_root = project_root.join(ryeos_engine::AI_DIR);
    Ok(AuthorDirectory {
        directory,
        path: ai_root.clone(),
        ai_root,
    })
}

fn existing_canonical_item_files(
    kind_schema: &ryeos_engine::kind_registry::KindSchema,
    canonical_parent: &AuthorDirectory,
    stem_name: &str,
) -> Result<Vec<ExistingItemFile>> {
    let mut existing = Vec::new();
    for spec in &kind_schema.extensions {
        let name = OsString::from(format!("{}{}", stem_name, spec.ext));
        let path = canonical_parent.path.join(&name);
        match canonical_parent.directory.open_entry(&name, false)? {
            Some(lillux::secure_fs::PinnedDirectoryEntry::Regular(_)) => {
                existing.push(ExistingItemFile {
                    ext: spec.ext.clone(),
                    name,
                    path,
                });
            }
            Some(lillux::secure_fs::PinnedDirectoryEntry::Directory(_)) => bail!(
                "refusing to author over non-file item path: {}",
                path.display()
            ),
            None => {}
        }
    }
    Ok(existing)
}

fn existing_paths(existing: &[ExistingItemFile]) -> String {
    existing
        .iter()
        .map(|item| item.path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn ensure_relative_dir_no_symlinks(
    root: AuthorDirectory,
    relative: &Path,
) -> Result<AuthorDirectory> {
    let mut current = root;
    for component in relative.components() {
        let Component::Normal(segment) = component else {
            bail!(
                "refusing non-relative authored item directory component in {}",
                relative.display()
            );
        };
        let next_path = current.path.join(segment);
        let next = current
            .directory
            .open_or_create_child(segment, 0o755)
            .with_context(|| {
                format!(
                    "open or create authored item directory {}",
                    next_path.display()
                )
            })?;
        current = AuthorDirectory {
            directory: next,
            path: next_path,
            ai_root: current.ai_root,
        };
    }
    Ok(current)
}

fn append_provenance_comment(
    content: &str,
    prefix: &str,
    suffix: Option<&str>,
    json: &str,
) -> String {
    let mut body = content.trim_end().to_string();
    body.push_str("\n\n");
    match suffix {
        Some(suffix) => body.push_str(&format!("{prefix} {PROVENANCE_MARKER} {json} {suffix}\n")),
        None => body.push_str(&format!("{prefix} {PROVENANCE_MARKER} {json}\n")),
    }
    body
}

fn contains_signature_line(content: &str, prefix: &str, suffix: Option<&str>) -> bool {
    content.lines().any(|line| {
        let trimmed = line.trim();
        let Some(after_prefix) = trimmed.strip_prefix(prefix).map(str::trim_start) else {
            return false;
        };
        let payload_area = match suffix {
            Some(s) => after_prefix
                .trim_end()
                .strip_suffix(s)
                .map(str::trim_end)
                .unwrap_or_else(|| after_prefix.trim_end()),
            None => after_prefix.trim_end(),
        };
        payload_area.starts_with(lillux::signature::SIGNATURE_PREFIX)
            || payload_area == "ryeos:signed"
            || payload_area.starts_with("ryeos:signed ")
    })
}

fn write_atomic(
    parent: &lillux::secure_fs::PinnedDirectory,
    target_name: &OsStr,
    target: &Path,
    content: &str,
    mode: AuthorMode,
    incumbent: Option<&std::fs::File>,
) -> Result<()> {
    if mode == AuthorMode::Create && incumbent.is_some() {
        bail!(
            "refusing to replace existing authored item {}",
            target.display()
        );
    }
    if content.len() as u64 > ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES {
        bail!("runtime-authored item exceeds the item source byte limit");
    }
    let expected = incumbent
        .map(|file| -> Result<_> {
            let observation = lillux::observe_open_regular_file(file)?;
            if observation.full_permission_mode()? & 0o7000 != 0 {
                bail!("runtime authoring refuses set-id or sticky permission bits");
            }
            let descriptor = file.try_clone()?;
            let bytes = lillux::read_open_regular_file_stable_bounded(
                &descriptor,
                &observation,
                ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
            )?;
            Ok((observation, bytes))
        })
        .transpose()?;
    let mode = expected
        .as_ref()
        .map(|(observation, _)| observation.permission_mode())
        .transpose()?
        .unwrap_or(0o644);
    let validation = expected.as_ref().map(|(observation, bytes)| {
        let observation = observation.clone();
        let bytes = bytes.clone();
        move |current: &std::fs::File| {
            let current_observation = lillux::observe_open_regular_file(current)?;
            if !current_observation.matches_quarantined_incumbent(&observation) {
                bail!("runtime-authored item metadata changed before publication");
            }
            let current = current.try_clone()?;
            let current = lillux::read_open_regular_file_stable_bounded(
                &current,
                &current_observation,
                ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES,
            )?;
            if current != bytes {
                bail!("runtime-authored item bytes changed before publication");
            }
            Ok(())
        }
    });
    parent.ensure_path_binding()?;
    let result = match validation {
        Some(validate) => parent.replace_bytes_if_matches_atomic(
            target_name,
            incumbent,
            validate,
            content.as_bytes(),
            mode,
        ),
        None => parent.replace_bytes_if_matches_atomic(
            target_name,
            None,
            |_| Ok(()),
            content.as_bytes(),
            mode,
        ),
    };
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.namespace_committed() => parent.sync().map_err(|sync_error| {
            anyhow!(
                "runtime-authored item was committed, but durability remains uncertain after retrying the parent barrier; do not repeat the mutation blindly: {error}; {sync_error:#}"
            )
        }),
        Err(error) => Err(anyhow!(error))
            .with_context(|| format!("atomically publish authored item {}", target.display())),
    }
}

/// Per-target keyed lock registry for the author read-compare-commit critical
/// section.
///
/// **Design note (deliberate — not drift):** a process-scoped keyed lock map,
/// keyed by durable project + canonical ref. Descriptor-relative publication
/// independently refuses an unexpected incumbent inode, while this lock keeps
/// two daemon callbacks from selecting different extensions for one ref. The
/// map grows one entry per distinct ref authored during the daemon lifetime.
fn author_target_lock(canonical_ref_key: &Path) -> Arc<Mutex<()>> {
    static LOCKS: LazyLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let mut map = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    map.entry(canonical_ref_key.to_path_buf())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

/// The incumbent item's authoring state, read from its signed provenance comment.
#[derive(Debug)]
enum IncumbentState {
    /// No file at the target path.
    Missing,
    /// A file exists. `content_digest` is `None` when it carries no readable
    /// `ryeos:authored:` provenance (hand-written, or a malformed payload).
    Present {
        content_digest: Option<String>,
        thread_id: Option<String>,
        authored_at: Option<String>,
    },
}

/// An upsert without `expected_digest` may only create: over an existing item
/// it is refused, naming the incumbent's `content_digest` when it has one so
/// the caller can resend the upsert guarded by it.
fn require_no_incumbent_for_unguarded_upsert(
    incumbent: Option<&mut std::fs::File>,
    target: &Path,
    item_ref: &str,
    prefix: &str,
    suffix: Option<&str>,
) -> Result<()> {
    match read_incumbent_state_from_file(incumbent, target, prefix, suffix)? {
        IncumbentState::Missing => Ok(()),
        IncumbentState::Present {
            content_digest: Some(incumbent_digest),
            ..
        } => Err(AuthorItemRefusal::UpsertRequiresExpectedDigest {
            item_ref: item_ref.to_string(),
            path: target.display().to_string(),
            incumbent_digest,
        }
        .into()),
        IncumbentState::Present {
            content_digest: None,
            ..
        } => Err(AuthorItemRefusal::UpsertOverUnauthoredItem {
            item_ref: item_ref.to_string(),
            path: target.display().to_string(),
        }
        .into()),
    }
}

/// Reject an upsert whose incumbent's authored `content_digest` does not match
/// the caller's `expected_digest`. All three cases fail loudly as a conflict:
/// missing target, missing/malformed incumbent provenance, digest mismatch.
fn enforce_expected_digest_from_file(
    incumbent: Option<&mut std::fs::File>,
    target: &Path,
    expected: &str,
    prefix: &str,
    suffix: Option<&str>,
) -> Result<()> {
    match read_incumbent_state_from_file(incumbent, target, prefix, suffix)? {
        IncumbentState::Missing => bail!(
            "author_item conflict: expected_digest {expected} but no incumbent item exists at {}",
            target.display()
        ),
        IncumbentState::Present {
            content_digest: None,
            ..
        } => bail!(
            "author_item conflict: incumbent at {} has no readable authored provenance to compare against expected_digest {expected}",
            target.display()
        ),
        IncumbentState::Present {
            content_digest: Some(actual),
            thread_id,
            authored_at,
        } => {
            if actual != expected {
                bail!(
                    "author_item conflict: expected_digest {expected} but incumbent content_digest is {actual} \
                     (authored by thread {} at {})",
                    thread_id.as_deref().unwrap_or("<unknown>"),
                    authored_at.as_deref().unwrap_or("<unknown>")
                );
            }
            Ok(())
        }
    }
}

/// Read the incumbent's authoring provenance from its signed file, using the
/// item format's signature comment envelope (prefix/suffix) — NOT a naïve line
/// scan. Read-only; never mutates the file. A malformed provenance payload
/// resolves to `Present { content_digest: None, .. }` (→ conflict), not an error.
fn read_incumbent_state_from_file(
    incumbent: Option<&mut std::fs::File>,
    target: &Path,
    prefix: &str,
    suffix: Option<&str>,
) -> Result<IncumbentState> {
    let Some(incumbent) = incumbent else {
        return Ok(IncumbentState::Missing);
    };
    incumbent
        .rewind()
        .with_context(|| format!("seek incumbent item {}", target.display()))?;
    let mut content = String::new();
    incumbent
        .read_to_string(&mut content)
        .with_context(|| format!("read incumbent item {}", target.display()))?;
    for line in content.lines() {
        let trimmed = line.trim();
        let Some(after_prefix) = trimmed.strip_prefix(prefix).map(str::trim_start) else {
            continue;
        };
        let Some(after_marker) = after_prefix
            .strip_prefix(PROVENANCE_MARKER)
            .map(str::trim_start)
        else {
            continue;
        };
        let payload = match suffix {
            Some(s) => after_marker
                .trim_end()
                .strip_suffix(s)
                .map(str::trim_end)
                .unwrap_or_else(|| after_marker.trim_end()),
            None => after_marker.trim_end(),
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(payload) else {
            return Ok(IncumbentState::Present {
                content_digest: None,
                thread_id: None,
                authored_at: None,
            });
        };
        let get = |k: &str| json.get(k).and_then(|v| v.as_str()).map(String::from);
        return Ok(IncumbentState::Present {
            content_digest: get("content_digest"),
            thread_id: get("thread_id"),
            authored_at: get("authored_at"),
        });
    }
    // File exists but has no provenance comment line.
    Ok(IncumbentState::Present {
        content_digest: None,
        thread_id: None,
        authored_at: None,
    })
}

#[cfg(test)]
fn read_incumbent_state(
    target: &Path,
    prefix: &str,
    suffix: Option<&str>,
) -> Result<IncumbentState> {
    let mut incumbent = match std::fs::File::open(target) {
        Ok(file) => Some(file),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("open incumbent item {}", target.display()));
        }
    };
    read_incumbent_state_from_file(incumbent.as_mut(), target, prefix, suffix)
}

#[cfg(test)]
fn enforce_expected_digest(
    target: &Path,
    expected: &str,
    prefix: &str,
    suffix: Option<&str>,
) -> Result<()> {
    let mut incumbent = match std::fs::File::open(target) {
        Ok(file) => Some(file),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("open incumbent item {}", target.display()));
        }
    };
    enforce_expected_digest_from_file(incumbent.as_mut(), target, expected, prefix, suffix)
}

#[cfg(test)]
fn require_no_incumbent(target: &Path, prefix: &str, suffix: Option<&str>) -> Result<()> {
    let mut incumbent = match std::fs::File::open(target) {
        Ok(file) => Some(file),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("open incumbent item {}", target.display()));
        }
    };
    require_no_incumbent_for_unguarded_upsert(
        incumbent.as_mut(),
        target,
        "knowledge:notes/x",
        prefix,
        suffix,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kind registry the shipped bundles declare, signed and trusted as a
    /// node would load it.
    fn shipped_kinds() -> ryeos_engine::kind_registry::KindRegistry {
        let trust = ryeos_engine::test_support::live_trust_store();
        let roots: Vec<PathBuf> = std::iter::once(ryeos_engine::test_support::core_bundle_root())
            .chain(ryeos_engine::test_support::workflow_bundle_roots())
            .map(|root| root.join(ryeos_engine::AI_DIR).join("node/engine/kinds"))
            .collect();
        ryeos_engine::kind_registry::KindRegistry::load_base(&roots, &trust).unwrap()
    }

    /// A signed `.json` is not JSON (its signature line is a `#` comment), so
    /// no kind a worker authors configuration or tools in accepts it: a worker
    /// writes YAML.
    #[test]
    fn a_tool_or_config_cannot_be_authored_as_json_but_can_as_yaml() {
        let kinds = shipped_kinds();
        for kind in ["tool", "config"] {
            let schema = kinds
                .get(kind)
                .unwrap_or_else(|| panic!("no `{kind}` kind"));
            let refused = validate_extension(schema, ".json").unwrap_err().to_string();
            assert!(
                refused.contains("`.json` is not declared for kind"),
                "{kind}: {refused}"
            );
            assert!(
                refused.contains("\".yaml\""),
                "{kind}: the refusal names the declared extensions: {refused}"
            );
            assert!(!schema.extension_strs().contains(&".json"), "{kind}");
            validate_extension(schema, ".yaml").unwrap();
        }
    }

    #[test]
    fn item_file_name_cap_is_enforced_at_authoring() {
        let canonical = CanonicalRef::parse("graph:a/b").unwrap();
        let cap = lillux::QUARANTINE_ORIGINAL_NAME_MAX;
        let ext = ".yaml";
        let dir = Path::new("/p/.ryeos/graphs/a");
        let at_cap = dir.join(format!("{}{ext}", "x".repeat(cap - ext.len())));
        require_item_name_within_cap(&canonical, &at_cap).unwrap();
        let over = dir.join(format!("{}{ext}", "x".repeat(cap - ext.len() + 1)));
        let err = require_item_name_within_cap(&canonical, &over).unwrap_err();
        let typed = err
            .downcast_ref::<lillux::atomic_fs::NameOverQuarantineCap>()
            .unwrap();
        assert_eq!(typed.cap, cap);
        assert_eq!(typed.path, over);
        let msg = format!("{err:#}");
        assert!(
            msg.contains("graph:a/b") && msg.contains(&cap.to_string()),
            "{msg}"
        );
    }

    #[test]
    fn remove_params_parse_without_content() {
        let params: RuntimeAuthorItemParams = serde_json::from_value(json!({
            "thread_id": "T-1",
            "item_ref": "graph:a/b",
            "mode": "remove",
            "expected_digest": "digest"
        }))
        .unwrap();
        assert_eq!(params.mode, AuthorMode::Remove);
        assert!(params.content.is_none());
    }

    #[test]
    fn remove_and_chain_refusals_keep_their_typed_codes() {
        let remove_unguarded = AuthorItemRefusal::RemoveRequiresExpectedDigest {
            item_ref: "graph:a/b".to_owned(),
            path: "/p/.ryeos/graphs/a/b.yaml".to_owned(),
            incumbent_digest: "d".to_owned(),
        };
        assert_eq!(
            remove_unguarded.code(),
            "author_item_expected_digest_required"
        );
        assert!(remove_unguarded.to_string().contains("expected_digest `d`"));
        let remove_operator_item = AuthorItemRefusal::RemoveOverUnauthoredItem {
            item_ref: "graph:a/b".to_owned(),
            path: "/p/.ryeos/graphs/a/b.yaml".to_owned(),
        };
        assert_eq!(
            remove_operator_item.code(),
            "author_item_remove_not_runtime_authored"
        );
        assert!(
            remove_operator_item
                .to_string()
                .contains("ryeos item remove")
        );
        let kind = AuthorItemRefusal::KindNotRuntimeAuthorable {
            kind: "revision".to_owned(),
        };
        assert_eq!(kind.code(), "author_item_kind_not_authorable");
        let truncated = AuthorItemRefusal::RevisionChain(ChainRefusal::Truncated {
            item_ref: "graph:a/b".to_owned(),
            head_seq: 3,
            tip_seq: 1,
        });
        assert_eq!(truncated.code(), "revision_chain_truncated");
    }

    #[test]
    fn unguarded_upsert_over_existing_item_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let body = append_provenance_comment("value: 1", "#", None, &provenance("digest-in"));
        let target = write_file(dir.path(), "item.yaml", &body);
        let err = require_no_incumbent(&target, "#", None).unwrap_err();
        let refusal = err
            .downcast_ref::<AuthorItemRefusal>()
            .expect("a typed refusal");
        assert!(matches!(
            refusal,
            AuthorItemRefusal::UpsertRequiresExpectedDigest { incumbent_digest, .. }
                if incumbent_digest == "digest-in"
        ));
        assert_eq!(refusal.code(), "author_item_expected_digest_required");
        let message = err.to_string();
        assert!(
            message.contains("expected_digest `digest-in`")
                && message.contains("knowledge:notes/x"),
            "{message}"
        );
    }

    #[test]
    fn unguarded_upsert_over_operator_item_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = write_file(dir.path(), "plain.yaml", "value: 1\n");
        let err = require_no_incumbent(&target, "#", None).unwrap_err();
        assert!(matches!(
            err.downcast_ref::<AuthorItemRefusal>(),
            Some(AuthorItemRefusal::UpsertOverUnauthoredItem { .. })
        ));
        assert!(err.to_string().contains("not runtime-authored"), "{err}");
    }

    #[test]
    fn unguarded_upsert_without_incumbent_creates() {
        let dir = tempfile::tempdir().unwrap();
        require_no_incumbent(&dir.path().join("absent.yaml"), "#", None).unwrap();
    }

    fn write_file(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path
    }

    fn provenance(digest: &str) -> String {
        serde_json::to_string(&json!({
            "content_digest": digest,
            "thread_id": "T-incumbent",
            "authored_at": "2026-07-03T00:00:00Z",
        }))
        .unwrap()
    }

    #[test]
    fn descriptor_publication_writes_only_the_selected_durable_root() {
        let durable = tempfile::tempdir().unwrap();
        let disposable = tempfile::tempdir().unwrap();
        std::fs::create_dir(durable.path().join(ryeos_engine::AI_DIR)).unwrap();
        std::fs::create_dir(disposable.path().join(ryeos_engine::AI_DIR)).unwrap();

        let parent = ensure_relative_dir_no_symlinks(
            open_author_ai_root(durable.path()).unwrap(),
            Path::new("knowledge/arc/games/test"),
        )
        .unwrap();
        let name = OsStr::new("model.md");
        let target = parent.path.join(name);
        write_atomic(
            &parent.directory,
            name,
            &target,
            "first",
            AuthorMode::Create,
            None,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "first");
        assert!(
            !disposable
                .path()
                .join(".ryeos/knowledge/arc/games/test/model.md")
                .exists()
        );

        let incumbent = parent.directory.open_regular(name, false).unwrap().unwrap();
        write_atomic(
            &parent.directory,
            name,
            &target,
            "second",
            AuthorMode::Upsert,
            Some(&incumbent),
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(target).unwrap(), "second");
    }

    #[test]
    fn incumbent_missing_when_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("absent.yaml");
        assert!(matches!(
            read_incumbent_state(&target, "#", None).unwrap(),
            IncumbentState::Missing
        ));
    }

    #[test]
    fn incumbent_present_with_yaml_provenance() {
        let dir = tempfile::tempdir().unwrap();
        let body = append_provenance_comment("value: 1", "#", None, &provenance("digest-abc"));
        let target = write_file(dir.path(), "item.yaml", &body);
        match read_incumbent_state(&target, "#", None).unwrap() {
            IncumbentState::Present {
                content_digest,
                thread_id,
                ..
            } => {
                assert_eq!(content_digest.as_deref(), Some("digest-abc"));
                assert_eq!(thread_id.as_deref(), Some("T-incumbent"));
            }
            other => panic!("expected Present, got {other:?}"),
        }
    }

    #[test]
    fn incumbent_present_with_md_suffix_provenance() {
        let dir = tempfile::tempdir().unwrap();
        let body =
            append_provenance_comment("# doc", "<!--", Some("-->"), &provenance("digest-md"));
        let target = write_file(dir.path(), "item.md", &body);
        match read_incumbent_state(&target, "<!--", Some("-->")).unwrap() {
            IncumbentState::Present { content_digest, .. } => {
                assert_eq!(content_digest.as_deref(), Some("digest-md"))
            }
            other => panic!("expected Present, got {other:?}"),
        }
    }

    #[test]
    fn incumbent_without_provenance_has_no_digest() {
        let dir = tempfile::tempdir().unwrap();
        let target = write_file(dir.path(), "plain.yaml", "value: 1\n");
        assert!(matches!(
            read_incumbent_state(&target, "#", None).unwrap(),
            IncumbentState::Present {
                content_digest: None,
                ..
            }
        ));
    }

    #[test]
    fn malformed_provenance_resolves_to_none_not_error() {
        let dir = tempfile::tempdir().unwrap();
        let target = write_file(
            dir.path(),
            "bad.yaml",
            "value: 1\n\n# ryeos:authored: {not json\n",
        );
        assert!(matches!(
            read_incumbent_state(&target, "#", None).unwrap(),
            IncumbentState::Present {
                content_digest: None,
                ..
            }
        ));
    }

    #[test]
    fn enforce_ok_when_digest_matches() {
        let dir = tempfile::tempdir().unwrap();
        let body = append_provenance_comment("value: 1", "#", None, &provenance("d1"));
        let target = write_file(dir.path(), "item.yaml", &body);
        enforce_expected_digest(&target, "d1", "#", None).unwrap();
    }

    #[test]
    fn enforce_conflicts_on_mismatch_carrying_incumbent_provenance() {
        let dir = tempfile::tempdir().unwrap();
        let body = append_provenance_comment("value: 1", "#", None, &provenance("actual-d"));
        let target = write_file(dir.path(), "item.yaml", &body);
        let err = enforce_expected_digest(&target, "expected-d", "#", None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("conflict"), "{err}");
        assert!(
            err.contains("expected-d") && err.contains("actual-d"),
            "{err}"
        );
        assert!(err.contains("T-incumbent"), "{err}");
    }

    #[test]
    fn enforce_conflicts_when_target_missing() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("absent.yaml");
        let err = enforce_expected_digest(&target, "d1", "#", None)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("conflict") && err.contains("no incumbent"),
            "{err}"
        );
    }

    #[test]
    fn enforce_conflicts_when_incumbent_has_no_provenance() {
        let dir = tempfile::tempdir().unwrap();
        let target = write_file(dir.path(), "plain.yaml", "value: 1\n");
        let err = enforce_expected_digest(&target, "d1", "#", None)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("conflict") && err.contains("no readable authored provenance"),
            "{err}"
        );
    }

    fn directive_facts() -> serde_json::Value {
        serde_json::json!({
            "extends_field": "extends",
            "policy_facts": [{
                "name": "effective_caps",
                "path": ["requires", "capabilities", "declared"],
                "expect": "array_of_strings",
            }],
        })
    }

    fn extends_steps() -> Vec<ryeos_engine::resolution::decl::ResolutionStepDecl> {
        vec![
            ryeos_engine::resolution::decl::ResolutionStepDecl::ResolveExtendsChain {
                field: "extends".to_string(),
                max_depth: 16,
            },
        ]
    }

    fn held(caps: &[&str]) -> Vec<String> {
        caps.iter().map(|c| c.to_string()).collect()
    }

    fn no_parent(_: &str) -> Result<Vec<String>> {
        panic!("parent must not be resolved")
    }

    #[test]
    fn authored_directive_declaring_uncovered_cap_is_refused() {
        let body = serde_json::json!({
            "requires": {"capabilities": {"declared": ["ryeos.execute.tool.shell/run"]}}
        });
        let carried =
            authored_item_carried_caps(&directive_facts(), &extends_steps(), &body, no_parent)
                .unwrap();
        assert_eq!(
            first_uncovered_cap(&carried, &held(&["ryeos.execute.tool.read/*"])),
            Some("ryeos.execute.tool.shell/run")
        );
    }

    #[test]
    fn authored_directive_within_author_caps_is_signed() {
        let body = serde_json::json!({
            "requires": {"capabilities": {"declared": ["ryeos.execute.tool.read/file"]}}
        });
        let carried =
            authored_item_carried_caps(&directive_facts(), &extends_steps(), &body, no_parent)
                .unwrap();
        assert_eq!(carried, vec!["ryeos.execute.tool.read/file"]);
        assert_eq!(
            first_uncovered_cap(&carried, &held(&["ryeos.execute.tool.read/*"])),
            None
        );
    }

    #[test]
    fn authored_child_inheriting_broader_parent_caps_is_refused() {
        let body = serde_json::json!({"extends": "directive:base/wide"});
        let mut asked = Vec::new();
        let carried =
            authored_item_carried_caps(&directive_facts(), &extends_steps(), &body, |parent| {
                asked.push(parent.to_string());
                Ok(vec!["ryeos.execute.tool.shell/run".to_string()])
            })
            .unwrap();
        assert_eq!(asked, vec!["directive:base/wide"]);
        assert_eq!(
            first_uncovered_cap(&carried, &held(&["ryeos.execute.tool.read/*"])),
            Some("ryeos.execute.tool.shell/run")
        );
    }

    #[test]
    fn authored_child_with_own_declaration_does_not_resolve_its_parent() {
        let body = serde_json::json!({
            "extends": "directive:base/wide",
            "requires": {"capabilities": {"declared": []}}
        });
        let carried =
            authored_item_carried_caps(&directive_facts(), &extends_steps(), &body, no_parent)
                .unwrap();
        assert!(carried.is_empty());
    }

    #[test]
    fn authored_item_requesting_uncovered_runtime_authority_is_refused() {
        let requires = serde_json::json!({
            "capabilities": {"manifest": {"runtime_authority": {
                "item_authoring": [{"kind": "knowledge", "namespace": "notes/*"}]
            }}}
        });
        let requirements =
            ryeos_bundle::runtime_authority::parse_runtime_requires(&requires).unwrap();
        let requested: Vec<String> =
            ryeos_bundle::runtime_authority::requested_runtime_caps(&requirements, "b")
                .into_iter()
                .collect();
        assert_eq!(requested, vec!["ryeos.author.knowledge.notes/*"]);
        assert_eq!(
            first_uncovered_cap(&requested, &held(&["ryeos.author.knowledge.other/*"])),
            Some("ryeos.author.knowledge.notes/*")
        );
        assert_eq!(
            first_uncovered_cap(&requested, &held(&["ryeos.author.knowledge.*"])),
            None
        );
    }

    #[test]
    fn kind_without_effective_caps_fact_is_unaffected() {
        let body = serde_json::json!({"extends": "knowledge:a/b", "name": "x"});
        let carried = authored_item_carried_caps(
            &serde_json::json!({"extends_field": "extends", "fields": []}),
            &extends_steps(),
            &body,
            no_parent,
        )
        .unwrap();
        assert!(carried.is_empty());
    }

    #[test]
    fn malformed_declared_caps_are_an_error_not_empty() {
        let body = serde_json::json!({
            "requires": {"capabilities": {"declared": "ryeos.execute.tool.x"}}
        });
        assert!(
            authored_item_carried_caps(&directive_facts(), &extends_steps(), &body, no_parent)
                .is_err()
        );
    }

    #[test]
    fn aliased_extends_parent_is_refused() {
        let err = authored_parent_ref("@base", "directive").unwrap_err();
        let refusal = err
            .downcast_ref::<AuthorItemRefusal>()
            .expect("typed refusal");
        assert_eq!(refusal.code(), "author_item_aliased_extends_parent");
        assert!(refusal.to_string().contains("author the canonical ref"));
        assert_eq!(
            authored_parent_ref("base/wide", "directive")
                .unwrap()
                .to_string(),
            "directive:base/wide"
        );
    }

    #[test]
    fn uncovered_cap_refusal_names_cap_ref_thread_and_cure() {
        let refusal = AuthorItemRefusal::AuthoredCapabilityNotCovered {
            capability: "ryeos.execute.tool.x".to_string(),
            item_ref: "directive:a/b".to_string(),
            thread_id: "T-1".to_string(),
        };
        assert_eq!(refusal.code(), "authored_capability_not_covered");
        let message = refusal.to_string();
        for needle in [
            "ryeos.execute.tool.x",
            "directive:a/b",
            "T-1",
            "must hold `ryeos.execute.tool.x`, or remove it from the body",
        ] {
            assert!(message.contains(needle), "{message}");
        }
    }
}
