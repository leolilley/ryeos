//! Unified kind registry — one validated `KindSchema` per kind.
//!
//! Loaded from `*.kind-schema.yaml` files under each bundle root's
//! `.ryeos/node/engine/kinds/`. Kind schemas are node-tier items; there is
//! no project overlay.
//! This is the single source of truth for kind metadata: directory name,
//! default executor, file extensions, parsers, signature envelopes, and
//! daemon resolution pipeline steps.
//!
//! The engine never hardcodes kind names, extension lists, or directory
//! mappings. Adding a new kind = adding a new kind schema YAML.
//!
//! Kind schemas are the bootstrap layer — they define how items are resolved
//! and signed. Therefore kind schema loading uses raw filesystem scanning
//! and a hardcoded signature envelope (`#` prefix). Every kind schema must
//! be signed by a trusted key. Unsigned or tampered schemas are rejected.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::contracts::{
    FieldType, ItemMetadata, PrimType, ResolvedSourceFormat, SignatureEnvelope, ValueShape,
};
use crate::error::EngineError;
use crate::resolution::decl::ResolutionStepDecl;
use crate::trust::TrustStore;

pub mod form;
pub mod launch_trust;
mod loading;

/// Apply extraction rules to a parser-produced `Value`, populating an
/// `ItemMetadata`. Lives in `kind_registry` because the rules ARE part
/// of the kind schema; it's no longer in `metadata.rs` (deleted).
pub fn apply_extraction_rules(
    parsed: &Value,
    rules: &HashMap<String, MetadataRule>,
    file_path: &Path,
    kind_directory: &str,
) -> ItemMetadata {
    let mut metadata = ItemMetadata::default();

    for (field, rule) in rules {
        let result = extract_rule_value(&rule.extractor, parsed, file_path, kind_directory);
        assign_extracted_field(&mut metadata, field, result);
    }

    metadata
}

/// Extract the raw rule value (used by both the metadata builder and
/// the path-anchoring validator).
fn extract_rule_value(
    extractor: &ExtractionRule,
    parsed: &Value,
    file_path: &Path,
    kind_directory: &str,
) -> RuleResult {
    match extractor {
        ExtractionRule::Filename => RuleResult::String(
            file_path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.to_owned()),
        ),
        ExtractionRule::Constant { value } => RuleResult::String(Some(value.clone())),
        ExtractionRule::Path { key } => RuleResult::String(extract_string_from_value(parsed, key)),
        ExtractionRule::PathStringSeq { key } => {
            RuleResult::StringSeq(extract_string_seq_from_value(parsed, key))
        }
        ExtractionRule::PathValue { key } => RuleResult::Value(parsed.get(key).cloned()),
        ExtractionRule::RelativeDir => {
            // Derive from file's parent dir relative to the kind directory.
            // kind_directory is the kind's `directory` field (e.g. "knowledge").
            // file_path is the absolute path to the item file.
            // We walk up from file_path looking for a parent named kind_directory.
            let parent = file_path.parent().unwrap_or(file_path);
            let result = parent
                .ancestors()
                .find_map(|ancestor| {
                    let ancestor_dir_name = ancestor.file_name()?.to_str()?;
                    if ancestor_dir_name == kind_directory {
                        // ancestor is the kind dir, parent is relative to it
                        Some(parent.strip_prefix(ancestor).ok()?)
                    } else {
                        None
                    }
                })
                .map(|relative| {
                    relative
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/")
                });
            RuleResult::String(result)
        }
    }
}

/// Result of a single extraction rule. A rule produces either a
/// scalar string (most metadata fields) or a sequence of strings
/// (e.g. `required_secrets`). Field-name → typed-slot routing is done
/// downstream in `assign_extracted_field`, NOT inside the per-rule
/// arms, so adding a new typed metadata slot doesn't fork the rule
/// dispatcher.
enum RuleResult {
    String(Option<String>),
    StringSeq(Vec<String>),
    /// A raw JSON value extracted verbatim from the parsed document — used for
    /// structured metadata (e.g. a nested `requires:` mapping) that the
    /// scalar/string-seq extractors cannot represent. Always routed to `extra`.
    Value(Option<Value>),
}

/// Route an extracted value into the typed `ItemMetadata` slot named
/// by `field`, or fall back to `extra` for unknown names. Routing
/// rejects a type mismatch (e.g. a `path_string_seq` rule pointed at
/// `version`) by silently dropping the value rather than corrupting
/// the typed slot — boot validation already proves the contract
/// shape, so a runtime mismatch here is a misconfigured kind YAML
/// and the loader sees the missing typed value.
fn assign_extracted_field(metadata: &mut ItemMetadata, field: &str, result: RuleResult) {
    match (field, result) {
        ("executor_id", RuleResult::String(Some(v))) => metadata.executor_id = Some(v),
        // The parser kind schema's `handler:` field is the canonical
        // ref to a HandlerRegistry entry — semantically distinct from
        // the tool/runtime executor-chain `executor_id` slot used by
        // inventory/plan_builder/dispatch. Route it generically into
        // `extra["handler"]`; the parser descriptor loader does its
        // own typed deserialization of the field at parse time.
        ("version", RuleResult::String(Some(v))) => metadata.version = Some(v),
        ("description", RuleResult::String(Some(v))) => metadata.description = Some(v),
        ("category", RuleResult::String(Some(v))) => metadata.category = Some(v),
        ("required_secrets", RuleResult::StringSeq(seq)) => {
            metadata.required_secrets = seq;
        }
        (other, RuleResult::String(Some(v))) => {
            metadata.extra.insert(other.to_string(), Value::String(v));
        }
        (other, RuleResult::StringSeq(seq)) => {
            metadata.extra.insert(
                other.to_string(),
                Value::Array(seq.into_iter().map(Value::String).collect()),
            );
        }
        // Structured values always land in `extra` — no typed slot consumes a
        // raw `Value` today. Absent values are dropped like the scalar case.
        (other, RuleResult::Value(Some(v))) => {
            metadata.extra.insert(other.to_string(), v);
        }
        (_, RuleResult::String(None)) | (_, RuleResult::Value(None)) => {}
    }
}

fn extract_string_seq_from_value(parsed: &Value, key: &str) -> Vec<String> {
    match parsed.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        // Some parser handlers emit scalar strings. Let string-sequence
        // metadata use a compact comma-separated form without requiring
        // every parser to support list literals.
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(String::from)
            .collect(),
        _ => Vec::new(),
    }
}

fn extract_string_from_value(parsed: &Value, key: &str) -> Option<String> {
    let val = parsed.get(key)?;
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// A single extension entry within a `KindSchema`.
///
/// Captures the file extension, its metadata parser, and its
/// signature embedding format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionSpec {
    /// File extension including the dot, e.g. `".py"`, `".md"`
    pub ext: String,
    /// Canonical parser tool ref, e.g.
    /// `"parser:ryeos/core/python/tool-header"`. The boot validator
    /// guarantees this resolves through `ParserRegistry`.
    pub parser: String,
    /// Signature embedding envelope for this file type
    pub signature: SignatureEnvelope,
}

/// A rule for extracting a single metadata field from a parsed document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractionRule {
    /// Extract from the filename (stem, no extension)
    Filename,
    /// A fixed string, not derived from the document or path at all.
    Constant { value: String },
    /// Extract a scalar string from a key path in the parsed document
    Path { key: String },
    /// Extract a `Vec<String>` from a key path in the parsed document.
    PathStringSeq { key: String },
    /// Extract a raw JSON value verbatim from a key path in the parsed
    /// document. Unlike `Path`/`PathStringSeq`, the value keeps its full
    /// structure (mappings, nested sequences) and is routed into
    /// `metadata.extra`. Used for structured item metadata such as the
    /// `requires:` runtime-capability requirements block.
    PathValue { key: String },
    /// Derive the value from the file's parent directory path relative
    /// to the kind directory. For a file at
    /// `.ryeos/knowledge/ryeos/standard/scheduler/scheduler.md` with
    /// kind_directory `"knowledge"`, this produces `"ryeos/standard/scheduler"`.
    /// Files at the root of the kind directory produce `""`.
    /// Incompatible with `key:` and `match:` — the value IS the path.
    RelativeDir,
}

/// Path-anchoring constraint declared on a metadata rule.
///
/// The validator (`validate_metadata_anchoring`) consults this on each
/// rule to enforce that the extracted value matches the file's
/// on-disk location. Closed enum — extending it is a deliberate schema
/// change, never a silent fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchKind {
    /// Extracted value must equal `file_path.file_stem()`.
    Filename,
    /// Extracted value must equal the file's directory components
    /// relative to `<ai_root>/<kind.directory>` joined by `/`. Empty
    /// string when the file lives directly under the kind directory.
    Path,
}

/// One entry in a kind schema's `metadata.rules` mapping.
///
/// `extractor` is what produces the field value from the parsed
/// document. `required` and `match_kind` are the path-anchoring
/// constraints; `apply_extraction_rules` ignores them, but
/// `validate_metadata_anchoring` enforces them at item load time.
///
/// Per-rule attrs live on the schema rather than in Rust so each
/// kind decides which fields are anchored without engine code
/// hardcoding field names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataRule {
    pub extractor: ExtractionRule,
    /// When `true`, the extractor MUST produce a non-empty scalar
    /// (or non-empty string sequence) — absence is a hard failure
    /// from `validate_metadata_anchoring`.
    pub required: bool,
    /// When `Some`, the extracted scalar must equal the on-disk
    /// anchor identified by the variant.
    pub match_kind: Option<MatchKind>,
}

/// Failure produced by the path-anchoring validator. The validator
/// stops at the first violation it finds — the engine does NOT carry
/// a vector of issues. One violation is the failure.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum MetadataAnchoringError {
    /// `required: true` rule found no value in the parsed document
    /// (or filename rule had a non-UTF-8 stem).
    #[error(
        "required metadata field `{field}` missing on `{}`",
        file.display()
    )]
    MissingRequired { file: PathBuf, field: String },

    /// `match: filename` rule produced a value that disagrees with
    /// the file stem.
    #[error(
        "metadata field `{field}` does not match filename: \
         metadata says `{metadata_value}` but filename is `{filename}` (`{}`)",
        file.display()
    )]
    FilenameMismatch {
        file: PathBuf,
        field: String,
        metadata_value: String,
        filename: String,
    },

    /// `match: path` rule produced a value that disagrees with the
    /// path-relative-to-kind-directory.
    #[error(
        "metadata field `{field}` does not match path: \
         metadata says `{metadata_value}` but file is in `{path_value}` (`{}`)",
        file.display()
    )]
    PathMismatch {
        file: PathBuf,
        field: String,
        metadata_value: String,
        path_value: String,
    },

    /// File path is not under `<ai_root>/<kind_directory>`. Should
    /// never happen for items resolved through the engine's normal
    /// resolution paths — surfaces here only if the validator is
    /// invoked with a malformed `(ai_root, kind_directory, file_path)`
    /// triple.
    #[error(
        "file `{}` is not under expected kind directory `{}`",
        file.display(),
        expected_base.display()
    )]
    OutsideKindDirectory {
        file: PathBuf,
        expected_base: PathBuf,
    },
}

/// Run the path-anchoring validator for one item.
///
/// Iterates `rules` and enforces the per-rule `required` and
/// `match_kind` attrs declared on the kind schema. The engine does NOT
/// hardcode which fields are required or anchored; that is entirely
/// data-driven.
///
/// `kind_directory` is the kind's `.ryeos/` subdirectory (e.g. `tools`,
/// `directives`). `ai_root` is the `.ryeos/` directory under which the
/// file lives — the one the resolver picked the file out of (project,
/// user, or a system bundle). `file_path` is the absolute path to the
/// item.
///
/// Returns the FIRST violation encountered (stable rule ordering by
/// field name) — fail-loud, no aggregation.
pub fn validate_metadata_anchoring(
    parsed: &Value,
    rules: &HashMap<String, MetadataRule>,
    kind_directory: &str,
    ai_root: &Path,
    file_path: &Path,
) -> Result<(), MetadataAnchoringError> {
    // Stable iteration order so the first-failure error is deterministic.
    let mut field_names: Vec<&String> = rules.keys().collect();
    field_names.sort();

    for field in field_names {
        let rule = &rules[field];
        let result = extract_rule_value(&rule.extractor, parsed, file_path, kind_directory);

        // Required check: extractor must produce a value. An empty
        // string IS a value (it's the legal path-component for items
        // at the root of the kind directory) — only `None` and empty
        // seq count as missing.
        if rule.required {
            let present = match &result {
                RuleResult::String(s) => s.is_some(),
                RuleResult::StringSeq(seq) => !seq.is_empty(),
                RuleResult::Value(v) => v.is_some(),
            };
            if !present {
                return Err(MetadataAnchoringError::MissingRequired {
                    file: file_path.to_path_buf(),
                    field: field.clone(),
                });
            }
        }

        // Match check: applies to scalar string rules only. Seq rules
        // can't be anchored to filename/path; the schema parser
        // rejects that combination at load time.
        if let Some(match_kind) = rule.match_kind {
            let metadata_value = match &result {
                RuleResult::String(Some(s)) => s.clone(),
                RuleResult::String(None) => {
                    // Not present and not required → nothing to compare
                    if !rule.required {
                        continue;
                    }
                    // required + missing was already returned above
                    unreachable!("missing-required handled above");
                }
                RuleResult::StringSeq(_) => {
                    // Schema parser rejects seq+match — defensive skip.
                    continue;
                }
                RuleResult::Value(_) => {
                    // Schema parser rejects value+match — defensive skip.
                    continue;
                }
            };

            match match_kind {
                MatchKind::Filename => {
                    let filename = file_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string();
                    if metadata_value != filename {
                        return Err(MetadataAnchoringError::FilenameMismatch {
                            file: file_path.to_path_buf(),
                            field: field.clone(),
                            metadata_value,
                            filename,
                        });
                    }
                }
                MatchKind::Path => {
                    let expected_base = ai_root.join(kind_directory);
                    let parent = file_path.parent().unwrap_or(file_path);
                    let relative = match parent.strip_prefix(&expected_base) {
                        Ok(r) => r,
                        Err(_) => {
                            return Err(MetadataAnchoringError::OutsideKindDirectory {
                                file: file_path.to_path_buf(),
                                expected_base,
                            });
                        }
                    };
                    let path_value = relative
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/");
                    if metadata_value != path_value {
                        return Err(MetadataAnchoringError::PathMismatch {
                            file: file_path.to_path_buf(),
                            field: field.clone(),
                            metadata_value,
                            path_value,
                        });
                    }
                }
            }
        }
    }

    Ok(())
}

/// Runtime-handler configuration for a kind. Declares which top-level
/// YAML blocks on items of this kind are claimed by which runtime
/// handler (`runtime.handlers`), and which keys the engine
/// deliberately ignores during runtime-block dispatch
/// (`runtime.ignored_keys`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeHandlerDecl {
    /// Handler key — must match a `RuntimeHandler::key()` string
    /// registered in the `RuntimeHandlerRegistry`.
    #[serde(rename = "type")]
    pub type_: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSpec {
    #[serde(default)]
    pub handlers: Vec<RuntimeHandlerDecl>,
    /// Top-level keys present on items that are deliberately not
    /// runtime blocks (metadata, header fields, etc.). Engine skips
    /// these during runtime-handler dispatch.
    #[serde(default)]
    pub ignored_keys: Vec<String>,
}

impl RuntimeSpec {
    /// The first top-level key of an item that is neither one of this kind's
    /// `ignored_keys` nor claimed by one of its declared handlers. The
    /// compiler refuses such a key when it builds a plan, and a bundle
    /// refuses the item when it loads; both ask here, so a key the kind does
    /// not name is judged by the kind's own lists and nothing else.
    pub fn unclaimed_key<'a>(
        &self,
        item: &'a serde_json::Map<String, serde_json::Value>,
    ) -> Option<&'a str> {
        item.keys().map(String::as_str).find(|key| {
            !self.ignored_keys.iter().any(|ignored| ignored == key)
                && !self.handlers.iter().any(|decl| decl.type_ == *key)
        })
    }
}

/// Signed selection of the protocol for a subprocess terminator.
///
/// The static string form preserves the existing descriptor wire shape. The
/// selected form is kind-neutral: any executable kind may name a composed
/// value path and a closed allowlist of signed protocol refs. Engine code
/// resolves the data but never assigns kind- or product-specific meaning to
/// the selected protocol.
///
/// A selected declaration may also name a second composed path holding a
/// list of admissible protocol refs. An item then states its protocol either
/// as the single value at `from_composed` or as the list at `from_composed_set`,
/// never both; with a list the running node picks the one protocol whose
/// declared holding it meets.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum SubprocessProtocolDecl {
    Static(String),
    Selected {
        from_composed: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_composed_set: Option<Vec<String>>,
        allowed: Vec<String>,
    },
}

/// Most protocols one item may list as admissible.
const MAX_PROTOCOL_CANDIDATES: usize = 8;

fn composed_path<'a>(composed: &'a Value, path: &[String]) -> Option<&'a Value> {
    let mut value = composed;
    for part in path {
        value = value.get(part)?;
    }
    Some(value)
}

impl SubprocessProtocolDecl {
    pub fn validate(&self) -> Result<(), String> {
        let valid_ref = |value: &str| {
            !value.is_empty()
                && value.len() <= 256
                && value.trim() == value
                && value.starts_with("protocol:")
                && !value.chars().any(char::is_control)
        };
        match self {
            Self::Static(protocol_ref) => {
                if !valid_ref(protocol_ref) {
                    return Err("static subprocess protocol ref is not canonical".to_owned());
                }
            }
            Self::Selected {
                from_composed,
                from_composed_set,
                allowed,
            } => {
                let bad_path = |path: &[String]| {
                    path.is_empty()
                        || path.len() > 16
                        || path
                            .iter()
                            .any(|part| part.trim().is_empty() || part.contains('.'))
                };
                if bad_path(from_composed.as_slice())
                    || from_composed_set
                        .as_deref()
                        .is_some_and(|path| bad_path(path) || path == from_composed.as_slice())
                    || allowed.is_empty()
                    || allowed.len() > 32
                    || allowed.iter().any(|value| !valid_ref(value))
                    || allowed
                        .iter()
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        != allowed.len()
                {
                    return Err(
                        "selected subprocess protocol declaration is not canonical and bounded"
                            .to_owned(),
                    );
                }
            }
        }
        Ok(())
    }

    /// Protocol refs that must be present for the kind schema to boot. Selected
    /// allowlists may name protocols supplied by optional bundles; the exact
    /// selected ref is required and verified when an item is admitted.
    pub fn boot_required_refs(&self) -> &[String] {
        match self {
            Self::Static(protocol_ref) => std::slice::from_ref(protocol_ref),
            Self::Selected { .. } => &[],
        }
    }

    pub fn static_ref(&self) -> Option<&str> {
        match self {
            Self::Static(protocol_ref) => Some(protocol_ref),
            Self::Selected { .. } => None,
        }
    }

    /// The single protocol an item states as a scalar. An item that lists
    /// several admissible protocols has no single protocol to resolve; it goes
    /// through `candidates` and a node selection instead.
    pub fn resolve(&self, composed: &Value) -> Result<String, String> {
        self.validate()?;
        match self {
            Self::Static(protocol_ref) => Ok(protocol_ref.clone()),
            Self::Selected {
                from_composed,
                from_composed_set,
                allowed,
            } => {
                if let Some(path) = from_composed_set
                    && composed_path(composed, path).is_some()
                {
                    return Err(format!(
                        "subprocess protocol `{}` lists several admissible protocols; it cannot be resolved to one without node selection",
                        path.join(".")
                    ));
                }
                let mut selected = composed;
                for part in from_composed {
                    selected = selected.get(part).ok_or_else(|| {
                        format!(
                            "subprocess protocol selector `{}` is absent",
                            from_composed.join(".")
                        )
                    })?;
                }
                let selected = selected.as_str().ok_or_else(|| {
                    format!(
                        "subprocess protocol selector `{}` must be a string",
                        from_composed.join(".")
                    )
                })?;
                if !allowed.iter().any(|candidate| candidate == selected) {
                    return Err(format!(
                        "subprocess protocol `{selected}` is not in the signed selector allowlist"
                    ));
                }
                Ok(selected.to_owned())
            }
        }
    }

    /// Whether the item states its protocols as a list. Only a selected
    /// declaration with a list path can; a static one never does.
    pub fn selects_from_set(&self, composed: &Value) -> bool {
        match self {
            Self::Static(_) => false,
            Self::Selected {
                from_composed_set, ..
            } => from_composed_set
                .as_deref()
                .is_some_and(|path| composed_path(composed, path).is_some()),
        }
    }

    /// Every protocol ref the item admits: the one scalar value, or each entry
    /// of the list. Exactly one of the two forms must be present; each ref must
    /// be in the signed allowlist, and a list is non-empty, bounded and free of
    /// duplicates.
    pub fn candidates(&self, composed: &Value) -> Result<Vec<String>, String> {
        self.validate()?;
        let Self::Selected {
            from_composed,
            from_composed_set,
            allowed,
        } = self
        else {
            return self
                .resolve(composed)
                .map(|protocol_ref| vec![protocol_ref]);
        };
        let Some(set_path) = from_composed_set else {
            return self
                .resolve(composed)
                .map(|protocol_ref| vec![protocol_ref]);
        };
        let scalar = composed_path(composed, from_composed);
        let list = composed_path(composed, set_path);
        let list = match (scalar, list) {
            (Some(_), Some(_)) => {
                return Err(format!(
                    "subprocess protocol must be declared by exactly one of `{}` and `{}`, found both",
                    from_composed.join("."),
                    set_path.join(".")
                ));
            }
            (None, None) => {
                return Err(format!(
                    "subprocess protocol must be declared by exactly one of `{}` and `{}`, found neither",
                    from_composed.join("."),
                    set_path.join(".")
                ));
            }
            (Some(_), None) => {
                return self
                    .resolve(composed)
                    .map(|protocol_ref| vec![protocol_ref]);
            }
            (None, Some(list)) => list,
        };
        let entries = list.as_array().ok_or_else(|| {
            format!(
                "subprocess protocol list `{}` must be a sequence",
                set_path.join(".")
            )
        })?;
        if entries.is_empty() || entries.len() > MAX_PROTOCOL_CANDIDATES {
            return Err(format!(
                "subprocess protocol list `{}` must hold between 1 and {MAX_PROTOCOL_CANDIDATES} entries",
                set_path.join(".")
            ));
        }
        let mut refs: Vec<String> = Vec::with_capacity(entries.len());
        for entry in entries {
            let protocol_ref = entry.as_str().ok_or_else(|| {
                format!(
                    "subprocess protocol list `{}` must hold only strings",
                    set_path.join(".")
                )
            })?;
            if !allowed.iter().any(|candidate| candidate == protocol_ref) {
                return Err(format!(
                    "subprocess protocol `{protocol_ref}` is not in the signed selector allowlist"
                ));
            }
            if refs.iter().any(|existing| existing == protocol_ref) {
                return Err(format!(
                    "subprocess protocol list `{}` names `{protocol_ref}` more than once",
                    set_path.join(".")
                ));
            }
            refs.push(protocol_ref.to_owned());
        }
        Ok(refs)
    }
}

/// How a kind terminates dispatch. Two variants only — `InProcess` for
/// daemon-owned Rust handlers, `Subprocess` for everything that spawns a
/// child binary. The child's envelope shape is determined by a signed protocol
/// selection resolved through the `ProtocolRegistry`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TerminatorDecl {
    /// Daemon calls a registered Rust fn in a named registry.
    InProcess {
        registry: InProcessRegistryKind,
        /// Closed, signed claims about terminal mechanics implemented by this
        /// dispatch path. These are capabilities of the terminator, not of an
        /// item kind or provider.
        #[serde(default)]
        capabilities: InProcessTerminatorCapabilities,
    },
    /// Daemon spawns a child binary; envelope shape comes from the
    /// referenced protocol descriptor.
    Subprocess {
        /// Static canonical ref or a composed path plus signed allowlist.
        #[serde(rename = "protocol")]
        protocol: SubprocessProtocolDecl,
    },
}

/// Mechanics an in-process terminator promises to enforce. New registry
/// implementations must explicitly implement and advertise each capability;
/// omission is fail-closed.
#[derive(
    Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq, Hash,
)]
#[serde(deny_unknown_fields)]
pub struct InProcessTerminatorCapabilities {
    /// The terminator returns the live result to the caller while projecting
    /// the frozen result-retention policy into its durable terminal.
    #[serde(default)]
    pub durable_result_projection: bool,
}

/// Closed enum of named in-process handler registries. Single variant in V5.3
/// — additional registries (parsers, composers) are deferred per
/// .ryeos/knowledge/ryeos/future/resolution-pipeline-advanced.md.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InProcessRegistryKind {
    Services,
}

/// Mechanism by which a non-terminating, non-aliased kind delegates
/// dispatch to another item. Closed enum — adding a new variant is a
/// real architectural change. Currently the only mechanism is
/// `runtime_registry`: ask `RuntimeRegistry::lookup_for(serves_kind)`
/// for the default runtime serving this kind, then continue the
/// dispatch loop on the returned canonical ref.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(tag = "via", rename_all = "snake_case", deny_unknown_fields)]
pub enum DelegationVia {
    /// Look the next hop up in the runtime registry by `serves_kind`
    /// (defaulting to this schema's own kind name when omitted on the
    /// schema).
    RuntimeRegistry {
        /// Override the kind key used for the registry lookup. When
        /// `None`, the dispatcher uses the schema's own kind. Allows a
        /// schema to delegate "as if it were another kind" without
        /// being one — rarely needed but explicit.
        #[serde(default)]
        serves_kind: Option<String>,
    },
}

/// Explicit delegation declaration on a kind schema. When present,
/// the dispatch loop is allowed to perform a non-terminating,
/// non-aliased hop via the declared mechanism. Absence means the
/// dispatcher will NEVER consult the runtime registry on behalf of
/// this kind — silent fallback is gone.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DelegationSpec {
    pub via: DelegationVia,
}

// ── Method surface types ─────────────────────────────────────────────

/// The dispatch route shared by every method on a kind. Closed enum —
/// today the only route is the runtime registry (spawn the kind's
/// runtime via lillux::run). Lives at `execution.method_dispatch.via`
/// rather than per-method, since all methods of a kind share one route.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MethodDispatchVia {
    /// Methods are dispatched by spawning the kind's runtime via lillux::run.
    /// Deserializes from the bare string `runtime_registry` at
    /// `execution.method_dispatch.via` (a named field holding this unit enum,
    /// so it must be a plain string-valued enum, not internally tagged).
    RuntimeRegistry,
}

/// Kind-level method dispatch declaration: the route shared by all
/// methods plus the default method invoked when a request omits one.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MethodDispatchDecl {
    pub via: MethodDispatchVia,
    /// Signed wire contract used when the selected runtime is spawned for a
    /// method call. This is distinct from the runtime kind's normal launch
    /// protocol because method runtimes consume `MethodCallEnvelope`.
    pub protocol: String,
    /// Method invoked when a request carries no explicit `call.method`.
    ///
    /// Optional by design: a schema may omit it, in which case every
    /// request to the kind MUST name a method and a request without one is
    /// rejected at dispatch (`SchemaMisconfigured`). When present it is
    /// validated at load time to name a declared method.
    #[serde(default)]
    pub default: Option<String>,
}

/// Type declaration for a single method argument.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgDecl {
    #[serde(rename = "type")]
    pub ty: ArgType,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub default: Option<serde_json::Value>,
    #[serde(default, rename = "enum")]
    pub enum_values: Option<Vec<String>>,
    #[serde(default)]
    pub min: Option<i64>,
    #[serde(default)]
    pub items: Option<Box<ArgDecl>>,
}

/// Scalar types accepted in method argument declarations.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgType {
    String,
    Integer,
    Boolean,
    Array,
    Object,
}

impl PartialEq for ArgType {
    fn eq(&self, other: &Self) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }
}
impl Eq for ArgType {}

/// What item set a method operates over. The daemon uses this to decide
/// whether to project a single resolved item (extends chain + references)
/// or the whole verified corpus of the kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MethodScope {
    /// Operate on the single resolved item (the requested ref's extends
    /// chain + references). The default — most methods are single-root.
    #[default]
    SingleRoot,
    /// Operate over every verified item of the kind across resolution
    /// roots (e.g. knowledge `query`/`graph`/`validate`). The requested
    /// ref authorizes/routes the call but does not bound the corpus.
    Corpus,
}

/// Runtime/operator config snapshot required by a single method invocation.
/// The daemon resolves `path` through the config loader and places the result
/// in the method envelope under the declaration map key.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MethodRuntimeConfigRequirement {
    pub path: String,
}

/// A single method declared on a kind's execution schema. Methods are
/// keyed by name in `execution.methods`, so the name lives on the map
/// key, not here.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MethodDecl {
    #[serde(default)]
    pub scope: MethodScope,
    #[serde(default)]
    pub args: BTreeMap<String, ArgDecl>,
    #[serde(default)]
    pub runtime_config: BTreeMap<String, MethodRuntimeConfigRequirement>,
}

// ── Launch augmentation types ────────────────────────────────────────

/// Signed execution-elision contract for a private augmentation method.
///
/// This declaration belongs to the target kind that implements the method,
/// never to a consumer that happens to call it. A cache hit omits the child
/// execution entirely, so the implementation owner must explicitly promise
/// referential transparency and absence of per-invocation side effects.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AugmentationMethodCacheContract {
    /// The complete method execution may be omitted when the daemon has a
    /// projection under the exact content-addressed authority key. The target
    /// promises that output is a pure function of that key and that execution
    /// performs no callbacks, writes, accounting, audit, identity allocation,
    /// or other per-invocation side effects.
    ContentAddressed,
}

/// Target-owned declaration for a private method used only by a daemon launch
/// augmentation. These methods are intentionally separate from `methods`:
/// they are not generically dispatchable.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AugmentationMethodDecl {
    /// Required target-owned authority to omit an otherwise-real execution.
    pub execution_cache: AugmentationMethodCacheContract,
    /// Runtime/node config snapshots required by this private method.
    #[serde(default)]
    pub runtime_config: BTreeMap<String, MethodRuntimeConfigRequirement>,
}

/// Schema-declared launch augmentations. Engine parses these as opaque
/// data; daemon interprets each variant between resolution and parent
/// runtime spawn. Order matters — augmentations run in declared order.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
pub enum LaunchAugmentationDecl {
    /// Compose context positions by dispatching a multi-root compose
    /// handler on `target_kind`'s runtime as a child thread of the parent
    /// launch. Daemon owns interpretation entirely; this target need not be
    /// listed among the kind's generically dispatchable schema methods.
    ComposeContextPositions {
        /// Which kind handles composition. Daemon's interpreter uses
        /// this for prefix validation and runtime lookup.
        target_kind: String,
        /// Runtime handler method name to dispatch. Required so the schema,
        /// rather than daemon defaults, owns the private method selection.
        target_method: String,
        /// Derived field on the consumer kind's KindComposedView
        /// holding the position → refs map.
        #[serde(default = "default_source_derived")]
        source_derived: String,
        /// Derived field where rendered strings will be written.
        #[serde(default = "default_output_derived")]
        output_derived: String,
        /// Derived field where per-position composition metadata is
        /// written.
        #[serde(default = "default_meta_output_derived")]
        meta_output_derived: String,
        /// Per-position token budget. Defaults applied by daemon
        /// interpreter when missing.
        #[serde(default)]
        per_position_budget: BTreeMap<String, usize>,
    },
}

fn default_source_derived() -> String {
    "composed_context".to_string()
}
fn default_output_derived() -> String {
    "rendered_contexts".to_string()
}
fn default_meta_output_derived() -> String {
    "rendered_contexts_meta".to_string()
}

/// Whether a thread kind's threads appear in listings.
#[derive(Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ThreadListing {
    /// Listed like any thread, then judged row by row.
    #[default]
    Listed,
    /// Left out of listings; read by exact id.
    ExactIdOnly,
}

/// Thread-profile declaration inside a kind schema's `execution` block.
///
/// Defines the thread kind name used in thread records AND the lifecycle
/// flags that govern interrupt/continuation behaviour. One source of truth
/// — the thread-kind profile map is built from these declarations at boot,
/// eliminating the need for hardcoded Rust profile entries.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ThreadProfileDecl {
    /// Thread kind name (e.g. `"directive_run"`, `"tool_run"`).
    /// Used as the `kind` field on thread records.
    pub name: String,
    /// Whether this thread kind can be the root of an `/execute` request.
    #[serde(default = "default_true")]
    pub root_executable: bool,
    /// Whether the thread can be interrupted mid-execution.
    #[serde(default)]
    pub supports_interrupt: bool,
    /// Whether the thread supports continuation (successor threads).
    #[serde(default)]
    pub supports_continuation: bool,
    /// Whether an OPERATOR follow-up (`threads.input`) can continue this thread.
    /// A conversation-shaped kind (directive) chain-folds operator input; a
    /// checkpoint-resumed kind (graph) self-continues by MACHINE only and refuses
    /// operator follow-up. Independent of `supports_continuation`: a graph has
    /// machine continuation but no operator follow-up. Defaults `true`, so only
    /// machine-only kinds opt out.
    #[serde(default = "default_true")]
    pub supports_operator_followup: bool,
    /// Whether each thread's interrupt, follow-up and decline acts are the
    /// ones its item signed and the launch sealed, rather than this kind's
    /// constants. A kind that declares it reads them per thread.
    #[serde(default)]
    pub acts_from_item: bool,
    /// Whether terminal chains of this kind retire through a fenced
    /// retained-evidence manifest instead of immediate removal. Defaults
    /// `false`; only a kind that declares it is fenced.
    #[serde(default)]
    pub retirement_fence: bool,
    /// Whether threads of this kind appear in listings. Defaults to
    /// `listed`; a kind that declares `exact_id_only` is left out of every
    /// listing and stays readable by its exact id. Listing data only: no
    /// read is refused because of it.
    #[serde(default)]
    pub listing: ThreadListing,
}

fn default_true() -> bool {
    true
}

/// Kind-declared source for an authored thread-history policy.
///
/// The path is evaluated against the daemon-composed effective item, never
/// against `ItemMetadata::extra` or a re-read source file. Kinds opt in by
/// declaring this block; the resolver remains entirely kind/ref agnostic.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ThreadHistoryPolicyDecl {
    /// Top-level object key in the final composed item. Example: `history`.
    ///
    /// The declaration deliberately names one atomic field rather than a
    /// generic path language: an opted-in kind either inherits or replaces
    /// the complete history mapping.
    pub composed_path: String,
}

/// Kind-declared source for the durable representation of a successful
/// execution result. The engine resolves the named scalar from the verified
/// composed item; executors consume only the resulting closed policy.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ThreadResultPolicyDecl {
    pub composed_path: String,
}

/// Signed, kind-owned hook admission contract.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionHooksDecl {
    pub authored_path: Vec<String>,
    pub plan_derived: String,
    pub events: BTreeMap<String, crate::hooks::HookEventContract>,
}

/// Signed, kind-owned external-content admission contract.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindExternalContentDecl {
    /// Reserved derived slot populated only by launch-time realization.
    pub realization_derived: String,
    /// Signed source classes this kind permits its items to declare. Most
    /// select named file roots; `bundle_binary:own` selects only a binary in
    /// the declaring Bundle's verified executor manifest.
    pub allowed_roots: Vec<String>,
    /// Target namespaces admitted by this signed kind. Unlike named source
    /// roots, these control where verified content appears in the sandbox.
    pub allowed_mount_roots: Vec<crate::external_content::ExternalContentMountRoot>,
    /// Kind-local ceiling, additionally bounded by the substrate maximum.
    pub max_declarations: usize,
    /// Grant to pin large-tier realizations. Absent means refused: an item
    /// of this kind cannot bind a large-content manifest at all. The grant
    /// is signed schema data — the tier's permission never lives in code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub large_content: Option<KindLargeContentGrant>,
}

/// Kind-local terms for the large-content grant.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindLargeContentGrant {
    /// Per-launch ceiling across this kind's large realizations; bounded by
    /// (and defaulting to) the tier maximum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_total_bytes: Option<u64>,
}

/// Content admission owned by an item kind independently of whether that kind
/// is executable. This lets signed data items contribute exact content only
/// when a separate runtime selects them, without inventing a dispatch path for
/// the data kind.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindContentSchema {
    pub external_content: KindExternalContentDecl,
}

/// Signed, kind-owned ceiling for executable source adjacent to an item.
/// The declaration grants no filesystem authority by itself: launch admission
/// intersects it with the exact item root and, for direct tools, the executor
/// chain's independently signed loader policy.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionSourceClosureDecl {
    pub derived: String,
    pub location: SourceClosureLocationDecl,
    pub testimony: SourceClosureTestimonyDecl,
    pub max_files: usize,
    pub max_total_bytes: u64,
    pub max_file_bytes: u64,
    pub max_depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SourceClosureLocationDecl {
    ItemNamespace,
    OwnerRelativeSource { path: Vec<String> },
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SourceClosureTestimonyDecl {
    OwnerSignedFiles,
    OwnerSignedDigest,
}

/// Optional signed semantic validator for the complete effective value.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveValidatorDecl {
    pub handler: String,
    #[serde(default)]
    pub config: Value,
}

/// A fixed durable-effect declaration a kind makes for every subject it owns,
/// instead of reading an authored field.
///
/// `none` is the preflight-only declaration "no direct tool-call effect of its
/// own". It says nothing about effects performed by anything the subject later
/// dispatches (each dispatched tool is judged against its own declaration) or
/// by a model call a launch seals (judged at launch by the sealed external
/// effect authority against the ceiling). It is never written into a capsule
/// or receipt, which carry only `recorded` or `sealed`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum EffectClassConstant {
    #[serde(rename = "none")]
    NoDirectEffect,
    Recorded,
    Sealed,
    Live,
}

impl EffectClassConstant {
    /// The class label an admitting list names, or `None` for `none`, which
    /// is not a class.
    pub fn label(self) -> Option<&'static str> {
        match self {
            Self::NoDirectEffect => None,
            Self::Recorded => Some("recorded"),
            Self::Sealed => Some("sealed"),
            Self::Live => Some("live"),
        }
    }
}

/// Where a kind's durable-effect ceiling comes from: an authored field of the
/// composed subject, or a fixed value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectClassSource {
    Path(Vec<String>),
    Constant(EffectClassConstant),
}

/// Signed mechanical projection of a subject's durable-effect ceiling.
/// The path is kind-owned; generic dispatch code reads only the projected
/// class vocabulary and never names the authored field. A declaration is
/// either a `path` or a `constant`, never both and never neither; either
/// mistake refuses the kind schema at load.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "EffectClassCeilingWire", into = "EffectClassCeilingWire")]
pub struct EffectClassCeilingDecl {
    pub source: EffectClassSource,
    /// The highest class this kind admits on the authored field alone. A
    /// subject that projects above it keeps its authored ceiling, but a
    /// request for a class above this cap is refused
    /// (`durable_effect_sealed_unqualified`) until qualification evidence for
    /// the subject exists. Absent, the projected class is admitted as is.
    /// Only a `path` declaration can carry it.
    pub unproven_max: Option<ryeos_effect_contract::EffectClass>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EffectClassCeilingWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    constant: Option<EffectClassConstant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unproven_max: Option<ryeos_effect_contract::EffectClass>,
}

impl TryFrom<EffectClassCeilingWire> for EffectClassCeilingDecl {
    type Error = String;

    fn try_from(wire: EffectClassCeilingWire) -> Result<Self, String> {
        let source = match (wire.path, wire.constant) {
            (Some(path), None) => EffectClassSource::Path(path),
            (None, Some(constant)) => {
                if wire.unproven_max.is_some() {
                    return Err("`unproven_max` applies only to a `path` declaration".to_owned());
                }
                EffectClassSource::Constant(constant)
            }
            (Some(_), Some(_)) => {
                return Err("`path` and `constant` are mutually exclusive".to_owned());
            }
            (None, None) => return Err("declares neither `path` nor `constant`".to_owned()),
        };
        Ok(Self {
            source,
            unproven_max: wire.unproven_max,
        })
    }
}

impl From<EffectClassCeilingDecl> for EffectClassCeilingWire {
    fn from(decl: EffectClassCeilingDecl) -> Self {
        let (path, constant) = match decl.source {
            EffectClassSource::Path(path) => (Some(path), None),
            EffectClassSource::Constant(constant) => (None, Some(constant)),
        };
        Self {
            path,
            constant,
            unproven_max: decl.unproven_max,
        }
    }
}

/// A subject's durable-effect ceiling as the kind projects it. Preflight-only:
/// it is never persisted, hashed or sealed, and `Class` is the only form that
/// reaches the capsule/receipt vocabulary.
///
/// `Undeclared` (no declaration on the kind, or the declared path absent on
/// the item) and a declared `Live` are different facts that act alike for an
/// inline call and differ under a thread ceiling, which refuses the former.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProjectedEffectClass {
    #[default]
    Undeclared,
    NoDirectEffect,
    Class(ryeos_effect_contract::EffectClass),
    Live,
}

impl ProjectedEffectClass {
    /// The durable class a capsule or receipt may name for this subject.
    pub fn durable_class(self) -> Option<ryeos_effect_contract::EffectClass> {
        match self {
            Self::Class(class) => Some(class),
            Self::Undeclared | Self::NoDirectEffect | Self::Live => None,
        }
    }
}

/// Workspace relationship selected by an exact signed child definition.
///
/// This is deliberately independent of durable-effect and network classes:
/// neither whether a result is replayable nor whether a subprocess may use the
/// network proves how it may observe or mutate its parent's live workspace.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceAccess {
    ImmutableCurrentGeneration,
    SharedExclusive,
}

/// A fixed workspace declaration a kind makes for every subject it owns.
/// `none` means "no direct workspace use of its own", nothing wider: whatever
/// the subject dispatches is judged against that target's own declaration.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum WorkspaceAccessConstant {
    #[serde(rename = "none")]
    NoDirect,
}

/// Where a kind's workspace access comes from: an authored field of the
/// composed subject, or a fixed value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceAccessSource {
    Path(Vec<String>),
    Constant(WorkspaceAccessConstant),
}

/// Kind-owned mechanical projection of [`WorkspaceAccess`]. The engine never
/// names a tool, provider, worker, or authored field directly. A declaration
/// is either a `path` or a `constant`, never both and never neither.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "WorkspaceAccessWire", into = "WorkspaceAccessWire")]
pub struct WorkspaceAccessDecl {
    pub source: WorkspaceAccessSource,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceAccessWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    constant: Option<WorkspaceAccessConstant>,
}

impl TryFrom<WorkspaceAccessWire> for WorkspaceAccessDecl {
    type Error = String;

    fn try_from(wire: WorkspaceAccessWire) -> Result<Self, String> {
        let source = match (wire.path, wire.constant) {
            (Some(path), None) => WorkspaceAccessSource::Path(path),
            (None, Some(constant)) => WorkspaceAccessSource::Constant(constant),
            (Some(_), Some(_)) => {
                return Err("`path` and `constant` are mutually exclusive".to_owned());
            }
            (None, None) => return Err("declares neither `path` nor `constant`".to_owned()),
        };
        Ok(Self { source })
    }
}

impl From<WorkspaceAccessDecl> for WorkspaceAccessWire {
    fn from(decl: WorkspaceAccessDecl) -> Self {
        let (path, constant) = match decl.source {
            WorkspaceAccessSource::Path(path) => (Some(path), None),
            WorkspaceAccessSource::Constant(constant) => (None, Some(constant)),
        };
        Self { path, constant }
    }
}

/// A subject's workspace relationship as the kind projects it. Preflight-only.
/// `Undeclared` is deny-all for workload-delegated access and is refused under
/// a thread ceiling; `NoDirect` is a declared absence of direct workspace use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProjectedWorkspaceAccess {
    #[default]
    Undeclared,
    NoDirect,
    Access(WorkspaceAccess),
}

/// Signed mechanical projection of whether a subject declares the
/// pinned-snapshot project source, the one value `pinned_snapshot` at `path`.
/// Generic dispatch follows only this kind-owned path; it never names a tool,
/// worker, or authored field directly. Absence of the declaration or of the
/// field means the subject does not declare it.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushedHeadDeclarationDecl {
    pub path: Vec<String>,
}

/// The only value a subject may author at a pushed-head declaration path.
pub const PINNED_SNAPSHOT_PROJECT_LANE: &str = "pinned_snapshot";

/// Signed mechanical projection of a subject's per-execution network ceiling.
/// Generic plan compilation follows only this kind-owned composed-value path;
/// it never names a tool, worker, provider, or authored field directly.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkAuthorityCeilingDecl {
    pub path: Vec<String>,
    /// Deliberate result when the composed subject omits `path`. This is
    /// authored in the kind schema so omission can never become a Rust
    /// fallback that silently grants node-policy networking.
    pub default: crate::isolation::IsolationNetworkAuthorityCeiling,
}

/// Signed mechanical projection of the subject's filesystem ceiling. The
/// authored default belongs to the registered kind, just like networking;
/// dispatch must never infer filesystem authority from an executable name.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemAuthorityCeilingDecl {
    pub path: Vec<String>,
    pub default: crate::isolation::IsolationFilesystemAuthorityCeiling,
}

/// Signed projection of an item's declared host authority.
///
/// An item that authors `host_authority: required` at `path` asks to run on
/// the host, unconfined, as the daemon user. Declaring it grants nothing: the
/// node's isolation lane must offer host-direct execution, the operator must
/// have granted that exact item in the `host_access` node-policy section, and
/// the caller must be the configured local operator. The remaining fields are
/// the projections that cannot be true for such a process; an item combining
/// them with host authority is refused when the posture is projected.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostAuthorityDecl {
    pub path: Vec<String>,
    /// Composed paths whose presence contradicts host-direct execution.
    pub incompatible: Vec<Vec<String>>,
    /// Effect classes admitted with host authority, read through the kind's
    /// effect-class projection. An absent effect class is live.
    pub admitted_effects: Vec<String>,
    /// Subprocess protocols admitted with host authority.
    pub admitted_protocols: Vec<String>,
    /// Thread profiles whose threads may launch a host-authority item as a
    /// `graph_child` origin. Every other parent is a delegation and refused.
    pub graph_parent_profiles: Vec<String>,
}

impl HostAuthorityDecl {
    fn validate(&self, display: &str) -> Result<(), EngineError> {
        let canonical = |path: &[String]| {
            !path.is_empty()
                && path.iter().all(|segment| {
                    !segment.trim().is_empty()
                        && segment.trim() == segment
                        && !segment.contains('.')
                })
        };
        if !canonical(&self.path) || !self.incompatible.iter().all(|path| canonical(path)) {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: execution.host_authority paths must contain canonical non-empty segments"
                ),
            });
        }
        if self.admitted_effects.is_empty()
            || self.admitted_protocols.is_empty()
            || self
                .admitted_effects
                .iter()
                .chain(&self.admitted_protocols)
                .chain(&self.graph_parent_profiles)
                .any(|value| value.trim().is_empty() || value.trim() != value)
        {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: execution.host_authority must admit at least one effect class and protocol, all canonical"
                ),
            });
        }
        Ok(())
    }
}

/// Kind-owned path to signed native subprocess restrictions.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubprocessLimitsDecl {
    pub path: Vec<String>,
}

/// Kind-owned location of a signed process target. Direct subprocesses and
/// persistent workers use this one projection; session protocols retain only
/// framing and lifecycle semantics.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ExecutionTargetRequestFormat {
    #[serde(rename = "ryeos.execution_target.v1")]
    CurrentV1,
}
fn deserialize_present_request_format<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ExecutionTargetRequestFormat>, D::Error> {
    <ExecutionTargetRequestFormat as serde::Deserialize>::deserialize(d).map(Some)
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionTargetDecl {
    pub path: Vec<String>,
    #[serde(default)]
    pub required: bool,
    pub limits: crate::contracts::ExecutionTargetLimits,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_request_format"
    )]
    pub request_format: Option<ExecutionTargetRequestFormat>,
}

/// Kind-owned location of signed process placement. The only omission default
/// is explicitly local; selecting an external binding always requires authored
/// intent, independently of daemon routing and platform/resource suitability.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEndpointDecl {
    pub path: Vec<String>,
    pub default: crate::contracts::ExecutionEndpointRequirement,
}

impl ExecutionEndpointDecl {
    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.path.is_empty()
                && self.path.len() <= 16
                && self.path.iter().all(|segment| !segment.is_empty()
                    && segment.len() <= 128
                    && segment.trim() == segment
                    && !segment.contains('.')
                    && !segment.chars().any(char::is_control)),
            "execution.endpoint.path must contain bounded canonical non-empty segments"
        );
        anyhow::ensure!(
            matches!(
                self.default,
                crate::contracts::ExecutionEndpointRequirement::Local {}
            ),
            "execution.endpoint default must explicitly select local execution"
        );
        Ok(())
    }
}

/// Signed resource-authority narrowing. This is separate from the process's
/// target requirement: a CPU controller may request no resource while
/// retaining bounded node-policy delegation for a child.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceAuthorityCeilingDecl {
    pub path: Vec<String>,
    pub default: crate::contracts::ExecutionResourceAuthorityCeiling,
}

/// Signed resource and lifecycle ceiling for a callback-free persistent
/// subprocess session. This contract is deliberately meaning-blind: the
/// process may implement inference or any future request/response workload,
/// while the substrate owns only admission, framing, reuse, cancellation, and
/// bounded lifetime.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentSessionDecl {
    pub max_processes: u16,
    pub max_inflight_per_process: u16,
    pub max_address_space_bytes: u64,
    pub max_cpu_seconds: u64,
    /// Kernel RLIMIT_NPROC ceiling. On Unix this counts processes owned by the
    /// process's real UID, not only descendants of the admitted process.
    pub real_uid_process_limit: u64,
    /// Optional composed-value path to signed per-worker resource overrides.
    /// Absence uses the kind default above. The generic compiler accepts only
    /// its closed override schema and freezes the result into the capsule.
    #[serde(default)]
    pub resource_overrides_path: Option<Vec<String>>,
    /// Kind-owned upper bound for a signed per-worker real-UID ceiling.
    pub max_real_uid_process_limit: u64,
    /// Signed upper bounds for the per-worker overrides of the matching
    /// defaults above. A worker may state a value up to its ceiling, never
    /// above it, and the ceiling is never below the default.
    pub max_address_space_bytes_ceiling: u64,
    pub max_cpu_seconds_ceiling: u64,
    pub request_timeout_ms_ceiling: u64,
    pub idle_timeout_ms_ceiling: u64,
    /// Signed upper bound for the lifetime a worker execution may state for
    /// one admitted session, in seconds.
    pub max_lifetime_seconds_ceiling: u64,
    pub ready_timeout_ms: u64,
    pub request_timeout_ms: u64,
    pub idle_timeout_ms: u64,
}

/// Daemon sanity bound on every signed time ceiling of a persistent-session
/// kind (seven days). The signed ceilings govern; this only stops a signed
/// value that no node could honour.
pub const PERSISTENT_SESSION_TIME_CEILING_SANITY_SECONDS: u64 = 7 * 24 * 60 * 60;

/// Each signed ceiling is at least its default and within the daemon sanity
/// bound. The ceilings are what a worker's overrides are judged against.
fn persistent_session_ceilings_are_valid(declaration: &PersistentSessionDecl) -> bool {
    let sanity_ms = PERSISTENT_SESSION_TIME_CEILING_SANITY_SECONDS * 1000;
    declaration.max_address_space_bytes_ceiling >= declaration.max_address_space_bytes
        && declaration.max_address_space_bytes_ceiling <= 1024 * 1024 * 1024 * 1024
        && declaration.max_cpu_seconds_ceiling >= declaration.max_cpu_seconds
        && declaration.max_cpu_seconds_ceiling <= PERSISTENT_SESSION_TIME_CEILING_SANITY_SECONDS
        && declaration.request_timeout_ms_ceiling >= declaration.request_timeout_ms
        && declaration.request_timeout_ms_ceiling <= sanity_ms
        && declaration.idle_timeout_ms_ceiling >= declaration.idle_timeout_ms
        && declaration.idle_timeout_ms_ceiling <= sanity_ms
        && declaration.max_lifetime_seconds_ceiling > 0
        && declaration.max_lifetime_seconds_ceiling
            <= PERSISTENT_SESSION_TIME_CEILING_SANITY_SECONDS
}

/// Execution configuration for a kind (resolution pipeline + aliases).
/// Only kinds with an execution block can be executed.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionSchema {
    /// Shorthand resolution for @ refs in this kind's chains.
    /// Aliases compose recursively (capped by alias_max_depth).
    #[serde(default)]
    pub aliases: HashMap<String, String>,
    /// Hard cap for recursive alias expansion (default 8).
    #[serde(default = "default_alias_depth")]
    pub alias_max_depth: usize,
    /// How this kind terminates dispatch. Optional because a kind may
    /// instead dispatch by alias chain (the `aliases` field above) or
    /// by explicit delegation (the `delegate` field below). Exactly
    /// one of {terminator, terminating alias chain, delegate} must be
    /// declared on any executable schema; pure absence is a load-time
    /// error.
    ///
    /// There is NO silent fallback to a old dispatch path. If a
    /// schema declares `execution:` with none of the three, that is a
    /// schema error caught at load time.
    ///
    /// The nested form is parsed natively by serde (tagged enum on
    /// `kind`). No manual parse step.
    #[serde(default)]
    pub terminator: Option<TerminatorDecl>,
    /// Explicit delegation declaration. When `Some`, the dispatch
    /// loop is permitted to consult the declared mechanism (today:
    /// `RuntimeRegistry::lookup_for`). When `None`, the dispatcher
    /// will NEVER consult the registry on behalf of this kind — the
    /// "no terminator + no alias = look it up in the registry"
    /// implicit fallback was removed in favor of this explicit field.
    #[serde(default)]
    pub delegate: Option<DelegationSpec>,
    /// Schema-declared thread profile (name + lifecycle flags). The
    /// dispatch layer reads `profile.name` as the thread kind.
    /// The daemon builds the thread-kind profile map from these declarations
    /// at boot — no hardcoded Rust profile map needed.
    #[serde(default)]
    pub thread_profile: Option<ThreadProfileDecl>,
    /// Optional authored thread-history policy source. Absence means this kind
    /// cannot author an override; the node default still applies.
    #[serde(default)]
    pub history_policy: Option<ThreadHistoryPolicyDecl>,
    /// Optional authored durable-result policy source. Absence resolves to
    /// full result retention.
    #[serde(default)]
    pub result_policy: Option<ThreadResultPolicyDecl>,
    /// Complete hook/event contract. Hook-capable kinds must produce one
    /// captured plan in the declared derived slot before finalization.
    #[serde(default)]
    pub hooks: Option<ExecutionHooksDecl>,
    /// Optional external-content realization contract. Absence means an item
    /// of this kind may not declare the top-level `external_content` field.
    #[serde(default)]
    pub external_content: Option<KindExternalContentDecl>,
    /// Optional executable-source closure ceiling. Absence means adjacent
    /// source cannot enter execution through this kind.
    #[serde(default)]
    pub source_closure: Option<ExecutionSourceClosureDecl>,
    /// Optional generic persistent-session mechanics. Presence does not name
    /// a domain and is actionable only with a subprocess terminator whose
    /// signed protocol descriptor declares a session channel.
    #[serde(default)]
    pub persistent_session: Option<PersistentSessionDecl>,
    /// Optional kind-specific semantic validator over the complete composed
    /// effective program.
    #[serde(default)]
    pub effective_validator: Option<EffectiveValidatorDecl>,
    /// Optional signed path to the composed subject's effect-class ceiling.
    /// Absence means the kind is ineligible for durable dispatch effects.
    #[serde(default)]
    pub effect_class_ceiling: Option<EffectClassCeilingDecl>,
    /// Optional signed path to a child definition's workspace-access class.
    /// Absence is ineligible for shared-workspace delegation; it is never a
    /// Rust fallback to inherited write access.
    #[serde(default)]
    pub workspace_access: Option<WorkspaceAccessDecl>,
    /// Optional signed path to the composed subject's launch network ceiling.
    /// Absence means this kind cannot author a narrower per-execution ceiling.
    #[serde(default)]
    pub network_authority_ceiling: Option<NetworkAuthorityCeilingDecl>,
    /// Optional signed path to the composed subject's declaration that it runs
    /// against a pinned project snapshot (a pushed-head project source).
    #[serde(default)]
    pub pushed_head_declaration: Option<PushedHeadDeclarationDecl>,
    /// Optional signed projection of a per-execution filesystem ceiling.
    /// A kind without this projection cannot author additional narrowing;
    /// parent and node restrictions still apply independently.
    #[serde(default)]
    pub filesystem_authority_ceiling: Option<FilesystemAuthorityCeilingDecl>,
    /// Optional signed projection of the item's declared host authority.
    /// Absence means no item of this kind can ask for the host-direct posture.
    #[serde(default)]
    pub host_authority: Option<HostAuthorityDecl>,
    /// Shared signed platform/resource requirement for this process.
    #[serde(default)]
    pub target: Option<ExecutionTargetDecl>,
    /// Absence means this kind has no external placement authoring capability:
    /// it remains local, not a node-policy/hint-selected external fallback.
    #[serde(default)]
    pub endpoint: Option<ExecutionEndpointDecl>,
    #[serde(default)]
    pub resource_authority_ceiling: Option<ResourceAuthorityCeilingDecl>,
    #[serde(default)]
    pub subprocess_limits: Option<SubprocessLimitsDecl>,
    /// Kind-level method dispatch: the route shared by all methods plus
    /// the default method invoked when `/execute` omits `call.method`.
    /// Present iff `methods` is non-empty (enforced at load time).
    #[serde(default)]
    pub method_dispatch: Option<MethodDispatchDecl>,
    /// Schema-declared methods for this kind, keyed by method name.
    /// A non-empty `methods` map also serves as an executable signal
    /// (relaxed executable invariant), so a kind with methods but no
    /// terminator/delegate/aliases is still executable.
    #[serde(default)]
    pub methods: BTreeMap<String, MethodDecl>,
    /// Target-owned private methods available only to daemon launch
    /// augmentations. They are never part of generic method dispatch.
    #[serde(default)]
    pub augmentation_methods: BTreeMap<String, AugmentationMethodDecl>,
    /// Schema-declared launch augmentations. Engine parses these as
    /// opaque data; daemon interprets them between resolution and
    /// parent runtime spawn.
    #[serde(default)]
    pub launch_augmentations: Vec<LaunchAugmentationDecl>,
}

impl ExecutionSchema {
    pub fn project_subprocess_limits(
        &self,
        composed: &Value,
    ) -> Result<Option<crate::contracts::ExecutionSubprocessLimits>, EngineError> {
        let Some(declaration) = &self.subprocess_limits else {
            return Ok(None);
        };
        let mut value = composed;
        for segment in &declaration.path {
            let Some(next) = value.get(segment) else {
                return Ok(None);
            };
            value = next;
        }
        let limits: crate::contracts::ExecutionSubprocessLimits =
            serde_json::from_value(value.clone()).map_err(|error| {
                EngineError::SchemaLoaderError {
                    reason: format!("invalid signed subprocess limits: {error}"),
                }
            })?;
        limits
            .validate()
            .map_err(|error| EngineError::SchemaLoaderError {
                reason: format!("{error:#}"),
            })?;
        Ok(Some(limits))
    }

    pub fn project_endpoint_requirement(
        &self,
        composed: &Value,
    ) -> Result<crate::contracts::ExecutionEndpointRequirement, EngineError> {
        let Some(declaration) = &self.endpoint else {
            // Kinds without the signed projection cannot request external
            // placement. This does not consult untyped execution hints.
            return Ok(crate::contracts::ExecutionEndpointRequirement::Local {});
        };
        let invalid = |reason: String| EngineError::SchemaLoaderError { reason };
        declaration
            .validate()
            .map_err(|error| invalid(format!("{error:#}")))?;
        let mut value = composed;
        for segment in &declaration.path {
            let object = value.as_object().ok_or_else(|| {
                invalid("signed execution endpoint projection crosses a non-mapping".into())
            })?;
            let Some(next) = object.get(segment) else {
                return Ok(declaration.default.clone());
            };
            value = next;
        }
        let endpoint: crate::contracts::ExecutionEndpointRequirement =
            serde_json::from_value(value.clone())
                .map_err(|error| invalid(format!("invalid signed execution endpoint: {error}")))?;
        endpoint
            .validate()
            .map_err(|error| invalid(format!("{error:#}")))?;
        Ok(endpoint)
    }

    pub fn project_resource_authority_ceiling(
        &self,
        composed: &Value,
    ) -> Result<crate::contracts::ExecutionResourceAuthorityCeiling, EngineError> {
        let Some(declaration) = self.resource_authority_ceiling.as_ref() else {
            return Ok(crate::contracts::ExecutionResourceAuthorityCeiling::NodePolicy);
        };
        let mut value = composed;
        for segment in &declaration.path {
            let Some(next) = value.get(segment) else {
                return Ok(declaration.default);
            };
            value = next;
        }
        serde_json::from_value(value.clone()).map_err(|error| EngineError::SchemaLoaderError {
            reason: format!(
                "signed resource-authority projection `{}` is invalid: {error}",
                declaration.path.join(".")
            ),
        })
    }

    pub fn project_target_requirement(
        &self,
        composed: &Value,
    ) -> Result<Option<crate::contracts::ExecutionTargetRequirement>, EngineError> {
        let (ordinary, current) = self.project_target_data(composed)?;
        if current.is_some() {
            return Err(EngineError::SchemaLoaderError {
                reason: "ordinary projection cannot discard current target request".into(),
            });
        }
        Ok(ordinary)
    }

    pub fn project_target_data(
        &self,
        composed: &Value,
    ) -> Result<
        (
            Option<crate::contracts::ExecutionTargetRequirement>,
            Option<crate::contracts::CurrentExecutionTargetRequest>,
        ),
        EngineError,
    > {
        let Some(declaration) = self.target.as_ref() else {
            return Ok((None, None));
        };
        let mut value = composed;
        for segment in &declaration.path {
            let Some(next) = value.get(segment) else {
                if declaration.required {
                    return Err(EngineError::SchemaLoaderError {
                        reason: format!(
                            "signed execution target is missing at `{}`",
                            declaration.path.join(".")
                        ),
                    });
                }
                return Ok((None, None));
            };
            value = next;
        }
        let (target, current) = if declaration.request_format.is_some() {
            crate::contracts::project_current_target_data(value).map_err(|error| {
                EngineError::SchemaLoaderError {
                    reason: format!("invalid signed current target: {error:#}"),
                }
            })?
        } else {
            (
                serde_json::from_value::<crate::contracts::ExecutionTargetRequirement>(
                    value.clone(),
                )
                .map_err(|error| EngineError::SchemaLoaderError {
                    reason: format!("invalid signed execution target: {error}"),
                })?,
                None,
            )
        };
        target
            .validate_against_limits(declaration.limits)
            .map_err(|error| EngineError::SchemaLoaderError {
                reason: format!("invalid signed execution target: {error:#}"),
            })?;
        Ok((Some(target), current))
    }

    /// Project the execution posture the composed subject declares.
    ///
    /// `host_authority: required` projects `HostDirect`; absence projects
    /// `Confined`. The projection is a claim, not a grant: dispatch admits a
    /// host-direct posture only through the node lane, the operator's exact
    /// grant and the configured local operator. A host-authority subject that
    /// also authors a projection which cannot be true on the host, a durable
    /// effect class or a callback protocol is refused here.
    pub fn project_execution_posture(
        &self,
        composed: &Value,
    ) -> Result<crate::contracts::ExecutionPosture, EngineError> {
        let Some(declaration) = self.host_authority.as_ref() else {
            return Ok(crate::contracts::ExecutionPosture::Confined);
        };
        let lookup = |path: &[String]| {
            let mut value = composed;
            for segment in path {
                value = value.get(segment)?;
            }
            Some(value)
        };
        let Some(value) = lookup(&declaration.path) else {
            return Ok(crate::contracts::ExecutionPosture::Confined);
        };
        let refused = |detail: String| EngineError::SchemaLoaderError {
            reason: format!("host-authority declaration refused: {detail}"),
        };
        match value.as_str() {
            Some(crate::contracts::HOST_AUTHORITY_REQUIRED) => {}
            _ => {
                return Err(refused(format!(
                    "`{}` admits only `{}`, found {value}",
                    declaration.path.join("."),
                    crate::contracts::HOST_AUTHORITY_REQUIRED
                )));
            }
        }
        for path in &declaration.incompatible {
            if lookup(path).is_some() {
                return Err(refused(format!(
                    "`{}` cannot be true for a process running on the host; remove it or remove `{}`",
                    path.join("."),
                    declaration.path.join(".")
                )));
            }
        }
        let effect = match self.effect_class_ceiling.as_ref() {
            Some(effect) => match &effect.source {
                EffectClassSource::Path(path) => lookup(path)
                    .map(|value| {
                        value.as_str().map(str::to_owned).ok_or_else(|| {
                            refused(format!("effect class `{}` is not a string", path.join(".")))
                        })
                    })
                    .transpose()?,
                EffectClassSource::Constant(constant) => constant.label().map(str::to_owned),
            },
            None => None,
        };
        if let Some(effect) = effect
            && !declaration.admitted_effects.contains(&effect)
        {
            return Err(refused(format!(
                "effect class `{effect}` is not admitted with host authority; admitted: {}",
                declaration.admitted_effects.join(", ")
            )));
        }
        if let Some(TerminatorDecl::Subprocess { protocol, .. }) = self.terminator.as_ref() {
            let selected = protocol.resolve(composed).map_err(refused)?;
            if !declaration.admitted_protocols.contains(&selected) {
                return Err(refused(format!(
                    "protocol `{selected}` is not admitted with host authority; admitted: {}",
                    declaration.admitted_protocols.join(", ")
                )));
            }
        }
        Ok(crate::contracts::ExecutionPosture::HostDirect)
    }

    pub fn project_filesystem_authority_ceiling(
        &self,
        composed: &Value,
    ) -> Result<crate::isolation::IsolationFilesystemAuthorityCeiling, EngineError> {
        // An item that lists several admissible protocols has no filesystem
        // ceiling of its own to read; defaulting here would silently widen it.
        if let Some(TerminatorDecl::Subprocess { protocol }) = self.terminator.as_ref()
            && protocol.selects_from_set(composed)
        {
            return Err(EngineError::SchemaLoaderError {
                reason: "an item that lists several admissible protocols takes its filesystem authority from the node-selected protocol; use the selected projection".to_owned(),
            });
        }
        let Some(declaration) = self.filesystem_authority_ceiling.as_ref() else {
            return Ok(crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy);
        };
        let mut value = composed;
        for segment in &declaration.path {
            let Some(next) = value.get(segment) else {
                return Ok(declaration.default);
            };
            value = next;
        }
        serde_json::from_value(value.clone()).map_err(|error| EngineError::SchemaLoaderError {
            reason: format!(
                "signed filesystem-authority projection `{}` is invalid: {error}",
                declaration.path.join(".")
            ),
        })
    }

    /// The filesystem ceiling for an item whose protocol was selected by the
    /// node. A scalar-protocol item projects exactly as
    /// `project_filesystem_authority_ceiling`. An item that lists several
    /// admissible protocols takes the ceiling from the selected protocol's
    /// holding and must not also state one itself, so the two cannot disagree.
    pub fn project_filesystem_authority_ceiling_selected(
        &self,
        composed: &Value,
        holding: Option<&crate::protocols::ProtocolHolding>,
    ) -> Result<crate::isolation::IsolationFilesystemAuthorityCeiling, EngineError> {
        let lists_protocols = match self.terminator.as_ref() {
            Some(TerminatorDecl::Subprocess { protocol }) => protocol.selects_from_set(composed),
            _ => false,
        };
        if !lists_protocols {
            return self.project_filesystem_authority_ceiling(composed);
        }
        if let Some(declaration) = self.filesystem_authority_ceiling.as_ref()
            && composed_path(composed, &declaration.path).is_some()
        {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "`{}` must be absent when the item lists several admissible protocols; the selected protocol's holding owns the filesystem authority",
                    declaration.path.join(".")
                ),
            });
        }
        let holding = holding.ok_or_else(|| EngineError::SchemaLoaderError {
            reason: "an item that lists several admissible protocols needs a selected protocol holding to project its filesystem authority".to_owned(),
        })?;
        Ok(holding.filesystem_authority)
    }

    /// Resolve the signed shared-workspace contract, when this kind owns one.
    ///
    /// Keep this projection here beside effect/network projection. Adding a
    /// worker-specific switch in a dispatcher would create a second kind
    /// system and allow the same composed item to mean different things at
    /// different call sites.
    pub fn project_workspace_access(
        &self,
        composed: &Value,
    ) -> Result<ProjectedWorkspaceAccess, EngineError> {
        let Some(declaration) = self.workspace_access.as_ref() else {
            return Ok(ProjectedWorkspaceAccess::Undeclared);
        };
        let path = match &declaration.source {
            WorkspaceAccessSource::Constant(WorkspaceAccessConstant::NoDirect) => {
                return Ok(ProjectedWorkspaceAccess::NoDirect);
            }
            WorkspaceAccessSource::Path(path) => path,
        };
        let mut value = composed;
        for segment in path {
            let Some(next) = value.get(segment) else {
                return Ok(ProjectedWorkspaceAccess::Undeclared);
            };
            value = next;
        }
        match value.as_str() {
            Some("immutable_current_generation") => Ok(ProjectedWorkspaceAccess::Access(
                WorkspaceAccess::ImmutableCurrentGeneration,
            )),
            Some("shared_exclusive") => Ok(ProjectedWorkspaceAccess::Access(
                WorkspaceAccess::SharedExclusive,
            )),
            Some(other) => Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "signed workspace-access projection contains unknown value `{other}`"
                ),
            }),
            None => Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "signed workspace-access projection `{}` resolved to a non-string value",
                    path.join(".")
                ),
            }),
        }
    }

    /// Whether the composed subject declares the pinned-snapshot project
    /// source. A kind without a declaration, or a subject that omits the
    /// field, does not declare it; any other authored value is refused.
    pub fn project_pushed_head_declaration(&self, composed: &Value) -> Result<bool, EngineError> {
        let Some(declaration) = self.pushed_head_declaration.as_ref() else {
            return Ok(false);
        };
        let mut value = composed;
        for segment in &declaration.path {
            let Some(next) = value.get(segment) else {
                return Ok(false);
            };
            value = next;
        }
        match value.as_str() {
            Some(PINNED_SNAPSHOT_PROJECT_LANE) => Ok(true),
            _ => Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "signed pushed-head declaration `{}` must be `{PINNED_SNAPSHOT_PROJECT_LANE}`",
                    declaration.path.join(".")
                ),
            }),
        }
    }

    /// Project the complete composed subject into the closed launch-network
    /// vocabulary declared by this kind. A kind without a declaration cannot
    /// author a narrower ceiling and therefore yields `node_policy`.
    pub fn project_network_authority_ceiling(
        &self,
        composed: &Value,
    ) -> Result<crate::isolation::IsolationNetworkAuthorityCeiling, EngineError> {
        let Some(declaration) = self.network_authority_ceiling.as_ref() else {
            return Ok(crate::isolation::IsolationNetworkAuthorityCeiling::NodePolicy);
        };
        let mut value = composed;
        for segment in &declaration.path {
            let Some(next) = value.get(segment) else {
                return Ok(declaration.default);
            };
            value = next;
        }
        match value.as_str() {
            Some("node_policy") => {
                Ok(crate::isolation::IsolationNetworkAuthorityCeiling::NodePolicy)
            }
            Some("isolated") => Ok(crate::isolation::IsolationNetworkAuthorityCeiling::Isolated),
            Some(other) => Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "signed network-authority projection contains unknown value `{other}`"
                ),
            }),
            None => Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "signed network-authority projection `{}` resolved to a non-string value",
                    declaration.path.join(".")
                ),
            }),
        }
    }
}

fn default_alias_depth() -> usize {
    8
}

/// Policy for folding resolved graph nodes into an item's effective
/// trust class.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectiveTrustPolicy {
    /// When true, items reached through `resolve_references` are folded
    /// into `ResolutionOutput.effective_trust_class` along with root +
    /// extends ancestors. When false, references remain explicit
    /// provenance/edge trust only.
    pub include_references: bool,
}

/// Complete schema for a single item kind, loaded from a kind schema
/// YAML. One struct per kind — no parallel maps, no split state.
#[derive(Debug, Clone)]
pub struct KindSchema {
    /// The `.ryeos/` subdirectory name, e.g. `"tools"`, `"directives"`
    pub directory: String,
    /// Directory basenames below `directory` that contain auxiliary files,
    /// not canonical items of this kind. Discovery and bundle signing both
    /// consume this declaration so support code cannot be mistaken for an
    /// item by one path while being deliberately skipped by the other.
    pub excluded_directories: Vec<String>,
    /// Ordered extension specs — extension priority during resolution
    /// is the order declared in the schema
    pub extensions: Vec<ExtensionSpec>,
    /// Data-driven extraction rules: output field name → rule
    /// (extractor + per-rule path-anchoring attrs).
    pub extraction_rules: HashMap<String, MetadataRule>,
    /// Ordered item-resolution pipeline used to produce an effective
    /// composed item value. This is the single resolution declaration
    /// for every kind. Execution is a consumer of the resulting
    /// effective item; dispatch mechanics live under `execution` and
    /// never declare their own resolution pipeline.
    pub resolution: Vec<ResolutionStepDecl>,
    /// Explicit effective trust folding policy for the resolution
    /// graph. This keeps inheritance trust and reference trust
    /// semantics schema-owned rather than hardcoded in consumers.
    pub effective_trust: EffectiveTrustPolicy,
    /// Optional content contract for non-executable data and executable kinds
    /// alike. A kind may declare content here or in its legacy execution
    /// block, never both.
    pub content: Option<KindContentSchema>,
    /// Execution configuration (dispatch, methods, aliases).
    /// `None` if this kind is not executable (e.g., config kind).
    pub execution: Option<ExecutionSchema>,
    /// The thread profile of roots a daemon subsystem opens on items of a
    /// non-executable kind (an operator seat presenting a surface). Never
    /// root-executable, and only on a kind without `execution`, so that the
    /// presence of `execution` stays the one statement of executability.
    /// Executable kinds declare theirs under `execution.thread_profile`.
    pub thread_profile: Option<ThreadProfileDecl>,
    /// Declared shape contract on the final composed `Value` for this
    /// kind. REQUIRED on every kind schema. Kinds with no field-level
    /// constraint must declare an explicit empty contract
    /// (`root_type: mapping, required: {}`) — absence is no longer a
    /// silent default but a deliberate, reviewed declaration.
    ///
    /// The boot validator checks each extension parser's
    /// `output_schema` for compatibility/no-contradiction. Actual
    /// required-field enforcement happens against concrete descriptor
    /// values in preflight and post-composition validation.
    pub composed_value_contract: ValueShape,
    /// Optional contract the parsed source value of an item must satisfy
    /// before composition. `None` means the kind has no source check. It
    /// uses the same shape grammar as `composed_value_contract`.
    pub source_value_contract: Option<ValueShape>,
    /// Native composer handler ID this kind binds to (e.g.
    /// `"handler:ryeos/core/extends-chain"`,
    /// `"handler:ryeos/core/identity"`). REQUIRED
    /// on every kind schema — there is no silent "no composer" path.
    /// The boot validator guarantees this resolves through
    /// the `HandlerRegistry`; `ComposerRegistry::from_kinds`
    /// uses this to bind kind→composer data-drivenly.
    pub composer: String,
    /// Opaque-to-the-engine composer-config blob, mirroring how
    /// `ParserDescriptor::parser_config` is opaque to the parser
    /// dispatcher. The kind's composer handler validates and consumes
    /// it. REQUIRED at the schema layer but defaults to `Value::Null`
    /// when the YAML omits the block — composers that take no config
    /// (e.g. the `handler:ryeos/core/identity` composer binary) accept Null.
    pub composer_config: Value,
    /// Runtime-handler dispatch declaration (which YAML blocks on
    /// items of this kind are runtime blocks, plus the ignore list).
    /// `None` for kinds whose items are never compiled into a
    /// `SubprocessSpec` (e.g. config kinds).
    pub runtime: Option<RuntimeSpec>,
    /// **Launching-side** declaration: kinds whose items the daemon
    /// should bake into `LaunchEnvelope.inventory[<kind>]` whenever
    /// THIS kind is the executor of a `/execute` request. Empty when
    /// the kind doesn't need any pre-baked inventory (most kinds).
    /// `directive` declares `inventory_kinds: [tool]`; future runtimes
    /// add their own without the daemon needing kind-specific code.
    pub inventory_kinds: Vec<String>,
    /// **Inventoried-side** declaration: candidate keys (in priority
    /// order) the engine should probe in a parsed item's body to fill
    /// `ItemDescriptor.schema`. The first key whose value is non-null
    /// wins. Empty when this kind has no schema field (e.g. `config`,
    /// `directive`, `parser`). The tool kind declares
    /// `inventory_schema_keys: [config_schema]`.
    pub inventory_schema_keys: Vec<String>,
    /// Inventoried-side admission and projection policy. The engine applies
    /// these declarations generically; kind-specific capability and metadata
    /// names live only in the signed kind schema.
    pub inventory_policy: InventoryPolicy,
    /// Which spaces and trust classes may supply a launch root of this kind.
    /// Required on every root-executable kind; absent on kinds that are
    /// never launched as a root.
    pub launch_trust: Option<launch_trust::LaunchTrustPolicy>,
    /// Whether a project item of this kind may take the ref of an item an
    /// installed bundle supplies. Absent means it may: the project item wins
    /// and the bundle item is recorded as shadowed.
    pub project_shadowing: ProjectShadowing,
    /// Whether a runtime may author or remove items of this kind through the
    /// daemon-mediated authoring callback. Absent means it may.
    pub runtime_authoring: RuntimeAuthoring,
    /// Whether a standing endorsement may name this kind. Absent means it may
    /// not: a standing endorsement trusts everything the authoring key signs
    /// of the kind, which is safe only for kinds that never execute or act.
    pub standing_endorsement: StandingEndorsement,
    /// Whether an item of this kind only ever runs when a caller invokes it
    /// under that caller's own grants, or is something the node loads into
    /// itself. Absent means the node loads it: a kind that says nothing is the
    /// more privileged answer, so it is never admitted where only invoked
    /// items are.
    pub activation: Activation,
    /// The kind contract's version, in its one written form (`1.7.0`). A
    /// bundle's kind requirement `kind@<requirement>` is met only by a version
    /// it admits; a kind schema without one meets only bare-name requirements.
    /// A version that is not a comparable version in three parts refuses the
    /// schema at load.
    pub version: Option<String>,
    /// How an item of this kind is named in listings. Absent means every
    /// item is named by the leaf of its bare id.
    pub display_name: Option<DisplayNameDecl>,
    /// The form a person fills in to make an item of this kind.
    pub form: Option<form::FormDecl>,
}

/// How a kind's items are named: an authored top-level key of the item's own
/// document, tried in order, then the first level-one heading of a markdown
/// body. A reader shows such a name only for an item it judges trusted, and
/// otherwise the leaf of the bare id.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayNameDecl {
    #[serde(default)]
    pub authored: Vec<String>,
    #[serde(default)]
    pub heading: bool,
    /// How much of a body is scanned for a heading.
    pub heading_scan_bytes: usize,
    /// The longest name read from an item, in characters.
    pub max_chars: usize,
}

impl DisplayNameDecl {
    /// Most bytes of a body any kind may scan for a heading.
    pub const MAX_HEADING_SCAN_BYTES: usize = 1 << 20;
    /// Longest name any kind may declare.
    pub const MAX_NAME_CHARS: usize = 512;

    fn validate(&self, display: &str) -> Result<(), EngineError> {
        let refuse = |why: &str| {
            Err(EngineError::SchemaLoaderError {
                reason: format!("{display}: invalid `display_name`: {why}"),
            })
        };
        if self.authored.is_empty() && !self.heading {
            return refuse("names no authored key and no heading");
        }
        if self.authored.iter().any(|key| key.trim().is_empty()) {
            return refuse("an authored key is empty");
        }
        if self.heading_scan_bytes == 0 || self.heading_scan_bytes > Self::MAX_HEADING_SCAN_BYTES {
            return refuse("heading_scan_bytes is outside 1..=1048576");
        }
        if self.max_chars == 0 || self.max_chars > Self::MAX_NAME_CHARS {
            return refuse("max_chars is outside 1..=512");
        }
        Ok(())
    }
}

/// The signed, kind-owned answer to how an item of the kind comes to act.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Activation {
    /// The node loads items of this kind into itself (a service, a route, a
    /// config, a view, a handler, a kind): the item acts without anyone
    /// invoking it.
    #[default]
    NodeLoaded,
    /// An item of this kind acts only when a caller invokes it, under that
    /// caller's own grants.
    Invoked,
}

/// The signed, kind-owned answer to whether a standing endorsement may name
/// the kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandingEndorsement {
    /// No standing endorsement may name the kind; an operator approves its
    /// items one change at a time, by digest.
    #[default]
    Refused,
    /// An operator may endorse the kind as a standing grant: its items carry
    /// no process, tool or invocation, so trusting them in bulk acts on
    /// nothing.
    Allowed,
}

/// The signed, kind-owned answer to whether a runtime callback may write items
/// of the kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeAuthoring {
    /// A run holding the authoring capability may write the kind.
    #[default]
    Allowed,
    /// No run may write the kind through the callback, whatever it holds. The
    /// kind's items are written only by the mechanism that owns them.
    Refused,
}

/// The signed, kind-owned answer to a project item and an installed bundle
/// item sharing one ref.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectShadowing {
    /// The project item is the item; the bundle item is shadowed.
    #[default]
    Allow,
    /// Neither item answers for the ref. Resolution refuses it, naming both
    /// files, until the project file is renamed or removed.
    Refuse,
}

impl KindSchema {
    /// Whether an item of this kind may be the root of an execution.
    pub fn is_root_executable(&self) -> bool {
        self.execution
            .as_ref()
            .and_then(|execution| execution.thread_profile.as_ref())
            .is_some_and(|profile| profile.root_executable)
    }
}

/// Path-free retained evidence for the exact signed kind document that
/// admitted an executable item. Recovery consumes this record rather than
/// consulting a mutable current registry and pretending it was historical
/// authority.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindSchemaEvidence {
    pub canonical_ref: String,
    pub source_content_digest: String,
    pub raw_content_digest: String,
    pub signer_fingerprint: String,
    pub signature_header: String,
    pub body: String,
    pub document: Value,
}

/// Verify and reparse retained kind-schema testimony without consulting a
/// mutable filesystem location. The retained body is the exact signed bytes;
/// the normalized document is checked only as a second representation of
/// those bytes, never used as a substitute for signature verification.
pub fn verify_retained_kind_schema_evidence(
    evidence: &KindSchemaEvidence,
    trust_store: &TrustStore,
) -> Result<KindSchema, EngineError> {
    let header = lillux::signature::parse_signature_line(&evidence.signature_header, "#", None)
        .ok_or_else(|| EngineError::SignatureMissing {
            canonical_ref: evidence.canonical_ref.clone(),
        })?;
    if header.content_hash != evidence.raw_content_digest
        || header.signer_fingerprint != evidence.signer_fingerprint
    {
        return Err(EngineError::SignatureVerificationFailed {
            canonical_ref: evidence.canonical_ref.clone(),
            reason: "retained kind signature header contradicts its admitted identity".into(),
        });
    }
    let actual_hash = lillux::signature::content_hash(&evidence.body);
    if actual_hash != evidence.raw_content_digest {
        return Err(EngineError::ContentHashMismatch {
            canonical_ref: evidence.canonical_ref.clone(),
            expected: evidence.raw_content_digest.clone(),
            actual: actual_hash,
        });
    }
    let signer = trust_store
        .get(&evidence.signer_fingerprint)
        .ok_or_else(|| EngineError::UntrustedSigner {
            canonical_ref: evidence.canonical_ref.clone(),
            fingerprint: evidence.signer_fingerprint.clone(),
        })?;
    if !lillux::signature::verify_line_signature(
        lillux::signature::envelope::LineDomain::Item,
        &header.timestamp,
        &header.content_hash,
        &header.signer_fingerprint,
        &header.signature_b64,
        &signer.verifying_key,
    ) {
        return Err(EngineError::SignatureVerificationFailed {
            canonical_ref: evidence.canonical_ref.clone(),
            reason: "retained kind signature verification failed".into(),
        });
    }
    let document = yaml_to_json(
        serde_yaml::from_str::<serde_yaml::Value>(&evidence.body).map_err(|error| {
            EngineError::SchemaLoaderError {
                reason: format!(
                    "cannot parse retained kind schema {}: {error}",
                    evidence.canonical_ref
                ),
            }
        })?,
    )
    .map_err(|error| EngineError::SchemaLoaderError {
        reason: format!(
            "cannot normalize retained kind schema {}: {error}",
            evidence.canonical_ref
        ),
    })?;
    if document != evidence.document {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "retained kind schema {} has divergent normalized testimony",
                evidence.canonical_ref
            ),
        });
    }
    parse_kind_schema_content(&evidence.canonical_ref, &evidence.body)
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InventoryPolicy {
    #[serde(default)]
    pub admission: Option<InventoryAdmissionPolicy>,
    #[serde(default)]
    pub required_metadata: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InventoryAdmissionPolicy {
    pub capability_template: String,
}

impl InventoryAdmissionPolicy {
    pub fn required_capability(&self, item_ref: &crate::canonical_ref::CanonicalRef) -> String {
        self.capability_template
            .replace("{kind}", &item_ref.kind)
            .replace("{bare_id}", &item_ref.bare_id)
            .replace("{canonical_ref}", &item_ref.to_string())
    }
}

impl KindSchema {
    /// Whether a path relative to this kind's root crosses a schema-declared
    /// auxiliary directory and therefore must not be treated as an item.
    pub fn excludes_relative_path(&self, relative: &std::path::Path) -> bool {
        relative.components().any(|component| {
            self.excluded_directories
                .iter()
                .any(|excluded| component.as_os_str() == std::ffi::OsStr::new(excluded))
        })
    }

    /// Get just the extension strings.
    pub fn extension_strs(&self) -> Vec<&str> {
        self.extensions.iter().map(|s| s.ext.as_str()).collect()
    }

    /// Look up the `ExtensionSpec` for a specific extension.
    pub fn spec_for(&self, ext: &str) -> Option<&ExtensionSpec> {
        self.extensions.iter().find(|s| s.ext == ext)
    }

    /// Build a `ResolvedSourceFormat` from a matched extension.
    pub fn resolved_format_for(&self, ext: &str) -> Option<ResolvedSourceFormat> {
        self.spec_for(ext).map(|spec| ResolvedSourceFormat {
            extension: spec.ext.clone(),
            parser: spec.parser.clone(),
            signature: spec.signature.clone(),
        })
    }

    /// Get the execution schema (dispatch, methods, aliases).
    /// Returns `None` if this kind is not executable.
    pub fn execution(&self) -> Option<&ExecutionSchema> {
        self.execution.as_ref()
    }

    /// The thread profile this kind declares: under `execution` for an
    /// executable kind, at the top level for a non-executable one.
    pub fn thread_profile(&self) -> Option<&ThreadProfileDecl> {
        self.execution
            .as_ref()
            .and_then(|execution| execution.thread_profile.as_ref())
            .or(self.thread_profile.as_ref())
    }

    /// Resolve the one kind-owned external-content contract without coupling
    /// content authority to dispatchability.
    pub fn external_content_contract(&self) -> Option<&KindExternalContentDecl> {
        self.content
            .as_ref()
            .map(|content| &content.external_content)
            .or_else(|| {
                self.execution
                    .as_ref()
                    .and_then(|execution| execution.external_content.as_ref())
            })
    }

    /// Whether this kind is executable (has an `execution` block).
    pub fn is_executable(&self) -> bool {
        self.execution.is_some()
    }

    /// Get the runtime-handler dispatch spec for this kind.
    pub fn runtime(&self) -> Option<&RuntimeSpec> {
        self.runtime.as_ref()
    }
}

/// Unified kind registry — maps kind strings to `KindSchema`.
///
/// Built once, from bundle roots at engine startup (`load_base`).
/// There is no per-project overlay stage; the project overlay path was
/// removed.
///
/// The loader uses raw filesystem paths — it must NOT depend on
/// normal item resolution to avoid a bootstrap cycle.
#[derive(Debug, Clone)]
pub struct KindRegistry {
    schemas: HashMap<String, KindSchema>,
    schema_content_hashes: HashMap<String, String>,
    schema_evidence: HashMap<String, KindSchemaEvidence>,
    fingerprint: String,
    /// Kinds a boot registry builder has walked through
    /// [`Self::boot_directory`]. Clones share it, so the registry the engine
    /// keeps carries what the builders claimed.
    boot_claimed: std::sync::Arc<BootClaims>,
}

/// The kinds boot registry builders claimed, and whether the last builder has
/// run. Until it is sealed the claims are incomplete and answer nothing.
#[derive(Debug, Default)]
struct BootClaims {
    claimed: std::sync::Mutex<BTreeSet<String>>,
    sealed: std::sync::atomic::AtomicBool,
}

impl KindRegistry {
    /// Build an empty registry (for testing or before loading).
    pub fn empty() -> Self {
        Self {
            schemas: HashMap::new(),
            schema_content_hashes: HashMap::new(),
            schema_evidence: HashMap::new(),
            fingerprint: "empty".to_owned(),
            boot_claimed: Default::default(),
        }
    }

    /// Load the kind registry from node-bundle kind schema search paths.
    ///
    /// Scans `{kind}/*.kind-schema.yaml` files within each search root.
    /// Uses raw filesystem scanning — no item resolution dependency.
    /// Every kind schema must be signed and verified against the trust
    /// store. Unsigned or tampered schemas cause the entire load to
    /// fail.
    ///
    /// Kind schemas are node-tier items (live under
    /// `<bundle-root>/.ryeos/node/engine/kinds/`); they do NOT participate
    /// in the project + bundle resolution that operator-
    /// edited items use. Multiple roots are supported only because more
    /// than one node bundle may ship kind schemas — there is no
    /// per-project override path, and the first-found bundle wins on a
    /// clash (stable ordering by `search_roots` argument).
    pub fn load_base(
        search_roots: &[PathBuf],
        trust_store: &TrustStore,
    ) -> Result<Self, EngineError> {
        let mut schemas: HashMap<String, KindSchema> = HashMap::new();
        let mut schema_content_hashes = HashMap::new();
        let mut schema_evidence = HashMap::new();
        let mut fingerprint_data = Vec::new();

        for root in search_roots {
            if !root.exists() {
                continue;
            }
            loading::load_schemas_from_dir(
                root,
                &mut schemas,
                &mut schema_content_hashes,
                &mut schema_evidence,
                &mut fingerprint_data,
                trust_store,
            )?;
        }

        let execution_schemas = schemas
            .iter()
            .filter_map(|(kind, schema)| {
                schema
                    .execution
                    .as_ref()
                    .map(|execution| (kind.clone(), execution.clone()))
            })
            .collect::<HashMap<_, _>>();
        validate_launch_augmentation_targets(&execution_schemas)?;
        for (kind, schema) in &schemas {
            for (key, target) in schema
                .form
                .iter()
                .flat_map(form::FormDecl::referenced_kinds)
            {
                if !schemas.contains_key(target) {
                    return Err(EngineError::SchemaLoaderError {
                        reason: format!(
                            "{kind}: invalid `form`: field `{key}` references unknown kind `{target}`"
                        ),
                    });
                }
            }
        }
        let fingerprint = lillux::cas::sha256_hex(&fingerprint_data);

        Ok(Self {
            schemas,
            schema_content_hashes,
            schema_evidence,
            fingerprint,
            boot_claimed: Default::default(),
        })
    }

    /// The directory under `.ryeos/` a node registry built once at boot walks
    /// for `kind`, read from the kind's signed schema. Asking for it is the
    /// builder's claim on the kind: a builder cannot walk the directory
    /// without claiming the kind, so the claim and the walk cannot drift. The
    /// kind registry itself reads the kinds directory before any schema
    /// exists and is the one root that claims nothing. After the claims are
    /// sealed a kind no builder claimed cannot be claimed (`None`).
    pub fn boot_directory(&self, kind: &str) -> Option<&str> {
        let schema = self.schemas.get(kind)?;
        let mut claimed = self
            .boot_claimed
            .claimed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.boot_claims_sealed() && !claimed.contains(kind) {
            return None;
        }
        claimed.insert(kind.to_owned());
        Some(schema.directory.as_str())
    }

    /// Record that the last boot builder has run, so the claims are complete.
    /// Clones share the seal.
    pub fn seal_boot_claims(&self) {
        self.boot_claimed
            .sealed
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Whether the claims are complete. A registry no node build has sealed
    /// (a preflight, inspect or sign registry, a fresh one) answers no
    /// question about which kinds a run resolves.
    pub fn boot_claims_sealed(&self) -> bool {
        self.boot_claimed
            .sealed
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Whether items of `kind` are read by a run's own resolution and by
    /// nothing the node builds at boot or runs inside its process: no boot
    /// builder claimed the kind, and its signed execution contract does not
    /// end in an in-process registry. False for an unknown kind and for a
    /// registry whose claims are not sealed.
    pub fn kind_is_run_resolved(&self, kind: &str) -> bool {
        if !self.boot_claims_sealed() {
            return false;
        }
        let Some(schema) = self.schemas.get(kind) else {
            return false;
        };
        let claimed = self
            .boot_claimed
            .claimed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(kind);
        let in_process = schema.execution().is_some_and(|execution| {
            matches!(
                execution.terminator.as_ref(),
                Some(TerminatorDecl::InProcess { .. })
            )
        });
        !claimed && !in_process
    }

    /// Get the full schema for a kind.
    pub fn get(&self, kind: &str) -> Option<&KindSchema> {
        let found = self.schemas.get(kind);
        if found.is_none() {
            tracing::trace!(kind = %kind, registered = self.schemas.len(), "kind registry miss");
        }
        found
    }

    /// Verified content hash of the signed schema which registered `kind`.
    pub fn schema_content_hash(&self, kind: &str) -> Option<&str> {
        self.schema_content_hashes.get(kind).map(String::as_str)
    }

    pub fn schema_evidence(&self, kind: &str) -> Option<&KindSchemaEvidence> {
        self.schema_evidence.get(kind)
    }

    /// Check whether a kind is registered.
    pub fn contains(&self, kind: &str) -> bool {
        self.schemas.contains_key(kind)
    }

    /// Get the directory name for a kind.
    pub fn directory(&self, kind: &str) -> Option<&str> {
        self.schemas.get(kind).map(|s| s.directory.as_str())
    }

    /// Get the ordered extension specs for a kind.
    pub fn extensions(&self, kind: &str) -> Option<&[ExtensionSpec]> {
        self.schemas.get(kind).map(|s| s.extensions.as_slice())
    }

    /// Get just the extension strings for a kind.
    pub fn extension_strs(&self, kind: &str) -> Option<Vec<&str>> {
        self.schemas.get(kind).map(|s| s.extension_strs())
    }

    /// Look up the `ExtensionSpec` for a specific kind + extension pair.
    pub fn spec_for(&self, kind: &str, ext: &str) -> Option<&ExtensionSpec> {
        let found = self.schemas.get(kind)?.spec_for(ext);
        tracing::trace!(kind = %kind, ext = %ext, hit = found.is_some(), "kind registry spec_for");
        found
    }

    /// Build a `ResolvedSourceFormat` from a matched kind + extension.
    pub fn resolved_format_for(&self, kind: &str, ext: &str) -> Option<ResolvedSourceFormat> {
        let found = self.schemas.get(kind)?.resolved_format_for(ext);
        tracing::trace!(kind = %kind, ext = %ext, hit = found.is_some(), "kind registry resolved_format_for");
        found
    }

    /// Cache-key fingerprint. Changes when kind schema config changes.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The kinds whose signed schema allows a standing endorsement. The
    /// answer comes only from this registry, which is the node's installed and
    /// verified one.
    pub fn standing_endorsement_kinds(&self) -> Vec<String> {
        self.schemas
            .iter()
            .filter(|(_, schema)| schema.standing_endorsement == StandingEndorsement::Allowed)
            .map(|(kind, _)| kind.clone())
            .collect()
    }

    /// The kind whose items live in `directory`, with its activation. The
    /// answer comes only from this registry.
    pub fn kind_in_directory(&self, directory: &str) -> Option<(&str, Activation)> {
        self.schemas
            .iter()
            .find(|(_, schema)| schema.directory == directory)
            .map(|(kind, schema)| (kind.as_str(), schema.activation))
    }

    /// All registered kind names.
    pub fn kinds(&self) -> impl Iterator<Item = &str> {
        self.schemas.keys().map(|s| s.as_str())
    }

    /// Kinds whose signed execution contract terminates in one daemon-owned
    /// in-process registry.
    ///
    /// Registry consumers use this to discover their installed item corpus
    /// without naming a concrete kind or duplicating its directory and format
    /// rules. The kind schemas remain the authority that bind item kinds to an
    /// in-process registry.
    pub fn kinds_for_in_process_registry(
        &self,
        registry: InProcessRegistryKind,
    ) -> impl Iterator<Item = (&str, &KindSchema)> {
        self.schemas.iter().filter_map(move |(kind, schema)| {
            let execution = schema.execution()?;
            match execution.terminator.as_ref() {
                Some(TerminatorDecl::InProcess {
                    registry: declared, ..
                }) if *declared == registry => Some((kind.as_str(), schema)),
                _ => None,
            }
        })
    }

    /// Number of registered kinds.
    pub fn len(&self) -> usize {
        self.schemas.len()
    }

    pub fn is_empty(&self) -> bool {
        self.schemas.is_empty()
    }
}

fn validate_launch_augmentation_targets(
    executions: &HashMap<String, ExecutionSchema>,
) -> Result<(), EngineError> {
    for (consumer_kind, execution) in executions {
        for augmentation in &execution.launch_augmentations {
            let LaunchAugmentationDecl::ComposeContextPositions {
                target_kind,
                target_method,
                ..
            } = augmentation;
            let target = executions.get(target_kind).ok_or_else(|| {
                EngineError::SchemaLoaderError {
                    reason: format!(
                        "kind `{consumer_kind}` launch augmentation targets missing executable kind `{target_kind}`"
                    ),
                }
            })?;
            if !target.augmentation_methods.contains_key(target_method) {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "kind `{consumer_kind}` launch augmentation targets undeclared private method `{target_kind}.{target_method}`"
                    ),
                });
            }
            if target.method_dispatch.is_none() {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "kind `{consumer_kind}` launch augmentation targets `{target_kind}.{target_method}`, but target kind `{target_kind}` has no method runtime dispatch contract"
                    ),
                });
            }
        }
    }
    Ok(())
}

impl Default for KindRegistry {
    fn default() -> Self {
        Self::empty()
    }
}

// ── Loader implementation ────────────────────────────────────────────

/// Verify the signature on a kind schema file, then parse it.
///
/// Uses a hardcoded envelope format (`#` prefix, no suffix) because kind
/// schemas are the bootstrap layer — they can't look up their own envelope
/// from a kind schema without circularity. Kind schemas are always YAML.
///
/// Fails closed: unsigned schemas are rejected. One bad schema poisons
/// the entire registry load.
fn load_and_verify_kind_schema(
    yaml_path: &Path,
    trust_store: &TrustStore,
) -> Result<(KindSchema, String, KindSchemaEvidence), EngineError> {
    let content =
        std::fs::read_to_string(yaml_path).map_err(|e| EngineError::SchemaLoaderError {
            reason: format!("cannot read {}: {e}", yaml_path.display()),
        })?;

    let prefix = "#";
    let suffix: Option<&str> = None;

    let sig_header = lillux::signature::parse_signature_line(
        content.lines().next().unwrap_or(""),
        prefix,
        suffix,
    );

    let header = match sig_header {
        Some(header) => {
            let body = lillux::signature::strip_signature_lines(&content);
            let actual_hash = lillux::signature::content_hash(&body);

            if actual_hash != header.content_hash {
                return Err(EngineError::ContentHashMismatch {
                    canonical_ref: format!("node:{}", infer_node_id(yaml_path)),
                    expected: header.content_hash,
                    actual: actual_hash,
                });
            }

            let signer = trust_store.get(&header.signer_fingerprint).ok_or_else(|| {
                EngineError::UntrustedSigner {
                    canonical_ref: format!("node:{}", infer_node_id(yaml_path)),
                    fingerprint: header.signer_fingerprint.clone(),
                }
            })?;

            if !lillux::signature::verify_line_signature(
                lillux::signature::envelope::LineDomain::Item,
                &header.timestamp,
                &header.content_hash,
                &header.signer_fingerprint,
                &header.signature_b64,
                &signer.verifying_key,
            ) {
                return Err(EngineError::SignatureVerificationFailed {
                    canonical_ref: format!("node:{}", infer_node_id(yaml_path)),
                    reason: "Ed25519 signature verification failed".into(),
                });
            }
            header
        }
        None => {
            return Err(EngineError::SignatureMissing {
                canonical_ref: format!("node:{}", infer_node_id(yaml_path)),
            });
        }
    };

    let clean_content = lillux::signature::strip_signature_lines(&content);
    let document = yaml_to_json(
        serde_yaml::from_str::<serde_yaml::Value>(&clean_content).map_err(|error| {
            EngineError::SchemaLoaderError {
                reason: format!("cannot parse YAML {}: {error}", yaml_path.display()),
            }
        })?,
    )
    .map_err(|error| EngineError::SchemaLoaderError {
        reason: format!("cannot normalize YAML {}: {error}", yaml_path.display()),
    })?;
    let schema = parse_kind_schema_content(&yaml_path.display().to_string(), &content)?;
    let evidence = KindSchemaEvidence {
        canonical_ref: format!("node:{}", infer_node_id(yaml_path)),
        source_content_digest: lillux::sha256_hex(content.as_bytes()),
        raw_content_digest: header.content_hash.clone(),
        signer_fingerprint: header.signer_fingerprint.clone(),
        signature_header: content.lines().next().unwrap_or_default().to_owned(),
        body: clean_content,
        document,
    };
    Ok((schema, header.content_hash, evidence))
}

/// Reverse-map a kind-schema filesystem path to a node item ID.
///
/// Strips the `.ryeos/node/` prefix and `.kind-schema.yaml` suffix.
/// Example: `.ryeos/node/engine/kinds/tool/tool.kind-schema.yaml` →
/// `engine/kinds/tool/tool`
fn infer_node_id(yaml_path: &Path) -> String {
    let path_str = yaml_path.to_string_lossy();
    let needle = ".ryeos/node/";
    if let Some(idx) = path_str.find(needle) {
        let after = &path_str[idx + needle.len()..];
        if let Some(stripped) = after.strip_suffix(".kind-schema.yaml") {
            return stripped.to_string();
        }
    }
    // Path doesn't contain .ryeos/node/ — use kind_dir/filename_stem
    let kind_dir = yaml_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    let stem = yaml_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .strip_suffix(".kind-schema")
        .unwrap_or("unknown");
    format!("engine/kinds/{kind_dir}/{stem}")
}

/// Parse a kind schema from already-verified content.
///
/// Called by `load_and_verify_kind_schema` after signature verification
/// succeeds. Receives the raw file content (still with signature line —
/// `strip_signature_lines` is called internally).
fn parse_kind_schema_content(display: &str, content: &str) -> Result<KindSchema, EngineError> {
    let clean_content = lillux::signature::strip_signature_lines(content);

    let data: serde_yaml::Value =
        serde_yaml::from_str(&clean_content).map_err(|e| EngineError::SchemaLoaderError {
            reason: format!("cannot parse YAML {display}: {e}"),
        })?;
    refuse_unknown_kind_schema_keys(display, &data)?;

    let location = data
        .get("location")
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!("{display}: missing required field `location.directory`"),
        })?;
    let directory = location
        .get("directory")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned())
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!("{display}: missing required field `location.directory`"),
        })?;
    let excluded_directories =
        parse_optional_string_seq(location, "excluded_directories", display)?;
    for excluded in &excluded_directories {
        if excluded.is_empty()
            || excluded == "."
            || excluded == ".."
            || excluded.contains('/')
            || excluded.contains('\\')
        {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: `location.excluded_directories` entries must be plain directory basenames, got `{excluded}`"
                ),
            });
        }
    }

    let resolution = parse_top_level_resolution(&data, display)?;
    let effective_trust = parse_effective_trust_policy(&data, display)?;
    let execution = parse_execution_schema(&data, display)?;
    let thread_profile = parse_non_execution_thread_profile(&data, execution.is_some(), display)?;
    let content = parse_kind_content_schema(&data, display)?;
    if content.is_some()
        && execution
            .as_ref()
            .and_then(|execution| execution.external_content.as_ref())
            .is_some()
    {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: kind cannot declare external content under both `content` and `execution`"
            ),
        });
    }

    let formats_seq = data
        .get("formats")
        .and_then(|v| v.as_sequence())
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!("{display}: missing required field `formats`"),
        })?;

    if formats_seq.is_empty() {
        return Err(EngineError::SchemaLoaderError {
            reason: format!("{display}: `formats` list is empty"),
        });
    }

    let mut extensions = Vec::new();
    for (i, entry) in formats_seq.iter().enumerate() {
        let entry_label = format!("formats[{i}]");

        let ext_seq = entry
            .get("extensions")
            .and_then(|v| v.as_sequence())
            .ok_or_else(|| EngineError::SchemaLoaderError {
                reason: format!("{display}: {entry_label} missing `extensions`"),
            })?;

        let ext_strs: Vec<String> = ext_seq
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_owned()))
            .collect();

        if ext_strs.is_empty() {
            return Err(EngineError::SchemaLoaderError {
                reason: format!("{display}: {entry_label} `extensions` list is empty"),
            });
        }

        let parser = entry
            .get("parser")
            .and_then(|v| v.as_str())
            .map(|s| s.to_owned())
            .ok_or_else(|| EngineError::SchemaLoaderError {
                reason: format!("{display}: {entry_label} missing `parser`"),
            })?;

        let sig_value = entry
            .get("signature")
            .ok_or_else(|| EngineError::SchemaLoaderError {
                reason: format!("{display}: {entry_label} missing `signature`"),
            })?;
        let signature = parse_signature_format_strict(sig_value, display)?;

        for ext in ext_strs {
            extensions.push(ExtensionSpec {
                ext,
                parser: parser.clone(),
                signature: signature.clone(),
            });
        }
    }

    let extraction_rules = parse_extraction_rules(&data, display)?;

    let composed_value_contract = match data.get("composed_value_contract") {
        Some(v) if !v.is_null() => {
            serde_yaml::from_value::<ValueShape>(v.clone()).map_err(|e| {
                EngineError::SchemaLoaderError {
                    reason: format!("{display}: invalid `composed_value_contract`: {e}"),
                }
            })?
        }
        _ => {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: missing required field `composed_value_contract` \
                    (declare `root_type: mapping, required: {{}}` for kinds with no \
                    boot-level shape constraint — absence is not a silent default)"
                ),
            });
        }
    };
    let source_value_contract = match data.get("source_value_contract") {
        Some(v) if !v.is_null() => Some(serde_yaml::from_value::<ValueShape>(v.clone()).map_err(
            |e| EngineError::SchemaLoaderError {
                reason: format!("{display}: invalid `source_value_contract`: {e}"),
            },
        )?),
        _ => None,
    };
    validate_history_policy_value_contract(execution.as_ref(), &composed_value_contract, display)?;
    validate_result_policy_value_contract(execution.as_ref(), &composed_value_contract, display)?;

    let composer = data
        .get("composer")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned())
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: kind schema missing required field `composer` \
                 (declare a native composer handler ID, e.g. \
                 `composer: handler:ryeos/core/identity` for kinds with no \
                 composition, or `composer: handler:ryeos/core/extends-chain`)"
            ),
        })?;

    // `composer_config` is opaque to the engine — composer handlers
    // own validation. Absence ⇒ Value::Null (handlers like
    // the `handler:ryeos/core/identity` composer binary explicitly accept Null).
    let composer_config = match data.get("composer_config") {
        Some(v) => yaml_to_json(v.clone()).map_err(|e| EngineError::SchemaLoaderError {
            reason: format!("{display}: invalid `composer_config`: {e}"),
        })?,
        None => Value::Null,
    };

    let runtime = match data.get("runtime") {
        Some(v) if !v.is_null() => Some(serde_yaml::from_value::<RuntimeSpec>(v.clone()).map_err(
            |e| EngineError::SchemaLoaderError {
                reason: format!("{display}: invalid `runtime` block: {e}"),
            },
        )?),
        _ => None,
    };

    // `inventory_kinds` (launching-side) and `inventory_schema_keys`
    // (inventoried-side) are both optional — most kinds need neither.
    // When present, they MUST be sequences of plain strings; a wrong
    // shape is a hard schema error rather than a silent default.
    let inventory_kinds = parse_optional_string_seq(&data, "inventory_kinds", display)?;
    let inventory_schema_keys = parse_optional_string_seq(&data, "inventory_schema_keys", display)?;
    let inventory_policy = match data.get("inventory_policy") {
        Some(value) if !value.is_null() => serde_yaml::from_value::<InventoryPolicy>(value.clone())
            .map_err(|error| EngineError::SchemaLoaderError {
                reason: format!("{display}: invalid `inventory_policy`: {error}"),
            })?,
        _ => InventoryPolicy::default(),
    };
    validate_inventory_policy(&inventory_policy, display)?;
    let launch_trust = match data.get("launch_trust") {
        Some(value) if !value.is_null() => {
            let policy = serde_yaml::from_value::<launch_trust::LaunchTrustPolicy>(value.clone())
                .map_err(|error| EngineError::SchemaLoaderError {
                reason: format!("{display}: invalid `launch_trust`: {error}"),
            })?;
            policy.validate(display)?;
            Some(policy)
        }
        _ => None,
    };
    let project_shadowing = match data.get("project_shadowing") {
        Some(value) if !value.is_null() => {
            serde_yaml::from_value::<ProjectShadowing>(value.clone()).map_err(|error| {
                EngineError::SchemaLoaderError {
                    reason: format!("{display}: invalid `project_shadowing`: {error}"),
                }
            })?
        }
        _ => ProjectShadowing::default(),
    };
    let runtime_authoring = match data.get("runtime_authoring") {
        Some(value) if !value.is_null() => {
            serde_yaml::from_value::<RuntimeAuthoring>(value.clone()).map_err(|error| {
                EngineError::SchemaLoaderError {
                    reason: format!("{display}: invalid `runtime_authoring`: {error}"),
                }
            })?
        }
        _ => RuntimeAuthoring::default(),
    };
    let standing_endorsement = match data.get("standing_endorsement") {
        Some(value) if !value.is_null() => {
            serde_yaml::from_value::<StandingEndorsement>(value.clone()).map_err(|error| {
                EngineError::SchemaLoaderError {
                    reason: format!("{display}: invalid `standing_endorsement`: {error}"),
                }
            })?
        }
        _ => StandingEndorsement::default(),
    };
    let version = match data.get("version") {
        None => None,
        Some(value) => {
            let version = value
                .as_str()
                .filter(|version| {
                    crate::bundle_requirement::ComparableVersion::parse(version).is_some()
                        && crate::bundle_requirement::is_canonical_version(version)
                })
                .ok_or_else(|| EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: `version` must be a comparable version in three parts, such as \"1.7.0\"; a bundle's kind requirement is checked against it"
                    ),
                })?;
            Some(version.to_owned())
        }
    };
    let activation = match data.get("activation") {
        Some(value) if !value.is_null() => serde_yaml::from_value::<Activation>(value.clone())
            .map_err(|error| EngineError::SchemaLoaderError {
                reason: format!("{display}: invalid `activation`: {error}"),
            })?,
        _ => Activation::default(),
    };
    let display_name = match data.get("display_name") {
        Some(value) if !value.is_null() => {
            let declared =
                serde_yaml::from_value::<DisplayNameDecl>(value.clone()).map_err(|error| {
                    EngineError::SchemaLoaderError {
                        reason: format!("{display}: invalid `display_name`: {error}"),
                    }
                })?;
            declared.validate(display)?;
            Some(declared)
        }
        _ => None,
    };
    let form = match data.get("form") {
        Some(value) if !value.is_null() => {
            let declared =
                serde_yaml::from_value::<form::FormDecl>(value.clone()).map_err(|error| {
                    EngineError::SchemaLoaderError {
                        reason: format!("{display}: invalid `form`: {error}"),
                    }
                })?;
            declared.validate(display)?;
            Some(declared)
        }
        _ => None,
    };
    let root_executable = execution
        .as_ref()
        .and_then(|execution| execution.thread_profile.as_ref())
        .is_some_and(|profile| profile.root_executable);
    if root_executable && launch_trust.is_none() {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: a root-executable kind must declare `launch_trust` \
                 (allowed_spaces, allowed_trust, operator_may_admit)"
            ),
        });
    }

    if execution
        .as_ref()
        .and_then(|e| e.target.as_ref())
        .is_some_and(|t| t.request_format.is_some())
        && resolution
            .iter()
            .any(|step| matches!(step, ResolutionStepDecl::ResolveExtendsChain { .. }))
    {
        return Err(EngineError::SchemaLoaderError {
            reason: format!("{display}: current target request refuses inherited kind resolution"),
        });
    }
    Ok(KindSchema {
        directory,
        excluded_directories,
        extensions,
        extraction_rules,
        resolution,
        effective_trust,
        content,
        execution,
        thread_profile,
        composed_value_contract,
        composer,
        source_value_contract,
        composer_config,
        runtime,
        inventory_kinds,
        inventory_schema_keys,
        inventory_policy,
        launch_trust,
        project_shadowing,
        runtime_authoring,
        standing_endorsement,
        activation,
        version,
        display_name,
        form,
    })
}

/// Parse a non-executable kind's top-level `thread_profile`. Refused on an
/// executable kind (its profile lives under `execution`) and when it claims
/// root execution, which only an `execution` block can route.
fn parse_non_execution_thread_profile(
    data: &serde_yaml::Value,
    executable: bool,
    display: &str,
) -> Result<Option<ThreadProfileDecl>, EngineError> {
    let Some(value) = data.get("thread_profile") else {
        return Ok(None);
    };
    if executable {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: an executable kind declares its thread profile under \
                 `execution.thread_profile`, not at the top level"
            ),
        });
    }
    if !value.is_mapping() {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: `thread_profile` must be a mapping with explicit lifecycle flags"
            ),
        });
    }
    let profile = serde_yaml::from_value::<ThreadProfileDecl>(value.clone()).map_err(|e| {
        EngineError::SchemaLoaderError {
            reason: format!("{display}: invalid `thread_profile`: {e}"),
        }
    })?;
    if profile.root_executable {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: a non-executable kind's `thread_profile` must declare \
                 `root_executable: false`"
            ),
        });
    }
    Ok(Some(profile))
}

/// Every top-level key a kind schema may carry. A key outside this list is
/// refused rather than ignored, so a daemon that predates a kind-schema field
/// cannot load a schema whose meaning depends on it (for example a
/// `launch_trust` floor) as if the field were absent.
const KIND_SCHEMA_KEYS: &[&str] = &[
    "category",
    "version",
    "location",
    "formats",
    "metadata",
    "resolution",
    "effective_trust",
    "content",
    "execution",
    "composed_value_contract",
    "source_value_contract",
    "composer",
    "composer_config",
    "runtime",
    "inventory_kinds",
    "inventory_schema_keys",
    "inventory_policy",
    "launch_trust",
    "project_shadowing",
    "runtime_authoring",
    "standing_endorsement",
    "thread_profile",
    "activation",
    "display_name",
    "form",
];

fn refuse_unknown_kind_schema_keys(
    display: &str,
    data: &serde_yaml::Value,
) -> Result<(), EngineError> {
    let mapping = data
        .as_mapping()
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!("{display}: a kind schema must be a mapping"),
        })?;
    for key in mapping.keys() {
        let known = key
            .as_str()
            .is_some_and(|key| KIND_SCHEMA_KEYS.contains(&key));
        if !known {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: unknown top-level key `{}`",
                    key.as_str().unwrap_or("<non-string key>")
                ),
            });
        }
    }
    Ok(())
}

fn parse_kind_content_schema(
    data: &serde_yaml::Value,
    display: &str,
) -> Result<Option<KindContentSchema>, EngineError> {
    let Some(value) = data.get("content") else {
        return Ok(None);
    };
    let content: KindContentSchema =
        serde_yaml::from_value(value.clone()).map_err(|error| EngineError::SchemaLoaderError {
            reason: format!("{display}: invalid kind content declaration: {error}"),
        })?;
    validate_execution_external_content_decl(
        &content.external_content,
        display,
        "content.external_content",
    )?;
    Ok(Some(content))
}

fn validate_inventory_policy(policy: &InventoryPolicy, display: &str) -> Result<(), EngineError> {
    if let Some(admission) = policy.admission.as_ref() {
        let template = admission.capability_template.as_str();
        let remainder = template
            .replace("{kind}", "")
            .replace("{bare_id}", "")
            .replace("{canonical_ref}", "");
        let supported_braces = !remainder
            .chars()
            .any(|character| character == '{' || character == '}');
        if template.is_empty()
            || template.len() > 512
            || template.chars().any(char::is_whitespace)
            || template.chars().any(char::is_control)
            || !supported_braces
        {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: inventory_policy.admission.capability_template must be a bounded non-whitespace template using only {{kind}}, {{bare_id}}, and {{canonical_ref}}"
                ),
            });
        }
    }
    if policy.required_metadata.len() > 64 {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: inventory_policy.required_metadata exceeds the limit of 64"
            ),
        });
    }
    let mut seen = std::collections::HashSet::new();
    for field in &policy.required_metadata {
        let valid = !field.is_empty()
            && field.len() <= 64
            && field
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            && field
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_lowercase())
            && seen.insert(field);
        if !valid {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: inventory_policy.required_metadata contains invalid or duplicate field `{field}`"
                ),
            });
        }
    }
    Ok(())
}

fn parse_effective_trust_policy(
    data: &serde_yaml::Value,
    display: &str,
) -> Result<EffectiveTrustPolicy, EngineError> {
    let Some(value) = data.get("effective_trust") else {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: missing required field `effective_trust` \
                 (declare `include_references: true|false`)"
            ),
        });
    };
    let mapping = value
        .as_mapping()
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!("{display}: `effective_trust` must be a mapping"),
        })?;
    for key in mapping.keys() {
        let Some(key) = key.as_str() else {
            return Err(EngineError::SchemaLoaderError {
                reason: format!("{display}: `effective_trust` keys must be strings"),
            });
        };
        if key != "include_references" {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: unknown `effective_trust.{key}` \
                     (accepted: include_references)"
                ),
            });
        }
    }
    let include_references = match mapping
        .get(serde_yaml::Value::String("include_references".into()))
    {
        None => {
            return Err(EngineError::SchemaLoaderError {
                reason: format!("{display}: `effective_trust.include_references` is required"),
            });
        }
        Some(v) => v.as_bool().ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!("{display}: `effective_trust.include_references` must be a boolean"),
        })?,
    };
    Ok(EffectiveTrustPolicy { include_references })
}

fn parse_top_level_resolution(
    data: &serde_yaml::Value,
    display: &str,
) -> Result<Vec<ResolutionStepDecl>, EngineError> {
    let res_value = data
        .get("resolution")
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: top-level `resolution` is required; declare `resolution: []` \
                 for identity kinds"
            ),
        })?;
    let res_seq = res_value
        .as_sequence()
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!("{display}: `resolution` must be a sequence"),
        })?;
    let mut resolution = Vec::new();
    for item in res_seq {
        let step: ResolutionStepDecl =
            serde_yaml::from_value(item.clone()).map_err(|e| EngineError::SchemaLoaderError {
                reason: format!("{display}: invalid resolution step: {e}"),
            })?;
        resolution.push(step);
    }
    Ok(resolution)
}

fn parse_optional_string_seq(
    data: &serde_yaml::Value,
    key: &str,
    display: &str,
) -> Result<Vec<String>, EngineError> {
    match data.get(key) {
        None | Some(serde_yaml::Value::Null) => Ok(Vec::new()),
        Some(serde_yaml::Value::Sequence(seq)) => {
            let mut out = Vec::with_capacity(seq.len());
            for (i, v) in seq.iter().enumerate() {
                match v.as_str() {
                    Some(s) => out.push(s.to_owned()),
                    None => {
                        return Err(EngineError::SchemaLoaderError {
                            reason: format!("{display}: `{key}[{i}]` must be a string, got {v:?}"),
                        });
                    }
                }
            }
            Ok(out)
        }
        Some(other) => Err(EngineError::SchemaLoaderError {
            reason: format!("{display}: `{key}` must be a sequence of strings, got {other:?}"),
        }),
    }
}

fn yaml_to_json(value: serde_yaml::Value) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|e| e.to_string())
}

fn parse_signature_format_strict(
    value: &serde_yaml::Value,
    schema_path: &str,
) -> Result<SignatureEnvelope, EngineError> {
    let map = value
        .as_mapping()
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!("{schema_path}: `signature` must be a mapping"),
        })?;

    let prefix = map
        .iter()
        .find_map(|(k, v)| {
            if k.as_str() == Some("prefix") {
                v.as_str().map(|s| s.to_owned())
            } else {
                None
            }
        })
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!("{schema_path}: `signature.prefix` is required"),
        })?;

    let suffix = map.iter().find_map(|(k, v)| {
        if k.as_str() == Some("suffix") {
            v.as_str().map(|s| s.to_owned())
        } else {
            None
        }
    });

    let after_shebang = map
        .iter()
        .find_map(|(k, v)| {
            if k.as_str() == Some("after_shebang") {
                v.as_bool()
            } else {
                None
            }
        })
        .unwrap_or(false);

    Ok(SignatureEnvelope {
        prefix,
        suffix,
        after_shebang,
    })
}

fn parse_extraction_rules(
    data: &serde_yaml::Value,
    display: &str,
) -> Result<HashMap<String, MetadataRule>, EngineError> {
    let mapping = match data
        .get("metadata")
        .and_then(|v| v.get("rules"))
        .and_then(|v| v.as_mapping())
    {
        Some(m) => m,
        None => return Ok(HashMap::new()),
    };

    // Whitelist of accepted keys per rule. Anything else is a typed
    // schema error — fail-loud, no silent drops.
    const ACCEPTED_KEYS: &[&str] = &["from", "value", "key", "required", "match"];

    let mut rules = HashMap::new();
    for (k, v) in mapping {
        let field = k
            .as_str()
            .ok_or_else(|| EngineError::SchemaLoaderError {
                reason: format!("{display}: non-string key in `metadata.rules`"),
            })?
            .to_owned();

        let rule_map = v
            .as_mapping()
            .ok_or_else(|| EngineError::SchemaLoaderError {
                reason: format!("{display}: metadata.rules.{field} must be a mapping"),
            })?;

        // Reject unknown keys before any other parsing — keeps the
        // schema closed without sprinkling per-key validation.
        for (rk, _) in rule_map {
            let name = rk.as_str().ok_or_else(|| EngineError::SchemaLoaderError {
                reason: format!("{display}: non-string key in metadata.rules.{field}"),
            })?;
            if !ACCEPTED_KEYS.contains(&name) {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: metadata.rules.{field} unknown key `{name}` \
                         (accepted: {ACCEPTED_KEYS:?})"
                    ),
                });
            }
        }

        let rule_type = rule_map
            .iter()
            .find_map(|(rk, rv)| {
                if rk.as_str() == Some("from") {
                    rv.as_str().map(|s| s.to_owned())
                } else {
                    None
                }
            })
            .ok_or_else(|| EngineError::SchemaLoaderError {
                reason: format!("{display}: metadata.rules.{field} missing `from`"),
            })?;

        let extractor = match rule_type.as_str() {
            "filename" => ExtractionRule::Filename,
            "constant" => {
                let value = rule_map
                    .iter()
                    .find_map(|(rk, rv)| {
                        if rk.as_str() == Some("value") {
                            rv.as_str().map(|s| s.to_owned())
                        } else {
                            None
                        }
                    })
                    .ok_or_else(|| EngineError::SchemaLoaderError {
                        reason: format!(
                            "{display}: metadata.rules.{field} from=constant requires `value`"
                        ),
                    })?;
                ExtractionRule::Constant { value }
            }
            "path" => {
                let key = rule_map
                    .iter()
                    .find_map(|(rk, rv)| {
                        if rk.as_str() == Some("key") {
                            rv.as_str().map(|s| s.to_owned())
                        } else {
                            None
                        }
                    })
                    .ok_or_else(|| EngineError::SchemaLoaderError {
                        reason: format!(
                            "{display}: metadata.rules.{field} from=path requires `key`"
                        ),
                    })?;
                ExtractionRule::Path { key }
            }
            "path_string_seq" => {
                let key = rule_map
                    .iter()
                    .find_map(|(rk, rv)| {
                        if rk.as_str() == Some("key") {
                            rv.as_str().map(|s| s.to_owned())
                        } else {
                            None
                        }
                    })
                    .ok_or_else(|| EngineError::SchemaLoaderError {
                        reason: format!(
                            "{display}: metadata.rules.{field} from=path_string_seq requires `key`"
                        ),
                    })?;
                ExtractionRule::PathStringSeq { key }
            }
            "path_value" => {
                let key = rule_map
                    .iter()
                    .find_map(|(rk, rv)| {
                        if rk.as_str() == Some("key") {
                            rv.as_str().map(|s| s.to_owned())
                        } else {
                            None
                        }
                    })
                    .ok_or_else(|| EngineError::SchemaLoaderError {
                        reason: format!(
                            "{display}: metadata.rules.{field} from=path_value requires `key`"
                        ),
                    })?;
                ExtractionRule::PathValue { key }
            }
            "relative_dir" => {
                // Incompatible with `key:` and `match:`.
                if rule_map.iter().any(|(rk, _)| rk.as_str() == Some("key")) {
                    return Err(EngineError::SchemaLoaderError {
                        reason: format!(
                            "{display}: metadata.rules.{field} from=relative_dir does not accept `key` \
                             — the value is derived from the file's directory path"
                        ),
                    });
                }
                ExtractionRule::RelativeDir
            }
            other => {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!("{display}: metadata.rules.{field} unknown from `{other}`"),
                });
            }
        };

        // Per-rule path-anchoring attrs.
        let required = rule_map
            .iter()
            .find_map(|(rk, rv)| {
                if rk.as_str() == Some("required") {
                    Some(rv)
                } else {
                    None
                }
            })
            .map(|v| {
                v.as_bool().ok_or_else(|| EngineError::SchemaLoaderError {
                    reason: format!("{display}: metadata.rules.{field}.required must be a bool"),
                })
            })
            .transpose()?
            .unwrap_or(false);

        let match_kind = match rule_map.iter().find_map(|(rk, rv)| {
            if rk.as_str() == Some("match") {
                Some(rv)
            } else {
                None
            }
        }) {
            Some(v) => {
                let s = v.as_str().ok_or_else(|| EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: metadata.rules.{field}.match must be a string \
                         (filename | path)"
                    ),
                })?;
                let mk = match s {
                    "filename" => MatchKind::Filename,
                    "path" => MatchKind::Path,
                    other => {
                        return Err(EngineError::SchemaLoaderError {
                            reason: format!(
                                "{display}: metadata.rules.{field}.match unknown value \
                                 `{other}` (accepted: filename, path)"
                            ),
                        });
                    }
                };
                // Anchoring on a sequence rule is incoherent — the
                // anchor is always a scalar (filename stem or path
                // string). Fail-loud rather than silently skipping
                // at validate time.
                if matches!(extractor, ExtractionRule::PathStringSeq { .. }) {
                    return Err(EngineError::SchemaLoaderError {
                        reason: format!(
                            "{display}: metadata.rules.{field} cannot declare \
                             `match` on a `path_string_seq` extractor — anchors \
                             require a scalar value"
                        ),
                    });
                }
                if matches!(extractor, ExtractionRule::PathValue { .. }) {
                    return Err(EngineError::SchemaLoaderError {
                        reason: format!(
                            "{display}: metadata.rules.{field} cannot declare \
                             `match` on a `path_value` extractor — anchors \
                             require a scalar value"
                        ),
                    });
                }
                // RelativeDir derives from the path directly — matching
                // against the same path would be tautological.
                if matches!(extractor, ExtractionRule::RelativeDir) {
                    return Err(EngineError::SchemaLoaderError {
                        reason: format!(
                            "{display}: metadata.rules.{field} cannot declare \
                             `match` on a `relative_dir` extractor — the value \
                             IS the path, so matching would be tautological"
                        ),
                    });
                }
                Some(mk)
            }
            None => None,
        };

        rules.insert(
            field,
            MetadataRule {
                extractor,
                required,
                match_kind,
            },
        );
    }

    Ok(rules)
}

/// Parse the `execution` block from a kind schema.
///
/// Resolution is intentionally not accepted here. All kinds use the
/// top-level `resolution:` declaration; `execution:` only describes how
/// an already-effective item is consumed by launch/dispatch.
fn parse_execution_schema(
    data: &serde_yaml::Value,
    display: &str,
) -> Result<Option<ExecutionSchema>, EngineError> {
    let execution_value = match data.get("execution") {
        Some(v) => v,
        None => return Ok(None),
    };

    let _ = execution_value
        .as_mapping()
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!("{display}: `execution` must be a mapping"),
        })?;

    if execution_value.get("resolution").is_some() {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: `execution.resolution` is not supported; declare effective \
                 item resolution once at top-level `resolution:`"
            ),
        });
    }

    // The execution block is parsed key-by-key rather than through a single
    // serde struct. Make that strict: a signed schema field that the engine
    // ignores is worse than a load failure because it looks like policy while
    // granting no mechanics.
    const EXECUTION_KEYS: &[&str] = &[
        "aliases",
        "alias_max_depth",
        "terminator",
        "delegate",
        "thread_profile",
        "history_policy",
        "result_policy",
        "hooks",
        "external_content",
        "source_closure",
        "persistent_session",
        "effective_validator",
        "effect_class_ceiling",
        "workspace_access",
        "network_authority_ceiling",
        "pushed_head_declaration",
        "filesystem_authority_ceiling",
        "host_authority",
        "target",
        "endpoint",
        "resource_authority_ceiling",
        "subprocess_limits",
        "method_dispatch",
        "methods",
        "augmentation_methods",
        "launch_augmentations",
        // Kept in the recognized-key set solely so the explicit rejection
        // below can name the replacement. They are never parsed or accepted.
        "operations",
        "default_operation",
    ];
    for key in execution_value
        .as_mapping()
        .expect("execution mapping checked")
        .keys()
    {
        let key = key.as_str().ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!("{display}: execution keys must be strings"),
        })?;
        if !EXECUTION_KEYS.contains(&key) {
            return Err(EngineError::SchemaLoaderError {
                reason: format!("{display}: unknown execution field `{key}`"),
            });
        }
    }
    for (unsupported_key, replacement) in [
        ("operations", "methods"),
        ("default_operation", "method_dispatch.default"),
    ] {
        if execution_value.get(unsupported_key).is_some() {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: `execution.{unsupported_key}` is not a recognized key; \
                     use `execution.{replacement}` instead"
                ),
            });
        }
    }

    let mut aliases = HashMap::new();
    if let Some(aliases_value) = execution_value.get("aliases")
        && let Some(aliases_mapping) = aliases_value.as_mapping()
    {
        for (k, v) in aliases_mapping {
            if let (Some(key), Some(val)) = (k.as_str(), v.as_str()) {
                aliases.insert(key.to_owned(), val.to_owned());
            }
        }
    }

    let alias_max_depth = execution_value
        .get("alias_max_depth")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .unwrap_or(8);

    let terminator = if let Some(t_value) = execution_value.get("terminator") {
        let declaration: TerminatorDecl = serde_yaml::from_value(t_value.clone()).map_err(|e| {
            EngineError::SchemaLoaderError {
                reason: format!("{display}: invalid terminator declaration: {e}"),
            }
        })?;
        if let TerminatorDecl::Subprocess { protocol } = &declaration {
            protocol
                .validate()
                .map_err(|reason| EngineError::SchemaLoaderError {
                    reason: format!("{display}: invalid subprocess protocol selection: {reason}"),
                })?;
        }
        Some(declaration)
    } else {
        None
    };

    let delegate = parse_delegation_spec(execution_value, display)?;

    let thread_profile = parse_thread_profile(execution_value, display)?;

    let history_policy = match execution_value.get("history_policy") {
        Some(value) => {
            let decl = serde_yaml::from_value::<ThreadHistoryPolicyDecl>(value.clone()).map_err(
                |error| EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: invalid execution.history_policy declaration: {error}"
                    ),
                },
            )?;
            validate_history_policy_decl(&decl, display)?;
            Some(decl)
        }
        None => None,
    };

    let result_policy = match execution_value.get("result_policy") {
        Some(value) => {
            let decl = serde_yaml::from_value::<ThreadResultPolicyDecl>(value.clone()).map_err(
                |error| EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: invalid execution.result_policy declaration: {error}"
                    ),
                },
            )?;
            validate_policy_composed_path("result_policy", &decl.composed_path, display)?;
            Some(decl)
        }
        None => None,
    };

    let hooks =
        match execution_value.get("hooks") {
            Some(value) => {
                let declaration = serde_yaml::from_value::<ExecutionHooksDecl>(value.clone())
                    .map_err(|error| EngineError::SchemaLoaderError {
                        reason: format!("{display}: invalid execution.hooks declaration: {error}"),
                    })?;
                validate_execution_hooks_decl(&declaration, display)?;
                Some(declaration)
            }
            None => None,
        };

    let external_content = match execution_value.get("external_content") {
        Some(value) => {
            let declaration = serde_yaml::from_value::<KindExternalContentDecl>(value.clone())
                .map_err(|error| EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: invalid execution.external_content declaration: {error}"
                    ),
                })?;
            validate_execution_external_content_decl(
                &declaration,
                display,
                "execution.external_content",
            )?;
            Some(declaration)
        }
        None => None,
    };

    let source_closure = match execution_value.get("source_closure") {
        Some(value) => {
            let declaration = serde_yaml::from_value::<ExecutionSourceClosureDecl>(value.clone())
                .map_err(|error| EngineError::SchemaLoaderError {
                reason: format!("{display}: invalid execution.source_closure declaration: {error}"),
            })?;
            validate_execution_source_closure_decl(&declaration, display)?;
            Some(declaration)
        }
        None => None,
    };

    let persistent_session = match execution_value.get("persistent_session") {
        Some(value) => {
            let declaration = serde_yaml::from_value::<PersistentSessionDecl>(value.clone())
                .map_err(|error| EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: invalid execution.persistent_session declaration: {error}"
                    ),
                })?;
            if declaration.max_processes == 0
                || declaration.max_processes > 64
                // The current framed-session substrate serializes access to
                // each child process.  Do not let signed content advertise
                // multiplexing until request correlation, cancellation, and
                // backpressure have a real concurrent implementation.
                || declaration.max_inflight_per_process != 1
                || declaration.max_address_space_bytes < 64 * 1024 * 1024
                || declaration.max_address_space_bytes > 1024 * 1024 * 1024 * 1024
                || declaration.max_cpu_seconds == 0
                || declaration.max_cpu_seconds > 7 * 24 * 60 * 60
                || declaration.real_uid_process_limit == 0
                || declaration.max_real_uid_process_limit
                    < declaration.real_uid_process_limit
                || declaration.max_real_uid_process_limit > 4096
                || declaration.resource_overrides_path.as_ref().is_some_and(|path| {
                    path.is_empty()
                        || path.iter().any(|segment| {
                            segment.trim().is_empty()
                                || segment.contains('.')
                                || segment.chars().any(char::is_control)
                        })
                })
                || (declaration.resource_overrides_path.is_none()
                    && declaration.max_real_uid_process_limit
                        != declaration.real_uid_process_limit)
                || declaration.ready_timeout_ms == 0
                || declaration.ready_timeout_ms > 10 * 60 * 1000
                || declaration.request_timeout_ms == 0
                || declaration.idle_timeout_ms == 0
                || !persistent_session_ceilings_are_valid(&declaration)
            {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: execution.persistent_session resource bounds are outside substrate limits"
                    ),
                });
            }
            Some(declaration)
        }
        None => None,
    };

    let effective_validator = match execution_value.get("effective_validator") {
        Some(value) => {
            let declaration = serde_yaml::from_value::<EffectiveValidatorDecl>(value.clone())
                .map_err(|error| EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: invalid execution.effective_validator declaration: {error}"
                    ),
                })?;
            if declaration.handler.trim().is_empty() {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: execution.effective_validator.handler must not be empty"
                    ),
                });
            }
            Some(declaration)
        }
        None => None,
    };

    let effect_class_ceiling = match execution_value.get("effect_class_ceiling") {
        Some(value) => {
            let declaration = serde_yaml::from_value::<EffectClassCeilingDecl>(value.clone())
                .map_err(|error| EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: invalid execution.effect_class_ceiling declaration: {error}"
                    ),
                })?;
            if let EffectClassSource::Path(path) = &declaration.source
                && (path.is_empty() || path.iter().any(|segment| segment.trim().is_empty()))
            {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: execution.effect_class_ceiling.path must contain non-empty segments"
                    ),
                });
            }
            Some(declaration)
        }
        None => None,
    };

    let workspace_access = match execution_value.get("workspace_access") {
        Some(value) => {
            let declaration = serde_yaml::from_value::<WorkspaceAccessDecl>(value.clone())
                .map_err(|error| EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: invalid execution.workspace_access declaration: {error}"
                    ),
                })?;
            if let WorkspaceAccessSource::Path(path) = &declaration.source
                && (path.is_empty()
                    || path
                        .iter()
                        .any(|segment| segment.trim().is_empty() || segment.contains('.')))
            {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: execution.workspace_access.path must contain canonical non-empty segments"
                    ),
                });
            }
            Some(declaration)
        }
        None => None,
    };

    let network_authority_ceiling = match execution_value.get("network_authority_ceiling") {
        Some(value) => {
            let declaration =
                serde_yaml::from_value::<NetworkAuthorityCeilingDecl>(value.clone()).map_err(
                    |error| EngineError::SchemaLoaderError {
                        reason: format!(
                            "{display}: invalid execution.network_authority_ceiling declaration: {error}"
                        ),
                    },
                )?;
            if declaration.path.is_empty()
                || declaration
                    .path
                    .iter()
                    .any(|segment| segment.trim().is_empty() || segment.contains('.'))
            {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: execution.network_authority_ceiling.path must contain canonical non-empty segments"
                    ),
                });
            }
            Some(declaration)
        }
        None => None,
    };

    let pushed_head_declaration = match execution_value.get("pushed_head_declaration") {
        Some(value) => {
            let declaration = serde_yaml::from_value::<PushedHeadDeclarationDecl>(value.clone())
                .map_err(|error| EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: invalid execution.pushed_head_declaration declaration: {error}"
                    ),
                })?;
            if declaration.path.is_empty()
                || declaration.path.iter().any(|segment| {
                    segment.trim().is_empty() || segment.trim() != segment || segment.contains('.')
                })
            {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: execution.pushed_head_declaration.path must contain canonical non-empty segments"
                    ),
                });
            }
            Some(declaration)
        }
        None => None,
    };

    let filesystem_authority_ceiling = match execution_value.get("filesystem_authority_ceiling") {
        Some(value) => {
            let declaration = serde_yaml::from_value::<FilesystemAuthorityCeilingDecl>(
                value.clone(),
            )
            .map_err(|error| EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: invalid execution.filesystem_authority_ceiling declaration: {error}"
                ),
            })?;
            if declaration.path.is_empty()
                || declaration.path.iter().any(|segment| {
                    segment.trim().is_empty() || segment.trim() != segment || segment.contains('.')
                })
            {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: execution.filesystem_authority_ceiling.path must contain canonical non-empty segments"
                    ),
                });
            }
            Some(declaration)
        }
        None => None,
    };

    let host_authority =
        match execution_value.get("host_authority") {
            Some(value) => {
                let declaration = serde_yaml::from_value::<HostAuthorityDecl>(value.clone())
                    .map_err(|error| EngineError::SchemaLoaderError {
                        reason: format!(
                            "{display}: invalid execution.host_authority declaration: {error}"
                        ),
                    })?;
                declaration.validate(display)?;
                Some(declaration)
            }
            None => None,
        };

    let subprocess_limits = match execution_value.get("subprocess_limits") {
        Some(value) => {
            let declaration = serde_yaml::from_value::<SubprocessLimitsDecl>(value.clone())
                .map_err(|error| EngineError::SchemaLoaderError {
                    reason: format!("{display}: invalid execution.subprocess_limits: {error}"),
                })?;
            if declaration.path.is_empty()
                || declaration.path.iter().any(|segment| {
                    segment.trim().is_empty() || segment.trim() != segment || segment.contains('.')
                })
            {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: execution.subprocess_limits.path must contain canonical non-empty segments"
                    ),
                });
            }
            Some(declaration)
        }
        None => None,
    };

    let target = match execution_value.get("target") {
        Some(value) => {
            let declaration = serde_yaml::from_value::<ExecutionTargetDecl>(value.clone())
                .map_err(|error| EngineError::SchemaLoaderError {
                    reason: format!("{display}: invalid execution.target declaration: {error}"),
                })?;
            if declaration.path.is_empty()
                || declaration.path.iter().any(|segment| {
                    segment.trim().is_empty()
                        || segment.trim() != segment
                        || segment.contains('.')
                        || segment.chars().any(char::is_control)
                })
            {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: execution.target.path must contain canonical non-empty segments"
                    ),
                });
            }
            declaration
                .limits
                .validate()
                .map_err(|error| EngineError::SchemaLoaderError {
                    reason: format!("{display}: invalid execution.target limits: {error:#}"),
                })?;
            Some(declaration)
        }
        None => None,
    };

    let endpoint = match execution_value.get("endpoint") {
        Some(value) => {
            let declaration: ExecutionEndpointDecl = serde_yaml::from_value(value.clone())
                .map_err(|error| EngineError::SchemaLoaderError {
                    reason: format!("{display}: invalid execution.endpoint declaration: {error}"),
                })?;
            declaration
                .validate()
                .map_err(|error| EngineError::SchemaLoaderError {
                    reason: format!("{display}: {error:#}"),
                })?;
            Some(declaration)
        }
        None => None,
    };

    let resource_authority_ceiling = match execution_value.get("resource_authority_ceiling") {
        Some(value) => {
            let declaration = serde_yaml::from_value::<ResourceAuthorityCeilingDecl>(
                    value.clone(),
                )
                .map_err(|error| EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: invalid execution.resource_authority_ceiling declaration: {error}"
                    ),
                })?;
            if declaration.path.is_empty()
                || declaration.path.iter().any(|segment| {
                    segment.trim().is_empty()
                        || segment.trim() != segment
                        || segment.contains('.')
                        || segment.chars().any(char::is_control)
                })
            {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: execution.resource_authority_ceiling.path must contain canonical non-empty segments"
                    ),
                });
            }
            Some(declaration)
        }
        None => None,
    };

    // Parse method_dispatch (route + default method).
    let method_dispatch = if let Some(md_value) = execution_value.get("method_dispatch") {
        Some(
            serde_yaml::from_value::<MethodDispatchDecl>(md_value.clone()).map_err(|e| {
                EngineError::SchemaLoaderError {
                    reason: format!("{display}: invalid method_dispatch declaration: {e}"),
                }
            })?,
        )
    } else {
        None
    };

    // Parse methods (mapping keyed by method name; names are inherently
    // unique because YAML mappings reject duplicate keys).
    let mut methods = BTreeMap::new();
    if let Some(methods_value) = execution_value.get("methods") {
        let methods_map =
            methods_value
                .as_mapping()
                .ok_or_else(|| EngineError::SchemaLoaderError {
                    reason: format!("{display}: `execution.methods` must be a mapping"),
                })?;
        for (k, v) in methods_map {
            let name = k
                .as_str()
                .ok_or_else(|| EngineError::SchemaLoaderError {
                    reason: format!("{display}: method name must be a string"),
                })?
                .to_owned();
            let decl: MethodDecl =
                serde_yaml::from_value(v.clone()).map_err(|e| EngineError::SchemaLoaderError {
                    reason: format!("{display}: invalid method declaration `{name}`: {e}"),
                })?;
            validate_method_runtime_config_requirements(
                display,
                &format!("execution.methods.{name}.runtime_config"),
                &decl.runtime_config,
            )?;
            methods.insert(name, decl);
        }
    }

    let mut augmentation_methods = BTreeMap::new();
    if let Some(methods_value) = execution_value.get("augmentation_methods") {
        let methods_map =
            methods_value
                .as_mapping()
                .ok_or_else(|| EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: `execution.augmentation_methods` must be a mapping"
                    ),
                })?;
        for (key, value) in methods_map {
            let name = key
                .as_str()
                .ok_or_else(|| EngineError::SchemaLoaderError {
                    reason: format!("{display}: augmentation method name must be a string"),
                })?
                .to_owned();
            let declaration: AugmentationMethodDecl = serde_yaml::from_value(value.clone())
                .map_err(|error| EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: invalid augmentation method declaration `{name}`: {error}"
                    ),
                })?;
            validate_method_runtime_config_requirements(
                display,
                &format!("execution.augmentation_methods.{name}.runtime_config"),
                &declaration.runtime_config,
            )?;
            augmentation_methods.insert(name, declaration);
        }
    }
    if let Some(overlap) = augmentation_methods
        .keys()
        .find(|name| methods.contains_key(*name))
    {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: private augmentation method `{overlap}` is also declared in `execution.methods`; private augmentation methods cannot be generically dispatched"
            ),
        });
    }

    // Validate: a method-bearing schema MUST declare method_dispatch,
    // and a method_dispatch only makes sense alongside methods.
    match (&method_dispatch, methods.is_empty()) {
        (None, false) => {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: kind declares `methods` but no `method_dispatch` \
                     (declare `method_dispatch: {{ via: runtime_registry, protocol: <protocol-ref>, default: <method> }}`)"
                ),
            });
        }
        (Some(_), true) => {
            return Err(EngineError::SchemaLoaderError {
                reason: format!("{display}: kind declares `method_dispatch` but no `methods`"),
            });
        }
        _ => {}
    }

    // Validate: the default method, when declared, must name a method.
    if let Some(md) = &method_dispatch
        && let Some(default) = &md.default
        && !methods.contains_key(default)
    {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: method_dispatch.default `{default}` does not match any declared method"
            ),
        });
    }

    // Parse launch_augmentations
    let mut launch_augmentations = Vec::new();
    if let Some(la_value) = execution_value.get("launch_augmentations")
        && let Some(la_seq) = la_value.as_sequence()
    {
        for item in la_seq {
            let aug: LaunchAugmentationDecl =
                serde_yaml::from_value(item.clone()).map_err(|e| {
                    EngineError::SchemaLoaderError {
                        reason: format!("{display}: invalid launch_augmentations entry: {e}"),
                    }
                })?;
            launch_augmentations.push(aug);
        }
    }

    // Mixed-dispatch reject: methods + terminator or methods + delegate
    if !methods.is_empty() && (terminator.is_some() || delegate.is_some()) {
        let conflict = if terminator.is_some() {
            "terminator"
        } else {
            "delegate"
        };
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: kind declares methods and {conflict}; mixed dispatch is forbidden"
            ),
        });
    }
    if persistent_session.is_some()
        && !matches!(terminator, Some(TerminatorDecl::Subprocess { .. }))
    {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: execution.persistent_session requires a subprocess terminator"
            ),
        });
    }

    // S1: load-time non-actionable schema rejection. A kind that
    // declares `execution:` MUST declare at least one routing
    // primitive the dispatcher can act on:
    //   * a `terminator` (InProcess / Subprocess)
    //   * one or more `aliases` (which may include an `@<own_kind>`
    //     entry the dispatch loop walks via `FollowAlias`, OR
    //     `@<other>` entries used by `plan_builder` for tool-chain
    //     `executor_id` resolution — both are legitimate uses of the
    //     same field)
    //   * a `delegate` block (explicit registry/etc. routing)
    //   * non-empty `methods` (schema-declared method surface —
    //     relaxed executable invariant: methods alone qualifies)
    //
    // Pre-V5.4 the dispatcher silently consulted
    // `RuntimeRegistry::lookup_for` when a schema had a
    // `thread_profile` but no terminator/aliases. That implicit
    // fallback is gone: a schema must opt in to registry routing via
    // `delegate: { via: runtime_registry }`.
    //
    // Note: we do NOT require mutual exclusion among the three. The
    // tool kind, for example, declares `terminator: subprocess` AND
    // `aliases: { "@subprocess": ... }` — the alias serves the
    // tool-chain `executor_id` mechanism in `plan_builder`, not the
    // dispatch loop. Precedence in the dispatch loop is fixed
    // (terminator > `@<own_kind>` alias > delegate); a schema author
    // declaring more than one is exercising different mechanisms,
    // not creating dispatcher ambiguity.
    let has_routing_primitive =
        terminator.is_some() || !aliases.is_empty() || delegate.is_some() || !methods.is_empty();
    if !has_routing_primitive {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: kind declares `execution:` block but none of \
                 `terminator`, `aliases`, `delegate`, or `methods` — schema cannot be \
                 dispatched. Add a terminator, an `@<kind>` alias chain, \
                 `delegate: {{ via: runtime_registry }}`, or a `methods:` block."
            ),
        });
    }

    Ok(Some(ExecutionSchema {
        aliases,
        alias_max_depth,
        terminator,
        delegate,
        thread_profile,
        history_policy,
        result_policy,
        hooks,
        external_content,
        source_closure,
        persistent_session,
        effective_validator,
        effect_class_ceiling,
        workspace_access,
        network_authority_ceiling,
        pushed_head_declaration,
        filesystem_authority_ceiling,
        host_authority,
        target,
        endpoint,
        resource_authority_ceiling,
        subprocess_limits,
        method_dispatch,
        methods,
        augmentation_methods,
        launch_augmentations,
    }))
}

fn validate_execution_hooks_decl(
    declaration: &ExecutionHooksDecl,
    display: &str,
) -> Result<(), EngineError> {
    if declaration.authored_path.is_empty()
        || declaration.authored_path.iter().any(|part| {
            part.is_empty()
                || !part.chars().all(|character| {
                    character == '_' || character == '-' || character.is_ascii_alphanumeric()
                })
        })
        || declaration.plan_derived.is_empty()
        || declaration.events.is_empty()
    {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: execution.hooks requires a non-empty authored_path, plan_derived, and events map"
            ),
        });
    }
    if declaration.plan_derived != crate::hooks::EFFECTIVE_HOOK_PLAN_DERIVED_KEY {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: execution.hooks.plan_derived must be `{}`",
                crate::hooks::EFFECTIVE_HOOK_PLAN_DERIVED_KEY
            ),
        });
    }
    for (event, contract) in &declaration.events {
        if event.is_empty()
            || contract.context_contract.schema != crate::hooks::HOOK_CONTEXT_SCHEMA
            || contract.context_contract.allowed_roots.is_empty()
            || contract.allowed_results.is_empty()
        {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: execution.hooks event `{event}` has an invalid context/result contract"
                ),
            });
        }
    }
    Ok(())
}

fn validate_execution_external_content_decl(
    declaration: &KindExternalContentDecl,
    display: &str,
    field: &str,
) -> Result<(), EngineError> {
    let mount_roots = declaration
        .allowed_mount_roots
        .iter()
        .collect::<BTreeSet<_>>();
    if mount_roots.is_empty() || mount_roots.len() != declaration.allowed_mount_roots.len() {
        return Err(EngineError::SchemaLoaderError {
            reason: format!("{display}: {field}.allowed_mount_roots must be nonempty and unique"),
        });
    }
    if declaration.realization_derived != crate::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY
    {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: {field}.realization_derived must be `{}`",
                crate::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY
            ),
        });
    }
    if declaration.max_declarations == 0
        || declaration.max_declarations > crate::external_content::MAX_DECLARATIONS_PER_ITEM
    {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: {field}.max_declarations must be within 1..={} ",
                crate::external_content::MAX_DECLARATIONS_PER_ITEM
            ),
        });
    }
    if let Some(grant) = &declaration.large_content
        && let Some(max_total_bytes) = grant.max_total_bytes
        && (max_total_bytes == 0
            || max_total_bytes > ryeos_state::objects::MAX_LARGE_CONTENT_TOTAL_BYTES)
    {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: {field}.large_content.max_total_bytes must be \
                 within 1..={}",
                ryeos_state::objects::MAX_LARGE_CONTENT_TOTAL_BYTES
            ),
        });
    }
    let mut seen = std::collections::BTreeSet::new();
    for root in &declaration.allowed_roots {
        if !matches!(
            root.as_str(),
            "project_files" | "node_files" | "bundle:own" | "bundle_binary:own"
        ) {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: {field}.allowed_roots contains unsupported root class `{root}`"
                ),
            });
        }
        if !seen.insert(root) {
            return Err(EngineError::SchemaLoaderError {
                reason: format!("{display}: {field}.allowed_roots contains duplicate `{root}`"),
            });
        }
    }
    Ok(())
}

fn validate_execution_source_closure_decl(
    declaration: &ExecutionSourceClosureDecl,
    display: &str,
) -> Result<(), EngineError> {
    if declaration.derived != ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: execution.source_closure.derived must be `{}`",
                ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY
            ),
        });
    }
    if declaration.max_files == 0
        || declaration.max_files > ryeos_state::objects::MAX_SOURCE_FILES
        || declaration.max_total_bytes == 0
        || declaration.max_total_bytes > ryeos_state::objects::MAX_SOURCE_TOTAL_BYTES
        || declaration.max_file_bytes == 0
        || declaration.max_file_bytes > ryeos_state::objects::MAX_SOURCE_FILE_BYTES
        || declaration.max_file_bytes > declaration.max_total_bytes
        || declaration.max_depth == 0
        || declaration.max_depth > 64
    {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: execution.source_closure bounds exceed the substrate ceiling"
            ),
        });
    }
    match (&declaration.location, declaration.testimony) {
        (
            SourceClosureLocationDecl::ItemNamespace,
            SourceClosureTestimonyDecl::OwnerSignedFiles,
        ) => {}
        (
            SourceClosureLocationDecl::OwnerRelativeSource { path },
            SourceClosureTestimonyDecl::OwnerSignedDigest,
        ) => {
            if path.len() != 1 {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: owner-relative source must name one root-verbatim item field"
                    ),
                });
            }
            validate_source_declaration_path(&path[0]).map_err(|reason| {
                EngineError::SchemaLoaderError {
                    reason: format!("{display}: {reason}"),
                }
            })?;
        }
        _ => {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: execution.source_closure location and testimony are incompatible"
                ),
            });
        }
    }
    Ok(())
}

fn validate_source_declaration_path(value: &str) -> Result<(), &'static str> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte == b'_' || byte == b'-' || byte.is_ascii_alphanumeric())
    {
        return Err("source declaration path is not a canonical field name");
    }
    Ok(())
}

fn validate_history_policy_decl(
    decl: &ThreadHistoryPolicyDecl,
    display: &str,
) -> Result<(), EngineError> {
    validate_policy_composed_path("history_policy", &decl.composed_path, display)
}

fn validate_policy_composed_path(
    policy_name: &str,
    composed_path: &str,
    display: &str,
) -> Result<(), EngineError> {
    let mut chars = composed_path.chars();
    let starts_valid = chars
        .next()
        .is_some_and(|ch| ch == '_' || ch.is_ascii_alphabetic());
    let rest_valid = chars.all(|ch| ch == '_' || ch == '-' || ch.is_ascii_alphanumeric());
    if !starts_valid || !rest_valid {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: execution.{policy_name}.composed_path `{composed_path}` is invalid; use one ASCII identifier key"
            ),
        });
    }
    Ok(())
}

fn validate_result_policy_value_contract(
    execution: Option<&ExecutionSchema>,
    contract: &ValueShape,
    display: &str,
) -> Result<(), EngineError> {
    let Some(declaration) = execution.and_then(|value| value.result_policy.as_ref()) else {
        return Ok(());
    };
    let supports_projection = matches!(
        execution.and_then(|value| value.terminator.as_ref()),
        Some(TerminatorDecl::InProcess { capabilities, .. })
            if capabilities.durable_result_projection
    );
    if !supports_projection {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: execution.result_policy requires an in-process terminator declaring capabilities.durable_result_projection"
            ),
        });
    }
    let field = contract
        .optional
        .get(&declaration.composed_path)
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: execution.result_policy.composed_path `{}` must be admitted as an optional string in composed_value_contract",
                declaration.composed_path
            ),
        })?;
    let valid = matches!(
        field,
        FieldType::Single {
            prim: PrimType::String,
            enum_values: Some(values),
            nested_contract: None,
            element_type: None,
        } if values == &["full".to_owned(), "digest_only".to_owned()]
    );
    if !valid {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: composed_value_contract.{} must be exactly the string enum [full, digest_only]",
                declaration.composed_path
            ),
        });
    }
    Ok(())
}

fn validate_history_policy_value_contract(
    execution: Option<&ExecutionSchema>,
    contract: &ValueShape,
    display: &str,
) -> Result<(), EngineError> {
    let Some(declaration) = execution.and_then(|value| value.history_policy.as_ref()) else {
        return Ok(());
    };
    let field = contract
        .optional
        .get(&declaration.composed_path)
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: execution.history_policy.composed_path `{}` must be admitted as an optional mapping in composed_value_contract",
                declaration.composed_path
            ),
        })?;
    let history_contract =
        nested_mapping_contract(field).ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: composed_value_contract.{} must be a mapping with a nested contract",
                declaration.composed_path
            ),
        })?;
    let retention = history_contract
        .required
        .get("retention")
        .and_then(nested_mapping_contract)
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: composed_value_contract.{}.retention must be a required mapping with a nested contract",
                declaration.composed_path
            ),
        })?;
    let terminal_for_is_string = matches!(
        retention.required.get("terminal_for"),
        Some(FieldType::Single {
            prim: PrimType::String,
            ..
        })
    );
    if !terminal_for_is_string {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: composed_value_contract.{}.retention.terminal_for must be a required string",
                declaration.composed_path
            ),
        });
    }
    Ok(())
}

fn nested_mapping_contract(field: &FieldType) -> Option<&ValueShape> {
    match field {
        FieldType::Single {
            prim: PrimType::Mapping,
            nested_contract: Some(contract),
            ..
        } => Some(contract),
        _ => None,
    }
}

/// Parse the `execution.thread_profile` block from a kind schema.
///
/// Mapping-only. The old string form is intentionally rejected so
/// thread lifecycle flags are explicit schema data, not parser defaults.
fn parse_thread_profile(
    execution_value: &serde_yaml::Value,
    display: &str,
) -> Result<Option<ThreadProfileDecl>, EngineError> {
    let Some(tp_value) = execution_value.get("thread_profile") else {
        return Ok(None);
    };

    if !tp_value.is_mapping() {
        return Err(EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: `execution.thread_profile` must be a mapping \
                 with explicit lifecycle flags"
            ),
        });
    }

    let declared = serde_yaml::from_value::<ThreadProfileDecl>(tp_value.clone()).map_err(|e| {
        EngineError::SchemaLoaderError {
            reason: format!("{display}: invalid `execution.thread_profile`: {e}"),
        }
    })?;
    // A kind whose acts come from each item has no kind-level interrupt or
    // follow-up fact; a stale key would keep looking authoritative.
    if declared.acts_from_item {
        for key in ["supports_interrupt", "supports_operator_followup"] {
            if tp_value.get(key).is_some() {
                return Err(EngineError::SchemaLoaderError {
                    reason: format!(
                        "{display}: thread_profile_stale_act_key: `{key}` is declared beside \
                         `acts_from_item: true`; the acts come from each item, so the key is refused"
                    ),
                });
            }
        }
    }
    Ok(Some(declared))
}

fn validate_method_runtime_config_requirements(
    display: &str,
    field_path: &str,
    requirements: &BTreeMap<String, MethodRuntimeConfigRequirement>,
) -> Result<(), EngineError> {
    for (name, requirement) in requirements {
        if name.trim().is_empty() {
            return Err(EngineError::SchemaLoaderError {
                reason: format!("{display}: {field_path} contains an empty config name"),
            });
        }

        let config_id = requirement.path.trim();
        if config_id.is_empty() {
            return Err(EngineError::SchemaLoaderError {
                reason: format!("{display}: {field_path}.{name}.path must be non-empty"),
            });
        }

        let path = Path::new(config_id);
        if path.is_absolute() {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: {field_path}.{name}.path must be a config id, not an absolute path"
                ),
            });
        }
        if path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(EngineError::SchemaLoaderError {
                reason: format!("{display}: {field_path}.{name}.path must not contain `..`"),
            });
        }
        if config_id.ends_with(".yaml") || config_id.ends_with(".yml") {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: {field_path}.{name}.path must be a config id without .yaml/.yml suffix"
                ),
            });
        }
    }
    Ok(())
}

/// Parse the `execution.delegate` block from a kind schema. Returns
/// `None` when no delegation is declared. Closed-enum on `via`: any
/// mechanism name not in the Rust enum is a hard parse error.
fn parse_delegation_spec(
    execution_value: &serde_yaml::Value,
    display: &str,
) -> Result<Option<DelegationSpec>, EngineError> {
    let Some(d_value) = execution_value.get("delegate") else {
        return Ok(None);
    };
    let mapping = d_value
        .as_mapping()
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!("{display}: `execution.delegate` must be a mapping"),
        })?;
    let via_str = mapping
        .get(serde_yaml::Value::String("via".to_string()))
        .and_then(|v| v.as_str())
        .ok_or_else(|| EngineError::SchemaLoaderError {
            reason: format!(
                "{display}: `execution.delegate` requires a `via` field \
                 (known: runtime_registry)"
            ),
        })?;
    let via = match via_str {
        "runtime_registry" => {
            let serves_kind = mapping
                .get(serde_yaml::Value::String("serves_kind".to_string()))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            DelegationVia::RuntimeRegistry { serves_kind }
        }
        other => {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "{display}: unknown delegation mechanism `{other}` \
                     (known: runtime_registry)"
                ),
            });
        }
    };
    Ok(Some(DelegationSpec { via }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::{TrustStore, TrustedSigner};
    use base64::Engine;
    use lillux::crypto::Ed25519SigningKey;
    use std::fs;

    fn persistent_session_decl_fixture() -> PersistentSessionDecl {
        serde_yaml::from_str(
            "max_processes: 1\nmax_inflight_per_process: 1\nmax_address_space_bytes: 17179869184\nmax_cpu_seconds: 3600\nreal_uid_process_limit: 512\nmax_real_uid_process_limit: 4096\nmax_address_space_bytes_ceiling: 34359738368\nmax_cpu_seconds_ceiling: 86400\nrequest_timeout_ms_ceiling: 28800000\nidle_timeout_ms_ceiling: 28800000\nmax_lifetime_seconds_ceiling: 603600\nready_timeout_ms: 600000\nrequest_timeout_ms: 3600000\nidle_timeout_ms: 1800000\n",
        )
        .unwrap()
    }

    #[test]
    fn persistent_session_decl_requires_every_signed_ceiling() {
        let declaration = persistent_session_decl_fixture();
        assert_eq!(declaration.max_lifetime_seconds_ceiling, 603_600);
        assert!(persistent_session_ceilings_are_valid(&declaration));
        for field in [
            "max_real_uid_process_limit",
            "max_address_space_bytes_ceiling",
            "max_cpu_seconds_ceiling",
            "request_timeout_ms_ceiling",
            "idle_timeout_ms_ceiling",
            "max_lifetime_seconds_ceiling",
        ] {
            let mut value = serde_yaml::to_value(&declaration).unwrap();
            value.as_mapping_mut().unwrap().remove(field);
            assert!(
                serde_yaml::from_value::<PersistentSessionDecl>(value).is_err(),
                "{field} must be required"
            );
        }
    }

    #[test]
    fn persistent_session_ceilings_are_bounded_below_by_defaults_and_above_by_sanity() {
        let valid = persistent_session_decl_fixture();
        let mutations: [fn(&mut PersistentSessionDecl); 11] = [
            |d| d.max_address_space_bytes_ceiling = d.max_address_space_bytes - 1,
            |d| d.max_address_space_bytes_ceiling = 1024 * 1024 * 1024 * 1024 + 1,
            |d| d.max_cpu_seconds_ceiling = d.max_cpu_seconds - 1,
            |d| d.max_cpu_seconds_ceiling = PERSISTENT_SESSION_TIME_CEILING_SANITY_SECONDS + 1,
            |d| d.request_timeout_ms_ceiling = d.request_timeout_ms - 1,
            |d| {
                d.request_timeout_ms_ceiling =
                    PERSISTENT_SESSION_TIME_CEILING_SANITY_SECONDS * 1000 + 1
            },
            |d| d.idle_timeout_ms_ceiling = d.idle_timeout_ms - 1,
            |d| {
                d.idle_timeout_ms_ceiling =
                    PERSISTENT_SESSION_TIME_CEILING_SANITY_SECONDS * 1000 + 1
            },
            |d| d.max_lifetime_seconds_ceiling = 0,
            |d| d.max_lifetime_seconds_ceiling = PERSISTENT_SESSION_TIME_CEILING_SANITY_SECONDS + 1,
            |d| d.request_timeout_ms_ceiling = d.request_timeout_ms,
        ];
        for (index, mutate) in mutations.iter().enumerate() {
            let mut declaration = valid.clone();
            mutate(&mut declaration);
            // The last mutation is the boundary case: a ceiling equal to its
            // default is valid.
            assert_eq!(
                persistent_session_ceilings_are_valid(&declaration),
                index == mutations.len() - 1,
                "mutation {index}"
            );
        }
        // A request ceiling above the former fixed one-hour cap is admitted.
        assert!(valid.request_timeout_ms_ceiling > 60 * 60 * 1000);
    }

    #[test]
    fn string_seq_metadata_accepts_comma_separated_scalar() {
        let parsed = serde_json::json!({
            "required_secrets": "SUPABASE_URL, SUPABASE_SERVICE_KEY,, OXYLABS_PASSWORD "
        });

        assert_eq!(
            extract_string_seq_from_value(&parsed, "required_secrets"),
            vec![
                "SUPABASE_URL".to_string(),
                "SUPABASE_SERVICE_KEY".to_string(),
                "OXYLABS_PASSWORD".to_string(),
            ]
        );
    }

    #[test]
    fn string_seq_metadata_keeps_array_form() {
        let parsed = serde_json::json!({
            "required_secrets": ["SUPABASE_URL", "SUPABASE_SERVICE_KEY"]
        });

        assert_eq!(
            extract_string_seq_from_value(&parsed, "required_secrets"),
            vec![
                "SUPABASE_URL".to_string(),
                "SUPABASE_SERVICE_KEY".to_string(),
            ]
        );
    }

    const TOOL_SCHEMA: &str = "\
location:
  directory: tools
  excluded_directories: [lib]
formats:
  - extensions: [\".py\"]
    parser: parser:ryeos/core/python/tool-header
    signature:
      prefix: \"#\"
      after_shebang: true
  - extensions: [\".yaml\", \".yml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
  - extensions: [\".js\", \".ts\"]
    parser: parser:ryeos/core/javascript/javascript
    signature:
      prefix: \"//\"
  - extensions: [\".sh\"]
    parser: parser:ryeos/core/python/tool-header
    signature:
      prefix: \"#\"
      after_shebang: true
metadata:
  rules:
    name:
      from: filename
    version:
      from: path
      key: version
    executor_id:
      from: path
      key: executor_id
";

    const DIRECTIVE_SCHEMA: &str = "\
location:
  directory: directives
execution:
  aliases:
    \"@directive\": \"tool:ryeos/directive-runtime/runtime\"
formats:
  - extensions: [\".md\"]
    parser: parser:ryeos/core/markdown/directive
    signature:
      prefix: \"<!--\"
      suffix: \"-->\"
metadata:
  rules:
    executor_id:
      from: constant
      value: \"native:directive_orchestrator\"
    version:
      from: path
      key: version
";

    const SCHEMA_WITH_RESOLUTION: &str = "\
location:
  directory: directives
resolution:
  - step: resolve_extends_chain
  - step: resolve_references
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  thread_profile:
    name: directive_run
    root_executable: true
    supports_interrupt: false
    supports_continuation: false
  delegate:
    via: runtime_registry
formats:
  - extensions: [\".md\"]
    parser: parser:ryeos/core/markdown/directive
    signature:
      prefix: \"<!--\"
      suffix: \"-->\"
";

    fn test_signing_key() -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed(&[42u8; 32])
    }

    fn test_trust_store(sk: &Ed25519SigningKey) -> TrustStore {
        let vk = sk.public_key();
        let fp = crate::trust::compute_fingerprint(&vk);
        TrustStore::from_signers(vec![TrustedSigner {
            fingerprint: fp,
            verifying_key: vk,
            label: None,
        }])
    }

    fn sign_and_write_schema(dir: &Path, kind_name: &str, yaml: &str, sk: &Ed25519SigningKey) {
        let kind_dir = dir.join(kind_name);
        fs::create_dir_all(&kind_dir).unwrap();
        // Inject the now-mandatory composed_value_contract for tests
        // that only care about other fields. Tests that explicitly
        // exercise contract presence/absence include their own block.
        let yaml = if yaml.contains("composed_value_contract") {
            yaml.to_string()
        } else {
            format!("{yaml}composed_value_contract:\n  root_type: mapping\n  required: {{}}\n")
        };
        let yaml = if yaml.contains("effective_trust:") {
            yaml
        } else {
            format!("{yaml}effective_trust:\n  include_references: false\n")
        };
        let yaml = if yaml.contains("resolution:") {
            yaml
        } else {
            format!("{yaml}resolution: []\n")
        };
        let yaml = if yaml.contains("composer:") {
            yaml
        } else {
            format!("{yaml}composer: handler:ryeos/core/identity\n")
        };
        let signed = lillux::signature::sign_content(&yaml, sk, "#", None);
        fs::write(
            kind_dir.join(format!("{kind_name}.kind-schema.yaml")),
            signed,
        )
        .unwrap();
    }

    fn write_tool_schema(dir: &Path, sk: &Ed25519SigningKey) {
        sign_and_write_schema(dir, "tool", TOOL_SCHEMA, sk);
    }

    fn write_directive_schema(dir: &Path, sk: &Ed25519SigningKey) {
        sign_and_write_schema(dir, "directive", DIRECTIVE_SCHEMA, sk);
    }

    const SERVICE_SCHEMA: &str = "\
location:
  directory: services
formats:
  - extensions: [\".yaml\", \".yml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {}
metadata:
  rules:
    endpoint:
      from: path
      key: endpoint
    required_caps:
      from: path_string_seq
      key: required_caps
";

    fn write_service_schema(dir: &Path, sk: &Ed25519SigningKey) {
        sign_and_write_schema(dir, "service", SERVICE_SCHEMA, sk);
    }

    #[test]
    fn load_service_kind_schema() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        write_service_schema(&tmp, &sk);

        let reg = KindRegistry::load_base(std::slice::from_ref(&tmp), &ts).unwrap();

        let svc = reg
            .get("service")
            .expect("service kind should be registered");
        assert_eq!(svc.directory, "services");
        let exts = svc.extension_strs();
        assert!(exts.contains(&".yaml"));
        assert!(exts.contains(&".yml"));

        // Service has no runtime handlers (daemon-dispatched, not subprocess)
        assert!(svc.runtime.is_none());

        // Service has no execution aliases (no resolve_extends_chain)
        assert!(svc.execution.is_none());
    }

    #[test]
    fn a_kind_without_a_source_contract_has_none_and_one_with_it_loads() {
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);

        let plain = tempdir();
        write_service_schema(&plain, &sk);
        let reg = KindRegistry::load_base(std::slice::from_ref(&plain), &ts).unwrap();
        assert!(reg.get("service").unwrap().source_value_contract.is_none());

        let declared = tempdir();
        let yaml = format!(
            "{SERVICE_SCHEMA}source_value_contract:\n  root_type: mapping\n  required:\n    endpoint:\n      type: single\n      prim: string\n"
        );
        sign_and_write_schema(&declared, "service", &yaml, &sk);
        let reg = KindRegistry::load_base(std::slice::from_ref(&declared), &ts).unwrap();
        let contract = reg
            .get("service")
            .unwrap()
            .source_value_contract
            .as_ref()
            .expect("the declared source contract is kept");
        assert!(!contract.validate_instance(&serde_json::json!({})).is_ok());
        assert!(
            contract
                .validate_instance(&serde_json::json!({"endpoint": "x"}))
                .is_ok()
        );
    }

    #[test]
    fn a_malformed_source_contract_is_refused_at_schema_load() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = format!("{SERVICE_SCHEMA}source_value_contract:\n  root_type: not_a_type\n");
        sign_and_write_schema(&tmp, "service", &yaml, &sk);
        let err = KindRegistry::load_base(std::slice::from_ref(&tmp), &ts).unwrap_err();
        let msg = format!("{err:?}");
        assert!(
            msg.contains("invalid `source_value_contract`"),
            "expected the schema loader to name the key, got: {msg}"
        );
    }

    #[test]
    fn in_process_registry_discovery_uses_the_signed_terminator_not_a_kind_name() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let schema = "\
location:
  directory: daemon-operations
execution:
  terminator:
    kind: in_process
    registry: services
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
";
        sign_and_write_schema(&tmp, "daemon_operation", schema, &sk);

        let registry = KindRegistry::load_base(std::slice::from_ref(&tmp), &ts).unwrap();
        let selected = registry
            .kinds_for_in_process_registry(InProcessRegistryKind::Services)
            .map(|(kind, _)| kind)
            .collect::<Vec<_>>();

        assert_eq!(selected, ["daemon_operation"]);
        assert!(!registry.contains("service"));
    }

    /// A kind is run-resolved when no boot builder claimed it and its signed
    /// execution contract does not end in the node's own process.
    #[test]
    fn a_kind_no_builder_claims_and_that_runs_outside_the_node_is_run_resolved() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        write_tool_schema(&tmp, &sk);
        let in_process = "\
location:
  directory: daemon-operations
execution:
  terminator:
    kind: in_process
    registry: services
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
";
        sign_and_write_schema(&tmp, "daemon_operation", in_process, &sk);
        let registry = KindRegistry::load_base(std::slice::from_ref(&tmp), &ts).unwrap();

        // Until the last builder has run the claims answer nothing.
        assert!(!registry.boot_claims_sealed());
        assert!(!registry.kind_is_run_resolved("tool"));
        registry.seal_boot_claims();
        assert!(registry.boot_claims_sealed());

        // Nothing builds `tool` at boot and it runs in a child process.
        assert!(registry.kind_is_run_resolved("tool"));
        // The signed terminator, not a name, keeps an in-process kind out.
        assert!(!registry.kind_is_run_resolved("daemon_operation"));
        // An unknown kind is not run-resolved.
        assert!(!registry.kind_is_run_resolved("never_registered"));
        assert_eq!(registry.boot_directory("never_registered"), None);
    }

    /// A boot builder walking a kind's directory claims it, the directory is
    /// the schema's, and the claim is shared by clones.
    #[test]
    fn a_builder_walking_a_kind_directory_claims_the_kind_and_the_seal_closes_claiming() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        write_tool_schema(&tmp, &sk);
        write_directive_schema(&tmp, &sk);
        let registry = KindRegistry::load_base(std::slice::from_ref(&tmp), &ts).unwrap();
        assert_eq!(registry.boot_directory("tool"), Some("tools"));
        registry.seal_boot_claims();
        let engine_copy = registry.clone();
        assert!(!engine_copy.kind_is_run_resolved("tool"));
        assert!(engine_copy.kind_is_run_resolved("directive"));
        // Sealed: a kind nobody claimed cannot be claimed afterwards, and a
        // claimed one is still walked.
        assert_eq!(engine_copy.boot_directory("directive"), None);
        assert_eq!(engine_copy.boot_directory("tool"), Some("tools"));
    }

    #[test]
    fn load_from_temp_dir() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        write_tool_schema(&tmp, &sk);
        write_directive_schema(&tmp, &sk);

        let reg = KindRegistry::load_base(std::slice::from_ref(&tmp), &ts).unwrap();

        // Tool schema
        let tool = reg.get("tool").unwrap();
        assert_eq!(tool.directory, "tools");
        assert!(tool.execution.as_ref().is_none_or(|e| e.aliases.is_empty()));
        let tool_exts = tool.extension_strs();
        assert!(tool_exts.contains(&".py"));
        assert!(tool_exts.contains(&".ts"));
        assert!(tool_exts.contains(&".sh"));

        // Directive schema
        let dir = reg.get("directive").unwrap();
        assert_eq!(dir.directory, "directives");
        assert_eq!(
            dir.execution
                .as_ref()
                .and_then(|e| e.aliases.get("@directive"))
                .map(|s| s.as_str()),
            Some("tool:ryeos/directive-runtime/runtime")
        );
        assert_eq!(dir.extension_strs(), vec![".md"]);

        // Parser lookups
        let py_spec = reg.spec_for("tool", ".py").unwrap();
        assert_eq!(py_spec.parser, "parser:ryeos/core/python/tool-header");

        let ts_spec = reg.spec_for("tool", ".ts").unwrap();
        assert_eq!(ts_spec.parser, "parser:ryeos/core/javascript/javascript");
        assert_eq!(ts_spec.signature.prefix, "//");
        assert!(!ts_spec.signature.after_shebang);

        let md_spec = reg.spec_for("directive", ".md").unwrap();
        assert_eq!(md_spec.parser, "parser:ryeos/core/markdown/directive");
        assert_eq!(md_spec.signature.prefix, "<!--");
        assert_eq!(md_spec.signature.suffix.as_deref(), Some("-->"));

        // Fingerprint
        assert!(!reg.fingerprint().is_empty());
        assert_ne!(reg.fingerprint(), "empty");
    }

    #[test]
    fn convenience_accessors() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        write_tool_schema(&tmp, &sk);
        write_directive_schema(&tmp, &sk);

        let reg = KindRegistry::load_base(&[tmp], &ts).unwrap();

        assert_eq!(reg.directory("tool"), Some("tools"));
        assert_eq!(reg.get("tool").unwrap().excluded_directories, ["lib"]);
        assert_eq!(reg.directory("directive"), Some("directives"));
        assert_eq!(
            reg.get("directive")
                .unwrap()
                .execution
                .as_ref()
                .and_then(|e| e.aliases.get("@directive"))
                .map(|s| s.as_str()),
            Some("tool:ryeos/directive-runtime/runtime")
        );
        assert_eq!(
            reg.get("tool")
                .unwrap()
                .execution
                .as_ref()
                .and_then(|e| e.aliases.get("@subprocess"))
                .map(|s| s.as_str()),
            None
        );

        assert!(reg.contains("tool"));
        assert!(!reg.contains("nonexistent"));

        assert_eq!(reg.len(), 2);
        assert!(!reg.is_empty());
    }

    // Removed: `project_overlay_replaces_kind` — kind schemas now live
    // exclusively as a node kind under `.ryeos/node/engine/kinds/*`, so
    // there is no project-tier override path. The shadow semantics
    // (system wins on clash) are covered by `load_schemas_from_dir`'s
    // first-found-wins behavior; an explicit project-overlay-replace
    // test no longer reflects the architecture.

    #[test]
    fn resolved_format_for() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        write_tool_schema(&tmp, &sk);

        let reg = KindRegistry::load_base(&[tmp], &ts).unwrap();
        let fmt = reg.resolved_format_for("tool", ".py").unwrap();
        assert_eq!(fmt.extension, ".py");
        assert_eq!(fmt.parser, "parser:ryeos/core/python/tool-header");
        assert_eq!(fmt.signature.prefix, "#");
        assert!(fmt.signature.after_shebang);

        assert!(reg.resolved_format_for("tool", ".xyz").is_none());
        assert!(reg.resolved_format_for("nonexistent", ".py").is_none());
    }

    #[test]
    fn empty_registry() {
        let reg = KindRegistry::empty();
        assert!(reg.get("tool").is_none());
        assert!(reg.is_empty());
        assert_eq!(reg.fingerprint(), "empty");
    }

    #[test]
    fn reject_unsigned_kind_schema() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        // Write unsigned schema
        let tool_dir = tmp.join("tool");
        fs::create_dir_all(&tool_dir).unwrap();
        fs::write(
            tool_dir.join("tool.kind-schema.yaml"),
            "location:\n  directory: tools\nformats:\n  - extensions: [\".py\"]\n    parser: parser:ryeos/core/python/tool-header\n    signature:\n      prefix: \"#\"\n",
        )
        .unwrap();

        let err = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            matches!(err, EngineError::SignatureMissing { .. }),
            "expected SignatureMissing, got: {err:?}"
        );
    }

    #[test]
    fn reject_tampered_kind_schema() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        write_tool_schema(&tmp, &sk);

        // Tamper: append a line to the signed file
        let schema_path = tmp.join("tool").join("tool.kind-schema.yaml");
        let mut content = fs::read_to_string(&schema_path).unwrap();
        content.push_str("# injected\n");
        fs::write(&schema_path, content).unwrap();

        let err = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            matches!(err, EngineError::ContentHashMismatch { .. }),
            "expected ContentHashMismatch, got: {err:?}"
        );
    }

    #[test]
    fn reject_untrusted_key() {
        let tmp = tempdir();
        let sk = test_signing_key();
        // Trust store with a DIFFERENT key
        let bad_sk = Ed25519SigningKey::from_seed(&[99u8; 32]);
        let ts = test_trust_store(&bad_sk);
        write_tool_schema(&tmp, &sk);

        let err = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            matches!(err, EngineError::UntrustedSigner { .. }),
            "expected UntrustedSigner, got: {err:?}"
        );
    }

    #[test]
    fn reject_bad_signature() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        write_tool_schema(&tmp, &sk);

        let schema_path = tmp.join("tool").join("tool.kind-schema.yaml");
        let content = fs::read_to_string(&schema_path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        let sig_line = lines[0];

        // Reconstruct the sig line with a garbage base64 signature
        let parts: Vec<&str> = sig_line.rsplitn(4, ':').collect();
        let fp = parts[0];
        let hash = parts[2];
        let prefix_and_ts = parts[3];
        let bad_sig = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
        let bad_line = format!(
            "{} ryeos:signed:{}:{}:{}:{}",
            "#", prefix_and_ts, hash, bad_sig, fp
        );
        let mut new_content = bad_line;
        for line in &lines[1..] {
            new_content.push('\n');
            new_content.push_str(line);
        }
        new_content.push('\n');
        fs::write(&schema_path, new_content).unwrap();

        let err = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            matches!(err, EngineError::SignatureVerificationFailed { .. }),
            "expected SignatureVerificationFailed, got: {err:?}"
        );
    }

    #[test]
    fn reject_missing_location_directory() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = "\
formats:
  - extensions: [\".py\"]
    parser: parser:ryeos/core/python/tool-header
    signature:
      prefix: \"#\"
      after_shebang: true
";
        sign_and_write_schema(&tmp, "tool", yaml, &sk);

        let err = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            matches!(err, EngineError::SchemaLoaderError { ref reason } if reason.contains("location.directory")),
            "expected location.directory error, got: {err:?}"
        );
    }

    #[test]
    fn reject_missing_formats() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = "\
location:
  directory: tools
";
        sign_and_write_schema(&tmp, "tool", yaml, &sk);

        let err = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            matches!(err, EngineError::SchemaLoaderError { ref reason } if reason.contains("formats")),
            "expected formats error, got: {err:?}"
        );
    }

    #[test]
    fn reject_missing_parser() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = "\
location:
  directory: tools
formats:
  - extensions: [\".py\"]
    signature:
      prefix: \"#\"
      after_shebang: true
";
        sign_and_write_schema(&tmp, "tool", yaml, &sk);

        let err = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            matches!(err, EngineError::SchemaLoaderError { ref reason } if reason.contains("parser")),
            "expected parser error, got: {err:?}"
        );
    }

    #[test]
    fn reject_missing_signature() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = "\
location:
  directory: tools
formats:
  - extensions: [\".py\"]
    parser: parser:ryeos/core/python/tool-header
";
        sign_and_write_schema(&tmp, "tool", yaml, &sk);

        let err = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            matches!(err, EngineError::SchemaLoaderError { ref reason } if reason.contains("signature")),
            "expected signature error, got: {err:?}"
        );
    }

    #[test]
    fn extraction_rules_loaded_from_schema() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        write_tool_schema(&tmp, &sk);
        write_directive_schema(&tmp, &sk);

        let reg = KindRegistry::load_base(&[tmp], &ts).unwrap();

        // Tool schema has filename, path×2 rules
        let tool = reg.get("tool").unwrap();
        assert_eq!(tool.extraction_rules.len(), 3);
        assert_eq!(
            tool.extraction_rules.get("name").map(|r| &r.extractor),
            Some(&ExtractionRule::Filename)
        );
        assert_eq!(
            tool.extraction_rules.get("version").map(|r| &r.extractor),
            Some(&ExtractionRule::Path {
                key: "version".into()
            })
        );
        assert_eq!(
            tool.extraction_rules
                .get("executor_id")
                .map(|r| &r.extractor),
            Some(&ExtractionRule::Path {
                key: "executor_id".into()
            })
        );

        // Directive schema has constant + path rules
        let dir = reg.get("directive").unwrap();
        assert_eq!(dir.extraction_rules.len(), 2);
        assert_eq!(
            dir.extraction_rules
                .get("executor_id")
                .map(|r| &r.extractor),
            Some(&ExtractionRule::Constant {
                value: "native:directive_orchestrator".into()
            })
        );
        assert_eq!(
            dir.extraction_rules.get("version").map(|r| &r.extractor),
            Some(&ExtractionRule::Path {
                key: "version".into()
            })
        );
    }

    #[test]
    fn extraction_rules_optional() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = "\
location:
  directory: tools
formats:
  - extensions: [\".py\"]
    parser: parser:ryeos/core/python/tool-header
    signature:
      prefix: \"#\"
      after_shebang: true
";
        sign_and_write_schema(&tmp, "tool", yaml, &sk);

        let reg = KindRegistry::load_base(&[tmp], &ts).unwrap();
        let tool = reg.get("tool").unwrap();
        assert!(tool.extraction_rules.is_empty());
    }

    #[test]
    fn resolution_field_parsed() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        sign_and_write_schema(&tmp, "directive", SCHEMA_WITH_RESOLUTION, &sk);

        let reg = KindRegistry::load_base(&[tmp], &ts).unwrap();
        let dir = reg.get("directive").unwrap();
        assert_eq!(dir.resolution.len(), 2);
    }

    #[test]
    fn root_executable_kind_declares_its_launch_trust() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        sign_and_write_schema(&tmp, "directive", SCHEMA_WITH_RESOLUTION, &sk);
        let reg = KindRegistry::load_base(&[tmp], &ts).unwrap();
        let schema = reg.get("directive").unwrap();
        assert!(schema.is_root_executable());
        let launch_trust = schema.launch_trust.as_ref().unwrap();
        assert!(launch_trust.admits_space(crate::contracts::ItemSpace::Project));
        assert!(!launch_trust.admits_space(crate::contracts::ItemSpace::Node));
    }

    #[test]
    fn root_executable_kind_without_launch_trust_is_refused() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let without = SCHEMA_WITH_RESOLUTION.replace(
            "launch_trust:\n  allowed_spaces: [bundle, project]\n  allowed_trust: [trusted_bundle, trusted_project]\n",
            "",
        );
        assert!(!without.contains("launch_trust"));
        sign_and_write_schema(&tmp, "directive", &without, &sk);
        let error = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            error.to_string().contains("must declare `launch_trust`"),
            "{error}"
        );
    }

    #[test]
    fn runtime_authoring_defaults_to_allowed_and_a_kind_can_refuse_it() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        sign_and_write_schema(&tmp, "directive", SCHEMA_WITH_RESOLUTION, &sk);
        let refusing = "location:\n  directory: ledgers\nformats:\n  - extensions: [\".yaml\"]\n    parser: parser:ryeos/core/yaml/yaml\n    signature:\n      prefix: \"#\"\nruntime_authoring: refused\n";
        sign_and_write_schema(&tmp, "ledger", refusing, &sk);
        let registry = KindRegistry::load_base(&[tmp], &ts).unwrap();
        assert_eq!(
            registry.get("directive").unwrap().runtime_authoring,
            RuntimeAuthoring::Allowed
        );
        assert_eq!(
            registry.get("ledger").unwrap().runtime_authoring,
            RuntimeAuthoring::Refused
        );
    }

    #[test]
    fn standing_endorsement_defaults_to_refused_and_a_kind_can_allow_it() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        sign_and_write_schema(&tmp, "directive", SCHEMA_WITH_RESOLUTION, &sk);
        let allowing = "location:\n  directory: notes\nformats:\n  - extensions: [\".yaml\"]\n    parser: parser:ryeos/core/yaml/yaml\n    signature:\n      prefix: \"#\"\nstanding_endorsement: allowed\n";
        sign_and_write_schema(&tmp, "note", allowing, &sk);
        let registry = KindRegistry::load_base(&[tmp], &ts).unwrap();
        assert_eq!(
            registry.get("directive").unwrap().standing_endorsement,
            StandingEndorsement::Refused
        );
        assert_eq!(
            registry.get("note").unwrap().standing_endorsement,
            StandingEndorsement::Allowed
        );
    }

    #[test]
    fn a_kind_schema_keeps_its_version_and_refuses_one_that_is_not_comparable() {
        const NOTE: &str = "location:\n  directory: notes\nformats:\n  - extensions: [\".yaml\"]\n    parser: parser:ryeos/core/yaml/yaml\n    signature:\n      prefix: \"#\"\n";
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);

        let tmp = tempdir();
        sign_and_write_schema(&tmp, "note", &format!("{NOTE}version: \"1.7.0\"\n"), &sk);
        sign_and_write_schema(&tmp, "plain", &NOTE.replace("notes", "plains"), &sk);
        let registry = KindRegistry::load_base(&[tmp], &ts).unwrap();
        assert_eq!(
            registry.get("note").unwrap().version.as_deref(),
            Some("1.7.0")
        );
        assert_eq!(registry.get("plain").unwrap().version, None);

        for bad in ["\"1.7\"", "\"latest\"", "\"1.7.0-beta\"", "7", "\"01.7.0\""] {
            let tmp = tempdir();
            sign_and_write_schema(&tmp, "note", &format!("{NOTE}version: {bad}\n"), &sk);
            let error = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("`version` must be a comparable version"),
                "{bad}: {error}"
            );
        }
    }

    #[test]
    fn standing_endorsement_with_an_unknown_value_is_refused() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let bad = "location:\n  directory: notes\nformats:\n  - extensions: [\".yaml\"]\n    parser: parser:ryeos/core/yaml/yaml\n    signature:\n      prefix: \"#\"\nstanding_endorsement: sometimes\n";
        sign_and_write_schema(&tmp, "note", bad, &sk);
        let error = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            error.to_string().contains("standing_endorsement"),
            "{error}"
        );
    }

    #[test]
    fn activation_defaults_to_node_loaded_and_a_kind_can_say_invoked() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        sign_and_write_schema(&tmp, "directive", SCHEMA_WITH_RESOLUTION, &sk);
        let invoked = "location:\n  directory: notes\nformats:\n  - extensions: [\".yaml\"]\n    parser: parser:ryeos/core/yaml/yaml\n    signature:\n      prefix: \"#\"\nactivation: invoked\n";
        sign_and_write_schema(&tmp, "note", invoked, &sk);
        let registry = KindRegistry::load_base(&[tmp], &ts).unwrap();
        assert_eq!(
            registry.get("directive").unwrap().activation,
            Activation::NodeLoaded
        );
        assert_eq!(
            registry.get("note").unwrap().activation,
            Activation::Invoked
        );
        assert_eq!(
            registry.kind_in_directory("notes"),
            Some(("note", Activation::Invoked))
        );
        assert_eq!(registry.kind_in_directory("nowhere"), None);
    }

    #[test]
    fn activation_with_an_unknown_value_is_refused() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let bad = "location:\n  directory: notes\nformats:\n  - extensions: [\".yaml\"]\n    parser: parser:ryeos/core/yaml/yaml\n    signature:\n      prefix: \"#\"\nactivation: sometimes\n";
        sign_and_write_schema(&tmp, "note", bad, &sk);
        let error = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(error.to_string().contains("activation"), "{error}");
    }

    #[test]
    fn runtime_authoring_with_an_unknown_value_is_refused() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let bad = "location:\n  directory: ledgers\nformats:\n  - extensions: [\".yaml\"]\n    parser: parser:ryeos/core/yaml/yaml\n    signature:\n      prefix: \"#\"\nruntime_authoring: sometimes\n";
        sign_and_write_schema(&tmp, "ledger", bad, &sk);
        let error = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(error.to_string().contains("runtime_authoring"), "{error}");
    }

    #[test]
    fn unknown_top_level_key_is_refused() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let extra = format!("{SCHEMA_WITH_RESOLUTION}launch_floor: strict\n");
        sign_and_write_schema(&tmp, "directive", &extra, &sk);
        let error = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unknown top-level key `launch_floor`"),
            "{error}"
        );
    }

    #[test]
    fn a_display_name_declaration_loads_with_its_keys_and_bounds() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let declared = format!(
            "{SCHEMA_WITH_RESOLUTION}display_name:\n  authored: [title]\n  heading: true\n  heading_scan_bytes: 65536\n  max_chars: 120\n"
        );
        sign_and_write_schema(&tmp, "directive", &declared, &sk);
        let registry = KindRegistry::load_base(&[tmp], &ts).unwrap();
        assert_eq!(
            registry.get("directive").unwrap().display_name,
            Some(DisplayNameDecl {
                authored: vec!["title".to_owned()],
                heading: true,
                heading_scan_bytes: 65536,
                max_chars: 120,
            })
        );
    }

    #[test]
    fn a_display_name_with_an_unknown_key_or_out_of_bounds_is_refused() {
        for (block, expected) in [
            (
                "display_name:\n  authored: [title]\n  heading_scan_bytes: 1024\n  max_chars: 80\n  markup: html\n",
                "unknown field `markup`",
            ),
            (
                "display_name:\n  authored: [title]\n  heading_scan_bytes: 4194304\n  max_chars: 80\n",
                "heading_scan_bytes",
            ),
            (
                "display_name:\n  authored: [title]\n  heading_scan_bytes: 1024\n  max_chars: 0\n",
                "max_chars",
            ),
            (
                "display_name:\n  heading_scan_bytes: 1024\n  max_chars: 80\n",
                "no authored key and no heading",
            ),
        ] {
            let tmp = tempdir();
            let sk = test_signing_key();
            let ts = test_trust_store(&sk);
            sign_and_write_schema(
                &tmp,
                "directive",
                &format!("{SCHEMA_WITH_RESOLUTION}{block}"),
                &sk,
            );
            let error = KindRegistry::load_base(&[tmp], &ts)
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{block}: {error}");
        }
    }

    const PLANTED_FORM: &str = "form:
  title: New thing
  action: create
  fields:
    - { key: kind, label: Kind, type: choice, required: true, options: [a, b] }
    - { key: tags, label: Tags, type: choices, options: [x, y] }
    - { key: name, label: Name, type: text }
    - { key: count, label: Count, type: number, min: 1, max: 9 }
    - { key: steps, label: Steps, type: list, of: text }
    - { key: members, label: Members, type: list, of: ref, of_kind: directive }
    - { key: parent, label: Parent, type: ref, of_kind: directive }
";

    #[test]
    fn a_form_declaration_loads_with_all_six_field_types() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        sign_and_write_schema(
            &tmp,
            "directive",
            &format!("{SCHEMA_WITH_RESOLUTION}{PLANTED_FORM}"),
            &sk,
        );
        let registry = KindRegistry::load_base(&[tmp], &ts).unwrap();
        let form = registry.get("directive").unwrap().form.clone().unwrap();
        assert_eq!(form.action, "create");
        let types: Vec<_> = form.fields.iter().map(|field| field.field_type).collect();
        assert_eq!(
            types,
            [
                form::FormFieldType::Choice,
                form::FormFieldType::Choices,
                form::FormFieldType::Text,
                form::FormFieldType::Number,
                form::FormFieldType::List,
                form::FormFieldType::List,
                form::FormFieldType::Ref,
            ]
        );
        assert!(registry.get("directive").unwrap().display_name.is_none());
    }

    #[test]
    fn a_form_with_an_unknown_type_or_a_bad_shape_is_refused() {
        for (block, expected) in [
            (
                "form:\n  action: create\n  fields:\n    - { key: a, label: A, type: slider }\n",
                "slider",
            ),
            (
                "form:\n  action: create\n  fields:\n    - { key: a, label: A, type: text, colour: red }\n",
                "unknown field `colour`",
            ),
            (
                "form:\n  action: create\n  fields:\n    - { key: a, label: A, type: choice }\n",
                "lists no options",
            ),
            (
                "form:\n  action: create\n  fields:\n    - { key: a, label: A, type: text, options: [x] }\n",
                "takes no options",
            ),
            (
                "form:\n  action: create\n  fields:\n    - { key: a, label: A, type: ref }\n",
                "of_kind",
            ),
            (
                "form:\n  action: create\n  fields:\n    - { key: a, label: A, type: number, min: 5, max: 1 }\n",
                "min exceeds max",
            ),
            (
                "form:\n  action: create\n  fields:\n    - { key: a, label: A, type: text }\n    - { key: a, label: B, type: text }\n",
                "declared twice",
            ),
            (
                "form:\n  action: create\n  fields: []\n",
                "declares no fields",
            ),
            (
                "form:\n  action: create\n  fields:\n    - { key: a, label: A, type: list }\n",
                "needs `of`",
            ),
            (
                "form:\n  action: create\n  fields:\n    - { key: a, label: A, type: list, of: ref }\n",
                "of_kind",
            ),
            (
                "form:\n  action: create\n  fields:\n    - { key: a, label: A, type: number, min: .nan }\n",
                "finite",
            ),
            (
                "form:\n  action: create\n  fields:\n    - { key: a, label: A, type: ref, of_kind: nosuchkind }\n",
                "unknown kind `nosuchkind`",
            ),
            (
                "form:\n  action: ' '\n  fields:\n    - { key: a, label: A, type: text }\n",
                "names no action",
            ),
        ] {
            let tmp = tempdir();
            let sk = test_signing_key();
            let ts = test_trust_store(&sk);
            sign_and_write_schema(
                &tmp,
                "directive",
                &format!("{SCHEMA_WITH_RESOLUTION}{block}"),
                &sk,
            );
            let error = KindRegistry::load_base(&[tmp], &ts)
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{block}: {error}");
        }
    }

    #[test]
    fn launch_trust_admitting_unsigned_is_refused() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let unsigned = SCHEMA_WITH_RESOLUTION.replace(
            "allowed_trust: [trusted_bundle, trusted_project]",
            "allowed_trust: [trusted_bundle, unsigned]",
        );
        sign_and_write_schema(&tmp, "directive", &unsigned, &sk);
        let error = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(error.to_string().contains("launch_trust"), "{error}");
    }

    #[test]
    fn execution_history_policy_path_is_typed_and_kind_declared() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = "\
location:
  directory: services
resolution: []
execution:
  terminator:
    kind: in_process
    registry: services
  history_policy:
    composed_path: history
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composed_value_contract:
  root_type: mapping
  required: {}
  optional:
    history:
      type: single
      prim: mapping
      contract:
        root_type: mapping
        required:
          retention:
            type: single
            prim: mapping
            contract:
              root_type: mapping
              required:
                terminal_for: { type: single, prim: string }
";
        sign_and_write_schema(&tmp, "service", yaml, &sk);

        let registry = KindRegistry::load_base(&[tmp], &ts).unwrap();
        let declaration = registry
            .get("service")
            .and_then(KindSchema::execution)
            .and_then(|execution| execution.history_policy.as_ref())
            .expect("history policy declaration");
        assert_eq!(declaration.composed_path, "history");
        assert!(
            registry
                .schema_content_hash("service")
                .is_some_and(|hash| hash.len() == 64)
        );
    }

    #[test]
    fn execution_history_policy_rejects_empty_or_non_identifier_paths() {
        for path in ["''", "thread.history"] {
            let tmp = tempdir();
            let sk = test_signing_key();
            let ts = test_trust_store(&sk);
            let yaml = format!(
                "location:\n  directory: services\nresolution: []\nexecution:\n  terminator:\n    kind: in_process\n    registry: services\n  history_policy:\n    composed_path: {path}\nformats:\n  - extensions: [\".yaml\"]\n    parser: parser:ryeos/core/yaml/yaml\n    signature:\n      prefix: \"#\"\n"
            );
            sign_and_write_schema(&tmp, "service", &yaml, &sk);

            let error = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("execution.history_policy.composed_path"),
                "unexpected error for {path}: {error}"
            );
        }
    }

    #[test]
    fn execution_history_policy_requires_matching_optional_value_contract() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = "\
location:
  directory: services
resolution: []
execution:
  terminator:
    kind: in_process
    registry: services
  history_policy:
    composed_path: history
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
";
        sign_and_write_schema(&tmp, "service", yaml, &sk);

        let error = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            error.to_string().contains(
                "execution.history_policy.composed_path `history` must be admitted as an optional mapping"
            ),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn execution_result_policy_requires_the_exact_kind_declared_enum() {
        let valid = "\
location:\n  directory: services\nresolution: []\nexecution:\n  terminator:\n    kind: in_process\n    registry: services\n    capabilities:\n      durable_result_projection: true\n  result_policy:\n    composed_path: result_retention\nformats:\n  - extensions: [\".yaml\"]\n    parser: parser:ryeos/core/yaml/yaml\n    signature:\n      prefix: \"#\"\ncomposed_value_contract:\n  root_type: mapping\n  required: {}\n  optional:\n    result_retention:\n      type: single\n      prim: string\n      enum: [full, digest_only]\n";
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        sign_and_write_schema(&tmp, "service", valid, &sk);
        let registry = KindRegistry::load_base(&[tmp], &ts).unwrap();
        assert_eq!(
            registry
                .get("service")
                .and_then(KindSchema::execution)
                .and_then(|execution| execution.result_policy.as_ref())
                .map(|declaration| declaration.composed_path.as_str()),
            Some("result_retention")
        );

        for invalid_field in [
            "      prim: string\n",
            "      prim: string\n      enum: [digest_only, full]\n",
            "      prim: string\n      enum: [full, digest_only, ephemeral]\n",
        ] {
            let tmp = tempdir();
            let sk = test_signing_key();
            let ts = test_trust_store(&sk);
            let invalid = valid.replace(
                "      prim: string\n      enum: [full, digest_only]\n",
                invalid_field,
            );
            sign_and_write_schema(&tmp, "service", &invalid, &sk);
            let error = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("must be exactly the string enum [full, digest_only]"),
                "unexpected error: {error}"
            );
        }

        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let unsupported = valid.replace(
            "  terminator:\n    kind: in_process\n    registry: services\n    capabilities:\n      durable_result_projection: true\n",
            "  terminator:\n    kind: subprocess\n    protocol: protocol:test/fixture\n",
        );
        sign_and_write_schema(&tmp, "service", &unsupported, &sk);
        let error = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            error.to_string().contains(
                "requires an in-process terminator declaring capabilities.durable_result_projection"
            ),
            "unexpected error: {error}"
        );

        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let unsupported = valid.replace(
            "    capabilities:\n      durable_result_projection: true\n",
            "",
        );
        sign_and_write_schema(&tmp, "service", &unsupported, &sk);
        let error = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            error.to_string().contains(
                "requires an in-process terminator declaring capabilities.durable_result_projection"
            ),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn empty_resolution_is_explicit() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        write_tool_schema(&tmp, &sk);

        let reg = KindRegistry::load_base(&[tmp], &ts).unwrap();
        let tool = reg.get("tool").unwrap();
        assert!(tool.resolution.is_empty());
    }

    #[test]
    fn missing_top_level_resolution_rejected() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let kind_dir = tmp.join("config");
        fs::create_dir_all(&kind_dir).unwrap();
        let yaml = "\
location:
  directory: configs
effective_trust:
  include_references: false
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {}
";
        let signed = lillux::signature::sign_content(yaml, &sk, "#", None);
        fs::write(kind_dir.join("config.kind-schema.yaml"), signed).unwrap();

        let err = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            err.to_string()
                .contains("top-level `resolution` is required"),
            "expected missing resolution rejection, got: {err}"
        );
    }

    #[test]
    fn effective_trust_policy_parsed() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = "\
location:
  directory: configs
effective_trust:
  include_references: true
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {}
";
        sign_and_write_schema(&tmp, "config", yaml, &sk);

        let reg = KindRegistry::load_base(&[tmp], &ts).unwrap();
        let config = reg.get("config").unwrap();
        assert!(config.effective_trust.include_references);
    }

    #[test]
    fn effective_trust_policy_rejects_unknown_fields() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = "\
location:
  directory: configs
effective_trust:
  include_references: false
  typo: true
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {}
";
        sign_and_write_schema(&tmp, "config", yaml, &sk);

        let err = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            err.to_string().contains("unknown `effective_trust.typo`"),
            "expected unknown effective_trust field rejection, got: {err}"
        );
    }

    #[test]
    fn old_string_thread_profile_rejected() {
        let yaml = "\
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  thread_profile: directive_run
  delegate:
    via: runtime_registry
";
        let err = parse_exec(yaml).unwrap_err();
        assert!(
            err.to_string().contains("thread_profile") && err.to_string().contains("mapping"),
            "expected mapping-only thread_profile rejection, got: {err}"
        );
    }

    #[test]
    fn a_kind_reading_its_acts_from_the_item_refuses_a_stale_supports_interrupt() {
        let yaml = "\
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  thread_profile:
    name: worker_run
    root_executable: true
    supports_continuation: true
    supports_interrupt: false
    acts_from_item: true
  delegate:
    via: runtime_registry
";
        let err = parse_exec(yaml).unwrap_err();
        assert!(
            err.to_string().contains("thread_profile_stale_act_key")
                && err.to_string().contains("supports_interrupt"),
            "expected the stale key to be refused, got: {err}"
        );
    }

    #[test]
    fn a_kind_reading_its_acts_from_the_item_refuses_a_stale_supports_operator_followup() {
        let yaml = "\
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  thread_profile:
    name: worker_run
    root_executable: true
    supports_continuation: true
    supports_operator_followup: false
    acts_from_item: true
  delegate:
    via: runtime_registry
";
        let err = parse_exec(yaml).unwrap_err();
        assert!(
            err.to_string().contains("thread_profile_stale_act_key")
                && err.to_string().contains("supports_operator_followup"),
            "expected the stale key to be refused, got: {err}"
        );
    }

    #[test]
    fn a_kind_reading_its_acts_from_the_item_loads_without_the_two_keys() {
        let yaml = "\
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  thread_profile:
    name: worker_run
    root_executable: true
    supports_continuation: true
    acts_from_item: true
  delegate:
    via: runtime_registry
";
        let tp = parse_exec(yaml).unwrap().unwrap().thread_profile.unwrap();
        assert!(tp.acts_from_item);
    }

    #[test]
    fn thread_profile_operator_followup_defaults_true() {
        // A thread_profile that omits `supports_operator_followup` must default
        // to `true` so conversation-shaped kinds (directive) keep operator
        // follow-up; only machine-only kinds (graph) opt out.
        let yaml = "\
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  thread_profile:
    name: directive_run
    root_executable: true
    supports_interrupt: true
    supports_continuation: true
  delegate:
    via: runtime_registry
";
        let exec = parse_exec(yaml).unwrap().unwrap();
        let tp = exec.thread_profile.expect("thread_profile present");
        assert!(tp.supports_operator_followup);
    }

    // Removed: `project_overlay_replaces_resolution` — kind schemas are
    // node-tier items, not project+bundle-resolved. There is no project
    // overlay path; `with_project_overlay` was deleted.

    const DATA_KIND: &str = "\
location:
  directory: surfaces
resolution: []
effective_trust:
  include_references: false
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {}
";

    #[test]
    fn a_non_executable_kind_declares_the_profile_of_the_roots_opened_on_it() {
        let yaml = format!(
            "{DATA_KIND}thread_profile:\n  name: seat_session\n  root_executable: false\n  \
             supports_interrupt: false\n  supports_continuation: false\n  \
             supports_operator_followup: false\n  retirement_fence: true\n"
        );
        let schema = parse_kind_schema_content("surface.yaml", &yaml).unwrap();
        assert!(
            schema.execution().is_none(),
            "the kind stays non-executable"
        );
        let profile = schema.thread_profile().expect("declared profile");
        assert_eq!(profile.name, "seat_session");
        assert!(!profile.root_executable);
        assert!(profile.retirement_fence);
    }

    #[test]
    fn a_non_executable_profile_may_not_claim_root_execution() {
        let yaml =
            format!("{DATA_KIND}thread_profile:\n  name: seat_session\n  root_executable: true\n");
        let error = parse_kind_schema_content("surface.yaml", &yaml).unwrap_err();
        assert!(
            error.to_string().contains("root_executable: false"),
            "{error}"
        );
    }

    #[test]
    fn an_executable_kind_keeps_its_profile_under_execution() {
        let yaml = format!(
            "{DATA_KIND}execution:\n  delegate:\n    via: runtime_registry\n\
             thread_profile:\n  name: seat_session\n  root_executable: false\n"
        );
        let error = parse_kind_schema_content("surface.yaml", &yaml).unwrap_err();
        assert!(
            error.to_string().contains("execution.thread_profile"),
            "{error}"
        );
    }

    fn parse_exec(yaml: &str) -> Result<Option<ExecutionSchema>, EngineError> {
        let v: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        parse_execution_schema(&v, "test.yaml")
    }

    fn shipped_execution(kind_schema: &str) -> ExecutionSchema {
        parse_exec(kind_schema).unwrap().unwrap()
    }

    fn shipped_item(source: &str) -> serde_json::Value {
        serde_yaml::from_str(source).unwrap()
    }

    const RUNTIME_KIND: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../bundles/core/.ryeos/node/engine/kinds/runtime/runtime.kind-schema.yaml"
    ));
    const WORKER_KIND: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../bundles/core/.ryeos/node/engine/kinds/worker/worker.kind-schema.yaml"
    ));
    const DIRECTIVE_RUNTIME: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../bundles/directive/.ryeos/runtimes/directive-runtime.yaml"
    ));
    const GRAPH_RUNTIME: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../bundles/graph/.ryeos/runtimes/graph-runtime.yaml"
    ));

    /// A runtime names no protocol itself: its kind fixes `core/runtime`, so
    /// that is its own protocol and the shipped runtimes' declarations for it
    /// are admitted. An entry for any session protocol is a foreign claim.
    #[test]
    fn a_runtime_declares_depths_for_the_protocol_its_kind_fixes_and_no_other() {
        let execution = shipped_execution(RUNTIME_KIND);
        for source in [DIRECTIVE_RUNTIME, GRAPH_RUNTIME] {
            let declared =
                crate::protocols::item_recording_depths(&execution, &shipped_item(source)).unwrap();
            assert_eq!(declared.len(), 1);
            assert_eq!(declared[0].protocol, "protocol:ryeos/core/runtime");
            assert_eq!(declared[0].depth.name(), "structured");
        }
        let mut foreign = shipped_item(DIRECTIVE_RUNTIME);
        foreign["recording_depths"] = serde_json::json!([
            {"protocol": "protocol:ryeos/core/structured_session", "depth": "structured"}
        ]);
        let error = crate::protocols::item_recording_depths(&execution, &foreign).unwrap_err();
        assert_eq!(error.code(), Some("recording_depth_foreign_protocol"));
    }

    /// A worker names its session protocol; an entry for the runtime protocol
    /// it is launched through is a foreign claim.
    #[test]
    fn a_worker_declares_depths_only_for_the_protocols_it_names() {
        let execution = shipped_execution(WORKER_KIND);
        let session = "protocol:ryeos/core/structured_session";
        let worker = |entries: serde_json::Value| serde_json::json!({"execution_protocol": session, "recording_depths": entries});
        crate::protocols::item_recording_depths(
            &execution,
            &worker(serde_json::json!([{"protocol": session, "depth": "structured"}])),
        )
        .unwrap();
        let error = crate::protocols::item_recording_depths(
            &execution,
            &worker(serde_json::json!([
                {"protocol": "protocol:ryeos/core/runtime", "depth": "structured"}
            ])),
        )
        .unwrap_err();
        assert_eq!(error.code(), Some("recording_depth_foreign_protocol"));
    }

    #[test]
    fn endpoint_projection_is_kind_owned_closed_and_explicitly_local_by_default() {
        use crate::contracts::ExecutionEndpointRequirement;
        let yaml = "execution:\n  endpoint:\n    path: [execution_endpoint]\n    default: {kind: local}\n  delegate: {via: runtime_registry}\n";
        let execution = parse_exec(yaml).unwrap().unwrap();
        assert_eq!(
            execution
                .project_endpoint_requirement(&serde_json::json!({}))
                .unwrap(),
            ExecutionEndpointRequirement::Local {}
        );
        let external = serde_json::json!({"execution_endpoint":{"kind":"external",
            "binding_id":"farm-direct","stdout_max_bytes":1024,"stderr_max_bytes":2048}});
        assert_eq!(
            execution.project_endpoint_requirement(&external).unwrap(),
            ExecutionEndpointRequirement::External {
                binding_id: "farm-direct".into(),
                stdout_max_bytes: 1024,
                stderr_max_bytes: 2048
            }
        );
        for invalid in [
            serde_json::json!({"execution_endpoint":null}),
            serde_json::json!({"execution_endpoint":"external"}),
            serde_json::json!({"execution_endpoint":{"kind":"local","binding_id":"farm-direct"}}),
            serde_json::json!({"execution_endpoint":{"kind":"external","binding_id":"farm-direct",
                "stdout_max_bytes":0,"stderr_max_bytes":1}}),
        ] {
            assert!(execution.project_endpoint_requirement(&invalid).is_err());
        }
        let unprojected = parse_exec("execution:\n  delegate: {via: runtime_registry}\n")
            .unwrap()
            .unwrap();
        assert_eq!(
            unprojected.project_endpoint_requirement(&external).unwrap(),
            ExecutionEndpointRequirement::Local {}
        );
        // Untyped hints never select placement, even on the projecting kind.
        assert_eq!(
            execution
                .project_endpoint_requirement(&serde_json::json!({
                    "execution_hints":{"execution_endpoint":external["execution_endpoint"]}
                }))
                .unwrap(),
            ExecutionEndpointRequirement::Local {}
        );
        for invalid in [
            yaml.replace("    default: {kind: local}\n", ""),
            yaml.replace("[execution_endpoint]", "[]"),
            yaml.replace("[execution_endpoint]", "[nested.endpoint]"),
            yaml.replace("default: {kind: local}", "default: {kind: external, binding_id: farm-direct, stdout_max_bytes: 1, stderr_max_bytes: 1}"),
            yaml.replace("    path:", "    typo: true\n    path:"),
        ] {
            assert!(parse_exec(&invalid).is_err());
        }
        let nested = parse_exec(&yaml.replace("[execution_endpoint]", "[placement, endpoint]"))
            .unwrap()
            .unwrap();
        assert!(
            nested
                .project_endpoint_requirement(&serde_json::json!({"placement":null}))
                .is_err()
        );
    }

    #[test]
    fn network_authority_projection_is_closed_and_has_a_signed_default() {
        let yaml = "\
execution:
  network_authority_ceiling:
    path: [network_authority]
    default: node_policy
  delegate:
    via: runtime_registry
";
        let execution = parse_exec(yaml).unwrap().unwrap();
        assert_eq!(
            execution
                .project_network_authority_ceiling(&serde_json::json!({}))
                .unwrap(),
            crate::isolation::IsolationNetworkAuthorityCeiling::NodePolicy
        );
        assert_eq!(
            execution
                .project_network_authority_ceiling(&serde_json::json!({
                    "network_authority": "isolated"
                }))
                .unwrap(),
            crate::isolation::IsolationNetworkAuthorityCeiling::Isolated
        );
        assert!(
            execution
                .project_network_authority_ceiling(&serde_json::json!({
                    "network_authority": "host"
                }))
                .unwrap_err()
                .to_string()
                .contains("unknown value")
        );
    }

    #[test]
    fn pushed_head_declaration_follows_only_the_signed_kind_path() {
        let execution = parse_exec("execution:\n  pushed_head_declaration:\n    path: [project_lane]\n  delegate:\n    via: runtime_registry\n").unwrap().unwrap();
        assert!(
            !execution
                .project_pushed_head_declaration(&serde_json::json!({}))
                .unwrap()
        );
        assert!(
            execution
                .project_pushed_head_declaration(
                    &serde_json::json!({"project_lane": "pinned_snapshot"})
                )
                .unwrap()
        );
        assert!(
            execution
                .project_pushed_head_declaration(&serde_json::json!({"project_lane": "live"}))
                .is_err()
        );
        assert!(
            execution
                .project_pushed_head_declaration(&serde_json::json!({"project_lane": true}))
                .is_err()
        );
        let unprojected = parse_exec("execution:\n  delegate: {via: runtime_registry}\n")
            .unwrap()
            .unwrap();
        assert!(
            !unprojected
                .project_pushed_head_declaration(
                    &serde_json::json!({"project_lane": "pinned_snapshot"})
                )
                .unwrap()
        );
        assert!(parse_exec("execution:\n  pushed_head_declaration:\n    path: []\n  delegate: {via: runtime_registry}\n").is_err());
    }

    #[test]
    fn subprocess_limits_follow_only_the_signed_kind_path() {
        let execution = parse_exec("execution:\n  subprocess_limits:\n    path: [restrictions]\n  delegate:\n    via: runtime_registry\n").unwrap().unwrap();
        assert!(
            execution
                .project_subprocess_limits(&serde_json::json!({}))
                .unwrap()
                .is_none()
        );
        let authored = serde_json::json!({"restrictions": {
            "max_cpu_seconds":3, "deny_process_creation":true,
            "max_stdout_bytes":32768, "max_stderr_bytes":8192
        }});
        assert_eq!(
            execution
                .project_subprocess_limits(&authored)
                .unwrap()
                .unwrap()
                .max_cpu_seconds,
            Some(3)
        );
        assert!(
            execution
                .project_subprocess_limits(&serde_json::json!({"restrictions": null}))
                .is_err()
        );
        assert!(parse_exec("execution:\n  subprocess_limits:\n    path: []\n  delegate:\n    via: runtime_registry\n").is_err());
    }

    #[test]
    fn filesystem_projection_uses_only_signed_defaults_and_closed_values() {
        use crate::isolation::IsolationFilesystemAuthorityCeiling::{
            CapturedExecution, CapturedInputs, NodePolicy,
        };
        for (default, expected) in [
            ("node_policy", NodePolicy),
            ("captured_execution", CapturedExecution),
            ("captured_inputs", CapturedInputs),
        ] {
            let yaml = format!(
                "execution:\n  filesystem_authority_ceiling:\n    path: [filesystem_authority]\n    default: {default}\n  delegate:\n    via: runtime_registry\n"
            );
            let execution = parse_exec(&yaml).unwrap().unwrap();
            assert_eq!(
                execution
                    .project_filesystem_authority_ceiling(&serde_json::json!({}))
                    .unwrap(),
                expected
            );
            assert_eq!(
                execution
                    .project_filesystem_authority_ceiling(&serde_json::json!({
                        "filesystem_authority": "captured_execution"
                    }))
                    .unwrap(),
                CapturedExecution
            );
            assert_eq!(
                execution
                    .project_filesystem_authority_ceiling(&serde_json::json!({
                        "filesystem_authority": "captured_inputs"
                    }))
                    .unwrap(),
                CapturedInputs
            );
            for invalid in [
                serde_json::json!("host"),
                serde_json::json!(null),
                serde_json::json!({}),
            ] {
                assert!(
                    execution
                        .project_filesystem_authority_ceiling(&serde_json::json!({
                            "filesystem_authority": invalid
                        }))
                        .is_err()
                );
            }
            assert!(parse_exec(&yaml.replace(&format!("    default: {default}\n"), "")).is_err());
        }
    }

    const HOST_AUTHORITY_KIND: &str = "\
execution:
  effect_class_ceiling:
    path: [effects]
  host_authority:
    path: [host_authority]
    incompatible: [[network_authority], [workspace_access]]
    admitted_effects: [live]
    admitted_protocols: [protocol:ryeos/core/opaque]
    graph_parent_profiles: [graph_run]
  terminator:
    kind: subprocess
    protocol:
      from_composed: [execution_protocol]
      allowed: [protocol:ryeos/core/opaque, protocol:ryeos/core/tool_callback]
";

    #[test]
    fn host_authority_kind_declares_host_direct_posture() {
        use crate::contracts::ExecutionPosture;
        let execution = parse_exec(HOST_AUTHORITY_KIND).unwrap().unwrap();
        let opaque = serde_json::json!({"execution_protocol": "protocol:ryeos/core/opaque"});
        assert_eq!(
            execution.project_execution_posture(&opaque).unwrap(),
            ExecutionPosture::Confined
        );
        let mut host = opaque.clone();
        host["host_authority"] = "required".into();
        assert_eq!(
            execution.project_execution_posture(&host).unwrap(),
            ExecutionPosture::HostDirect
        );
        let mut live = host.clone();
        live["effects"] = "live".into();
        assert_eq!(
            execution.project_execution_posture(&live).unwrap(),
            ExecutionPosture::HostDirect
        );
        // A kind without the projection never projects host-direct, whatever
        // the item authors.
        let plain = parse_exec(
            "execution:\n  terminator:\n    kind: subprocess\n    protocol: protocol:ryeos/core/opaque\n",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            plain.project_execution_posture(&host).unwrap(),
            ExecutionPosture::Confined
        );
    }

    #[test]
    fn host_authority_refuses_unknown_values_and_untrue_companions() {
        let execution = parse_exec(HOST_AUTHORITY_KIND).unwrap().unwrap();
        let host = serde_json::json!({
            "execution_protocol": "protocol:ryeos/core/opaque",
            "host_authority": "required",
        });
        for (key, value, needle) in [
            (
                "host_authority",
                serde_json::json!("optional"),
                "admits only `required`",
            ),
            (
                "host_authority",
                serde_json::json!(true),
                "admits only `required`",
            ),
            (
                "network_authority",
                serde_json::json!("isolated"),
                "`network_authority` cannot be true",
            ),
            (
                "workspace_access",
                serde_json::json!("shared_exclusive"),
                "`workspace_access` cannot be true",
            ),
            (
                "effects",
                serde_json::json!("recorded"),
                "effect class `recorded`",
            ),
            (
                "execution_protocol",
                serde_json::json!("protocol:ryeos/core/tool_callback"),
                "protocol `protocol:ryeos/core/tool_callback`",
            ),
        ] {
            let mut item = host.clone();
            item[key] = value;
            let error = execution
                .project_execution_posture(&item)
                .unwrap_err()
                .to_string();
            assert!(error.contains(needle), "{key}: {error}");
        }
        assert!(
            parse_exec(
                &HOST_AUTHORITY_KIND.replace("admitted_effects: [live]", "admitted_effects: []")
            )
            .is_err()
        );
        assert!(
            parse_exec(
                &HOST_AUTHORITY_KIND.replace("    graph_parent_profiles: [graph_run]\n", "")
            )
            .is_err()
        );
    }

    #[test]
    fn execution_schema_parses_subprocess_terminator() {
        let yaml = "\
execution:
  terminator:
    kind: subprocess
    protocol: protocol:ryeos/core/opaque
  aliases:
    \"@subprocess\": \"tool:ryeos/core/subprocess/execute\"
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        assert_eq!(
            exec.terminator,
            Some(TerminatorDecl::Subprocess {
                protocol: SubprocessProtocolDecl::Static("protocol:ryeos/core/opaque".into())
            })
        );
        assert_eq!(
            exec.aliases.get("@subprocess").map(|s| s.as_str()),
            Some("tool:ryeos/core/subprocess/execute")
        );
    }

    #[test]
    fn execution_schema_parses_in_process_terminator_with_services_registry() {
        let yaml = "\
execution:
  terminator:
    kind: in_process
    registry: services
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        assert_eq!(
            exec.terminator,
            Some(TerminatorDecl::InProcess {
                registry: InProcessRegistryKind::Services,
                capabilities: InProcessTerminatorCapabilities::default(),
            })
        );
    }

    #[test]
    fn execution_schema_parses_subprocess_terminator_with_runtime_protocol() {
        let yaml = "\
execution:
  terminator:
    kind: subprocess
    protocol: protocol:ryeos/core/runtime
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        assert_eq!(
            exec.terminator,
            Some(TerminatorDecl::Subprocess {
                protocol: SubprocessProtocolDecl::Static("protocol:ryeos/core/runtime".into())
            })
        );
    }

    #[test]
    fn execution_schema_parses_kind_neutral_composed_protocol_selection() {
        let yaml = "\
execution:
  terminator:
    kind: subprocess
    protocol:
      from_composed: [execution_protocol]
      allowed:
        - protocol:ryeos/core/persistent_session
        - protocol:example/exclusive_session
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        let Some(TerminatorDecl::Subprocess { protocol }) = exec.terminator else {
            panic!("expected subprocess terminator");
        };
        assert_eq!(
            protocol
                .resolve(&serde_json::json!({
                    "execution_protocol": "protocol:example/exclusive_session"
                }))
                .unwrap(),
            "protocol:example/exclusive_session"
        );
        assert!(protocol.resolve(&serde_json::json!({})).is_err());
        assert!(
            protocol
                .resolve(&serde_json::json!({
                    "execution_protocol": "protocol:other/not_allowed"
                }))
                .is_err()
        );
    }

    const LIST_PROTOCOL_KIND: &str = "\
execution:
  filesystem_authority_ceiling:
    path: [filesystem_authority]
    default: node_policy
  terminator:
    kind: subprocess
    protocol:
      from_composed: [execution_protocol]
      from_composed_set: [execution_protocols]
      allowed:
        - protocol:example/first
        - protocol:example/second
        - protocol:example/other
";

    fn list_protocol_decl() -> SubprocessProtocolDecl {
        let exec = parse_exec(LIST_PROTOCOL_KIND).unwrap().unwrap();
        let Some(TerminatorDecl::Subprocess { protocol }) = exec.terminator else {
            panic!("expected subprocess terminator");
        };
        protocol
    }

    #[test]
    fn candidates_are_the_scalar_or_each_entry_of_the_list() {
        let protocol = list_protocol_decl();
        assert_eq!(
            protocol
                .candidates(&serde_json::json!({"execution_protocol": "protocol:example/first"}))
                .unwrap(),
            vec!["protocol:example/first".to_owned()]
        );
        let listed = serde_json::json!({
            "execution_protocols": ["protocol:example/second", "protocol:example/first"],
        });
        assert!(protocol.selects_from_set(&listed));
        assert_eq!(
            protocol.candidates(&listed).unwrap(),
            vec![
                "protocol:example/second".to_owned(),
                "protocol:example/first".to_owned()
            ]
        );
        // A scalar item is not a list item.
        assert!(!protocol.selects_from_set(&serde_json::json!({
            "execution_protocol": "protocol:example/first",
        })));
    }

    #[test]
    fn exactly_one_of_the_scalar_and_list_forms_must_be_present() {
        let protocol = list_protocol_decl();
        let both = protocol
            .candidates(&serde_json::json!({
                "execution_protocol": "protocol:example/first",
                "execution_protocols": ["protocol:example/second"],
            }))
            .unwrap_err();
        assert!(
            both.contains("exactly one") && both.contains("both"),
            "{both}"
        );
        let neither = protocol.candidates(&serde_json::json!({})).unwrap_err();
        assert!(
            neither.contains("exactly one") && neither.contains("neither"),
            "{neither}"
        );
    }

    #[test]
    fn a_protocol_list_is_a_bounded_allowed_sequence_without_duplicates() {
        let protocol = list_protocol_decl();
        let refused = |value: serde_json::Value| {
            protocol
                .candidates(&serde_json::json!({"execution_protocols": value}))
                .is_err()
        };
        assert!(refused(serde_json::json!("protocol:example/first")));
        assert!(refused(serde_json::json!([])));
        assert!(refused(serde_json::json!([7])));
        assert!(refused(serde_json::json!(["protocol:example/not_allowed"])));
        assert!(refused(serde_json::json!([
            "protocol:example/first",
            "protocol:example/first"
        ])));
        assert!(refused(serde_json::json!(vec![
            "protocol:example/first";
            9
        ])));
    }

    #[test]
    fn resolve_refuses_an_item_that_lists_several_protocols() {
        let protocol = list_protocol_decl();
        let error = protocol
            .resolve(&serde_json::json!({
                "execution_protocols": ["protocol:example/first", "protocol:example/second"],
            }))
            .unwrap_err();
        assert!(error.contains("execution_protocols"), "{error}");
        assert_eq!(
            protocol
                .resolve(&serde_json::json!({"execution_protocol": "protocol:example/other"}))
                .unwrap(),
            "protocol:example/other"
        );
    }

    #[test]
    fn a_declaration_without_a_list_path_keeps_scalar_behaviour() {
        let exec = parse_exec(
            "\
execution:
  terminator:
    kind: subprocess
    protocol:
      from_composed: [execution_protocol]
      allowed: [protocol:example/first]
",
        )
        .unwrap()
        .unwrap();
        let Some(TerminatorDecl::Subprocess { protocol }) = exec.terminator else {
            panic!("expected subprocess terminator");
        };
        let composed = serde_json::json!({
            "execution_protocol": "protocol:example/first",
            "execution_protocols": ["protocol:example/first"],
        });
        assert!(!protocol.selects_from_set(&composed));
        assert_eq!(
            protocol.candidates(&composed).unwrap(),
            vec!["protocol:example/first".to_owned()]
        );
    }

    #[test]
    fn a_list_path_must_be_canonical_and_distinct_from_the_scalar_path() {
        for set_path in ["[]", "[execution_protocol]", "[\"a.b\"]"] {
            let yaml = format!(
                "execution:\n  terminator:\n    kind: subprocess\n    protocol:\n      from_composed: [execution_protocol]\n      from_composed_set: {set_path}\n      allowed: [protocol:example/first]\n"
            );
            assert!(parse_exec(&yaml).is_err(), "{set_path}");
        }
    }

    #[test]
    fn a_selected_ceiling_comes_from_the_holding_for_a_list_and_is_unchanged_for_a_scalar() {
        use crate::isolation::IsolationFilesystemAuthorityCeiling as Ceiling;
        let exec = parse_exec(LIST_PROTOCOL_KIND).unwrap().unwrap();
        let holding = |authority: &str| -> crate::protocols::ProtocolHolding {
            serde_json::from_value(serde_json::json!({
                "requires_guarantees": ["isolation:enforced"],
                "filesystem_authority": authority,
                "root_settlement": "containment_empty",
            }))
            .unwrap()
        };
        let listed = serde_json::json!({
            "execution_protocols": ["protocol:example/first", "protocol:example/second"],
        });
        assert_eq!(
            exec.project_filesystem_authority_ceiling_selected(
                &listed,
                Some(&holding("captured_execution"))
            )
            .unwrap(),
            Ceiling::CapturedExecution
        );
        assert_eq!(
            exec.project_filesystem_authority_ceiling_selected(
                &listed,
                Some(&holding("node_policy"))
            )
            .unwrap(),
            Ceiling::NodePolicy
        );
        // A list needs the selected holding.
        assert!(
            exec.project_filesystem_authority_ceiling_selected(&listed, None)
                .is_err()
        );
        // A list with its own filesystem authority would let two sources disagree.
        let mut with_authority = listed.clone();
        with_authority["filesystem_authority"] = "captured_execution".into();
        let error = exec
            .project_filesystem_authority_ceiling_selected(
                &with_authority,
                Some(&holding("captured_execution")),
            )
            .unwrap_err()
            .to_string();
        assert!(error.contains("filesystem_authority"), "{error}");
        // A scalar item projects as before, whatever holding is passed.
        let scalar = serde_json::json!({
            "execution_protocol": "protocol:example/first",
            "filesystem_authority": "captured_execution",
        });
        assert_eq!(
            exec.project_filesystem_authority_ceiling_selected(&scalar, None)
                .unwrap(),
            exec.project_filesystem_authority_ceiling(&scalar).unwrap()
        );
        assert_eq!(
            exec.project_filesystem_authority_ceiling_selected(&scalar, None)
                .unwrap(),
            Ceiling::CapturedExecution
        );
        assert_eq!(
            exec.project_filesystem_authority_ceiling_selected(
                &serde_json::json!({"execution_protocol": "protocol:example/first"}),
                None
            )
            .unwrap(),
            Ceiling::NodePolicy
        );
    }

    fn contained_style_protocol(name: &str) -> crate::protocols::VerifiedProtocol {
        let descriptor: crate::protocols::ProtocolDescriptor =
            serde_json::from_value(serde_json::json!({
                "kind": "protocol",
                "name": name,
                "category": "example",
                "abi_version": "v1",
                "stdin": {"shape": "opaque"},
                "stdout": {"shape": "opaque_bytes", "mode": "terminal"},
                "capabilities": {
                    "allows_pushed_head": false,
                    "allows_target_site": false,
                    "allows_detached": false,
                },
                "lifecycle": {"mode": "managed"},
                "callback_channel": "none",
                "recording_depth": "opaque",
                "holding": {
                    "requires_guarantees": ["isolation:enforced"],
                    "filesystem_authority": "captured_execution",
                    "root_settlement": "containment_empty",
                },
            }))
            .unwrap();
        crate::protocols::VerifiedProtocol {
            canonical_ref: format!("protocol:example/{name}"),
            raw_content_digest: "0".repeat(64),
            signer_fingerprint: "test".to_owned(),
            descriptor,
            trust_class: crate::resolution::TrustClass::TrustedBundle,
            bundle_root: std::path::PathBuf::new(),
            descriptor_path: std::path::PathBuf::new(),
        }
    }

    #[test]
    fn node_selection_passes_a_scalar_through_and_refuses_a_list_no_candidate_meets() {
        let exec = parse_exec(LIST_PROTOCOL_KIND).unwrap().unwrap();
        let registry = crate::protocols::ProtocolRegistry::from_verified(vec![
            contained_style_protocol("first"),
            contained_style_protocol("second"),
        ]);
        // A disabled node holds no enforced isolation.
        let isolation = crate::isolation::IsolationRuntime::disabled_for_authoring();
        let scalar = serde_json::json!({
            "execution_protocol": "protocol:example/first",
            "filesystem_authority": "captured_execution",
        });
        // A scalar item is not held to its protocol's guarantees here: it
        // resolves to exactly the protocol it states and projects as before.
        let selected =
            crate::protocols::select_subprocess_protocol(&exec, &scalar, &registry, &isolation)
                .unwrap()
                .unwrap();
        assert_eq!(selected.protocol.canonical_ref, "protocol:example/first");
        assert!(
            crate::protocols::select_listed_protocol(&exec, &scalar, &registry, &isolation)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            crate::protocols::project_node_filesystem_authority_ceiling(
                &exec, &scalar, &registry, &isolation
            )
            .unwrap(),
            crate::isolation::IsolationFilesystemAuthorityCeiling::CapturedExecution
        );
        // A list takes the selected holding's ceiling; this node meets none.
        let listed = serde_json::json!({
            "execution_protocols": ["protocol:example/first", "protocol:example/second"],
        });
        let error = crate::protocols::project_node_filesystem_authority_ceiling(
            &exec, &listed, &registry, &isolation,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("protocol:example/first") && error.contains("protocol:example/second"),
            "{error}"
        );
        // The scalar projection refuses a list rather than defaulting to node_policy.
        assert!(exec.project_filesystem_authority_ceiling(&listed).is_err());
    }

    #[test]
    fn host_authority_refuses_an_item_that_lists_several_protocols() {
        let yaml = "\
execution:
  effect_class_ceiling:
    path: [effects]
  host_authority:
    path: [host_authority]
    incompatible: [[network_authority], [workspace_access]]
    admitted_effects: [live]
    admitted_protocols: [protocol:example/first]
    graph_parent_profiles: [graph_run]
  terminator:
    kind: subprocess
    protocol:
      from_composed: [execution_protocol]
      from_composed_set: [execution_protocols]
      allowed: [protocol:example/first, protocol:example/second]
";
        let execution = parse_exec(yaml).unwrap().unwrap();
        let listed = serde_json::json!({
            "execution_protocols": ["protocol:example/first", "protocol:example/second"],
            "host_authority": "required",
            "effects": "live",
        });
        let error = execution
            .project_execution_posture(&listed)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("lists several admissible protocols"),
            "{error}"
        );
    }

    #[test]
    fn execution_schema_terminator_field_optional() {
        // Terminator may be omitted when an alternative routing
        // primitive is present. Per S1, `delegate: { via: runtime_registry }`
        // is the explicit opt-in for runtime-registry routing — pre-V5.4
        // the dispatcher used a silent fallback when only `thread_profile`
        // was declared; that path is removed.
        let yaml = "\
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  thread_profile:
    name: directive_run
    root_executable: true
    supports_interrupt: false
    supports_continuation: false
  delegate:
    via: runtime_registry
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        assert_eq!(exec.terminator, None);
        assert_eq!(
            exec.thread_profile.as_ref().map(|tp| tp.name.as_str()),
            Some("directive_run")
        );
        assert!(exec.delegate.is_some(), "delegate must parse");
    }

    /// S1: `execution:` block with no terminator AND no aliases AND
    /// no `delegate` is non-actionable and MUST fail at load.
    #[test]
    fn execution_block_without_terminator_or_aliases_or_thread_profile_rejected_at_load() {
        let yaml = "\
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  aliases: {}
  thread_profile:
    name: directive_run
    root_executable: true
    supports_interrupt: false
    supports_continuation: false
";
        let err = parse_exec(yaml).expect_err("non-actionable schema must reject");
        let msg = err.to_string();
        assert!(
            msg.contains("none of") && msg.contains("delegate") && msg.contains("methods"),
            "error must enumerate the missing routing primitives \
             (terminator/aliases/delegate/methods), got: {msg}"
        );
    }

    /// Explicit-delegation parse: `delegate: { via: runtime_registry }`
    /// produces a `DelegationSpec` with the registry variant. Optional
    /// `serves_kind` defaults to `None` and is populated only when set.
    #[test]
    fn execution_schema_parses_delegate_runtime_registry() {
        let yaml = "\
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  thread_profile:
    name: directive_run
    root_executable: true
    supports_interrupt: false
    supports_continuation: false
  delegate:
    via: runtime_registry
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        let delegation = exec.delegate.expect("delegate must parse");
        match delegation.via {
            DelegationVia::RuntimeRegistry { serves_kind } => {
                assert_eq!(serves_kind, None);
            }
        }
    }

    #[test]
    fn execution_schema_parses_delegate_with_serves_kind() {
        let yaml = "\
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  thread_profile:
    name: graph_run
    root_executable: true
    supports_interrupt: false
    supports_continuation: false
  delegate:
    via: runtime_registry
    serves_kind: directive
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        let delegation = exec.delegate.expect("delegate must parse");
        match delegation.via {
            DelegationVia::RuntimeRegistry { serves_kind } => {
                assert_eq!(serves_kind.as_deref(), Some("directive"));
            }
        }
    }

    #[test]
    fn effect_class_ceiling_unproven_max_parses() {
        let yaml = "\
execution:
  terminator:
    kind: subprocess
    protocol: protocol:ryeos/core/opaque
  effect_class_ceiling:
    path: [effects]
    unproven_max: recorded
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        let ceiling = exec.effect_class_ceiling.expect("ceiling declared");
        assert_eq!(
            ceiling.source,
            EffectClassSource::Path(vec!["effects".to_owned()])
        );
        assert_eq!(
            ceiling.unproven_max,
            Some(ryeos_effect_contract::EffectClass::Recorded)
        );

        let without = "\
execution:
  terminator:
    kind: subprocess
    protocol: protocol:ryeos/core/opaque
  effect_class_ceiling:
    path: [effects]
";
        let exec = parse_exec(without).unwrap().expect("execution present");
        assert_eq!(exec.effect_class_ceiling.unwrap().unproven_max, None);
    }

    #[test]
    fn effect_class_ceiling_unproven_max_rejects_unknown_class() {
        for unknown in ["live", "proven", "\"\""] {
            let yaml = format!(
                "\
execution:
  terminator:
    kind: subprocess
    protocol: protocol:ryeos/core/opaque
  effect_class_ceiling:
    path: [effects]
    unproven_max: {unknown}
"
            );
            match parse_exec(&yaml).unwrap_err() {
                EngineError::SchemaLoaderError { reason } => assert!(
                    reason.contains("invalid execution.effect_class_ceiling declaration"),
                    "{unknown}: {reason}"
                ),
                other => panic!("{unknown}: unexpected error {other:?}"),
            }
        }
    }

    const NONE_EXECUTION_HEAD: &str = "\
execution:
  terminator:
    kind: subprocess
    protocol: protocol:ryeos/core/opaque
";

    fn parse_declaration(key: &str, body: &str) -> Result<ExecutionSchema, EngineError> {
        let yaml = format!("{NONE_EXECUTION_HEAD}  {key}:\n{body}");
        Ok(parse_exec(&yaml)?.expect("execution present"))
    }

    fn assert_refused(key: &str, body: &str, expected: &str) {
        match parse_declaration(key, body) {
            Err(EngineError::SchemaLoaderError { reason }) => {
                assert!(
                    reason.contains(&format!("invalid execution.{key} declaration"))
                        && reason.contains(expected),
                    "{key} {body:?}: {reason}"
                );
            }
            other => panic!("{key} {body:?}: expected a typed load refusal, got {other:?}"),
        }
    }

    #[test]
    fn effect_class_ceiling_accepts_a_constant_form() {
        for (value, expected) in [
            ("none", EffectClassConstant::NoDirectEffect),
            ("recorded", EffectClassConstant::Recorded),
            ("sealed", EffectClassConstant::Sealed),
            ("live", EffectClassConstant::Live),
        ] {
            let execution =
                parse_declaration("effect_class_ceiling", &format!("    constant: {value}\n"))
                    .unwrap();
            let decl = execution.effect_class_ceiling.expect("declared");
            assert_eq!(decl.source, EffectClassSource::Constant(expected));
            assert_eq!(decl.unproven_max, None);
        }
    }

    #[test]
    fn workspace_access_accepts_the_none_constant() {
        let execution = parse_declaration("workspace_access", "    constant: none\n").unwrap();
        let decl = execution.workspace_access.clone().expect("declared");
        assert_eq!(
            decl.source,
            WorkspaceAccessSource::Constant(WorkspaceAccessConstant::NoDirect)
        );
        assert_eq!(
            execution
                .project_workspace_access(&serde_json::json!({}))
                .unwrap(),
            ProjectedWorkspaceAccess::NoDirect
        );
    }

    #[test]
    fn constant_declarations_refuse_malformed_forms_typed_at_load() {
        // Both `path` and `constant`.
        assert_refused(
            "effect_class_ceiling",
            "    path: [effects]\n    constant: none\n",
            "mutually exclusive",
        );
        assert_refused(
            "workspace_access",
            "    path: [workspace_access]\n    constant: none\n",
            "mutually exclusive",
        );
        // Neither.
        assert_refused("effect_class_ceiling", "    {}\n", "neither");
        assert_refused("workspace_access", "    {}\n", "neither");
        // An unknown constant, and one the vocabulary does not have for the
        // surface.
        assert_refused("effect_class_ceiling", "    constant: bogus\n", "bogus");
        assert_refused("workspace_access", "    constant: bogus\n", "bogus");
        assert_refused(
            "workspace_access",
            "    constant: shared_exclusive\n",
            "shared_exclusive",
        );
        // A null constant is not a declaration.
        assert_refused("effect_class_ceiling", "    constant: null\n", "neither");
        // `unproven_max` belongs to a path declaration.
        assert_refused(
            "effect_class_ceiling",
            "    constant: none\n    unproven_max: recorded\n",
            "unproven_max",
        );
        // Unknown keys stay refused.
        assert_refused(
            "effect_class_ceiling",
            "    constant: none\n    extra: 1\n",
            "extra",
        );
        assert_refused(
            "workspace_access",
            "    constant: none\n    default: none\n",
            "default",
        );
    }

    #[test]
    fn a_malformed_declaration_is_a_load_error_never_an_absent_one() {
        // Absent means undeclared; a present but malformed declaration must
        // refuse the schema rather than collapse to absence.
        for (key, body) in [
            ("effect_class_ceiling", "    constant: none\n    path: []\n"),
            ("effect_class_ceiling", "    constant: NONE\n"),
            ("workspace_access", "    constant: \"\"\n"),
            ("workspace_access", "    constant: [none]\n"),
        ] {
            assert!(parse_declaration(key, body).is_err(), "{key} {body:?}");
        }
        let undeclared = parse_exec(NONE_EXECUTION_HEAD).unwrap().unwrap();
        assert!(undeclared.effect_class_ceiling.is_none());
        assert!(undeclared.workspace_access.is_none());
        assert_eq!(
            undeclared
                .project_workspace_access(&serde_json::json!({}))
                .unwrap(),
            ProjectedWorkspaceAccess::Undeclared
        );
    }

    #[test]
    fn a_path_declaration_projects_undeclared_when_absent_and_never_reads_none_from_an_item() {
        let execution =
            parse_declaration("workspace_access", "    path: [workspace_access]\n").unwrap();
        assert_eq!(
            execution
                .project_workspace_access(&serde_json::json!({}))
                .unwrap(),
            ProjectedWorkspaceAccess::Undeclared
        );
        assert_eq!(
            execution
                .project_workspace_access(
                    &serde_json::json!({"workspace_access": "immutable_current_generation"})
                )
                .unwrap(),
            ProjectedWorkspaceAccess::Access(WorkspaceAccess::ImmutableCurrentGeneration)
        );
        // `none` is the kind's declaration, never an authored item value.
        assert!(
            execution
                .project_workspace_access(&serde_json::json!({"workspace_access": "none"}))
                .is_err()
        );
    }

    #[test]
    fn declarations_round_trip_through_their_wire_form() {
        let yaml = "\
path: [effects]
unproven_max: recorded
";
        let decl: EffectClassCeilingDecl = serde_yaml::from_str(yaml).unwrap();
        let back = serde_yaml::to_string(&decl).unwrap();
        assert_eq!(
            serde_yaml::from_str::<EffectClassCeilingDecl>(&back).unwrap(),
            decl
        );
        let decl: EffectClassCeilingDecl = serde_yaml::from_str("constant: none\n").unwrap();
        assert_eq!(
            serde_yaml::to_string(&decl).unwrap().trim(),
            "constant: none"
        );
        let decl: WorkspaceAccessDecl = serde_yaml::from_str("constant: none\n").unwrap();
        assert_eq!(
            serde_yaml::to_string(&decl).unwrap().trim(),
            "constant: none"
        );
    }

    const NONE_KIND_SCHEMA: &str = "\
location:
  directory: directives
execution:
  terminator:
    kind: in_process
    registry: services
  effect_class_ceiling:
    constant: none
  workspace_access:
    constant: none
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
";

    const PLAIN_KIND_SCHEMA: &str = "\
location:
  directory: directives
execution:
  terminator:
    kind: in_process
    registry: services
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
";

    #[test]
    fn a_kind_schema_declaring_none_loads_only_from_a_trusted_signer() {
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);

        let trusted = tempdir();
        sign_and_write_schema(&trusted, "directive", NONE_KIND_SCHEMA, &sk);
        let registry = KindRegistry::load_base(std::slice::from_ref(&trusted), &ts).unwrap();
        let execution = registry
            .get("directive")
            .and_then(|schema| schema.execution.as_ref())
            .expect("execution declared");
        assert_eq!(
            execution.effect_class_ceiling.as_ref().unwrap().source,
            EffectClassSource::Constant(EffectClassConstant::NoDirectEffect)
        );

        // A signer outside the trust store is refused before the declaration
        // is read.
        let untrusted = tempdir();
        let other = Ed25519SigningKey::from_seed(&[7u8; 32]);
        sign_and_write_schema(&untrusted, "directive", NONE_KIND_SCHEMA, &other);
        let error = KindRegistry::load_base(&[untrusted], &ts).unwrap_err();
        assert!(
            matches!(error, EngineError::UntrustedSigner { .. }),
            "{error:?}"
        );

        // An unsigned schema is refused too.
        let unsigned = tempdir();
        let kind_dir = unsigned.join("directive");
        fs::create_dir_all(&kind_dir).unwrap();
        fs::write(
            kind_dir.join("directive.kind-schema.yaml"),
            NONE_KIND_SCHEMA,
        )
        .unwrap();
        let error = KindRegistry::load_base(&[unsigned], &ts).unwrap_err();
        assert!(
            matches!(error, EngineError::SignatureMissing { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn a_later_root_cannot_redefine_a_kind_to_declare_none() {
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let first = tempdir();
        sign_and_write_schema(&first, "directive", PLAIN_KIND_SCHEMA, &sk);
        let later = tempdir();
        sign_and_write_schema(&later, "directive", NONE_KIND_SCHEMA, &sk);
        let registry = KindRegistry::load_base(&[first, later], &ts).unwrap();
        let execution = registry
            .get("directive")
            .and_then(|schema| schema.execution.as_ref())
            .expect("execution declared");
        assert!(execution.effect_class_ceiling.is_none());
        assert!(execution.workspace_access.is_none());
    }

    #[test]
    fn execution_schema_rejects_unknown_delegate_via() {
        let yaml = "\
execution:
  delegate:
    via: not_a_real_mechanism
";
        let err = parse_exec(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("not_a_real_mechanism") && msg.contains("runtime_registry"),
            "unknown delegate.via must enumerate known mechanisms, got: {msg}"
        );
    }

    #[test]
    fn execution_schema_rejects_unknown_terminator_kind() {
        let yaml = "\
execution:
  terminator:
    kind: wasm_isolation
    protocol: protocol:ryeos/core/opaque
";
        let err = parse_exec(yaml).unwrap_err();
        match err {
            EngineError::SchemaLoaderError { reason } => {
                assert!(
                    reason.contains("invalid terminator declaration"),
                    "unexpected error: {reason}"
                );
            }
            other => panic!("expected SchemaLoaderError, got {other:?}"),
        }
    }

    #[test]
    fn execution_schema_rejects_in_process_with_unknown_registry() {
        let yaml = "\
execution:
  terminator:
    kind: in_process
    registry: parsers
";
        let err = parse_exec(yaml).unwrap_err();
        match err {
            EngineError::SchemaLoaderError { reason } => {
                assert!(
                    reason.contains("invalid terminator declaration"),
                    "unexpected error: {reason}"
                );
            }
            other => panic!("expected SchemaLoaderError, got {other:?}"),
        }
    }

    #[test]
    fn execution_schema_rejects_subprocess_without_protocol() {
        let yaml = "\
execution:
  terminator:
    kind: subprocess
";
        let err = parse_exec(yaml).unwrap_err();
        match err {
            EngineError::SchemaLoaderError { reason } => {
                assert!(
                    reason.contains("invalid terminator declaration"),
                    "unexpected error: {reason}"
                );
            }
            other => panic!("expected SchemaLoaderError, got {other:?}"),
        }
    }

    #[test]
    fn infer_node_id_extracts_path() {
        let path = Path::new("/home/user/.ryeos/node/engine/kinds/tool/tool.kind-schema.yaml");
        assert_eq!(infer_node_id(path), "engine/kinds/tool/tool");
    }

    #[test]
    fn infer_node_id_no_ai_node_prefix() {
        let path = Path::new("/tmp/test_123/tool/tool.kind-schema.yaml");
        assert_eq!(infer_node_id(path), "engine/kinds/tool/tool");
    }

    // ── Method surface tests ────────────────────────────────────────────

    #[test]
    fn methods_parsed_from_schema() {
        let yaml = "\
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  thread_profile:
    name: knowledge_run
    root_executable: true
    supports_interrupt: false
    supports_continuation: false
  method_dispatch:
    via: runtime_registry
    protocol: protocol:ryeos/core/method_runtime
    default: compose
  methods:
    compose:
      args:
        token_budget:
          type: integer
          required: true
          min: 1
    query:
      scope: corpus
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        assert_eq!(exec.methods.len(), 2);
        assert!(exec.methods.contains_key("compose"));
        assert!(exec.methods.contains_key("query"));
        assert_eq!(exec.methods["query"].scope, MethodScope::Corpus);
        let md = exec
            .method_dispatch
            .as_ref()
            .expect("method_dispatch present");
        assert_eq!(md.protocol, "protocol:ryeos/core/method_runtime");
        assert_eq!(md.default.as_deref(), Some("compose"));
        assert!(exec.terminator.is_none());
        assert!(exec.delegate.is_none());
        assert!(exec.launch_augmentations.is_empty());
    }

    #[test]
    fn methods_with_arg_types() {
        let yaml = "\
execution:
  method_dispatch:
    via: runtime_registry
    protocol: protocol:ryeos/core/method_runtime
    default: compose
  methods:
    compose:
      args:
        token_budget:
          type: integer
          required: true
          min: 1
        exclude_refs:
          type: array
          required: false
          default: []
          items:
            type: string
        position:
          type: string
          required: false
          enum: [system, before, after]
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        let compose = &exec.methods["compose"];
        let tb = compose.args.get("token_budget").unwrap();
        assert_eq!(tb.ty, ArgType::Integer);
        assert!(tb.required);
        assert_eq!(tb.min, Some(1));

        let er = compose.args.get("exclude_refs").unwrap();
        assert_eq!(er.ty, ArgType::Array);
        assert!(!er.required);
        assert!(er.items.is_some());

        let pos = compose.args.get("position").unwrap();
        assert_eq!(pos.ty, ArgType::String);
        let expected_enum: Vec<String> = vec!["system".into(), "before".into(), "after".into()];
        assert_eq!(pos.enum_values.as_deref(), Some(expected_enum.as_slice()));
    }

    #[test]
    fn reject_default_method_not_matching_any_method() {
        let yaml = "\
execution:
  method_dispatch:
    via: runtime_registry
    protocol: protocol:ryeos/core/method_runtime
    default: query
  methods:
    compose: {}
";
        let err = parse_exec(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("method_dispatch.default") && msg.contains("query"),
            "expected default method mismatch error, got: {msg}"
        );
    }

    #[test]
    fn reject_methods_without_method_dispatch() {
        let yaml = "\
execution:
  methods:
    compose: {}
";
        let err = parse_exec(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("method_dispatch"),
            "expected missing method_dispatch error, got: {msg}"
        );
    }

    #[test]
    fn reject_mixed_dispatch_methods_and_terminator() {
        let yaml = "\
execution:
  terminator:
    kind: subprocess
    protocol: protocol:ryeos/core/runtime
  method_dispatch:
    via: runtime_registry
    protocol: protocol:ryeos/core/method_runtime
    default: compose
  methods:
    compose: {}
";
        let err = parse_exec(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("mixed dispatch is forbidden"),
            "expected mixed dispatch error, got: {msg}"
        );
    }

    #[test]
    fn reject_mixed_dispatch_methods_and_delegate() {
        let yaml = "\
execution:
  delegate:
    via: runtime_registry
  method_dispatch:
    via: runtime_registry
    protocol: protocol:ryeos/core/method_runtime
    default: compose
  methods:
    compose: {}
";
        let err = parse_exec(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("mixed dispatch is forbidden"),
            "expected mixed dispatch error, got: {msg}"
        );
    }

    #[test]
    fn relaxed_executable_invariant_methods_only() {
        // A kind with non-empty methods but no terminator/delegate/aliases
        // is executable.
        let yaml = "\
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  thread_profile:
    name: knowledge_run
    root_executable: true
    supports_interrupt: false
    supports_continuation: false
  method_dispatch:
    via: runtime_registry
    protocol: protocol:ryeos/core/method_runtime
    default: compose
  methods:
    compose: {}
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        assert_eq!(exec.methods.len(), 1);
        assert!(exec.terminator.is_none());
        assert!(exec.delegate.is_none());
        assert!(exec.aliases.is_empty());
    }

    #[test]
    fn methods_default_to_empty() {
        let yaml = "\
execution:
  terminator:
    kind: subprocess
    protocol: protocol:ryeos/core/runtime
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        assert!(exec.methods.is_empty());
        assert!(exec.method_dispatch.is_none());
        assert!(exec.augmentation_methods.is_empty());
        assert!(exec.launch_augmentations.is_empty());
    }

    // ── Launch augmentation tests ───────────────────────────────────────

    #[test]
    fn launch_augmentations_parsed() {
        let yaml = "\
execution:
  delegate:
    via: runtime_registry
  launch_augmentations:
    - step: compose_context_positions
      target_kind: knowledge
      target_method: compose_positions
      source_derived: composed_context
      output_derived: rendered_contexts
      meta_output_derived: rendered_contexts_meta
      per_position_budget:
        system: 4000
        before: 2000
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        assert_eq!(exec.launch_augmentations.len(), 1);
        match &exec.launch_augmentations[0] {
            LaunchAugmentationDecl::ComposeContextPositions {
                target_kind,
                target_method,
                source_derived,
                output_derived,
                meta_output_derived,
                per_position_budget,
            } => {
                assert_eq!(target_kind, "knowledge");
                assert_eq!(target_method, "compose_positions");
                assert_eq!(source_derived, "composed_context");
                assert_eq!(output_derived, "rendered_contexts");
                assert_eq!(meta_output_derived, "rendered_contexts_meta");
                assert_eq!(per_position_budget.get("system"), Some(&4000));
                assert_eq!(per_position_budget.get("before"), Some(&2000));
            }
        }
    }

    #[test]
    fn launch_augmentations_non_routing_defaults_applied() {
        let yaml = "\
execution:
  delegate:
    via: runtime_registry
  launch_augmentations:
    - step: compose_context_positions
      target_kind: knowledge
      target_method: compose_positions
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        match &exec.launch_augmentations[0] {
            LaunchAugmentationDecl::ComposeContextPositions {
                target_kind,
                target_method,
                source_derived,
                output_derived,
                meta_output_derived,
                per_position_budget,
            } => {
                assert_eq!(target_kind, "knowledge");
                assert_eq!(target_method, "compose_positions");
                assert_eq!(source_derived, "composed_context");
                assert_eq!(output_derived, "rendered_contexts");
                assert_eq!(meta_output_derived, "rendered_contexts_meta");
                assert!(per_position_budget.is_empty());
            }
        }
    }

    #[test]
    fn launch_augmentation_requires_target_method() {
        let yaml = "\
execution:
  delegate:
    via: runtime_registry
  launch_augmentations:
    - step: compose_context_positions
      target_kind: knowledge
";
        assert!(parse_exec(yaml).is_err());
    }

    #[test]
    fn augmentation_method_requires_target_owned_execution_cache_contract() {
        let yaml = "\
execution:
  method_dispatch:
    via: runtime_registry
    protocol: protocol:ryeos/core/method_runtime
  methods:
    compose: {}
  augmentation_methods:
    compose_positions:
      runtime_config: {}
";
        assert!(parse_exec(yaml).is_err());
    }

    #[test]
    fn augmentation_methods_are_private_and_parsed_separately() {
        let yaml = "\
execution:
  method_dispatch:
    via: runtime_registry
    protocol: protocol:ryeos/core/method_runtime
    default: compose
  methods:
    compose: {}
  augmentation_methods:
    compose_positions:
      execution_cache: content_addressed
      runtime_config:
        token_estimation:
          path: knowledge-runtime/token_estimation
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        assert!(!exec.methods.contains_key("compose_positions"));
        let private = exec
            .augmentation_methods
            .get("compose_positions")
            .expect("private method parsed");
        assert_eq!(
            private.execution_cache,
            AugmentationMethodCacheContract::ContentAddressed
        );
        assert_eq!(
            private
                .runtime_config
                .get("token_estimation")
                .map(|requirement| requirement.path.as_str()),
            Some("knowledge-runtime/token_estimation")
        );
    }

    #[test]
    fn private_augmentation_method_cannot_also_be_public() {
        let yaml = "\
execution:
  method_dispatch:
    via: runtime_registry
    protocol: protocol:ryeos/core/method_runtime
    default: compose_positions
  methods:
    compose_positions: {}
  augmentation_methods:
    compose_positions:
      execution_cache: content_addressed
";
        let error = parse_exec(yaml).expect_err("public/private overlap must fail");
        assert!(
            error
                .to_string()
                .contains("cannot be generically dispatched")
        );
    }

    #[test]
    fn registry_rejects_missing_private_augmentation_target_method() {
        let consumer = parse_exec(
            "\
execution:
  delegate:
    via: runtime_registry
  launch_augmentations:
    - step: compose_context_positions
      target_kind: knowledge
      target_method: misspelled
",
        )
        .unwrap()
        .unwrap();
        let target = parse_exec(
            "\
execution:
  method_dispatch:
    via: runtime_registry
    protocol: protocol:ryeos/core/method_runtime
    default: compose
  methods:
    compose: {}
  augmentation_methods:
    compose_positions:
      execution_cache: content_addressed
",
        )
        .unwrap()
        .unwrap();
        let executions = HashMap::from([
            ("directive".to_string(), consumer),
            ("knowledge".to_string(), target),
        ]);
        let error = validate_launch_augmentation_targets(&executions)
            .expect_err("misspelled private method must fail registry admission");
        assert!(error.to_string().contains("knowledge.misspelled"));
    }

    #[test]
    fn launch_augmentations_default_to_empty() {
        let yaml = "\
execution:
  terminator:
    kind: subprocess
    protocol: protocol:ryeos/core/runtime
";
        let exec = parse_exec(yaml).unwrap().expect("execution present");
        assert!(exec.launch_augmentations.is_empty());
    }

    #[test]
    fn reject_unknown_launch_augmentation_step() {
        let yaml = "\
execution:
  delegate:
    via: runtime_registry
  launch_augmentations:
    - step: not_a_real_step
      target_kind: knowledge
";
        let err = parse_exec(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("launch_augmentations") || msg.contains("step"),
            "expected augmentation parse error, got: {msg}"
        );
    }

    fn tempdir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rye_engine_test_{}",
            std::process::id() as u64 * 1000 + rand_u64()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn rand_u64() -> u64 {
        use std::time::SystemTime;
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos() as u64
    }

    // ── Per-rule attrs (required + match) round-trip ───────────────

    #[test]
    fn metadata_rule_attrs_round_trip_from_schema_yaml() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = "\
location:
  directory: tools
formats:
  - extensions: [\".py\"]
    parser: parser:ryeos/core/python/tool-header
    signature:
      prefix: \"#\"
      after_shebang: true
metadata:
  rules:
    name:
      from: filename
      required: true
      match: filename
    category:
      from: path
      key: category
      required: true
      match: path
    version:
      from: path
      key: version
";
        sign_and_write_schema(&tmp, "tool", yaml, &sk);

        let reg = KindRegistry::load_base(&[tmp], &ts).unwrap();
        let tool = reg.get("tool").unwrap();

        let name_rule = tool.extraction_rules.get("name").unwrap();
        assert_eq!(name_rule.extractor, ExtractionRule::Filename);
        assert!(name_rule.required);
        assert_eq!(name_rule.match_kind, Some(MatchKind::Filename));

        let cat_rule = tool.extraction_rules.get("category").unwrap();
        assert_eq!(
            cat_rule.extractor,
            ExtractionRule::Path {
                key: "category".into()
            }
        );
        assert!(cat_rule.required);
        assert_eq!(cat_rule.match_kind, Some(MatchKind::Path));

        // Defaults: no required, no match_kind
        let ver_rule = tool.extraction_rules.get("version").unwrap();
        assert!(!ver_rule.required);
        assert_eq!(ver_rule.match_kind, None);
    }

    #[test]
    fn schema_rejects_unknown_match_value() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = "\
location:
  directory: tools
formats:
  - extensions: [\".py\"]
    parser: parser:ryeos/core/python/tool-header
    signature:
      prefix: \"#\"
metadata:
  rules:
    name:
      from: filename
      match: bogus
";
        sign_and_write_schema(&tmp, "tool", yaml, &sk);

        let err = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            matches!(err, EngineError::SchemaLoaderError { ref reason }
                if reason.contains("unknown value") && reason.contains("bogus")),
            "expected match-value error, got: {err:?}"
        );
    }

    #[test]
    fn schema_rejects_unknown_rule_key() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = "\
location:
  directory: tools
formats:
  - extensions: [\".py\"]
    parser: parser:ryeos/core/python/tool-header
    signature:
      prefix: \"#\"
metadata:
  rules:
    name:
      from: filename
      bogus: true
";
        sign_and_write_schema(&tmp, "tool", yaml, &sk);

        let err = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            matches!(err, EngineError::SchemaLoaderError { ref reason }
                if reason.contains("unknown key") && reason.contains("bogus")),
            "expected unknown-key error, got: {err:?}"
        );
    }

    #[test]
    fn schema_rejects_match_on_path_string_seq() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = "\
location:
  directory: tools
formats:
  - extensions: [\".py\"]
    parser: parser:ryeos/core/python/tool-header
    signature:
      prefix: \"#\"
metadata:
  rules:
    things:
      from: path_string_seq
      key: things
      match: path
";
        sign_and_write_schema(&tmp, "tool", yaml, &sk);

        let err = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            matches!(err, EngineError::SchemaLoaderError { ref reason }
                if reason.contains("path_string_seq") && reason.contains("scalar")),
            "expected scalar-anchor error, got: {err:?}"
        );
    }

    #[test]
    fn path_value_extracts_structured_mapping_into_extra() {
        // A nested mapping (e.g. a `requires:` block) is carried verbatim into
        // `metadata.extra`, unlike the scalar/string-seq extractors.
        let parsed = serde_json::json!({
            "requires": {
                "capabilities": {
                    "callbacks": {
                        "bundle_events": [
                            { "event_kind": "arc_pattern_event", "operations": ["append"] }
                        ]
                    }
                }
            }
        });
        let mut rules = HashMap::new();
        rules.insert(
            "requires".to_string(),
            anchor_rule(
                ExtractionRule::PathValue {
                    key: "requires".into(),
                },
                false,
                None,
            ),
        );
        let metadata = apply_extraction_rules(
            &parsed,
            &rules,
            Path::new("/proj/.ryeos/graphs/g.yaml"),
            "graphs",
        );
        assert_eq!(
            metadata.extra.get("requires"),
            Some(&parsed["requires"]),
            "structured value must be carried verbatim into extra"
        );
    }

    #[test]
    fn path_value_absent_key_inserts_nothing() {
        let parsed = serde_json::json!({ "other": 1 });
        let mut rules = HashMap::new();
        rules.insert(
            "requires".to_string(),
            anchor_rule(
                ExtractionRule::PathValue {
                    key: "requires".into(),
                },
                false,
                None,
            ),
        );
        let metadata = apply_extraction_rules(
            &parsed,
            &rules,
            Path::new("/proj/.ryeos/graphs/g.yaml"),
            "graphs",
        );
        assert!(!metadata.extra.contains_key("requires"));
    }

    #[test]
    fn schema_rejects_match_on_path_value() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        let yaml = "\
location:
  directory: tools
formats:
  - extensions: [\".py\"]
    parser: parser:ryeos/core/python/tool-header
    signature:
      prefix: \"#\"
metadata:
  rules:
    requires:
      from: path_value
      key: requires
      match: path
";
        sign_and_write_schema(&tmp, "tool", yaml, &sk);

        let err = KindRegistry::load_base(&[tmp], &ts).unwrap_err();
        assert!(
            matches!(err, EngineError::SchemaLoaderError { ref reason }
                if reason.contains("path_value") && reason.contains("scalar")),
            "expected scalar-anchor error, got: {err:?}"
        );
    }

    // ── validate_metadata_anchoring direct tests ───────────────────

    fn anchor_rule(
        extractor: ExtractionRule,
        required: bool,
        match_kind: Option<MatchKind>,
    ) -> MetadataRule {
        MetadataRule {
            extractor,
            required,
            match_kind,
        }
    }

    #[test]
    fn anchoring_happy_path_root_category() {
        // File at the root of `.ryeos/directives/` — category MUST be ""
        // and `required: true` accepts empty-string as a value.
        let ai_root = Path::new("/proj/.ryeos");
        let file = Path::new("/proj/.ryeos/directives/hello.md");
        let parsed = serde_json::json!({"category": ""});
        let mut rules = HashMap::new();
        rules.insert(
            "name".to_string(),
            anchor_rule(ExtractionRule::Filename, true, Some(MatchKind::Filename)),
        );
        rules.insert(
            "category".to_string(),
            anchor_rule(
                ExtractionRule::Path {
                    key: "category".into(),
                },
                true,
                Some(MatchKind::Path),
            ),
        );
        validate_metadata_anchoring(&parsed, &rules, "directives", ai_root, file)
            .expect("root-category empty string should pass");
    }

    #[test]
    fn anchoring_happy_path_with_category() {
        let ai_root = Path::new("/proj/.ryeos");
        let file = Path::new("/proj/.ryeos/tools/ryeos/core/sign.py");
        let parsed = serde_json::json!({"category": "ryeos/core"});
        let mut rules = HashMap::new();
        rules.insert(
            "name".to_string(),
            anchor_rule(ExtractionRule::Filename, true, Some(MatchKind::Filename)),
        );
        rules.insert(
            "category".to_string(),
            anchor_rule(
                ExtractionRule::Path {
                    key: "category".into(),
                },
                true,
                Some(MatchKind::Path),
            ),
        );
        validate_metadata_anchoring(&parsed, &rules, "tools", ai_root, file)
            .expect("nested category should pass");
    }

    #[test]
    fn anchoring_rejects_filename_mismatch() {
        let ai_root = Path::new("/proj/.ryeos");
        let file = Path::new("/proj/.ryeos/directives/hello.md");
        // metadata says "goodbye" but filename is "hello"
        let parsed = serde_json::json!({"name": "goodbye"});
        let mut rules = HashMap::new();
        rules.insert(
            "name".to_string(),
            anchor_rule(
                ExtractionRule::Path { key: "name".into() },
                true,
                Some(MatchKind::Filename),
            ),
        );
        let err =
            validate_metadata_anchoring(&parsed, &rules, "directives", ai_root, file).unwrap_err();
        assert!(
            matches!(err, MetadataAnchoringError::FilenameMismatch {
                ref filename,
                ref metadata_value,
                ..
            } if filename == "hello" && metadata_value == "goodbye"),
            "expected FilenameMismatch, got: {err:?}"
        );
    }

    #[test]
    fn anchoring_rejects_path_mismatch() {
        let ai_root = Path::new("/proj/.ryeos");
        let file = Path::new("/proj/.ryeos/tools/ryeos/core/sign.py");
        // metadata says "ryeos/wrong" but path is "ryeos/core"
        let parsed = serde_json::json!({"category": "ryeos/wrong"});
        let mut rules = HashMap::new();
        rules.insert(
            "category".to_string(),
            anchor_rule(
                ExtractionRule::Path {
                    key: "category".into(),
                },
                true,
                Some(MatchKind::Path),
            ),
        );
        let err = validate_metadata_anchoring(&parsed, &rules, "tools", ai_root, file).unwrap_err();
        assert!(
            matches!(err, MetadataAnchoringError::PathMismatch {
                ref path_value,
                ref metadata_value,
                ..
            } if path_value == "ryeos/core" && metadata_value == "ryeos/wrong"),
            "expected PathMismatch, got: {err:?}"
        );
    }

    #[test]
    fn anchoring_rejects_missing_required() {
        let ai_root = Path::new("/proj/.ryeos");
        let file = Path::new("/proj/.ryeos/directives/hello.md");
        // metadata.name absent
        let parsed = serde_json::json!({});
        let mut rules = HashMap::new();
        rules.insert(
            "name".to_string(),
            anchor_rule(
                ExtractionRule::Path { key: "name".into() },
                true,
                Some(MatchKind::Filename),
            ),
        );
        let err =
            validate_metadata_anchoring(&parsed, &rules, "directives", ai_root, file).unwrap_err();
        assert!(
            matches!(err, MetadataAnchoringError::MissingRequired { ref field, .. }
                if field == "name"),
            "expected MissingRequired, got: {err:?}"
        );
    }

    #[test]
    fn anchoring_rejects_outside_kind_directory() {
        let ai_root = Path::new("/proj/.ryeos");
        // File is NOT under .ryeos/tools
        let file = Path::new("/proj/.ryeos/directives/hello.md");
        let parsed = serde_json::json!({"category": "anything"});
        let mut rules = HashMap::new();
        rules.insert(
            "category".to_string(),
            anchor_rule(
                ExtractionRule::Path {
                    key: "category".into(),
                },
                true,
                Some(MatchKind::Path),
            ),
        );
        let err = validate_metadata_anchoring(&parsed, &rules, "tools", ai_root, file).unwrap_err();
        assert!(
            matches!(err, MetadataAnchoringError::OutsideKindDirectory { .. }),
            "expected OutsideKindDirectory, got: {err:?}"
        );
    }

    #[test]
    fn anchoring_no_required_no_match_passes() {
        let ai_root = Path::new("/proj/.ryeos");
        let file = Path::new("/proj/.ryeos/directives/hello.md");
        let parsed = serde_json::json!({});
        let mut rules = HashMap::new();
        rules.insert(
            "version".to_string(),
            anchor_rule(
                ExtractionRule::Path {
                    key: "version".into(),
                },
                false,
                None,
            ),
        );
        validate_metadata_anchoring(&parsed, &rules, "directives", ai_root, file)
            .expect("optional field absent is fine");
    }

    // ── Non-executable kinds (surface, client) ────────────────────

    const SURFACE_SCHEMA: &str = "\
location:
  directory: surfaces
formats:
  - extensions: [\".yaml\", \".yml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composer: handler:ryeos/core/extends-chain
resolution:
  - step: resolve_extends_chain
    field: extends
    max_depth: 16
composer_config:
  extends_field: extends
  fields:
    - name: layout
      strategy: replace_root_last
      expect_value_type: mapping
      required: true
composed_value_contract:
  root_type: mapping
  required:
    layout:
      type: single
      prim: mapping
  optional:
    extends:
      type: union
      prims: [string, \"null\"]
    ambient:
      type: single
      prim: mapping
metadata:
  rules:
    name:
      from: filename
      required: true
      match: filename
    version:
      from: path
      key: version
    description:
      from: path
      key: description
    category:
      from: relative_dir
      required: true
";

    const CLIENT_SCHEMA: &str = "\
location:
  directory: clients
formats:
  - extensions: [\".yaml\", \".yml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required:
    launch:
      type: single
      prim: mapping
    serves:
      type: single
      prim: mapping
  optional:
    version:
      type: single
      prim: string
    description:
      type: single
      prim: string
    capabilities:
      type: single
      prim: mapping
metadata:
  rules:
    name:
      from: filename
      required: true
      match: filename
    version:
      from: path
      key: version
    description:
      from: path
      key: description
    category:
      from: relative_dir
      required: true
";

    fn write_surface_schema(dir: &Path, sk: &Ed25519SigningKey) {
        sign_and_write_schema(dir, "surface", SURFACE_SCHEMA, sk);
    }

    fn write_client_schema(dir: &Path, sk: &Ed25519SigningKey) {
        sign_and_write_schema(dir, "client", CLIENT_SCHEMA, sk);
    }

    #[test]
    fn load_surface_kind_schema() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        write_surface_schema(&tmp, &sk);

        let reg = KindRegistry::load_base(std::slice::from_ref(&tmp), &ts)
            .expect("load_base should succeed for surface schema");

        let surf = reg
            .get("surface")
            .expect("surface kind should be registered");
        assert_eq!(surf.directory, "surfaces");
        assert!(surf.extension_strs().contains(&".yaml"));
        assert!(surf.extension_strs().contains(&".yml"));

        // Surface is non-executable — no runtime, no execution aliases
        assert!(surf.runtime.is_none());
        assert!(surf.execution.is_none());

        // Surface uses the extends-chain composer
        assert_eq!(surf.composer, "handler:ryeos/core/extends-chain");
        assert_eq!(surf.resolution.len(), 1);
    }

    #[test]
    fn load_client_kind_schema() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        write_client_schema(&tmp, &sk);

        let reg = KindRegistry::load_base(std::slice::from_ref(&tmp), &ts)
            .expect("load_base should succeed for client schema");

        let cli = reg.get("client").expect("client kind should be registered");
        assert_eq!(cli.directory, "clients");
        assert!(cli.extension_strs().contains(&".yaml"));
        assert!(cli.extension_strs().contains(&".yml"));

        // Client is non-executable — no runtime, no execution aliases
        assert!(cli.runtime.is_none());
        assert!(cli.execution.is_none());

        // Client uses the identity composer (no extends-chain needed)
        assert_eq!(cli.composer, "handler:ryeos/core/identity");
        assert!(cli.resolution.is_empty());
    }

    #[test]
    fn surface_and_client_load_together() {
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        write_surface_schema(&tmp, &sk);
        write_client_schema(&tmp, &sk);

        let reg = KindRegistry::load_base(std::slice::from_ref(&tmp), &ts)
            .expect("load_base should succeed with both schemas");

        assert_eq!(reg.len(), 2);

        let surf = reg.get("surface").expect("surface should be registered");
        let cli = reg.get("client").expect("client should be registered");

        // Each kind retains its own composer
        assert_eq!(surf.composer, "handler:ryeos/core/extends-chain");
        assert_eq!(cli.composer, "handler:ryeos/core/identity");

        // Each kind retains its own directory
        assert_eq!(surf.directory, "surfaces");
        assert_eq!(cli.directory, "clients");
    }

    #[test]
    fn shipped_knowledge_schema_declares_read_methods() {
        // The shipped standard knowledge kind schema must parse and declare
        // exactly the GENERICALLY-DISPATCHABLE methods: compose (single-root)
        // + the read side (query/graph/validate, corpus-scoped). It must NOT
        // declare `compose_positions` — that method is handled by the runtime
        // but driven only by the compose_context_positions launch
        // augmentation, with a bespoke payload, so it is intentionally not
        // generically dispatchable.
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../../bundles/knowledge/.ryeos/node/engine/kinds/knowledge/knowledge.kind-schema.yaml",
        );
        let content = std::fs::read_to_string(&path).expect("read knowledge kind schema");
        let schema = parse_kind_schema_content("knowledge.kind-schema.yaml", &content)
            .expect("knowledge kind schema must parse");

        let exec = schema
            .execution()
            .expect("knowledge has an execution block");
        for expected in ["compose", "query", "graph", "validate"] {
            assert!(
                exec.methods.contains_key(expected),
                "missing method `{expected}` in {:?}",
                exec.methods.keys().collect::<Vec<_>>()
            );
        }
        assert!(
            !exec.methods.contains_key("compose_positions"),
            "compose_positions is augmentation-driven and must NOT be a generic method"
        );

        // Read methods are corpus-scoped; compose is single-root.
        let method = |name: &str| -> &MethodDecl {
            exec.methods
                .get(name)
                .unwrap_or_else(|| panic!("method {name} missing"))
        };
        assert!(method("query").args.contains_key("query"));
        for name in ["query", "graph", "validate"] {
            assert_eq!(
                method(name).scope,
                MethodScope::Corpus,
                "{name} must be corpus-scoped"
            );
        }
        assert_eq!(method("compose").scope, MethodScope::SingleRoot);
    }

    #[test]
    fn bundle_provided_release_candidate_kind_loads_from_its_own_bundle_only() {
        use crate::test_support::{
            core_bundle_root, directive_bundle_root, graph_bundle_root, knowledge_bundle_root,
            live_trust_store, workspace_root,
        };
        let kinds_of = |bundle: PathBuf| bundle.join(crate::AI_DIR).join(crate::KIND_SCHEMAS_DIR);
        let release_root = kinds_of(workspace_root().join("bundles/bundle-release"));
        let trust = live_trust_store();

        // Core and the workflow bundles do not provide the kind.
        let base = KindRegistry::load_base(
            &[
                kinds_of(core_bundle_root()),
                kinds_of(knowledge_bundle_root()),
                kinds_of(directive_bundle_root()),
                kinds_of(graph_bundle_root()),
            ],
            &trust,
        )
        .expect("core and workflow kinds load");
        assert!(!base.contains("release_candidate"));

        // Adding the bundle-release root provides it, as an opaque signed
        // document with its own directory and no execution block.
        let registry = KindRegistry::load_base(
            &[
                kinds_of(core_bundle_root()),
                kinds_of(knowledge_bundle_root()),
                kinds_of(directive_bundle_root()),
                kinds_of(graph_bundle_root()),
                release_root.clone(),
            ],
            &trust,
        )
        .expect("bundle-provided kind schema must verify and load");
        let schema = registry
            .get("release_candidate")
            .expect("release_candidate kind provided by bundle-release");
        assert_eq!(schema.directory, "release-candidates");
        assert!(schema.execution().is_none());
        assert!(registry.contains("tool") && registry.contains("service"));

        // An untrusted trust store refuses the whole load.
        assert!(
            KindRegistry::load_base(&[release_root], &TrustStore::from_signers(vec![])).is_err()
        );
    }

    #[test]
    fn inventory_policy_renders_capabilities_without_kind_branches() {
        let policy = InventoryPolicy {
            admission: Some(InventoryAdmissionPolicy {
                capability_template: "execute.{kind}.{bare_id}".to_string(),
            }),
            required_metadata: vec!["dispatch_identity".to_string()],
        };
        validate_inventory_policy(&policy, "test schema").expect("valid generic policy");
        let item_ref = crate::canonical_ref::CanonicalRef::parse("widget:example/read").unwrap();
        assert_eq!(
            policy
                .admission
                .as_ref()
                .expect("admission")
                .required_capability(&item_ref),
            "execute.widget.example/read"
        );
    }

    #[test]
    fn inventory_policy_rejects_unknown_template_placeholders() {
        let policy = InventoryPolicy {
            admission: Some(InventoryAdmissionPolicy {
                capability_template: "execute.{kind}.{unknown}".to_string(),
            }),
            required_metadata: Vec::new(),
        };
        let error = validate_inventory_policy(&policy, "test schema")
            .expect_err("unknown placeholders must fail closed");
        assert!(error.to_string().contains("capability_template"));
    }

    // ── kind-owned external-content contract parsing ────────────────────

    fn load_external_content_schema(contract_lines: &[&str]) -> Result<KindRegistry, EngineError> {
        let mut yaml = String::from(
            "location:\n  directory: tools\nexecution:\n  aliases:\n    \"@base\": \"tool:ryeos/base/base\"\n  external_content:\n",
        );
        for line in contract_lines {
            yaml.push_str("    ");
            yaml.push_str(line);
            yaml.push('\n');
        }
        yaml.push_str(
            "formats:\n  - extensions: [\".yaml\"]\n    parser: parser:ryeos/core/yaml/yaml\n    signature:\n      prefix: \"#\"\nmetadata:\n  rules:\n    name:\n      from: filename\n",
        );
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        sign_and_write_schema(&tmp, "tool", &yaml, &sk);
        let result = KindRegistry::load_base(std::slice::from_ref(&tmp), &ts);
        let _ = fs::remove_dir_all(&tmp);
        result
    }

    #[test]
    fn external_content_contract_loads_from_a_signed_schema() {
        let registry = load_external_content_schema(&[
            "realization_derived: effective_external_realizations",
            "allowed_mount_roots: [project]",
            "allowed_roots: [\"project_files\", \"bundle:own\", \"bundle_binary:own\"]",
            "max_declarations: 4",
        ])
        .unwrap();
        let contract = registry
            .get("tool")
            .and_then(KindSchema::external_content_contract)
            .expect("signed contract is exposed on the loaded schema");
        assert_eq!(
            contract.realization_derived,
            "effective_external_realizations"
        );
        assert_eq!(
            contract.allowed_roots,
            ["project_files", "bundle:own", "bundle_binary:own"]
        );
        assert_eq!(contract.max_declarations, 4);
    }

    #[test]
    fn external_content_contract_rejects_a_foreign_derived_slot() {
        let error = load_external_content_schema(&[
            "realization_derived: some_other_slot",
            "allowed_mount_roots: [project]",
            "allowed_roots: [\"project_files\"]",
            "max_declarations: 4",
        ])
        .unwrap_err();
        assert!(
            error.to_string().contains("realization_derived must be"),
            "got {error}"
        );
    }

    #[test]
    fn external_content_contract_bounds_max_declarations() {
        for bad in ["max_declarations: 0", "max_declarations: 9"] {
            let error = load_external_content_schema(&[
                "realization_derived: effective_external_realizations",
                "allowed_mount_roots: [project]",
                "allowed_roots: [\"project_files\"]",
                bad,
            ])
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("max_declarations must be within"),
                "{bad}: got {error}"
            );
        }
    }

    #[test]
    fn external_content_contract_permits_locator_free_content() {
        let registry = load_external_content_schema(&[
            "realization_derived: effective_external_realizations",
            "allowed_mount_roots: [project]",
            "allowed_roots: []",
            "max_declarations: 4",
        ])
        .unwrap();
        let contract = registry
            .get("tool")
            .and_then(KindSchema::external_content_contract)
            .expect("locator-free contract loads");
        assert!(contract.allowed_roots.is_empty());
    }

    #[test]
    fn external_content_contract_requires_supported_root_classes() {
        let error = load_external_content_schema(&[
            "realization_derived: effective_external_realizations",
            "allowed_mount_roots: [project]",
            "allowed_roots: [\"host_path\"]",
            "max_declarations: 4",
        ])
        .unwrap_err();
        assert!(
            error.to_string().contains("unsupported root class"),
            "got {error}"
        );
    }

    #[test]
    fn non_executable_kind_can_own_an_external_content_contract() {
        let yaml = r##"
location:
  directory: config
content:
  external_content:
    realization_derived: effective_external_realizations
    allowed_mount_roots: [project]
    allowed_roots: []
    max_declarations: 8
    large_content:
      max_total_bytes: 4294967296
formats:
  - extensions: [".yaml"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: "#"
metadata:
  rules:
    name:
      from: filename
"##;
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        sign_and_write_schema(&tmp, "config", yaml, &sk);
        let registry = KindRegistry::load_base(std::slice::from_ref(&tmp), &ts).unwrap();
        let _ = fs::remove_dir_all(&tmp);

        let schema = registry.get("config").expect("config kind loads");
        assert!(!schema.is_executable());
        let contract = schema
            .external_content_contract()
            .expect("top-level content contract is exposed");
        assert!(contract.allowed_roots.is_empty());
        assert_eq!(contract.max_declarations, 8);
        assert_eq!(
            contract
                .large_content
                .as_ref()
                .and_then(|grant| grant.max_total_bytes),
            Some(4_294_967_296)
        );
    }

    #[test]
    fn external_content_contract_refuses_unknown_fields() {
        let error = load_external_content_schema(&[
            "realization_derived: effective_external_realizations",
            "allowed_mount_roots: [project]",
            "allowed_roots: [\"project_files\"]",
            "max_declarations: 4",
            "surprise: true",
        ])
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("invalid execution.external_content declaration"),
            "got {error}"
        );
    }

    fn load_source_closure_schema(contract_lines: &[&str]) -> Result<KindRegistry, EngineError> {
        let mut yaml = String::from(
            "location:\n  directory: tools\nexecution:\n  aliases:\n    \"@base\": \"tool:ryeos/base/base\"\n  source_closure:\n",
        );
        for line in contract_lines {
            yaml.push_str("    ");
            yaml.push_str(line);
            yaml.push('\n');
        }
        yaml.push_str(
            "formats:\n  - extensions: [\".yaml\"]\n    parser: parser:ryeos/core/yaml/yaml\n    signature:\n      prefix: \"#\"\nmetadata:\n  rules:\n    name:\n      from: filename\n",
        );
        let tmp = tempdir();
        let sk = test_signing_key();
        let ts = test_trust_store(&sk);
        sign_and_write_schema(&tmp, "tool", &yaml, &sk);
        let result = KindRegistry::load_base(std::slice::from_ref(&tmp), &ts);
        let _ = fs::remove_dir_all(&tmp);
        result
    }

    #[test]
    fn source_closure_contract_loads_from_a_signed_schema() {
        let registry = load_source_closure_schema(&[
            "derived: effective_source_closure",
            "location: {type: item_namespace}",
            "testimony: owner_signed_files",
            "max_files: 4096",
            "max_total_bytes: 67108864",
            "max_file_bytes: 8388608",
            "max_depth: 64",
        ])
        .unwrap();
        let contract = registry
            .get("tool")
            .and_then(|schema| schema.execution.as_ref())
            .and_then(|execution| execution.source_closure.as_ref())
            .expect("source closure ceiling");
        assert_eq!(contract.location, SourceClosureLocationDecl::ItemNamespace);
        assert_eq!(
            contract.testimony,
            SourceClosureTestimonyDecl::OwnerSignedFiles
        );
    }

    #[test]
    fn source_closure_contract_refuses_foreign_slot_and_incompatible_testimony() {
        let foreign = load_source_closure_schema(&[
            "derived: author_controlled",
            "location: {type: item_namespace}",
            "testimony: owner_signed_files",
            "max_files: 1",
            "max_total_bytes: 1",
            "max_file_bytes: 1",
            "max_depth: 1",
        ])
        .unwrap_err();
        assert!(foreign.to_string().contains("derived must be"));

        let incompatible = load_source_closure_schema(&[
            "derived: effective_source_closure",
            "location: {type: item_namespace}",
            "testimony: owner_signed_digest",
            "max_files: 1",
            "max_total_bytes: 1",
            "max_file_bytes: 1",
            "max_depth: 1",
        ])
        .unwrap_err();
        assert!(incompatible.to_string().contains("incompatible"));
    }
}

#[cfg(test)]
mod current_target_declaration_controls {
    use super::*;
    #[test]
    fn request_format_absence_null_unknown_and_exact_current_are_distinct() {
        let ordinary = serde_json::json!({"path":["supported_target"],"required":true,
            "limits":{"max_requirements":1,"max_resource_count":1,"max_facts_per_requirement":16}});
        let decl: ExecutionTargetDecl = serde_json::from_value(ordinary.clone()).unwrap();
        assert!(decl.request_format.is_none());
        assert_eq!(serde_json::to_value(decl).unwrap(), ordinary);
        for format in [
            Value::Null,
            Value::String("unknown".into()),
            serde_json::json!({}),
        ] {
            let mut bad = ordinary.clone();
            bad["request_format"] = format;
            assert!(serde_json::from_value::<ExecutionTargetDecl>(bad).is_err());
        }
        let mut current = ordinary;
        current["request_format"] = Value::String("ryeos.execution_target.v1".into());
        assert!(
            serde_json::from_value::<ExecutionTargetDecl>(current)
                .unwrap()
                .request_format
                .is_some()
        );
    }
}
