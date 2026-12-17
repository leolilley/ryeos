use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use ryeos_engine::contracts::{SignatureEnvelope, TrustClass};
use ryeos_engine::trust::TrustStore;
use serde::{Deserialize, Serialize};

/// The only signed bundle-manifest format accepted by this release.
///
/// V1 predates an on-wire format discriminator, so it is identified by its
/// closed structural schema. A future format must use a new parser and all
/// signed manifests must be republished; this parser never upgrades in place.
pub const CURRENT_BUNDLE_MANIFEST_FORMAT: &str = "ryeos.bundle-manifest/v1";

/// Largest bundle manifest, manifest source or publisher trust document that
/// is read: 1 MiB. These files are read, and YAML or TOML parsed, before the
/// bundle's signature has been checked, and a verifier holds none of this
/// node's policy to size them by, so the bound is a fixed protocol constant.
/// A real manifest is a few kilobytes.
pub const MAX_BUNDLE_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Largest other file read from a staged bundle during preflight: 8 MiB. Same
/// reason as [`MAX_BUNDLE_MANIFEST_BYTES`]: the file is read and parsed before
/// the bundle is trusted, by a verifier with no node policy to size it by.
pub const MAX_BUNDLE_ITEM_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// The structured code of [`BundleFileTooLarge`].
pub const BUNDLE_FILE_TOO_LARGE_CODE: &str = "bundle_file_too_large";

/// A staged bundle file larger than its fixed read limit, refused before any
/// of it was parsed. The code, the path and the limit are fields, so a caller
/// judges the refusal from them and never from the message text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleFileTooLarge {
    /// Always [`BUNDLE_FILE_TOO_LARGE_CODE`].
    pub code: &'static str,
    /// The file that was over the limit.
    pub path: PathBuf,
    /// The limit it exceeded, in bytes.
    pub limit_bytes: u64,
}

impl BundleFileTooLarge {
    fn new(path: &Path, limit_bytes: u64) -> Self {
        Self {
            code: BUNDLE_FILE_TOO_LARGE_CODE,
            path: path.to_path_buf(),
            limit_bytes,
        }
    }
}

impl std::fmt::Display for BundleFileTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: bundle file {} is larger than the {}-byte limit",
            self.code,
            self.path.display(),
            self.limit_bytes
        )
    }
}

impl std::error::Error for BundleFileTooLarge {}

/// The too-large refusal in `error`'s cause chain, if it carries one. Found by
/// type, never by message text.
pub fn bundle_file_refusal(error: &anyhow::Error) -> Option<&BundleFileTooLarge> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<BundleFileTooLarge>())
}

/// Whether `path` is a regular file (not a symlink) longer than `max_bytes`.
fn over_limit(path: &Path, max_bytes: u64) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.file_type().is_file() && metadata.len() > max_bytes)
}

/// Read a staged bundle file, refusing one larger than `max_bytes` before any
/// of it is parsed. An over-limit file is a [`BundleFileTooLarge`]; a missing,
/// unreadable, symlinked or non-regular file keeps a plain contextual error.
///
/// The size is checked from metadata first, then the bounded read enforces the
/// limit again on the bytes actually read. If the file grows between the two,
/// the read fails and a second metadata check raises the typed refusal when
/// the file is then over the limit; a file that grows after both checks is
/// still stopped by the bounded read, which reports a plain error.
pub(crate) fn read_bundle_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    if over_limit(path, max_bytes) {
        return Err(anyhow::Error::new(BundleFileTooLarge::new(path, max_bytes)));
    }
    lillux::read_regular_file_bounded_no_follow(path, max_bytes).map_err(|error| {
        if over_limit(path, max_bytes) {
            anyhow::Error::new(BundleFileTooLarge::new(path, max_bytes))
        } else {
            error.context(format!(
                "bundle file {} could not be read (limit {max_bytes} bytes)",
                path.display()
            ))
        }
    })
}

/// UTF-8 text variant of [`read_bundle_file_bounded`].
pub(crate) fn read_bundle_text_bounded(path: &Path, max_bytes: u64) -> Result<String> {
    String::from_utf8(read_bundle_file_bounded(path, max_bytes)?)
        .with_context(|| format!("bundle file {} is not UTF-8", path.display()))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum BundleEventOperation {
    Append,
    Scan,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RuntimeVaultOperation {
    Put,
    Get,
    Delete,
    List,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ProjectSnapshotOperation {
    Status,
    Log,
    Show,
    Create,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BundleEventDecl {
    pub event_kind: String,
    pub operations: Vec<BundleEventOperation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeVaultDecl {
    pub namespace: String,
    pub operations: Vec<RuntimeVaultOperation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ItemAuthorDecl {
    pub kind: String,
    pub namespace: String,
}

/// Which namespaces a bundle may open under its node-owned state home.
///
/// `fixed` closes the list in the signed manifest. `launch_param` lets each
/// launch name any valid segment through a declared parameter, for bundles
/// whose partitions are open-ended; the caller's own `use` grant still bounds
/// which segments that launch may reach.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StateHomeNamespaces {
    Fixed { names: Vec<String> },
    LaunchParam,
}

/// The manifest's declaration of a node-owned bundle state home.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StateHomeDecl {
    pub namespaces: StateHomeNamespaces,
}

/// The single manifest-declared runtime-authority surface: the closed set of
/// daemon callback authority families a signed bundle manifest may grant its own
/// running code. One field per family, each a typed declaration list that owns
/// its own cap construction (see the impls in `runtime_authority`). Adding a
/// family is one field here plus one arm in the family-set behavior — every
/// generic caller (minting, doctor, publish, composition) folds over the set
/// rather than naming each family, so ancillary paths cannot silently drift.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeAuthorityDecls {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bundle_events: Vec<BundleEventDecl>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_vault: Vec<RuntimeVaultDecl>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub item_authoring: Vec<ItemAuthorDecl>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub project_snapshots: Vec<ProjectSnapshotOperation>,
    /// Node-owned durable state this bundle's own code may open, one
    /// namespace per launch. Absent means the bundle has no state home.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_home: Option<StateHomeDecl>,
    /// Upper bound for this bundle's handler routes: a route may run its
    /// fixed handler with the node operator's vault exposed only when its own
    /// signed route declares `authority.operator_vault: true` **and** this
    /// signed manifest allows it. Nothing is granted by this flag alone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub operator_vault: bool,
    /// Upper bound for the authority this bundle's routes lend the principal
    /// of a launch that has no human caller (an `auth: none` or `auth: hmac`
    /// route). A route's signed `authority.capabilities` is honored only for
    /// capabilities some pattern here covers. Nothing is granted by this list
    /// alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_capabilities: Vec<String>,
}

/// One declared smoke execution: an item the bundle's author nominates as a
/// liveness probe for `ryeos bundle smoke`. Each entry is executed as a normal
/// thread against the bundle source with a temporary runtime state root.
///
/// `inputs` is intentionally open (`serde_json::Value`) — it is passed verbatim
/// as the execution's `parameters`, so its shape is the target item's input
/// schema, not the manifest's.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SmokeDecl {
    /// Canonical ref of the item to execute (e.g. `tool:example/system/health`).
    #[serde(rename = "ref")]
    pub item_ref: String,
    pub ref_bindings: std::collections::BTreeMap<String, String>,
    /// Optional label used in the smoke report; defaults to `item_ref`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Execution parameters passed verbatim; defaults to no inputs.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub inputs: serde_json::Value,
    /// Per-run client-side timeout. `None` defers to daemon-side limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

impl SmokeDecl {
    /// Label to report this smoke run under.
    pub fn label(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.item_ref)
    }
}

/// Validate a `smoke:` declaration list: every ref must look like a canonical
/// `<kind>:<bare-id>` ref and labels must be unique so report rows are
/// unambiguous.
pub fn validate_smoke_decls(decls: &[SmokeDecl]) -> Result<()> {
    let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for decl in decls {
        match decl.item_ref.split_once(':') {
            Some((kind, bare)) if !kind.trim().is_empty() && !bare.trim().is_empty() => {}
            _ => bail!(
                "invalid smoke ref '{}': expected a canonical `<kind>:<bare-id>` ref",
                decl.item_ref
            ),
        }
        for (name, item_ref) in &decl.ref_bindings {
            let valid_name = name.len() <= 64
                && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                && name.split('_').all(|segment| {
                    !segment.is_empty()
                        && segment
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
                });
            if !valid_name {
                bail!("invalid smoke ref binding name '{name}'");
            }
            ryeos_engine::canonical_ref::CanonicalRef::parse(item_ref)
                .with_context(|| format!("invalid smoke ref_bindings.{name}: {item_ref}"))?;
        }
        if !seen.insert(decl.label()) {
            bail!("duplicate smoke entry label '{}'", decl.label());
        }
    }
    Ok(())
}

/// Validate a `shadows:` declaration list: every entry must be a canonical
/// `<kind>:<bare-id>` ref (so it can match a shipped item by exact ref) and
/// entries must be unique.
pub fn validate_shadow_decls(shadows: &[String]) -> Result<()> {
    let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for shadow in shadows {
        match shadow.split_once(':') {
            Some((kind, bare)) if !kind.trim().is_empty() && !bare.trim().is_empty() => {}
            _ => bail!(
                "invalid shadow ref '{}': expected a canonical `<kind>:<bare-id>` ref",
                shadow
            ),
        }
        if !seen.insert(shadow.as_str()) {
            bail!("duplicate shadow declaration '{}'", shadow);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BundleManifestSource {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub requires_kinds: Vec<String>,
    #[serde(default)]
    pub uses_kinds: Vec<String>,
    /// Other bundles this one needs, by name and version (exact or caret),
    /// sorted by name. Absent in most manifests; `skip_serializing_if` keeps a
    /// manifest that declares none byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires_bundles: Vec<ryeos_engine::bundle_requirement::BundleRequirement>,
    #[serde(default, skip_serializing_if = "RuntimeAuthorityDecls::is_empty")]
    pub runtime_authority: RuntimeAuthorityDecls,
    /// Declared smoke executions for `ryeos bundle smoke`. Absent in most
    /// manifests; `skip_serializing_if` keeps re-serialized manifests that
    /// never declared it byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub smoke: Vec<SmokeDecl>,
    /// Declared config shadows: canonical refs this bundle deliberately ships
    /// under a foreign namespace to override another bundle's config via
    /// project-first resolution. Signed intent the namespace lint verifies
    /// against what the bundle actually ships, so a deliberate override is
    /// distinguishable from an accidental foreign-namespace item. Absent in
    /// most manifests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shadows: Vec<String>,
    /// Namespaces this bundle owns: bare-id prefixes a project may not
    /// shadow. Item resolution refuses a project item inside one and only
    /// bundle space supplies it. Signed data in the generated manifest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owns_namespaces: Vec<String>,
    /// Project `.ryeos` roots this bundle makes AI-only project sync carry,
    /// as `{kind: <item kind>}` or `{root, shape}` declarations. Signed data
    /// in the generated manifest; the node unions every installed bundle's
    /// declarations into its `sync_include` table.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sync_include: Vec<ryeos_state::project_sync::SyncIncludeDecl>,
    /// Privileged node isolation implementations shipped by this bundle.
    /// Presence never activates a backend; immutable node policy selects one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub isolation_backends: Vec<ryeos_isolation_protocol::IsolationBackendDeclaration>,
    /// Controller-side provider contracts shipped by this feature bundle.
    /// Presence declares exact roles; activation remains a separate signed
    /// node/profile decision.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_providers: Vec<ryeos_external_execution_contract::ExternalProviderDeclaration>,
    /// External occurrence lifecycle implementations shipped by this bundle.
    /// Provider-specific settings and credentials remain protected node inputs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_lifecycle_adapters:
        Vec<ryeos_external_execution_contract::ExternalLifecycleAdapterDeclaration>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub provides_kinds: Vec<String>,
    #[serde(default)]
    pub requires_kinds: Vec<String>,
    #[serde(default)]
    pub uses_kinds: Vec<String>,
    /// Required bundles, carried verbatim from the source manifest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires_bundles: Vec<ryeos_engine::bundle_requirement::BundleRequirement>,
    #[serde(default, skip_serializing_if = "RuntimeAuthorityDecls::is_empty")]
    pub runtime_authority: RuntimeAuthorityDecls,
    /// Declared smoke executions, carried verbatim from the source manifest
    /// so the generated (signed) manifest states them too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub smoke: Vec<SmokeDecl>,
    /// Declared config shadows, carried verbatim from the source manifest so
    /// the generated (signed) manifest states the override intent too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shadows: Vec<String>,
    /// Owned namespaces, carried verbatim from the source manifest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owns_namespaces: Vec<String>,
    /// Sync-include declarations, carried verbatim from the source manifest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sync_include: Vec<ryeos_state::project_sync::SyncIncludeDecl>,
    /// Signed privileged isolation declarations, carried verbatim from source.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub isolation_backends: Vec<ryeos_isolation_protocol::IsolationBackendDeclaration>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_providers: Vec<ryeos_external_execution_contract::ExternalProviderDeclaration>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_lifecycle_adapters:
        Vec<ryeos_external_execution_contract::ExternalLifecycleAdapterDeclaration>,
}

impl BundleManifest {
    /// The kind names this bundle requires or uses, in manifest order, with
    /// any `@<version requirement>` left off. A kind requirement's version is
    /// checked only where the node's kind schemas are at hand
    /// ([`crate::requirements::refuse_unmet_requirements`]).
    pub fn needed_kind_names(&self) -> impl Iterator<Item = &str> + Clone {
        self.requires_kinds
            .iter()
            .chain(self.uses_kinds.iter())
            .map(|entry| ryeos_engine::bundle_requirement::kind_requirement_name(entry))
    }
}

fn validate_external_execution_declarations(
    providers: &[ryeos_external_execution_contract::ExternalProviderDeclaration],
    lifecycle_adapters: &[ryeos_external_execution_contract::ExternalLifecycleAdapterDeclaration],
) -> Result<()> {
    let mut provider_ids = std::collections::BTreeSet::new();
    for provider in providers {
        provider.validate().map_err(|error| {
            anyhow::anyhow!("invalid external provider `{}`: {error}", provider.id)
        })?;
        if !provider_ids.insert(provider.id.as_str()) {
            bail!("duplicate external provider id `{}`", provider.id);
        }
    }
    let mut adapter_ids = std::collections::BTreeSet::new();
    for adapter in lifecycle_adapters {
        adapter.validate().map_err(|error| {
            anyhow::anyhow!(
                "invalid external lifecycle adapter `{}`: {error}",
                adapter.id
            )
        })?;
        if !adapter_ids.insert(adapter.id.as_str()) {
            bail!("duplicate external lifecycle adapter id `{}`", adapter.id);
        }
    }
    Ok(())
}

fn validate_isolation_backends(
    backends: &[ryeos_isolation_protocol::IsolationBackendDeclaration],
) -> Result<()> {
    let mut ids = std::collections::BTreeSet::new();
    for backend in backends {
        backend.validate().map_err(|error| {
            anyhow::anyhow!("invalid isolation backend `{}`: {error}", backend.id)
        })?;
        if !ids.insert(backend.id.as_str()) {
            bail!("duplicate isolation backend id `{}`", backend.id);
        }
    }
    Ok(())
}

pub(crate) fn parse_current_manifest_body(body: &str, origin: &Path) -> Result<BundleManifest> {
    let value: serde_yaml::Value = serde_yaml::from_str(body).with_context(|| {
        format!(
            "parse {CURRENT_BUNDLE_MANIFEST_FORMAT} at {}",
            origin.display()
        )
    })?;
    let mapping = value.as_mapping().ok_or_else(|| {
        anyhow::anyhow!(
            "{} must contain a YAML mapping in format {CURRENT_BUNDLE_MANIFEST_FORMAT}",
            origin.display()
        )
    })?;
    for required in ["name", "version", "provides_kinds", "requires_kinds"] {
        if !mapping.contains_key(serde_yaml::Value::String(required.to_string())) {
            bail!(
                "{} is not {CURRENT_BUNDLE_MANIFEST_FORMAT}: missing required field '{required}'",
                origin.display()
            );
        }
    }
    serde_yaml::from_value(value).with_context(|| {
        format!(
            "validate {} as {CURRENT_BUNDLE_MANIFEST_FORMAT}",
            origin.display()
        )
    })
}

pub fn derive_provides_kinds(ai_dir: &Path) -> Result<Vec<String>> {
    let kinds_dir = ai_dir.join("node").join("engine").join("kinds");
    if !kinds_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut kinds: Vec<String> = Vec::new();
    for entry in fs::read_dir(&kinds_dir)
        .with_context(|| format!("read kinds dir {}", kinds_dir.display()))?
    {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let schema = kinds_dir
            .join(&name)
            .join(format!("{name}.kind-schema.yaml"));
        if schema.exists() {
            kinds.push(name);
        }
    }
    kinds.sort();
    kinds.dedup();
    Ok(kinds)
}

pub fn materialize_manifest(
    source: BundleManifestSource,
    ai_dir: &Path,
    expected_name: &str,
) -> Result<BundleManifest> {
    ryeos_engine::protocol_vocabulary::validate_bundle_name(&source.name)?;
    if source.name != expected_name {
        bail!(
            "manifest identity mismatch: source.name is '{}' but expected '{}' — \
             manifest.source.yaml name must match the effective bundle identity",
            source.name,
            expected_name
        );
    }
    source
        .runtime_authority
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid `runtime_authority` declaration: {e}"))?;
    ryeos_engine::bundle_requirement::validate_requirements(&source.requires_bundles)
        .map_err(|e| anyhow::anyhow!("invalid `requires_bundles` declaration: {e}"))?;
    ryeos_engine::bundle_requirement::validate_kind_requirements(
        source.requires_kinds.iter().chain(source.uses_kinds.iter()),
    )
    .map_err(|e| anyhow::anyhow!("invalid `requires_kinds` or `uses_kinds` declaration: {e}"))?;
    validate_smoke_decls(&source.smoke)
        .map_err(|e| anyhow::anyhow!("invalid `smoke` declaration: {e}"))?;
    validate_shadow_decls(&source.shadows)
        .map_err(|e| anyhow::anyhow!("invalid `shadows` declaration: {e}"))?;
    ryeos_engine::item_resolution::validate_owned_namespaces(&source.owns_namespaces)
        .map_err(|e| anyhow::anyhow!("invalid `owns_namespaces` declaration: {e}"))?;
    ryeos_state::project_sync::validate_sync_include_decls(&source.sync_include)
        .map_err(|e| anyhow::anyhow!("invalid `sync_include` declaration: {e:#}"))?;
    validate_isolation_backends(&source.isolation_backends)
        .map_err(|e| anyhow::anyhow!("invalid `isolation_backends` declaration: {e}"))?;
    validate_external_execution_declarations(
        &source.external_providers,
        &source.external_lifecycle_adapters,
    )
    .map_err(|e| anyhow::anyhow!("invalid external execution declaration: {e}"))?;
    let provides_kinds = derive_provides_kinds(ai_dir)?;
    Ok(BundleManifest {
        name: source.name,
        version: source.version,
        description: source.description,
        provides_kinds,
        requires_kinds: source.requires_kinds,
        uses_kinds: source.uses_kinds,
        requires_bundles: source.requires_bundles,
        runtime_authority: source.runtime_authority,
        smoke: source.smoke,
        shadows: source.shadows,
        owns_namespaces: source.owns_namespaces,
        sync_include: source.sync_include,
        isolation_backends: source.isolation_backends,
        external_providers: source.external_providers,
        external_lifecycle_adapters: source.external_lifecycle_adapters,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedBundleManifest {
    pub manifest: BundleManifest,
    pub body_digest: String,
    pub signer_fingerprint: String,
    /// SHA-256 of the whole signed manifest file, signature line included.
    pub raw_digest: String,
}

/// Verify one historically admitted signed Bundle manifest from retained
/// bytes. The supplied public key verifies old evidence only; this function
/// does not consult or recreate a current trusted-publisher grant.
pub fn verify_retained_manifest_bytes(
    signed_bytes: &[u8],
    expected_name: &str,
    expected_signer: &str,
    verifier: &lillux::crypto::PublicKey,
) -> Result<VerifiedBundleManifest> {
    let identity = ryeos_engine::plan_builder::verify_retained_signed_bundle_manifest_bytes(
        signed_bytes,
        expected_name,
        expected_signer,
        verifier,
    )?;
    let signed = std::str::from_utf8(signed_bytes)
        .context("retained signed Bundle manifest is not UTF-8")?;
    let (body, _) =
        lillux::signature::strip_canonical_signature_with_envelope(signed, "#", None, false)?;
    let manifest = parse_current_manifest_body(&body, Path::new("retained Bundle CAS"))?;
    manifest
        .runtime_authority
        .validate()
        .map_err(anyhow::Error::msg)?;
    ryeos_engine::item_resolution::validate_owned_namespaces(&manifest.owns_namespaces)
        .map_err(anyhow::Error::msg)?;
    ryeos_state::project_sync::validate_sync_include_decls(&manifest.sync_include)?;
    ryeos_engine::bundle_requirement::validate_requirements(&manifest.requires_bundles)
        .map_err(anyhow::Error::msg)?;
    ryeos_engine::bundle_requirement::validate_kind_requirements(
        manifest
            .requires_kinds
            .iter()
            .chain(manifest.uses_kinds.iter()),
    )
    .map_err(anyhow::Error::msg)?;
    validate_isolation_backends(&manifest.isolation_backends).map_err(anyhow::Error::msg)?;
    validate_external_execution_declarations(
        &manifest.external_providers,
        &manifest.external_lifecycle_adapters,
    )
    .map_err(anyhow::Error::msg)?;
    ensure!(
        manifest.name == identity.name && expected_name == identity.name,
        "retained Bundle manifest name differs from signed identity"
    );
    Ok(VerifiedBundleManifest {
        manifest,
        body_digest: identity.body_digest,
        signer_fingerprint: identity.signer_fingerprint,
        raw_digest: lillux::sha256_hex(signed_bytes),
    })
}

pub fn load_verified_manifest(
    ai_dir: &Path,
    expected_name: &str,
    trust_store: &TrustStore,
) -> Result<VerifiedBundleManifest> {
    let manifest_path = ai_dir.join("manifest.yaml");
    let file_type = match fs::symlink_metadata(&manifest_path) {
        Ok(metadata) => metadata.file_type(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "required signed bundle manifest is missing at {}",
                manifest_path.display()
            )
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to stat {}", manifest_path.display()));
        }
    };
    if file_type.is_symlink() || !file_type.is_file() {
        bail!(
            "bundle manifest at {} is not a regular file (symlinks rejected)",
            manifest_path.display()
        );
    }

    let raw = read_bundle_text_bounded(&manifest_path, MAX_BUNDLE_MANIFEST_BYTES)
        .with_context(|| format!("read manifest {}", manifest_path.display()))?;
    let envelope = yaml_signature_envelope();
    let sig_header = ryeos_engine::item_resolution::parse_signature_header(&raw, &envelope)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "manifest.yaml has no valid signature header — \
                 it must be generated by the publish pipeline"
            )
        })?;
    let (trust_class, _) = ryeos_engine::trust::verify_item_signature(
        &raw,
        &sig_header,
        &envelope,
        trust_store,
        &ryeos_engine::trust::SignerContext::bundle("bundle_manifest"),
    )
    .map_err(|e| anyhow::anyhow!("manifest.yaml signature verification failed: {e}"))?;
    if trust_class != TrustClass::Trusted {
        bail!(
            "manifest.yaml signer {} is not trusted (trust_class: {:?})",
            sig_header.signer_fingerprint,
            trust_class
        );
    }

    let body = lillux::signature::strip_signature_lines(&raw);
    let manifest = parse_current_manifest_body(&body, &manifest_path)?;
    manifest.runtime_authority.validate().map_err(|e| {
        anyhow::anyhow!(
            "invalid `runtime_authority` declaration in {}: {e}",
            manifest_path.display()
        )
    })?;
    ryeos_engine::item_resolution::validate_owned_namespaces(&manifest.owns_namespaces).map_err(
        |error| {
            anyhow::anyhow!(
                "invalid `owns_namespaces` declaration in {}: {error}",
                manifest_path.display()
            )
        },
    )?;
    ryeos_state::project_sync::validate_sync_include_decls(&manifest.sync_include).map_err(
        |error| {
            anyhow::anyhow!(
                "invalid `sync_include` declaration in {}: {error:#}",
                manifest_path.display()
            )
        },
    )?;
    ryeos_engine::bundle_requirement::validate_requirements(&manifest.requires_bundles).map_err(
        |error| {
            anyhow::anyhow!(
                "invalid `requires_bundles` declaration in {}: {error}",
                manifest_path.display()
            )
        },
    )?;
    ryeos_engine::bundle_requirement::validate_kind_requirements(
        manifest
            .requires_kinds
            .iter()
            .chain(manifest.uses_kinds.iter()),
    )
    .map_err(|error| {
        anyhow::anyhow!(
            "invalid `requires_kinds` or `uses_kinds` declaration in {}: {error}",
            manifest_path.display()
        )
    })?;
    validate_isolation_backends(&manifest.isolation_backends).map_err(|error| {
        anyhow::anyhow!(
            "invalid `isolation_backends` declaration in {}: {error}",
            manifest_path.display()
        )
    })?;
    validate_external_execution_declarations(
        &manifest.external_providers,
        &manifest.external_lifecycle_adapters,
    )
    .map_err(|error| {
        anyhow::anyhow!(
            "invalid external execution declaration in {}: {error}",
            manifest_path.display()
        )
    })?;
    if manifest.name != expected_name {
        bail!(
            "manifest identity mismatch: manifest.yaml name is '{}' but expected '{}'",
            manifest.name,
            expected_name
        );
    }
    Ok(VerifiedBundleManifest {
        manifest,
        body_digest: lillux::sha256_hex(body.as_bytes()),
        signer_fingerprint: sig_header.signer_fingerprint,
        raw_digest: lillux::sha256_hex(raw.as_bytes()),
    })
}

/// The bundle name and owned namespaces of the signed manifest installed at
/// `bundle_root`. The name is read from the manifest itself and then verified
/// against its signature, so a root whose directory name differs from the
/// bundle it holds still reports the right identity.
pub fn verified_owned_namespaces(
    bundle_root: &Path,
    trust_store: &TrustStore,
) -> Result<(String, Vec<String>)> {
    let ai_dir = bundle_root.join(".ryeos");
    let manifest_path = ai_dir.join("manifest.yaml");
    let raw = read_bundle_text_bounded(&manifest_path, MAX_BUNDLE_MANIFEST_BYTES)
        .with_context(|| format!("read manifest {}", manifest_path.display()))?;
    let body = lillux::signature::strip_signature_lines(&raw);
    let value: serde_yaml::Value = serde_yaml::from_str(&body)
        .with_context(|| format!("parse manifest {}", manifest_path.display()))?;
    let name = value
        .get("name")
        .and_then(serde_yaml::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("{} names no bundle", manifest_path.display()))?
        .to_owned();
    let verified = load_verified_manifest(&ai_dir, &name, trust_store)?;
    Ok((name, verified.manifest.owns_namespaces))
}

/// The bundle name and `sync_include` declarations of the signed manifest
/// installed at `bundle_root`, verified against `trust_store` exactly as
/// [`verified_owned_namespaces`] is.
pub fn verified_sync_include(
    bundle_root: &Path,
    trust_store: &TrustStore,
) -> Result<(String, Vec<ryeos_state::project_sync::SyncIncludeDecl>)> {
    let ai_dir = bundle_root.join(".ryeos");
    let manifest_path = ai_dir.join("manifest.yaml");
    let raw = read_bundle_text_bounded(&manifest_path, MAX_BUNDLE_MANIFEST_BYTES)
        .with_context(|| format!("read manifest {}", manifest_path.display()))?;
    let body = lillux::signature::strip_signature_lines(&raw);
    let value: serde_yaml::Value = serde_yaml::from_str(&body)
        .with_context(|| format!("parse manifest {}", manifest_path.display()))?;
    let name = value
        .get("name")
        .and_then(serde_yaml::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("{} names no bundle", manifest_path.display()))?
        .to_owned();
    let verified = load_verified_manifest(&ai_dir, &name, trust_store)?;
    Ok((name, verified.manifest.sync_include))
}

/// Compose the node's `sync_include` table from the signed manifests of the
/// installed bundles at `bundle_roots`. Reads bundle roots only: a project
/// tree has no say. `kinds` resolves `{kind}` declarations to their
/// `location.directory`.
pub fn compose_sync_include(
    bundle_roots: &[PathBuf],
    trust_store: &TrustStore,
    kinds: &ryeos_engine::kind_registry::KindRegistry,
) -> Result<ryeos_state::project_sync::SyncInclude> {
    let mut bundles = Vec::with_capacity(bundle_roots.len());
    for root in bundle_roots {
        bundles.push(
            verified_sync_include(root, trust_store).with_context(|| {
                format!("read sync_include of the bundle at {}", root.display())
            })?,
        );
    }
    ryeos_state::project_sync::SyncInclude::compose(&bundles, &|kind| {
        kinds.directory(kind).map(str::to_owned)
    })
}

/// As [`compose_sync_include`], loading the kind registry from the bundles'
/// own signed kind schemas.
pub fn compose_sync_include_for_roots(
    bundle_roots: &[PathBuf],
    trust_store: &TrustStore,
) -> Result<ryeos_state::project_sync::SyncInclude> {
    let schema_roots = bundle_roots
        .iter()
        .map(|root| {
            root.join(ryeos_engine::AI_DIR)
                .join(ryeos_engine::KIND_SCHEMAS_DIR)
        })
        .filter(|dir| dir.is_dir())
        .collect::<Vec<_>>();
    let kinds = ryeos_engine::kind_registry::KindRegistry::load_base(&schema_roots, trust_store)
        .context("load kind schemas for sync_include")?;
    compose_sync_include(bundle_roots, trust_store, &kinds)
}

pub(crate) fn yaml_signature_envelope() -> SignatureEnvelope {
    SignatureEnvelope {
        prefix: "#".into(),
        suffix: None,
        after_shebang: false,
    }
}

/// Parse the generated manifest for a published or runtime bundle.
///
/// This deliberately never consults unsigned `manifest.source.yaml`. Callers
/// operating at the init/publisher development boundary must use the explicit
/// source-materialization helper instead.
pub fn parse_manifest(source: &Path, expected_name: &str) -> Result<BundleManifest> {
    let ai_dir = source.join(".ryeos");
    let manifest_path = ai_dir.join("manifest.yaml");
    let file_type = match fs::symlink_metadata(&manifest_path) {
        Ok(metadata) => metadata.file_type(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "required generated bundle manifest is missing at {}",
                manifest_path.display()
            )
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspect manifest {}", manifest_path.display()));
        }
    };
    if file_type.is_symlink() || !file_type.is_file() {
        bail!(
            "bundle manifest at {} must be a regular non-symlink file",
            manifest_path.display()
        );
    }

    let raw = read_bundle_text_bounded(&manifest_path, MAX_BUNDLE_MANIFEST_BYTES)
        .with_context(|| format!("read manifest {}", manifest_path.display()))?;
    parse_manifest_text(&raw, &manifest_path, expected_name)
}

/// Parse and validate the text of a generated bundle manifest, as
/// [`parse_manifest`] does for the installed file. `manifest_path` names the file in
/// errors.
pub fn parse_manifest_text(
    raw: &str,
    manifest_path: &Path,
    expected_name: &str,
) -> Result<BundleManifest> {
    let body = lillux::signature::strip_signature_lines(raw);
    let manifest = parse_current_manifest_body(&body, manifest_path)?;
    manifest.runtime_authority.validate().map_err(|e| {
        anyhow::anyhow!(
            "invalid `runtime_authority` declaration in {}: {e}",
            manifest_path.display()
        )
    })?;
    ryeos_engine::item_resolution::validate_owned_namespaces(&manifest.owns_namespaces).map_err(
        |error| {
            anyhow::anyhow!(
                "invalid `owns_namespaces` declaration in {}: {error}",
                manifest_path.display()
            )
        },
    )?;
    ryeos_state::project_sync::validate_sync_include_decls(&manifest.sync_include).map_err(
        |error| {
            anyhow::anyhow!(
                "invalid `sync_include` declaration in {}: {error:#}",
                manifest_path.display()
            )
        },
    )?;
    ryeos_engine::bundle_requirement::validate_requirements(&manifest.requires_bundles).map_err(
        |error| {
            anyhow::anyhow!(
                "invalid `requires_bundles` declaration in {}: {error}",
                manifest_path.display()
            )
        },
    )?;
    ryeos_engine::bundle_requirement::validate_kind_requirements(
        manifest
            .requires_kinds
            .iter()
            .chain(manifest.uses_kinds.iter()),
    )
    .map_err(|error| {
        anyhow::anyhow!(
            "invalid `requires_kinds` or `uses_kinds` declaration in {}: {error}",
            manifest_path.display()
        )
    })?;
    validate_isolation_backends(&manifest.isolation_backends).map_err(|error| {
        anyhow::anyhow!(
            "invalid `isolation_backends` declaration in {}: {error}",
            manifest_path.display()
        )
    })?;
    validate_external_execution_declarations(
        &manifest.external_providers,
        &manifest.external_lifecycle_adapters,
    )
    .map_err(|error| {
        anyhow::anyhow!(
            "invalid external execution declaration in {}: {error}",
            manifest_path.display()
        )
    })?;
    if manifest.name != expected_name {
        bail!(
            "manifest identity mismatch: manifest.yaml name is '{}' but expected '{}' — \
             regenerate the manifest",
            manifest.name,
            expected_name
        );
    }
    Ok(manifest)
}

/// Materialize unsigned publisher input for init source-set planning.
///
/// This is intentionally crate-private so runtime/install callers cannot
/// accidentally substitute source declarations for the mandatory generated
/// manifest.
pub(crate) fn materialize_manifest_source(
    source: &Path,
    expected_name: &str,
) -> Result<BundleManifest> {
    let ai_dir = source.join(".ryeos");
    let source_path = ai_dir.join("manifest.source.yaml");
    let file_type = match fs::symlink_metadata(&source_path) {
        Ok(metadata) => metadata.file_type(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "required bundle manifest source is missing at {}",
                source_path.display()
            )
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspect manifest source {}", source_path.display()));
        }
    };
    if file_type.is_symlink() || !file_type.is_file() {
        bail!(
            "bundle manifest source at {} must be a regular non-symlink file",
            source_path.display()
        );
    }

    let raw = read_bundle_text_bounded(&source_path, MAX_BUNDLE_MANIFEST_BYTES)?;
    let src: BundleManifestSource = serde_yaml::from_str(&raw)
        .with_context(|| format!("parse manifest source {}", source_path.display()))?;
    materialize_manifest(src, &ai_dir, expected_name)
}

pub fn validate_manifest_dependencies(bundles: &[(String, PathBuf)]) -> Result<()> {
    let manifests = parse_all_manifests(bundles)?;

    let mut all_provides: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (_, manifest) in &manifests {
        for kind in &manifest.provides_kinds {
            all_provides.insert(kind.clone());
        }
    }

    let mut missing: Vec<(String, Vec<String>)> = Vec::new();
    for (name, manifest) in &manifests {
        let mut unsatisfied: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for req in manifest.needed_kind_names() {
            if manifest
                .provides_kinds
                .iter()
                .any(|provided| provided == req)
            {
                continue;
            }
            if !all_provides.contains(req) {
                unsatisfied.insert(req.to_owned());
            }
        }
        if !unsatisfied.is_empty() {
            missing.push((name.clone(), unsatisfied.into_iter().collect()));
        }
    }

    if missing.is_empty() {
        return Ok(());
    }

    let mut msg = "bundle dependency check failed:\n".to_string();
    for (name, kinds) in &missing {
        msg.push_str(&format!(
            "  bundle '{}' requires kinds not provided by any bundle: {}\n",
            name,
            kinds.join(", ")
        ));
    }
    msg.push_str(&format!(
        "\n  all provided kinds across bundles: {}",
        all_provides.iter().cloned().collect::<Vec<_>>().join(", ")
    ));
    bail!("{}", msg)
}

/// Sort discovered bundles into installation order based on manifest dependencies.
///
/// Bundles with no `requires_kinds` come first. Bundles whose requirements are
/// fully satisfied by earlier bundles come next. Every bundle must have a
/// generated manifest.
///
/// Returns a topologically-sorted copy of `bundles`.
pub fn sort_bundles_by_dependency(bundles: &[(String, PathBuf)]) -> Result<Vec<(String, PathBuf)>> {
    let manifests = parse_all_manifests(bundles)?;
    if bundles.len() <= 1 {
        return Ok(bundles.to_vec());
    }

    // Build (name, external_kinds, provides_kinds) for each bundle.
    let mut bundle_deps: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
    for (name, manifest) in &manifests {
        let external_kinds: Vec<String> = manifest
            .needed_kind_names()
            .filter(|kind| {
                !manifest
                    .provides_kinds
                    .iter()
                    .any(|provided| provided == kind)
            })
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        bundle_deps.push((
            name.clone(),
            external_kinds,
            manifest.provides_kinds.clone(),
        ));
    }

    // Kahn's algorithm for topological sort.
    // Build adjacency: bundle A must come before bundle B if B requires a kind that A provides.
    let n = bundle_deps.len();
    let mut in_degree = vec![0usize; n];

    // For each bundle, which kinds does it provide?
    let provides: Vec<std::collections::HashSet<String>> = bundle_deps
        .iter()
        .map(|(_, _, prov)| prov.iter().cloned().collect())
        .collect();

    // For each bundle, which other bundles must precede it?
    // edges[j] = set of indices that must come before j
    let mut edges: Vec<std::collections::HashSet<usize>> =
        vec![std::collections::HashSet::new(); n];

    for j in 0..n {
        for req in &bundle_deps[j].1 {
            for (i, provided) in provides.iter().enumerate() {
                if i != j && provided.contains(req) && edges[j].insert(i) {
                    in_degree[j] += 1;
                }
            }
        }
    }

    // Seed with zero-degree nodes, sorted alphabetically for determinism.
    let mut queue: std::collections::BinaryHeap<std::cmp::Reverse<(String, usize)>> =
        std::collections::BinaryHeap::new();
    for i in 0..n {
        if in_degree[i] == 0 {
            queue.push(std::cmp::Reverse((bundle_deps[i].0.clone(), i)));
        }
    }

    let mut sorted_indices: Vec<usize> = Vec::new();
    while let Some(std::cmp::Reverse((_, idx))) = queue.pop() {
        sorted_indices.push(idx);
        // For every other bundle j, if idx -> j was an edge, decrement in-degree.
        for j in 0..n {
            if edges[j].contains(&idx) {
                in_degree[j] -= 1;
                if in_degree[j] == 0 {
                    queue.push(std::cmp::Reverse((bundle_deps[j].0.clone(), j)));
                }
            }
        }
    }

    if sorted_indices.len() != n {
        // Cycle detected. This shouldn't happen with well-formed bundles.
        bail!(
            "circular dependency detected among bundles: {}",
            bundle_deps
                .iter()
                .map(|(n, _, _)| n.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    // Map sorted indices back to the original (name, path) pairs.
    let name_to_bundle: std::collections::HashMap<String, (String, PathBuf)> = bundles
        .iter()
        .map(|(name, path)| (name.clone(), (name.clone(), path.clone())))
        .collect();

    let result: Vec<(String, PathBuf)> = sorted_indices
        .iter()
        .filter_map(|&idx| name_to_bundle.get(&bundle_deps[idx].0).cloned())
        .collect();

    Ok(result)
}

fn parse_all_manifests(bundles: &[(String, PathBuf)]) -> Result<Vec<(String, BundleManifest)>> {
    let mut manifests: Vec<(String, BundleManifest)> = Vec::new();
    for (name, path) in bundles {
        let mf = parse_manifest(path, name)
            .map_err(|error| anyhow::anyhow!("parse manifest for bundle {name}: {error:#}"))?;
        manifests.push((name.clone(), mf));
    }
    Ok(manifests)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_external_execution_contract::{
        ExternalLifecycleAdapterDeclaration, ExternalProviderDeclaration,
        LIFECYCLE_ADAPTER_PROTOCOL, LifecycleCapability, PROVIDER_DECLARATION_PROTOCOL,
    };

    #[test]
    fn retained_manifest_verifies_historical_signature_without_live_bundle() {
        let signer = lillux::crypto::Ed25519SigningKey::from_seed(&[29u8; 32]);
        let fingerprint = lillux::crypto::fingerprint(&signer.verifying_key());
        let signed = lillux::signature::sign_content_at(
            "name: example\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\n",
            &signer,
            "#",
            None,
            "2026-09-30T00:00:00Z",
        );
        let verified = verify_retained_manifest_bytes(
            signed.as_bytes(),
            "example",
            &fingerprint,
            &signer.verifying_key(),
        )
        .unwrap();
        assert_eq!(verified.manifest.name, "example");
        assert!(
            verify_retained_manifest_bytes(
                signed.as_bytes(),
                "other",
                &fingerprint,
                &signer.verifying_key(),
            )
            .is_err()
        );
        let changed = signed.replace("version: 1.0.0", "version: 1.0.1");
        assert!(
            verify_retained_manifest_bytes(
                changed.as_bytes(),
                "example",
                &fingerprint,
                &signer.verifying_key(),
            )
            .is_err()
        );
    }

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .find(|p| p.join("bundles").is_dir())
            .expect("workspace root with bundles/ directory")
            .to_path_buf()
    }

    fn external_provider(id: &str) -> ExternalProviderDeclaration {
        ExternalProviderDeclaration {
            id: id.to_string(),
            protocol: PROVIDER_DECLARATION_PROTOCOL.to_string(),
            targets: vec!["x86_64-unknown-linux-gnu".to_string()],
            connector: "provider-connector".to_string(),
            connector_descendants:
                ryeos_external_execution_contract::ExternalProviderConnectorDescendants::InProcessGroup,
            configuration_adapter: "provider-configuration".to_string(),
            configuration_destination: "provider.json".to_string(),
            qualification_request_binding_protocol: None,
        }
    }

    fn external_lifecycle_adapter(id: &str) -> ExternalLifecycleAdapterDeclaration {
        ExternalLifecycleAdapterDeclaration {
            id: id.to_string(),
            protocol: LIFECYCLE_ADAPTER_PROTOCOL.to_string(),
            targets: vec!["x86_64-unknown-linux-gnu".to_string()],
            adapter: "lifecycle-adapter".to_string(),
            supervisor: "candidate-supervisor".to_string(),
            launcher: "candidate-launcher".to_string(),
            restoration_verifier: None,
            provider_spec: ryeos_external_execution_contract::LifecycleProviderSpecIdentity {
                path: "lifecycle/provider.json".to_string(),
                sha256: "f".repeat(64),
            },
            snapshot_production_spec: None,
            settings_schema_digest: "a".repeat(64),
            capabilities: [LifecycleCapability::ExactAllocationReconciliation]
                .into_iter()
                .collect(),
            relay_scope_setting: None,
        }
    }

    #[test]
    fn external_execution_declarations_accept_closed_unique_contracts() {
        validate_external_execution_declarations(
            &[external_provider("provider-test")],
            &[external_lifecycle_adapter("lifecycle-test")],
        )
        .expect("closed external execution declarations should validate");
    }

    #[test]
    fn external_execution_declarations_reject_duplicate_identities() {
        let provider = external_provider("provider-test");
        let error = validate_external_execution_declarations(
            &[provider.clone(), provider],
            &[external_lifecycle_adapter("lifecycle-test")],
        )
        .expect_err("duplicate provider identity must fail before signing");
        assert!(
            error.to_string().contains("duplicate external provider id"),
            "unexpected error: {error:#}"
        );

        let adapter = external_lifecycle_adapter("lifecycle-test");
        let error = validate_external_execution_declarations(
            &[external_provider("provider-test")],
            &[adapter.clone(), adapter],
        )
        .expect_err("duplicate lifecycle identity must fail before signing");
        assert!(
            error
                .to_string()
                .contains("duplicate external lifecycle adapter id"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn external_execution_declarations_reject_open_or_malformed_contracts() {
        let mut provider = external_provider("provider-test");
        provider.protocol = "provider-protocol:any".to_string();
        let error = validate_external_execution_declarations(&[provider], &[])
            .expect_err("an unsupported provider protocol must fail before signing");
        assert!(
            error.to_string().contains("unsupported protocol"),
            "unexpected error: {error:#}"
        );

        let mut adapter = external_lifecycle_adapter("lifecycle-test");
        adapter.adapter = "../lifecycle-adapter".to_string();
        let error = validate_external_execution_declarations(&[], &[adapter])
            .expect_err("a path-selectable adapter must fail before signing");
        assert!(
            error.to_string().contains("lifecycle adapter"),
            "unexpected error: {error:#}"
        );

        let mut adapter = external_lifecycle_adapter("lifecycle-test");
        adapter.capabilities.clear();
        let error = validate_external_execution_declarations(&[], &[adapter])
            .expect_err("an adapter without declared semantics must fail before signing");
        assert!(
            error.to_string().contains("declares no capabilities"),
            "unexpected error: {error:#}"
        );
    }

    fn materialize_test_manifest(bundle: &Path, name: &str) {
        let manifest =
            materialize_manifest_source(bundle, name).expect("materialize test manifest");
        fs::write(
            bundle.join(".ryeos/manifest.yaml"),
            serde_yaml::to_string(&manifest).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn parse_manifest_reads_core() {
        let mf = parse_manifest(&workspace_root().join("bundles/core"), "core")
            .expect("parse core manifest");
        assert_eq!(mf.name, "core");
        assert_eq!(mf.version, "0.5.0");
        assert!(!mf.provides_kinds.is_empty());
        assert!(mf.provides_kinds.contains(&"config".to_string()));
        assert!(mf.provides_kinds.contains(&"handler".to_string()));
        assert!(mf.provides_kinds.contains(&"parser".to_string()));
        assert!(mf.provides_kinds.contains(&"runtime".to_string()));
        assert!(mf.provides_kinds.contains(&"service".to_string()));
        assert!(mf.provides_kinds.contains(&"tool".to_string()));
        assert!(
            !mf.provides_kinds.contains(&"knowledge".to_string()),
            "core must NOT provide knowledge: it lives in the knowledge bundle: {:?}",
            mf.provides_kinds
        );
        assert!(mf.requires_kinds.is_empty(), "core should have no requires");
    }

    #[test]
    fn parse_manifest_reads_directive() {
        let mf = parse_manifest(&workspace_root().join("bundles/directive"), "directive")
            .expect("parse directive manifest");
        assert_eq!(mf.name, "directive");
        assert!(mf.provides_kinds.contains(&"directive".to_string()));
        assert!(
            mf.uses_kinds.contains(&"knowledge".to_string()),
            "directive uses knowledge from its provider bundle"
        );
        for kind in ["config", "handler", "worker"] {
            assert!(
                mf.requires_kinds.contains(&kind.to_string()),
                "directive requires {kind} from core"
            );
        }
    }

    #[test]
    fn parse_manifest_reads_graph() {
        let mf = parse_manifest(&workspace_root().join("bundles/graph"), "graph")
            .expect("parse graph manifest");
        assert_eq!(mf.name, "graph");
        assert!(mf.provides_kinds.contains(&"graph".to_string()));
        assert!(
            mf.requires_kinds.contains(&"handler".to_string()),
            "graph requires handler from core"
        );
    }

    #[test]
    fn parse_manifest_reads_knowledge() {
        let mf = parse_manifest(&workspace_root().join("bundles/knowledge"), "knowledge")
            .expect("parse knowledge manifest");
        assert_eq!(mf.name, "knowledge");
        assert!(mf.provides_kinds.contains(&"knowledge".to_string()));
        assert!(
            !mf.uses_kinds.contains(&"knowledge".to_string()),
            "knowledge must not use knowledge externally since it provides it"
        );
        assert!(
            mf.requires_kinds.contains(&"config".to_string()),
            "knowledge requires config from core"
        );
    }

    #[test]
    fn parse_manifest_reads_ryeos_docs() {
        let mf = parse_manifest(&workspace_root().join("bundles/ryeos-docs"), "ryeos-docs")
            .expect("parse ryeos-docs manifest");
        assert_eq!(mf.name, "ryeos-docs");
        assert!(mf.provides_kinds.is_empty(), "ryeos-docs provides no kind");
        assert!(mf.requires_kinds.contains(&"knowledge".to_string()));
    }

    #[test]
    fn parse_manifest_fails_when_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("no-manifest");
        fs::create_dir_all(bundle.join(".ryeos")).unwrap();
        let error = parse_manifest(&bundle, "no-manifest").unwrap_err();
        assert!(error.to_string().contains("required generated"));
    }

    #[test]
    fn parse_manifest_rejects_invalid_yaml() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bad-manifest");
        fs::create_dir_all(bundle.join(".ryeos")).unwrap();
        fs::write(bundle.join(".ryeos/manifest.yaml"), "not: [valid\nyaml").unwrap();
        assert!(parse_manifest(&bundle, "bad-manifest").is_err());
    }

    /// A body of `size` bytes that is not valid YAML, so any parse of it would
    /// say so; a refusal that names only the limit proves nothing was parsed.
    fn unparseable_body(size: u64) -> Vec<u8> {
        let mut body = b"not: [valid\n".to_vec();
        body.resize(usize::try_from(size).unwrap(), b'x');
        body
    }

    #[test]
    fn oversized_manifest_is_refused_before_any_parse() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("big-manifest");
        fs::create_dir_all(bundle.join(".ryeos")).unwrap();
        fs::write(
            bundle.join(".ryeos/manifest.yaml"),
            unparseable_body(MAX_BUNDLE_MANIFEST_BYTES + 1),
        )
        .unwrap();
        let refusal = parse_manifest(&bundle, "big-manifest").unwrap_err();
        let typed = bundle_file_refusal(&refusal).expect("typed refusal");
        assert_eq!(typed.code, "bundle_file_too_large");
        assert_eq!(typed.limit_bytes, MAX_BUNDLE_MANIFEST_BYTES);
        assert!(typed.path.ends_with("manifest.yaml"));
        let error = format!("{refusal:#}");
        assert!(
            error.contains(&format!("{MAX_BUNDLE_MANIFEST_BYTES}-byte limit")),
            "{error}"
        );
        assert!(!error.contains("parse"), "{error}");
        assert!(!error.contains("did not find expected"), "{error}");
    }

    #[test]
    fn manifest_exactly_at_the_limit_is_read_and_then_judged_on_content() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("limit-manifest");
        fs::create_dir_all(bundle.join(".ryeos")).unwrap();
        fs::write(
            bundle.join(".ryeos/manifest.yaml"),
            unparseable_body(MAX_BUNDLE_MANIFEST_BYTES),
        )
        .unwrap();
        let error = format!(
            "{:#}",
            parse_manifest(&bundle, "limit-manifest").unwrap_err()
        );
        assert!(!error.contains("-byte limit"), "{error}");
    }

    #[test]
    fn bounded_bundle_file_reader_accepts_the_limit_and_refuses_one_byte_more() {
        let tmp = tempfile::tempdir().unwrap();
        let at_limit = tmp.path().join("at-limit");
        let over_limit = tmp.path().join("over-limit");
        fs::write(&at_limit, vec![b'a'; 16]).unwrap();
        fs::write(&over_limit, vec![b'a'; 17]).unwrap();
        assert_eq!(read_bundle_file_bounded(&at_limit, 16).unwrap().len(), 16);
        assert_eq!(read_bundle_text_bounded(&at_limit, 16).unwrap().len(), 16);
        let refusal = read_bundle_file_bounded(&over_limit, 16).unwrap_err();
        let error = format!("{refusal:#}");
        assert!(error.contains("16-byte limit"), "{error}");
        let typed = bundle_file_refusal(&refusal).expect("typed refusal");
        assert_eq!(typed.code, "bundle_file_too_large");
        assert_eq!(typed.limit_bytes, 16);
        assert!(typed.path.ends_with("over-limit"));
    }

    #[test]
    fn unreadable_bundle_files_do_not_carry_the_too_large_code() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = read_bundle_file_bounded(&tmp.path().join("missing"), 16).unwrap_err();
        assert!(bundle_file_refusal(&missing).is_none(), "{missing:#}");
        let directory = read_bundle_file_bounded(tmp.path(), 16).unwrap_err();
        assert!(bundle_file_refusal(&directory).is_none(), "{directory:#}");
        #[cfg(unix)]
        {
            let target = tmp.path().join("target");
            fs::write(&target, vec![b'a'; 64]).unwrap();
            let link = tmp.path().join("link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let symlinked = read_bundle_file_bounded(&link, 16).unwrap_err();
            assert!(bundle_file_refusal(&symlinked).is_none(), "{symlinked:#}");
        }
    }

    #[test]
    fn validate_dependencies_core_and_workflow_bundles_ok() {
        let root = workspace_root();
        let bundles = ["core", "knowledge", "directive", "graph"]
            .into_iter()
            .map(|name| (name.to_string(), root.join("bundles").join(name)))
            .collect::<Vec<_>>();
        assert!(
            validate_manifest_dependencies(&bundles).is_ok(),
            "core + knowledge + directive + graph should satisfy all dependencies"
        );
    }

    #[test]
    fn validate_dependencies_fails_with_missing_provider() {
        let tmp = tempfile::tempdir().unwrap();

        let needy = tmp.path().join("needy");
        fs::create_dir_all(needy.join(".ryeos")).unwrap();
        fs::write(
            needy.join(".ryeos/manifest.source.yaml"),
            "name: needy\nversion: '1.0'\nrequires_kinds:\n  - magic\n",
        )
        .unwrap();
        materialize_test_manifest(&needy, "needy");

        let bundles = vec![("needy".to_string(), needy)];
        let err = validate_manifest_dependencies(&bundles).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("magic"),
            "error should mention missing kind 'magic': {msg}"
        );
        assert!(
            msg.contains("needy"),
            "error should mention bundle 'needy': {msg}"
        );
    }

    #[test]
    fn validate_dependencies_rejects_bundles_without_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("bare");
        fs::create_dir_all(bare.join(".ryeos")).unwrap();

        let bundles = vec![("bare".to_string(), bare)];
        let error = validate_manifest_dependencies(&bundles).unwrap_err();
        assert!(format!("{error:#}").contains("required generated"));
    }

    #[test]
    fn validate_dependencies_self_provide_allowed() {
        let tmp = tempfile::tempdir().unwrap();
        let selfish = tmp.path().join("selfish");
        fs::create_dir_all(selfish.join(".ryeos/node/engine/kinds/foo")).unwrap();
        fs::write(
            selfish.join(".ryeos/node/engine/kinds/foo/foo.kind-schema.yaml"),
            "kind: config\ndirectory: foo\nextensions: []\n",
        )
        .unwrap();
        fs::write(
            selfish.join(".ryeos/manifest.source.yaml"),
            "name: selfish\nversion: '1.0'\nrequires_kinds:\n  - foo\n",
        )
        .unwrap();
        materialize_test_manifest(&selfish, "selfish");

        let bundles = vec![("selfish".to_string(), selfish)];
        assert!(
            validate_manifest_dependencies(&bundles).is_ok(),
            "self-providing bundle should pass"
        );
    }

    #[test]
    fn validate_dependencies_cross_bundle_satisfies() {
        let tmp = tempfile::tempdir().unwrap();

        let provider = tmp.path().join("provider");
        fs::create_dir_all(provider.join(".ryeos/node/engine/kinds/alpha")).unwrap();
        fs::write(
            provider.join(".ryeos/node/engine/kinds/alpha/alpha.kind-schema.yaml"),
            "kind: config\ndirectory: alpha\nextensions: []\n",
        )
        .unwrap();
        fs::write(
            provider.join(".ryeos/manifest.source.yaml"),
            "name: provider\nversion: '1.0'\nrequires_kinds: []\n",
        )
        .unwrap();
        materialize_test_manifest(&provider, "provider");

        let consumer = tmp.path().join("consumer");
        fs::create_dir_all(consumer.join(".ryeos")).unwrap();
        fs::write(
            consumer.join(".ryeos/manifest.source.yaml"),
            "name: consumer\nversion: '1.0'\nrequires_kinds:\n  - alpha\n",
        )
        .unwrap();
        materialize_test_manifest(&consumer, "consumer");

        let bundles = vec![
            ("consumer".to_string(), consumer),
            ("provider".to_string(), provider),
        ];
        assert!(
            validate_manifest_dependencies(&bundles).is_ok(),
            "cross-bundle dependency should be satisfied"
        );
    }

    #[test]
    fn manifest_name_must_match_effective_bundle_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("real-name");
        fs::create_dir_all(bundle.join(".ryeos")).unwrap();
        fs::write(
            bundle.join(".ryeos/manifest.yaml"),
            "name: wrong-name\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\n",
        )
        .unwrap();

        let err = parse_manifest(&bundle, "real-name").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("mismatch"),
            "error should mention mismatch: {msg}"
        );
        assert!(
            msg.contains("real-name") && msg.contains("wrong-name"),
            "error should name both: {msg}"
        );
    }

    #[test]
    fn manifest_rejects_unknown_fields() {
        let yaml = r#"
name: test
version: "1.0"
provides_kinds: []
requires_kinds: []
typo_field: oops
"#;
        let result: Result<BundleManifest, _> = serde_yaml::from_str(yaml);
        assert!(result.is_err(), "unknown field should be rejected");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("unknown field"),
            "error should mention unknown field: {msg}"
        );
    }

    #[test]
    fn current_signed_manifest_format_requires_complete_v1_shape() {
        let origin = Path::new("manifest.yaml");
        let error =
            parse_current_manifest_body("name: demo\nversion: 1.0.0\nprovides_kinds: []\n", origin)
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("missing required field 'requires_kinds'")
        );
    }

    #[test]
    fn manifest_rejects_old_flat_runtime_authority_fields() {
        // Hard switch: the runtime-authority families live under
        // `runtime_authority:` only. Old top-level siblings fail loudly rather
        // than silently dropping authority — no back-compat.
        for field in [
            "bundle_events",
            "runtime_vault",
            "item_authoring",
            "project_snapshots",
        ] {
            let yaml = format!(
                "name: test\nversion: \"1.0\"\nprovides_kinds: []\nrequires_kinds: []\n{field}: []\n"
            );
            let manifest: Result<BundleManifest, _> = serde_yaml::from_str(&yaml);
            assert!(
                manifest.is_err(),
                "top-level `{field}:` must be rejected on a BundleManifest"
            );
            let source_yaml = format!("name: test\nversion: \"1.0\"\n{field}: []\n");
            let source: Result<BundleManifestSource, _> = serde_yaml::from_str(&source_yaml);
            assert!(
                source.is_err(),
                "top-level `{field}:` must be rejected on a BundleManifestSource"
            );
        }
    }

    #[test]
    fn derive_provides_kinds_scans_core_schemas() {
        let ai_dir = workspace_root().join("bundles/core/.ryeos");
        let kinds = derive_provides_kinds(&ai_dir).expect("derive core provides_kinds");
        assert!(
            kinds.contains(&"config".to_string()),
            "core must provide config: {kinds:?}"
        );
        assert!(
            kinds.contains(&"handler".to_string()),
            "core must provide handler: {kinds:?}"
        );
        assert!(
            kinds.contains(&"tool".to_string()),
            "core must provide tool: {kinds:?}"
        );
        assert!(
            !kinds.contains(&"directive".to_string()),
            "directive is a directive-bundle kind, not core: {kinds:?}"
        );
        assert!(
            !kinds.contains(&"knowledge".to_string()),
            "core must NOT provide knowledge: it lives in the knowledge bundle: {kinds:?}"
        );
    }

    #[test]
    fn derive_provides_kinds_scans_workflow_schemas() {
        for (bundle, kind) in [
            ("directive", "directive"),
            ("graph", "graph"),
            ("knowledge", "knowledge"),
        ] {
            let ai_dir = workspace_root().join("bundles").join(bundle).join(".ryeos");
            let kinds = derive_provides_kinds(&ai_dir)
                .unwrap_or_else(|error| panic!("derive {bundle} provides_kinds: {error}"));
            assert_eq!(
                kinds,
                vec![kind.to_string()],
                "{bundle} must provide exactly {kind}"
            );
        }
    }

    #[test]
    fn derive_provides_kinds_returns_empty_without_kinds_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let kinds = derive_provides_kinds(tmp.path()).unwrap();
        assert!(kinds.is_empty());
    }

    #[test]
    fn materialize_manifest_derives_provides_from_schemas() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("test-bundle");
        let ai_dir = bundle.join(".ryeos");
        fs::create_dir_all(ai_dir.join("node/engine/kinds/mykind")).unwrap();
        fs::write(
            ai_dir.join("node/engine/kinds/mykind/mykind.kind-schema.yaml"),
            "kind: config\ndirectory: mykind\nextensions: []\n",
        )
        .unwrap();

        let source = BundleManifestSource {
            name: "test-bundle".to_string(),
            version: "1.0".to_string(),
            description: "test".to_string(),
            requires_kinds: vec![],
            uses_kinds: vec![],
            requires_bundles: Vec::new(),
            runtime_authority: RuntimeAuthorityDecls::default(),
            smoke: vec![],
            shadows: vec![],
            owns_namespaces: vec![],
            sync_include: vec![],
            isolation_backends: vec![],
            external_providers: vec![],
            external_lifecycle_adapters: vec![],
        };
        let manifest = materialize_manifest(source, &ai_dir, "test-bundle").unwrap();
        assert_eq!(manifest.provides_kinds, vec!["mykind"]);
        assert_eq!(manifest.name, "test-bundle");
    }

    #[test]
    fn overlapping_owned_namespaces_refuse_install() {
        let claim = |bundle: &str, namespaces: &[&str]| {
            (
                bundle.to_owned(),
                namespaces
                    .iter()
                    .map(|n| (*n).to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        // Disjoint claims, and one bundle seen twice, are fine.
        ryeos_engine::item_resolution::check_owned_namespace_claims(&[
            claim("core", &["ryeos/core"]),
            claim("other", &["acme/tools"]),
            claim("other", &["acme/tools"]),
        ])
        .unwrap();
        // Equal claims and a claim inside another bundle's claim are refused.
        for rival in [
            &["ryeos/core"][..],
            &["ryeos/core/runtimes"][..],
            &["ryeos"][..],
        ] {
            let error = ryeos_engine::item_resolution::check_owned_namespace_claims(&[
                claim("core", &["ryeos/core"]),
                claim("rival", rival),
            ])
            .unwrap_err();
            assert!(error.contains("core") && error.contains("rival"), "{error}");
        }

        // A manifest cannot declare wildcard or self-overlapping claims.
        let tmp = tempfile::tempdir().unwrap();
        let ai_dir = tmp.path().join("claimant/.ryeos");
        fs::create_dir_all(&ai_dir).unwrap();
        for bad in [
            vec!["ryeos/*".to_string()],
            vec!["a".to_string(), "a/b".to_string()],
        ] {
            let source = BundleManifestSource {
                name: "claimant".to_string(),
                version: "0.1.0".to_string(),
                description: String::new(),
                requires_kinds: vec![],
                uses_kinds: vec![],
                requires_bundles: Vec::new(),
                runtime_authority: RuntimeAuthorityDecls::default(),
                smoke: vec![],
                shadows: vec![],
                owns_namespaces: bad,
                sync_include: vec![],
                isolation_backends: vec![],
                external_providers: vec![],
                external_lifecycle_adapters: vec![],
            };
            let error = materialize_manifest(source, &ai_dir, "claimant").unwrap_err();
            assert!(error.to_string().contains("owns_namespaces"), "{error}");
        }
    }

    #[test]
    fn materialize_manifest_rejects_invalid_runtime_authority_declaration() {
        // Declaration validation is enforced on the materialize path, not only at
        // launch/mint — a wildcard `event_kind` never reaches signing.
        let tmp = tempfile::tempdir().unwrap();
        let ai_dir = tmp.path().join("arc/.ryeos");
        fs::create_dir_all(&ai_dir).unwrap();
        let source = BundleManifestSource {
            name: "arc".to_string(),
            version: "0.1.0".to_string(),
            description: String::new(),
            requires_kinds: vec![],
            uses_kinds: vec![],
            requires_bundles: Vec::new(),
            runtime_authority: RuntimeAuthorityDecls {
                bundle_events: vec![BundleEventDecl {
                    event_kind: "ev_*".to_string(),
                    operations: vec![BundleEventOperation::Append],
                }],
                ..Default::default()
            },
            smoke: vec![],
            shadows: vec![],
            owns_namespaces: vec![],
            sync_include: vec![],
            isolation_backends: vec![],
            external_providers: vec![],
            external_lifecycle_adapters: vec![],
        };
        let err = materialize_manifest(source, &ai_dir, "arc").unwrap_err();
        assert!(err.to_string().contains("runtime_authority"), "got: {err}");
    }

    #[test]
    fn materialize_manifest_source_supports_init_planning() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("dev-bundle");
        let ai_dir = bundle.join(".ryeos");
        fs::create_dir_all(ai_dir.join("node/engine/kinds/custom")).unwrap();
        fs::write(
            ai_dir.join("node/engine/kinds/custom/custom.kind-schema.yaml"),
            "kind: config\ndirectory: custom\nextensions: []\n",
        )
        .unwrap();
        fs::write(
            ai_dir.join("manifest.source.yaml"),
            "name: dev-bundle\nversion: '0.1'\ndescription: 'dev test'\nrequires_kinds: []\n",
        )
        .unwrap();

        let mf = materialize_manifest_source(&bundle, "dev-bundle")
            .expect("explicit source materialization should succeed");
        assert_eq!(mf.name, "dev-bundle");
        assert_eq!(mf.provides_kinds, vec!["custom"]);
        assert!(mf.requires_kinds.is_empty());
    }

    #[test]
    fn parse_manifest_reads_generated_and_ignores_source() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("pub-bundle");
        let ai_dir = bundle.join(".ryeos");
        fs::create_dir_all(&ai_dir).unwrap();
        fs::write(
            ai_dir.join("manifest.yaml"),
            "name: pub-bundle\nversion: '2.0'\nprovides_kinds:\n  - published-kind\nrequires_kinds: []\n",
        )
        .unwrap();
        fs::write(
            ai_dir.join("manifest.source.yaml"),
            "name: pub-bundle\nversion: '1.0'\ndescription: 'old source'\nrequires_kinds: []\n",
        )
        .unwrap();

        let mf = parse_manifest(&bundle, "pub-bundle").expect("should find generated manifest");
        assert_eq!(mf.version, "2.0", "should read generated, not source");
        assert_eq!(mf.provides_kinds, vec!["published-kind"]);
    }

    #[test]
    fn smoke_absent_parses_empty_and_reserializes_without_field() {
        let yaml = "name: test\nversion: \"1.0\"\n";
        let source: BundleManifestSource = serde_yaml::from_str(yaml).unwrap();
        assert!(source.smoke.is_empty());
        // `skip_serializing_if` keeps re-serialized manifests that never
        // declared `smoke:` free of the field.
        let out = serde_yaml::to_string(&source).unwrap();
        assert!(!out.contains("smoke"), "unexpected smoke key: {out}");
    }

    #[test]
    fn smoke_present_parses_refs_inputs_and_defaults() {
        let yaml = r#"
name: test
version: "1.0"
smoke:
  - ref: tool:example/system/health
    ref_bindings: {}
  - ref: directive:example/probe
    ref_bindings:
      model: directive:example/probe
    name: probe
    inputs:
      url: "http://localhost"
      retries: 3
    timeout_secs: 120
"#;
        let source: BundleManifestSource = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(source.smoke.len(), 2);

        let first = &source.smoke[0];
        assert_eq!(first.item_ref, "tool:example/system/health");
        assert_eq!(first.label(), "tool:example/system/health");
        assert!(first.inputs.is_null());
        assert_eq!(first.timeout_secs, None);

        let second = &source.smoke[1];
        assert_eq!(second.label(), "probe");
        assert_eq!(second.inputs["retries"], 3);
        assert_eq!(second.timeout_secs, Some(120));

        assert!(validate_smoke_decls(&source.smoke).is_ok());
    }

    #[test]
    fn smoke_rejects_unknown_entry_fields() {
        let yaml = r#"
name: test
version: "1.0"
smoke:
  - ref: tool:example/health
    bogus: true
"#;
        let result: Result<BundleManifestSource, _> = serde_yaml::from_str(yaml);
        assert!(
            result.is_err(),
            "unknown smoke entry field must be rejected"
        );
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("bogus"), "error should name the field: {msg}");
    }

    #[test]
    fn smoke_rejects_entry_without_ref() {
        let yaml = "name: test\nversion: \"1.0\"\nsmoke:\n  - name: no-ref\n";
        let result: Result<BundleManifestSource, _> = serde_yaml::from_str(yaml);
        assert!(
            result.is_err(),
            "smoke entry without `ref:` must be rejected"
        );
    }

    #[test]
    fn smoke_validation_rejects_malformed_ref_and_duplicate_labels() {
        let decl = |item_ref: &str, name: Option<&str>| SmokeDecl {
            item_ref: item_ref.to_string(),
            ref_bindings: std::collections::BTreeMap::new(),
            name: name.map(str::to_string),
            inputs: serde_json::Value::Null,
            timeout_secs: None,
        };

        let err = validate_smoke_decls(&[decl("not-a-ref", None)]).unwrap_err();
        assert!(err.to_string().contains("canonical"), "{err}");

        let err = validate_smoke_decls(&[decl(":missing-kind", None)]).unwrap_err();
        assert!(err.to_string().contains("canonical"), "{err}");

        let err =
            validate_smoke_decls(&[decl("tool:a/b", Some("dup")), decl("tool:c/d", Some("dup"))])
                .unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");
    }

    #[test]
    fn materialize_manifest_carries_and_validates_smoke() {
        let tmp = tempfile::tempdir().unwrap();
        let ai_dir = tmp.path().join("probe/.ryeos");
        fs::create_dir_all(&ai_dir).unwrap();

        let mut source = BundleManifestSource {
            name: "probe".to_string(),
            version: "0.1.0".to_string(),
            description: String::new(),
            requires_kinds: vec![],
            uses_kinds: vec![],
            requires_bundles: Vec::new(),
            runtime_authority: RuntimeAuthorityDecls::default(),
            smoke: vec![SmokeDecl {
                item_ref: "tool:probe/health".to_string(),
                ref_bindings: std::collections::BTreeMap::new(),
                name: None,
                inputs: serde_json::Value::Null,
                timeout_secs: None,
            }],
            shadows: vec![],
            owns_namespaces: vec![],
            sync_include: vec![],
            isolation_backends: vec![],
            external_providers: vec![],
            external_lifecycle_adapters: vec![],
        };
        let manifest = materialize_manifest(source.clone(), &ai_dir, "probe").unwrap();
        assert_eq!(manifest.smoke, source.smoke);

        source.smoke[0].item_ref = "no-colon".to_string();
        let err = materialize_manifest(source, &ai_dir, "probe").unwrap_err();
        assert!(err.to_string().contains("smoke"), "{err}");
    }

    #[test]
    fn shadows_absent_parses_empty_and_reserializes_without_field() {
        let yaml = "name: test\nversion: \"1.0\"\n";
        let source: BundleManifestSource = serde_yaml::from_str(yaml).unwrap();
        assert!(source.shadows.is_empty());
        let out = serde_yaml::to_string(&source).unwrap();
        assert!(!out.contains("shadows"), "unexpected shadows key: {out}");
    }

    #[test]
    fn shadows_present_parses_and_materialize_carries_them() {
        let tmp = tempfile::tempdir().unwrap();
        let ai_dir = tmp.path().join("downstream/.ryeos");
        fs::create_dir_all(&ai_dir).unwrap();

        let yaml = r#"
name: downstream
version: "1.0"
shadows:
  - config:ryeos-runtime/execution
  - config:ryeos-runtime/limits
"#;
        let source: BundleManifestSource = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            source.shadows,
            vec![
                "config:ryeos-runtime/execution".to_string(),
                "config:ryeos-runtime/limits".to_string(),
            ]
        );

        let manifest = materialize_manifest(source.clone(), &ai_dir, "downstream").unwrap();
        assert_eq!(manifest.shadows, source.shadows);
    }

    #[test]
    fn shadows_validation_rejects_malformed_and_duplicate_refs() {
        let err = validate_shadow_decls(&["not-a-ref".to_string()]).unwrap_err();
        assert!(err.to_string().contains("canonical"), "{err}");

        let err = validate_shadow_decls(&[":missing-kind".to_string()]).unwrap_err();
        assert!(err.to_string().contains("canonical"), "{err}");

        let err = validate_shadow_decls(&["config:a/b".to_string(), "config:a/b".to_string()])
            .unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");
    }

    #[test]
    fn materialize_rejects_malformed_shadow_ref() {
        let tmp = tempfile::tempdir().unwrap();
        let ai_dir = tmp.path().join("downstream/.ryeos");
        fs::create_dir_all(&ai_dir).unwrap();
        let source = BundleManifestSource {
            name: "downstream".to_string(),
            version: "1.0".to_string(),
            description: String::new(),
            requires_kinds: vec![],
            uses_kinds: vec![],
            requires_bundles: Vec::new(),
            runtime_authority: RuntimeAuthorityDecls::default(),
            smoke: vec![],
            shadows: vec!["no-colon".to_string()],
            owns_namespaces: vec![],
            sync_include: vec![],
            isolation_backends: vec![],
            external_providers: vec![],
            external_lifecycle_adapters: vec![],
        };
        let err = materialize_manifest(source, &ai_dir, "downstream").unwrap_err();
        assert!(err.to_string().contains("shadows"), "{err}");
    }

    #[test]
    fn source_rejects_unknown_fields() {
        let yaml = r#"
name: test
version: "1.0"
typo_field: oops
"#;
        let result: Result<BundleManifestSource, _> = serde_yaml::from_str(yaml);
        assert!(
            result.is_err(),
            "unknown field in source should be rejected"
        );
    }

    fn isolation_backend(id: &str) -> ryeos_isolation_protocol::IsolationBackendDeclaration {
        use ryeos_isolation_protocol::{
            IsolationAdapterProtocolVersion, IsolationCapability, IsolationTargetTriple,
        };

        ryeos_isolation_protocol::IsolationBackendDeclaration {
            id: id.to_string(),
            protocol: IsolationAdapterProtocolVersion::Current,
            targets: vec![IsolationTargetTriple::X86_64UnknownLinuxGnu],
            adapter: "adapter".to_string(),
            artifacts: std::collections::BTreeMap::new(),
            capabilities: std::collections::BTreeSet::from([
                IsolationCapability::FilesystemPrivateRoot,
            ]),
        }
    }

    #[test]
    fn isolation_backend_declarations_are_strict_and_unique() {
        validate_isolation_backends(&[isolation_backend("linux")]).unwrap();
        let error =
            validate_isolation_backends(&[isolation_backend("linux"), isolation_backend("linux")])
                .unwrap_err();
        assert!(error.to_string().contains("duplicate isolation backend id"));

        let yaml = r#"
name: isolation
version: "1.0"
isolation_backends:
  - id: linux
    protocol: ryeos.isolation-adapter/v18
    targets: [x86_64-unknown-linux-gnu]
    adapter: adapter
    artifacts: {}
    capabilities: [filesystem.private_root]
    undeclared_field: true
"#;
        assert!(serde_yaml::from_str::<BundleManifestSource>(yaml).is_err());
    }

    #[test]
    fn materialization_carries_the_signed_isolation_declaration_exactly() {
        let temp = tempfile::tempdir().unwrap();
        let ai_dir = temp.path().join(".ryeos");
        fs::create_dir_all(&ai_dir).unwrap();
        let backend = isolation_backend("linux");
        let source = BundleManifestSource {
            name: "isolation".to_string(),
            version: "1.0".to_string(),
            description: String::new(),
            requires_kinds: vec![],
            uses_kinds: vec![],
            requires_bundles: Vec::new(),
            runtime_authority: RuntimeAuthorityDecls::default(),
            smoke: vec![],
            shadows: vec![],
            owns_namespaces: vec![],
            sync_include: vec![],
            isolation_backends: vec![backend.clone()],
            external_providers: vec![],
            external_lifecycle_adapters: vec![],
        };
        let manifest = materialize_manifest(source, &ai_dir, "isolation").unwrap();
        assert_eq!(manifest.isolation_backends, vec![backend]);
    }

    fn source_with_sync_include(
        decls: Vec<ryeos_state::project_sync::SyncIncludeDecl>,
    ) -> BundleManifestSource {
        BundleManifestSource {
            name: "claimant".to_string(),
            version: "0.1.0".to_string(),
            description: String::new(),
            requires_kinds: vec![],
            uses_kinds: vec![],
            requires_bundles: Vec::new(),
            runtime_authority: RuntimeAuthorityDecls::default(),
            smoke: vec![],
            shadows: vec![],
            owns_namespaces: vec![],
            sync_include: decls,
            isolation_backends: vec![],
            external_providers: vec![],
            external_lifecycle_adapters: vec![],
        }
    }

    #[test]
    fn materialize_manifest_refuses_bad_sync_include_declarations() {
        let tmp = tempfile::tempdir().unwrap();
        let ai_dir = tmp.path().join("claimant/.ryeos");
        fs::create_dir_all(&ai_dir).unwrap();
        for (label, yaml) in [
            ("floor", "- root: .ryeos/node/vault\n  shape: directory\n"),
            ("above a floor", "- root: .ryeos/node\n  shape: directory\n"),
            ("outside .ryeos", "- root: src\n  shape: directory\n"),
            (
                "both forms",
                "- kind: tool\n  root: .ryeos/tools\n  shape: directory\n",
            ),
            (
                "overlap",
                "- root: .ryeos/a\n  shape: directory\n- root: .ryeos/a/b\n  shape: file\n",
            ),
        ] {
            let decls = serde_yaml::from_str(yaml).unwrap();
            let error = materialize_manifest(source_with_sync_include(decls), &ai_dir, "claimant")
                .expect_err(label);
            assert!(
                error.to_string().contains("sync_include"),
                "{label}: {error}"
            );
        }
        // A legal declaration is carried verbatim into the signed manifest.
        let decls: Vec<ryeos_state::project_sync::SyncIncludeDecl> =
            serde_yaml::from_str("- kind: tool\n- root: .ryeos/manifest.yaml\n  shape: file\n")
                .unwrap();
        let manifest =
            materialize_manifest(source_with_sync_include(decls.clone()), &ai_dir, "claimant")
                .unwrap();
        assert_eq!(manifest.sync_include, decls);
    }

    /// The core bundle's signed manifest composes to exactly the test table,
    /// and the source manifest and the generated one agree.
    #[test]
    fn core_manifest_declares_exactly_the_core_rows() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles/core/.ryeos");
        let source: BundleManifestSource =
            serde_yaml::from_str(&fs::read_to_string(root.join("manifest.source.yaml")).unwrap())
                .unwrap();
        let generated_raw = fs::read_to_string(root.join("manifest.yaml")).unwrap();
        let generated = parse_current_manifest_body(
            &lillux::signature::strip_signature_lines(&generated_raw),
            &root.join("manifest.yaml"),
        )
        .unwrap();
        assert_eq!(
            source.sync_include, generated.sync_include,
            "regenerate and re-sign bundles/core/.ryeos/manifest.yaml"
        );

        // `{kind}` declarations resolve through the kind schemas core ships.
        let kind_directory = |kind: &str| -> Option<String> {
            let path = root
                .join("node/engine/kinds")
                .join(kind)
                .join(format!("{kind}.kind-schema.yaml"));
            let value: serde_yaml::Value = serde_yaml::from_str(
                &lillux::signature::strip_signature_lines(&fs::read_to_string(path).ok()?),
            )
            .ok()?;
            value["location"]["directory"].as_str().map(str::to_owned)
        };
        let composed = ryeos_state::project_sync::SyncInclude::compose(
            &[("core".to_owned(), generated.sync_include)],
            &kind_directory,
        )
        .unwrap();
        assert_eq!(
            composed,
            ryeos_state::project_sync::SyncInclude::for_tests(),
            "the composed table must equal SyncInclude::for_tests"
        );
        assert_eq!(composed.entries().len(), 17);
    }

    /// Every shipped manifest reads with no requirements, and a manifest that
    /// declares none is written without the field and reads back the same: the
    /// field changes no bytes a bundle signs. (A shipped manifest's own text
    /// need not be the serializer's: some were written by hand.)
    #[test]
    fn a_manifest_declaring_no_requirements_is_written_without_the_field() {
        let bundles = workspace_root().join("bundles");
        let mut read = 0;
        for entry in fs::read_dir(&bundles).unwrap() {
            let path = entry.unwrap().path().join(".ryeos/manifest.yaml");
            if !path.is_file() {
                continue;
            }
            let raw = fs::read_to_string(&path).unwrap();
            let body = lillux::signature::strip_signature_lines(&raw);
            let manifest: BundleManifest = serde_yaml::from_str(&body)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            assert!(manifest.requires_bundles.is_empty(), "{}", path.display());
            let written = serde_yaml::to_string(&manifest).unwrap();
            assert!(
                !written.contains("requires_bundles"),
                "{}: {written}",
                path.display()
            );
            let reread: BundleManifest = serde_yaml::from_str(&written).unwrap();
            assert_eq!(reread, manifest, "{}", path.display());
            read += 1;
        }
        assert!(read > 0, "no shipped manifest was read");
    }

    fn bundle_with_requirements(requires: &str) -> tempfile::TempDir {
        let bundle = tempfile::tempdir().unwrap();
        fs::create_dir_all(bundle.path().join(".ryeos")).unwrap();
        fs::write(
            bundle.path().join(".ryeos/manifest.source.yaml"),
            format!("name: needy\nversion: 1.0.0\nrequires_bundles:\n{requires}"),
        )
        .unwrap();
        bundle
    }

    #[test]
    fn declared_requirements_are_signed_as_written_and_read_back() {
        let bundle = bundle_with_requirements(
            "  - name: graph\n    version: ^0.5\n  - name: knowledge\n    version: '1.0'\n",
        );
        let manifest = materialize_manifest_source(bundle.path(), "needy").unwrap();
        assert_eq!(
            manifest.requires_bundles,
            vec![
                ryeos_engine::bundle_requirement::BundleRequirement {
                    name: "graph".into(),
                    version: "^0.5".into(),
                },
                ryeos_engine::bundle_requirement::BundleRequirement {
                    name: "knowledge".into(),
                    version: "1.0".into(),
                },
            ]
        );
        let body = serde_yaml::to_string(&manifest).unwrap();
        assert!(body.contains("requires_bundles:"), "{body}");
        let read: BundleManifest = serde_yaml::from_str(&body).unwrap();
        assert_eq!(read, manifest);
    }

    #[test]
    fn requirements_out_of_order_or_not_comparable_are_refused_at_materialize() {
        let unsorted = bundle_with_requirements(
            "  - name: knowledge\n    version: '1'\n  - name: graph\n    version: '1'\n",
        );
        let error = materialize_manifest_source(unsorted.path(), "needy").unwrap_err();
        assert!(
            format!("{error:#}").contains("must be sorted by name"),
            "{error:#}"
        );

        let latest = bundle_with_requirements("  - name: graph\n    version: latest\n");
        let error = materialize_manifest_source(latest.path(), "needy").unwrap_err();
        assert!(
            format!("{error:#}")
                .contains(ryeos_engine::bundle_requirement::REQUIREMENT_VERSION_NOT_COMPARABLE),
            "{error:#}"
        );
    }
}
